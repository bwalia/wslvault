# PKI and certificates

The PKI engine gives each tenant its own certificate authority. You create or import the CA once, define roles that limit which names a certificate may carry, then issue certificates or sign certificate signing requests (CSRs) against a role, and revoke them through a CRL. This page is for operators who set up the CA and roles, and for developers who request certificates.

## Before you start

The examples use `$VAULT_ADDR` and `$VAULT_TOKEN`, as in [Secrets](/docs/secrets#before-you-start). The CA, its roles and its certificates belong to the tenant named in your token.

**A new tenant's `default` policy grants nothing under `pki/`.** Certificate issuance is granted deliberately: write a policy for each job (see [Policy paths](#policy-paths)) and attach it to the API keys or roles that need it. Until then every PKI request answers `403`.

The PKI engine must be deployed with its own root key, `PKI_ROOT_KEY` (base64 of 32 bytes), which encrypts each tenant's CA private key at rest; it will not start without one. It is separate from the vault's seal. In the Helm chart it comes from `secrets.pkiRootKey`, or from the `pki-root-key` entry of `secrets.existingSecret`.

## Create the CA

Generate a new CA:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/pki/ca/generate" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"common_name":"Acme Internal CA","ttl_seconds":94608000}'
```

```json
{"cert_pem": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n", "serial": "5a1f..."}
```

The status is `201`. `ttl_seconds` defaults to 94608000 (three years). A tenant has one CA: generating again answers `409`, and there is no endpoint to delete a CA.

Or import an existing CA, for example an intermediate signed by your organization's offline root:

```bash
jq -n --rawfile cert ca.pem --rawfile key ca-key.pem '{cert_pem: $cert, key_pem: $key}' \
  | curl -sS -X POST "$VAULT_ADDR/v1/pki/ca/import" \
      -H "Authorization: Bearer $VAULT_TOKEN" \
      -H "Content-Type: application/json" \
      -d @-
```

Import answers `200` with `{"cert_pem": "..."}`. It replaces any CA the tenant already has, so certificates issued by the old CA no longer chain to the one the engine serves. Import checks only that `cert_pem` is PEM; it does not parse the certificate or check the key. Check that the key matches the certificate before you import it.

Read the CA certificate, for example to install it in a trust store:

```bash
curl -sS "$VAULT_ADDR/v1/pki/ca" -H "Authorization: Bearer $VAULT_TOKEN" | jq -r .cert_pem > acme-ca.pem
```

## Create a role

A role sets which names a certificate may contain and for how long it may be valid.

```bash
curl -sS -X POST "$VAULT_ADDR/v1/pki/roles/web" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "allowed_domains": ["example.com"],
    "allow_subdomains": true,
    "allow_bare_domains": false,
    "max_ttl_seconds": 2592000,
    "key_usages": ["server_auth"],
    "allow_ip_sans": false
  }'
```

```json
{
  "name": "web",
  "allowed_domains": ["example.com"],
  "allow_subdomains": true,
  "allow_bare_domains": false,
  "max_ttl_seconds": 2592000,
  "key_type": "ecdsa-p256",
  "allow_ip_sans": false
}
```

`POST` creates or replaces the role. `GET /v1/pki/roles/<name>` reads it and `DELETE` removes it (`204`).

| Field | Default | Meaning |
|---|---|---|
| `allowed_domains` | required | Domains the role covers. An entry `*.example.com` allows exactly one label in front of `example.com`. |
| `allow_subdomains` | `false` | Allow any name ending in `.<entry>`, such as `api.example.com` or `a.b.example.com`. |
| `allow_bare_domains` | `false` | Allow the entry itself, such as `example.com`. |
| `max_ttl_seconds` | `86400` | The longest validity a certificate may have. |
| `key_type` | `ecdsa-p256` | Key type for issued certificates. See [Limitations](#limitations). |
| `key_usages` | none | Extended key usages for certificates from `issue` (not `sign`; see [Limitations](#limitations)): `server_auth`, `client_auth`, `code_signing`, `email_protection`, `time_stamping`, `ocsp_signing`. |
| `allow_ip_sans` | `false` | Allow IP addresses as subject alternative names. |

A role name must be one path segment, without `/` or `*`. Domain names are matched case-insensitively.

## Issue a certificate

The engine generates the key pair and returns it with the certificate.

```bash
curl -sS -X POST "$VAULT_ADDR/v1/pki/issue/web" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"common_name":"api.example.com","alt_names":["www.example.com"],"ttl_seconds":604800}'
```

```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...",
  "ca_chain": "-----BEGIN CERTIFICATE-----\n...",
  "serial": "3c9a7e...",
  "expiration": "2026-12-24T10:00:00+00:00"
}
```

- The common name is always added as a DNS subject alternative name. It and every name in `alt_names` must be allowed by the role.
- `ip_sans` (a list of addresses) is accepted only if the role has `allow_ip_sans`. Entries that are not valid IP addresses are dropped without an error.
- `ttl_seconds` is capped at the role's `max_ttl_seconds`. Leaving it out, or sending 0, gives the maximum.
- A name the role does not allow answers `400`.

The private key is returned once and not kept by the vault. Store it straight away, for example as a secret or a Kubernetes TLS Secret, and keep the `serial` if you may need to revoke the certificate.

## Sign a CSR

When the key must never leave the machine that uses it, generate it there and send only a CSR:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout api.key -subj "/CN=api.example.com" -out api.csr

jq -n --rawfile csr api.csr '{csr: $csr, ttl_seconds: 604800}' \
  | curl -sS -X POST "$VAULT_ADDR/v1/pki/sign/web" \
      -H "Authorization: Bearer $VAULT_TOKEN" \
      -H "Content-Type: application/json" \
      -d @-
```

```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "ca_chain": "-----BEGIN CERTIFICATE-----\n...",
  "serial": "7b10f2...",
  "expiration": "2026-12-24T10:00:00+00:00"
}
```

The common name and every DNS name in the CSR must be allowed by the role, and IP addresses only if the role has `allow_ip_sans`. A CSR that does not parse answers `400`. The certificate keeps the key usages the CSR asks for: the role's `key_usages` are not applied (see [Limitations](#limitations)).

## Revoke a certificate

```bash
curl -sS -X POST "$VAULT_ADDR/v1/pki/revoke" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"serial":"3c9a7e..."}'
```

```json
{"revocation_time": "2026-12-17T12:00:00+00:00"}
```

The serial is the hex value from the issue or sign response. An unknown serial answers `404`; one already revoked answers `409`.

## Fetch the CRL

```bash
curl -sS "$VAULT_ADDR/v1/pki/crl" -H "Authorization: Bearer $VAULT_TOKEN" -o acme.crl.pem
openssl crl -in acme.crl.pem -noout -text
```

The CRL is PEM (`Content-Type: application/x-pem-file`), signed by the tenant's CA and built on each request, with a next update 24 hours ahead. The endpoint needs a token, so relying parties cannot fetch it anonymously: publish it on a schedule to wherever they can reach it.

## Policy paths

| Operation | Method and path | Capability | Policy path |
|---|---|---|---|
| Generate the CA | `POST /v1/pki/ca/generate` | `write` | `pki/ca` |
| Import a CA | `POST /v1/pki/ca/import` | `write` | `pki/ca` |
| Read the CA certificate | `GET /v1/pki/ca` | `read` | `pki/ca` |
| Create or replace a role | `POST /v1/pki/roles/<name>` | `write` | `pki/roles/<name>` |
| Read a role | `GET /v1/pki/roles/<name>` | `read` | `pki/roles/<name>` |
| Delete a role | `DELETE /v1/pki/roles/<name>` | `delete` | `pki/roles/<name>` |
| Issue | `POST /v1/pki/issue/<role>` | `write` | `pki/issue/<role>` |
| Sign a CSR | `POST /v1/pki/sign/<role>` | `write` | `pki/sign/<role>` |
| Revoke | `POST /v1/pki/revoke` | `write` | `pki/revoke` |
| Fetch the CRL | `GET /v1/pki/crl` | `read` | `pki/crl` |

Keep CA administration and issuance apart. For example, a deployment pipeline that may only issue web certificates:

```json
{
  "name": "issue-web",
  "rules": [
    {"paths": ["pki/issue/web", "pki/sign/web"], "capabilities": ["write"]},
    {"paths": ["pki/ca", "pki/crl"], "capabilities": ["read"]}
  ]
}
```

Grant `write` on `pki/ca` and `pki/roles/*` only to the people who run the CA.

## Errors

PKI errors are `{"error": "..."}`:

| Status | When |
|---|---|
| 400 | A name or IP address the role does not allow, a CSR that does not parse, an imported `cert_pem` that is not PEM, an invalid role name, or a certificate that could not be generated |
| 401 | Missing, invalid, expired or revoked token |
| 403 | No policy allows the operation |
| 404 | No CA yet, no such role, or no such certificate |
| 409 | The tenant already has a CA, or the certificate is already revoked |
| 500 | The CA key could not be encrypted or decrypted, or another internal error |
| 503 | The policy service could not be reached (requests fail closed) |

## Limitations

- **Only ECDSA P-256 works.** `rsa-2048` and `rsa-4096` are accepted as values but key generation fails with `400` ("certificate generation failed"), because the engine is built without RSA key generation. An unrecognized `key_type` is silently treated as `ecdsa-p256`.
- **Signing a CSR does not apply the role's `key_usages` or `key_type`.** The certificate gets the key usages the CSR requests, and the CSR's own key. Roles limit names and IP addresses only. Grant `pki/sign/<role>` only to callers you would trust with any usage, or use `issue`.
- **Unknown `key_usages` are dropped** without an error, and the role response does not echo `key_usages`: check them on an issued certificate.
- **No CA deletion or rotation.** To replace a CA, import a new one, which takes over immediately.
- **No OCSP**, and the CRL needs a token (see [Fetch the CRL](#fetch-the-crl)).
- **The CRL number is always 1.** Compare `thisUpdate` to tell CRLs apart.
- **A certificate can be issued without being recorded.** If the database write that records an issued certificate fails, the certificate is still returned (the failure is logged), and its serial cannot be revoked later.
- **CA keys are protected by `PKI_ROOT_KEY`**, not by the vault's seal or crypto-service. Keep that variable as carefully as the vault's own root key.
