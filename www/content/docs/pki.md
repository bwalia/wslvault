# PKI and certificates

The PKI engine gives each tenant its own certificate authority. You create or import the CA once, define roles that limit which names a certificate may carry, then issue certificates or sign certificate signing requests (CSRs) against a role, and revoke them through a CRL. This page is for operators who set up the CA and roles, and for developers who request certificates.

## Before you start

This page describes v1.0.70 and later. Earlier releases check much less when they sign a CSR or import a CA: if you run one, read [Releases before v1.0.70](#releases-before-v1070) first.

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

Import answers `200` with `{"cert_pem": "..."}`. It replaces any CA the tenant already has, so certificates issued by the old CA no longer chain to the one the engine serves.

From v1.0.70, import checks the CA before it stores it:

- `cert_pem` must be exactly one `CERTIFICATE` PEM block, with nothing before or after it.
- The certificate must have basicConstraints CA:TRUE and, if it has a keyUsage extension, keyCertSign and cRLSign.
- It must be within its validity period.
- `key_pem` must be an unencrypted PKCS#8 key (`-----BEGIN PRIVATE KEY-----`). Convert an `EC PRIVATE KEY` or `RSA PRIVATE KEY` file with `openssl pkcs8 -topk8 -nocrypt -in ca-key.pem`.
- The engine issues a test certificate from the CA. Its issuer must match the CA's subject byte for byte, and its signature must verify with the CA certificate's key, which proves `key_pem` belongs to `cert_pem`. A subject the engine cannot reproduce exactly, such as one with two `OU` attributes, fails here.

Otherwise import answers `400`, naming `cert_pem` or `key_pem`, and the tenant's current CA stays in place. An intermediate CA imports like a root.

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
  "key_usages": ["server_auth"],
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
| `key_type` | `ecdsa-p256` | The key type of issued certificates, and the key type a CSR signed under the role must have. Only ECDSA P-256 is accepted: `ecdsa-p256`, or its aliases `ec` and `ecdsa`. Any other value answers `400`. |
| `key_usages` | `["server_auth", "client_auth"]` | Usages of every certificate from `issue` and `sign`. The extended key usages are `server_auth`, `client_auth`, `code_signing`, `email_protection`, `time_stamping` and `ocsp_signing`. `digital_signature` and `key_encipherment` set the keyUsage extension instead; `key_encipherment` does not suit an ECDSA key. A list with no extended key usage (`[]`, or key usages only) leaves certificates unrestricted in purpose. An unknown value answers `400`. |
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
- From v1.0.70, every name must also be a hostname: ASCII letters, digits and hyphens, in labels of 1 to 63 characters that neither start nor end with a hyphen, and 253 characters at most. Underscores (`_acme-challenge.example.com`) and a trailing dot (`api.example.com.`) are refused; HashiCorp Vault's `enforce_hostnames` accepts a trailing dot. `*` may only be the whole first label, with at least two labels after it: `*.example.com`, not `*.com`. Send internationalised names as punycode.
- `ip_sans` (a list of addresses) is accepted only if the role has `allow_ip_sans`. An entry that is not a valid IP address answers `400`, naming it.
- `ttl_seconds` is capped at the role's `max_ttl_seconds`. Leaving it out, or sending 0, gives the maximum.
- A name the role does not allow, or that is not a hostname, answers `400`.
- The certificate's subject is the common name alone, and its usages are the role's `key_usages`.

If the engine cannot record the certificate, it answers `500` and returns neither the certificate nor its key, so every certificate it hands out can be revoked.

The private key is returned once and not kept by the vault. Store it straight away, for example as a secret or a Kubernetes TLS Secret, and keep the `serial` if you may need to revoke the certificate.

## Sign a CSR

When the key must never leave the machine that uses it, generate it there and send only a CSR:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout api.key -subj "/CN=api.example.com" \
  -addext "subjectAltName=DNS:api.example.com" -out api.csr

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

From v1.0.70, the engine checks the CSR against the role. Each refusal answers `400`:

- **Key.** For an `ecdsa-p256` role, the key must be a P-256 key, and the CSR signed with ECDSA. Other curves, Ed25519 and RSA are refused (`role constraint violated:`). Use SHA-256 or SHA-384 and an uncompressed point: a CSR signed with SHA-512, or with its point in compressed form, fails the signature check below (`invalid CSR: CSR signature verification failed: …`).
- **Proof of possession.** The CSR's signature must verify with the CSR's own key, which shows that the caller holds the private key.
- **Common name.** Exactly one, as a UTF8String, PrintableString, IA5String or NumericString. It must be a hostname the role allows (see [Issue a certificate](#issue-a-certificate)). A CSR without one is refused.
- **Subject alternative names.** Every DNS name must be a hostname the role allows. IP addresses (v4 or v6) need `allow_ip_sans`. Any other kind, such as a URI or an email address, is refused.

The certificate takes only the CSR's public key, as it is. Its subject is the common name alone, its subject alternative names are the ones checked, its usages are the role's `key_usages`, and it is never a CA. Anything else the CSR asks for, such as extensions, is ignored. The common name is not added as a subject alternative name, so list it in the CSR, as in the example, for clients that read only those. As with `issue`, a certificate that could not be recorded is not returned (`500`).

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

The CRL is PEM (`Content-Type: application/x-pem-file`), signed by the tenant's CA and built on each request, with a next update 24 hours ahead. Its CRL number is the time it was built, in unix microseconds, so it grows from one CRL to the next. Its authority key identifier is the CA certificate's own subject key identifier, so verifiers match it to an imported CA as well as a generated one. The endpoint needs a token, so relying parties cannot fetch it anonymously: publish it on a schedule to wherever they can reach it.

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
| 400 | A name that is not a hostname or that the role does not allow, an IP address the role does not allow, an `ip_sans` entry that is not an IP address, an unknown or unsupported `key_type`, an unknown `key_usages` entry, a CSR refused as in [Sign a CSR](#sign-a-csr), an import refused as in [Create the CA](#create-the-ca), an invalid role name, or a certificate that could not be generated |
| 401 | Missing, invalid, expired or revoked token |
| 403 | No policy allows the operation |
| 404 | No CA yet, no such role, or no such certificate |
| 409 | The tenant already has a CA, or the certificate is already revoked |
| 500 | The CA key could not be encrypted or decrypted, the certificate could not be recorded (it is not returned), a stored role could not be read, or another internal error |
| 503 | The policy service could not be reached (requests fail closed) |

The `error` message starts with the kind of refusal:

| Message starts with | When |
|---|---|
| `role constraint violated:` | A name, IP address, kind of subject alternative name or CSR key type that the role does not allow |
| `invalid CSR:` | A CSR that does not parse, whose signature does not verify (including ECDSA with SHA-512 and compressed P-256 points), or that lacks exactly one readable common name |
| `validation error: <field>:` | A request field that is refused: `key_type`, `key_usages`, `ip_sans`, `name` (not a hostname), `cert_pem` or `key_pem` |
| `certificate generation failed:` | The engine could not build or sign the certificate |

## Releases before v1.0.70

v1.0.69 and earlier behave differently, in ways that matter for security:

- **`sign` takes most of the certificate from the CSR.** The certificate keeps the key usages and extended key usages the CSR asks for (the role's `key_usages` are not applied), the CSR's whole subject (for example `O=system:masters`, which Kubernetes reads as the client's groups), and its URI, email and other subject alternative names, unchecked. Only the first common name is checked against the role, and a CSR without one passes. The CSR's key is not checked against the role's `key_type`. Grant `pki/sign/<role>` only to callers you would trust with any usage and any name, or use `issue`. Sign P-256 CSRs with SHA-256: one signed with SHA-384 gets a certificate whose public key OpenSSL cannot use.
- **Import checks only that `cert_pem` is PEM.** It does not parse the certificate or look at the key, and it replaces the tenant's CA. Check that the certificate is a CA and that the key matches it before you import.
- **A certificate can be issued without being recorded.** If recording it fails, the certificate is still returned, and its serial can never be revoked.
- **An unknown `key_type` silently becomes `ecdsa-p256`.** `rsa-2048` and `rsa-4096` are accepted, but key generation then fails. Unknown `key_usages` are dropped without an error, a role created without `key_usages` gets none (its certificates are unrestricted in purpose), and the role response does not show them.
- **The CRL number is always 1.** Compare `thisUpdate` to tell CRLs apart. The CRL's authority key identifier is a SHA-256 of the CA's key, so for an imported CA whose key identifier is a SHA-1, as OpenSSL makes it, `openssl verify -crl_check` cannot find the CRL.
- **Names are not checked for hostname syntax.** Any name the role's domains match goes into the certificate, even with spaces or empty labels. `ip_sans` entries that are not IP addresses are dropped without an error.

## Limitations

- **Generated keys are ECDSA P-256 only.** A CA or role with any other `key_type` is refused with `400`. An imported CA may have an RSA key. A role saved with `rsa-2048` or `rsa-4096` by v1.0.69 or earlier still loads, but cannot issue (`400`). It signs only CSRs with an RSA key of at least its size, signed with RSA PKCS#1 v1.5 and SHA-256, SHA-384 or SHA-512; RSA-PSS and SHA-1 are refused. Save it again as `ecdsa-p256` to issue from it.
- **Roles saved without `key_usages` by v1.0.69 or earlier hold none,** so their certificates have no extended key usage and are good for any purpose. Set `key_usages` and save each such role again.
- **No CA deletion or rotation.** To replace a CA, import a new one, which takes over immediately.
- **No OCSP**, and the CRL needs a token (see [Fetch the CRL](#fetch-the-crl)).
- **The CRL number comes from the clock.** Replicas whose clocks differ can build CRLs whose numbers go backwards by up to that difference.
- **CA keys are protected by `PKI_ROOT_KEY`**, not by the vault's seal or crypto-service. Keep that variable as carefully as the vault's own root key.
