# Transit encryption

The transit engine encrypts, decrypts, signs and verifies data with named keys that never leave the vault. Your application keeps the ciphertext; WSLVault keeps the keys. This page is for developers who want encryption as a service, and for operators who manage key rotation.

## Before you start

The examples use `$VAULT_ADDR` and `$VAULT_TOKEN`, as in [Secrets](/docs/secrets#before-you-start). Keys belong to the tenant named in your token: two tenants can each have a key called `payments`, and neither can use the other's.

A new tenant's `default` policy grants `read`, `write` and `list` on `transit/**`, which covers every operation on this page. To narrow it, see [Policy paths](#policy-paths).

All data you send (plaintext, data to sign) is base64-encoded. Responses use top-level fields, not HashiCorp Vault's `data` wrapper, so Vault's transit clients do not work against this API.

## Key types

| Type | Name in requests | Operations |
|---|---|---|
| AES-256-GCM | `aes256-gcm` (default; `aes256-gcm96` and `aes-256-gcm` are accepted too) | encrypt, decrypt, rewrap, HMAC, sign and verify (as HMAC-SHA256) |
| Ed25519 | `ed25519` | sign, verify, publish the public key |

The type is fixed when the key is created and survives rotation.

## Create a key

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/keys/payments" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{"key_name": "payments", "algorithm": "aes256-gcm"}
```

The status is `201`. The body is optional; to create a signing key, send `{"type":"ed25519"}`:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/keys/release-signing" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type":"ed25519"}'
```

Creating a key that already exists answers `400`. An unknown type answers `400` with `unsupported key type`.

## List keys

```bash
curl -sS "$VAULT_ADDR/v1/transit/keys" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "keys": [
    {"name": "payments", "type": "aes256-gcm", "latest_version": 2, "created_at": "2026-12-17T10:00:00+00:00"}
  ]
}
```

## Encrypt

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/encrypt/payments" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"plaintext\":\"$(printf '%s' '4111 1111 1111 1111' | base64)\"}"
```

```json
{"ciphertext": "vault:v1:Wq3Jb0n7..."}
```

The ciphertext is `vault:v<version>:<base64 of nonce, ciphertext and tag>`. It is encrypted with the key's latest version, using AES-256-GCM with the key name as additional authenticated data, so a ciphertext only decrypts under the key that produced it.

## Decrypt

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/decrypt/payments" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ciphertext":"vault:v1:Wq3Jb0n7..."}'
```

```json
{"plaintext": "NDExMSAxMTExIDExMTEgMTExMQ=="}
```

The plaintext comes back base64-encoded. Decryption uses the version named in the ciphertext, so data encrypted before a rotation still decrypts.

## Rotate a key

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/keys/payments/rotate" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{"key_name": "payments", "new_version": 2}
```

New encryptions use the new version. Every older version is kept and can still decrypt; there is no way to retire old versions or set a minimum decryption version.

## Rewrap ciphertext

After a rotation, move existing ciphertext to the latest version without ever seeing the plaintext:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/rewrap/payments" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ciphertext":"vault:v1:Wq3Jb0n7..."}'
```

```json
{"ciphertext": "vault:v2:Lr8xQe1c..."}
```

Store the new ciphertext in place of the old one.

## Sign and verify

### With an Ed25519 key

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/sign/release-signing" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"data\":\"$(base64 < release.tar.gz | tr -d '\n')\"}"
```

```json
{
  "signature": "vault:v1:3q2-7wQx...",
  "key_version": 1,
  "kid": "release-signing:v1",
  "algorithm": "EdDSA"
}
```

The part after the last `:` is the raw signature, base64url-encoded as in a compact JWS. Add `"key_version": N` to the request to sign with an older version.

Verify:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/verify/release-signing" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"data\":\"$(base64 < release.tar.gz | tr -d '\n')\",\"signature\":\"vault:v1:3q2-7wQx...\"}"
```

```json
{"valid": true}
```

Anyone can verify without calling the vault, using the public keys as a JWKS:

```bash
curl -sS "$VAULT_ADDR/v1/transit/keys/release-signing/public" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "keys": [
    {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "release-signing:v1", "use": "sig", "alg": "EdDSA"}
  ]
}
```

The endpoint itself needs a token with `read` on the key's public path; publish the JWKS wherever your verifiers can fetch it.

### With an AES key

Signing with an AES key returns a hex HMAC-SHA256 under the key's current version, with no version prefix, and verification checks against the current version only. A signature made before a rotation therefore stops verifying after it. For signatures that must outlive rotations, use an Ed25519 key, or the HMAC endpoint below.

## HMAC

```bash
curl -sS -X POST "$VAULT_ADDR/v1/transit/hmac/payments" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"data\":\"$(printf '%s' 'order-1042' | base64)\"}"
```

```json
{"hmac": "vault:v2:5f0c4e...", "key_version": 2}
```

The HMAC is HMAC-SHA256 with a subkey derived from the key version, so it never reuses the encryption key directly. Pass `"key_version": N` to compute it under an older version. There is no HMAC-verify endpoint: recompute the HMAC with the version from the prefix and compare the two values in constant time.

Ed25519 keys refuse encrypt, decrypt, rewrap and HMAC with `400`.

## Policy paths

| Operation | Method and path | Capability | Policy path |
|---|---|---|---|
| Encrypt | `POST /v1/transit/encrypt/<key>` | `write` | `transit/encrypt/<key>` |
| Decrypt | `POST /v1/transit/decrypt/<key>` | `read` | `transit/decrypt/<key>` |
| Rewrap | `POST /v1/transit/rewrap/<key>` | `write` | `transit/rewrap/<key>` |
| Sign | `POST /v1/transit/sign/<key>` | `write` | `transit/sign/<key>` |
| Verify | `POST /v1/transit/verify/<key>` | `read` | `transit/verify/<key>` |
| HMAC | `POST /v1/transit/hmac/<key>` | `write` | `transit/hmac/<key>` |
| List keys | `GET /v1/transit/keys` | `read` | `transit/keys` |
| Create a key | `POST /v1/transit/keys/<key>` | `write` | `transit/keys/<key>` |
| Rotate a key | `POST /v1/transit/keys/<key>/rotate` | `write` | `transit/keys/<key>/rotate` |
| Public keys | `GET /v1/transit/keys/<key>/public` | `read` | `transit/keys/<key>/public` |

For example, a service that may encrypt but never decrypt:

```json
{
  "name": "payments-encrypt-only",
  "rules": [
    {"paths": ["transit/encrypt/payments"], "capabilities": ["write"]}
  ]
}
```

## Errors

Transit errors are `{"error": "..."}`:

| Status | When |
|---|---|
| 400 | Bad base64, unsupported key type, an operation the key type does not support, or a key that already exists |
| 401 | Missing, invalid, expired or revoked token |
| 403 | No policy allows the operation |
| 404 | No such key, or no such key version |
| 500 | Decryption failed: the ciphertext is malformed, was altered, or belongs to another key |
| 503 | A service transit depends on could not be reached |

## Limitations

- No key deletion, export, import, convergent or derived keys, or minimum decryption version.
- Responses are not HashiCorp Vault shaped, so Vault transit clients and plugins do not work.
- AES signatures verify only against the current key version (see [With an AES key](#with-an-aes-key)).
- Superuser tenant crossing (`X-Vault-Act-Tenant`, see [API overview](/docs/api#authentication)) is not supported on transit routes.
