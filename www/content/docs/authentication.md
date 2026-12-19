# Authentication

How callers prove who they are to WSLVault: API keys, logging in, tokens, multi-factor authentication (MFA), rotation and revocation, and the other login methods. It is for developers wiring an application or pipeline to WSLVault and for operators who issue and manage credentials.

## How it works

1. An administrator creates an **API key** for a tenant. The raw key is shown once.
2. The holder exchanges the key for a **token** at `POST /v1/auth/api-key`. If the key requires MFA, a code from an authenticator app is needed as well.
3. The holder sends the token on every request, in `X-Vault-Token` or `Authorization: Bearer`.
4. The token expires after one hour. The holder logs in again with the key.

The examples below assume:

```bash
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=...   # a token from a login, where one is needed
```

## API keys

An API key looks like `wslv_` followed by 43 URL-safe base64 characters (32 random bytes). WSLVault stores only its SHA-256 hash, plus the first 8 characters after `wslv_` as `key_prefix` so you can recognize it in lists. A lost key cannot be recovered; rotate it or create another.

Each key belongs to one tenant and carries a list of policy names. Every token minted from it carries the same tenant and policies.

### Create an API key

Key management (`/v1/api-keys`) requires one of these credentials:

- `Authorization: Bearer <token>` from a platform administrator or a superuser. The key is always created in the caller's own tenant.
- `X-Admin-Token: <VAULT_ADMIN_TOKEN>`, the bootstrap credential. It is not tied to a tenant, so the request must name one.

Administrator routes on identity-service read only `Authorization: Bearer`; they do not accept `X-Vault-Token`.

To create a key with the bootstrap token:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/api-keys" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id": "acme", "name": "ci-deploy", "policies": ["default"]}'
```

The response (`201 Created`) is the only time the raw key appears:

```json
{
  "id": "0194a3c2-7b1e-7c3a-9f10-2b6d8e4a1c55",
  "key": "wslv_3q2-...",
  "key_prefix": "3q2-Xb9K",
  "name": "ci-deploy",
  "tenant_id": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10",
  "policies": ["default"],
  "path_prefixes": [],
  "expires_at": null,
  "created_at": "2026-12-17T10:00:00Z"
}
```

Request fields:

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Unique among the tenant's active keys. A duplicate returns `409 duplicate_name`. |
| `tenant_id` | yes | The tenant's id or slug. With a Bearer token it must be present but is replaced by the caller's own tenant. |
| `policies` | no | Policy names in that tenant. Defaults to none. |
| `expires_in_seconds` | no | The key stops working this many seconds after creation. Default: never. |
| `mfa_required` | no | Require an authenticator code at login. Default `false`, so machine keys keep a one-step login. |
| `is_superuser` | no | Cross-tenant authority. Only a superuser or the bootstrap token may set it, and it forces `mfa_required`. See [Superusers](/docs/tenants-and-policies#superusers). |
| `path_prefixes` | no | Stored but **not enforced**. Restrict access with policies instead. |
| `rate_limit_per_minute` | no | Stored (default 60) but **not enforced**. |

### List API keys

```bash
curl -sS "$VAULT_ADDR/v1/api-keys" -H "Authorization: Bearer $VAULT_TOKEN"
```

This returns the tenant's active keys (not revoked, not expired) with their metadata: `id`, `name`, `tenant_id`, `key_prefix`, `policies`, `path_prefixes`, `created_by`, `created_at`, `expires_at`, `last_used_at`, `rate_limit_per_minute` and `mfa_required`. It never returns the key or its hash. With the bootstrap token, name the tenant in an `X-Tenant-Id` header (id or slug).

## Log in with an API key

```bash
curl -sS -X POST "$VAULT_ADDR/v1/auth/api-key" \
  -H "Content-Type: application/json" \
  -d "{\"api_key\": \"$WSLV_API_KEY\"}"
```

```json
{
  "token": "eyJhbGciOiJFZERTQSIsImtpZCI6IndzbHYtMDE5NC4uLiJ9...",
  "expires_at": "2026-12-17T11:00:00Z",
  "tenant_id": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10",
  "policies": ["default"],
  "lease_id": "0194a3c9-0a4f-7d21-b3c8-6e1f2a9d4b70"
}
```

`lease_id` is present only when lease-manager accepted a lease for the token. Revoking that lease revokes the token.

| Status | `code` | Cause |
|---|---|---|
| 400 | `invalid_key_format` | The value does not start with `wslv_`. A common cause is pasting `VAULT_ADMIN_TOKEN` or another deployment secret. |
| 401 | `key_expired`, `key_revoked` | The key has expired, or was revoked or rotated. |
| 404 | `key_not_found` | No such key, or its tenant has been deleted. |
| 403 | | The key requires MFA and has no confirmed authenticator. Enroll one (below). |
| 200 | | `{"mfa_required": true, ...}` instead of a token: see [Log in with MFA](#log-in-with-mfa). |

## Use a token

Send the token in `X-Vault-Token` (what Vault clients send) or `Authorization: Bearer`. identity-service's administrator routes accept only `Authorization: Bearer`:

```bash
curl -sS "$VAULT_ADDR/v1/auth/token/lookup-self" -H "X-Vault-Token: $VAULT_TOKEN"
```

```json
{
  "data": {
    "display_name": "0194a3c2-7b1e-7c3a-9f10-2b6d8e4a1c55",
    "policies": ["default"],
    "meta": { "tenant_id": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10" },
    "type": "service",
    "renewable": false,
    "ttl": 3542,
    "expire_time": "2026-12-17T11:00:00+00:00"
  }
}
```

(Trimmed.) To end a session early, revoke the token you are holding:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/auth/token/revoke-self" -H "X-Vault-Token: $VAULT_TOKEN"
```

It answers `204 No Content`, and the token is refused from its next request by every service that checks revocation (all except agent-proxy).

### Token lifetime

Tokens from an API-key login are valid for **3600 seconds (one hour)**. The lifetime is a constant in identity-service (`API_KEY_JWT_TTL_SECONDS`), not a setting, and superuser tokens get the same hour. Kubernetes, LDAP and device-flow logins also issue one-hour tokens.

Tokens cannot be renewed. When one expires, log in again with the original credential.

## Multi-factor authentication

An API key can require a time-based one-time password (TOTP) from an authenticator app, such as Google Authenticator, Microsoft Authenticator, Authy or 1Password, in addition to the key. MFA is per key: keys used by machines (CI, the External Secrets Operator, SDKs) usually leave it off, because a service account cannot read an authenticator app. Superuser keys always require it.

MFA needs identity-service to have both `DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT`. Without them, a key that requires MFA cannot log in at all; it is never let through on the key alone.

TOTP parameters are the authenticator defaults: SHA-1, 6 digits, 30-second steps.

### Enroll an authenticator

Enrollment is authorized by the API key itself, not by a session. That lets the holder of a key that already demands a code, and so cannot log in, still set one up.

1. Start enrollment:

   ```bash
   curl -sS -X POST "$VAULT_ADDR/v1/auth/mfa/totp/enroll" \
     -H "Content-Type: application/json" \
     -d "{\"api_key\": \"$WSLV_API_KEY\"}"
   ```

   ```json
   {
     "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
     "otpauth_uri": "otpauth://totp/WSLVault:0194a3c2-...?secret=...&issuer=WSLVault&algorithm=SHA1&digits=6&period=30",
     "recovery_codes": ["7KQ2M4XA-PL3D6WZC", "..."],
     "warning": "Scan the QR code, then confirm with a generated code. ..."
   }
   ```

   Render `otpauth_uri` as a QR code, or type `secret` into the app. Save the 8 recovery codes now: they are shown once and stored only as hashes.

2. Confirm with a code from the app:

   ```bash
   curl -sS -X POST "$VAULT_ADDR/v1/auth/mfa/totp/confirm" \
     -H "Content-Type: application/json" \
     -d "{\"api_key\": \"$WSLV_API_KEY\", \"code\": \"123456\"}"
   ```

   ```json
   { "confirmed": true, "message": "authenticator confirmed; it is now required for this key" }
   ```

Until it is confirmed, an enrollment does nothing: it neither satisfies nor blocks a login, and calling `enroll` again replaces it. Confirming also sets `mfa_required` on the key, so from then on every login with it asks for a code.

A confirmed authenticator cannot be replaced: `enroll` answers `409`. To start over, revoke the key, create a new one (not a rotation, which carries the authenticator over) and enroll that.

### Log in with MFA

1. `POST /v1/auth/api-key` as usual. For a key with a confirmed authenticator the response is a challenge instead of a token:

   ```json
   { "mfa_required": true, "challenge": "0194a3d1-5e2b-7a90-8c4d-1f7e3b6a2d98", "expires_in_seconds": 120 }
   ```

2. Answer the challenge within 120 seconds with a current code, or with a recovery code:

   ```bash
   curl -sS -X POST "$VAULT_ADDR/v1/auth/mfa/totp" \
     -H "Content-Type: application/json" \
     -d '{"challenge": "0194a3d1-5e2b-7a90-8c4d-1f7e3b6a2d98", "code": "123456"}'
   ```

   A correct code returns the same body as a plain login: `token`, `expires_at`, `tenant_id`, `policies` and `lease_id`. The token carries the key's policies as they are when the code is checked.

Rules that apply:

- **One attempt per challenge.** A challenge is consumed when it is answered, right or wrong. After a wrong code, start again at step 1.
- **Clock skew.** Codes from one 30-second step either side of the server's clock are accepted.
- **No replay.** Each code is accepted once: a code from a step already used for this key is refused, even inside its window.
- **Changed keys.** If the key was revoked, rotated or expired after the challenge was issued, the answer is `401 key_revoked` or `401 key_expired`, and no code is spent.

| Status | Cause |
|---|---|
| 403 | The challenge is unknown, expired or already used; or the code is wrong or already used. |
| 429 | The key is locked out after repeated wrong codes. The message says how long is left. |
| 503 | MFA is not configured, or the crypto-service is unavailable. |

### Recovery codes

Each enrollment comes with 8 single-use recovery codes in the form `XXXXXXXX-XXXXXXXX`. A recovery code works in place of a TOTP code at login and when generating new recovery codes; confirming an enrollment needs a TOTP code. Case, spaces and the hyphen are ignored when you type one.

To replace the whole set, prove the second factor with a current TOTP code or one unused recovery code:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/auth/mfa/totp/recovery-codes" \
  -H "Content-Type: application/json" \
  -d "{\"api_key\": \"$WSLV_API_KEY\", \"code\": \"123456\"}"
```

The response holds 8 new codes, and every previous code stops working. The API key alone is not enough.

### Check enrollment status

This is the one MFA route authorized by the session token. It reports on the key the token was issued for:

```bash
curl -sS "$VAULT_ADDR/v1/auth/mfa/totp/status" -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "enrolled": true,
  "confirmed": true,
  "confirmed_at": "2026-12-10T09:12:44Z",
  "recovery_codes_total": 8,
  "recovery_codes_remaining": 7
}
```

### Lockout

Wrong codes are counted per key, whether they are sent at login, when confirming an enrollment, or when replacing recovery codes:

- The **5th** consecutive wrong code locks the key's second factor for **15 minutes**.
- Each further wrong code after a lock ends doubles the lock (30 minutes, 1 hour, and so on), up to **24 hours**.
- Codes sent while the key is locked are refused without being checked, and are not counted.
- Only a correct code resets the count. Waiting out a lock does not.

There is no administrator unlock. Wait for the lock to end, or create a new key and enroll it. Rotating a key carries its count and lock over to the new key.

### In the console

- **Sign in.** The sign-in page asks for the code when the key needs one, and offers a recovery code instead ("I do not have my phone").
- **Access > MFA.** Shows whether the signed-in key is enrolled and how many recovery codes remain, walks through enrollment (paste the key, scan the QR code, save the recovery codes, confirm), and replaces recovery codes.
- **`/enroll`.** A public page with the same enrollment flow and step-by-step instructions. Send it to people you issue keys to: they cannot reach the MFA page before they can sign in. The link holds no secret; the key is pasted into the page.

## Rotate an API key

Rotation revokes a key and issues its replacement in one transaction. The new key keeps the old key's name, tenant, policies, superuser flag and MFA requirement. It does **not** keep an expiry: set one by creating a key instead.

```bash
curl -sS -X POST "$VAULT_ADDR/v1/api-keys/$KEY_ID/rotate" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

The response (`200`) has the same shape as a create, with the new `id` and `key`.

- **Live sessions end.** Every token minted from the old key is refused on its next request (see [Revocation](#revocation)). The holder must log in again with the new key.
- **MFA carries over.** A confirmed authenticator, its recovery codes, its replay protection and any lockout move to the new key, so the holder keeps using the same authenticator app. A pending, unconfirmed enrollment does not carry over.
- Rotating a key with an authenticator needs the crypto-service. If it is missing, sealed or unreachable the answer is `503 crypto_unavailable` and the old key keeps working.
- A key that is already revoked is not rotated: `409 key_revoked`. If the authenticator changed during the rotation, the answer is `409 enrolment_changed` and nothing changed; rotate again.
- Only a superuser, or the bootstrap token, can rotate a superuser key (`403 superuser_grant_denied` otherwise).

In the console (**Access > Identity**), rotating the key you are signed in with ends your session: the console shows the new key once, then signs you out when you close the dialog. Copy the key before closing it.

## Revoke an API key

```bash
curl -sS -X DELETE "$VAULT_ADDR/v1/api-keys/$KEY_ID" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

Revocation answers `204 No Content`, also for a key that was already revoked. A key in another tenant answers `404`. Only a superuser, or the bootstrap token, can revoke a superuser key.

### Revocation

Revoking or rotating an API key ends its live sessions, not just future logins. Every service with a database checks each request's token against three things, and refuses it if any holds:

- the token itself was revoked (for example with `revoke-self`, or by revoking its lease);
- the token's principal is an API key that has been revoked or rotated;
- the token's tenant has been deleted.

If the check cannot run (for example, the database is unreachable), the request is refused. In a multi-region deployment, a revoked API key and a deleted tenant are refused in each region once replication delivers the change. A revoked token (`revoke-self`, lease revocation) is recorded only in the region that revoked it; since a token is accepted only by the region that issued it, that is the region that matters.

agent-proxy is the exception: it has no database, so a revoked key's token keeps working through it until the token expires (at most one hour).

## Token signing and verification

identity-service signs tokens with a per-tenant Ed25519 key (algorithm `EdDSA`). Superuser tokens are signed with a separate system key. Private keys are wrapped by the crypto-service, so a sealed vault cannot sign; token issuance stops within 30 seconds of a seal.

Per-tenant signing needs identity-service to have both `DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT`. Without them it falls back to HS256 tokens signed with the shared `VAULT_JWT_SECRET` (at least 32 bytes), and it refuses to issue superuser tokens or tokens carrying the platform-administrator policy.

Public keys are published as a JWKS document at:

```text
GET /v1/identity/.well-known/jwks.json
```

```json
{
  "keys": [
    {
      "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
      "kid": "wslv-0194a3b0-...",
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
      "wslv_owner": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10"
    }
  ]
}
```

`wslv_owner` is the tenant a key signs for, or `system` for the superuser key. Verifiers refuse a token signed by a key whose owner does not match: a tenant's key signs only that tenant's ordinary tokens, and only the system key signs superuser tokens.

The Helm chart's API Ingress does not route `/v1/identity`. Services reach the JWKS inside the cluster through `VAULT_JWKS_URL` (set by the chart), and the console proxies it at `/api/identity/v1/identity/.well-known/jwks.json`.

Each verifying service caches the key set:

| Timing | Value |
|---|---|
| Key set trusted for | 300 seconds, then fetched again |
| Minimum time between fetches | 10 seconds, also for a token whose `kid` is unknown |
| Keys kept if a fetch fails | up to 1 hour, then verification fails closed |
| Requests waiting for a fetch | at most 64 per process |

A retired signing key therefore stops verifying within about five minutes.

A token whose `kid` is not in the key set waits for the next fetch, and is refused only if that fetch doesn't bring its key: up to about 15 seconds (the 10-second minimum plus the 5-second fetch timeout). So a new tenant's first token is accepted even when a service fetched the key set just before the key was created. Requests waiting for the same fetch share it. Past 64 waiting requests, an unknown `kid` is refused at once and counted in `wslvault_jwks_waits_refused_total`. Releases up to v1.0.75 refuse an unknown `kid` at once within 10 seconds of the last fetch, so a new tenant's first request can fail with `401` (`token signed by an unknown key`) and work on a retry.

Services still accept HS256 tokens under `VAULT_JWT_SECRET` when they have it, except tokens that claim `superuser` or carry the platform-administrator policy, which are always refused. See [Security model](/docs/security#known-limitations).

## Other login methods

All login methods issue the same kind of token through the same signing path. A tenant that has been deleted gets no token from any of them. MFA applies to API-key logins only.

| Method | Route | Enabled by | Reachable through the Helm Ingress |
|---|---|---|---|
| Kubernetes service account | `POST` or `PUT /v1/auth/kubernetes/login` | `VAULT_K8S_CONFIG` | yes |
| LDAP / Active Directory | `POST /v1/auth/ldap/login` | `VAULT_LDAP_CONFIG` | yes |
| OIDC device flow | `POST /v1/auth/oidc/device/start`, `POST /v1/auth/oidc/device/poll` | `VAULT_DEVICE_OIDC_CONFIG` and `VAULT_OIDC_PROVIDERS` | yes |
| OIDC ID token, AWS IAM, Azure Workload Identity | gRPC `IdentityService.Authenticate` | see below | no: internal gRPC only |

With the Helm chart, set these variables through `identityService.extraEnv`, except Kubernetes auth, which has its own values (`identityService.kubernetesAuth`). The chart's NetworkPolicies allow identity-service no egress to an LDAP server or an OIDC provider: add a NetworkPolicy for that traffic when you enable either.

### Kubernetes service accounts

A pod exchanges its projected service-account token for a WSLVault token:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/auth/kubernetes/login" \
  -H "Content-Type: application/json" \
  -d "{\"role\": \"acme-prod\", \"jwt\": \"$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)\"}"
```

The response has `token`, `expires_at`, `tenant_id`, `policies`, `namespace`, `service_account_name` and `lease_id`, plus a HashiCorp Vault style `auth` block (`auth.client_token`, `auth.lease_duration`) for Vault clients such as the External Secrets Operator. A role binds service-account names and namespaces to one tenant (by UUID) and a list of policies. The token is validated with the Kubernetes TokenReview API by default, or offline against the cluster's OIDC JWKS. See [Kubernetes and External Secrets](/docs/kubernetes) for configuration.

### LDAP

```bash
curl -sS -X POST "$VAULT_ADDR/v1/auth/ldap/login" \
  -H "Content-Type: application/json" \
  -d '{"username": "jdoe", "password": "..."}'
```

The response has `token`, `expires_at`, `tenant_id`, `policies` and `lease_id`. `VAULT_LDAP_CONFIG` is a JSON object:

```json
{
  "url": "ldaps://ldap.example.com:636",
  "tls_mode": "ldaps",
  "bind_mode": {
    "mode": "search_then_bind",
    "service_account_dn": "cn=wslvault,ou=services,dc=example,dc=com",
    "service_account_password": "...",
    "search_base": "ou=people,dc=example,dc=com",
    "search_filter_template": "(sAMAccountName={username})"
  },
  "group_attribute": "memberOf",
  "group_policy_map": { "cn=acme-devs,ou=groups,dc=example,dc=com": ["default"] },
  "group_tenant_map": { "cn=acme-devs,ou=groups,dc=example,dc=com": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10" },
  "default_tenant_id": null,
  "default_policies": []
}
```

- `bind_mode.mode` is `direct_bind` (with `dn_template`, for example `uid={username},ou=people,dc=example,dc=com`) or `search_then_bind`.
- `tls_mode` is `none`, `starttls` or `ldaps`. It defaults to `none`, which sends passwords in clear text: set `ldaps` or `starttls` outside local development.
- The tenant comes from the first matching group in `group_tenant_map`, otherwise from `default_tenant_id`. Use tenant UUIDs. A user with no tenant gets `403 no_tenant_resolved`; wrong credentials get `401 invalid_credentials`.
- Policies are the union of `group_policy_map` entries for the user's groups, plus `default_policies`.
- The service account password sits in this JSON. Supply the variable from a Kubernetes Secret.
- WSLVault does not rate-limit LDAP logins. Rely on your directory's own lockout policy.

### OIDC device flow

For command-line tools, the OAuth 2.0 device authorization grant (RFC 8628) signs a person in through your identity provider:

1. `POST /v1/auth/oidc/device/start` returns `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in` and `interval`.
2. The person opens `verification_uri` and enters `user_code`.
3. The tool calls `POST /v1/auth/oidc/device/poll` with `{"device_code": "..."}` every `interval` seconds. It answers `202 authorization_pending` while waiting, `429 slow_down` when polled too fast, `410` once the code has expired (at most 10 minutes), and `200` with `token`, `expires_at`, `tenant_id`, `policies` and `lease_id` on success.

Configure both variables:

- `VAULT_OIDC_PROVIDERS`: a JSON object of providers, each with `issuer`, `client_id`, optional `jwks_uri`, and `claims_mapping`. The tenant comes from the ID token claim named by `claims_mapping.tenant_id_claim` (default `tenant_id`), and policy names from `claims_mapping.policies_claim` (default `groups`), plus any `claims_mapping.default_policies`.
- `VAULT_DEVICE_OIDC_CONFIG`: `provider_name` (a key in `VAULT_OIDC_PROVIDERS`), `client_id`, and optionally `client_secret`, `scopes` (default `openid profile email`), `device_authorization_endpoint` and `token_endpoint` (discovered when absent).

Because the provider's groups become policy names directly, a group named after your platform-administrator policy, or named `root` or `admin`, grants that authority. Control who can be placed in those groups at the provider.

### gRPC-only methods

identity-service's gRPC `Authenticate` call also accepts an OIDC ID token, a signed AWS STS `GetCallerIdentity` request, or an Azure Workload Identity token. These are served only on identity-service's internal gRPC port (50054), which the Helm chart does not expose, and which is guarded by `VAULT_INTERNAL_TOKEN`. They are configured with:

| Method | Variables |
|---|---|
| OIDC ID token | `VAULT_OIDC_PROVIDERS` |
| AWS IAM | `VAULT_AWS_IAM_ENABLED`, `VAULT_AWS_STS_ENDPOINT`, `VAULT_AWS_IAM_DEFAULT_POLICIES`, `VAULT_AWS_IAM_BOUND_ROLE_ARNS`, `VAULT_AWS_ACCOUNT_TENANT_MAP`, `VAULT_AWS_IAM_SERVER_ID_HEADER_VALUE` |
| Azure Workload Identity | `VAULT_AZURE_WORKLOAD_ENABLED`, `VAULT_AZURE_EXPECTED_AUDIENCE`, `VAULT_AZURE_DEFAULT_POLICIES`, `VAULT_AZURE_BOUND_SUBSCRIPTION_IDS`, `VAULT_AZURE_TENANT_MAP` |

A tenant map (`VAULT_AWS_ACCOUNT_TENANT_MAP`, `VAULT_AZURE_TENANT_MAP`) maps 12-digit AWS account ids, or Azure AD tenant GUIDs, to tenant UUIDs. From v1.0.79, a map that is unset, malformed or empty leaves its method off, and an invalid entry is dropped; identity-service logs an error naming either. Earlier releases ignore a malformed map silently. With `VAULT_AWS_IAM_BOUND_ROLE_ARNS` or `VAULT_AZURE_BOUND_SUBSCRIPTION_IDS` empty, every identity in a mapped account or Azure AD tenant can log in.

An AWS login must forward a signed `GetCallerIdentity` request exactly as an AWS SDK builds it: a POST to the STS endpoint root, with `Content-Type` among the headers. Set `VAULT_AWS_IAM_SERVER_ID_HEADER_VALUE` to bind requests to this server: each must then carry `X-Vault-AWS-IAM-Server-ID` with that value, included in its signature, so a request signed for another server can't be replayed here.

From v1.0.79, a refused login answers `UNAUTHENTICATED` with only "AWS IAM authentication failed", "Azure Workload Identity authentication failed" or "OIDC authentication failed", and identity-service's log says why. An AWS STS outage answers `UNAVAILABLE`, and a method that is not configured answers `FAILED_PRECONDITION`.

There is no client-certificate (mTLS) login. From v1.0.67, `Authenticate` refuses its `mtls` method with `UNIMPLEMENTED`: a certificate sent as data in the request does not prove that the caller holds its private key, and identity-service's gRPC port does not run TLS, so it cannot check one in a handshake either. The `VAULT_MTLS_*` variables are ignored; identity-service logs a warning at startup if `VAULT_MTLS_ENABLED` is set. No HTTP route takes a certificate.

SCIM provisioning is not served.

## Good to know

- **Run one identity-service replica.** MFA challenges and device-flow state are held in process memory, so a challenge must be answered by the replica that issued it. The Helm chart keeps `identityService.replicaCount` at 1.
- **API key `path_prefixes` and `rate_limit_per_minute` are not enforced.** Use policies to limit what a key can reach.
- **Identity events are logged, not audited.** Key creation, rotation and revocation, logins and MFA events are written to identity-service's logs, not to the tenant audit log. Ship those logs somewhere durable.
- **The compose gateway** used by `docker-compose.yml` sends `/v1/auth/token/*` to identity-service rather than secret-engine. Use the Helm chart, or call secret-engine directly, for `lookup-self` and `revoke-self`.
