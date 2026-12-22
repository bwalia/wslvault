# CLAUDE.md — WSLVault

Multi-tenant secrets vault (HashiCorp-Vault-like) in Rust, with a Next.js UI.
Read this before opening files: it maps where things live and lists the traps.
Facts and line numbers are as of 2026-12-15. Check a line before acting on it.

> README says the repo is **unmaintained**: the product was rebranded **Vault10x** and moved to
> `bwalia/tenthmatrix/products/vault10x`. But `main` still takes PRs here. Before large work, ask
> which repo the change belongs in.

## Layout

- `services/*`: one binary each, using tokio + axum 0.7 (HTTP) + tonic 0.12 (gRPC) + sqlx 0.8 (Postgres).
- `crates/wslvault-core`:
  - `auth.rs`: identity, the single source of who the caller is.
  - `middleware.rs`: `GatewayAuth`.
  - `seal.rs`: Shamir seal.
  - `crypto/`: AES-256-GCM envelope.
  - Also errors, metrics and types.
- `crates/wslvault-storage`:
  - `*_store.rs`: SQL functions.
  - `tenant_scope.rs`: `ScopedTx`, for RLS.
  - `pool.rs`: `DbPool`.
- `crates/wslvault-cluster`, `crates/wslvault-connectors`: replication and region support; sync connectors.
- `proto/wslvault/<svc>/*.proto`: gRPC contracts.
- `storage/postgres/init/NNN_*.sql`: migrations 001–059. **Mirror** in `deploy/helm/wslvault/files/migrations/`, and keep both identical. The only intended difference is `019_rls_enforce.sql.disabled`.
- `ui/apps/vault-ui`: Next 15, Tailwind v4, SWR.
- `gateway/`: OpenResty (compose only).
- `deploy/helm/wslvault`: the real deploy.
- `deploy/k8s`, Kustomize, Terraform: stale or non-functional.
- `sdks/`, `wslvault-cli/`, `examples/`: client code. Secret `data` is base64(JSON) on the wire both ways; audit events use the server's `AuditEventView` field names.

## Services and ports

| Service | HTTP | gRPC | Notes |
|---|---|---|---|
| crypto-service | 8080 | 50051 | key hierarchy, seal (`/v1/sys/init`, `unseal`, `seal`, `seal-status`); ports hard-coded |
| secret-engine | 8081 | – | `/v1/secret/*` native, `/v1/kv/*` Vault KV2 compatible, `/v1/auth/token/*`, `/v1/sys/health` |
| identity-service | 8082 | 50054 | API keys, JWTs, tenants, invitations, MFA, quotas, auth methods (SCIM code exists but is not served); binary defaults to 8080, compose/Helm set 8082 |
| policy-engine | 8083 | 50053 | policy CRUD and `Authorize` |
| lease-manager | 8084 | 50055 | leases, rotation sweep, version cleanup |
| audit-service | 8085 | 50056 | HMAC-chained audit log; env var is `AUDIT_SIGNING_KEY` |
| transit-engine | 8086 | – | encryption as a service; crypto-service wraps its keys (052), so `CRYPTO_SERVICE_ENDPOINT` is required with a DB; `/ready` waits for crypto-service |
| mcp-server | 8087 | – | |
| pki-engine | 8088 | – | per-tenant CA; uses `PKI_ROOT_KEY`; every route asks policy-engine (`pki/ca`, `pki/roles/<name>`, `pki/issue/<role>`, `pki/sign/<role>`, `pki/revoke`, `pki/crl`) |
| replication-agent | 8091 | – | |
| region-health | 8092 | – | `/v1/sys/regions`, `/v1/sys/cluster` |
| sync-scheduler | 8093 | – | |
| agent-proxy | 8094 | – | |

Metrics are on 9090. The UI runs on 3011 (`start-dev.sh`) or 3012 (`start.sh`).

Helm's `HTTP_PORT`/`GRPC_PORT` env vars are **ignored** by the binaries. Each binary uses its own default or its own env name (`HTTP_ADDR`, `VAULT_HTTP_ADDR`, …).

## Routing

**Live (Helm `edgeIngress`, Traefik) routes straight to services.** The OpenResty gateway is disabled there.

| Service | Paths |
|---|---|
| identity:8082 | `/v1/auth`, `/v1/tenants`, `/v1/api-keys`, `/v1/quotas` |
| secret-engine:8081 | `/v1/secret`, `/v1/kv`, `/v1/auth/token`, `/v1/sys`, `/healthz`, `/readyz` |
| region-health:8092 | `/v1/sys/regions`, `/v1/sys/cluster` |
| transit:8086 | `/v1/transit` |
| policy:8083 | `/v1/policies` |
| pki:8088 | `/v1/pki` |
| mcp:8087 | `/v1/mcp` |
| lease:8084 | `/v1/leases` |

**Compose: OpenResty `gateway/conf.d/main.conf`, host 8088 → 8080.**
- `/v1/auth/` is open. Everything else needs only a token to be *present*; services verify it.
- It strips `X-Tenant-Id` and `X-Vault-*`.
- It has no route for `/v1/kv`, `/v1/sys` or `/v1/invitations`.
- It misroutes `/v1/auth/token/*` to identity.

**UI.** Next rewrites map `/api/<svc>/*` → `<SVC>_URL`. They are frozen at build time. `/api/gateway` actually points at region-health. There is no Next middleware.

## Authentication

### Login

1. Admin creates an API key: `wslv_` + base64url(32 random bytes).
   - Stored as SHA-256 in `shared.api_keys`.
   - `key_prefix` holds the first 8 chars, for display.
2. `POST /v1/auth/api-key` → `{token, expires_in, lease_id, …}`. The token is a JWT with a 1 h TTL (`API_KEY_JWT_TTL_SECONDS`).
3. If the key has `mfa_required`, the response is instead `{mfa_required, challenge, expires_in_seconds}`. Then:
   - `POST /v1/auth/mfa/totp` `{challenge, code}` → token.
   - Challenge TTL is 120 s and skew is ±1 step.
   - Replay is blocked by `last_used_step`.
   - There are 8 recovery codes.
   - 5 wrong codes (TOTP or recovery, at login, at enrolment confirm or at recovery-code reissue) lock the key's second factor for 15 min (migration 038). Each further wrong code doubles the lock, up to 24 h. Only a correct code resets the count. The 429 says how long is left (a lock set by hand to `'infinity'` reads as 24 h). `mfa_store::locked_out_for` takes a row lock, so parallel guesses queue. There is no admin unlock: wait it out, or create a new key and enrol it again. Rotating the key carries the lock with it (#159). The count, the lock and the replay window reach the other regions (055; see Replication).
   - The challenge store is **in-process**, so multiple replicas need session affinity.
   - The challenge names only the key. The verify re-reads the key before it checks the code: a key revoked (or rotated) since the challenge gets 401 `key_revoked` and spends no step and no wrong-code count. The token carries the key's policies and superuser flag as they are at the verify.
4. Enrolment routes (`/v1/auth/mfa/totp/{enroll,confirm,recovery-codes}`) are authorised by the pasted API key. `GET …/status` is authorised by the session token.
5. `mfa_store::confirm` also sets `mfa_required`, and refuses a revoked key.
6. Rotating a key (`POST /v1/api-keys/:id/rotate`) revokes it and creates its replacement in one transaction. The replacement takes over the confirmed authenticator (re-wrapped for its id), the recovery codes, the replay window and the lockout. It does not take the key's passkeys (059): a rotation replaces a key that may have leaked, and a passkey signs in without the key, so the holder registers them again from the new key's session. So rotating a key with an authenticator needs the crypto-service (503 `crypto_unavailable` when it is missing, sealed or unreachable; the old key stays live). A revoked key is not rotated (409 `key_revoked`, not 401: the console signs out on any 401). An authenticator that changed during the rotation answers 409 `enrolment_changed`, and nothing changed; rotate again. A pending enrolment is not carried. Peers get the carried enrolment with its replay window and lockout (055).
7. Revoking or rotating a key ends its live sessions at once: every service with a database refuses each token whose `sub` is the key's id on its next request (see Verifying a request; agent-proxy does not, see Known issues). So after a rotation the holder must sign in with the new key. The console, rotating the key it is signed in with, pauses every fetch (`sessionHold`), shows the new key, and signs out when that window closes.
8. Passkeys (059, `services/identity-service/src/passkeys.rs`) are on only where `VAULT_WEBAUTHN_RP_ID` is set (Helm `identityService.webauthn`, set on INT only) **and** per-tenant signing keys are configured. Off, their routes answer 404, `GET /v1/auth/passkey` included (200 `{enabled: true}` when on; the sign-in page asks it).
   - A key that holds passkeys is held to them whether they are on or not. Off, it signs in with its authenticator if it has one; otherwise 503 `passkeys_disabled`, never the key alone. TOTP enrolment by pasted key is refused for it either way (below), and status counts its passkeys.
   - A key's passkeys are a second factor, like its authenticator, and a key may hold both. The login challenge lists `methods` (`totp`, `passkey`) and, for `passkey`, the options for `navigator.credentials.get()`. `POST /v1/auth/mfa/passkey` `{challenge, credential}` finishes it.
   - `POST /v1/auth/passkey/challenge`, then `POST /v1/auth/passkey`, signs in with a passkey alone. The credential names its key, by credential id and user handle, and the token is the key's, as an API-key login's is. A superuser key, or one carrying the platform-admin policy, is refused here (403 `passkey_needs_api_key`): a synced passkey is only as safe as the account it syncs through, so such a key uses its passkey after its API key.
   - The caller's own passkeys are managed with the session token: `GET`/`POST /v1/auth/passkeys`, `POST /v1/auth/passkeys/registration`, `PATCH`/`DELETE /v1/auth/passkeys/:id` (hex credential id).
     - Only a token identity signed with its own keys (EdDSA) is accepted, then the revocation check. HS256 gets 401: every service holds its secret, so any of them could forge a session, add a passkey, and sign in with it alone. It must also be an API key's session (`wslv_login`; otherwise 403 `not_an_api_key`): another login's `sub` can be chosen by its user (an LDAP username shaped like a key's id).
     - Adding one (`POST /v1/auth/passkeys/registration` `{api_key}`) takes the session's own API key, as enrolling an authenticator does (otherwise 403 `api_key_required`): a stolen session token alone must not leave its thief a lasting way in. Removing one needs a sign-in within the last 5 minutes (the verified `iat`; otherwise 403 `reauth_required`). Refusals here are 403, not 401, so the console keeps the session.
     - Adding one sets `mfa_required`. A credential id that any key holds or held is refused.
     - Removing a passkey is a one-way revoke, replicated. Removing the only second factor of an `mfa_required` key is refused (409 `last_factor`).
   - TOTP enrolment by pasted key is refused (409 `passkey_enrolled`) for a key with a live passkey: otherwise the key alone could add a factor that bypasses the passkey. The confirm checks again under the key's row lock. So a key with passkeys cannot add an authenticator app yet.
   - Rotation leaves passkeys behind (6). A key whose only factor was passkeys comes out of a rotation with `mfa_required` and no factor. Its holder enrols an authenticator with the new key (4), then registers passkeys again.
   - Each use is checked against the passkey's row, locked (`webauthn_store::lock_passkey`) until the use is stored, so two uses of one passkey are checked one after the other. A passkey removed since the login began no longer counts. A signature counter that does not move forward (a copied security key) revokes that passkey everywhere and answers 403 `passkey_revoked`, even when it is the key's last second factor: the key then has none, and its API key alone can enrol one again, as for a new key. Synced passkeys send no counter.
   - A key holds at most 20 live passkeys (`webauthn_store::MAX_PASSKEYS_PER_KEY`; 409 `too_many_passkeys`), counted when a registration starts and again under the key's row lock when it finishes: every login carries all of them, and so does every replicated change. The count is per region: the applier takes a peer's passkeys without it, so a key filled in two regions at once can hold up to 40.
   - Ceremonies are in-process like MFA challenges (120 s; at most 10,000 sign-ins, and 10,000 second factors and registrations, 10 per key), so they need one identity replica or session affinity. A login answered with a code releases its passkey half. Passkey use is logged, not audited, as TOTP is.
   - Lock order: the `mfa_totp` row, then the key's row, then its passkey rows. Sign-in and the second factor lock only the passkey's row.
   - Known gaps: starting a sign-in needs no credential and nothing rate-limits it, so a flood (about 80 a second) answers 503 `busy` to every passkey-only sign-in (key plus passkey still works). A holder of the API key can likewise fill its 10 places. A database error while verifying the session answers 401, as the admin gate's does. Removing a passkey does not end the sessions it signed in (up to 1 h). A passkey reaches the other regions by replication, so until it does, the API key alone can still enrol an authenticator there, and the applier then takes that enrolment everywhere. An identity from before passkeys has no such guard at all: before setting `webauthn.rpId` in a release with more than one region, every region's identity must run passkeys, and once any key holds one, don't roll identity back below it.

### JWT

- Claims: `sub` (API key id), `tenant_id`, `policies[]`, `superuser`, `iss`, `aud`, `iat`, `exp`, and on an API key's session (EdDSA only) `wslv_login: "api_key"` (`token::API_KEY_LOGIN`, stamped by `issue_for_tenant`).
- **EdDSA**: per-tenant Ed25519 keys (`services/identity-service/src/signing_keys.rs`).
  - kid is `wslv-<uuidv7>`.
  - The private key is wrapped by crypto-service with AAD `wslvault:signing-key:{kid}`.
  - JWKS is served at `GET /v1/identity/.well-known/jwks.json`.
  - Superuser tokens are signed with the system key (wrap tenant = nil UUID).
  - Each JWK carries `wslv_owner`; verifiers check it with `key_may_sign`, so a tenant key signs only its own tenant's tokens and only the system key signs superuser tokens.
  - Signing keys exist only when **both** `DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT` are set.
- Every login method (API key, k8s, LDAP, device flow, OIDC, AWS IAM, Azure, gRPC service accounts) mints through `signing_keys::issue`. identity-service verifies its own tokens with `signing_keys::verify`, which dispatches on the header's algorithm.
- gRPC `Authenticate` refuses `mtls`: a certificate sent as data does not prove possession of its private key, and no gRPC server runs TLS. `VAULT_MTLS_*` are ignored.
- **HS256** under `VAULT_JWT_SECRET` (≥32 bytes, shared by every verifier):
  - It is only the fallback when signing keys are not configured.
  - An HS256 token claiming `superuser` or carrying the platform-admin policy is always rejected, and never issued: every holder of the secret could forge one.
  - Only identity-service needs `VAULT_JWT_SECRET` to start. A service without it simply refuses HS256.

### Verifying a request: `wslvault_core::auth::resolve_identity` (`crates/wslvault-core/src/auth.rs`)

1. Tier 1 headers: `X-Tenant-Id`, `X-Principal-Id`, `X-Policies`.
2. Tier 2 headers: `X-Vault-Tenant-ID`, `X-Vault-Principal-ID`, `X-Vault-Policies`.
   - Both header tiers apply **only** if `VAULT_TRUST_GATEWAY_HEADERS=true`. The default is off; leave it off.
3. Tier 3: `X-Vault-Token` or `Authorization: Bearer`.
   - EdDSA is verified via the JWKS (`VAULT_JWKS_URL`). The key set is trusted for 300 s (`JWKS_CACHE_TTL`), then fetched again; an unknown kid also triggers a fetch, and no fetch runs within 10 s of the last (`JWKS_MIN_REFETCH`). A request with an unknown kid waits for a fetch that starts after it arrived (up to about 15 s: the floor plus the 5 s fetch timeout) and is refused only if that fetch lacks the key; at most 64 wait per process (`JWKS_MAX_WAITING`), and past that an unknown kid is refused at once (counted in `wslvault_jwks_waits_refused_total`). Each fetch runs in its own task, so it completes even if the request that started it goes away. If a refetch fails, the keys already known keep verifying for up to 1 h (`JWKS_MAX_STALE`). So a retired key stops verifying within 5 minutes, not seconds. Otherwise HS256.
   - `validate_aud=false`.
   - Then the revocation list (`system.revoked_tokens`, SHA-256 of the token) is checked, fail-closed, **but only if** the service called `revocation_store::install_auth_revocation_checker`. Every service with a database installs it (region-health once its pool connects); a new service must too.
   - The same query refuses a token whose `sub` is the id of a revoked API key of the token's tenant (an API-key login's `sub` is the key's id), in each region once the revocation reaches it. Only a key that exists and is revoked: a service account's `sub` is a UUID that is no key's id, and other methods' are not UUIDs. identity's `AdminAuth` gate and gRPC `ValidateToken` ask the same question. agent-proxy, which has no database, does not (Known issues).
   - The same query refuses a token whose `tenant_id` claim names no live tenant (deleted, missing, or not a UUID), so deleting a tenant cuts off every one of its tokens on the next request, in each region once the deletion reaches it. Header-tier identities (above) skip this check and the revocation list. The deletion (local or replicated) also retires the tenant's signing keys, and the JWKS and `by_kid` never serve a deleted tenant's keys. That reaches agent-proxy, the one token verifier with no database, within the JWKS times above; its broker also keeps brokered secret values for up to 60 s (`VAULT_AGENT_PROXY_SECRET_TTL_SECS`).
   - Deleting a tenant that holds an active superuser API key is refused (409): it would disable those keys in every region (and lock every superuser out if they are the platform's only ones), and a deleted tenant cannot be restored. A superuser key created while the delete runs is not seen.

**Audit client address** (secret-engine, transit-engine): `wslvault_core::client_ip::set_client_ip` overwrites `X-Client-Ip` with the TCP peer, or, when the peer is in `VAULT_TRUSTED_PROXIES` (addresses/CIDRs), with the right-most `X-Forwarded-For` entry that isn't. Serve with `into_make_service_with_connect_info::<SocketAddr>()` or the address is blank. Helm renders the var from `global.trustedProxyCidrs`, empty by default (trusts no proxy).

### Internal gRPC (`crates/wslvault-core/src/grpc_auth.rs`)

- Every gRPC server wraps its service with `with_interceptor(.., grpc_auth::check)`. Every client wraps its channel with `grpc_auth::authed(channel)` (or uses `grpc_auth::connect`).
- The shared token is `VAULT_INTERNAL_TOKEN`, sent as `x-wslvault-internal` and compared in constant time. Helm: `secrets.internalToken`, or the `internal-token` key of `secrets.existingSecret`.
- **It fails open while unset** (a startup warning says so). Set it in every environment.
- `VAULT_INTERNAL_TOKEN_SECONDARY` is also accepted, never sent (rotation). `VAULT_INTERNAL_TOKEN_ENFORCE=false` sends the token but lets calls without it through; any other value enforces. A server that has a token counts the calls it receives without a valid one in `wslvault_internal_calls_unverified_total`, enforcing or not. Helm: `internalAuth.enforce`, and `internalAuth.revision` to roll pods after changing an external Secret.
- Pods read the token only at start, and an enforcing server refuses a client without it, so switching it on and rotating go in steps: `scripts/wslvault-mesh-keys.sh internal-token <ns> <step>`. Each step restarts the token deployments and waits for the old pods; `check` says whether the next may start; `stop-enforcing` is the emergency off-switch (never delete the token instead). Runbook in `deploy/gitops/README.md`. Production values hold `enforce: false` until it is switched on.

### Admins and superusers

- **Platform admin**: policy `VAULT_ADMIN_POLICY`, default `wslvault:platform-admin`.
- **Bootstrap credential**: header `X-Admin-Token` = `VAULT_ADMIN_TOKEN`. It must name the tenant, via `X-Tenant-Id` or the body.
- **`AdminAuth`/`require_admin`** in `services/identity-service/src/api_keys.rs`:
  - 401 means unauthenticated; 403 means the policy is missing.
  - JWT admins are pinned to their own tenant for key management.
- **Superuser**:
  - Granted only by the signed `superuser` claim, which comes from the `is_superuser` column. A DB CHECK forces MFA on such keys.
  - Only a superuser can mint, rotate or revoke a superuser key.
  - It crosses tenants with the `X-Vault-Act-Tenant` header (`act_as_tenant`). The crossing is meant to be audited; secret-engine only `warn!`s it.
- `GatewayAuth` (header `x-gateway-auth` vs `VAULT_GATEWAY_SECRET`) **does nothing when the env var is unset**, and it is unset in Helm. Do not count it as a security layer.

## Tenancy

### Tenant record

`system.tenants` columns:
- `slug` ([a-z0-9-]), `display_name`.
- `tier`: shared, dedicated or sovereign.
- `root_key_id`: a free string.
- `tenant_kind`: `project` or `production`.
- `allowed_environments` ⊆ INT/TEST/ACC/PROD. Production tenants are PROD-only.
- `default_environment`, `tags`.
- Soft delete via `deleted_at`; erasure via `erased_at`/`erased_by` (051), which keeps the row as a tombstone (id and slug, so the slug stays taken; `display_name` = slug, `tags` and `root_key_id` emptied).

A new tenant gets a seeded `default` policy: `secret/**` read/write/list/delete and `transit/**` read/write/list. It does not grant `pki/**`: certificate issuance is granted deliberately.

**Routes** (`services/identity-service/src/tenant_handlers.rs`, `invitations.rs`):
- `POST/GET /v1/tenants` and `DELETE /v1/tenants/:id`: admin.
- `GET /v1/tenants/:id`: admin, or a member for their own tenant.
- `POST /v1/tenants/:id/erase` `{confirm: <slug>}`: a superuser by the signed claim on a Bearer token only (`X-Admin-Token` gets 401), on a soft-deleted tenant (409 otherwise, 422 on a wrong slug). One `begin_tenant` transaction, with a 5 s `lock_timeout` (503 `busy` with `Retry-After` when another transaction holds the tenant's rows), runs `system.erase_tenant`: it deletes every row the tenant owns in `system.erasable_tables()` (plus secret versions, SCIM, its dedicated schema), redacts its outbox events to `{tenant_id, redacted}`, drops its parked events, and emits one `tenant_erase`. Audit and revoked tokens are kept. The audit record (outcome `authorized`, with counts, in the tenant's own chain) is stored through audit-service before the commit; if that fails, nothing is erased (503). Re-running is idempotent and records again. A trigger on every erasable table refuses rows for an erased tenant. crypto-service drops an erased tenant's cached keys within 10 s. A new table holding tenant rows goes in `system.erasable_tables()` (a test fails until it does).
- Invitations:
  - `POST/GET/DELETE /v1/tenants/:tid/invitations[/:id]`: admin.
  - `GET /v1/invitations/:token` and `POST /v1/invitations/:token/accept`: public.
  - TTL is 72 h by default, 14 days max.

### Policies (policy-engine)

- Format: JSON `{name, rules:[{paths:[glob], capabilities}]}`.
- Deny wins. `*` matches one path segment; `**` matches many.
- The snapshot is keyed by (tenant_id, name) and recompiled every 5 s.
- A stored document this binary can't decode is enforced as deny-all under its name; reads mark it `unreadable: true` (HTTP and gRPC).
- A snapshot not refreshed for 6 compile intervals (30 s) is not served: Authorize answers UNAVAILABLE (callers fail closed) and `/ready` 503. Each read of the store is bounded to 2 intervals. Liveness (`/health`) fails only once the compile task has died. gRPC connections are closed after 5 min so callers re-resolve to a ready pod; secret-engine retries a failed Authorize once on a new connection, because a call can race that close.

### Isolation layers, strongest first

1. Tenant comes from the signed token.
2. Encryption AAD is `"{tenant_id}:{normalized_path}"`.
3. Queries use `WHERE tenant_id`.
4. Schema has `UNIQUE(tenant_id, path)`.
5. RLS exists but is **not enforced** (below).

### RLS: pattern and status

- Migrations 018 and 029 define policies via `shared.rls_tenant_visible()`. They fail closed and are **not FORCEd**.
- Services connect as the table owner, so RLS changes nothing today.
- The real switch is Helm `postgresql.appRole.username: wslvault_app`. Leave it unset until every store is scoped, or unscoped services will see an empty DB.

**The pattern**: a store function takes `&mut PgConnection`, never `&DbPool`. The caller gets a connection only from:
- `DbPool::begin_tenant(tenant)`, which runs `set_config('app.current_tenant_id',$1,true)`, or
- `begin_cross_tenant("reason")`, which sets `app.bypass_rls`.

Both are transaction-scoped. **Commit writes explicitly.**

**Scoped so far**:
- `secret_store` (secret-engine `pg_store.rs`)
- `api_key_store`
- `mfa_store`
- `quota_store::check_write_quota`
- `webauthn_store`

Everything else uses the raw pool.

**Declared bypasses** (only add one when the operation truly spans tenants, never just to make code compile):
- api key auth (`find_by_hash`)
- passkey sign-in (`webauthn_store::find_for_sign_in`): the credential names the tenant
- replication applier
- rotation sweep (×2)
- version cleanup
- `sys/init`'s check for any existing wrapped key
- transit's startup sweep of keys wrapped only under `VAULT_ROOT_KEY` (`list_legacy_only_named_keys`)

Also:
- The `pki.*` schema has no RLS. `wslvault_app` has only SELECT, DELETE on it (051, for erasure).
- `revocation_store::is_revoked` (every authenticated request) reads `system.revoked_tokens` and `shared.api_keys` through the raw pool. Under `wslvault_app` it sees none of their rows, so revoked tokens and revoked keys' tokens are let through (fail open). This blocks the switch; the planned fix is a SECURITY DEFINER `system.token_refused`.
- Migration 029's grants never ran on existing installs.
- Test harness: the `migrations` job of `.github/workflows/gitops-validate.yml`. The workflow is disabled on GitHub (since 2026-10-25): run its steps by hand. It covers `shared.secrets`, `secret_versions`, `api_keys`, `mfa_totp` and `mfa_recovery_codes`.

## Encryption

Root key → tenant KEK (AAD `tenant-kek:{tenant}`) → DEK (AAD `dek:reload:{key_id}`) → payload: AES-256-GCM, `base64(nonce‖ct‖tag)`, caller AAD.

crypto-service (`services/crypto-service/src/kek_store.rs`):
- Owns the hierarchy.
- Callers send the tenant_id in the request.
- Decrypt input is `"{dek_id}:{ciphertext_b64}"`.

Where the root key comes from:
- **Seal path**: `crates/wslvault-core/src/seal.rs`, Shamir via `blahaj`, persisted in `system.seal_config`.
- **Legacy path**: `VAULT_ROOT_KEY` env (base64, 32 bytes) boots unsealed. **Helm uses this one.** `sys/init` refuses to run on a vault ever unsealed this way (even after `seal`), and whenever any key exists in `system.key_descriptors`.
- Sealing drops the root key and every cached KEK and DEK. A sealed crypto-service answers gRPC with UNAVAILABLE.
- `aws-kms` is behind a Cargo feature.

transit keys are wrapped by crypto-service (AAD `wslvault:transit-key:{tenant}:{name}:v{version}`, column `crypto_wrapped_key`). They are not fully under the seal yet: while transit still has `VAULT_ROOT_KEY` it also keeps and reads a legacy copy under the root key (see Known issues). pki keeps its own keys outside the seal.

## Rules for changes

- **Identity**: always use `resolve_identity` (plus `act_as_tenant` where crossing is allowed).
  - Never read tenant or principal headers yourself.
  - Never use `middleware::TenantContext`. It trusts raw headers; it is dead code and a foot-gun.
- **Every new DB call** goes through a `ScopedTx`, following the RLS pattern above.
- **Don't swallow errors.** The dominant bug class here is reporting success while doing nothing: a trait returns `Option`/`Vec`/`()`, so the Postgres impl logs and drops the error. Return `Result`. Postgres paths run only in prod; in-memory paths are the only ones with tests.
- **New migration**: give it the next `NNN_` number and put it in **both** migration dirs. Helm's `migrate.sh` keeps a ledger in `system.schema_migrations`. Every pod that uses the database waits in an init container until the ledger holds every migration in the chart, and the old pods keep serving until then (a failed Job holds the rollout: `deploy/gitops/README.md`), so a migration must keep the previous release's code working. `migrate.sh` runs as the database's owner, **not a superuser**, so a migration must not need one: for example, no `SET app.*` (a custom parameter) on a function, which is what failed 059 on INT. Test Suite applies the chart's copies as such an owner. Don't add `FORCE ROW LEVEL SECURITY` yet.
- **Secrets**: never read or print `.env.local` (from `scripts/gen-local-secrets.sh`) or `.local-login` (from `scripts/seed-local.sh`).
- **Commits**: don't commit or push unless asked. Branch off `main`.

## Build, test, verify

### Rust

There is **no local cargo** on the usual dev machine, so build in Docker. Requirements:
- `lld`: `.cargo/config.toml` forces `-fuse-ld=lld`.
- `protobuf-compiler`.
- `curl`: the utoipa-swagger-ui build script uses it.
- `pkg-config`, `libssl-dev`.

On Apple Silicon add `--platform linux/arm64`, `-j 4` and `CARGO_TARGET_DIR=/tmp/t`. Otherwise you get Rosetta OOMs that look like "can't find crate X".

```sh
docker run --rm --platform linux/arm64 -v "$PWD":/app -w /app \
  -v wslvault-cargo-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/tmp/t \
  rust:1-bookworm bash -c "apt-get update -qq && apt-get install -y -qq lld protobuf-compiler \
  pkg-config libssl-dev curl && cargo test -p secret-engine -j 4"
```

### CI parity (`.github/workflows/ci.yml`)

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings \
  -A clippy::needless_borrows_for_generic_args -A clippy::result_large_err \
  -A clippy::too_many_arguments -A clippy::explicit_auto_deref \
  -A clippy::doc_overindented_list_items -A clippy::needless_lifetimes \
  -A clippy::double_must_use -A dead_code
cargo check --workspace
cargo test --workspace --all-features   # CI applies migrations to Postgres first
```

- Run `cargo fmt --all` after creating any new file.
- With a pipe, `$?` is the last command's status: use `set -o pipefail`.

### Toolchain

Stable, MSRV 1.94. rustfmt `max_width = 100`.

### Migrations against real Postgres

Run `postgres:16-alpine` and pipe each file through `psql -v ON_ERROR_STOP=1`.

The `POSTGRES_USER` role is superuser with bypassrls, so **test RLS as a separate non-superuser role**, and apply new migrations as a non-superuser database owner, as the deploy does.

### UI

`cd ui/apps/vault-ui && npx tsc --noEmit && npx next build`.

**Never** run npm on the host while the `wv-ui` container is up: it clobbers the bind-mounted `.next` and `node_modules`. Use a throwaway `node:22-alpine` container instead.

The UI renders nothing server-side, so curl 200s prove routing only.

### Images

CI builds 15 amd64 images to `ghcr.io/bwalia/wslvault-*` on `main`. Deploy and publish are gated on the repo vars `CI_PUBLISH_WWW` and `CI_SEED_RING_PROMOTER`.

## Local stacks

| Stack | What it runs | Notes |
|---|---|---|
| `docker-compose.yml` | the full stack | Host ports: postgres 5433, crypto 18080, identity 18082 (gRPC 15054), lease 18084/15055, audit 18085/15056, transit 18086, pki 18088, replication 18091, region-health 18092, sync 18093, gateway 8088, prometheus 9090, grafana 3000. **Broken parts:** audit (wrong env name), identity and policy (no DB, no admin token), transit (no `VAULT_JWKS_URL` or `VAULT_JWT_SECRET`, and identity without a DB issues only HS256 tokens, so transit rejects every token). |
| `start.sh` | `wv-*` containers per `docs/operations/local-testing.md` | Postgres on 55432, UI on 3012. |
| `start-dev.sh` | compose plus the host UI | UI on 3011. |

Ports 8088, 3011 and 6379 are often held by the user's **other** projects' containers. Ask before stopping anything you did not start.

## Stale docs: trust code over these

| Doc | What is stale |
|---|---|
| `docs/tenant-authentication.md` | claims RLS works, that no header can pick a tenant, and that there is no revocation |
| `docs/UI-API-AUDIT.md` | badly out of date |
| `docs/operations/obtaining-credentials.md` | wrong bootstrap header (it is `X-Admin-Token`) and wrong admin policy default |
| `auth.rs` doc comment, ~lines 20-32 | says the gateway doesn't scrub headers; it does now |
| `invitations.rs` module doc | says the chart pins `admin` |
| Helm `values.yaml` crypto `replicaCount` comment | out of date |

`docs/STATUS.md` and `docs/BUG-SWEEP.md` hold the backlog. They are snapshots: verify each item before acting on it.

## Known issues (verified 2026-12-15, after PRs #97–#113), most severe first

- **Internal gRPC is open until `VAULT_INTERNAL_TOKEN` is set and enforced** (the runbook is in `deploy/gitops/README.md`). With it unset, crypto `Encrypt`/`Decrypt`, audit `EmitEvent` and lease `Get`/`Renew`/`Revoke` trust whoever can reach the port. NetworkPolicy exists only in Helm.
- **lease gRPC `Get`/`Renew`/`Revoke` take no tenant id.** Any authenticated internal caller can act on any lease. Fixing it needs a proto change.
- **API key `path_prefixes` and `rate_limit_per_minute`** are stored but never enforced. There is no rate limiting outside the compose gateway, except the MFA lockout.
- **HS256 is still accepted** (never for superuser or the platform-admin policy) under a secret every service holds. Retiring it is a deployment change: drop `VAULT_JWT_SECRET` from every service except identity once per-tenant signing keys are on.
- **Helm boots crypto from `VAULT_ROOT_KEY`**, not the Shamir seal.
- **transit-engine still gets `VAULT_ROOT_KEY`** (C11 residual). Its keys are wrapped by crypto-service since 052, but while the variable is set transit reads the legacy copies in `wrapped_key` and keeps writing them, so a compromised transit pod still yields the root key. Removing it is a separate, later change in which transit verifies each version (unwraps both copies, compares) before blanking its legacy copy, row by row. **Never blank `wrapped_key` by hand**: a crypto-service copy can exist and still not unwrap. 052's header has a progress query (versions still lacking a crypto-service copy); an empty result is not enough to blank anything.
- **crypto `Decrypt` is an oracle for any holder of `VAULT_INTERNAL_TOKEN`.** It takes the tenant from the request, so any internal caller can unwrap any tenant's DEK-wrapped data, transit keys and signing keys included, given the blob and its AAD. Only the token and NetworkPolicy stand in front of it.
- **agent-proxy checks no revocation.** It has no database and installs no checker, so a revoked token, or a revoked API key's token, keeps passing its `resolve_identity` until the token expires (1 h for a login), and it brokers the route's upstream credential for it. A deleted tenant's token stops there only when its signing key leaves the JWKS (see Verifying a request).
- **`GatewayAuth` does nothing while `VAULT_GATEWAY_SECRET` is unset**, and it is unset in Helm.
- **Audit**: truncating the tail of the chain is undetectable.
- **Replication**:
  - A peer reads the outbox by position `(txid, seq)` (044), and is served only events older than every running transaction in the Postgres cluster. A long transaction therefore holds replication back; `vault_replication_outbox_held_seconds` shows for how long.
  - Positions follow transaction start, not commit, so an event can arrive before one it depends on. An event that fails to apply is parked in `system.replication_parked`, together with every later event for the same entity (secret, policy, key, tenant, DEK), so one entity's events always apply in order. The first is retried with backoff (30 s × attempts, at most an hour). `vault_replication_parked_events` counts them. To give up on an event, delete its row.
  - A peer checks that it still holds the last event we read from it. If it doesn't (its database was restored, or it failed over and lost commits), replication from it halts: `halted_reason` is set in `system.region_sequences` and `vault_replication_peer_halted` is 1. To replay its outbox, delete its rows in `system.replication_parked`, then set `sequence` to 0 and `cursor_txid`, `cursor_seq`, `cursor_event_id` and `halted_reason` to NULL. Once that outbox has been pruned (below), replay from 0 is refused as well: set the cursor to the stub the refusal names instead. After a logical restore (pg_dump), first run `SELECT system.rebaseline_outbox();` on the restored database: its events keep the old cluster's transaction ids, and until then its producer refuses to serve (503). **Never** use the older `UPDATE system.replication_events SET txid = '1'` (044) once 057 has run: it leaves `system.replication_pruned` at the old cluster's position, and every peer is refused.
  - One agent at a time works a peer's stream, under an advisory lock.
  - Retention (057): every 10 minutes the leading replication-agent deletes outbox events older than 14 days that every peer whose position moved in the last 14 days has read. Positions are recorded in `system.replication_peer_reads` from each peer's requests, only when they name an event the outbox holds. Each configured peer (`REPLICATION_PEERS`) without a row gets one as having read nothing, so a peer that has not polled since the upgrade (it asks by offset at first, which records nothing) holds everything back for its first 14 days. Until it polls by position, `vault_replication_peer_unread_seconds` reports it as behind by the age of the oldest outbox event (months, on an outbox never pruned): expect the alert below to fire during a rollout until then. A run deletes batches of 1000 for at most 3 minutes. The position pruned up to is kept in `system.replication_pruned`; the newest event pruned stays as a stub (payload `{"pruned": true}`) and is never served. A peer behind it, or asking by offset (a new region, or one reset to replay), gets 409 and halts; the message names the stub's `(txid, seq, id)`. A consumer served a stub (by a peer's agent from before 057) halts too, without moving its cursor. Setting the peer's cursor to it resumes replication, losing what was pruned; otherwise rebuild that region from a copy of a peer's database. A new region cannot be seeded by replaying a pruned outbox. So a peer whose position has not moved for 14 days (down, halted, stuck, or held at an erasure) is pruned past. Alert on `vault_replication_peer_unread_seconds` (the age of the next event a peer has to read, 0 when it is caught up) above a day; `vault_replication_peer_pruned_past` is 1 once a peer has been passed. To decommission a region, remove it from the roster, then delete its row in `system.replication_peer_reads`.
  - Destroying a version, and the rotation sweep's revoke, rewrite the outbox's `secret_upsert` events for it without `ciphertext` and `dek_id`, with `"destroyed": true` (057), found through `system.replication_event_versions` by the `version_id` each event names. A peer that has not applied such an event yet writes the version destroyed, under the origin's id like any replicated version (056), so a later delete or destroy that names it finds it, and the secret's numbers keep step for the legacy fallback and older peers' numbers-only events (below). An agent from before 057 fails it and parks it, with the secret's later events, until it is rolled forward: roll replication-agent forward in every region in the same window. Events that name no `version_id` (written before secret-engine named it) are not scrubbed, nor are versions dropped by `max_versions`: they leave the outbox when pruned.
  - Tenant erasure (051): a `tenant_erase` erases the tenant at the peer too (creating a tombstone if it never had it, named `<slug>-<its id>` if another tenant here holds the slug), without re-announcing it. It waits at most 5 s for a lock, then parks and is retried. After it, and for any redacted event, the applier skips the tenant's events. An agent from before 051 would skip a `tenant_erase` it does not know, so the producer holds its stream at the first one (400 "holding replication to peer X at a tenant erasure", `vault_replication_peer_held` 1) until it is rolled forward. Don't erase a tenant until every region runs 051. After any replication-agent was rolled back below 051 and forward again, run `SELECT system.reannounce_erasures()` in every region: the old agent drops a parked `tenant_erase` as applied, and an old origin serves one to old peers, which skip it. Re-applying is harmless. Parked erasures: `SELECT peer_region, event_id FROM system.replication_parked WHERE event->>'event_type' = 'tenant_erase'`. Restoring a backup taken before an erasure brings the tenant back: erase it again. An erasure reaches backups and WAL archives only when they expire.
  - Rolling back: a peer rolled back to before 044 replays from the frozen offset, through this agent's ordered applier. An agent rolled back to before 044 replicates nothing (once positions are in use, `sequence` holds `-(offset + 1)`, which the old agent is served nothing from) until it is rolled forward, which resumes from its position. Its old applier would otherwise replay every event since the upgrade and undo newer API key edits. Meanwhile the rolled-back agent logs "returned status 400 Bad Request" for an upgraded peer, which logs "this peer's agent predates 044 … roll it forward".
  - Secrets, policies and tenants are last-write-wins on `updated_at`, ordered by the time each event's payload carries: when the write took the row's lock at its origin (046), never earlier than the row's previous time. A replicated row keeps that time (`system.update_updated_at()` leaves rows alone when `app.replication_agent` is set). A secret's `updated_at` moves only when its current version changes, so rotation bookkeeping doesn't shadow a peer's write. secret-engine builds its events from the written row in the write's own transaction, including rollbacks and confirmed rotations. A `secret_upsert` delivered again is skipped rather than adding a version: by its `version_id` (below), or by the same time and origin while the version current here has no shared id (a local write leaves `origin_region` as the last peer write set it). With two regions under `last_write_wins` (the default), a tie between their secret writes goes, in both, to the region whose `REGION_ID` sorts later; a local write by a pre-056 pod can still take the peer's tied write for a re-delivery and keep its own. Each event names its writer's `REGION_ID`, which Helm sets on every workload with a database; a new one needs it too. `scripts/validate-gitops.sh` checks it; run it locally: its workflow, `gitops-validate.yml`, is disabled on GitHub. Secret and DEK events written by secret-engine and crypto-service pods without it (every Helm install before December 2026) say `default`, and such a tie kept each region's own value. A tenant deletion is never undone by a peer.
  - Tenants (048): every `tenant_update` carries `tenant_kind`, `allowed_environments`, `default_environment` and `tags`, last-write-wins with the row. An event without them (a peer before 048) leaves them alone. A set the table refuses is left out, logged, and the rest of the event applies. Copies made before 048 hold the defaults (a project tenant with INT/TEST/ACC), so a production tenant refuses PROD writes there, and a secret created there takes INT for good. So, as part of the rollout, as soon as every region runs 048, run `SELECT system.reannounce_tenants()` in each region; run it again after rolling an agent forward from before 048 (an old applier drops the fields). It writes live tenants whose settings are not the defaults again, unchanged, so they are sent with a new `updated_at` (a copy a peer applied before 046 can be newer than the original). Then check that `SELECT id, tenant_kind, allowed_environments, default_environment, tags FROM system.tenants WHERE deleted_at IS NULL ORDER BY id` gives the same rows in every region. Until it runs, an edit of such a copy (deleting the tenant) sends the defaults to the peer.
  - Secret labels (048): a value write's `secret_upsert` carries the write's custom metadata (which sets `environment` and `tags`), and the peer applies it as the origin did. Rollbacks, confirmed rotations and writes without labels (KV v2) carry none and leave the peer's labels alone. Labels set before 048 never travelled, and nothing re-sends them: write the secret again with its labels in the region that holds the right ones. A write that sets labels and loses at a peer to a later write (one that reached the peer first, or a concurrent one there) leaves its labels unapplied there. A rollback writes the old value again as a new version without version metadata, in its own region as at a peer, and its event carries `custom_metadata: {}`, as a KV v2 write's does.
  - The `vector_clock` conflict strategy is ineffective: secret events carry an empty clock, so every peer write to a secret held here falls to the region-name tiebreak: it applies only if the peer's `REGION_ID` sorts later. Use `last_write_wins` (the default).
  - Policy deletes (054): a delete leaves a tombstone in `system.policy_tombstones` (`deleted_at` = the time its `policy_delete` event carries), so a peer's write no newer than the delete is dropped, ties included, however late it arrives. A newer write, and any local create, removes the tombstone; a local create is stamped after it. A peer's delete leaves one too, even before its policy arrives here, unless a newer write survives it. Tombstones are kept for good; an erasure removes its tenant's. A region still on the release before 054 keeps none: a peer's older write can still resurrect a policy there, and the regions then differ until the policy is next written. 054 backfilled a tombstone for each earlier delete in the region's own outbox; a peer's delete applied before 054, or by an agent older than 054 (mid-rollout, after a rollback), left none here, for good.
  - Each region numbers a secret's versions on its own, so deletes and destroys name versions by id. A version announced with its id (`version_id` on `secret_upsert`) is marked `id_shared` (056), by secret-engine when it announces it and by the applier when it takes the origin's id; nothing else sets it (056 has no default). A legacy version (NULL or false) has an id of its own in each region: written before 056, written by a secret-engine pod or replicated by an agent that predates it (even after 056 ran), or replicated without a usable id. Each of a delete's or destroy's `version_refs` gives a version's id and number, destroyed versions included, plus `legacy` for a legacy version and, if it is not destroyed and no other live version of the secret has its ciphertext, the SHA-256 of that ciphertext. A peer acts on the version holding that id in that secret. Failing that, it acts on the version at that number with that hash, if no other live version of the secret has its ciphertext there, unless both that version and the ref are shared (two shared ids that differ are two versions). That covers versions written during an upgrade in either direction: the region that upgraded first announces an id, which the other region's old agent didn't keep. Uniqueness is checked among live versions only (a destroy wipes the ciphertext), so a rollback copy whose twin was destroyed earlier can still be taken for the version named, where one side is legacy. It skips any other ref, logged and counted in `vault_replication_version_refs_unmatched_total`: a version it never took (it lost there), never announced (a rotation's candidate), already pruned, or holds without a shared id where the fallback can't match it (another number, its value held twice, no hash). In that last case the delete fails open: the version stays readable there. With three or more regions, one region's destroy can reach a third region before the write it names does (they come from different peers); that ref is skipped and the version stays live there. A delete or destroy without refs (a peer that predates them) still goes by number and can hit the wrong version. Each version is announced once, when it becomes current; a peer skips a `secret_upsert` whose version it holds.
  - A secret's soft delete and destroy don't move its `updated_at`. A peer's write older than a local delete still lands and makes the secret live again.
  - Every function that adds a version takes `current_version + 1`, and nothing local-only keeps a number. Deletes and destroys between regions running 056 no longer depend on the regions numbering alike, but the legacy fallback and older peers' numbers-only events still do: keep it that way. Anything that names version numbers (delete, destroy, confirm) takes the secret's row lock (`secret_store::lock_secret`; confirm in SQL) before choosing them, as every write does: a write can reuse an expired candidate's number, and the lock puts the two events in the same order at the peer. For a delete or destroy it is also the first statement that gives the transaction its id, so its outbox position comes after every write that announced a version it names: a peer applies (or parks) that write first.
  - While a secret rotation is pending (until it is confirmed or its `expires_at`, 24 h by default, passes), every write, rollback and new rotation of that secret is refused with 409 `conflict` and its `expires_at` (a body field on native routes, in the `errors[]` message on KV v2), and replicated writes park until then. The rotation's id is not given out: with write access it is enough to confirm. The confirmation window is bounded to 60 s–7 days. Plain reads and metadata ignore the pending version; `?version=N` still reads it.
  - The first write, rollback or initiate after expiry marks the rotation `expired` and discards its pending version (047): that value is gone. So does a rotation whose candidate was deleted or destroyed, or removed or activated by a hand fix, and confirm refuses one. A candidate activated by hand without moving `current_version` still fails every write (500, duplicate key) until someone sets `current_version`.
  - API keys (045): the key's own fields are last-write-wins on `updated_at`, the time of the last edit of those fields. Revocation, `mfa_required`, `is_superuser` and the enrolment only move one way: a peer never undoes them. Only confirmed enrolments replicate (a pending one is confirmed where it was started), and between two confirmed ones the first confirmed wins, logged as an error. So an authenticator removed, or a key demoted, by hand in one region comes back with the next event for that key from a peer. Do it in every region at once, with replication stopped, or revoke the key, create a new one (not a rotation, which carries the authenticator, #159) and enrol it again. Nothing in the product removes an authenticator (`mfa_store::delete` has no caller) or demotes a key. These guarantees hold only between regions running 045: a 042 peer's events are ordered by when they were written, and its recovery codes only fill an empty set, so don't regenerate codes until every region runs 045.
  - A key enrolled before its region ran 042 had no second factor in the other regions (no `mfa_required`, no authenticator), so it signed in there with the key alone, until its next TOTP login or edit announced it: nothing re-sent existing enrolments. Prod's 15 such keys were re-announced by hand on 2026-12-20. Once every region runs 058, run `SELECT system.reannounce_api_keys('<REGION_ID>');` in each region (owner only; it stamps the events with the region named, which a psql session would otherwise leave `unknown`), with no key edits in flight, then compare each live key's `mfa_required` and confirmed enrolment across regions.
  - Passkeys (059, `shared.webauthn_credentials`): a key's passkeys travel inside its `api_key_upsert` as `passkeys` (left out when it has none, so other keys' events are unchanged), like its enrolment, not as an event type of their own. A peer adds a passkey it lacks; on one it holds, the later label wins (`updated_at`, which a trigger stamps on every rename; a tie goes to the greater label, bytewise), revocation moves one way, and the `passkey` document, which holds the signature counter, is never overwritten: counters are per region. Nothing deletes a passkey. A rotation leaves them with the revoked key. A new passkey, a rename or a revocation announces the key; a sign-in does not. An agent before 059 ignores the field: after one was rolled back and forward, run `system.reannounce_api_keys('<REGION_ID>')` (058), which now also sends keys holding a passkey.
  - A peer's key whose name (or new name) an active key already holds here is renamed `<name>-<first 8 chars of its id>` here, and takes its name back with a later event for the key once the name is free.
  - MFA replay window and lockout (055): a confirmed enrolment's `last_used_step`, wrong-code count and lock ride on `api_key_upsert`, one event per TOTP login and per wrong code; a pending enrolment's stay where it was started. A peer only raises them: the step and the lock merge to the later, the count to the larger. A region's failures and lock are dropped only by a correct code (or a hand clear) the other region took after them, ordered by `mfa_totp.last_failed_at` and `cleared_at`, which a trigger stamps. Failures and locks from before 055 are dated at the migration (any it missed, at their first merge), and any written without a time since (an older identity pod's rotation) when they are written: later than they happened, so only a correct code after that drops them. So a code used in one region can still be replayed in another until the event arrives (the replication lag, longer while the outbox is held back or the key's events are parked), and wrong codes sent to two regions within the lag count once, not twice: when a lock ends, each region takes one guess before it hears of another's. A lock set by hand, or cleared by hand (`failed_attempts = 0, locked_until = NULL`), in one region reaches the others as a wrong or a correct code does. Between a 055 region and an older one each keeps its own, as before.
  - A secret's rotation schedule (`/v1/secret/rotation-schedule`) is per region and never replicated: each region's lease-manager reminds from its own rows. After a failover the other region sends no reminders; a read through the shared alias can land on the region without the schedule; setting it in both regions sends two reminders per due date; and a rotation confirmed in one region does not stop the other's reminders.
- **Secret rotation reminders** (050, 053): `PUT /v1/secret/rotation-schedule/*path` makes a secret `ROTATION_REQUIRED` with an interval and an https webhook on port 443. The lease-manager sweep POSTs a reminder when `next_rotation_at` passes, then every `ROTATION_RENOTIFY_SECS` (a day) until a rotation is under way. A failed webhook is retried after 2×, 4×, … the sweep interval, at most `ROTATION_RENOTIFY_SECS`. Reminders are at-least-once: the sweep asks the elector again before each send, but one in flight when leadership moves is not recalled. The webhook body is not signed. In Helm the sweep reaches webhooks through `leaseManager.webhookEgress` (public 443). Schedules are per region (see Replication).
- **`cargo audit`** still fails:
  - fixes need major upgrades: zip 2→9, kube-client 0.98→4.2/5.2, crypto-bigint 0.5→0.7, libsqlite3-sys;
  - no fix exists: chrono RUSTSEC-2026-0543, and the unmaintained backoff, instant, pin-utils, rustls-pemfile and unsafe-libyaml.
- **Compose gateway routing**: see Routing above.
