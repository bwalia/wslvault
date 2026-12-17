# Security

How WSLVault protects secrets, keeps tenants apart and authenticates callers, which settings a production deployment needs, the known limitations to plan around, and how to report a vulnerability. It is for operators deploying WSLVault and for anyone assessing it.

## What is protected, and how

| Concern | Protection |
|---|---|
| Secrets at rest | Envelope encryption with AES-256-GCM, bound to tenant and path. See [Encryption](#encryption). |
| One tenant reading another's data | The tenant comes only from a signed token; ciphertext is bound to its tenant. See [Tenant isolation](#tenant-isolation). |
| Stolen credentials | API keys are stored only as hashes; tokens last one hour; keys can require TOTP MFA; every service with a database checks revocation on every request. See [Authentication](#authentication). |
| Calls between services | A shared internal token on every gRPC call. See [Internal service calls](#internal-service-calls). |
| Tampering with history | A per-tenant HMAC-chained audit log. See [Audit log](#audit-log). |

## Encryption

### Key hierarchy

| Key | Protected by | Bound to (AAD) |
|---|---|---|
| Root key | The seal, or the `VAULT_ROOT_KEY` environment variable | |
| Tenant key-encryption key (KEK), one per tenant | Root key | `tenant-kek:<tenant_id>` |
| Data-encryption key (DEK) | Tenant KEK | `dek:reload:<key_id>` |
| Secret payload | DEK | `<tenant_id>:<path>` |

Every layer uses AES-256-GCM with a random 12-byte nonce. crypto-service owns the hierarchy: other services send it plaintext or ciphertext together with the tenant id, and do not need the root key or a KEK (transit-engine is an exception, see [Known limitations](#known-limitations)). Because a secret's ciphertext is bound to `<tenant_id>:<path>`, a ciphertext moved to another tenant or another path fails to decrypt instead of being served.

### Where the root key comes from

- **The seal.** The root key is stored only encrypted under an unseal key. The unseal key is never stored: at initialization it is split into Shamir shares, and a threshold of share holders must submit their shares to unseal. The database alone is not enough to read any secret. See [Operations](/docs/operations).
- **`VAULT_ROOT_KEY`.** crypto-service reads the key (base64, 32 bytes) from its environment and starts unsealed. Anyone who can read that variable, or the Kubernetes Secret behind it, holds the root key. The Helm chart uses this mode today. A vault that has ever started this way cannot be switched to the seal by `sys/init`.

Sealing crypto-service drops the root key and every cached KEK and DEK. A sealed crypto-service refuses to encrypt or decrypt, so secrets can no longer be read or written, and identity-service stops signing new tokens within 30 seconds. Tokens already issued stay valid until they expire.

In a multi-region deployment every region must hold the same root key, because replicated ciphertext is decrypted with the receiving region's root key. Supply it through `secrets.existingSecret` so every region holds byte-identical material. Tokens do not cross regions: signing keys are per region. See [Multi-region replication](/docs/replication).

### Other key material

| Material | How it is stored |
|---|---|
| Token signing keys (Ed25519, per tenant) | Wrapped by crypto-service, bound to the key's id |
| TOTP secrets | Wrapped by crypto-service, bound to the API key's id |
| Transit keys | Wrapped by crypto-service. While transit-engine is still given `VAULT_ROOT_KEY`, it also keeps a copy wrapped under that key. See [Known limitations](#known-limitations). |
| PKI certificate authority keys | AES-256-GCM under `PKI_ROOT_KEY`, bound to the tenant. Outside the seal. |
| API keys, MFA recovery codes, invitation tokens | SHA-256 hash only; the raw value is shown once |
| Revoked tokens | SHA-256 hash of the token |

## Tenant isolation

Isolation is layered, strongest first:

1. **The tenant comes from the signed token.** Services do not take a tenant from a request header, unless `VAULT_TRUST_GATEWAY_HEADERS` is turned on (see the [Hardening checklist](#hardening-checklist)). The only other exception is a superuser's `X-Vault-Act-Tenant` header, honored only for tokens with the signed `superuser` claim.
2. **Ciphertext is bound to its tenant** through the AAD, and each tenant has its own KEK.
3. **Queries filter by tenant**, and the schema keys secrets by tenant and path.
4. **Per-tenant signing keys.** Each tenant's tokens are signed with that tenant's own Ed25519 key. A verifier accepts a tenant's key only for that tenant's tokens, and only the system key for superuser tokens, so one tenant's key cannot sign for another.
5. **Policies are per tenant.** A policy name resolves only inside the caller's tenant.

PostgreSQL row-level security policies exist for several tables but are not enforced yet, because services connect as the table owner. Isolation does not depend on them today.

## Authentication

- Tokens last one hour and cannot be renewed. See [Authentication](/docs/authentication).
- Every service with a database checks each token against the revocation list, and refuses a token whose API key has been revoked or whose tenant has been deleted. The check fails closed: if the database cannot answer, the request is refused.
- Rotating or revoking an API key ends its live sessions on their next request, everywhere except agent-proxy (see [Known limitations](#known-limitations)).
- TOTP MFA is required for superuser keys and optional for others. Codes cannot be reused within a region, and five wrong codes lock the key's second factor for 15 minutes, doubling up to 24 hours.
- Tokens signed with the shared HS256 secret (`VAULT_JWT_SECRET`) are only a fallback for deployments without per-tenant signing keys. An HS256 token claiming superuser or platform administration is never issued and always refused.

## Internal service calls

Services call each other over gRPC. Every call carries a shared token, `VAULT_INTERNAL_TOKEN`, in the `x-wslvault-internal` header, compared in constant time.

- **While the token is unset, internal gRPC trusts the network.** Anyone who can reach a service's gRPC port can call it, including crypto-service's encrypt and decrypt operations. Each gRPC server logs a warning at startup while the token is unset.
- `VAULT_INTERNAL_TOKEN_ENFORCE=false` makes services send the token but still accept calls without it, counting them in the `wslvault_internal_calls_unverified_total` metric. Use it to switch the token on without refusing calls while pods restart, then set it back to `true`.
- `VAULT_INTERNAL_TOKEN_SECONDARY` is a second token that servers accept but clients never send. Use it to rotate the token: accept the new one, then send it, then drop the old one.

In the Helm chart these are `secrets.internalToken`, `secrets.internalTokenSecondary` and `internalAuth.enforce` (default `true`). The chart also creates NetworkPolicies (`networkPolicies.enabled`, default `true`) that deny traffic by default and allow only the paths between services that need them. Keep both.

## Audit log

audit-service keeps one hash chain per tenant. Each record is signed with HMAC-SHA256 under a key derived for that tenant from `AUDIT_SIGNING_KEY` (at least 32 bytes; the service refuses to start without it), and each record links to the one before it.

- Editing a record breaks its signature. Each record read through the HTTP API carries a `verified` flag.
- Removing or reordering records, including the oldest ones, breaks the chain. audit-service checks a tenant's chain in the background when its log is read, at most once every 10 minutes, and logs `AUDIT CHAIN BROKEN` with the position. Alert on that message.
- Removing the newest records cannot be detected from inside the database. Ship audit records or service logs to storage the database administrator cannot change.

identity-service does not write API key, login or MFA events to the audit log, except tenant erasure. Those events are in its service logs.

## Hardening checklist

For a production deployment:

1. **Set `VAULT_INTERNAL_TOKEN` and enforce it.** In Helm: `secrets.internalToken`, with `internalAuth.enforce: true`.
2. **Keep NetworkPolicies on** (`networkPolicies.enabled: true`).
3. **Keep `VAULT_TRUST_GATEWAY_HEADERS` unset.** When `true`, services accept tenant, principal and policy headers without a token, and those requests skip the revocation check.
4. **Do not rely on `VAULT_GATEWAY_SECRET`.** The gateway check does nothing while it is unset, and it is unset in the Helm chart. Services authenticate each request from its token instead.
5. **Run with per-tenant signing keys.** identity-service needs both `DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT`; the Helm chart sets both. Without them, superuser and platform administrator tokens cannot be issued.
6. **Keep the platform administrator policy namespaced.** Leave `VAULT_ADMIN_POLICY` at `wslvault:platform-admin`, and never set it to `admin` or `root`, which tenants use for their own administrators.
7. **Turn the bootstrap token off once you have administrator keys.** Leave `VAULT_ADMIN_TOKEN` (`secrets.adminToken`) empty. While it is set, it can create tenants and superuser keys.
8. **Keep key material out of values files.** Use `secrets.existingSecret` with a Secret provisioned out of band, such as a SealedSecret or an ExternalSecret.
9. **Keep a spare superuser key.** A lost authenticator cannot be removed from a key, and a tenant that holds an active superuser key cannot be deleted. Keep a second superuser key, enrolled and stored safely, in a tenant you will not delete.
10. **Run one identity-service replica,** or route each client to the same replica. MFA challenges live in the replica's memory, so a challenge issued by one replica is unknown to another.
11. **Set `global.trustedProxyCidrs`** to the addresses of the proxies in front of WSLVault, and only those, so audit records show the real client address. Only list a proxy that appends the address it received the request from to `X-Forwarded-For`.
12. **Use TLS for LDAP** (`tls_mode` `starttls` or `ldaps`) if you enable LDAP login. The default is `none`.
13. **Leave the gRPC mTLS login method off** (`VAULT_MTLS_ENABLED` unset). It checks a certificate passed in the request against the configured CA, but does not tie it to a TLS handshake, so it does not prove the caller holds the certificate's private key.

## Known limitations

These are current, verified limitations. Each comes with the configuration that contains it.

| Limitation | What to do |
|---|---|
| Internal gRPC accepts any caller while `VAULT_INTERNAL_TOKEN` is unset. | Set and enforce the token, and keep NetworkPolicies on. |
| crypto-service decrypts for any tenant named in the request, for any caller holding the internal token. | Treat `VAULT_INTERNAL_TOKEN` as sensitive as the root key. Only the token and NetworkPolicies stand in front of crypto-service. |
| lease-manager's internal gRPC lease operations (get, renew, revoke) are not scoped to a tenant. | Same as above: they are reachable only with the internal token. |
| API key `path_prefixes` and `rate_limit_per_minute` are stored but not enforced. There is no request rate limiting apart from the MFA lockout. | Restrict keys with policies. Rate-limit at your ingress. |
| HS256 tokens are still accepted, for non-administrative tokens, by every service holding `VAULT_JWT_SECRET`. The Helm chart gives the secret to identity-service, secret-engine, lease-manager, pki-engine and agent-proxy. | Run with per-tenant signing keys so HS256 is never issued, and protect `VAULT_JWT_SECRET` like a signing key. |
| The Helm chart starts crypto-service from `VAULT_ROOT_KEY`, not the seal. | Restrict who can read the Secret holding the root key, and keep it in `secrets.existingSecret`. |
| transit-engine is still given `VAULT_ROOT_KEY`, and keeps a copy of each transit key wrapped under it. A compromised transit-engine pod exposes the root key. | Restrict access to transit-engine pods as you would to crypto-service. |
| PKI certificate authority keys are protected by `PKI_ROOT_KEY`, outside the seal. Sealing does not stop pki-engine. | Protect `PKI_ROOT_KEY` like the root key. |
| agent-proxy has no database, so it does not check revocation. A revoked key's token keeps working there until it expires, at most one hour. A deleted tenant's tokens stop there once its signing key leaves the published key set, normally within 5 minutes. | Keep token lifetimes in mind when revoking a key used through agent-proxy. |
| Row-level security is defined but not enforced. | Isolation relies on the application layers above. Leave `postgresql.appRole.username` empty for now: under that restricted role the revocation check cannot see revoked tokens or revoked API keys, and lets them through. |
| Removing the newest audit records cannot be detected. | Ship logs off the database host. |
| In multi-region deployments, a TOTP code used in one region can be replayed in another until replication delivers it. | Keep replication lag low and monitored. |
| The `vector_clock` replication conflict strategy is ineffective. | Use `last_write_wins`, the default. |
| The OpenResty gateway in `docker-compose.yml` has no routes for `/v1/kv`, `/v1/sys` or `/v1/invitations`, and sends `/v1/auth/token/*` to the wrong service. | Use the compose stack for development only; deploy with the Helm chart. |

## Reporting a vulnerability

Report security issues privately through GitHub's security advisories for the repository: [open a draft advisory](https://github.com/bwalia/wslvault/security/advisories/new). Do not open a public issue or pull request for a vulnerability.

Include the affected version or commit, the component, the impact, and enough detail to reproduce it.
