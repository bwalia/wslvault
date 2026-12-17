# Core concepts

This page explains the building blocks of WSLVault: tenants, principals, tokens, policies, secrets, encryption and regions. Read it before the task guides if you are new to WSLVault, whether you operate it or build applications against it.

## Architecture at a glance

WSLVault is a set of small services that share one PostgreSQL database per region. Clients talk HTTP to a single API address; the Helm chart's Ingress sends each path prefix to the service that owns it.

| Service | What it does |
|---|---|
| identity-service | Tenants, API keys, logins, MFA, invitations, token signing |
| secret-engine | Secrets: the native API (`/v1/secret/*`) and the HashiCorp Vault KV v2 compatible API (`/v1/kv/*`) |
| policy-engine | Stores policies and answers "is this caller allowed to do this?" for the other services |
| crypto-service | Holds the key hierarchy and performs envelope encryption; owns the seal |
| transit-engine | Encryption as a service (see [Transit encryption](/docs/transit)) |
| pki-engine | Per-tenant certificate authorities (see [PKI and certificates](/docs/pki)) |
| lease-manager | Leases for issued tokens, secret rotation reminders |
| audit-service | The tamper-evident audit log |
| region-health, replication-agent | Multi-region status and replication (see [Multi-region replication](/docs/replication)) |

The web console is a separate Next.js application that proxies to these services. The services authenticate every request themselves; the console adds no credential of its own.

For the full route map, see the [API overview](/docs/api).

## Tenants

A tenant is the unit of isolation. Every secret, policy, API key, transit key and certificate belongs to exactly one tenant, and a caller can only reach the tenant named in its signed token, except a superuser, which can act in another tenant with the `X-Vault-Act-Tenant` header.

A tenant has:

- an `id` (a UUID) and a `slug` (lowercase letters, digits and hyphens, unique across the deployment);
- a `tenant_kind`: `project` (allowed environments INT, TEST and ACC) or `production` (PROD only);
- `allowed_environments` and a `default_environment`, which constrain the environment label secrets may carry;
- descriptive fields: `display_name`, `tier`, `root_key_id` and `tags`.

Deleting a tenant is a soft delete. Its tokens stop working on their next request and none of its keys can sign in. A superuser can later erase a deleted tenant for good. See [Tenants, policies and access control](/docs/tenants-and-policies).

## Principals

A principal is whoever is making a request. Each belongs to one tenant, and the token it receives at login names both.

| Login method | Principal id in the token |
|---|---|
| API key | the API key's id (a UUID) |
| Kubernetes service account | `k8s:<namespace>:<service-account>` |
| LDAP | the user's distinguished name (DN) |
| OIDC device flow | `oidc:<provider>:<subject>` |

API keys are the primary credential. Humans use them through the console, optionally protected by an authenticator app; machines (CI jobs, the External Secrets Operator, SDKs) exchange them for tokens directly. See [Authentication](/docs/authentication).

## Tokens

A login returns a token: a JSON Web Token (JWT) valid for one hour. Send it on every request in either header. identity-service's administrator routes (tenants, invitation management, API keys, quotas) read only `Authorization: Bearer`, so prefer that header:

```bash
curl -sS "$VAULT_ADDR/v1/auth/token/lookup-self" -H "X-Vault-Token: $VAULT_TOKEN"
curl -sS "$VAULT_ADDR/v1/auth/token/lookup-self" -H "Authorization: Bearer $VAULT_TOKEN"
```

The token carries:

| Claim | Meaning |
|---|---|
| `sub` | the principal id |
| `tenant_id` | the tenant the principal belongs to |
| `policies` | the policy names granted to the principal |
| `superuser` | cross-tenant authority; `true` on superuser tokens, `false` on all others |
| `iss`, `aud`, `iat`, `exp` | issuer, audience, issue time, expiry |

Each tenant has its own Ed25519 signing key, so a token for one tenant cannot be forged with another tenant's key. Services verify tokens against the public keys identity-service publishes, and every service with a database (all except agent-proxy, see [Security](/docs/security#known-limitations)) also checks, on every request, that the token has not been revoked, that the API key behind it has not been revoked or rotated, and that its tenant still exists.

There is no token refresh. When a token expires, log in again.

## Policies

A policy is a named set of rules that lives in one tenant. Each rule pairs path patterns with capabilities:

```json
{
  "name": "ci-read",
  "rules": [
    { "paths": ["secret/data/ci/**", "secret/list"], "capabilities": ["read", "list"] }
  ]
}
```

A token carries policy names, not rules. When a request arrives, the service asks policy-engine whether any of the caller's policies, looked up in the caller's tenant, grants the required capability on the resource. A `deny` in any matching rule overrides every grant. A new tenant gets a `default` policy that grants read, write, list and delete on its secrets and read, write and list on its transit keys.

See [Policies](/docs/tenants-and-policies#policies) for the format, matching rules and the resource names each service checks.

## Secrets and versions

A secret is a JSON object stored at a path, such as `app/db`. Every write creates a new version; reads return the current version unless you ask for a specific one. You can:

- **delete** versions (a soft delete that hides them), or
- **destroy** versions (a permanent wipe of their ciphertext).

Secrets also carry an environment label (INT, TEST, ACC or PROD), limited to the environments their tenant allows, and optional tags.

Two APIs read and write the same secrets:

- the native API under `/v1/secret/*`;
- a HashiCorp Vault KV v2 compatible API under `/v1/kv/data/*`, which Vault clients and the External Secrets Operator use.

Both check the same policy resource, `secret/data/<path>`, so one policy governs both. See [Secrets](/docs/secrets).

## Encryption

Secrets are encrypted with envelope encryption, using AES-256-GCM at every layer:

```text
root key
  └─ tenant key-encryption key (KEK), one per tenant
       └─ data-encryption keys (DEKs)
            └─ secret payloads
```

Each encryption binds the ciphertext to its context with additional authenticated data (AAD). For a secret, the AAD is `<tenant_id>:<path>`, so a ciphertext copied to another tenant or another path does not decrypt.

The root key comes either from a Shamir-split seal (unlocked after each start by submitting a threshold of key shares to crypto-service's `/v1/sys/unseal`) or from the `VAULT_ROOT_KEY` environment variable, which is what the Helm chart uses. See [Security model](/docs/security#encryption) and [Operations](/docs/operations).

## Leases

When lease-manager is configured, every token issued at login gets a lease, and the login response includes its `lease_id`. Revoking the lease (`POST /v1/leases/<lease_id>/revoke`) revokes the token. If lease-manager is unavailable at login, the token is still issued, without a lease.

## Regions

A region is a complete WSLVault deployment with its own PostgreSQL database. Two or more regions can replicate to each other: replication-agent copies tenants, secrets, policies, API keys and MFA state between them, and resolves conflicting writes by last write wins. All regions must share the same root key, because a ciphertext written in one region is decrypted in another. Tokens do not cross regions: each region signs tokens with its own per-tenant signing keys, which are not replicated, so a client that moves to another region logs in there with its API key, which does replicate.

See [Multi-region replication](/docs/replication).

## Administrators

Three kinds of authority sit above ordinary tenant members:

- the **bootstrap admin token** (`VAULT_ADMIN_TOKEN`, sent as `X-Admin-Token`), which exists to create the first tenant and the first API key;
- **platform administrators**, whose token carries the `wslvault:platform-admin` policy and who manage tenants and invitations;
- **superusers**, whose API key is flagged `is_superuser`, must use MFA, and may act on other tenants' secrets and leases.

See [Administrators and superusers](/docs/tenants-and-policies#administrators-and-superusers).

## How a request is handled

Reading a secret with `GET /v1/secret/data/app/db` goes through these steps:

1. secret-engine verifies the token's signature and expiry.
2. It checks the token has not been revoked, its API key has not been revoked or rotated, and its tenant has not been deleted (agent-proxy excepted). If that check cannot run, the request is refused.
3. It takes the tenant and policies from the token, never from a request header.
4. It asks policy-engine whether those policies grant `read` on `secret/data/app/db` in that tenant.
5. It decrypts the current version through crypto-service.
6. It records the request in the tenant's audit log.
