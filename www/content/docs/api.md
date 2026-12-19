# API overview

This page describes what every WSLVault HTTP request has in common: the base URL, how to authenticate, which service answers which path, the error shapes and status codes, and the health endpoints. It is for developers writing their own clients and for operators putting WSLVault behind a load balancer or monitoring it.

## Base URL

The whole public API is served from one address, such as `https://vault.example.com`, under the `/v1` prefix. In a Helm deployment the chart's edge Ingress sends each path prefix to the service that owns it (see [Routes](#routes)), so clients never need to know which service they are talking to.

Requests and responses are JSON. Send `Content-Type: application/json` with every request body. Times are RFC 3339 in UTC and IDs are UUIDs. List endpoints return everything in one response; there is no pagination.

## Authentication

Send a token with every request except logins and health checks, in either header:

```bash
curl -sS "$VAULT_ADDR/v1/secret/data/myapp/database" -H "Authorization: Bearer $VAULT_TOKEN"
curl -sS "$VAULT_ADDR/v1/secret/data/myapp/database" -H "X-Vault-Token: $VAULT_TOKEN"
```

If a request carries both, `X-Vault-Token` is used.

identity-service's administrator routes (tenants, invitations, API keys, quotas) read only `Authorization: Bearer`; send the token in that header there. `X-Vault-Token` is ignored on those routes. `Authorization: Bearer` works on every route, so the examples in these docs use it.

A token is a signed JWT that names your tenant, your principal and your policies. Get one by logging in, for example with an API key:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/auth/api-key" \
  -H "Content-Type: application/json" \
  -d '{"api_key":"wslv_..."}'
```

```json
{
  "token": "eyJhbGciOiJFZERTQSIs...",
  "expires_at": "2026-12-17T11:30:00Z",
  "tenant_id": "0193e8a0-5b7c-7d2e-9f10-2a3b4c5d6e7f",
  "policies": ["default"]
}
```

A key that requires MFA answers with a challenge instead. Tokens are valid for one hour and cannot be renewed; log in again for a new one. See [Authentication](/docs/authentication) for every login method, MFA and token revocation.

Other headers:

| Header | Purpose |
|---|---|
| `X-Vault-Act-Tenant` | A superuser acting on another tenant, by its ID, on the native `/v1/secret/*` and `/v1/leases` routes. Ignored for everyone else. |
| `X-Admin-Token` | The bootstrap administrator credential, accepted only by identity-service's administrator routes (tenants, invitations, API keys, quotas). For API key management it must also name the tenant, in `X-Tenant-Id` or in the body. |
| `X-Tenant-Id`, `X-Vault-Tenant-ID` and similar | Ignored, except as noted for `X-Admin-Token`. The tenant always comes from the token. |

Services trust tenant and principal headers only when an operator sets `VAULT_TRUST_GATEWAY_HEADERS=true`, which is off by default. Leave it off.

## Routes

These are the path prefixes the Helm chart's edge Ingress routes, and the service behind each:

| Path prefix | Service | What it serves | Guide |
|---|---|---|---|
| `/v1/secret` | secret-engine | Native secrets API | [Secrets](/docs/secrets) |
| `/v1/kv` | secret-engine | HashiCorp Vault KV v2 compatible reads and writes | [Secrets](/docs/secrets#hashicorp-vault-kv-v2-compatibility) |
| `/v1/auth/token` | secret-engine | `lookup-self`, `revoke-self` | [Authentication](/docs/authentication) |
| `/v1/sys` | secret-engine | `/v1/sys/health` | [Health checks](#health-checks) |
| `/v1/sys/regions`, `/v1/sys/cluster` | region-health | Region and cluster status (platform administrators) | [Multi-region replication](/docs/replication) |
| `/v1/auth` | identity-service | Logins: `api-key`, `mfa/totp`, `kubernetes/login`, and LDAP and OIDC device flow when configured | [Authentication](/docs/authentication) |
| `/v1/tenants` | identity-service | Tenants and tenant invitations | [Tenants, policies and access control](/docs/tenants-and-policies) |
| `/v1/api-keys` | identity-service | API key management | [Authentication](/docs/authentication) |
| `/v1/quotas` | identity-service | Tenant quotas | [Tenants, policies and access control](/docs/tenants-and-policies) |
| `/v1/policies` | policy-engine | Policy management | [Tenants, policies and access control](/docs/tenants-and-policies) |
| `/v1/transit` | transit-engine | Encryption as a service | [Transit encryption](/docs/transit) |
| `/v1/pki` | pki-engine | Per-tenant certificate authority | [PKI and certificates](/docs/pki) |
| `/v1/leases` | lease-manager | Leases | |
| `/v1/mcp` | mcp-server | Model Context Protocol endpoint for AI agents | |
| `/healthz`, `/readyz` | secret-engine | Liveness and readiness | [Health checks](#health-checks) |
| `/v1/replication`, `/health` | replication-agent | Peer replication, only when `replicationAgent.enabled` (the default) and `replicationAgent.publishPeerEndpoint` are set | [Multi-region replication](/docs/replication) |

The longer prefix wins: `/v1/auth/token/*` goes to secret-engine while the rest of `/v1/auth` goes to identity-service, and `/v1/sys/regions` goes to region-health while the rest of `/v1/sys` goes to secret-engine.

### Not routed

Some HTTP endpoints exist but the Ingress does not send traffic to them:

- `/v1/identity/.well-known/jwks.json`, the public keys that verify tokens. Services fetch it inside the cluster.
- `/v1/invitations/*`, where invited users look up and accept an invitation.
- crypto-service's `/v1/sys/init`, `/v1/sys/unseal`, `/v1/sys/seal` and `/v1/sys/seal-status`: `/v1/sys` goes to secret-engine. Operators reach them inside the cluster (see [Operations](/docs/operations)).
- The audit log query, `GET /v1/audit/events`. audit-service serves it on its own HTTP port (8085), but the Ingress has no `/v1/audit` route.
- The sync scheduler's `/v1/sys/sync` and `/v1/sys/integrations`.

The `docker-compose.yml` stack routes through a different gateway, which has no routes for `/v1/kv` or `/v1/sys` and sends `/v1/auth/token/*` to the wrong service. Use the Helm chart's route map above as the reference.

## Errors

Every error has a JSON body, but its shape depends on the service:

| Service | Error body |
|---|---|
| secret-engine native API, identity-service, lease-manager | `{"code": "not_found", "message": "..."}` (a few identity-service errors, such as the MFA lockout, carry only `message`) |
| secret-engine KV v2 API | `{"errors": ["..."]}` |
| transit-engine, pki-engine | `{"error": "..."}` |
| policy-engine | `{"message": "..."}`, with a `code` on some errors |

A request whose body is not valid JSON, lacks required fields or has no `Content-Type: application/json` header is rejected before it reaches the handler, with `400`, `422` or `415` and a plain-text message. secret-engine, transit-engine, pki-engine, policy-engine and lease-manager check the token before they read the body, so a request without a valid token answers `401` whatever its body (transit-engine, pki-engine and policy-engine from v1.0.76).

Clients should branch on the HTTP status first, and on `code` where one is given.

## Status codes

| Status | Meaning |
|---|---|
| `200`, `201`, `204` | Success. Creates usually answer `201`; revocations and deletes may answer `204` with no body. |
| `400` | Invalid input: a bad path, value, environment or parameter. |
| `401` | No token, or a token that is invalid, expired or revoked. Log in again. |
| `403` | Authenticated, but no policy allows the operation, the caller is not an administrator, or the tenant has been deleted. |
| `404` | The object does not exist, or the route is not served. |
| `409` | A conflict: a check-and-set mismatch, a pending secret rotation (with `expires_at`), an object that already exists, or a certificate already revoked. |
| `410` | The secret version was destroyed. |
| `429` | The tenant's write quota is used up (`quota_exceeded`), or an API key's second factor is locked after repeated wrong codes. |
| `500` | An internal error, including a decryption failure. |
| `502` | Kubernetes login could not reach the Kubernetes API server. |
| `503` | A service this request depends on is unavailable, such as the policy service. Requests fail closed: nothing is allowed while authorization cannot be checked. Retry with backoff. |

There is no general rate limiting. Apply request limits at your load balancer or Ingress if you need them.

## Health checks

| Endpoint | Token | Response |
|---|---|---|
| `GET /healthz` | no | `200` with `{"status": "ok", "service": "secret-engine", "version": "..."}` while secret-engine runs |
| `GET /readyz` | no | `200` with `{"status": "ready", ...}`. It does not check dependencies. |
| `GET /v1/sys/health` | yes | `200` with `{"initialized": true, "sealed": false, "standby": false, "version": "..."}` |

```bash
curl -sS -o /dev/null -w '%{http_code}\n' "$VAULT_ADDR/healthz"
```

`/v1/sys/health` exists for Vault clients that expect it. Its values are fixed: it does not report the real seal state, and unlike Vault's it needs a token. To monitor the seal and each service, use the per-service probes and metrics described in [Operations](/docs/operations).

## Good to know

- **Native and Vault-compatible shapes differ.** The native secrets API, transit and PKI return top-level fields, not Vault's `data` wrapper. Only `/v1/kv/data/*`, `/v1/auth/token/*`, `/v1/sys/health` and the Kubernetes login response follow Vault's format.
- **API key `path_prefixes` and `rate_limit_per_minute`** are stored with a key but not enforced. Restrict what a key can do with its policies.
- **Secret data is base64 on the native API.** See [Secrets](/docs/secrets#paths-and-values).
