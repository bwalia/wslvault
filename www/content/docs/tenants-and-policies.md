# Tenants and policies

How to create and remove tenants, invite people into them, write the policies that decide what each token may do, and who counts as an administrator. It is for operators running a WSLVault deployment and for tenant administrators managing access inside one tenant.

The examples assume:

```bash
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=...          # a token from a login, where one is needed
export VAULT_ADMIN_TOKEN=...    # the bootstrap credential, where one is needed
```

## Tenants

A tenant is an isolated space: its own secrets, transit keys, certificates, policies, API keys and audit log. Every token names exactly one tenant, and every service acts on that tenant only. See [Core concepts](/docs/concepts) for how isolation works.

| Field | Meaning |
|---|---|
| `id` | UUID, assigned by WSLVault. Most routes take this, not the slug. |
| `slug` | Short name: lowercase letters, digits and hyphens. Unique across every tenant ever created, including deleted ones. |
| `display_name` | Name shown in the console. Required. |
| `tier` | `shared` (default), `dedicated` or `sovereign`. A label: it is stored and returned, and does not change how the tenant's data is stored or isolated. |
| `root_key_id` | Required, free text. WSLVault stores it but does not use it to pick keys; the crypto service manages each tenant's key-encryption key by tenant id. The console fills in `<slug>-kek`. |
| `tenant_kind` | `project` (default) or `production`. |
| `allowed_environments` | Which of `INT`, `TEST`, `ACC`, `PROD` the tenant's secrets may be tagged with. A `project` tenant defaults to `INT`, `TEST`, `ACC` and may never allow `PROD`. A `production` tenant is always `PROD` only. |
| `default_environment` | Environment for new secrets that do not name one. Defaults to `INT` for a project tenant and `PROD` for a production tenant. Must be in `allowed_environments`. |
| `tags` | Free-form labels such as `team:payments`. Trimmed and lowercased. |
| `deleted_at` | Set when the tenant is deleted. |

Environment names are case-insensitive. Writing a secret tagged with an environment the tenant does not allow fails with `400` and `environment_not_allowed`. Keep production secrets in a separate `production` tenant.

### Create a tenant

Creating, listing and deleting tenants requires a platform administrator, a superuser or the bootstrap token (see [Administrators and superusers](#administrators-and-superusers)). With the bootstrap token:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/tenants" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
        "slug": "acme",
        "display_name": "Acme",
        "root_key_id": "acme-kek",
        "tenant_kind": "project"
      }'
```

The response is `201 Created` with the full tenant:

```json
{
  "id": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10",
  "slug": "acme",
  "display_name": "Acme",
  "tier": "shared",
  "root_key_id": "acme-kek",
  "tenant_kind": "project",
  "allowed_environments": ["INT", "TEST", "ACC"],
  "default_environment": "INT",
  "tags": [],
  "created_at": "2026-12-17T10:00:00+00:00",
  "updated_at": "2026-12-17T10:00:00+00:00"
}
```

A new tenant gets a policy named `default`, described in [The default policy](#the-default-policy). If seeding it fails, the tenant is still created and identity-service logs an error; create the policy yourself, or every member of the tenant is refused.

Invalid input is refused with `422` and one of these codes: `invalid_slug`, `invalid_display_name`, `invalid_root_key_id`, `invalid_tier`, `invalid_tenant_kind`, `invalid_allowed_environments`, `invalid_default_environment`. A slug that is already taken is refused with `500` and `create_failed`.

Next, create an API key in the tenant (see [Create an API key](/docs/authentication#create-an-api-key)) or [invite someone](#invitations).

### List and read tenants

- `GET /v1/tenants` lists tenants that are not deleted. It requires an administrator.
- `GET /v1/tenants/<id>` returns one tenant. An administrator may read any tenant; any other caller may read only their own, and is refused with `403` and `cross_tenant_denied` otherwise.

### Delete a tenant

```bash
curl -sS -X DELETE "$VAULT_ADDR/v1/tenants/$TENANT_ID" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN"
```

A delete is a soft delete: it sets `deleted_at` and keeps the data. The response is `204 No Content`; `404` if the tenant does not exist or is already deleted.

Once a tenant is deleted:

- Its API keys can no longer log in, and every token already issued for it is refused by every service that checks revocation (see [Revocation](/docs/authentication#revocation)).
- No new tokens are signed for it.
- Its secrets can no longer be written, deleted or destroyed, even by a superuser.
- Nothing in the API restores it.

A tenant that holds an active superuser API key cannot be deleted: the request fails with `409` and `tenant_holds_superuser_key`. Revoke those keys first, after making sure another tenant still holds one, or no one could administer the platform again.

### Erase a tenant

Erasure removes a deleted tenant's data for good: its secrets and every version, transit keys, certificates, policies, API keys and every other row it owns, in this region and, through replication, in every region.

```bash
curl -sS -X POST "$VAULT_ADDR/v1/tenants/$TENANT_ID/erase" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm": "acme"}'
```

Rules:

- Only a superuser may erase, with a Bearer token. The bootstrap `X-Admin-Token` is refused.
- The tenant must be deleted first.
- `confirm` must be the tenant's slug.
- identity-service must reach audit-service: the erasure is recorded in the audit log before it commits, and nothing is erased if that record cannot be stored.
- It is safe to retry. An erased tenant answers `200` again with `already_erased: true`.

The response lists how many rows were removed from each table:

```json
{
  "tenant_id": "0194a3b0-1d2e-7f40-8a11-5c3e9d7b2a10",
  "slug": "acme",
  "erased_at": "2026-12-17T11:00:00Z",
  "erased_by": "0194a3c2-7b1e-7c3a-9f10-2b6d8e4a1c55",
  "already_erased": false,
  "counts": { "shared.secrets": 12, "shared.api_keys": 3 }
}
```

| Status | Code | Meaning |
|---|---|---|
| `200` | | Erased, or already erased |
| `400` | `invalid_id`, `invalid_body` | The id is not a UUID, or the body is not `{"confirm": "<slug>"}` |
| `401` | `unauthenticated` | No valid Bearer token |
| `403` | `superuser_required`, `system_tenant` | Not a superuser, or the target is the system tenant |
| `404` | `not_found` | No such tenant |
| `409` | `tenant_not_deleted` | Delete the tenant first |
| `422` | `confirmation_mismatch` | `confirm` is not the tenant's slug |
| `501` | `erasure_requires_database` | identity-service runs without a database |
| `503` | `audit_unavailable` | The audit record could not be stored; nothing was erased |
| `503` | `busy` | Another transaction held the tenant's rows for over 5 seconds; nothing was erased. Retry after the `Retry-After` delay. |

What stays:

- The tenant's audit log, which is hash-chained and would fail verification if rows were removed.
- The list of revoked tokens.
- The tenant row itself, as a tombstone, so its id and slug are never reused. Its display name is replaced by the slug, its tags are emptied and `root_key_id` is cleared.
- Database backups and WAL archives, until they expire. They hold the tenant's keys wrapped under the root key.

Erase a tenant only when every region runs a release that includes migration 051. Replication to a region whose agent is older stops at the erasure, for every tenant, until that agent is upgraded. Restoring a database backup taken before an erasure brings the tenant back; erase it again. See [Replication](/docs/replication).

## Invitations

An invitation lets someone join a tenant without an administrator handing over an API key. The administrator creates it; the recipient opens a link in the console, receives their own API key, and enrolls an authenticator.

Invitations require identity-service to have a database.

### Invite someone

```bash
curl -sS -X POST "$VAULT_ADDR/v1/tenants/$TENANT_ID/invitations" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email": "dev@example.com", "policies": ["default"], "expires_in_hours": 72}'
```

| Field | Required | Meaning |
|---|---|---|
| `email` | yes | Where to send the link. `422` and `invalid_email` if it does not look like an address. |
| `policies` | no | Policies the new key will carry. Defaults to `["default"]`. |
| `expires_in_hours` | no | Lifetime of the link. Defaults to 72 hours and is clamped to between 1 hour and 14 days. |

The response is `201 Created`:

```json
{
  "id": "0194a3d1-5c2a-7e11-b0f3-7a9c2e4d6b18",
  "email": "dev@example.com",
  "expires_at": "2026-12-20T10:00:00Z",
  "invitation_url": "https://console.example.com/invite/Zk3...",
  "email_sent": false,
  "email_error": "email is not configured; deliver the link yourself"
}
```

The response is the only time the link appears; WSLVault stores only a hash of its token. If `email_sent` is `false`, send the link to the recipient yourself.

To make this work in a deployment:

- Set the console's public address, which the link points at: `VAULT_PUBLIC_URL`, or `identityService.publicUrl` in the Helm chart. This is the console's host (`ui.host` in the chart), not the API address. Without it, links point at `http://localhost:3012`.
- To send email, configure SMTP on identity-service: `SMTP_HOST`, `SMTP_PORT` (default 587; 465 uses implicit TLS, any other port STARTTLS), `SMTP_USERNAME`, `SMTP_PASSWORD` and `SMTP_FROM`. In the Helm chart these are `identityService.smtp.*` and `secrets.smtpPassword`. Without SMTP, invitations are still created.

In the console, invitations are on **Manage → Tenants**.

### Accept an invitation

The recipient opens the link. The console page reads the invitation, then accepts it, and shows the new API key once. It then walks the recipient through enrolling an authenticator.

Accepting creates an API key in the tenant:

- Named after the address: the part before `@`, a hyphen, and 8 characters of the invitation id, for example `dev-0194a3d1`.
- With the invitation's policies. It is never a superuser key.
- With `created_by` set to `invitation:<invitation id>`.
- Without MFA required at first, so the recipient is not locked out before they enroll. Confirming an authenticator turns the requirement on.

Each invitation can be used once. A used one answers `410` and `invitation_used`; an expired one `410` and `invitation_expired`; one whose tenant was deleted `410` and `tenant_gone`; an unknown link `404` and `invalid_invitation`.

The public routes behind the page are `GET /v1/invitations/<token>` (a preview; it does not use up the invitation) and `POST /v1/invitations/<token>/accept`. The Helm chart's Ingress does not route `/v1/invitations`, so recipients reach them through the console, which proxies them to identity-service.

### List and revoke invitations

```bash
curl -sS "$VAULT_ADDR/v1/tenants/$TENANT_ID/invitations" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN"

curl -sS -X DELETE "$VAULT_ADDR/v1/tenants/$TENANT_ID/invitations/$INVITATION_ID" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN"
```

Each listed invitation shows `id`, `email`, `policies`, `created_by`, `created_at`, `expires_at`, `used_at` and a `status` of `pending`, `accepted` or `expired`. A revoke answers `204`, or `404` if there is nothing to revoke.

Listing, creating and revoking invitations requires an administrator, the same as tenant management.

## Policies

A policy is a named set of rules inside one tenant. Each rule grants, or denies, capabilities on resource paths. Tokens carry policy names; on every request the service names an action and a resource, and policy-engine decides whether the token's policies allow it.

### Policy documents

```json
{
  "name": "ci-read",
  "rules": [
    { "paths": ["secret/data/ci/**"], "capabilities": ["read"] },
    { "paths": ["secret/list"], "capabilities": ["list"] },
    { "paths": ["secret/data/ci/prod-*"], "capabilities": ["deny"] }
  ]
}
```

- `name` is unique within the tenant. Two tenants can both have a policy called `ci-read`; each token only ever sees its own tenant's.
- `rules` is a list. Each rule has `paths` (patterns) and `capabilities`.

### Path patterns

| Pattern | Matches |
|---|---|
| `secret/data/app` | Exactly that path |
| `*` | Any characters within one path segment, never `/`. It can be part of a segment: `secret/data/db-*` matches `secret/data/db-main` but not `secret/data/db/main`. |
| `**` | Zero or more whole segments: `secret/**` matches `secret/list`, `secret/data/a` and `secret/data/a/b/c`. |

Matching is case-sensitive.

### Capabilities

| Capability | Grants |
|---|---|
| `read` | Reading data and metadata |
| `write` | Creating and changing |
| `delete` | Deleting and destroying |
| `list` | Listing |
| `deny` | Refuses every action on the matching paths, whatever any other rule or policy grants |
| `create`, `update` | Accepted in documents, but no service asks for them today. Use `write`. |

Any other capability name is refused with `422`.

### How a request is evaluated

1. The service sends policy-engine the token's tenant, its policy names, an action and a resource.
2. Each policy name is looked up in the token's tenant. A name with no policy there grants nothing.
3. If any matching rule in any of those policies has `deny`, the request is refused.
4. Otherwise it is allowed if at least one matching rule grants the capability the action needs.
5. Anything else is refused. An action that maps to no capability is always refused.

### Resources each service checks

| Request | Action | Resource |
|---|---|---|
| Read a secret (`GET /v1/secret/data/<path>`, or `/v1/kv/...`) | `read` | `secret/data/<path>` |
| Write a secret, start or confirm a rotation | `write` | `secret/data/<path>` |
| Delete or destroy secret versions | `delete` | `secret/data/<path>` |
| Read metadata, versions or the rotation schedule | `read` | `secret/metadata/<path>` |
| Set or clear the rotation schedule | `write` | `secret/metadata/<path>` |
| List secrets (`GET /v1/secret/list`) | `list` | `secret/list` |
| Transit operations | `read` or `write` | `transit/<operation>/<key>`, `transit/keys`, `transit/keys/<name>` and the `rotate` and `public` forms |
| PKI operations | | `pki/ca`, `pki/roles/<name>`, `pki/issue/<role>`, `pki/sign/<role>`, `pki/revoke`, `pki/crl` |

Listing secrets checks the single resource `secret/list`, so the `list` capability lets a token see every secret path in the tenant. Grant it only where that is acceptable.

Rolling a secret back (`POST /v1/secret/rollback/<path>`) asks for an action that no capability grants, so policy-engine currently refuses it for every caller.

See [Secrets](/docs/secrets), [Transit](/docs/transit) and [PKI](/docs/pki) for each operation.

### The default policy

Every new tenant gets this policy:

```json
{
  "name": "default",
  "rules": [
    { "paths": ["secret/**"], "capabilities": ["read", "write", "list", "delete"] },
    { "paths": ["transit/**"], "capabilities": ["read", "write", "list"] }
  ]
}
```

It does not grant anything under `pki/`: certificate issuance is something you grant deliberately. It does not grant policy management either.

### Manage policies

| Method and path | Who | Result |
|---|---|---|
| `GET /v1/policies` | Any member of the tenant | `200`, the tenant's policies |
| `GET /v1/policies/<name>` | Any member of the tenant | `200`, or `404` |
| `POST /v1/policies` | Tenant administrator | `201`, creates or replaces the policy named in the body |
| `PUT /v1/policies/<name>` | Tenant administrator | `200`, creates or replaces; the name in the path wins |
| `DELETE /v1/policies/<name>` | Tenant administrator | `204`, or `404` |
| `POST /v1/policies/authorize` | Any member of the tenant | `200`, a decision (see below) |

A tenant administrator is a token carrying a policy named `root` or `admin`, or a platform administrator or superuser. The check is on the policy name only: a token with `admin` may manage policies even if the tenant has no policy document called `admin`. Others are refused with `403` and `admin_policy_required`.

Every policy route acts on the caller's own tenant. There is no way to name another tenant, even for a superuser, and the bootstrap `X-Admin-Token` is not accepted here. To manage a new tenant's policies, create an API key in it whose policies include `admin`, log in with it, and use that token.

```bash
curl -sS -X PUT "$VAULT_ADDR/v1/policies/ci-read" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "ci-read", "rules": [{"paths": ["secret/data/ci/**"], "capabilities": ["read"]}]}'
```

A change applies at once on the policy-engine replica that handled it. Every replica also recompiles all policies every 5 seconds (`VAULT_COMPILE_INTERVAL`), so other replicas follow within that time. If a replica cannot refresh for six intervals (30 seconds by default), it stops answering authorization requests and its readiness check fails, rather than decide on stale rules.

The console's **Access → Policies** page does the same, for administrators.

### Test a policy

`POST /v1/policies/authorize` evaluates a set of policy names in your tenant without doing anything:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/policies/authorize" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"principal_id": "ci-deploy", "policies": ["ci-read"], "action": "read", "resource": "secret/data/ci/token"}'
```

```json
{ "allowed": true, "reason": "allowed" }
```

## Administrators and superusers

WSLVault has three kinds of administrative credential, from narrowest to widest.

### Tenant administrators

A token carrying a policy named `root` or `admin` may manage its own tenant's policies. That is all the name grants: it does not manage API keys, tenants or invitations.

### Platform administrators

A platform administrator is a token carrying the policy named by `VAULT_ADMIN_POLICY` (Helm: `identityService.adminPolicy`). The default is `wslvault:platform-admin`.

A platform administrator may:

- Create, list and delete every tenant, and manage every tenant's invitations and quotas (`/v1/quotas`).
- Manage API keys, but only in its own tenant. It cannot create, rotate or revoke superuser keys.
- Manage its own tenant's policies.
- See and act on every lease in its own tenant.

Platform administration crosses tenants, so:

- Never set `VAULT_ADMIN_POLICY` to `admin` or `root`. Those names already make a token a tenant administrator, and any tenant could then grant itself platform administration.
- A platform administrator's token must be signed with per-tenant signing keys (EdDSA). An HS256 token carrying the policy is refused everywhere and never issued. See [Token signing and verification](/docs/authentication#token-signing-and-verification).

### Bootstrap token

`VAULT_ADMIN_TOKEN` (Helm: `secrets.adminToken`) is a static credential for setting up a deployment, sent as `X-Admin-Token`. It is not tied to a tenant, so each request names one: creating an API key takes the body's `tenant_id` (the tenant's UUID or slug), listing, rotating and revoking keys take the `X-Tenant-Id` header, and tenant and invitation routes take the tenant in the path.

It is accepted by identity-service's administrator routes: tenants, invitations, API keys and quotas. It counts as a superuser there, which is how the first superuser key is created. It is refused for tenant erasure, and no other service accepts it, so it cannot read secrets or manage policies.

Leave `VAULT_ADMIN_TOKEN` empty to turn the bootstrap credential off once you have working administrator keys. Keep it out of shell history and CI logs while it is set.

### Superusers

A superuser key is an API key created with `"is_superuser": true`. Its tokens carry a signed `superuser` claim.

- Only a superuser, or the bootstrap token, may create a superuser key. A platform administrator cannot.
- A superuser key always requires MFA. WSLVault sets `mfa_required` on it, and the database refuses a superuser key without it. The holder must [enroll an authenticator](/docs/authentication#multi-factor-authentication) before the key can log in.
- Rotating or revoking a superuser key also requires a superuser or the bootstrap token.
- Superuser tokens are signed with the system signing key, so logging in as a superuser requires per-tenant signing keys to be configured.
- A superuser counts as a platform administrator everywhere.

A superuser may act on another tenant by sending `X-Vault-Act-Tenant: <tenant-id>`. The header is honored by the native secrets API (`/v1/secret/...`) and by lease routes (`/v1/leases/...`); every other service ignores it and uses the token's own tenant. For anyone who is not a superuser it is ignored.

When a superuser acts on another tenant:

- Policies are still checked. The token's policy names are looked up in the acting tenant, so the superuser needs policy names that exist there, for example `default`.
- secret-engine writes a warning to its log, and the request's audit event is recorded in the acting tenant.

### Who can do what

| Action | Tenant member | Tenant administrator | Platform administrator | Superuser | Bootstrap token |
|---|---|---|---|---|---|
| Read own tenant | yes | yes | yes | yes | yes |
| Create, list, delete tenants | | | yes | yes | yes |
| Erase a deleted tenant | | | | yes | |
| Manage invitations | | | any tenant | any tenant | any tenant |
| Manage API keys | | | own tenant | own tenant | any tenant |
| Create, rotate, revoke superuser keys | | | | yes | yes |
| Read policies | yes | yes | yes | yes | |
| Change policies | | own tenant | own tenant | own tenant | |
| Act on another tenant's secrets and leases | | | | yes | |

## Good to know

- Policy names on an API key are not checked against the tenant's policies when the key is created. A name with no policy behind it grants nothing until a policy with that name is created.
- Tenant deletion cannot be undone through the API. Erasure cannot be undone at all.
- Tenant and invitation routes are not scoped to the administrator's tenant: a platform administrator in one tenant can delete another. Give the platform administrator policy only to operators.
- See [Authentication](/docs/authentication) for API keys, logins and MFA, and [Security](/docs/security) for the deployment settings these rules depend on.
