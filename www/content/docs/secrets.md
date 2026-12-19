# Secrets

This page shows how to store, read, version, delete and rotate secrets, through the native API at `/v1/secret/*` and through the HashiCorp Vault KV v2 compatible API at `/v1/kv/*`. It is for developers who read and write secrets, and for operators who set up rotation reminders.

## Before you start

The examples use two shell variables:

```bash
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=eyJhbGciOi...   # a token from POST /v1/auth/api-key
```

Every request carries the token in `Authorization: Bearer` (as in these examples) or `X-Vault-Token`. The tenant comes from the token, so there is no tenant in the path. See [Authentication](/docs/authentication) for how to get a token.

Each operation also needs a policy that allows it (see [Policy paths](#policy-paths)). A new tenant's `default` policy grants `read`, `write`, `list` and `delete` on `secret/**`, which covers everything on this page.

## Paths and values

A secret lives at a path such as `myapp/database`. Paths may contain letters, digits, `-`, `_`, `.` and `/`. Leading and trailing slashes are removed, and empty segments and `..` are refused with `400 invalid_path`.

The native API stores opaque bytes: you send and receive them base64-encoded in a `data` string. The CLI, the SDKs and the KV v2 API all store a JSON object in that field, so do the same unless you have a reason not to. The native and KV v2 APIs read and write the same secrets: `/v1/secret/data/myapp/database` and `/v1/kv/data/myapp/database` are the same secret.

Each version is encrypted with AES-256-GCM under a key that belongs to your tenant, bound to the tenant and path. See [Core concepts](/docs/concepts#encryption).

## Write a secret

`POST /v1/secret/data/<path>` creates the secret, or adds a new version to it.

```bash
DATA=$(printf '%s' '{"username":"app","password":"example-only"}' | base64 | tr -d '\n')

curl -sS -X POST "$VAULT_ADDR/v1/secret/data/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"data\":\"$DATA\",\"environment\":\"INT\",\"tags\":[\"database\"]}"
```

```json
{"secret_id": "0193f0c2-...", "version": 1}
```

| Field | Required | Meaning |
|---|---|---|
| `data` | yes | Base64 of the value. Must not be empty. |
| `cas` | no | Check-and-set: the write succeeds only if this equals the current version. `0` means "only if the secret does not exist". |
| `environment` | no | `INT`, `TEST`, `ACC` or `PROD` (case-insensitive). See [Environments and tags](#environments-and-tags). |
| `tags` | no | Free-form labels, such as `database` or `api-key`. |
| `metadata` | no | A map of string keys to string values stored with the version. |

A write whose `cas` does not match answers `409 cas_conflict`.

## Read a secret

```bash
curl -sS "$VAULT_ADDR/v1/secret/data/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "data": "eyJ1c2VybmFtZSI6ImFwcCIsInBhc3N3b3JkIjoiZXhhbXBsZS1vbmx5In0=",
  "version": 1,
  "created_at": "2026-12-17T10:15:02.123456+00:00",
  "metadata": {"environment": "INT", "tags": "database"}
}
```

Decode the value with `jq -r .data | base64 -d`. A write's `environment` and `tags` are also stored in the version's `metadata`, with tags comma-joined.

A plain read returns the newest version that is not deleted, destroyed or pending. Add `?version=N` to read a specific version. Reading a destroyed version answers `410 version_destroyed`; a soft-deleted version, or a path that does not exist, answers `404 not_found`.

## Versions

Every write adds a version. The service keeps the newest 10: writing version 11 permanently removes version 1. `max_versions` is shown in the metadata, but there is no API to change it.

List a secret's versions and their state:

```bash
curl -sS "$VAULT_ADDR/v1/secret/versions/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "versions": [
    {
      "version": 1,
      "status": "active",
      "created_by": null,
      "created_at": "2026-12-17T10:15:02.123456+00:00",
      "deleted_at": null,
      "deprecated_at": null,
      "revoked_at": null,
      "destroyed": false
    }
  ]
}
```

`status` is `active`, `pending` (a rotation not yet confirmed), `deprecated` (replaced by a confirmed rotation, still inside its grace period) or `revoked`. `created_by` is set only on versions created by a rotation.

### Read the metadata

```bash
curl -sS "$VAULT_ADDR/v1/secret/metadata/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "secret_id": "0193f0c2-...",
  "path": "myapp/database",
  "engine": "kv-v2",
  "current_version": 1,
  "max_versions": 10,
  "cas_required": false,
  "created_at": "2026-12-17T10:15:02.123456+00:00",
  "updated_at": "2026-12-17T10:15:02.123456+00:00",
  "environment": "INT",
  "tags": ["database"],
  "metadata": {"environment": "INT", "tags": "database"}
}
```

`metadata` is left out when it is empty.

### Roll back to an earlier version

`POST /v1/secret/rollback/<path>` makes an earlier version's value current again. It writes that value as a new version; the version you roll back to is left as it is.

```bash
curl -sS -X POST "$VAULT_ADDR/v1/secret/rollback/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target_version":1,"cas":2}'
```

```json
{"new_version": 3}
```

| Field | Required | Meaning |
|---|---|---|
| `target_version` | yes | The version whose value becomes current again. |
| `cas` | no | Check-and-set, as on a write. Without it, the rollback checks against the version that was current when it read the old value, so a write that lands in between is not replaced. |

- It needs both `read` and `write` on `secret/data/<path>`, so a token that can only write cannot bring back a value it could not read.
- It is a write: the value is encrypted again, it counts against the tenant's write quota, the newest 10 versions are kept, and it replicates as a write.
- The new version has no version metadata of its own, like a write that sends only `data`. The secret's environment, tags and custom metadata do not change.
- A destroyed version answers `410 version_destroyed`. A soft-deleted version, a rotation's pending version and a version that does not exist answer `404 not_found`.
- A `cas` mismatch answers `409 cas_conflict`. While a rotation is pending, the rollback is refused with `409 conflict`, as a write is.

Releases up to v1.0.68 refuse every rollback with `403`. On those, read the old version with `?version=N` and write it again.

## Delete and destroy

A soft delete hides versions from plain reads:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/secret/delete/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"versions":[2]}'
```

```json
{"count": 1}
```

With `versions` empty or omitted, the current version is deleted. After that, a plain read returns the newest remaining live version, not a 404. Reading a soft-deleted version with `?version=N` answers `404 not_found`, and there is no undelete endpoint, so its value can't be read back through the API. It stays in the database until it is destroyed or pruned.

Releases up to v1.0.72 still return a soft-deleted version's value when it is read by number.

Destroy wipes the stored ciphertext of versions, so they can never be read again:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/secret/destroy/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"versions":[1,2]}'
```

With `versions` empty or omitted, every version that is not already destroyed is destroyed. Use destroy, not delete, when a value must become unreadable, for example after a leak.

## List secrets

```bash
curl -sS "$VAULT_ADDR/v1/secret/list?prefix=myapp/&environment=PROD&tag=database" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "paths": ["myapp/database"],
  "secrets": [
    {"path": "myapp/database", "environment": "PROD", "tags": ["database"]}
  ]
}
```

All three query parameters are optional. The listing returns full paths, not one level of a tree. The prefix is matched with SQL `LIKE` after its trailing slash is removed, so `prefix=myapp/` also matches `myapp-legacy/token`, and a `_` in the prefix matches any single character. There is no pagination.

## Environments and tags

Every secret carries one environment label: `INT`, `TEST`, `ACC` or `PROD`. Which labels a tenant accepts depends on its kind:

| Tenant kind | Allowed environments | Default |
|---|---|---|
| `project` | `INT`, `TEST`, `ACC` (or a subset). Never `PROD`. | `INT` unless set |
| `production` | `PROD` only | `PROD` |

To hold production secrets, create a separate tenant of kind `production`. See [Tenants, policies and access control](/docs/tenants-and-policies).

- A new secret written without `environment` gets the tenant's default environment.
- A later write without `environment` or `tags` keeps the labels the secret already has.
- An environment the tenant does not allow answers `400 environment_not_allowed`; an unknown value answers `400 invalid_environment`.
- Tags are trimmed, lower-cased and de-duplicated.
- Filter a listing with `?environment=` and `?tag=`.

The environment is a label for organizing and filtering. Policies do not see it: a token that may read `secret/data/myapp/**` may read every environment's secrets under that path.

## Rotation

### Rotate a secret in two phases

A rotation stages a new value as a `pending` version, lets you test it, then makes it current when you confirm.

1. Start the rotation with the new value:

   ```bash
   NEW=$(printf '%s' '{"username":"app","password":"next-example"}' | base64 | tr -d '\n')

   curl -sS -X POST "$VAULT_ADDR/v1/secret/rotate/myapp/database" \
     -H "Authorization: Bearer $VAULT_TOKEN" \
     -H "Content-Type: application/json" \
     -d "{\"data\":\"$NEW\",\"timeout_secs\":3600}"
   ```

   ```json
   {"rotation_id": "0193f0d4-...", "new_version": 3}
   ```

   `timeout_secs` is how long the rotation waits for confirmation: 60 to 604800 seconds (7 days), 86400 (24 hours) by default. The secret must already exist.

2. Test the new value. Plain reads still return the current version; read the candidate with `?version=3`.

3. Confirm:

   ```bash
   curl -sS -X POST "$VAULT_ADDR/v1/secret/confirm/myapp/database" \
     -H "Authorization: Bearer $VAULT_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"rotation_id":"0193f0d4-..."}'
   ```

   ```json
   {"old_version": 2, "new_version": 3, "grace_ends_at": "2026-12-17T11:20:00+00:00"}
   ```

The new version becomes current and the old one becomes `deprecated`. It stays readable by number for a one-hour grace period, so clients that cached it keep working, and then the lease-manager destroys it on its next cleanup pass (every hour by default).

### While a rotation is pending

Until the rotation is confirmed or its timeout passes, every write, rollback and new rotation of that secret is refused:

```json
{
  "code": "conflict",
  "message": "...",
  "expires_at": "2026-12-17T11:15:00+00:00"
}
```

The status is `409`. On the KV v2 API the same refusal arrives as `{"errors":["..."]}` with the expiry time in the message. Reads are not affected.

If nobody confirms in time, the next write or rotation marks the rotation `expired` and discards its pending version, then goes ahead. Confirming an expired rotation answers `404 not_found`.

### Rotation schedules and reminders

A rotation schedule makes a secret due for rotation at an interval. When it falls due, the lease-manager POSTs a reminder to a webhook you own. The vault does not generate the new value itself; your automation does, then runs the two-phase rotation above.

```bash
curl -sS -X PUT "$VAULT_ADDR/v1/secret/rotation-schedule/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"interval_seconds":2592000,"webhook_url":"https://hooks.example.com/wslvault/rotation"}'
```

```json
{
  "path": "myapp/database",
  "secret_type": "ROTATION_REQUIRED",
  "interval_seconds": 2592000,
  "webhook_url": "https://hooks.example.com/wslvault/rotation",
  "next_rotation_at": "2027-01-16T10:30:00+00:00",
  "last_rotated_at": null
}
```

`GET` on the same path shows the schedule and `DELETE` removes it; both return the same shape. The CLI equivalent is `wslvault secret rotation-schedule get|set|clear`.

Rules:

- `interval_seconds` is from 3600 (1 hour) to 315360000 (10 years).
- `webhook_url` must be `https`, on port 443, with no user name or password, at most 2048 bytes. A literal IP address must be public. Host names are resolved at send time and the reminder is sent only to public addresses.
- The secret must have a live version (otherwise `404`).
- Setting a schedule on a secret that already has one keeps the earlier due date if it is sooner.

The reminder is a JSON POST:

```json
{
  "tenant_id": "0193e8a0-...",
  "path": "myapp/database",
  "secret_type": "ROTATION_REQUIRED",
  "rotation_due_at": "2027-01-16T10:30:41+00:00",
  "triggered_at": "2027-01-16T10:30:41+00:00"
}
```

`rotation_due_at` is currently the time the reminder was sent, not the scheduled due date; read the schedule for the due date.

Delivery:

- Any 2xx response counts as delivered. Redirects are not followed. Each attempt times out after 10 seconds.
- A failed reminder is retried with growing delays, at most a day apart.
- A delivered reminder is repeated every 24 hours until the secret is rotated.
- No reminders are sent while a rotation is pending.
- Only a confirmed rotation moves the due date forward, to one interval after the confirmation. A plain write does not.
- Reminders are at-least-once: your endpoint may see the same one twice.

The reminder body is not signed. Treat it as a prompt to check, not as an instruction: have your automation confirm what is due by calling the API with its own token before it rotates anything.

Helm deployments need the lease-manager's webhook egress (`leaseManager.webhookEgress.enabled`, on by default) to reach your endpoint.

## HashiCorp Vault KV v2 compatibility

The `/v1/kv` mount speaks the HashiCorp Vault KV v2 wire format for reading and writing, so Vault clients that only read and write secrets, such as the [External Secrets Operator](/docs/kubernetes), work unchanged. Use mount `kv`, KV version 2.

### What is served

| Method and path | Purpose |
|---|---|
| `GET /v1/kv/data/<path>` | Read the newest live version; `?version=N` for a specific one |
| `POST` or `PUT /v1/kv/data/<path>` | Write a new version |
| `GET /v1/auth/token/lookup-self` | Describe the calling token |
| `POST` or `PUT /v1/auth/token/revoke-self` | Revoke the calling token (`204`) |
| `GET /v1/sys/health` | Vault-shaped health; needs a token (see [API overview](/docs/api#health-checks)) |

Write:

```bash
curl -sS -X POST "$VAULT_ADDR/v1/kv/data/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"data":{"username":"app","password":"example-only"},"options":{"cas":1}}'
```

```json
{
  "data": {
    "created_time": "2026-12-17T10:20:00.481516+00:00",
    "deletion_time": "",
    "destroyed": false,
    "version": 2
  }
}
```

Read:

```bash
curl -sS "$VAULT_ADDR/v1/kv/data/myapp/database" \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

```json
{
  "data": {
    "data": {"username": "app", "password": "example-only"},
    "metadata": {
      "created_time": "2026-12-17T10:20:00.481516+00:00",
      "deletion_time": "",
      "destroyed": false,
      "version": 2
    }
  }
}
```

The value is stored as JSON, so a KV v2 write reads back on the native API as base64 of that JSON. A value written on the native API that is not a JSON object reads on KV v2 as `{"value": "..."}`: the text itself if it is UTF-8, otherwise its base64.

Errors use Vault's shape, `{"errors":["..."]}`.

### What is not served

These KV v2 and Vault paths answer `404`:

- `kv/metadata/*` (read, write or delete metadata)
- `kv/delete/*`, `kv/undelete/*` and `kv/destroy/*`
- `LIST` on `kv/metadata/*`
- `sys/mounts` and `sys/internal/ui/mounts/*`

As a result:

- The `vault kv` CLI subcommands do not work: they probe `sys/internal/ui/mounts` first.
- ESO's `PushSecret` does not work: it writes `kv/metadata/*` first.
- Delete, destroy, list and versions are available only on the native API (above).

Other differences from HashiCorp Vault:

- A check-and-set mismatch answers `409`, not `400`.
- A write with an empty `data` object is refused with `400`.
- A KV v2 write sets no environment or tags. A new secret gets the tenant's default environment; an existing one keeps its labels.
- Deleting the current version makes plain reads fall back to the previous live version instead of answering `404`.
- If policy-engine cannot be reached, KV v2 answers `403`; the native API answers `503`.

## Policy paths

Every operation is authorized against a policy path. Grant them in the tenant's policies; see [Tenants, policies and access control](/docs/tenants-and-policies).

| Operation | Capability | Policy path |
|---|---|---|
| Read a value (native or KV v2), any version | `read` | `secret/data/<path>` |
| Write (native or KV v2), rotate, confirm | `write` | `secret/data/<path>` |
| Roll back | `read` and `write` | `secret/data/<path>` |
| Soft delete, destroy | `delete` | `secret/data/<path>` |
| Read metadata, list versions, read a rotation schedule | `read` | `secret/metadata/<path>` |
| Set or clear a rotation schedule | `write` | `secret/metadata/<path>` |
| List secrets | `list` | `secret/list` |

For example, a read-only policy for one application:

```json
{
  "name": "myapp-read",
  "rules": [
    {"paths": ["secret/data/myapp/**"], "capabilities": ["read"]}
  ]
}
```

Listing is checked against the single path `secret/list`, not against the prefix you list. A token allowed to list sees every path in the tenant (paths and labels only, never values).

## Errors

The native API answers errors as `{"code": "...", "message": "..."}`:

| Status | `code` | When |
|---|---|---|
| 400 | `invalid_path`, `validation_error`, `invalid_environment`, `environment_not_allowed`, `invalid_operation`, `invalid_tenant` | Bad input |
| 401 | `unauthenticated` | Missing, invalid, expired or revoked token |
| 403 | `permission_denied` | No policy allows the operation |
| 403 | `tenant_inactive` | The tenant has been deleted (writes, rollbacks, deletes, destroys, rotations and schedule changes) |
| 404 | `not_found` | No such secret, version or rotation |
| 409 | `cas_conflict` | `cas` did not match the current version |
| 409 | `conflict` | A rotation is pending (with `expires_at`) |
| 410 | `version_destroyed` | The version was destroyed |
| 429 | `quota_exceeded` | The tenant's write quota is used up |
| 500 | `encryption_failed`, `decryption_failed` | The value could not be encrypted or decrypted |
| 501 | `unsupported_operation` | Rotations, rollbacks and rotation schedules on a secret-engine without a database (`DATABASE_URL` unset), which is not a production setup |
| 503 | `service_unavailable` | The policy service could not be reached (requests fail closed) |
| 503 | `tenant_lookup_failed` | The tenant could not be checked (same operations as `tenant_inactive`) |

See the [API overview](/docs/api#errors) for the shapes other services use.

## Limitations

- **No undelete.** A soft delete cannot be reversed through the API. A soft-deleted version can't be read by number, and a rollback to it is refused. Its value stays in the database until it is destroyed or pruned.
- **`max_versions` is fixed at 10** and `cas_required` is reported but not enforced.
- **The `webhook_url` field on `POST /v1/secret/rotate`** is validated and stored but nothing calls it. Use a rotation schedule for reminders.
- **Rotation schedules are per region** and are not replicated. In a multi-region deployment each region reminds only from its own schedules; see [Multi-region replication](/docs/replication).
- **No metadata-only writes.** Labels and custom metadata are set only by writing a value.
