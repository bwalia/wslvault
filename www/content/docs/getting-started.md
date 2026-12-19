# Getting started

This guide runs WSLVault on one machine with Docker, using the published images, and takes you from an empty database to a secret you have written and read back through the API and the web console. It is for anyone new to WSLVault, and it needs about 15 minutes.

## What you will run

Nine containers on one Docker network:

| Container | What it does | Published on |
|---|---|---|
| `wslvault-postgresql` | PostgreSQL 16, with the WSLVault schema | not published |
| `wslvault-crypto-service` | Holds the root key and encrypts and decrypts data keys | `127.0.0.1:18080` |
| `wslvault-identity-service` | Tenants, API keys, sign-in and tokens | `127.0.0.1:18082` |
| `wslvault-policy-engine` | Evaluates policies on every request | not published |
| `wslvault-audit-service` | Writes the hash-chained audit log | not published |
| `wslvault-lease-manager` | Tracks token and secret leases | not published |
| `wslvault-secret-engine` | The secrets API (native and Vault KV v2 compatible) | `127.0.0.1:18081` |
| `wslvault-transit-engine` | Encryption as a service | not published |
| `wslvault-vault-ui` | The web console | `127.0.0.1:3012` |

Keep the container names as shown. The published console image is built to reach the services at `wslvault-<service>:<port>`, which are the names the Helm chart gives them, so other names break the console.

> **Good to know:** the repository's `docker-compose.yml` is not a working quick start today. In it, identity-service and policy-engine run without a database, there is no bootstrap admin token, and secret-engine cannot verify the tokens identity-service issues. Use the steps below instead.

## Before you begin

You need:

- Docker.
- `git`, `curl`, `openssl` and `jq`.
- A release to run. Images are published for each release tag at `ghcr.io/bwalia/wslvault-<service>` (and mirrored on Docker Hub as `bwalia/wslvault-<service>`). Pick the newest tag from the [release notes](/releases).

Images are built for `linux/amd64` only. On an Apple silicon Mac, Docker Desktop runs them under emulation, which works but is slower.

Set the release you are running; replace the version with the newest release:

```bash
export WSLVAULT_VERSION=v1.0.78
```

## 1. Get the code and generate secrets

You need a checkout of the same release for two things: the database migrations and the secrets script.

```bash
git clone --depth 1 --branch "$WSLVAULT_VERSION" https://github.com/bwalia/wslvault.git
cd wslvault

./scripts/gen-local-secrets.sh && echo "VAULT_INTERNAL_TOKEN=$(openssl rand -hex 32)" >> .env.local
set -a; . ./.env.local; set +a
```

`scripts/gen-local-secrets.sh` writes fresh random values to `.env.local` with file mode 600. Git ignores the file. The `echo` adds one more value, only if the script succeeded, and the last line loads them all into your shell without printing them. Nothing here is shown on screen, and you never need to open the file.

| Variable | What it protects |
|---|---|
| `VAULT_ROOT_KEY` | The root key. It wraps every tenant key, so everything stored depends on it. |
| `PKI_ROOT_KEY` | Certificate authority private keys at rest. |
| `VAULT_JWT_SECRET` | The legacy HS256 token key. New tokens are signed with per-tenant Ed25519 keys instead. |
| `VAULT_ADMIN_TOKEN` | The bootstrap credential that creates the first tenant and API key. |
| `VAULT_OPERATOR_TOKEN` | Required to seal the vault. |
| `AUDIT_SIGNING_KEY` | The audit log's hash chain. |
| `REPLICATION_PEER_TOKEN` | The peer replication API (unused on one machine). |
| `VAULT_GATEWAY_SECRET` | The OpenResty gateway (unused here). |
| `POSTGRES_PASSWORD` | The database password. |
| `VAULT_INTERNAL_TOKEN` | Authenticates the services' internal gRPC calls to each other. |

The script refuses to overwrite an existing `.env.local`. That is deliberate: a new root key would make everything already in your local database unreadable. Treat the file like any other credential and don't commit it, paste it anywhere or reuse it outside this machine.

These are deployment secrets, not sign-in credentials. You sign in with an API key, which you create in step 5.

## 2. Start PostgreSQL and apply the schema

```bash
docker network create wslvault

docker run -d --name wslvault-postgresql --network wslvault \
  -e POSTGRES_USER=wslvault -e POSTGRES_DB=wslvault -e POSTGRES_PASSWORD \
  -v "$PWD/storage/postgres/init:/docker-entrypoint-initdb.d:ro" \
  postgres:16-alpine

until docker exec wslvault-postgresql pg_isready -h 127.0.0.1 -U wslvault; do sleep 2; done
```

On its first start the container applies every migration in `storage/postgres/init/`, in order. These are the same files the Helm chart applies. If a migration fails, the container stops and the loop above never ends: press Ctrl-C, and `docker logs wslvault-postgresql` says which migration failed.

## 3. Start the services

Set a few shell variables, and a small function, that the commands below share. They work in bash and zsh:

```bash
export DATABASE_URL="postgres://wslvault:${POSTGRES_PASSWORD}@wslvault-postgresql:5432/wslvault"
JWKS=http://wslvault-identity-service:8082/v1/identity/.well-known/jwks.json
IMG=ghcr.io/bwalia/wslvault
run() { docker run -d --network wslvault -e VAULT_INTERNAL_TOKEN -e RUST_LOG=info "$@"; }
```

`-e NAME` with no value passes the variable from your shell, so no secret appears on the command line. The values are still stored in each container's configuration, and `docker inspect` shows them, including `DATABASE_URL` with the database password.

```bash
run --name wslvault-crypto-service \
  -e DATABASE_URL -e VAULT_ROOT_KEY -e VAULT_OPERATOR_TOKEN \
  -p 127.0.0.1:18080:8080 "$IMG-crypto-service:$WSLVAULT_VERSION"

run --name wslvault-identity-service \
  -e DATABASE_URL -e VAULT_JWT_SECRET -e VAULT_ADMIN_TOKEN \
  -e VAULT_HTTP_ADDR=0.0.0.0:8082 \
  -e CRYPTO_SERVICE_ENDPOINT=http://wslvault-crypto-service:50051 \
  -e AUDIT_SERVICE_ENDPOINT=http://wslvault-audit-service:50056 \
  -e LEASE_MANAGER_ENDPOINT=http://wslvault-lease-manager:50055 \
  -p 127.0.0.1:18082:8082 "$IMG-identity-service:$WSLVAULT_VERSION"

run --name wslvault-policy-engine \
  -e DATABASE_URL -e VAULT_JWKS_URL="$JWKS" \
  "$IMG-policy-engine:$WSLVAULT_VERSION"

run --name wslvault-audit-service \
  -e DATABASE_URL -e AUDIT_SIGNING_KEY -e VAULT_JWKS_URL="$JWKS" \
  "$IMG-audit-service:$WSLVAULT_VERSION"

run --name wslvault-lease-manager \
  -e DATABASE_URL -e VAULT_JWKS_URL="$JWKS" \
  -e IDENTITY_SERVICE_GRPC=http://wslvault-identity-service:50054 \
  "$IMG-lease-manager:$WSLVAULT_VERSION"

run --name wslvault-secret-engine \
  -e DATABASE_URL -e VAULT_JWKS_URL="$JWKS" \
  -e CRYPTO_SERVICE_ENDPOINT=http://wslvault-crypto-service:50051 \
  -e POLICY_ENGINE_ENDPOINT=http://wslvault-policy-engine:50053 \
  -e AUDIT_SERVICE_ENDPOINT=http://wslvault-audit-service:50056 \
  -e LEASE_MANAGER_ENDPOINT=http://wslvault-lease-manager:50055 \
  -p 127.0.0.1:18081:8081 "$IMG-secret-engine:$WSLVAULT_VERSION"

run --name wslvault-transit-engine \
  -e DATABASE_URL -e VAULT_JWKS_URL="$JWKS" \
  -e CRYPTO_SERVICE_ENDPOINT=http://wslvault-crypto-service:50051 \
  -e POLICY_ENGINE_ENDPOINT=http://wslvault-policy-engine:50053 \
  -e AUDIT_SERVICE_ENDPOINT=http://wslvault-audit-service:50056 \
  "$IMG-transit-engine:$WSLVAULT_VERSION"

docker run -d --name wslvault-vault-ui --network wslvault \
  -p 127.0.0.1:3012:3011 "$IMG-vault-ui:$WSLVAULT_VERSION"
```

What the less obvious settings do:

- `VAULT_JWKS_URL` lets a service verify the Ed25519 tokens identity-service signs. Without it a service rejects them.
- identity-service creates per-tenant signing keys only when it has both `DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT`. Otherwise it falls back to HS256 tokens, which the other services here can't verify.
- identity-service listens on port 8080 unless `VAULT_HTTP_ADDR` says otherwise. The console expects 8082.
- Every service gets the same `VAULT_INTERNAL_TOKEN`, and refuses internal gRPC calls that don't carry it. A service started without it accepts any internal call and logs a warning, so don't leave it out.

Check that everything is running and that signing keys are on:

```bash
docker ps --filter name=wslvault- --format 'table {{.Names}}\t{{.Status}}'
docker logs wslvault-identity-service 2>&1 | grep 'signing keys'
```

The log line should say `per-tenant token signing keys enabled`. If a container has exited, `docker logs <name>` says why.

## 4. Check that the vault is unsealed

crypto-service started from `VAULT_ROOT_KEY`, so it is unsealed from the start:

```bash
curl -s http://127.0.0.1:18080/v1/sys/seal-status
```

```json
{"sealed":false,"initialized":false,"threshold":0,"shares":0,"progress":0}
```

`initialized` is `false` because no Shamir seal was created: on this path the root key comes from the environment. [Seal and unseal](/docs/operations#seal-and-unseal) explains the alternative.

## 5. Create a tenant and an API key

A tenant is an isolated space for secrets, keys and policies. The bootstrap credential, `VAULT_ADMIN_TOKEN`, is the only credential that exists before any tenant does. It goes in the `X-Admin-Token` header.

```bash
export IDENTITY_ADDR=http://127.0.0.1:18082

TENANT=$(curl -sS -X POST "$IDENTITY_ADDR/v1/tenants" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"slug":"acme","display_name":"Acme","root_key_id":"acme"}')
echo "$TENANT" | jq
TENANT_ID=$(echo "$TENANT" | jq -r .id)
```

The response is `201 Created`:

```json
{
  "id": "0193b2a4-5c1e-7d2a-9f30-2b8e1c4d6a70",
  "slug": "acme",
  "display_name": "Acme",
  "tier": "shared",
  "root_key_id": "acme",
  "tenant_kind": "project",
  "allowed_environments": ["INT", "TEST", "ACC"],
  "default_environment": "INT",
  "tags": [],
  "created_at": "2026-12-17T10:00:00+00:00",
  "updated_at": "2026-12-17T10:00:00+00:00"
}
```

`slug` takes lowercase letters, digits and hyphens. `root_key_id` is a free-form label and is required. Every new tenant gets a policy named `default`, which grants read, write, list and delete on the tenant's own secrets (`secret/**`) and read, write and list on its transit keys.

Now create an API key in that tenant that carries the `default` policy:

```bash
KEY_RESPONSE=$(curl -sS -X POST "$IDENTITY_ADDR/v1/api-keys" \
  -H "X-Admin-Token: $VAULT_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"quickstart\",\"tenant_id\":\"$TENANT_ID\",\"policies\":[\"default\"]}")
echo "$KEY_RESPONSE" | jq 'del(.key)'
API_KEY=$(echo "$KEY_RESPONSE" | jq -r .key)
unset KEY_RESPONSE
```

```json
{
  "id": "0193b2a5-0f4e-7b1c-8a52-6e0d9c3b1f27",
  "key_prefix": "wslv_Q3x",
  "name": "quickstart",
  "tenant_id": "0193b2a4-5c1e-7d2a-9f30-2b8e1c4d6a70",
  "policies": ["default"],
  "path_prefixes": [],
  "expires_at": null,
  "created_at": "2026-12-17T10:00:05Z"
}
```

The response also holds `key`, the API key itself, which starts `wslv_`. It is shown once and never again; only a hash is stored. The commands above keep it in `$API_KEY` without printing it or writing it to a file.

This key has no second factor, which suits a quick start and machine clients. For a person, create the key with `"mfa_required": true` and enroll an authenticator app; see [Authentication](/docs/authentication).

## 6. Sign in

Exchange the API key for a token:

```bash
LOGIN=$(curl -sS -X POST "$IDENTITY_ADDR/v1/auth/api-key" \
  -H 'Content-Type: application/json' \
  -d "{\"api_key\":\"$API_KEY\"}")
echo "$LOGIN" | jq 'del(.token)'
export VAULT_TOKEN=$(echo "$LOGIN" | jq -r .token)
unset LOGIN
```

```json
{
  "expires_at": "2026-12-17T11:00:06Z",
  "tenant_id": "0193b2a4-5c1e-7d2a-9f30-2b8e1c4d6a70",
  "policies": ["default"],
  "lease_id": "0193b2a5-1a2b-7c3d-9e4f-5a6b7c8d9e0f"
}
```

`token` is a JWT, valid for one hour. Send it as `Authorization: Bearer $VAULT_TOKEN`. The secrets API and the other services also accept it as `X-Vault-Token`, but identity-service's administrator routes (tenants, invitations, API keys and quotas) read only `Authorization: Bearer`. When it expires, sign in again with the API key.

## 7. Write and read a secret

secret-engine serves a HashiCorp Vault KV v2 compatible API under `/v1/kv`, which takes and returns plain JSON:

```bash
export VAULT_ADDR=http://127.0.0.1:18081

curl -sS -X POST "$VAULT_ADDR/v1/kv/data/myapp/config" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"data":{"username":"app","password":"correct-horse-battery-staple"}}' | jq
```

```json
{
  "data": {
    "created_time": "2026-12-17T10:00:10.123456+00:00",
    "deletion_time": "",
    "destroyed": false,
    "version": 1
  }
}
```

Read it back:

```bash
curl -sS "$VAULT_ADDR/v1/kv/data/myapp/config" \
  -H "Authorization: Bearer $VAULT_TOKEN" | jq
```

```json
{
  "data": {
    "data": {
      "username": "app",
      "password": "correct-horse-battery-staple"
    },
    "metadata": {
      "created_time": "2026-12-17T10:00:10.123456+00:00",
      "deletion_time": "",
      "destroyed": false,
      "version": 1
    }
  }
}
```

The value is encrypted before it reaches the database, under a data key that belongs to the `acme` tenant. Writing the same path again creates version 2; `?version=1` reads the first. [Secrets](/docs/secrets) covers versions, deletion and the native `/v1/secret` API.

If the first write answers `403` with `permission denied`, wait five seconds and try again: policy-engine reloads policies every five seconds, and the tenant's `default` policy is brand new.

## 8. Open the console

Open [http://localhost:3012](http://localhost:3012) and sign in with the API key: the `wslv_…` value from step 5, not the admin token. `echo "$API_KEY"` prints it so you can paste it. The Secrets page lists `myapp/config`.

The quick-start key isn't an administrator, so the sidebar leaves out the administrator pages: Policies, Identity, Regions, Cluster and Tenants. (Regions and Cluster would also need region-health, which this guide doesn't run.)

## Troubleshooting

| You see | Cause and fix |
|---|---|
| `api key format is invalid; expected 'wslv_<base64url>'` | You pasted `VAULT_ADMIN_TOKEN` or another deployment secret into the sign-in form. Use the API key from step 5. |
| `permission denied on secret/…` straight after creating the tenant | The new `default` policy isn't loaded yet. Wait five seconds. |
| `permission denied` later on | The key's policies don't grant that path. See [Tenants and policies](/docs/tenants-and-policies). |
| identity-service logs `per-tenant signing keys are DISABLED` | It is missing `DATABASE_URL` or `CRYPTO_SERVICE_ENDPOINT`. Recreate it with both. |
| `403` from secret-engine with a fresh token, and no `permission denied on` in the message | secret-engine can't verify the token: it has no `VAULT_JWKS_URL`, or can't reach identity-service. Check `docker logs wslvault-secret-engine`. |
| A container exited | `docker logs <name>`. identity-service stops at start-up without `VAULT_JWT_SECRET`, and audit-service without `AUDIT_SIGNING_KEY`. Reload `.env.local` (step 1) in the shell and recreate the container. |

## Clean up

```bash
docker rm -fv wslvault-vault-ui wslvault-transit-engine wslvault-secret-engine \
  wslvault-lease-manager wslvault-audit-service wslvault-policy-engine \
  wslvault-identity-service wslvault-crypto-service wslvault-postgresql
docker network rm wslvault
```

`-v` also removes the database's volume. Delete `.env.local` only together with the database: its root key is the only way to read that data.

## Next steps

- [Core concepts](/docs/concepts): tenants, policies, tokens and the key hierarchy.
- [Authentication](/docs/authentication): MFA for people, rotation and revocation, and the other sign-in methods.
- [Secrets](/docs/secrets): the full secrets API.
- [CLI and SDKs](/docs/cli-and-sdks): use WSLVault from code.
- [Operations](/docs/operations): install WSLVault on Kubernetes with Helm.
