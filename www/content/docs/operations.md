# Operations

How to run WSLVault in production: install it on Kubernetes with the Helm chart, provide its secrets, apply database migrations, upgrade, seal and unseal, back it up, monitor it and harden it. This page is for the operators who deploy and look after WSLVault. For two regions that replicate to each other, read this page first, then [Multi-region replication](/docs/replication).

## Before you install

You need:

- A Kubernetes cluster with `linux/amd64` nodes. The published images are built for amd64 only.
- Helm 3 and `kubectl`.
- [Traefik](https://traefik.io) as the ingress controller, running in `kube-system` with the label `app.kubernetes.io/name: traefik` (the k3s default). The chart's Ingresses carry Traefik annotations, and its NetworkPolicies admit traffic only from those pods. With another controller, adapt the `allow-traefik` NetworkPolicies after install.
- A TLS certificate for each hostname, as a Kubernetes TLS Secret.
- Two hostnames: one for the API (this page uses `vault.example.com`) and one for the web console (`console.vault.example.com`).
- A git checkout of the release you install. The chart is not published to a Helm repository; it lives in the repository at `deploy/helm/wslvault`, with its PostgreSQL dependency vendored.

> **Good to know:** name the Helm release `wslvault`. The chart names every Service after the release, and the published console image is built to reach the services at `http://wslvault-<service>:<port>`. Any other release name gives a console that loads but can't reach anything.

## Install with Helm

### 1. Get the chart

Replace the version with the newest release from the [release notes](/releases):

```bash
export WSLVAULT_VERSION=v1.0.79
git clone --depth 1 --branch "$WSLVAULT_VERSION" https://github.com/bwalia/wslvault.git
cd wslvault
```

### 2. Create the secrets

Create the key material in a Secret of your own, outside Helm, and point the chart at it with `secrets.existingSecret`. Values written into a values file end up in the release manifest and in `helm get values`.

```bash
kubectl create namespace wslvault

kubectl -n wslvault create secret generic wslvault-keys \
  --from-literal=root-key="$(openssl rand -base64 32)" \
  --from-literal=jwt-secret="$(openssl rand -base64 64 | tr -d '\n')" \
  --from-literal=pki-root-key="$(openssl rand -base64 32)" \
  --from-literal=audit-signing-key="$(openssl rand -base64 48 | tr -d '\n')" \
  --from-literal=internal-token="$(openssl rand -hex 32)" \
  --from-literal=replication-peer-token="$(openssl rand -hex 32)" \
  --from-literal=admin-token="$(openssl rand -hex 32)"

kubectl -n wslvault create secret generic wslvault-db-auth \
  --from-literal=password="$(openssl rand -hex 24)" \
  --from-literal=postgres-password="$(openssl rand -hex 24)"
```

Nothing is printed. Use hex for the database passwords: the chart puts the password into a connection URL without escaping it.

Back up `wslvault-keys` somewhere safe and separate from your database backups. **If you lose `root-key`, nothing stored in WSLVault can be decrypted.** Never replace it on a running installation.

What each key is for:

| Key | Environment variable | Read by | Required | Purpose |
|---|---|---|---|---|
| `root-key` | `VAULT_ROOT_KEY` | crypto-service, transit-engine | Yes | The root of the key hierarchy. It wraps every tenant key. Base64 of 32 random bytes. |
| `jwt-secret` | `VAULT_JWT_SECRET` | identity-service, secret-engine, lease-manager, pki-engine, and agent-proxy when enabled | Yes | The HS256 token key, used only when per-tenant signing keys are unavailable. identity-service refuses to start without it, or with fewer than 32 bytes. |
| `audit-signing-key` | `AUDIT_SIGNING_KEY` | audit-service | Yes, unless audit-service is disabled | The master key of the audit log's hash chain. At least 32 bytes. |
| `pki-root-key` | `PKI_ROOT_KEY` | pki-engine | Yes, unless pki-engine is disabled | Encrypts each tenant's certificate authority private key. |
| `internal-token` | `VAULT_INTERNAL_TOKEN` | Every service | No, but set it | Authenticates the services' calls to each other. Without it, anything that can reach a gRPC port is trusted, including crypto-service's decrypt call. |
| `internal-token-secondary` | `VAULT_INTERNAL_TOKEN_SECONDARY` | Same | Only while rotating | A second token that services accept but never send. |
| `replication-peer-token` | `REPLICATION_PEER_TOKEN` | replication-agent | For more than one region | Authenticates regions to each other's replication API. |
| `admin-token` | `VAULT_ADMIN_TOKEN` | identity-service | Only to bootstrap | The bootstrap credential, sent as `X-Admin-Token`. Remove it once you have administrator keys. |
| `smtp-password` | `SMTP_PASSWORD` | identity-service | No | For invitation emails. Without it, the invitation link is returned to the administrator to deliver. |

If you set the values directly instead (`secrets.rootKey`, `secrets.jwtSecret` and so on), the chart refuses to render while a required one is empty.

### 3. Write a values file

The chart's defaults describe the project's own deployment: its hostnames, node pinning and storage class. Override them. This is a minimal values file for one region, with the bundled PostgreSQL:

```yaml
global:
  imageTag: v1.0.79          # pin a release; the default, 0.1.0, moves with every build
  region:
    id: region-a
    displayName: Region A
  scheduling:
    nodeSelector: null       # the default pins every pod to one named node
    tolerations: []
  security:
    allowInsecureImages: true   # needed by the PostgreSQL subchart for the image below

networkPolicies:
  wslproxyHostIngress:
    cidrs: []

edgeIngress:
  ingressClassName: traefik
  entrypoint: websecure
  host: vault.example.com
  tls:
    secretName: vault-example-com-tls
    hosts:
      - vault.example.com

ui:
  host: console.vault.example.com
  ingressClassName: traefik
  entrypoint: websecure
  tls:
    secretName: console-vault-example-com-tls
  wslproxyIngress:
    cidrs: []

gateway:
  enabled: false             # the API is routed by edgeIngress; the OpenResty gateway is not needed

identityService:
  publicUrl: https://console.vault.example.com   # used in invitation links

postgresql:
  image:
    registry: docker.io
    repository: bitnamilegacy/postgresql
  auth:
    existingSecret: wslvault-db-auth
  primary:
    persistence:
      storageClass: ""       # your cluster's default StorageClass
    nodeSelector: null
    tolerations: []

secrets:
  existingSecret: wslvault-keys
```

Set `nodeSelector` to `null`, not `{}`: Helm merges maps, so an empty map leaves the default node pin in place.

The values you are most likely to change:

| Value | Default | What it does |
|---|---|---|
| `global.imageTag` | `0.1.0` | Image tag for every service. Pin it to the release you checked out. |
| `global.region.id` | `region-a` | This region's identifier, which replication and region health use: never change it on a live region. |
| `global.trustedProxyCidrs` | `[]` | Proxies whose `X-Forwarded-For` is trusted for the client address in audit records. Empty trusts none. |
| `edgeIngress.host`, `edgeIngress.extraHosts` | | Hostnames for the API. |
| `ui.host` | | Hostname for the web console. |
| `secrets.existingSecret` | `""` | The Secret holding the keys above. |
| `internalAuth.enforce` | `true` | Refuse internal calls without the internal token. See [the hardening checklist](#hardening-checklist). |
| `internalAuth.revision` | `""` | Change it whenever you change the token keys in `existingSecret`, so every pod restarts onto them. |
| `identityService.adminPolicy` | `""` (meaning `wslvault:platform-admin`) | The policy that makes a token a platform administrator. |
| `migrations.enabled` | `true` | Run the migrations Job. |
| `networkPolicies.enabled` | `true` | Default-deny NetworkPolicies with explicit allow rules. |
| `postgresql.enabled` | `true` | Deploy PostgreSQL with the release. Set `false` and fill `postgresql.external.host` and `port` to use your own. |
| `replicationAgent.publishPeerEndpoint` | `false` | Publish the replication API on the edge Ingress. Only for more than one region. |
| `<service>.replicaCount` | varies | Replicas per service. Keep `cryptoService` and `identityService` at 1 (see below). |
| `<service>.extraEnv` | `[]` | Extra environment variables for one service. |

Keep these as they are:

- **`identityService.replicaCount: 1`.** MFA challenges live in the memory of the identity-service pod that issued them, so a second replica can't complete a sign-in the first one started.
- **`cryptoService.replicaCount: 1`.** Each crypto-service pod has its own seal state, and a seal or unseal request reaches only one pod.
- **`httpPort` and `grpcPort`.** Keep the defaults. Most services ignore them: the chart passes them as `HTTP_PORT` and `GRPC_PORT`, which no service reads. And the console image and the NetworkPolicies assume the default ports.
- **`postgresql.appRole.username` empty.** See [the hardening checklist](#hardening-checklist).

To use an external PostgreSQL (WSLVault's tests run against PostgreSQL 16; the bundled chart runs 17), the database user must be allowed to create the `uuid-ossp` and `pgcrypto` extensions, and you need one more NetworkPolicy: the chart's policies allow database traffic only to PostgreSQL pods inside the release's namespace.

### 4. Install

```bash
helm upgrade --install wslvault deploy/helm/wslvault \
  --namespace wslvault -f values.yaml --wait --timeout 15m
```

The first install creates PostgreSQL, runs the migrations Job, and then starts the services, which wait for the migrations to finish. Check progress with:

```bash
kubectl -n wslvault get pods
kubectl -n wslvault logs -l app.kubernetes.io/name=migrations --tail=20
```

The Job's log ends with `==> schema up to date`.

### 5. Create the first administrator

With the bootstrap token, create a tenant for your operators and an API key in it that carries the platform administrator policy, `wslvault:platform-admin`. The requests are the ones in [Getting started](/docs/getting-started#5-create-a-tenant-and-an-api-key), sent to `https://vault.example.com`. Give the key `"mfa_required": true` and enroll an authenticator: see [Authentication](/docs/authentication#multi-factor-authentication) and [Platform administrators](/docs/tenants-and-policies#platform-administrators).

Then turn the bootstrap token off. It can create tenants and superuser keys, so it should not outlive the setup:

```bash
kubectl -n wslvault patch secret wslvault-keys --type=json \
  -p '[{"op":"remove","path":"/data/admin-token"}]'
kubectl -n wslvault rollout restart deployment/wslvault-identity-service
```

## Migrations

The schema is a numbered series of SQL files in `deploy/helm/wslvault/files/migrations/`. The chart applies them with a Job:

- **The Job** is called `wslvault-migrations-<hash>`, where the hash covers the SQL and the region list. A new Job appears only when one of those changes.
- **The ledger.** The Job records each applied file, with its SHA-256, in `system.schema_migrations`. Each file runs once, in order, in its own transaction.
- **Drift check.** If a file already applied has changed, the Job fails rather than apply it differently.
- **Existing databases.** When the schema exists but the ledger doesn't (a database created before the ledger), the Job records every file as applied without running it. `migrations.baselineOnExisting: false` makes it fail instead.
- **Waiting.** Every pod that uses the database has an init container, `wait-for-migrations`, which waits until the ledger holds every migration in the chart. During an upgrade the old pods keep serving until then, and a failed migration stops the rollout rather than starting services against an old schema. `kubectl -n wslvault logs <pod> -c wait-for-migrations` shows what a pod is waiting for.
- **Image.** The Job and the init containers run `postgres:16-alpine` (`migrations.image`), so the cluster must be able to pull it.
- **Forward only.** There are no down migrations. To go back, restore a backup taken before the upgrade.

To see which migrations a database has:

```sql
SELECT filename, applied_at, baselined
FROM system.schema_migrations
ORDER BY filename DESC
LIMIT 5;
```

If the Job fails, read its log, fix the cause, then delete the Job and deploy again. Deploying the same release again without deleting it doesn't rerun it, because the Job's name hasn't changed:

```bash
kubectl -n wslvault delete job -l app.kubernetes.io/name=migrations,app.kubernetes.io/instance=wslvault
helm upgrade --install wslvault deploy/helm/wslvault --namespace wslvault -f values.yaml --wait --timeout 15m
```

The Job retries six times (`migrations.backoffLimit`) before failing. Migrations 044–046 and 050 onwards wait at most 10 seconds for a table lock, so one that fails on a lock timeout under heavy load usually succeeds on a retry.

## Upgrades

1. Read the [release notes](/releases) of every release between yours and the new one. Their upgrade notes are the rules for each upgrade.
2. Take a backup (see [Backups](#backups)).
3. Check out the new release, set `global.imageTag` to it, and run the same `helm upgrade --install` command.

The release notes give the full rules. The ones that can lose data or stop replication:

- **Upgrading from v1.0.34 or earlier:** read the v1.0.60 entry first. Scale the region's replication-agent to zero just before you upgrade it (`helm upgrade` restores it). Once migration 040 has run, never run a replication-agent older than v1.0.40 in any region, not even to roll back: it can't store the data keys it receives.
- **When the upgrade includes migration 044:** check the size of the replication outbox first. 044 renumbers the outbox while holding its lock, and writes wait meanwhile.
- **Every upgrade:** the migrations Job and the `wait-for-migrations` init containers run `postgres:16-alpine`, so the cluster must be able to pull it, or the rollout stops.
- **Upgrading to v1.0.66 or later (migration 057):** roll replication-agent forward in every region in the same window. An older agent can't apply events whose value was removed from the outbox, and parks them.

What happens during the upgrade:

- The new migrations Job runs. New pods wait in `wait-for-migrations` while the old pods keep serving.
- Deployments then roll with the Kubernetes default rolling update: a new pod starts before an old one stops. Services with two or more replicas have a PodDisruptionBudget of `minAvailable: 1`.
- identity-service has one replica, so a person in the middle of an MFA sign-in when it rolls may need to sign in again. Tokens already issued stay valid.

`--wait --timeout 15m` makes Helm wait until every Deployment is ready, which includes the migrations.

Upgrade every region to the same release, one after the other, without leaving a gap between them. Several replication features work only when both regions run them; see [Upgrade order](/docs/replication#upgrade-order).

## Seal and unseal

crypto-service holds the root key in memory. It gets it in one of two ways.

**From `VAULT_ROOT_KEY` (the Helm chart).** crypto-service reads the root key from its environment at start-up and is unsealed straight away. The chart always sets it. The vault is only as safe as the Kubernetes Secret behind it, so restrict who can read it.

**From a Shamir seal.** If crypto-service starts with a database and without `VAULT_ROOT_KEY`, it starts sealed and uninitialized. An operator initializes it once:

```bash
curl -s -X POST http://127.0.0.1:18080/v1/sys/init \
  -H 'Content-Type: application/json' \
  -d '{"secret_shares":5,"secret_threshold":3}'
```

```json
{
  "keys_base64": ["…", "…", "…", "…", "…"],
  "secret_threshold": 3,
  "warning": "…"
}
```

This generates a root key, stores it encrypted under an unseal key, splits the unseal key into shares and returns them once. Give each share to a different person. After every restart crypto-service starts sealed, and holders submit shares until the threshold is reached:

```bash
curl -s -X POST http://127.0.0.1:18080/v1/sys/unseal \
  -H 'Content-Type: application/json' -d '{"key":"<one share>"}'
```

Each call answers with the seal status, whose `progress` counts the shares received. Once seal material exists in the database, crypto-service always starts sealed, even if `VAULT_ROOT_KEY` is set.

`sys/init` refuses to run:

- without `DATABASE_URL` (`412`), because the sealed root key would have nowhere to live;
- when the seal is already initialized;
- when this crypto-service has run from `VAULT_ROOT_KEY`, even after it was sealed;
- when any tenant or data key already exists in the database (`409`), because a new root key would make them unreadable.

So the seal must be chosen before any data is written, and an installation that started from `VAULT_ROOT_KEY`, as every Helm installation does, can't move to it.

**Sealing.** `POST /v1/sys/seal` drops the root key and every cached key. A sealed crypto-service refuses to encrypt or decrypt, so secrets can't be read or written. Set `VAULT_OPERATOR_TOKEN` on crypto-service so that sealing requires `X-Vault-Token: <operator token>`; without it, anyone who can reach crypto-service's HTTP port can seal it, and it logs a warning at start-up. The chart doesn't set it. Keep it in a Secret of its own, not in `wslvault-keys`, which holds the keys the regions share.

```bash
kubectl -n wslvault create secret generic wslvault-operator-token \
  --from-literal=token="$(openssl rand -hex 32)"
```

```yaml
cryptoService:
  extraEnv:
    - name: VAULT_OPERATOR_TOKEN
      valueFrom:
        secretKeyRef:
          name: wslvault-operator-token
          key: token
```

On the `VAULT_ROOT_KEY` path there are no shares to unseal with, so after a seal, restart crypto-service to unseal it.

crypto-service's seal endpoints are not on the edge Ingress. Reach them inside the cluster, for example with `kubectl -n wslvault port-forward svc/wslvault-crypto-service 18080:8080`, which is the address used above.

To check the state:

```bash
curl -s http://127.0.0.1:18080/v1/sys/seal-status
```

```json
{"sealed":false,"initialized":false,"threshold":0,"shares":0,"progress":0}
```

On the `VAULT_ROOT_KEY` path `initialized` is `false`, because no seal was created.

## Backups

WSLVault has no built-in backup job. Everything it stores is in PostgreSQL, so schedule `pg_dump` yourself, for example from a CronJob or from a host that can reach the cluster:

```bash
kubectl -n wslvault exec wslvault-postgresql-0 -- \
  sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -U wslvault -d wslvault -Fc' \
  > "wslvault-$(date +%Y%m%d-%H%M).dump"
```

A backup is only useful together with the keys that encrypted it:

- Keep a copy of the `wslvault-keys` Secret, at least `root-key`, `pki-root-key` and `audit-signing-key`, separate from the dumps. Without them, the secret values in a dump can't be decrypted. The rest of it (secret paths and metadata, policies, tenants, the audit log) is in clear, so protect dumps as well.
- Back up the Secret again whenever you rotate any of its keys.
- Test a restore regularly.

To restore, with the bundled PostgreSQL:

1. Stop the services. If Argo CD or another GitOps controller manages the release, pause its sync first, or it scales them up again:

   ```bash
   kubectl -n wslvault scale deployment -l app.kubernetes.io/part-of=wslvault --replicas=0
   ```

2. Recreate the database, as the PostgreSQL superuser:

   ```bash
   kubectl -n wslvault exec wslvault-postgresql-0 -- sh -c \
     'PGPASSWORD="$POSTGRES_POSTGRES_PASSWORD" psql -U postgres -d postgres -v ON_ERROR_STOP=1 \
      -c "DROP DATABASE wslvault WITH (FORCE)" -c "CREATE DATABASE wslvault OWNER wslvault"'
   ```

3. Restore the dump. A dump holds one database, not the PostgreSQL roles: any role you added yourself, such as `wslvault_app`, must exist before this step, or its grants fail and the restore stops. The chart creates the `wslvault` role.

   ```bash
   kubectl -n wslvault exec -i wslvault-postgresql-0 -- sh -c \
     'PGPASSWORD="$POSTGRES_PASSWORD" pg_restore -U wslvault -d wslvault --no-owner --exit-on-error --single-transaction' \
     < wslvault-20261217-0300.dump
   ```

   `--single-transaction` makes a failed restore leave the database empty rather than half full. Fix the cause and repeat steps 2 and 3.

4. Rebaseline the replication outbox:

   ```bash
   kubectl -n wslvault exec -i wslvault-postgresql-0 -- sh -c \
     'PGPASSWORD="$POSTGRES_PASSWORD" psql -U wslvault -d wslvault -v ON_ERROR_STOP=1' <<'SQL'
   SELECT system.rebaseline_outbox();
   SQL
   ```

   The outbox records PostgreSQL transaction ids, and the restored database has new ones. Until you rebaseline, the region refuses to serve its outbox to peers (`503`). It is harmless in a single region.

   That function comes with migration 057 (v1.0.66). For an older dump, check which migrations it has with `SELECT filename FROM system.schema_migrations WHERE filename IN ('044_replication_cursor.sql', '057_outbox_retention.sql');`, run the same way:

   - Both: run the command above.
   - Only 044 (v1.0.40 to v1.0.65): replace the `SELECT` line with `UPDATE system.replication_events SET txid = '1';`.
   - Neither: skip this step. The outbox has no transaction ids yet, and 044 numbers it when it runs in step 6.

   Never run that `UPDATE` on a database where 057 has run: it leaves the outbox's pruning mark behind, and the region then refuses every peer. If you did, run `SELECT system.rebaseline_outbox();` afterwards, which repairs it.
5. Delete the migrations Job, so that it runs again against the restored database. Otherwise, if the backup is older than the release, the services wait for migrations that never run:

   ```bash
   kubectl -n wslvault delete job -l app.kubernetes.io/name=migrations,app.kubernetes.io/instance=wslvault
   ```

6. Deploy again with `helm upgrade --install …`, which restores the replica counts and applies any migrations newer than the backup.

Restoring brings back anything deleted after the backup, including tenants that were erased. In a multi-region deployment:

- Every peer halts replication from the restored region until an operator resets it; see [Halted replication](/docs/replication#halted-replication).
- The restored region catches up from its peers only if they still hold the events it is missing. Peers keep 14 days of events, so a restored region whose backup is older than that halts instead. Rebuild it from a copy of a peer's database; see [Seed a new region](/docs/replication#3-seed-a-new-region).

## Monitoring

### Metrics

Every service serves Prometheus metrics at `/metrics` on port `9090`, except replication-agent, which serves them on its HTTP port, `8091`, and agent-proxy, which has none. The chart's `prometheus.io/port` pod annotations name each service's HTTP port, which is wrong for every service except replication-agent: configure the scrape port yourself. The default-deny NetworkPolicies also block scrapes until you allow them:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-prometheus
  namespace: wslvault
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/part-of: wslvault
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: monitoring   # your Prometheus namespace
      ports:
        - port: 9090
        - port: 8091
```

A scrape job for Prometheus's Kubernetes discovery:

```yaml
scrape_configs:
  - job_name: wslvault
    kubernetes_sd_configs:
      - role: pod
        namespaces:
          names: [wslvault]
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_part_of, __meta_kubernetes_pod_phase]
        regex: wslvault;Running
        action: keep
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name]
        regex: vault-ui|agent-proxy
        action: drop
      - source_labels: [__meta_kubernetes_pod_ip]
        target_label: __address__
        replacement: $1:9090
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name, __meta_kubernetes_pod_ip]
        regex: replication-agent;(.+)
        target_label: __address__
        replacement: $1:8091
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name]
        target_label: component
```

The metrics worth watching:

| Metric | Labels | What it tells you |
|---|---|---|
| `wslvault_http_requests_total` | `method`, `path`, `status`, `service` | Requests and errors. Recorded by crypto-service, secret-engine and audit-service. |
| `wslvault_http_request_duration_seconds` | `method`, `path`, `status`, `service` | Latency for the same services. |
| `wslvault_secret_operations_total` | `operation`, `tenant_id`, `outcome` | Secret reads, writes and deletes. |
| `wslvault_secrets_managed` | `tenant_id`, `engine` | Secrets stored. |
| `wslvault_audit_events_total` | `outcome` | Audit events written. |
| `wslvault_audit_events_by_action` | `action`, `outcome`, `tenant_id` | Audit events by action. |
| `wslvault_internal_calls_unverified_total` | | Internal calls accepted without the internal token. Must stay flat before you enforce the token. |
| `wslvault_jwks_waits_refused_total` | | Tokens with an unknown signing key refused at once because 64 requests were already waiting for a key set fetch (v1.0.76 and later). Rises under a flood of forged tokens. |
| `wslvault_vault_rotation_sweep_runs_total` | `result` | lease-manager's secret rotation sweep. |
| `wslvault_vault_webhooks_dispatched_total` | `result` | Rotation reminder webhooks sent. |
| `vault_replication_*` | | Replication health; see [Monitor replication](/docs/replication#monitor-replication). |

> **Good to know:** some metrics are registered but never updated, so they always read zero or are absent: `wslvault_auth_attempts_total`, `wslvault_policy_evaluations_total`, `wslvault_key_operations_total`, `wslvault_lease_operations_total`, `wslvault_active_leases`, `wslvault_secret_versions_total`, `wslvault_encryption_operations_total`, `wslvault_encryption_duration_seconds`, `wslvault_grpc_requests_total`, `wslvault_grpc_request_duration_seconds` and every `wslvault_ha_*` metric. Don't alert on them. The example rules in `deploy/monitoring/prometheus/alerts/` use the `wslvault_ha_*` metrics, and `WSLVaultNoLeader` fires permanently; review those rules before you load them.

### Health checks

Each service answers its probes on its HTTP port:

| Services | Liveness | Readiness |
|---|---|---|
| crypto-service, identity-service, secret-engine | `/healthz` | `/readyz` |
| policy-engine, region-health, replication-agent, transit-engine | `/health` | `/ready` |
| audit-service, lease-manager, mcp-server, pki-engine, sync-scheduler | `/health` | `/health` |

The metrics server on port 9090 also answers `/health`.

These say a process is running, not that WSLVault works:

- crypto-service's `/readyz` answers `200` while sealed. Watch `/v1/sys/seal-status` instead.
- secret-engine's `/healthz` and `/readyz` are on the edge Ingress, and always answer `200`. With `replicationAgent.publishPeerEndpoint` set, the edge also serves replication-agent's `/health`.
- `/v1/sys/health` exists for Vault clients and returns fixed values.

For an end-to-end check, give a monitoring job its own API key with a read-only policy on one canary secret, and have it sign in and read that secret on a schedule.

## Hardening checklist

- [ ] **Keys in an external Secret.** `secrets.existingSecret`, created outside Helm, with access limited to the people who need it. A copy of it is stored safely apart from the database backups.
- [ ] **Internal token set and enforced.** `internal-token` is in the Secret and `internalAuth.enforce` is `true`. To switch it on in a running installation without refusing calls while pods roll: deploy with `enforce: false`, check that `wslvault_internal_calls_unverified_total` stays flat, then deploy with `true`. The runbook, including rotation, is in [deploy/gitops/README.md](https://github.com/bwalia/wslvault/blob/main/deploy/gitops/README.md).
- [ ] **NetworkPolicies on** (`networkPolicies.enabled: true`). They are what keeps the internal ports private.
- [ ] **Bootstrap token removed** after the first administrator exists.
- [ ] **Per-tenant signing keys on.** identity-service logs `per-tenant token signing keys enabled` at start-up. The chart sets the two variables this needs (`DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT`). Tokens are then signed with Ed25519. HS256 tokens signed with `jwt-secret` are still accepted for ordinary (not administrative) tokens, so protect `jwt-secret` as a signing key.
- [ ] **Few superusers, all with MFA.** Superuser keys always require MFA. Platform administrator keys should too.
- [ ] **`identityService.adminPolicy` left empty**, which means `wslvault:platform-admin`. Never set it to `admin` or `root`: tenants use those names for their own administrators.
- [ ] **Operator token set on crypto-service**, so that sealing needs it (see [Seal and unseal](#seal-and-unseal)).
- [ ] **`VAULT_TRUST_GATEWAY_HEADERS` not set.** The chart never sets it. When `true`, services take the tenant and policies from request headers instead of the signed token.
- [ ] **`replicationAgent.publishPeerEndpoint: false`** unless you run more than one region.
- [ ] **`global.trustedProxyCidrs`** lists only proxies that append the address they received a request from to `X-Forwarded-For`, or stays empty.
- [ ] **`postgresql.appRole.username` left empty** for now. Row-level security policies exist but are not enforced, and connecting the services as the restricted role is not yet safe: the token revocation check fails open under it.
- [ ] **Image tag pinned** to a release.
- [ ] **Rate limits at the ingress.** WSLVault stores a per-key `rate_limit_per_minute` and `path_prefixes`, but enforces neither. Restrict keys with policies, and rate-limit at the ingress.
- [ ] **No reliance on `VAULT_GATEWAY_SECRET`.** The check it enables does nothing while it is unset, and the chart leaves it unset.

[Security](/docs/security) describes what each of these protects against, and the known limitations.
