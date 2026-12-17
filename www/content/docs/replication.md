# Multi-region replication

How to run WSLVault in two regions that replicate to each other: the topology, what replicates and what doesn't, how conflicting writes are resolved, and how to monitor, repair and upgrade replication. It is for operators, and assumes you can already run one region as described in [Operations](/docs/operations).

## How it works

Each region is a complete WSLVault release, with its own PostgreSQL database. Both regions accept reads and writes.

```text
Region A  (vault-a.example.com)              Region B  (vault-b.example.com)
  services -> PostgreSQL A, with outbox        services -> PostgreSQL B, with outbox
  replication-agent A  ---- reads B's outbox ---->  replication-agent B
  replication-agent A  <---- reads A's outbox ----  replication-agent B

Clients use vault.example.com, which DNS points at one region at a time.
```

- **The outbox.** When a service writes something that replicates, the same database transaction adds an event to the region's outbox, `system.replication_events`. From v1.0.66 the outbox keeps events for 14 days once every peer has read them (see [Outbox retention](#outbox-retention)).
- **Pulling.** Each region's replication-agent asks every peer for new events at `GET <peer>/v1/replication/events`, every 500 ms (`replicationAgent.pollIntervalMs`), up to 100 events at a time (`replicationAgent.batchSize`). It authenticates with the shared peer token.
- **Applying.** The agent applies each event to its own database, using the conflict rules below. An event that can't be applied yet is parked and retried.
- **Health.** Each region's region-health checks every peer's `/health` every 10 seconds, and reports the result at `/v1/sys/regions`.

Each region has its own hostname, which peers and operators use. A shared hostname, which clients use, points at whichever region should take traffic.

## Set up two regions

### 1. Share the key material

Both regions must hold byte-identical values for:

- `root-key`. Data keys travel between regions wrapped under the root key, and each region unwraps them with its own copy. With different root keys, replication looks healthy but replicated secrets can't be read.
- `replication-peer-token`. Each region presents it to the other.

Keep `jwt-secret`, `pki-root-key` and `audit-signing-key` identical too, as the repository's tooling does. `internal-token` is per region.

So create the key Secret once, in region A (as in [Operations](/docs/operations#2-create-the-secrets)), and copy the five shared keys to region B. Give region B an `internal-token` of its own. Create region B's database Secret as in [Operations](/docs/operations#2-create-the-secrets), with passwords of its own.

If one kubeconfig reaches both regions' namespaces, [`scripts/wslvault-mesh-keys.sh`](https://github.com/bwalia/wslvault/blob/main/scripts/wslvault-mesh-keys.sh) copies the keys without printing any. It works on the Secret named by `SECRET_NAME` (default `wslvault-mesh-keys`), so point it at `wslvault-keys`. Copy region A's keys to the other namespaces, then compare them:

```bash
export NAMESPACES="wslvault wslvault-b" SECRET_NAME=wslvault-keys
./scripts/wslvault-mesh-keys.sh copy-from wslvault
./scripts/wslvault-mesh-keys.sh verify
```

What the script does to the Secret:

- `copy-from` writes the five shared keys (`root-key`, `jwt-secret`, `pki-root-key`, `replication-peer-token` and `audit-signing-key`) into the Secret in every other namespace, together with that namespace's own `internal-token`, `internal-token-secondary`, `admin-token` and `smtp-password`. If `VAULT_ADMIN_TOKEN` or `SMTP_PASSWORD` is set in your shell, it writes that value instead, so unset them first. In a new region these four are empty.
- `verify` compares the shared keys by fingerprint.
- `create` generates new shared keys in every namespace. Never use it if any region already holds data: a new root key makes that data unreadable. Use `copy-from`.

If the regions are in separate clusters, copy the five keys between your two kubectl contexts instead. Nothing is printed:

```bash
kubectl --context region-a -n wslvault get secret wslvault-keys -o json \
  | jq '{apiVersion, kind, type, metadata: {name: .metadata.name}, data: (.data | with_entries(select(.key | IN("root-key","jwt-secret","pki-root-key","replication-peer-token","audit-signing-key"))))}' \
  | kubectl --context region-b -n wslvault apply -f -
```

Then give region B its own internal token. This is for the one-cluster layout above; with separate clusters, use `--context region-b -n wslvault`:

```bash
kubectl -n wslvault-b patch secret wslvault-keys --type=merge \
  -p "{\"stringData\":{\"internal-token\":\"$(openssl rand -hex 32)\"}}"
```

### 2. Write each region's values

Start from the single-region values file in [Operations](/docs/operations#3-write-a-values-file) and add the region settings. Region A:

```yaml
global:
  region:
    id: region-a
    displayName: Region A
    endpoint: https://vault-a.example.com
    peers:
      - id: region-a
        displayName: Region A
        replicationUrl: https://vault-a.example.com
      - id: region-b
        displayName: Region B
        replicationUrl: https://vault-b.example.com

edgeIngress:
  host: vault.example.com          # the shared hostname, currently on region A
  extraHosts:
    - vault-a.example.com          # region A's own hostname
  tls:
    secretName: vault-a-tls
    hosts:
      - vault.example.com
      - vault-a.example.com

ui:
  host: console-a.vault.example.com
  extraHosts:
    - console.vault.example.com    # the shared console hostname, currently on region A
  tls:
    secretName: console-a-tls

identityService:
  publicUrl: https://console-a.vault.example.com

replicationAgent:
  publishPeerEndpoint: true

secrets:
  existingSecret: wslvault-keys
```

Region B:

```yaml
global:
  region:
    id: region-b
    displayName: Region B
    endpoint: https://vault-b.example.com
    peers:
      - id: region-a
        displayName: Region A
        replicationUrl: https://vault-a.example.com
      - id: region-b
        displayName: Region B
        replicationUrl: https://vault-b.example.com

edgeIngress:
  host: vault-b.example.com
  tls:
    secretName: vault-b-tls
    hosts:
      - vault-b.example.com

ui:
  host: console-b.vault.example.com
  tls:
    secretName: console-b-tls

identityService:
  publicUrl: https://console-b.vault.example.com

replicationAgent:
  publishPeerEndpoint: true

secrets:
  existingSecret: wslvault-keys
```

What these settings do:

- **`id`** is stamped on every event the region produces. Choose it once: changing it on a live region orphans its replication state.
- **`peers`** is the full list, identical in every region; the chart ignores the entry for the local region.
- **`endpoint`** is the region's own hostname, never the shared one, which moves.
- **`replicationUrl`** is a peer's base URL. The agent appends `/v1/replication/events`, and region-health checks `<replicationUrl>/health`.
- **`publishPeerEndpoint: true`** adds `/v1/replication` and `/health` to the edge Ingress, routed to replication-agent. Leave it `false` in a single region.
- **Hostnames.** Each region has its own API and console hostnames. A shared hostname (`vault.example.com`, `console.vault.example.com`) is claimed by one region at a time, in its `extraHosts` or `host`; see [Failover](#failover).
- **`publicUrl`** is the start of invitation links. Invitations don't replicate, so each region's links must lead to its own console.

The NetworkPolicies let replication-agent and region-health reach peers on ports 443 and 80 (`networkPolicies.crossRegionEgressPorts`), at public addresses only: private ranges such as `10.0.0.0/8` are excluded. If your regions reach each other over a private network, add an egress NetworkPolicy of your own.

### 3. Seed a new region

Replication can't fill a new region. Each region's outbox holds only its own writes, and only those of the last 14 days. So if region A already holds data, copy its database to region B before B replicates:

1. Install region B with its values file, but with `replicationAgent.publishPeerEndpoint: false`, so that region A can't read from B yet.
2. Take a `pg_dump` of region A (see [Backups](/docs/operations#backups)).
3. Restore it into region B, following the restore steps in [Backups](/docs/operations#backups). They include `SELECT system.rebaseline_outbox();` in B, which is required. After their step 4, and before B's services start again, also run this in B, the same way as their step 4:

   ```sql
   DELETE FROM system.tenant_signing_keys;

   UPDATE shared.secrets
   SET secret_type = 'STALE_TTL',
       rotation_interval_seconds = NULL,
       webhook_url = NULL,
       next_rotation_at = NULL,
       rotation_failures = 0,
       rotation_failed_at = NULL
   WHERE secret_type = 'ROTATION_REQUIRED';
   ```

   The `DELETE` removes the token signing keys copied from A. B's identity-service creates keys of its own, for each tenant and for superuser tokens, the first time it signs one. The `UPDATE` clears B's copy of the secret rotation schedules, as `DELETE /v1/secret/rotation-schedule/<path>` does for one secret. It sends nothing to A and doesn't change the secrets' write times.
4. Set `publishPeerEndpoint: true` in B's values, and deploy B again.

Region B then reads region A's outbox from the start, and events the dump already holds arrive again under the conflict rules below. If A's outbox had already been pruned, either region may halt replication from the other straight away, with a reason that names a position. Set the cursor as the reason says (see [Halted replication](#halted-replication)). Nothing is lost: the pruned events are more than 14 days old, and the dump holds them.

The copy also gives B A's per-region state as of the dump: rotation schedules, invitations, quotas, leases, transit keys, certificate authorities and the audit log. From then on, each region's copy changes on its own. Rotation schedules are the ones to clear in one region, as step 3 does: with a schedule in both regions, both send reminders and both run automated rotations. B's region list (`system.regions`) starts as A's too; the migrations Job and region-health correct it once B runs.

A region with no data yet needs no seeding.

### 4. Deploy and check

Install or upgrade each region with its values file, as in [Operations](/docs/operations#4-install). Then check that each region's replication API refuses callers without the peer token:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://vault-a.example.com/v1/replication/events?source_region=check"
```

`401` is right. `503` means that region has no peer token, so it serves no peer and doesn't replicate. If you ever get `200`, set `publishPeerEndpoint: false` at once: the outbox holds encrypted secrets, policy documents and the tenant list.

Then ask a region for the regions' status, with a platform administrator's token issued by that same region:

```bash
curl -s https://vault-a.example.com/v1/sys/regions -H "Authorization: Bearer $VAULT_TOKEN" | jq
```

```json
[
  {
    "id": "region-a",
    "display_name": "Region A",
    "endpoint": "https://vault-a.example.com",
    "status": "active",
    "is_local": true,
    "replication_lag_ms": 0,
    "last_seen": "2026-12-17T10:00:00Z",
    "metadata": {}
  },
  {
    "id": "region-b",
    "display_name": "Region B",
    "endpoint": "https://vault-b.example.com",
    "status": "active",
    "is_local": false,
    "replication_lag_ms": 42,
    "last_seen": "2026-12-17T10:00:00Z",
    "metadata": {}
  }
]
```

A peer is `active` while its `/health` answers, `degraded` after one failed check and `offline` after three in a row. Despite its name, `replication_lag_ms` here is the round-trip time of the last health check. For the real lag, use the metrics in [Monitor replication](#monitor-replication).

Finally, write a secret through one region's hostname and read it through the other's, signing in to each region separately (see the next section).

## Sign in to the region you call

Each region signs tokens with its own per-tenant signing keys, and its services check tokens against that region's keys only. Signing keys don't replicate, so a token issued by region A is refused by region B.

A region seeded from a copy of another's database starts with that region's signing keys, including the system key that signs superuser tokens. Step 3 of [Seed a new region](#3-seed-a-new-region) deletes them. If they are kept, a token issued by either region is accepted by both, and a token revoked in one region stays valid in the other until it expires, because the list of revoked tokens doesn't replicate.

API keys do replicate, so the same API key signs in to either region. Clients should sign in to the region they talk to, and sign in again when the shared hostname moves to another region.

## What replicates

| Data | Notes |
|---|---|
| Secrets: values, versions, deletes and destroys | Ciphertext travels as it is, with the id of its data key. Confirmed rotations and rollbacks replicate as writes. Labels (environment and tags) set by a native write travel with it. |
| Data keys | Wrapped under the shared root key. |
| Policies, including deletes | A delete leaves a tombstone (migration 054). |
| Tenants, including deletion and erasure | With their kind, allowed environments, default environment and tags. |
| API keys | Their fields, revocation, `mfa_required`, superuser status and confirmed MFA enrollments, including the TOTP replay window and wrong-code lockout (migration 055). |
| Region promotions | From `POST /v1/sys/regions/<id>/promote`. |

## What doesn't replicate

Each region keeps its own:

- Token signing keys, and so tokens (see above), and the list of revoked tokens.
- Transit keys. Data encrypted with transit in one region can only be decrypted there.
- PKI: certificate authorities, roles and issued certificates.
- The audit log.
- Leases.
- Invitations and tenant quotas.
- Secret rotation schedules and their reminders. After a failover the other region sends no reminders; setting a schedule in both regions sends two.
- MFA enrollments still pending confirmation. An enrollment is confirmed in the region where it was started.

## How conflicts are resolved

Both regions accept writes, so the same item can change in both before either hears of the other.

**Last write wins, for secrets, policies and tenants.** Each event carries the time its write took the row's lock in its own region, and the later time wins. A replicated row keeps the time from its origin. Two writes to the same item in the same microsecond are rare. For a secret, both regions then keep the write from the region whose `id` sorts later. That needs replication-agent v1.0.68 or later, and `REGION_ID` set to the region's `id` on secret-engine and crypto-service, which the Helm chart does from v1.0.68. Without it (an older chart, or a deployment without the chart), their events name the region `default`, and a tie with such a write can leave the regions with different values. For a policy or tenant, each region takes the other's write, so the two keep different values until the next write to that item. A secret's time moves only when its current version changes, so rotation bookkeeping doesn't make it look newer.

**Deletes:**

- A policy delete leaves a tombstone, kept for good. A write from a peer that is no newer than the delete is dropped, ties included, however late it arrives. A newer write, or creating the policy again locally, replaces it.
- A tenant deletion is never undone by a peer, and erasing a tenant erases it in the peer too.
- A secret's soft delete and destroy don't change the secret's time. So a peer's write that is older than a local delete still lands, and makes the secret live again.

**Secret versions.** Each region numbers a secret's versions itself, so deletes and destroys name versions by id (migration 056). If a peer's delete names a version this region doesn't recognize, it is skipped, logged and counted in `vault_replication_version_refs_unmatched_total`; that version stays readable here.

**API keys.** A key's own fields (name, policies and so on) are last-write-wins on the time of their last edit. Revocation, `mfa_required`, superuser status and the MFA enrollment only ever move one way: a peer never undoes them. Between two different confirmed enrollments, the first confirmed wins. If a peer's key has a name that an active key already holds here, it is renamed `<name>-<first 8 characters of its id>` here, and gets its name back with a later event for the key once the name is free.

**MFA state.** A key's TOTP replay window and wrong-code lockout merge: the later step, and the larger failure count and lock, win. A correct code clears failures only if it came after them.

**Pending rotations.** While a rotation of a secret is pending, writes to that secret are refused with `409`, and replicated writes to it are parked until the rotation is confirmed or expires (24 hours by default).

**The `conflictStrategy` setting.** Leave `replicationAgent.conflictStrategy` at `last_write_wins`. `vector_clock` is ineffective: secret events carry no clock, so every peer write to a secret that already exists here falls through to the region-name tie-break. It applies only if the peer's `id` sorts after this region's: one region's writes always win, and the other's never apply. `manual` skips every conflicting event, with only a log line and a count in `vault_replication_conflicts_total`, and the regions stay different.

## Ordering and parked events

Events are read in the order their transactions started, and a region serves only events older than every transaction still running in its database. So a long-running transaction in one region holds back replication from it; `vault_replication_outbox_held_seconds` shows for how long.

An event can still arrive before one it depends on. An event that fails to apply is parked in `system.replication_parked`, together with every later event for the same item (secret, policy, key, tenant or data key), so one item's events always apply in order. The first is retried with a growing delay: 30 seconds times the number of attempts, at most an hour.

To see what is parked:

```sql
SELECT peer_region, entity, attempts, parked_at, error
FROM system.replication_parked
ORDER BY parked_at;
```

Most parked events clear on their own once what they depend on arrives. To give up on one, delete its row.

## Halted replication

Before serving events, a region checks that it still holds the last event the reader got from it. If it doesn't, because its database was restored from a backup or it lost its last commits in a failover, it answers `409`, and the reader halts replication from that peer: `halted_reason` is set in `system.region_sequences`, the agent logs an error, and `vault_replication_peer_halted` is `1`. Replication from the peer stays stopped until an operator acts, because carrying on could skip events.

To replay the peer's whole outbox, run this in the region that halted, naming the peer:

```sql
BEGIN;
DELETE FROM system.replication_parked WHERE peer_region = 'region-b';
UPDATE system.region_sequences
SET sequence = 0,
    cursor_txid = NULL,
    cursor_seq = NULL,
    cursor_event_id = NULL,
    halted_reason = NULL
WHERE region_id = 'region-b';
COMMIT;
```

The replayed events go through the same conflict rules as before.

**If the peer has pruned its outbox** (v1.0.66 or later), it refuses a replay from the start with `409`, and replication halts again. `halted_reason` then names the position the peer has pruned up to. To resume from there, put the values it names into the peer's row:

```sql
UPDATE system.region_sequences
SET cursor_txid = '<txid>', cursor_seq = <seq>, cursor_event_id = '<id>', halted_reason = NULL
WHERE region_id = '<peer>';
```

That skips the pruned events. To lose nothing, rebuild the region from a copy of the peer's database instead, as in [Seed a new region](#3-seed-a-new-region).

**After restoring a region from `pg_dump`**, first run this in the restored database:

```sql
SELECT system.rebaseline_outbox();
```

Its outbox records the transaction ids of the old database, and until you run this the restored region refuses to serve its outbox (`503`). Then reset any peer that halted, as above.

A dump taken before migration 057 has no such function: step 4 of the restore in [Backups](/docs/operations#backups) says what to run instead. Never run `UPDATE system.replication_events SET txid = '1';` on a database where 057 has run: it leaves the outbox's pruning mark behind, and the region then refuses every peer with `503`. If you did, run `SELECT system.rebaseline_outbox();` afterwards, which repairs it.

## Outbox retention

From v1.0.66 (migration 057), each region prunes its outbox. Earlier releases keep every event.

- Every 10 minutes, the leading replication-agent deletes events older than 14 days that every peer has read. It works in batches of 1,000, for at most 3 minutes per run. The first run comes 10 minutes after the agent starts.
- The newest deleted event stays as a stub that marks where the outbox was pruned to.
- Each peer's position is recorded when it polls. A peer whose position hasn't moved for 14 days no longer holds pruning back: the outbox can then be pruned past it, and it halts when it returns. `vault_replication_peer_pruned_past` is `1` for such a peer.
- Destroying a secret version also removes its value from the outbox events that carry it.
- The first prune after an upgrade can delete a large backlog. The [release notes](/releases) for v1.0.66 show how to size it.

To retire a region, remove it from `global.region.peers` in every region and deploy, then delete its row in each remaining region:

```sql
DELETE FROM system.replication_peer_reads WHERE peer_region = 'region-c';
DELETE FROM system.regions WHERE id = 'region-c';
```

The second line takes it off the region list; the chart adds regions to it but never removes them. While a region is still configured as a peer, it gets its rows back, and holds pruning back for 14 days.

## Monitor replication

replication-agent serves its metrics at `/metrics` on port 8091.

| Metric | Labels | Watch for |
|---|---|---|
| `vault_replication_peer_halted` | `peer_region` | `1`: replication from that peer has stopped until you act. |
| `vault_replication_polls_total` | `peer_region` | Completed polls; it should keep rising. Flat means the peer is unreachable or refusing, replication from it is halted, or the agent has stopped. |
| `vault_replication_lag_ms` | `source_region`, `dest_region` | The age of the newest event in the last batch applied. It changes only when events arrive, so read it together with the polls counter. |
| `vault_replication_parked_events` | `peer_region` | Non-zero for long: an event that won't apply. |
| `vault_replication_outbox_held_seconds` | | How long a running transaction has held this region's outbox back. |
| `vault_replication_peer_held` | `peer_region` | `1`: this region holds a peer's stream at a tenant erasure until the peer's agent is upgraded. |
| `vault_replication_peer_unread_seconds` | `peer_region` | The age of the next event that peer has to read from this region; 0 when it is caught up. Over a day: the peer is falling behind, long before it is pruned past. |
| `vault_replication_peer_pruned_past` | `peer_region` | `1`: this region's outbox has been pruned past that peer's position, so the peer halts when it next asks. |
| `vault_replication_events_applied_total` | `region`, `status` | `status="failed"` rising. |
| `vault_replication_conflicts_total` | `region`, `resolution` | Conflicts, by outcome. |
| `vault_replication_version_refs_unmatched_total` | `source_region`, `event_type` | Rising steadily: the regions' secret histories differ. |

Example alerting rules:

```yaml
groups:
  - name: wslvault-replication
    rules:
      - alert: WSLVaultReplicationHalted
        expr: max by (peer_region) (vault_replication_peer_halted) == 1
        for: 1m
      - alert: WSLVaultReplicationNotPolling
        expr: sum by (peer_region) (rate(vault_replication_polls_total[5m])) == 0
        for: 5m
      - alert: WSLVaultReplicationParked
        expr: max by (peer_region) (vault_replication_parked_events) > 0
        for: 30m
      - alert: WSLVaultReplicationOutboxHeld
        expr: max(vault_replication_outbox_held_seconds) > 300
        for: 5m
      - alert: WSLVaultReplicationPeerHeld
        expr: max by (peer_region) (vault_replication_peer_held) == 1
        for: 15m
      - alert: WSLVaultReplicationPeerBehind
        expr: max by (peer_region) (vault_replication_peer_unread_seconds) > 86400
        for: 15m
      - alert: WSLVaultReplicationPeerPrunedPast
        expr: max by (peer_region) (vault_replication_peer_pruned_past) == 1
        for: 1m
```

Only the replica that leads sets `vault_replication_peer_halted` and `vault_replication_parked_events` (the chart runs two). A replica that has lost the lead keeps reporting the last values it set until it restarts, so a stale `1` can outlive the problem. Before acting on those alerts, check `system.region_sequences` and `system.replication_parked`, which are always current.

The last two rules need v1.0.66 or later. Until a peer has asked this region for events by position (every agent from v1.0.40 does), its row says it has read nothing, so `vault_replication_peer_unread_seconds` reports the age of the oldest event in the outbox and `WSLVaultReplicationPeerBehind` fires. Expect this for a peer that is down, halted, or still runs v1.0.39 or earlier.

To look at a region's position in each peer's stream:

```sql
SELECT region_id, sequence, cursor_txid, cursor_seq, halted_reason, updated_at
FROM system.region_sequences;
```

## Failover

WSLVault doesn't move traffic by itself. To send clients to the other region:

1. Add the shared hostnames to the surviving region's `edgeIngress.extraHosts` and `edgeIngress.tls.hosts`, and `ui.extraHosts`, and to its certificates. Then deploy.
2. Point the shared hostnames' DNS at the surviving region.
3. Optionally record the change with `POST /v1/sys/regions/<region-id>/promote` (platform administrator). It marks that region `active` in both regions' region lists and changes nothing else.

Only one region may claim a shared hostname. When the failed region comes back, remove the shared hostnames from its values before you deploy it.

Clients then sign in again, because tokens are per region.

Writes the failed region accepted but hadn't yet served stay there. When it comes back, they replicate and resolve by the rules above. If it comes back from a backup, or lost its last commits, the surviving region halts replication from it: follow [Halted replication](#halted-replication).

If the failed region was away for more than 14 days, the survivor has pruned its outbox past the failed region's position, and the failed region halts when it returns. Bring the failed region back without the shared hostnames and let the survivor read its outbox. The survivor's `vault_replication_peer_halted` for it stays `0` and its parked events clear, so the writes it accepted but hadn't served reach the survivor. Do this within 10 minutes of it starting: after that it prunes them. Then rebuild it from a copy of the survivor's database, as in [Seed a new region](#3-seed-a-new-region).

## Upgrade order

- Read the [release notes](/releases) of every release you are crossing. Their upgrade notes hold the rules for each one.
- Run the same release in both regions. Upgrade one region, check it, then upgrade the other straight away.
- **Migration 040 (from v1.0.35 or earlier).** Scale a region's replication-agent to zero just before you upgrade it. Once 040 has run, never run a replication-agent older than v1.0.40 in any region, not even to roll back: it can't store the data keys it receives, and secrets written under them become unreadable in that region.
- **Migration 044 (from v1.0.39 or earlier).** It renumbers every outbox event while holding the outbox's lock, and secret writes wait for it. Check the outbox's size first, with `SELECT count(*) FROM system.replication_events;`.
- **Migration 057 (v1.0.66).** Roll replication-agent forward in every region in the same window. An older agent can't apply events whose value was removed from the outbox, and parks them. And a peer reading from an older agent whose outbox was pruned halts.
- Each region runs its own migrations. To compare them, run this in each region:

  ```sql
  SELECT max(filename) FROM system.schema_migrations;
  ```

- Several guarantees hold only when both regions run them. Until then the older behavior applies between the two:
  - **Policy tombstones (054).** A region without them keeps none, so a peer's older write can bring a deleted policy back there.
  - **MFA state (055).** Between a region with it and one without, each keeps its own replay window and lockout.
  - **Version ids (056).** Versions written before both regions have it are matched by number and value instead.
- **Tenant erasure (051).** Don't erase a tenant until every region runs 051. A region holds an older peer's stream at the erasure (`vault_replication_peer_held`) until that peer is upgraded.
- **From a release before 048 (such as v1.0.34).** Once every region runs v1.0.60 or later, run `SELECT system.reannounce_tenants();` once in each region, so each tenant's kind, environments and tags reach the other.
- **Rolling back.** Avoid rolling replication-agent back: an older agent can't apply events it doesn't know. Rolling it back below v1.0.66 also stops pruning. If you rolled it back below 051 and forward again, run `SELECT system.reannounce_erasures();` in every region.

## Good to know

- The examples and tooling assume two regions. With three or more, a destroy from one region can reach a third region before the write it names, and that version then stays readable there.
- A TOTP code used in one region can be used once more in the other until the login's event arrives there.
- An MFA authenticator removed, or a superuser key demoted, by editing the database in one region comes back with the next event for that key from the other. Revoke the key and create a new one instead.
