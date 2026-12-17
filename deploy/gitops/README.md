# deploy/gitops: region configuration for the wslvault mesh

This directory holds the **Helm values** for the two production regions and
for the INT, TEST and ACC environments, plus validation for them. All of them
are deployed by **Ring Promoter**, not by Argo CD. See
[`deploy/ring-promoter/README.md`](../ring-promoter/README.md) for the release
pipeline.

```
deploy/gitops/
├── regions/
│   ├── region-a.values.yaml  k3s1 / ns wslvault      (ring prod, first)
│   └── region-b.values.yaml  k3s1 / ns wslvault-b    (ring prod, second)
├── environments/
│   ├── int.values.yaml       k3s1 / ns wslvault-int  (ring int, see below)
│   ├── test.values.yaml      k3s1 / ns wslvault-test (ring test)
│   └── acc.values.yaml       k3s1 / ns wslvault-acc  (ring acc)
├── applicationset.yaml       Argo CD manifests: NOT applied, see below
├── appproject.yaml           〃
└── bootstrap/root-app.yaml   〃
```

## How a release is deployed

Every environment is a plain Helm release named `wslvault`. Ring Promoter rolls
a release through four rings, like every other app on k3s1:

| Ring | Deploys | Next step |
|---|---|---|
| `int` | INT (`wslvault-int`) | promotes itself to `test` once healthy |
| `test` | TEST (`wslvault-test`) | promotes itself to `acc` once healthy |
| `acc` | ACC (`wslvault-acc`) | promoted to `prod` by hand, with Ring Promoter's production password |
| `prod` | region-a (`wslvault`), then region-b (`wslvault-b`) | |

1. A release tag `vX.Y.Z` is seeded into the `int` ring. The CI `auto-tag` job
   does this, or you can seed manually, as `deploy/ring-promoter/README.md`
   shows.
2. A Ring Promoter Job clones `bwalia/wslvault` **at that tag**. It runs the
   release's migrations Job and waits for it, then runs
   `helm upgrade --install` against `deploy/helm/wslvault` with that ring's
   values file, every image tag overridden with the release version. Then it
   checks that every WSLVault image in the namespace runs that version.
3. For `prod` the Job does this for region-a, and only then for region-b. A
   release that fails in region-a never reaches region-b.
4. Each ring is healthy once `/api/version` on its host reports the tag just
   deployed, so every card in Ring Promoter shows the tag it runs.

The Job refuses:

- anything but a `vX.Y.Z` tag;
- any release older than v1.0.60, the oldest any environment runs (a
  replication-agent older than v1.0.40 breaks replication once migration 040
  is applied);
- any release that lacks a migration the namespace has applied, a rollback
  included. Code older than its database is never deployed: roll forward
  instead. The Job reads this from the namespace's `wslvault-migrations-*`
  ConfigMaps, which list every migration of the releases that ran there, or
  tried to (below). In `prod` both regions are checked before either is
  touched.

**Rollback.** Ring Promoter's Rollback, manual or automatic, redeploys the
ring's previous version **without** asking for the production password; in
`prod` it redeploys both regions. Across a release that added a migration the
Job refuses it, as above. If a `prod` deploy fails part-way (region-a upgraded
and region-b not, or region-a's upgrade failed), **do not press Rollback**:
fix the cause and promote the same tag from `acc` again. The Job can be re-run:
it reuses a migrations Job that already exists and upgrades each region again.

Consequences worth knowing:

- **A values change reaches production only with the next release tag.**
  Merging to `main` changes nothing on the cluster, because the Job clones the
  tag, not `main`.
- **Nothing reverts manual changes.** There is no Argo `selfHeal`. A
  `kubectl edit` or an out-of-band `helm upgrade` stays until the next Ring
  Promoter deploy overwrites it.
- **Image tags in the values files are overridden** by the release version at
  deploy time. Bumping them by hand does not pin anything.
- **Migrations run before the upgrade.** The deploy creates the release's
  migrations Job (the chart's own, which `helm upgrade` then adopts) and waits
  up to 10 minutes for it before any pod is replaced. Running it first keeps
  the new pods from taking the CPU the Job's pod needs on a full node. New pods
  also wait for every migration in their `wait-for-migrations` init container,
  and the old pods keep serving meanwhile. So:
  - A migration that runs longer than 10 minutes fails the deploy before
    anything is upgraded. The Job keeps running in the cluster, and
    redeploying the same tag waits for it again.
  - A failed Job (6 retries) fails the deploy, and redeploying the same tag
    does not re-run it: the Job keeps its name until its SQL or the region
    roster changes. Fix the cause, delete the Job, then redeploy:
    `kubectl -n <namespace> delete job -l app.kubernetes.io/name=migrations,app.kubernetes.io/instance=wslvault`.
  - A release whose migrations Job failed leaves its ConfigMap behind, so
    every release lacking one of its migrations is refused, the one still
    running included. To give that release up instead, check that none of its
    new migrations is in `system.schema_migrations`, then delete both:
    `kubectl -n <namespace> delete job,configmap wslvault-migrations-<hash>`.
  - After restoring the database to a point before the newest migration, a
    pod that restarts waits in the same way: delete the Job and redeploy.
  - `kubectl -n <namespace> logs <pod> -c wait-for-migrations` says what it
    is waiting for, such as the migrations still missing.

Check what is running:

```bash
export KUBECONFIG=~/.kube/k3s1.yaml
helm -n wslvault   list
helm -n wslvault-b list
helm -n wslvault-int list
kubectl -n wslvault get deploy \
  -o 'custom-columns=NAME:.metadata.name,IMAGE:.spec.template.spec.containers[0].image'
```

## Changing a region

Edit its values file, run the validation, and open a PR. The change ships with
the next release tag.

```bash
./scripts/validate-gitops.sh
```

This needs `helm` and `python3` **with PyYAML**. Without PyYAML, several checks
die with `ModuleNotFoundError` and the script reports "GitOps validation
failed" even though nothing is wrong. `kubeconform` is used when installed. A
throwaway venv works:

```bash
python3 -m venv /tmp/gitops-venv && /tmp/gitops-venv/bin/pip install -q pyyaml
PATH=/tmp/gitops-venv/bin:$PATH ./scripts/validate-gitops.sh
```

The script checks the invariants that fail silently when broken:

- every region in `applicationset.yaml` has a values file and vice versa
  (the ApplicationSet is still used as the region roster)
- regions do not share a namespace
- all regions carry an **identical** peer roster. A half-updated roster gives
  one-directional replication with no error anywhere.
- all regions read key material from the **same** Secret. Different keys mean
  replicated ciphertext never decrypts.
- the chart's vendored SQL still matches `storage/postgres/init/`
- no region renders placeholder key material
- every region renders and lints, and pins the same images
- every workload with a database carries its region's `REGION_ID`

`.github/workflows/gitops-validate.yml` runs the same script on PRs, but that
workflow is disabled on GitHub (since 2026-10-25; CI itself runs). Run it
locally until it is re-enabled.

## INT, TEST and ACC

INT, TEST and ACC (`environments/<env>.values.yaml`, namespace
`wslvault-<env>`) are where a release runs before production, served at
https://int-vault.workstation.co.uk, https://test-vault.workstation.co.uk and
https://acc-vault.workstation.co.uk. Their DNS records and edge vhosts come
from `.github/wslproxy/data/`, applied by `.github/workflows/edge.yml`.

Each is a single region on the edge node vps003, with its own PostgreSQL, its
own keys and no peers: nothing replicates between them or with production, and
their keys cannot decrypt production data. That is why they live outside
`regions/`: the roster, shared-Secret and image checks apply to the production
mesh only. Every check on rendered manifests covers them.

Their Secrets (`wslvault-mesh-keys`, `wslvault-db-auth`) are created by hand in
each namespace, never in Git; the values files list their keys. Generate fresh
ones for each environment and never copy another's.

To add one:

1. Create the namespace and its two Secrets.
2. Add its RoleBinding to `deploy/ring-promoter/rbac.yaml` and apply it.
3. Add its values file, its vhost and rules under `.github/wslproxy/data/`, and
   its ring in `deploy/ring-promoter/wslvault.yaml` (and in Ring Promoter's
   ConfigMap, `bwalia/ring-promoter` `deploy/k8s/configmap.yaml`).
4. Install it once by hand, the way the Ring Promoter Job does. Ring
   Promoter upgrades it from then on, but only with a release that contains
   its values file: the Job refuses the others. To install a release from
   before the file existed, check out that release and pass the file from
   `main` instead, e.g. `-f /tmp/$env.values.yaml`.

```bash
export KUBECONFIG=~/.kube/k3s1.yaml
env=test ver=v1.0.N
helm upgrade --install wslvault ./deploy/helm/wslvault -n wslvault-$env \
  -f deploy/gitops/environments/$env.values.yaml \
  --set global.imageTag=$ver --set ui.image.tag=$ver \
  --set identityService.image.tag=$ver --set regionHealth.image.tag=$ver \
  --set secretEngine.image.tag=$ver --set policyEngine.image.tag=$ver \
  --set transitEngine.image.tag=$ver --set auditService.image.tag=$ver \
  --set pkiEngine.image.tag=$ver --set mcpServer.image.tag=$ver \
  --set cryptoService.image.tag=$ver --set replicationAgent.image.tag=$ver \
  --wait --timeout 15m
```

## Adding a region

See `docs/ha-two-region.md` §6, but note that its Argo steps do not apply. You
need:

- a new values file,
- a matching element in `applicationset.yaml` (for the validation roster),
- the new peer appended to the roster in **every** region's values file,
- the region added to the `prod` branch of the Job in
  `deploy/ring-promoter/wslvault.yaml` (and in Ring Promoter's ConfigMap),
  in the order it should be upgraded,
- a RoleBinding for its namespace in `deploy/ring-promoter/rbac.yaml`.

## About the Argo CD manifests

`bootstrap/root-app.yaml`, `appproject.yaml` and `applicationset.yaml`
describe a GitOps setup that was designed but **never applied**. k3s1 has no
`wslvault*` Application, ApplicationSet or AppProject.

**Do not apply `root-app.yaml` while Ring Promoter deploys these regions.**
Argo would track `main` with `selfHeal: true`, while Ring Promoter deploys
release tags. The two controllers would fight over the same objects: Argo
would revert every Ring Promoter rollout, and Ring Promoter would overwrite
Argo's sync. Moving to Argo means removing the Ring Promoter app (and its
`ring-deploy-job` RoleBindings) in the same change.

## What is deliberately not in Git

The mesh key material (`wslvault-mesh-keys`: root key, JWT secret, PKI root
key, replication peer token, audit signing key). Values files reference it by
name only; it is installed with `scripts/wslvault-mesh-keys.sh`. The
`ignoreDifferences` block in the ApplicationSet stops Argo from trying to
reconcile Secret contents.

### Two optional keys in the same Secret

Because every region's values file sets `secrets.existingSecret:
wslvault-mesh-keys`, the chart stops rendering its own per-purpose Secrets and
resolves *all* key lookups against that one Secret — including two that are
deployment config rather than mesh material:

| Key | Env var | Absent means |
|-----|---------|--------------|
| `smtp-password` | `SMTP_PASSWORD` | identity-service connects to the SMTP relay **unauthenticated**; Gmail rejects the send, so invitations are created but no email arrives |
| `admin-token` | `VAULT_ADMIN_TOKEN` | the bootstrap path is off — the only way to mint an API key is a JWT already carrying the platform-admin policy |

Both `secretKeyRef`s are `optional: true`, so a missing key starts the pod
normally and fails only at use. Neither is generated by the script; set them on
a first install, or add them later with a merge patch:

```bash
kubectl -n wslvault patch secret wslvault-mesh-keys --type merge \
  -p "{\"data\":{\"smtp-password\":\"$(printf %s 'APP_PASSWORD' | base64 | tr -d '\n')\"}}"
kubectl -n wslvault rollout restart deploy/wslvault-identity-service
```

The restart is required: `secretKeyRef` env is read once at pod start.

For Gmail this must be an **app password** (2-Step Verification on), entered
without the spaces Google displays it with. An account password is rejected
with SMTP 535.

`apply_secret` in the script carries both keys forward from whatever the
namespace already holds, so re-running `adopt`/`create`/`copy-from` no longer
wipes them; `SMTP_PASSWORD` and `VAULT_ADMIN_TOKEN` in the environment seed a
first value. Note that `copy-from` does *not* propagate them to the joining
region — it preserves the target's own, so set them per namespace. The same
holds for `internal-token` and `internal-token-secondary` (next section).

## Internal service token

Services authenticate their gRPC calls to each other with the `internal-token`
key of `wslvault-mesh-keys` (`VAULT_INTERNAL_TOKEN`). While it is absent, the
gRPC ports (crypto `Decrypt` among them) accept anything that can reach them.
It is per region, not mesh material: gRPC never crosses regions.

**Before the first deploy of a release with `internalAuth`**, check whether a
region already has a token added by hand:

```bash
kubectl -n wslvault get secret wslvault-mesh-keys -o jsonpath='{.data.internal-token}' | wc -c
```

`0` means none, and the region values' `internalAuth.enforce: false` changes
nothing. Anything else depends on the release the region runs:

```bash
kubectl -n wslvault get deploy wslvault-crypto-service -o jsonpath='{.spec.template.spec.containers[0].image}'
```

- **v1.0.36 or later**: its services enforce the token today. Set
  `internalAuth.enforce: true` in that region's values first, or the deploy
  switches enforcement off.
- **Older**: its services ignore the token. Keep `enforce: false`: with `true`,
  the first new pods would refuse the old ones, which send nothing. After the
  deploy, carry on from step 2 of "Switching it on" (`enable` refuses, as the
  token exists).

Pods read the token only when they start, and a server that has it refuses a
client that doesn't yet. So it changes in steps:
`./scripts/wslvault-mesh-keys.sh internal-token wslvault <step>`. Each step
writes the Secret, restarts the deployments that carry the token, and waits
(up to `INTERNAL_TOKEN_WAIT`, 900 s) until every pod from before it is gone.
Between two steps every pod, old or new, shares a token that one sends and the
other accepts; pods two steps apart may not, so a step refuses to start while
a pod from before the last one remains. `check` says whether one may start.
Steps also refuse to run out of order, and while any pod runs a release
without `internalAuth`.

If a step stops waiting, it has still written the Secret: find out why the
rollout is stuck, then run `check` until it passes. Do the same in
`wslvault-b`. The regions don't need to move together.

**Switching it on** (once per region):

1. `enable`. `internalAuth.enforce` is `false` in the region values, so
   services now send the token but still accept calls without it (the script
   refuses to enable while any pod enforces).
2. Check that every call carries it: `wslvault_internal_calls_unverified_total`
   stops rising on the gRPC servers (crypto, identity, policy, lease, audit).
   With Prometheus, `increase(wslvault_internal_calls_unverified_total[30m])`
   is 0 for each of them once `enable` is 30 minutes old. Without it,
   port-forward each of those pods' port 9090 and read `/metrics` twice, a
   while apart. A count still rising means something outside this chart calls
   those ports; find it before step 3.
3. Once `check` passes (`enable` stops waiting after 15 minutes), set
   `internalAuth.enforce: true` in the region's values file and ship it as a
   normal values change. That deploy rolls the pods by itself.

**Rotating it:**

1. `rotate-begin` adds `internal-token-secondary`, a new token that services
   accept but don't send yet.
2. `rotate-swap` makes the new token `internal-token` and the old one
   `internal-token-secondary`, so services send the new one and still accept
   the old.
3. `rotate-end` removes the old token.

**If calls are refused:** `stop-enforcing` sets
`VAULT_INTERNAL_TOKEN_ENFORCE=false` on the token deployments and waits until
every pod that enforced has gone; then every call is accepted again. It runs
in any state, mid-rotation included, but refuses pods of a release without
`internalAuth`, which ignore the switch. Set `internalAuth.enforce: false` in the region values
too, or the next deploy switches it back on. Never delete `internal-token` to
switch it off: pods that still hold it refuse the calls of pods that restart
without it.

**Rolling back** the chart once the region has a token: to v1.0.36 or later
is safe once `check` passes, since every pod then sends `internal-token`. But
those releases enforce whenever a token is set, whatever
`internalAuth.enforce` says, so a caller from outside the chart that step 2
has not cleared is refused. Before v1.0.36, services send no token at all: run
`stop-enforcing` first, and roll back once it has finished.

A Secret managed by an external secret manager instead of the script takes the
same steps in the same order by changing the same two keys. After each change,
restart the token deployments (or set `internalAuth.revision` to a new value,
so the deploy rolls them) and wait for every old pod to go before the next. A
token set in values (`secrets.internalToken`, `secrets.internalTokenSecondary`)
rolls the pods by itself.
