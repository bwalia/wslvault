# Ring Promoter — WSLVault on k3s1

WSLVault is promoted through [Ring Promoter](https://rp.workstation.co.uk/)
(`workstation-ring-promoter` on k3s1), same pattern as JobShout.

There is **no Argo CD Application** for wslvault today. Every environment is a
Helm release, and Ring Promoter owns the rollout through four rings: CI seeds a
version tag into `int` (INT), which promotes itself to `test` (TEST) and `acc`
(ACC). `acc` → `prod` (both production regions) is by hand and needs Ring
Promoter's production password.

The live app config is the `wslvault` entry in `bwalia/ring-promoter`
`deploy/k8s/configmap.yaml`; a merge to that repo's `main` applies it and
restarts Ring Promoter. [`wslvault.yaml`](wslvault.yaml) is our copy: change
both together.

The marketing site at **https://www.wslvault.org/** is a separate RP app
(`wslvault-www`) that uses the **github** deployer to dispatch
`.github/workflows/pages.yml`.

| File | What it is |
|------|------------|
| [`wslvault.yaml`](wslvault.yaml) | HA vault app (`deployer: k8sjob`) |
| [`wslvault-www.yaml`](wslvault-www.yaml) | Marketing site app (`deployer: github`) |
| [`rbac.yaml`](rbac.yaml) | RoleBindings for `ring-deploy-job` in every namespace a ring deploys |

## One-time bootstrap on k3s1

```sh
export KUBECONFIG=~/.kube/k3s1.yaml
kubectl apply -f deploy/ring-promoter/rbac.yaml
```

Change the `wslvault` entry in `bwalia/ring-promoter` `deploy/k8s/configmap.yaml`
through a PR there: its deploy workflow applies the ConfigMap and rolls the pod.
A ConfigMap edited on the cluster alone is overwritten by that repo's next
deploy. **Do not** append `wslvault-www` until `RP_GITHUB_TOKEN` is
on the Secret — RP validates github-deployer apps at startup and CrashLoops
if that env is empty.

CI seeds the `int` ring only while the repo variable `CI_SEED_RING_PROMOTER`
is `true`. Set it only once Ring Promoter runs the config in
[`wslvault.yaml`](wslvault.yaml): seeding a different layout's `int` ring
deploys wherever that layout points it. After switching the config, seed
`int` once by hand (below), so every ring's card reflects a deploy made under
the new layout.

### GitHub token for www (required before registering `wslvault-www`)

`wslvault-www` uses the github deployer. The control-plane Secret must carry
a token that can `workflow_dispatch` on this repo **before** the app is in
the ConfigMap:

```sh
# Fine-grained PAT or GitHub App token: actions:write, contents:read on bwalia/wslvault
kubectl -n workstation-ring-promoter create secret generic ring-promoter \
  --from-literal=RP_API_TOKEN="$(kubectl -n workstation-ring-promoter get secret ring-promoter -o jsonpath='{.data.RP_API_TOKEN}' | base64 -d)" \
  --from-literal=RP_DB_DSN="$(kubectl -n workstation-ring-promoter get secret ring-promoter -o jsonpath='{.data.RP_DB_DSN}' | base64 -d)" \
  --from-literal=RP_GITHUB_TOKEN="<token>" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart deploy/ring-promoter -n workstation-ring-promoter
```

## Vault (`wslvault`)

1. Ring Promoter creates Job `rp-wslvault-<ring>-…` in `ring-exec`.
2. The Job refuses anything but a `vX.Y.Z` tag, any release older than
   v1.0.60, and any release that lacks a migration the namespace has already
   applied (a rollback included). See
   [`deploy/gitops/README.md`](../gitops/README.md#how-a-release-is-deployed),
   which also says what to do when a `prod` deploy fails part-way.
3. It clones `bwalia/wslvault` at `RP_VERSION`, runs the release's migrations
   Job and waits for it, then `helm upgrade --install`s `deploy/helm/wslvault`
   with the ring's values file, every image tag `--set` to `RP_VERSION`. Then
   it checks that every WSLVault image in the namespace runs that tag.
4. For `prod` it does that for region-a, then region-b; a failure in region-a
   stops it before region-b.
5. Health is `GET /api/version` on the ring's host, requiring the JSON
   `version` field to equal the tag, so each card shows the tag it runs.

| Ring | Namespace | Values | Health | Promotes onward |
|------|-----------|--------|--------|-----------------|
| `int` | `wslvault-int` | `environments/int.values.yaml` | `https://int-vault.workstation.co.uk/api/version` | yes, to `test` |
| `test` | `wslvault-test` | `environments/test.values.yaml` | `https://test-vault.workstation.co.uk/api/version` | yes, to `acc` |
| `acc` | `wslvault-acc` | `environments/acc.values.yaml` | `https://acc-vault.workstation.co.uk/api/version` | no: `prod` needs the production password |
| `prod` | `wslvault`, then `wslvault-b` | `regions/region-a.values.yaml`, `regions/region-b.values.yaml` | `https://vault-ha.workstation.co.uk/api/version` (region-b, upgraded last) | – |

## Marketing site (`wslvault-www`)

**Every push to `main`** also runs `.github/workflows/pages.yml` directly, so
https://www.wslvault.org/ stays current without waiting on Ring Promoter. The
footer shows the published version tag (exact git tag, else `git describe`,
else short SHA).

Ring Promoter path (optional / tracked in the RP UI):

1. Seed/promote dispatches `.github/workflows/pages.yml` with
   `DEPLOY_BRANCH=<version>` and `ENV=www`.
2. The workflow builds `www/`, writes `public/version.json` with that version,
   and publishes to GitHub Pages.
3. Health is `GET https://www.wslvault.org/version.json` with
   `health_version_field: version`.

| Ring | `target_env` | Health | Auto-promote |
|------|--------------|--------|--------------|
| `int` | `www` | `/version.json` | yes |
| `test` | `www` | `/version.json` | no |

There is a single live hostname; both rings deploy it. `int` auto-promotes to
`test` (the next consecutive ring — RP cannot skip to `prod`).

## CI

### Vault release tags

On every new release tag cut by `.github/workflows/ci.yml` (`auto-tag`), the
`seed-ring-promoter` job POSTs:

```http
POST https://rp.workstation.co.uk/api/apps/wslvault/seed?async=1
{"ring":"int","version":"v1.0.N"}
```

### www/ changes

`.github/workflows/seed-www-ring-promoter.yml` seeds `wslvault-www` int with
the commit SHA (or a dispatch input):

```http
POST https://rp.workstation.co.uk/api/apps/wslvault-www/seed?async=1
{"ring":"int","version":"<sha>"}
```

Repo secrets required:

| Secret | Purpose |
|--------|---------|
| `RP_API_TOKEN` | Bearer token for `rp.workstation.co.uk` |
| `RP_URL` | Optional override; defaults to `https://rp.workstation.co.uk` |

Cluster secret (www only): `RP_GITHUB_TOKEN` on `workstation-ring-promoter/ring-promoter`.

Manual seeds:

```sh
TOKEN=$(kubectl -n workstation-ring-promoter get secret ring-promoter \
  -o jsonpath='{.data.RP_API_TOKEN}' | base64 -d)
curl --fail -sS -X POST 'https://rp.workstation.co.uk/api/apps/wslvault/seed?async=1' \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ring":"int","version":"v1.0.N"}'
curl --fail -sS -X POST 'https://rp.workstation.co.uk/api/apps/wslvault-www/seed?async=1' \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ring":"int","version":"main"}'
```

Track: <https://rp.workstation.co.uk/?app=wslvault> ·
<https://rp.workstation.co.uk/?app=wslvault-www>
