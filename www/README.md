# WSLVault marketing site

The public site at **https://www.wslvault.org** (apex `wslvault.org` redirects to it).

A Next.js site. The landing page alone could be a static export, but the blog
(`/blogs`) and contact form (`/contact`) need a Node server: see
[Blog and contact form](#blog-and-contact-form). It is self-contained here in `www/` and shares nothing with the Rust
workspace or `ui/apps/vault-ui`.

## Local development

```bash
cd www
npm install
npm run dev              # http://localhost:3000
npm run build && npm start   # production build, as the k3s image runs it
npm test                     # docs Markdown checks and the blog unit tests
```

## Docs and release notes

- `/docs` and `/docs/<slug>` render `content/docs/<slug>.md` (`index.md` is `/docs`).
  The sidebar order, groups and titles live in `src/components/docs/nav.ts`; a new
  page needs both its file and an entry there, or the build fails.
- `/releases` renders the repository's root `CHANGELOG.md`.
- Markdown is GitHub-flavoured, with exactly one `# ` title; the first paragraph is
  the page description. Raw HTML is shown as text, never rendered. Link to other
  pages as `/docs/<slug>#<heading-id>`; a link to a missing docs page, or a
  relative link, fails the build.

The footer shows `NEXT_PUBLIC_SITE_VERSION` (defaults to `dev` locally). The
deploy workflow bakes `git describe` into it at image build time.

## Product tour

The landing page embeds a silent console walkthrough (`public/feature-tour.mp4`)
covering multi-tenancy, KV secrets, transit, MFA, regions, audit, and the
“steal the disk” security story.

## Domain

Same setup as daybook.co.uk: `www.wslvault.org` is a Cloudflare CNAME (DNS
only) to the wslproxy edge (`edge.pop0.uk`), which terminates TLS and sends it
to the prod pods as `prod-edge.wslvault.org`: vps005 first, cloud003 if vps005
fails (rule `wslvault-www-prod-edge`). The vhost's `proxy_timeouts` (connect 3 s, send and read 10 s, as daybook's) bound how long the edge waits for vps005 before retrying a request on cloud003: without them it waits up to 600 s, and a vps005 with no pod of its own accepts the connection and never answers. Three failed attempts in a row mark vps005 down for 30 s. The edge also probes `/api/health` on each backend every 10 s (3 s timeout, `routing.health_check_path`), with Host `prod-edge.wslvault.org` (each backend's `host_header`: without it the probe reaches traefik by IP, gets 404 and counts that as healthy), so it can mark vps005 down before a visitor's request is spent on it. The apex `wslvault.org` is a CNAME to
the same edge, which redirects it to `www` with a 301, keeping the path (rule
`wslvault-www-apex-redirect`). Both are declared in
`.github/wslproxy/data/servers/prod/`, like the non-prod hosts below, and the
rules name their nodes as `${ORIGIN_VPS005}` and `${ORIGIN_CLOUD003}` (repo
secrets `WSLPROXY_ORIGIN_VPS005` and `WSLPROXY_ORIGIN_CLOUD003`, `host:port`).
The site is no longer published to GitHub Pages: the repo's Pages site was
unpublished on 20 December 2026, and its workflow and `CNAME` file removed.

## Blog and contact form

`/blogs` shows posts from the OpsAPI CMS; `/contact` saves leads to OpsAPI's CRM.
Both are scoped to one OpsAPI namespace (workspace), `wslvault`.

### Running it

These routes need a server: `npm run build && npm start`, or the `Dockerfile`
(standalone output). `npm run build:static` (the old static export) **fails**
while they exist, because a static export cannot hold route handlers or ISR, so
the site runs as a Node server on k3s1 (next section).

### Deploy (k3s1, Ring Promoter)

Same setup as daybook.co.uk. `.github/workflows/www-deploy.yml` builds
`bwalia/wslvault-www:<sha12>` on every merge to `main` that touches `www/`, and
seeds Ring Promoter's int ring (https://rp.workstation.co.uk/?app=wslvault-www).
RP dispatches the workflow per ring, which helm-upgrades
`deploy/helm/wslvault-www` and smoke-tests `/healthz`, `/`, `/blogs`, `/contact`
and `/api/health` (`{"status":"ok","version":"<tag>","environment":"<ring>"}`).

| ring | host | namespace |
|---|---|---|
| int | int-www.wslvault.org (on vps003) | wslvault-www-int |
| test | test-www.wslvault.org (on vps003) | wslvault-www-test |
| acc | acc-www.wslvault.org (on vps003) | wslvault-www-acc |
| prod | www.wslvault.org (edge → `prod-edge.wslvault.org` on vps005/cloud003) | wslvault-www |

One-time setup: apply `deploy/helm/wslvault-www/rings-rbac.yaml`, put the
`wslvault-www/deployer` kubeconfig in the repo secret `KUBE_CONFIG_DATA_K3S`,
install an ARC runner set for this repo (label `k3s-linux`, namespace
`arc-r-wslvault`), add `deploy/ring-promoter/wslvault-www.yaml` to Ring
Promoter, and in each namespace:

```bash
kubectl -n <ns> create secret generic wslvault-www \
  --from-literal=REVALIDATE_SECRET="$(openssl rand -hex 32)"
```

The int, test and acc hosts are declared in Git, like WSLVault's own INT, TEST
and ACC: a vhost in `.github/wslproxy/data/servers/prod/` and a rule in
`.github/wslproxy/data/rules/prod/` each, which send the host to vps003's
traefik-edge (`${ORIGIN_VPS003}`). `.github/workflows/edge.yml` creates their
Cloudflare CNAMEs (to `edge.pop0.uk`) and edge vhosts on the next merge to
`main` that changes those files, and before every Ring Promoter seed, so its
`CLOUDFLARE_API_TOKEN` must be able to edit the `wslvault.org` zone. The same
workflow manages `www.wslvault.org` and the apex (see Domain). `edge-dns.sh`
never deletes a record: a name that holds a record other than a CNAME has to
be cleared by hand before it can take its CNAME.

Copy `.env.example` to `.env.local` (dev) or set the same variables on the server:

| Variable | Purpose |
|---|---|
| `OPSAPI_NAMESPACE` | The namespace. Required. Unset: dev throws; production shows an empty blog and a disabled form. Never falls back to all namespaces. |
| `OPSAPI_URL` | OpsAPI host; defaults to `https://opsapi.workstation.co.uk` |
| `REVALIDATE_SECRET` | Secret for `POST /api/revalidate` (16+ chars) |

None is `NEXT_PUBLIC_`, so none reaches the browser.

### How the namespace is set

`src/lib/opsapi/config.ts` is the only code that reads `OPSAPI_NAMESPACE`.
`src/lib/opsapi/client.ts` is the only code that calls OpsAPI, and it puts the
namespace into every path (`/api/v2/public/cms/<ns>/…`, `/api/v2/public/leads/<ns>`),
so it is also in every fetch-cache key and the cache tag `opsapi:cms:<ns>`.
`src/lib/articles.ts` drops any post that is not published and public, or that
names another namespace.

### How skill-published posts appear

The interactive-articles skill publishes posts into the `wslvault` workspace in
OpsAPI. This site only reads them, from the public endpoint
`GET /api/v2/public/cms/wslvault/posts`, which serves published, public posts only.
`src/lib/articles.ts` maps them to one `Article` type, and the article body is
sanitised (`src/lib/sanitize.ts`). Interactive blocks (`<div data-opsapi-form>`
placeholders) become live iframes, but only those OpsAPI lists in `embeds`.

A new post shows up within about 10 minutes, with no visitor needed. Pages are
cached for 5 minutes (ISR) and Next only rebuilds one when it is requested, so
each pod has a `blog-refresh` sidecar that loads every blog page in the sitemap
once a minute (`deploy/helm/wslvault-www/files/blog-refresh.mjs`). To skip the
wait on one pod (prod has four, each with its own cache):

```bash
curl -X POST https://www.wslvault.org/api/revalidate \
  -H "Authorization: Bearer $REVALIDATE_SECRET"
```

Routes: `/blogs`, `/blogs/page/[n]` (10 a page), `/blogs/tag/[tag]`,
`/blogs/tag/[tag]/page/[n]`, `/blogs/[slug]` (404 if the slug isn't a published
wslvault post). Every published post is in `/sitemap.xml`.

Archive (20 a page, each with `/page/[n]`): `/blogs/archive`, `/blogs/archive/[yyyy]`,
`/blogs/archive/[yyyy]/[mm]` and `/blogs/archive/week/[yyyy-mm-dd]` (a Monday; weeks
are Monday-start, UTC). Years, months and weeks with posts are in the sitemap.

Every post page has a sidebar: On this page (the post's H2/H3, ids added on the
server), Blog archive (this week, this month, years and months with counts),
Recent weeks, a link to the full archive, and Related links (shared tags or
categories score 3, shared title words 1; hidden when nothing matches). The
helpers are in `src/lib/blog-archive.ts`; `npm test` runs their unit tests.

### Checking that leads land in OpsAPI

The form posts to this site's `/api/contact`. That route validates the input, drops
honeypot hits, and rate-limits to 5 submissions per IP per 10 minutes (in memory,
per replica). It then posts to `POST /api/v2/public/leads/wslvault` with
`source: "wslvault-contact-form"`. OpsAPI has no column for the subject or for
UTM terms, so the route appends them to the message text.

To check: submit the form, then open the OpsAPI dashboard in the **wslvault**
workspace → CRM → Leads. The newest lead has source `wslvault-contact-form`.
Also note:
- OpsAPI rate-limits public leads to 10 a minute per source IP. Every lead arrives
  from this server's IP, so that budget is shared by all visitors.
- A repeat from the same email within 5 minutes is accepted but not stored again.
