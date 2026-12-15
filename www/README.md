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
npm run build:static     # static export into www/out
npm run preview:static   # serve the exported site
```

The footer shows `NEXT_PUBLIC_SITE_VERSION` (defaults to `dev` locally). Pages CI
bakes the git tag / `git describe` / short SHA into that value.

## Product tour

The landing page embeds a silent console walkthrough (`public/feature-tour.mp4`)
covering multi-tenancy, KV secrets, transit, MFA, regions, audit, and the
“steal the disk” security story. Rebuild/publish via `pages.yml` on every
merge to `main`.

**Every merge/push to `main`** runs `.github/workflows/pages.yml`, which builds
`www/` and publishes to GitHub Pages → **https://www.wslvault.org/**.

The footer version tag is stamped at build time (exact git tag when HEAD is
tagged, otherwise `git describe`, otherwise the short SHA). The same build
writes `/version.json` for health checks.

Optional Ring Promoter path: `.github/workflows/seed-www-ring-promoter.yml`
seeds app `wslvault-www`, which can also `workflow_dispatch` `pages.yml`.
Pages source must be **GitHub Actions**.

See `deploy/ring-promoter/README.md` and
https://rp.workstation.co.uk/?app=wslvault-www.

## Domain

`www/CNAME` holds the custom domain (`www.wslvault.org`) and is copied into the
build artifact on every deploy. DNS (Cloudflare) is already configured:

- `wslvault.org` — A records to the GitHub Pages addresses (185.199.108–111.153)
- `www.wslvault.org` — CNAME to `bwalia.github.io`

GitHub Pages serves both and redirects the apex to `www`. Do not orange-cloud
(proxy) the records through Cloudflare, or the Pages TLS certificate cannot
issue.

## Blog and contact form

`/blogs` shows posts from the OpsAPI CMS; `/contact` saves leads to OpsAPI's CRM.
Both are scoped to one OpsAPI namespace (workspace), `wslvault`.

### Running it

These routes need a server: `npm run build && npm start`, or the `Dockerfile`
(standalone output). `npm run build:static` (GitHub Pages) **fails** while they
exist, because a static export cannot hold route handlers or ISR. Deploy `www`
as a Node service before merging this to `main`, or `pages.yml` will break.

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

A new post shows up within 5 minutes (ISR), or at once after:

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
