// Keeps this pod's blog cache fresh without waiting for a visitor.
//
// Next rebuilds a cached page only when someone requests it after its 5 minutes
// are up, and that visitor still gets the old copy. This loads the sitemap and
// every blog page in it from the web container next door, over and over, so the
// "someone" is always us.
//
// It only GETs. It doesn't call /api/revalidate: that drops the cached pages, so
// visitors would get errors while OpsAPI is down. A GET leaves the old page up.
const BASE = process.env.REFRESH_BASE_URL || "http://127.0.0.1:3000";
const INTERVAL_MS = (Number(process.env.REFRESH_INTERVAL_SECONDS) || 60) * 1000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
process.on("SIGTERM", () => process.exit(0));

async function get(path) {
  const res = await fetch(BASE + path, { signal: AbortSignal.timeout(20_000) });
  const body = await res.text();
  if (!res.ok) throw new Error(`${path} -> HTTP ${res.status}`);
  return { body, cache: res.headers.get("x-nextjs-cache") };
}

async function refresh() {
  const { body } = await get("/sitemap.xml");
  const paths = [...body.matchAll(/<loc>([^<]+)<\/loc>/g)]
    .map((m) => new URL(m[1]).pathname)
    .filter((p) => p === "/blogs" || p.startsWith("/blogs/"));
  if (!paths.length) throw new Error("no blog pages in /sitemap.xml");

  let rebuilt = 0;
  let failed = 0;
  // One at a time: this must never compete with real visitors.
  for (const path of paths) {
    try {
      if ((await get(path)).cache !== "HIT") rebuilt++;
    } catch (err) {
      failed++;
      console.error(`[blog-refresh] ${err.message}`);
    }
  }
  if (rebuilt || failed) console.log(`[blog-refresh] ${paths.length} pages, ${rebuilt} refreshed, ${failed} failed`);
}

// Never exits on an error: a crashing sidecar would take the pod out of service.
for (;;) {
  await sleep(INTERVAL_MS);
  try {
    await refresh();
  } catch (err) {
    console.error(`[blog-refresh] ${err.message}`);
  }
}
