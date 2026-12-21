import type { MetadataRoute } from "next";

// Per request, not at build: the same image runs on every ring, and only prod
// (APP_ENV from the Helm chart) may be crawled.
export const dynamic = "force-dynamic";

export default function robots(): MetadataRoute.Robots {
  if (process.env.APP_ENV !== "prod") return { rules: { userAgent: "*", disallow: "/" } };
  return {
    rules: { userAgent: "*", allow: "/" },
    sitemap: "https://www.wslvault.org/sitemap.xml",
    host: "https://www.wslvault.org",
  };
}
