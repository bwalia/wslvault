// Rendered at build, not on demand.
export const dynamic = "force-static";

import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: { userAgent: "*", allow: "/" },
    sitemap: "https://www.wslvault.org/sitemap.xml",
    host: "https://www.wslvault.org",
  };
}