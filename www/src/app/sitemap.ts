// Required for output: export — Next must render this at build, not on demand.
export const dynamic = "force-static";

import type { MetadataRoute } from "next";

import { DOCS_PAGES, docPath } from "@/components/docs/nav";

const SITE = "https://www.wslvault.org";

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    {
      url: `${SITE}/`,
      lastModified: new Date(),
      changeFrequency: "monthly",
      priority: 1,
    },
    ...DOCS_PAGES.map((p) => ({
      url: `${SITE}${docPath(p.slug)}/`,
      lastModified: new Date(),
      changeFrequency: "monthly" as const,
      priority: p.slug === "index" ? 0.9 : 0.7,
    })),
    {
      url: `${SITE}/releases/`,
      lastModified: new Date(),
      changeFrequency: "weekly",
      priority: 0.6,
    },
  ];
}
