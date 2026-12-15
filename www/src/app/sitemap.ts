import type { MetadataRoute } from "next";

import { getAllArticles, pageCount, tagCounts } from "@/lib/articles";
import { SITE_URL } from "@/lib/site";

// Rebuilt with the blog: new posts appear here within the same window.
export const revalidate = 300;

export default async function sitemap(): Promise<MetadataRoute.Sitemap> {
  const { articles } = await getAllArticles();
  const newest = articles[0]?.date;

  const pages: MetadataRoute.Sitemap = [
    { url: `${SITE_URL}/`, lastModified: new Date(), changeFrequency: "monthly", priority: 1 },
    { url: `${SITE_URL}/blogs`, ...(newest ? { lastModified: newest } : {}), changeFrequency: "daily", priority: 0.8 },
    { url: `${SITE_URL}/contact`, changeFrequency: "yearly", priority: 0.5 },
  ];
  for (let n = 2; n <= pageCount(articles.length); n++) {
    pages.push({ url: `${SITE_URL}/blogs/page/${n}`, changeFrequency: "daily", priority: 0.4 });
  }
  for (const t of tagCounts(articles)) {
    pages.push({ url: `${SITE_URL}/blogs/tag/${encodeURIComponent(t.slug)}`, changeFrequency: "weekly", priority: 0.4 });
  }
  for (const a of articles) {
    pages.push({
      url: `${SITE_URL}/blogs/${encodeURIComponent(a.slug)}`,
      lastModified: a.date,
      changeFrequency: "monthly",
      priority: 0.7,
    });
  }
  return pages;
}
