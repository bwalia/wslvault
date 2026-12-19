import type { MetadataRoute } from "next";

import { DOCS_PAGES, docPath } from "@/components/docs/nav";
import { getAllArticles, pageCount, tagCounts } from "@/lib/articles";
import { ARCHIVE_BASE, ARCHIVE_PAGE_SIZE, buildArchiveTree, recentWeeks } from "@/lib/blog-archive";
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
    ...DOCS_PAGES.map((p) => ({
      url: `${SITE_URL}${docPath(p.slug)}`,
      changeFrequency: "monthly" as const,
      priority: p.slug === "index" ? 0.9 : 0.7,
    })),
    { url: `${SITE_URL}/releases`, changeFrequency: "weekly", priority: 0.6 },
  ];
  for (let n = 2; n <= pageCount(articles.length); n++) {
    pages.push({ url: `${SITE_URL}/blogs/page/${n}`, changeFrequency: "daily", priority: 0.4 });
  }
  for (const t of tagCounts(articles)) {
    pages.push({ url: `${SITE_URL}/blogs/tag/${encodeURIComponent(t.slug)}`, changeFrequency: "weekly", priority: 0.4 });
  }
  if (articles.length) {
    pages.push({ url: `${SITE_URL}${ARCHIVE_BASE}`, ...(newest ? { lastModified: newest } : {}), changeFrequency: "daily", priority: 0.5 });
    for (let n = 2; n <= Math.ceil(articles.length / ARCHIVE_PAGE_SIZE); n++) {
      pages.push({ url: `${SITE_URL}${ARCHIVE_BASE}/page/${n}`, changeFrequency: "daily", priority: 0.3 });
    }
  }
  for (const y of buildArchiveTree(articles)) {
    pages.push({ url: `${SITE_URL}${y.href}`, changeFrequency: "weekly", priority: 0.4 });
    for (const m of y.months) pages.push({ url: `${SITE_URL}${m.href}`, changeFrequency: "weekly", priority: 0.3 });
  }
  for (const w of recentWeeks(articles, Number.POSITIVE_INFINITY)) {
    pages.push({ url: `${SITE_URL}${w.href}`, changeFrequency: "monthly", priority: 0.2 });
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
