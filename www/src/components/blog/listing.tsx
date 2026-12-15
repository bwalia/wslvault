import type { Metadata } from "next";
import { notFound, permanentRedirect } from "next/navigation";

import { getAllArticles, pageCount, withTag } from "@/lib/articles";
import { BlogIndexView } from "./BlogIndexView";
import { pageHref } from "./Pagination";

/**
 * Shared by the four listing routes: /blogs, /blogs/page/[n],
 * /blogs/tag/[tag] and /blogs/tag/[tag]/page/[n].
 */

const SUBTITLE = "Engineering notes on secrets management, encryption and running WSLVault across regions.";

/** "2" -> 2. Anything that isn't a plain positive integer -> null. */
export function parsePage(n: string | undefined): number | null {
  if (n === undefined) return 1;
  return /^[1-9]\d{0,5}$/.test(n) ? Number(n) : null;
}

const basePathFor = (tag?: string) => (tag ? `/blogs/tag/${encodeURIComponent(tag)}` : "/blogs");

export async function BlogListing({ tag, pageParam }: { tag?: string; pageParam?: string }) {
  const page = parsePage(pageParam);
  if (page === null) notFound();
  const basePath = basePathFor(tag);
  // /blogs/page/1 is /blogs.
  if (pageParam !== undefined && page === 1) permanentRedirect(basePath);

  const { articles: all, error } = await getAllArticles();
  const listed = tag ? withTag(all, tag) : all;
  const tagName = tag ? listed[0]?.tags.find((t) => t.slug === tag)?.name : undefined;

  if (!error) {
    if (tag && !tagName) notFound();
    if (page > pageCount(listed.length)) notFound();
  }

  return (
    <BlogIndexView
      all={all}
      listed={listed}
      page={page}
      basePath={basePath}
      title={tagName ?? (tag ? "Posts" : "All Posts")}
      subtitle={tagName ? `Everything we've written about ${tagName}.` : SUBTITLE}
      activeTag={tag}
      error={error}
    />
  );
}

export async function blogListingMetadata({ tag, pageParam }: { tag?: string; pageParam?: string }): Promise<Metadata> {
  const page = parsePage(pageParam) ?? 1;
  const { articles: all } = await getAllArticles();
  const listed = tag ? withTag(all, tag) : all;
  const tagName = tag ? listed[0]?.tags.find((t) => t.slug === tag)?.name ?? tag : undefined;

  const base = tagName ? `${tagName} posts` : "Blog";
  const title = page > 1 ? `${base} (page ${page})` : base;
  const description = tagName ? `WSLVault blog posts about ${tagName}.` : SUBTITLE;
  const canonical = pageHref(basePathFor(tag), page);
  const cover = listed.find((a) => a.coverImage)?.coverImage;

  return {
    title,
    description,
    alternates: { canonical },
    openGraph: {
      type: "website",
      url: canonical,
      title: `${title} · WSLVault`,
      description,
      siteName: "WSLVault",
      ...(cover ? { images: [{ url: cover }] } : {}),
    },
    twitter: { card: cover ? "summary_large_image" : "summary", title: `${title} · WSLVault`, description },
  };
}
