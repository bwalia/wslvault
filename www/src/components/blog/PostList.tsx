"use client";

import type { Article } from "@/lib/articles";
import { PostCard } from "./PostCard";
import { useSearch } from "./SearchContext";

function matches(a: Article, terms: string[]): boolean {
  const hay = `${a.title} ${a.excerpt} ${a.tags.map((t) => t.name).join(" ")}`.toLowerCase();
  return terms.every((t) => hay.includes(t));
}

/**
 * The current page's cards; while the hero search box has text, every post in
 * this listing (all pages) that matches it instead.
 */
export function PostList({
  pageArticles,
  searchable,
  pagination,
}: {
  pageArticles: Article[];
  searchable: Article[];
  pagination: React.ReactNode;
}) {
  const { query } = useSearch();
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  const searching = terms.length > 0;
  const shown = searching ? searchable.filter((a) => matches(a, terms)) : pageArticles;

  return (
    <>
      <p className="sr-only" role="status" aria-live="polite">
        {searching ? `${shown.length} post${shown.length === 1 ? "" : "s"} match` : ""}
      </p>
      {shown.length ? (
        <div className="post-list">
          {shown.map((a) => <PostCard key={a.slug} article={a} />)}
        </div>
      ) : (
        <div className="blog-empty">
          <p>No posts match “{query.trim()}”. Try another word or pick a topic.</p>
        </div>
      )}
      {searching ? null : pagination}
    </>
  );
}
