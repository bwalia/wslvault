"use client";

import { useSearch } from "./SearchContext";

export function SearchInput() {
  const { query, setQuery } = useSearch();
  return (
    <form className="blog-search" role="search" onSubmit={(e) => e.preventDefault()}>
      <label htmlFor="blog-search" className="sr-only">Filter posts</label>
      <svg className="blog-search-icon" width="18" height="18" viewBox="0 0 24 24" fill="none"
        stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-3.5-3.5" />
      </svg>
      <input
        id="blog-search"
        type="search"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="Filter posts by keyword, topic, or tag…"
        autoComplete="off"
        maxLength={100}
      />
    </form>
  );
}
