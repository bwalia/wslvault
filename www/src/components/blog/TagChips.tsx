import Link from "next/link";

import type { Tag } from "@/lib/articles";

/** "All" plus the most used tags; the active one is filled. */
export function TagChips({ tags, active }: { tags: Tag[]; active?: string }) {
  return (
    <nav className="tag-chips" aria-label="Topics">
      <Link href="/blogs" className={`blog-chip${active ? "" : " blog-chip-active"}`} aria-current={active ? undefined : "page"}>
        All
      </Link>
      {tags.map((t) => (
        <Link
          key={t.slug}
          href={`/blogs/tag/${encodeURIComponent(t.slug)}`}
          className={`blog-chip${active === t.slug ? " blog-chip-active" : ""}`}
          aria-current={active === t.slug ? "page" : undefined}
        >
          {t.name}
        </Link>
      ))}
    </nav>
  );
}
