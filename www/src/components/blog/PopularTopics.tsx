import Link from "next/link";

import type { TagCount } from "@/lib/articles";

export function PopularTopics({ tags, active }: { tags: TagCount[]; active?: string }) {
  if (!tags.length) return null;
  return (
    <section className="side-box" aria-labelledby="popular-topics">
      <h2 id="popular-topics" className="side-title">Popular topics</h2>
      <ul className="topic-list">
        {tags.map((t) => (
          <li key={t.slug}>
            <Link
              href={`/blogs/tag/${encodeURIComponent(t.slug)}`}
              className={`blog-chip blog-chip-sm${active === t.slug ? " blog-chip-active" : ""}`}
              aria-current={active === t.slug ? "page" : undefined}
            >
              {t.name} <span className="blog-chip-count">{t.count}</span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}
