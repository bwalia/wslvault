import Link from "next/link";

import type { Article } from "@/lib/articles";
import { isoDay } from "@/lib/format";

export function LatestPosts({ articles }: { articles: Article[] }) {
  if (!articles.length) return null;
  return (
    <section className="side-box" aria-labelledby="latest-posts">
      <h2 id="latest-posts" className="side-title">Latest posts</h2>
      <ol className="latest-list">
        {articles.slice(0, 5).map((a, i) => (
          <li key={a.slug}>
            <span className="latest-num" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
            <div>
              <Link href={`/blogs/${encodeURIComponent(a.slug)}`} className="latest-title">{a.title}</Link>
              <time className="post-date" dateTime={a.date}>{isoDay(a.date)}</time>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
