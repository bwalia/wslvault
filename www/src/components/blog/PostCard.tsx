import Link from "next/link";

import type { Article } from "@/lib/articles";
import { isoDay } from "@/lib/format";
import { AuthorBadge } from "./AuthorBadge";

/** A large list card. No hooks: rendered by server pages and the client search list. */
export function PostCard({ article }: { article: Article }) {
  const href = `/blogs/${encodeURIComponent(article.slug)}`;
  return (
    <article className="post-card">
      <Link href={href} className="post-card-cover" tabIndex={-1} aria-hidden="true">
        {article.coverImage ? (
          // eslint-disable-next-line @next/next/no-img-element
          <img src={article.coverImage} alt={article.title} loading="lazy" decoding="async" />
        ) : (
          <span className="cover-placeholder" />
        )}
      </Link>
      <div className="post-card-body">
        <time className="post-date" dateTime={article.date}>{isoDay(article.date)}</time>
        <h2 className="post-card-title">
          <Link href={href}>{article.title}</Link>
        </h2>
        {article.excerpt ? <p className="post-card-excerpt">{article.excerpt}</p> : null}
        <div className="post-card-foot">
          <AuthorBadge author={article.author} />
          <Link href={href} className="read-more" aria-label={`Read: ${article.title}`}>
            Read <span aria-hidden="true">→</span>
          </Link>
        </div>
      </div>
    </article>
  );
}
