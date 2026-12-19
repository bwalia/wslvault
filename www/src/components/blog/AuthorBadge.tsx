import type { Article } from "@/lib/articles";
import { initials } from "@/lib/format";

export function AuthorBadge({ author }: { author: Article["author"] }) {
  const avatar = author.avatar ? (
    // eslint-disable-next-line @next/next/no-img-element
    <img className="author-avatar" src={author.avatar} alt="" width={32} height={32} loading="lazy" />
  ) : (
    <span className="author-avatar author-initials" aria-hidden="true">{initials(author.name)}</span>
  );
  return (
    <span className="author">
      {avatar}
      {author.url ? (
        <a href={author.url} target="_blank" rel="noopener noreferrer" className="author-name">
          {author.name}
        </a>
      ) : (
        <span className="author-name">{author.name}</span>
      )}
    </span>
  );
}
