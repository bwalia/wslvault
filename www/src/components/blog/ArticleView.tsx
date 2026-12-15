import Link from "next/link";

import { Suspense } from "react";

import { getAllArticles, relatedTo, type ArticleDetail } from "@/lib/articles";
import { isoDay } from "@/lib/format";
import { ArticleBody } from "./ArticleBody";
import { AuthorBadge } from "./AuthorBadge";
import { BlogSidebar } from "./BlogSidebar";
import { CtaBand } from "./CtaBand";
import { PostCard } from "./PostCard";
import { RelatedSkeleton, SidebarSkeleton } from "./Skeletons";

/** Streamed after the article itself: they need every post in the namespace. */
async function AsyncSidebar() {
  const { articles } = await getAllArticles();
  return <BlogSidebar articles={articles} />;
}

async function RelatedPosts({ article }: { article: ArticleDetail }) {
  const { articles } = await getAllArticles();
  const related = relatedTo(article, articles);
  if (!related.length) return null;
  return (
    <section className="related" aria-labelledby="related">
      <h2 id="related" className="related-title">Related posts</h2>
      <div className="post-list">
        {related.map((a) => <PostCard key={a.slug} article={a} />)}
      </div>
    </section>
  );
}

export function ArticleView({ article }: { article: ArticleDetail }) {
  return (
    <>
      <section className="blog-hero article-hero">
        <div className="wrap">
          <nav className="crumbs" aria-label="Breadcrumb">
            <Link href="/blogs">Blog</Link> <span aria-hidden="true">/</span>
          </nav>
          <h1 className="blog-hero-title article-title">{article.title}</h1>
          <div className="article-meta">
            <AuthorBadge author={article.author} />
            <span aria-hidden="true">·</span>
            <time dateTime={article.date}>{isoDay(article.date)}</time>
            {article.readingMinutes ? (
              <>
                <span aria-hidden="true">·</span>
                <span>{article.readingMinutes} min read</span>
              </>
            ) : null}
          </div>
          {article.tags.length ? (
            <ul className="article-tags">
              {article.tags.map((t) => (
                <li key={t.slug}>
                  <Link className="blog-chip blog-chip-dark" href={`/blogs/tag/${encodeURIComponent(t.slug)}`}>{t.name}</Link>
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      </section>

      <div className="blog-body">
        <div className="wrap blog-grid">
          <article className="blog-main article-main">
            {article.coverImage ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img className="article-cover" src={article.coverImage} alt={article.title} />
            ) : null}
            <ArticleBody html={article.content} embeds={article.embeds} />

            {article.faq.length ? (
              <section className="article-faq" aria-labelledby="faq">
                <h2 id="faq">Frequently asked questions</h2>
                {article.faq.map((f, i) => (
                  <details key={i}>
                    <summary>{f.question}</summary>
                    <p>{f.answer}</p>
                  </details>
                ))}
              </section>
            ) : null}

            {article.sources.length ? (
              <section className="article-sources" aria-labelledby="sources">
                <h2 id="sources">Sources</h2>
                <ol>
                  {article.sources.map((s, i) => (
                    <li key={i}>
                      <a href={s.url} target="_blank" rel="noopener noreferrer">{s.title}</a>
                      {s.publisher ? `, ${s.publisher}` : ""}
                      {s.checkedOn ? ` (checked ${s.checkedOn})` : ""}
                    </li>
                  ))}
                </ol>
              </section>
            ) : null}

            <Suspense fallback={<RelatedSkeleton />}>
              <RelatedPosts article={article} />
            </Suspense>
          </article>
          <Suspense fallback={<SidebarSkeleton />}>
            <AsyncSidebar />
          </Suspense>
        </div>
      </div>
      <CtaBand heading="Questions about this post?" text="Talk to the team behind WSLVault about your setup." />
    </>
  );
}
