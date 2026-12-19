import Link from "next/link";

import type { ArticleDetail } from "@/lib/articles";
import { slugifyHeadings, type TocItem } from "@/lib/blog-archive";
import { isoDay } from "@/lib/format";
import { ArticleBody } from "./ArticleBody";
import { ArticleSidebar, PAGE_IDS } from "./ArticleSidebar";
import { AuthorBadge } from "./AuthorBadge";
import { CtaBand } from "./CtaBand";
import { TableOfContents } from "./TableOfContents";

export function ArticleView({ article }: { article: ArticleDetail }) {
  // Heading ids are added here, on the server, so TOC links work without JS.
  const { html, toc: bodyToc } = slugifyHeadings(article.content, PAGE_IDS);
  const toc: TocItem[] = [
    ...bodyToc,
    ...(article.faq.length ? [{ id: "faq", text: "Frequently asked questions", level: 2 as const }] : []),
    ...(article.sources.length ? [{ id: "sources", text: "Sources", level: 2 as const }] : []),
  ];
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
        <div className="wrap blog-grid blog-grid-side">
          <article className="blog-main article-main">
            {article.coverImage ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img className="article-cover" src={article.coverImage} alt={article.title} />
            ) : null}
            {toc.length >= 2 ? (
              <details className="toc-inline">
                <summary>On this page</summary>
                <TableOfContents items={toc} label="Table of contents" />
              </details>
            ) : null}
            <ArticleBody html={html} embeds={article.embeds} />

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
          </article>
          <ArticleSidebar article={article} toc={toc} />
        </div>
      </div>
      <CtaBand heading="Questions about this post?" text="Talk to the team behind WSLVault about your setup." />
    </>
  );
}
