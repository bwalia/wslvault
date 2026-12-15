import type { Metadata } from "next";
import Link from "next/link";
import { notFound, permanentRedirect } from "next/navigation";

import { getAllArticles, tagCounts, type Article } from "@/lib/articles";
import {
  archiveHref,
  buildArchiveTree,
  dayLabel,
  monthHref,
  monthLabel,
  paginate,
  parseMonth,
  parsePageParam,
  parseWeek,
  parseYear,
  postHref,
  postsInMonth,
  postsInWeek,
  postsInYear,
  weekHref,
  weekLabel,
  yearHref,
} from "@/lib/blog-archive";
import { SITE_NAME } from "@/lib/site";
import { BlogArchive, RecentWeeks } from "./ArchiveSections";
import { BlogHero } from "./BlogHero";
import { CtaBand } from "./CtaBand";
import { Pagination, pageHref } from "./Pagination";
import { PopularTopics } from "./PopularTopics";

/**
 * The full archive: /blogs/archive, /blogs/archive/<yyyy>,
 * /blogs/archive/<yyyy>/<mm> and /blogs/archive/week/<yyyy-mm-dd> (a Monday).
 * Every filter is a path and page N is <view>/page/N (like /blogs/page/N), so
 * each view is crawlable and cached (ISR) like the rest of the blog.
 */

export type ArchiveScope =
  | { kind: "all" }
  | { kind: "year"; year: number }
  | { kind: "month"; year: number; month: number }
  | { kind: "week"; start: string };

/** Route params -> scope; null when a param is malformed (the route then 404s). */
export const scopeFor = {
  year(y: string): ArchiveScope | null {
    const year = parseYear(y);
    return year === null ? null : { kind: "year", year };
  },
  month(y: string, m: string): ArchiveScope | null {
    const year = parseYear(y);
    const month = parseMonth(m);
    return year === null || month === null ? null : { kind: "month", year, month };
  },
  week(w: string): ArchiveScope | null {
    const start = parseWeek(w);
    return start === null ? null : { kind: "week", start };
  },
};

function scopeHref(s: ArchiveScope): string {
  switch (s.kind) {
    case "all": return archiveHref();
    case "year": return yearHref(s.year);
    case "month": return monthHref(s.year, s.month);
    case "week": return weekHref(s.start);
  }
}

function scopeTitle(s: ArchiveScope): string {
  switch (s.kind) {
    case "all": return "Blog archive";
    case "year": return `${s.year}`;
    case "month": return monthLabel(s.year, s.month);
    case "week": return weekLabel(s.start);
  }
}

function inScope(all: Article[], s: ArchiveScope): Article[] {
  switch (s.kind) {
    case "all": return all;
    case "year": return postsInYear(all, s.year);
    case "month": return postsInMonth(all, s.year, s.month);
    case "week": return postsInWeek(all, s.start);
  }
}

const plural = (n: number) => `${n} post${n === 1 ? "" : "s"}`;

export async function archiveMetadata(scope: ArchiveScope, pageParam?: string): Promise<Metadata> {
  const page = parsePageParam(pageParam) ?? 1;
  const { articles } = await getAllArticles();
  const count = inScope(articles, scope).length;
  const base = scopeTitle(scope);
  const title = `${scope.kind === "all" ? base : `${base} · Blog archive`}${page > 1 ? ` (page ${page})` : ""}`;
  const description =
    scope.kind === "all"
      ? `Every WSLVault blog post, newest first: ${plural(count)}.`
      : `WSLVault blog posts from ${base.replace(/^Week of/, "the week of")}: ${plural(count)}.`;
  const canonical = pageHref(scopeHref(scope), page);
  return {
    title,
    description,
    alternates: { canonical },
    openGraph: { type: "website", url: canonical, title: `${title} · ${SITE_NAME}`, description, siteName: SITE_NAME },
    twitter: { card: "summary", title: `${title} · ${SITE_NAME}`, description },
  };
}

export async function ArchiveView({ scope, pageParam }: { scope: ArchiveScope; pageParam?: string }) {
  const page = parsePageParam(pageParam);
  if (page === null) notFound();
  // <view>/page/1 is <view>.
  if (pageParam !== undefined && page === 1) permanentRedirect(scopeHref(scope));

  const { articles: all, error } = await getAllArticles();
  const listed = inScope(all, scope);
  const { items, pages } = paginate(listed, page);
  if (!error) {
    if (scope.kind !== "all" && listed.length === 0) notFound();
    if (page > pages) notFound();
  }

  const base = scopeHref(scope);
  const years = buildArchiveTree(all);
  const activeYear = scope.kind === "year" || scope.kind === "month" ? scope.year : undefined;
  const activeMonth = scope.kind === "month" ? scope.month : undefined;
  const activeWeek = scope.kind === "week" ? scope.start : undefined;
  const monthsOf = activeYear ? years.find((y) => y.year === activeYear)?.months ?? [] : [];

  return (
    <>
      <BlogHero
        eyebrow={scope.kind === "all" ? "The WSLVault blog" : "Blog archive"}
        title={scopeTitle(scope)}
        subtitle={error ? "The archive is unavailable just now." : plural(listed.length)}
      />
      <div className="blog-body">
        <div className="wrap blog-grid blog-grid-side">
          <div className="blog-main">
            {scope.kind !== "all" ? (
              <nav className="crumbs crumbs-light" aria-label="Breadcrumb">
                <Link href="/blogs">Blog</Link> <span aria-hidden="true">/</span>{" "}
                <Link href={archiveHref()}>Archive</Link>
                {scope.kind === "month" ? (
                  <>
                    {" "}<span aria-hidden="true">/</span> <Link href={yearHref(scope.year)}>{scope.year}</Link>
                  </>
                ) : null}
              </nav>
            ) : null}

            {years.length ? (
              <nav className="arch-filter" aria-label="Filter by year and month">
                <ul className="tag-chips">
                  <li>
                    <Link
                      href={archiveHref()}
                      className={`blog-chip blog-chip-sm${scope.kind === "all" ? " blog-chip-active" : ""}`}
                      aria-current={scope.kind === "all" ? "page" : undefined}
                    >
                      All <span className="blog-chip-count">{all.length}</span>
                    </Link>
                  </li>
                  {years.map((y) => (
                    <li key={y.year}>
                      <Link
                        href={y.href}
                        className={`blog-chip blog-chip-sm${activeYear === y.year && !activeMonth ? " blog-chip-active" : ""}`}
                        aria-current={activeYear === y.year && !activeMonth ? "page" : undefined}
                      >
                        {y.year} <span className="blog-chip-count">{y.count}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
                {monthsOf.length ? (
                  <ul className="tag-chips">
                    {monthsOf.map((m) => (
                      <li key={m.month}>
                        <Link
                          href={m.href}
                          className={`blog-chip blog-chip-sm${activeMonth === m.month ? " blog-chip-active" : ""}`}
                          aria-current={activeMonth === m.month ? "page" : undefined}
                        >
                          {m.label} <span className="blog-chip-count">{m.count}</span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </nav>
            ) : null}

            {error ? (
              <div className="blog-empty" role="alert">
                <p>We couldn&apos;t load the archive just now. Please try again in a few minutes.</p>
              </div>
            ) : listed.length === 0 ? (
              <div className="blog-empty">
                <p>No posts yet. Check back soon.</p>
              </div>
            ) : (
              <>
                <ol className="arch-posts">
                  {items.map((a) => (
                    <li key={a.slug} className="arch-post">
                      <time className="post-date" dateTime={a.date}>{dayLabel(a.date)}</time>
                      <Link href={postHref(a.slug)} className="arch-post-title">{a.title}</Link>
                      {a.tags.length ? (
                        <ul className="arch-post-tags">
                          {a.tags.map((t) => (
                            <li key={t.slug}>
                              <Link className="blog-chip blog-chip-sm" href={`/blogs/tag/${encodeURIComponent(t.slug)}`}>{t.name}</Link>
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </li>
                  ))}
                </ol>
                <Pagination current={page} total={pages} basePath={base} />
              </>
            )}
          </div>

          <aside className="blog-sidebar article-sidebar" aria-label="Blog sidebar">
            <div className="blog-sidebar-inner">
              {all.length ? (
                <div className="side-box side-stack">
                  <BlogArchive
                    posts={all}
                    openYear={activeYear ?? (activeWeek ? Number(activeWeek.slice(0, 4)) : undefined)}
                    activeYear={activeYear}
                    activeMonth={activeMonth}
                    activeWeek={activeWeek}
                  />
                  <RecentWeeks posts={all} activeWeek={activeWeek} />
                </div>
              ) : null}
              <PopularTopics tags={tagCounts(all).slice(0, 20)} />
            </div>
          </aside>
        </div>
      </div>
      <CtaBand />
    </>
  );
}
