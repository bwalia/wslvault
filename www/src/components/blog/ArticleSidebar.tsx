import { Suspense } from "react";

import { getAllArticles, tagCounts, type Article } from "@/lib/articles";
import { relatedPosts, type TocItem } from "@/lib/blog-archive";
import { BlogArchive, FullArchiveLink, RecentWeeks, RelatedLinks } from "./ArchiveSections";
import { LatestPosts } from "./LatestPosts";
import { PopularTopics } from "./PopularTopics";
import { TableOfContents } from "./TableOfContents";

/** Element ids the page itself uses; article headings must not take them. */
export const PAGE_IDS = [
  "content", "faq", "sources", "side-toc", "side-archive", "side-weeks", "side-related",
  "latest-posts", "popular-topics",
];

/** Archive, weeks and related links: they need every post, so they stream in after the article. */
async function ArchiveParts({ article }: { article: Article }) {
  const { articles } = await getAllArticles();
  const year = new Date(article.date).getUTCFullYear();
  const related = relatedPosts(article, articles, 5);
  return (
    <>
      <BlogArchive posts={articles} openYear={year} />
      <RecentWeeks posts={articles} />
      {articles.length ? <FullArchiveLink /> : null}
      <RelatedLinks posts={related} />
    </>
  );
}

/** The blog's existing sidebar boxes, kept below the new sections. */
async function TopicParts() {
  const { articles } = await getAllArticles();
  return (
    <>
      <PopularTopics tags={tagCounts(articles).slice(0, 20)} />
      <LatestPosts articles={articles} />
    </>
  );
}

function ArchiveSkeleton() {
  return (
    <div className="side-section" aria-busy="true" aria-label="Loading the archive">
      <span className="skel" style={{ width: "50%", height: 14 }} />
      <span className="skel" style={{ width: "100%", height: 28, marginTop: 14 }} />
      <span className="skel" style={{ width: "80%", height: 28, marginTop: 10 }} />
    </div>
  );
}

/**
 * The article page's sidebar: On this page, Blog archive, Recent weeks, the
 * full-archive link and Related links, then the existing topics and latest
 * posts. Sticky on desktop; below the article on narrow screens.
 */
export function ArticleSidebar({ article, toc }: { article: Article; toc: TocItem[] }) {
  return (
    <aside className="blog-sidebar article-sidebar" aria-label="Blog sidebar">
      <div className="blog-sidebar-inner">
        <div className="side-box side-stack">
          {toc.length >= 2 ? (
            <div className="side-section side-toc">
              <h2 id="side-toc" className="side-heading">On this page</h2>
              <TableOfContents items={toc} />
            </div>
          ) : null}
          <Suspense fallback={<ArchiveSkeleton />}>
            <ArchiveParts article={article} />
          </Suspense>
        </div>
        <Suspense fallback={null}>
          <TopicParts />
        </Suspense>
      </div>
    </aside>
  );
}
