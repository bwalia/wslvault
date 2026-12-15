import { pageCount, pageOf, tagCounts, type Article } from "@/lib/articles";
import { BlogHero } from "./BlogHero";
import { BlogSidebar } from "./BlogSidebar";
import { CtaBand } from "./CtaBand";
import { Pagination } from "./Pagination";
import { PostList } from "./PostList";
import { SearchInput } from "./SearchInput";
import { SearchProvider } from "./SearchContext";
import { TagChips } from "./TagChips";

/**
 * One page of a blog listing (/blogs, /blogs/page/n, /blogs/tag/t[/page/n]).
 * `listed` is what this listing shows (all posts, or one tag's); `all` feeds
 * the chips and sidebar. The caller has already checked `page` is in range.
 */
export function BlogIndexView({
  all,
  listed,
  page,
  basePath,
  title,
  subtitle,
  activeTag,
  error,
}: {
  all: Article[];
  listed: Article[];
  page: number;
  basePath: string;
  title: string;
  subtitle: string;
  activeTag?: string;
  error: boolean;
}) {
  const topTags = tagCounts(all).slice(0, 8);
  // Keep the active tag visible among the chips even when it isn't a top-8 tag.
  const active = activeTag ? tagCounts(all).find((t) => t.slug === activeTag) : undefined;
  const chips = active && !topTags.some((t) => t.slug === active.slug) ? [...topTags, active] : topTags;

  return (
    <SearchProvider>
      <BlogHero title={title} subtitle={subtitle}>
        {listed.length > 0 ? <SearchInput /> : null}
      </BlogHero>
      <div className="blog-body">
        <div className="wrap blog-grid">
          <div className="blog-main">
            {chips.length > 0 ? <TagChips tags={chips} active={activeTag} /> : null}
            {error ? (
              <div className="blog-empty" role="alert">
                <p>We couldn&apos;t load the blog just now. Please try again in a few minutes.</p>
              </div>
            ) : listed.length === 0 ? (
              <div className="blog-empty">
                <p>No posts yet. Check back soon.</p>
              </div>
            ) : (
              <PostList
                pageArticles={pageOf(listed, page)}
                searchable={listed}
                pagination={<Pagination current={page} total={pageCount(listed.length)} basePath={basePath} />}
              />
            )}
          </div>
          <BlogSidebar articles={all} activeTag={activeTag} />
        </div>
      </div>
      <CtaBand />
    </SearchProvider>
  );
}
