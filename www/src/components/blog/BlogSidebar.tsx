import { tagCounts, type Article } from "@/lib/articles";
import { LatestPosts } from "./LatestPosts";
import { PopularTopics } from "./PopularTopics";

/** Popular topics and latest posts, from every published article in the namespace. */
export function BlogSidebar({ articles, activeTag }: { articles: Article[]; activeTag?: string }) {
  return (
    <aside className="blog-sidebar">
      <div className="blog-sidebar-inner">
        <PopularTopics tags={tagCounts(articles).slice(0, 20)} active={activeTag} />
        <LatestPosts articles={articles} />
      </div>
    </aside>
  );
}
