import Link from "next/link";

import {
  archiveHref,
  buildArchiveTree,
  currentPeriods,
  postHref,
  recentWeeks,
  type ArchivePost,
  type PeriodSummary,
} from "@/lib/blog-archive";
import { ArchiveYears } from "./ArchiveYears";
import { Count } from "./Count";

/** One "This week" / "This month" row: a link when it has posts, plain text when not. */
function Period({ caption, period, active }: { caption: string; period: PeriodSummary; active: boolean }) {
  return (
    <li className="arch-row arch-period">
      <span className="arch-caption">{caption}</span>
      {period.count > 0 ? (
        <Link
          href={period.href}
          className={`arch-link${active ? " is-active" : ""}`}
          aria-current={active ? "page" : undefined}
        >
          {period.label}
        </Link>
      ) : (
        <span className="arch-link arch-none">{period.label}</span>
      )}
      <Count n={period.count} />
    </li>
  );
}

/** "Blog Archive": this week, this month, then years with their months. Counts come from `posts`. */
export function BlogArchive({
  posts,
  openYear,
  activeYear,
  activeMonth,
  activeWeek,
}: {
  posts: ArchivePost[];
  openYear?: number;
  activeYear?: number;
  activeMonth?: number;
  activeWeek?: string;
}) {
  const years = buildArchiveTree(posts);
  if (!years.length) return null;
  const now = new Date();
  const { week, month } = currentPeriods(posts, now);
  const monthActive = activeYear === now.getUTCFullYear() && activeMonth === now.getUTCMonth() + 1;
  return (
    <nav className="side-section" aria-labelledby="side-archive">
      <h2 id="side-archive" className="side-heading">Blog archive</h2>
      <ul className="arch-periods">
        <Period caption="This week" period={week} active={activeWeek !== undefined && week.href.endsWith(activeWeek)} />
        <Period caption="This month" period={month} active={monthActive} />
      </ul>
      <ArchiveYears years={years} openYear={openYear ?? activeYear} activeYear={activeYear} activeMonth={activeMonth} />
    </nav>
  );
}

/** "Recent weeks": the last four Monday-start weeks that have posts. */
export function RecentWeeks({ posts, activeWeek }: { posts: ArchivePost[]; activeWeek?: string }) {
  const weeks = recentWeeks(posts, 4);
  if (!weeks.length) return null;
  return (
    <nav className="side-section" aria-labelledby="side-weeks">
      <h2 id="side-weeks" className="side-heading">Recent weeks</h2>
      <ul className="arch-list">
        {weeks.map((w) => (
          <li key={w.start} className="arch-row">
            <Link
              href={w.href}
              className={`arch-link${activeWeek === w.start ? " is-active" : ""}`}
              aria-current={activeWeek === w.start ? "page" : undefined}
            >
              {w.label}
            </Link>
            <Count n={w.count} />
          </li>
        ))}
      </ul>
    </nav>
  );
}

export function FullArchiveLink() {
  return (
    <div className="side-section">
      <Link href={archiveHref()} className="full-archive">
        View full archive <span aria-hidden="true">→</span>
      </Link>
    </div>
  );
}

/** "Related links": posts that share tags, categories or title words with this one. */
export function RelatedLinks({ posts }: { posts: ArchivePost[] }) {
  if (!posts.length) return null;
  return (
    <nav className="side-section" aria-labelledby="side-related">
      <h2 id="side-related" className="side-heading">Related links</h2>
      <ul className="arch-list related-list">
        {posts.map((p) => (
          <li key={p.slug}>
            <Link href={postHref(p.slug)} className="related-link">{p.title}</Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
