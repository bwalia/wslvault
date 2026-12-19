/**
 * Pure helpers behind the blog sidebar and the archive pages: week/month
 * grouping, archive counts, related posts and the article's table of contents.
 *
 * No imports and no server-only code, so it runs in server components, client
 * components and plain `node --test` (blog-archive.test.mjs) alike.
 *
 * Every date is grouped in UTC (OpsAPI timestamps are UTC) and weeks start on
 * MONDAY. Labels are pinned to day-month-year English ("Week of 14 Dec 2026",
 * "December 2026"), whatever the reader's locale.
 */

export type ArchiveTag = { name: string; slug: string };

/** The fields these helpers read; the app's Article satisfies it. */
export type ArchivePost = {
  slug: string;
  title: string;
  /** ISO 8601, UTC. */
  date: string;
  tags: ArchiveTag[];
  categories?: ArchiveTag[];
};

export const BLOG_BASE = "/blogs";
export const ARCHIVE_BASE = `${BLOG_BASE}/archive`;
export const ARCHIVE_PAGE_SIZE = 20;

const MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];

const pad2 = (n: number) => String(n).padStart(2, "0");

function toDate(d: string | Date): Date | null {
  const t = typeof d === "string" ? Date.parse(d) : d.getTime();
  return Number.isFinite(t) ? new Date(t) : null;
}

/** "yyyy-mm-dd" (UTC) of the Monday starting the week that contains `date`; "" if it doesn't parse. */
export function weekStart(date: string | Date): string {
  const d = toDate(date);
  if (!d) return "";
  const sinceMonday = (d.getUTCDay() + 6) % 7;
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - sinceMonday))
    .toISOString()
    .slice(0, 10);
}

/** "14 Dec 2026" from "2026-12-14" or any ISO timestamp (UTC). */
export function dayLabel(date: string): string {
  const d = toDate(date.length === 10 ? `${date}T00:00:00Z` : date);
  if (!d) return "";
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()].slice(0, 3)} ${d.getUTCFullYear()}`;
}

/** "Week of 14 Dec 2026" for the week starting Monday `start` ("2026-12-14"). */
export const weekLabel = (start: string) => `Week of ${dayLabel(start)}`;

/** "December 2026"; `month` is 1-12. */
export const monthLabel = (year: number, month: number) => `${MONTHS[month - 1]} ${year}`;

export const archiveHref = () => ARCHIVE_BASE;
export const yearHref = (year: number) => `${ARCHIVE_BASE}/${year}`;
export const monthHref = (year: number, month: number) => `${ARCHIVE_BASE}/${year}/${pad2(month)}`;
export const weekHref = (start: string) => `${ARCHIVE_BASE}/week/${start}`;
export const postHref = (slug: string) => `${BLOG_BASE}/${encodeURIComponent(slug)}`;

// ── URL params ─────────────────────────────────────────────────────────────

/** "2026" -> 2026; anything else -> null. */
export function parseYear(s: string): number | null {
  return /^(19|20|21)\d\d$/.test(s) ? Number(s) : null;
}

/** "03" -> 3 (zero-padded only, so each month has one URL); anything else -> null. */
export function parseMonth(s: string): number | null {
  return /^(0[1-9]|1[0-2])$/.test(s) ? Number(s) : null;
}

/** A real date that is a Monday, as "yyyy-mm-dd"; anything else -> null. */
export function parseWeek(s: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const d = toDate(`${s}T00:00:00Z`);
  if (!d || d.toISOString().slice(0, 10) !== s) return null;
  return weekStart(d) === s ? s : null;
}

/** The N of <view>/page/N: "2" -> 2, absent -> 1, anything else -> null. */
export function parsePageParam(s: string | undefined): number | null {
  if (s === undefined) return 1;
  return /^[1-9]\d{0,5}$/.test(s) ? Number(s) : null;
}

// ── Grouping and counts ────────────────────────────────────────────────────

const yearOf = (p: ArchivePost) => toDate(p.date)?.getUTCFullYear() ?? NaN;
const monthOf = (p: ArchivePost) => (toDate(p.date)?.getUTCMonth() ?? NaN) + 1;

export const postsInYear = <T extends ArchivePost>(posts: T[], year: number) =>
  posts.filter((p) => yearOf(p) === year);
export const postsInMonth = <T extends ArchivePost>(posts: T[], year: number, month: number) =>
  posts.filter((p) => yearOf(p) === year && monthOf(p) === month);
export const postsInWeek = <T extends ArchivePost>(posts: T[], start: string) =>
  posts.filter((p) => weekStart(p.date) === start);

export type MonthNode = { year: number; month: number; label: string; count: number; href: string };
export type YearNode = { year: number; count: number; href: string; months: MonthNode[] };

/** Years (newest first) with their months (newest first); only those that have posts. */
export function buildArchiveTree(posts: ArchivePost[]): YearNode[] {
  const years = new Map<number, Map<number, number>>();
  for (const p of posts) {
    const y = yearOf(p);
    const m = monthOf(p);
    if (!Number.isFinite(y) || !Number.isFinite(m)) continue;
    const months = years.get(y) ?? new Map<number, number>();
    months.set(m, (months.get(m) ?? 0) + 1);
    years.set(y, months);
  }
  return [...years.entries()]
    .sort(([a], [b]) => b - a)
    .map(([year, months]) => {
      const list = [...months.entries()]
        .sort(([a], [b]) => b - a)
        .map(([month, count]) => ({ year, month, label: monthLabel(year, month), count, href: monthHref(year, month) }));
      return { year, count: list.reduce((n, m) => n + m.count, 0), href: yearHref(year), months: list };
    });
}

export type WeekNode = { start: string; label: string; count: number; href: string };

/** The `n` most recent Monday-start weeks that have posts, newest first. */
export function recentWeeks(posts: ArchivePost[], n = 4): WeekNode[] {
  const counts = new Map<string, number>();
  for (const p of posts) {
    const w = weekStart(p.date);
    if (w) counts.set(w, (counts.get(w) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort(([a], [b]) => b.localeCompare(a))
    .slice(0, n)
    .map(([start, count]) => ({ start, label: weekLabel(start), count, href: weekHref(start) }));
}

export type PeriodSummary = { label: string; count: number; href: string };

/** "This week" and "This month" (UTC) relative to `now`, with their post counts. */
export function currentPeriods(posts: ArchivePost[], now: Date = new Date()) {
  const week = weekStart(now);
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth() + 1;
  return {
    week: { label: weekLabel(week), count: postsInWeek(posts, week).length, href: weekHref(week) } as PeriodSummary,
    month: { label: monthLabel(year, month), count: postsInMonth(posts, year, month).length, href: monthHref(year, month) } as PeriodSummary,
  };
}

export function paginate<T>(items: T[], page: number, size = ARCHIVE_PAGE_SIZE): { items: T[]; pages: number } {
  return { items: items.slice((page - 1) * size, page * size), pages: Math.max(1, Math.ceil(items.length / size)) };
}

// ── Related posts ──────────────────────────────────────────────────────────

const STOPWORDS = new Set(
  ("a an and are as at be but by can do does for from how i if in into is it its of on or our "
    + "so than that the their them then there these this to vs was we what when where which who "
    + "why will with without you your yours not no new more most all any one two use using")
    .split(" "),
);

/** Lower-case title words worth matching on: 3+ characters, not stopwords. */
export function titleTokens(title: string): Set<string> {
  return new Set(
    title
      .toLowerCase()
      .normalize("NFKD")
      .replace(/[̀-ͯ]/g, "")
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length >= 3 && !STOPWORDS.has(w)),
  );
}

const termSlugs = (p: ArchivePost) => new Set([...p.tags, ...(p.categories ?? [])].map((t) => t.slug));

/**
 * Up to `n` other posts relevant to `current`: shared tags/categories score 3
 * each, shared title words 1 each, newer first among equals. Posts scoring 0
 * are dropped, so the list may be empty (callers then hide the section).
 */
export function relatedPosts<T extends ArchivePost>(current: ArchivePost, posts: T[], n = 5): T[] {
  const mineTerms = termSlugs(current);
  const mineWords = titleTokens(current.title);
  return posts
    .filter((p) => p.slug !== current.slug)
    .map((p) => {
      let score = 0;
      for (const s of termSlugs(p)) if (mineTerms.has(s)) score += 3;
      for (const w of titleTokens(p.title)) if (mineWords.has(w)) score += 1;
      return { p, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || b.p.date.localeCompare(a.p.date))
    .slice(0, n)
    .map((x) => x.p);
}

// ── Table of contents ──────────────────────────────────────────────────────

export type TocItem = { id: string; text: string; level: 2 | 3 };

/** Plain text of an HTML fragment, entities decoded, whitespace collapsed. */
export function htmlText(html: string): string {
  return html
    .replace(/<[^>]*>/g, "")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&nbsp;/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

/** "Why Full Rebuilds Fail!" -> "why-full-rebuilds-fail". Never empty. */
export function slugifyHeading(text: string): string {
  const s = text
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80)
    .replace(/-+$/, "");
  return s || "section";
}

const HEADING = /<h([23])(\s[^>]*)?>([\s\S]*?)<\/h\1>/gi;
const ID_ATTR = /\sid\s*=\s*(?:"([^"]*)"|'([^']*)')/i;

/**
 * Gives every H2/H3 in `html` a stable, unique id (keeping ids it already has;
 * duplicates get -2, -3, …) and returns the rewritten HTML with its TOC.
 * `reserved` are ids already used elsewhere on the page.
 */
export function slugifyHeadings(html: string, reserved: Iterable<string> = []): { html: string; toc: TocItem[] } {
  const used = new Set(reserved);
  const toc: TocItem[] = [];
  const unique = (base: string) => {
    let id = base;
    for (let i = 2; used.has(id); i++) id = `${base}-${i}`;
    used.add(id);
    return id;
  };
  const out = html.replace(HEADING, (whole, lvl: string, attrs: string | undefined, inner: string) => {
    const text = htmlText(inner);
    const level = Number(lvl) as 2 | 3;
    const existing = attrs?.match(ID_ATTR);
    const kept = existing ? (existing[1] ?? existing[2] ?? "").trim() : "";
    if (kept && !used.has(kept)) {
      used.add(kept);
      if (text) toc.push({ id: kept, text, level });
      return whole;
    }
    const id = unique(slugifyHeading(text));
    if (text) toc.push({ id, text, level });
    const rest = (attrs ?? "").replace(ID_ATTR, "");
    return `<h${lvl}${rest} id="${id}">${inner}</h${lvl}>`;
  });
  return { html: out, toc };
}

/** The TOC alone, for callers that don't need the rewritten HTML. */
export const extractToc = (html: string, reserved?: Iterable<string>) => slugifyHeadings(html, reserved).toc;
