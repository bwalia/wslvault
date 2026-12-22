import "server-only";

import { cache } from "react";

import { OpsapiConfigError, opsapiBaseUrl } from "./opsapi/config";
import { cmsGet, OpsapiError } from "./opsapi/client";
import { sanitizeArticleHtml } from "./sanitize";

/**
 * Blog articles from the OpsAPI CMS, scoped to the configured namespace.
 *
 * The interactive-articles skill (opsapi-interactive-content) writes posts with
 * OpsAPI's create_post; the public API serves them in the shapes below
 * (opsapi lapis/routes/cms-posts.lua: public_post_summary and public_post).
 * This file maps them to one internal Article type. Nothing else in the app
 * reads OpsAPI's field names.
 */

// ── Internal types ─────────────────────────────────────────────────────────

export type Tag = { name: string; slug: string };

export type Article = {
  id: string;
  slug: string;
  title: string;
  excerpt: string;
  /** Sanitised HTML. Empty on list results, which OpsAPI sends without a body. */
  content: string;
  coverImage: string | null;
  /** ISO 8601, UTC. */
  date: string;
  author: { name: string; url?: string; avatar?: string };
  tags: Tag[];
  /** OpsAPI categories, when the post has any (used for related posts). */
  categories: Tag[];
};

export type Embed = { publicId: string; url: string; title: string; kind: string | null };
export type Faq = { question: string; answer: string };
export type Source = { title: string; url: string; publisher?: string; checkedOn?: string };

export type ArticleDetail = Article & {
  updatedAt: string | null;
  seoTitle: string | null;
  seoDescription: string | null;
  readingMinutes: number | null;
  /** Interactive blocks that are live, matched to placeholders in `content`. */
  embeds: Embed[];
  faq: Faq[];
  sources: Source[];
};

// ── OpsAPI shapes (only the fields we read) ────────────────────────────────

type RawTag = { name?: unknown; slug?: unknown };

type RawPost = {
  uuid?: unknown;
  slug?: unknown;
  title?: unknown;
  excerpt?: unknown;
  content_html?: unknown;
  featured_image_url?: unknown;
  author_name?: unknown;
  published_at?: unknown;
  updated_at?: unknown;
  reading_minutes?: unknown;
  tags?: unknown;
  categories?: unknown;
  seo_title?: unknown;
  seo_description?: unknown;
  content_meta?: { faq?: unknown; sources?: unknown } | null;
  embeds?: unknown;
  // Not in OpsAPI's public shape today; checked defensively if it ever appears.
  status?: unknown;
  visibility?: unknown;
  namespace?: unknown;
  namespace_slug?: unknown;
};

type ListBody = { data?: RawPost[]; meta?: { totalPages?: number } };
type DetailBody = { data?: RawPost };

// ── Mapping ────────────────────────────────────────────────────────────────

const str = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

const EXCERPT_LENGTH = 160;

/** Plain text from HTML: tags and entities out, whitespace collapsed. */
export function stripHtml(html: string): string {
  return html
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;/g, "'")
    .replace(/&#?\w+;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** An excerpt built from the body: ~160 characters, cut at a word, with "…". */
export function excerptFrom(html: string, max = EXCERPT_LENGTH): string {
  const text = stripHtml(html);
  if (text.length <= max) return text;
  const cut = text.slice(0, max);
  const atWord = cut.slice(0, cut.lastIndexOf(" ") > max * 0.6 ? cut.lastIndexOf(" ") : max);
  return `${atWord.replace(/[\s,.;:–—-]+$/, "")}…`;
}

/** OpsAPI timestamps are UTC without a zone marker: "2026-11-27 09:12:44.123456". */
function toIsoDate(v: unknown): string | null {
  const s = str(v);
  if (!s) return null;
  let norm = s.replace(" ", "T").replace(/(\.\d{3})\d+/, "$1");
  if (!/[zZ]|[+-]\d\d:?\d\d$/.test(norm)) norm += "Z";
  const t = Date.parse(norm);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

function slugify(s: string): string {
  return s
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/[\s_-]+/g, "-");
}

function mapTags(v: unknown): Tag[] {
  if (!Array.isArray(v)) return [];
  const seen = new Set<string>();
  const out: Tag[] = [];
  for (const t of v as RawTag[]) {
    const name = str(t?.name);
    const slug = str(t?.slug) || slugify(name);
    if (!name || !slug || seen.has(slug)) continue;
    seen.add(slug);
    out.push({ name, slug });
  }
  return out;
}

/** Only http(s) image URLs; root-relative ones are served from OpsAPI. */
function safeUrl(v: unknown): string | null {
  const s = str(v);
  if (!s) return null;
  try {
    const u = new URL(s, `${opsapiBaseUrl()}/`);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : null;
  } catch {
    return null;
  }
}

/**
 * Whether a raw post may be shown: published, public, and not marked as
 * belonging to any other namespace. OpsAPI's public endpoints already filter
 * on all three; this is a second check in case that ever changes.
 */
function isShowable(p: RawPost, namespace: string): boolean {
  const ns = str(p.namespace) || str(p.namespace_slug);
  if (ns && ns !== namespace) return false;
  if (p.status !== undefined && p.status !== "published") return false;
  if (p.visibility !== undefined && p.visibility !== "public") return false;
  return Boolean(str(p.slug) && str(p.title) && toIsoDate(p.published_at));
}

function mapArticle(p: RawPost, content: string): Article {
  const author = str(p.author_name);
  return {
    id: str(p.uuid) || str(p.slug),
    slug: str(p.slug),
    title: str(p.title),
    excerpt: str(p.excerpt) || (content ? excerptFrom(content) : ""),
    content,
    coverImage: safeUrl(p.featured_image_url),
    date: toIsoDate(p.published_at)!,
    author: { name: author || "WSLVault team" },
    tags: mapTags(p.tags),
    categories: mapTags(p.categories),
  };
}

function mapEmbeds(v: unknown): Embed[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((e) => {
    const publicId = str(e?.public_id);
    const url = str(e?.url);
    if (!/^[A-Za-z0-9]+$/.test(publicId)) return [];
    try {
      if (new URL(url).protocol !== "https:") return [];
    } catch {
      return [];
    }
    return [{ publicId, url, title: str(e?.title) || "Interactive tool", kind: str(e?.kind) || null }];
  });
}

function mapFaq(v: unknown): Faq[] {
  if (!Array.isArray(v)) return [];
  return v
    .map((f) => ({ question: str(f?.question), answer: str(f?.answer) }))
    .filter((f) => f.question && f.answer);
}

function mapSources(v: unknown): Source[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((s) => {
    const url = safeUrl(s?.url);
    const title = str(s?.title);
    if (!url || !title) return [];
    return [{ title, url, publisher: str(s?.publisher) || undefined, checkedOn: str(s?.checked_on) || undefined }];
  });
}

const newestFirst = (a: Article, b: Article) => b.date.localeCompare(a.date);

// ── Fetching ───────────────────────────────────────────────────────────────

/** OpsAPI caps perPage at 50; 20 pages is 1,000 posts, far beyond this blog. */
const FETCH_PER_PAGE = 50;
const FETCH_MAX_PAGES = 20;

export type ArticlesResult = { articles: Article[]; error: boolean };

/**
 * The last list and posts OpsAPI served. Without them, a page rebuilt during an
 * OpsAPI outage would be cached empty or "unavailable", replacing a good one. On
 * globalThis because each route's bundle can hold its own copy of this module.
 */
type LastGood = { list?: Article[]; posts: Map<string, ArticleDetail> };
const store = globalThis as typeof globalThis & { __wslvaultLastGood?: LastGood };
const lastGood: LastGood = (store.__wslvaultLastGood ??= { posts: new Map() });

/**
 * Every published article in the namespace, newest first, without bodies.
 * Never throws: OpsAPI trouble gives the last list that loaded, or
 * { articles: [], error: true } if none has since this server started.
 * Cached per request (React cache) and in the fetch cache for 5 minutes.
 */
export const getAllArticles = cache(async (): Promise<ArticlesResult> => {
  try {
    const raws: RawPost[] = [];
    let namespace = "";
    for (let page = 1; page <= FETCH_MAX_PAGES; page++) {
      const res = await cmsGet<ListBody>("posts", { page, perPage: FETCH_PER_PAGE });
      if (!res) return { articles: [], error: false }; // namespace not configured (prod)
      namespace = res.namespace;
      const data = Array.isArray(res.body.data) ? res.body.data : [];
      raws.push(...data);
      const totalPages = Number(res.body.meta?.totalPages) || 1;
      if (page >= totalPages || data.length < FETCH_PER_PAGE) break;
    }

    const showable = raws.filter((p) => isShowable(p, namespace));
    // A post without an excerpt gets one from its body (fetched, and cached, per post).
    const articles = await Promise.all(
      showable.map(async (p) => {
        if (str(p.excerpt)) return mapArticle(p, "");
        const detail = await fetchDetail(str(p.slug)).catch(() => null);
        const a = mapArticle(p, "");
        if (detail) a.excerpt = excerptFrom(str(detail.content_html));
        return a;
      }),
    );

    const unique = new Map(articles.map((a) => [a.slug, a]));
    const sorted = [...unique.values()].sort(newestFirst);
    lastGood.list = sorted;
    // Drop posts that are no longer published, so the map can't grow forever.
    for (const slug of lastGood.posts.keys()) if (!unique.has(slug)) lastGood.posts.delete(slug);
    return { articles: sorted, error: false };
  } catch (err) {
    if (err instanceof OpsapiConfigError) throw err; // dev only: fail loudly
    console.error("[articles] list failed:", err instanceof Error ? err.message : err);
    if (lastGood.list) return { articles: lastGood.list, error: false };
    return { articles: [], error: true };
  }
});

async function fetchDetail(slug: string): Promise<RawPost | null> {
  // count=0: a server render must not count as a reader's view.
  const res = await cmsGet<DetailBody>(`posts/${encodeURIComponent(slug)}`, { count: 0 });
  if (!res || !res.body.data || !isShowable(res.body.data, res.namespace)) return null;
  return res.body.data;
}

export type ArticleResult =
  | { status: "ok"; article: ArticleDetail }
  | { status: "not-found" }
  | { status: "error" };

/**
 * One published article by slug, with its sanitised body. Never throws: OpsAPI
 * trouble gives the copy that last loaded, or "error" if there is none.
 */
export const getArticle = cache(async (slug: string): Promise<ArticleResult> => {
  if (!slug || slug.length > 200) return { status: "not-found" };
  try {
    const p = await fetchDetail(slug);
    if (!p) return { status: "not-found" };
    const embeds = mapEmbeds(p.embeds);
    const content = sanitizeArticleHtml(str(p.content_html));
    const readingMinutes = Number(p.reading_minutes);
    const article: ArticleDetail = {
      ...mapArticle(p, content),
      updatedAt: toIsoDate(p.updated_at),
      seoTitle: str(p.seo_title) || null,
      seoDescription: str(p.seo_description) || null,
      readingMinutes: Number.isFinite(readingMinutes) && readingMinutes > 0 ? readingMinutes : null,
      embeds,
      faq: mapFaq(p.content_meta?.faq),
      sources: mapSources(p.content_meta?.sources),
    };
    lastGood.posts.set(slug, article);
    return { status: "ok", article };
  } catch (err) {
    if (err instanceof OpsapiConfigError) throw err; // dev only: fail loudly
    if (err instanceof OpsapiError && err.status === 404) return { status: "not-found" };
    console.error(`[articles] get "${slug}" failed:`, err instanceof Error ? err.message : err);
    const kept = lastGood.posts.get(slug);
    return kept ? { status: "ok", article: kept } : { status: "error" };
  }
});

// ── Derived views (pure) ───────────────────────────────────────────────────

export const PAGE_SIZE = 10;

export function pageCount(total: number): number {
  return Math.max(1, Math.ceil(total / PAGE_SIZE));
}

export function pageOf<T>(items: T[], page: number): T[] {
  return items.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
}

export type TagCount = Tag & { count: number };

/** Tags with how many articles carry each, most used first. */
export function tagCounts(articles: Article[]): TagCount[] {
  const map = new Map<string, TagCount>();
  for (const a of articles) {
    for (const t of a.tags) {
      const e = map.get(t.slug);
      if (e) e.count++;
      else map.set(t.slug, { ...t, count: 1 });
    }
  }
  return [...map.values()].sort((x, y) => y.count - x.count || x.name.localeCompare(y.name));
}

export function withTag(articles: Article[], tagSlug: string): Article[] {
  return articles.filter((a) => a.tags.some((t) => t.slug === tagSlug));
}
