import { Marked, Renderer, type Token, type Tokens } from "marked";

/** e.g. "/wslvault" when served from a GitHub project page; empty on the custom domain. */
const BASE = process.env.NEXT_PUBLIC_BASE_PATH ?? "";
// next.config.ts turns trailingSlash on for the static export. Link to /x/ directly,
// as next/link does, so GitHub Pages doesn't redirect every internal link.
const TRAILING_SLASH = process.env.NEXT_STATIC_EXPORT === "true";

export type Heading = { id: string; text: string };

export type Doc = {
  /** Plain text of the page's single `# ` heading. */
  title: string;
  /** That heading's inline markup. */
  titleHtml: string;
  /** Plain text of the first paragraph: the page description. */
  description: string;
  /** Every `## ` heading, in order: "On this page", or the release list. */
  headings: Heading[];
  /** The body, without the title. */
  html: string;
};

const ENTITIES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => ENTITIES[c]);

/** GitHub's heading id rule: lower-case, drop punctuation, each space becomes "-". */
export const slugify = (text: string) =>
  text.trim().toLowerCase().replace(/[^\p{L}\p{M}\p{N}\p{Pc} -]/gu, "").replace(/ /g, "-");

/** The text of inline tokens. Raw HTML contributes nothing. */
function plain(tokens: Token[]): string {
  return tokens
    .map((t) => (t.type === "html" ? "" : "tokens" in t && t.tokens ? plain(t.tokens) : "text" in t ? t.text : ""))
    .join("");
}

/**
 * Allows web, mail and in-page links, and the site's own pages (which get the
 * base path): /, /docs, /docs/<slug> and /releases. Anything else (relative
 * paths, javascript:, data:, a page that doesn't exist) fails the build.
 * check-markdown.mjs checks that every #anchor exists.
 */
function siteHref(href: string, docSlugs: ReadonlySet<string>): string {
  if (/^(https?:|mailto:|#)/i.test(href)) return href;
  const m = /^(\/(?!\/)[^?#]*)(.*)$/.exec(href);
  if (!m) throw new Error(`Markdown link "${href}": use https://…, #anchor or a site path like /docs/<slug>`);
  let path = m[1];
  const doc = /^\/docs\/([^/]+)\/?$/.exec(path);
  if (doc && !docSlugs.has(doc[1])) throw new Error(`Markdown link "${href}": there is no docs page "${doc[1]}"`);
  if (!doc && !/^\/((docs|releases)\/?)?$/.test(path)) throw new Error(`Markdown link "${href}": there is no page ${path}`);
  if (TRAILING_SLASH && !path.endsWith("/") && !/\.\w+$/.test(path)) path += "/";
  return BASE + path + m[2];
}

/**
 * Renders a GitHub-flavoured Markdown page that has exactly one `# ` title.
 * Raw HTML is never passed through: it is shown escaped, as text.
 * `docSlugs` are the valid /docs/<slug> link targets.
 */
export function renderMarkdown(src: string, docSlugs: ReadonlySet<string>): Doc {
  const headings: Heading[] = [];
  const used = new Set<string>();
  const uniqueId = (text: string) => {
    const base = slugify(text) || "section";
    let id = base;
    for (let n = 1; used.has(id); n++) id = `${base}-${n}`;
    used.add(id);
    return id;
  };

  const md = new Marked({
    gfm: true,
    renderer: {
      html({ text }) {
        return escapeHtml(text);
      },
      // After an unclosed inline <code>, <pre>, <kbd> or <script>, marked marks the
      // rest of the paragraph's text as already escaped and would pass it through raw.
      text(token) {
        return Renderer.prototype.text.call(this, { ...token, escaped: false } as Tokens.Text);
      },
      heading({ tokens, depth }) {
        const text = plain(tokens);
        const id = uniqueId(text);
        if (depth === 2) headings.push({ id, text });
        return (
          `<div class="md-h md-h${depth}"><h${depth} id="${id}">${this.parser.parseInline(tokens)}</h${depth}>` +
          `<a class="md-anchor" href="#${id}" aria-label="Link to section: ${escapeHtml(text)}">#</a></div>\n`
        );
      },
      code({ text, lang }) {
        const language = escapeHtml((lang ?? "").split(/\s/)[0]);
        return (
          `<div class="md-code"><div class="md-code-bar"><span class="md-code-lang">${language}</span>` +
          `<button type="button" class="md-copy" hidden>Copy</button></div>` +
          `<pre tabindex="0"><code${language ? ` class="language-${language}"` : ""}>${escapeHtml(text)}</code></pre></div>\n`
        );
      },
      table(token) {
        return `<div class="md-table" role="region" aria-label="Table" tabindex="0">${Renderer.prototype.table.call(this, token)}</div>\n`;
      },
      link(token) {
        return Renderer.prototype.link.call(this, { ...token, href: siteHref(token.href, docSlugs) });
      },
      image(token) {
        return Renderer.prototype.image.call(this, { ...token, href: siteHref(token.href, docSlugs) });
      },
    },
  });

  const tokens = md.lexer(src);
  const titles = tokens.filter((t): t is Tokens.Heading => t.type === "heading" && t.depth === 1);
  if (titles.length !== 1) throw new Error(`A Markdown page needs exactly one "# " title; found ${titles.length}`);
  tokens.splice(tokens.indexOf(titles[0]), 1);
  const lead = tokens.find((t): t is Tokens.Paragraph => t.type === "paragraph");

  const html = md.parser(tokens);
  return {
    title: plain(titles[0].tokens),
    titleHtml: md.parseInline(titles[0].text, { async: false }),
    description: lead ? plain(lead.tokens).replace(/\s+/g, " ").trim() : "",
    headings,
    html,
  };
}
