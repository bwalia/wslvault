import "server-only";

import sanitizeHtml from "sanitize-html";

/**
 * Sanitise article HTML from the CMS before it is rendered.
 *
 * Keeps ordinary rich text (headings, lists, links, images, code, tables,
 * figures) and the interactive-block placeholders the skill writes,
 * <div data-opsapi-form="…/f/<id>" data-title="…"></div>, which the article
 * page swaps for the live tool (see components/blog/ArticleBody.tsx).
 * Scripts, styles, iframes, event handlers and non-http(s) URLs are removed.
 */
const OPTIONS: sanitizeHtml.IOptions = {
  allowedTags: [
    ...sanitizeHtml.defaults.allowedTags,
    "img", "h2", "figure", "figcaption", "picture", "del", "ins", "sup", "sub",
    "details", "summary", "mark", "kbd", "samp",
  ],
  allowedAttributes: {
    a: ["href", "name", "target", "rel", "title"],
    img: ["src", "alt", "title", "width", "height", "loading"],
    div: ["class", "data-opsapi-form", "data-title"],
    pre: ["class"],
    code: ["class"],
    span: ["class"],
    th: ["colspan", "rowspan", "align", "scope"],
    td: ["colspan", "rowspan", "align"],
    ol: ["start", "type"],
    h2: ["id"], h3: ["id"], h4: ["id"], h5: ["id"], h6: ["id"],
  },
  allowedSchemes: ["http", "https", "mailto"],
  allowedSchemesByTag: { img: ["http", "https"] },
  allowProtocolRelative: false,
  transformTags: {
    // The page title is the only h1.
    h1: "h2",
    a: (tagName, attribs) => {
      if (attribs.target === "_blank") attribs.rel = "noopener noreferrer";
      else delete attribs.target;
      return { tagName, attribs };
    },
    img: (tagName, attribs) => ({ tagName, attribs: { ...attribs, loading: "lazy" } }),
  },
};

export function sanitizeArticleHtml(html: string): string {
  return sanitizeHtml(html, OPTIONS);
}
