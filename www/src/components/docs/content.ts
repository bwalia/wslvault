import fs from "node:fs";
import path from "node:path";

import { renderMarkdown } from "./markdown";
import { DOCS_PAGES } from "./nav";

// Build-time reads; `next build` runs in www/.
const DOCS_DIR = path.join(process.cwd(), "content", "docs");
// The root CHANGELOG.md sits beside www/: in a checkout, and in the image, whose
// Dockerfile copies it to ../CHANGELOG.md.
const CHANGELOG = path.join(process.cwd(), "..", "CHANGELOG.md");

/** Valid /docs/<slug> link targets (the docs home is /docs). */
const LINKABLE = new Set(DOCS_PAGES.map((p) => p.slug).filter((s) => s !== "index"));

/** The docs slugs. Fails the build if the sidebar and content/docs disagree. */
export function docSlugs(): string[] {
  const files = fs
    .readdirSync(DOCS_DIR)
    .filter((f) => f.endsWith(".md"))
    .map((f) => f.slice(0, -3));
  const listed = DOCS_PAGES.map((p) => p.slug);
  if ([...files].sort().join() !== [...listed].sort().join()) {
    throw new Error(`www/content/docs has [${files}] but DOCS_NAV in nav.ts lists [${listed}]; they must match`);
  }
  return listed;
}

export const readDoc = (slug: string) =>
  renderMarkdown(fs.readFileSync(path.join(DOCS_DIR, `${slug}.md`), "utf8"), LINKABLE);

export const readChangelog = () => renderMarkdown(fs.readFileSync(CHANGELOG, "utf8"), LINKABLE);
