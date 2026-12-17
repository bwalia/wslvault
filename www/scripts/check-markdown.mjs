// Checks the docs Markdown renderer's safety rules. Run: npm test (Node 24 strips the types).
import assert from "node:assert/strict";
import fs from "node:fs";

process.env.NEXT_PUBLIC_BASE_PATH = "/base";
process.env.NEXT_STATIC_EXPORT = "true";
const { renderMarkdown, slugify } = await import("../src/components/docs/markdown.ts");

const slugs = new Set(["secrets"]);
const page = (body) => renderMarkdown(`# Title\n\nLead paragraph.\n\n${body}\n`, slugs);

// Raw HTML is escaped, never passed through, inline or as a block.
const raw = page('<script>alert(1)</script>\n\nText <img src=x onerror="alert(1)"> here.').html;
assert.ok(!raw.includes("<script") && !raw.includes("<img"), raw);
assert.ok(raw.includes("&lt;script&gt;") && raw.includes("&lt;img"), raw);
// Still escaped after an unclosed inline tag, which makes marked treat the rest as raw.
for (const tag of ["code", "kbd", "pre", "script"]) {
  const after = page(`Press <${tag}> then <img src=x onerror=alert(1)// here`).html;
  assert.ok(!after.includes("<img"), after);
}

// Code is escaped and gets a copy button.
const code = page("```bash\necho '<b>'\n```").html;
assert.ok(code.includes("echo &#39;&lt;b&gt;&#39;") && code.includes('class="md-copy"'), code);

// Site links get the base path and the export's trailing slash; anchors survive.
assert.ok(page("[s](/docs/secrets#rotation)").html.includes('href="/base/docs/secrets/#rotation"'));
assert.ok(page("[r](/releases)").html.includes('href="/base/releases/"'));
assert.ok(page("[g](https://github.com/x)").html.includes('href="https://github.com/x"'));
assert.ok(page("[a](#here)").html.includes('href="#here"'));

// Anything else fails the build rather than shipping a broken or unsafe link.
for (const bad of ["javascript:alert(1)", "data:text/html,x", "secrets.md", "//evil.example", "/docs/nope",
                   "/docs/secrets/deeper", "/nowhere"]) {
  assert.throws(() => page(`[x](${bad})`), /Markdown link/, bad);
}

// Heading ids follow GitHub's rule, are unique, and H2s feed "On this page".
assert.equal(slugify("Init, unseal & seal"), "init-unseal--seal");
const doc = page("## Set up `X-Vault-Token`\n\n## Notes\n\n## Notes\n\n### Deeper");
assert.deepEqual(doc.headings.map((h) => h.id), ["set-up-x-vault-token", "notes", "notes-1"]);
assert.ok(doc.html.includes('<h2 id="set-up-x-vault-token">Set up <code>X-Vault-Token</code></h2>'));
assert.deepEqual(page("## Notes 1\n\n## Notes\n\n## Notes").headings.map((h) => h.id), ["notes-1", "notes", "notes-2"]);

// Title and description come from the one H1 and the first paragraph.
assert.equal(doc.title, "Title");
assert.equal(doc.description, "Lead paragraph.");
assert.ok(!doc.html.includes("<h1"));
assert.throws(() => renderMarkdown("No title", slugs), /exactly one/);
assert.throws(() => renderMarkdown("# One\n\n# Two", slugs), /exactly one/);

// Every #anchor in the real docs pages and release notes points at a heading that exists.
const docsDir = new URL("../content/docs/", import.meta.url);
const files = fs.readdirSync(docsDir).filter((f) => f.endsWith(".md"));
const linkable = new Set(files.map((f) => f.slice(0, -3)).filter((s) => s !== "index"));
const pages = new Map(files.map((f) => {
  const route = f === "index.md" ? "/base/docs/" : `/base/docs/${f.slice(0, -3)}/`;
  return [route, renderMarkdown(fs.readFileSync(new URL(f, docsDir), "utf8"), linkable).html];
}));
pages.set("/base/releases/", renderMarkdown(fs.readFileSync(new URL("../../CHANGELOG.md", import.meta.url), "utf8"), linkable).html);
const ids = new Map([...pages].map(([route, html]) => [route, new Set([...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]))]));
let anchors = 0;
for (const [route, html] of pages) {
  for (const [, href] of html.matchAll(/href="((?:\/base\/[^"#]*)?#[^"]*)"/g)) {
    const [path, frag] = href.split("#");
    const target = path || route;
    assert.ok(ids.has(target), `${route} links to ${href}: no such page`);
    assert.ok(ids.get(target).has(decodeURIComponent(frag)), `${route} links to ${href}: no such heading`);
    anchors++;
  }
}

console.log(`markdown renderer: ok; ${pages.size} pages, ${anchors} anchors resolve`);
