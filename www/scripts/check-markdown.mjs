// Checks the docs Markdown renderer's safety rules. Run: npm test (Node 24 strips the types).
import assert from "node:assert/strict";

process.env.NEXT_PUBLIC_BASE_PATH = "/base";
process.env.NEXT_STATIC_EXPORT = "true";
const { renderMarkdown, slugify } = await import("../src/components/docs/markdown.ts");

const slugs = new Set(["secrets"]);
const page = (body) => renderMarkdown(`# Title\n\nLead paragraph.\n\n${body}\n`, slugs);

// Raw HTML is escaped, never passed through, inline or as a block.
const raw = page('<script>alert(1)</script>\n\nText <img src=x onerror="alert(1)"> here.').html;
assert.ok(!raw.includes("<script") && !raw.includes("<img"), raw);
assert.ok(raw.includes("&lt;script&gt;") && raw.includes("&lt;img"), raw);

// Code is escaped and gets a copy button.
const code = page("```bash\necho '<b>'\n```").html;
assert.ok(code.includes("echo &#39;&lt;b&gt;&#39;") && code.includes('class="md-copy"'), code);

// Site links get the base path and the export's trailing slash; anchors survive.
assert.ok(page("[s](/docs/secrets#rotation)").html.includes('href="/base/docs/secrets/#rotation"'));
assert.ok(page("[r](/releases)").html.includes('href="/base/releases/"'));
assert.ok(page("[g](https://github.com/x)").html.includes('href="https://github.com/x"'));
assert.ok(page("[a](#here)").html.includes('href="#here"'));

// Anything else fails the build rather than shipping a broken or unsafe link.
for (const bad of ["javascript:alert(1)", "data:text/html,x", "secrets.md", "//evil.example", "/docs/nope"]) {
  assert.throws(() => page(`[x](${bad})`), /Markdown link/, bad);
}

// Heading ids follow GitHub's rule, are unique, and H2s feed "On this page".
assert.equal(slugify("Init, unseal & seal"), "init-unseal--seal");
const doc = page("## Set up `X-Vault-Token`\n\n## Notes\n\n## Notes\n\n### Deeper");
assert.deepEqual(doc.headings.map((h) => h.id), ["set-up-x-vault-token", "notes", "notes-1"]);
assert.ok(doc.html.includes('<h2 id="set-up-x-vault-token">Set up <code>X-Vault-Token</code></h2>'));

// Title and description come from the one H1 and the first paragraph.
assert.equal(doc.title, "Title");
assert.equal(doc.description, "Lead paragraph.");
assert.ok(!doc.html.includes("<h1"));
assert.throws(() => renderMarkdown("No title", slugs), /exactly one/);
assert.throws(() => renderMarkdown("# One\n\n# Two", slugs), /exactly one/);

console.log("markdown renderer: ok");
