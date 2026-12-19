// Unit tests for the pure blog archive helpers. Run: npm test
// (node --test; Node 24 strips the TypeScript types of the imported module.)
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildArchiveTree,
  currentPeriods,
  dayLabel,
  monthLabel,
  paginate,
  parseMonth,
  parseWeek,
  parseYear,
  postsInMonth,
  postsInWeek,
  postsInYear,
  recentWeeks,
  relatedPosts,
  slugifyHeadings,
  weekLabel,
  weekStart,
} from "./blog-archive.ts";

const tag = (slug) => ({ name: slug, slug });
const post = (slug, date, tags = [], title = slug) => ({ slug, title, date, tags: tags.map(tag) });

test("weekStart is the Monday (UTC) of the week", () => {
  assert.equal(weekStart("2026-12-14T00:00:00Z"), "2026-12-14"); // Monday
  assert.equal(weekStart("2026-12-20T23:59:59Z"), "2026-12-14"); // Sunday
  assert.equal(weekStart("2026-12-21T00:00:00Z"), "2026-12-21"); // next Monday
  assert.equal(weekStart("2027-01-01T10:00:00Z"), "2026-12-28"); // across a year
  assert.equal(weekStart("2026-03-01T12:00:00Z"), "2026-02-23"); // across a month
  assert.equal(weekStart(new Date(Date.UTC(2026, 11, 16))), "2026-12-14");
  assert.equal(weekStart("not a date"), "");
});

test("labels are pinned to day-month-year English", () => {
  assert.equal(weekLabel("2026-12-14"), "Week of 14 Dec 2026");
  assert.equal(dayLabel("2026-01-05T09:00:00Z"), "5 Jan 2026");
  assert.equal(monthLabel(2026, 12), "December 2026");
});

const posts = [
  post("a", "2026-12-15T09:00:00Z"),
  post("b", "2026-12-14T08:00:00Z"),
  post("c", "2026-12-02T08:00:00Z"),
  post("d", "2026-11-30T08:00:00Z"),
  post("e", "2026-11-03T08:00:00Z"),
  post("f", "2025-07-01T08:00:00Z"),
];

test("buildArchiveTree counts years and months, newest first, only non-empty", () => {
  const tree = buildArchiveTree(posts);
  assert.deepEqual(tree.map((y) => [y.year, y.count]), [[2026, 5], [2025, 1]]);
  assert.deepEqual(tree[0].months.map((m) => [m.month, m.count, m.label, m.href]), [
    [12, 3, "December 2026", "/blogs/archive/2026/12"],
    [11, 2, "November 2026", "/blogs/archive/2026/11"],
  ]);
  assert.equal(tree[0].href, "/blogs/archive/2026");
  assert.deepEqual(tree[1].months.map((m) => m.href), ["/blogs/archive/2025/07"]);
  // Year totals equal the sum of their months and the total equals the input.
  assert.equal(tree.reduce((n, y) => n + y.count, 0), posts.length);
  assert.deepEqual(buildArchiveTree([]), []);
});

test("recentWeeks keeps only weeks with posts, newest first, capped at n", () => {
  const weeks = recentWeeks(posts, 4);
  assert.deepEqual(weeks.map((w) => [w.start, w.count]), [
    ["2026-12-14", 2],
    ["2026-11-30", 2],
    ["2026-11-02", 1],
    ["2025-06-30", 1],
  ]);
  assert.equal(weeks[0].label, "Week of 14 Dec 2026");
  assert.equal(weeks[0].href, "/blogs/archive/week/2026-12-14");
  assert.equal(recentWeeks(posts, 2).length, 2);
});

test("filters agree with the tree", () => {
  assert.equal(postsInYear(posts, 2026).length, 5);
  assert.equal(postsInMonth(posts, 2026, 11).length, 2);
  assert.deepEqual(postsInWeek(posts, "2026-11-30").map((p) => p.slug), ["c", "d"]);
});

test("currentPeriods counts this week and this month", () => {
  const { week, month } = currentPeriods(posts, new Date("2026-12-16T12:00:00Z"));
  assert.deepEqual(week, { label: "Week of 14 Dec 2026", count: 2, href: "/blogs/archive/week/2026-12-14" });
  assert.deepEqual(month, { label: "December 2026", count: 3, href: "/blogs/archive/2026/12" });
});

test("URL params are strict", () => {
  assert.equal(parseYear("2026"), 2026);
  assert.equal(parseYear("26"), null);
  assert.equal(parseMonth("03"), 3);
  assert.equal(parseMonth("3"), null);
  assert.equal(parseMonth("13"), null);
  assert.equal(parseWeek("2026-12-14"), "2026-12-14");
  assert.equal(parseWeek("2026-12-15"), null); // a Tuesday
  assert.equal(parseWeek("2026-02-30"), null);
});

test("paginate", () => {
  const r = paginate([1, 2, 3, 4, 5], 2, 2);
  assert.deepEqual(r, { items: [3, 4], pages: 3 });
  assert.equal(paginate([], 1).pages, 1);
});

test("relatedPosts scores tags 3, title words 1, excludes current, drops zero", () => {
  const cur = post("cur", "2026-12-01T00:00:00Z", ["dns", "go"], "Scaling DNS zones");
  const all = [
    cur,
    post("two-tags", "2026-10-01T00:00:00Z", ["dns", "go"], "Something else"),
    post("one-tag-new", "2026-11-20T00:00:00Z", ["dns"], "Other"),
    post("one-tag-old", "2026-09-20T00:00:00Z", ["go"], "Unrelated words"),
    post("title-only", "2026-12-10T00:00:00Z", [], "Zones and records"),
    post("nothing", "2026-12-12T00:00:00Z", ["css"], "The and of"),
  ];
  assert.deepEqual(relatedPosts(cur, all, 5).map((p) => p.slug), [
    "two-tags",
    "one-tag-new",
    "one-tag-old",
    "title-only",
  ]);
  assert.equal(relatedPosts(cur, all, 2).length, 2);
  // Categories count like tags.
  const withCat = { ...post("cat", "2026-01-01T00:00:00Z"), categories: [tag("dns")] };
  assert.deepEqual(relatedPosts(cur, [withCat], 5).map((p) => p.slug), ["cat"]);
  // Nothing relevant: empty.
  assert.deepEqual(relatedPosts(post("x", "2026-01-01T00:00:00Z", [], "Alpha"), all, 5), []);
});

test("slugifyHeadings adds unique ids to h2/h3 and builds the TOC", () => {
  const html = [
    "<h2>Intro &amp; setup</h2>",
    "<p>x</p>",
    "<h3>Step <code>one</code></h3>",
    "<h2>Intro &amp; setup</h2>",
    "<h2 id=\"kept\">Kept id</h2>",
    "<h4>Not in TOC</h4>",
    "<h2>FAQ</h2>",
    "<h2>Café ünïcode</h2>",
  ].join("");
  const { html: out, toc } = slugifyHeadings(html, ["faq"]);
  assert.deepEqual(toc, [
    { id: "intro-setup", text: "Intro & setup", level: 2 },
    { id: "step-one", text: "Step one", level: 3 },
    { id: "intro-setup-2", text: "Intro & setup", level: 2 },
    { id: "kept", text: "Kept id", level: 2 },
    { id: "faq-2", text: "FAQ", level: 2 },
    { id: "cafe-unicode", text: "Café ünïcode", level: 2 },
  ]);
  assert.match(out, /<h2 id="intro-setup">Intro &amp; setup<\/h2>/);
  assert.match(out, /<h3 id="step-one">Step <code>one<\/code><\/h3>/);
  assert.match(out, /<h2 id="intro-setup-2">/);
  assert.match(out, /<h2 id="kept">Kept id<\/h2>/);
  assert.match(out, /<h4>Not in TOC<\/h4>/);
  // Every TOC id appears exactly once in the HTML.
  for (const t of toc) assert.equal(out.split(`id="${t.id}"`).length, 2, t.id);
});
