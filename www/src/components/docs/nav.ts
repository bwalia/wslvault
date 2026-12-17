/**
 * The docs sidebar: the one source of page order, grouping and titles.
 * Every slug here must have www/content/docs/<slug>.md, and every file must be
 * listed here; the build fails otherwise. Previous/next links follow this order.
 */
export const DOCS_NAV = [
  {
    title: "Start here",
    pages: [
      { slug: "index", title: "Overview" },
      { slug: "getting-started", title: "Getting started" },
      { slug: "concepts", title: "Core concepts" },
    ],
  },
  {
    title: "Using WSLVault",
    pages: [
      { slug: "authentication", title: "Authentication" },
      { slug: "tenants-and-policies", title: "Tenants, policies and access control" },
      { slug: "secrets", title: "Secrets" },
      { slug: "transit", title: "Transit encryption" },
      { slug: "pki", title: "PKI and certificates" },
      { slug: "kubernetes", title: "Kubernetes and External Secrets" },
      { slug: "cli-and-sdks", title: "CLI and SDKs" },
    ],
  },
  {
    title: "Operating WSLVault",
    pages: [
      { slug: "operations", title: "Operations" },
      { slug: "replication", title: "Multi-region replication" },
    ],
  },
  {
    title: "Reference",
    pages: [
      { slug: "api", title: "API overview" },
      { slug: "security", title: "Security model" },
    ],
  },
];

export const DOCS_PAGES = DOCS_NAV.flatMap((g) => g.pages.map((p) => ({ ...p, group: g.title })));

export const GITHUB = "https://github.com/bwalia/wslvault";

/** Site-relative path of a docs page; next/link adds the base path and trailing slash. */
export const docPath = (slug: string) => (slug === "index" ? "/docs" : `/docs/${slug}`);
