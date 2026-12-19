import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";

import { readDoc } from "./content";
import type { Doc } from "./markdown";
import { DOCS_NAV, DOCS_PAGES, GITHUB, docPath } from "./nav";

/**
 * The docs page frame: a sidebar (a disclosure menu on small screens), the
 * title, an optional "On this page" list of H2s, the Markdown body, and a footer.
 */
export function DocShell({
  kicker,
  doc,
  nav,
  menu,
  toc = true,
  children,
}: {
  kicker: string;
  doc: Doc;
  nav: ReactNode;
  /** Shown on the small-screen menu button. */
  menu: string;
  toc?: boolean;
  children?: ReactNode;
}) {
  const showToc = toc && doc.headings.length > 0;
  return (
    <div className="wrap doc-wrap doc-layout">
      <div className="doc-aside">{nav}</div>
      {/* Keyed so it closes again after navigating. */}
      <details className="doc-menu" key={menu}>
        <summary>
          <span className="doc-menu-hint">Menu</span>
          <span className="doc-menu-current">{menu}</span>
        </summary>
        {nav}
      </details>

      <main id="main" className="doc-main">
        <article className={showToc ? "doc-article doc-article-toc" : "doc-article"}>
          <header className="doc-head">
            <p className="kicker">{kicker}</p>
            <h1 dangerouslySetInnerHTML={{ __html: doc.titleHtml }} />
          </header>
          {showToc && (
            <nav className="doc-toc" aria-label="On this page">
              <p className="doc-label">On this page</p>
              <ul>
                {doc.headings.map((h) => (
                  <li key={h.id}>
                    <a href={`#${h.id}`}>{h.text}</a>
                  </li>
                ))}
              </ul>
            </nav>
          )}
          <div className="md" dangerouslySetInnerHTML={{ __html: doc.html }} />
          {children}
        </article>
      </main>
    </div>
  );
}

function DocsNav({ current }: { current: string }) {
  return (
    <nav className="doc-nav" aria-label="Documentation">
      {DOCS_NAV.map((g) => (
        <div className="doc-nav-group" key={g.title}>
          <p className="doc-label">{g.title}</p>
          <ul>
            {g.pages.map((p) => (
              <li key={p.slug}>
                <Link href={docPath(p.slug)} aria-current={p.slug === current ? "page" : undefined}>
                  {p.title}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}

/** One docs page: /docs for "index", /docs/<slug> otherwise. */
export function DocPage({ slug }: { slug: string }) {
  const i = DOCS_PAGES.findIndex((p) => p.slug === slug);
  const page = DOCS_PAGES[i];
  const prev = DOCS_PAGES[i - 1];
  const next = DOCS_PAGES[i + 1];
  return (
    <DocShell kicker={page.group} doc={readDoc(slug)} nav={<DocsNav current={slug} />} menu={page.title}>
      <footer className="doc-foot">
        <a className="doc-edit" href={`${GITHUB}/edit/main/www/content/docs/${slug}.md`}>
          Edit this page on GitHub
        </a>
        <nav className="doc-pager" aria-label="Previous and next page">
          {prev && (
            <Link className="doc-pager-link" href={docPath(prev.slug)} rel="prev">
              <span>Previous</span>
              {prev.title}
            </Link>
          )}
          {next && (
            <Link className="doc-pager-link doc-pager-next" href={docPath(next.slug)} rel="next">
              <span>Next</span>
              {next.title}
            </Link>
          )}
        </nav>
      </footer>
    </DocShell>
  );
}

/** Title, description, canonical URL and Open Graph for a Markdown page. */
export function pageMetadata(doc: Doc, path: string): Metadata {
  const url = `${path}/`; // the static export serves /path/index.html
  const ogTitle = `${doc.title} · WSLVault`;
  return {
    title: doc.title,
    description: doc.description,
    alternates: { canonical: url },
    openGraph: { type: "article", url, title: ogTitle, description: doc.description, siteName: "WSLVault" },
    twitter: { card: "summary", title: ogTitle, description: doc.description },
  };
}

export const docMetadata = (slug: string) => pageMetadata(readDoc(slug), docPath(slug));
