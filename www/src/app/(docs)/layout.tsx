import Link from "next/link";

import { CopyButtons } from "@/components/docs/CopyButtons";
import { GITHUB } from "@/components/docs/nav";
import "./docs.css";

const SITE_VERSION = process.env.NEXT_PUBLIC_SITE_VERSION || "dev";
const SITE_SHA = process.env.NEXT_PUBLIC_SITE_SHA || "";

const LockIcon = () => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M7 11V8a5 5 0 0 1 10 0v3" />
    <path d="M5 11h14v9H5z" />
  </svg>
);

const Brand = () => (
  <>
    <span className="brand-mark"><LockIcon /></span>
    <span>WSL<span className="brand-accent">Vault</span></span>
  </>
);

/** /docs and /releases: the landing page's nav and footer, around a docs frame. */
export default function DocsLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="doc-site">
      <a className="doc-skip" href="#main">Skip to content</a>
      <header className="nav">
        <div className="wrap doc-wrap nav-inner">
          <Link className="brand" href="/" aria-label="WSLVault home"><Brand /></Link>
          <nav className="nav-links" aria-label="Site">
            <Link href="/docs">Docs</Link>
            <Link href="/releases">Release notes</Link>
            <Link href="/blogs">Blog</Link>
            <a className="nav-cta" href={GITHUB}>GitHub</a>
          </nav>
        </div>
      </header>

      {children}

      <footer>
        <div className="wrap doc-wrap foot-inner">
          <div className="brand doc-foot-brand"><Brand /></div>
          <nav className="foot-links" aria-label="Footer">
            <Link href="/">Home</Link>
            <Link href="/docs">Docs</Link>
            <Link href="/releases">Release notes</Link>
            <Link href="/blogs">Blog</Link>
            <a href={GITHUB}>GitHub</a>
          </nav>
          <div className="foot-meta">
            <div className="foot-note">© {new Date().getFullYear()} WSLVault · Open source</div>
            <div className="foot-note">
              Sponsored by{" "}
              <a className="foot-sponsor" href="https://www.workstation.co.uk/en" rel="sponsored noopener">
                workstation.co.uk
              </a>
            </div>
            <a
              className="foot-version"
              href={SITE_SHA ? `${GITHUB}/commit/${SITE_SHA}` : `${GITHUB}/tree/main`}
              title={SITE_SHA ? `Commit ${SITE_SHA}` : "Published site version"}
            >
              {SITE_VERSION}
            </a>
          </div>
        </div>
      </footer>
      <CopyButtons />
    </div>
  );
}
