import Link from "next/link";

import { DOCS, GITHUB, RELEASES } from "@/lib/site";
import { LockIcon } from "./LockIcon";

/** The sticky top nav, shared by every page. Section links point at the landing page. */
export function SiteHeader() {
  return (
    <header className="nav">
      <div className="wrap nav-inner">
        <Link className="brand" href="/">
          <span className="brand-mark">
            <LockIcon />
          </span>
          <span>WSL<span className="brand-accent">Vault</span></span>
        </Link>
        <nav className="nav-links" aria-label="Site">
          <a className="hide-sm" href="/#tour">Tour</a>
          <a className="hide-sm" href="/#features">Features</a>
          <a className="hide-sm" href="/#architecture">Architecture</a>
          <a className="hide-sm" href="/#security">Security</a>
          <Link className="hide-sm" href={DOCS}>Docs</Link>
          <Link className="hide-sm" href={RELEASES}>Release notes</Link>
          <Link href="/blogs">Blog</Link>
          <Link className="hide-sm" href="/contact">Contact</Link>
          <a className="nav-cta" href={GITHUB}>GitHub</a>
        </nav>
      </div>
    </header>
  );
}
