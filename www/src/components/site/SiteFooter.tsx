import Link from "next/link";

import { DOCS, GITHUB, RELEASES, SITE_SHA, SITE_VERSION } from "@/lib/site";
import { LockIcon } from "./LockIcon";

export function SiteFooter() {
  return (
    <footer>
      <div className="wrap foot-inner">
        <div className="brand" style={{ fontSize: 15 }}>
          <span className="brand-mark" style={{ width: 26, height: 26 }}><LockIcon /></span>
          <span>WSL<span className="brand-accent">Vault</span></span>
        </div>
        <nav className="foot-links" aria-label="Footer">
          <a href="/#tour">Tour</a>
          <a href="/#features">Features</a>
          <a href="/#architecture">Architecture</a>
          <a href="/#security">Security</a>
          <Link href="/blogs">Blog</Link>
          <Link href="/contact">Contact</Link>
          <Link href={DOCS}>Docs</Link>
          <Link href={RELEASES}>Release notes</Link>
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
  );
}
