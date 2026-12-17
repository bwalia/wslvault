import { readChangelog } from "@/components/docs/content";
import { DocShell, pageMetadata } from "@/components/docs/DocShell";
import { GITHUB } from "@/components/docs/nav";

export const generateMetadata = () => pageMetadata(readChangelog(), "/releases");

/** The repository's CHANGELOG.md, with a jump list of its `## ` releases. */
export default function ReleasesPage() {
  const doc = readChangelog();
  const versions = (
    <nav className="doc-nav" aria-label="Releases">
      <p className="doc-label">Releases</p>
      <ul>
        {doc.headings.map((h) => (
          <li key={h.id}>
            <a href={`#${h.id}`}>{h.text}</a>
          </li>
        ))}
      </ul>
    </nav>
  );
  return (
    <DocShell kicker="What's new" doc={doc} nav={versions} menu="Releases" toc={false}>
      <footer className="doc-foot">
        <a className="doc-edit" href={`${GITHUB}/blob/main/CHANGELOG.md`}>
          View CHANGELOG.md on GitHub
        </a>
      </footer>
    </DocShell>
  );
}
