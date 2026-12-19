import Link from "next/link";

/** Page numbers to show: first, last, and the current page with its neighbours. */
function pageItems(current: number, total: number): (number | "gap")[] {
  const keep = new Set([1, total, current - 1, current, current + 1].filter((n) => n >= 1 && n <= total));
  const sorted = [...keep].sort((a, b) => a - b);
  const out: (number | "gap")[] = [];
  sorted.forEach((n, i) => {
    if (i > 0 && n - sorted[i - 1] > 1) out.push(n - sorted[i - 1] === 2 ? n - 1 : "gap");
    out.push(n);
  });
  return out;
}

export function pageHref(basePath: string, page: number): string {
  return page <= 1 ? basePath : `${basePath}/page/${page}`;
}

export function Pagination({ current, total, basePath }: { current: number; total: number; basePath: string }) {
  if (total <= 1) return null;
  return (
    <nav className="pagination" aria-label="Pagination">
      {current > 1 ? (
        <Link className="page-step" href={pageHref(basePath, current - 1)} rel="prev">← Prev</Link>
      ) : (
        <span className="page-step is-disabled" aria-hidden="true">← Prev</span>
      )}
      <ol className="page-numbers">
        {pageItems(current, total).map((n, i) =>
          n === "gap" ? (
            <li key={`gap-${i}`} className="page-gap" aria-hidden="true">…</li>
          ) : (
            <li key={n}>
              <Link
                className={`page-num${n === current ? " is-current" : ""}`}
                href={pageHref(basePath, n)}
                aria-current={n === current ? "page" : undefined}
                aria-label={`Page ${n}`}
              >
                {n}
              </Link>
            </li>
          ),
        )}
      </ol>
      {current < total ? (
        <Link className="page-step" href={pageHref(basePath, current + 1)} rel="next">Next →</Link>
      ) : (
        <span className="page-step is-disabled" aria-hidden="true">Next →</span>
      )}
    </nav>
  );
}
