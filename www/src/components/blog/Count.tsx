/** A small pill with a post count; screen readers hear "3 posts". */
export function Count({ n }: { n: number }) {
  return (
    <span className="side-count">
      {n}
      <span className="sr-only"> post{n === 1 ? "" : "s"}</span>
    </span>
  );
}
