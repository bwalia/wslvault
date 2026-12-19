/**
 * Placeholders for the parts of an article page that stream in after the
 * article itself (sidebar, related posts). There is deliberately no
 * route-level loading.tsx: it would hide whole listings behind a skeleton in
 * the HTML and make notFound()/redirects answer 200.
 */

function Bar({ w, h = 14 }: { w: string; h?: number }) {
  return <span className="skel" style={{ width: w, height: h }} />;
}

export function SidebarSkeleton() {
  return (
    <aside className="blog-sidebar" aria-busy="true" aria-label="Loading topics">
      <div className="side-box">
        <Bar w="50%" h={18} />
        <div style={{ height: 14 }} />
        <Bar w="100%" h={28} />
        <div style={{ height: 10 }} />
        <Bar w="80%" h={28} />
      </div>
    </aside>
  );
}

export function RelatedSkeleton() {
  return (
    <div className="related" aria-busy="true" aria-label="Loading related posts">
      <Bar w="30%" h={22} />
      <div style={{ height: 18 }} />
      <Bar w="100%" h={120} />
    </div>
  );
}
