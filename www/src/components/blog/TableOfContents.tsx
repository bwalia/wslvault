"use client";

import { useEffect, useRef, useState } from "react";

import type { TocItem } from "@/lib/blog-archive";

/** How far below the viewport top a heading counts as "current" (sticky nav + gap). */
const ACTIVE_OFFSET = 120;

/**
 * "On this page": links to the article's H2/H3 headings (ids are added on the
 * server, so the links work without JS). With JS: smooth scroll (unless the
 * reader prefers reduced motion), the hash follows the click, and the section
 * being read is highlighted (aria-current) as the page scrolls.
 */
export function TableOfContents({ items, label = "On this page" }: { items: TocItem[]; label?: string }) {
  const [active, setActive] = useState<string | null>(null);
  // A clicked heading stays active until the reader scrolls by hand: the last
  // headings may never reach the top of the viewport.
  const clicked = useRef<string | null>(null);

  useEffect(() => {
    const headings = items
      .map((t) => document.getElementById(t.id))
      .filter((h): h is HTMLElement => h !== null);
    if (!headings.length) return;

    const update = () => {
      if (clicked.current) return setActive(clicked.current);
      const atBottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
      if (atBottom) return setActive(headings[headings.length - 1].id);
      let current: string | null = null;
      for (const h of headings) {
        if (h.getBoundingClientRect().top <= ACTIVE_OFFSET) current = h.id;
        else break;
      }
      setActive(current ?? headings[0].id);
    };
    // The observer says when a heading crosses the line; update() picks the current one.
    const io = new IntersectionObserver(update, {
      rootMargin: `-${ACTIVE_OFFSET}px 0px -55% 0px`,
      threshold: [0, 1],
    });
    headings.forEach((h) => io.observe(h));
    const release = () => {
      if (!clicked.current) return;
      clicked.current = null;
      update();
    };
    const opts = { passive: true } as const;
    window.addEventListener("wheel", release, opts);
    window.addEventListener("touchmove", release, opts);
    window.addEventListener("keydown", release);
    update();
    return () => {
      io.disconnect();
      window.removeEventListener("wheel", release);
      window.removeEventListener("touchmove", release);
      window.removeEventListener("keydown", release);
    };
  }, [items]);

  if (items.length < 2) return null;

  const onClick = (e: React.MouseEvent<HTMLAnchorElement>, id: string) => {
    const target = document.getElementById(id);
    if (!target) return;
    e.preventDefault();
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    history.replaceState(null, "", `#${id}`);
    clicked.current = id;
    setActive(id);
    // Move focus for keyboard and screen-reader users without a second jump.
    target.setAttribute("tabindex", "-1");
    target.focus({ preventScroll: true });
  };

  return (
    <nav className="toc" aria-label={label}>
      <ul className="toc-list">
        {items.map((t) => (
          <li key={t.id} className={t.level === 3 ? "toc-sub" : undefined}>
            <a
              href={`#${t.id}`}
              className={`toc-link${active === t.id ? " is-active" : ""}`}
              aria-current={active === t.id ? "true" : undefined}
              onClick={(e) => onClick(e, t.id)}
            >
              {t.text}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
