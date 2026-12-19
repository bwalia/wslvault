"use client";

import Link from "next/link";
import { useId, useState } from "react";

import type { YearNode } from "@/lib/blog-archive";
import { Count } from "./Count";

/**
 * Years with their months. The year and month labels are links to the
 * archive pages; the chevron button shows or hides a year's months. Every
 * link is in the server HTML (collapsed months are only `hidden`).
 */
export function ArchiveYears({
  years,
  openYear,
  activeYear,
  activeMonth,
}: {
  years: YearNode[];
  /** The year expanded at first (the current article's, or the archive page's). */
  openYear?: number;
  activeYear?: number;
  activeMonth?: number;
}) {
  const base = useId();
  const [open, setOpen] = useState<Set<number>>(() => new Set(openYear ? [openYear] : years.slice(0, 1).map((y) => y.year)));
  const toggle = (y: number) =>
    setOpen((s) => {
      const next = new Set(s);
      if (next.has(y)) next.delete(y);
      else next.add(y);
      return next;
    });

  return (
    <ul className="arch-years">
      {years.map((y) => {
        const isOpen = open.has(y.year);
        const listId = `${base}-y${y.year}`;
        const yearCurrent = activeYear === y.year && !activeMonth;
        return (
          <li key={y.year}>
            <div className="arch-row">
              <button
                type="button"
                className="arch-toggle"
                aria-expanded={isOpen}
                aria-controls={listId}
                aria-label={`${isOpen ? "Hide" : "Show"} months of ${y.year}`}
                onClick={() => toggle(y.year)}
              >
                <svg aria-hidden="true" viewBox="0 0 16 16" width="14" height="14">
                  <path d="M6 3l5 5-5 5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </button>
              <Link
                href={y.href}
                className={`arch-link arch-year${yearCurrent ? " is-active" : ""}`}
                aria-current={yearCurrent ? "page" : undefined}
              >
                {y.year}
              </Link>
              <Count n={y.count} />
            </div>
            <ul id={listId} className="arch-months" hidden={!isOpen}>
              {y.months.map((m) => {
                const current = activeYear === m.year && activeMonth === m.month;
                return (
                  <li key={m.month} className="arch-row">
                    <Link
                      href={m.href}
                      className={`arch-link${current ? " is-active" : ""}`}
                      aria-current={current ? "page" : undefined}
                    >
                      {m.label}
                    </Link>
                    <Count n={m.count} />
                  </li>
                );
              })}
            </ul>
          </li>
        );
      })}
    </ul>
  );
}
