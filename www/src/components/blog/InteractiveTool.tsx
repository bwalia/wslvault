"use client";

import { useEffect, useRef, useState } from "react";

import type { Embed } from "@/lib/articles";

/**
 * A live OpsAPI interactive block (calculator, quiz, poll, …) in an iframe.
 * Follows opsapi skills/opsapi-interactive-content/references/website-embed.md
 * (option B): page URL and query string passed on, height from postMessage.
 */
export function InteractiveTool({ embed }: { embed: Embed }) {
  const ref = useRef<HTMLIFrameElement>(null);
  const [src, setSrc] = useState<string | null>(null);
  const [height, setHeight] = useState(600);

  useEffect(() => {
    const qs = new URLSearchParams(window.location.search);
    qs.set("embed", "1");
    qs.set("page_url", window.location.origin + window.location.pathname);
    setSrc(`${embed.url}?${qs}`);
  }, [embed.url]);

  useEffect(() => {
    const origin = new URL(embed.url).origin;
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== origin || e.source !== ref.current?.contentWindow) return;
      const h = Number(e.data?.height);
      if (e.data?.type === "opsapi-form:height" && h > 0 && h < 10_000) setHeight(h + 4);
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [embed.url]);

  return (
    <div className="interactive-tool" data-kind={embed.kind ?? undefined}>
      <iframe
        ref={ref}
        src={src ?? undefined}
        title={embed.title}
        loading="lazy"
        allow="web-share; clipboard-write"
        referrerPolicy="strict-origin-when-cross-origin"
        style={{ width: "100%", height, border: 0, display: "block" }}
      />
    </div>
  );
}
