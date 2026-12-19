"use client";

import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

/**
 * Wires up the Copy buttons the Markdown renderer puts on code blocks. They
 * ship hidden, so without JavaScript there is no dead button.
 */
export function CopyButtons() {
  const pathname = usePathname();
  const [status, setStatus] = useState("");

  useEffect(() => {
    document.querySelectorAll<HTMLButtonElement>(".md-copy").forEach((b) => (b.hidden = false));
  }, [pathname]);

  useEffect(() => {
    const onClick = async (e: MouseEvent) => {
      const button = (e.target as Element).closest<HTMLButtonElement>(".md-copy");
      const code = button?.closest(".md-code")?.querySelector("code");
      if (!button || !code) return;
      let ok = true;
      try {
        await navigator.clipboard.writeText(code.textContent ?? "");
      } catch {
        ok = false;
      }
      button.textContent = ok ? "Copied" : "Copy failed";
      setStatus(ok ? "Code copied to clipboard" : "Could not copy the code");
      setTimeout(() => {
        button.textContent = "Copy";
        setStatus("");
      }, 2000);
    };
    document.addEventListener("click", onClick);
    return () => document.removeEventListener("click", onClick);
  }, []);

  return (
    <p className="doc-sr-only" role="status">
      {status}
    </p>
  );
}
