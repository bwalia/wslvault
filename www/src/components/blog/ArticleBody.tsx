import type { Embed } from "@/lib/articles";
import { InteractiveTool } from "./InteractiveTool";

/** <div data-opsapi-form="https://…/f/<id>" …></div>, attributes in any order. */
const PLACEHOLDER = /<div\b[^>]*\bdata-opsapi-form="[^"]*\/f\/([A-Za-z0-9]+)"[^>]*>\s*<\/div>/g;

/**
 * The article's sanitised HTML, with each interactive-block placeholder
 * swapped for its live tool. A placeholder whose block isn't live (not in
 * `embeds`) is dropped, as the OpsAPI embed guide says.
 */
export function ArticleBody({ html, embeds }: { html: string; embeds: Embed[] }) {
  const live = new Map(embeds.map((e) => [e.publicId, e]));
  const parts: React.ReactNode[] = [];
  let last = 0;
  let i = 0;
  for (const m of html.matchAll(PLACEHOLDER)) {
    parts.push(<div key={i++} dangerouslySetInnerHTML={{ __html: html.slice(last, m.index) }} />);
    const embed = live.get(m[1]);
    if (embed) parts.push(<InteractiveTool key={i++} embed={embed} />);
    last = m.index + m[0].length;
  }
  parts.push(<div key={i++} dangerouslySetInnerHTML={{ __html: html.slice(last) }} />);
  return <div className="prose">{parts}</div>;
}
