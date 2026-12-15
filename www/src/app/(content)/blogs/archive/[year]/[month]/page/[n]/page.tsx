import { notFound } from "next/navigation";

import { ArchiveView, archiveMetadata, scopeFor } from "@/components/blog/archive";

export const revalidate = 300;
export const generateStaticParams = () => [];

type Props = { params: Promise<{ year: string; month: string; n: string }> };

export async function generateMetadata({ params }: Props) {
  const p = await params;
  const scope = scopeFor.month(p.year, p.month);
  if (!scope) return { title: "Blog archive", robots: { index: false } };
  return archiveMetadata(scope, p.n);
}

export default async function Page({ params }: Props) {
  const p = await params;
  const scope = scopeFor.month(p.year, p.month);
  if (!scope) notFound();
  return <ArchiveView scope={scope} pageParam={p.n} />;
}
