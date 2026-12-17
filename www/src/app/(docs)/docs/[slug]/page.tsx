import { docSlugs } from "@/components/docs/content";
import { DocPage, docMetadata } from "@/components/docs/DocShell";

// Every page is built ahead of time; any other slug is a 404.
export const dynamicParams = false;

export const generateStaticParams = () =>
  docSlugs()
    .filter((slug) => slug !== "index")
    .map((slug) => ({ slug }));

type Props = { params: Promise<{ slug: string }> };

export async function generateMetadata({ params }: Props) {
  return docMetadata((await params).slug);
}

export default async function DocsPage({ params }: Props) {
  return <DocPage slug={(await params).slug} />;
}
