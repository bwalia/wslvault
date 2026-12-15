import { ArchiveView, archiveMetadata } from "@/components/blog/archive";

export const revalidate = 300;
export const generateStaticParams = () => [];

type Props = { params: Promise<{ n: string }> };

export async function generateMetadata({ params }: Props) {
  return archiveMetadata({ kind: "all" }, (await params).n);
}

export default async function ArchivePagedPage({ params }: Props) {
  return <ArchiveView scope={{ kind: "all" }} pageParam={(await params).n} />;
}
