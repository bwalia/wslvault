import { ArchiveView, archiveMetadata } from "@/components/blog/archive";

export const revalidate = 300;

export const generateMetadata = () => archiveMetadata({ kind: "all" });

export default function ArchivePage() {
  return <ArchiveView scope={{ kind: "all" }} />;
}
