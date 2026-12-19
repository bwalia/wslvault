import { DocPage, docMetadata } from "@/components/docs/DocShell";

export const generateMetadata = () => docMetadata("index");

export default function DocsHome() {
  return <DocPage slug="index" />;
}
