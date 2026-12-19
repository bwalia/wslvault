import { safeDecode } from "@/lib/format";
import { BlogListing, blogListingMetadata } from "@/components/blog/listing";

export const revalidate = 300;
export const generateStaticParams = () => [];

type Props = { params: Promise<{ tag: string }> };

export async function generateMetadata({ params }: Props) {
  const { tag } = await params;
  return blogListingMetadata({ tag: safeDecode(tag) });
}

export default async function BlogTagPage({ params }: Props) {
  const { tag } = await params;
  return <BlogListing tag={safeDecode(tag)} />;
}
