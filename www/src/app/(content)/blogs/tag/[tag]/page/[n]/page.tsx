import { safeDecode } from "@/lib/format";
import { BlogListing, blogListingMetadata } from "@/components/blog/listing";

export const revalidate = 300;
export const generateStaticParams = () => [];

type Props = { params: Promise<{ tag: string; n: string }> };

export async function generateMetadata({ params }: Props) {
  const { tag, n } = await params;
  return blogListingMetadata({ tag: safeDecode(tag), pageParam: n });
}

export default async function BlogTagPageN({ params }: Props) {
  const { tag, n } = await params;
  return <BlogListing tag={safeDecode(tag)} pageParam={n} />;
}
