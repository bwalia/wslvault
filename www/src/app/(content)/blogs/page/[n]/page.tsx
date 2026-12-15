import { BlogListing, blogListingMetadata } from "@/components/blog/listing";

export const revalidate = 300;
// Rendered on first request, then cached like a static page (ISR).
export const generateStaticParams = () => [];

type Props = { params: Promise<{ n: string }> };

export async function generateMetadata({ params }: Props) {
  const { n } = await params;
  return blogListingMetadata({ pageParam: n });
}

export default async function BlogsPageN({ params }: Props) {
  const { n } = await params;
  return <BlogListing pageParam={n} />;
}
