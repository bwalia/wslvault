import { BlogListing, blogListingMetadata } from "@/components/blog/listing";

export const revalidate = 300;

export const generateMetadata = () => blogListingMetadata({});

export default function BlogsPage() {
  return <BlogListing />;
}
