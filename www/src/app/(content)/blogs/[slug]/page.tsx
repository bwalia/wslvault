import { safeDecode } from "@/lib/format";
import type { Metadata } from "next";
import { notFound } from "next/navigation";

import { ArticleView } from "@/components/blog/ArticleView";
import { CtaBand } from "@/components/blog/CtaBand";
import { getArticle } from "@/lib/articles";
import { SITE_NAME, SITE_URL } from "@/lib/site";

export const revalidate = 300;
// Rendered on first request, then cached (ISR). Unknown slugs 404.
// No loading.tsx here: it would stream a 200 before notFound() could set 404.
export const generateStaticParams = () => [];

type Props = { params: Promise<{ slug: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { slug } = await params;
  const res = await getArticle(safeDecode(slug));
  if (res.status !== "ok") return { title: "Blog", robots: { index: false } };
  const a = res.article;
  const title = a.seoTitle || a.title;
  const description = a.seoDescription || a.excerpt;
  const canonical = `/blogs/${encodeURIComponent(a.slug)}`;
  return {
    title,
    description,
    alternates: { canonical },
    openGraph: {
      type: "article",
      url: canonical,
      title,
      description,
      siteName: SITE_NAME,
      publishedTime: a.date,
      ...(a.updatedAt ? { modifiedTime: a.updatedAt } : {}),
      authors: [a.author.name],
      tags: a.tags.map((t) => t.name),
      ...(a.coverImage ? { images: [{ url: a.coverImage, alt: a.title }] } : {}),
    },
    twitter: { card: a.coverImage ? "summary_large_image" : "summary", title, description },
  };
}

export default async function ArticlePage({ params }: Props) {
  const { slug } = await params;
  // Decided before anything streams, so an unknown slug gets a real 404 status.
  const res = await getArticle(safeDecode(slug));

  if (res.status === "not-found") notFound();
  if (res.status === "error") {
    return (
      <>
        <section className="blog-hero article-hero">
          <div className="wrap">
            <p className="blog-eyebrow">The WSLVault blog</p>
            <h1 className="blog-hero-title">This post is unavailable</h1>
            <p className="blog-hero-sub">We couldn&apos;t load it just now. Please try again in a few minutes.</p>
          </div>
        </section>
        <CtaBand />
      </>
    );
  }

  const article = res.article;
  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "BlogPosting",
    headline: article.title,
    description: article.excerpt,
    datePublished: article.date,
    dateModified: article.updatedAt ?? article.date,
    author: { "@type": "Person", name: article.author.name },
    publisher: { "@type": "Organization", name: SITE_NAME, url: SITE_URL },
    mainEntityOfPage: `${SITE_URL}/blogs/${encodeURIComponent(article.slug)}`,
    ...(article.coverImage ? { image: article.coverImage } : {}),
    keywords: article.tags.map((t) => t.name).join(", "),
  };
  const faqLd = article.faq.length
    ? {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        mainEntity: article.faq.map((f) => ({
          "@type": "Question",
          name: f.question,
          acceptedAnswer: { "@type": "Answer", text: f.answer },
        })),
      }
    : null;
  const ld = (o: object) => ({ __html: JSON.stringify(o).replace(/</g, "\\u003c") });

  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={ld(jsonLd)} />
      {faqLd ? <script type="application/ld+json" dangerouslySetInnerHTML={ld(faqLd)} /> : null}
      <ArticleView article={article} />
    </>
  );
}
