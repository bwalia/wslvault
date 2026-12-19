export function BlogHero({
  eyebrow = "The WSLVault blog",
  title,
  subtitle,
  children,
}: {
  eyebrow?: string;
  title: string;
  subtitle: string;
  children?: React.ReactNode;
}) {
  return (
    <section className="blog-hero">
      <div className="wrap">
        <p className="blog-eyebrow">{eyebrow}</p>
        <h1 className="blog-hero-title">{title}</h1>
        <p className="blog-hero-sub">{subtitle}</p>
        {children}
      </div>
    </section>
  );
}
