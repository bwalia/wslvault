import Link from "next/link";

export function CtaBand({
  heading = "Running secrets across regions or tenants?",
  text = "Tell us what you're building and we'll help you get WSLVault into production.",
}: {
  heading?: string;
  text?: string;
}) {
  return (
    <section className="cta-band">
      <div className="wrap cta-band-inner">
        <div>
          <h2 className="cta-band-title">{heading}</h2>
          <p className="cta-band-text">{text}</p>
        </div>
        <Link href="/contact" className="btn btn-accent">Talk to us</Link>
      </div>
    </section>
  );
}
