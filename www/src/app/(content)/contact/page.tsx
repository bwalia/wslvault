import type { Metadata } from "next";

import { BlogHero } from "@/components/blog/BlogHero";
import { ContactForm } from "@/components/contact/ContactForm";
import { GITHUB } from "@/lib/site";

const DESCRIPTION = "Talk to the WSLVault team about secrets management, multi-region deployments and support.";

export const metadata: Metadata = {
  title: "Contact us",
  description: DESCRIPTION,
  alternates: { canonical: "/contact" },
  openGraph: { type: "website", url: "/contact", title: "Contact us · WSLVault", description: DESCRIPTION, siteName: "WSLVault" },
};

export default function ContactPage() {
  return (
    <>
      <BlogHero
        eyebrow="Contact"
        title="Talk to us"
        subtitle={`${DESCRIPTION} We usually reply within one working day.`}
      />
      <div className="blog-body">
        <div className="wrap contact-grid">
          <div className="contact-card">
            <ContactForm />
          </div>
          <aside className="contact-aside">
            <div className="side-box">
              <h2 className="side-title">Prefer GitHub?</h2>
              <p>Bugs and feature requests are best raised as issues on the repository.</p>
              <a className="read-more" href={`${GITHUB}/issues`}>Open an issue <span aria-hidden="true">→</span></a>
            </div>
          </aside>
        </div>
      </div>
    </>
  );
}
