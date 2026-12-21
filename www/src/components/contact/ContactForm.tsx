"use client";

import { useRef, useState } from "react";

import {
  CONTACT_LIMITS,
  EMPTY_CONTACT,
  validateContact,
  normaliseContact,
  type ContactErrors,
  type ContactFields,
} from "@/lib/contact";

type Status = { kind: "idle" } | { kind: "sending" } | { kind: "sent" } | { kind: "error"; message: string };

const UTM_KEYS = ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"];

/**
 * The contact form. Posts to /api/contact (never to OpsAPI directly); the
 * server saves the lead. Reusable anywhere: <ContactForm />.
 */
export function ContactForm({ defaultSubject = "" }: { defaultSubject?: string }) {
  const [fields, setFields] = useState<ContactFields>({ ...EMPTY_CONTACT, subject: defaultSubject });
  const [errors, setErrors] = useState<ContactErrors>({});
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const formRef = useRef<HTMLFormElement>(null);

  const set = (k: keyof ContactFields) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    setFields((f) => ({ ...f, [k]: e.target.value }));
    if (errors[k]) setErrors((x) => ({ ...x, [k]: undefined }));
  };

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (status.kind === "sending") return;

    const clean = normaliseContact(fields);
    const found = validateContact(clean);
    setErrors(found);
    const firstBad = Object.keys(found)[0];
    if (firstBad) {
      formRef.current?.querySelector<HTMLElement>(`[name="${firstBad}"]`)?.focus();
      return;
    }

    const params = new URLSearchParams(window.location.search);
    const utm = Object.fromEntries(UTM_KEYS.flatMap((k) => (params.get(k) ? [[k, params.get(k)]] : [])));
    const honeypot = (formRef.current?.elements.namedItem("website") as HTMLInputElement | null)?.value ?? "";

    setStatus({ kind: "sending" });
    try {
      const res = await fetch("/api/contact", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          ...clean,
          website: honeypot,
          page_url: window.location.href,
          referrer: document.referrer || undefined,
          ...utm,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string; fields?: ContactErrors };
      if (res.ok && data.ok) {
        setFields({ ...EMPTY_CONTACT, subject: defaultSubject });
        setStatus({ kind: "sent" });
        return;
      }
      if (data.fields) setErrors(data.fields);
      setStatus({
        kind: "error",
        message: typeof data.error === "string" ? data.error : "Sorry, we couldn't send your message. Please try again.",
      });
    } catch {
      setStatus({ kind: "error", message: "We couldn't reach the server. Check your connection and try again." });
    }
  }

  const sending = status.kind === "sending";

  const field = (
    k: keyof ContactFields,
    label: string,
    props: { type?: string; required?: boolean; autoComplete?: string; textarea?: boolean } = {},
  ) => {
    const id = `contact-${k}`;
    const errId = `${id}-error`;
    const common = {
      id,
      name: k,
      value: fields[k],
      onChange: set(k),
      maxLength: CONTACT_LIMITS[k],
      required: props.required,
      autoComplete: props.autoComplete,
      "aria-invalid": errors[k] ? true : undefined,
      "aria-describedby": errors[k] ? errId : undefined,
      disabled: sending,
    };
    return (
      <div className={`field${props.textarea ? " field-wide" : ""}`}>
        <label htmlFor={id}>
          {label}
          {props.required ? <span className="req" aria-hidden="true"> *</span> : null}
        </label>
        {props.textarea ? <textarea rows={6} {...common} /> : <input type={props.type ?? "text"} {...common} />}
        {errors[k] ? <p id={errId} className="field-error">{errors[k]}</p> : null}
      </div>
    );
  };

  return (
    <form ref={formRef} className="contact-form" onSubmit={onSubmit} noValidate aria-busy={sending}>
      {status.kind === "sent" ? (
        <div className="form-success" role="status">
          Thanks, we&apos;ll be in touch.
        </div>
      ) : null}

      <div className="field-grid">
        {field("name", "Name", { required: true, autoComplete: "name" })}
        {field("email", "Email", { type: "email", required: true, autoComplete: "email" })}
        {field("phone", "Phone", { type: "tel", autoComplete: "tel" })}
        {field("company", "Company", { autoComplete: "organization" })}
        <div className="field field-wide">
          <label htmlFor="contact-subject">Subject</label>
          <input
            id="contact-subject"
            name="subject"
            value={fields.subject}
            onChange={set("subject")}
            maxLength={CONTACT_LIMITS.subject}
            disabled={sending}
            aria-invalid={errors.subject ? true : undefined}
            aria-describedby={errors.subject ? "contact-subject-error" : undefined}
          />
          {errors.subject ? <p id="contact-subject-error" className="field-error">{errors.subject}</p> : null}
        </div>
        {field("message", "Message", { required: true, textarea: true })}
      </div>

      {/* Honeypot: hidden from people and assistive tech; bots fill it in. */}
      <div className="hp" aria-hidden="true">
        <label htmlFor="contact-website">Website</label>
        <input id="contact-website" name="website" type="text" tabIndex={-1} autoComplete="off" defaultValue="" />
      </div>

      {status.kind === "error" ? (
        <p className="form-error" role="alert">{status.message}</p>
      ) : null}

      <div className="form-actions">
        <button type="submit" className="btn btn-accent" disabled={sending}>
          {sending ? <span className="spinner" aria-hidden="true" /> : null}
          {sending ? "Sending…" : "Send message"}
        </button>
        <p className="form-note"><span aria-hidden="true">*</span> Required. We use your details only to reply to your message.</p>
      </div>
    </form>
  );
}
