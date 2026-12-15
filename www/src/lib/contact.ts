/**
 * Contact form fields and validation, shared by the browser (ContactForm) and
 * the server (app/api/contact/route.ts). Pure: no server or browser imports.
 */

export const CONTACT_LIMITS = {
  name: 120,
  email: 254,
  phone: 40,
  company: 200,
  subject: 200,
  message: 5000,
} as const;

export const MESSAGE_MIN = 10;

export type ContactFields = {
  name: string;
  email: string;
  phone: string;
  company: string;
  subject: string;
  message: string;
};

export type ContactErrors = Partial<Record<keyof ContactFields, string>>;

export const EMPTY_CONTACT: ContactFields = { name: "", email: "", phone: "", company: "", subject: "", message: "" };

// Same rule OpsAPI applies to a lead's email, so nothing we accept is rejected there.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PHONE = /^[+()\d\s.-]*$/;

/** Trimmed copies of the fields from untrusted input; anything not a string is "". */
export function normaliseContact(input: unknown): ContactFields {
  const o = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
  const s = (k: keyof ContactFields) => (typeof o[k] === "string" ? (o[k] as string).trim() : "");
  return { name: s("name"), email: s("email"), phone: s("phone"), company: s("company"), subject: s("subject"), message: s("message") };
}

export function validateContact(f: ContactFields): ContactErrors {
  const e: ContactErrors = {};
  if (!f.name) e.name = "Please enter your name.";
  if (!f.email) e.email = "Please enter your email address.";
  else if (!EMAIL.test(f.email)) e.email = "Please enter a valid email address.";
  if (f.phone && !PHONE.test(f.phone)) e.phone = "Please use digits, spaces and + ( ) - only.";
  if (!f.message) e.message = "Please tell us how we can help.";
  else if (f.message.length < MESSAGE_MIN) e.message = `Please write at least ${MESSAGE_MIN} characters.`;
  for (const k of Object.keys(CONTACT_LIMITS) as (keyof ContactFields)[]) {
    if (!e[k] && f[k].length > CONTACT_LIMITS[k]) e[k] = `Please keep this under ${CONTACT_LIMITS[k]} characters.`;
  }
  return e;
}
