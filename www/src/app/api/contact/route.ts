import { NextResponse } from "next/server";

import { normaliseContact, validateContact } from "@/lib/contact";
import { postLead } from "@/lib/opsapi/client";
import { OpsapiConfigError } from "@/lib/opsapi/config";
import { clientIp, rateLimit } from "@/lib/rate-limit";

/**
 * POST /api/contact: the contact form's server side. Checks the honeypot,
 * validates, applies a per-IP rate limit, then saves the lead in OpsAPI under the
 * configured namespace (lib/opsapi/client.ts). The browser never talks to
 * OpsAPI, and never sees an OpsAPI error.
 */

export const dynamic = "force-dynamic";

const SOURCE = "wslvault-contact-form";
const UTM_KEYS = ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"] as const;
const RATE_LIMIT = 5; // submissions …
const RATE_WINDOW_MS = 10 * 60 * 1000; // … per IP per 10 minutes

const ok = () => NextResponse.json({ ok: true });
const fail = (status: number, error: string, extra: object = {}) =>
  NextResponse.json({ ok: false, error, ...extra }, { status });

const str = (v: unknown, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");

/** Only an http(s) URL, else "". */
function url(v: unknown): string {
  const s = str(v, 2000);
  try {
    const u = new URL(s);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : "";
  } catch {
    return "";
  }
}

export async function POST(req: Request) {
  let body: Record<string, unknown>;
  try {
    const parsed = await req.json();
    if (!parsed || typeof parsed !== "object") return fail(400, "Invalid request.");
    body = parsed as Record<string, unknown>;
  } catch {
    return fail(400, "Invalid request.");
  }

  // Honeypot: people never see the field, so anything in it is a bot. Answer as
  // if it worked, store nothing.
  if (typeof body.website === "string" && body.website.trim() !== "") return ok();

  const fields = normaliseContact(body);
  const errors = validateContact(fields);
  if (Object.keys(errors).length) return fail(422, "Please check the highlighted fields.", { fields: errors });

  // Counted only once the message is valid, so fixing a typo doesn't use up a try.
  const limit = rateLimit(`contact:${clientIp(req.headers)}`, RATE_LIMIT, RATE_WINDOW_MS);
  if (!limit.ok) {
    return NextResponse.json(
      { ok: false, error: "Too many messages from your connection. Please try again later." },
      { status: 429, headers: { "Retry-After": String(limit.retryAfter) } },
    );
  }

  const utm: Record<string, string> = {};
  for (const k of UTM_KEYS) {
    const v = str(body[k], 120);
    if (v) utm[k] = v;
  }
  const pageUrl = url(body.page_url);
  const referrer = url(body.referrer);
  const createdAt = new Date().toISOString();

  // OpsAPI keeps a fixed set of lead columns (lapis/routes/crm-leads-public.lua).
  // Subject and UTM terms it has no column for go into the message text, so the
  // team sees them on the lead; the remaining keys are sent as well for when
  // OpsAPI grows those fields.
  const [first, ...rest] = fields.name.split(/\s+/);
  const extras = [
    fields.subject ? `Subject: ${fields.subject}` : "",
    Object.keys(utm).length ? Object.entries(utm).map(([k, v]) => `${k}=${v}`).join(" ") : "",
  ].filter(Boolean);
  const message = extras.length ? `${fields.message}\n\n---\n${extras.join("\n")}` : fields.message;

  const lead = {
    // The brief's lead shape …
    name: fields.name,
    email: fields.email,
    phone: fields.phone || undefined,
    company: fields.company || undefined,
    subject: fields.subject || undefined,
    message,
    source: SOURCE,
    page_url: pageUrl || undefined,
    referrer: referrer || undefined,
    ...utm,
    created_at: createdAt,
    // … and OpsAPI's own field names for the same values.
    first_name: first,
    last_name: rest.join(" ") || undefined,
    company_name: fields.company || undefined,
    landing_page_url: pageUrl || undefined,
    referrer_url: referrer || undefined,
    channel: utm.utm_medium || utm.utm_source || undefined,
    campaign: utm.utm_campaign || undefined,
  };

  try {
    const res = await postLead(lead);
    if (!res) return fail(503, "The contact form is unavailable right now. Please try again later.");
    if (res.status >= 200 && res.status < 300) return ok();
    console.error(`[contact] OpsAPI rejected a lead: HTTP ${res.status}`);
  } catch (err) {
    if (err instanceof OpsapiConfigError) throw err; // dev only: fail loudly
    console.error("[contact] OpsAPI request failed:", err instanceof Error ? err.message : err);
  }
  return fail(502, "Sorry, we couldn't send your message. Please try again in a moment.");
}
