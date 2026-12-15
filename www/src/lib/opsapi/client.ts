import "server-only";

import { opsapiBaseUrl, opsapiNamespace } from "./config";

/**
 * The one place this site talks to OpsAPI. Both helpers put the configured
 * namespace into the path (OpsAPI's public routes are namespace-by-slug:
 * /api/v2/public/cms/:namespace/…, /api/v2/public/leads/:namespace), so the
 * namespace is also part of every fetch-cache key.
 *
 * Only public OpsAPI endpoints are used, so no credential is needed or sent.
 */

const TIMEOUT_MS = 10_000;

export class OpsapiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/** Cache tag for everything read from the CMS for this namespace. */
export function cmsCacheTag(namespace: string): string {
  return `opsapi:cms:${namespace}`;
}

/** Seconds a CMS read stays fresh before Next refetches it in the background. */
export const CMS_REVALIDATE_SECONDS = 300;

type Query = Record<string, string | number | undefined>;

function withQuery(url: string, query?: Query): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined && v !== "") qs.set(k, String(v));
  }
  const s = qs.toString();
  return s ? `${url}?${s}` : url;
}

/**
 * GET a public CMS resource for the configured namespace.
 * `path` is relative to /api/v2/public/cms/<namespace>/, e.g. "posts".
 * Returns null when the namespace is not configured (production only).
 * Throws OpsapiError on a non-2xx answer.
 */
export async function cmsGet<T>(path: string, query?: Query): Promise<{ namespace: string; body: T } | null> {
  const namespace = opsapiNamespace();
  if (!namespace) return null;

  const url = withQuery(
    `${opsapiBaseUrl()}/api/v2/public/cms/${encodeURIComponent(namespace)}/${path}`,
    query,
  );
  const res = await fetch(url, {
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(TIMEOUT_MS),
    next: { revalidate: CMS_REVALIDATE_SECONDS, tags: [cmsCacheTag(namespace)] },
  });
  if (!res.ok) throw new OpsapiError(`GET ${path} -> ${res.status}`, res.status);
  return { namespace, body: (await res.json()) as T };
}

/**
 * POST a lead to the configured namespace's public leads endpoint.
 * Returns null when the namespace is not configured (production only).
 */
export async function postLead(payload: Record<string, unknown>): Promise<{ status: number } | null> {
  const namespace = opsapiNamespace();
  if (!namespace) return null;

  const res = await fetch(`${opsapiBaseUrl()}/api/v2/public/leads/${encodeURIComponent(namespace)}`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ ...payload, namespace }),
    cache: "no-store",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  return { status: res.status };
}
