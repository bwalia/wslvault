import "server-only";

/**
 * OpsAPI configuration: the single source of truth for which OpsAPI host and
 * which namespace (workspace) this site reads from and writes to.
 *
 * Every OpsAPI call goes through ./client.ts, which takes the namespace from
 * here. Nothing else in the app reads OPSAPI_NAMESPACE or spells "wslvault".
 *
 * A missing namespace never falls back to "all namespaces":
 *   - development: throws, so the mistake is seen at once;
 *   - production:  logs once and returns null; callers then show an empty
 *                  state (blog) or "unavailable" (contact form).
 */

const DEFAULT_OPSAPI_URL = "https://opsapi.workstation.co.uk";

/** OpsAPI namespace slugs are lower-case letters, digits and hyphens. */
const NAMESPACE_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

let warned = false;

export class OpsapiConfigError extends Error {}

/** The OpsAPI base URL, without a trailing slash. Server-side only. */
export function opsapiBaseUrl(): string {
  return (process.env.OPSAPI_URL || DEFAULT_OPSAPI_URL).replace(/\/+$/, "");
}

/**
 * The namespace every OpsAPI call is scoped to, or null in production when it
 * is not configured (or is malformed). Throws in development in either case.
 */
export function opsapiNamespace(): string | null {
  const raw = (process.env.OPSAPI_NAMESPACE || "").trim();
  if (NAMESPACE_PATTERN.test(raw)) return raw;

  const why = raw
    ? `OPSAPI_NAMESPACE="${raw}" is not a valid namespace slug`
    : "OPSAPI_NAMESPACE is not set";
  const message = `${why}. Set it (e.g. OPSAPI_NAMESPACE=wslvault in www/.env.local); see www/.env.example.`;

  if (process.env.NODE_ENV !== "production") {
    throw new OpsapiConfigError(message);
  }
  if (!warned) {
    warned = true;
    console.error(`[opsapi] ${message} Blog and contact form are disabled.`);
  }
  return null;
}
