import "server-only";

/**
 * A fixed-window, in-memory rate limiter keyed by client IP.
 *
 * Per process: with several replicas each keeps its own count, so the real
 * limit is `limit × replicas`. Good enough to stop a single noisy client; use
 * a shared store if the site ever runs many replicas.
 */
type Window = { count: number; resetAt: number };

const buckets = new Map<string, Window>();
const MAX_KEYS = 10_000;

export function rateLimit(key: string, limit: number, windowMs: number): { ok: boolean; retryAfter: number } {
  const now = Date.now();
  if (buckets.size > MAX_KEYS) {
    for (const [k, w] of buckets) if (w.resetAt <= now) buckets.delete(k);
    if (buckets.size > MAX_KEYS) buckets.clear();
  }
  const w = buckets.get(key);
  if (!w || w.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { ok: true, retryAfter: 0 };
  }
  w.count++;
  return w.count > limit ? { ok: false, retryAfter: Math.ceil((w.resetAt - now) / 1000) } : { ok: true, retryAfter: 0 };
}

/**
 * The client's IP, for the rate limit. Every ring is reached through the edge
 * proxy, which sets X-Real-IP to the address that connected to it, and then
 * traefik-edge, which keeps X-Real-IP only from the edge's own IPs
 * (forwardedHeaders.trustedIPs) and otherwise overwrites it with the caller's
 * address. So X-Real-IP is not the client's to choose. Never the left of
 * X-Forwarded-For: the client writes that. The fallback, the right-most
 * X-Forwarded-For entry, is the one the nearest proxy added.
 */
export function clientIp(headers: Headers): string {
  const real = headers.get("x-real-ip")?.trim();
  if (real) return real;
  const xff = (headers.get("x-forwarded-for") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return xff.at(-1) ?? "unknown";
}
