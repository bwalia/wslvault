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
 * The client's IP as the reverse proxy in front of this server reports it.
 * Trust it only as far as that proxy overwrites X-Forwarded-For / X-Real-IP.
 */
export function clientIp(headers: Headers): string {
  const xff = headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim() || "unknown";
  return headers.get("x-real-ip")?.trim() || "unknown";
}
