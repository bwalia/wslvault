// Unit tests for the contact form's rate limiter. Run: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { clientIp, rateLimit } from "./rate-limit.ts";

const h = (o) => new Headers(o);

test("clientIp trusts X-Real-IP, never the client-written left of X-Forwarded-For", () => {
  assert.equal(clientIp(h({ "x-real-ip": "203.0.113.7", "x-forwarded-for": "1.2.3.4, 198.51.100.1" })), "203.0.113.7");
  assert.equal(clientIp(h({ "x-forwarded-for": "1.2.3.4, 198.51.100.1" })), "198.51.100.1");
  assert.equal(clientIp(h({ "x-forwarded-for": "1.2.3.4, " })), "1.2.3.4");
  assert.equal(clientIp(h({ "x-real-ip": "  ", "x-forwarded-for": "" })), "unknown");
  assert.equal(clientIp(h({})), "unknown");
});

test("rateLimit allows `limit` per window, then refuses with a Retry-After", () => {
  const key = `t:${Math.random()}`;
  for (let i = 0; i < 5; i++) assert.equal(rateLimit(key, 5, 60_000).ok, true);
  const r = rateLimit(key, 5, 60_000);
  assert.equal(r.ok, false);
  assert.ok(r.retryAfter > 0 && r.retryAfter <= 60);
  assert.equal(rateLimit(`${key}:other`, 5, 60_000).ok, true);
});
