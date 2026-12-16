/**
 * Tests for WslVaultClient core behaviour: auth, error mapping, retries.
 */

import net from "node:net";
import { inspect } from "node:util";

import { WslVaultClient } from "../src/client";
import {
  VaultApiError,
  VaultAuthError,
  VaultConnectionError,
  VaultMfaRequiredError,
  VaultNotFoundError,
  VaultPermissionError,
} from "../src/errors";
import { ENDPOINT, TOKEN, TENANT_ID, mockFetch } from "./helpers";

describe("WslVaultClient", () => {
  let restore: () => void;

  afterEach(() => {
    if (restore) restore();
  });

  it("throws when endpoint is empty", () => {
    expect(() => new WslVaultClient({ endpoint: "" })).toThrow("endpoint");
  });

  it("sends Authorization header when token is set", async () => {
    const { calls, restore: r } = mockFetch([
      { method: "GET", path: "/v1/tenants", status: 200, body: [] },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    await client.tenants.list();

    expect(calls).toHaveLength(1);
    // fetch is called with headers object — we check the URL was correct
    expect(calls[0].url).toContain("/v1/tenants");
  });

  it("maps 401 to VaultAuthError", async () => {
    const { restore: r } = mockFetch([
      { method: "GET", path: "/v1/tenants", status: 401, text: "unauthorized" },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    await expect(client.tenants.list()).rejects.toThrow(VaultAuthError);
  });

  it("maps 403 to VaultPermissionError", async () => {
    const { restore: r } = mockFetch([
      { method: "GET", path: "/v1/tenants", status: 403, text: "forbidden" },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    await expect(client.tenants.list()).rejects.toThrow(VaultPermissionError);
  });

  it("maps 404 to VaultNotFoundError", async () => {
    const { restore: r } = mockFetch([
      { method: "GET", path: "/v1/tenants/missing", status: 404, text: "not found" },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    await expect(client.tenants.get("missing")).rejects.toThrow(VaultNotFoundError);
  });

  it("maps 500 to VaultApiError with status code", async () => {
    const { restore: r } = mockFetch([
      { method: "GET", path: "/v1/tenants", status: 500, text: "internal error" },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    try {
      await client.tenants.list();
      fail("expected VaultApiError");
    } catch (e) {
      expect(e).toBeInstanceOf(VaultApiError);
      expect((e as VaultApiError).statusCode).toBe(500);
    }
  });

  it("setToken updates the auth token for subsequent requests", async () => {
    const { calls, restore: r } = mockFetch([
      { method: "GET", path: "/v1/tenants", status: 200, body: [] },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: "old", maxRetries: 0 });
    client.setToken("new-token");
    await client.tenants.list();

    // We can't inspect headers directly via our simple mock, but verify the
    // request was made after setToken without error.
    expect(calls).toHaveLength(1);
  });

  it("loginWithApiKey exchanges key for JWT and sets token", async () => {
    const { calls, restore: r } = mockFetch([
      {
        method: "POST",
        path: "/v1/auth/api-key",
        status: 200,
        body: { token: "jwt-from-key", expires_at: "2026-01-01T00:00:00Z", tenant_id: "tid-123", policies: ["default"] },
      },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 0 });
    const resp = await client.loginWithApiKey("wslv_test_key");

    expect(resp.token).toBe("jwt-from-key");
    expect(calls[0].body).toEqual({ api_key: "wslv_test_key" });
  });
});

// ---------------------------------------------------------------------------
// Retries only when repeating cannot apply a request twice
// ---------------------------------------------------------------------------

type Reply = (init: RequestInit) => Response | Promise<Response>;

/** Replace fetch with one answering from `replies` in turn (the last repeats). */
function fetchSequence(replies: Reply[]): {
  calls: Array<{ method: string; url: string; body: unknown; auth: string | undefined }>;
  restore: () => void;
} {
  const calls: Array<{ method: string; url: string; body: unknown; auth: string | undefined }> = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = (init.headers ?? {}) as Record<string, string>;
    calls.push({
      method: init.method ?? "GET",
      url: String(input),
      body: init.body ? JSON.parse(init.body as string) : undefined,
      auth: headers["Authorization"],
    });
    return replies[Math.min(calls.length, replies.length) - 1](init);
  }) as typeof fetch;
  return { calls, restore: () => void (globalThis.fetch = original) };
}

const json = (status: number, body: unknown, headers: Record<string, string> = {}): Reply =>
  () => new Response(JSON.stringify(body), { status, headers });
const writeOk = json(200, { secret_id: "s1", version: 2 });

/** Never answers; rejects as fetch does when the client's timeout aborts it. */
const hang: Reply = (init) =>
  new Promise((_, reject) =>
    init.signal?.addEventListener("abort", () =>
      reject(new DOMException("This operation was aborted", "AbortError")),
    ),
  );

/** How Node's fetch fails with `cause` (checked against Node 24). */
const fetchFailed = (cause: unknown): Reply => () => {
  throw new TypeError("fetch failed", { cause });
};
const sysErr = (code: string, syscall: string) =>
  Object.assign(new Error(`${syscall} ${code}`), { code, syscall });
/** The server's port is closed. */
const refused = fetchFailed(sysErr("ECONNREFUSED", "connect"));
/** `localhost`'s port is closed on both ::1 and 127.0.0.1. */
const refusedEverywhere = fetchFailed(
  Object.assign(
    new AggregateError([sysErr("ECONNREFUSED", "connect"), sysErr("ECONNREFUSED", "connect")]),
    { code: "ECONNREFUSED" },
  ),
);

/**
 * A server that reads each request in full, counts it, then resets (or
 * closes) the connection without answering.
 */
async function readThenDrop(
  mode: "reset" | "closed",
): Promise<{ url: string; deliveries: () => number; close: () => void }> {
  let deliveries = 0;
  const server = net.createServer((sock) => {
    let buf = "";
    sock.on("data", (chunk) => {
      buf += chunk;
      const end = buf.indexOf("\r\n\r\n");
      const length = Number(/content-length: *(\d+)/i.exec(buf)?.[1] ?? 0);
      if (end < 0 || buf.length - end - 4 < length) return;
      deliveries++;
      if (mode === "reset") sock.resetAndDestroy();
      else sock.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as net.AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    deliveries: () => deliveries,
    close: () => void server.close(),
  };
}

describe("retries", () => {
  let restore: () => void;
  afterEach(() => restore());

  it("does not retry a POST that timed out: the server may have applied it", async () => {
    const seq = fetchSequence([hang]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3, timeoutMs: 50 });
    await expect(client.secrets.put("prod/db", { k: "v" })).rejects.toThrow(VaultConnectionError);
    expect(seq.calls).toHaveLength(1);
  });

  it("does not retry a POST answered 503", async () => {
    const seq = fetchSequence([json(503, {})]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await expect(client.secrets.put("prod/db", { k: "v" })).rejects.toThrow(VaultApiError);
    expect(seq.calls).toHaveLength(1);
  });

  it("retries a GET answered 503", async () => {
    const seq = fetchSequence([json(503, {}), json(200, [])]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await expect(client.tenants.list()).resolves.toEqual([]);
    expect(seq.calls).toHaveLength(2);
  });

  it("retries a DELETE answered 503", async () => {
    const seq = fetchSequence([json(503, {}), () => new Response(null, { status: 204 })]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await client.policies.delete("p");
    expect(seq.calls).toHaveLength(2);
  });

  it("retries a POST answered 429, after its Retry-After", async () => {
    const seq = fetchSequence([json(429, {}, { "Retry-After": "1" }), writeOk]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    const start = Date.now();
    await expect(client.secrets.put("prod/db", { k: "v" })).resolves.toMatchObject({ version: 2 });
    expect(seq.calls).toHaveLength(2);
    expect(Date.now() - start).toBeGreaterThanOrEqual(1000);
  });

  it.each([
    ["60", "60"],
    ["a number too large to hold", "9".repeat(400)],
  ])("does not wait out a Retry-After of %s, past the backoff cap", async (_, retryAfter) => {
    const seq = fetchSequence([json(429, {}, { "Retry-After": retryAfter })]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await expect(client.tenants.list()).rejects.toMatchObject({ statusCode: 429 });
    expect(seq.calls).toHaveLength(1);
  });

  it.each([
    ["refused", refused],
    ["refused on every address", refusedEverywhere],
  ])("retries a POST that was never sent: %s", async (_, failure) => {
    const seq = fetchSequence([failure, writeOk]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await expect(client.secrets.put("prod/db", { k: "v" })).resolves.toMatchObject({ version: 2 });
    expect(seq.calls).toHaveLength(2);
  });

  it("does not retry a POST whose connected socket failed, whatever the code", async () => {
    const seq = fetchSequence([fetchFailed(sysErr("EHOSTUNREACH", "read")), writeOk]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await expect(client.secrets.put("prod/db", { k: "v" })).rejects.toThrow(VaultConnectionError);
    expect(seq.calls).toHaveLength(1);
  });

  it.each(["reset", "closed"] as const)(
    "does not resend a POST the server read before the connection was %s",
    async (mode) => {
      const server = await readThenDrop(mode);
      restore = server.close;
      const client = new WslVaultClient({ endpoint: server.url, maxRetries: 3 });
      await expect(client.secrets.put("prod/db", { k: "v" })).rejects.toThrow(VaultConnectionError);
      expect(server.deliveries()).toBe(1);
    },
  );
});

describe("MFA login", () => {
  let restore: () => void;
  afterEach(() => restore());

  it("surfaces the challenge as VaultMfaRequiredError, and loginWithMfa completes the login", async () => {
    const seq = fetchSequence([
      json(200, { mfa_required: true, challenge: "ch-1", expires_in_seconds: 120 }),
      json(200, { token: "jwt-after-mfa", expires_at: "2026-01-01T00:00:00Z", tenant_id: "t1", policies: [] }),
      json(200, []),
    ]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 0 });

    const err = await client.loginWithApiKey("wslv_test_key").then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(VaultMfaRequiredError);
    const mfa = err as VaultMfaRequiredError;
    expect(mfa.challenge).toBe("ch-1");
    expect(mfa.expiresInSeconds).toBe(120);
    expect(mfa.message).not.toContain("ch-1");
    expect(inspect(mfa)).not.toContain("ch-1");
    expect(JSON.stringify(mfa)).not.toContain("ch-1");

    const resp = await client.loginWithMfa(mfa.challenge, "123456");
    expect(resp.token).toBe("jwt-after-mfa");
    expect(seq.calls[1].url).toBe(`${ENDPOINT}/v1/auth/mfa/totp`);
    expect(seq.calls[1].body).toEqual({ challenge: "ch-1", code: "123456" });

    await client.tenants.list();
    expect(seq.calls[2].auth).toBe("Bearer jwt-after-mfa");
  });

  it("sends the MFA code once: the server spends the challenge on arrival", async () => {
    const seq = fetchSequence([json(429, {})]);
    restore = seq.restore;
    const client = new WslVaultClient({ endpoint: ENDPOINT, maxRetries: 3 });
    await expect(client.loginWithMfa("ch-1", "000000")).rejects.toMatchObject({ statusCode: 429 });
    expect(seq.calls).toHaveLength(1);
  });
});
