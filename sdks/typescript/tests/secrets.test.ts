/**
 * Tests for the secrets section of the WSLVault TypeScript SDK.
 */

import { WslVaultClient } from "../src/client";
import { VaultInvalidPathError, VaultNotFoundError } from "../src/errors";
import { ENDPOINT, TOKEN, mockFetch } from "./helpers";

describe("SecretsSection", () => {
  let restore: () => void;

  afterEach(() => {
    if (restore) restore();
  });

  it("gets a secret", async () => {
    const { restore: r } = mockFetch([
      {
        method: "GET",
        path: "/v1/secret/data/prod/db/password",
        status: 200,
        body: {
          data: Buffer.from(JSON.stringify({ colour: "blue" })).toString("base64"),
          version: 1,
          created_at: "2025-01-01T00:00:00Z",
        },
      },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    const secret = await client.secrets.get("prod/db/password");
    expect(secret.data.colour).toBe("blue");
  });

  it("puts a secret", async () => {
    const { calls, restore: r } = mockFetch([
      {
        method: "POST",
        path: "/v1/secret/data/prod/db/password",
        status: 200,
        body: { version: 2, secret_id: "abc-123" },
      },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    const resp = await client.secrets.put("prod/db/password", { colour: "green" });

    expect(resp.version).toBe(2);
    const sent = (calls[0].body as { data: string }).data;
    expect(JSON.parse(Buffer.from(sent, "base64").toString())).toEqual({ colour: "green" });
  });

  it("sets, reads and clears a rotation schedule", async () => {
    const path = "/v1/secret/rotation-schedule/app/db%3Fpass";
    const scheduled = {
      path: "app/db?pass",
      secret_type: "ROTATION_REQUIRED",
      interval_seconds: 7_776_000,
      webhook_url: "https://hooks.example.com/r",
      next_rotation_at: "2027-03-16T00:00:00Z",
      last_rotated_at: null,
    };
    const cleared = {
      ...scheduled,
      secret_type: "STALE_TTL",
      interval_seconds: null,
      webhook_url: null,
      next_rotation_at: null,
    };
    const { calls, restore: r } = mockFetch([
      { method: "PUT", path, status: 200, body: scheduled },
      { method: "GET", path, status: 200, body: scheduled },
      { method: "DELETE", path, status: 200, body: cleared },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    expect(
      await client.secrets.setRotationSchedule("app/db?pass", 7_776_000, "https://hooks.example.com/r"),
    ).toEqual(scheduled);
    expect(await client.secrets.getRotationSchedule("app/db?pass")).toEqual(scheduled);
    expect(await client.secrets.clearRotationSchedule("app/db?pass")).toEqual(cleared);

    expect(calls.map((c) => [c.method, c.url, c.body])).toEqual([
      [
        "PUT",
        `${ENDPOINT}${path}`,
        { interval_seconds: 7_776_000, webhook_url: "https://hooks.example.com/r" },
      ],
      ["GET", `${ENDPOINT}${path}`, undefined],
      ["DELETE", `${ENDPOINT}${path}`, undefined],
    ]);
  });

  it("sends a rotation webhook on port 443 only", async () => {
    const path = "/v1/secret/rotation-schedule/app/db";
    const { calls, restore: r } = mockFetch([
      { method: "PUT", path, status: 200, body: { path: "app/db", secret_type: "ROTATION_REQUIRED" } },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    for (const url of ["https://hooks.example.com:8443/r", "https://[2606:4700::1111]:80/r"]) {
      await expect(client.secrets.setRotationSchedule("app/db", 3600, url)).rejects.toThrow("443");
    }
    expect(calls).toHaveLength(0);
    await client.secrets.setRotationSchedule("app/db", 3600, "https://hooks.example.com:443/r");
    expect(calls).toHaveLength(1);
  });

  it("deletes secret versions", async () => {
    const { calls, restore: r } = mockFetch([
      {
        method: "POST",
        path: "/v1/secret/delete/prod/db/password",
        status: 204,
      },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    await client.secrets.delete("prod/db/password", [1, 2]);

    expect(calls).toHaveLength(1);
    expect(calls[0].body).toEqual({ versions: [1, 2] });
  });

  it("lists secrets", async () => {
    const { restore: r } = mockFetch([
      {
        method: "GET",
        path: "/v1/secret/list",
        status: 200,
        body: { paths: ["prod/db/password", "prod/db/username"] },
      },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    const resp = await client.secrets.list("prod/db/");

    expect(resp.paths).toHaveLength(2);
    expect(resp.paths).toContain("prod/db/password");
  });

  it("throws VaultNotFoundError on 404", async () => {
    const { restore: r } = mockFetch([
      { method: "GET", path: "/v1/secret/data/missing", status: 404, text: "not found" },
    ]);
    restore = r;

    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });
    await expect(client.secrets.get("missing")).rejects.toThrow(VaultNotFoundError);
  });

  // A "." or ".." segment is collapsed by URL parsing before sending, so
  // put("../destroy/x") would reach the destroy route: it must never be sent.
  // Other reserved characters are encoded and stay inside the path.
  it("refuses dot segments and encodes names", async () => {
    const { calls, restore: r } = mockFetch([]);
    restore = r;
    const client = new WslVaultClient({ endpoint: ENDPOINT, token: TOKEN, maxRetries: 0 });

    for (const bad of ["../destroy/x", "a/./b", "..", "", "/", "a//b", "..\\x"]) {
      await expect(client.secrets.put(bad, { k: "v" })).rejects.toBeInstanceOf(
        VaultInvalidPathError,
      );
    }
    // A name is one segment: its "/" is encoded, and its dot parts still refused.
    for (const bad of ["..", "", "../x", "x\\.."]) {
      await expect(client.leases.revoke(bad)).rejects.toBeInstanceOf(VaultInvalidPathError);
    }
    await expect(client.policies.get("")).rejects.toBeInstanceOf(VaultInvalidPathError);
    expect(calls).toHaveLength(0);

    // The mock answers 404; only the path that fetch would send matters here.
    await client.secrets.put("/app/a?x#y/", { k: "v" }).catch(() => undefined);
    await client.policies.get("wslvault:platform-admin").catch(() => undefined);
    await client.leases.revoke("a/b").catch(() => undefined);
    expect(calls.map((c) => `${c.method} ${new URL(c.url).pathname}`)).toEqual([
      "POST /v1/secret/data/app/a%3Fx%23y",
      "GET /v1/policies/wslvault:platform-admin",
      "POST /v1/leases/a%2Fb/revoke",
    ]);
  });
});
