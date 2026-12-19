/**
 * WSLVault TypeScript SDK — main client.
 *
 * Uses the native `fetch` API (available in Node.js 18+ and all modern browsers).
 *
 * @example
 * ```ts
 * import { WslVaultClient } from "wslvault";
 *
 * const client = new WslVaultClient({
 *   endpoint: "https://vault.example.com",
 *   token: "s.my-jwt-token",
 *   tenantId: "my-tenant-uuid",
 * });
 *
 * // Read a secret
 * const secret = await client.secrets.get("prod/db/password");
 * console.log(secret.data.password);
 *
 * // Transit encrypt
 * const enc = await client.transit.encrypt("my-key", "dGVzdA==");
 * console.log(enc.ciphertext);
 *
 * // Create a tenant
 * const tenant = await client.tenants.create({
 *   slug: "acme",
 *   display_name: "Acme Corp",
 *   root_key_id: "kek-001",
 * });
 * ```
 *
 * ### Retry behaviour
 * A request is retried up to `maxRetries` times, and only when repeating it
 * cannot apply it twice:
 * - GET and DELETE: on network failures, timeouts and 408, 429, 500, 502, 503,
 *   504.
 * - POST and PUT: only when it was never sent (Node reported that the
 *   connection could not be made), or when it was answered 429.
 *
 * A POST or PUT that timed out or got a 5xx is not retried: the server may have
 * applied it, and a second secret write adds a second version. Retries use
 * exponential backoff starting at 100 ms and capped at 10 s. A 429's
 * `Retry-After` (in seconds) replaces the backoff; one longer than 10 s is not
 * waited out, and the 429 is thrown.
 */

import {
  VaultApiError,
  VaultAuthError,
  VaultConnectionError,
  VaultInvalidPathError,
  VaultMfaRequiredError,
  VaultNotFoundError,
  VaultPermissionError,
} from "./errors";
import type {
  ApiKeyAuthResponse,
  ApiKeyCreateRequest,
  ApiKeyCreateResponse,
  ApiKeyMetadata,
  AuditQueryFilters,
  AuditQueryResponse,
  LeaseRecord,
  LeaseRenewResponse,
  ListResponse,
  PolicyCreateRequest,
  PolicyListResponse,
  PolicyResponse,
  RotationSchedule,
  SecretData,
  TenantCreateRequest,
  TenantResponse,
  TransitDecryptResponse,
  TransitEncryptResponse,
  TransitHmacResponse,
  TransitKeyResponse,
  TransitKeyRotateResponse,
  TransitSignResponse,
  TransitVerifyResponse,
  WslVaultClientOptions,
  WriteResponse,
} from "./types";

// ---------------------------------------------------------------------------
// Internal constants
// ---------------------------------------------------------------------------

/**
 * HTTP status codes that represent transient server-side failures. Only a GET
 * or DELETE is retried on them, except 429, which refused the request without
 * applying it.
 */
const RETRYABLE_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
const IDEMPOTENT_METHODS = new Set(["GET", "DELETE"]);

/** Codes Node's fetch gives when the name did not resolve or the connect timed out. */
const NEVER_SENT_CODES = new Set(["ENOTFOUND", "EAI_AGAIN", "UND_ERR_CONNECT_TIMEOUT"]);

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RETRIES = 3;
const INITIAL_BACKOFF_MS = 100;
const MAX_BACKOFF_MS = 10_000;

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface NodeCause {
  code?: unknown;
  syscall?: unknown;
  errors?: unknown;
}

/**
 * Whether Node's fetch failed before any byte of the request was sent: its
 * `cause` is a failed `connect` (an AggregateError of them when every address
 * of a name such as `localhost` refused), a name that did not resolve, or a
 * connect timeout. The same codes from a socket `read` or `write`
 * (EHOSTUNREACH, ECONNRESET) may come after the server got the request. A
 * browser's fetch gives no cause, so there a failed POST is not retried.
 */
function neverSent(err: unknown): boolean {
  const cause = (err as { cause?: NodeCause } | null)?.cause;
  const connect = (e: unknown) => (e as NodeCause | null)?.syscall === "connect";
  if (Array.isArray(cause?.errors)) {
    return cause.errors.length > 0 && cause.errors.every(connect);
  }
  return connect(cause) || NEVER_SENT_CODES.has(String(cause?.code));
}

/**
 * A `Retry-After` header given in seconds, as milliseconds; else undefined
 * (the backoff applies).
 * ponytail: the HTTP-date form is ignored; no WSLVault service sends one.
 */
function retryAfterMs(value: string | null): number | undefined {
  return value !== null && /^\s*\d+\s*$/.test(value) ? Number(value) * 1000 : undefined;
}

// The server stores secret `data` as base64 of the bytes, and every client
// (UI, CLI, skills) puts base64(JSON object) there. UTF-8 safe in Node 18+
// and browsers alike, which `btoa(JSON.stringify(...))` alone is not.
function encodeSecretData(data: Record<string, unknown>): string {
  let bin = "";
  for (const b of new TextEncoder().encode(JSON.stringify(data))) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeSecretData(b64: string): Record<string, unknown> {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Section base class
// ---------------------------------------------------------------------------

// The GET and DELETE helpers are named apart from the sections' public `get`
// and `delete`, which take different arguments and so cannot override them.
class BaseSection {
  constructor(protected readonly client: WslVaultClient) {}

  protected async _get<T>(path: string, params?: Record<string, string>): Promise<T> {
    return this.client._request<T>("GET", path, { params });
  }

  protected async post<T>(path: string, body?: unknown): Promise<T> {
    return this.client._request<T>("POST", path, { body });
  }

  protected async _delete(path: string): Promise<void> {
    await this.client._request<void>("DELETE", path, { expectBody: false });
  }
}

// RFC 3986 path characters other than unreserved ones that need no encoding,
// so names that work today (e.g. "wslvault:platform-admin") keep their form.
const PCHAR = /[^A-Za-z0-9\-._~!$&'()*+,;=:@]/gu;

/** A name (key, lease, policy, tenant) as one URL path segment. */
function encodeSeg(name: string): string {
  return name.replace(PCHAR, (c) => encodeURIComponent(c));
}

/** A secret path as URL path segments, outer slashes dropped as the server does. */
function encodePath(path: string): string {
  return path.replace(/^\/+|\/+$/g, "").split("/").map(encodeSeg).join("/");
}

/**
 * Whether a request path may be sent. The route templates never contain an
 * empty, "." or ".." segment, so one here came from a caller's path or name.
 * URL handling (fetch included) and proxies collapse dot segments, so
 * "../destroy/x" would reach another route, and an empty name would address
 * the collection route. A name's own "/" or "\\" arrives encoded; its parts
 * are checked too, in case a hop decodes them before cleaning the path.
 */
function safePath(path: string): boolean {
  return path
    .split("/")
    .slice(1)
    .every((seg) => {
      let raw: string;
      try {
        raw = decodeURIComponent(seg);
      } catch {
        return false;
      }
      return seg !== "" && raw.split(/[/\\]/).every((p) => p !== "." && p !== "..");
    });
}

// ---------------------------------------------------------------------------
// Service sections
// ---------------------------------------------------------------------------

/** Methods for the KV secrets engine. */
class SecretsSection extends BaseSection {
  /** Read a secret at *path*. */
  async get(path: string): Promise<SecretData> {
    const raw = await this._get<Omit<SecretData, "data"> & { data: string }>(
      `/v1/secret/data/${encodePath(path)}`,
    );
    return { ...raw, data: decodeSecretData(raw.data) };
  }

  /** Write *data* to a secret at *path*. */
  async put(path: string, data: Record<string, unknown>): Promise<WriteResponse> {
    return this.post<WriteResponse>(`/v1/secret/data/${encodePath(path)}`, {
      data: encodeSecretData(data),
    });
  }

  /** Soft-delete specific *versions* of a secret (an empty array deletes the current version). */
  async delete(path: string, versions: number[] = []): Promise<void> {
    await this.client._request<void>("POST", `/v1/secret/delete/${encodePath(path)}`, {
      body: { versions },
      expectBody: false,
    });
  }

  /** List secret paths under *prefix*. */
  async list(prefix: string): Promise<ListResponse> {
    return this._get<ListResponse>("/v1/secret/list", { prefix });
  }

  /**
   * Read the rotation schedule of the secret at *path*. A schedule belongs to
   * the region it was set in: another region shows none.
   */
  async getRotationSchedule(path: string): Promise<RotationSchedule> {
    return this._get<RotationSchedule>(`/v1/secret/rotation-schedule/${encodePath(path)}`);
  }

  /**
   * Make the secret at *path* due for rotation every *intervalSeconds* (1 hour
   * to 10 years). Once it is due, the vault POSTs a reminder to *webhookUrl*,
   * which must be https to a public host on port 443 (another port throws,
   * without a request). A shorter interval brings a pending reminder forward; a
   * longer one takes effect from the next confirmed rotation. The schedule
   * belongs to the region it is set in: only that region reminds, and it is not
   * replicated.
   */
  async setRotationSchedule(
    path: string,
    intervalSeconds: number,
    webhookUrl: string,
  ): Promise<RotationSchedule> {
    // `port` is "" for https's own, 443. A URL that does not parse is left to
    // the server to refuse.
    let port = "";
    try {
      port = new URL(webhookUrl).port;
    } catch {
      // the server says why
    }
    if (port !== "" && port !== "443") {
      throw new Error(`webhookUrl names port ${port}: webhooks are sent to 443 only`);
    }
    return this.client._request<RotationSchedule>(
      "PUT",
      `/v1/secret/rotation-schedule/${encodePath(path)}`,
      { body: { interval_seconds: intervalSeconds, webhook_url: webhookUrl } },
    );
  }

  /** Remove the rotation schedule of the secret at *path*; a no-op if it has none. */
  async clearRotationSchedule(path: string): Promise<RotationSchedule> {
    return this.client._request<RotationSchedule>(
      "DELETE",
      `/v1/secret/rotation-schedule/${encodePath(path)}`,
    );
  }
}

/** Methods for the transit encryption engine. */
class TransitSection extends BaseSection {
  /** Encrypt base64-encoded *plaintext* using the named transit key. */
  async encrypt(keyName: string, plaintext: string): Promise<TransitEncryptResponse> {
    return this.post<TransitEncryptResponse>(`/v1/transit/encrypt/${encodeSeg(keyName)}`, { plaintext });
  }

  /** Decrypt a versioned *ciphertext* using the named transit key. */
  async decrypt(keyName: string, ciphertext: string): Promise<TransitDecryptResponse> {
    return this.post<TransitDecryptResponse>(`/v1/transit/decrypt/${encodeSeg(keyName)}`, { ciphertext });
  }

  /** Sign base64-encoded *data* with the named transit key. */
  async sign(keyName: string, data: string): Promise<TransitSignResponse> {
    return this.post<TransitSignResponse>(`/v1/transit/sign/${encodeSeg(keyName)}`, { data });
  }

  /** Verify a *signature* over base64-encoded *data* using the named transit key. */
  async verify(
    keyName: string,
    data: string,
    signature: string,
  ): Promise<TransitVerifyResponse> {
    return this.post<TransitVerifyResponse>(`/v1/transit/verify/${encodeSeg(keyName)}`, {
      data,
      signature,
    });
  }

  /** Compute an HMAC over base64-encoded *data* using the named transit key. */
  async hmac(keyName: string, data: string): Promise<TransitHmacResponse> {
    return this.post<TransitHmacResponse>(`/v1/transit/hmac/${encodeSeg(keyName)}`, { data });
  }

  /** Create a new named transit key. */
  async createKey(keyName: string): Promise<TransitKeyResponse> {
    return this.post<TransitKeyResponse>(`/v1/transit/keys/${encodeSeg(keyName)}`, {});
  }

  /** Rotate the named transit key, adding a new key version. */
  async rotateKey(keyName: string): Promise<TransitKeyRotateResponse> {
    return this.post<TransitKeyRotateResponse>(`/v1/transit/keys/${encodeSeg(keyName)}/rotate`, {});
  }
}

/** Methods for tenant management. */
class TenantsSection extends BaseSection {
  /** Create a new tenant. */
  async create(req: TenantCreateRequest): Promise<TenantResponse> {
    return this.post<TenantResponse>("/v1/tenants", req);
  }

  /** Get a single tenant by its UUID. */
  async get(tenantId: string): Promise<TenantResponse> {
    return this._get<TenantResponse>(`/v1/tenants/${encodeSeg(tenantId)}`);
  }

  /** List all active tenants. */
  async list(): Promise<TenantResponse[]> {
    return this._get<TenantResponse[]>("/v1/tenants");
  }

  /** Soft-delete a tenant by its UUID. */
  async delete(tenantId: string): Promise<void> {
    await this._delete(`/v1/tenants/${encodeSeg(tenantId)}`);
  }
}

/** Methods for API key lifecycle management. */
class ApiKeysSection extends BaseSection {
  /**
   * Create a new API key.
   *
   * The {@link ApiKeyCreateResponse.key} field is shown **only once**.
   * Store it securely immediately.
   */
  async create(req: ApiKeyCreateRequest): Promise<ApiKeyCreateResponse> {
    return this.post<ApiKeyCreateResponse>("/v1/api-keys", req);
  }

  /** List active API keys for the configured tenant. */
  async list(): Promise<ApiKeyMetadata[]> {
    return this._get<ApiKeyMetadata[]>("/v1/api-keys");
  }

  /** Revoke an API key by its UUID. */
  async revoke(keyId: string): Promise<void> {
    await this._delete(`/v1/api-keys/${encodeSeg(keyId)}`);
  }

  /**
   * Rotate an API key: revoke the existing key and return a replacement
   * with the same configuration.
   */
  async rotate(keyId: string): Promise<ApiKeyCreateResponse> {
    return this.post<ApiKeyCreateResponse>(`/v1/api-keys/${encodeSeg(keyId)}/rotate`, {});
  }

  /**
   * Exchange a raw API key (`wslv_...`) for a short-lived JWT.
   *
   * Pass the returned token to the client constructor as `token` or call
   * {@link WslVaultClient.loginWithApiKey} to update the token in-place.
   *
   * @throws {@link VaultMfaRequiredError} when the key requires MFA: the server
   * sent a challenge instead of a token. Finish the login with
   * {@link WslVaultClient.loginWithMfa}.
   */
  async authenticate(apiKey: string): Promise<ApiKeyAuthResponse> {
    const resp = await this.post<ApiKeyAuthResponse | MfaChallenge>("/v1/auth/api-key", {
      api_key: apiKey,
    });
    if ("mfa_required" in resp && resp.mfa_required) {
      throw new VaultMfaRequiredError(resp.challenge, resp.expires_in_seconds);
    }
    return resp as ApiKeyAuthResponse;
  }
}

/** Methods for policy management. */
class PoliciesSection extends BaseSection {
  /** Create or replace a policy. */
  async create(req: PolicyCreateRequest): Promise<PolicyResponse> {
    return this.post<PolicyResponse>("/v1/policies", req);
  }

  /** Get a policy by name. */
  async get(name: string): Promise<PolicyResponse> {
    return this._get<PolicyResponse>(`/v1/policies/${encodeSeg(name)}`);
  }

  /** Delete a policy by name. */
  async delete(name: string): Promise<void> {
    await this._delete(`/v1/policies/${encodeSeg(name)}`);
  }

  /** List all policies for the configured tenant. */
  async list(): Promise<PolicyListResponse> {
    // The server returns a bare JSON array, not a {"policies": [...]} envelope.
    return { policies: await this._get<PolicyResponse[]>("/v1/policies") };
  }
}

/** Methods for querying audit events. */
class AuditSection extends BaseSection {
  /** Query audit events with optional *filters*. */
  async query(filters?: AuditQueryFilters): Promise<AuditQueryResponse> {
    const params: Record<string, string> = {};
    if (filters) {
      if (filters.start_time !== undefined) params["from"] = filters.start_time;
      if (filters.end_time !== undefined) params["to"] = filters.end_time;
      if (filters.action_filter !== undefined) params["action"] = filters.action_filter;
      if (filters.principal_filter !== undefined)
        params["principal"] = filters.principal_filter;
      if (filters.limit !== undefined) params["limit"] = String(filters.limit);
      if (filters.offset !== undefined) params["offset"] = String(filters.offset);
    }
    return this._get<AuditQueryResponse>(
      "/v1/audit/events",
      Object.keys(params).length > 0 ? params : undefined,
    );
  }
}

/** Methods for lease lifecycle management. */
class LeasesSection extends BaseSection {
  /** List leases for the authenticated tenant. */
  async list(): Promise<LeaseRecord[]> {
    const body = await this._get<{ leases: LeaseRecord[] }>("/v1/leases");
    return body.leases ?? [];
  }

  /** Retrieve a lease by its UUID. */
  async get(leaseId: string): Promise<LeaseRecord> {
    return this._get<LeaseRecord>(`/v1/leases/${encodeSeg(leaseId)}`);
  }

  /** Revoke a lease immediately. */
  async revoke(leaseId: string): Promise<void> {
    await this.client._request<void>("POST", `/v1/leases/${encodeSeg(leaseId)}/revoke`, {
      body: {},
      expectBody: false,
    });
  }

  /** Renew a lease by extending its TTL by *incrementSeconds*. */
  async renew(leaseId: string, incrementSeconds: number): Promise<LeaseRenewResponse> {
    return this.post<LeaseRenewResponse>(`/v1/leases/${encodeSeg(leaseId)}/renew`, {
      increment_seconds: incrementSeconds,
    });
  }
}

// ---------------------------------------------------------------------------
// Internal request options
// ---------------------------------------------------------------------------

interface RequestOptions {
  params?: Record<string, string> | undefined;
  body?: unknown;
  expectBody?: boolean;
  /** Send the request a single time, whatever `maxRetries` says. */
  once?: boolean;
}

/** What `POST /v1/auth/api-key` answers, instead of a token, for a key that requires MFA. */
interface MfaChallenge {
  mfa_required: true;
  challenge: string;
  expires_in_seconds: number;
}

// ---------------------------------------------------------------------------
// Main client
// ---------------------------------------------------------------------------

/**
 * Async client for the WSLVault secrets platform.
 *
 * All service operations are available as namespaced sections on this class:
 * - {@link secrets} — KV secret read/write/delete/list
 * - {@link transit} — encrypt/decrypt/sign/verify/hmac/key management
 * - {@link tenants} — tenant CRUD
 * - {@link apiKeys} — API key lifecycle
 * - {@link policies} — policy CRUD
 * - {@link audit} — audit event queries
 * - {@link leases} — lease lifecycle
 */
export class WslVaultClient {
  private readonly endpoint: string;
  private token: string | undefined;
  private readonly tenantId: string | undefined;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;

  /** Methods for the KV secrets engine. */
  readonly secrets: SecretsSection;
  /** Methods for the transit encryption engine. */
  readonly transit: TransitSection;
  /** Methods for tenant management. */
  readonly tenants: TenantsSection;
  /** Methods for API key lifecycle management. */
  readonly apiKeys: ApiKeysSection;
  /** Methods for policy management. */
  readonly policies: PoliciesSection;
  /** Methods for querying audit events. */
  readonly audit: AuditSection;
  /** Methods for lease lifecycle management. */
  readonly leases: LeasesSection;

  constructor(options: WslVaultClientOptions) {
    if (!options.endpoint) {
      throw new Error("WslVaultClient: endpoint must not be empty");
    }

    this.endpoint = options.endpoint.replace(/\/+$/, "");
    this.token = options.token;
    this.tenantId = options.tenantId;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;

    this.secrets = new SecretsSection(this);
    this.transit = new TransitSection(this);
    this.tenants = new TenantsSection(this);
    this.apiKeys = new ApiKeysSection(this);
    this.policies = new PoliciesSection(this);
    this.audit = new AuditSection(this);
    this.leases = new LeasesSection(this);
  }

  // -------------------------------------------------------------------------
  // Convenience auth helpers
  // -------------------------------------------------------------------------

  /**
   * Update the bearer token used for subsequent requests.
   *
   * Useful after {@link loginWithApiKey} to refresh an expired JWT without
   * constructing a new client instance.
   */
  setToken(token: string): void {
    this.token = token;
  }

  /**
   * Exchange a raw API key (`wslv_...`) for a short-lived JWT and install
   * the returned token on the client automatically.
   *
   * @throws {@link VaultMfaRequiredError} when the key requires MFA; finish
   * the login with {@link loginWithMfa}.
   */
  async loginWithApiKey(apiKey: string): Promise<ApiKeyAuthResponse> {
    const resp = await this.apiKeys.authenticate(apiKey);
    this.setToken(resp.token);
    return resp;
  }

  /**
   * Complete a login that threw {@link VaultMfaRequiredError}: send its
   * `challenge` with a code from the key's authenticator app (or a recovery
   * code), and install the returned token on the client.
   *
   * Sent once, whatever `maxRetries` says: the server spends the challenge on
   * arrival, so a wrong code, or a 429 for a key locked out after repeated
   * wrong codes, needs a fresh {@link loginWithApiKey}.
   */
  async loginWithMfa(challenge: string, code: string): Promise<ApiKeyAuthResponse> {
    const resp = await this._request<ApiKeyAuthResponse>("POST", "/v1/auth/mfa/totp", {
      body: { challenge, code },
      once: true,
    });
    this.setToken(resp.token);
    return resp;
  }

  // -------------------------------------------------------------------------
  // Internal HTTP request with retry/backoff
  // -------------------------------------------------------------------------

  /** @internal Exposed for section classes; not intended as a public API. */
  async _request<T>(
    method: string,
    path: string,
    options: RequestOptions = {},
  ): Promise<T> {
    const { params, body, expectBody = true, once = false } = options;

    if (!safePath(path)) {
      throw new VaultInvalidPathError(path);
    }

    let url = `${this.endpoint}${path}`;
    if (params && Object.keys(params).length > 0) {
      const qs = new URLSearchParams(params).toString();
      url = `${url}?${qs}`;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (this.token) {
      headers["Authorization"] = `Bearer ${this.token}`;
    }
    if (this.tenantId) {
      headers["X-Tenant-Id"] = this.tenantId;
    }

    // A request that is not safe to repeat is retried only when the server
    // cannot have applied it.
    const idempotent = IDEMPOTENT_METHODS.has(method);
    const maxRetries = once ? 0 : this.maxRetries;
    let delayMs = INITIAL_BACKOFF_MS;
    let waitMs = delayMs;
    let lastError: unknown;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (attempt > 0) {
        await sleep(waitMs);
        delayMs = Math.min(delayMs * 2, MAX_BACKOFF_MS);
        waitMs = delayMs;
      }

      let response: Response;
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
          response = await fetch(url, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : null,
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timeoutId);
        }
      } catch (fetchErr: unknown) {
        // Network-level failures (DNS, connection refused, abort/timeout).
        const message =
          fetchErr instanceof Error ? fetchErr.message : String(fetchErr);
        const connErr = new VaultConnectionError(
          `request failed: ${message}`,
          fetchErr,
        );
        lastError = connErr;
        // A failure after the connection was made, a timeout included, may
        // come after the server applied the request.
        if (attempt < maxRetries && (idempotent || neverSent(fetchErr))) {
          continue;
        }
        throw connErr;
      }

      // --- Map HTTP status to typed errors ---
      if (!response.ok) {
        const body = await response.text().catch(() => "");
        const status = response.status;
        let err: Error;

        if (status === 401) {
          err = new VaultAuthError();
        } else if (status === 403) {
          err = new VaultPermissionError(body);
        } else if (status === 404) {
          err = new VaultNotFoundError(body);
        } else {
          err = new VaultApiError(status, body);
        }

        if (attempt < maxRetries && status === 429) {
          // Refused, not applied: safe to repeat whatever the method.
          const retryAfter = retryAfterMs(response.headers.get("Retry-After"));
          if (retryAfter !== undefined) {
            if (retryAfter > MAX_BACKOFF_MS) {
              throw err;
            }
            waitMs = retryAfter;
          }
          lastError = err;
          continue;
        }
        if (attempt < maxRetries && idempotent && RETRYABLE_STATUSES.has(status)) {
          lastError = err;
          continue;
        }

        throw err;
      }

      // --- Success ---
      if (!expectBody || response.status === 204) {
        return undefined as unknown as T;
      }

      try {
        return (await response.json()) as T;
      } catch (parseErr: unknown) {
        throw new VaultApiError(
          response.status,
          `failed to parse JSON response: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`,
        );
      }
    }

    // All retries exhausted.
    if (lastError instanceof Error) {
      throw lastError;
    }
    throw new VaultConnectionError("request failed after all retry attempts");
  }
}
