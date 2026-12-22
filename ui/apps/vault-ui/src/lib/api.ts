/**
 * Single source of truth for backend endpoints and SWR cache keys.
 *
 * Every path the UI calls is declared here, once. Pages import these builders
 * instead of hand-writing URL strings, because a hand-written key that drifts
 * from the one used at write time produces a revalidation that silently no-ops
 * — the mutation succeeds, the list never refreshes, and it looks like the
 * backend lost the write.
 *
 * The `/api/<service>/` prefixes are rewritten to the real service by
 * `next.config.ts`; the rewrite strips the prefix, so the rest of the path must
 * match the backend router exactly. Cross-check `services/<name>/src/**` before
 * changing anything here.
 */

/**
 * Encode a secret path for use in a URL path segment.
 *
 * The secret-engine mounts KV under `/v1/secret/data/*path` (an axum wildcard).
 * A wildcard will not match a percent-encoded `%2F`, so slashes must survive as
 * real separators — encode each segment individually rather than the whole path.
 */
export const encodeSecretPath = (path: string): string => {
  const segs = path.split('/').filter(Boolean)
  if (segs.length === 0) throw new Error('A secret path must not be empty')
  return segs.map(encodeSegment).join('/')
}

/**
 * Encode one URL path segment, refusing `.` and `..`.
 *
 * `encodeURIComponent` leaves dots alone, and the browser collapses dot
 * segments before the request leaves: `delete('../destroy/x')` would reach the
 * destroy route. Throws rather than send.
 */
export function encodeSegment(segment: string): string {
  // A name's own "/" or "\\" is encoded, but a hop that decodes it before
  // cleaning the path would see the dot parts, so they are refused too. An
  // empty name would address the collection route instead.
  if (segment === '' || segment.split(/[/\\]/).some(p => p === '.' || p === '..')) {
    throw new Error("A path or name must not be empty or contain '.' or '..' segments")
  }
  return encodeURIComponent(segment)
}

export const api = {
  secret: {
    /** GET — list paths under a prefix. Also the SWR key for the tree. */
    list: (prefix = '') => `/api/secret/v1/secret/list?prefix=${encodeURIComponent(prefix)}`,
    /** GET (read) / POST (write) a secret's data. */
    data: (path: string) => `/api/secret/v1/secret/data/${encodeSecretPath(path)}`,
    /** POST — soft-delete versions. Empty `versions` = current version. */
    delete: (path: string) => `/api/secret/v1/secret/delete/${encodeSecretPath(path)}`,
    /** POST — permanently destroy versions. Empty `versions` = all versions. */
    destroy: (path: string) => `/api/secret/v1/secret/destroy/${encodeSecretPath(path)}`,
    /** GET — version history. */
    versions: (path: string) => `/api/secret/v1/secret/versions/${encodeSecretPath(path)}`,
    /** GET — path metadata (no plaintext). */
    metadata: (path: string) => `/api/secret/v1/secret/metadata/${encodeSecretPath(path)}`,
    /** GET / PUT `{interval_seconds, webhook_url}` / DELETE a secret's rotation schedule. */
    rotationSchedule: (path: string) =>
      `/api/secret/v1/secret/rotation-schedule/${encodeSecretPath(path)}`,
  },
  identity: {
    tenants: () => '/api/identity/v1/tenants',
    tenant: (id: string) => `/api/identity/v1/tenants/${encodeSegment(id)}`,
    apiKeys: () => '/api/identity/v1/api-keys',
    apiKey: (id: string) => `/api/identity/v1/api-keys/${encodeSegment(id)}`,
    rotateApiKey: (id: string) => `/api/identity/v1/api-keys/${encodeSegment(id)}/rotate`,
    authApiKey: () => '/api/identity/v1/auth/api-key',
    /** Completes a login that returned an MFA challenge. */
    mfaTotp: () => '/api/identity/v1/auth/mfa/totp',
    /**
     * POST — begin TOTP enrolment for an API key.
     *
     * Authorised by the key itself in the request body, not by the session
     * token: enrolment protects that specific key, so possession of it is the
     * thing worth proving. This is also why it works when a key already
     * requires MFA but has nothing enrolled — that key cannot obtain a token
     * at all, so a token-authorised endpoint would be unreachable exactly when
     * it is needed.
     */
    mfaEnroll: () => '/api/identity/v1/auth/mfa/totp/enroll',
    /** POST — prove the authenticator works; until this lands, enrolment is inert. */
    mfaConfirm: () => '/api/identity/v1/auth/mfa/totp/confirm',
    /**
     * POST — replace this key's recovery codes with a fresh set.
     *
     * Authorised by the second factor it replaces (a current authenticator
     * code, or one of the remaining recovery codes), not by a session token:
     * the holder who most needs this is the one who cannot finish signing in.
     * The API key alone is deliberately not enough — it is the *first* factor.
     */
    mfaRecoveryCodes: () => '/api/identity/v1/auth/mfa/totp/recovery-codes',
    /**
     * GET — whether the signed-in key already has an authenticator.
     *
     * The only MFA route authorised by the session token rather than a pasted
     * key, because it answers about the caller's own key and nothing else.
     */
    mfaStatus: () => '/api/identity/v1/auth/mfa/totp/status',

    /** GET — 200 when this vault offers passkeys, 404 when it does not. Public. */
    passkeyAvailable: () => '/api/identity/v1/auth/passkey',
    /** POST — start signing in with a passkey alone; no key typed. Public. */
    passkeySignInStart: () => '/api/identity/v1/auth/passkey/challenge',
    /** POST `{challenge, credential}` — finish a passkey sign-in. Public. */
    passkeySignIn: () => '/api/identity/v1/auth/passkey',
    /** POST `{challenge, credential}` — answer a login's challenge with a passkey. */
    mfaPasskey: () => '/api/identity/v1/auth/mfa/passkey',
    /** GET — this session's key's passkeys; POST — finish adding one. */
    passkeys: () => '/api/identity/v1/auth/passkeys',
    /** POST `{api_key}` — start adding a passkey. Takes the API key this
     *  session signed in with. (Removing one needs a sign-in in the last 5
     *  minutes.) */
    passkeyRegistration: () => '/api/identity/v1/auth/passkeys/registration',
    /** PATCH `{label}` / DELETE — one of this session's key's passkeys. */
    passkey: (id: string) => `/api/identity/v1/auth/passkeys/${encodeSegment(id)}`,

    /** GET/POST — invitations for a tenant. Requires an administrator. */
    tenantInvitations: (tenantId: string) =>
      `/api/identity/v1/tenants/${encodeSegment(tenantId)}/invitations`,
    /** DELETE — withdraw a pending invitation. */
    tenantInvitation: (tenantId: string, id: string) =>
      `/api/identity/v1/tenants/${encodeSegment(tenantId)}/invitations/${encodeSegment(id)}`,
    /**
     * GET — what an invitation is for, without spending it.
     *
     * Public, and deliberately so: the recipient has no credential yet, which
     * is the whole point of an invitation. Safe because the token is 256 bits
     * looked up by hash, single-use and expiring.
     */
    invitationPreview: (token: string) =>
      `/api/identity/v1/invitations/${encodeSegment(token)}`,
    /** POST — spend the invitation and mint the recipient's key. Public. */
    invitationAccept: (token: string) =>
      `/api/identity/v1/invitations/${encodeSegment(token)}/accept`,
  },
  policy: {
    list: () => '/api/policy/v1/policies',
    byName: (name: string) => `/api/policy/v1/policies/${encodeSegment(name)}`,
  },
  /**
   * NOTE: the transit paths below include the `/transit` segment that the
   * backend router requires (`/v1/transit/encrypt/:key_name`). The rewrite
   * strips only the `/api/transit` prefix — it does not re-add `/transit`.
   */
  transit: {
    key: (name: string) => `/api/transit/v1/transit/keys/${encodeSegment(name)}`,
    rotateKey: (name: string) => `/api/transit/v1/transit/keys/${encodeSegment(name)}/rotate`,
    encrypt: (name: string) => `/api/transit/v1/transit/encrypt/${encodeSegment(name)}`,
    decrypt: (name: string) => `/api/transit/v1/transit/decrypt/${encodeSegment(name)}`,
    sign: (name: string) => `/api/transit/v1/transit/sign/${encodeSegment(name)}`,
    verify: (name: string) => `/api/transit/v1/transit/verify/${encodeSegment(name)}`,
    rewrap: (name: string) => `/api/transit/v1/transit/rewrap/${encodeSegment(name)}`,
  },
} as const
