//! Caller authentication, shared by every service that fronts tenant data.
//!
//! This module exists because the logic previously lived inside
//! `secret-engine/src/kv2.rs`, the HashiCorp-compatibility shim. That placement
//! invited the reading that it was "the KV v2 auth" rather than "the auth", so
//! the native `/v1/secret/*` handlers and the whole of policy-engine were left
//! resolving identity straight from unauthenticated request headers: a caller
//! could assert `X-Tenant-Id: <any tenant>` plus `X-Policies: <any policy>` and
//! read or write that tenant's secrets with no credential at all.
//!
//! There is now exactly one way to learn who is calling — [`resolve_identity`]
//! — and every mount in every service routes through it. Anything that needs a
//! tenant, a principal or a policy set MUST obtain it here and MUST NOT read
//! those headers directly.
//!
//! # Precedence
//!
//! 1. `X-Tenant-Id` (+ `X-Principal-Id`, `X-Policies`) — the internal contract
//!    the native handlers were written against.
//! 2. `X-Vault-Tenant-ID` (+ `X-Vault-Principal-ID`, `X-Vault-Policies`) — the
//!    spelling `gateway/lua/auth/token_auth.lua` injects on a token-cache hit.
//! 3. `X-Vault-Token` / `Authorization: Bearer …` — a wslvault JWT, verified
//!    here with HS256 against the shared `VAULT_JWT_SECRET`. This is the path
//!    Vault clients such as the External Secrets Operator take.
//!
//! **Tiers 1 and 2 are unauthenticated** — they take the caller's word for
//! which tenant they are and which policies they hold. They are gated behind
//! `VAULT_TRUST_GATEWAY_HEADERS`, which defaults to *off*, and are only safe
//! when a proxy that authenticates the caller and *overwrites* those headers
//! fronts every listener. Note that the OpenResty gateway in this repository
//! does not currently scrub them (see `gateway/conf.d/main.conf`), so leaving
//! this flag off is the correct posture for every deployment today.
//!
//! Tier 3 **fails closed**: with no `VAULT_JWT_SECRET` configured a token is
//! rejected rather than believed, because accepting unverified claims would
//! let any caller that can reach this service assert an arbitrary tenant.

use axum::http::HeaderMap;
use base64::Engine as _;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

/// Environment variable holding the shared HS256 signing secret. Must match the
/// value identity-service issues tokens with, or token auth cannot be verified.
pub const JWT_SECRET_ENV: &str = "VAULT_JWT_SECRET";

/// Opt-in for the pre-authenticated gateway header contract (tiers 1 and 2).
///
/// Defaults to DISABLED. Set to "true"/"1"/"yes" only when a header-scrubbing
/// proxy is genuinely in front of every listener.
pub const TRUST_GATEWAY_HEADERS_ENV: &str = "VAULT_TRUST_GATEWAY_HEADERS";

/// The caller, resolved from a verified token or from the gateway contract.
///
/// Construction is deliberately confined to this module: a handler cannot
/// fabricate an `Identity` out of raw headers, it has to ask
/// [`resolve_identity`] for one.
#[derive(Debug, Clone)]
pub struct Identity {
    pub tenant_id: String,
    pub principal_id: String,
    pub policies: Vec<String>,
    /// Unix expiry when the caller authenticated with a token. `None` for the
    /// gateway header paths, which carry no token lifetime of their own.
    pub expires_at: Option<i64>,
    /// Cross-tenant authority, from a signed claim only.
    ///
    /// This can never come from the gateway header contract: those headers are
    /// caller-asserted, and an asserted superuser flag would hand anyone every
    /// tenant. It is set from a verified token's `superuser` claim or not at
    /// all.
    pub superuser: bool,
}

/// Why authentication failed. Rendered by the caller in whichever error shape
/// its mount speaks — Vault's `{"errors":[…]}` or the native `{"code","message"}`.
#[derive(Debug, Clone)]
pub struct AuthFailure(pub String);

impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Claims issued by identity-service (`services/identity-service/src/token.rs`).
/// Unknown fields (`iss`, `iat`, …) are ignored by serde.
#[derive(Debug, Deserialize)]
struct TokenClaims {
    sub: String,
    tenant_id: String,
    #[serde(default)]
    policies: Vec<String>,
    /// Cross-tenant authority. Absent on every legacy token, hence the default.
    #[serde(default)]
    superuser: bool,
    /// Unix expiry. Surfaced by lookup-self as `expire_time`/`ttl`, which
    /// Vault clients require — ESO rejects a store with "no expiration time
    /// found in response" when it is missing.
    exp: i64,
}

/// Whether the unauthenticated tenant headers may be honoured.
fn gateway_headers_trusted() -> bool {
    matches!(
        std::env::var(TRUST_GATEWAY_HEADERS_ENV)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "true" | "1" | "yes"
    )
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
}

fn split_csv(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// Extract a token from `X-Vault-Token` (what Vault clients send) or an
/// `Authorization: Bearer` header.
pub fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(t) = header_value(headers, "x-vault-token") {
        return Some(t.to_string());
    }
    header_value(headers, "authorization")
        .and_then(|a| {
            a.strip_prefix("Bearer ")
                .or_else(|| a.strip_prefix("bearer "))
        })
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// A JWKS entry as cached: the public key and its `wslv_owner`.
type PublishedKey = (Vec<u8>, Option<String>);

/// Public keys fetched from the identity-service, cached by `kid`.
///
/// Verifiers must not hit the identity-service on every request — that would
/// put it on the hot path of every secret read and make it a single point of
/// failure for the whole system.
///
/// The whole set is re-fetched once it is older than [`JWKS_CACHE_TTL`] and
/// replaced, so a key the identity-service stops publishing (retired after a
/// compromise) stops verifying within that time. Keys used to be cached
/// forever, so retiring one changed nothing until every pod restarted. If the
/// re-fetch fails, the keys already known keep verifying for up to
/// [`JWKS_MAX_STALE`]: an unreachable identity-service must not reject every
/// token at once.
///
/// Every fetch, for a stale set or an unknown `kid`, is at most once every
/// [`JWKS_MIN_REFETCH`], so an unrecognised `kid` — which is what a forged
/// token looks like — cannot be used to hammer the identity-service.
///
/// An unknown `kid` is also what a key minted a moment ago looks like: the
/// identity-service creates a tenant's key at its first token. So an unknown
/// `kid` is refused only once a fetch that started after its request arrived
/// lacks it, waiting out the floor if need be. Refusing it inside the floor
/// turned away a new tenant's first token for up to 10 s. At most
/// [`JWKS_MAX_WAITING`] requests wait; past that an unknown `kid` is refused
/// at once.
///
/// Fetches never overlap, and one serves every request queued behind it. Each
/// runs in a task of its own, so once started it completes and stores its
/// result even if the request that started it goes away: otherwise a caller
/// could abandon every fetch midway and keep the set from ever refreshing.
/// A known key waits only for a fetch it started itself, on an expired set
/// with no other fetch running; while one runs it verifies from the set held.
struct JwksCache {
    /// `None` reads [`JWKS_URL_ENV`] at each fetch.
    url: Option<String>,
    published: std::sync::Arc<tokio::sync::RwLock<Published>>,
    /// Held by the task running a fetch, from before it waits out the floor
    /// until its result is stored, so requests queued on it see that result.
    last_fetch: std::sync::Arc<tokio::sync::Mutex<LastFetch>>,
    /// Requests with an unknown `kid` waiting for a fetch.
    waiting: tokio::sync::Semaphore,
}

#[derive(Default)]
struct Published {
    keys: std::collections::HashMap<String, PublishedKey>,
    fetched_at: Option<std::time::Instant>,
}

#[derive(Default)]
struct LastFetch {
    /// When it started: the floor runs from here, and a request that arrived
    /// before then has its answer.
    started: Option<std::time::Instant>,
    /// Why it failed, if it did.
    failed: Option<String>,
}

/// Floor on how often the JWKS is fetched, whatever triggers the fetch.
const JWKS_MIN_REFETCH: std::time::Duration = std::time::Duration::from_secs(10);

/// Most requests held waiting for a fetch to find their `kid`, each for at most
/// [`JWKS_MIN_REFETCH`] plus the fetch's 5 s timeout.
///
/// A waiting request keeps its headers (hyper accepts about 400 KiB). 1024
/// header-heavy forgeries measured 442 MiB, about 430 KiB each, so 64 hold
/// about 28 MiB, well under the smallest pod limit (128 Mi). That holds only
/// where the token is checked before the body is read: [`require_identity`],
/// or a service's own layer (secret-engine, policy-engine, lease-manager,
/// mcp-server). A new route that parses a body needs one. A parsed 2 MiB body can take
/// 24 MiB (pki's lists of strings) to 66 MiB (mcp-server's JSON values), and
/// this cap cannot bound that. Legitimate waits
/// are rare: a new tenant's first tokens within 10 s of this process's last
/// fetch, or requests arriving during its first fetch. Past the cap those are
/// refused as they were before waiting existed, and a retry works; a retired
/// key's token is refused either way.
const JWKS_MAX_WAITING: usize = 64;

/// How long a fetched key set is trusted before it is fetched again.
pub const JWKS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// How long a key set may keep serving while it cannot be re-fetched. Past
/// this, verification fails closed: otherwise an outage (which a flood of
/// requests at the identity-service can cause) would keep a retired key
/// verifying until restart. One hour is the API-key token lifetime, so by
/// then the tokens issued before the outage have mostly expired anyway.
const JWKS_MAX_STALE: std::time::Duration = std::time::Duration::from_secs(3600);

static JWKS: once_cell::sync::Lazy<JwksCache> = once_cell::sync::Lazy::new(|| JwksCache::new(None));

fn jwks_cache() -> &'static JwksCache {
    &JWKS
}

#[derive(serde::Deserialize)]
struct JwksDoc {
    keys: Vec<JwkEntry>,
}

#[derive(serde::Deserialize)]
struct JwkEntry {
    kid: String,
    /// base64url-unpadded Ed25519 public key.
    x: String,
    /// Tenant the key signs for, or [`SYSTEM_KEY_OWNER`].
    #[serde(default, rename = "wslv_owner")]
    owner: Option<String>,
}

/// `wslv_owner` value of the key that signs superuser tokens.
pub const SYSTEM_KEY_OWNER: &str = "system";

/// Whether a key published with `owner` may sign a token for `tenant_id`.
///
/// A tenant's key signs only that tenant's ordinary tokens, and the system key
/// signs only superuser tokens. Without this check any tenant's key could sign
/// a token naming another tenant, or a superuser token, and it would verify.
///
/// `None` means the JWKS came from an identity-service that predates the
/// field. It is accepted so a rolling upgrade does not reject every token.
// ponytail: remove the None arm once every region publishes wslv_owner.
pub fn key_may_sign(owner: Option<&str>, tenant_id: &str, superuser: bool) -> bool {
    match owner {
        None => true,
        Some(SYSTEM_KEY_OWNER) => superuser,
        Some(t) => {
            !superuser
                && matches!(
                    (uuid::Uuid::parse_str(t), uuid::Uuid::parse_str(tenant_id)),
                    (Ok(a), Ok(b)) if a == b
                )
        }
    }
}

impl JwksCache {
    fn new(url: Option<String>) -> Self {
        Self {
            url,
            published: Default::default(),
            last_fetch: Default::default(),
            waiting: tokio::sync::Semaphore::new(JWKS_MAX_WAITING),
        }
    }

    async fn public_key_for(&self, kid: &str) -> Result<PublishedKey, AuthFailure> {
        let arrived = std::time::Instant::now();
        let known = {
            let published = self.published.read().await;
            let fresh = published
                .fetched_at
                .is_some_and(|t| t.elapsed() < JWKS_CACHE_TTL);
            match published.keys.get(kid) {
                Some(k) if fresh => return Ok(k.clone()),
                k => k.is_some(),
            }
        };

        // A failed or rate-limited re-fetch leaves the old set in place.
        let refreshed = if known {
            // An expired set: fetch, unless a fetch is running or the floor
            // holds. Meanwhile the key already known verifies.
            match self.last_fetch.clone().try_lock_owned() {
                Ok(last) if !last.started.is_some_and(|t| t.elapsed() < JWKS_MIN_REFETCH) => {
                    self.fetch(last).await
                }
                _ => Ok(()),
            }
        } else {
            let Ok(_waiting) = self.waiting.try_acquire() else {
                crate::metrics::collector::JWKS_WAITS_REFUSED_TOTAL.inc();
                return Err(AuthFailure(format!(
                    "token signed by an unknown key {kid:?}; too many requests are already \
                     waiting for the key set"
                )));
            };
            // Queues behind a fetch in flight, which may bring the key.
            let last = self.last_fetch.clone().lock_owned().await;
            if self.published.read().await.keys.contains_key(kid) {
                Ok(())
            } else if last.started.is_some_and(|t| t >= arrived) {
                // A fetch that began after this request arrived has run.
                last.failed.clone().map_or(Ok(()), |e| Err(AuthFailure(e)))
            } else {
                self.fetch(last).await
            }
        };
        let published = self.published.read().await;
        let Some(k) = published.keys.get(kid) else {
            refreshed?;
            return Err(AuthFailure(format!(
                "token signed by an unknown key {kid:?}"
            )));
        };
        if !published
            .fetched_at
            .is_some_and(|t| t.elapsed() < JWKS_MAX_STALE)
        {
            return Err(AuthFailure(format!(
                "the JWKS has not been fetched for over {}s; refusing keys that old",
                JWKS_MAX_STALE.as_secs()
            )));
        }
        Ok(k.clone())
    }

    /// Fetch the key set once [`JWKS_MIN_REFETCH`] has passed since the last
    /// fetch started, in a task that holds `last` until the result is stored.
    async fn fetch(
        &self,
        mut last: tokio::sync::OwnedMutexGuard<LastFetch>,
    ) -> Result<(), AuthFailure> {
        let url = match &self.url {
            Some(u) => u.clone(),
            None => std::env::var(JWKS_URL_ENV).map_err(|_| {
                AuthFailure(format!(
                    "{JWKS_URL_ENV} is not configured; per-tenant token verification is unavailable"
                ))
            })?,
        };
        let published = self.published.clone();
        tokio::spawn(async move {
            // Rate-limit: an unknown kid is what a forged token looks like, and
            // it must not become a way to generate load on the identity-service.
            if let Some(t) = last.started {
                tokio::time::sleep_until((t + JWKS_MIN_REFETCH).into()).await;
            }
            last.started = Some(std::time::Instant::now());
            let fetched = fetch_keys(&url, &published).await;
            if let Err(e) = &fetched {
                tracing::warn!(error = %e.0, "JWKS fetch failed; the keys already known keep verifying");
            }
            last.failed = fetched.as_ref().err().map(|e| e.0.clone());
            fetched
        })
        .await
        .unwrap_or_else(|e| Err(AuthFailure(format!("the JWKS fetch did not complete: {e}"))))
    }
}

/// Fetch the key set from `url` and replace `published` with it.
async fn fetch_keys(
    url: &str,
    published: &tokio::sync::RwLock<Published>,
) -> Result<(), AuthFailure> {
    let doc: JwksDoc = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| AuthFailure(format!("could not build the JWKS client: {e}")))?
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| AuthFailure(format!("could not reach the JWKS endpoint: {e}")))?
        .json()
        .await
        .map_err(|e| AuthFailure(format!("malformed JWKS document: {e}")))?;

    let mut keys = std::collections::HashMap::new();
    for entry in doc.keys {
        match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&entry.x) {
            Ok(raw) if raw.len() == 32 => {
                if entry.owner.is_none() {
                    tracing::warn!(
                        kid = %entry.kid,
                        "JWKS entry has no wslv_owner: any tenant's token signed by it \
                         verifies until the identity-service publishes the owner"
                    );
                }
                keys.insert(entry.kid, (raw, entry.owner));
            }
            _ => {
                tracing::warn!(kid = %entry.kid, "skipping malformed JWKS entry");
            }
        }
    }
    *published.write().await = Published {
        keys,
        fetched_at: Some(std::time::Instant::now()),
    };
    Ok(())
}

/// Where to fetch tenant public keys from, e.g.
/// `http://identity-service:8082/v1/identity/.well-known/jwks.json`.
pub const JWKS_URL_ENV: &str = "VAULT_JWKS_URL";

/// Verify a wslvault JWT and return its claims.
///
/// Tries the token's own signature scheme:
///
/// * **EdDSA** — the token carries a `kid`, so it was signed with a tenant's
///   own Ed25519 key. Verified against the public key from JWKS. This is the
///   path that gives each tenant a real cryptographic boundary, and it is
///   verify-only: holding a public key confers no ability to mint.
///
/// * **HS256** — a legacy token under the shared `VAULT_JWT_SECRET`. Accepted
///   so tokens issued before the upgrade keep working until they expire, and
///   only when that secret is configured.
///
/// Fails closed in both cases: an unverifiable token is rejected, never
/// believed.
async fn verify_token_async(token: &str) -> Result<TokenClaims, AuthFailure> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|e| AuthFailure(format!("malformed token header: {e}")))?;

    match header.alg {
        Algorithm::EdDSA => {
            let kid = header
                .kid
                .ok_or_else(|| AuthFailure("EdDSA token carries no kid".to_string()))?;
            let (public_key, owner) = jwks_cache().public_key_for(&kid).await?;

            let mut validation = Validation::new(Algorithm::EdDSA);
            validation.validate_aud = false;
            let claims =
                decode::<TokenClaims>(token, &DecodingKey::from_ed_der(&public_key), &validation)
                    .map(|d| d.claims)
                    .map_err(|e| AuthFailure(format!("invalid token: {e}")))?;
            if !key_may_sign(owner.as_deref(), &claims.tenant_id, claims.superuser) {
                return Err(AuthFailure(format!(
                    "key {kid:?} is not allowed to sign this token"
                )));
            }
            Ok(claims)
        }
        Algorithm::HS256 => verify_token(token),
        other => Err(AuthFailure(format!(
            "unsupported token algorithm {other:?}"
        ))),
    }
}

/// Verify a legacy wslvault JWT (HS256, shared `VAULT_JWT_SECRET`).
fn verify_token(token: &str) -> Result<TokenClaims, AuthFailure> {
    let secret = std::env::var(JWT_SECRET_ENV).map_err(|_| {
        AuthFailure(format!(
            "{JWT_SECRET_ENV} is not configured; token authentication is unavailable"
        ))
    })?;
    if secret.is_empty() {
        return Err(AuthFailure(format!(
            "{JWT_SECRET_ENV} is empty; token authentication is unavailable"
        )));
    }
    // Defaults already require and validate `exp`. Audience is deliberately not
    // enforced, so tokens from any configured identity provider are accepted —
    // but `Validation::new` turns `validate_aud` ON with an empty allow-list,
    // which rejects every token that *carries* an `aud` at all. Every HS256
    // token this system issues carries `aud: "wslvault"`, so the comment
    // described the intent and the code did the opposite: `InvalidAudience` on
    // its own tokens. The EdDSA path beside it has always cleared the flag.
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_aud = false;
    let claims = decode::<TokenClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map(|data| data.claims)
    .map_err(|e| AuthFailure(format!("invalid token: {e}")))?;

    // identity-service never issues a superuser token under this secret
    // (`issue_for_tenant` refuses), but every service that verifies these
    // tokens holds it and so could forge one, and the claim grants every
    // tenant. Only the system key may sign it.
    if claims.superuser {
        return Err(AuthFailure(
            "a superuser token must be signed by the system key, not the shared secret".to_string(),
        ));
    }
    // The platform-administrator policy is as powerful: it administers every
    // tenant. identity-service signs it only with a per-tenant key.
    let admin = admin_policy_name();
    if claims.policies.contains(&admin) {
        return Err(AuthFailure(format!(
            "a token carrying '{admin}' must be signed by a per-tenant key, not the shared secret"
        )));
    }
    Ok(claims)
}

/// Optional lookup into the durable token-revocation list.
///
/// Services that have a database install this at startup via
/// [`set_token_revocation`]. Without it, a cryptographically valid JWT is
/// accepted until `exp` — fine for local in-memory mode, not for production.
/// The checker **fails closed**: an error is treated as "do not authenticate".
///
/// A token is also refused when `tenant_id`, its own verified `tenant_id`
/// claim, names no live tenant, or when `principal_id`, its verified `sub`,
/// names a revoked API key: deleting a tenant or revoking (or rotating) a key
/// must cut off the tokens it already holds, not only stop new logins.
#[async_trait::async_trait]
pub trait TokenRevocation: Send + Sync {
    async fn is_revoked(
        &self,
        token: &str,
        tenant_id: &str,
        principal_id: &str,
    ) -> Result<bool, AuthFailure>;
}

static TOKEN_REVOCATION: once_cell::sync::OnceCell<std::sync::Arc<dyn TokenRevocation>> =
    once_cell::sync::OnceCell::new();

/// Install the process-wide revocation checker. Subsequent calls are ignored.
pub fn set_token_revocation(checker: std::sync::Arc<dyn TokenRevocation>) {
    if TOKEN_REVOCATION.set(checker).is_err() {
        tracing::warn!("token revocation checker already installed; ignoring");
    }
}

fn token_revocation() -> Option<&'static std::sync::Arc<dyn TokenRevocation>> {
    TOKEN_REVOCATION.get()
}

/// Whether this token has been revoked, for callers that verify tokens
/// themselves rather than going through [`resolve_identity`].
///
/// identity-service is the one that needs this: its `AdminAuth` gate verifies
/// per-tenant EdDSA tokens against its own signing keys and never calls
/// `resolve_identity`, so it was checking signature and expiry and nothing
/// else. A revoked-but-unexpired administrator token could therefore still mint
/// a fresh API key and exchange it for clean tokens — revocation bypassed in
/// two requests, while the gRPC surface enforced it correctly and hid the gap.
///
/// Returns `Ok(false)` when no checker is installed. That is the in-memory
/// development configuration, which warns loudly at startup; a deployment with
/// `DATABASE_URL` set always has one.
///
/// `tenant_id` and `principal_id` (`sub`) must come from the token's verified
/// claims.
pub async fn is_token_revoked(
    token: &str,
    tenant_id: &str,
    principal_id: &str,
) -> Result<bool, AuthFailure> {
    match token_revocation() {
        Some(checker) => checker.is_revoked(token, tenant_id, principal_id).await,
        None => Ok(false),
    }
}

/// Header a superuser uses to name the tenant it is acting on.
///
/// Only honoured for an identity whose *signed* token carries `superuser`.
/// For everyone else it is ignored entirely, so it is not a way to change
/// tenants — it is a way for someone already authorised across all of them to
/// say which one they mean.
pub const ACT_AS_TENANT_HEADER: &str = "x-vault-act-tenant";

/// Apply the superuser's choice of acting tenant, if they made one.
///
/// Returns the tenant actually operated on, and whether it differed from the
/// superuser's home tenant — callers use that to audit the crossing rather than
/// letting it pass as an ordinary request.
///
/// A UUID is returned in its canonical lowercase form. Tenant ids end up in
/// strings (encryption AAD, key cache keys), so `ABC…`, `{abc…}` and
/// `urn:uuid:abc…` must not name a different tenant than `abc…`: a tenant KEK
/// minted under one spelling would never unwrap under another.
pub fn act_as_tenant(identity: &Identity, headers: &HeaderMap) -> (String, bool) {
    if !identity.superuser {
        return (identity.tenant_id.clone(), false);
    }
    let named = header_value(headers, ACT_AS_TENANT_HEADER).map(|t| {
        uuid::Uuid::parse_str(t)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| t.to_string())
    });
    match named {
        Some(t) if t != identity.tenant_id => (t, true),
        _ => (identity.tenant_id.clone(), false),
    }
}

/// Environment variable naming the policy that confers platform administration.
pub const ADMIN_POLICY_ENV: &str = "VAULT_ADMIN_POLICY";

/// Policy required of a caller acting as a platform administrator when
/// [`ADMIN_POLICY_ENV`] is unset.
///
/// Namespaced deliberately. This was once `"admin"` — the single most likely
/// name a tenant gives its own administrator policy — and nothing about the
/// check is tenant-scoped: carrying it grants authority over every tenant in
/// the deployment. A tenant administrator and a platform administrator are
/// different things, and the default name now says which one it means.
pub const DEFAULT_ADMIN_POLICY: &str = "wslvault:platform-admin";

/// The policy name this deployment treats as platform administration.
pub fn admin_policy_name() -> String {
    std::env::var(ADMIN_POLICY_ENV)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ADMIN_POLICY.to_string())
}

/// Whether this identity may act on the platform as a whole.
///
/// Superusers qualify without carrying the policy: `is_superuser` is the
/// database's own answer to the same question, and a superuser locked out of
/// operator endpoints for a missing policy row has no way back in.
///
/// Lives here rather than beside identity-service's richer `AdminAuth` (which
/// also accepts the bootstrap `X-Admin-Token`) so that every other service
/// gating an operator endpoint asks the same question of the same name,
/// instead of each growing its own copy of the string.
pub fn is_platform_admin(identity: &Identity) -> bool {
    if identity.superuser {
        return true;
    }
    let required = admin_policy_name();
    identity.policies.contains(&required)
}

/// Axum middleware: answer 401 `{"error": …}` to a request whose identity does
/// not resolve, before any extractor reads its body.
///
/// A token with an unknown `kid` waits for the key set (see [`JwksCache`]).
/// Checked here, it waits holding only its headers. Checked in the handler, it
/// waits holding the parsed body too: 2 MiB of JSON parses to tens of MiB.
/// Apply with `axum::middleware::from_fn(require_identity)` to routes that all
/// need a caller.
///
/// ponytail: handlers resolve the identity again, costing one more revocation
/// query; hand it over in the request's extensions if that ever shows.
pub async fn require_identity(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match resolve_identity(request.headers()).await {
        Ok(_) => next.run(request).await,
        Err(e) => (
            axum::http::StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({ "error": e.0 })),
        )
            .into_response(),
    }
}

/// Resolve the calling identity. See the module docs for the precedence order.
///
/// This is the only sanctioned source of a tenant id, principal id or policy
/// set inside this service.
pub async fn resolve_identity(headers: &HeaderMap) -> Result<Identity, AuthFailure> {
    // Tiers 1 and 2 are UNAUTHENTICATED: they take the caller's word for which
    // tenant they are. Only honour them when an operator has explicitly asserted
    // that a trusted, header-scrubbing proxy fronts every listener.
    let trust_headers = gateway_headers_trusted();

    // 1. Native internal contract.
    if trust_headers {
        if let Some(tenant) = header_value(headers, "x-tenant-id") {
            return Ok(Identity {
                tenant_id: tenant.to_string(),
                principal_id: header_value(headers, "x-principal-id")
                    .unwrap_or("anonymous")
                    .to_string(),
                policies: split_csv(header_value(headers, "x-policies")),
                expires_at: None,
                // Never from a header. See `Identity::superuser`.
                superuser: false,
            });
        }
    }

    // 2. Headers the gateway injects on a token-cache hit. The gateway writes
    //    the `X-Vault-*` spelling while the native handlers read `x-tenant-id`,
    //    so honouring both keeps gateway-authenticated requests working.
    if trust_headers {
        if let Some(tenant) = header_value(headers, "x-vault-tenant-id") {
            return Ok(Identity {
                tenant_id: tenant.to_string(),
                principal_id: header_value(headers, "x-vault-principal-id")
                    .unwrap_or("anonymous")
                    .to_string(),
                policies: split_csv(header_value(headers, "x-vault-policies")),
                expires_at: None,
                superuser: false,
            });
        }
    }

    // 3. A raw token — the path Vault clients (and ESO) take.
    if let Some(token) = extract_token(headers) {
        let claims = verify_token_async(&token).await?;
        if let Some(checker) = token_revocation() {
            match checker
                .is_revoked(&token, &claims.tenant_id, &claims.sub)
                .await
            {
                Ok(true) => {
                    return Err(AuthFailure(
                        "token or its API key has been revoked, or its tenant has been deleted"
                            .to_string(),
                    ));
                }
                Ok(false) => {}
                Err(e) => return Err(e),
            }
        }
        return Ok(Identity {
            tenant_id: claims.tenant_id,
            principal_id: claims.sub,
            policies: claims.policies,
            expires_at: Some(claims.exp),
            superuser: claims.superuser,
        });
    }

    Err(AuthFailure(
        "missing authentication: supply X-Vault-Token, or X-Tenant-Id when behind the gateway"
            .to_string(),
    ))
}

#[cfg(test)]
// ENV_LOCK is deliberately held across `.await`: it serialises mutation of the
// process-wide auth env vars for the whole body of each test, which is exactly
// the window the awaited resolver reads them in. An async mutex would not help
// — these tests must exclude each other, not yield. Same allow and reasoning as
// crypto-service/src/root_key.rs.
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    /// `VAULT_TRUST_GATEWAY_HEADERS` and `VAULT_JWT_SECRET` are process-global
    /// and the harness runs tests in parallel, so every test that mutates them
    /// holds this lock for its full duration.
    pub(super) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn holder(policies: &[&str]) -> Identity {
        Identity {
            policies: policies.iter().map(|s| s.to_string()).collect(),
            ..identity(false)
        }
    }

    /// The default must not be `admin`.
    ///
    /// `admin` is the most likely name a tenant gives its own administrator
    /// policy, and this check is not tenant-scoped: passing it grants authority
    /// over the whole deployment. A tenant that named its own policy `admin`
    /// would be handing its staff the estate.
    #[test]
    fn a_tenant_admin_is_not_a_platform_admin() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(ADMIN_POLICY_ENV);

        assert!(!is_platform_admin(&holder(&["admin"])));
        assert!(!is_platform_admin(&holder(&[])));
        assert!(is_platform_admin(&holder(&[DEFAULT_ADMIN_POLICY])));
    }

    /// A superuser passes without the policy: `is_superuser` is the database's
    /// own answer to the same question, and one locked out for a missing policy
    /// row has no way back in.
    #[test]
    fn a_superuser_needs_no_policy() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(ADMIN_POLICY_ENV);

        assert!(is_platform_admin(&identity(true)));
    }

    /// An operator may rename the policy; the check must follow the rename in
    /// both directions, or clearing the chart's old `admin` pin locks everyone
    /// out on one side and grants everyone on the other.
    #[test]
    fn the_required_policy_name_is_configurable() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(ADMIN_POLICY_ENV, "ops:root");

        assert!(is_platform_admin(&holder(&["ops:root"])));
        assert!(!is_platform_admin(&holder(&[DEFAULT_ADMIN_POLICY])));

        std::env::remove_var(ADMIN_POLICY_ENV);
    }

    /// Enable the gateway header contract for the duration of a test.
    struct TrustHeaders(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl TrustHeaders {
        fn on() -> Self {
            let g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            std::env::set_var(TRUST_GATEWAY_HEADERS_ENV, "true");
            Self(g)
        }
    }

    impl Drop for TrustHeaders {
        fn drop(&mut self) {
            std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn tenant_headers() -> HeaderMap {
        headers(&[
            ("x-tenant-id", "victim-tenant"),
            ("x-policies", "root,admin"),
        ])
    }

    // ── The gateway header contract is opt-in ────────────────────────────────

    #[tokio::test]
    async fn headers_are_rejected_by_default() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        assert!(
            resolve_identity(&tenant_headers()).await.is_err(),
            "X-Tenant-Id must NOT authenticate when the flag is unset"
        );
    }

    #[tokio::test]
    async fn vault_spelling_is_rejected_by_default() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        let h = headers(&[
            ("x-vault-tenant-id", "victim-tenant"),
            ("x-vault-policies", "root"),
        ]);
        assert!(
            resolve_identity(&h).await.is_err(),
            "X-Vault-Tenant-ID must NOT authenticate when the flag is unset"
        );
    }

    #[tokio::test]
    async fn explicitly_disabled_still_rejects() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(TRUST_GATEWAY_HEADERS_ENV, "false");
        let got = resolve_identity(&tenant_headers()).await;
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        assert!(got.is_err());
    }

    #[tokio::test]
    async fn honoured_only_when_explicitly_enabled() {
        let _trust = TrustHeaders::on();
        let id = resolve_identity(&tenant_headers())
            .await
            .expect("flag on: the gateway contract should still work");
        assert_eq!(id.tenant_id, "victim-tenant");
        assert_eq!(id.expires_at, None, "header identities carry no expiry");
    }

    #[tokio::test]
    async fn internal_headers_take_precedence() {
        let _trust = TrustHeaders::on();
        let id = resolve_identity(&headers(&[
            ("x-tenant-id", "acme"),
            ("x-principal-id", "svc"),
            ("x-policies", "read-db, write-db"),
        ]))
        .await
        .expect("should resolve");
        assert_eq!(id.tenant_id, "acme");
        assert_eq!(id.principal_id, "svc");
        assert_eq!(id.policies, vec!["read-db", "write-db"]);
    }

    #[tokio::test]
    async fn gateway_injected_headers_are_honoured() {
        let _trust = TrustHeaders::on();
        let id = resolve_identity(&headers(&[
            ("x-vault-tenant-id", "acme"),
            ("x-vault-principal-id", "svc"),
        ]))
        .await
        .expect("should resolve");
        assert_eq!(id.tenant_id, "acme");
        assert_eq!(id.principal_id, "svc");
    }

    // ── Token path ───────────────────────────────────────────────────────────

    #[tokio::test]
    async fn missing_auth_is_rejected() {
        assert!(resolve_identity(&HeaderMap::new()).await.is_err());
    }

    #[test]
    fn token_without_configured_secret_is_rejected_not_trusted() {
        // Fail closed: an unverifiable token must never be believed.
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(JWT_SECRET_ENV);
        assert!(verify_token("any.token.here").is_err());
    }

    #[test]
    fn extracts_token_from_either_header() {
        assert_eq!(
            extract_token(&headers(&[("x-vault-token", "abc")])).as_deref(),
            Some("abc")
        );
        assert_eq!(
            extract_token(&headers(&[("authorization", "Bearer xyz")])).as_deref(),
            Some("xyz")
        );
        assert_eq!(extract_token(&HeaderMap::new()), None);
    }

    /// The regression that motivated this module: an unauthenticated caller
    /// asserting another tenant's id and an elevated policy set must not be
    /// able to authenticate on the DEFAULT configuration, which is what the
    /// native `/v1/secret/*` handlers used to permit unconditionally.
    #[tokio::test]
    async fn forged_tenant_and_policy_headers_do_not_authenticate_by_default() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        for h in [
            headers(&[("x-tenant-id", "victim"), ("x-policies", "admin")]),
            headers(&[
                ("x-vault-tenant-id", "victim"),
                ("x-vault-policies", "admin"),
            ]),
            headers(&[("x-principal-id", "root"), ("x-policies", "admin")]),
        ] {
            assert!(
                resolve_identity(&h).await.is_err(),
                "forged identity headers must never authenticate by default"
            );
        }
    }

    /// A caller holding a genuine low-privilege token must not be able to
    /// escalate by *also* sending an `X-Policies` header: the policy set comes
    /// from the signed claims, never from the request.
    #[tokio::test]
    async fn policies_come_from_the_token_not_the_headers() {
        use jsonwebtoken::{encode, EncodingKey, Header};

        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(JWT_SECRET_ENV, "test-secret-at-least-32-bytes-long!!");
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);

        let claims = serde_json::json!({
            "sub": "user-1",
            "tenant_id": "acme",
            "policies": ["read-only"],
            "exp": chrono::Utc::now().timestamp() + 3600,
        });
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"test-secret-at-least-32-bytes-long!!"),
        )
        .expect("test token should encode");

        let id = resolve_identity(&headers(&[
            ("authorization", &format!("Bearer {token}")),
            ("x-policies", "admin,root"),
            ("x-tenant-id", "victim"),
        ]))
        .await
        .expect("valid token should authenticate");

        std::env::remove_var(JWT_SECRET_ENV);

        assert_eq!(id.tenant_id, "acme", "tenant must come from the token");
        assert_eq!(
            id.policies,
            vec!["read-only"],
            "policies must come from the token, not the X-Policies header"
        );
    }

    /// The revocation checker is asked about the token's own verified tenant
    /// and subject: that is how deleting a tenant, or revoking an API key, cuts
    /// off its tokens. The checker here refuses one tenant and one subject
    /// only, so installing it process-wide changes no other test.
    #[tokio::test]
    async fn the_checker_is_asked_about_the_tokens_tenant_and_subject() {
        use jsonwebtoken::{encode, EncodingKey, Header};

        struct RefuseOne;
        #[async_trait::async_trait]
        impl TokenRevocation for RefuseOne {
            async fn is_revoked(
                &self,
                _token: &str,
                tenant_id: &str,
                principal_id: &str,
            ) -> Result<bool, AuthFailure> {
                Ok(tenant_id == "deleted-tenant" || principal_id == "revoked-key")
            }
        }
        set_token_revocation(std::sync::Arc::new(RefuseOne));

        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(JWT_SECRET_ENV, "test-secret-at-least-32-bytes-long!!");
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        let mut results = Vec::new();
        for (tenant, sub) in [
            ("deleted-tenant", "deleted-tenant"),
            ("acme", "deleted-tenant"),
            ("acme", "revoked-key"),
        ] {
            // The second's subject names the refused tenant: a checker asked
            // about the wrong claim refuses it.
            let token = encode(
                &Header::new(Algorithm::HS256),
                &serde_json::json!({
                    "sub": sub,
                    "tenant_id": tenant,
                    "policies": [],
                    "exp": chrono::Utc::now().timestamp() + 3600,
                }),
                &EncodingKey::from_secret(b"test-secret-at-least-32-bytes-long!!"),
            )
            .expect("test token should encode");
            let auth = format!("Bearer {token}");
            results.push(resolve_identity(&headers(&[("authorization", &auth)])).await);
        }
        std::env::remove_var(JWT_SECRET_ENV);

        assert!(results[0].is_err(), "a deleted tenant's token is refused");
        assert_eq!(results[1].as_ref().unwrap().tenant_id, "acme");
        assert!(results[2].is_err(), "a revoked key's token is refused");
    }

    /// Every service holds the shared secret, so a superuser claim under it is
    /// one any of them could have forged.
    #[tokio::test]
    async fn a_shared_secret_superuser_token_is_refused() {
        use jsonwebtoken::{encode, EncodingKey, Header};

        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(JWT_SECRET_ENV, "test-secret-at-least-32-bytes-long!!");
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);

        let token = encode(
            &Header::new(Algorithm::HS256),
            &serde_json::json!({
                "sub": "forger",
                "tenant_id": "acme",
                "policies": [],
                "superuser": true,
                "exp": chrono::Utc::now().timestamp() + 3600,
            }),
            &EncodingKey::from_secret(b"test-secret-at-least-32-bytes-long!!"),
        )
        .expect("test token should encode");

        let result =
            resolve_identity(&headers(&[("authorization", &format!("Bearer {token}"))])).await;
        std::env::remove_var(JWT_SECRET_ENV);

        assert!(result.is_err(), "a forged superuser token must not verify");
    }

    /// The platform-administrator policy administers every tenant, so under
    /// the shared secret it is a forgery too. Any other policy still verifies.
    #[tokio::test]
    async fn a_shared_secret_platform_admin_token_is_refused() {
        use jsonwebtoken::{encode, EncodingKey, Header};

        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(JWT_SECRET_ENV, "test-secret-at-least-32-bytes-long!!");
        std::env::remove_var(TRUST_GATEWAY_HEADERS_ENV);
        std::env::remove_var(ADMIN_POLICY_ENV);

        let token = |policy: &str| {
            encode(
                &Header::new(Algorithm::HS256),
                &serde_json::json!({
                    "sub": "forger",
                    "tenant_id": "acme",
                    "policies": ["read", policy],
                    "exp": chrono::Utc::now().timestamp() + 3600,
                }),
                &EncodingKey::from_secret(b"test-secret-at-least-32-bytes-long!!"),
            )
            .expect("test token should encode")
        };
        let resolve = |t: String| async move {
            resolve_identity(&headers(&[("authorization", &format!("Bearer {t}"))])).await
        };

        let admin = resolve(token(DEFAULT_ADMIN_POLICY)).await;
        let tenant_admin = resolve(token("admin")).await;
        std::env::remove_var(JWT_SECRET_ENV);

        assert!(
            admin.is_err(),
            "a forged platform-admin token must not verify"
        );
        assert!(
            tenant_admin.is_ok(),
            "a tenant's own policy names still verify"
        );
    }

    // ── Superuser ────────────────────────────────────────────────────────────

    fn identity(superuser: bool) -> Identity {
        Identity {
            tenant_id: "home-tenant".into(),
            principal_id: "p".into(),
            policies: vec![],
            expires_at: None,
            superuser,
        }
    }

    /// The header is inert for an ordinary caller. If it were not, it would be
    /// a one-header tenant switch — exactly the class of bug the authenticated
    /// identity path exists to close.
    #[test]
    fn act_as_tenant_is_ignored_for_a_non_superuser() {
        let h = headers(&[(ACT_AS_TENANT_HEADER, "victim-tenant")]);
        let (tenant, crossed) = act_as_tenant(&identity(false), &h);
        assert_eq!(tenant, "home-tenant");
        assert!(!crossed);
    }

    #[test]
    fn a_superuser_may_name_another_tenant() {
        let h = headers(&[(ACT_AS_TENANT_HEADER, "other-tenant")]);
        let (tenant, crossed) = act_as_tenant(&identity(true), &h);
        assert_eq!(tenant, "other-tenant");
        assert!(crossed, "crossing tenants must be reported for audit");
    }

    #[test]
    fn a_superuser_without_the_header_stays_home() {
        let (tenant, crossed) = act_as_tenant(&identity(true), &HeaderMap::new());
        assert_eq!(tenant, "home-tenant");
        assert!(!crossed);
    }

    /// Naming your own tenant is not a crossing, and must not be audited as one
    /// — a log that cries wolf on every superuser request is a log nobody reads.
    #[test]
    fn naming_the_home_tenant_is_not_a_crossing() {
        let h = headers(&[(ACT_AS_TENANT_HEADER, "home-tenant")]);
        let (tenant, crossed) = act_as_tenant(&identity(true), &h);
        assert_eq!(tenant, "home-tenant");
        assert!(!crossed);
    }

    /// Every spelling of a tenant's UUID names that tenant, in one form.
    #[test]
    fn the_named_tenant_is_canonicalised() {
        let canonical = "0193e5a2-7c1d-7b3e-8f00-0123456789ab";
        for spelling in [
            "0193E5A2-7C1D-7B3E-8F00-0123456789AB",
            "{0193e5a2-7c1d-7b3e-8f00-0123456789ab}",
            "urn:uuid:0193e5a2-7c1d-7b3e-8f00-0123456789ab",
            "0193e5a27c1d7b3e8f000123456789ab",
        ] {
            let h = headers(&[(ACT_AS_TENANT_HEADER, spelling)]);
            assert_eq!(act_as_tenant(&identity(true), &h), (canonical.into(), true));
        }

        let mut home = identity(true);
        home.tenant_id = canonical.into();
        let h = headers(&[(ACT_AS_TENANT_HEADER, "0193E5A2-7C1D-7B3E-8F00-0123456789AB")]);
        assert_eq!(
            act_as_tenant(&home, &h),
            (canonical.into(), false),
            "another spelling of the home tenant is not a crossing"
        );
    }

    /// The superuser flag must never be derivable from a request. This pins
    /// that: the header contract, even when trusted, cannot produce one.
    #[test]
    fn the_gateway_contract_cannot_produce_a_superuser() {
        let _trust = TrustHeaders::on();
        for h in [
            headers(&[("x-tenant-id", "t"), ("x-superuser", "true")]),
            headers(&[("x-vault-tenant-id", "t"), ("x-policies", "root")]),
        ] {
            let id = futures_lite_block_on(resolve_identity(&h));
            if let Ok(id) = id {
                assert!(
                    !id.superuser,
                    "no header combination may confer cross-tenant authority"
                );
            }
        }
    }

    /// Minimal block_on so the test above does not need a runtime attribute
    /// while the surrounding module mixes sync and async tests.
    fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(f)
    }

    #[test]
    fn a_tenant_key_signs_only_its_own_ordinary_tokens() {
        let t = "0190c0de-0000-7000-8000-000000000001";
        let other = "0190c0de-0000-7000-8000-000000000002";
        assert!(key_may_sign(Some(t), t, false));
        assert!(key_may_sign(Some(t), &t.to_uppercase(), false));
        assert!(!key_may_sign(Some(t), other, false), "another tenant's key");
        assert!(
            !key_may_sign(Some(t), t, true),
            "a tenant key minting a superuser"
        );
        assert!(!key_may_sign(Some(t), "not-a-uuid", false));
    }

    #[test]
    fn the_system_key_signs_only_superuser_tokens() {
        let t = "0190c0de-0000-7000-8000-000000000001";
        assert!(key_may_sign(Some(SYSTEM_KEY_OWNER), t, true));
        assert!(!key_may_sign(Some(SYSTEM_KEY_OWNER), t, false));
    }

    /// The JWKS wire format the verifiers read. identity-service's
    /// `jwks_wire_format_is_what_verifiers_read` pins the same document from
    /// the producer's side; a renamed field on either side breaks one of them.
    const JWKS_SAMPLE: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA",
        "use":"sig","kid":"wslv-k1","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        "wslv_owner":"system"}]}"#;

    #[test]
    fn the_jwks_wire_format_is_read_as_published() {
        let doc: JwksDoc = serde_json::from_str(JWKS_SAMPLE).unwrap();
        assert_eq!(doc.keys[0].kid, "wslv-k1");
        assert_eq!(doc.keys[0].owner.as_deref(), Some(SYSTEM_KEY_OWNER));
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&doc.keys[0].x)
                .unwrap(),
            vec![1u8; 32]
        );
    }

    /// How long `/slow` takes to answer.
    const SLOW: std::time::Duration = std::time::Duration::from_secs(1);

    /// Serve `doc` at `/jwks`, at `/slow` after [`SLOW`], and at `/gone` with
    /// a 404 status, for the life of the test. The sender changes the
    /// document; the counter counts hits on all three.
    async fn jwks_server(
        doc: serde_json::Value,
    ) -> (
        String,
        tokio::sync::watch::Sender<serde_json::Value>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (tx, rx) = tokio::sync::watch::channel(doc);
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (rx404, counter, gone_counter) = (rx.clone(), hits.clone(), hits.clone());
        let (rx_slow, slow_counter) = (rx.clone(), hits.clone());
        let app = axum::Router::new()
            .route(
                "/jwks",
                axum::routing::get(move || {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let doc = rx.borrow().clone();
                    async move { axum::Json(doc) }
                }),
            )
            .route(
                "/slow",
                axum::routing::get(move || {
                    slow_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let doc = rx_slow.borrow().clone();
                    async move {
                        tokio::time::sleep(SLOW).await;
                        axum::Json(doc)
                    }
                }),
            )
            .route(
                "/gone",
                axum::routing::get(move || {
                    gone_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let doc = rx404.borrow().clone();
                    async move { (axum::http::StatusCode::NOT_FOUND, axum::Json(doc)) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, tx, hits)
    }

    fn jwk(kid: &str, owner: Option<&str>) -> serde_json::Value {
        let mut k = serde_json::json!({
            "kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        });
        if let Some(o) = owner {
            k["wslv_owner"] = o.into();
        }
        k
    }

    /// Age the cache past its TTL and lift the refetch floor, as if time passed.
    async fn expire(cache: &JwksCache) {
        let long_ago = std::time::Instant::now()
            .checked_sub(JWKS_CACHE_TTL + std::time::Duration::from_secs(1))
            .unwrap();
        cache.published.write().await.fetched_at = Some(long_ago);
        cache.last_fetch.lock().await.started = None;
    }

    /// Age the cache past its TTL, with `left` of the refetch floor to run.
    async fn expire_inside_floor(cache: &JwksCache, left: std::time::Duration) {
        expire(cache).await;
        cache.last_fetch.lock().await.started =
            std::time::Instant::now().checked_sub(JWKS_MIN_REFETCH - left);
    }

    /// A tenant's first token is signed by a key minted moments before, and
    /// often moments after this verifier last fetched the set. It used to be
    /// refused ("token signed by an unknown key") until the refetch floor
    /// passed. Now it waits for the floor's end, and every request for the new
    /// key shares one fetch. Meanwhile a known key keeps verifying from the
    /// expired set, without waiting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_key_minted_just_after_a_fetch_is_accepted() {
        use std::sync::atomic::Ordering::SeqCst;
        let t = "0190c0de-0000-7000-8000-000000000001";
        let (url, server, hits) =
            jwks_server(serde_json::json!({ "keys": [jwk("old", Some(t))] })).await;
        let cache = std::sync::Arc::new(JwksCache::new(Some(url)));
        assert!(cache.public_key_for("old").await.is_ok());
        server.send_replace(serde_json::json!({
            "keys": [jwk("old", Some(t)), jwk("new", Some(t))]
        }));
        let started = std::time::Instant::now();
        let left = std::time::Duration::from_millis(500);
        expire_inside_floor(&cache, left).await;
        let known_is_served_at_once = || async {
            let known = std::time::Instant::now();
            assert!(cache.public_key_for("old").await.is_ok());
            assert!(
                known.elapsed() < std::time::Duration::from_millis(250),
                "a known key must not wait for the floor"
            );
        };
        known_is_served_at_once().await;

        let calls: Vec<_> = (0..20)
            .map(|_| {
                let cache = cache.clone();
                tokio::spawn(async move { cache.public_key_for("new").await })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        known_is_served_at_once().await;
        for call in calls {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), call)
                .await
                .expect("one fetch at the floor's end serves every request")
                .unwrap();
            assert_eq!(got.unwrap().1.as_deref(), Some(t));
        }
        assert!(started.elapsed() >= left, "the floor still holds");
        assert_eq!(hits.load(SeqCst), 2, "one fetch for the new key");
    }

    /// A fetch in flight serves the requests that arrive during it, and holds
    /// up no request for a key already known, even on an expired set. A
    /// request for a new key that arrived during a fetch used to be refused at
    /// once; at a cold start that was every request but the first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_in_flight_holds_up_no_known_key() {
        use std::sync::atomic::Ordering::SeqCst;
        let (url, server, hits) =
            jwks_server(serde_json::json!({ "keys": [jwk("old", None)] })).await;
        let cache = std::sync::Arc::new(JwksCache::new(Some(url.replace("/jwks", "/slow"))));
        assert!(cache.public_key_for("old").await.is_ok());
        server.send_replace(serde_json::json!({
            "keys": [jwk("old", None), jwk("new", None)]
        }));
        expire(&cache).await;

        let spawn = |kid: &'static str| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.public_key_for(kid).await })
        };
        let first = spawn("new");
        tokio::time::sleep(SLOW / 4).await;
        let during = spawn("new");
        let known = std::time::Instant::now();
        assert!(cache.public_key_for("old").await.is_ok());
        assert!(
            known.elapsed() < SLOW / 4,
            "a known key must not wait for a fetch in flight"
        );
        for call in [first, during] {
            tokio::time::timeout(SLOW * 3, call)
                .await
                .expect("the fetch in flight serves a request that arrived during it")
                .unwrap()
                .unwrap();
        }
        assert_eq!(hits.load(SeqCst), 2, "one fetch between them");
    }

    /// A key the identity-service stops publishing must stop verifying once
    /// the cache expires, and an owner published later must be picked up.
    /// Keys used to be cached forever, so neither happened before a restart.
    #[tokio::test]
    async fn the_key_set_is_replaced_when_it_expires() {
        let t = "0190c0de-0000-7000-8000-000000000001";
        let (url, server, _) = jwks_server(serde_json::json!({
            "keys": [jwk("old", Some(t)), jwk("legacy", None)]
        }))
        .await;
        let cache = JwksCache::new(Some(url));
        assert!(cache.public_key_for("old").await.is_ok());
        assert_eq!(cache.public_key_for("legacy").await.unwrap().1, None);

        server.send_replace(serde_json::json!({ "keys": [jwk("legacy", Some(t))] }));
        assert!(
            cache.public_key_for("old").await.is_ok(),
            "within the TTL the cached set still serves"
        );
        expire(&cache).await;
        assert!(
            cache.public_key_for("old").await.is_err(),
            "a key no longer published must stop verifying"
        );
        assert_eq!(
            cache.public_key_for("legacy").await.unwrap().1.as_deref(),
            Some(t),
            "an owner published later must be picked up"
        );
    }

    /// An unreachable identity-service must not reject every token at once:
    /// the keys already known keep verifying, and an unknown one still fails.
    /// Only up to `JWKS_MAX_STALE`, though: then verification fails closed.
    #[tokio::test]
    async fn known_keys_keep_verifying_while_the_jwks_is_unreachable() {
        let (url, _server, _) = jwks_server(serde_json::json!({ "keys": [jwk("k", None)] })).await;
        let cache = JwksCache::new(Some(url.replace("/jwks", "/gone")));
        assert!(
            cache.public_key_for("k").await.is_err(),
            "a 404 is not a key set, whatever its body"
        );

        let cache = JwksCache::new(Some(url));
        assert!(cache.public_key_for("k").await.is_ok());
        let cache = JwksCache {
            url: Some("http://127.0.0.1:1/jwks".into()),
            ..cache
        };
        expire(&cache).await;
        assert!(cache.public_key_for("k").await.is_ok());
        // An unknown kid waits out the floor that failed fetch started.
        cache.last_fetch.lock().await.started = None;
        assert!(cache.public_key_for("other").await.is_err());

        let too_old = std::time::Instant::now()
            .checked_sub(JWKS_MAX_STALE + std::time::Duration::from_secs(1))
            .unwrap();
        cache.published.write().await.fetched_at = Some(too_old);
        cache.last_fetch.lock().await.started = None;
        assert!(
            cache.public_key_for("k").await.is_err(),
            "past the stale limit a known key must stop verifying"
        );
        assert!(
            cache.public_key_for("k").await.is_err(),
            "also while the refetch floor holds"
        );
    }

    /// Forged kids cannot hammer the identity-service. A flood of them inside
    /// the refetch floor waits for its end and makes one fetch between them,
    /// and every one is refused; a kid arriving after that fetch waits for the
    /// next floor's end. Known keys in the flood verify from the expired set.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fetches_are_rate_limited() {
        use std::sync::atomic::Ordering::SeqCst;
        let (url, _server, hits) =
            jwks_server(serde_json::json!({ "keys": [jwk("k", None)] })).await;
        // A cap above the flood, so that the floor alone is measured.
        let cache = std::sync::Arc::new(JwksCache {
            waiting: tokio::sync::Semaphore::new(1024),
            ..JwksCache::new(Some(url))
        });
        assert!(cache.public_key_for("k").await.is_ok());
        assert_eq!(hits.load(SeqCst), 1);

        expire_inside_floor(&cache, std::time::Duration::from_millis(300)).await;
        let spawn = |kid: String| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.public_key_for(&kid).await })
        };
        let calls: Vec<_> = (0..200)
            .map(|i| match i % 2 {
                0 => spawn("k".into()),
                _ => spawn(format!("forged-{i}")),
            })
            .collect();
        for (i, call) in calls.into_iter().enumerate() {
            let got = tokio::time::timeout(std::time::Duration::from_secs(5), call)
                .await
                .expect("a flood is held only until the floor ends")
                .unwrap();
            assert_eq!(got.is_ok(), i % 2 == 0);
        }
        assert_eq!(hits.load(SeqCst), 2, "the flood fetches once");

        let late = spawn("forged-late".into());
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !late.is_finished(),
            "a kid after the fetch waits for the floor"
        );
        assert_eq!(hits.load(SeqCst), 2, "and fetches nothing inside it");
        late.abort();
    }

    /// The requests held waiting for a fetch are capped, so forged kids cannot
    /// pile up held connections: past the cap an unknown kid is refused at
    /// once, as every one inside the floor used to be.
    #[tokio::test]
    async fn the_requests_waiting_for_a_fetch_are_capped() {
        let (url, _server, _) = jwks_server(serde_json::json!({ "keys": [jwk("k", None)] })).await;
        let cache = std::sync::Arc::new(JwksCache {
            waiting: tokio::sync::Semaphore::new(2),
            ..JwksCache::new(Some(url))
        });
        assert!(cache.public_key_for("k").await.is_ok());
        expire_inside_floor(&cache, std::time::Duration::from_secs(1)).await;

        let held: Vec<_> = (0..2)
            .map(|i| {
                let cache = cache.clone();
                tokio::spawn(async move { cache.public_key_for(&format!("forged-{i}")).await })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let counted = crate::metrics::collector::JWKS_WAITS_REFUSED_TOTAL.get();
        let refused = std::time::Instant::now();
        assert!(cache.public_key_for("one-too-many").await.is_err());
        assert!(
            crate::metrics::collector::JWKS_WAITS_REFUSED_TOTAL.get() > counted,
            "a refusal at the cap is counted"
        );
        assert!(
            refused.elapsed() < std::time::Duration::from_millis(500),
            "past the cap an unknown kid is refused at once"
        );
        assert!(
            cache.public_key_for("k").await.is_ok(),
            "a known key is not capped"
        );
        for h in held {
            assert!(!h.is_finished(), "the two under the cap wait for the floor");
            h.abort();
        }
    }

    /// A fetch once started completes and stores its result even when the
    /// request that started it goes away. It used to run inside the request,
    /// so a caller could queue a forged kid and abandon it midway, again and
    /// again: each time the floor restarted and nothing was stored, so known
    /// keys kept verifying from the expired set. A retired key kept verifying
    /// for up to an hour, and a new one was refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_abandoned_request_does_not_abandon_its_fetch() {
        use std::sync::atomic::Ordering::SeqCst;
        let (url, server, hits) =
            jwks_server(serde_json::json!({ "keys": [jwk("retired", None)] })).await;
        let cache = std::sync::Arc::new(JwksCache::new(Some(url.replace("/jwks", "/slow"))));
        assert!(cache.public_key_for("retired").await.is_ok());
        server.send_replace(serde_json::json!({ "keys": [jwk("new", None)] }));
        expire(&cache).await;

        let holder = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.public_key_for("forged").await })
        };
        tokio::time::sleep(SLOW / 4).await;
        holder.abort();
        assert!(
            cache.public_key_for("retired").await.is_ok(),
            "while the fetch runs, a known key verifies from the expired set"
        );

        tokio::time::sleep(SLOW).await;
        let new = tokio::time::timeout(SLOW, cache.public_key_for("new")).await;
        assert!(
            new.expect("the new key is served without waiting").is_ok(),
            "the abandoned request's fetch stored the new set"
        );
        assert!(
            !cache.published.read().await.keys.contains_key("retired"),
            "and the retired key left it"
        );
        assert_eq!(hits.load(SeqCst), 2, "that one fetch, not another");
    }

    /// The floor runs from when a fetch starts, and a fetch answers only the
    /// requests that arrived before it started. A key published while a fetch
    /// is in flight may be missing from its result, so a request that arrived
    /// meanwhile waits for the next fetch rather than being refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_answers_only_requests_that_arrived_before_it_started() {
        use std::sync::atomic::Ordering::SeqCst;
        let (url, server, hits) =
            jwks_server(serde_json::json!({ "keys": [jwk("k", None)] })).await;
        let cache = std::sync::Arc::new(JwksCache::new(Some(url.replace("/jwks", "/slow"))));
        let spawn = |kid: &'static str| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.public_key_for(kid).await })
        };
        let first = spawn("forged");
        tokio::time::sleep(SLOW / 4).await;
        server.send_replace(serde_json::json!({
            "keys": [jwk("k", None), jwk("new", None)]
        }));
        let during = spawn("new");
        let first = tokio::time::timeout(SLOW * 2, first)
            .await
            .unwrap()
            .unwrap();
        assert!(first.is_err());
        assert!(
            !cache.published.read().await.keys.contains_key("new"),
            "the fetch read the set before the key was published"
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !during.is_finished(),
            "a request that arrived during the fetch is not answered by it"
        );
        assert_eq!(hits.load(SeqCst), 1, "and its fetch waits out the floor");
        during.abort();
    }

    /// A failed fetch answers the requests queued behind it, with its error:
    /// they arrived before it started, and a fetch of their own would only
    /// fail the same way, a floor later each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_fetch_answers_the_requests_queued_behind_it() {
        use std::sync::atomic::Ordering::SeqCst;
        let (url, _server, hits) = jwks_server(serde_json::json!({ "keys": [] })).await;
        let cache = std::sync::Arc::new(JwksCache::new(Some(url.replace("/jwks", "/gone"))));
        expire_inside_floor(&cache, std::time::Duration::from_millis(300)).await;
        let calls: Vec<_> = (0..10)
            .map(|i| {
                let cache = cache.clone();
                tokio::spawn(async move { cache.public_key_for(&format!("k-{i}")).await })
            })
            .collect();
        for call in calls {
            let refused = tokio::time::timeout(std::time::Duration::from_secs(3), call)
                .await
                .expect("answered by the one failed fetch")
                .unwrap()
                .unwrap_err();
            assert!(
                refused.0.contains("could not reach the JWKS endpoint"),
                "{}",
                refused.0
            );
        }
        assert_eq!(hits.load(SeqCst), 1, "one fetch between them");
        // A failed fetch holds the floor too: forged kids arriving while the
        // identity-service is failing must not fetch again inside it.
        let late = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.public_key_for("k-late").await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(hits.load(SeqCst), 1, "no fetch inside the floor");
        late.abort();
    }
}
