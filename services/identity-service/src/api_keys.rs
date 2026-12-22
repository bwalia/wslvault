//! API key management for machine-to-machine authentication.
//!
//! API keys provide a simpler alternative to OIDC/JWT for service accounts and
//! automation pipelines that do not participate in an OIDC flow.  Each key is
//! scoped to a tenant and optionally to a set of secret path prefixes and
//! policy names.
//!
//! # Security design
//!
//! - The raw key (`wslv_<base64url-32-bytes>`) is generated once, returned in
//!   the creation response, and **never stored**.
//! - Only the SHA-256 hash of the raw key is stored, in `shared.api_keys`.
//!   Keys therefore survive restarts and are shared across replicas; the
//!   in-memory backend remains for tests and for running without a database.
//! - The management endpoints carry their own authentication ([`AdminAuth`]),
//!   independent of the gateway-origin check, because minting a key grants
//!   whatever policies the request asks for.
//! - Lookup during validation uses a constant-time XOR-fold comparison
//!   (`ct_bytes_equal`) to prevent timing-based key enumeration.
//! - The `key_prefix` (first 8 characters after the `wslv_` sentinel) is
//!   stored in plain text solely so operators can identify a key in audit logs
//!   without access to the raw secret.
//!
//! # Endpoints
//!
//! | Method | Path                        | Description                        |
//! |--------|-----------------------------|------------------------------------|
//! | POST   | /v1/api-keys                | Create a new API key               |
//! | GET    | /v1/api-keys                | List active API keys for a tenant  |
//! | DELETE | /v1/api-keys/:id            | Revoke an API key                  |
//! | POST   | /v1/api-keys/:id/rotate     | Rotate an API key                  |
//! | POST   | /v1/auth/api-key            | Exchange an API key for a JWT      |

use std::{collections::HashMap, sync::Arc};

use axum::{
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::IntoResponse,
    routing::{delete, get, patch, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use uuid::Uuid;

use wslvault_core::types::tenant::TenantId;
use wslvault_storage::{api_key_store, pool::DbPool};

use crate::token::{TokenClaims, TokenManager};

// ---------------------------------------------------------------------------
// Key generation constants
// ---------------------------------------------------------------------------

/// Human-readable sentinel prefix prepended to every raw API key.
/// Allows tooling (git scanners, etc.) to detect accidentally committed keys.
const RAW_KEY_PREFIX: &str = "wslv_";

/// Number of random bytes that form the secret portion of the key.
/// 32 bytes = 256 bits of entropy, encoded as ~43 base64url characters.
const KEY_SECRET_BYTES: usize = 32;

/// Number of characters retained from the random portion for the `key_prefix`
/// identification field (not a secret; stored in plain text for audit use).
const KEY_PREFIX_DISPLAY_LEN: usize = 8;

/// TTL (in seconds) of JWTs issued via the `/v1/auth/api-key` exchange endpoint.
const API_KEY_JWT_TTL_SECONDS: i64 = 3600;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// Errors that can be returned by [`ApiKeyManager`] operations.
#[derive(Debug, thiserror::Error)]
pub enum ApiKeyError {
    #[error("api key not found")]
    KeyNotFound,

    #[error("api key has expired")]
    KeyExpired,

    #[error("api key has been revoked")]
    KeyRevoked,

    #[error("an api key with name '{0}' already exists for this tenant")]
    DuplicateName(String),

    /// The message names what a valid key looks like *and* the most common
    /// thing supplied instead. Deployment secrets — `VAULT_ADMIN_TOKEN` above
    /// all — are the same shape as an API key to the eye and sit next to each
    /// other in a local `.env`, so "invalid format" alone leaves someone
    /// re-checking a value that was never the right kind of credential.
    #[error(
        "api key format is invalid; expected '{RAW_KEY_PREFIX}<base64url>'. \
         This must be an API key from POST /v1/api-keys — not VAULT_ADMIN_TOKEN \
         or another deployment secret"
    )]
    InvalidKeyFormat,

    #[error("rate limit exceeded")]
    #[allow(dead_code)]
    RateLimitExceeded,

    /// Token issuance failed; the detail is in the log, not the response.
    #[error("{0}")]
    TokenIssuance(crate::signing_keys::IssueError),

    /// The `tenant_id` on the request does not name a live tenant. Only the
    /// database backend can tell — the in-memory one has no tenant registry.
    #[error("tenant '{0}' does not exist")]
    TenantNotFound(String),

    /// The backing store failed. Distinct from a key simply not being there.
    #[error("api key store unavailable: {0}")]
    Storage(String),

    /// The key's authenticator changed while a rotation re-wrapped it. A
    /// race, not a failure: nothing was changed, and rotating again works.
    #[error("the key's authenticator changed during the rotation; rotate it again")]
    EnrolmentChanged,

    /// The crypto-service is unconfigured or failed. Nothing was changed.
    #[error("the crypto-service is unavailable: {0}")]
    CryptoUnavailable(String),

    /// The bootstrap token is not tenant scoped, so a request authenticated
    /// with it has to name the tenant it acts on.
    #[error("{0}")]
    MissingTenantId(String),
}

impl ApiKeyError {
    /// Map this error to an appropriate HTTP status code.
    fn status_code(&self) -> StatusCode {
        match self {
            ApiKeyError::KeyNotFound => StatusCode::NOT_FOUND,
            ApiKeyError::KeyExpired => StatusCode::UNAUTHORIZED,
            ApiKeyError::KeyRevoked => StatusCode::UNAUTHORIZED,
            ApiKeyError::DuplicateName(_) => StatusCode::CONFLICT,
            ApiKeyError::InvalidKeyFormat => StatusCode::BAD_REQUEST,
            ApiKeyError::RateLimitExceeded => StatusCode::TOO_MANY_REQUESTS,
            ApiKeyError::TokenIssuance(e) => e.status(),
            ApiKeyError::TenantNotFound(_) => StatusCode::NOT_FOUND,
            ApiKeyError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiKeyError::EnrolmentChanged => StatusCode::CONFLICT,
            ApiKeyError::CryptoUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiKeyError::MissingTenantId(_) => StatusCode::BAD_REQUEST,
        }
    }

    /// Stable machine-readable error code included in JSON error bodies.
    fn error_code(&self) -> &'static str {
        match self {
            ApiKeyError::KeyNotFound => "key_not_found",
            ApiKeyError::KeyExpired => "key_expired",
            ApiKeyError::KeyRevoked => "key_revoked",
            ApiKeyError::DuplicateName(_) => "duplicate_name",
            ApiKeyError::InvalidKeyFormat => "invalid_key_format",
            ApiKeyError::RateLimitExceeded => "rate_limit_exceeded",
            ApiKeyError::TokenIssuance(e) => e.code(),
            ApiKeyError::TenantNotFound(_) => "tenant_not_found",
            ApiKeyError::Storage(_) => "storage_error",
            ApiKeyError::EnrolmentChanged => "enrolment_changed",
            ApiKeyError::CryptoUnavailable(_) => "crypto_unavailable",
            ApiKeyError::MissingTenantId(_) => "missing_tenant_id",
        }
    }
}

impl IntoResponse for ApiKeyError {
    fn into_response(self) -> axum::response::Response {
        (
            self.status_code(),
            Json(serde_json::json!({
                "code": self.error_code(),
                "message": self.to_string(),
            })),
        )
            .into_response()
    }
}

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

/// Persisted representation of an API key.
///
/// The raw key is **never** stored here; only the SHA-256 hash and a short
/// display prefix are retained.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: Uuid,
    pub tenant_id: String,
    pub name: String,
    /// SHA-256 hash of the raw key (the raw key itself is never stored).
    pub key_hash: Vec<u8>,
    /// First [`KEY_PREFIX_DISPLAY_LEN`] characters of the random key portion,
    /// used for identification in logs and UIs.  Not a secret.
    pub key_prefix: String,
    /// Allowed secret path prefixes.  An empty list means all paths are allowed.
    pub path_prefixes: Vec<String>,
    /// Policy names granted to bearers of this key.
    pub policies: Vec<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    /// `None` means the key never expires.
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// Cross-tenant access. See [`ApiKeyCreateRequest::is_superuser`].
    pub is_superuser: bool,
    /// Whether a TOTP code is required to exchange this key.
    pub mfa_required: bool,
    /// `None` means the key is active; `Some(_)` means it has been revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    pub rate_limit_per_minute: i32,
}

/// Response body returned from `POST /v1/api-keys`.
///
/// This is the **only** time the raw `key` is exposed.  The caller must
/// store it securely immediately; it cannot be retrieved later.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApiKeyCreateResponse {
    pub id: Uuid,
    /// The raw API key string.  Shown **once at creation** and never again.
    pub key: String,
    pub key_prefix: String,
    pub name: String,
    pub tenant_id: String,
    pub policies: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Request body for `POST /v1/api-keys`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ApiKeyCreateRequest {
    /// Human-readable name; must be unique within the tenant.
    pub name: String,
    pub tenant_id: String,
    /// Optional list of policy names to attach to this key.
    pub policies: Option<Vec<String>>,
    /// Optional list of secret path prefixes this key may access.
    /// `None` or an empty list grants access to all paths.
    pub path_prefixes: Option<Vec<String>>,
    /// If set, the key expires after this many seconds from creation.
    pub expires_in_seconds: Option<i64>,
    /// Maximum requests per minute; defaults to 60.
    pub rate_limit_per_minute: Option<i32>,
    /// Grant cross-tenant access.
    ///
    /// A superuser is a deliberate hole in the isolation this system otherwise
    /// enforces, so it is narrow and loud: MFA is forced on (the schema
    /// enforces that too), tokens are signed by the system key rather than any
    /// tenant's, and every use is audited with the acting tenant recorded.
    #[serde(default)]
    pub is_superuser: bool,
    /// Require a TOTP code when exchanging this key for a token.
    ///
    /// Default false so machine keys — the External Secrets Operator, CI, the
    /// SDKs — keep working; a service account cannot read an authenticator app.
    /// Forced true for superuser keys.
    #[serde(default)]
    pub mfa_required: bool,
}

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// Successful result of validating a raw API key.
#[derive(Debug)]
pub struct ApiKeyValidationResult {
    pub key_id: Uuid,
    pub tenant_id: String,
    pub policies: Vec<String>,
    #[allow(dead_code)]
    pub path_prefixes: Vec<String>,
    pub rate_limit_per_minute: i32,
    /// Whether this key grants cross-tenant access.
    pub is_superuser: bool,
    /// Whether a TOTP code is required before a token is issued.
    pub mfa_required: bool,
}

// ---------------------------------------------------------------------------
// Constant-time helpers
// ---------------------------------------------------------------------------

/// Compares two byte slices in constant time to prevent timing side-channels.
///
/// The comparison XORs every byte pair and accumulates the differences so that
/// the execution time does not reveal where (or whether) the first differing
/// byte occurs.  Slices of unequal length are treated as non-equal without
/// short-circuiting.
fn ct_bytes_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // Fold all XOR differences into a single accumulator; a non-zero result
    // means at least one byte differed.
    let diff: u8 = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// Where an [`ApiKeyManager`] keeps its records.
///
/// PostgreSQL is the production backend. The in-memory variant is retained for
/// tests and for running without `DATABASE_URL`; it loses every key when the
/// process exits, which is exactly the failure this enum exists to end.
#[derive(Clone)]
enum Backend {
    /// Durable, shared across replicas and restarts.
    Database(DbPool),
    /// Process-local. Primary index by key hash, secondary by key UUID.
    Memory {
        by_hash: Arc<RwLock<HashMap<Vec<u8>, ApiKeyRecord>>>,
        id_to_hash: Arc<RwLock<HashMap<Uuid, Vec<u8>>>>,
    },
}

/// Translates a storage-layer error into the HTTP-facing error type.
///
/// `ValidationError` on the `name` field is the active-name unique index
/// firing; the caller re-labels it with the name it tried to use.
fn store_err(e: wslvault_core::VaultError) -> ApiKeyError {
    match e {
        wslvault_core::VaultError::TenantNotFound { tenant_id } => {
            ApiKeyError::TenantNotFound(tenant_id)
        }
        other => ApiKeyError::Storage(other.to_string()),
    }
}

/// A crypto-service failure while a rotation moves an authenticator: 503 if
/// it may succeed later (sealed, unreachable, slow), 500 if it refused the
/// request itself, such as a secret that does not unwrap.
fn rotation_crypto_error(e: crate::crypto_client::CryptoError) -> ApiKeyError {
    if e.unavailable {
        ApiKeyError::CryptoUnavailable(e.to_string())
    } else {
        ApiKeyError::Storage(e.to_string())
    }
}

/// Manages API key lifecycle: generation, validation, revocation, and rotation.
///
/// Against PostgreSQL every operation is a single indexed statement; the
/// authentication path looks a key up by the unique `key_hash` column rather
/// than scanning. Against the in-memory backend the primary index is a
/// [`HashMap`] keyed by the SHA-256 hash of the raw key, with a secondary index
/// by [`Uuid`] for management operations.
#[derive(Clone)]
pub struct ApiKeyManager {
    backend: Backend,
}

impl ApiKeyManager {
    /// Creates an in-memory manager. Keys do not survive the process.
    pub fn new() -> Self {
        Self {
            backend: Backend::Memory {
                by_hash: Arc::new(RwLock::new(HashMap::new())),
                id_to_hash: Arc::new(RwLock::new(HashMap::new())),
            },
        }
    }

    /// Creates a PostgreSQL-backed manager. Keys survive restarts and are
    /// visible to every replica sharing the database.
    pub fn with_pool(pool: DbPool) -> Self {
        Self {
            backend: Backend::Database(pool),
        }
    }

    // -----------------------------------------------------------------------
    // Cryptographic helpers
    // -----------------------------------------------------------------------

    /// Generates a new raw API key: `"wslv_" + base64url(32 random bytes)`.
    ///
    /// The raw key is returned only here and must never be logged or stored.
    fn generate_key() -> String {
        let mut random_bytes = [0u8; KEY_SECRET_BYTES];
        // `rand::thread_rng()` uses the OS CSPRNG (via getrandom).
        rand::thread_rng().fill_bytes(&mut random_bytes);
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &random_bytes,
        );
        format!("{RAW_KEY_PREFIX}{encoded}")
    }

    /// Computes the SHA-256 hash of a raw API key.
    ///
    /// The hash is what is stored and compared; the raw key must never persist.
    fn hash_key(raw_key: &str) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(raw_key.as_bytes());
        hasher.finalize().to_vec()
    }

    /// Validates that a raw key has the expected `wslv_` prefix and non-empty
    /// random suffix, returning the random portion on success.
    fn parse_key_random_portion(raw_key: &str) -> Result<&str, ApiKeyError> {
        raw_key
            .strip_prefix(RAW_KEY_PREFIX)
            .filter(|s| !s.is_empty())
            .ok_or(ApiKeyError::InvalidKeyFormat)
    }

    /// Builds the record for a newly generated key, returning it alongside the
    /// raw key string. Shared by the create and rotate paths.
    fn mint(req: &ApiKeyCreateRequest, name: &str, created_by: &str) -> (String, ApiKeyRecord) {
        let raw_key = Self::generate_key();
        let key_hash = Self::hash_key(&raw_key);

        // The display prefix is taken from the random portion, after `wslv_`.
        let key_prefix = raw_key
            .strip_prefix(RAW_KEY_PREFIX)
            .unwrap_or(&raw_key)
            .chars()
            .take(KEY_PREFIX_DISPLAY_LEN)
            .collect::<String>();

        let now = Utc::now();
        let record = ApiKeyRecord {
            // v7 UUIDs sort by creation time, consistent with the rest of the codebase.
            id: Uuid::new_v7(uuid::Timestamp::now(uuid::NoContext)),
            tenant_id: req.tenant_id.clone(),
            name: name.to_string(),
            key_hash,
            key_prefix,
            path_prefixes: req.path_prefixes.clone().unwrap_or_default(),
            policies: req.policies.clone().unwrap_or_default(),
            created_by: created_by.to_string(),
            created_at: now,
            expires_at: req
                .expires_in_seconds
                .map(|secs| now + chrono::Duration::seconds(secs)),
            last_used_at: None,
            revoked_at: None,
            rate_limit_per_minute: req.rate_limit_per_minute.unwrap_or(60),
            is_superuser: req.is_superuser,
            // Superuser implies MFA. Enforced here and in the schema, so
            // neither a caller nor a future code path can skip it by omission.
            mfa_required: req.mfa_required || req.is_superuser,
        };

        (raw_key, record)
    }

    /// The storage row for a freshly minted `record` of tenant `tenant_uuid`.
    fn record_row(record: &ApiKeyRecord, tenant_uuid: Uuid) -> api_key_store::ApiKeyRow {
        api_key_store::ApiKeyRow {
            id: record.id,
            tenant_id: tenant_uuid,
            name: record.name.clone(),
            key_hash: record.key_hash.clone(),
            key_prefix: record.key_prefix.clone(),
            path_prefixes: record.path_prefixes.clone(),
            policies: record.policies.clone(),
            created_by: record.created_by.clone(),
            created_at: record.created_at,
            expires_at: record.expires_at,
            last_used_at: None,
            revoked_at: None,
            rate_limit_per_minute: record.rate_limit_per_minute,
            is_superuser: record.is_superuser,
            mfa_required: record.mfa_required,
        }
    }

    /// Mint a key as a storage row, without writing it.
    ///
    /// Redeeming an invitation must insert the key in the *same transaction*
    /// that marks the invitation spent, so it needs the row rather than a
    /// persisted key. Built on [`Self::mint`] so an invited key is identical to
    /// one created through the API — same generation, same prefix derivation,
    /// same `mfa_required || is_superuser` rule.
    pub(crate) fn mint_row(
        tenant_uuid: Uuid,
        name: &str,
        policies: Vec<String>,
        created_by: &str,
        mfa_required: bool,
    ) -> (String, api_key_store::ApiKeyRow) {
        let req = ApiKeyCreateRequest {
            tenant_id: tenant_uuid.to_string(),
            name: name.to_string(),
            policies: Some(policies),
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            // An invitation never confers cross-tenant authority. It is issued
            // for one organisation, and a superuser belongs to none of them.
            is_superuser: false,
            mfa_required,
        };

        let (raw_key, record) = Self::mint(&req, name, created_by);

        let row = api_key_store::ApiKeyRow {
            id: record.id,
            tenant_id: tenant_uuid,
            name: record.name,
            key_hash: record.key_hash,
            key_prefix: record.key_prefix,
            path_prefixes: record.path_prefixes,
            policies: record.policies,
            created_by: record.created_by,
            created_at: record.created_at,
            expires_at: record.expires_at,
            last_used_at: None,
            revoked_at: None,
            rate_limit_per_minute: record.rate_limit_per_minute,
            is_superuser: record.is_superuser,
            mfa_required: record.mfa_required,
        };

        (raw_key, row)
    }

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    /// Creates a new API key from the given request.
    ///
    /// Returns an [`ApiKeyCreateResponse`] containing the raw key string.
    /// **This is the only time the raw key is accessible.**
    ///
    /// On the database backend `req.tenant_id` may be a tenant UUID or a slug;
    /// either is resolved against `system.tenants` and the response reports the
    /// canonical UUID.
    pub async fn create_key(
        &self,
        req: ApiKeyCreateRequest,
        created_by: &str,
    ) -> Result<ApiKeyCreateResponse, ApiKeyError> {
        // Reject blank names early to avoid cluttering the store.
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(ApiKeyError::InvalidKeyFormat);
        }

        match &self.backend {
            Backend::Database(pool) => {
                let tenant_uuid = api_key_store::resolve_tenant_id(pool, &req.tenant_id)
                    .await
                    .map_err(store_err)?;

                // One scope for the pre-check and the insert. Splitting them
                // across two would let the check read a different connection
                // from the write, which is the race the partial unique index
                // exists to catch — no reason to widen the window.
                let mut scope = pool
                    .begin_tenant(&TenantId(tenant_uuid))
                    .await
                    .map_err(store_err)?;

                // Pre-check for a friendly 409. The partial unique index added
                // in migration 016 is what actually enforces this under
                // concurrency; the insert below maps that violation too.
                if api_key_store::active_name_exists(scope.conn(), tenant_uuid, &name)
                    .await
                    .map_err(store_err)?
                {
                    return Err(ApiKeyError::DuplicateName(name));
                }

                // Report the canonical tenant UUID rather than whatever
                // reference the caller happened to pass.
                let canonical = ApiKeyCreateRequest {
                    tenant_id: tenant_uuid.to_string(),
                    name: name.clone(),
                    policies: req.policies.clone(),
                    path_prefixes: req.path_prefixes.clone(),
                    expires_in_seconds: req.expires_in_seconds,
                    rate_limit_per_minute: req.rate_limit_per_minute,
                    is_superuser: req.is_superuser,
                    mfa_required: req.mfa_required,
                };
                let (raw_key, record) = Self::mint(&canonical, &name, created_by);

                let row = Self::record_row(&record, tenant_uuid);

                api_key_store::insert(scope.conn(), &row)
                    .await
                    .map_err(|e| match e {
                        // The unique index fired between the pre-check and the insert.
                        wslvault_core::VaultError::ValidationError { ref field, .. }
                            if field == "name" =>
                        {
                            ApiKeyError::DuplicateName(name.clone())
                        }
                        other => store_err(other),
                    })?;

                scope.commit().await.map_err(store_err)?;

                info!(
                    key_id = %record.id,
                    tenant_id = %tenant_uuid,
                    key_prefix = %record.key_prefix,
                    "api key created"
                );

                Ok(Self::create_response(raw_key, &record))
            }

            Backend::Memory {
                by_hash,
                id_to_hash,
            } => {
                // Duplicate-name guard: scan existing active keys for the tenant.
                {
                    let guard = by_hash.read().await;
                    let duplicate = guard.values().any(|record| {
                        record.tenant_id == req.tenant_id
                            && record.name == name
                            && record.revoked_at.is_none()
                    });
                    if duplicate {
                        return Err(ApiKeyError::DuplicateName(name));
                    }
                }

                let (raw_key, record) = Self::mint(&req, &name, created_by);
                let response = Self::create_response(raw_key, &record);

                // Persist under both indexes, acquiring write locks in a
                // consistent order (hash map first, then id map) to avoid deadlocks.
                let mut by_hash = by_hash.write().await;
                let mut id_to_hash = id_to_hash.write().await;
                id_to_hash.insert(record.id, record.key_hash.clone());
                by_hash.insert(record.key_hash.clone(), record.clone());

                info!(
                    key_id = %record.id,
                    tenant_id = %record.tenant_id,
                    key_prefix = %record.key_prefix,
                    "api key created"
                );

                Ok(response)
            }
        }
    }

    /// Builds the one-time creation response for a freshly minted record.
    fn create_response(raw_key: String, record: &ApiKeyRecord) -> ApiKeyCreateResponse {
        ApiKeyCreateResponse {
            id: record.id,
            key: raw_key,
            key_prefix: record.key_prefix.clone(),
            name: record.name.clone(),
            tenant_id: record.tenant_id.clone(),
            policies: record.policies.clone(),
            path_prefixes: record.path_prefixes.clone(),
            expires_at: record.expires_at,
            created_at: record.created_at,
        }
    }

    /// Validates a raw API key string, returning tenant / policy metadata.
    ///
    /// `last_used_at` is stamped on success. On the database backend that
    /// stamp is best-effort: a write failure is logged but does not fail an
    /// otherwise valid authentication.
    pub async fn validate_key(&self, raw_key: &str) -> Result<ApiKeyValidationResult, ApiKeyError> {
        // Reject obviously malformed keys before touching the store.
        Self::parse_key_random_portion(raw_key)?;

        let candidate_hash = Self::hash_key(raw_key);

        match &self.backend {
            Backend::Database(pool) => {
                // Cross-tenant by necessity: this lookup is what DETERMINES
                // the tenant, so there is none to scope to yet. Safe because
                // the predicate is a SHA-256 of the presented key — it cannot
                // enumerate anything, only confirm a secret the caller already
                // holds. A listing could never justify the same bypass.
                let row = {
                    let mut scope = pool
                        .begin_cross_tenant("api key authentication precedes tenant identity")
                        .await
                        .map_err(store_err)?;

                    // Indexed equality lookup on the unique key_hash column. The
                    // hash is a SHA-256 digest of the presented key, so an attacker
                    // cannot steer the comparison toward a stored value without
                    // already holding a key that hashes to it.
                    let found = api_key_store::find_by_hash(scope.conn(), &candidate_hash)
                        .await
                        .map_err(store_err)?;

                    // Read-only: let the scope roll back on drop rather than
                    // holding the bypass open across the checks below.
                    found.ok_or(ApiKeyError::KeyNotFound)?
                };

                if row.revoked_at.is_some() {
                    warn!(key_id = %row.id, "attempt to use revoked api key");
                    return Err(ApiKeyError::KeyRevoked);
                }

                if let Some(expires_at) = row.expires_at {
                    if Utc::now() > expires_at {
                        warn!(key_id = %row.id, "attempt to use expired api key");
                        return Err(ApiKeyError::KeyExpired);
                    }
                }

                // Now the tenant IS known, so the stamp runs scoped rather
                // than under the bypass above. Best-effort throughout: a
                // bookkeeping write must not fail an otherwise valid
                // authentication, so both the scope and the update only warn.
                match pool.begin_tenant(&TenantId(row.tenant_id)).await {
                    Ok(mut scope) => {
                        if let Err(e) =
                            api_key_store::touch_last_used(scope.conn(), row.id, row.tenant_id)
                                .await
                        {
                            warn!(key_id = %row.id, error = %e, "failed to stamp last_used_at");
                        } else if let Err(e) = scope.commit().await {
                            warn!(key_id = %row.id, error = %e, "failed to commit last_used_at");
                        }
                    }
                    Err(e) => {
                        warn!(key_id = %row.id, error = %e, "could not scope last_used_at update")
                    }
                }

                Ok(ApiKeyValidationResult {
                    key_id: row.id,
                    tenant_id: row.tenant_id.to_string(),
                    policies: row.policies,
                    path_prefixes: row.path_prefixes,
                    rate_limit_per_minute: row.rate_limit_per_minute,
                    is_superuser: row.is_superuser,
                    mfa_required: row.mfa_required,
                })
            }

            Backend::Memory { by_hash, .. } => {
                let mut by_hash = by_hash.write().await;

                // Constant-time compare across the map so that execution time
                // does not reveal where (or whether) a differing byte occurs,
                // preventing timing-based key enumeration.
                let record = by_hash
                    .iter_mut()
                    .find(|(stored_hash, _)| ct_bytes_equal(stored_hash, &candidate_hash))
                    .map(|(_, record)| record)
                    .ok_or(ApiKeyError::KeyNotFound)?;

                if record.revoked_at.is_some() {
                    warn!(key_id = %record.id, "attempt to use revoked api key");
                    return Err(ApiKeyError::KeyRevoked);
                }

                if let Some(expires_at) = record.expires_at {
                    if Utc::now() > expires_at {
                        warn!(key_id = %record.id, "attempt to use expired api key");
                        return Err(ApiKeyError::KeyExpired);
                    }
                }

                // Stamp last_used_at in-place; the record lives behind the write lock.
                record.last_used_at = Some(Utc::now());

                Ok(ApiKeyValidationResult {
                    key_id: record.id,
                    tenant_id: record.tenant_id.clone(),
                    policies: record.policies.clone(),
                    path_prefixes: record.path_prefixes.clone(),
                    rate_limit_per_minute: record.rate_limit_per_minute,
                    is_superuser: record.is_superuser,
                    mfa_required: record.mfa_required,
                })
            }
        }
    }

    /// Revokes an API key by its UUID.
    ///
    /// The caller must supply the owning `tenant_id` to prevent cross-tenant
    /// revocation (even if a key UUID is somehow leaked). Revoking a key that
    /// is already revoked is a no-op.
    pub async fn revoke_key(&self, key_id: Uuid, tenant_id: &str) -> Result<(), ApiKeyError> {
        match &self.backend {
            Backend::Database(pool) => {
                let tenant_uuid = api_key_store::resolve_tenant_id(pool, tenant_id)
                    .await
                    .map_err(store_err)?;

                let mut scope = pool
                    .begin_tenant(&TenantId(tenant_uuid))
                    .await
                    .map_err(store_err)?;

                if api_key_store::revoke(scope.conn(), key_id, tenant_uuid)
                    .await
                    .map_err(store_err)?
                {
                    scope.commit().await.map_err(store_err)?;
                    info!(key_id = %key_id, tenant_id = %tenant_uuid, "api key revoked");
                    return Ok(());
                }

                // Nothing was updated: either the key belongs to another
                // tenant (or does not exist), or it was already revoked. The
                // read shares the scope above — it exists only to explain that
                // miss, so it has to see the same rows the write did.
                let existing = api_key_store::find_by_id(scope.conn(), key_id, tenant_uuid)
                    .await
                    .map_err(store_err)?;
                scope.commit().await.map_err(store_err)?;

                match existing {
                    Some(_) => Ok(()),
                    None => Err(ApiKeyError::KeyNotFound),
                }
            }

            Backend::Memory {
                by_hash,
                id_to_hash,
            } => {
                let hash = {
                    let id_to_hash = id_to_hash.read().await;
                    id_to_hash
                        .get(&key_id)
                        .ok_or(ApiKeyError::KeyNotFound)?
                        .clone()
                };

                let mut by_hash = by_hash.write().await;
                let record = by_hash.get_mut(&hash).ok_or(ApiKeyError::KeyNotFound)?;

                if record.tenant_id != tenant_id {
                    // Do not reveal that the key exists under a different tenant.
                    return Err(ApiKeyError::KeyNotFound);
                }

                if record.revoked_at.is_some() {
                    // Idempotent: revoking an already-revoked key is a no-op.
                    return Ok(());
                }

                record.revoked_at = Some(Utc::now());
                info!(key_id = %key_id, tenant_id = %tenant_id, "api key revoked");
                Ok(())
            }
        }
    }

    /// Whether `key_id`, revoked or not, is a superuser key of `tenant_id`.
    /// `KeyNotFound` if the tenant has no such key.
    pub async fn is_superuser_key(
        &self,
        key_id: Uuid,
        tenant_id: &str,
    ) -> Result<bool, ApiKeyError> {
        match &self.backend {
            Backend::Database(pool) => {
                let tenant_uuid = api_key_store::resolve_tenant_id(pool, tenant_id)
                    .await
                    .map_err(store_err)?;
                let mut scope = pool
                    .begin_tenant(&TenantId(tenant_uuid))
                    .await
                    .map_err(store_err)?;
                let found = api_key_store::find_by_id(scope.conn(), key_id, tenant_uuid)
                    .await
                    .map_err(store_err)?;
                scope.commit().await.map_err(store_err)?;
                found
                    .map(|row| row.is_superuser)
                    .ok_or(ApiKeyError::KeyNotFound)
            }

            Backend::Memory {
                by_hash,
                id_to_hash,
            } => {
                let hash = id_to_hash.read().await.get(&key_id).cloned();
                let by_hash = by_hash.read().await;
                hash.and_then(|hash| by_hash.get(&hash))
                    .filter(|record| record.tenant_id == tenant_id)
                    .map(|record| record.is_superuser)
                    .ok_or(ApiKeyError::KeyNotFound)
            }
        }
    }

    /// Lists all active (non-revoked, non-expired) API keys for a tenant.
    ///
    /// The returned records never carry the raw key or its hash; only metadata
    /// safe for administrative display.
    pub async fn list_keys(&self, tenant_id: &str) -> Result<Vec<ApiKeyRecord>, ApiKeyError> {
        match &self.backend {
            Backend::Database(pool) => {
                let tenant_uuid = api_key_store::resolve_tenant_id(pool, tenant_id)
                    .await
                    .map_err(store_err)?;

                let mut scope = pool
                    .begin_tenant(&TenantId(tenant_uuid))
                    .await
                    .map_err(store_err)?;
                let rows = api_key_store::list_active_for_tenant(scope.conn(), tenant_uuid)
                    .await
                    .map_err(store_err)?;
                scope.commit().await.map_err(store_err)?;

                Ok(rows.into_iter().map(record_from_row).collect())
            }

            Backend::Memory { by_hash, .. } => {
                let now = Utc::now();
                let by_hash = by_hash.read().await;

                let mut keys: Vec<ApiKeyRecord> = by_hash
                    .values()
                    .filter(|record| {
                        record.tenant_id == tenant_id
                            && record.revoked_at.is_none()
                            && record.expires_at.is_none_or(|exp| now <= exp)
                    })
                    .map(|record| ApiKeyRecord {
                        // Zero the digest so it is never serialised into a response.
                        key_hash: vec![],
                        ..record.clone()
                    })
                    .collect();

                // Stable ordering: newest first for UI convenience.
                keys.sort_by_key(|k| std::cmp::Reverse(k.created_at));
                Ok(keys)
            }
        }
    }

    /// Rotates an API key: revokes the existing key and issues a new one with
    /// the same name, tenant, policies, path prefixes, and rate limit.
    ///
    /// Returns the creation response for the new key (with the new raw key).
    pub async fn rotate_key(
        &self,
        key_id: Uuid,
        tenant_id: &str,
        crypto: Option<&crate::crypto_client::CryptoClient>,
    ) -> Result<ApiKeyCreateResponse, ApiKeyError> {
        // In memory: capture the old record's configuration before revoking it.
        let (
            old_name,
            old_policies,
            old_path_prefixes,
            old_rate_limit,
            old_created_by,
            old_is_superuser,
            old_mfa_required,
        ) = match &self.backend {
            Backend::Database(pool) => {
                return Self::rotate_in_db(pool, key_id, tenant_id, crypto).await
            }
            Backend::Memory {
                by_hash,
                id_to_hash,
            } => {
                let hash = {
                    let id_to_hash = id_to_hash.read().await;
                    id_to_hash
                        .get(&key_id)
                        .ok_or(ApiKeyError::KeyNotFound)?
                        .clone()
                };

                let by_hash = by_hash.read().await;
                let record = by_hash.get(&hash).ok_or(ApiKeyError::KeyNotFound)?;

                if record.tenant_id != tenant_id {
                    return Err(ApiKeyError::KeyNotFound);
                }

                (
                    record.name.clone(),
                    record.policies.clone(),
                    record.path_prefixes.clone(),
                    record.rate_limit_per_minute,
                    record.created_by.clone(),
                    record.is_superuser,
                    record.mfa_required,
                )
            }
        };

        // Revoke the old key first so the name frees up for the replacement.
        self.revoke_key(key_id, tenant_id).await?;

        // Create the replacement key with the same logical identity.
        let new_req = ApiKeyCreateRequest {
            name: old_name,
            tenant_id: tenant_id.to_string(),
            policies: Some(old_policies),
            path_prefixes: Some(old_path_prefixes),
            // Preserve the original rate limit; do not reset it on rotation.
            rate_limit_per_minute: Some(old_rate_limit),
            // The new key inherits no expiry from the old one; callers that
            // want expiry should set it on the create request directly.
            expires_in_seconds: None,
            // Rotation replaces a key, it does not re-grade it. Dropping these
            // would silently demote a superuser key — or worse, quietly turn
            // MFA off — on what an operator thinks is a routine rotation.
            is_superuser: old_is_superuser,
            mfa_required: old_mfa_required,
        };

        let response = self.create_key(new_req, &old_created_by).await?;

        info!(
            old_key_id = %key_id,
            new_key_id = %response.id,
            tenant_id = %tenant_id,
            "api key rotated"
        );

        Ok(response)
    }

    /// [`Self::rotate_key`] on the database backend.
    ///
    /// The old key is revoked and its replacement created in one transaction,
    /// so a failure anywhere leaves the old key working and no new one. The two
    /// used to be separate commits, revoke first: a failed create left the
    /// caller's integration with no working key at all.
    ///
    /// The old key's confirmed authenticator, recovery codes and lockout move
    /// to the new key in that transaction. The key used to arrive with
    /// `mfa_required` and no authenticator, and the enrolment routes are
    /// authorised by the API key alone, so whoever held the new key, a leaked
    /// copy included, enrolled their own. A pending enrolment is not carried:
    /// its holder enrols the new key, as they would have the old one.
    async fn rotate_in_db(
        pool: &DbPool,
        key_id: Uuid,
        tenant_id: &str,
        crypto: Option<&crate::crypto_client::CryptoClient>,
    ) -> Result<ApiKeyCreateResponse, ApiKeyError> {
        use wslvault_storage::mfa_store;

        let tenant_uuid = api_key_store::resolve_tenant_id(pool, tenant_id)
            .await
            .map_err(store_err)?;
        let mut scope = pool
            .begin_tenant(&TenantId(tenant_uuid))
            .await
            .map_err(store_err)?;
        let old = api_key_store::find_by_id(scope.conn(), key_id, tenant_uuid)
            .await
            .map_err(store_err)?
            .ok_or(ApiKeyError::KeyNotFound)?;
        // Before any crypto call, so a revoked key is refused even with the
        // crypto-service down. `replace_in_db` checks again, under the lock.
        if old.revoked_at.is_some() {
            return Err(ApiKeyError::KeyRevoked);
        }
        let enrolment = mfa_store::find(scope.conn(), key_id)
            .await
            .map_err(store_err)?
            .filter(mfa_store::TotpEnrolment::is_active);
        scope.commit().await.map_err(store_err)?;

        // Rotation replaces a key, it does not re-grade it. Dropping these
        // would silently demote a superuser key — or worse, quietly turn MFA
        // off — on what an operator thinks is a routine rotation. The new key
        // inherits no expiry; callers that want one set it on a create.
        let req = ApiKeyCreateRequest {
            name: old.name.clone(),
            tenant_id: tenant_uuid.to_string(),
            policies: Some(old.policies),
            path_prefixes: Some(old.path_prefixes),
            expires_in_seconds: None,
            rate_limit_per_minute: Some(old.rate_limit_per_minute),
            is_superuser: old.is_superuser,
            mfa_required: old.mfa_required,
        };
        let (raw_key, record) = Self::mint(&req, &old.name, &old.created_by);
        let row = Self::record_row(&record, tenant_uuid);

        // The secret's wrap binds the key id (`totp_aad`), so it is re-wrapped
        // for the new one. Outside the transaction: the crypto-service is a
        // network call. The transaction checks the enrolment did not change.
        let carried = match &enrolment {
            None => None,
            Some(e) => {
                let crypto = crypto.ok_or_else(|| {
                    ApiKeyError::CryptoUnavailable(
                        "this key has an authenticator, and moving it to the new key needs \
                         the crypto-service, which is not configured"
                            .into(),
                    )
                })?;
                let secret = zeroize::Zeroizing::new(
                    crypto
                        .unwrap(tenant_uuid.to_string(), &e.wrapped_secret, totp_aad(key_id))
                        .await
                        .map_err(rotation_crypto_error)?,
                );
                let rewrapped = crypto
                    .wrap(tenant_uuid.to_string(), &secret, totp_aad(row.id))
                    .await
                    .map_err(rotation_crypto_error)?;
                Some((e.wrapped_secret.clone(), rewrapped))
            }
        };

        Self::replace_in_db(pool, key_id, &row, carried).await?;

        info!(
            old_key_id = %key_id,
            new_key_id = %row.id,
            tenant_id = %tenant_uuid,
            mfa_carried = enrolment.is_some(),
            "api key rotated"
        );
        Ok(Self::create_response(raw_key, &record))
    }

    /// Revoke `old_id` and insert `new` in one transaction, moving the old
    /// key's confirmed enrolment to it when `carried` holds it: the wrapped
    /// secret as read, and the same secret wrapped for `new`.
    ///
    /// Passkeys are not carried. A rotation replaces a key that may have
    /// leaked, and a passkey signs in without the key: one registered by
    /// whoever held the leaked key would sign in to its replacement (059).
    async fn replace_in_db(
        pool: &DbPool,
        old_id: Uuid,
        new: &api_key_store::ApiKeyRow,
        carried: Option<(String, String)>,
    ) -> Result<(), ApiKeyError> {
        use wslvault_storage::mfa_store;

        let mut scope = pool
            .begin_tenant(&TenantId(new.tenant_id))
            .await
            .map_err(store_err)?;
        // The enrolment row first, as `relock` takes it before a confirm or a
        // reissue writes: one of those in flight finishes before this reads
        // the enrolment, and one that starts after finds the key revoked. In
        // the other order the two deadlock.
        sqlx::query("SELECT 1 FROM shared.mfa_totp WHERE api_key_id = $1 FOR UPDATE")
            .bind(old_id)
            .execute(scope.conn())
            .await
            .map_err(|e| ApiKeyError::Storage(e.to_string()))?;
        // Revoked first: a name is unique among active keys (016). A key
        // already revoked is not rotated: its enrolment may be stale.
        if !api_key_store::revoke(scope.conn(), old_id, new.tenant_id)
            .await
            .map_err(store_err)?
        {
            return Err(ApiKeyError::KeyRevoked);
        }
        api_key_store::insert(scope.conn(), new)
            .await
            .map_err(|e| match e {
                wslvault_core::VaultError::ValidationError { ref field, .. } if field == "name" => {
                    ApiKeyError::DuplicateName(new.name.clone())
                }
                other => store_err(other),
            })?;

        // The confirmed enrolment now must be the one whose secret was
        // re-wrapped: one confirmed since the read would otherwise be left on
        // the revoked key, and the new key would have none.
        let now = mfa_store::find(scope.conn(), old_id)
            .await
            .map_err(store_err)?
            .filter(mfa_store::TotpEnrolment::is_active)
            .map(|e| e.wrapped_secret);
        if now.as_deref() != carried.as_ref().map(|(read, _)| read.as_str()) {
            return Err(ApiKeyError::EnrolmentChanged);
        }
        if let Some((_, rewrapped)) = &carried {
            mfa_store::carry_enrolment(scope.conn(), old_id, new.id, rewrapped)
                .await
                .map_err(store_err)?;
        }

        scope.commit().await.map_err(store_err)
    }
}

/// Converts a persisted row into the in-process record shape.
///
/// The stored digest is dropped rather than carried across: nothing downstream
/// of a list operation needs it, and leaving it behind removes any chance of it
/// reaching a response body.
fn record_from_row(row: api_key_store::ApiKeyRow) -> ApiKeyRecord {
    ApiKeyRecord {
        id: row.id,
        tenant_id: row.tenant_id.to_string(),
        name: row.name,
        key_hash: vec![],
        key_prefix: row.key_prefix,
        path_prefixes: row.path_prefixes,
        policies: row.policies,
        created_by: row.created_by,
        created_at: row.created_at,
        is_superuser: row.is_superuser,
        mfa_required: row.mfa_required,
        expires_at: row.expires_at,
        last_used_at: row.last_used_at,
        revoked_at: row.revoked_at,
        rate_limit_per_minute: row.rate_limit_per_minute,
    }
}

impl Default for ApiKeyManager {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Shared app state for HTTP handlers
// ---------------------------------------------------------------------------

/// State passed to every API-key HTTP handler.
#[derive(Clone)]
pub struct ApiKeyState {
    pub manager: ApiKeyManager,
    pub token_manager: TokenManager,
    /// Per-tenant Ed25519 signing keys. `None` falls back to the shared HS256
    /// secret, which is the legacy posture — see `signing_keys`.
    pub signing_keys: Option<crate::signing_keys::SigningKeys>,
    /// Database pool for MFA enrolments. `None` disables the second factor.
    pub mfa_pool: Option<wslvault_storage::pool::DbPool>,
    /// Wraps TOTP secrets, so they sit under the root KEK like every other
    /// piece of key material here.
    pub crypto: Option<crate::crypto_client::CryptoClient>,
    /// Logins that have passed the key check and are waiting on a code.
    pub challenges: crate::mfa::ChallengeStore,
    /// Passkeys (WebAuthn). `None` unless `VAULT_WEBAUTHN_RP_ID` is set and
    /// signing keys are configured: their routes then answer 404. A key that
    /// holds passkeys is still held to them (see `second_factors`).
    pub passkeys: Option<crate::passkeys::Passkeys>,
}

// ---------------------------------------------------------------------------
// Administrative authentication
// ---------------------------------------------------------------------------

/// Environment variable holding the bootstrap administrator token.
pub const ADMIN_TOKEN_ENV: &str = "VAULT_ADMIN_TOKEN";

/// Environment variable naming the policy a JWT must carry to manage keys.
///
/// Re-exported from core rather than declared again: region-health gates its
/// operator endpoints on the same name, and two copies of a security-relevant
/// string are two things to change and one to forget.
pub use wslvault_core::auth::{ADMIN_POLICY_ENV, DEFAULT_ADMIN_POLICY};

/// Header carrying the bootstrap administrator token.
pub const ADMIN_TOKEN_HEADER: &str = "x-admin-token";

/// Who is making a key-management request, once authenticated.
#[derive(Clone, Debug)]
pub struct AdminIdentity {
    /// Recorded as `created_by` on any key this request mints.
    pub principal_id: String,
    /// Tenant this caller is confined to. `Some` for a JWT caller, taken from
    /// its own claims; `None` for the bootstrap token, which is not tenant
    /// scoped and must therefore name its tenant explicitly on each request.
    pub tenant_id: Option<String>,
    /// Whether this caller may mint, rotate or revoke *superuser* keys.
    ///
    /// True only for an existing superuser (from the signed claim) and for the
    /// bootstrap token, which is how the first superuser comes into existence.
    /// Everyone else — including a platform administrator — cannot create one.
    ///
    /// Without this the `is_superuser` flag on a create request was taken at
    /// face value, so anyone who could reach key management could mint
    /// themselves cross-tenant access. Reproduced against a running instance:
    /// three superuser keys minted from an ordinary tenant credential.
    pub superuser: bool,
}

/// Authenticates callers of the key-management endpoints.
///
/// Minting an API key is a privilege-granting operation: the returned key
/// carries whatever policies the request asks for. These endpoints are designed
/// to sit behind the gateway, but a deployment that routes around the gateway —
/// or simply leaves `VAULT_GATEWAY_SECRET` unset, which disables that check —
/// would otherwise expose key creation to anyone who can reach the port. This
/// gate is enforced by the service itself and fails closed.
///
/// Two credentials are accepted:
///
/// 1. `Authorization: Bearer <jwt>` — a token minted by this deployment whose
///    `policies` claim contains the configured administrator policy. The
///    caller is pinned to the tenant in its own claims.
/// 2. `X-Admin-Token: <secret>` — the bootstrap credential from
///    `VAULT_ADMIN_TOKEN`, for creating the first key of a deployment, before
///    any JWT can be obtained. Not tenant scoped.
#[derive(Clone)]
pub struct AdminAuth {
    /// `None` when `VAULT_ADMIN_TOKEN` is unset; the bootstrap path is then
    /// unavailable and only JWT callers can manage keys.
    bootstrap_token: Option<Arc<Vec<u8>>>,
    /// Policy a JWT must carry to be treated as an administrator.
    required_policy: Arc<String>,
    /// Verifies legacy HS256 JWTs under the shared secret.
    token_manager: TokenManager,
    /// Verifies per-tenant EdDSA JWTs. `None` leaves only the legacy path.
    signing_keys: Option<crate::signing_keys::SigningKeys>,
}

impl AdminAuth {
    /// Builds the gate from the environment.
    ///
    /// Logs at startup which credentials are live so an operator can tell,
    /// from the logs alone, whether bootstrap is possible.
    /// Attach per-tenant signing keys so EdDSA tokens can be verified.
    ///
    /// Without them the gate falls back to HS256 only, which rejects every
    /// token issued under per-tenant keys.
    pub fn with_signing_keys(mut self, keys: Option<crate::signing_keys::SigningKeys>) -> Self {
        self.signing_keys = keys;
        self
    }

    pub fn from_env(token_manager: TokenManager) -> Self {
        let bootstrap_token = std::env::var(ADMIN_TOKEN_ENV)
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| Arc::new(s.into_bytes()));

        let required_policy = std::env::var(ADMIN_POLICY_ENV)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_ADMIN_POLICY.to_string());

        if bootstrap_token.is_none() {
            warn!(
                "{ADMIN_TOKEN_ENV} is not set — api key management accepts only JWTs carrying \
                 the '{required_policy}' policy. Set it to bootstrap the first key."
            );
        }

        Self {
            bootstrap_token,
            required_policy: Arc::new(required_policy),
            token_manager,
            signing_keys: None,
        }
    }

    /// Builds the gate explicitly. Used by tests.
    #[cfg(test)]
    pub fn new(
        token_manager: TokenManager,
        bootstrap_token: Option<Vec<u8>>,
        required_policy: impl Into<String>,
    ) -> Self {
        Self {
            bootstrap_token: bootstrap_token.map(Arc::new),
            required_policy: Arc::new(required_policy.into()),
            token_manager,
            signing_keys: None,
        }
    }

    /// Authenticates one request, returning the caller's identity.
    ///
    /// Distinguishes "no usable credential" from "authenticated but not
    /// permitted". Collapsing both into `None` made every policy failure a
    /// `401`, and the UI logs out on `401` — so a signed-in user without the
    /// administrator policy was silently ejected the moment any page fetched an
    /// admin-gated resource. The dashboard fetches one on load, so those users
    /// could not stay signed in at all.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<AdminIdentity, AdminRejection> {
        // 1. Bootstrap token, compared in constant time.
        if let Some(expected) = &self.bootstrap_token {
            if let Some(provided) = headers.get(ADMIN_TOKEN_HEADER).map(|v| v.as_bytes()) {
                if ct_bytes_equal(provided, expected) {
                    return Ok(AdminIdentity {
                        principal_id: "bootstrap-admin".to_string(),
                        tenant_id: None,
                        // The bootstrap token exists precisely to create the
                        // first superuser, before any superuser exists to do it.
                        superuser: true,
                    });
                }
            }
        }

        // 2. Bearer JWT carrying the administrator policy.
        let claims = self.bearer_claims(headers).await?;

        // A superuser is an administrator by definition: the claim already
        // grants cross-tenant access, so requiring a separate policy on top
        // would only mean a superuser could not administer the platform it has
        // authority over.
        if claims.superuser {
            return Ok(AdminIdentity {
                principal_id: claims.sub,
                tenant_id: Some(claims.tenant_id),
                superuser: true,
            });
        }

        if !claims
            .policies
            .iter()
            .any(|p| p == self.required_policy.as_str())
        {
            warn!(
                principal = %claims.sub,
                "token presented to api key management lacks the '{}' policy",
                self.required_policy
            );
            // Authenticated, just not permitted — 403, not 401. See the note on
            // this function.
            return Err(AdminRejection::Forbidden);
        }

        Ok(AdminIdentity {
            principal_id: claims.sub,
            tenant_id: Some(claims.tenant_id),
            // Carrying the administrator policy is not the same as being a
            // superuser: a platform administrator manages tenants, a superuser
            // reads across them. Escalating between the two must be deliberate.
            superuser: false,
        })
    }

    /// The caller's claims, if it is a superuser by its token's signed
    /// `superuser` claim. The bootstrap `X-Admin-Token` is not accepted: it
    /// names no one, and it sits in an environment variable.
    pub async fn superuser(&self, headers: &HeaderMap) -> Result<TokenClaims, AdminRejection> {
        let claims = self.bearer_claims(headers).await?;
        if !claims.superuser {
            warn!(principal = %claims.sub, "a superuser-only operation was refused");
            return Err(AdminRejection::Forbidden);
        }
        Ok(claims)
    }

    /// The verified claims of the request's Bearer token.
    async fn bearer_claims(&self, headers: &HeaderMap) -> Result<TokenClaims, AdminRejection> {
        let bearer = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(AdminRejection::Unauthenticated)?;

        // Try the per-tenant EdDSA path first, then the legacy shared HS256.
        //
        // This used to be HS256 only, which broke every Bearer-authorised admin
        // operation the moment issuance moved to per-tenant keys: the token was
        // valid, the policy was right, and it could not be decoded. Found by
        // logging into the UI and watching API-key management fail.
        let claims =
            crate::signing_keys::verify(&self.token_manager, self.signing_keys.as_ref(), bearer)
                .await
                .map_err(|_| AdminRejection::Unauthenticated)?;

        // Revocation (of the token or of its API key), and the deletion of the
        // token's tenant, are checked before the claims grant anything, so a
        // revoked token cannot mint keys. This gate verifies tokens itself
        // rather than going through `resolve_identity`, so it does not inherit
        // that function's revocation check and had none of its own: a revoked
        // administrator token could call POST /v1/api-keys, receive a working
        // key, and exchange it for clean tokens. Every Bearer path of this gate
        // comes through here. After the verify: the tenant and subject are claims.
        //
        // Fails closed. An unreachable revocation list denies the request,
        // because answering "not revoked" when the answer is unknown is exactly
        // how a revoked credential keeps working.
        match wslvault_core::auth::is_token_revoked(bearer, &claims.tenant_id, &claims.sub).await {
            Ok(false) => Ok(claims),
            Ok(true) => {
                warn!(
                    "a revoked token, or one of a deleted tenant, was presented to api key \
                     management"
                );
                Err(AdminRejection::Unauthenticated)
            }
            Err(e) => {
                error!(error = %e.0, "revocation lookup failed — denying");
                Err(AdminRejection::Unauthenticated)
            }
        }
    }
}

/// Why an admin-gated request was turned away.
///
/// The distinction is load-bearing for the UI, not cosmetic: `401` means "your
/// session is no good, sign in again" and the dashboard acts on it by logging
/// out, while `403` means "you are signed in, this is simply not yours".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRejection {
    /// No credential, or one that does not verify.
    Unauthenticated,
    /// A valid credential that does not carry the required policy.
    Forbidden,
}

/// Axum middleware enforcing [`AdminAuth`] on the key-management routes.
///
/// Inserts the resolved [`AdminIdentity`] into the request extensions on
/// success, so handlers never re-parse credentials. On failure it answers `401`
/// or `403` per [`AdminRejection`] — the two are not interchangeable, because
/// the UI treats `401` as "session is dead" and logs the user out.
pub async fn require_admin(
    State(auth): State<AdminAuth>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    match auth.authenticate(request.headers()).await {
        Ok(identity) => {
            request.extensions_mut().insert(identity);
            next.run(request).await
        }
        Err(AdminRejection::Unauthenticated) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "code": "admin_auth_required",
                "message": "api key management requires an administrator credential: \
                            a Bearer token carrying the administrator policy, or X-Admin-Token",
            })),
        )
            .into_response(),
        Err(AdminRejection::Forbidden) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "admin_policy_required",
                "message": "this account is signed in but does not carry the administrator \
                            policy required to manage tenants and API keys",
            })),
        )
            .into_response(),
    }
}

/// Determines which tenant a management request acts on.
///
/// A JWT caller is pinned to the tenant in its own claims — an `X-Tenant-Id`
/// header cannot widen that, which is what stops one tenant's administrator
/// from minting keys inside another. The bootstrap token is not tenant scoped,
/// so it must name the tenant on each request.
fn request_tenant(identity: &AdminIdentity, headers: &HeaderMap) -> Result<String, ApiKeyError> {
    if let Some(tenant) = &identity.tenant_id {
        return Ok(tenant.clone());
    }

    headers
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            ApiKeyError::MissingTenantId(
                "X-Tenant-Id header is required when authenticating with X-Admin-Token".to_string(),
            )
        })
}

// ---------------------------------------------------------------------------
// HTTP request / response wire types
// ---------------------------------------------------------------------------

/// Response body for list and single-key operations (no raw key exposed).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApiKeyMetadataResponse {
    pub id: Uuid,
    pub name: String,
    pub tenant_id: String,
    pub key_prefix: String,
    pub policies: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub rate_limit_per_minute: i32,
    /// Whether exchanging this key for a token requires an authenticator code.
    pub mfa_required: bool,
}

impl From<&ApiKeyRecord> for ApiKeyMetadataResponse {
    fn from(record: &ApiKeyRecord) -> Self {
        Self {
            id: record.id,
            name: record.name.clone(),
            tenant_id: record.tenant_id.clone(),
            key_prefix: record.key_prefix.clone(),
            policies: record.policies.clone(),
            path_prefixes: record.path_prefixes.clone(),
            created_by: record.created_by.clone(),
            created_at: record.created_at,
            expires_at: record.expires_at,
            last_used_at: record.last_used_at,
            rate_limit_per_minute: record.rate_limit_per_minute,
            mfa_required: record.mfa_required,
        }
    }
}

/// Request body for `POST /v1/auth/api-key`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ApiKeyAuthRequest {
    /// Raw API key string (format: `wslv_<base64url>`).
    pub api_key: String,
}

/// Response body from `POST /v1/auth/api-key`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApiKeyAuthResponse {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub tenant_id: String,
    pub policies: Vec<String>,
    /// Present when lease-manager accepted the token lease. Omitted when
    /// lease-manager is down (login still succeeds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

/// `POST /v1/api-keys` — create a new API key.
///
/// Requires an administrator credential (see [`AdminAuth`]) and a JSON body of
/// [`ApiKeyCreateRequest`].  `created_by` is taken from the authenticated
/// identity, never from a caller-supplied header, so it stands as audit
/// evidence.  A JWT caller may only mint keys inside its own tenant.
#[utoipa::path(
    post,
    path = "/v1/api-keys",
    params(
        ("authorization" = Option<String>, Header, description = "Bearer JWT carrying the administrator policy"),
        ("x-admin-token" = Option<String>, Header, description = "Bootstrap administrator token (alternative to the Bearer JWT)"),
    ),
    request_body = ApiKeyCreateRequest,
    responses(
        (status = 201, description = "API key created; raw key is shown only once", body = ApiKeyCreateResponse),
        (status = 401, description = "Missing or insufficient administrator credential"),
        (status = 404, description = "The named tenant does not exist"),
        (status = 409, description = "An active API key with this name already exists for the tenant"),
        (status = 500, description = "Internal error during key creation"),
    ),
    tag = "api-keys"
)]
pub async fn handle_create_api_key(
    State(state): State<ApiKeyState>,
    Extension(identity): Extension<AdminIdentity>,
    Json(mut payload): Json<ApiKeyCreateRequest>,
) -> impl IntoResponse {
    // The creator is whoever the admin gate authenticated, not a header the
    // caller controls — `created_by` is audit evidence and must not be forgeable.
    let created_by = identity.principal_id.clone();

    // Only a superuser mints a superuser. `is_superuser` used to be taken
    // straight from the request body, so any caller who reached this handler
    // could grant themselves cross-tenant access to every secret in the
    // deployment — one request, no further credential. Reproduced live: three
    // superuser keys minted from an ordinary tenant credential, in a tenant the
    // caller did not belong to.
    //
    // Checked here rather than in `AdminAuth` because it is an authorisation
    // decision about *this* request's payload, not about who the caller is.
    if payload.is_superuser && !identity.superuser {
        warn!(
            principal = %identity.principal_id,
            "refused an attempt to mint a superuser key without superuser authority"
        );
        return superuser_denied("only a superuser can create a superuser key");
    }

    // A JWT caller mints only inside its own tenant, whatever the body says.
    if let Some(tenant) = &identity.tenant_id {
        payload.tenant_id = tenant.clone();
    } else if payload.tenant_id.trim().is_empty() {
        return ApiKeyError::MissingTenantId(
            "tenant_id is required when authenticating with X-Admin-Token".to_string(),
        )
        .into_response();
    }

    match state.manager.create_key(payload, &created_by).await {
        Ok(response) => (StatusCode::CREATED, Json(response)).into_response(),
        Err(err) => {
            warn!(error = %err, "failed to create api key");
            err.into_response()
        }
    }
}

fn superuser_denied(message: &str) -> axum::response::Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "code": "superuser_grant_denied",
            "message": message,
        })),
    )
        .into_response()
}

/// Only a superuser rotates or revokes a superuser key, as only one creates
/// one. Rotation hands the caller the new raw key, and the enrolment routes
/// are authorised by that key alone: a platform administrator in the key's
/// tenant could rotate a superuser key, enrol an authenticator of their own on
/// the replacement and sign in as a superuser. Revoking is gated too, so a
/// tenant administrator cannot revoke the platform's superuser keys one by one.
/// It does not stop a platform administrator deleting the whole tenant
/// (`DELETE /v1/tenants/:id`), which disables its keys; #150 refuses that
/// while the tenant holds a live superuser key.
///
/// Fails closed: a failed lookup refuses the request. Returns whether the key
/// is a superuser key, for the caller's log line.
async fn superuser_key_gate(
    state: &ApiKeyState,
    identity: &AdminIdentity,
    key_id: Uuid,
    tenant_id: &str,
    action: &str,
) -> Result<bool, axum::response::Response> {
    let superuser_key = match state.manager.is_superuser_key(key_id, tenant_id).await {
        Ok(found) => found,
        Err(ApiKeyError::KeyNotFound) => return Err(ApiKeyError::KeyNotFound.into_response()),
        Err(err) => {
            error!(
                error = %err,
                key_id = %key_id,
                "could not tell whether the key is a superuser key; refusing to {action} it"
            );
            return Err(err.into_response());
        }
    };
    if superuser_key && !identity.superuser {
        warn!(
            principal = %identity.principal_id,
            key_id = %key_id,
            "refused an attempt to {action} a superuser key without superuser authority"
        );
        return Err(superuser_denied(&format!(
            "only a superuser can {action} a superuser key"
        )));
    }
    Ok(superuser_key)
}

/// Records who changed a key. Nothing else does: identity-service emits no
/// audit events, and a rotated key keeps its predecessor's `created_by`.
fn log_key_change(
    identity: &AdminIdentity,
    action: &str,
    key_id: Uuid,
    new_key_id: Option<Uuid>,
    tenant_id: &str,
    superuser_key: bool,
) {
    if superuser_key {
        warn!(
            principal = %identity.principal_id,
            principal_tenant = ?identity.tenant_id,
            key_id = %key_id,
            new_key_id = ?new_key_id,
            tenant_id = %tenant_id,
            "superuser api key {action}"
        );
    } else {
        info!(
            principal = %identity.principal_id,
            principal_tenant = ?identity.tenant_id,
            key_id = %key_id,
            new_key_id = ?new_key_id,
            tenant_id = %tenant_id,
            "api key {action}"
        );
    }
}

/// `GET /v1/api-keys` — list active API keys for a tenant.
///
/// Requires the `X-Tenant-Id` header to identify the tenant scope.
#[utoipa::path(
    get,
    path = "/v1/api-keys",
    params(
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    responses(
        (status = 200, description = "Active API keys for the tenant (key hashes never included)", body = Vec<ApiKeyMetadataResponse>),
        (status = 400, description = "Missing X-Tenant-Id header"),
        (status = 401, description = "Missing or insufficient administrator credential"),
    ),
    tag = "api-keys"
)]
pub async fn handle_list_api_keys(
    State(state): State<ApiKeyState>,
    Extension(identity): Extension<AdminIdentity>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let tenant_id = match request_tenant(&identity, &headers) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };

    match state.manager.list_keys(&tenant_id).await {
        Ok(keys) => {
            let body: Vec<ApiKeyMetadataResponse> =
                keys.iter().map(ApiKeyMetadataResponse::from).collect();
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(err) => {
            warn!(error = %err, tenant_id = %tenant_id, "failed to list api keys");
            err.into_response()
        }
    }
}

/// `DELETE /v1/api-keys/:id` — revoke an API key.
///
/// Requires the `X-Tenant-Id` header for cross-tenant isolation enforcement.
#[utoipa::path(
    delete,
    path = "/v1/api-keys/{id}",
    params(
        ("id" = String, Path, description = "UUID of the API key to revoke"),
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required for cross-tenant isolation)"),
    ),
    responses(
        (status = 204, description = "API key revoked (idempotent)"),
        (status = 400, description = "Invalid UUID or missing X-Tenant-Id header"),
        (status = 401, description = "Missing or insufficient administrator credential"),
        (status = 403, description = "A superuser key, and the caller is not a superuser"),
        (status = 404, description = "API key not found"),
    ),
    tag = "api-keys"
)]
pub async fn handle_revoke_api_key(
    State(state): State<ApiKeyState>,
    Extension(identity): Extension<AdminIdentity>,
    Path(id_str): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let key_id = match id_str.parse::<Uuid>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "code": "invalid_id",
                    "message": "api key id must be a valid UUID",
                })),
            )
                .into_response();
        }
    };

    let tenant_id = match request_tenant(&identity, &headers) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };

    let superuser_key =
        match superuser_key_gate(&state, &identity, key_id, &tenant_id, "revoke").await {
            Ok(superuser_key) => superuser_key,
            Err(refused) => return refused,
        };

    match state.manager.revoke_key(key_id, &tenant_id).await {
        Ok(()) => {
            log_key_change(
                &identity,
                "revoked",
                key_id,
                None,
                &tenant_id,
                superuser_key,
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => {
            warn!(error = %err, key_id = %key_id, "failed to revoke api key");
            err.into_response()
        }
    }
}

/// `POST /v1/api-keys/:id/rotate` — rotate an API key.
///
/// Revokes the current key and issues a replacement with the same configuration.
/// The new raw key is returned in the response body.
#[utoipa::path(
    post,
    path = "/v1/api-keys/{id}/rotate",
    params(
        ("id" = String, Path, description = "UUID of the API key to rotate"),
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    responses(
        (status = 200, description = "Old key revoked and new key issued; raw key shown once", body = ApiKeyCreateResponse),
        (status = 400, description = "Invalid UUID or missing X-Tenant-Id header"),
        (status = 401, description = "Missing or insufficient administrator credential"),
        (status = 403, description = "A superuser key, and the caller is not a superuser"),
        (status = 404, description = "API key not found"),
        (status = 409, description = "The key is already revoked (`key_revoked`), or its authenticator changed during the rotation (`enrolment_changed`)"),
        (status = 500, description = "The crypto-service refused the key's authenticator secret, or the store failed"),
        (status = 503, description = "The key has an authenticator, and the crypto-service is missing, sealed or unreachable"),
    ),
    tag = "api-keys"
)]
pub async fn handle_rotate_api_key(
    State(state): State<ApiKeyState>,
    Extension(identity): Extension<AdminIdentity>,
    Path(id_str): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let key_id = match id_str.parse::<Uuid>() {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "code": "invalid_id",
                    "message": "api key id must be a valid UUID",
                })),
            )
                .into_response();
        }
    };

    let tenant_id = match request_tenant(&identity, &headers) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };

    let superuser_key =
        match superuser_key_gate(&state, &identity, key_id, &tenant_id, "rotate").await {
            Ok(superuser_key) => superuser_key,
            Err(refused) => return refused,
        };

    match state
        .manager
        .rotate_key(key_id, &tenant_id, state.crypto.as_ref())
        .await
    {
        Ok(response) => {
            log_key_change(
                &identity,
                "rotated",
                key_id,
                Some(response.id),
                &tenant_id,
                superuser_key,
            );
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(err) => {
            warn!(error = %err, key_id = %key_id, "failed to rotate api key");
            let revoked = matches!(err, ApiKeyError::KeyRevoked);
            let mut resp = err.into_response();
            // Revoked or rotated by someone else: a conflict, not the admin's
            // own credential failing. The console signs out on any 401.
            if revoked {
                *resp.status_mut() = StatusCode::CONFLICT;
            }
            resp
        }
    }
}

/// Open a tenant scope for the MFA tables.
///
/// MFA rows belong to one key, which belongs to one tenant, so every operation
/// here is scoped — none of them takes the cross-tenant bypass. The tenant
/// arrives as a string from the claim or the challenge, so parsing it is part
/// of opening the scope rather than repeated at each call site.
///
/// # Committing
///
/// A scope that WRITES must be committed explicitly. Dropping one rolls it
/// back, and that is not a compile error — the confirm handler was written
/// without its commit and would have reported "confirmed" while silently
/// discarding the enrolment and leaving `mfa_required` false.
///
/// A read-only scope may simply be dropped, and two here are:
/// `second_factors` and the lookup in `handle_mfa_verify`.
async fn mfa_scope<'p>(
    pool: &'p wslvault_storage::pool::DbPool,
    tenant_id: &str,
) -> Result<wslvault_storage::tenant_scope::ScopedTx<'p>, String> {
    let uuid =
        Uuid::parse_str(tenant_id.trim()).map_err(|e| format!("tenant is not a UUID: {e}"))?;
    pool.begin_tenant(&TenantId(uuid))
        .await
        .map_err(|e| format!("could not open the tenant scope: {e}"))
}

/// The key's second factors: whether its authenticator is confirmed, and its
/// passkeys. Passkeys are listed whether or not they are enabled here: a key
/// that holds one is held to it, so switching passkeys off never turns its
/// login back into the API key alone.
async fn second_factors(
    state: &ApiKeyState,
    api_key_id: Uuid,
    tenant_id: &str,
) -> Result<(bool, Vec<webauthn_rs::prelude::Passkey>), String> {
    let Some(pool) = state.mfa_pool.as_ref() else {
        return Ok((false, Vec::new()));
    };
    let mut scope = mfa_scope(pool, tenant_id).await?;
    let totp = wslvault_storage::mfa_store::find(scope.conn(), api_key_id)
        .await
        .map_err(|e| e.to_string())?
        .is_some_and(|e| e.is_active());
    let tenant = Uuid::parse_str(tenant_id.trim()).map_err(|e| e.to_string())?;
    let stored = wslvault_storage::webauthn_store::list(scope.conn(), tenant, api_key_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok((totp, crate::passkeys::parse_passkeys(&stored)))
}

/// Whether the key holds a live passkey, enabled here or not. An
/// authenticator added by pasting the key is refused for such a key: the API
/// key alone would then reach a second factor that bypasses the passkey.
async fn holds_passkey(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
) -> Result<bool, wslvault_core::VaultError> {
    Ok(
        !wslvault_storage::webauthn_store::list(conn, tenant_id, api_key_id)
            .await?
            .is_empty(),
    )
}

fn passkey_holds_the_key() -> axum::response::Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "code": "passkey_enrolled",
            "message": "this key signs in with a passkey; an authenticator app cannot be added \
                        by pasting the key"
        })),
    )
        .into_response()
}

/// Mint the session for a key that has passed its login and its second
/// factor: the token, its lease, and the response. `method` names the
/// second factor, for the log.
pub(crate) async fn finish_login(
    state: &ApiKeyState,
    key_id: Uuid,
    tenant_id: &str,
    policies: Vec<String>,
    superuser: bool,
    method: &str,
) -> axum::response::Response {
    let subject = key_id.to_string();
    let (token, expires_at) =
        match issue_for_tenant(state, &subject, tenant_id, policies.clone(), superuser).await {
            Ok(pair) => pair,
            Err(err) => return err.into_response(),
        };
    if superuser {
        warn!(
            key_id = %key_id,
            method,
            "SUPERUSER token issued after MFA — grants cross-tenant access"
        );
    }
    info!(key_id = %key_id, method, "MFA accepted; token issued");

    let lease_id = crate::lease_client::try_create_token_lease(
        tenant_id,
        &subject,
        &token,
        API_KEY_JWT_TTL_SECONDS,
    )
    .await;

    (
        StatusCode::OK,
        Json(ApiKeyAuthResponse {
            token,
            expires_at,
            tenant_id: tenant_id.to_string(),
            policies,
            lease_id,
        }),
    )
        .into_response()
}

/// Mint an API-key session token, marked as one (`wslv_login`). See
/// [`crate::signing_keys::issue`].
pub(crate) async fn issue_for_tenant(
    state: &ApiKeyState,
    subject: &str,
    tenant_id: &str,
    policies: Vec<String>,
    superuser: bool,
) -> Result<(String, chrono::DateTime<chrono::Utc>), ApiKeyError> {
    crate::signing_keys::issue_as(
        &state.token_manager,
        state.signing_keys.as_ref(),
        subject,
        tenant_id,
        policies,
        API_KEY_JWT_TTL_SECONDS,
        superuser,
        Some(crate::token::API_KEY_LOGIN),
    )
    .await
    .map_err(|e| match e {
        // Answered like a deleted tenant's key at lookup (`find_by_hash`).
        crate::signing_keys::IssueError::TenantInactive => ApiKeyError::KeyNotFound,
        e => ApiKeyError::TokenIssuance(e),
    })
}

/// `POST /v1/auth/api-key` — exchange a raw API key for a short-lived JWT.
///
/// Accepts `{ "api_key": "wslv_..." }` and returns a JWT token that downstream
/// services can verify using the shared `VAULT_JWT_SECRET`.
#[utoipa::path(
    post,
    path = "/v1/auth/api-key",
    request_body = ApiKeyAuthRequest,
    responses(
        (status = 200, description = "JWT issued for the API key's tenant and policies", body = ApiKeyAuthResponse),
        (status = 400, description = "Malformed API key format"),
        (status = 401, description = "API key is expired or revoked"),
        (status = 404, description = "API key not found"),
        (status = 500, description = "JWT issuance failed"),
    ),
    tag = "auth"
)]
pub async fn handle_auth_api_key(
    State(state): State<ApiKeyState>,
    Json(payload): Json<ApiKeyAuthRequest>,
) -> impl IntoResponse {
    // Validate the key and retrieve its associated metadata.
    let validation_result = match state.manager.validate_key(&payload.api_key).await {
        Ok(result) => result,
        Err(err) => {
            warn!(error = %err, "api key authentication failed");
            return err.into_response();
        }
    };

    // A key marked `mfa_required` gets a challenge, not a token. The check is
    // per key so machine clients — ESO, CI, the SDKs — keep the one-step
    // exchange; a service account cannot read an authenticator app.
    if validation_result.mfa_required {
        match second_factors(
            &state,
            validation_result.key_id,
            &validation_result.tenant_id,
        )
        .await
        {
            Ok((totp, passkeys)) if totp || !passkeys.is_empty() => {
                let challenge = state
                    .challenges
                    .issue(crate::mfa::PendingChallenge {
                        api_key_id: validation_result.key_id,
                        tenant_id: validation_result.tenant_id.clone(),
                        expires_at: crate::mfa::challenge_expiry(),
                    })
                    .await;
                let mut methods = Vec::new();
                if totp {
                    methods.push("totp");
                }
                let mut options = None;
                if let Some(pk) = state.passkeys.as_ref().filter(|_| !passkeys.is_empty()) {
                    options = pk
                        .start_second_factor(&challenge, validation_result.key_id, &passkeys)
                        .await
                        .and_then(|o| serde_json::to_value(o).ok());
                    if options.is_some() {
                        methods.push("passkey");
                    }
                }
                if methods.is_empty() {
                    // Only passkeys, and none could be offered. Fail closed.
                    state.challenges.take(&challenge).await;
                    if let Some(pk) = state.passkeys.as_ref() {
                        pk.forget(&challenge).await;
                    }
                    let (code, message) = if state.passkeys.is_none() {
                        warn!(key_id = %validation_result.key_id,
                            "key signs in with a passkey, and passkeys are off here; refusing");
                        (
                            "passkeys_disabled",
                            "this key signs in with a passkey, and passkeys are turned off on \
                             this vault; ask an administrator",
                        )
                    } else {
                        (
                            "busy",
                            "could not start the passkey check; try again shortly",
                        )
                    };
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({ "code": code, "message": message })),
                    )
                        .into_response();
                }
                info!(
                    key_id = %validation_result.key_id,
                    methods = ?methods,
                    "api key accepted; awaiting the second factor"
                );
                return crate::mfa::challenge_response(challenge, methods, options);
            }
            Ok(_) => {
                // The key demands a second factor and none is enrolled. Fail
                // closed: issuing a token here would silently make the
                // requirement optional, which is the same as not having it.
                warn!(
                    key_id = %validation_result.key_id,
                    "key requires MFA but has no confirmed authenticator or passkey; refusing"
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "message": "this key requires an authenticator; \
                                    enrol one via /v1/auth/mfa/totp/enroll"
                    })),
                )
                    .into_response();
            }
            Err(e) => {
                error!(error = %e, "could not check MFA enrolment");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "message": "could not verify the second factor" })),
                )
                    .into_response();
            }
        }
    }

    // Issue a short-lived JWT using the key's UUID as the subject so that
    // downstream services can correlate the token back to the originating key.
    let subject = validation_result.key_id.to_string();
    let (token, expires_at) = match issue_for_tenant(
        &state,
        &subject,
        &validation_result.tenant_id,
        validation_result.policies.clone(),
        validation_result.is_superuser,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => return err.into_response(),
    };

    if validation_result.is_superuser {
        // A superuser token authorises across every tenant. It is the
        // highest-value credential in the system, so its issuance is never a
        // routine log line.
        warn!(
            key_id = %validation_result.key_id,
            home_tenant = %validation_result.tenant_id,
            "SUPERUSER token issued — this credential grants cross-tenant access"
        );
    }

    info!(
        key_id = %validation_result.key_id,
        tenant_id = %validation_result.tenant_id,
        superuser = validation_result.is_superuser,
        "api key exchanged for jwt"
    );

    let lease_id = crate::lease_client::try_create_token_lease(
        &validation_result.tenant_id,
        &subject,
        &token,
        API_KEY_JWT_TTL_SECONDS,
    )
    .await;

    (
        StatusCode::OK,
        Json(ApiKeyAuthResponse {
            token,
            expires_at,
            tenant_id: validation_result.tenant_id,
            policies: validation_result.policies,
            lease_id,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Router builder
// ---------------------------------------------------------------------------

/// `GET /v1/identity/.well-known/jwks.json` — public keys for token verification.
///
/// Serves every key a live token might carry, including ones rotating out, so a
/// rotation does not invalidate tokens already in flight.
pub async fn handle_jwks(State(state): State<ApiKeyState>) -> impl IntoResponse {
    let Some(signing_keys) = state.signing_keys.as_ref() else {
        // Empty rather than an error: a deployment still on the legacy shared
        // secret has no per-tenant public keys, and that is a valid state.
        return (StatusCode::OK, Json(serde_json::json!({ "keys": [] }))).into_response();
    };

    match signing_keys.jwks().await {
        Ok(jwks) => (StatusCode::OK, Json(jwks)).into_response(),
        Err(e) => {
            warn!(error = %e, "could not build the JWKS document");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "signing keys are unavailable" })),
            )
                .into_response()
        }
    }
}

/// `POST /v1/auth/mfa/totp` — complete a login with an authenticator code.
///
/// Accepts either a six-digit TOTP code or a single-use recovery code, so a
/// lost phone is a nuisance rather than a lockout.
pub async fn handle_mfa_verify(
    State(state): State<ApiKeyState>,
    Json(req): Json<crate::mfa::VerifyRequest>,
) -> impl IntoResponse {
    // Taking the challenge removes it, so it cannot be replayed even inside its
    // TTL. A failed code therefore costs a fresh login rather than allowing
    // unlimited guesses against one challenge — which is the rate limit.
    let Some(pending) = state.challenges.take(&req.challenge).await else {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "message": "challenge is unknown or expired" })),
        )
            .into_response();
    };
    if let Some(passkeys) = state.passkeys.as_ref() {
        passkeys.forget(&req.challenge).await;
    }

    let (Some(pool), Some(crypto)) = (state.mfa_pool.as_ref(), state.crypto.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "MFA is not configured" })),
        )
            .into_response();
    };

    let mut scope = match mfa_scope(pool, &pending.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the MFA lookup");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "MFA is temporarily unavailable" })),
            )
                .into_response();
        }
    };
    // The key as it is now, not as the login found it up to two minutes ago.
    // Before the code is checked, so a revoked (or rotated) key's challenge
    // spends no TOTP step and counts no wrong code. And the token carries the
    // key's current policies and superuser flag. A revocation that commits
    // after this read is caught where every token is checked: a token whose
    // `sub` names a revoked key is refused (`revocation_store::is_revoked`).
    // (`mfa_scope` has parsed the tenant; the nil id would match no key.)
    let tenant = Uuid::parse_str(pending.tenant_id.trim()).unwrap_or_default();
    let key = match api_key_store::find_by_id(scope.conn(), pending.api_key_id, tenant).await {
        Ok(Some(k)) if k.revoked_at.is_none() => k,
        Ok(_) => {
            warn!(key_id = %pending.api_key_id, "MFA refused: the key was revoked since the login");
            return ApiKeyError::KeyRevoked.into_response();
        }
        Err(e) => {
            error!(error = %e, "API key lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not verify the second factor" })),
            )
                .into_response();
        }
    };
    // Answered as the login answers an expired key (`validate_key`).
    if key.expires_at.is_some_and(|t| Utc::now() > t) {
        warn!(key_id = %pending.api_key_id, "MFA refused: the key expired since the login");
        return ApiKeyError::KeyExpired.into_response();
    }
    let enrolment = match wslvault_storage::mfa_store::find(scope.conn(), pending.api_key_id).await
    {
        Ok(Some(e)) if e.is_active() => e,
        Ok(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "message": "no confirmed authenticator for this key" })),
            )
                .into_response()
        }
        Err(e) => {
            error!(error = %e, "MFA lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not verify the second factor" })),
            )
                .into_response();
        }
    };
    // Only a read: give the connection back before verifying, which opens its
    // own scope and signs the token with a third. Holding them together let a
    // few concurrent MFA logins take every connection in identity's pool.
    drop(scope);

    let accepted = match verify_second_factor(pool, crypto, &enrolment, &pending, &req.code).await {
        Ok(v) => v,
        Err(e) => {
            error!(error = %e, "second factor verification failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not verify the second factor" })),
            )
                .into_response();
        }
    };

    match accepted {
        SecondFactor::Accepted => {}
        SecondFactor::Rejected => {
            warn!(
                key_id = %pending.api_key_id,
                tenant_id = %pending.tenant_id,
                "authenticator code rejected"
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "message": "invalid or already-used code" })),
            )
                .into_response();
        }
        SecondFactor::LockedOut(secs) => return mfa_locked_out(pending.api_key_id, secs),
    }

    finish_login(
        &state,
        pending.api_key_id,
        &pending.tenant_id,
        key.policies,
        key.is_superuser,
        "totp",
    )
    .await
}

/// 429 for a key locked out after too many wrong MFA codes, for `secs` more.
fn mfa_locked_out(api_key_id: Uuid, secs: i64) -> axum::response::Response {
    warn!(key_id = %api_key_id, secs, "MFA refused: key is locked out after repeated wrong codes");
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({
            "message": format!(
                "too many wrong codes for this key; try again in {}",
                wait_text(secs)
            )
        })),
    )
        .into_response()
}

/// `secs`, rounded up to whole minutes, or hours past 90 minutes.
fn wait_text(secs: i64) -> String {
    match (secs.max(1) + 59) / 60 {
        1 => "1 minute".to_string(),
        m if m <= 90 => format!("{m} minutes"),
        m => format!("{} hours", (m + 59) / 60),
    }
}

/// An enrolment re-read under its row lock, before any code is checked.
enum Relocked {
    Ready,
    /// For this many more seconds.
    LockedOut(i64),
    /// The same enrolment, confirmed since it was read: a double-submitted
    /// confirmation, whose other half won.
    ConfirmedMeanwhile,
    /// Replaced or removed since it was read: the secret unwrapped from that
    /// read is not the one to check a code against.
    Changed,
    /// The key was revoked since it was validated, by a rotation for one.
    KeyRevoked,
}

/// Lock `read`'s row (as the lockout check does, so guesses still queue) and
/// confirm it is unchanged. The crypto call happens between the read and this,
/// outside any transaction, so the row can move in between.
async fn relock(
    conn: &mut sqlx::PgConnection,
    read: &wslvault_storage::mfa_store::TotpEnrolment,
) -> Result<Relocked, wslvault_core::VaultError> {
    use wslvault_storage::mfa_store;
    // Takes the row lock, which a rotation also takes first: a rotation that
    // committed while this waited has revoked the key. Revoked is answered
    // before locked out: the key is gone either way.
    let locked_out =
        mfa_store::locked_out_for(conn, read.api_key_id, MFA_MAX_LOCKOUT_SECS.into()).await?;
    let key = api_key_store::find_by_id(conn, read.api_key_id, read.tenant_id).await?;
    if key.is_none_or(|k| k.revoked_at.is_some()) {
        return Ok(Relocked::KeyRevoked);
    }
    if let Some(secs) = locked_out {
        return Ok(Relocked::LockedOut(secs));
    }
    let now = mfa_store::find(conn, read.api_key_id).await?;
    Ok(match now {
        Some(n) if n.wrapped_secret == read.wrapped_secret => {
            if n.confirmed_at == read.confirmed_at {
                Relocked::Ready
            } else if read.confirmed_at.is_none() {
                Relocked::ConfirmedMeanwhile
            } else {
                Relocked::Changed
            }
        }
        _ => Relocked::Changed,
    })
}

fn already_confirmed() -> axum::response::Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({ "message": "this key's authenticator is already confirmed" })),
    )
        .into_response()
}

fn enrolment_changed() -> axum::response::Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "message": "this key's authenticator changed during the request; start again"
        })),
    )
        .into_response()
}

/// Wrong MFA codes allowed per key before it is locked out.
const MFA_MAX_FAILURES: i32 = 5;
/// How long the first lockout lasts. Each further wrong code doubles it.
const MFA_LOCKOUT_SECS: i32 = 15 * 60;
/// The longest lockout: one guess a day. The lock reaches every region (055),
/// but when it ends each region takes one guess before it hears of another's.
const MFA_MAX_LOCKOUT_SECS: i32 = 24 * 60 * 60;

/// Count a wrong code against the key, under the lockout schedule. Every
/// path that checks a code (login, enrolment confirm, recovery-code reissue)
/// counts through here, so they cannot drift apart.
async fn count_wrong_code(
    conn: &mut sqlx::PgConnection,
    api_key_id: Uuid,
) -> Result<(), wslvault_core::VaultError> {
    wslvault_storage::mfa_store::record_failed_code(
        conn,
        api_key_id,
        MFA_MAX_FAILURES,
        MFA_LOCKOUT_SECS,
        MFA_MAX_LOCKOUT_SECS,
    )
    .await
}

/// Outcome of checking a second factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondFactor {
    Accepted,
    Rejected,
    /// Too many wrong codes; refused without looking at this one, for this
    /// many more seconds.
    LockedOut(i64),
}

/// Check a TOTP code, falling back to a recovery code, under the per-key
/// lockout. The caller must commit `conn` on every outcome, rejection included,
/// or the failure is not counted.
///
/// TOTP first: a recovery code is the expensive path and burns a code, so it
/// should only be reached when the normal factor genuinely was not supplied.
async fn prove_second_factor(
    conn: &mut sqlx::PgConnection,
    api_key_id: Uuid,
    secret: &str,
    code: &str,
) -> Result<SecondFactor, String> {
    use wslvault_storage::mfa_store;

    if let Some(secs) = mfa_store::locked_out_for(conn, api_key_id, MFA_MAX_LOCKOUT_SECS.into())
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(SecondFactor::LockedOut(secs));
    }

    let now = chrono::Utc::now().timestamp();
    let ok = if let Some(step) = crate::mfa::verify_code(secret, code, now) {
        // Replay defence lives in the UPDATE, not here: two requests presenting
        // the same code would otherwise both pass this check before either
        // wrote. See `try_consume_step`.
        let ok = mfa_store::try_consume_step(conn, api_key_id, step)
            .await
            .map_err(|e| e.to_string())?;
        if !ok {
            info!(key_id = %api_key_id, "TOTP code was valid but already used for its step");
        }
        ok
    } else {
        // Every hash this code could legitimately be stored under — see
        // `mfa::recovery_code_hash_candidates` for why there is more than one.
        let candidates = crate::mfa::recovery_code_hash_candidates(code);
        let ok = mfa_store::consume_recovery_code(conn, api_key_id, &candidates)
            .await
            .map_err(|e| e.to_string())?;
        if !ok {
            // The code is never logged, and neither is a hash of it: a hash of
            // a 16-character secret from a known alphabet is the secret.
            info!(
                key_id = %api_key_id,
                "not a valid TOTP code, and no recovery code for THIS key matched it — a code \
                 issued for a different key is the usual cause"
            );
        }
        ok
    };

    if ok {
        mfa_store::clear_failed_codes(conn, api_key_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(SecondFactor::Accepted)
    } else {
        count_wrong_code(conn, api_key_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(SecondFactor::Rejected)
    }
}

/// Unwrap the key's TOTP secret and check `code` against it.
async fn verify_second_factor(
    pool: &wslvault_storage::pool::DbPool,
    crypto: &crate::crypto_client::CryptoClient,
    enrolment: &wslvault_storage::mfa_store::TotpEnrolment,
    pending: &crate::mfa::PendingChallenge,
    code: &str,
) -> Result<SecondFactor, String> {
    let secret_bytes = crypto
        .unwrap(
            enrolment.tenant_id.to_string(),
            &enrolment.wrapped_secret,
            totp_aad(pending.api_key_id),
        )
        .await?;
    let secret = String::from_utf8(secret_bytes)
        .map_err(|_| "stored TOTP secret is not valid UTF-8".to_string())?;

    // Its own scope, committed here: a wrong code's count must stick even
    // though the login then fails.
    let mut scope = mfa_scope(pool, &pending.tenant_id).await?;
    let verdict = prove_second_factor(scope.conn(), pending.api_key_id, &secret, code).await?;
    scope.commit().await.map_err(|e| e.to_string())?;
    Ok(verdict)
}

/// AAD binding a wrapped TOTP secret to the key it protects.
fn totp_aad(api_key_id: Uuid) -> Vec<u8> {
    format!("wslvault:mfa:totp:{api_key_id}").into_bytes()
}

/// Request body for enrolment and confirmation.
#[derive(Debug, Deserialize)]
pub struct MfaEnrollRequest {
    /// The API key being enrolled. Proving possession of it is what authorises
    /// enrolment — the same credential the second factor will protect.
    pub api_key: String,
}

#[derive(Debug, Deserialize)]
pub struct MfaConfirmRequest {
    pub api_key: String,
    /// A code generated from the secret just issued, proving the authenticator
    /// was set up correctly before it becomes required.
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct MfaEnrollResponse {
    /// Base32 secret, for manual entry.
    pub secret: String,
    /// `otpauth://` URI to render as a QR code.
    pub otpauth_uri: String,
    /// Single-use fallbacks. Shown once; only hashes are stored.
    pub recovery_codes: Vec<String>,
    pub warning: String,
}

/// `POST /v1/auth/mfa/totp/enroll` — begin enrolment for an API key.
///
/// Authorised by presenting the key itself. Enrolment does not take effect
/// until confirmed, so a half-finished attempt cannot lock anyone out.
pub async fn handle_mfa_enroll(
    State(state): State<ApiKeyState>,
    Json(req): Json<MfaEnrollRequest>,
) -> impl IntoResponse {
    let validated = match state.manager.validate_key(&req.api_key).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };

    // Refused before anything is made. Confirm checks again, under the key's
    // row lock, for a passkey added while this enrolment is pending.
    if let Some(pool) = state.mfa_pool.as_ref() {
        let held = async {
            let tenant = Uuid::parse_str(validated.tenant_id.trim()).map_err(|e| e.to_string())?;
            let mut scope = mfa_scope(pool, &validated.tenant_id).await?;
            holds_passkey(scope.conn(), tenant, validated.key_id)
                .await
                .map_err(|e| e.to_string())
        }
        .await;
        match held {
            Ok(false) => {}
            Ok(true) => return passkey_holds_the_key(),
            Err(e) => {
                error!(error = %e, "could not read the key's passkeys");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "message": "MFA is temporarily unavailable" })),
                )
                    .into_response();
            }
        }
    }

    let (Some(pool), Some(crypto)) = (state.mfa_pool.as_ref(), state.crypto.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "MFA is not configured" })),
        )
            .into_response();
    };

    let tenant_uuid = match Uuid::parse_str(&validated.tenant_id) {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "message": format!("tenant is not a UUID: {e}") })),
            )
                .into_response()
        }
    };

    let secret = match crate::mfa::generate_secret() {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "TOTP secret generation failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "could not generate a secret" })),
            )
                .into_response();
        }
    };

    // Wrapped before storage, so the second factor sits under the root KEK like
    // every other piece of key material and a database dump does not yield it.
    let wrapped = match crypto
        .wrap(
            validated.tenant_id.clone(),
            secret.as_bytes(),
            totp_aad(validated.key_id),
        )
        .await
    {
        Ok(w) => w,
        Err(e) => {
            error!(error = %e, "could not wrap the TOTP secret");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": format!("could not store the secret: {e}") })),
            )
                .into_response();
        }
    };

    let mut scope = match mfa_scope(pool, &validated.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the MFA enrolment");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "MFA is temporarily unavailable" })),
            )
                .into_response();
        }
    };

    if let Err(e) = wslvault_storage::mfa_store::upsert_pending(
        scope.conn(),
        validated.key_id,
        tenant_uuid,
        &wrapped,
    )
    .await
    {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "message": e.to_string() })),
        )
            .into_response();
    }

    let codes = match crate::mfa::generate_recovery_codes(8) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "recovery code generation failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "could not generate recovery codes" })),
            )
                .into_response();
        }
    };
    let hashes: Vec<String> = codes.iter().map(|(_, h)| h.clone()).collect();
    if let Err(e) = wslvault_storage::mfa_store::replace_recovery_codes(
        scope.conn(),
        validated.key_id,
        tenant_uuid,
        &hashes,
    )
    .await
    {
        error!(error = %e, "could not store recovery codes");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not store recovery codes" })),
        )
            .into_response();
    }

    // Both writes commit together: an enrolment without its recovery codes
    // would leave the holder one lost phone away from a dead account.
    if let Err(e) = scope.commit().await {
        error!(error = %e, "could not commit the MFA enrolment");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not store the enrolment" })),
        )
            .into_response();
    }

    info!(key_id = %validated.key_id, "TOTP enrolment started; awaiting confirmation");

    (
        StatusCode::OK,
        Json(MfaEnrollResponse {
            otpauth_uri: crate::mfa::otpauth_uri(
                &secret,
                &validated.key_id.to_string(),
                "WSLVault",
            ),
            secret,
            recovery_codes: codes.into_iter().map(|(c, _)| c).collect(),
            warning: "Scan the QR code, then confirm with a generated code. Recovery codes are \
                      shown once and stored only as hashes: keep them somewhere you can reach \
                      without this vault."
                .to_string(),
        }),
    )
        .into_response()
}

/// `POST /v1/auth/mfa/totp/confirm` — prove the authenticator works.
///
/// Until this succeeds the enrolment is inert: it neither satisfies a login
/// challenge nor blocks one.
pub async fn handle_mfa_confirm(
    State(state): State<ApiKeyState>,
    Json(req): Json<MfaConfirmRequest>,
) -> impl IntoResponse {
    let validated = match state.manager.validate_key(&req.api_key).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };

    let (Some(pool), Some(crypto)) = (state.mfa_pool.as_ref(), state.crypto.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "MFA is not configured" })),
        )
            .into_response();
    };

    let mut scope = match mfa_scope(pool, &validated.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the MFA lookup");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "MFA is temporarily unavailable" })),
            )
                .into_response();
        }
    };
    let enrolment = match wslvault_storage::mfa_store::find(scope.conn(), validated.key_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "message": "no enrolment in progress" })),
            )
                .into_response()
        }
        Err(e) => {
            error!(error = %e, "MFA lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not read the enrolment" })),
            )
                .into_response();
        }
    };

    // A confirmed authenticator is not re-confirmed: it would rewind the replay
    // defence and turn this endpoint into a code checker for a live factor.
    if enrolment.is_active() {
        return already_confirmed();
    }
    // Not held across the crypto call: a few slow unwraps took every
    // connection in identity's pool. Reopened below.
    drop(scope);

    let secret = match crypto
        .unwrap(
            enrolment.tenant_id.to_string(),
            &enrolment.wrapped_secret,
            totp_aad(validated.key_id),
        )
        .await
        .map(String::from_utf8)
    {
        Ok(Ok(s)) => s,
        _ => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not read the enrolment secret" })),
            )
                .into_response()
        }
    };

    let unavailable = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not confirm the enrolment" })),
        )
            .into_response()
    };
    let mut scope = match mfa_scope(pool, &validated.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the MFA confirmation");
            return unavailable();
        }
    };
    // Same lockout as login. Without it this endpoint was an unlimited code
    // oracle for anyone holding the API key.
    match relock(scope.conn(), &enrolment).await {
        Ok(Relocked::Ready) => {}
        Ok(Relocked::LockedOut(secs)) => return mfa_locked_out(validated.key_id, secs),
        Ok(Relocked::ConfirmedMeanwhile) => return already_confirmed(),
        Ok(Relocked::Changed) => return enrolment_changed(),
        Ok(Relocked::KeyRevoked) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => {
            error!(error = %e, "could not read the MFA lockout");
            return unavailable();
        }
    }
    // A passkey added since the enrolment began (here, or by a peer while
    // passkeys are off here). The key's row first, as adding a passkey takes
    // it first: one in flight is seen, or waits for this.
    let held = async {
        let key = enrolment.api_key_id;
        if wslvault_storage::webauthn_store::lock_key(scope.conn(), key, enrolment.tenant_id)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        holds_passkey(scope.conn(), enrolment.tenant_id, key)
            .await
            .map(Some)
    }
    .await;
    match held {
        Ok(Some(false)) => {}
        Ok(Some(true)) => return passkey_holds_the_key(),
        Ok(None) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => {
            error!(error = %e, "could not read the key's passkeys");
            return unavailable();
        }
    }

    let now = chrono::Utc::now().timestamp();
    let Some(step) = crate::mfa::verify_code(&secret, &req.code, now) else {
        // Committed so the failure counts even though the request fails.
        let recorded = count_wrong_code(scope.conn(), validated.key_id).await;
        if let Err(e) = recorded {
            error!(error = %e, "could not record the failed MFA code");
            return unavailable();
        }
        if let Err(e) = scope.commit().await {
            error!(error = %e, "could not commit the failed MFA code");
            return unavailable();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "message": "that code does not match the enrolment" })),
        )
            .into_response();
    };

    let confirmed = async {
        wslvault_storage::mfa_store::confirm(
            scope.conn(),
            validated.key_id,
            &enrolment.wrapped_secret,
            step,
        )
        .await?;
        wslvault_storage::mfa_store::clear_failed_codes(scope.conn(), validated.key_id).await
    }
    .await;
    match confirmed {
        Ok(()) => {}
        // Revoked after `relock`, by a plain revoke: it takes no enrolment lock.
        Err(wslvault_core::VaultError::ValidationError { ref field, .. }) if field == "api_key" => {
            return ApiKeyError::KeyRevoked.into_response()
        }
        Err(e) => {
            error!(error = %e, "could not confirm the enrolment");
            return unavailable();
        }
    }

    // Without this the ScopedTx rolls back on drop and the confirmation is
    // silently discarded: the caller is told "confirmed" while the enrolment
    // stays pending and mfa_required stays false. Dropping a transaction is not
    // a compile error, so this is the one line the type system cannot enforce.
    if let Err(e) = scope.commit().await {
        error!(error = %e, "could not commit the MFA confirmation");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not confirm the enrolment" })),
        )
            .into_response();
    }

    info!(key_id = %validated.key_id, "TOTP enrolment confirmed");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "confirmed": true,
            "message": "authenticator confirmed; it is now required for this key"
        })),
    )
        .into_response()
}

/// `GET /v1/auth/mfa/totp/status` — is the calling key already enrolled?
///
/// The console could not answer this. The MFA page offered "Set up
/// authenticator" unconditionally, to everyone, including keys that finished
/// enrolling weeks ago — because enrolment is authorised by a pasted key rather
/// than by the session, so the page had nothing to check. A user who had
/// already configured MFA was shown the setup form and reasonably concluded
/// something had gone wrong.
///
/// Answered for the caller's *own* key, taken from the verified token's
/// subject, which is the api_key_id the token was issued for. There is
/// deliberately no way to ask about somebody else's key: enrolment state says
/// whether an account has a second factor, and whether its backstop is running
/// low, which is reconnaissance rather than something a peer needs.
pub async fn handle_mfa_status(
    State(state): State<ApiKeyState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let identity = match wslvault_core::auth::resolve_identity(&headers).await {
        Ok(i) => i,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "message": e.to_string() })),
            )
                .into_response()
        }
    };

    let Ok(key_id) = Uuid::parse_str(&identity.principal_id) else {
        // A bootstrap or gateway principal is not an API key, so it has no
        // enrolment to report. Not an error: the page simply has nothing to
        // show, and saying so beats a 500.
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "enrolled": false, "confirmed": false })),
        )
            .into_response();
    };

    let Some(pool) = state.mfa_pool.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "MFA is not configured" })),
        )
            .into_response();
    };

    let mut scope = match mfa_scope(pool, &identity.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the MFA lookup");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "MFA is temporarily unavailable" })),
            )
                .into_response();
        }
    };

    let enrolment = match wslvault_storage::mfa_store::find(scope.conn(), key_id).await {
        Ok(e) => e,
        Err(e) => {
            error!(error = %e, "MFA lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not read the enrolment" })),
            )
                .into_response();
        }
    };

    let confirmed_at = enrolment.as_ref().and_then(|e| e.confirmed_at);
    let (total, unused) = if confirmed_at.is_some() {
        wslvault_storage::mfa_store::count_recovery_codes(scope.conn(), key_id)
            .await
            .unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    // Counted whether or not passkeys are on here: a key that holds one is
    // held to it (see `second_factors`).
    let listed = match Uuid::parse_str(identity.tenant_id.trim()) {
        Ok(tenant) => wslvault_storage::webauthn_store::list(scope.conn(), tenant, key_id).await,
        Err(e) => Err(wslvault_core::VaultError::Internal {
            reason: format!("tenant is not a UUID: {e}"),
        }),
    };
    let passkeys = match listed {
        Ok(list) => list.len(),
        Err(e) => {
            error!(error = %e, "passkey lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not read the passkeys" })),
            )
                .into_response();
        }
    };

    // Read-only; dropping rolls back nothing there was to write.
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "enrolled": enrolment.is_some(),
            "confirmed": confirmed_at.is_some(),
            "confirmed_at": confirmed_at,
            "recovery_codes_total": total,
            "recovery_codes_remaining": unused,
            "passkeys_enabled": state.passkeys.is_some(),
            "passkeys": passkeys,
        })),
    )
        .into_response()
}

/// `POST /v1/auth/mfa/totp/recovery-codes` — issue a fresh set.
///
/// ## Why this has to exist
///
/// Recovery codes were only ever minted during enrolment, and enrolment
/// refuses to run twice: `upsert_pending` updates only
/// `WHERE confirmed_at IS NULL`. So once eight codes were spent — or simply
/// lost, which is likelier — the holder had no route to more. Their key still
/// worked, their authenticator still worked, and the backstop for losing the
/// authenticator was gone with no way to restore it short of an operator
/// editing the database.
///
/// ## Why it is not a bypass
///
/// It demands the second factor it is replacing: a current TOTP code, or one
/// of the remaining recovery codes. Presenting the API key alone is not
/// enough, because the API key is the *first* factor — accepting it here would
/// let anyone holding a leaked key mint themselves a permanent way past MFA.
///
/// A recovery code spent proving identity here is consumed like any other, so
/// this cannot be used to farm codes from a single one indefinitely: each pass
/// costs the code it used.
///
/// The old set is replaced, not extended. Codes the holder can no longer
/// account for — the reason most people ask for new ones — must stop working,
/// and `replace_recovery_codes` deletes before it inserts.
pub async fn handle_mfa_recovery_codes(
    State(state): State<ApiKeyState>,
    Json(req): Json<MfaConfirmRequest>,
) -> impl IntoResponse {
    let validated = match state.manager.validate_key(&req.api_key).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };

    let (Some(pool), Some(crypto)) = (state.mfa_pool.as_ref(), state.crypto.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "MFA is not configured" })),
        )
            .into_response();
    };

    let tenant_uuid = match Uuid::parse_str(&validated.tenant_id) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "malformed tenant on this key" })),
            )
                .into_response()
        }
    };

    let mut scope = match mfa_scope(pool, &validated.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the MFA lookup");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "MFA is temporarily unavailable" })),
            )
                .into_response();
        }
    };

    let enrolment = match wslvault_storage::mfa_store::find(scope.conn(), validated.key_id).await {
        Ok(Some(e)) if e.confirmed_at.is_some() => e,
        Ok(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "message": "this key has no confirmed authenticator, so it has no recovery \
                                codes to replace"
                })),
            )
                .into_response()
        }
        Err(e) => {
            error!(error = %e, "MFA lookup failed");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not read the enrolment" })),
            )
                .into_response();
        }
    };
    // Not held across the crypto call: a few slow unwraps took every
    // connection in identity's pool. Reopened below.
    drop(scope);

    let secret = match crypto
        .unwrap(
            enrolment.tenant_id.to_string(),
            &enrolment.wrapped_secret,
            totp_aad(validated.key_id),
        )
        .await
        .map(String::from_utf8)
    {
        Ok(Ok(s)) => s,
        _ => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "message": "could not read the enrolment secret" })),
            )
                .into_response()
        }
    };

    let unavailable = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not verify the code" })),
        )
            .into_response()
    };
    let mut scope = match mfa_scope(pool, &validated.tenant_id).await {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not scope the recovery code reissue");
            return unavailable();
        }
    };
    match relock(scope.conn(), &enrolment).await {
        Ok(Relocked::Ready) => {}
        Ok(Relocked::LockedOut(secs)) => return mfa_locked_out(validated.key_id, secs),
        Ok(Relocked::ConfirmedMeanwhile | Relocked::Changed) => return enrolment_changed(),
        Ok(Relocked::KeyRevoked) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => {
            error!(error = %e, "could not read the MFA lockout");
            return unavailable();
        }
    }

    // Prove the second factor. TOTP first, then a recovery code, exactly as at
    // sign-in — and consuming whichever was used, so neither can be replayed.
    let verdict =
        match prove_second_factor(scope.conn(), validated.key_id, &secret, &req.code).await {
            Ok(v) => v,
            Err(e) => {
                error!(error = %e, "could not verify the code");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "message": "could not verify the code" })),
                )
                    .into_response();
            }
        };

    match verdict {
        SecondFactor::Accepted => {}
        SecondFactor::LockedOut(secs) => return mfa_locked_out(validated.key_id, secs),
        SecondFactor::Rejected => {
            // Commit so the failure counts toward the lockout. A code that
            // could not be counted is not answered as merely wrong.
            if let Err(e) = scope.commit().await {
                error!(error = %e, "could not commit the failed MFA code");
                return unavailable();
            }
            warn!(
                key_id = %validated.key_id,
                "refused to reissue recovery codes: second factor not proved"
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "message": "that code was not accepted — supply a current code from your \
                                authenticator app, or one of your remaining recovery codes"
                })),
            )
                .into_response();
        }
    }

    let codes = match crate::mfa::generate_recovery_codes(8) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "recovery code generation failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": "could not generate recovery codes" })),
            )
                .into_response();
        }
    };
    let hashes: Vec<String> = codes.iter().map(|(_, h)| h.clone()).collect();
    if let Err(e) = wslvault_storage::mfa_store::replace_recovery_codes(
        scope.conn(),
        validated.key_id,
        tenant_uuid,
        &hashes,
    )
    .await
    {
        error!(error = %e, "could not store the new recovery codes");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not store the new recovery codes" })),
        )
            .into_response();
    }

    // Consuming the proof and replacing the set commit together. Rolled back
    // separately, the holder could be shown eight codes that were never stored
    // — and told the old ones no longer work.
    if let Err(e) = scope.commit().await {
        error!(error = %e, "could not commit the reissued recovery codes");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "could not store the new recovery codes" })),
        )
            .into_response();
    }

    warn!(
        key_id = %validated.key_id,
        "recovery codes reissued — every previous code is now invalid"
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "recovery_codes": codes.into_iter().map(|(c, _)| c).collect::<Vec<_>>(),
            "warning": "These replace your previous codes, which no longer work. Shown once and \
                        stored only as hashes: keep them somewhere you can reach without this \
                        vault, and without the phone they stand in for.",
        })),
    )
        .into_response()
}

/// Builds an [`axum::Router`] containing all API-key routes.
///
/// The four management routes sit behind [`require_admin`]; `/v1/auth/api-key`
/// deliberately does not, because it *is* the login endpoint — its credential
/// is the API key in the request body.
///
/// Mount alongside other service routers at startup:
/// ```no_run
/// let app = health::router()
///     .merge(tenant_handlers::router(tenant_store))
///     .merge(api_keys::router(api_key_state, admin_auth));
/// ```
pub fn router(state: ApiKeyState, admin_auth: AdminAuth) -> Router {
    let management = Router::new()
        .route(
            "/v1/api-keys",
            post(handle_create_api_key).get(handle_list_api_keys),
        )
        .route("/v1/api-keys/:id", delete(handle_revoke_api_key))
        .route("/v1/api-keys/:id/rotate", post(handle_rotate_api_key))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            admin_auth,
            require_admin,
        ));

    let exchange = Router::new()
        .route("/v1/auth/api-key", post(handle_auth_api_key))
        // Public on purpose: it serves public keys. Verifiers need it without
        // holding a credential, and a public key confers no ability to sign.
        .route("/v1/identity/.well-known/jwks.json", get(handle_jwks))
        // Second-factor routes. Not token-authenticated on purpose: possession
        // of the API key authorises them, and the whole point is that a token
        // has not been issued yet.
        .route("/v1/auth/mfa/totp", post(handle_mfa_verify))
        .route("/v1/auth/mfa/totp/enroll", post(handle_mfa_enroll))
        .route("/v1/auth/mfa/totp/confirm", post(handle_mfa_confirm))
        // Reissue: authorised by the second factor it replaces, not by a
        // session token — a key whose codes are gone still needs to reach this.
        .route(
            "/v1/auth/mfa/totp/recovery-codes",
            post(handle_mfa_recovery_codes),
        )
        // Status is about the caller's own key, so it is the one MFA route
        // authorised by the session token rather than by a pasted key.
        .route("/v1/auth/mfa/totp/status", get(handle_mfa_status))
        // Passkeys (404 unless configured). Signing in, and the passkey as a
        // login's second factor, are authorised by the passkey itself; the
        // rest by the session token, as status is.
        .route(
            "/v1/auth/passkey/challenge",
            post(crate::passkeys::handle_sign_in_start),
        )
        .route(
            "/v1/auth/passkey",
            get(crate::passkeys::handle_available).post(crate::passkeys::handle_sign_in),
        )
        .route(
            "/v1/auth/mfa/passkey",
            post(crate::passkeys::handle_mfa_passkey),
        )
        .route(
            "/v1/auth/passkeys",
            get(crate::passkeys::handle_list).post(crate::passkeys::handle_register_finish),
        )
        .route(
            "/v1/auth/passkeys/registration",
            post(crate::passkeys::handle_register_start),
        )
        .route(
            "/v1/auth/passkeys/:id",
            patch(crate::passkeys::handle_rename).delete(crate::passkeys::handle_remove),
        )
        .with_state(state);

    management.merge(exchange)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    fn make_token_manager() -> TokenManager {
        TokenManager::new(b"test-secret-that-is-at-least-32-bytes-long!!")
    }

    fn make_state() -> ApiKeyState {
        ApiKeyState {
            signing_keys: None,
            mfa_pool: None,
            crypto: None,
            challenges: crate::mfa::ChallengeStore::new(),
            passkeys: None,
            manager: ApiKeyManager::new(),
            token_manager: make_token_manager(),
        }
    }

    /// Bootstrap credential used by the HTTP tests.
    const TEST_ADMIN_TOKEN: &str = "test-bootstrap-admin-token";

    fn make_admin_auth() -> AdminAuth {
        AdminAuth::new(
            make_token_manager(),
            Some(TEST_ADMIN_TOKEN.as_bytes().to_vec()),
            "admin",
        )
    }

    /// Builds the full router with the admin gate active.
    fn make_app() -> Router {
        router(make_state(), make_admin_auth())
    }

    // -----------------------------------------------------------------------
    // Key generation / hashing
    // -----------------------------------------------------------------------

    #[test]
    fn generated_key_has_correct_prefix() {
        let key = ApiKeyManager::generate_key();
        assert!(
            key.starts_with(RAW_KEY_PREFIX),
            "key should start with '{RAW_KEY_PREFIX}', got: {key}"
        );
    }

    #[test]
    fn generated_key_has_sufficient_entropy() {
        let key = ApiKeyManager::generate_key();
        let random_part = key.strip_prefix(RAW_KEY_PREFIX).unwrap();
        // 32 bytes base64url-encoded = ceil(32*4/3) = 43 characters.
        assert!(
            random_part.len() >= 40,
            "random portion should be at least 40 chars, got: {}",
            random_part.len()
        );
    }

    #[test]
    fn hash_key_is_deterministic() {
        let hash1 = ApiKeyManager::hash_key("wslv_test_key");
        let hash2 = ApiKeyManager::hash_key("wslv_test_key");
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn hash_key_differs_for_different_keys() {
        let hash1 = ApiKeyManager::hash_key("wslv_key_one");
        let hash2 = ApiKeyManager::hash_key("wslv_key_two");
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn parse_key_random_portion_rejects_missing_prefix() {
        assert!(ApiKeyManager::parse_key_random_portion("noprefix_abc").is_err());
    }

    #[test]
    fn parse_key_random_portion_rejects_prefix_only() {
        assert!(ApiKeyManager::parse_key_random_portion("wslv_").is_err());
    }

    // -----------------------------------------------------------------------
    // Create
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn create_key_returns_raw_key_once() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "ci-bot".into(),
            tenant_id: "tenant-1".into(),
            policies: Some(vec!["read".into()]),
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let response = mgr.create_key(req, "operator").await.unwrap();

        assert!(response.key.starts_with(RAW_KEY_PREFIX));
        assert_eq!(response.name, "ci-bot");
        assert_eq!(response.tenant_id, "tenant-1");
        assert_eq!(response.policies, vec!["read"]);
        assert_eq!(response.key_prefix.len(), KEY_PREFIX_DISPLAY_LEN);
    }

    #[tokio::test]
    async fn create_key_rejects_duplicate_name_within_tenant() {
        let mgr = ApiKeyManager::new();
        let make_req = || ApiKeyCreateRequest {
            name: "dup-key".into(),
            tenant_id: "tenant-dup".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        mgr.create_key(make_req(), "op").await.unwrap();
        let err = mgr.create_key(make_req(), "op").await.unwrap_err();
        assert!(matches!(err, ApiKeyError::DuplicateName(_)));
    }

    #[tokio::test]
    async fn create_key_allows_same_name_across_tenants() {
        let mgr = ApiKeyManager::new();
        let req1 = ApiKeyCreateRequest {
            name: "deploy-key".into(),
            tenant_id: "tenant-a".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let req2 = ApiKeyCreateRequest {
            name: "deploy-key".into(),
            tenant_id: "tenant-b".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        assert!(mgr.create_key(req1, "op").await.is_ok());
        assert!(mgr.create_key(req2, "op").await.is_ok());
    }

    // -----------------------------------------------------------------------
    // Validate
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn validate_key_succeeds_for_valid_key() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "valid-key".into(),
            tenant_id: "tenant-v".into(),
            policies: Some(vec!["read".into(), "write".into()]),
            path_prefixes: Some(vec!["secret/data/".into()]),
            expires_in_seconds: None,
            rate_limit_per_minute: Some(120),
            is_superuser: false,
            mfa_required: false,
        };
        let create_resp = mgr.create_key(req, "op").await.unwrap();

        let validation = mgr.validate_key(&create_resp.key).await.unwrap();
        assert_eq!(validation.tenant_id, "tenant-v");
        assert_eq!(validation.policies, vec!["read", "write"]);
        assert_eq!(validation.path_prefixes, vec!["secret/data/"]);
        assert_eq!(validation.rate_limit_per_minute, 120);
    }

    #[tokio::test]
    async fn validate_key_rejects_unknown_key() {
        let mgr = ApiKeyManager::new();
        let err = mgr
            .validate_key("wslv_unknownkeyunknownkeyunknownkey1234")
            .await
            .unwrap_err();
        assert!(matches!(err, ApiKeyError::KeyNotFound));
    }

    #[tokio::test]
    async fn validate_key_rejects_revoked_key() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "revoke-me".into(),
            tenant_id: "tenant-r".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let resp = mgr.create_key(req, "op").await.unwrap();
        mgr.revoke_key(resp.id, "tenant-r").await.unwrap();

        let err = mgr.validate_key(&resp.key).await.unwrap_err();
        assert!(matches!(err, ApiKeyError::KeyRevoked));
    }

    #[tokio::test]
    async fn validate_key_rejects_expired_key() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "expire-me".into(),
            tenant_id: "tenant-e".into(),
            policies: None,
            path_prefixes: None,
            // Negative TTL: the key is created already-expired.
            expires_in_seconds: Some(-1),
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let resp = mgr.create_key(req, "op").await.unwrap();

        let err = mgr.validate_key(&resp.key).await.unwrap_err();
        assert!(matches!(err, ApiKeyError::KeyExpired));
    }

    #[tokio::test]
    async fn validate_key_rejects_invalid_format() {
        let mgr = ApiKeyManager::new();
        let err = mgr.validate_key("not-a-wslv-key").await.unwrap_err();
        assert!(matches!(err, ApiKeyError::InvalidKeyFormat));
    }

    // -----------------------------------------------------------------------
    // Revoke
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn revoke_key_cross_tenant_is_rejected() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "cross-tenant-key".into(),
            tenant_id: "tenant-owner".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let resp = mgr.create_key(req, "op").await.unwrap();

        // Attempt to revoke with wrong tenant id.
        let err = mgr
            .revoke_key(resp.id, "tenant-attacker")
            .await
            .unwrap_err();
        assert!(matches!(err, ApiKeyError::KeyNotFound));
    }

    // -----------------------------------------------------------------------
    // List
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn list_keys_excludes_revoked_and_other_tenants() {
        let mgr = ApiKeyManager::new();

        // Create two keys for tenant-a, one for tenant-b.
        for name in ["key-1", "key-2"] {
            let req = ApiKeyCreateRequest {
                name: name.into(),
                tenant_id: "tenant-a".into(),
                policies: None,
                path_prefixes: None,
                expires_in_seconds: None,
                rate_limit_per_minute: None,
                is_superuser: false,
                mfa_required: false,
            };
            mgr.create_key(req, "op").await.unwrap();
        }
        let req_b = ApiKeyCreateRequest {
            name: "key-b".into(),
            tenant_id: "tenant-b".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let resp_b = mgr.create_key(req_b, "op").await.unwrap();

        // Revoke one tenant-a key.
        let all_a = mgr.list_keys("tenant-a").await.unwrap();
        mgr.revoke_key(all_a[0].id, "tenant-a").await.unwrap();

        let active_a = mgr.list_keys("tenant-a").await.unwrap();
        assert_eq!(
            active_a.len(),
            1,
            "only 1 active key should remain for tenant-a"
        );

        let active_b = mgr.list_keys("tenant-b").await.unwrap();
        assert_eq!(active_b.len(), 1);
        assert_eq!(active_b[0].id, resp_b.id);
    }

    #[tokio::test]
    async fn list_keys_does_not_expose_key_hash() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "hash-guard-key".into(),
            tenant_id: "tenant-hg".into(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        mgr.create_key(req, "op").await.unwrap();

        let keys = mgr.list_keys("tenant-hg").await.unwrap();
        assert_eq!(keys.len(), 1);
        assert!(
            keys[0].key_hash.is_empty(),
            "list_keys must not expose the SHA-256 hash"
        );
    }

    // -----------------------------------------------------------------------
    // Rotate
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn rotate_key_issues_new_key_and_revokes_old() {
        let mgr = ApiKeyManager::new();
        let req = ApiKeyCreateRequest {
            name: "rotate-me".into(),
            tenant_id: "tenant-rot".into(),
            policies: Some(vec!["admin".into()]),
            path_prefixes: Some(vec!["secret/".into()]),
            expires_in_seconds: None,
            rate_limit_per_minute: Some(30),
            is_superuser: false,
            mfa_required: false,
        };
        let old_resp = mgr.create_key(req, "op").await.unwrap();
        let old_id = old_resp.id;

        let new_resp = mgr.rotate_key(old_id, "tenant-rot", None).await.unwrap();

        // New key should differ from the old one.
        assert_ne!(new_resp.id, old_id);
        assert_ne!(new_resp.key, old_resp.key);

        // New key inherits the same configuration.
        assert_eq!(new_resp.name, "rotate-me");
        assert_eq!(new_resp.policies, vec!["admin"]);
        assert_eq!(new_resp.path_prefixes, vec!["secret/"]);

        // Old key should now be revoked.
        let err = mgr.validate_key(&old_resp.key).await.unwrap_err();
        assert!(matches!(err, ApiKeyError::KeyRevoked));

        // New key should be valid.
        let validation = mgr.validate_key(&new_resp.key).await.unwrap();
        assert_eq!(validation.tenant_id, "tenant-rot");
    }

    // -----------------------------------------------------------------------
    // HTTP integration tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn http_create_api_key_returns_201() {
        let app = make_app();
        let body = serde_json::json!({
            "name": "http-test-key",
            "tenant_id": "http-tenant",
            "policies": ["read"]
        });
        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header(ADMIN_TOKEN_HEADER, TEST_ADMIN_TOKEN)
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn http_list_api_keys_requires_tenant_header() {
        let app = make_app();
        let req = Request::builder()
            .method("GET")
            .uri("/v1/api-keys")
            .header(ADMIN_TOKEN_HEADER, TEST_ADMIN_TOKEN)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn http_auth_api_key_returns_jwt() {
        let state = make_state();
        // Pre-create a key directly via the manager.
        let req = ApiKeyCreateRequest {
            name: "auth-test-key".into(),
            tenant_id: "auth-tenant".into(),
            policies: Some(vec!["read".into()]),
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        };
        let create_resp = state.manager.create_key(req, "op").await.unwrap();

        let app = router(state, make_admin_auth());
        let body = serde_json::json!({ "api_key": create_resp.key });
        let req = Request::builder()
            .method("POST")
            .uri("/v1/auth/api-key")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // -----------------------------------------------------------------------
    // Administrative authentication on the management routes
    // -----------------------------------------------------------------------

    /// Body helper: creates a key-creation request for `tenant`.
    fn create_body(name: &str, tenant: &str) -> String {
        serde_json::to_string(&serde_json::json!({
            "name": name,
            "tenant_id": tenant,
            "policies": ["read"],
        }))
        .unwrap()
    }

    /// A platform administrator is not a superuser.
    ///
    /// `is_superuser` came straight off the request body with no check, so any
    /// caller who could reach key management could grant themselves
    /// cross-tenant access to every secret in the deployment. Reproduced
    /// against a running instance before this guard existed: three superuser
    /// keys minted from an ordinary tenant credential.
    #[tokio::test]
    async fn a_non_superuser_cannot_mint_a_superuser_key() {
        let app = make_app();
        // The gate's own policy, so the request reaches the superuser check.
        // It used to carry DEFAULT_ADMIN_POLICY, which this gate does not
        // require, and passed on the gate's 403 without ever testing it.
        let (token, _) = make_token_manager()
            .issue_token("admin-1", "tenant-x", vec!["admin".to_string()], 3600)
            .unwrap();

        let body = serde_json::to_string(&serde_json::json!({
            "name": "escalate",
            "tenant_id": "tenant-x",
            "policies": ["read"],
            "is_superuser": true,
            "mfa_required": true,
        }))
        .unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "carrying the administrator policy must not confer the ability to \
             mint cross-tenant superuser keys"
        );
        // The superuser check, not the admin gate's own 403.
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "superuser_grant_denied");
    }

    /// The bootstrap token may, because that is how the first one exists.
    #[tokio::test]
    async fn the_bootstrap_token_may_mint_a_superuser_key() {
        let app = make_app();
        let body = serde_json::to_string(&serde_json::json!({
            "name": "first-superuser",
            "tenant_id": "tenant-x",
            "policies": ["root"],
            "is_superuser": true,
            "mfa_required": true,
        }))
        .unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header(ADMIN_TOKEN_HEADER, TEST_ADMIN_TOKEN)
            .body(Body::from(body))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "the bootstrap path must remain able to create the first superuser, \
             or a fresh deployment has no way to get one"
        );
    }

    /// A platform administrator in a superuser key's tenant used to be able to
    /// rotate it, receive the new raw key, enrol their own authenticator on it
    /// and sign in as a superuser. Now only a superuser rotates or revokes one.
    #[tokio::test]
    async fn only_a_superuser_rotates_or_revokes_a_superuser_key() {
        let state = make_state();
        let key = |name: &str, superuser: bool| ApiKeyCreateRequest {
            name: name.into(),
            tenant_id: "tenant-x".into(),
            policies: Some(vec!["read".into()]),
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: superuser,
            mfa_required: superuser,
        };
        let root = state
            .manager
            .create_key(key("root", true), "op")
            .await
            .unwrap();
        let plain = state
            .manager
            .create_key(key("plain", false), "op")
            .await
            .unwrap();
        let app = router(state.clone(), make_admin_auth());
        let (admin, _) = make_token_manager()
            .issue_token("admin-1", "tenant-x", vec!["admin".to_string()], 3600)
            .unwrap();
        let call = |method: &str, uri: String| {
            let app = app.clone();
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::empty())
                .unwrap();
            async move { app.oneshot(req).await.unwrap() }
        };

        // A platform administrator is refused both, and the key still works.
        for (method, uri) in [
            ("POST", format!("/v1/api-keys/{}/rotate", root.id)),
            ("DELETE", format!("/v1/api-keys/{}", root.id)),
        ] {
            let resp = call(method, uri).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method}");
            let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], "superuser_grant_denied");
        }
        assert!(state.manager.validate_key(&root.key).await.is_ok());

        // It still rotates and revokes an ordinary key.
        let resp = call("POST", format!("/v1/api-keys/{}/rotate", plain.id)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let rotated: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let resp = call(
            "DELETE",
            format!("/v1/api-keys/{}", rotated["id"].as_str().unwrap()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        // A superuser rotates one. (A superuser's JWT is EdDSA only, so the
        // identity the gate would resolve from it is passed directly.)
        let superuser = AdminIdentity {
            principal_id: "root-1".into(),
            tenant_id: Some("tenant-x".into()),
            superuser: true,
        };
        let resp = handle_rotate_api_key(
            State(state.clone()),
            Extension(superuser),
            Path(root.id.to_string()),
            HeaderMap::new(),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let rotated: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let new_root = state
            .manager
            .validate_key(rotated["key"].as_str().unwrap())
            .await
            .unwrap();
        assert!(new_root.is_superuser);

        // So does the bootstrap token, which creates superusers too.
        let req = Request::builder()
            .method("DELETE")
            .uri(format!("/v1/api-keys/{}", rotated["id"].as_str().unwrap()))
            .header(ADMIN_TOKEN_HEADER, TEST_ADMIN_TOKEN)
            .header("x-tenant-id", "tenant-x")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    /// A lookup that fails refuses the request: the gate fails closed.
    #[tokio::test]
    async fn the_superuser_gate_fails_closed() {
        let unreachable = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
            .unwrap();
        let mut state = make_state();
        state.manager = ApiKeyManager::with_pool(DbPool::from_pool(unreachable));
        let admin = AdminIdentity {
            principal_id: "admin-1".into(),
            tenant_id: None,
            superuser: false,
        };
        let tenant = Uuid::now_v7().to_string();
        let refused = superuser_key_gate(&state, &admin, Uuid::now_v7(), &tenant, "rotate")
            .await
            .expect_err("a failed lookup refuses");
        assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// The gate's lookup against Postgres. A revoked superuser key still
    /// counts: rotating it would mint a live one. Needs DATABASE_URL.
    #[tokio::test]
    async fn the_gate_finds_superuser_keys_in_postgres() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let (tenant, other) = (Uuid::now_v7(), Uuid::now_v7());
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        for id in [tenant, other] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'gate test', 'shared', 'test')",
            )
            .bind(id)
            .bind(format!("gate-{id}"))
            .execute(setup.conn())
            .await
            .unwrap();
        }
        setup.commit().await.unwrap();

        let mgr = ApiKeyManager::with_pool(pool.clone());
        let key = |name: &str, superuser: bool| ApiKeyCreateRequest {
            name: name.into(),
            tenant_id: tenant.to_string(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: superuser,
            mfa_required: superuser,
        };
        let root = mgr.create_key(key("root", true), "op").await.unwrap();
        let plain = mgr.create_key(key("plain", false), "op").await.unwrap();
        mgr.revoke_key(root.id, &tenant.to_string()).await.unwrap();

        assert!(mgr
            .is_superuser_key(root.id, &tenant.to_string())
            .await
            .unwrap());
        assert!(!mgr
            .is_superuser_key(plain.id, &tenant.to_string())
            .await
            .unwrap());
        assert!(matches!(
            mgr.is_superuser_key(root.id, &other.to_string()).await,
            Err(ApiKeyError::KeyNotFound)
        ));

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = ANY($1)",
            "DELETE FROM system.tenants WHERE id = ANY($1)",
        ] {
            sqlx::query(sql)
                .bind(vec![tenant, other])
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    #[tokio::test]
    async fn create_without_any_credential_is_rejected() {
        let app = make_app();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .body(Body::from(create_body("no-cred", "t")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "minting a key must not be possible without an administrator credential"
        );
    }

    #[tokio::test]
    async fn create_with_wrong_bootstrap_token_is_rejected() {
        let app = make_app();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header(ADMIN_TOKEN_HEADER, "not-the-token")
            .body(Body::from(create_body("wrong-cred", "t")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn create_with_bootstrap_token_prefix_is_rejected() {
        // A truncated token must not authenticate: the comparison is over the
        // whole value, not a prefix.
        let app = make_app();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header(
                ADMIN_TOKEN_HEADER,
                &TEST_ADMIN_TOKEN[..TEST_ADMIN_TOKEN.len() - 1],
            )
            .body(Body::from(create_body("prefix-cred", "t")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn create_with_jwt_lacking_admin_policy_is_rejected() {
        let app = make_app();
        let (token, _) = make_token_manager()
            .issue_token("user-1", "tenant-x", vec!["read".into()], 3600)
            .unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(create_body("non-admin", "tenant-x")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a valid token without the admin policy must not mint keys — and the \
             refusal must be 403, not 401. This asserted 401 until the UI was found \
             to treat 401 as 'session is dead' and log the user out, which ejected \
             every non-administrator the moment the dashboard fetched an admin-gated \
             resource on load."
        );
    }

    #[tokio::test]
    async fn create_with_admin_jwt_succeeds() {
        let app = make_app();
        let (token, _) = make_token_manager()
            .issue_token("admin-1", "tenant-x", vec!["admin".into()], 3600)
            .unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(create_body("admin-made", "tenant-x")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn expired_admin_jwt_is_rejected() {
        let app = make_app();
        let (token, _) = make_token_manager()
            .issue_token("admin-1", "tenant-x", vec!["admin".into()], -1)
            .unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(create_body("expired-admin", "tenant-x")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_jwt_cannot_mint_into_another_tenant() {
        let state = make_state();
        let app = router(state.clone(), make_admin_auth());
        let (token, _) = make_token_manager()
            .issue_token("admin-1", "tenant-own", vec!["admin".into()], 3600)
            .unwrap();

        // Ask for a key in "tenant-victim" while holding a "tenant-own" token.
        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(create_body("cross-tenant", "tenant-victim")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed["tenant_id"], "tenant-own",
            "the token's tenant must win over the request body"
        );

        // And nothing landed in the tenant the body named.
        assert!(
            state
                .manager
                .list_keys("tenant-victim")
                .await
                .unwrap()
                .is_empty(),
            "no key may be created in a tenant the caller does not hold"
        );
    }

    #[tokio::test]
    async fn created_by_records_the_authenticated_principal() {
        let state = make_state();
        let app = router(state.clone(), make_admin_auth());
        let (token, _) = make_token_manager()
            .issue_token("admin-jane", "tenant-cb", vec!["admin".into()], 3600)
            .unwrap();

        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            // A forged principal header must not be believed.
            .header("x-principal-id", "somebody-else")
            .body(Body::from(create_body("audit-key", "tenant-cb")))
            .unwrap();
        assert_eq!(
            app.oneshot(req).await.unwrap().status(),
            StatusCode::CREATED
        );

        let keys = state.manager.list_keys("tenant-cb").await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].created_by, "admin-jane",
            "created_by must come from the authenticated identity, not a header"
        );
    }

    #[tokio::test]
    async fn revoke_and_rotate_require_admin() {
        for (method, uri) in [
            (
                "DELETE",
                "/v1/api-keys/019f5b59-385c-7f61-b073-8a1ae402cf4c",
            ),
            (
                "POST",
                "/v1/api-keys/019f5b59-385c-7f61-b073-8a1ae402cf4c/rotate",
            ),
        ] {
            let app = make_app();
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header("x-tenant-id", "t")
                .body(Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {uri} must require an administrator credential"
            );
        }
    }

    #[tokio::test]
    async fn listing_requires_admin() {
        let app = make_app();
        let req = Request::builder()
            .method("GET")
            .uri("/v1/api-keys")
            .header("x-tenant-id", "t")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn key_exchange_stays_open_without_admin_credential() {
        // /v1/auth/api-key is the login endpoint: its credential is the API key
        // in the body, so the admin gate must not apply to it.
        let state = make_state();
        let created = state
            .manager
            .create_key(
                ApiKeyCreateRequest {
                    name: "login-key".into(),
                    tenant_id: "tenant-login".into(),
                    policies: Some(vec!["read".into()]),
                    path_prefixes: None,
                    expires_in_seconds: None,
                    rate_limit_per_minute: None,
                    is_superuser: false,
                    mfa_required: false,
                },
                "op",
            )
            .await
            .unwrap();

        let app = router(state, make_admin_auth());
        let req = Request::builder()
            .method("POST")
            .uri("/v1/auth/api-key")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "api_key": created.key }).to_string(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bootstrap_path_is_unavailable_when_no_token_is_configured() {
        // With VAULT_ADMIN_TOKEN unset there is no bootstrap credential at all,
        // so an X-Admin-Token header must never authenticate.
        let app = router(
            make_state(),
            AdminAuth::new(make_token_manager(), None, "admin"),
        );
        let req = Request::builder()
            .method("POST")
            .uri("/v1/api-keys")
            .header("content-type", "application/json")
            .header(ADMIN_TOKEN_HEADER, "")
            .body(Body::from(create_body("no-bootstrap", "t")))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn http_auth_invalid_api_key_returns_401() {
        let app = make_app();
        let body = serde_json::json!({ "api_key": "wslv_invalidkeyinvalidkeyinvalidkey00000" });
        let req = Request::builder()
            .method("POST")
            .uri("/v1/auth/api-key")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(&body).unwrap()))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        // KeyNotFound maps to 404, which is intentionally opaque to attackers.
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// A tenant administrator is not a platform administrator.
    ///
    /// The default required policy used to be `"admin"` — the single most
    /// likely name a tenant gives its own admin policy — and carrying it grants
    /// authority over every tenant in the deployment. Any tenant that created
    /// an `admin` policy for its own users was silently handing them the estate.
    #[tokio::test]
    async fn a_tenants_own_admin_policy_is_not_platform_administration() {
        let tm = TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!");
        let auth = AdminAuth::new(tm.clone(), None, DEFAULT_ADMIN_POLICY);

        // A perfectly ordinary tenant user whose policy happens to be "admin".
        let (token, _) = tm
            .issue_token("user-1", "some-tenant", vec!["admin".into()], 3600)
            .expect("issue");

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );

        assert!(
            matches!(
                auth.authenticate(&headers).await,
                Err(AdminRejection::Forbidden)
            ),
            "a tenant-scoped 'admin' policy must not confer platform administration, \
             and the refusal must be Forbidden — Unauthenticated would make the UI \
             log this perfectly valid session out"
        );
    }

    /// No credential at all is a different answer from the wrong one.
    #[tokio::test]
    async fn a_missing_credential_is_unauthenticated_not_forbidden() {
        let tm = TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!");
        let auth = AdminAuth::new(tm, None, DEFAULT_ADMIN_POLICY);

        assert!(matches!(
            auth.authenticate(&HeaderMap::new()).await,
            Err(AdminRejection::Unauthenticated)
        ));
    }

    /// The namespaced policy confers it only from a per-tenant key. Under the
    /// shared secret, which every service holds, it is a forgery.
    #[tokio::test]
    async fn a_shared_secret_platform_admin_token_is_refused() {
        let tm = TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!");
        let auth = AdminAuth::new(tm.clone(), None, DEFAULT_ADMIN_POLICY);

        let (token, _) = tm
            .issue_token(
                "ops-1",
                "some-tenant",
                vec![DEFAULT_ADMIN_POLICY.to_string()],
                3600,
            )
            .expect("issue");

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );

        assert!(matches!(
            auth.authenticate(&headers).await,
            Err(AdminRejection::Unauthenticated)
        ));
    }

    /// The gate asks the revocation checker about the token's own tenant and
    /// subject, so a deleted tenant's administrator, or a revoked key's, cannot
    /// mint keys with a token it still holds. A lookup that fails refuses the
    /// token too.
    #[tokio::test]
    async fn the_gate_refuses_a_deleted_tenants_token() {
        crate::api_keys::test_revocation::install();
        crate::api_keys::test_revocation::REVOKED
            .lock()
            .unwrap()
            .push("revoked-admin-key".into());

        let tm = TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!");
        let auth = AdminAuth::new(tm.clone(), None, "ops:admin");
        let mut outcomes = Vec::new();
        for tenant in [
            crate::api_keys::test_revocation::DELETED_TENANT,
            "live-tenant",
            crate::api_keys::test_revocation::UNREACHABLE_TENANT,
        ] {
            // One subject for all: a checker asked about it treats them alike.
            let (token, _) = tm
                .issue_token("deleted-tenant", tenant, vec!["ops:admin".into()], 3600)
                .expect("issue");
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            outcomes.push(auth.authenticate(&headers).await);
        }

        assert!(matches!(outcomes[0], Err(AdminRejection::Unauthenticated)));
        assert!(outcomes[1].is_ok());
        assert!(
            matches!(outcomes[2], Err(AdminRejection::Unauthenticated)),
            "fails closed"
        );

        let (token, _) = tm
            .issue_token(
                "revoked-admin-key",
                "live-tenant",
                vec!["ops:admin".into()],
                3600,
            )
            .expect("issue");
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        assert!(
            matches!(
                auth.authenticate(&headers).await,
                Err(AdminRejection::Unauthenticated)
            ),
            "a revoked key's token"
        );
    }
}

/// The process-wide revocation checker for this crate's tests. It can be
/// installed only once per process, so every test that needs one installs
/// this one, whichever runs first. It refuses tokens, and subjects, in
/// [`REVOKED`] and every token of [`DELETED_TENANT`], fails for [`UNREACHABLE_TENANT`] as a lookup
/// that cannot reach the database would, and passes everything else, so no
/// other test notices it.
#[cfg(test)]
pub(crate) mod test_revocation {
    pub(crate) static REVOKED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    pub(crate) const DELETED_TENANT: &str = "deleted-tenant";
    pub(crate) const UNREACHABLE_TENANT: &str = "unreachable-tenant";

    struct Checker;

    #[async_trait::async_trait]
    impl wslvault_core::auth::TokenRevocation for Checker {
        async fn is_revoked(
            &self,
            token: &str,
            tenant_id: &str,
            principal_id: &str,
        ) -> Result<bool, wslvault_core::auth::AuthFailure> {
            if tenant_id == UNREACHABLE_TENANT {
                return Err(wslvault_core::auth::AuthFailure("unreachable".into()));
            }
            let revoked = REVOKED.lock().unwrap();
            Ok(tenant_id == DELETED_TENANT
                || revoked.iter().any(|t| t == token || t == principal_id))
        }
    }

    pub(crate) fn install() {
        wslvault_core::auth::set_token_revocation(std::sync::Arc::new(Checker));
    }
}

#[cfg(test)]
mod lockout_message_tests {
    /// The 429 says how long the lock really has left, now that it is not
    /// always 15 minutes.
    #[test]
    fn the_wait_is_rounded_up() {
        for (secs, text) in [
            (0, "1 minute"),
            (59, "1 minute"),
            (900, "15 minutes"),
            (901, "16 minutes"),
            (3600, "60 minutes"),
            (5400, "90 minutes"),
            (5401, "2 hours"),
            (57_600, "16 hours"),
            (86_400, "24 hours"),
        ] {
            assert_eq!(super::wait_text(secs), text, "{secs}s");
        }
    }
}

#[cfg(test)]
mod rotation_tests {
    use super::*;
    use wslvault_storage::mfa_store;

    fn state_with(
        pool: &DbPool,
        crypto: Option<crate::crypto_client::CryptoClient>,
    ) -> ApiKeyState {
        ApiKeyState {
            signing_keys: None,
            mfa_pool: Some(pool.clone()),
            crypto,
            challenges: crate::mfa::ChallengeStore::new(),
            passkeys: None,
            manager: ApiKeyManager::with_pool(pool.clone()),
            token_manager: TokenManager::new(b"test-secret-that-is-at-least-32-bytes-long!!"),
        }
    }

    /// `POST /v1/api-keys/:id/rotate`, as the superuser `tenant`'s keys need.
    async fn rotate_route(
        state: &ApiKeyState,
        tenant: Uuid,
        key: Uuid,
    ) -> (StatusCode, serde_json::Value) {
        let superuser = AdminIdentity {
            principal_id: "root-1".into(),
            tenant_id: Some(tenant.to_string()),
            superuser: true,
        };
        let resp = handle_rotate_api_key(
            State(state.clone()),
            Extension(superuser),
            Path(key.to_string()),
            HeaderMap::new(),
        )
        .await
        .into_response();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    fn key_request(tenant: Uuid, name: &str, superuser: bool) -> ApiKeyCreateRequest {
        ApiKeyCreateRequest {
            name: name.into(),
            tenant_id: tenant.to_string(),
            policies: Some(vec!["read".into()]),
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: superuser,
            mfa_required: superuser,
        }
    }

    /// Rotation is one transaction, and moves the old key's authenticator,
    /// recovery codes and lockout to the new key. Needs Postgres; skipped when
    /// DATABASE_URL is unset.
    #[tokio::test]
    async fn rotation_keeps_the_authenticator_and_is_atomic() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'rotation test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("rotation-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let tid = TenantId(tenant);
        let scope_of = || pool.begin_tenant(&tid);

        let crypto = crate::crypto_client::fake().await;
        let state = state_with(&pool, Some(crypto.clone()));
        let mgr = state.manager.clone();
        // A superuser key, so the rotation must also keep `is_superuser`.
        let old = mgr
            .create_key(key_request(tenant, "ci", true), "op")
            .await
            .unwrap();

        // Enrolled as the routes do it: the secret wrapped for this key,
        // confirmed at an earlier step, recovery codes (one spent), a wrong
        // code then a correct one, and locked out by five wrong codes.
        let secret = crate::mfa::generate_secret().unwrap();
        let wrapped = crypto
            .wrap(tenant.to_string(), secret.as_bytes(), totp_aad(old.id))
            .await
            .unwrap();
        let codes = crate::mfa::generate_recovery_codes(2).unwrap();
        let now = Utc::now().timestamp();
        let used_step = crate::mfa::step_at(now) - 10;
        let mut scope = scope_of().await.unwrap();
        mfa_store::upsert_pending(scope.conn(), old.id, tenant, &wrapped)
            .await
            .unwrap();
        mfa_store::confirm(scope.conn(), old.id, &wrapped, used_step)
            .await
            .unwrap();
        let hashes: Vec<String> = codes.iter().map(|(_, hash)| hash.clone()).collect();
        mfa_store::replace_recovery_codes(scope.conn(), old.id, tenant, &hashes)
            .await
            .unwrap();
        assert!(
            mfa_store::consume_recovery_code(scope.conn(), old.id, &hashes[1..])
                .await
                .unwrap()
        );
        count_wrong_code(scope.conn(), old.id).await.unwrap();
        mfa_store::clear_failed_codes(scope.conn(), old.id)
            .await
            .unwrap();
        for _ in 0..5 {
            count_wrong_code(scope.conn(), old.id).await.unwrap();
        }
        let enrolled = mfa_store::find(scope.conn(), old.id)
            .await
            .unwrap()
            .unwrap();
        scope.commit().await.unwrap();

        // A failure after the new key is inserted rolls the revocation back
        // with it: the old key keeps working and the new one never existed.
        let (_, doomed) = ApiKeyManager::mint_row(tenant, "ci", vec![], "op", true);
        let failed = ApiKeyManager::replace_in_db(
            &pool,
            old.id,
            &doomed,
            Some(("not the stored secret".into(), "x".into())),
        )
        .await;
        let Err(changed) = failed else {
            panic!("a stale enrolment was carried")
        };
        assert!(
            matches!(changed, ApiKeyError::EnrolmentChanged),
            "{changed}"
        );
        assert_eq!(changed.into_response().status(), StatusCode::CONFLICT);
        assert!(
            mgr.validate_key(&old.key).await.is_ok(),
            "old key still works"
        );
        let mut scope = scope_of().await.unwrap();
        let ghost = api_key_store::find_by_id(scope.conn(), doomed.id, tenant)
            .await
            .unwrap();
        scope.commit().await.unwrap();
        assert!(ghost.is_none(), "the failed rotation left no new key");

        // Without a working crypto-service, 503 and the old key stays live.
        for down in [
            None,
            Some(crate::crypto_client::CryptoClient::new(
                "http://127.0.0.1:1",
            )),
        ] {
            let (status, body) = rotate_route(&state_with(&pool, down), tenant, old.id).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["code"], "crypto_unavailable");
        }
        assert!(mgr.validate_key(&old.key).await.is_ok());

        // A secret the crypto-service refuses to unwrap (here: wrapped for
        // another key) is not a 503, which would invite a retry: 500.
        let broken = mgr
            .create_key(key_request(tenant, "broken", false), "op")
            .await
            .unwrap();
        let mut scope = scope_of().await.unwrap();
        mfa_store::upsert_pending(scope.conn(), broken.id, tenant, &wrapped)
            .await
            .unwrap();
        mfa_store::confirm(scope.conn(), broken.id, &wrapped, used_step)
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let (status, body) = rotate_route(&state, tenant, broken.id).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "storage_error");
        assert!(mgr.validate_key(&broken.key).await.is_ok());

        // Through the route, with the crypto-service it is given.
        let (status, body) = rotate_route(&state, tenant, old.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let new_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
        let new_key = body["key"].as_str().unwrap().to_string();
        assert!(matches!(
            mgr.validate_key(&old.key).await,
            Err(ApiKeyError::KeyRevoked)
        ));
        let validated = mgr.validate_key(&new_key).await.unwrap();
        assert!(validated.mfa_required && validated.is_superuser);
        // A revoked key is not rotated again: 409, not a 401 that would sign
        // the admin out, and before any crypto call, so also with the
        // crypto-service down.
        let (status, body) = rotate_route(&state_with(&pool, None), tenant, old.id).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "key_revoked");
        // The transaction checks too, for a rotation that read the key before
        // another revoked it.
        let (_, again) = ApiKeyManager::mint_row(tenant, "ci-again", vec![], "op", true);
        assert!(matches!(
            ApiKeyManager::replace_in_db(&pool, old.id, &again, None).await,
            Err(ApiKeyError::KeyRevoked)
        ));

        let mut scope = scope_of().await.unwrap();
        // A reissue or confirm on the old key that waited for the rotation
        // finds it revoked.
        assert!(matches!(
            relock(scope.conn(), &enrolled).await.unwrap(),
            Relocked::KeyRevoked
        ));
        let enrolment = mfa_store::find(scope.conn(), new_id)
            .await
            .unwrap()
            .expect("the new key has the authenticator");
        assert!(enrolment.is_active());
        assert_eq!(enrolment.last_used_step, used_step, "replay window kept");
        // The wrong-code count and lock, and the times that order them
        // against a peer's (055).
        type Lockout = (
            i32,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
        );
        let mut lockouts = Vec::new();
        for id in [old.id, new_id] {
            lockouts.push(
                sqlx::query_as::<_, Lockout>(
                    "SELECT failed_attempts, locked_until, last_failed_at, cleared_at
                       FROM shared.mfa_totp WHERE api_key_id = $1",
                )
                .bind(id)
                .fetch_one(scope.conn())
                .await
                .unwrap(),
            );
        }
        assert_eq!(lockouts[1], lockouts[0], "wrong-code count kept");
        let (failures, locked, failed_at, cleared) = lockouts[1];
        assert_eq!(failures, 5);
        assert!(locked.is_some() && cleared.is_some() && failed_at > cleared);
        // Wrapped for the new key, in the same tenant: the old key's AAD no
        // longer opens it.
        let unwrapped = crypto
            .unwrap(
                tenant.to_string(),
                &enrolment.wrapped_secret,
                totp_aad(new_id),
            )
            .await
            .unwrap();
        assert_eq!(unwrapped, secret.as_bytes());

        // It replicates as the new key's confirmed enrolment (045's payload).
        let sent: (Option<String>, String, i32) = sqlx::query_as(
            "SELECT payload->'mfa'->>'confirmed_at', payload->'mfa'->>'wrapped_secret',
                    jsonb_array_length(payload->'mfa'->'recovery_codes')
               FROM system.replication_events
              WHERE event_type = 'api_key_upsert' AND payload->>'id' = $1
              LIMIT 1",
        )
        .bind(new_id.to_string())
        .fetch_one(scope.conn())
        .await
        .unwrap();
        assert!(sent.0.is_some());
        assert_eq!((sent.1, sent.2), (enrolment.wrapped_secret.clone(), 2));

        // Whoever holds the new key cannot enrol an authenticator of their own.
        assert!(
            mfa_store::upsert_pending(scope.conn(), new_id, tenant, "someone else's")
                .await
                .is_err()
        );
        // Still locked out: a new key is no way round the lockout.
        let totp = crate::mfa::code_at(&secret, now);
        assert!(matches!(
            prove_second_factor(scope.conn(), new_id, &secret, &totp)
                .await
                .unwrap(),
            SecondFactor::LockedOut(_)
        ));
        mfa_store::clear_failed_codes(scope.conn(), new_id)
            .await
            .unwrap();
        // Then the holder's authenticator app and an unspent recovery code
        // work, and the spent one stays spent.
        for (code, expected) in [
            (totp, SecondFactor::Accepted),
            (codes[0].0.clone(), SecondFactor::Accepted),
            (codes[1].0.clone(), SecondFactor::Rejected),
        ] {
            assert_eq!(
                prove_second_factor(scope.conn(), new_id, &secret, &code)
                    .await
                    .unwrap(),
                expected
            );
        }
        scope.rollback().await.unwrap();

        // A pending enrolment is not carried: the holder enrols the new key.
        // Nothing to re-wrap, so no crypto-service is needed.
        let pending = mgr
            .create_key(key_request(tenant, "pending", false), "op")
            .await
            .unwrap();
        let mut scope = scope_of().await.unwrap();
        mfa_store::upsert_pending(scope.conn(), pending.id, tenant, "half-done")
            .await
            .unwrap();
        let half_done = mfa_store::find(scope.conn(), pending.id)
            .await
            .unwrap()
            .unwrap();
        scope.commit().await.unwrap();
        let rotated = mgr
            .rotate_key(pending.id, &tenant.to_string(), None)
            .await
            .unwrap();
        let mut scope = scope_of().await.unwrap();
        assert!(mfa_store::find(scope.conn(), rotated.id)
            .await
            .unwrap()
            .is_none());
        // Nor does the store copy one if asked to.
        assert!(
            mfa_store::carry_enrolment(scope.conn(), pending.id, rotated.id, "x")
                .await
                .is_err()
        );
        // A confirm that waited for the rotation finds the key revoked, and
        // the store will not require MFA on a revoked key either.
        assert!(matches!(
            relock(scope.conn(), &half_done).await.unwrap(),
            Relocked::KeyRevoked
        ));
        assert!(mfa_store::confirm(scope.conn(), pending.id, "half-done", 1)
            .await
            .is_err());
        scope.rollback().await.unwrap();

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    /// A rotation leaves the key's passkeys with the revoked key: the
    /// replacement has none, and its event lists none. Needs Postgres.
    #[tokio::test]
    async fn a_rotation_leaves_the_passkeys_behind() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'passkey rotation test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("pk-rotation-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();

        let state = state_with(&pool, None);
        let old = state
            .manager
            .create_key(key_request(tenant, "laptop", false), "op")
            .await
            .unwrap();
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        sqlx::query(
            "INSERT INTO shared.webauthn_credentials
                 (api_key_id, tenant_id, cred_id, user_handle, passkey, label, backup_eligible)
             VALUES ($1, $2, '\\xaa', gen_random_uuid(), '{\"cred\":{}}', 'Mac', true)",
        )
        .bind(old.id)
        .bind(tenant)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();

        let (status, body) = rotate_route(&state, tenant, old.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let new_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();

        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        let held = |key: Uuid| {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM shared.webauthn_credentials
                  WHERE api_key_id = $1 AND revoked_at IS NULL",
            )
            .bind(key)
        };
        assert_eq!(held(new_id).fetch_one(scope.conn()).await.unwrap(), 0);
        assert_eq!(
            held(old.id).fetch_one(scope.conn()).await.unwrap(),
            1,
            "the revoked key keeps its rows"
        );
        let announced: bool = sqlx::query_scalar(
            "SELECT payload ? 'passkeys' FROM system.replication_events
              WHERE event_type = 'api_key_upsert' AND payload->>'id' = $1",
        )
        .bind(new_id.to_string())
        .fetch_one(scope.conn())
        .await
        .unwrap();
        assert!(!announced, "the new key's event lists no passkeys");
        scope.commit().await.unwrap();

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    /// A confirm in flight holds the enrolment row: the rotation waits for
    /// it, then sees the enrolment changed and fails, leaving the old key live
    /// with its authenticator. Needs Postgres.
    #[tokio::test]
    async fn a_rotation_waits_for_a_confirm_in_flight() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'rotation race', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("rotation-race-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let tid = TenantId(tenant);
        let mgr = ApiKeyManager::with_pool(pool.clone());
        let key = mgr
            .create_key(key_request(tenant, "racing", false), "op")
            .await
            .unwrap();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        mfa_store::upsert_pending(scope.conn(), key.id, tenant, "w")
            .await
            .unwrap();
        let read = mfa_store::find(scope.conn(), key.id)
            .await
            .unwrap()
            .unwrap();
        scope.commit().await.unwrap();

        // The confirm has taken the row.
        let mut confirming = pool.begin_tenant(&tid).await.unwrap();
        assert!(matches!(
            relock(confirming.conn(), &read).await.unwrap(),
            Relocked::Ready
        ));
        let rotation = {
            let mgr = mgr.clone();
            let id = key.id;
            tokio::spawn(async move { mgr.rotate_key(id, &tenant.to_string(), None).await })
        };
        // Until the rotation is seen waiting for the row (or 5 s pass).
        let mut waited = false;
        for _ in 0..50 {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                  WHERE datname = current_database() AND wait_event_type = 'Lock'
                    AND query LIKE 'SELECT 1 FROM shared.mfa_totp%FOR UPDATE')",
            )
            .fetch_one(pool.inner())
            .await
            .unwrap();
            if waiting || rotation.is_finished() {
                waited = waiting;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        mfa_store::confirm(confirming.conn(), key.id, "w", 1)
            .await
            .unwrap();
        confirming.commit().await.unwrap();
        let rotated = rotation.await.unwrap();

        let validated = mgr.validate_key(&key.key).await;
        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
        assert!(waited, "the rotation waited for the confirm's row lock");
        assert!(
            matches!(rotated, Err(ApiKeyError::EnrolmentChanged)),
            "the rotation saw the confirm and failed: {rotated:?}"
        );
        assert!(
            validated.unwrap().mfa_required,
            "the old key is live and confirmed"
        );
    }

    /// Until a backend is seen waiting on `holder`'s locks, or `call`
    /// finishes, or 5 s pass. Whether it was seen.
    async fn blocked_by<T>(pool: &DbPool, holder: i32, call: &tokio::task::JoinHandle<T>) -> bool {
        for _ in 0..50 {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                  WHERE $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(pool.inner())
            .await
            .unwrap();
            if waiting || call.is_finished() {
                return waiting;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    async fn pid(conn: &mut sqlx::PgConnection) -> i32 {
        sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(conn)
            .await
            .unwrap()
    }

    /// A confirm, and a recovery-code reissue, that wait in `relock` for the
    /// enrolment row while a rotation holds it and revokes the key answer 401
    /// `key_revoked`. So does a confirm whose key a plain revoke, which takes
    /// no enrolment lock, revoked after `relock`. Needs Postgres.
    #[tokio::test]
    async fn a_confirm_or_reissue_that_waited_for_a_rotation_is_refused() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'revoked meanwhile', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("revoked-meanwhile-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let tid = TenantId(tenant);
        let crypto = crate::crypto_client::fake().await;
        let state = state_with(&pool, Some(crypto.clone()));

        let mut outcomes = Vec::new();
        for (name, reissue, late) in [
            ("confirm", false, false),
            ("reissue", true, false),
            ("confirm, revoked after relock", false, true),
        ] {
            let key = state
                .manager
                .create_key(key_request(tenant, name, false), "op")
                .await
                .unwrap();
            let secret = crate::mfa::generate_secret().unwrap();
            let wrapped = crypto
                .wrap(tenant.to_string(), secret.as_bytes(), totp_aad(key.id))
                .await
                .unwrap();
            let mut scope = pool.begin_tenant(&tid).await.unwrap();
            mfa_store::upsert_pending(scope.conn(), key.id, tenant, &wrapped)
                .await
                .unwrap();
            if reissue {
                mfa_store::confirm(scope.conn(), key.id, &wrapped, 1)
                    .await
                    .unwrap();
            }
            scope.commit().await.unwrap();

            // As a rotation does: the enrolment row first.
            let mut rotating = pool.begin_tenant(&tid).await.unwrap();
            let holder = pid(rotating.conn()).await;
            sqlx::query("SELECT 1 FROM shared.mfa_totp WHERE api_key_id = $1 FOR UPDATE")
                .bind(key.id)
                .execute(rotating.conn())
                .await
                .unwrap();

            // A right code only where the request must get past `relock`.
            let code = if late {
                crate::mfa::code_at(&secret, Utc::now().timestamp())
            } else {
                "000000".into()
            };
            let req = MfaConfirmRequest {
                api_key: key.key.clone(),
                code,
            };
            let call = {
                let state = state.clone();
                tokio::spawn(async move {
                    let resp = if reissue {
                        handle_mfa_recovery_codes(State(state), Json(req))
                            .await
                            .into_response()
                    } else {
                        handle_mfa_confirm(State(state), Json(req))
                            .await
                            .into_response()
                    };
                    let status = resp.status();
                    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                        .await
                        .unwrap();
                    (
                        status,
                        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    )
                })
            };
            // The request waits in `relock`, having read the key as live.
            let mut waited = blocked_by(&pool, holder, &call).await;
            if late {
                // Revoked by another transaction, which `relock` does not
                // wait for: the confirm waits for it when it sets
                // `mfa_required`.
                let mut revoking = pool.begin_tenant(&tid).await.unwrap();
                let revoker = pid(revoking.conn()).await;
                assert!(api_key_store::revoke(revoking.conn(), key.id, tenant)
                    .await
                    .unwrap());
                rotating.commit().await.unwrap();
                waited &= blocked_by(&pool, revoker, &call).await;
                revoking.commit().await.unwrap();
            } else {
                assert!(api_key_store::revoke(rotating.conn(), key.id, tenant)
                    .await
                    .unwrap());
                rotating.commit().await.unwrap();
            }
            outcomes.push((name, waited, call.await.unwrap()));
        }

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
        for (name, waited, (status, body)) in outcomes {
            assert!(waited, "{name} waited for the row");
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
            assert_eq!(body["code"], "key_revoked", "{name}");
        }
    }

    async fn json_of(resp: axum::response::Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// `POST /v1/auth/api-key`.
    async fn login(state: &ApiKeyState, key: &str) -> (StatusCode, serde_json::Value) {
        let req = ApiKeyAuthRequest {
            api_key: key.into(),
        };
        json_of(
            handle_auth_api_key(State(state.clone()), Json(req))
                .await
                .into_response(),
        )
        .await
    }

    /// `POST /v1/auth/mfa/totp`.
    async fn verify(
        state: &ApiKeyState,
        challenge: &str,
        code: &str,
    ) -> (StatusCode, serde_json::Value) {
        let req = crate::mfa::VerifyRequest {
            challenge: challenge.into(),
            code: code.into(),
        };
        json_of(
            handle_mfa_verify(State(state.clone()), Json(req))
                .await
                .into_response(),
        )
        .await
    }

    /// Whether the token check refuses `token`, asked as `resolve_identity`
    /// asks it: with the token's own `tenant_id` and `sub` claims.
    async fn refused(pool: &DbPool, state: &ApiKeyState, token: &serde_json::Value) -> bool {
        let token = token.as_str().unwrap();
        let claims = state.token_manager.validate_token(token).unwrap();
        wslvault_storage::revocation_store::is_revoked(pool, token, &claims.tenant_id, &claims.sub)
            .await
            .unwrap()
    }

    /// Whether this role sees `key`'s row through the raw pool: not when RLS
    /// applies to it, as it does to `wslvault_app`, so the token check cannot
    /// see the key either (see `revocation_store::is_revoked`).
    async fn visible(pool: &DbPool, key: Uuid) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM shared.api_keys WHERE id = $1)")
            .bind(key)
            .fetch_one(pool.inner())
            .await
            .unwrap()
    }

    /// An MFA login reads the key again before it checks the code: a key
    /// revoked or expired since the challenge is refused as that key's login
    /// is, without spending a TOTP step or counting a wrong code, and a key
    /// whose grants changed gets a token with its grants as they are now,
    /// whose `sub` is the key. Needs Postgres.
    #[tokio::test]
    async fn an_mfa_login_reads_the_key_again() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'mfa re-read test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("mfa-reread-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let tid = TenantId(tenant);
        let crypto = crate::crypto_client::fake().await;
        let state = state_with(&pool, Some(crypto.clone()));
        let now = Utc::now().timestamp();
        let used_step = crate::mfa::step_at(now) - 10;
        // Enrolled as the routes do it, its last step well in the past.
        let enrol = |id: Uuid| {
            let (pool, crypto, tid) = (&pool, &crypto, &tid);
            async move {
                let secret = crate::mfa::generate_secret().unwrap();
                let wrapped = crypto
                    .wrap(tenant.to_string(), secret.as_bytes(), totp_aad(id))
                    .await
                    .unwrap();
                let mut scope = pool.begin_tenant(tid).await.unwrap();
                mfa_store::upsert_pending(scope.conn(), id, tenant, &wrapped)
                    .await
                    .unwrap();
                mfa_store::confirm(scope.conn(), id, &wrapped, used_step)
                    .await
                    .unwrap();
                scope.commit().await.unwrap();
                secret
            }
        };

        // Revoked, or expired, between the challenge and the code: answered
        // as the login answers such a key.
        for (name, answer) in [("revoked", "key_revoked"), ("expired", "key_expired")] {
            let key = state
                .manager
                .create_key(key_request(tenant, name, false), "op")
                .await
                .unwrap();
            let secret = enrol(key.id).await;
            let (status, body) = login(&state, &key.key).await;
            assert_eq!(status, StatusCode::OK, "{name}: {body}");
            let challenge = body["challenge"].as_str().unwrap().to_string();
            if name == "revoked" {
                state
                    .manager
                    .revoke_key(key.id, &tenant.to_string())
                    .await
                    .unwrap();
            } else {
                let mut scope = pool.begin_tenant(&tid).await.unwrap();
                sqlx::query(
                    "UPDATE shared.api_keys SET expires_at = now() - interval '1 second'
                      WHERE id = $1",
                )
                .bind(key.id)
                .execute(scope.conn())
                .await
                .unwrap();
                scope.commit().await.unwrap();
            }
            let (status, body) =
                verify(&state, &challenge, &crate::mfa::code_at(&secret, now)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
            assert_eq!(body["code"], answer, "{name}");
            let mut scope = pool.begin_tenant(&tid).await.unwrap();
            let enrolment = mfa_store::find(scope.conn(), key.id)
                .await
                .unwrap()
                .unwrap();
            let failures: i32 = sqlx::query_scalar(
                "SELECT failed_attempts FROM shared.mfa_totp WHERE api_key_id = $1",
            )
            .bind(key.id)
            .fetch_one(scope.conn())
            .await
            .unwrap();
            scope.commit().await.unwrap();
            assert_eq!(enrolment.last_used_step, used_step, "{name}: no step spent");
            assert_eq!(failures, 0, "{name}: no wrong code counted");
        }

        // Demoted, and its policies changed, between the challenge and the
        // code: the token carries what the key grants now. The superuser
        // claim it had at the challenge could not be issued here at all
        // (no per-tenant signing keys), so keeping it would fail the login.
        let changed = state
            .manager
            .create_key(key_request(tenant, "changed", true), "op")
            .await
            .unwrap();
        let secret = enrol(changed.id).await;
        let (status, body) = login(&state, &changed.key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let challenge = body["challenge"].as_str().unwrap().to_string();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query(
            "UPDATE shared.api_keys SET policies = '{write}', is_superuser = false WHERE id = $1",
        )
        .bind(changed.id)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let (status, body) = verify(&state, &challenge, &crate::mfa::code_at(&secret, now)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["policies"], serde_json::json!(["write"]));
        let claims = state
            .token_manager
            .validate_token(body["token"].as_str().unwrap())
            .unwrap();
        assert_eq!(claims.policies, vec!["write".to_string()]);
        assert!(!claims.superuser);
        // Its `sub` names the key: revoking the key refuses the token.
        let token = body["token"].clone();
        assert!(!refused(&pool, &state, &token).await, "a live key's token");
        state
            .manager
            .revoke_key(changed.id, &tenant.to_string())
            .await
            .unwrap();
        assert_eq!(
            refused(&pool, &state, &token).await,
            visible(&pool, changed.id).await,
            "a revoked key's token"
        );

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    /// Rotating a key ends the sessions of the key it replaces: the old key's
    /// token is refused at once, and the new key's is accepted. Under a role
    /// RLS applies to, the check cannot see the key and lets the old token
    /// through (`revocation_store::is_revoked`); this pins that too. Needs
    /// Postgres.
    #[tokio::test]
    async fn a_rotated_keys_tokens_are_refused() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'rotated token test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("rotated-token-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let state = state_with(&pool, None);
        let old = state
            .manager
            .create_key(key_request(tenant, "ci", false), "op")
            .await
            .unwrap();
        // Asked with the login token's own claims, so its `sub` must be the
        // key's id for the rotation to refuse it.
        let (status, body) = login(&state, &old.key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let old_token = body["token"].clone();
        assert!(
            !refused(&pool, &state, &old_token).await,
            "before the rotation"
        );

        let (status, body) = rotate_route(&state, tenant, old.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = login(&state, body["key"].as_str().unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            refused(&pool, &state, &old_token).await,
            visible(&pool, old.id).await,
            "the old key's token"
        );
        assert!(
            !refused(&pool, &state, &body["token"]).await,
            "the new key's token"
        );

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }
}

#[cfg(test)]
mod relock_tests {
    use super::{relock, Relocked};
    use wslvault_storage::mfa_store;

    /// Confirmation and recovery-code reissue read the enrolment, unwrap its
    /// secret outside any transaction, then relock. A row that moved in that
    /// gap must be refused, and the lockout must still be seen. Needs Postgres.
    #[tokio::test]
    async fn an_enrolment_that_moved_during_the_unwrap_is_refused() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = wslvault_storage::pool::DbPool::connect(&config)
            .await
            .expect("connect");
        let (tenant, key) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'relock test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("relock-{tenant}"))
        .execute(pool.inner())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'k', $3, 'wslv_rel', 'test')",
        )
        .bind(key)
        .bind(tenant)
        .bind(key.as_bytes().to_vec())
        .execute(pool.inner())
        .await
        .unwrap();
        let mut conn = pool.inner().acquire().await.unwrap();

        mfa_store::upsert_pending(&mut conn, key, tenant, "dek:first")
            .await
            .unwrap();
        let read = mfa_store::find(&mut conn, key).await.unwrap().unwrap();
        assert!(matches!(
            relock(&mut conn, &read).await.unwrap(),
            Relocked::Ready
        ));

        // Re-enrolled with a new secret in between.
        mfa_store::upsert_pending(&mut conn, key, tenant, "dek:second")
            .await
            .unwrap();
        assert!(matches!(
            relock(&mut conn, &read).await.unwrap(),
            Relocked::Changed
        ));

        // Confirmed in between: a double-submitted confirmation.
        let read = mfa_store::find(&mut conn, key).await.unwrap().unwrap();
        mfa_store::confirm(&mut conn, key, "dek:second", 1)
            .await
            .unwrap();
        assert!(matches!(
            relock(&mut conn, &read).await.unwrap(),
            Relocked::ConfirmedMeanwhile
        ));

        // Locked out wins over everything else.
        let read = mfa_store::find(&mut conn, key).await.unwrap().unwrap();
        for _ in 0..super::MFA_MAX_FAILURES {
            mfa_store::record_failed_code(
                &mut conn,
                key,
                super::MFA_MAX_FAILURES,
                super::MFA_LOCKOUT_SECS,
                super::MFA_MAX_LOCKOUT_SECS,
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            relock(&mut conn, &read).await.unwrap(),
            Relocked::LockedOut(_)
        ));
    }
}

#[cfg(test)]
mod lockout_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use wslvault_storage::mfa_store;

    async fn pool_and_tenant() -> Option<(DbPool, Uuid)> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config).await.expect("connect");
        let tenant = Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'lockout test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("lockout-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        Some((pool, tenant))
    }

    async fn remove(pool: &DbPool, tenant: Uuid) {
        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    fn new_key(tenant: Uuid) -> ApiKeyCreateRequest {
        ApiKeyCreateRequest {
            name: "lockout".into(),
            tenant_id: tenant.to_string(),
            policies: None,
            path_prefixes: None,
            expires_in_seconds: None,
            rate_limit_per_minute: None,
            is_superuser: false,
            mfa_required: false,
        }
    }

    async fn prove(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        secret: &str,
        code: &str,
    ) -> SecondFactor {
        prove_second_factor(conn, id, secret, code).await.unwrap()
    }

    /// Expire the lock and set the count, as if earlier locks had run out.
    async fn after_failures(conn: &mut sqlx::PgConnection, key: Uuid, count: i32) {
        sqlx::query(
            "UPDATE shared.mfa_totp
                SET failed_attempts = $2, locked_until = now() - interval '1 second'
              WHERE api_key_id = $1",
        )
        .bind(key)
        .bind(count)
        .execute(conn)
        .await
        .unwrap();
    }

    /// Login, and recovery-code reissue, check codes through
    /// `prove_second_factor`: the lock refuses even a right code, a right code
    /// clears the count, and wrong codes escalate the lock up to the cap. One
    /// transaction, so `now()` stands still and the waits are exact.
    #[tokio::test]
    async fn the_second_factor_is_locked_out_and_escalates() {
        let Some((pool, tenant)) = pool_and_tenant().await else {
            return;
        };
        let key = ApiKeyManager::with_pool(pool.clone())
            .create_key(new_key(tenant), "op")
            .await
            .unwrap();
        let secret = crate::mfa::generate_secret().unwrap();
        let now = Utc::now().timestamp();
        let right = crate::mfa::code_at(&secret, now);
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        let conn = scope.conn();
        mfa_store::upsert_pending(&mut *conn, key.id, tenant, "w")
            .await
            .unwrap();
        mfa_store::confirm(&mut *conn, key.id, "w", crate::mfa::step_at(now) - 10)
            .await
            .unwrap();
        let (id, secret) = (key.id, secret.as_str());

        for _ in 0..4 {
            assert_eq!(
                prove(conn, id, secret, "nope").await,
                SecondFactor::Rejected
            );
        }
        assert_eq!(
            prove(conn, id, secret, &right).await,
            SecondFactor::Accepted
        );
        // Cleared: five more wrong codes before the lock, not one.
        for _ in 0..5 {
            assert_eq!(
                prove(conn, id, secret, "nope").await,
                SecondFactor::Rejected
            );
        }
        // Locked: refused without looking at the code.
        assert_eq!(
            prove(conn, id, secret, &right).await,
            SecondFactor::LockedOut(15 * 60)
        );

        // A wrong code after the lock runs out doubles it.
        after_failures(conn, id, 5).await;
        assert_eq!(
            prove(conn, id, secret, "nope").await,
            SecondFactor::Rejected
        );
        assert_eq!(
            prove(conn, id, secret, "nope").await,
            SecondFactor::LockedOut(30 * 60)
        );
        // Up to the cap.
        after_failures(conn, id, 40).await;
        assert_eq!(
            prove(conn, id, secret, "nope").await,
            SecondFactor::Rejected
        );
        assert_eq!(
            prove(conn, id, secret, "nope").await,
            SecondFactor::LockedOut(24 * 60 * 60)
        );

        scope.rollback().await.unwrap();
        remove(&pool, tenant).await;
    }

    /// Enrolment confirm counts wrong codes on the same schedule, and its 429
    /// says how long is left.
    #[tokio::test]
    async fn confirm_escalates_the_lock_and_says_how_long() {
        let Some((pool, tenant)) = pool_and_tenant().await else {
            return;
        };
        let crypto = crate::crypto_client::fake().await;
        let token_manager = TokenManager::new(b"test-secret-that-is-at-least-32-bytes-long!!");
        let state = ApiKeyState {
            signing_keys: None,
            mfa_pool: Some(pool.clone()),
            crypto: Some(crypto.clone()),
            challenges: crate::mfa::ChallengeStore::new(),
            passkeys: None,
            manager: ApiKeyManager::with_pool(pool.clone()),
            token_manager: token_manager.clone(),
        };
        let key = state
            .manager
            .create_key(new_key(tenant), "op")
            .await
            .unwrap();
        let secret = crate::mfa::generate_secret().unwrap();
        let wrapped = crypto
            .wrap(tenant.to_string(), secret.as_bytes(), totp_aad(key.id))
            .await
            .unwrap();
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        mfa_store::upsert_pending(scope.conn(), key.id, tenant, &wrapped)
            .await
            .unwrap();
        // Two locks already run out: the next wrong code locks for an hour.
        after_failures(scope.conn(), key.id, 6).await;
        scope.commit().await.unwrap();

        let app = router(state, AdminAuth::new(token_manager, None, "admin"));
        let confirm = |code: String| {
            let body = serde_json::json!({ "api_key": &key.key, "code": code }).to_string();
            let req = Request::builder()
                .method("POST")
                .uri("/v1/auth/mfa/totp/confirm")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            app.clone().oneshot(req)
        };
        let wrong = confirm("abcdef".into()).await.unwrap();
        assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
        let right = crate::mfa::code_at(&secret, Utc::now().timestamp());
        let locked = confirm(right).await.unwrap();
        let status = locked.status();
        let body = axum::body::to_bytes(locked.into_body(), 64 * 1024)
            .await
            .unwrap();
        remove(&pool, tenant).await;

        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["message"],
            "too many wrong codes for this key; try again in 60 minutes"
        );
    }

    /// A wrong code at recovery-code reissue counts toward the lockout.
    #[tokio::test]
    async fn reissue_counts_a_wrong_code() {
        let Some((pool, tenant)) = pool_and_tenant().await else {
            return;
        };
        let crypto = crate::crypto_client::fake().await;
        let token_manager = TokenManager::new(b"test-secret-that-is-at-least-32-bytes-long!!");
        let state = ApiKeyState {
            signing_keys: None,
            mfa_pool: Some(pool.clone()),
            crypto: Some(crypto.clone()),
            challenges: crate::mfa::ChallengeStore::new(),
            passkeys: None,
            manager: ApiKeyManager::with_pool(pool.clone()),
            token_manager: token_manager.clone(),
        };
        let key = state
            .manager
            .create_key(new_key(tenant), "op")
            .await
            .unwrap();
        let secret = crate::mfa::generate_secret().unwrap();
        let wrapped = crypto
            .wrap(tenant.to_string(), secret.as_bytes(), totp_aad(key.id))
            .await
            .unwrap();
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        mfa_store::upsert_pending(scope.conn(), key.id, tenant, &wrapped)
            .await
            .unwrap();
        mfa_store::confirm(scope.conn(), key.id, &wrapped, 1)
            .await
            .unwrap();
        scope.commit().await.unwrap();

        let app = router(state, AdminAuth::new(token_manager, None, "admin"));
        let body = serde_json::json!({ "api_key": &key.key, "code": "abcdef" }).to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/auth/mfa/totp/recovery-codes")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let status = app.oneshot(req).await.unwrap().status();
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        let failures: i32 =
            sqlx::query_scalar("SELECT failed_attempts FROM shared.mfa_totp WHERE api_key_id = $1")
                .bind(key.id)
                .fetch_one(scope.conn())
                .await
                .unwrap();
        drop(scope);
        remove(&pool, tenant).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(failures, 1, "the wrong code was counted");
    }
}
