//! Kubernetes service-account JWT authentication.
//!
//! # Authentication flow
//!
//! Mirrors HashiCorp Vault's `kubernetes` auth method:
//!
//! 1. A pod presents its projected service-account token JWT and a role name.
//! 2. This module validates the JWT by calling the Kubernetes **TokenReview API**
//!    (`POST /apis/authentication.k8s.io/v1/tokenreviews`) with a reviewer token
//!    that has `system:auth-delegator` permissions.
//! 3. The role's `bound_service_account_names` and `bound_service_account_namespaces`
//!    are checked against the identity returned by TokenReview.
//! 4. On success a wslvault JWT is issued via `token.rs`.
//!
//! # Offline JWKS validation mode
//!
//! When `validation_mode` is set to `Jwks`, the module instead:
//! 1. Fetches the cluster's OIDC discovery document at
//!    `{issuer}/.well-known/openid-configuration`.
//! 2. Caches the JWKS keys (shared TTL = 1 h, same as the OIDC module).
//! 3. Validates the JWT's signature and standard claims locally using
//!    `jsonwebtoken`. `exp`, `iss` and `aud` must be present, and `aud` must
//!    hold the role's `audience`: a role without one refuses every login.
//!
//! The JWKS path is useful when the API server is not reachable from the
//! identity-service (e.g. a cross-cluster setup) but the cluster exposes a
//! public OIDC issuer URL.
//!
//! # Role binding
//!
//! Role configs are the `roles` of `VAULT_K8S_CONFIG` (see
//! [`KubernetesRoleConfig`]).  A role matches when:
//! - `bound_service_account_namespaces` contains `"*"` **or** the namespace of
//!   the authenticating SA.
//! - `bound_service_account_names` contains `"*"` **or** the SA name.
//!
//! # Security notes
//!
//! - Role names, SA names, and namespaces are validated to contain only
//!   alphanumeric characters, hyphens, and colons.
//! - Wildcard `"*"` entries in bound lists are treated as explicit allowlists,
//!   not regexes.

use std::{collections::HashMap, sync::Arc, time::Instant};

use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::post, Json, Router};
use jsonwebtoken::{
    decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet},
    Algorithm, DecodingKey, Validation,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

use crate::token::TokenManager;

// ── Constants ─────────────────────────────────────────────────────────────────

/// JWT TTL for tokens issued upon successful Kubernetes auth.
const K8S_JWT_TTL_SECONDS: i64 = 3600;

/// Where the kubelet mounts a pod's service-account token.
pub const IN_CLUSTER_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// Where the kubelet mounts the cluster CA bundle.
pub const IN_CLUSTER_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

/// Maximum length for role names to prevent abuse.
const MAX_ROLE_NAME_LEN: usize = 253;

/// JWKS cache TTL (seconds) — matches the OIDC module.
const JWKS_CACHE_TTL_SECS: u64 = 3600;

// ── Error type ────────────────────────────────────────────────────────────────

/// Errors from the Kubernetes authentication backend.
#[derive(Debug, Error)]
pub enum KubernetesError {
    #[error("role '{0}' is not configured")]
    RoleNotFound(String),

    #[error("role name is invalid")]
    InvalidRoleName,

    #[error("token review failed: {0}")]
    TokenReviewFailed(String),

    #[error("service account '{namespace}/{name}' is not bound to role '{role}'")]
    UnboundServiceAccount {
        namespace: String,
        name: String,
        role: String,
    },

    #[error("JWT validation failed: {0}")]
    JwtValidation(String),

    /// JWKS mode checks the token's `aud` against the role's; without one, a
    /// token the cluster minted for any other consumer would be accepted.
    #[error(
        "role '{0}' has no audience, which JWKS validation requires: \
         set `audience` on the role; its logins are refused until then"
    )]
    MissingAudience(String),

    #[error("JWKS fetch failed: {0}")]
    JwksFetch(String),

    /// The detail is in the log, not the response.
    #[error("{0}")]
    TokenIssuance(crate::signing_keys::IssueError),

    /// A configuration that cannot work, refused when the manager is built.
    #[error("invalid Kubernetes auth configuration: {0}")]
    Config(String),
}

/// What a failed login tells the caller. The detail stays in the `Display`
/// text, which the login handler logs. An unknown role, a rejected token and
/// an unbound service account answer alike, so a caller cannot learn which
/// roles exist or whom they bind; a TokenReview or JWKS failure does not echo
/// the API server's address, file paths or TLS errors.
impl IntoResponse for KubernetesError {
    fn into_response(self) -> axum::response::Response {
        const UNVERIFIABLE: &str = "the service-account token could not be verified";
        let (status, code, message) = match &self {
            KubernetesError::InvalidRoleName => (
                StatusCode::BAD_REQUEST,
                "invalid_role_name",
                self.to_string(),
            ),
            KubernetesError::RoleNotFound(_)
            | KubernetesError::UnboundServiceAccount { .. }
            | KubernetesError::JwtValidation(_)
            | KubernetesError::MissingAudience(_) => (
                StatusCode::FORBIDDEN,
                "permission_denied",
                "permission denied".to_string(),
            ),
            KubernetesError::TokenReviewFailed(_) => (
                StatusCode::BAD_GATEWAY,
                "token_review_failed",
                UNVERIFIABLE.to_string(),
            ),
            KubernetesError::JwksFetch(_) => (
                StatusCode::BAD_GATEWAY,
                "jwks_fetch_failed",
                UNVERIFIABLE.to_string(),
            ),
            // Already generic; see `IssueError`.
            KubernetesError::TokenIssuance(e) => (e.status(), e.code(), e.to_string()),
            // Only `new` returns it; no login reaches it.
            KubernetesError::Config(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "configuration_error",
                "Kubernetes authentication is misconfigured".to_string(),
            ),
        };
        (
            status,
            Json(serde_json::json!({ "code": code, "message": message })),
        )
            .into_response()
    }
}

// ── Configuration ─────────────────────────────────────────────────────────────

/// Selects how incoming service-account JWTs are validated.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ValidationMode {
    /// Call the Kubernetes TokenReview API with a reviewer token (default).
    #[default]
    TokenReview,
    /// Validate locally using the cluster's OIDC JWKS (offline).
    Jwks,
}

/// Configuration for the Kubernetes authentication backend.
#[derive(Debug, Clone, Deserialize)]
pub struct KubernetesConfig {
    /// URL of the Kubernetes API server (e.g. `"https://kubernetes.default.svc"`).
    pub kubernetes_host: String,

    /// Service-account token with `system:auth-delegator` permissions.
    /// Used only in `TokenReview` mode. Prefer `reviewer_token_path`: an
    /// inline token is a long-lived credential sitting in an env var.
    #[serde(default)]
    pub reviewer_token: Option<String>,

    /// File holding the reviewer token, re-read on every TokenReview because
    /// projected service-account tokens are rotated by the kubelet. When
    /// neither this nor `reviewer_token` is set, the in-cluster path
    /// [`IN_CLUSTER_TOKEN_PATH`] is used if it exists.
    #[serde(default)]
    pub reviewer_token_path: Option<String>,

    /// PEM bundle trusted for the API server's certificate, in addition to
    /// the public roots. Cluster API servers are signed by a private cluster
    /// CA, so TokenReview cannot work without it. When unset, the in-cluster
    /// bundle [`IN_CLUSTER_CA_PATH`] is used if it exists.
    #[serde(default)]
    pub ca_cert_path: Option<String>,

    /// OIDC issuer URL for the cluster (e.g.
    /// `"https://kubernetes.default.svc.cluster.local"`).
    /// Used only in `Jwks` mode for discovery.
    #[serde(default)]
    pub issuer: Option<String>,

    /// Whether to skip TLS verification when contacting the API server.
    /// **Only for development / testing — never enable in production.**
    #[serde(default)]
    pub tls_skip_verify: bool,

    /// Validation mode.  Defaults to `TokenReview`.
    pub validation_mode: Option<ValidationMode>,

    /// Map of role name → role configuration. A role that does not load (a
    /// name no login could use, a `tenant_id` that is not a UUID, a missing or
    /// unknown field) is left out with an error naming it, so it does not take
    /// login away from the others.
    #[serde(deserialize_with = "load_roles")]
    pub roles: HashMap<String, KubernetesRoleConfig>,
}

/// See [`KubernetesConfig::roles`]. A `roles` that is not an object still
/// fails the whole config.
fn load_roles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<HashMap<String, KubernetesRoleConfig>, D::Error> {
    let raw = HashMap::<String, serde_json::Value>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .filter_map(|(name, role)| {
            // A name no login could use: each would be refused as invalid.
            let role = validate_k8s_name(&name)
                .map_err(|()| "invalid name: use letters, digits, '-', ':', '.'".to_string())
                .and_then(|()| serde_json::from_value(role).map_err(|e| e.to_string()));
            match role {
                Ok(role) => Some((name, role)),
                Err(e) => {
                    error!(
                        role = %name,
                        error = %e,
                        "Kubernetes auth role is invalid and was not loaded; its logins are refused"
                    );
                    None
                }
            }
        })
        .collect())
}

/// Defines which service accounts and namespaces may authenticate under a role,
/// and what wslvault tenant + policies they receive.
///
/// Unknown fields are refused: a misspelled optional one (`audiences` for
/// `audience`) would otherwise be dropped silently and loosen the role.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesRoleConfig {
    /// Allowed namespace names.  Use `["*"]` to allow all namespaces.
    pub bound_service_account_namespaces: Vec<String>,

    /// Allowed service-account names.  Use `["*"]` to allow all SAs.
    pub bound_service_account_names: Vec<String>,

    /// wslvault tenant_id assigned to principals authenticated via this role.
    /// A UUID: a role naming a slug or a typo is refused when the config is
    /// loaded, rather than at every login under it.
    pub tenant_id: uuid::Uuid,

    /// wslvault policy names granted to principals authenticated via this role.
    pub policies: Vec<String>,

    /// Audience the service-account JWT must carry (HashiCorp Vault's role
    /// `audience`). When set, TokenReview is asked to validate against it and
    /// JWKS mode checks `aud`, so a token minted for the API server — or for
    /// any other consumer — is not accepted here.
    ///
    /// Required in JWKS mode: a role without it, or with an empty one, refuses
    /// every login there.
    /// TokenReview mode may leave it unset; the API server then checks the
    /// token against its own audiences, so any token valid for the API server
    /// (such as a pod's default mounted token) is accepted.
    #[serde(default)]
    pub audience: Option<String>,
}

// ── Kubernetes API wire types ─────────────────────────────────────────────────

/// The subset of a Kubernetes `TokenReview` request that we need to send.
#[derive(Debug, Serialize)]
struct TokenReviewRequest {
    #[serde(rename = "apiVersion")]
    api_version: &'static str,
    kind: &'static str,
    spec: TokenReviewSpec,
}

#[derive(Debug, Serialize)]
struct TokenReviewSpec {
    token: String,
    /// Empty means "the API server's default audiences".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    audiences: Vec<String>,
}

/// Subset of the Kubernetes `TokenReview` response that we care about.
#[derive(Debug, Deserialize)]
struct TokenReviewResponse {
    status: TokenReviewStatus,
}

#[derive(Debug, Deserialize)]
struct TokenReviewStatus {
    authenticated: Option<bool>,
    user: Option<TokenReviewUser>,
    /// Audiences the token was validated against, from the requested set.
    #[serde(default)]
    audiences: Vec<String>,
    /// Why the token was not authenticated. Logged, never returned.
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenReviewUser {
    username: Option<String>,
}

/// Standard Kubernetes SA username format:
/// `system:serviceaccount:<namespace>:<name>`.
#[derive(Debug, Clone)]
pub struct ServiceAccountIdentity {
    pub namespace: String,
    pub name: String,
}

/// The claims we need from a service-account JWT for offline JWKS validation.
#[derive(Debug, Deserialize)]
struct SaJwtClaims {
    /// Kubernetes service-account namespace (k8s.io claim).
    #[serde(rename = "kubernetes.io/serviceaccount/namespace")]
    namespace: Option<String>,
    /// Kubernetes service-account name (k8s.io claim).
    #[serde(rename = "kubernetes.io/serviceaccount/service-account.name")]
    sa_name: Option<String>,
    /// Generic subject that contains `system:serviceaccount:<ns>:<name>`.
    sub: Option<String>,
}

// ── JWKS cache entry (mirrors oidc.rs pattern) ────────────────────────────────

struct JwksCacheEntry {
    key_set: JwkSet,
    fetched_at: Instant,
}

// ── Manager ───────────────────────────────────────────────────────────────────

/// Validates Kubernetes service-account tokens and translates them into
/// wslvault tenant + policy assignments.
pub struct KubernetesManager {
    config: KubernetesConfig,
    http_client: Client,
    /// In-memory JWKS cache; keyed by the cluster issuer URL.
    jwks_cache: Arc<RwLock<HashMap<String, JwksCacheEntry>>>,
}

/// Result of a successful Kubernetes authentication.
#[derive(Debug, Clone)]
pub struct KubernetesValidationResult {
    pub namespace: String,
    pub service_account_name: String,
    pub tenant_id: String,
    pub policies: Vec<String>,
}

impl KubernetesManager {
    /// Constructs a new manager from the given configuration.
    pub fn new(config: KubernetesConfig) -> Result<Self, KubernetesError> {
        // Without it every login under a known role would answer 502, unlike
        // an unknown role's 403.
        let jwks = matches!(config.validation_mode, Some(ValidationMode::Jwks));
        if jwks && config.issuer.as_deref().is_none_or(str::is_empty) {
            return Err(KubernetesError::Config(
                "issuer is required for JWKS validation mode".to_string(),
            ));
        }
        if jwks {
            // Refused at login (see `authenticate`); said at startup too, so a
            // deploy shows it before the first login does. The other roles
            // keep working.
            for (name, _) in config
                .roles
                .iter()
                .filter(|(_, r)| r.audience.as_deref().is_none_or(str::is_empty))
            {
                error!(role = %name, "{}", KubernetesError::MissingAudience(name.clone()));
            }
        }
        let client_builder = reqwest::Client::builder();
        let client_builder = if config.tls_skip_verify {
            warn!("Kubernetes auth: TLS verification disabled — not safe for production");
            client_builder.danger_accept_invalid_certs(true)
        } else {
            match resolve_ca_path(config.ca_cert_path.as_deref()) {
                Some(path) => {
                    let pem = std::fs::read(&path).map_err(|e| {
                        KubernetesError::Config(format!("read CA bundle {path}: {e}"))
                    })?;
                    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
                        KubernetesError::Config(format!("parse CA bundle {path}: {e}"))
                    })?;
                    if certs.is_empty() {
                        return Err(KubernetesError::Config(format!(
                            "CA bundle {path} holds no certificates"
                        )));
                    }
                    info!(path = %path, certs = certs.len(), "Kubernetes auth: trusting cluster CA");
                    certs
                        .into_iter()
                        .fold(client_builder, |b, c| b.add_root_certificate(c))
                }
                None => client_builder,
            }
        };

        let http_client = client_builder
            .build()
            .map_err(|e| KubernetesError::Config(format!("build HTTP client: {e}")))?;

        Ok(Self {
            config,
            http_client,
            jwks_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Authenticates a Kubernetes service-account JWT for the named role.
    ///
    /// Validates the token via TokenReview or JWKS depending on
    /// `validation_mode`, then checks role bindings.
    pub async fn authenticate(
        &self,
        sa_jwt: &str,
        role_name: &str,
    ) -> Result<KubernetesValidationResult, KubernetesError> {
        // Validate role name input before any network calls.
        validate_k8s_name(role_name).map_err(|_| KubernetesError::InvalidRoleName)?;

        // Look up the role configuration.
        let role = self
            .config
            .roles
            .get(role_name)
            .ok_or_else(|| KubernetesError::RoleNotFound(role_name.to_string()))?
            .clone();

        // Validate the JWT and extract the service-account identity.
        let identity = match self
            .config
            .validation_mode
            .as_ref()
            .unwrap_or(&ValidationMode::TokenReview)
        {
            ValidationMode::TokenReview => {
                self.validate_via_token_review(sa_jwt, role.audience.as_deref())
                    .await?
            }
            ValidationMode::Jwks => {
                let audience = role
                    .audience
                    .as_deref()
                    .filter(|a| !a.is_empty())
                    .ok_or_else(|| KubernetesError::MissingAudience(role_name.to_string()))?;
                self.validate_via_jwks(sa_jwt, audience).await?
            }
        };

        // Check role bindings.
        self.check_role_bindings(&identity, role_name, &role)?;

        info!(
            namespace = %identity.namespace,
            service_account = %identity.name,
            role = %role_name,
            tenant_id = %role.tenant_id,
            "Kubernetes service-account authenticated"
        );

        Ok(KubernetesValidationResult {
            namespace: identity.namespace,
            service_account_name: identity.name,
            tenant_id: role.tenant_id.to_string(),
            policies: role.policies,
        })
    }

    // ── TokenReview validation ────────────────────────────────────────────────

    /// Calls the Kubernetes TokenReview API to validate the SA token.
    async fn validate_via_token_review(
        &self,
        sa_jwt: &str,
        audience: Option<&str>,
    ) -> Result<ServiceAccountIdentity, KubernetesError> {
        let reviewer_token = self.reviewer_token().await?;

        let url = format!(
            "{}/apis/authentication.k8s.io/v1/tokenreviews",
            self.config.kubernetes_host.trim_end_matches('/')
        );

        let body = TokenReviewRequest {
            api_version: "authentication.k8s.io/v1",
            kind: "TokenReview",
            spec: TokenReviewSpec {
                token: sa_jwt.to_string(),
                audiences: audience.map(|a| vec![a.to_string()]).unwrap_or_default(),
            },
        };

        let response = self
            .http_client
            .post(&url)
            .bearer_auth(&reviewer_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| KubernetesError::TokenReviewFailed(format!("HTTP request: {e}")))?;

        if !response.status().is_success() {
            return Err(KubernetesError::TokenReviewFailed(format!(
                "API server returned HTTP {}",
                response.status()
            )));
        }

        let review: TokenReviewResponse = response
            .json()
            .await
            .map_err(|e| KubernetesError::TokenReviewFailed(format!("parse response: {e}")))?;

        if review.status.authenticated != Some(true) {
            return Err(KubernetesError::JwtValidation(format!(
                "token review: not authenticated: {}",
                review.status.error.as_deref().unwrap_or("no reason given")
            )));
        }

        // An authenticator that is not audience-aware can authenticate a token
        // without checking the requested audiences; the API docs make the
        // caller responsible for confirming the intersection is non-empty.
        check_review_audience(audience, &review.status.audiences)?;

        // The `username` field contains `system:serviceaccount:<ns>:<sa>`.
        let username = review.status.user.and_then(|u| u.username).ok_or_else(|| {
            KubernetesError::TokenReviewFailed("no username in token review response".to_string())
        })?;

        parse_sa_username(&username)
    }

    /// The reviewer bearer token: inline config, else the configured file,
    /// else the in-cluster mount. The file is re-read on every call because
    /// the kubelet rotates projected tokens in place.
    async fn reviewer_token(&self) -> Result<String, KubernetesError> {
        if let Some(t) = self
            .config
            .reviewer_token
            .as_deref()
            .filter(|t| !t.is_empty())
        {
            return Ok(t.to_string());
        }
        let path = self
            .config
            .reviewer_token_path
            .clone()
            .unwrap_or_else(|| IN_CLUSTER_TOKEN_PATH.to_string());
        let token = tokio::fs::read_to_string(&path).await.map_err(|e| {
            KubernetesError::TokenReviewFailed(format!(
                "reviewer token unavailable: set reviewer_token or reviewer_token_path \
                 (read {path}: {e})"
            ))
        })?;
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err(KubernetesError::TokenReviewFailed(format!(
                "reviewer token file {path} is empty"
            )));
        }
        Ok(token)
    }

    // ── JWKS / offline validation ─────────────────────────────────────────────

    /// Validates the SA JWT offline using the cluster's OIDC JWKS.
    async fn validate_via_jwks(
        &self,
        sa_jwt: &str,
        audience: &str,
    ) -> Result<ServiceAccountIdentity, KubernetesError> {
        let issuer = self.config.issuer.as_deref().ok_or_else(|| {
            KubernetesError::JwksFetch("issuer is required for JWKS validation mode".to_string())
        })?;

        let key_set = self.get_jwks(issuer).await?;

        // Decode the JWT header to find the key ID.
        let header = decode_header(sa_jwt)
            .map_err(|e| KubernetesError::JwtValidation(format!("decode header: {e}")))?;

        let jwk = if let Some(kid) = &header.kid {
            key_set
                .find(kid)
                .ok_or_else(|| KubernetesError::JwtValidation(format!("no JWK for kid '{kid}'")))?
        } else {
            key_set
                .keys
                .iter()
                .find(|k| matches!(k.algorithm, AlgorithmParameters::RSA(_)))
                .ok_or_else(|| KubernetesError::JwtValidation("no RSA key in JWKS".to_string()))?
        };

        let decoding_key = DecodingKey::from_jwk(jwk)
            .map_err(|e| KubernetesError::JwtValidation(format!("build decoding key: {e}")))?;

        let algorithm = jwk
            .common
            .key_algorithm
            .and_then(|a| format!("{a}").parse::<Algorithm>().ok())
            .unwrap_or(header.alg);

        let mut validation = Validation::new(algorithm);
        validation.set_issuer(&[issuer]);
        validation.validate_exp = true;
        validation.leeway = 0;
        validation.set_audience(&[audience]);
        // jsonwebtoken checks `iss` and `aud` only when the token carries them.
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);

        let token_data = decode::<SaJwtClaims>(sa_jwt, &decoding_key, &validation)
            .map_err(|e| KubernetesError::JwtValidation(format!("validate token: {e}")))?;

        let claims = token_data.claims;

        // Extract SA identity from claims.  Prefer the dedicated k8s.io claims;
        // fall back to parsing the `sub` field.
        let (namespace, name) = if let (Some(ns), Some(sa)) = (&claims.namespace, &claims.sa_name) {
            (ns.clone(), sa.clone())
        } else if let Some(sub) = &claims.sub {
            let identity = parse_sa_username(sub)?;
            (identity.namespace, identity.name)
        } else {
            return Err(KubernetesError::JwtValidation(
                "cannot determine service account identity from JWT claims".to_string(),
            ));
        };

        Ok(ServiceAccountIdentity { namespace, name })
    }

    /// Returns JWKS for the given issuer, refreshing from the network when
    /// the cache entry is absent or stale (same double-checked-lock pattern as
    /// `oidc.rs`).
    async fn get_jwks(&self, issuer: &str) -> Result<JwkSet, KubernetesError> {
        // Fast path: read lock.
        {
            let cache = self.jwks_cache.read().await;
            if let Some(entry) = cache.get(issuer) {
                if entry.fetched_at.elapsed().as_secs() < JWKS_CACHE_TTL_SECS {
                    return Ok(entry.key_set.clone());
                }
            }
        }

        // Slow path: write lock with double-check.
        let mut cache = self.jwks_cache.write().await;
        if let Some(entry) = cache.get(issuer) {
            if entry.fetched_at.elapsed().as_secs() < JWKS_CACHE_TTL_SECS {
                return Ok(entry.key_set.clone());
            }
        }

        // Discover the JWKS URI via the cluster's OIDC configuration endpoint.
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );

        let discovery_resp = self
            .http_client
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| KubernetesError::JwksFetch(format!("discovery HTTP request: {e}")))?;

        #[derive(Deserialize)]
        struct DiscoveryDoc {
            jwks_uri: String,
        }

        let discovery: DiscoveryDoc = discovery_resp
            .json()
            .await
            .map_err(|e| KubernetesError::JwksFetch(format!("parse discovery doc: {e}")))?;

        let jwks_resp = self
            .http_client
            .get(&discovery.jwks_uri)
            .send()
            .await
            .map_err(|e| KubernetesError::JwksFetch(format!("JWKS HTTP request: {e}")))?;

        let key_set: JwkSet = jwks_resp
            .json()
            .await
            .map_err(|e| KubernetesError::JwksFetch(format!("parse JWKS: {e}")))?;

        cache.insert(
            issuer.to_string(),
            JwksCacheEntry {
                key_set: key_set.clone(),
                fetched_at: Instant::now(),
            },
        );

        Ok(key_set)
    }

    // ── Role binding check ────────────────────────────────────────────────────

    /// Checks whether `identity` satisfies the role's binding constraints.
    pub fn check_role_bindings(
        &self,
        identity: &ServiceAccountIdentity,
        role_name: &str,
        role: &KubernetesRoleConfig,
    ) -> Result<(), KubernetesError> {
        let namespace_allowed = role
            .bound_service_account_namespaces
            .iter()
            .any(|ns| ns == "*" || ns == &identity.namespace);

        let sa_allowed = role
            .bound_service_account_names
            .iter()
            .any(|sa| sa == "*" || sa == &identity.name);

        if !namespace_allowed || !sa_allowed {
            return Err(KubernetesError::UnboundServiceAccount {
                namespace: identity.namespace.clone(),
                name: identity.name.clone(),
                role: role_name.to_string(),
            });
        }

        Ok(())
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// The CA bundle to trust for the API server: the configured path, else the
/// in-cluster mount when present, else none (public roots only).
fn resolve_ca_path(configured: Option<&str>) -> Option<String> {
    match configured.filter(|p| !p.is_empty()) {
        Some(p) => Some(p.to_string()),
        None => std::path::Path::new(IN_CLUSTER_CA_PATH)
            .exists()
            .then(|| IN_CLUSTER_CA_PATH.to_string()),
    }
}

/// When a role pins an audience, the TokenReview must report it back in
/// `status.audiences`; otherwise the token was not validated against it.
/// Unpinned, the review named no audience, so the API server checked the
/// token against its own (`--api-audiences`) and refused one minted for
/// another consumer; an empty `status.audiences` means exactly that.
fn check_review_audience(
    requested: Option<&str>,
    returned: &[String],
) -> Result<(), KubernetesError> {
    match requested {
        Some(aud) if !returned.iter().any(|r| r == aud) => Err(KubernetesError::JwtValidation(
            format!("token review: token is not valid for audience '{aud}'"),
        )),
        _ => Ok(()),
    }
}

/// Parses a Kubernetes SA username of the form
/// `system:serviceaccount:<namespace>:<name>`.
pub fn parse_sa_username(username: &str) -> Result<ServiceAccountIdentity, KubernetesError> {
    // Expected format: "system:serviceaccount:<namespace>:<name>"
    let prefix = "system:serviceaccount:";
    let rest = username.strip_prefix(prefix).ok_or_else(|| {
        KubernetesError::JwtValidation(format!("unexpected SA username format: '{username}'"))
    })?;

    let mut parts = rest.splitn(2, ':');
    let namespace = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KubernetesError::JwtValidation("empty namespace in SA username".to_string())
        })?
        .to_string();
    let name = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KubernetesError::JwtValidation("empty name in SA username".to_string()))?
        .to_string();

    Ok(ServiceAccountIdentity { namespace, name })
}

/// Validates that a Kubernetes resource name contains only permitted characters.
///
/// Allowed: alphanumeric, `-`, `:`, `.`  (covers namespace/SA names and role names).
fn validate_k8s_name(name: &str) -> Result<(), ()> {
    if name.is_empty() || name.len() > MAX_ROLE_NAME_LEN {
        return Err(());
    }
    if name
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == ':' || c == '.')
    {
        Ok(())
    } else {
        Err(())
    }
}

// ── HTTP layer ────────────────────────────────────────────────────────────────

/// Shared state for Kubernetes auth HTTP handlers.
#[derive(Clone)]
pub struct KubernetesState {
    pub manager: Arc<KubernetesManager>,
    pub token_manager: TokenManager,
    /// Per-tenant Ed25519 signing keys. When present, issued tokens are signed
    /// with the tenant's own key, exactly as API-key logins are; the shared
    /// HS256 secret is only a fallback for deployments without them.
    pub signing_keys: Option<crate::signing_keys::SigningKeys>,
}

/// Mint the session token for an authenticated service account. See
/// [`crate::signing_keys::issue`]. Never a superuser: a role grants one
/// tenant's policies.
async fn issue_k8s_token(
    state: &KubernetesState,
    subject: &str,
    tenant_id: &str,
    policies: Vec<String>,
) -> Result<(String, chrono::DateTime<chrono::Utc>), crate::signing_keys::IssueError> {
    crate::signing_keys::issue(
        &state.token_manager,
        state.signing_keys.as_ref(),
        subject,
        tenant_id,
        policies,
        K8S_JWT_TTL_SECONDS,
        false,
    )
    .await
}

/// Request body for `POST /v1/auth/kubernetes/login`.
#[derive(Debug, Deserialize)]
pub struct KubernetesLoginRequest {
    /// The service-account projected token JWT.
    pub jwt: String,
    /// The role name configured in `VAULT_K8S_CONFIG`.
    pub role: String,
}

/// Response body from `POST /v1/auth/kubernetes/login`.
#[derive(Debug, Serialize)]
pub struct KubernetesLoginResponse {
    pub token: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub tenant_id: String,
    pub policies: Vec<String>,
    pub namespace: String,
    pub service_account_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    /// HashiCorp Vault's login shape. Vault clients — the External Secrets
    /// Operator among them — read the token from `auth.client_token` and fail
    /// with "did not return client token" without it. The top-level fields
    /// above stay for existing native callers.
    pub auth: VaultLoginAuth,
}

/// The `auth` block of a HashiCorp Vault login response (`api.SecretAuth`).
#[derive(Debug, Serialize)]
pub struct VaultLoginAuth {
    pub client_token: String,
    /// wslvault tokens have no accessor; Vault clients accept an empty one.
    pub accessor: String,
    pub policies: Vec<String>,
    pub token_policies: Vec<String>,
    pub metadata: HashMap<String, String>,
    /// Seconds until the token expires.
    pub lease_duration: i64,
    /// Not renewable: clients log in again, which is what ESO does.
    pub renewable: bool,
    pub entity_id: String,
}

impl VaultLoginAuth {
    fn new(
        token: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
        tenant_id: &str,
        policies: &[String],
        namespace: &str,
        service_account_name: &str,
        role: &str,
    ) -> Self {
        let metadata = HashMap::from([
            ("tenant_id".to_string(), tenant_id.to_string()),
            ("role".to_string(), role.to_string()),
            (
                "service_account_namespace".to_string(),
                namespace.to_string(),
            ),
            (
                "service_account_name".to_string(),
                service_account_name.to_string(),
            ),
        ]);
        Self {
            client_token: token.to_string(),
            accessor: String::new(),
            policies: policies.to_vec(),
            token_policies: policies.to_vec(),
            metadata,
            lease_duration: (expires_at - chrono::Utc::now()).num_seconds().max(0),
            renewable: false,
            entity_id: String::new(),
        }
    }
}

/// `POST|PUT /v1/auth/kubernetes/login` — authenticate a Kubernetes SA token.
pub async fn handle_kubernetes_login(
    State(state): State<KubernetesState>,
    Json(payload): Json<KubernetesLoginRequest>,
) -> impl IntoResponse {
    match state
        .manager
        .authenticate(&payload.jwt, &payload.role)
        .await
    {
        Ok(result) => {
            // Prefixed like every other method's (`aws:`, `azure:`, `mtls:`,
            // `oidc:`): a bare `ns:sa` from a namespace named `azure` was
            // another method's principal.
            let subject = format!("k8s:{}:{}", result.namespace, result.service_account_name);
            match issue_k8s_token(&state, &subject, &result.tenant_id, result.policies.clone())
                .await
            {
                Ok((token, expires_at)) => {
                    let lease_id = crate::lease_client::try_create_token_lease(
                        &result.tenant_id,
                        &subject,
                        &token,
                        K8S_JWT_TTL_SECONDS,
                    )
                    .await;
                    let auth = VaultLoginAuth::new(
                        &token,
                        expires_at,
                        &result.tenant_id,
                        &result.policies,
                        &result.namespace,
                        &result.service_account_name,
                        &payload.role,
                    );
                    (
                        StatusCode::OK,
                        Json(KubernetesLoginResponse {
                            auth,
                            token,
                            expires_at,
                            tenant_id: result.tenant_id,
                            policies: result.policies,
                            namespace: result.namespace,
                            service_account_name: result.service_account_name,
                            lease_id,
                        }),
                    )
                        .into_response()
                }
                Err(e) => KubernetesError::TokenIssuance(e).into_response(),
            }
        }
        Err(err) => {
            warn!(role = %payload.role, error = %err, "Kubernetes auth login failed");
            err.into_response()
        }
    }
}

/// Builds the axum [`Router`] for Kubernetes auth routes.
pub fn router(state: KubernetesState) -> Router {
    Router::new()
        // Vault accepts POST and PUT for auth-method logins; the HashiCorp Go
        // client — and so the External Secrets Operator — sends PUT
        // (`Logical().Write`). POST alone answered ESO with 405.
        .route(
            "/v1/auth/kubernetes/login",
            post(handle_kubernetes_login).put(handle_kubernetes_login),
        )
        .with_state(state)
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_manager(roles: HashMap<String, KubernetesRoleConfig>) -> KubernetesManager {
        KubernetesManager::new(KubernetesConfig {
            kubernetes_host: "https://kubernetes.default.svc".to_string(),
            reviewer_token: Some("test-reviewer-token".to_string()),
            reviewer_token_path: None,
            ca_cert_path: None,
            issuer: None,
            tls_skip_verify: false,
            validation_mode: None,
            roles,
        })
        .unwrap()
    }

    fn make_role(namespaces: Vec<&str>, sa_names: Vec<&str>) -> KubernetesRoleConfig {
        KubernetesRoleConfig {
            bound_service_account_namespaces: namespaces.into_iter().map(str::to_owned).collect(),
            bound_service_account_names: sa_names.into_iter().map(str::to_owned).collect(),
            tenant_id: uuid::Uuid::now_v7(),
            policies: vec!["read".to_string()],
            audience: None,
        }
    }

    // ── SA username parsing ───────────────────────────────────────────────────

    #[test]
    fn parse_sa_username_valid() {
        let identity = parse_sa_username("system:serviceaccount:default:my-app").unwrap();
        assert_eq!(identity.namespace, "default");
        assert_eq!(identity.name, "my-app");
    }

    #[test]
    fn parse_sa_username_namespaced_colon() {
        // Namespace itself can contain hyphens.
        let identity = parse_sa_username("system:serviceaccount:kube-system:coredns").unwrap();
        assert_eq!(identity.namespace, "kube-system");
        assert_eq!(identity.name, "coredns");
    }

    #[test]
    fn parse_sa_username_invalid_prefix() {
        let err = parse_sa_username("k8s:serviceaccount:default:sa").unwrap_err();
        assert!(matches!(err, KubernetesError::JwtValidation(_)));
    }

    #[test]
    fn parse_sa_username_missing_name() {
        // Format: "system:serviceaccount:<namespace>" — no name segment.
        let err = parse_sa_username("system:serviceaccount:default:").unwrap_err();
        assert!(matches!(err, KubernetesError::JwtValidation(_)));
    }

    // ── Role binding ─────────────────────────────────────────────────────────

    #[test]
    fn check_role_bindings_exact_match_passes() {
        let mut roles = HashMap::new();
        roles.insert(
            "my-role".to_string(),
            make_role(vec!["default"], vec!["my-app"]),
        );
        let mgr = make_manager(roles);

        let identity = ServiceAccountIdentity {
            namespace: "default".to_string(),
            name: "my-app".to_string(),
        };
        let role = mgr.config.roles.get("my-role").unwrap();
        assert!(mgr.check_role_bindings(&identity, "my-role", role).is_ok());
    }

    #[test]
    fn check_role_bindings_wildcard_namespace_passes() {
        let mut roles = HashMap::new();
        roles.insert("any-ns".to_string(), make_role(vec!["*"], vec!["my-app"]));
        let mgr = make_manager(roles);

        let identity = ServiceAccountIdentity {
            namespace: "production".to_string(),
            name: "my-app".to_string(),
        };
        let role = mgr.config.roles.get("any-ns").unwrap();
        assert!(mgr.check_role_bindings(&identity, "any-ns", role).is_ok());
    }

    #[test]
    fn check_role_bindings_wildcard_sa_passes() {
        let mut roles = HashMap::new();
        roles.insert("any-sa".to_string(), make_role(vec!["default"], vec!["*"]));
        let mgr = make_manager(roles);

        let identity = ServiceAccountIdentity {
            namespace: "default".to_string(),
            name: "whatever".to_string(),
        };
        let role = mgr.config.roles.get("any-sa").unwrap();
        assert!(mgr.check_role_bindings(&identity, "any-sa", role).is_ok());
    }

    #[test]
    fn check_role_bindings_wrong_namespace_fails() {
        let mut roles = HashMap::new();
        roles.insert("strict".to_string(), make_role(vec!["staging"], vec!["*"]));
        let mgr = make_manager(roles);

        let identity = ServiceAccountIdentity {
            namespace: "production".to_string(),
            name: "app".to_string(),
        };
        let role = mgr.config.roles.get("strict").unwrap();
        let err = mgr
            .check_role_bindings(&identity, "strict", role)
            .unwrap_err();
        assert!(matches!(err, KubernetesError::UnboundServiceAccount { .. }));
    }

    #[test]
    fn check_role_bindings_wrong_sa_name_fails() {
        let mut roles = HashMap::new();
        roles.insert(
            "strict-sa".to_string(),
            make_role(vec!["*"], vec!["allowed-app"]),
        );
        let mgr = make_manager(roles);

        let identity = ServiceAccountIdentity {
            namespace: "default".to_string(),
            name: "evil-app".to_string(),
        };
        let role = mgr.config.roles.get("strict-sa").unwrap();
        let err = mgr
            .check_role_bindings(&identity, "strict-sa", role)
            .unwrap_err();
        assert!(matches!(err, KubernetesError::UnboundServiceAccount { .. }));
    }

    #[test]
    fn role_not_found_returns_correct_error() {
        let mgr = make_manager(HashMap::new());
        // Can't call authenticate without a network, so test role lookup via config.
        let role = mgr.config.roles.get("missing-role");
        assert!(role.is_none());
    }

    // ── validate_k8s_name ─────────────────────────────────────────────────────

    #[test]
    fn validate_k8s_name_allows_alphanumeric_and_hyphens() {
        assert!(validate_k8s_name("my-role-123").is_ok());
    }

    #[test]
    fn validate_k8s_name_rejects_special_characters() {
        assert!(validate_k8s_name("role!name").is_err());
        assert!(validate_k8s_name("role name").is_err());
    }

    #[test]
    fn validate_k8s_name_rejects_empty() {
        assert!(validate_k8s_name("").is_err());
    }

    // ── Config, CA trust, reviewer token, audience ───────────────────────────

    fn temp_file(name: &str, contents: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "wslv-k8s-{}-{}-{name}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn config_parses_with_only_host_and_roles() {
        // VAULT_K8S_CONFIG written by the chart sets only what it needs;
        // tls_skip_verify, reviewer_token and the paths must all default.
        let cfg: KubernetesConfig = serde_json::from_str(
            r#"{"kubernetes_host":"https://kubernetes.default.svc",
                "roles":{"r":{"bound_service_account_namespaces":["ns"],
                              "bound_service_account_names":["sa"],
                              "tenant_id":"01a1d5fc-3bf9-7d73-a62d-b56cf842bf48",
                              "policies":["p"],"audience":"wslvault"}}}"#,
        )
        .unwrap();
        assert!(!cfg.tls_skip_verify);
        assert!(cfg.reviewer_token.is_none());
        assert!(cfg.reviewer_token_path.is_none());
        assert_eq!(cfg.roles["r"].audience.as_deref(), Some("wslvault"));
    }

    #[test]
    fn role_audience_defaults_to_none() {
        let role: KubernetesRoleConfig = serde_json::from_str(
            r#"{"bound_service_account_namespaces":["ns"],"bound_service_account_names":["sa"],
                "tenant_id":"01a1d5fc-3bf9-7d73-a62d-b56cf842bf48","policies":[]}"#,
        )
        .unwrap();
        assert!(role.audience.is_none());
    }

    #[test]
    fn resolve_ca_path_prefers_configured_path() {
        assert_eq!(
            resolve_ca_path(Some("/etc/custom/ca.pem")).as_deref(),
            Some("/etc/custom/ca.pem")
        );
    }

    #[test]
    fn new_fails_closed_on_unreadable_ca_bundle() {
        let mut cfg = make_manager(HashMap::new()).config;
        cfg.ca_cert_path = Some("/nonexistent/wslvault/ca.crt".to_string());
        let err = KubernetesManager::new(cfg).err().expect("must fail");
        assert!(err.to_string().contains("read CA bundle"), "{err}");
    }

    #[test]
    fn new_fails_closed_on_empty_ca_bundle() {
        let mut cfg = make_manager(HashMap::new()).config;
        cfg.ca_cert_path = Some(temp_file("empty-ca.crt", "not a certificate\n"));
        assert!(KubernetesManager::new(cfg).is_err());
    }

    #[tokio::test]
    async fn reviewer_token_inline_wins() {
        let mgr = make_manager(HashMap::new());
        assert_eq!(mgr.reviewer_token().await.unwrap(), "test-reviewer-token");
    }

    #[tokio::test]
    async fn reviewer_token_is_read_from_file_each_time() {
        let path = temp_file("reviewer-token", "first\n");
        let mut cfg = make_manager(HashMap::new()).config;
        cfg.reviewer_token = None;
        cfg.reviewer_token_path = Some(path.clone());
        let mgr = KubernetesManager::new(cfg).unwrap();
        assert_eq!(mgr.reviewer_token().await.unwrap(), "first");
        // The kubelet rotates the projected token in place.
        std::fs::write(&path, "second").unwrap();
        assert_eq!(mgr.reviewer_token().await.unwrap(), "second");
    }

    #[tokio::test]
    async fn reviewer_token_missing_file_is_an_error() {
        let mut cfg = make_manager(HashMap::new()).config;
        cfg.reviewer_token = None;
        cfg.reviewer_token_path = Some("/nonexistent/wslvault/token".to_string());
        let mgr = KubernetesManager::new(cfg).unwrap();
        assert!(mgr.reviewer_token().await.is_err());
    }

    #[test]
    fn review_audience_unpinned_accepts_anything() {
        assert!(check_review_audience(None, &[]).is_ok());
    }

    #[test]
    fn review_audience_pinned_requires_echo() {
        assert!(check_review_audience(Some("wslvault"), &["wslvault".to_string()]).is_ok());
        assert!(check_review_audience(Some("wslvault"), &[]).is_err());
        assert!(check_review_audience(
            Some("wslvault"),
            &["https://kubernetes.default.svc.cluster.local".to_string()]
        )
        .is_err());
    }

    #[test]
    fn token_review_spec_omits_empty_audiences() {
        let unpinned = serde_json::to_value(TokenReviewSpec {
            token: "t".into(),
            audiences: vec![],
        })
        .unwrap();
        assert!(unpinned.get("audiences").is_none());
        let pinned = serde_json::to_value(TokenReviewSpec {
            token: "t".into(),
            audiences: vec!["wslvault".into()],
        })
        .unwrap();
        assert_eq!(pinned["audiences"], serde_json::json!(["wslvault"]));
    }

    #[test]
    fn login_response_has_vault_auth_block() {
        // Shape the HashiCorp Vault Go client (and so ESO) decodes:
        // secret.Auth.ClientToken must be present and non-empty.
        let expires_at = chrono::Utc::now() + chrono::Duration::seconds(3600);
        let policies = vec!["closeknitty-prod-read".to_string()];
        let auth = VaultLoginAuth::new(
            "jwt-value",
            expires_at,
            "tenant-1",
            &policies,
            "external-secrets",
            "closeknitty-prod",
            "closeknitty-prod",
        );
        let body = serde_json::to_value(KubernetesLoginResponse {
            token: "jwt-value".into(),
            expires_at,
            tenant_id: "tenant-1".into(),
            policies: policies.clone(),
            namespace: "external-secrets".into(),
            service_account_name: "closeknitty-prod".into(),
            lease_id: None,
            auth,
        })
        .unwrap();
        assert_eq!(body["auth"]["client_token"], "jwt-value");
        assert_eq!(body["auth"]["policies"], serde_json::json!(policies));
        assert_eq!(body["auth"]["renewable"], false);
        assert_eq!(body["auth"]["metadata"]["tenant_id"], "tenant-1");
        let lease = body["auth"]["lease_duration"].as_i64().unwrap();
        assert!((3590..=3600).contains(&lease), "lease_duration {lease}");
        // Native callers keep their top-level token.
        assert_eq!(body["token"], "jwt-value");
    }

    // ── HTTP routing and token signing ──────────────────────────────────────

    fn test_state(signing_keys: Option<crate::signing_keys::SigningKeys>) -> KubernetesState {
        KubernetesState {
            manager: Arc::new(make_manager(HashMap::new())),
            token_manager: TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!"),
            signing_keys,
        }
    }

    async fn login_status(method: &str) -> StatusCode {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri("/v1/auth/kubernetes/login")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                r#"{"role":"no-such-role","jwt":"not-a-real-token"}"#,
            ))
            .unwrap();
        router(test_state(None))
            .oneshot(req)
            .await
            .unwrap()
            .status()
    }

    /// The HashiCorp Vault Go client — and so the External Secrets Operator —
    /// logs in with PUT (`Logical().Write`). A POST-only route answered 405.
    #[tokio::test]
    async fn login_accepts_put_and_post() {
        // Both reach the handler, which rejects the unknown role before any
        // network call.
        assert_eq!(login_status("PUT").await, StatusCode::FORBIDDEN);
        assert_eq!(login_status("POST").await, StatusCode::FORBIDDEN);
    }

    async fn rendered(err: KubernetesError) -> (StatusCode, String) {
        let resp = err.into_response();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// The caller learns that it was refused, not why. An unknown role, a
    /// rejected token and an unbound service account answer alike, so roles
    /// cannot be enumerated; an upstream failure does not echo addresses or
    /// paths. The login handler logs the detail.
    #[tokio::test]
    async fn login_errors_do_not_reveal_detail() {
        let denied = rendered(KubernetesError::RoleNotFound("prod-db".into())).await;
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
        assert!(!denied.1.contains("prod-db"), "{}", denied.1);
        for err in [
            KubernetesError::JwtValidation("token review: not authenticated".into()),
            KubernetesError::UnboundServiceAccount {
                namespace: "ns".into(),
                name: "sa".into(),
                role: "prod-db".into(),
            },
            KubernetesError::MissingAudience("prod-db".into()),
        ] {
            assert_eq!(rendered(err).await, denied);
        }
        for err in [
            KubernetesError::TokenReviewFailed(
                "reviewer token unavailable (read /var/run/secrets/token: denied)".into(),
            ),
            KubernetesError::JwksFetch("discovery HTTP request: https://10.43.0.1/".into()),
        ] {
            let (status, body) = rendered(err).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert!(
                !body.contains("/var/run") && !body.contains("10.43"),
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn login_rejects_get() {
        assert_eq!(login_status("GET").await, StatusCode::METHOD_NOT_ALLOWED);
    }

    const GOOD_TENANT: &str = "01a1d5fc-3bf9-7d73-a62d-b56cf842bf48";

    /// A role binding ns/sa to `tenant`, with `extra` fields appended.
    fn role_json(tenant: &str, extra: &str) -> String {
        format!(
            r#"{{"bound_service_account_namespaces":["ns"],
                "bound_service_account_names":["sa"],
                "tenant_id":"{tenant}","policies":["p"]{extra}}}"#
        )
    }

    /// A review accepting the token as ns/sa, echoing no audience.
    fn accepted() -> serde_json::Value {
        serde_json::json!({"status": {"authenticated": true,
            "user": {"username": "system:serviceaccount:ns:sa"}}})
    }

    /// Login state for `roles` (a JSON object), against a stand-in API server
    /// whose TokenReview answers every request with `review`.
    async fn state_with_review(review: serde_json::Value, roles: &str) -> KubernetesState {
        let api = Router::new().route(
            "/apis/authentication.k8s.io/v1/tokenreviews",
            post(move || {
                let review = review.clone();
                async move { Json(review) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, api).await });
        let config: KubernetesConfig = serde_json::from_str(&format!(
            r#"{{"kubernetes_host":"{host}","reviewer_token":"reviewer","roles":{roles}}}"#
        ))
        .expect("a bad role must not fail the whole config");
        KubernetesState {
            manager: Arc::new(KubernetesManager::new(config).unwrap()),
            ..test_state(None)
        }
    }

    /// `PUT /v1/auth/kubernetes/login` for `role`: status, headers and body.
    async fn login(
        state: &KubernetesState,
        role: &str,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method("PUT")
            .uri("/v1/auth/kubernetes/login")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(format!(
                r#"{{"role":"{role}","jwt":"sa-token"}}"#
            )))
            .unwrap();
        let resp = router(state.clone()).oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (
            parts.status,
            parts.headers,
            String::from_utf8(body.to_vec()).unwrap(),
        )
    }

    /// A role whose tenant is not a UUID (a slug, a typo) is refused when the
    /// config loads, and only that role: the others keep logging in.
    #[tokio::test]
    async fn role_tenant_must_be_a_uuid() {
        let roles = format!(
            r#"{{"good":{},"slug":{},"typo":{}}}"#,
            role_json(GOOD_TENANT, ""),
            role_json("homelab", ""),
            role_json(&GOOD_TENANT[..35], ""),
        );
        let state = state_with_review(accepted(), &roles).await;
        assert_eq!(
            state.manager.config.roles.keys().collect::<Vec<_>>(),
            ["good"]
        );
        let (status, _, body) = login(&state, "good").await;
        assert_eq!(status, StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["tenant_id"], GOOD_TENANT);
        assert_eq!(login(&state, "slug").await.0, StatusCode::FORBIDDEN);
    }

    /// A service account in a namespace named after another login method gets
    /// a principal of its own, not that method's (`azure:<object id>`).
    #[tokio::test]
    async fn the_principal_names_the_login_method() {
        let oid = "3f2b8c1e-7d4a-4e2b-9c1f-0a5b6c7d8e9f";
        let roles = format!(
            r#"{{"r":{{"bound_service_account_namespaces":["azure"],
                "bound_service_account_names":["{oid}"],
                "tenant_id":"{GOOD_TENANT}","policies":["p"]}}}}"#
        );
        let review = serde_json::json!({"status": {"authenticated": true,
            "user": {"username": format!("system:serviceaccount:azure:{oid}")}}});
        let state = state_with_review(review, &roles).await;
        let (status, _, body) = login(&state, "r").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        let claims = state
            .token_manager
            .validate_token(body["token"].as_str().unwrap())
            .unwrap();
        assert_eq!(claims.sub, format!("k8s:azure:{oid}"));
    }

    /// A role no login could use, or one carrying a field this service does
    /// not know, is skipped too. A misspelled `audiences` would otherwise be
    /// dropped and the role would accept tokens for any default audience.
    #[test]
    fn roles_with_bad_names_or_unknown_fields_are_skipped() {
        let config: KubernetesConfig = serde_json::from_str(&format!(
            r#"{{"kubernetes_host":"https://k8s","roles":
                {{"good":{},"bad_name":{},"misspelt":{}}}}}"#,
            role_json(GOOD_TENANT, ""),
            role_json(GOOD_TENANT, ""),
            role_json(GOOD_TENANT, r#","audiences":["wslvault"]"#),
        ))
        .unwrap();
        assert_eq!(config.roles.keys().collect::<Vec<_>>(), ["good"]);
    }

    /// Through the handler: a token the API server rejects, one it does not
    /// confirm for the role's audience, and a service account the role does
    /// not bind all answer as an unknown role does, in status, headers and
    /// body. The API server's reason is kept for the log only. A role name no
    /// role could have answers 400.
    #[tokio::test]
    async fn rejected_tokens_answer_like_an_unknown_role() {
        let other = format!(
            r#"{{"bound_service_account_namespaces":["ns2"],
                "bound_service_account_names":["sa2"],
                "tenant_id":"{GOOD_TENANT}","policies":["p"]}}"#
        );
        let roles = format!(
            r#"{{"open":{},"pinned":{},"other":{other}}}"#,
            role_json(GOOD_TENANT, ""),
            role_json(GOOD_TENANT, r#","audience":"wslvault""#),
        );
        let accepting = state_with_review(accepted(), &roles).await;
        let unknown = login(&accepting, "no-such-role").await;
        assert_eq!(unknown.0, StatusCode::FORBIDDEN);
        assert_eq!(login(&accepting, "open").await.0, StatusCode::OK);
        assert_eq!(login(&accepting, "pinned").await, unknown);
        assert_eq!(login(&accepting, "other").await, unknown);

        // A real API server omits `authenticated` when it is false.
        for review in [
            serde_json::json!({"status": {"user": {}, "error": "token has expired"}}),
            serde_json::json!({"status": {"authenticated": false,
                "error": "token has expired"}}),
        ] {
            let rejecting = state_with_review(review, &roles).await;
            assert_eq!(login(&rejecting, "open").await, unknown);
            let err = rejecting
                .manager
                .authenticate("sa-token", "open")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("token has expired"), "{err}");
        }

        let (status, _, body) = login(&accepting, "bad_name").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("invalid_role_name"), "{body}");
    }

    #[test]
    fn jwks_mode_requires_an_issuer() {
        let mut cfg = make_manager(HashMap::new()).config;
        cfg.validation_mode = Some(ValidationMode::Jwks);
        assert!(KubernetesManager::new(cfg.clone()).is_err());
        cfg.issuer = Some(String::new());
        assert!(KubernetesManager::new(cfg.clone()).is_err());
        cfg.issuer = Some("https://issuer.example".into());
        assert!(KubernetesManager::new(cfg).is_ok());
    }

    /// A JWKS-mode manager for `roles` (a JSON object), against a stand-in
    /// issuer serving discovery and one Ed25519 key; and a minter of that
    /// issuer's tokens for ns/sa, for audience `wslvault`, with `overrides`
    /// set over those claims (a `null` removes the claim).
    async fn jwks_manager(
        roles: &str,
    ) -> (KubernetesManager, impl Fn(serde_json::Value) -> String) {
        use axum::routing::get;
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use serde_json::json;

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let public = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.public_key());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let discovery = json!({ "jwks_uri": format!("{issuer}/jwks") });
        let jwks = json!({"keys": [{
            "kty": "OKP", "crv": "Ed25519", "x": x, "kid": "k1", "alg": "EdDSA",
        }]});
        let idp = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let discovery = discovery.clone();
                    async move { Json(discovery) }
                }),
            )
            .route(
                "/jwks",
                get(move || {
                    let jwks = jwks.clone();
                    async move { Json(jwks) }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, idp).await });

        let config: KubernetesConfig = serde_json::from_str(&format!(
            r#"{{"kubernetes_host":"https://k8s","validation_mode":"jwks",
                "issuer":"{issuer}","roles":{roles}}}"#
        ))
        .unwrap();
        let mint = move |overrides: serde_json::Value| {
            let now = chrono::Utc::now().timestamp();
            let mut claims = json!({
                "iss": issuer, "aud": ["wslvault"], "sub": "system:serviceaccount:ns:sa",
                "iat": now, "exp": now + 300,
            });
            for (k, v) in overrides.as_object().unwrap() {
                match v {
                    serde_json::Value::Null => claims.as_object_mut().unwrap().remove(k),
                    v => claims.as_object_mut().unwrap().insert(k.clone(), v.clone()),
                };
            }
            let mut header = jsonwebtoken::Header::new(Algorithm::EdDSA);
            header.kid = Some("k1".into());
            let key = jsonwebtoken::EncodingKey::from_ed_der(pkcs8.as_ref());
            jsonwebtoken::encode(&header, &claims, &key).unwrap()
        };
        (KubernetesManager::new(config).unwrap(), mint)
    }

    /// JWKS mode: the token must carry `exp`, `iss` and `aud`, its `iss` must
    /// be the issuer and its `aud` must hold the role's audience, so a token
    /// the cluster minted for another service cannot be replayed here. A role
    /// without an audience, or with an empty one, loads without taking the
    /// other roles down, and refuses every login with an error telling the
    /// operator to set it.
    #[tokio::test]
    async fn jwks_login_requires_the_role_audience() {
        use serde_json::json;

        let roles = format!(
            r#"{{"pinned":{},"bare":{},"empty":{}}}"#,
            role_json(GOOD_TENANT, r#","audience":"wslvault""#),
            role_json(GOOD_TENANT, ""),
            role_json(GOOD_TENANT, r#","audience":"""#),
        );
        let (mgr, mint) = jwks_manager(&roles).await;

        let ok = mgr.authenticate(&mint(json!({})), "pinned").await.unwrap();
        assert_eq!(
            (ok.namespace.as_str(), ok.tenant_id.as_str()),
            ("ns", GOOD_TENANT)
        );
        let both = mint(json!({ "aud": ["another-service", "wslvault"] }));
        assert!(mgr.authenticate(&both, "pinned").await.is_ok());

        for overrides in [
            json!({ "aud": ["another-service"] }),
            json!({ "aud": "another-service" }),
            json!({ "aud": null }),
            json!({ "iss": null }),
            json!({ "aud": 123 }),
            json!({ "iss": "https://other" }),
            json!({ "exp": null }),
        ] {
            let err = mgr
                .authenticate(&mint(overrides.clone()), "pinned")
                .await
                .unwrap_err();
            assert!(
                matches!(err, KubernetesError::JwtValidation(_)),
                "{overrides}: {err}"
            );
        }

        for (role, overrides) in [
            ("bare", json!({ "aud": ["another-service"] })),
            ("bare", json!({})),
            ("empty", json!({ "aud": [""] })),
            ("empty", json!({})),
        ] {
            let err = mgr.authenticate(&mint(overrides), role).await.unwrap_err();
            assert!(matches!(err, KubernetesError::MissingAudience(_)), "{err}");
            assert!(err.to_string().contains("set `audience`"), "{err}");
        }
    }

    #[tokio::test]
    async fn without_signing_keys_falls_back_to_hs256() {
        let state = test_state(None);
        let tenant = "01a1d5fc-3bf9-7d73-a62d-b56cf842bf48";
        let (token, _) = issue_k8s_token(&state, "prod:sa", tenant, vec!["p".into()])
            .await
            .unwrap();
        assert_eq!(decode_header(&token).unwrap().alg, Algorithm::HS256);
        let claims = state.token_manager.validate_token(&token).unwrap();
        assert_eq!(claims.tenant_id, tenant);
        assert_eq!(claims.sub, "prod:sa");
        assert!(!claims.superuser);
    }

    /// External-network test: calls the real Kubernetes TokenReview API.
    /// Skipped by default; run with `cargo test -- --ignored` in a cluster env.
    #[tokio::test]
    #[ignore]
    async fn token_review_integration_test() {
        let mut roles = HashMap::new();
        roles.insert(
            "integration-role".to_string(),
            KubernetesRoleConfig {
                bound_service_account_namespaces: vec!["*".to_string()],
                bound_service_account_names: vec!["*".to_string()],
                tenant_id: uuid::Uuid::now_v7(),
                policies: vec!["read".to_string()],
                audience: None,
            },
        );

        let config = KubernetesConfig {
            kubernetes_host: std::env::var("KUBE_HOST")
                .unwrap_or_else(|_| "https://kubernetes.default.svc".to_string()),
            reviewer_token: std::env::var("KUBE_REVIEWER_TOKEN").ok(),
            reviewer_token_path: None,
            ca_cert_path: None,
            issuer: None,
            tls_skip_verify: true,
            validation_mode: Some(ValidationMode::TokenReview),
            roles,
        };

        let mgr = KubernetesManager::new(config).unwrap();
        let sa_jwt = std::env::var("TEST_SA_JWT").expect("TEST_SA_JWT must be set");

        let result = mgr
            .authenticate(&sa_jwt, "integration-role")
            .await
            .expect("authentication should succeed");

        println!(
            "Authenticated: {}/{}",
            result.namespace, result.service_account_name
        );
    }
}
