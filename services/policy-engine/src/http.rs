//! REST HTTP API for the policy-engine.
//!
//! Exposes CRUD endpoints for policy documents and an authorization check,
//! all using the same in-memory or Postgres backend as the gRPC service.
//!
//! # Routes
//!
//! | Method   | Path                       | Description                         |
//! |----------|----------------------------|-------------------------------------|
//! | GET      | /health                    | Liveness probe                      |
//! | GET      | /ready                     | Readiness: 503 while snapshot stale |
//! | GET      | /v1/policies               | List all policies for a tenant      |
//! | POST     | /v1/policies               | Create / replace a policy           |
//! | GET      | /v1/policies/:name         | Get a single policy by name         |
//! | PUT      | /v1/policies/:name         | Upsert a policy by name             |
//! | DELETE   | /v1/policies/:name         | Delete a policy                     |
//! | POST     | /v1/policies/authorize     | Evaluate a single authorization     |
//!
//! # Authentication
//!
//! Every policy route resolves the caller through
//! [`wslvault_core::auth::resolve_identity`] and operates on **that** caller's
//! tenant. The tenant is never taken from a request header. Any member may
//! read the tenant's policies; creating, replacing or deleting one requires
//! the tenant's `root` or `admin` policy, or platform administration (see
//! [`may_manage_policies`]).
//!
//! It used to be: `tenant_id()` read `X-Tenant-Id` straight off the request and
//! the routes were guarded only by `require_gateway_auth`, which is disabled
//! whenever `VAULT_GATEWAY_SECRET` is unset — as it is in every chart-rendered
//! deployment. Anyone who could reach this port could therefore read, rewrite
//! or delete any tenant's policies without a credential.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use wslvault_core::middleware::{require_gateway_auth, GatewayAuth};

use crate::evaluator::CompiledPolicies;
use crate::model::{Capability, PolicyDocument, PolicyRule};
use crate::store::PolicyStoreBackend;

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn PolicyStoreBackend>,
    pub compiled: Arc<tokio::sync::RwLock<CompiledPolicies>>,
    /// False once the compile task has ended; liveness then fails.
    pub compiler_alive: Arc<std::sync::atomic::AtomicBool>,
}

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyRuleDto {
    pub paths: Vec<String>,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyDocumentDto {
    pub name: String,
    pub rules: Vec<PolicyRuleDto>,
    /// Set on reads when the stored document can't be decoded and `rules` is
    /// the deny-all enforced in its place, not what is stored. Never read
    /// from a request.
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthorizeRequest {
    pub principal_id: String,
    /// Policy names held by the caller, exactly as the gRPC `Authorize` RPC
    /// takes them. Required: without it this endpoint has no way to know what
    /// the principal is entitled to, and its previous behaviour was to assume
    /// everything in the tenant.
    #[serde(default)]
    pub policies: Vec<String>,
    pub action: String,
    pub resource: String,
}

#[derive(Debug, Serialize)]
pub struct AuthorizeResponse {
    pub allowed: bool,
    pub reason: String,
}

#[derive(Debug, Serialize)]
#[allow(dead_code)] // Handlers emit inline JSON; kept as the documented error shape.
pub struct ErrorResponse {
    pub message: String,
}

// ---------------------------------------------------------------------------
// Domain ↔ DTO conversion helpers
// ---------------------------------------------------------------------------

fn doc_to_dto(doc: PolicyDocument) -> PolicyDocumentDto {
    PolicyDocumentDto {
        unreadable: doc.unreadable,
        name: doc.name,
        rules: doc
            .rules
            .into_iter()
            .map(|r| PolicyRuleDto {
                paths: r.paths,
                capabilities: r
                    .capabilities
                    .into_iter()
                    .map(|c| format!("{c:?}").to_lowercase())
                    .collect(),
            })
            .collect(),
    }
}

fn dto_to_doc(dto: PolicyDocumentDto) -> Result<PolicyDocument, String> {
    let mut rules = Vec::new();
    for r in dto.rules {
        let mut caps = std::collections::HashSet::new();
        for c in &r.capabilities {
            match c.to_lowercase().as_str() {
                "read" => {
                    caps.insert(Capability::Read);
                }
                "write" => {
                    caps.insert(Capability::Write);
                }
                "delete" => {
                    caps.insert(Capability::Delete);
                }
                "list" => {
                    caps.insert(Capability::List);
                }
                "create" => {
                    caps.insert(Capability::Create);
                }
                "update" => {
                    caps.insert(Capability::Update);
                }
                "deny" => {
                    caps.insert(Capability::Deny);
                }
                other => return Err(format!("unknown capability: {other}")),
            }
        }
        rules.push(PolicyRule {
            paths: r.paths,
            capabilities: caps,
        });
    }
    Ok(PolicyDocument {
        name: dto.name,
        rules,
        unreadable: false,
    })
}

/// Authenticate the caller and return the tenant they may operate on.
///
/// The `Err` variant is an already-rendered response, so handlers return it
/// verbatim.
#[allow(clippy::result_large_err)]
async fn caller_tenant(headers: &HeaderMap) -> Result<String, axum::response::Response> {
    wslvault_core::auth::resolve_identity(headers)
        .await
        .map(|id| id.tenant_id)
        .map_err(|e| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "message": e.to_string() })),
            )
                .into_response()
        })
}

/// Refuse a request with no valid caller before any extractor reads its body.
/// Every policy route needs one. A token whose key is not yet known waits for
/// the key set, and must wait holding only its headers, not a parsed body (a
/// 2 MiB policy document parses to about 24 MiB).
async fn require_caller(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    match caller_tenant(request.headers()).await {
        Ok(_) => next.run(request).await,
        Err(refused) => refused,
    }
}

/// Policy names that make a caller an administrator of its **own** tenant.
///
/// Every policy route acts only on the caller's tenant, so a tenant's `admin`
/// here reaches that tenant and no other — unlike identity-service's key
/// management, which crosses tenants and so demands the platform policy. These
/// are the same names the console uses to decide who sees the Policies page.
const TENANT_ADMIN_POLICIES: &[&str] = &["root", "admin"];

/// Whether this caller may change its tenant's policies.
///
/// A policy is the tenant's permission system: writing one is granting
/// permissions. Membership alone used to be enough, so a caller holding only
/// `default` could rewrite `default` to grant itself everything in the tenant,
/// or delete the policies constraining others.
fn may_manage_policies(identity: &wslvault_core::auth::Identity) -> bool {
    wslvault_core::auth::is_platform_admin(identity)
        || identity
            .policies
            .iter()
            .any(|p| TENANT_ADMIN_POLICIES.contains(&p.as_str()))
}

/// Resolve the caller, and require that it may manage policies. Returns the
/// tenant to act on: always the caller's own.
async fn admin_caller_tenant(headers: &HeaderMap) -> Result<String, axum::response::Response> {
    let identity = wslvault_core::auth::resolve_identity(headers)
        .await
        .map_err(|e| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "message": e.to_string() })),
            )
                .into_response()
        })?;
    if !may_manage_policies(&identity) {
        tracing::warn!(
            tenant_id = %identity.tenant_id,
            principal_id = %identity.principal_id,
            "denied: policy change by a caller without an administrator policy"
        );
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "code": "admin_policy_required",
                "message": "changing policies requires the tenant's root or admin policy, or platform administration"
            })),
        )
            .into_response());
    }
    Ok(identity.tenant_id)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Liveness: 503 once the compile task has ended, so the pod is restarted
/// rather than serve a snapshot nothing refreshes. A stale snapshot alone (the
/// database unreachable) is not a liveness failure: that is `/ready`'s, and a
/// shared database outage must not restart every pod.
async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    if state
        .compiler_alive
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ok", "service": "policy-engine" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "compiler stopped", "service": "policy-engine" })),
        )
    }
}

/// Readiness: 503 while the policy snapshot is stale (the store has not been
/// read successfully for a while) or was never compiled. Liveness stays on
/// `/health`, so a database outage takes pods out of the Service without
/// restarting them.
async fn ready_handler(State(state): State<AppState>) -> impl IntoResponse {
    if state.compiled.read().await.is_fresh() {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "stale" })),
        )
    }
}

/// A store failure as a response. A missing policy is `Ok(None)`. 503 (retry)
/// only for an outage; anything else is a bug or bad data a retry cannot fix,
/// so 500.
fn store_error(err: wslvault_core::error::VaultError) -> axum::response::Response {
    use wslvault_core::error::VaultError;
    let (status, message) = match &err {
        VaultError::ValidationError { field, reason } => {
            (StatusCode::BAD_REQUEST, format!("{field}: {reason}"))
        }
        VaultError::Database { .. }
        | VaultError::Storage { .. }
        | VaultError::ServiceUnavailable { .. } => (
            StatusCode::SERVICE_UNAVAILABLE,
            "policy store unavailable".into(),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy store error".into(),
        ),
    };
    tracing::error!(error = %err, "policy store error");
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

/// GET /v1/policies
async fn list_policies(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let tid = match caller_tenant(&headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let docs = match state.store.get_all_for_tenant(&tid).await {
        Ok(d) => d,
        Err(e) => return store_error(e),
    };
    let dtos: Vec<_> = docs.into_iter().map(doc_to_dto).collect();
    (StatusCode::OK, Json(dtos)).into_response()
}

/// POST /v1/policies
async fn create_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PolicyDocumentDto>,
) -> impl IntoResponse {
    let tid = match admin_caller_tenant(&headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let doc = match dto_to_doc(body) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({ "message": e })),
            )
                .into_response()
        }
    };
    if let Err(e) = state.store.put_policy(&tid, doc.clone()).await {
        return store_error(e);
    }
    {
        let mut guard = state.compiled.write().await;
        guard.upsert(tid.clone(), doc.name.clone(), doc.rules.clone());
    }
    (StatusCode::CREATED, Json(doc_to_dto(doc))).into_response()
}

/// GET /v1/policies/:name
async fn get_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let tid = match caller_tenant(&headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.store.get_policy(&tid, &name).await {
        Ok(Some(doc)) => (StatusCode::OK, Json(doc_to_dto(doc))).into_response(),
        Err(e) => store_error(e),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "message": "policy not found" })),
        )
            .into_response(),
    }
}

/// PUT /v1/policies/:name
async fn upsert_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(mut body): Json<PolicyDocumentDto>,
) -> impl IntoResponse {
    let tid = match admin_caller_tenant(&headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    body.name = name; // path name wins
    let doc = match dto_to_doc(body) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({ "message": e })),
            )
                .into_response()
        }
    };
    if let Err(e) = state.store.put_policy(&tid, doc.clone()).await {
        return store_error(e);
    }
    {
        let mut guard = state.compiled.write().await;
        guard.upsert(tid.clone(), doc.name.clone(), doc.rules.clone());
    }
    (StatusCode::OK, Json(doc_to_dto(doc))).into_response()
}

/// DELETE /v1/policies/:name
async fn delete_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let tid = match admin_caller_tenant(&headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    match state.store.delete_policy(&tid, &name).await {
        Err(e) => store_error(e),
        Ok(true) => {
            // Drop it from the live snapshot too. Without this the deleted
            // policy keeps granting access until the next background
            // recompilation tick.
            let mut guard = state.compiled.write().await;
            guard.remove(&tid, &name);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "message": "policy not found" })),
        )
            .into_response(),
    }
}

/// POST /v1/policies/authorize
async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AuthorizeRequest>,
) -> impl IntoResponse {
    let tid = match caller_tenant(&headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };

    let compiled = state.compiled.read().await;
    if !compiled.is_fresh() {
        tracing::warn!("policy snapshot is stale; refusing to authorize");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": "policy snapshot is stale" })),
        )
            .into_response();
    }
    let action = body.action.clone();
    let resource = body.resource.clone();

    // Evaluate the caller's OWN policies, scoped to their tenant.
    //
    // This previously loaded every policy in the tenant and evaluated the
    // caller against the union of all of them, ignoring `principal_id`
    // entirely: if any policy anywhere in the tenant granted an action, every
    // principal in that tenant had it. The gRPC path never had this bug, and
    // this endpoint now takes the same input it does.
    let decision = crate::evaluator::evaluate(&compiled, &tid, &body.policies, &action, &resource);
    let (allowed, reason) = match decision {
        crate::model::PolicyDecision::Allow => (true, "allowed".to_string()),
        crate::model::PolicyDecision::Deny { reason } => (false, reason),
    };

    (StatusCode::OK, Json(AuthorizeResponse { allowed, reason })).into_response()
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the Axum `Router` for the policy HTTP API.
///
/// Policy routes are protected by gateway-origin authentication so that only
/// requests proxied through the WSLVault gateway (which carry the shared
/// `X-Gateway-Auth` secret) are honored — a caller reaching this port directly
/// cannot forge an `X-Tenant-Id`. The `/health` probe is intentionally left
/// unauthenticated so orchestrators can reach it.
pub fn api_router(state: AppState) -> Router {
    // CORS origins are scoped to an explicit allowlist from
    // `VAULT_CORS_ALLOWED_ORIGINS` (comma-separated). Absent/empty means no
    // cross-origin access is granted, replacing the previous wildcard.
    let allowed_origins: Vec<HeaderValue> = std::env::var("VAULT_CORS_ALLOWED_ORIGINS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter_map(|o| o.parse::<HeaderValue>().ok())
                .collect()
        })
        .unwrap_or_default();

    let cors = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
        ])
        .allow_origin(allowed_origins);

    let policy_routes = Router::new()
        .route("/v1/policies", get(list_policies).post(create_policy))
        .route(
            "/v1/policies/:name",
            get(get_policy).put(upsert_policy).delete(delete_policy),
        )
        .route("/v1/policies/authorize", post(authorize))
        .layer(axum::middleware::from_fn(require_caller))
        .layer(axum::middleware::from_fn_with_state(
            GatewayAuth::from_env(),
            require_gateway_auth,
        ));

    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .merge(policy_routes)
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    //! Who may change a tenant's policies.
    //!
    //! Policies are the tenant's permission system, so rewriting one is
    //! granting permissions. A member holding only `default` could rewrite
    //! `default` itself and hand themselves everything; these tests pin that
    //! shut, and pin that ordinary members can still read.

    use super::*;
    use crate::evaluator::CompiledPolicies;
    use crate::store::PolicyStore;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    const SECRET: &str = "policy-engine-test-secret-at-least-32-bytes!!";
    const TENANT: &str = "tenant-a";

    fn env() {
        // Every test sets the same values, so parallel tests cannot disagree.
        std::env::set_var(wslvault_core::auth::JWT_SECRET_ENV, SECRET);
        std::env::remove_var(wslvault_core::auth::TRUST_GATEWAY_HEADERS_ENV);
        std::env::remove_var("VAULT_GATEWAY_SECRET");
        std::env::remove_var(wslvault_core::auth::ADMIN_POLICY_ENV);
    }

    fn token(policies: &[&str], superuser: bool) -> String {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let claims = serde_json::json!({
            "sub": "someone",
            "tenant_id": TENANT,
            "policies": policies,
            "superuser": superuser,
            "exp": chrono::Utc::now().timestamp() + 600,
        });
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .expect("encode test token")
    }

    fn state() -> AppState {
        AppState {
            store: Arc::new(PolicyStore::new()),
            compiled: Arc::new(tokio::sync::RwLock::new(CompiledPolicies::new())),
            compiler_alive: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    async fn call(
        state: &AppState,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> StatusCode {
        env();
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(t) = bearer {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };
        api_router(state.clone())
            .oneshot(req)
            .await
            .expect("route")
            .status()
    }

    /// The caller is checked before the body is read: no credential and a
    /// body that doesn't parse is a 401 in this service's shape, not the
    /// extractor's 400.
    #[tokio::test]
    async fn a_request_without_a_caller_is_refused_before_its_body_is_read() {
        env();
        let req = Request::post("/v1/policies")
            .header("content-type", "application/json")
            .body(Body::from("{"))
            .unwrap();
        let res = api_router(state()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(res.into_body(), 1 << 16)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(body["message"].is_string(), "{body}");
    }

    fn everything(name: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "rules": [{ "paths": ["secret/**"], "capabilities": ["read", "write", "list", "delete"] }]
        })
    }

    async fn seed(state: &AppState, name: &str, paths: &[&str]) {
        let dto: PolicyDocumentDto = serde_json::from_value(serde_json::json!({
            "name": name,
            "rules": [{ "paths": paths, "capabilities": ["read"] }]
        }))
        .unwrap();
        state
            .store
            .put_policy(TENANT, dto_to_doc(dto).unwrap())
            .await
            .unwrap();
    }

    async fn paths_of(state: &AppState, name: &str) -> Option<Vec<String>> {
        let doc = state.store.get_policy(TENANT, name).await.unwrap()?;
        let dto = doc_to_dto(doc);
        Some(dto.rules.into_iter().flat_map(|r| r.paths).collect())
    }

    // --- the escalation ---------------------------------------------------

    /// The hole: a `default`-only member rewrote `default` to grant itself
    /// everything in the tenant.
    #[tokio::test]
    async fn a_member_cannot_rewrite_default_to_grant_itself_everything() {
        let s = state();
        seed(&s, "default", &["secret/public/*"]).await;
        let member = token(&["default"], false);

        let status = call(
            &s,
            "PUT",
            "/v1/policies/default",
            Some(&member),
            Some(everything("default")),
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            paths_of(&s, "default").await,
            Some(vec!["secret/public/*".to_string()])
        );
    }

    #[tokio::test]
    async fn a_member_cannot_create_a_policy() {
        let s = state();
        let member = token(&["default"], false);
        let status = call(
            &s,
            "POST",
            "/v1/policies",
            Some(&member),
            Some(everything("mine")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(paths_of(&s, "mine").await, None);
    }

    #[tokio::test]
    async fn a_member_cannot_delete_a_policy() {
        let s = state();
        seed(&s, "guard", &["secret/x"]).await;
        let member = token(&["default"], false);
        let status = call(&s, "DELETE", "/v1/policies/guard", Some(&member), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(paths_of(&s, "guard").await.is_some(), "policy must survive");
    }

    // --- who may ------------------------------------------------------------

    #[tokio::test]
    async fn a_tenant_admin_manages_the_tenants_policies() {
        let s = state();
        let admin = token(&["admin"], false);
        assert_eq!(
            call(
                &s,
                "POST",
                "/v1/policies",
                Some(&admin),
                Some(everything("ops"))
            )
            .await,
            StatusCode::CREATED
        );
        assert_eq!(
            call(
                &s,
                "PUT",
                "/v1/policies/ops",
                Some(&admin),
                Some(everything("ops"))
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            call(&s, "DELETE", "/v1/policies/ops", Some(&admin), None).await,
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn root_manages_the_tenants_policies() {
        let s = state();
        let root = token(&["root"], false);
        assert_eq!(
            call(
                &s,
                "POST",
                "/v1/policies",
                Some(&root),
                Some(everything("ops"))
            )
            .await,
            StatusCode::CREATED
        );
    }

    /// The platform-administrator policy is honoured only from a per-tenant
    /// key. Under the shared secret every service holds, it is a forgery; that
    /// a genuine holder passes is pinned by `is_platform_admin`'s tests.
    #[tokio::test]
    async fn a_shared_secret_platform_admin_claim_is_refused() {
        let s = state();
        let platform = token(&[wslvault_core::auth::DEFAULT_ADMIN_POLICY], false);
        assert_eq!(
            call(
                &s,
                "POST",
                "/v1/policies",
                Some(&platform),
                Some(everything("ops"))
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// A superuser claim is honoured only from the system key. Under the
    /// shared secret every service holds, it is a forgery; that a genuine
    /// superuser needs no policy is pinned by `is_platform_admin`'s tests.
    #[tokio::test]
    async fn a_shared_secret_superuser_claim_is_refused() {
        let s = state();
        let su = token(&[], true);
        assert_eq!(
            call(
                &s,
                "POST",
                "/v1/policies",
                Some(&su),
                Some(everything("ops"))
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }

    // --- unchanged ----------------------------------------------------------

    /// Reading stays open to members: the console and SDKs list policies, and
    /// seeing a rule is not holding it.
    #[tokio::test]
    async fn a_member_can_still_read_policies() {
        let s = state();
        seed(&s, "default", &["secret/public/*"]).await;
        let member = token(&["default"], false);
        assert_eq!(
            call(&s, "GET", "/v1/policies", Some(&member), None).await,
            StatusCode::OK
        );
        assert_eq!(
            call(&s, "GET", "/v1/policies/default", Some(&member), None).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn no_credential_is_still_unauthorized() {
        let s = state();
        assert_eq!(
            call(&s, "POST", "/v1/policies", None, Some(everything("x"))).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&s, "GET", "/v1/policies", None, None).await,
            StatusCode::UNAUTHORIZED
        );
    }

    // --- an unreadable policy ---------------------------------------------

    /// A read of an undecodable policy carries `unreadable: true`, so an
    /// admin can tell the enforced deny-all from a stored document; others
    /// carry no such key, and a request can't set it.
    #[test]
    fn an_unreadable_policy_is_marked_on_reads_only() {
        let doc = |unreadable| PolicyDocument {
            name: "restrict".into(),
            rules: vec![],
            unreadable,
        };
        let shown = serde_json::to_value(doc_to_dto(doc(true))).unwrap();
        assert_eq!(shown["unreadable"], true);
        let shown = serde_json::to_value(doc_to_dto(doc(false))).unwrap();
        assert!(shown.get("unreadable").is_none());

        let sent: PolicyDocumentDto = serde_json::from_value(serde_json::json!({
            "name": "restrict", "rules": [], "unreadable": true
        }))
        .unwrap();
        assert!(!sent.unreadable);
        assert!(!dto_to_doc(sent).unwrap().unreadable);
    }

    /// Liveness fails once the compile task has ended, and only then.
    #[tokio::test]
    async fn liveness_fails_once_the_compile_task_ends() {
        let state = state();
        assert_eq!(
            call(&state, "GET", "/health", None, None).await,
            StatusCode::OK
        );
        state
            .compiler_alive
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            call(&state, "GET", "/health", None, None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    // --- a stale snapshot -------------------------------------------------

    /// A snapshot that was never compiled, or whose store has been unreadable
    /// for too long, is not served: authorize answers 503 (every caller fails
    /// closed on it) and readiness takes the pod out of the Service.
    #[tokio::test]
    async fn a_stale_snapshot_is_not_served() {
        let state = state();
        let member = token(&["default"], false);
        let ask = serde_json::json!({
            "principal_id": "someone",
            "policies": ["default"],
            "action": "read",
            "resource": "secret/a"
        });
        let authorize = || {
            call(
                &state,
                "POST",
                "/v1/policies/authorize",
                Some(&member),
                Some(ask.clone()),
            )
        };

        assert_eq!(authorize().await, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            call(&state, "GET", "/ready", None, None).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            call(&state, "GET", "/health", None, None).await,
            StatusCode::OK
        );

        state.compiled.write().await.fresh_until =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
        assert_eq!(authorize().await, StatusCode::OK);
        assert_eq!(
            call(&state, "GET", "/ready", None, None).await,
            StatusCode::OK
        );
    }

    /// Only an outage is 503: clients retry that, never a permanent error.
    #[test]
    fn only_an_outage_is_503() {
        use wslvault_core::error::VaultError;
        let r = || "x".to_string();
        let status = |e| store_error(e).status();
        for outage in [
            VaultError::Database { reason: r() },
            VaultError::Storage { reason: r() },
            VaultError::ServiceUnavailable { service: r() },
        ] {
            let shown = outage.to_string();
            assert_eq!(status(outage), StatusCode::SERVICE_UNAVAILABLE, "{shown}");
        }
        assert_eq!(
            status(VaultError::Internal { reason: r() }),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            status(VaultError::ValidationError {
                field: r(),
                reason: r()
            }),
            StatusCode::BAD_REQUEST
        );
    }
}
