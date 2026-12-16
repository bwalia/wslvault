//! REST surface for lease list/get/renew/revoke.
//!
//! Create is gRPC-only (identity and future engines). Every handler authenticates
//! via [`wslvault_core::auth::resolve_identity`] and scopes queries to that
//! tenant, unless a superuser names another via `act_as_tenant`.
//!
//! Within the tenant, platform administrators (superusers included) see and act
//! on every lease. Anyone else sees only the token leases their own logins
//! created: renewing or revoking a colleague's token lease would extend or end
//! their session.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::identity_client::IdentityClient;
use crate::store::{
    revoke_lease_and_token, LeaseId, LeaseRecord, LeaseStoreBackend, RevokeError, StoreError,
};
use wslvault_core::auth::{self, Identity};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn LeaseStoreBackend>,
    pub identity: Option<IdentityClient>,
}

#[derive(Debug, Serialize)]
struct ApiError {
    code: &'static str,
    message: String,
}

fn json_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            code,
            message: message.into(),
        }),
    )
        .into_response()
}

async fn require_authenticated(request: Request, next: Next) -> Response {
    if let Err(reason) = auth::resolve_identity(request.headers()).await {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            reason.to_string(),
        );
    }
    next.run(request).await
}

async fn authenticate(headers: &HeaderMap) -> Result<Identity, Response> {
    auth::resolve_identity(headers)
        .await
        .map_err(|e| json_error(StatusCode::UNAUTHORIZED, "unauthenticated", e.to_string()))
}

fn tenant_for(identity: &Identity, headers: &HeaderMap) -> String {
    auth::act_as_tenant(identity, headers).0
}

#[derive(Debug, Serialize)]
struct LeaseBody {
    id: String,
    tenant_id: String,
    target_type: String,
    target_label: String,
    state: String,
    ttl_seconds: i64,
    max_ttl_seconds: i64,
    renewable: bool,
    issued_at: String,
    expires_at: String,
    revoked_at: Option<String>,
    remaining_seconds: i64,
}

impl From<&LeaseRecord> for LeaseBody {
    fn from(r: &LeaseRecord) -> Self {
        Self {
            id: r.id.to_string(),
            tenant_id: r.tenant_id.clone(),
            target_type: r.target_type.clone(),
            target_label: r.target_label(),
            state: r.state.as_str().to_string(),
            ttl_seconds: r.ttl_seconds,
            max_ttl_seconds: r.max_ttl_seconds,
            renewable: r.renewable,
            issued_at: r.issued_at.to_rfc3339(),
            expires_at: r.expires_at.to_rfc3339(),
            revoked_at: r.revoked_at.map(|t| t.to_rfc3339()),
            remaining_seconds: r.remaining_seconds(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ListBody {
    leases: Vec<LeaseBody>,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RenewBody {
    increment_seconds: Option<i64>,
}

#[derive(Debug, Serialize)]
struct RenewResponse {
    id: String,
    ttl_seconds: i64,
    expires_at: String,
}

fn parse_lease_id(id: &str) -> Result<LeaseId, Response> {
    id.parse::<LeaseId>().map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "invalid lease id",
        )
    })
}

/// A store failure as a response. Only a real miss is a 404: a client reads
/// 404 on revoke as "already gone", so an outage answers 503.
fn store_error(e: StoreError) -> Response {
    match e {
        StoreError::NotFound => json_error(StatusCode::NOT_FOUND, "not_found", "lease not found"),
        StoreError::Rejected(m) => json_error(StatusCode::BAD_REQUEST, "failed_precondition", m),
        StoreError::Unavailable(m) => {
            tracing::error!(error = %m, "lease store unavailable");
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "the lease store is unavailable; retry later",
            )
        }
        StoreError::Internal(m) => {
            tracing::error!(error = %m, "lease store error");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "could not read the lease",
            )
        }
    }
}

/// Whether `identity` may see and act on `lease` (already in its tenant).
fn may_act_on(identity: &Identity, lease: &LeaseRecord) -> bool {
    auth::is_platform_admin(identity) || lease.owner().as_deref() == Some(&identity.principal_id)
}

/// The lease, if this caller may act on it. Otherwise 404, including another
/// tenant's or another principal's lease, so its existence does not leak.
async fn load_for_caller(
    store: &Arc<dyn LeaseStoreBackend>,
    lease_id: &LeaseId,
    identity: &Identity,
    tenant_id: &str,
) -> Result<LeaseRecord, Response> {
    match store.get_lease(lease_id).await {
        Ok(Some(r)) if r.tenant_id == tenant_id && may_act_on(identity, &r) => Ok(r),
        Ok(_) => Err(store_error(StoreError::NotFound)),
        Err(e) => Err(store_error(e)),
    }
}

async fn list_leases(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let identity = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let tenant_id = tenant_for(&identity, &headers);
    let filter = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");

    let records = match state.store.list_leases(&tenant_id, filter).await {
        Ok(r) => r,
        Err(e) => return store_error(e),
    };
    let leases = records
        .iter()
        .filter(|r| may_act_on(&identity, r))
        .map(LeaseBody::from)
        .collect();
    (StatusCode::OK, Json(ListBody { leases })).into_response()
}

async fn get_lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let identity = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let tenant_id = tenant_for(&identity, &headers);
    let lease_id = match parse_lease_id(&id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match load_for_caller(&state.store, &lease_id, &identity, &tenant_id).await {
        Ok(r) => (StatusCode::OK, Json(LeaseBody::from(&r))).into_response(),
        Err(r) => r,
    }
}

async fn renew_lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<RenewBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let identity = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let tenant_id = tenant_for(&identity, &headers);
    let lease_id = match parse_lease_id(&id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = load_for_caller(&state.store, &lease_id, &identity, &tenant_id).await {
        return r;
    }

    let increment = body
        .ok()
        .and_then(|Json(b)| b.increment_seconds)
        .unwrap_or(3600);
    if increment <= 0 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "increment_seconds must be positive",
        );
    }

    match state.store.renew_lease(&lease_id, increment).await {
        Ok(updated) => (
            StatusCode::OK,
            Json(RenewResponse {
                id: updated.id.to_string(),
                ttl_seconds: updated.ttl_seconds,
                expires_at: updated.expires_at.to_rfc3339(),
            }),
        )
            .into_response(),
        Err(e) => store_error(e),
    }
}

async fn revoke_lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let identity = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let tenant_id = tenant_for(&identity, &headers);
    let lease_id = match parse_lease_id(&id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let record = match load_for_caller(&state.store, &lease_id, &identity, &tenant_id).await {
        Ok(r) => r,
        Err(r) => return r,
    };

    match revoke_lease_and_token(state.store.as_ref(), state.identity.as_ref(), &record).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(RevokeError::IdentityUnavailable(e)) => {
            json_error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e)
        }
        Err(RevokeError::Store(e)) => store_error(e),
    }
}

/// Routes for `/v1/leases`. Mount next to `/health` (which stays unauthenticated).
pub fn router(store: Arc<dyn LeaseStoreBackend>, identity: Option<IdentityClient>) -> Router {
    let state = AppState { store, identity };
    Router::new()
        .route("/v1/leases", get(list_leases))
        .route("/v1/leases/", get(list_leases))
        .route("/v1/leases/:id", get(get_lease))
        .route("/v1/leases/:id/renew", post(renew_lease))
        .route("/v1/leases/:id/revoke", post(revoke_lease))
        .layer(axum::middleware::from_fn(require_authenticated))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Down, LeaseState};
    use wslvault_core::types::lease::LeaseTarget;

    fn identity(principal: &str, policies: &[&str], superuser: bool) -> Identity {
        Identity {
            tenant_id: "t".into(),
            principal_id: principal.into(),
            policies: policies.iter().map(|p| p.to_string()).collect(),
            expires_at: None,
            superuser,
        }
    }

    fn lease(target: LeaseTarget) -> LeaseRecord {
        let now = chrono::Utc::now();
        LeaseRecord {
            id: LeaseId::new(),
            tenant_id: "t".into(),
            target_type: "token".into(),
            target_data: serde_json::to_string(&target).unwrap(),
            state: LeaseState::Active,
            ttl_seconds: 60,
            max_ttl_seconds: 60,
            renewable: true,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(60),
            revoked_at: None,
        }
    }

    fn token(principal: &str) -> LeaseTarget {
        LeaseTarget::Token {
            token_id: "a".repeat(64),
            principal_id: principal.into(),
            token_expires_at: 0,
        }
    }

    /// A member acts only on the token leases its own logins created; a
    /// platform administrator or superuser on any lease in the tenant.
    #[test]
    fn only_the_owner_or_an_administrator_may_act_on_a_lease() {
        let alice = identity("alice", &["default"], false);
        let admin = identity("ops", &[&auth::admin_policy_name()], false);
        let superuser = identity("root", &[], true);

        let alices = lease(token("alice"));
        assert!(may_act_on(&alice, &alices));
        assert!(!may_act_on(&alice, &lease(token("bob"))));
        assert!(may_act_on(&admin, &alices));
        assert!(may_act_on(&superuser, &alices));

        // No recorded owner: administrators only.
        let unowned = lease(token(""));
        assert!(!may_act_on(&identity("", &[], false), &unowned));
        assert!(may_act_on(&admin, &unowned));
        let dynamic = lease(LeaseTarget::DynamicSecret {
            path: "db/creds".into(),
            role: "ro".into(),
        });
        assert!(!may_act_on(&alice, &dynamic));
        assert!(may_act_on(&admin, &dynamic));
    }

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// Identity comes from trusted gateway headers. A token cannot stand in:
    /// HS256 refuses the administrator policy, and EdDSA needs a JWKS server.
    /// Every test here sets the flag to the same value, so none races another.
    async fn call(
        router: &Router,
        method: &str,
        uri: &str,
        principal: &str,
        policies: &str,
    ) -> (StatusCode, serde_json::Value) {
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("x-tenant-id", "t")
            .header("x-principal-id", principal)
            .header("x-policies", policies)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    fn listed(body: &serde_json::Value) -> Vec<String> {
        let mut ids: Vec<String> = body["leases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["id"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    }

    /// Every route applies the ownership rule: a member sees and acts on its
    /// own token leases, and gets 404 for anyone else's; an administrator acts
    /// on every lease in the tenant.
    #[tokio::test]
    async fn routes_limit_members_to_their_own_leases() {
        let store = Arc::new(crate::store::InMemoryLeaseStore::new());
        let mine = lease(token("alice"));
        let mut mine_revoked = lease(token("alice"));
        mine_revoked.state = LeaseState::Revoked;
        let theirs = lease(token("bob"));
        let dynamic = lease(LeaseTarget::DynamicSecret {
            path: "db/creds".into(),
            role: "ro".into(),
        });
        // Alice's name in another tenant: principal ids are unique only
        // within a tenant (a Kubernetes subject is "namespace:sa").
        let mut other_tenant = lease(token("alice"));
        other_tenant.tenant_id = "u".into();
        for r in [&mine, &mine_revoked, &theirs, &dynamic, &other_tenant] {
            store.insert_lease(r.clone()).await.unwrap();
        }
        let router = router(store, None);
        let admin = auth::admin_policy_name();
        let (alice, ops) = (("alice", "default"), ("ops", admin.as_str()));
        let id = |r: &LeaseRecord| r.id.to_string();
        let sorted = |mut v: Vec<String>| {
            v.sort();
            v
        };

        let as_ = |who: (&'static str, &str), method: &'static str, uri: String| {
            let router = router.clone();
            let policies = who.1.to_string();
            async move { call(&router, method, &uri, who.0, &policies).await }
        };

        // List, with and without a state filter.
        let (status, body) = as_(alice, "GET", "/v1/leases".into()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listed(&body), sorted(vec![id(&mine), id(&mine_revoked)]));
        let (_, body) = as_(alice, "GET", "/v1/leases?state=active".into()).await;
        assert_eq!(listed(&body), vec![id(&mine)]);
        let (_, body) = as_(ops, "GET", "/v1/leases".into()).await;
        assert_eq!(
            listed(&body),
            sorted(vec![
                id(&mine),
                id(&mine_revoked),
                id(&theirs),
                id(&dynamic)
            ])
        );

        // Get and renew.
        for (method, suffix) in [("GET", ""), ("POST", "/renew")] {
            let uri = |r: &LeaseRecord| format!("/v1/leases/{}{suffix}", r.id);
            assert_eq!(
                as_(alice, method, uri(&theirs)).await.0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(as_(alice, method, uri(&mine)).await.0, StatusCode::OK);
            assert_eq!(as_(ops, method, uri(&theirs)).await.0, StatusCode::OK);
        }

        // Revoke. Alice's own lease is already revoked, so it answers without
        // the identity-service a live token lease would need.
        let revoke = |r: &LeaseRecord| format!("/v1/leases/{}/revoke", r.id);
        assert_eq!(
            as_(alice, "POST", revoke(&theirs)).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            as_(alice, "POST", revoke(&dynamic)).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            as_(alice, "POST", revoke(&mine_revoked)).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            as_(ops, "POST", revoke(&dynamic)).await.0,
            StatusCode::NO_CONTENT
        );

        // Another tenant's lease is 404 to every caller here, administrators too.
        for who in [alice, ops] {
            for (method, suffix) in [("GET", ""), ("POST", "/renew"), ("POST", "/revoke")] {
                let uri = format!("/v1/leases/{}{suffix}", other_tenant.id);
                assert_eq!(
                    as_(who, method, uri).await.0,
                    StatusCode::NOT_FOUND,
                    "{} {method} {suffix}",
                    who.0
                );
            }
        }
    }

    /// An outage is 503 on every route, never 404: a client reads 404 on
    /// revoke as "already gone".
    #[tokio::test]
    async fn an_outage_is_503() {
        let down = router(Arc::new(Down(None)), None);
        let id = LeaseId::new();
        for (method, uri) in [
            ("GET", "/v1/leases".to_string()),
            ("GET", format!("/v1/leases/{id}")),
            ("POST", format!("/v1/leases/{id}/renew")),
            ("POST", format!("/v1/leases/{id}/revoke")),
        ] {
            let (status, _) = call(&down, method, &uri, "alice", "default").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {uri}");
        }

        // The read succeeds and the write fails: still 503, not "already gone".
        let dynamic = lease(LeaseTarget::DynamicSecret {
            path: "db/creds".into(),
            role: "ro".into(),
        });
        let id = dynamic.id.to_string();
        let half_down = router(Arc::new(Down(Some(dynamic))), None);
        let admin = auth::admin_policy_name();
        for uri in [
            format!("/v1/leases/{id}/renew"),
            format!("/v1/leases/{id}/revoke"),
        ] {
            let (status, _) = call(&half_down, "POST", &uri, "ops", &admin).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        }
    }
}
