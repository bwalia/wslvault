//! region-health: multi-region health monitoring and failover service.
//!
//! Responsibilities:
//!   - Poll each region's health endpoint every 10 seconds.
//!   - Update `system.regions` with current status and replication lag.
//!   - Expose `GET /v1/sys/regions` for CLI and dashboard consumption.
//!   - Handle forced failover via `POST /v1/sys/regions/:id/promote`, each
//!     one recorded through audit-service's gRPC `EmitEvent`
//!     (`AUDIT_SERVICE_ENDPOINT`, default `http://audit-service:50056`).
//!   - Emit region health metrics for Prometheus.
//!
//! Startup ordering matters for Kubernetes: the HTTP server binds and starts
//! serving `/health` (liveness) *immediately*, independent of the database.
//! Connecting to Postgres, leader election, and the poller all run in a
//! background task that retries with backoff. This keeps the liveness port open
//! (so the pod does not crash-loop) even when the database is briefly
//! unreachable; readiness (`/ready`) reflects actual DB connectivity separately.

mod audit;
mod failover;
mod health;
mod poller;
mod store;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, State};
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use tokio::sync::OnceCell;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use wslvault_cluster::config::ClusterConfig;
use wslvault_cluster::leader::LeaderElector;
use wslvault_core::auth::Identity;
use wslvault_core::config::DatabaseConfig;
use wslvault_storage::pool::DbPool;

use crate::store::RegionInfo;

/// Shared application state.
///
/// `pool` is populated asynchronously by the background initializer once the
/// database connection succeeds; until then, data-plane handlers return 503.
#[derive(Clone)]
struct AppState {
    pool: Arc<OnceCell<DbPool>>,
    local_region: String,
    audit: audit::AuditClient,
}

impl AppState {
    /// The DB pool once the background initializer has connected it, or 503.
    fn pool(&self) -> Result<&DbPool, StatusCode> {
        self.pool.get().ok_or(StatusCode::SERVICE_UNAVAILABLE)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        // Default to `info` when RUST_LOG is unset so startup and errors are
        // visible (previously `from_default_env()` silenced all output when no
        // RUST_LOG was set, which hid crash-loop causes entirely).
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(true)
        .init();

    info!("starting region-health service");

    // Expose Prometheus metrics for scraping (address via VAULT_METRICS_ADDR).
    wslvault_core::metrics::server::spawn_from_env();

    let local_region = std::env::var("REGION_ID").unwrap_or_else(|_| "default".to_string());

    // Shared, lazily-populated DB pool. The HTTP server (below) binds and serves
    // /health right away; the background task connects the database (with retry),
    // publishes the pool here, then starts leader election and the poller.
    let state = AppState {
        pool: Arc::new(OnceCell::new()),
        local_region: local_region.clone(),
        audit: audit::AuditClient::new(
            &std::env::var("AUDIT_SERVICE_ENDPOINT")
                .unwrap_or_else(|_| "http://audit-service:50056".to_string()),
        )?,
    };

    spawn_background_init(state.pool.clone(), local_region);

    let listen_addr =
        std::env::var("REGION_HEALTH_LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8092".to_string());
    let addr: std::net::SocketAddr = listen_addr.parse()?;

    info!(addr = %addr, "region-health HTTP server starting");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router(state)).await?;

    Ok(())
}

fn router(state: AppState) -> Router {
    // Everything under /v1/sys is operator surface: the region topology, the
    // node inventory, and a promote that forces a failover. None of it was
    // gated on anything at all — any caller that could open a socket to this
    // service could read the estate's layout and trigger a region promotion.
    // The health and readiness probes stay open for orchestrators.
    let operator_routes = Router::new()
        .route("/v1/sys/regions", get(list_regions))
        .route("/v1/sys/regions/:region_id", get(get_region))
        .route("/v1/sys/regions/:region_id/promote", post(promote_region))
        .route("/v1/sys/cluster/status", get(cluster_status))
        .route("/v1/sys/cluster/nodes", get(cluster_nodes))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn(require_platform_admin));

    Router::new()
        .route("/health", get(health::health_handler))
        .route("/ready", get(readiness_handler))
        .with_state(state)
        .merge(operator_routes)
}

/// Connect the database (with retry/backoff), publish the pool, then run leader
/// election and the poller. Runs for the process lifetime so the liveness port
/// is never blocked on the database.
fn spawn_background_init(pool_cell: Arc<OnceCell<DbPool>>, local_region: String) {
    tokio::spawn(async move {
        let database_url = match std::env::var("DATABASE_URL") {
            Ok(url) => url,
            Err(_) => {
                error!(
                    "DATABASE_URL is not set; region API and readiness stay unavailable, but the \
                     liveness server remains up"
                );
                return;
            }
        };

        let db_config = DatabaseConfig {
            url: database_url,
            ..DatabaseConfig::default()
        };

        // Retry with exponential backoff so a briefly-unreachable database does
        // not take down the health server.
        let mut backoff = Duration::from_secs(1);
        let pool = loop {
            match DbPool::connect(&db_config).await {
                Ok(pool) => break pool,
                Err(e) => {
                    warn!(
                        error = %e,
                        retry_in_secs = backoff.as_secs(),
                        "region-health: database connect failed, retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        };
        info!("region-health: database connected");

        // Revoked tokens are refused from here on. Before this, a revoked
        // administrator token still passed the operator gate. Until the pool
        // connects nothing is checked, but no handler can act without it.
        wslvault_storage::revocation_store::install_auth_revocation_checker(pool.clone());

        // Publish the pool so data-plane handlers and readiness can use it.
        if pool_cell.set(pool.clone()).is_err() {
            warn!("region-health: db pool was already initialized");
        }

        // Leader election runs in its own detached task; the poller runs here so
        // this task (and the elector it owns) live for the process lifetime.
        let cluster_config = ClusterConfig {
            region: local_region.clone(),
            ..ClusterConfig::default()
        };
        let elector = Arc::new(LeaderElector::new(
            pool.clone(),
            &cluster_config,
            "region-health",
        ));
        let _election_handle = elector.run();

        poller::run_health_poller(pool, elector, &local_region).await;
    });
}

/// Readiness: 200 only once the database pool is connected *and* reachable.
async fn readiness_handler(State(state): State<AppState>) -> StatusCode {
    match state.pool.get() {
        Some(pool) => match pool.health_check().await {
            Ok(()) => StatusCode::OK,
            Err(_) => StatusCode::SERVICE_UNAVAILABLE,
        },
        None => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Reject anyone who is not a platform administrator.
///
/// Region topology is not tenant data — there is no per-tenant view of it to
/// serve — so the gate is the platform-admin policy rather than a policy-engine
/// lookup on some synthesised resource path. `wslvault_core::auth` owns the
/// name so this and identity-service cannot drift apart.
///
/// 403 rather than 401 for a valid token without the policy: the console reads
/// 401 as "session dead" and signs the user out, so answering 401 here would
/// eject any tenant member whose browser happened to prefetch this page.
async fn require_platform_admin(mut req: Request<axum::body::Body>, next: Next) -> Response {
    let identity = match wslvault_core::auth::resolve_identity(req.headers()).await {
        Ok(i) => i,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response()
        }
    };

    if !wslvault_core::auth::is_platform_admin(&identity) {
        warn!(
            principal_id = %identity.principal_id,
            "rejected a non-administrator on an operator endpoint"
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!(
                    "platform administration required: this endpoint needs the '{}' policy",
                    wslvault_core::auth::admin_policy_name()
                ),
            })),
        )
            .into_response();
    }

    // For the audit record of a promote.
    req.extensions_mut().insert(identity);
    next.run(req).await
}

async fn list_regions(State(state): State<AppState>) -> Result<Json<Vec<RegionInfo>>, StatusCode> {
    let pool = state.pool()?;
    let regions = store::list_regions(pool).await.unwrap_or_default();
    Ok(Json(regions))
}

async fn get_region(
    State(state): State<AppState>,
    Path(region_id): Path<String>,
) -> Result<Json<Option<RegionInfo>>, StatusCode> {
    let pool = state.pool()?;
    let region = store::get_region(pool, &region_id).await.ok().flatten();
    Ok(Json(region))
}

async fn promote_region(
    State(state): State<AppState>,
    Extension(identity): Extension<Identity>,
    Path(region_id): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), StatusCode> {
    let pool = match state.pool() {
        Ok(pool) => pool,
        Err(status) => {
            // Refused, but still an attempt on record, with who made it.
            let refused = Err(anyhow::anyhow!("the database is not connected yet"));
            state
                .audit
                .promote(&identity, &region_id, &state.local_region, &refused)
                .await;
            return Err(status);
        }
    };
    let result = failover::trigger_failover(pool, &region_id, &state.local_region).await;
    state
        .audit
        .promote(&identity, &region_id, &state.local_region, &result)
        .await;
    Ok(match result {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "message": format!("Failover to {} initiated", region_id),
            })),
        ),
        // This was a 200, which the CLI reports as "initiated successfully".
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "status": "error",
                "message": e.to_string(),
            })),
        ),
    })
}

async fn cluster_status(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let pool = state.pool()?;
    let nodes = wslvault_cluster::store::list_nodes(pool, None)
        .await
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "local_region": state.local_region,
        "nodes": nodes,
    })))
}

async fn cluster_nodes(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let pool = state.pool()?;
    let service = params.get("service").map(|s| s.as_str());
    let nodes = wslvault_cluster::store::list_nodes(pool, service)
        .await
        .unwrap_or_default();
    Ok(Json(serde_json::json!({ "nodes": nodes })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{test_server, PROMOTES_UNAUDITED};
    use axum::response::IntoResponse;
    use tower::ServiceExt;

    /// Every test that sends a record holds this, so a test reading the
    /// process-wide `PROMOTES_UNAUDITED` sees only its own promotes.
    async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        LOCK.lock().await
    }

    fn operator() -> Identity {
        Identity {
            tenant_id: "ops-tenant".into(),
            principal_id: "operator-1".into(),
            policies: vec![],
            expires_at: None,
            superuser: false,
        }
    }

    fn state_with(pool: Option<DbPool>, audit_url: &str) -> AppState {
        let cell = OnceCell::new();
        if let Some(pool) = pool {
            cell.set(pool).unwrap();
        }
        AppState {
            pool: Arc::new(cell),
            local_region: "region-a".into(),
            audit: audit::AuditClient::new(audit_url).unwrap(),
        }
    }

    fn state(pool: DbPool, audit_url: &str) -> AppState {
        state_with(Some(pool), audit_url)
    }

    /// Status and JSON body (null when the body is not JSON).
    async fn parts(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn promote(state: AppState, region: &str) -> (StatusCode, serde_json::Value) {
        parts(
            promote_region(State(state), Extension(operator()), Path(region.into()))
                .await
                .into_response(),
        )
        .await
    }

    /// A pool whose every query fails: nothing listens there.
    fn dead_pool() -> DbPool {
        DbPool::from_pool(
            sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(Duration::from_secs(2))
                .connect_lazy("postgres://u:p@127.0.0.1:1/none")
                .unwrap(),
        )
    }

    /// An audit-service that accepts connections and never answers: the
    /// HTTP/2 handshake stalls, which the channel's connect timeout does not
    /// cover.
    async fn stalled_audit() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        url
    }

    /// A failed promote answers 5xx, not 200, and its record says who tried
    /// which region and that it failed.
    #[tokio::test]
    async fn a_failed_promote_is_an_error_and_is_audited_as_one() {
        let _serial = serial().await;
        let (url, events) = test_server::serve().await;
        let before = PROMOTES_UNAUDITED.get();
        let (status, body) = promote(state(dead_pool(), &url), "region-b").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["status"], "error");

        let got = events.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        let e = &got[0];
        assert_eq!(
            (e.tenant_id.as_str(), e.principal_id.as_str()),
            ("ops-tenant", "operator-1")
        );
        assert_eq!(e.action, "region.promote");
        assert_eq!(e.resource, "sys/regions/region-b");
        assert_eq!(e.outcome, "failure");
        assert!(!e.outcome_detail.is_empty());
        let details: serde_json::Value = serde_json::from_str(&e.details_json).unwrap();
        assert_eq!(details["target_region"], "region-b");
        assert_eq!(details["initiated_from"], "region-a");
        assert_eq!(
            PROMOTES_UNAUDITED.get(),
            before,
            "a stored record is no loss"
        );
    }

    /// Through the real router: the operator gate turns a member away before
    /// anything is recorded, and hands an administrator's identity to the
    /// handler, which records it.
    #[tokio::test]
    async fn the_gate_hands_the_caller_to_the_promote_handler() {
        let _serial = serial().await;
        // The only tests here that resolve an identity, and every one sets
        // the same value: the caller comes from the gateway's headers.
        std::env::set_var(wslvault_core::auth::TRUST_GATEWAY_HEADERS_ENV, "true");
        let (url, events) = test_server::serve().await;
        let app = router(state(dead_pool(), &url));
        let post = |policy: &str| {
            let req = axum::http::Request::post("/v1/sys/regions/region-b/promote")
                .header("x-tenant-id", "ops-tenant")
                .header("x-principal-id", "operator-1")
                .header("x-policies", policy)
                .body(axum::body::Body::empty())
                .unwrap();
            app.clone().oneshot(req)
        };

        let (status, _) = parts(post("default").await.unwrap()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            events.lock().unwrap().is_empty(),
            "a refusal is not a promote"
        );

        let admin = wslvault_core::auth::admin_policy_name();
        let (status, body) = parts(post(&admin).await.unwrap()).await;
        // The failover itself fails on the dead pool: the handler ran.
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["status"], "error");
        let got = events.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].tenant_id.as_str(), got[0].principal_id.as_str()),
            ("ops-tenant", "operator-1")
        );
    }

    /// Before the database connects a promote is refused, and the attempt is
    /// still recorded with who made it.
    #[tokio::test]
    async fn a_promote_before_the_database_connects_is_recorded() {
        let _serial = serial().await;
        let (url, events) = test_server::serve().await;
        let (status, _) = promote(state_with(None, &url), "region-b").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let got = events.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].principal_id, "operator-1");
        assert_eq!(got[0].outcome, "failure");
        assert!(got[0].outcome_detail.contains("database"), "{got:?}");
    }

    /// An audit-service that never answers holds a promote's response for
    /// the cap, not for ever, and the lost record is counted once.
    #[tokio::test]
    async fn a_stalled_audit_service_is_waited_on_for_the_cap_only() {
        let _serial = serial().await;
        let url = stalled_audit().await;
        let before = PROMOTES_UNAUDITED.get();
        let (status, _) = tokio::time::timeout(
            Duration::from_secs(15),
            promote(state_with(None, &url), "region-b"),
        )
        .await
        .expect("the wait for the audit record is capped");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(PROMOTES_UNAUDITED.get(), before + 1);
    }

    // ── Against Postgres; skipped when DATABASE_URL is unset ────────────────

    async fn test_pool() -> Option<DbPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = sqlx::PgPool::connect(&url)
            .await
            .expect("DATABASE_URL is set but the database is unreachable");
        Some(DbPool::from_pool(pool))
    }

    /// A test region, offline until promoted.
    async fn offline_region(pool: &DbPool) -> String {
        let id = format!("promote-test-{}", uuid::Uuid::now_v7());
        sqlx::query(
            "INSERT INTO system.regions (id, display_name, endpoint, status)
             VALUES ($1, 'promote test', 'http://promote.test', 'offline')",
        )
        .bind(&id)
        .execute(pool.inner())
        .await
        .unwrap();
        id
    }

    /// Remove a test region and the promote events written for it.
    async fn forget(pool: &DbPool, id: &str) {
        sqlx::query(
            "DELETE FROM system.replication_events
             WHERE event_type = 'region_promote' AND payload->>'target_region' = $1",
        )
        .bind(id)
        .execute(pool.inner())
        .await
        .unwrap();
        sqlx::query("DELETE FROM system.regions WHERE id = $1")
            .bind(id)
            .execute(pool.inner())
            .await
            .unwrap();
    }

    async fn status_of(pool: &DbPool, id: &str) -> String {
        sqlx::query_scalar("SELECT status FROM system.regions WHERE id = $1")
            .bind(id)
            .fetch_one(pool.inner())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_promote_is_audited_with_its_success() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let _serial = serial().await;
        let region = offline_region(&pool).await;
        let (url, events) = test_server::serve().await;
        let before = PROMOTES_UNAUDITED.get();
        let (status, body) = promote(state(pool.clone(), &url), &region).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(status_of(&pool, &region).await, "active");

        let got = events.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].outcome, "success");
        assert_eq!(got[0].principal_id, "operator-1");
        assert_eq!(got[0].resource, format!("sys/regions/{region}"));
        assert_eq!(PROMOTES_UNAUDITED.get(), before);
        forget(&pool, &region).await;
    }

    /// Failover is the emergency path: an audit-service that is down must not
    /// stop it. The promote goes ahead, and the missing record is counted.
    #[tokio::test]
    async fn a_promote_goes_ahead_when_audit_is_down() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let _serial = serial().await;
        let region = offline_region(&pool).await;
        let before = PROMOTES_UNAUDITED.get();
        let (status, body) = promote(state(pool.clone(), "http://127.0.0.1:1"), &region).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(status_of(&pool, &region).await, "active");
        assert_eq!(
            PROMOTES_UNAUDITED.get(),
            before + 1,
            "the lost record is counted"
        );
        forget(&pool, &region).await;
    }
}
