//! Server wiring: starts the axum HTTP REST server over a single
//! `SecretStoreBackend` instance.
//!
//! # Backend selection
//! The backend is chosen at startup based on the `DATABASE_URL` environment variable:
//! - When `DATABASE_URL` is set, a `PgSecretBackend` is created using the URL
//!   together with default `DatabaseConfig` pool settings.
//! - When `DATABASE_URL` is absent, the in-memory `KvStore` is used.  This is
//!   appropriate for development and integration tests that do not require a
//!   live PostgreSQL instance.
//!
//! # Policy enforcement
//! Every read/write/delete operation is gated behind a call to the
//! policy-engine. Each handler issues an `Authorize` RPC before touching the
//! store. If the policy-engine is unreachable the request is denied
//! (fail-closed).
//!
//! # Lease management
//! Lease creation on secret reads is best-effort — if the lease-manager is
//! unavailable the operation still succeeds (degraded mode). Lease revocation
//! is always fire-and-forget.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::middleware;
use tracing::{error, info, warn};
use wslvault_core::config::DatabaseConfig;

use crate::audit_client::AuditClient;
use crate::health::{liveness, readiness};
use crate::http::build_router;
use crate::kv_store::{KvStore, SecretStoreBackend};
use crate::lease_client::LeaseClient;
use crate::pg_store::PgSecretBackend;
use crate::policy_client::PolicyClient;
use wslvault_core::metrics::middleware::metrics_middleware;
use wslvault_storage::pool::DbPool;

/// Run the HTTP server.
///
/// # Arguments
/// * `http_addr`        — Socket address for the axum REST server (e.g. `0.0.0.0:8081`)
/// * `crypto_endpoint`  — gRPC endpoint URL of the crypto-service (e.g. `http://crypto-service:50051`)
/// * `audit_endpoint`   — gRPC endpoint URL of the audit-service (e.g. `http://audit-service:50056`)
/// * `policy_endpoint`  — gRPC endpoint URL of the policy-engine (e.g. `http://policy-engine:50053`)
/// * `lease_endpoint`   — gRPC endpoint URL of the lease-manager (e.g. `http://lease-manager:50055`)
pub async fn run(
    http_addr: SocketAddr,
    crypto_endpoint: String,
    audit_endpoint: String,
    policy_endpoint: String,
    lease_endpoint: String,
) -> anyhow::Result<()> {
    // Select the storage backend.  The PostgreSQL backend is used when
    // DATABASE_URL is present; the in-memory KvStore is the fallback.
    let (store, tenant_pool): (Arc<dyn SecretStoreBackend>, Option<DbPool>) =
        match std::env::var("DATABASE_URL") {
            Ok(database_url) => {
                info!("DATABASE_URL detected — connecting to PostgreSQL backend");
                let db_config = DatabaseConfig {
                    url: database_url,
                    ..DatabaseConfig::default()
                };
                let pool = DbPool::connect(&db_config).await.map_err(|e| {
                    error!(error = %e, "failed to connect to PostgreSQL");
                    anyhow::anyhow!("PostgreSQL connection failed: {}", e)
                })?;
                info!("PostgreSQL connection pool established; using PgSecretBackend");
                wslvault_storage::revocation_store::install_auth_revocation_checker(pool.clone());
                (
                    Arc::new(PgSecretBackend::new(pool.clone())) as Arc<dyn SecretStoreBackend>,
                    Some(pool),
                )
            }
            Err(_) => {
                warn!(
                    "DATABASE_URL not set — falling back to in-memory KvStore (not for production)"
                );
                (KvStore::new(), None)
            }
        };

    let audit_client = AuditClient::new(audit_endpoint);
    // Each handler issues an Authorize RPC before any store or crypto call.
    let policy_client = PolicyClient::new(policy_endpoint);
    // Lease creation is best-effort: degraded mode when unreachable.
    let lease_client = LeaseClient::new(lease_endpoint);

    run_http(
        http_addr,
        store,
        crypto_endpoint,
        audit_client,
        policy_client,
        lease_client,
        tenant_pool,
    )
    .await
}

/// Start the axum HTTP server.
async fn run_http(
    addr: SocketAddr,
    store: Arc<dyn SecretStoreBackend>,
    crypto_endpoint: String,
    audit_client: AuditClient,
    policy_client: PolicyClient,
    lease_client: LeaseClient,
    tenant_pool: Option<DbPool>,
) -> anyhow::Result<()> {
    // Build the secret API router, forwarding the policy and lease clients so
    // every handler can gate operations and optionally attach TTL-based leases.
    let secret_router = build_router(
        store,
        crypto_endpoint,
        audit_client,
        policy_client,
        lease_client,
        tenant_pool,
    );

    // Mount health probes alongside the secret API routes, with metrics middleware.
    let app = secret_router
        .route("/healthz", axum::routing::get(liveness))
        .route("/readyz", axum::routing::get(readiness))
        .layer(middleware::from_fn(metrics_middleware));

    info!(addr = %addr, "starting HTTP server");

    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        error!(error = %e, addr = %addr, "failed to bind HTTP listener");
        anyhow::anyhow!("HTTP bind failed: {}", e)
    })?;

    serve(listener, app).await.map_err(|e| {
        error!(error = %e, "HTTP server error");
        anyhow::anyhow!("HTTP server failed: {}", e)
    })
}

/// Serve `app` with each connection's peer address, which the audit records'
/// client address is worked out from (`wslvault_core::client_ip`).
pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}
