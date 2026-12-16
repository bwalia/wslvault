//! transit-engine service entry point.
//!
//! Starts an axum HTTP server on port 8086 that exposes the transit
//! encryption-as-a-service API.  A GET /health endpoint is also available
//! for liveness checks.
//!
//! # Backend selection
//!
//! The backend is chosen at startup based on the `DATABASE_URL` environment
//! variable:
//!
//! - **`DATABASE_URL` is set**: `PgTransitKeyBackend` is used.  Keys live in
//!   `system.key_descriptors`, wrapped by crypto-service
//!   (`CRYPTO_SERVICE_ENDPOINT`, required), and are read from there on every
//!   request, so every replica agrees. `VAULT_ROOT_KEY` is optional: it reads
//!   keys wrapped before migration 052 and keeps their legacy copy for older
//!   transit pods, until a later change, which verifies every crypto-service
//!   copy first, removes it.
//! - **`DATABASE_URL` is absent**: `InMemoryTransitKeyStore` is used.  All
//!   state is lost when the process exits.  Suitable for development and CI.
//!
//! # Policy enforcement
//!
//! Every route handler checks authorization against the policy-engine before
//! performing any key-store or cryptographic operation.  The policy-engine
//! endpoint defaults to `http://policy-engine:50053` and can be overridden
//! with the `POLICY_ENGINE_ENDPOINT` environment variable.  If the
//! policy-engine is unreachable the request is denied (fail-closed).
//!
//! # Audit logging
//!
//! Every route handler emits an audit event to the audit-service after
//! completing (success or failure). The audit-service endpoint defaults to
//! `http://audit-service:50056` and can be overridden with the
//! `AUDIT_SERVICE_ENDPOINT` environment variable. Audit failures are logged
//! but never block or fail the operation.
//!
//! # Readiness
//!
//! `GET /ready` answers 503 until crypto-service has been reached once with
//! this service's internal token and found unsealed (`health.rs`), so a
//! rollout of pods that cannot use it stalls instead of replacing pods that
//! can.

mod audit_client;
mod crypto_client;
mod health;
mod http;
mod key_store;
mod operations;
mod pg_store;
mod policy_client;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use axum::{routing::get, routing::post, Router};
use tracing::info;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};
use utoipa::OpenApi as _;
use utoipa_swagger_ui::SwaggerUi;

use wslvault_core::config::DatabaseConfig;
use wslvault_storage::pool::DbPool;

use crate::audit_client::AuditClient;
use crate::crypto_client::CryptoClient;
use crate::http::{
    create_key_handler, decrypt_handler, encrypt_handler, hmac_handler, list_keys_handler,
    public_keys_handler, rewrap_handler, rotate_key_handler, sign_handler, verify_handler, ApiDoc,
    AppState,
};
use crate::key_store::{InMemoryTransitKeyStore, TransitKeyStoreBackend};
use crate::pg_store::PgTransitKeyBackend;
use crate::policy_client::PolicyClient;

/// Default policy-engine gRPC endpoint used when `POLICY_ENGINE_ENDPOINT` is not set.
const DEFAULT_POLICY_ENDPOINT: &str = "http://policy-engine:50053";

/// Default audit-service gRPC endpoint used when `AUDIT_SERVICE_ENDPOINT` is not set.
const DEFAULT_AUDIT_ENDPOINT: &str = "http://audit-service:50056";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialise structured tracing; RUST_LOG controls the filter level.
    tracing_subscriber::registry()
        // Default to `info` when RUST_LOG is unset. `from_default_env()` alone
        // yields an empty filter, which silences the service completely — no
        // startup line, no errors, nothing shipped to Loki — so a crash-looping
        // or misbehaving pod leaves no trace at all.
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(fmt::layer())
        .init();

    info!("starting transit-engine service");

    // Expose Prometheus metrics for scraping (address via VAULT_METRICS_ADDR).
    wslvault_core::metrics::server::spawn_from_env();

    // Select the key store backend based on whether DATABASE_URL is present.
    //
    // Using `Arc<dyn TransitKeyStoreBackend>` here keeps AppState a single
    // concrete type regardless of which backend is active, which is required
    // for axum's `State` extractor.
    // Ready once crypto-service has been reached (PostgreSQL backend), or at
    // once (in-memory backend, which needs nothing else).
    let ready = Arc::new(AtomicBool::new(false));
    let key_store: Arc<dyn TransitKeyStoreBackend> = match std::env::var("DATABASE_URL") {
        Ok(database_url) if !database_url.is_empty() => {
            info!("DATABASE_URL detected — using PostgreSQL transit key backend");

            // Required, with no default: a pod without it must not start, so
            // a rollout that forgot it stalls while the old pods keep serving.
            let crypto_endpoint = std::env::var("CRYPTO_SERVICE_ENDPOINT")
                .ok()
                .filter(|e| !e.trim().is_empty())
                .ok_or(
                    "CRYPTO_SERVICE_ENDPOINT is required with DATABASE_URL: transit keys are \
                     wrapped by crypto-service",
                )?;
            info!(crypto_endpoint = %crypto_endpoint, "using crypto-service endpoint");
            let crypto = CryptoClient::new(crypto_endpoint.trim())
                .map_err(|e| format!("CRYPTO_SERVICE_ENDPOINT is unusable: {e}"))?;
            health::spawn_readiness_gate(crypto.clone(), ready.clone());

            let db_config = DatabaseConfig {
                url: database_url,
                ..DatabaseConfig::default()
            };

            let pool = DbPool::connect(&db_config).await.map_err(|e| {
                // Propagate the error as a boxed error so main() can return it.
                format!("failed to connect to PostgreSQL: {}", e)
            })?;

            // Without this, a revoked token keeps working here until it expires.
            wslvault_storage::revocation_store::install_auth_revocation_checker(pool.clone());
            let backend = Arc::new(
                PgTransitKeyBackend::new(pool, crypto)
                    .map_err(|e| format!("failed to initialise PG transit key backend: {}", e))?,
            );
            // Versions wrapped before 052 that nobody reads get their
            // crypto-service copy here.
            backend.spawn_legacy_migration();

            backend
        }
        _ => {
            info!("DATABASE_URL not set — using in-memory transit key backend");
            ready.store(true, std::sync::atomic::Ordering::Release);
            Arc::new(InMemoryTransitKeyStore::new())
        }
    };

    // Resolve the policy-engine endpoint.
    // Precedence: POLICY_ENGINE_ENDPOINT env var > compiled default.
    let policy_endpoint = std::env::var("POLICY_ENGINE_ENDPOINT")
        .unwrap_or_else(|_| DEFAULT_POLICY_ENDPOINT.to_string());

    info!(policy_endpoint = %policy_endpoint, "using policy-engine endpoint");

    // Resolve the audit-service endpoint.
    // Precedence: AUDIT_SERVICE_ENDPOINT env var > compiled default.
    let audit_endpoint = std::env::var("AUDIT_SERVICE_ENDPOINT")
        .unwrap_or_else(|_| DEFAULT_AUDIT_ENDPOINT.to_string());

    info!(audit_endpoint = %audit_endpoint, "using audit-service endpoint");

    let policy_client = PolicyClient::new(policy_endpoint);
    let audit_client = AuditClient::new(audit_endpoint);

    let state = AppState {
        key_store,
        policy_client,
        audit_client,
    };

    // Every handler resolves the caller from their signed token
    // (`http::authenticate`), so the shared-secret gateway gate that used to
    // wrap these routes is gone: it demanded an `X-Gateway-Auth` header that
    // nothing in the deployed system issues, which made the whole mount
    // unreachable rather than protected. The health probe stays open for
    // orchestrators.
    let transit_routes = Router::new()
        // Transit encryption operations
        .route("/v1/transit/encrypt/:key_name", post(encrypt_handler))
        .route("/v1/transit/decrypt/:key_name", post(decrypt_handler))
        .route("/v1/transit/sign/:key_name", post(sign_handler))
        .route("/v1/transit/verify/:key_name", post(verify_handler))
        .route("/v1/transit/hmac/:key_name", post(hmac_handler))
        .route("/v1/transit/rewrap/:key_name", post(rewrap_handler))
        // Key management
        .route("/v1/transit/keys", get(list_keys_handler))
        .route("/v1/transit/keys/:key_name", post(create_key_handler))
        .route(
            "/v1/transit/keys/:key_name/rotate",
            post(rotate_key_handler),
        )
        .route(
            "/v1/transit/keys/:key_name/public",
            get(public_keys_handler),
        )
        .with_state(state);

    let router = Router::new()
        // Liveness and readiness probes
        .route("/health", get(health::health_handler))
        .route("/ready", get(health::ready_handler).with_state(ready))
        .merge(transit_routes)
        // Swagger UI is served at /swagger-ui; the OpenAPI JSON is at
        // /api-docs/openapi.json for programmatic consumption.
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()));

    let addr = "0.0.0.0:8086".parse::<std::net::SocketAddr>()?;
    info!("HTTP server listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router).await?;

    Ok(())
}
