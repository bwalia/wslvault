//! WSLVault policy-engine binary.
//!
//! Starts a tonic gRPC server that implements the `PolicyService` proto
//! alongside a lightweight Axum HTTP server for health probes.
//!
//! # Configuration (environment variables)
//!
//! | Variable                 | Default           | Description                                         |
//! |--------------------------|-------------------|-----------------------------------------------------|
//! | `VAULT_LISTEN_ADDR`      | `0.0.0.0:50053`   | gRPC listener address                               |
//! | `VAULT_HEALTH_ADDR`      | `0.0.0.0:8083`    | HTTP health listener address                        |
//! | `VAULT_COMPILE_INTERVAL` | `5`               | Seconds between policy recompilations               |
//! | `DATABASE_URL`           | *(unset)*         | PostgreSQL connection URL; enables the PG backend   |
//! | `RUST_LOG`               | `info`            | `tracing-subscriber` filter directive               |

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tonic::transport::Server;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use wslvault_cluster::config::ClusterConfig;
use wslvault_cluster::leader::LeaderElector;

mod evaluator;
mod grpc;
mod health;
mod http;
mod model;
mod pg_store;
mod store;

/// Generated protobuf types and tonic service traits.
pub mod proto {
    tonic::include_proto!("wslvault.policy.v1");
}

use evaluator::CompiledPolicies;
use grpc::PolicyServiceImpl;
use model::PolicyDocument;
use pg_store::PgPolicyBackend;
use proto::policy_service_server::PolicyServiceServer;
use store::{PolicyStore, PolicyStoreBackend};
use wslvault_core::config::DatabaseConfig;
use wslvault_storage::pool::DbPool;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Runtime configuration, loaded from environment variables with defaults.
#[derive(Debug)]
struct Config {
    /// Address on which the gRPC server listens.
    grpc_listen_addr: String,
    /// Address on which the HTTP health server listens.
    health_listen_addr: String,
    /// How often (in seconds) the background compilation task rebuilds the
    /// evaluated policy snapshot.
    compile_interval_secs: u64,
}

impl Config {
    fn from_env() -> Self {
        Self {
            grpc_listen_addr: std::env::var("VAULT_LISTEN_ADDR")
                .unwrap_or_else(|_| "0.0.0.0:50053".to_string()),
            health_listen_addr: std::env::var("VAULT_HEALTH_ADDR")
                .unwrap_or_else(|_| "0.0.0.0:8083".to_string()),
            compile_interval_secs: std::env::var("VAULT_COMPILE_INTERVAL")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
        }
    }
}

// ---------------------------------------------------------------------------
// Background policy compilation task
// ---------------------------------------------------------------------------

/// Periodically rebuilds the `CompiledPolicies` snapshot from the policy store.
///
/// The evaluation path reads from the snapshot under a read lock; this task
/// holds a write lock only during the brief swap at the end of each iteration,
/// so it does not block concurrent authorization calls for long.
///
/// EVERY replica compiles its own snapshot. This used to be gated on leader
/// election "to avoid redundant database reads", with followers described as
/// serving snapshots that were "eventually consistent by design". They were
/// not: the snapshot is per-process in-memory state, so the leader's refresh
/// reaches no other pod. A follower kept whatever it compiled at startup, for
/// as long as it lived, and any policy created or replicated afterwards was
/// invisible to it permanently.
///
/// Observed in production: region B denied roughly a third of authorised
/// requests — 7 allowed, 3 denied across ten identical calls — because one of
/// two replicas had started before the policies replicated into that region
/// and never picked them up. Intermittent authorization failures that move
/// with load balancing are exactly the shape of this bug.
///
/// The read is not redundant: each replica needs its own copy. Leader election
/// is still passed in for the caller's other uses, but must not gate this.
///
/// Accepts any `Arc<dyn PolicyStoreBackend>` so that both the in-memory store
/// and the Postgres backend can be used without changing this function.
async fn run_compilation_task(
    store: Arc<dyn PolicyStoreBackend>,
    compiled: Arc<RwLock<CompiledPolicies>>,
    interval: Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    // Skip the first tick so we don't wait a full interval before the first
    // compilation — the initial snapshot is populated synchronously in main.
    ticker.tick().await;

    loop {
        ticker.tick().await;

        // A failed read keeps the snapshot already serving, until it goes
        // stale (see `max_snapshot_age`). Rebuilding it from an empty result
        // (what this once did) silently dropped every grant.
        let all_docs = match read_all(&*store, interval).await {
            Ok(docs) => docs,
            Err(e) => {
                warn!(error = %e, "policy store unreadable; keeping the previous snapshot until it goes stale");
                continue;
            }
        };
        let new_snapshot = compile(all_docs, max_snapshot_age(interval));

        {
            let mut guard = compiled.write().await;
            *guard = new_snapshot;
        }

        info!("policy compilation snapshot refreshed");
    }
}

/// One read of every stored policy, bounded to two compile intervals. Only
/// acquiring a connection is time-limited, so a query hung on a dead database
/// connection stalled compilation for good: the snapshot went stale with
/// nothing left to retry. A read that times out counts as a failed one, and
/// the next tick retries.
async fn read_all(
    store: &dyn PolicyStoreBackend,
    interval: Duration,
) -> Result<Vec<(String, PolicyDocument)>, String> {
    let limit = interval * 2;
    match tokio::time::timeout(limit, store.get_all()).await {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(_) => Err(format!("read timed out after {limit:?}")),
    }
}

/// Clears its flag when dropped: when the compile task ends, which, as it
/// loops forever, means it panicked. Liveness then fails and the pod is
/// restarted, instead of answering 503 from a snapshot nothing refreshes.
struct ClearOnDrop(Arc<AtomicBool>);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// How long a gRPC connection lives before policy-engine closes it (gracefully:
/// requests in flight finish). Callers hold one channel through the Service,
/// so without this a caller stayed on one pod even after that pod went not
/// ready, and failed closed on every request while the other replica idled.
/// On reconnect the Service routes to a ready pod.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(300);

/// How long a snapshot may be served without a successful re-read of the
/// store. After that, Authorize answers UNAVAILABLE and `/ready` 503, so
/// callers fail closed and the Service stops routing here.
fn max_snapshot_age(interval: Duration) -> Duration {
    interval * 6
}

/// A snapshot of every stored policy, servable for `max_age` from now.
fn compile(docs: Vec<(String, PolicyDocument)>, max_age: Duration) -> CompiledPolicies {
    let mut snapshot = CompiledPolicies::new();
    for (tenant_id, doc) in docs {
        snapshot.upsert(tenant_id, doc.name, doc.rules);
    }
    snapshot.fresh_until = Some(std::time::Instant::now() + max_age);
    snapshot
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // --- Initialise structured JSON logging ---
    tracing_subscriber::fmt()
        .json()
        // Default to `info` when RUST_LOG is unset. `from_default_env()` alone
        // yields an empty filter, which silences the service completely — no
        // startup line, no errors, nothing shipped to Loki — so a crash-looping
        // or misbehaving pod leaves no trace at all.
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(true)
        .with_thread_ids(true)
        .init();

    // Expose Prometheus metrics for scraping (address via VAULT_METRICS_ADDR).
    wslvault_core::metrics::server::spawn_from_env();

    let config = Config::from_env();
    info!(
        grpc_addr  = %config.grpc_listen_addr,
        health_addr = %config.health_listen_addr,
        compile_interval_secs = config.compile_interval_secs,
        "policy-engine starting"
    );

    // --- Build shared state ---
    //
    // If DATABASE_URL is set, connect to PostgreSQL and use PgPolicyBackend.
    // Otherwise fall back to the in-memory PolicyStore so the service can run
    // in development and test environments without a database.
    let (store, _elector): (Arc<dyn PolicyStoreBackend>, Option<Arc<LeaderElector>>) =
        match std::env::var("DATABASE_URL") {
            Ok(database_url) => {
                info!("DATABASE_URL set — connecting to PostgreSQL");
                let db_config = DatabaseConfig {
                    url: database_url,
                    ..DatabaseConfig::default()
                };
                let pool = DbPool::connect(&db_config).await.map_err(|e| {
                    error!(error = %e, "failed to connect to PostgreSQL");
                    e
                })?;
                wslvault_storage::revocation_store::install_auth_revocation_checker(pool.clone());

                // Initialise leader election for the compilation background task.
                let cluster_config = ClusterConfig::default();
                let leader = Arc::new(LeaderElector::new(
                    pool.clone(),
                    &cluster_config,
                    "policy-engine",
                ));
                let _election_handle = leader.run();

                (Arc::new(PgPolicyBackend::new(pool)), Some(leader))
            }
            Err(_) => {
                warn!(
                    "DATABASE_URL not set — using in-memory policy store (data will not persist)"
                );
                (Arc::new(PolicyStore::new()), None)
            }
        };

    // Perform an initial synchronous compilation so the first request is not
    // served against an empty snapshot. If the store can't be read, the
    // snapshot stays unservable (not ready) until a compile succeeds.
    let interval = Duration::from_secs(config.compile_interval_secs);
    let initial = match read_all(&*store, interval).await {
        Ok(all_docs) => compile(all_docs, max_snapshot_age(interval)),
        Err(e) => {
            error!(error = %e, "policy store unreadable at startup; not ready until the next compile");
            CompiledPolicies::new()
        }
    };
    let compiled = Arc::new(RwLock::new(initial));

    // --- Spawn background compilation task ---
    let compiler_alive = Arc::new(AtomicBool::new(true));
    {
        let store_clone = Arc::clone(&store);
        let compiled_clone = Arc::clone(&compiled);
        let alive = ClearOnDrop(Arc::clone(&compiler_alive));
        tokio::spawn(async move {
            let _alive = alive;
            run_compilation_task(store_clone, compiled_clone, interval).await;
        });
    }

    // --- Build gRPC service ---
    let grpc_addr = config.grpc_listen_addr.parse()?;
    let policy_service = PolicyServiceImpl::new(Arc::clone(&store), Arc::clone(&compiled));

    // Only other wslvault services may call the gRPC surface: Put/Delete take
    // the tenant from the request body. This used the gateway secret, which no
    // gRPC client sent and Helm never set, so it checked nothing.
    wslvault_core::grpc_auth::warn_if_unconfigured("policy-engine");
    let grpc_server = Server::builder()
        .max_connection_age(MAX_CONNECTION_AGE)
        .add_service(PolicyServiceServer::with_interceptor(
            policy_service,
            wslvault_core::grpc_auth::check,
        ))
        .serve_with_shutdown(grpc_addr, shutdown_signal());

    // --- Build HTTP API server (health + REST policy endpoints) ---
    let health_addr: std::net::SocketAddr = config.health_listen_addr.parse()?;
    let health_listener = tokio::net::TcpListener::bind(health_addr).await?;
    let http_state = http::AppState {
        store: Arc::clone(&store),
        compiled: Arc::clone(&compiled),
        compiler_alive,
    };
    let health_app = http::api_router(http_state);
    let health_server =
        axum::serve(health_listener, health_app).with_graceful_shutdown(shutdown_signal());

    info!(
        grpc_addr  = %grpc_addr,
        health_addr = %health_addr,
        "policy-engine ready"
    );

    // --- Run both servers concurrently; stop on first error or signal ---
    tokio::select! {
        result = grpc_server => {
            if let Err(e) = result {
                error!(error = %e, "gRPC server exited with error");
            }
        }
        result = health_server => {
            if let Err(e) = result {
                error!(error = %e, "health server exited with error");
            }
        }
    }

    info!("policy-engine shut down gracefully");
    Ok(())
}

/// Returns a future that resolves when SIGTERM or CTRL-C is received.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install CTRL-C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c    => info!("received CTRL-C, shutting down"),
        _ = terminate => info!("received SIGTERM, shutting down"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A compile stamps its snapshot servable: without it the first compile
    /// after startup, and every one after, would leave the pod refusing every
    /// request.
    #[test]
    fn a_compiled_snapshot_is_servable() {
        assert!(compile(vec![], Duration::from_secs(30)).is_fresh());
    }

    /// A compile task that dies clears the liveness flag.
    #[tokio::test]
    async fn a_dead_compile_task_clears_liveness() {
        let alive = Arc::new(AtomicBool::new(true));
        let guard = ClearOnDrop(Arc::clone(&alive));
        let task = tokio::spawn(async move {
            let _alive = guard;
            panic!("compile task died");
        });
        assert!(task.await.is_err());
        assert!(!alive.load(Ordering::SeqCst));
    }

    /// A read that hangs counts as a failed one instead of stalling the loop.
    #[tokio::test]
    async fn a_hung_read_times_out() {
        use wslvault_core::error::VaultError;
        #[derive(Debug)]
        struct Hangs;
        #[async_trait::async_trait]
        impl PolicyStoreBackend for Hangs {
            async fn put_policy(&self, _: &str, _: PolicyDocument) -> Result<(), VaultError> {
                unreachable!()
            }
            async fn get_policy(
                &self,
                _: &str,
                _: &str,
            ) -> Result<Option<PolicyDocument>, VaultError> {
                unreachable!()
            }
            async fn delete_policy(&self, _: &str, _: &str) -> Result<bool, VaultError> {
                unreachable!()
            }
            async fn list_policies(&self, _: &str) -> Result<Vec<String>, VaultError> {
                unreachable!()
            }
            async fn get_all_for_tenant(&self, _: &str) -> Result<Vec<PolicyDocument>, VaultError> {
                unreachable!()
            }
            async fn get_all(&self) -> Result<Vec<(String, PolicyDocument)>, VaultError> {
                std::future::pending().await
            }
        }
        assert!(read_all(&Hangs, Duration::from_millis(50)).await.is_err());
    }
}
