//! Health and readiness endpoints for the transit-engine service.
//!
//! - `GET /health`: liveness. 200 while the process runs.
//! - `GET /ready`: readiness. 503 until transit has proved, once, that it can
//!   use crypto-service, then 200 for good.
//!
//! The readiness gate exists for rollouts. A pod that cannot use
//! crypto-service (wrong `CRYPTO_SERVICE_ENDPOINT`, an internal token
//! crypto-service rejects, a network policy in the way, a sealed vault)
//! answers every request with 503. Were it ready, the rollout would complete
//! and replace pods that were serving with pods that cannot; held unready, the
//! rollout stalls and the old pods keep serving. After the first success
//! readiness no longer follows crypto-service: a crypto-service outage or a
//! seal later turns requests into 503s, but does not empty the Service.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use serde::Serialize;
use tracing::{info, warn};

use crate::crypto_client::CryptoClient;

/// Response body for the health endpoint.
#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
}

/// Handler for `GET /health`.
pub async fn health_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok",
            service: "transit-engine",
        }),
    )
}

/// Handler for `GET /ready`.
pub async fn ready_handler(State(ready): State<Arc<AtomicBool>>) -> impl IntoResponse {
    if ready.load(Ordering::Acquire) {
        (
            StatusCode::OK,
            Json(HealthResponse {
                status: "ready",
                service: "transit-engine",
            }),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "waiting for crypto-service; the log says why",
                service: "transit-engine",
            }),
        )
    }
}

/// Probe crypto-service until it answers as a usable one, then set `ready`.
/// Retries with backoff (1 s doubling to 30 s), logging each reason.
pub fn spawn_readiness_gate(crypto: CryptoClient, ready: Arc<AtomicBool>) {
    tokio::spawn(async move {
        let mut delay = Duration::from_secs(1);
        loop {
            match crypto.probe().await {
                Ok(()) => {
                    ready.store(true, Ordering::Release);
                    info!("crypto-service is reachable, accepts our token and is unsealed: ready");
                    return;
                }
                Err(why) => {
                    warn!(retry_in_secs = delay.as_secs(), "not ready: {why}");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::SeqCst;

    use super::*;
    use crate::crypto_client::fake;

    async fn status(ready: &Arc<AtomicBool>) -> StatusCode {
        ready_handler(State(ready.clone()))
            .await
            .into_response()
            .status()
    }

    async fn becomes_ready(ready: &Arc<AtomicBool>, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if ready.load(SeqCst) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ready.load(SeqCst)
    }

    /// Unready while crypto-service is sealed or rejects our token, ready
    /// once it serves, and ready for good after that.
    #[tokio::test]
    async fn ready_only_once_crypto_service_is_usable() {
        let (endpoint, fake) = fake::serve().await;
        fake.sealed.store(true, SeqCst);
        fake.reject_token.store(true, SeqCst);
        let ready = Arc::new(AtomicBool::new(false));
        spawn_readiness_gate(CryptoClient::new(&endpoint).unwrap(), ready.clone());

        assert!(!becomes_ready(&ready, Duration::from_millis(500)).await);
        assert_eq!(status(&ready).await, StatusCode::SERVICE_UNAVAILABLE);

        fake.reject_token.store(false, SeqCst); // still sealed
        assert!(!becomes_ready(&ready, Duration::from_millis(1500)).await);

        fake.sealed.store(false, SeqCst);
        assert!(becomes_ready(&ready, Duration::from_secs(10)).await);
        assert_eq!(status(&ready).await, StatusCode::OK);

        // A later seal leaves readiness alone: requests answer 503 instead.
        fake.sealed.store(true, SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(status(&ready).await, StatusCode::OK);
    }

    /// Nothing listening: never ready.
    #[tokio::test]
    async fn unreachable_crypto_service_is_not_ready() {
        let ready = Arc::new(AtomicBool::new(false));
        spawn_readiness_gate(
            CryptoClient::new("http://127.0.0.1:1").unwrap(),
            ready.clone(),
        );
        assert!(!becomes_ready(&ready, Duration::from_millis(1500)).await);
    }
}
