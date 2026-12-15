//! Audit event emission client for the transit-engine.
//!
//! Wraps the generated `AuditServiceClient` tonic stub and provides a
//! fire-and-forget `emit` method. Audit failures are logged via `tracing`
//! but never propagated to the caller — an audit outage must not block
//! transit-engine operations.

use tracing::warn;

pub mod audit_proto {
    tonic::include_proto!("wslvault.audit.v1");
}

use audit_proto::audit_service_client::AuditServiceClient;

/// Fire-and-forget audit event emitter.
///
/// Audit failures are logged but never block the main operation.
#[derive(Debug, Clone)]
pub struct AuditClient {
    /// gRPC endpoint URL for the audit-service, e.g. `http://audit-service:50056`.
    endpoint: String,
}

impl AuditClient {
    /// Create a new `AuditClient` targeting the given endpoint URL.
    pub fn new(endpoint: String) -> Self {
        Self { endpoint }
    }

    /// Emit an audit event asynchronously.
    ///
    /// The gRPC call is spawned onto a background tokio task so the caller is
    /// not blocked. If the connection or RPC fails, the error is logged at
    /// `WARN` level and silently discarded — audit failures must never cause
    /// the transit-engine to return an error to its own callers.
    pub async fn emit(
        &self,
        tenant_id: &str,
        principal_id: &str,
        action: &str,
        resource: &str,
        outcome: &str,
        outcome_detail: &str,
        details_json: &str,
        client_ip: &str,
    ) {
        let endpoint = self.endpoint.clone();
        let req = audit_proto::EmitEventRequest {
            tenant_id: tenant_id.to_string(),
            principal_id: principal_id.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            outcome_detail: outcome_detail.to_string(),
            details_json: details_json.to_string(),
            client_ip: client_ip.to_string(),
        };

        // Spawn a background task so audit emission never blocks the response.
        tokio::spawn(async move {
            match wslvault_core::grpc_auth::connect(endpoint)
                .await
                .map(AuditServiceClient::new)
            {
                Ok(mut client) => {
                    if let Err(e) = client.emit_event(tonic::Request::new(req)).await {
                        warn!(error = %e, "failed to emit audit event to audit-service");
                    }
                }
                Err(e) => {
                    warn!(error = %e, "failed to connect to audit-service for audit event");
                }
            }
        });
    }
}
