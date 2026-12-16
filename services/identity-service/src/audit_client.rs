//! Records to audit-service that must be stored before the act they record
//! goes ahead: a tenant erasure commits only once its record is stored.

use std::time::Duration;

pub mod audit_proto {
    tonic::include_proto!("wslvault.audit.v1");
}

use audit_proto::audit_service_client::AuditServiceClient;
pub use audit_proto::EmitEventRequest;

/// How long a record may take to be stored before the act is refused.
const RECORD_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct AuditClient {
    channel: tonic::transport::Channel,
}

impl AuditClient {
    /// # Panics
    /// If `endpoint` is not a valid URI: a startup-time configuration error.
    pub fn new(endpoint: &str) -> Self {
        let channel = wslvault_core::grpc_channel::lazy_channel(endpoint)
            .unwrap_or_else(|e| panic!("audit-service endpoint is unusable: {e}"));
        Self { channel }
    }

    /// Store one record. `Err` unless audit-service confirms it stored it.
    pub async fn record(&self, event: EmitEventRequest) -> Result<(), String> {
        let mut client =
            AuditServiceClient::new(wslvault_core::grpc_auth::authed(self.channel.clone()));
        match tokio::time::timeout(RECORD_TIMEOUT, client.emit_event(event)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(status)) => Err(status.to_string()),
            Err(_) => Err(format!("no answer within {RECORD_TIMEOUT:?}")),
        }
    }
}
