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
    /// `Err` if `endpoint` is not a valid URI, an empty one included.
    pub fn new(endpoint: &str) -> Result<Self, String> {
        let channel = wslvault_core::grpc_channel::lazy_channel(endpoint)
            .map_err(|e| format!("audit-service endpoint is unusable: {e}"))?;
        Ok(Self { channel })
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

#[cfg(test)]
mod tests {
    #[test]
    fn an_empty_endpoint_is_refused() {
        assert!(super::AuditClient::new("").is_err());
    }
}
