//! Asks policy-engine whether a caller may perform a PKI operation.
//!
//! Fails closed: if policy-engine cannot be reached or the call errors, the
//! request is refused, never allowed.

use std::time::Duration;

use tracing::warn;

use wslvault_core::VaultError;

pub mod policy_proto {
    tonic::include_proto!("wslvault.policy.v1");
}

use policy_proto::policy_service_client::PolicyServiceClient;

#[derive(Debug, Clone)]
pub struct PolicyClient {
    /// e.g. `http://policy-engine:50053`.
    endpoint: String,
}

impl PolicyClient {
    pub fn new(endpoint: String) -> Self {
        Self { endpoint }
    }

    /// `Ok(())` only when policy-engine answers `allowed`. A denial is
    /// `PermissionDenied`; anything else is `ServiceUnavailable`.
    pub async fn authorize(
        &self,
        tenant_id: &str,
        principal_id: &str,
        policies: &[String],
        action: &str,
        resource: &str,
    ) -> Result<(), VaultError> {
        let unavailable = |error: String| {
            warn!(%error, endpoint = %self.endpoint, action, resource,
                "policy-engine check failed, denying (fail-closed)");
            VaultError::ServiceUnavailable {
                service: "policy-engine".into(),
            }
        };

        // Bounded: a NetworkPolicy drop would otherwise hold the request for
        // the kernel's SYN timeout (minutes) before failing.
        let channel = tonic::transport::Endpoint::from_shared(self.endpoint.clone())
            .map_err(|e| unavailable(e.to_string()))?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .connect()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        let mut client = PolicyServiceClient::new(wslvault_core::grpc_auth::authed(channel));

        let response = client
            .authorize(policy_proto::AuthorizeRequest {
                tenant_id: tenant_id.to_string(),
                principal_id: principal_id.to_string(),
                policies: policies.to_vec(),
                action: action.to_string(),
                resource: resource.to_string(),
            })
            .await
            .map_err(|e| unavailable(e.to_string()))?
            .into_inner();

        if response.allowed {
            return Ok(());
        }
        let reason = if response.reason.is_empty() {
            "policy denied".to_string()
        } else {
            response.reason
        };
        warn!(principal_id, action, resource, %reason, "policy-engine denied request");
        Err(VaultError::PermissionDenied {
            resource: resource.to_string(),
            reason,
        })
    }
}
