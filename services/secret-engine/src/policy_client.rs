//! Policy enforcement client for the secret-engine.
//!
//! This module provides a thin async client that delegates authorization
//! decisions to the policy-engine via gRPC.  The policy check MUST happen
//! before any store or crypto operation so that data is never read or written
//! without a successful authorization decision.
//!
//! # Fail-closed behaviour
//! If the policy-engine is unreachable or returns an error the request is
//! denied immediately.  This ensures that a network partition between the
//! secret-engine and the policy-engine never silently grants access.

use tracing::{info, warn};

use wslvault_core::VaultError;

// Include only the generated policy proto types here.  The secret and crypto
// protos remain in grpc.rs to keep each module self-contained.
pub mod policy_proto {
    tonic::include_proto!("wslvault.policy.v1");
}

use policy_proto::policy_service_client::PolicyServiceClient;

/// Thin gRPC client for the policy-engine `Authorize` RPC.
///
/// Holds a lazily-connected `Channel` rather than an endpoint string. Every
/// authorize call used to open a fresh connection inside the request handler,
/// so a single secret read paid for a TCP plus HTTP/2 handshake before doing
/// any work. The channel multiplexes and reconnects on its own.
#[derive(Debug, Clone)]
pub struct PolicyClient {
    endpoint: String,
    channel: tonic::transport::Channel,
}

impl PolicyClient {
    /// Create a new `PolicyClient` pointing at the given gRPC endpoint.
    ///
    /// Does not connect: the channel is lazy, so a policy-engine that has not
    /// started yet does not prevent this service from starting.
    ///
    /// # Panics
    /// If `endpoint` is not a valid URI. That is a configuration error the
    /// process cannot proceed past, and it surfaces at startup rather than on
    /// the first request.
    pub fn new(endpoint: String) -> Self {
        let channel = wslvault_core::grpc_channel::lazy_channel(&endpoint)
            .unwrap_or_else(|e| panic!("policy-engine endpoint is unusable: {e}"));
        Self { endpoint, channel }
    }

    /// Check whether `principal_id` is permitted to perform `action` on `resource`.
    ///
    /// The function returns `Ok(())` when the policy-engine responds with
    /// `allowed = true`, and a `VaultError::PermissionDenied` otherwise.
    ///
    /// Any transport error or gRPC-level failure is mapped to
    /// `VaultError::ServiceUnavailable` so that the caller can surface a
    /// `503 Service Unavailable` response rather than silently allowing access.
    ///
    /// # Arguments
    /// * `tenant_id`    — The tenant scope for policy evaluation.
    /// * `principal_id` — The identity making the request (e.g. a token UUID or
    ///                    service account name).
    /// * `policies`     — The policy names attached to the principal, parsed
    ///                    from the `X-Policies` request header.
    /// * `action`       — The operation being attempted (`"read"`, `"write"`,
    ///                    `"delete"`, or `"list"`).
    /// * `resource`     — The resource path being accessed, e.g.
    ///                    `"secret/data/my/path"`.
    pub async fn authorize(
        &self,
        tenant_id: &str,
        principal_id: &str,
        policies: &[String],
        action: &str,
        resource: &str,
    ) -> Result<(), VaultError> {
        let mut client =
            PolicyServiceClient::new(wslvault_core::grpc_auth::authed(self.channel.clone()));

        let response = client
            .authorize(policy_proto::AuthorizeRequest {
                tenant_id: tenant_id.to_string(),
                principal_id: principal_id.to_string(),
                policies: policies.to_vec(),
                action: action.to_string(),
                resource: resource.to_string(),
            })
            .await
            .map_err(|rpc_err| {
                warn!(
                    error = %rpc_err,
                    endpoint = %self.endpoint,
                    principal_id = %principal_id,
                    action = %action,
                    resource = %resource,
                    "policy-engine authorize RPC failed, denying request (fail-closed)"
                );
                VaultError::ServiceUnavailable {
                    service: "policy-engine".into(),
                }
            })?
            .into_inner();

        if response.allowed {
            info!(
                principal_id = %principal_id,
                action = %action,
                resource = %resource,
                matched_policy = %response.matched_policy,
                "policy-engine authorized request"
            );
            Ok(())
        } else {
            // Build a human-readable denial reason, falling back to a generic
            // message when the policy-engine does not supply one.
            let reason = if response.reason.is_empty() {
                "policy denied".to_string()
            } else {
                response.reason.clone()
            };

            warn!(
                principal_id = %principal_id,
                action = %action,
                resource = %resource,
                reason = %reason,
                "policy-engine denied request"
            );

            Err(VaultError::PermissionDenied {
                resource: resource.to_string(),
                reason,
            })
        }
    }
}
