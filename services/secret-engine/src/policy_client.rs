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
    /// Replaced by a fresh channel when a call fails on it (see `authorize`),
    /// so later calls leave a closing or unready pod at once, not at its next
    /// connection rollover.
    channel: std::sync::Arc<std::sync::RwLock<tonic::transport::Channel>>,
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
        Self {
            endpoint,
            channel: std::sync::Arc::new(std::sync::RwLock::new(channel)),
        }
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
        let channel = self
            .channel
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut client = PolicyServiceClient::new(wslvault_core::grpc_auth::authed(channel));

        let request = policy_proto::AuthorizeRequest {
            tenant_id: tenant_id.to_string(),
            principal_id: principal_id.to_string(),
            policies: policies.to_vec(),
            action: action.to_string(),
            resource: resource.to_string(),
        };

        // policy-engine closes each connection after a few minutes, so this
        // channel moves off a pod that has gone unready. A call sent while the
        // channel is learning of the close fails before the server answers it
        // (Cancelled, Unavailable, Unknown or Internal, depending on timing),
        // and the channel can hand a call straight back to the closing
        // connection. A stale pod answers Unavailable too. So retry once, on a
        // fresh channel that later calls then share. Authorize only reads: a
        // retry can't grant more than one call would, and a second failure
        // still denies. A deterministic error (a bad internal token, an empty
        // field) is not retried: it would only fail again.
        use tonic::Code;
        let response = match client.authorize(request.clone()).await {
            Err(s)
                if matches!(
                    s.code(),
                    Code::Unavailable | Code::Cancelled | Code::Unknown | Code::Internal
                ) =>
            {
                self.authorize_on_a_new_channel(request).await
            }
            other => other,
        };

        let response = response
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

    async fn authorize_on_a_new_channel(
        &self,
        request: policy_proto::AuthorizeRequest,
    ) -> Result<tonic::Response<policy_proto::AuthorizeResponse>, tonic::Status> {
        let channel = wslvault_core::grpc_channel::lazy_channel(&self.endpoint)
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        *self.channel.write().unwrap_or_else(|e| e.into_inner()) = channel.clone();
        PolicyServiceClient::new(wslvault_core::grpc_auth::authed(channel))
            .authorize(request)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::policy_proto::policy_service_server::{PolicyService, PolicyServiceServer};
    use super::policy_proto::*;
    use super::*;
    use std::time::Duration;
    use tonic::{Request, Response, Status};

    struct AllowAll;

    #[tonic::async_trait]
    impl PolicyService for AllowAll {
        async fn authorize(
            &self,
            _: Request<AuthorizeRequest>,
        ) -> Result<Response<AuthorizeResponse>, Status> {
            Ok(Response::new(AuthorizeResponse {
                allowed: true,
                ..Default::default()
            }))
        }
        async fn put_policy(
            &self,
            _: Request<PutPolicyRequest>,
        ) -> Result<Response<PutPolicyResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
        async fn delete_policy(
            &self,
            _: Request<DeletePolicyRequest>,
        ) -> Result<Response<DeletePolicyResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
        async fn list_policies(
            &self,
            _: Request<ListPoliciesRequest>,
        ) -> Result<Response<ListPoliciesResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
        async fn get_policy(
            &self,
            _: Request<GetPolicyRequest>,
        ) -> Result<Response<GetPolicyResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
    }

    #[tokio::test]
    async fn an_unreachable_policy_engine_denies() {
        let client = PolicyClient::new("http://127.0.0.1:1".into());
        let result = client.authorize("t", "p", &[], "read", "secret/x").await;
        assert!(
            matches!(result, Err(VaultError::ServiceUnavailable { .. })),
            "{result:?}"
        );
    }

    /// policy-engine closes each connection after `max_connection_age`. A call
    /// sent while the channel is learning of the close is cancelled before the
    /// server sees it; it must not reach the caller as a refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_closing_connection_does_not_refuse_a_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                // Long enough for one call on a fresh connection even on a
                // loaded machine: at 20 ms the retry's own connection was
                // closed under it, which made this test flaky.
                .max_connection_age(Duration::from_millis(200))
                .add_service(PolicyServiceServer::new(AllowAll))
                .serve_with_incoming(incoming),
        );

        let client = PolicyClient::new(format!("http://{addr}"));
        // About 15 rollovers, each raced by 8 callers.
        let until = tokio::time::Instant::now() + Duration::from_secs(3);
        let callers: Vec<_> = (0..8)
            .map(|_| {
                let client = client.clone();
                tokio::spawn(async move {
                    let (mut calls, mut refused) = (0u32, 0u32);
                    while tokio::time::Instant::now() < until {
                        calls += 1;
                        if client
                            .authorize("t", "p", &[], "read", "secret/x")
                            .await
                            .is_err()
                        {
                            refused += 1;
                        }
                    }
                    (calls, refused)
                })
            })
            .collect();
        let (mut calls, mut refused) = (0, 0);
        for caller in callers {
            let (c, r) = caller.await.unwrap();
            calls += c;
            refused += r;
        }
        assert!(calls > 100, "too few calls to race the rollovers: {calls}");
        assert_eq!(refused, 0, "{refused} of {calls} calls refused");
    }
}
