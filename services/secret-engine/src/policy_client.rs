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
    /// Deadline for each Authorize attempt. Without one, a frozen pod (or a
    /// response lost in a connection close) held the request forever: the
    /// retry fires only on an error. Expiry is `Cancelled`, which is retried
    /// once, so the worst case is two deadlines and then a 503.
    timeout: std::time::Duration,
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
            timeout: std::time::Duration::from_secs(5),
        }
    }

    fn with_deadline(
        &self,
        request: policy_proto::AuthorizeRequest,
    ) -> tonic::Request<policy_proto::AuthorizeRequest> {
        let mut request = tonic::Request::new(request);
        request.set_timeout(self.timeout);
        request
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
        // still denies. A deny is an answer, not an error, and is never
        // retried; nor is a deterministic error (a wrong internal token, an
        // empty field), which would only fail again.
        use tonic::Code;
        let response = match client.authorize(self.with_deadline(request.clone())).await {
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
            .authorize(self.with_deadline(request))
            .await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::policy_proto::policy_service_server::{PolicyService, PolicyServiceServer};
    use super::policy_proto::*;
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tonic::{Request, Response, Status};

    #[derive(Clone, Copy)]
    pub(crate) enum Answer {
        Allow,
        /// Allows the actions named, as a policy granting only them would.
        Grant(&'static [&'static str]),
        Deny,
        Unauthenticated,
        Hang,
    }

    /// The Authorize requests a scripted policy-engine got.
    pub(crate) type Calls = Arc<std::sync::Mutex<Vec<AuthorizeRequest>>>;

    /// A policy-engine that gives one answer and records the calls it gets.
    struct Scripted(Answer, Calls);

    #[tonic::async_trait]
    impl PolicyService for Scripted {
        async fn authorize(
            &self,
            request: Request<AuthorizeRequest>,
        ) -> Result<Response<AuthorizeResponse>, Status> {
            let request = request.into_inner();
            self.1.lock().unwrap().push(request.clone());
            let allowed = match self.0 {
                Answer::Allow => true,
                Answer::Grant(actions) => actions.contains(&request.action.as_str()),
                Answer::Deny => false,
                Answer::Unauthenticated => return Err(Status::unauthenticated("bad token")),
                Answer::Hang => std::future::pending().await,
            };
            Ok(Response::new(AuthorizeResponse {
                allowed,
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

    /// Serve `answer` on a fresh port; returns the endpoint and its calls.
    pub(crate) async fn serve(answer: Answer, age: Option<Duration>) -> (String, Calls) {
        let calls = Calls::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        let mut server = tonic::transport::Server::builder();
        if let Some(age) = age {
            server = server.max_connection_age(age);
        }
        tokio::spawn(
            server
                .add_service(PolicyServiceServer::new(Scripted(answer, calls.clone())))
                .serve_with_incoming(incoming),
        );
        (format!("http://{addr}"), calls)
    }

    /// Only a transport-type failure is retried. A deny is an answer, and a
    /// wrong internal token would only fail again; a hung server is retried
    /// once after its deadline, then denied.
    #[tokio::test]
    async fn only_transport_failures_are_retried() {
        let authorize =
            |c: PolicyClient| async move { c.authorize("t", "p", &[], "read", "secret/x").await };

        let (url, calls) = serve(Answer::Deny, None).await;
        let r = authorize(PolicyClient::new(url)).await;
        assert!(
            matches!(r, Err(VaultError::PermissionDenied { .. })),
            "{r:?}"
        );
        assert_eq!(calls.lock().unwrap().len(), 1, "a deny must not be retried");

        let (url, calls) = serve(Answer::Unauthenticated, None).await;
        let r = authorize(PolicyClient::new(url)).await;
        assert!(
            matches!(r, Err(VaultError::ServiceUnavailable { .. })),
            "{r:?}"
        );
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "an auth failure must not be retried"
        );

        let (url, calls) = serve(Answer::Hang, None).await;
        let mut client = PolicyClient::new(url);
        client.timeout = Duration::from_millis(200);
        let r = tokio::time::timeout(Duration::from_secs(5), authorize(client))
            .await
            .expect("a hung policy-engine must not hold the request");
        assert!(
            matches!(r, Err(VaultError::ServiceUnavailable { .. })),
            "{r:?}"
        );
        assert_eq!(
            calls.lock().unwrap().len(),
            2,
            "a timed-out call is retried once"
        );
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
        // Long enough for one call on a fresh connection even on a heavily
        // loaded machine: at 20 ms, then 200 ms, the retry's own connection
        // was sometimes closed under it.
        let (url, _) = serve(Answer::Allow, Some(Duration::from_millis(500))).await;
        let client = PolicyClient::new(url);
        // About 8 rollovers, each raced by 8 callers.
        let until = tokio::time::Instant::now() + Duration::from_secs(4);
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
