//! An audit record for every tool call, sent to audit-service over gRPC
//! `EmitEvent`. Its HTTP API only serves reads: this server used to POST its
//! events there, and none was ever stored.

use axum::http::{HeaderMap, HeaderValue};
use serde_json::{Map, Value};
use tracing::warn;
use wslvault_core::auth::{resolve_identity, Identity};

use crate::tools::CallerContext;

pub mod audit_proto {
    tonic::include_proto!("wslvault.audit.v1");
}

use audit_proto::audit_service_client::AuditServiceClient;

/// The arguments that name what a call acted on. Every other argument stays
/// out of the record: `data`, `plaintext` and `ciphertext` are secret values
/// or derived from them.
const RECORDED_ARGS: &[&str] = &[
    "path", "prefix", "version", "versions", "key_name", "lease_id", "state",
];

/// The [`RECORDED_ARGS`] present in a call's arguments.
pub fn recorded_args(args: &Value) -> Value {
    let picked: Map<String, Value> = RECORDED_ARGS
        .iter()
        .filter_map(|k| Some((k.to_string(), args.get(*k)?.clone())))
        .collect();
    Value::Object(picked)
}

#[derive(Clone)]
pub struct AuditClient {
    channel: tonic::transport::Channel,
}

impl AuditClient {
    pub fn new(endpoint: &str) -> anyhow::Result<Self> {
        let channel = wslvault_core::grpc_channel::lazy_channel(endpoint)
            .map_err(|e| anyhow::anyhow!("audit-service endpoint is unusable: {e}"))?;
        Ok(Self { channel })
    }

    /// Record one tool call in the background, so it never delays or fails
    /// the call itself.
    ///
    /// The tenant and principal are those of the caller's token, verified
    /// here as every backend verifies it. A call whose token does not verify
    /// has no tenant to file it under; the backends refuse it too, so it is
    /// only logged.
    pub fn tool_call(&self, ctx: &CallerContext, tool: &str, recorded: Value, success: bool) {
        let channel = self.channel.clone();
        let token = ctx.token.clone();
        let tool = tool.to_owned();
        tokio::spawn(async move {
            let identity = match caller(token).await {
                Ok(i) => i,
                Err(reason) => {
                    warn!(
                        tool,
                        success, reason, "MCP tool call not audited: no verified caller"
                    );
                    return;
                }
            };
            let req = audit_proto::EmitEventRequest {
                tenant_id: identity.tenant_id,
                principal_id: identity.principal_id,
                action: "mcp.tool_call".into(),
                resource: format!("mcp/{tool}"),
                outcome: if success { "success" } else { "failure" }.into(),
                outcome_detail: String::new(),
                details_json: recorded.to_string(),
                client_ip: String::new(),
            };
            if let Err(e) = AuditServiceClient::new(wslvault_core::grpc_auth::authed(channel))
                .emit_event(req)
                .await
            {
                warn!(error = %e, tool, "failed to emit MCP tool-call audit event");
            }
        });
    }
}

/// The identity behind `token`, resolved from nothing but the token itself.
async fn caller(token: Option<String>) -> Result<Identity, String> {
    let token = token.ok_or("the call carried no token")?;
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_str(&token).map_err(|_| "the token is not a header value")?;
    headers.insert("x-vault-token", value);
    resolve_identity(&headers).await.map_err(|e| e.0)
}

#[cfg(test)]
pub(crate) mod test_server {
    use super::audit_proto::{
        audit_service_server::{AuditService, AuditServiceServer},
        EmitEventRequest, EmitEventResponse, QueryEventsRequest, QueryEventsResponse,
    };
    use std::sync::{Arc, Mutex};
    use tonic::{Request, Response, Status};

    pub type Events = Arc<Mutex<Vec<EmitEventRequest>>>;

    struct Recorder(Events);

    #[tonic::async_trait]
    impl AuditService for Recorder {
        async fn emit_event(
            &self,
            req: Request<EmitEventRequest>,
        ) -> Result<Response<EmitEventResponse>, Status> {
            self.0.lock().unwrap().push(req.into_inner());
            Ok(Response::new(EmitEventResponse::default()))
        }
        async fn query_events(
            &self,
            _: Request<QueryEventsRequest>,
        ) -> Result<Response<QueryEventsResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
    }

    /// An audit-service that records every event it is sent.
    pub async fn serve() -> (String, Events) {
        let events = Events::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(AuditServiceServer::new(Recorder(events.clone())))
                .serve_with_incoming(incoming),
        );
        (format!("http://{addr}"), events)
    }

    /// Wait until `n` events have arrived, and a little longer, so a test
    /// also sees any it should not have been sent.
    pub async fn settle(events: &Events, n: usize) -> Vec<EmitEventRequest> {
        for _ in 0..100 {
            if events.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        events.lock().unwrap().clone()
    }
}
