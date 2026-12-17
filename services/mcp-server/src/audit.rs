//! An audit record for every tool call, sent to audit-service over gRPC
//! `EmitEvent`. Its HTTP API only serves reads: this server used to POST its
//! events there, and none was ever stored.

use std::sync::LazyLock;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue};
use prometheus::IntCounter;
use serde_json::{Map, Value};
use tracing::{error, warn};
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

/// Longest string kept from an argument or a tool name. Anything a caller
/// sends lands in every signed audit row, so a longer one is cut and marked.
const MAX_RECORDED_CHARS: usize = 512;

/// Most `versions` kept.
const MAX_RECORDED_VERSIONS: usize = 64;

/// Longest one record's emit is waited on. Each call's emit is a task of its
/// own, so this also bounds how many can pile up behind a stalled audit-service.
const EMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Tool calls whose audit record audit-service did not store.
pub static TOOL_CALLS_UNAUDITED: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "mcp_tool_calls_unaudited_total",
        "MCP tool calls whose audit record audit-service did not store",
    )
    .expect("valid metric descriptor");
    wslvault_core::metrics::collector::REGISTRY
        .register(Box::new(counter.clone()))
        .expect("mcp_tool_calls_unaudited_total registration failed");
    counter
});

fn capped(s: &str) -> String {
    match s.char_indices().nth(MAX_RECORDED_CHARS) {
        Some((end, _)) => format!("{}…[truncated]", &s[..end]),
        None => s.to_owned(),
    }
}

/// The [`RECORDED_ARGS`] present in a call's arguments: strings (capped),
/// integers, and for `versions` integers only (capped). Anything else is
/// dropped.
pub fn recorded_args(args: &Value) -> Value {
    let is_int = |v: &Value| v.is_i64() || v.is_u64();
    let mut picked = Map::new();
    for &k in RECORDED_ARGS {
        let v = match args.get(k) {
            Some(Value::String(s)) => Value::String(capped(s)),
            Some(n) if is_int(n) => n.clone(),
            Some(Value::Array(items)) if k == "versions" => {
                let ints: Vec<Value> = items.iter().filter(|i| is_int(i)).cloned().collect();
                if ints.len() > MAX_RECORDED_VERSIONS {
                    picked.insert("versions_truncated".into(), Value::Bool(true));
                }
                Value::Array(ints.into_iter().take(MAX_RECORDED_VERSIONS).collect())
            }
            _ => continue,
        };
        picked.insert(k.to_owned(), v);
    }
    Value::Object(picked)
}

/// The record's resource: the tool, whose name the caller chose.
fn resource(tool: &str) -> String {
    format!("mcp/{}", capped(tool))
}

#[derive(Clone)]
pub struct AuditClient {
    channel: tonic::transport::Channel,
}

impl AuditClient {
    pub fn new(endpoint: &str) -> anyhow::Result<Self> {
        let channel = wslvault_core::grpc_channel::lazy_channel(endpoint)
            .map_err(|e| anyhow::anyhow!("audit-service endpoint is unusable: {e}"))?;
        LazyLock::force(&TOOL_CALLS_UNAUDITED);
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
                tenant_id: identity.tenant_id.clone(),
                principal_id: identity.principal_id.clone(),
                action: "mcp.tool_call".into(),
                resource: resource(&tool),
                outcome: if success { "success" } else { "failure" }.into(),
                outcome_detail: String::new(),
                details_json: recorded.to_string(),
                client_ip: String::new(),
            };
            let mut client = AuditServiceClient::new(wslvault_core::grpc_auth::authed(channel));
            let failure = match tokio::time::timeout(EMIT_TIMEOUT, client.emit_event(req)).await {
                Ok(Ok(_)) => return,
                Ok(Err(e)) => e.to_string(),
                Err(_) => format!("no answer within {EMIT_TIMEOUT:?}"),
            };
            TOOL_CALLS_UNAUDITED.inc();
            error!(
                error = %failure,
                tool,
                success,
                tenant_id = %identity.tenant_id,
                principal_id = %identity.principal_id,
                "MCP tool call ran but its audit record was not stored"
            );
        });
    }
}

/// The identity behind `token`, resolved from nothing but the token itself.
pub(crate) async fn caller(token: Option<String>) -> Result<Identity, String> {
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

    /// Every test that sends a record holds this, so a test reading the
    /// process-wide `TOOL_CALLS_UNAUDITED` sees only its own calls.
    pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        LOCK.lock().await
    }

    /// An audit-service that accepts connections and never answers: the
    /// HTTP/2 handshake stalls, which the channel's connect timeout does not
    /// cover.
    pub async fn stalled() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        url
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller's argument lands in every signed record, so only bounded
    /// strings and integers are kept, under the allowlisted keys only.
    #[test]
    fn only_bounded_strings_and_integers_are_recorded() {
        let mut versions: Vec<Value> = (0..100).map(Value::from).collect();
        versions.insert(0, "1; drop".into());
        let got = recorded_args(&serde_json::json!({
            "path": "p".repeat(MAX_RECORDED_CHARS + 1),
            "prefix": "a".repeat(MAX_RECORDED_CHARS),
            "version": 3, "versions": versions,
            "key_name": {"nested": "x"}, "lease_id": "l1", "state": 1.5,
            "data": "SECRET",
        }));
        let path = got["path"].as_str().unwrap();
        assert_eq!(
            path,
            format!("{}…[truncated]", "p".repeat(MAX_RECORDED_CHARS))
        );
        assert_eq!(got["prefix"], "a".repeat(MAX_RECORDED_CHARS));
        assert_eq!(got["version"], 3);
        assert_eq!(
            got["versions"],
            Value::from((0..MAX_RECORDED_VERSIONS as u64).collect::<Vec<_>>())
        );
        assert_eq!(got["versions_truncated"], true);
        assert_eq!(got["lease_id"], "l1");
        for dropped in ["key_name", "state", "data"] {
            assert!(got.get(dropped).is_none(), "{dropped} recorded: {got}");
        }
        assert_eq!(
            resource(&"t".repeat(MAX_RECORDED_CHARS + 1)),
            format!("mcp/{}…[truncated]", "t".repeat(MAX_RECORDED_CHARS))
        );
    }
}
