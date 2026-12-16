//! The audit record of a region promote, sent to audit-service over gRPC
//! `EmitEvent`.

use std::sync::LazyLock;
use std::time::Duration;

use prometheus::IntCounter;
use tracing::error;
use wslvault_core::auth::Identity;

pub mod audit_proto {
    tonic::include_proto!("wslvault.audit.v1");
}

use audit_proto::audit_service_client::AuditServiceClient;

/// Longest a promote's response waits on its audit record.
const EMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Promotes that went ahead without an audit record.
pub static PROMOTES_UNAUDITED: LazyLock<IntCounter> = LazyLock::new(|| {
    let counter = IntCounter::new(
        "region_promotes_unaudited_total",
        "Region promotes whose audit record audit-service did not store",
    )
    .expect("valid metric descriptor");
    wslvault_core::metrics::collector::REGISTRY
        .register(Box::new(counter.clone()))
        .expect("region_promotes_unaudited_total registration failed");
    counter
});

#[derive(Clone)]
pub struct AuditClient {
    channel: tonic::transport::Channel,
}

impl AuditClient {
    pub fn new(endpoint: &str) -> anyhow::Result<Self> {
        let channel = wslvault_core::grpc_channel::lazy_channel(endpoint)
            .map_err(|e| anyhow::anyhow!("audit-service endpoint is unusable: {e}"))?;
        LazyLock::force(&PROMOTES_UNAUDITED);
        Ok(Self { channel })
    }

    /// Record who promoted `target` from `local_region`, and the result.
    ///
    /// Called once the promote has run, so a missing record never blocks or
    /// undoes it: a promote is the failover of last resort, and refusing one
    /// because audit-service is down would take a second component's outage
    /// to make a first one worse. The loss is logged with everything the
    /// record would have held, and counted in `PROMOTES_UNAUDITED`.
    pub async fn promote(
        &self,
        identity: &Identity,
        target: &str,
        local_region: &str,
        result: &anyhow::Result<()>,
    ) {
        let (outcome, detail) = match result {
            Ok(()) => ("success", String::new()),
            Err(e) => ("failure", e.to_string()),
        };
        let req = audit_proto::EmitEventRequest {
            tenant_id: identity.tenant_id.clone(),
            principal_id: identity.principal_id.clone(),
            action: "region.promote".into(),
            resource: format!("sys/regions/{target}"),
            outcome: outcome.into(),
            outcome_detail: detail.clone(),
            details_json: serde_json::json!({
                "target_region": target,
                "initiated_from": local_region,
            })
            .to_string(),
            client_ip: String::new(),
        };
        let mut client =
            AuditServiceClient::new(wslvault_core::grpc_auth::authed(self.channel.clone()));
        let failure = match tokio::time::timeout(EMIT_TIMEOUT, client.emit_event(req)).await {
            Ok(Ok(_)) => return,
            Ok(Err(e)) => e.to_string(),
            Err(_) => format!("no answer within {EMIT_TIMEOUT:?}"),
        };
        PROMOTES_UNAUDITED.inc();
        error!(
            error = %failure,
            tenant_id = %identity.tenant_id,
            principal_id = %identity.principal_id,
            target_region = target,
            initiated_from = local_region,
            outcome,
            detail,
            "region promote ran but its audit record was not stored"
        );
    }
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
}
