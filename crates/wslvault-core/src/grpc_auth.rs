//! Authentication between wslvault services on their internal gRPC ports.
//!
//! Every internal gRPC server took the tenant, and often the principal, from the
//! request body, with nothing checking who sent it. Anyone who could reach
//! crypto-service:50051 could decrypt any tenant's data by naming the tenant.
//! A shared token now gates each call: clients add it with [`attach`], servers
//! enforce it with [`check`].
//!
//! Configured by `VAULT_INTERNAL_TOKEN`. When it is unset, [`check`] lets calls
//! through (the exposure that existed before) so a deployment that has not yet
//! provisioned the token keeps working; [`warn_if_unconfigured`] says so at
//! startup.
// ponytail: one shared bearer token for every service; per-service identity
// (mTLS via a mesh) is the upgrade when one exists.

use once_cell::sync::Lazy;
use subtle::ConstantTimeEq;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;
use tonic::{metadata::MetadataValue, Request, Status};

/// Metadata key that carries the token.
pub const HEADER: &str = "x-wslvault-internal";
/// Environment variable holding the token.
pub const TOKEN_ENV: &str = "VAULT_INTERNAL_TOKEN";

static TOKEN: Lazy<Option<String>> = Lazy::new(|| {
    std::env::var(TOKEN_ENV)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
});

/// An interceptor as a nameable function pointer.
pub type Interceptor = fn(Request<()>) -> Result<Request<()>, Status>;

/// A channel whose every call carries the token. Build clients on this:
/// `XServiceClient::new(authed(channel))`.
pub type AuthedChannel = InterceptedService<Channel, Interceptor>;

/// Wrap `channel` so every call through it carries the token.
pub fn authed(channel: Channel) -> AuthedChannel {
    InterceptedService::new(channel, attach as Interceptor)
}

/// Dial `endpoint` and wrap the channel, for callers that connect per call.
pub async fn connect(endpoint: String) -> Result<AuthedChannel, tonic::transport::Error> {
    let channel = tonic::transport::Endpoint::try_from(endpoint)?
        .connect()
        .await?;
    Ok(authed(channel))
}

/// Client interceptor: adds the token to every outgoing call.
pub fn attach(req: Request<()>) -> Result<Request<()>, Status> {
    attach_with(req, TOKEN.as_deref())
}

/// Server interceptor: refuses calls without the token, once it is configured.
pub fn check(req: Request<()>) -> Result<Request<()>, Status> {
    check_with(req, TOKEN.as_deref())
}

/// Log once, at startup, if this service accepts internal calls from anyone.
pub fn warn_if_unconfigured(service: &str) {
    if TOKEN.is_none() {
        tracing::warn!(
            "{TOKEN_ENV} is not set — {service}'s gRPC port accepts calls from anyone who can \
             reach it. Set the same value on every wslvault service."
        );
    }
}

fn attach_with(mut req: Request<()>, token: Option<&str>) -> Result<Request<()>, Status> {
    if let Some(t) = token {
        let value = MetadataValue::try_from(t)
            .map_err(|_| Status::internal(format!("{TOKEN_ENV} is not a valid header value")))?;
        req.metadata_mut().insert(HEADER, value);
    }
    Ok(req)
}

fn check_with(req: Request<()>, token: Option<&str>) -> Result<Request<()>, Status> {
    let Some(expected) = token else {
        return Ok(req);
    };
    let presented = req
        .metadata()
        .get(HEADER)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    if bool::from(presented.ct_eq(expected.as_bytes())) {
        Ok(req)
    } else {
        Err(Status::unauthenticated(
            "internal service credential required",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configured_server_refuses_calls_without_the_token() {
        let err = check_with(Request::new(()), Some("t0ken")).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn a_configured_server_refuses_the_wrong_token() {
        let req = attach_with(Request::new(()), Some("wrong")).unwrap();
        assert!(check_with(req, Some("t0ken")).is_err());
    }

    #[test]
    fn an_attached_token_is_accepted() {
        let req = attach_with(Request::new(()), Some("t0ken")).unwrap();
        assert!(check_with(req, Some("t0ken")).is_ok());
    }

    #[test]
    fn an_unconfigured_server_still_accepts_calls() {
        assert!(check_with(Request::new(()), None).is_ok());
    }
}
