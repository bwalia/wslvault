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
//!
//! Two more variables make a token switchable without refusing calls while
//! pods roll (a server that has the token would refuse a client that doesn't
//! yet):
//! - `VAULT_INTERNAL_TOKEN_ENFORCE=false`: send the token, but let calls
//!   without it through. Switch it on once
//!   `wslvault_internal_calls_unverified_total` stops rising.
//! - `VAULT_INTERNAL_TOKEN_SECONDARY`: a second token servers accept and
//!   clients never send, for rotation: accept the new token, then send it,
//!   then drop the old one.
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
/// A second token servers accept and clients never send.
pub const SECONDARY_ENV: &str = "VAULT_INTERNAL_TOKEN_SECONDARY";
/// `false` lets calls without a valid token through.
pub const ENFORCE_ENV: &str = "VAULT_INTERNAL_TOKEN_ENFORCE";

struct Config {
    token: Option<String>,
    secondary: Option<String>,
    enforce: bool,
}

impl Config {
    fn from(var: impl Fn(&str) -> Option<String>) -> Self {
        let value = |k: &str| {
            var(k)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        };
        Config {
            token: value(TOKEN_ENV),
            secondary: value(SECONDARY_ENV),
            // Anything but an explicit off enforces: a typo must not open the
            // ports.
            enforce: !matches!(
                value(ENFORCE_ENV)
                    .map(|v| v.to_ascii_lowercase())
                    .as_deref(),
                Some("false" | "0")
            ),
        }
    }
}

static CONFIG: Lazy<Config> = Lazy::new(|| Config::from(|k| std::env::var(k).ok()));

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
    attach_with(req, CONFIG.token.as_deref())
}

/// Server interceptor: refuses calls without the token, once it is configured.
pub fn check(req: Request<()>) -> Result<Request<()>, Status> {
    check_with(req, &CONFIG)
}

/// Log once, at startup, how this service treats internal calls.
pub fn warn_if_unconfigured(service: &str) {
    let cfg = &*CONFIG;
    if cfg.token.is_none() {
        tracing::warn!(
            "{TOKEN_ENV} is not set — {service}'s gRPC port accepts calls from anyone who can \
             reach it. Set the same value on every wslvault service."
        );
    } else if !cfg.enforce {
        tracing::warn!(
            "{ENFORCE_ENV}=false — {service} sends the internal token but accepts calls \
             without it. Enforce once wslvault_internal_calls_unverified_total stops rising."
        );
    }
    if cfg.token.is_some() && cfg.secondary.is_some() {
        tracing::info!("{service} also accepts {SECONDARY_ENV} (a token rotation is under way)");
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

fn check_with(req: Request<()>, cfg: &Config) -> Result<Request<()>, Status> {
    let Some(expected) = cfg.token.as_deref() else {
        return Ok(req);
    };
    let presented = req
        .metadata()
        .get(HEADER)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    let secondary = cfg
        .secondary
        .as_deref()
        .map(|s| presented.ct_eq(s.as_bytes()))
        .unwrap_or(0.into());
    if bool::from(presented.ct_eq(expected.as_bytes()) | secondary) {
        return Ok(req);
    }
    crate::metrics::collector::INTERNAL_CALLS_UNVERIFIED_TOTAL.inc();
    if cfg.enforce {
        Err(Status::unauthenticated(
            "internal service credential required",
        ))
    } else {
        Ok(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(vars: &[(&str, &str)]) -> Config {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from(|k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
    }

    fn call(token: Option<&str>) -> Request<()> {
        attach_with(Request::new(()), token).unwrap()
    }

    fn unverified() -> u64 {
        crate::metrics::collector::INTERNAL_CALLS_UNVERIFIED_TOTAL.get()
    }

    #[test]
    fn a_configured_server_refuses_calls_without_the_token() {
        let err = check_with(call(None), &cfg(&[(TOKEN_ENV, "t0ken")])).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn a_configured_server_refuses_the_wrong_token() {
        assert!(check_with(call(Some("wrong")), &cfg(&[(TOKEN_ENV, "t0ken")])).is_err());
    }

    #[test]
    fn an_attached_token_is_accepted() {
        assert!(check_with(call(Some("t0ken")), &cfg(&[(TOKEN_ENV, "t0ken")])).is_ok());
    }

    #[test]
    fn an_unconfigured_server_still_accepts_calls() {
        assert!(check_with(call(None), &cfg(&[])).is_ok());
        // A secondary alone configures nothing: there is no token to send.
        assert!(check_with(call(None), &cfg(&[(SECONDARY_ENV, "next")])).is_ok());
    }

    /// Rotation: the secondary is accepted alongside the token, and nothing
    /// else is.
    #[test]
    fn the_secondary_token_is_accepted_too() {
        let c = cfg(&[(TOKEN_ENV, "old"), (SECONDARY_ENV, "new")]);
        assert!(check_with(call(Some("old")), &c).is_ok());
        assert!(check_with(call(Some("new")), &c).is_ok());
        assert!(check_with(call(Some("other")), &c).is_err());
        assert!(check_with(call(None), &c).is_err());
        // An empty secondary is unset, not a token that matches an empty one.
        let c = cfg(&[(TOKEN_ENV, "old"), (SECONDARY_ENV, " ")]);
        assert!(check_with(call(Some("")), &c).is_err());
    }

    /// Not enforcing: calls without a valid token get through and are
    /// counted, so an operator can see when every caller sends it.
    #[test]
    fn not_enforcing_lets_calls_through_and_counts_them() {
        let c = cfg(&[(TOKEN_ENV, "t0ken"), (ENFORCE_ENV, "false")]);
        let before = unverified();
        assert!(check_with(call(None), &c).is_ok());
        assert!(check_with(call(Some("wrong")), &c).is_ok());
        assert!(check_with(call(Some("t0ken")), &c).is_ok());
        // Other tests may count concurrently; at least these two are counted.
        assert!(unverified() >= before + 2);
    }

    #[test]
    fn only_an_explicit_off_stops_enforcing() {
        for off in ["false", "FALSE", " 0 "] {
            assert!(!cfg(&[(ENFORCE_ENV, off)]).enforce, "{off:?}");
        }
        for on in ["", "true", "1", "flase", "no"] {
            assert!(cfg(&[(ENFORCE_ENV, on)]).enforce, "{on:?}");
        }
        assert!(cfg(&[]).enforce);
    }

    #[test]
    fn a_client_sends_only_the_token() {
        let c = cfg(&[(TOKEN_ENV, "t0ken"), (SECONDARY_ENV, "next")]);
        let req = attach_with(Request::new(()), c.token.as_deref()).unwrap();
        assert_eq!(req.metadata().get(HEADER).unwrap(), "t0ken");
    }
}
