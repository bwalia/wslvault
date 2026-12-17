//! WSLVault MCP Server — Model Context Protocol integration for AI agents.
//!
//! Exposes WSLVault operations as MCP tools that AI agents (e.g. Claude)
//! can invoke to securely read/write secrets, encrypt/decrypt data, etc.
//!
//! ## Transports
//!
//! Two transports are available; select with `VAULT_MCP_TRANSPORT`:
//!
//! | Value  | Behaviour |
//! |--------|-----------|
//! | `http` | (default) Axum HTTP server on `VAULT_LISTEN_ADDR` (default `0.0.0.0:8087`). Exposes both the spec-compliant JSON-RPC endpoint (`POST /v1/mcp`) and the legacy REST endpoints (`GET /v1/mcp/tools`, `POST /v1/mcp/tools/call`, `GET /v1/mcp/info`). |
//! | `stdio`| Reads newline-delimited JSON-RPC from stdin and writes responses to stdout. All log output goes to stderr. Designed for local Claude Desktop / Claude Code integration. |
//!
//! ## Authentication
//!
//! **HTTP transport:** When `VAULT_MCP_AUTH_REQUIRED` is `"true"` (the
//! default), all `/v1/mcp/*` endpoints require an `Authorization: Bearer
//! <token>` header. The token is forwarded to backend services as
//! `X-Vault-Token`, matching the gateway Lua auth middleware. The `/health`
//! endpoint is always unauthenticated.
//!
//! **stdio transport:** Authentication is not enforced at the protocol level.
//! The vault token is read from `VAULT_MCP_TOKEN` and forwarded as
//! `X-Vault-Token` on every outbound backend request. `VAULT_TOKEN` and
//! `WSLVAULT_TOKEN` are deliberately not used: they usually hold the
//! developer's own (often admin) credential, which must not pass to an agent
//! unless someone chose to give it one.
//!
//! Either way the token is the caller's only identity: no tenant, principal or
//! policy header is ever sent to a backend, so a tool argument or an inbound
//! header cannot choose the tenant.
//!
//! ## Audit
//!
//! Every tool call is recorded through audit-service's gRPC `EmitEvent` at
//! `AUDIT_SERVICE_ENDPOINT` (default `http://audit-service:50056`), under the
//! tenant and principal of the caller's token. This server verifies the token
//! for that alone (`VAULT_JWKS_URL`); the backends still decide what it may do.

mod audit;
mod health;
mod jsonrpc;
mod tools;

use tools::{caller_context_from_headers, CallerContext};

use std::net::SocketAddr;
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use serde::Serialize;
use tracing::{debug, error, info, warn};
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

/// Shared application state for all MCP tool handlers.
#[derive(Clone)]
pub struct AppState {
    /// Endpoint for the secret-engine HTTP API.
    pub secret_engine_url: String,
    /// Endpoint for the transit-engine HTTP API.
    pub transit_engine_url: String,
    /// Records every tool call (see [`audit`]).
    pub audit: audit::AuditClient,
    /// Endpoint for the lease-manager HTTP API.
    pub lease_manager_url: String,
    /// The one client every backend call goes through. See [`http_client`].
    pub http: reqwest::Client,
    /// Whether Bearer token authentication is required on MCP endpoints.
    /// Only meaningful for the HTTP transport.
    pub auth_required: bool,
}

/// Longest a backend may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest a whole backend call may take, response body included. A hung
/// upstream fails the tool call instead of holding it open forever.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Build the client shared by every tool call (and its connection pool).
/// Tests pass a short `request_timeout`; production uses [`REQUEST_TIMEOUT`].
pub fn http_client(request_timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(request_timeout)
        .build()
}

/// Error body returned for authentication failures.
#[derive(Serialize)]
struct AuthError {
    error: String,
    message: String,
}

/// Axum middleware that validates the `Authorization: Bearer <token>` header.
///
/// When `state.auth_required` is true the middleware:
/// 1. Rejects requests without an `Authorization` header with HTTP 401.
/// 2. Rejects requests whose header is not in `Bearer <token>` form with HTTP 401.
/// 3. Injects the extracted token as `X-Vault-Token` so downstream handlers can
///    forward it to backend services — identical to the gateway Lua behaviour.
/// 4. Rejects a token that does not verify with HTTP 401, before the body is
///    read. The backends verify it again, revocation included.
///
/// When `state.auth_required` is false the middleware is a no-op (dev/test mode).
async fn bearer_auth_middleware(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !state.auth_required {
        return next.run(request).await;
    }

    let auth_header = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let token = match auth_header {
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(AuthError {
                    error: "unauthenticated".into(),
                    message: "missing Authorization header".into(),
                }),
            )
                .into_response();
        }
        Some(value) => {
            // Expect exactly "Bearer <token>" — matches gateway regex `^Bearer\s+(.+)$`
            match value.strip_prefix("Bearer ") {
                Some(token) if !token.trim().is_empty() => token.trim().to_owned(),
                _ => {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(AuthError {
                            error: "unauthenticated".into(),
                            message:
                                "invalid Authorization header format, expected: Bearer <token>"
                                    .into(),
                        }),
                    )
                        .into_response();
                }
            }
        }
    };

    // Inject the raw token as X-Vault-Token for upstream services to validate,
    // mirroring the gateway Lua auth middleware token-forward path.
    request.headers_mut().insert(
        "x-vault-token",
        token.parse().expect("token is valid header value"),
    );

    // Verify it here too, before the body is read. A token whose key is not
    // yet known waits for the key set, and it must wait holding only its
    // headers: forwarded as it stood, the backend would hold it while this
    // service kept the body and its parsed copies (about 66 MiB for 2 MiB).
    // From the token alone, never from the client's other headers.
    if let Err(message) = audit::caller(Some(token)).await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(AuthError {
                error: "unauthenticated".into(),
                message,
            }),
        )
            .into_response();
    }

    next.run(request).await
}

// ---------------------------------------------------------------------------
// JSON-RPC HTTP handler
// ---------------------------------------------------------------------------

/// `POST /v1/mcp` — spec-compliant Streamable-HTTP-style JSON-RPC endpoint.
///
/// Accepts a JSON-RPC 2.0 request body and returns the corresponding response
/// object.  Notifications (requests without an `id`) receive an HTTP 204 No
/// Content because no JSON-RPC response is defined for them.
///
/// Only the caller's token is taken from the request (see [`CallerContext`]).
async fn jsonrpc_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let ctx = caller_context_from_headers(&headers);

    // Step 1: parse the raw bytes as a JSON-RPC envelope.
    let req = match jsonrpc::parse_request(&body) {
        Ok(r) => r,
        Err(err_resp) => {
            let status = StatusCode::BAD_REQUEST;
            return (status, Json(err_resp)).into_response();
        }
    };

    // Step 2: validate structural constraints (jsonrpc == "2.0").
    if let Some(err_resp) = jsonrpc::validate_request(&req) {
        return (StatusCode::BAD_REQUEST, Json(err_resp)).into_response();
    }

    debug!(method = %req.method, id = ?req.id, "JSON-RPC request received");

    // Step 3: dispatch to the appropriate MCP method handler.
    match jsonrpc::dispatch(req, &state, ctx).await {
        Some(resp) => Json(resp).into_response(),
        // Notifications produce no response — return HTTP 204.
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

// ---------------------------------------------------------------------------
// stdio transport
// ---------------------------------------------------------------------------

/// Run the MCP server in stdio transport mode.
///
/// Reads newline-delimited JSON-RPC messages from stdin and writes the
/// corresponding JSON-RPC responses to stdout — one response per line.  All
/// tracing output goes to stderr so it does not pollute the stdout stream.
///
/// `token` (from the environment, see `main`) is forwarded to backend
/// services as `X-Vault-Token` for every request in the session, without any
/// transport-level auth enforcement.
async fn run_stdio(state: AppState, token: Option<String>) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    info!("MCP stdio transport started — reading JSON-RPC from stdin");

    let stdio_ctx = CallerContext { token };

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut writer = tokio::io::BufWriter::new(stdout);
    let mut line_buf = String::new();

    loop {
        line_buf.clear();
        let bytes_read = reader.read_line(&mut line_buf).await?;

        // EOF — the client closed the connection.
        if bytes_read == 0 {
            info!("stdin closed — mcp-server stdio transport exiting");
            break;
        }

        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Parse and dispatch, following the same pipeline as the HTTP handler.
        let req = match jsonrpc::parse_request(trimmed.as_bytes()) {
            Ok(r) => r,
            Err(err_resp) => {
                write_response(&mut writer, &err_resp).await?;
                continue;
            }
        };

        if let Some(err_resp) = jsonrpc::validate_request(&req) {
            write_response(&mut writer, &err_resp).await?;
            continue;
        }

        debug!(method = %req.method, id = ?req.id, "stdio JSON-RPC request");

        if let Some(resp) = jsonrpc::dispatch(req, &state, stdio_ctx.clone()).await {
            write_response(&mut writer, &resp).await?;
        }
        // Notifications produce no output — continue to next line.
    }

    writer.flush().await?;
    Ok(())
}

/// Serialise `resp` as a single JSON line followed by `\n` and flush.
async fn write_response<W, T>(writer: &mut W, resp: &T) -> anyhow::Result<()>
where
    W: tokio::io::AsyncWriteExt + Unpin,
    T: Serialize,
{
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // In stdio mode, log to stderr only so stdout stays clean for JSON-RPC.
    let transport = std::env::var("VAULT_MCP_TRANSPORT")
        .unwrap_or_else(|_| "http".into())
        .to_lowercase();

    let log_target = if transport == "stdio" {
        // Force stderr output so the JSON-RPC stdout stream is never polluted.
        fmt::layer().json().with_writer(std::io::stderr)
    } else {
        fmt::layer().json().with_writer(std::io::stderr)
    };

    tracing_subscriber::registry()
        .with(log_target)
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    info!(transport = %transport, "mcp-server starting");

    // Expose Prometheus metrics for scraping (address via VAULT_METRICS_ADDR).
    // Skip in stdio mode — metrics are irrelevant and it binds a TCP port.
    if transport != "stdio" {
        wslvault_core::metrics::server::spawn_from_env();
    }

    // Parse auth-required flag; defaults to true for production safety.
    let auth_required = std::env::var("VAULT_MCP_AUTH_REQUIRED")
        .unwrap_or_else(|_| "true".into())
        .to_lowercase()
        != "false";

    let state = AppState {
        secret_engine_url: std::env::var("VAULT_SECRET_ENGINE_ADDR")
            .unwrap_or_else(|_| "http://secret-engine:8081".into()),
        transit_engine_url: std::env::var("VAULT_TRANSIT_ENGINE_ADDR")
            .unwrap_or_else(|_| "http://transit-engine:8086".into()),
        // gRPC, like every other service's AUDIT_SERVICE_ENDPOINT.
        audit: audit::AuditClient::new(
            &std::env::var("AUDIT_SERVICE_ENDPOINT")
                .unwrap_or_else(|_| "http://audit-service:50056".into()),
        )?,
        lease_manager_url: std::env::var("VAULT_LEASE_MANAGER_ADDR")
            .unwrap_or_else(|_| "http://lease-manager:8084".into()),
        http: http_client(REQUEST_TIMEOUT)?,
        auth_required,
    };

    match transport.as_str() {
        "stdio" => {
            // In stdio mode the vault token is read from the environment and
            // forwarded as X-Vault-Token by the tool handlers. No
            // transport-level auth middleware is applied.
            let token = std::env::var("VAULT_MCP_TOKEN")
                .ok()
                .filter(|s| !s.is_empty());
            if token.is_none() {
                error!("VAULT_MCP_TOKEN not set — backend calls will lack credentials");
                // These usually hold the developer's own credential: say why
                // they were skipped rather than leave it a mystery.
                for k in ["VAULT_TOKEN", "WSLVAULT_TOKEN"] {
                    if std::env::var(k).is_ok_and(|s| !s.is_empty()) {
                        warn!(
                            "{k} is set but deliberately not used: give the agent its own \
                             token in VAULT_MCP_TOKEN"
                        );
                    }
                }
            } else {
                info!("stdio transport: vault token loaded from environment");
            }
            run_stdio(state, token).await?;
        }

        _ => {
            // Default: HTTP transport.
            if transport != "http" {
                error!(
                    transport = %transport,
                    "unrecognised VAULT_MCP_TRANSPORT value; falling back to http"
                );
            }

            let listen_addr: SocketAddr = std::env::var("VAULT_LISTEN_ADDR")
                .unwrap_or_else(|_| "0.0.0.0:8087".into())
                .parse()?;

            // MCP routes are protected by the bearer auth middleware.
            // /health is deliberately outside that layer so it stays unauthenticated.
            let mcp_routes = Router::new()
                // Spec-compliant JSON-RPC endpoint (MCP 2024-11-05 §3 Streamable HTTP)
                .route("/v1/mcp", post(jsonrpc_handler))
                // Legacy REST endpoints — preserved for backward compatibility.
                .route("/v1/mcp/tools", get(tools::list_tools))
                .route("/v1/mcp/tools/call", post(tools::call_tool))
                .route("/v1/mcp/info", get(server_info))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    bearer_auth_middleware,
                ));

            let app = Router::new()
                .route("/health", get(health::health_handler))
                .merge(mcp_routes)
                .with_state(state);

            info!(%auth_required, addr = %listen_addr, "MCP HTTP server listening");

            let listener = tokio::net::TcpListener::bind(listen_addr).await?;
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Legacy REST info handler
// ---------------------------------------------------------------------------

/// MCP server info response (legacy REST endpoint).
#[derive(Serialize)]
struct ServerInfo {
    name: String,
    version: String,
    /// MCP spec revision implemented by this server.
    protocol_version: String,
    capabilities: Vec<String>,
}

/// `GET /v1/mcp/info` — legacy server info endpoint.
///
/// New clients should use the JSON-RPC `initialize` method instead.
async fn server_info() -> Json<ServerInfo> {
    Json(ServerInfo {
        name: "wslvault-mcp-server".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        // Consistent with the protocolVersion returned by `initialize`.
        protocol_version: "2024-11-05".into(),
        capabilities: vec!["tools".into()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt as _;

    /// A token that does not verify is refused before the body is read, so a
    /// forged one never holds a parsed body here while a backend waits on it.
    #[tokio::test]
    async fn a_token_that_does_not_verify_is_refused_before_the_body_is_read() {
        let state = AppState {
            secret_engine_url: "http://127.0.0.1:1".into(),
            transit_engine_url: "http://127.0.0.1:1".into(),
            audit: crate::audit::AuditClient::new("http://127.0.0.1:1").unwrap(),
            lease_manager_url: "http://127.0.0.1:1".into(),
            http: crate::http_client(Duration::from_secs(1)).unwrap(),
            auth_required: true,
        };
        let app = Router::new()
            .route(
                "/v1/mcp",
                post(|_: Json<serde_json::Value>| async { "reached" }),
            )
            .layer(middleware::from_fn_with_state(
                state,
                bearer_auth_middleware,
            ));
        let req = axum::http::Request::post("/v1/mcp")
            .header("authorization", "Bearer not-a-token")
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{"))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}
