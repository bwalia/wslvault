//! MCP Tool definitions and dispatch for WSLVault.
//!
//! Each tool maps to a WSLVault operation and is exposed via the MCP protocol
//! so that AI agents can securely interact with the secrets platform.
//!
//! ## Audit trail
//!
//! Every tool call (success or failure) is recorded in the background through
//! audit-service's gRPC `EmitEvent`, under the caller's verified tenant and
//! principal. See [`crate::audit`].

use axum::{extract::State, Json};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::RequestBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wslvault_core::url_path::{encode_path, encode_segment};

use crate::AppState;

/// The caller's credential, taken from the inbound transport: the bearer
/// token on HTTP, an environment variable on stdio.
///
/// It is the caller's only identity. Backends verify it and take the tenant,
/// principal and policies from its signed claims. Nothing else is forwarded:
/// no `X-Tenant-Id`, `X-Principal-Id`, `X-Policies`, their `X-Vault-*`
/// spellings, or `X-Vault-Act-Tenant`. Services honour those identity headers
/// when `VAULT_TRUST_GATEWAY_HEADERS` is set, and prefer them to the token, so
/// relaying a tool argument or an inbound header there would let the caller
/// pick any tenant.
#[derive(Debug, Clone, Default)]
pub struct CallerContext {
    /// The caller's bearer token, forwarded to backends as `X-Vault-Token`.
    ///
    /// This server does not verify the token itself (it checks only that one
    /// was supplied), so the backend MUST be the thing that validates it.
    pub token: Option<String>,
}

/// Attach the caller's token, and nothing else, to a backend request.
fn apply_caller_headers(builder: RequestBuilder, ctx: &CallerContext) -> RequestBuilder {
    match ctx.token {
        Some(ref token) => builder.header("X-Vault-Token", token),
        None => builder,
    }
}

/// MCP Tool schema as described in the protocol.
#[derive(Debug, Serialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Response for the list_tools endpoint.
#[derive(Serialize)]
pub struct ListToolsResponse {
    pub tools: Vec<ToolDefinition>,
}

/// Request body for calling an MCP tool.
#[derive(Deserialize)]
pub struct CallToolRequest {
    pub name: String,
    pub arguments: Value,
}

/// Result of an MCP tool invocation.
#[derive(Serialize)]
pub struct CallToolResponse {
    pub content: Vec<ToolContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

#[derive(Serialize)]
pub struct ToolContent {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
}

/// Return the canonical list of all tool definitions.
///
/// This is the single source of truth used by both the legacy REST `list_tools`
/// handler and the new JSON-RPC `tools/list` method.  Callers should not
/// duplicate the tool definitions — always derive from this function.
///
/// No tool takes a tenant: every call acts in the tenant of the caller's token.
pub fn all_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "read_secret".into(),
            description: "Read a secret from WSLVault by path".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "The secret path (e.g. 'prod/database/password')"
                    },
                    "version": {
                        "type": "integer",
                        "description": "Optional version number; omit for latest"
                    }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "write_secret".into(),
            description: "Write a secret to WSLVault at the given path".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "The secret path"
                    },
                    "data": {
                        "type": "object",
                        "description": "Key-value pairs to store as the secret; sent to the server as base64(JSON)"
                    }
                },
                "required": ["path", "data"]
            }),
        },
        ToolDefinition {
            name: "list_secrets".into(),
            description: "List secret paths under a given prefix".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "prefix": {
                        "type": "string",
                        "description": "Path prefix to list under"
                    }
                },
                "required": ["prefix"]
            }),
        },
        ToolDefinition {
            name: "encrypt_data".into(),
            description: "Encrypt data using a named transit key".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "key_name": {
                        "type": "string",
                        "description": "Name of the transit encryption key"
                    },
                    "plaintext": {
                        "type": "string",
                        "description": "Base64-encoded plaintext to encrypt"
                    }
                },
                "required": ["key_name", "plaintext"]
            }),
        },
        ToolDefinition {
            name: "decrypt_data".into(),
            description: "Decrypt data using a named transit key".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "key_name": {
                        "type": "string",
                        "description": "Name of the transit encryption key"
                    },
                    "ciphertext": {
                        "type": "string",
                        "description": "Ciphertext to decrypt (as returned by encrypt_data)"
                    }
                },
                "required": ["key_name", "ciphertext"]
            }),
        },
        ToolDefinition {
            name: "delete_secret".into(),
            description: "Soft-delete versions of a secret at the given path. Without 'versions', only the current version is deleted. destroy_secret_version erases data permanently.".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "The secret path to delete"
                    },
                    "versions": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 1 },
                        "description": "Version numbers to delete; omit for the current version"
                    }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "destroy_secret_version".into(),
            description: "Permanently destroy a specific version of a secret".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "The secret path"
                    },
                    "version": {
                        "type": "integer",
                        "description": "The secret version number to permanently destroy"
                    }
                },
                "required": ["path", "version"]
            }),
        },
        ToolDefinition {
            name: "rotate_transit_key".into(),
            description: "Rotate a named transit encryption key to a new version".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "key_name": {
                        "type": "string",
                        "description": "Name of the transit key to rotate"
                    }
                },
                "required": ["key_name"]
            }),
        },
        ToolDefinition {
            name: "list_leases".into(),
            description: "List leases for the authenticated tenant. Tenant is taken from the bearer token, not from arguments.".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "state": {
                        "type": "string",
                        "description": "Optional filter: active | expired | revoked"
                    }
                }
            }),
        },
        ToolDefinition {
            name: "revoke_lease".into(),
            description: "Revoke a specific lease by lease ID".into(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "lease_id": {
                        "type": "string",
                        "description": "The lease ID to revoke"
                    }
                },
                "required": ["lease_id"]
            }),
        },
    ]
}

/// Dispatch a tool call by name, returning the MCP response shape.
///
/// This is the central routing function for both the JSON-RPC `tools/call`
/// handler and the legacy REST `call_tool` handler.  It fires an async audit
/// event after every call regardless of outcome.
///
/// `ctx` carries the caller's token, the only identity sent to backends.
pub async fn dispatch_tool(
    state: &AppState,
    tool_name: &str,
    arguments: Value,
    ctx: CallerContext,
) -> CallToolResponse {
    // Taken before the arguments, secret values among them, go to a handler.
    let recorded = crate::audit::recorded_args(&arguments);
    let result = match tool_name {
        "read_secret" => handle_read_secret(state, arguments, &ctx).await,
        "write_secret" => handle_write_secret(state, arguments, &ctx).await,
        "list_secrets" => handle_list_secrets(state, arguments, &ctx).await,
        "encrypt_data" => handle_encrypt(state, arguments, &ctx).await,
        "decrypt_data" => handle_decrypt(state, arguments, &ctx).await,
        "delete_secret" => handle_delete_secret(state, arguments, &ctx).await,
        "destroy_secret_version" => handle_destroy_secret_version(state, arguments, &ctx).await,
        "rotate_transit_key" => handle_rotate_transit_key(state, arguments, &ctx).await,
        "list_leases" => handle_list_leases(state, arguments, &ctx).await,
        "revoke_lease" => handle_revoke_lease(state, arguments, &ctx).await,
        unknown => Err(format!("unknown tool: {unknown}")),
    };

    state
        .audit
        .tool_call(&ctx, tool_name, recorded, result.is_ok());

    match result {
        Ok(text) => CallToolResponse {
            content: vec![ToolContent {
                content_type: "text".into(),
                text,
            }],
            is_error: None,
        },
        Err(err) => CallToolResponse {
            content: vec![ToolContent {
                content_type: "text".into(),
                text: err,
            }],
            is_error: Some(true),
        },
    }
}

/// List all available MCP tools (legacy REST handler).
///
/// Delegates to [`all_tool_definitions`] so the tool list is defined in one
/// place and shared with the JSON-RPC `tools/list` method.
pub async fn list_tools() -> Json<ListToolsResponse> {
    Json(ListToolsResponse {
        tools: all_tool_definitions(),
    })
}

/// Legacy REST handler for `POST /v1/mcp/tools/call`.
///
/// Delegates to [`dispatch_tool`] so both the REST and JSON-RPC paths share
/// identical routing and auditing logic.
///
/// Only the caller's token is taken from the request (see [`CallerContext`]).
pub async fn call_tool(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<CallToolRequest>,
) -> Json<CallToolResponse> {
    let ctx = caller_context_from_headers(&headers);
    Json(dispatch_tool(&state, &req.name, req.arguments, ctx).await)
}

/// Build a [`CallerContext`] from an HTTP request's headers.
///
/// Reads only the token. Identity headers on the request (`X-Tenant-Id`,
/// `X-Policies`, …) are ignored: the caller chose them.
pub fn caller_context_from_headers(headers: &axum::http::HeaderMap) -> CallerContext {
    CallerContext {
        // Set by the auth middleware from `Authorization: Bearer <token>`.
        token: headers
            .get("x-vault-token")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_owned()),
    }
}

// ---------------------------------------------------------------------------
// Existing tool handlers
// ---------------------------------------------------------------------------

async fn handle_read_secret(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let path = args["path"].as_str().ok_or("missing 'path' argument")?;

    let mut url = format!(
        "{}/v1/secret/data/{}",
        state.secret_engine_url,
        encode_path(path)?
    );
    if let Some(version) = args["version"].as_u64() {
        url.push_str(&format!("?version={version}"));
    }

    let resp = apply_caller_headers(state.http.get(&url), ctx)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("secret-engine returned {}: {}", status, body));
    }

    decode_secret_body(&body)
}

/// secret-engine returns `data` as base64(JSON object). Hand the agent the
/// object, not the encoding; a value that is not JSON is returned as text.
fn decode_secret_body(body: &str) -> Result<String, String> {
    let mut resp: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid secret-engine response: {e}"))?;
    if let Some(encoded) = resp.get("data").and_then(Value::as_str) {
        let plain = BASE64
            .decode(encoded)
            .map_err(|e| format!("secret data is not valid base64: {e}"))?;
        resp["data"] = serde_json::from_slice(&plain)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&plain).into_owned()));
    }
    Ok(resp.to_string())
}

async fn handle_write_secret(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let path = args["path"].as_str().ok_or("missing 'path' argument")?;
    let data = args["data"]
        .as_object()
        .ok_or("'data' must be an object of key-value pairs")?;
    // The server takes `data` as base64 of the stored bytes, not as an object.
    let encoded = BASE64.encode(serde_json::to_vec(data).map_err(|e| e.to_string())?);

    let url = format!(
        "{}/v1/secret/data/{}",
        state.secret_engine_url,
        encode_path(path)?
    );

    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .json(&serde_json::json!({ "data": encoded }))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("secret-engine returned {}: {}", status, body));
    }

    Ok(body)
}

async fn handle_list_secrets(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let prefix = args["prefix"].as_str().unwrap_or("");

    let url = format!("{}/v1/secret/list", state.secret_engine_url);

    let req = state.http.get(&url).query(&[("prefix", prefix)]);
    let resp = apply_caller_headers(req, ctx)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("secret-engine returned {}: {}", status, body));
    }

    Ok(body)
}

async fn handle_encrypt(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let key_name = args["key_name"]
        .as_str()
        .ok_or("missing 'key_name' argument")?;
    let plaintext = args["plaintext"]
        .as_str()
        .ok_or("missing 'plaintext' argument")?;

    let url = format!(
        "{}/v1/transit/encrypt/{}",
        state.transit_engine_url,
        encode_segment(key_name)?
    );

    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .json(&serde_json::json!({ "plaintext": plaintext }))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("transit-engine returned {}: {}", status, body));
    }

    Ok(body)
}

async fn handle_decrypt(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let key_name = args["key_name"]
        .as_str()
        .ok_or("missing 'key_name' argument")?;
    let ciphertext = args["ciphertext"]
        .as_str()
        .ok_or("missing 'ciphertext' argument")?;

    let url = format!(
        "{}/v1/transit/decrypt/{}",
        state.transit_engine_url,
        encode_segment(key_name)?
    );

    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .json(&serde_json::json!({ "ciphertext": ciphertext }))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("transit-engine returned {}: {}", status, body));
    }

    Ok(body)
}

// ---------------------------------------------------------------------------
// New tool handlers
// ---------------------------------------------------------------------------

/// POST `/v1/secret/delete/{path}` with `{"versions":[...]}` — soft-deletes
/// those versions; an empty list means the current version only.
async fn handle_delete_secret(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let path = args["path"].as_str().ok_or("missing 'path' argument")?;
    let versions: Vec<u32> = match &args["versions"] {
        Value::Null => Vec::new(),
        v => serde_json::from_value(v.clone())
            .map_err(|_| "'versions' must be an array of version numbers")?,
    };

    let url = format!(
        "{}/v1/secret/delete/{}",
        state.secret_engine_url,
        encode_path(path)?
    );

    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .json(&serde_json::json!({ "versions": versions }))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("secret-engine returned {}: {}", status, body));
    }

    versions_changed(&body, path, "deleted")
}

/// Read the `{"count": N}` secret-engine answers a delete or destroy with:
/// how many versions it changed. Zero means the request matched nothing,
/// which is not a success, and neither is a body without a count.
fn versions_changed(body: &str, path: &str, verb: &str) -> Result<String, String> {
    let count = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["count"].as_u64())
        .ok_or_else(|| format!("unexpected secret-engine response: {body}"))?;
    if count == 0 {
        return Err(format!(
            "nothing {verb}: the version(s) of '{path}' asked for do not exist or are already {verb}"
        ));
    }
    Ok(format!("{count} version(s) of '{path}' {verb}"))
}

/// POST `/v1/secret/destroy/{path}` with `{"versions":[N]}` — permanently
/// destroys the underlying data for a specific secret version.
async fn handle_destroy_secret_version(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let path = args["path"].as_str().ok_or("missing 'path' argument")?;
    let version = args["version"]
        .as_i64()
        .ok_or("missing or invalid 'version' argument (must be an integer)")?;

    let url = format!(
        "{}/v1/secret/destroy/{}",
        state.secret_engine_url,
        encode_path(path)?
    );

    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .json(&serde_json::json!({ "versions": [version] }))
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("secret-engine returned {}: {}", status, body));
    }

    versions_changed(&body, path, "destroyed")
}

/// POST `/v1/transit/keys/{key_name}/rotate` — advances the key to a new
/// cryptographic version; existing ciphertext remains decryptable.
async fn handle_rotate_transit_key(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let key_name = args["key_name"]
        .as_str()
        .ok_or("missing 'key_name' argument")?;

    let url = format!(
        "{}/v1/transit/keys/{}/rotate",
        state.transit_engine_url,
        encode_segment(key_name)?
    );

    // Body is empty for a rotate request; only the caller's token is needed.
    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("transit-engine returned {}: {}", status, body));
    }

    Ok(if body.is_empty() {
        format!("key '{}' rotated", key_name)
    } else {
        body
    })
}

/// GET `/v1/leases` on lease-manager — tenant comes from the bearer token.
async fn handle_list_leases(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let url = format!("{}/v1/leases", state.lease_manager_url);
    let mut req = state.http.get(&url);
    if let Some(filter) = args["state"].as_str().filter(|s| !s.is_empty()) {
        req = req.query(&[("state", filter)]);
    }

    let resp = apply_caller_headers(req, ctx)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if !status.is_success() {
        return Err(format!("lease-manager returned {}: {}", status, body));
    }

    Ok(body)
}

/// POST `/v1/leases/{lease_id}/revoke` — revokes the named lease immediately,
/// invalidating any associated token.
async fn handle_revoke_lease(
    state: &AppState,
    args: Value,
    ctx: &CallerContext,
) -> Result<String, String> {
    let lease_id = args["lease_id"]
        .as_str()
        .ok_or("missing 'lease_id' argument")?;

    let url = format!(
        "{}/v1/leases/{}/revoke",
        state.lease_manager_url,
        encode_segment(lease_id)?
    );

    let resp = apply_caller_headers(state.http.post(&url), ctx)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read response: {}", e))?;

    if status.as_u16() != 204 && !status.is_success() {
        return Err(format!("lease-manager returned {}: {}", status, body));
    }

    Ok(if body.is_empty() {
        format!("lease '{}' revoked", lease_id)
    } else {
        body
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::REQUEST_TIMEOUT;
    use axum::http::HeaderMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// One request as a backend saw it.
    struct Seen {
        method: String,
        path: String,
        headers: HeaderMap,
        body: String,
    }

    type Log = Arc<Mutex<Vec<Seen>>>;

    /// A backend that records every request and answers each with
    /// `status` and `body`. Returns its base URL and the log.
    async fn recording_backend(status: u16, body: &'static str) -> (String, Log) {
        let log = Log::default();
        let rec = log.clone();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let rec = rec.clone();
            async move {
                let (parts, b) = req.into_parts();
                let bytes = axum::body::to_bytes(b, usize::MAX).await.unwrap();
                rec.lock().unwrap().push(Seen {
                    method: parts.method.to_string(),
                    path: parts.uri.path().to_owned(),
                    headers: parts.headers,
                    body: String::from_utf8_lossy(&bytes).into_owned(),
                });
                (axum::http::StatusCode::from_u16(status).unwrap(), body)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, log)
    }

    /// Every backend at `url`; audit events go nowhere, so they never show
    /// up in a backend's log.
    fn state_for(url: &str, timeout: Duration) -> AppState {
        AppState {
            secret_engine_url: url.into(),
            transit_engine_url: url.into(),
            audit: crate::audit::AuditClient::new("http://127.0.0.1:1").unwrap(),
            lease_manager_url: url.into(),
            http: crate::http_client(timeout).unwrap(),
            auth_required: false,
        }
    }

    /// Arguments that satisfy every tool at once.
    fn args_for_every_tool() -> Value {
        serde_json::json!({
            "path": "app/db", "prefix": "app", "key_name": "k", "plaintext": "cA==",
            "ciphertext": "c", "version": 1, "data": {"k": "v"}, "lease_id": "l1",
            "versions": [2], "state": "active",
        })
    }

    #[test]
    fn caller_token_is_captured_from_headers() {
        let mut h = HeaderMap::new();
        h.insert("x-vault-token", "jwt-abc".parse().unwrap());
        let ctx = caller_context_from_headers(&h);
        assert_eq!(ctx.token.as_deref(), Some("jwt-abc"));
    }

    /// secret-engine serves soft delete only as POST /v1/secret/delete/{path}
    /// with `{"versions":[...]}`; DELETE on /v1/secret/data/{path} is a 405.
    #[tokio::test]
    async fn delete_secret_posts_the_versions_to_the_delete_route() {
        let (url, log) = recording_backend(200, r#"{"count":2}"#).await;
        let state = state_for(&url, REQUEST_TIMEOUT);
        let call = |args: Value| dispatch_tool(&state, "delete_secret", args, Default::default());

        let res = call(serde_json::json!({ "path": "app/db", "versions": [2, 3] })).await;
        assert_eq!(res.is_error, None, "{}", res.content[0].text);
        assert_eq!(res.content[0].text, "2 version(s) of 'app/db' deleted");
        call(serde_json::json!({ "path": "app/db" })).await;

        let bad = call(serde_json::json!({ "path": "app/db", "versions": "all" })).await;
        assert_eq!(bad.is_error, Some(true), "bad versions must be refused");

        let seen = log.lock().unwrap();
        assert_eq!(seen.len(), 2, "bad versions must be refused before sending");
        for s in seen.iter() {
            assert_eq!(
                (s.method.as_str(), s.path.as_str()),
                ("POST", "/v1/secret/delete/app/db")
            );
        }
        let body = |i: usize| serde_json::from_str::<Value>(&seen[i].body).unwrap();
        assert_eq!(body(0), serde_json::json!({ "versions": [2, 3] }));
        assert_eq!(body(1), serde_json::json!({ "versions": [] }));
    }

    /// A refusal, a 200 that changed nothing, or a 200 without a count must
    /// not read as a delete or destroy.
    #[tokio::test]
    async fn delete_and_destroy_report_a_refusal_or_a_no_op_as_an_error() {
        let cases = [
            (404, r#"{"error":"not found"}"#),
            (200, r#"{"count":0}"#),
            (200, "ok"),
        ];
        for (status, body) in cases {
            let (url, _) = recording_backend(status, body).await;
            let state = state_for(&url, REQUEST_TIMEOUT);
            for tool in ["delete_secret", "destroy_secret_version"] {
                let args = serde_json::json!({ "path": "app/db", "version": 1 });
                let res = dispatch_tool(&state, tool, args, Default::default()).await;
                assert_eq!(
                    res.is_error,
                    Some(true),
                    "{tool}: {status} {body} read as success"
                );
            }
        }
    }

    /// A backend's refusal must come back as a tool error from every tool,
    /// not as a result that happens to contain an error body.
    #[tokio::test]
    async fn every_tool_reports_a_backend_refusal_as_an_error() {
        let (url, log) = recording_backend(403, r#"{"error":"forbidden"}"#).await;
        let state = state_for(&url, REQUEST_TIMEOUT);
        let tools = all_tool_definitions();
        for tool in &tools {
            let res = dispatch_tool(
                &state,
                &tool.name,
                args_for_every_tool(),
                Default::default(),
            )
            .await;
            assert_eq!(
                res.is_error,
                Some(true),
                "{}: a 403 read as success",
                tool.name
            );
        }
        assert_eq!(
            log.lock().unwrap().len(),
            tools.len(),
            "every tool must reach the backend"
        );
    }

    /// Services take identity headers over the token when
    /// `VAULT_TRUST_GATEWAY_HEADERS` is set, so relaying any of them (from a
    /// tool argument or the inbound request) would let a caller pick a tenant.
    #[tokio::test]
    async fn only_the_callers_token_reaches_a_backend() {
        const IDENTITY: [&str; 7] = [
            "x-tenant-id",
            "x-principal-id",
            "x-policies",
            "x-vault-tenant-id",
            "x-vault-principal-id",
            "x-vault-policies",
            "x-vault-act-tenant",
        ];
        let mut inbound = HeaderMap::new();
        inbound.insert("x-vault-token", "tok".parse().unwrap());
        for h in IDENTITY {
            inbound.insert(h, "victim".parse().unwrap());
        }
        let ctx = caller_context_from_headers(&inbound);

        let (url, log) = recording_backend(200, r#"{"count":1}"#).await;
        let state = state_for(&url, REQUEST_TIMEOUT);
        let mut args = args_for_every_tool();
        args["tenant_id"] = "victim".into();
        let tools = all_tool_definitions();
        for tool in &tools {
            assert!(
                tool.input_schema["properties"].get("tenant_id").is_none(),
                "{} still offers a tenant_id argument",
                tool.name
            );
            dispatch_tool(&state, &tool.name, args.clone(), ctx.clone()).await;
        }

        let seen = log.lock().unwrap();
        assert_eq!(seen.len(), tools.len(), "every tool must reach the backend");
        for s in seen.iter() {
            assert_eq!(s.headers.get("x-vault-token").unwrap(), "tok", "{}", s.path);
            for h in IDENTITY {
                assert!(
                    s.headers.get(h).is_none(),
                    "{} {} sent {h}",
                    s.method,
                    s.path
                );
            }
        }
    }

    /// A backend that accepts the connection and never answers must fail the
    /// tool call at the client's timeout, for every tool.
    #[tokio::test]
    async fn a_hung_backend_fails_every_tool_at_the_timeout() {
        // Bound but never accepted: connections complete, nothing replies.
        let hung = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = state_for(
            &format!("http://{}", hung.local_addr().unwrap()),
            Duration::from_millis(100),
        );
        let args = args_for_every_tool();
        tokio::time::timeout(Duration::from_secs(5), async {
            for tool in all_tool_definitions() {
                let res = dispatch_tool(&state, &tool.name, args.clone(), Default::default()).await;
                assert_eq!(res.is_error, Some(true), "{} did not fail", tool.name);
            }
        })
        .await
        .expect("a tool call outlived the client timeout");
    }

    #[test]
    fn read_secret_decodes_base64_json_data() {
        let encoded = BASE64.encode(br#"{"password":"hunter2"}"#);
        let body = serde_json::json!({ "data": encoded, "version": 2 }).to_string();
        let out: Value = serde_json::from_str(&decode_secret_body(&body).unwrap()).unwrap();
        assert_eq!(out["data"]["password"], "hunter2");
        assert_eq!(out["version"], 2);
        assert!(decode_secret_body(r#"{"data":"not base64!"}"#).is_err());
    }

    /// URL handling collapses a "." or ".." segment before sending, so
    /// `delete_secret("../destroy/x")` would reach another route. Every tool
    /// that puts a path or name in the URL must refuse one, and an empty name,
    /// before any request. The backends are unreachable here, so a tool that
    /// failed to refuse would answer "request failed" instead.
    #[tokio::test]
    async fn path_and_name_tools_refuse_dot_and_empty_segments() {
        let state = state_for("http://127.0.0.1:1", REQUEST_TIMEOUT);
        let base = serde_json::json!({
            "data": {"k": "v"}, "plaintext": "cA==",
            "ciphertext": "x", "version": 1,
        });
        let tools = [
            ("read_secret", "path"),
            ("write_secret", "path"),
            ("delete_secret", "path"),
            ("destroy_secret_version", "path"),
            ("encrypt_data", "key_name"),
            ("decrypt_data", "key_name"),
            ("rotate_transit_key", "key_name"),
            ("revoke_lease", "lease_id"),
        ];
        for (tool, field) in tools {
            for bad in ["../x", "a/./b", "", "x\\.."] {
                let mut args = base.clone();
                args[field] = bad.into();
                let res = dispatch_tool(&state, tool, args, CallerContext::default()).await;
                let text = &res.content[0].text;
                assert!(
                    res.is_error == Some(true)
                        && (text.contains("'.' or '..'") || text.contains("must not be empty")),
                    "{tool}({field}={bad:?}) was not refused: {text}"
                );
            }
        }
    }

    #[test]
    fn absent_token_stays_none_rather_than_empty() {
        let ctx = caller_context_from_headers(&axum::http::HeaderMap::new());
        assert_eq!(ctx.token, None, "no token must not become an empty header");

        let mut h = axum::http::HeaderMap::new();
        h.insert("x-vault-token", "".parse().unwrap());
        assert_eq!(
            caller_context_from_headers(&h).token,
            None,
            "an empty token must not be forwarded as a credential"
        );
    }

    const JWT_SECRET: &str = "mcp-audit-test-secret-at-least-32-bytes!";

    /// A caller token the audit path verifies as `VAULT_JWT_SECRET` holders do.
    fn token(secret: &str, tenant: &str, principal: &str) -> String {
        // Every test that sets it sets the same value.
        std::env::set_var("VAULT_JWT_SECRET", JWT_SECRET);
        let claims = serde_json::json!({
            "sub": principal, "tenant_id": tenant, "policies": ["default"],
            "exp": chrono::Utc::now().timestamp() + 600,
        });
        jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    /// Each tool call, failed ones included, is recorded once under the
    /// tenant and principal of the caller's token (never an argument's), with
    /// what it acted on and its outcome, and with no secret value in it.
    #[tokio::test]
    async fn every_tool_call_is_audited_without_its_secret_values() {
        let _serial = crate::audit::test_server::serial().await;
        let unaudited = crate::audit::TOOL_CALLS_UNAUDITED.get();
        let (audit_url, events) = crate::audit::test_server::serve().await;
        let (url, _) = recording_backend(200, r#"{"count":1}"#).await;
        let mut state = state_for(&url, REQUEST_TIMEOUT);
        state.audit = crate::audit::AuditClient::new(&audit_url).unwrap();
        let ctx = CallerContext {
            token: Some(token(JWT_SECRET, "tenant-a", "agent-7")),
        };
        let mut args = args_for_every_tool();
        args["data"] = serde_json::json!({ "k": "SECRET-DATA" });
        args["plaintext"] = "SECRET-PLAINTEXT".into();
        args["ciphertext"] = "SECRET-CIPHERTEXT".into();
        args["tenant_id"] = "tenant-evil".into();

        let tools = all_tool_definitions();
        for tool in &tools {
            dispatch_tool(&state, &tool.name, args.clone(), ctx.clone()).await;
        }
        let res = dispatch_tool(&state, "no_such_tool", args.clone(), ctx.clone()).await;
        assert_eq!(res.is_error, Some(true));

        let got = crate::audit::test_server::settle(&events, tools.len() + 1).await;
        assert_eq!(got.len(), tools.len() + 1, "one record per call");
        for e in &got {
            assert_eq!(
                (e.tenant_id.as_str(), e.principal_id.as_str()),
                ("tenant-a", "agent-7")
            );
            assert_eq!(e.action, "mcp.tool_call");
            let all = format!("{e:?}");
            assert!(
                !all.contains("SECRET"),
                "a secret value was recorded: {all}"
            );
            let details: Value = serde_json::from_str(&e.details_json).unwrap();
            assert_eq!(
                details,
                serde_json::json!({
                    "path": "app/db", "prefix": "app", "version": 1, "versions": [2],
                    "key_name": "k", "lease_id": "l1", "state": "active",
                }),
                "{}",
                e.resource
            );
        }
        assert_eq!(
            crate::audit::TOOL_CALLS_UNAUDITED.get(),
            unaudited,
            "a stored record is no loss"
        );
        let outcome = |tool: &str| {
            let r = format!("mcp/{tool}");
            got.iter()
                .find(|e| e.resource == r)
                .unwrap()
                .outcome
                .clone()
        };
        assert_eq!(outcome("read_secret"), "success");
        assert_eq!(outcome("no_such_tool"), "failure");
    }

    /// Without a verified caller there is no tenant to record a call under;
    /// nothing is sent rather than a record under a tenant nobody vouched for.
    #[tokio::test]
    async fn a_call_without_a_verified_token_records_nothing() {
        let (audit_url, events) = crate::audit::test_server::serve().await;
        let mut state = state_for("http://127.0.0.1:1", REQUEST_TIMEOUT);
        state.audit = crate::audit::AuditClient::new(&audit_url).unwrap();
        let forged = token("not-the-verifiers-secret-at-least-32-bytes", "t", "p");
        for token in [None, Some(forged)] {
            let ctx = CallerContext { token };
            dispatch_tool(&state, "list_leases", serde_json::json!({}), ctx).await;
        }
        assert!(crate::audit::test_server::settle(&events, 1)
            .await
            .is_empty());
    }

    /// An audit-service that never answers costs a call's record after the
    /// cap, counted, rather than a task left waiting on it.
    #[tokio::test]
    async fn a_record_audit_service_never_takes_is_counted_after_the_cap() {
        let _serial = crate::audit::test_server::serial().await;
        let before = crate::audit::TOOL_CALLS_UNAUDITED.get();
        let mut state = state_for("http://127.0.0.1:1", REQUEST_TIMEOUT);
        state.audit =
            crate::audit::AuditClient::new(&crate::audit::test_server::stalled().await).unwrap();
        let ctx = CallerContext {
            token: Some(token(JWT_SECRET, "tenant-a", "agent-7")),
        };
        dispatch_tool(&state, "list_leases", serde_json::json!({}), ctx).await;
        tokio::time::timeout(Duration::from_secs(15), async {
            while crate::audit::TOOL_CALLS_UNAUDITED.get() == before {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the wait for an audit record is capped");
        assert_eq!(crate::audit::TOOL_CALLS_UNAUDITED.get(), before + 1);
    }
}
