//! MCP Client for communicating with the WSLVault MCP server and REST APIs.
//!
//! Provides both:
//! - Direct MCP tool invocation (via the MCP protocol)
//! - Convenience wrappers that call WSLVault REST APIs directly

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use tracing::debug;

/// MCP client that communicates with WSLVault services.
#[derive(Clone)]
pub struct McpClient {
    http: reqwest::Client,
    endpoint: String,
    token: Option<String>,
    tenant_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListToolsResponse {
    pub tools: Vec<ToolDefinition>,
}

#[derive(Debug, Serialize)]
struct CallToolRequest {
    name: String,
    arguments: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct CallToolResponse {
    pub content: Vec<ToolContent>,
    #[serde(default)]
    pub is_error: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ToolContent {
    #[serde(rename = "type")]
    /// Part of the MCP wire contract: deserialised from the server's reply
    /// and re-serialised, but never read by the CLI itself.
    #[allow(dead_code)]
    pub content_type: String,
    pub text: String,
}

impl McpClient {
    /// Create a new MCP client.
    pub fn new(
        endpoint: &str,
        token: Option<&str>,
        tenant_id: Option<&str>,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        Ok(Self {
            http,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            token: token.map(|s| s.to_string()),
            tenant_id: tenant_id.map(|s| s.to_string()),
        })
    }

    /// Build a request with common auth headers.
    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        let mut req = self.http.request(method, url);
        if let Some(ref token) = self.token {
            req = req.bearer_auth(token);
        }
        if let Some(ref tid) = self.tenant_id {
            req = req.header("X-Vault-Tenant-ID", tid);
        }
        req
    }

    // ── MCP Protocol Methods ────────────────────────────────────────────

    /// List available MCP tools from the server.
    pub async fn list_tools(&self) -> anyhow::Result<ListToolsResponse> {
        let url = format!("{}/v1/mcp/tools", self.endpoint);
        debug!(url, "listing MCP tools");
        let resp = self.request(reqwest::Method::GET, &url).send().await?;
        handle_response(resp).await
    }

    /// Call an MCP tool by name with the given arguments.
    pub async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}/v1/mcp/tools/call", self.endpoint);
        debug!(url, tool = name, "calling MCP tool");
        let body = CallToolRequest {
            name: name.to_string(),
            arguments,
        };
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;

        let call_resp: CallToolResponse = handle_response(resp).await?;

        if call_resp.is_error == Some(true) {
            let msg = call_resp
                .content
                .first()
                .map(|c| c.text.clone())
                .unwrap_or_else(|| "unknown MCP error".to_string());
            anyhow::bail!("MCP tool error: {}", msg);
        }

        // Try to parse the text content as JSON, fallback to string value
        if let Some(content) = call_resp.content.first() {
            match serde_json::from_str::<serde_json::Value>(&content.text) {
                Ok(val) => Ok(val),
                Err(_) => Ok(serde_json::Value::String(content.text.clone())),
            }
        } else {
            Ok(serde_json::Value::Null)
        }
    }

    // ── Secret REST API Methods ─────────────────────────────────────────

    /// Read a secret directly via the REST API.
    pub async fn get_secret(
        &self,
        path: &str,
        version: Option<u32>,
    ) -> anyhow::Result<serde_json::Value> {
        let mut url = format!(
            "{}/v1/secret/data/{}",
            self.endpoint,
            crate::url_path(path)?
        );
        if let Some(v) = version {
            url.push_str(&format!("?version={}", v));
        }
        debug!(url, "reading secret");
        let resp = self.request(reqwest::Method::GET, &url).send().await?;
        let mut body = handle_response(resp).await?;
        decode_secret_data(&mut body)?;
        Ok(body)
    }

    /// Write a secret via the REST API.
    pub async fn put_secret(
        &self,
        path: &str,
        data: serde_json::Value,
        cas: Option<u32>,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/secret/data/{}",
            self.endpoint,
            crate::url_path(path)?
        );
        // The server takes `data` as base64 of the stored bytes, not as an object.
        let mut body = serde_json::json!({ "data": BASE64.encode(serde_json::to_vec(&data)?) });
        if let Some(cas_ver) = cas {
            body["cas"] = serde_json::json!(cas_ver);
        }
        debug!(url, "writing secret");
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    /// Delete secret versions via the REST API.
    pub async fn delete_secret(
        &self,
        path: &str,
        versions: &[u32],
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/secret/delete/{}",
            self.endpoint,
            crate::url_path(path)?
        );
        let body = serde_json::json!({ "versions": versions });
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    /// Destroy secret versions via the REST API.
    pub async fn destroy_secret(
        &self,
        path: &str,
        versions: &[u32],
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/secret/destroy/{}",
            self.endpoint,
            crate::url_path(path)?
        );
        let body = serde_json::json!({ "versions": versions });
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    /// List secrets via the REST API.
    pub async fn list_secrets(&self, prefix: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!("{}/v1/secret/list", self.endpoint);
        debug!(url, prefix, "listing secrets");
        let resp = self
            .request(reqwest::Method::GET, &url)
            .query(&[("prefix", prefix)])
            .send()
            .await?;
        handle_response(resp).await
    }

    /// Read a secret's rotation schedule.
    pub async fn get_rotation_schedule(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        self.rotation_schedule(reqwest::Method::GET, path, None)
            .await
    }

    /// Make a secret due for rotation every `interval_seconds`, with a reminder
    /// POSTed to `webhook_url` once it is due.
    pub async fn set_rotation_schedule(
        &self,
        path: &str,
        interval_seconds: u64,
        webhook_url: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let body = serde_json::json!({
            "interval_seconds": interval_seconds,
            "webhook_url": webhook_url,
        });
        self.rotation_schedule(reqwest::Method::PUT, path, Some(body))
            .await
    }

    /// Remove a secret's rotation schedule.
    pub async fn clear_rotation_schedule(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        self.rotation_schedule(reqwest::Method::DELETE, path, None)
            .await
    }

    async fn rotation_schedule(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/secret/rotation-schedule/{}",
            self.endpoint,
            crate::url_path(path)?
        );
        debug!(url, %method, "rotation schedule");
        let mut req = self.request(method, &url);
        if let Some(body) = body {
            req = req.json(&body);
        }
        handle_response(req.send().await?).await
    }

    // ── Transit REST API Methods ────────────────────────────────────────

    pub async fn transit_encrypt(
        &self,
        key_name: &str,
        plaintext: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/transit/encrypt/{}",
            self.endpoint,
            crate::url_segment(key_name)?
        );
        let body = serde_json::json!({ "plaintext": plaintext });
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    pub async fn transit_decrypt(
        &self,
        key_name: &str,
        ciphertext: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/transit/decrypt/{}",
            self.endpoint,
            crate::url_segment(key_name)?
        );
        let body = serde_json::json!({ "ciphertext": ciphertext });
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    pub async fn transit_sign(
        &self,
        key_name: &str,
        data: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/transit/sign/{}",
            self.endpoint,
            crate::url_segment(key_name)?
        );
        let body = serde_json::json!({ "data": data });
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    pub async fn transit_verify(
        &self,
        key_name: &str,
        data: &str,
        signature: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/transit/verify/{}",
            self.endpoint,
            crate::url_segment(key_name)?
        );
        let body = serde_json::json!({ "data": data, "signature": signature });
        let resp = self
            .request(reqwest::Method::POST, &url)
            .json(&body)
            .send()
            .await?;
        handle_response(resp).await
    }

    pub async fn transit_create_key(&self, key_name: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/transit/keys/{}",
            self.endpoint,
            crate::url_segment(key_name)?
        );
        let resp = self.request(reqwest::Method::POST, &url).send().await?;
        handle_response(resp).await
    }

    pub async fn transit_rotate_key(&self, key_name: &str) -> anyhow::Result<serde_json::Value> {
        let url = format!(
            "{}/v1/transit/keys/{}/rotate",
            self.endpoint,
            crate::url_segment(key_name)?
        );
        let resp = self.request(reqwest::Method::POST, &url).send().await?;
        handle_response(resp).await
    }
}

/// Secret `data` arrives as base64(JSON object): decode it in place so output
/// and `--field` see the object. A value that is not JSON is shown as text.
fn decode_secret_data(resp: &mut serde_json::Value) -> anyhow::Result<()> {
    if let Some(encoded) = resp.get("data").and_then(|d| d.as_str()) {
        let plain = BASE64.decode(encoded)?;
        resp["data"] = serde_json::from_slice(&plain).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&plain).into_owned())
        });
    }
    Ok(())
}

/// Handle an HTTP response, mapping non-success statuses to errors.
async fn handle_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> anyhow::Result<T> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("API error ({}): {}", status.as_u16(), body);
    }
    let body = resp.json::<T>().await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_data_is_decoded_from_base64_json() {
        let encoded = BASE64.encode(br#"{"password":"hunter2"}"#);
        let mut resp = serde_json::json!({ "data": encoded, "version": 3 });
        decode_secret_data(&mut resp).unwrap();
        assert_eq!(resp["data"]["password"], "hunter2");
        assert_eq!(resp["version"], 3);

        let mut bad = serde_json::json!({ "data": "not base64!" });
        assert!(decode_secret_data(&mut bad).is_err());
    }

    /// URL handling collapses "." and "..", so `delete_secret("../destroy/x")`
    /// would reach another route. Every method that puts a path or key name in
    /// the URL must refuse one before sending. Nothing listens on the endpoint,
    /// so a method that sent anyway would fail with a connection error instead.
    #[tokio::test]
    async fn dot_and_empty_paths_are_refused_before_sending() {
        let c = McpClient::new("http://127.0.0.1:1", None, None).unwrap();
        let v = serde_json::Value::Null;
        for bad in ["../x", "a/./b", "", "x\\.."] {
            let results = [
                c.get_secret(bad, None).await,
                c.put_secret(bad, v.clone(), None).await,
                c.delete_secret(bad, &[]).await,
                c.destroy_secret(bad, &[1]).await,
                c.transit_encrypt(bad, "cA==").await,
                c.transit_decrypt(bad, "x").await,
                c.transit_sign(bad, "cA==").await,
                c.transit_verify(bad, "cA==", "s").await,
                c.transit_create_key(bad).await,
                c.transit_rotate_key(bad).await,
                c.get_rotation_schedule(bad).await,
                c.set_rotation_schedule(bad, 3600, "https://example.com")
                    .await,
                c.clear_rotation_schedule(bad).await,
            ];
            for (i, r) in results.into_iter().enumerate() {
                let err = r.expect_err("must be refused").to_string();
                assert!(
                    err.contains("'.' or '..'") || err.contains("must not be empty"),
                    "method {i} with {bad:?} was not refused: {err}"
                );
            }
        }
    }

    /// Answers one HTTP request with `{}`; resolves to its request line and body.
    async fn answer_once() -> (String, tokio::task::JoinHandle<(String, String)>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (line, body) = loop {
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0, "connection closed before the request was complete");
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let len = head
                    .lines()
                    .find_map(|l| {
                        let l = l.to_ascii_lowercase();
                        l.strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if body.len() >= len {
                    break (head.lines().next().unwrap().to_string(), body.to_string());
                }
            };
            sock.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                  content-length: 2\r\nconnection: close\r\n\r\n{}",
            )
            .await
            .unwrap();
            (line, body)
        });
        (endpoint, task)
    }

    #[tokio::test]
    async fn rotation_schedule_calls_its_route() {
        let route = "/v1/secret/rotation-schedule/app/db%3Fx HTTP/1.1";
        for (call, want_line, want_body) in [
            ("get", format!("GET {route}"), String::new()),
            (
                "set",
                format!("PUT {route}"),
                r#"{"interval_seconds":7776000,"webhook_url":"https://hooks.example.com/r"}"#
                    .to_string(),
            ),
            ("clear", format!("DELETE {route}"), String::new()),
        ] {
            let (endpoint, server) = answer_once().await;
            let c = McpClient::new(&endpoint, None, None).unwrap();
            match call {
                "get" => c.get_rotation_schedule("app/db?x").await,
                "set" => {
                    c.set_rotation_schedule("app/db?x", 7_776_000, "https://hooks.example.com/r")
                        .await
                }
                _ => c.clear_rotation_schedule("app/db?x").await,
            }
            .unwrap();
            let (line, body) = server.await.unwrap();
            assert_eq!((line, body), (want_line, want_body), "{call}");
        }
    }
}
