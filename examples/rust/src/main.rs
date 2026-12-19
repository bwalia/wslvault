//! WSLVault Secret Lifecycle Example — Rust
//!
//! Shows the full flow:
//!   0. Exchange an API key for a short-lived JWT via /v1/auth/api-key
//!   1. Write a secret (base64-encoded payload)
//!   2. Read the secret back and decode it
//!   3. List secrets
//!   4. Read a specific version
//!   5. Soft-delete a version
//!
//! The tenant, principal and policies all come from the signed token; services
//! ignore X-Tenant-Id / X-Policies headers.
//!
//! Usage:
//!   VAULT_ADDR=http://localhost:8081 \
//!   VAULT_IDENTITY_ADDR=http://localhost:18082 \
//!   VAULT_API_KEY=wslv_... \
//!   cargo run
//!
//! Dependencies (see Cargo.toml): reqwest, tokio, serde, serde_json, base64

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const SECRET_PATH: &str = "demo/rust/credentials";

#[derive(Serialize)]
struct WriteRequest {
    data: String,
}

#[derive(Deserialize)]
struct WriteResponse {
    secret_id: String,
    version: u32,
}

#[derive(Deserialize)]
struct ReadResponse {
    data: String,
    version: u32,
    created_at: String,
    #[serde(default)]
    metadata: HashMap<String, String>,
}

#[derive(Serialize)]
struct DeleteRequest {
    versions: Vec<u32>,
}

#[derive(Serialize)]
struct AuthRequest<'a> {
    api_key: &'a str,
}

#[derive(Deserialize)]
struct AuthResponse {
    // Absent when the key has MFA enabled: the reply is a challenge instead.
    token: Option<String>,
}

/// Exchange a raw API key for a short-lived JWT.
async fn exchange_api_key(identity_addr: &str, api_key: &str) -> anyhow::Result<String> {
    let resp: AuthResponse = reqwest::Client::new()
        .post(format!("{}/v1/auth/api-key", identity_addr))
        .json(&AuthRequest { api_key })
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    resp.token
        .ok_or_else(|| anyhow::anyhow!("API key login returned no token (MFA required?)"))
}

/// Thin wrapper that injects the standard WSLVault headers on every request.
struct VaultClient {
    inner: reqwest::Client,
    vault_addr: String,
    default_headers: HeaderMap,
}

impl VaultClient {
    fn new(vault_addr: &str, token: &str) -> anyhow::Result<Self> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}"))?);

        let inner = reqwest::Client::builder()
            .default_headers(headers.clone())
            .build()?;

        Ok(Self {
            inner,
            vault_addr: vault_addr.to_string(),
            default_headers: headers,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.vault_addr, path)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let vault_addr = std::env::var("VAULT_ADDR")
        .unwrap_or_else(|_| "http://localhost:8081".to_string());
    let identity_addr = std::env::var("VAULT_IDENTITY_ADDR")
        .unwrap_or_else(|_| "http://localhost:18082".to_string());
    let api_key = std::env::var("VAULT_API_KEY")
        .map_err(|_| anyhow::anyhow!("set VAULT_API_KEY to a wslv_... API key"))?;

    // ── 0. Log in ──────────────────────────────────────────────────────────────
    println!("==> 0. Exchanging API key for JWT...");
    let token = exchange_api_key(&identity_addr, &api_key).await?;
    let client = VaultClient::new(&vault_addr, &token)?;

    // ── 1. Write a secret ──────────────────────────────────────────────────────
    println!("==> 1. Writing secret to '{}'...", SECRET_PATH);
    let payload = serde_json::json!({
        "db_host": "postgres.internal",
        "db_user": "app_user",
        "db_pass": "correct-horse-battery-staple",
    });
    let data = BASE64.encode(serde_json::to_vec(&payload)?);

    let write_resp: WriteResponse = client.inner
        .post(client.url(&format!("/v1/secret/data/{}", SECRET_PATH)))
        .json(&WriteRequest { data })
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("    secret_id={}  version={}", write_resp.secret_id, write_resp.version);

    // ── 2. Read the secret back ────────────────────────────────────────────────
    println!("\n==> 2. Reading secret from '{}'...", SECRET_PATH);
    let read_resp: ReadResponse = client.inner
        .get(client.url(&format!("/v1/secret/data/{}", SECRET_PATH)))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let decoded_bytes = BASE64.decode(&read_resp.data)?;
    let decoded: serde_json::Value = serde_json::from_slice(&decoded_bytes)?;
    println!("    Decoded: {}", decoded);

    // ── 3. List secrets ────────────────────────────────────────────────────────
    println!("\n==> 3. Listing secrets...");
    let list_resp: serde_json::Value = client.inner
        .get(client.url("/v1/secret/list"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("    Secrets: {}", serde_json::to_string_pretty(&list_resp)?);

    // ── 4. Read a specific version ─────────────────────────────────────────────
    println!("\n==> 4. Reading version {} explicitly...", write_resp.version);
    let ver_resp: ReadResponse = client.inner
        .get(client.url(&format!(
            "/v1/secret/data/{}?version={}",
            SECRET_PATH, write_resp.version
        )))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("    version={}  created_at={}", ver_resp.version, ver_resp.created_at);
    if !ver_resp.metadata.is_empty() {
        println!("    metadata={:?}", ver_resp.metadata);
    }

    // ── 5. Soft-delete the version ─────────────────────────────────────────────
    println!("\n==> 5. Soft-deleting version {}...", write_resp.version);
    client.inner
        .post(client.url(&format!("/v1/secret/delete/{}", SECRET_PATH)))
        .json(&DeleteRequest { versions: vec![write_resp.version] })
        .send()
        .await?
        .error_for_status()?;
    println!("    Deleted (soft — no longer readable; kept until destroyed).");

    println!("\nDone! All WSLVault operations completed successfully.");
    Ok(())
}
