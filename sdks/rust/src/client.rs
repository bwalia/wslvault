//! High-level WSLVault client.
//!
//! Provides typed methods for every service API exposed by WSLVault:
//! secrets, transit encryption, policy management, audit queries, lease
//! lifecycle, tenant management, and API key management.
//!
//! ## Retry behaviour
//!
//! Every request is automatically retried on transient HTTP errors (408, 429,
//! 500, 502, 503, 504) using an exponential backoff strategy up to
//! `ClientConfig::max_retries` attempts.  The backoff starts at 100 ms and
//! doubles each attempt, capped at 10 s.

use std::collections::HashMap;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::ClientConfig;
use crate::error::VaultClientError;

// ---------------------------------------------------------------------------
// Re-exported domain response types
// ---------------------------------------------------------------------------

/// Response from a secret read operation.
#[derive(Debug, Deserialize)]
pub struct SecretData {
    pub data: HashMap<String, Value>,
    pub version: u32,
    pub created_at: Option<String>,
    pub metadata: Option<HashMap<String, String>>,
}

/// Response from a secret write operation.
#[derive(Debug, Deserialize)]
pub struct WriteResponse {
    pub secret_id: String,
    pub version: u32,
}

/// Response from a secret list operation.
#[derive(Debug, Deserialize)]
pub struct ListResponse {
    pub paths: Vec<String>,
}

// ---------------------------------------------------------------------------
// Policy types
// ---------------------------------------------------------------------------

/// A single rule within a policy document.
#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Glob-style path patterns.
    pub paths: Vec<String>,
    /// Capabilities granted for matching paths (e.g. "read", "write").
    pub capabilities: Vec<String>,
}

/// Request body for creating or replacing a policy.
#[derive(Debug, Serialize)]
pub struct PolicyCreateRequest {
    pub name: String,
    pub rules: Vec<PolicyRule>,
}

/// Response body for a single policy.
#[derive(Debug, Deserialize)]
pub struct PolicyResponse {
    pub name: String,
    pub rules: Vec<PolicyRule>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

/// Response body for listing policies.
#[derive(Debug, Deserialize)]
pub struct PolicyListResponse {
    pub policies: Vec<PolicyResponse>,
}

// ---------------------------------------------------------------------------
// Audit types
// ---------------------------------------------------------------------------

/// Filters for querying audit events.
#[derive(Debug, Default)]
pub struct AuditQueryFilters {
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    pub action_filter: Option<String>,
    pub principal_filter: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

/// A single audit event record.
#[derive(Debug, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub outcome_detail: Option<String>,
    pub ip_address: Option<String>,
    pub metadata: Option<serde_json::Value>,
    /// Whether the record's signature checked out when it was read back.
    pub verified: Option<bool>,
    pub timestamp: String,
}

/// Paginated response from an audit query.
#[derive(Debug, Deserialize)]
pub struct AuditQueryResponse {
    pub events: Vec<AuditEvent>,
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Lease types
// ---------------------------------------------------------------------------

/// A lease record returned by the service.
#[derive(Debug, Deserialize)]
pub struct LeaseRecord {
    pub id: String,
    pub tenant_id: String,
    pub target_type: String,
    #[serde(default)]
    pub target_label: Option<String>,
    pub state: String,
    pub ttl_seconds: i64,
    pub max_ttl_seconds: i64,
    pub renewable: bool,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub remaining_seconds: Option<i64>,
}

/// Envelope returned by GET /v1/leases.
#[derive(Debug, Deserialize)]
pub struct LeaseListResponse {
    pub leases: Vec<LeaseRecord>,
}

/// Response from a lease renewal operation.
#[derive(Debug, Deserialize)]
pub struct LeaseRenewResponse {
    pub id: String,
    pub expires_at: String,
    pub ttl_seconds: i64,
}

// ---------------------------------------------------------------------------
// Transit types
// ---------------------------------------------------------------------------

/// Response from a transit encrypt operation.
#[derive(Debug, Deserialize)]
pub struct TransitEncryptResponse {
    pub ciphertext: String,
}

/// Response from a transit decrypt operation.
#[derive(Debug, Deserialize)]
pub struct TransitDecryptResponse {
    /// Base64-encoded plaintext.
    pub plaintext: String,
}

/// Response from a transit sign operation.
#[derive(Debug, Deserialize)]
pub struct TransitSignResponse {
    pub signature: String,
}

/// Response from a transit verify operation.
#[derive(Debug, Deserialize)]
pub struct TransitVerifyResponse {
    pub valid: bool,
}

/// Response from a transit HMAC operation.
#[derive(Debug, Deserialize)]
pub struct TransitHmacResponse {
    pub hmac: String,
}

/// Response from creating a transit key.
#[derive(Debug, Deserialize)]
pub struct TransitKeyResponse {
    pub key_name: String,
    pub algorithm: String,
}

/// Response from rotating a transit key.
#[derive(Debug, Deserialize)]
pub struct TransitKeyRotateResponse {
    pub key_name: String,
    pub new_version: u32,
}

// ---------------------------------------------------------------------------
// Tenant types
// ---------------------------------------------------------------------------

/// Request body for creating a new tenant.
#[derive(Debug, Serialize)]
pub struct TenantCreateRequest {
    pub slug: String,
    pub display_name: String,
    pub tier: Option<String>,
    pub root_key_id: String,
}

/// Response body for a single tenant.
#[derive(Debug, Deserialize)]
pub struct TenantResponse {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub tier: String,
    pub root_key_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub deleted_at: Option<String>,
}

// ---------------------------------------------------------------------------
// API key types
// ---------------------------------------------------------------------------

/// Request body for creating an API key.
#[derive(Debug, Serialize)]
pub struct ApiKeyCreateRequest {
    pub name: String,
    pub tenant_id: String,
    pub policies: Option<Vec<String>>,
    pub path_prefixes: Option<Vec<String>>,
    /// Seconds until the key expires; `None` means the key never expires.
    pub expires_in_seconds: Option<i64>,
    pub rate_limit_per_minute: Option<i32>,
}

/// Response from creating an API key.  The raw `key` is only present here;
/// it cannot be retrieved after this response.
#[derive(Debug, Deserialize)]
pub struct ApiKeyCreateResponse {
    pub id: String,
    /// The raw API key string.  Store securely — shown once and never again.
    pub key: String,
    pub key_prefix: String,
    pub name: String,
    pub tenant_id: String,
    pub policies: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// API key metadata (no raw key or hash).
#[derive(Debug, Deserialize)]
pub struct ApiKeyMetadata {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    pub key_prefix: String,
    pub policies: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub rate_limit_per_minute: i32,
}

/// Response from authenticating an API key (JWT exchange).
#[derive(Debug, Deserialize)]
pub struct ApiKeyAuthResponse {
    pub token: String,
    pub expires_at: String,
    pub tenant_id: String,
    pub policies: Vec<String>,
}

// ---------------------------------------------------------------------------
// HTTP client helpers
// ---------------------------------------------------------------------------

/// A secret path as URL path segments. See `wslvault_core::url_path`.
fn url_path(path: &str) -> Result<String, VaultClientError> {
    wslvault_core::url_path::encode_path(path).map_err(VaultClientError::InvalidPath)
}

/// A name (key, lease, policy, tenant) as one URL path segment.
fn url_segment(name: &str) -> Result<String, VaultClientError> {
    wslvault_core::url_path::encode_segment(name).map_err(VaultClientError::InvalidPath)
}

/// `base` with `params` form-encoded as its query string.
fn with_query<V: AsRef<str>>(base: &str, params: &[(&str, V)]) -> Result<String, VaultClientError> {
    if params.is_empty() {
        return Ok(base.to_string());
    }
    let pairs = params.iter().map(|(k, v)| (*k, v.as_ref()));
    reqwest::Url::parse_with_params(base, pairs)
        .map(String::from)
        .map_err(|e| VaultClientError::Config(e.to_string()))
}

/// Returns true when the HTTP status code represents a transient error that
/// should be retried with backoff.
/// Whether a transport-level failure is worth another attempt.
///
/// Only connect and timeout failures: those happen before the server has
/// necessarily acted. A failure mid-response could mean the request was
/// applied, and retrying it would duplicate the side effect.
fn is_retryable_transport(err: &VaultClientError) -> bool {
    match err {
        VaultClientError::Http(e) => e.is_connect() || e.is_timeout(),
        _ => false,
    }
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

// ---------------------------------------------------------------------------
// VaultClient
// ---------------------------------------------------------------------------

/// High-level async client for the WSLVault secrets platform.
#[derive(Clone)]
pub struct VaultClient {
    config: ClientConfig,
    http: reqwest::Client,
}

/// Builder for constructing a [`VaultClient`] with configuration.
pub struct VaultClientBuilder {
    config: ClientConfig,
}

impl VaultClient {
    /// Create a new builder for the client.
    pub fn builder() -> VaultClientBuilder {
        VaultClientBuilder {
            config: ClientConfig::default(),
        }
    }

    // -----------------------------------------------------------------------
    // Secrets API
    // -----------------------------------------------------------------------

    /// Read a secret at the given path.
    pub async fn read_secret(&self, path: &str) -> Result<SecretData, VaultClientError> {
        let url = format!(
            "{}/v1/secret/data/{}",
            self.config.endpoint,
            url_path(path)?
        );
        let mut raw: Value = self.get(&url).await?;
        // On the wire `data` is base64(JSON object), not an object.
        let ser = VaultClientError::Serialization;
        let encoded = raw["data"]
            .as_str()
            .ok_or_else(|| ser("secret data is not a base64 string".into()))?;
        let plain = BASE64.decode(encoded).map_err(|e| ser(e.to_string()))?;
        raw["data"] = serde_json::from_slice(&plain).map_err(|e| ser(e.to_string()))?;
        serde_json::from_value(raw).map_err(|e| ser(e.to_string()))
    }

    /// Write a secret at the given path.
    pub async fn write_secret(
        &self,
        path: &str,
        data: Value,
    ) -> Result<WriteResponse, VaultClientError> {
        let url = format!(
            "{}/v1/secret/data/{}",
            self.config.endpoint,
            url_path(path)?
        );
        let plain = serde_json::to_vec(&data)
            .map_err(|e| VaultClientError::Serialization(e.to_string()))?;
        // The server takes `data` as base64 of the stored bytes, not as an object.
        let body = serde_json::json!({ "data": BASE64.encode(plain) });
        self.post(&url, &body).await
    }

    /// List secret paths under the given prefix.
    pub async fn list_secrets(&self, prefix: &str) -> Result<ListResponse, VaultClientError> {
        let url = with_query(
            &format!("{}/v1/secret/list", self.config.endpoint),
            &[("prefix", prefix)],
        )?;
        self.get(&url).await
    }

    /// Delete a secret (soft delete of specific versions).
    pub async fn delete_secret(
        &self,
        path: &str,
        versions: &[u32],
    ) -> Result<(), VaultClientError> {
        let url = format!(
            "{}/v1/secret/delete/{}",
            self.config.endpoint,
            url_path(path)?
        );
        let body = serde_json::json!({ "versions": versions });
        self.post_empty(&url, &body).await
    }

    // -----------------------------------------------------------------------
    // Policy API  (HTTP gateway exposes /v1/policies)
    // -----------------------------------------------------------------------

    /// Create or replace a policy for the configured tenant.
    pub async fn create_policy(
        &self,
        req: PolicyCreateRequest,
    ) -> Result<PolicyResponse, VaultClientError> {
        let url = format!("{}/v1/policies", self.config.endpoint);
        let body = serde_json::to_value(&req)
            .map_err(|e| VaultClientError::Serialization(e.to_string()))?;
        self.post(&url, &body).await
    }

    /// Get a policy by name.
    pub async fn get_policy(&self, name: &str) -> Result<PolicyResponse, VaultClientError> {
        let url = format!(
            "{}/v1/policies/{}",
            self.config.endpoint,
            url_segment(name)?
        );
        self.get(&url).await
    }

    /// Delete a policy by name.
    pub async fn delete_policy(&self, name: &str) -> Result<(), VaultClientError> {
        let url = format!(
            "{}/v1/policies/{}",
            self.config.endpoint,
            url_segment(name)?
        );
        self.delete_empty(&url).await
    }

    /// List all policies for the configured tenant.
    pub async fn list_policies(&self) -> Result<PolicyListResponse, VaultClientError> {
        let url = format!("{}/v1/policies", self.config.endpoint);
        // The server returns a bare JSON array, not a {"policies": [...]} envelope.
        Ok(PolicyListResponse {
            policies: self.get(&url).await?,
        })
    }

    // -----------------------------------------------------------------------
    // Audit API  (HTTP gateway exposes /v1/audit/events)
    // -----------------------------------------------------------------------

    /// Query audit events with optional filters.
    pub async fn query_audit_events(
        &self,
        filters: AuditQueryFilters,
    ) -> Result<AuditQueryResponse, VaultClientError> {
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(ref s) = filters.start_time {
            params.push(("from", s.clone()));
        }
        if let Some(ref e) = filters.end_time {
            params.push(("to", e.clone()));
        }
        if let Some(ref a) = filters.action_filter {
            params.push(("action", a.clone()));
        }
        if let Some(ref p) = filters.principal_filter {
            params.push(("principal", p.clone()));
        }
        if let Some(limit) = filters.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(offset) = filters.offset {
            params.push(("offset", offset.to_string()));
        }

        let url = with_query(
            &format!("{}/v1/audit/events", self.config.endpoint),
            &params,
        )?;

        self.get(&url).await
    }

    // -----------------------------------------------------------------------
    // Lease API  (HTTP gateway exposes /v1/leases)
    // -----------------------------------------------------------------------

    /// List leases for the authenticated tenant.
    pub async fn list_leases(&self) -> Result<Vec<LeaseRecord>, VaultClientError> {
        let url = format!("{}/v1/leases", self.config.endpoint);
        let envelope: LeaseListResponse = self.get(&url).await?;
        Ok(envelope.leases)
    }

    /// Retrieve a lease by its UUID.
    pub async fn get_lease(&self, lease_id: &str) -> Result<LeaseRecord, VaultClientError> {
        let url = format!(
            "{}/v1/leases/{}",
            self.config.endpoint,
            url_segment(lease_id)?
        );
        self.get(&url).await
    }

    /// Revoke a lease immediately.
    pub async fn revoke_lease(&self, lease_id: &str) -> Result<(), VaultClientError> {
        let url = format!(
            "{}/v1/leases/{}/revoke",
            self.config.endpoint,
            url_segment(lease_id)?
        );
        self.post_empty(&url, &serde_json::json!({})).await
    }

    /// Renew a lease by extending its TTL by `increment_secs` seconds.
    pub async fn renew_lease(
        &self,
        lease_id: &str,
        increment_secs: i64,
    ) -> Result<LeaseRenewResponse, VaultClientError> {
        let url = format!(
            "{}/v1/leases/{}/renew",
            self.config.endpoint,
            url_segment(lease_id)?
        );
        let body = serde_json::json!({ "increment_seconds": increment_secs });
        self.post(&url, &body).await
    }

    // -----------------------------------------------------------------------
    // Transit API
    // -----------------------------------------------------------------------

    /// Encrypt plaintext (base64-encoded) using the named transit key.
    pub async fn transit_encrypt(
        &self,
        key_name: &str,
        plaintext: &str,
    ) -> Result<TransitEncryptResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/encrypt/{}",
            self.config.endpoint,
            url_segment(key_name)?
        );
        let body = serde_json::json!({ "plaintext": plaintext });
        self.post(&url, &body).await
    }

    /// Decrypt a versioned ciphertext using the named transit key.
    pub async fn transit_decrypt(
        &self,
        key_name: &str,
        ciphertext: &str,
    ) -> Result<TransitDecryptResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/decrypt/{}",
            self.config.endpoint,
            url_segment(key_name)?
        );
        let body = serde_json::json!({ "ciphertext": ciphertext });
        self.post(&url, &body).await
    }

    /// Sign data (base64-encoded) with the named transit key.
    pub async fn transit_sign(
        &self,
        key_name: &str,
        data: &str,
    ) -> Result<TransitSignResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/sign/{}",
            self.config.endpoint,
            url_segment(key_name)?
        );
        let body = serde_json::json!({ "data": data });
        self.post(&url, &body).await
    }

    /// Verify a signature over data (both base64-encoded) using the named transit key.
    pub async fn transit_verify(
        &self,
        key_name: &str,
        data: &str,
        signature: &str,
    ) -> Result<TransitVerifyResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/verify/{}",
            self.config.endpoint,
            url_segment(key_name)?
        );
        let body = serde_json::json!({ "data": data, "signature": signature });
        self.post(&url, &body).await
    }

    /// Compute an HMAC over base64-encoded data using the named transit key.
    pub async fn transit_hmac(
        &self,
        key_name: &str,
        data: &str,
    ) -> Result<TransitHmacResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/hmac/{}",
            self.config.endpoint,
            url_segment(key_name)?
        );
        let body = serde_json::json!({ "data": data });
        self.post(&url, &body).await
    }

    /// Create a new named transit key.
    ///
    /// Sends `POST /v1/transit/keys/:key_name`.
    pub async fn transit_create_key(
        &self,
        key_name: &str,
    ) -> Result<TransitKeyResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/keys/{}",
            self.config.endpoint,
            url_segment(key_name)?
        );
        // The service expects a POST with no body for key creation.
        self.post(&url, &serde_json::json!({})).await
    }

    /// Rotate a transit key, adding a new key version.
    ///
    /// Sends `POST /v1/transit/keys/:key_name/rotate`.
    pub async fn transit_rotate_key(
        &self,
        key_name: &str,
    ) -> Result<TransitKeyRotateResponse, VaultClientError> {
        let url = format!(
            "{}/v1/transit/keys/{}/rotate",
            self.config.endpoint,
            url_segment(key_name)?
        );
        self.post(&url, &serde_json::json!({})).await
    }

    // -----------------------------------------------------------------------
    // Tenant management API  (/v1/tenants)
    // -----------------------------------------------------------------------

    /// Create a new tenant.
    pub async fn create_tenant(
        &self,
        req: TenantCreateRequest,
    ) -> Result<TenantResponse, VaultClientError> {
        let url = format!("{}/v1/tenants", self.config.endpoint);
        let body = serde_json::to_value(&req)
            .map_err(|e| VaultClientError::Serialization(e.to_string()))?;
        self.post(&url, &body).await
    }

    /// Get a tenant by its UUID.
    pub async fn get_tenant(&self, tenant_id: &str) -> Result<TenantResponse, VaultClientError> {
        let url = format!(
            "{}/v1/tenants/{}",
            self.config.endpoint,
            url_segment(tenant_id)?
        );
        self.get(&url).await
    }

    /// List all active tenants.
    pub async fn list_tenants(&self) -> Result<Vec<TenantResponse>, VaultClientError> {
        let url = format!("{}/v1/tenants", self.config.endpoint);
        self.get(&url).await
    }

    /// Soft-delete a tenant by its UUID.
    pub async fn delete_tenant(&self, tenant_id: &str) -> Result<(), VaultClientError> {
        let url = format!(
            "{}/v1/tenants/{}",
            self.config.endpoint,
            url_segment(tenant_id)?
        );
        self.delete_empty(&url).await
    }

    // -----------------------------------------------------------------------
    // API key management  (/v1/api-keys, /v1/auth/api-key)
    // -----------------------------------------------------------------------

    /// Create a new API key.  The returned `key` field is shown only once.
    pub async fn create_api_key(
        &self,
        req: ApiKeyCreateRequest,
    ) -> Result<ApiKeyCreateResponse, VaultClientError> {
        let url = format!("{}/v1/api-keys", self.config.endpoint);
        let body = serde_json::to_value(&req)
            .map_err(|e| VaultClientError::Serialization(e.to_string()))?;
        self.post(&url, &body).await
    }

    /// List active API keys for the configured tenant.
    pub async fn list_api_keys(&self) -> Result<Vec<ApiKeyMetadata>, VaultClientError> {
        let url = format!("{}/v1/api-keys", self.config.endpoint);
        self.get(&url).await
    }

    /// Revoke an API key by its UUID.
    pub async fn revoke_api_key(&self, key_id: &str) -> Result<(), VaultClientError> {
        let url = format!(
            "{}/v1/api-keys/{}",
            self.config.endpoint,
            url_segment(key_id)?
        );
        self.delete_empty(&url).await
    }

    /// Rotate an API key: revokes the existing key and returns a replacement
    /// with the same configuration.
    pub async fn rotate_api_key(
        &self,
        key_id: &str,
    ) -> Result<ApiKeyCreateResponse, VaultClientError> {
        let url = format!(
            "{}/v1/api-keys/{}/rotate",
            self.config.endpoint,
            url_segment(key_id)?
        );
        self.post(&url, &serde_json::json!({})).await
    }

    /// Exchange a raw API key (`wslv_...`) for a short-lived JWT.
    ///
    /// The returned `token` can be set as the client bearer token using
    /// `VaultClient::builder().token(...)`.
    pub async fn authenticate_api_key(
        &self,
        api_key: &str,
    ) -> Result<ApiKeyAuthResponse, VaultClientError> {
        let url = format!("{}/v1/auth/api-key", self.config.endpoint);
        let body = serde_json::json!({ "api_key": api_key });
        self.post(&url, &body).await
    }

    // -----------------------------------------------------------------------
    // Internal HTTP helpers with retry / backoff
    // -----------------------------------------------------------------------

    /// Build a request with standard auth + tenant headers.
    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        let mut req = self.http.request(method, url);
        if let Some(ref token) = self.config.token {
            req = req.header("Authorization", format!("Bearer {}", token));
        }
        if let Some(ref tenant_id) = self.config.tenant_id {
            // The service accepts both header names; use the canonical one.
            req = req.header("X-Tenant-Id", tenant_id);
        }
        req
    }

    /// Perform a GET request with retry/backoff, deserialising the JSON body.
    async fn get<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, VaultClientError> {
        self.with_retry(|| async {
            let resp = self.request(reqwest::Method::GET, url).send().await?;
            self.handle_response(resp).await
        })
        .await
    }

    /// Perform a POST request with a JSON body, deserialising the response.
    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        body: &Value,
    ) -> Result<T, VaultClientError> {
        self.with_retry(|| async {
            let resp = self
                .request(reqwest::Method::POST, url)
                .json(body)
                .send()
                .await?;
            self.handle_response(resp).await
        })
        .await
    }

    /// Perform a POST request where a successful response has no body (e.g.
    /// revoke operations that return 204).
    async fn post_empty(&self, url: &str, body: &Value) -> Result<(), VaultClientError> {
        self.with_retry(|| async {
            let resp = self
                .request(reqwest::Method::POST, url)
                .json(body)
                .send()
                .await?;
            self.handle_empty_response(resp).await
        })
        .await
    }

    /// Perform a DELETE request where a successful response has no body (204).
    async fn delete_empty(&self, url: &str) -> Result<(), VaultClientError> {
        self.with_retry(|| async {
            let resp = self.request(reqwest::Method::DELETE, url).send().await?;
            self.handle_empty_response(resp).await
        })
        .await
    }

    /// Execute a fallible async closure, retrying on transient errors with
    /// exponential backoff.
    ///
    /// Attempts: `1 + config.max_retries`.
    /// Initial delay: 100 ms, doubled per attempt, capped at 10 s.
    async fn with_retry<F, Fut, T>(&self, mut f: F) -> Result<T, VaultClientError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, VaultClientError>>,
    {
        let max_attempts = 1 + self.config.max_retries;
        let mut delay_ms: u64 = 100;

        for attempt in 0..max_attempts {
            match f().await {
                Ok(value) => return Ok(value),
                Err(VaultClientError::Api { status, message }) if is_retryable_status(status) => {
                    if attempt + 1 < max_attempts {
                        // Wait before next attempt; ignore the error if the
                        // tokio sleep is interrupted (shouldn't happen in practice).
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        // Double the delay up to 10 s.
                        delay_ms = (delay_ms * 2).min(10_000);
                        tracing::warn!(
                            attempt = attempt + 1,
                            max_attempts,
                            status,
                            "transient API error, retrying"
                        );
                    } else {
                        return Err(VaultClientError::Api { status, message });
                    }
                }
                // Network-level errors are also retryable.
                //
                // This arm used to open with `let err = f().await;` — a second,
                // immediate execution of the request — and then discard its
                // result with `let _ = err` before looping to run it a third
                // time. For a non-idempotent call that meant duplicate side
                // effects: a flapping connection could write a secret, revoke a
                // lease or issue a certificate up to five times against a
                // three-attempt budget, and a retry that actually SUCCEEDED had
                // its response thrown away.
                //
                // The error from the failed attempt is already in hand; there is
                // nothing to re-run to obtain it.
                Err(err @ VaultClientError::Http(_)) if is_retryable_transport(&err) => {
                    if attempt + 1 == max_attempts {
                        return Err(err);
                    }
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    delay_ms = (delay_ms * 2).min(10_000);
                    tracing::warn!(
                        attempt = attempt + 1,
                        max_attempts,
                        error = %err,
                        "network error, retrying"
                    );
                }
                Err(other) => return Err(other),
            }
        }

        // Unreachable: loop always returns inside the body.
        unreachable!("retry loop exited without returning a result")
    }

    /// Parse a successful response body as JSON or map HTTP errors to typed errors.
    async fn handle_response<T: serde::de::DeserializeOwned>(
        &self,
        resp: reqwest::Response,
    ) -> Result<T, VaultClientError> {
        let status = resp.status();
        if status.is_success() {
            let body = resp
                .json::<T>()
                .await
                .map_err(|e| VaultClientError::Serialization(e.to_string()))?;
            return Ok(body);
        }

        let status_code = status.as_u16();
        let text = resp.text().await.unwrap_or_default();

        match status_code {
            401 => Err(VaultClientError::Unauthenticated),
            403 => Err(VaultClientError::PermissionDenied(text)),
            404 => Err(VaultClientError::NotFound(text)),
            _ => Err(VaultClientError::Api {
                status: status_code,
                message: text,
            }),
        }
    }

    /// Handle a response that carries no body on success (201 / 204 etc.).
    async fn handle_empty_response(&self, resp: reqwest::Response) -> Result<(), VaultClientError> {
        if resp.status().is_success() {
            return Ok(());
        }

        let status_code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();

        match status_code {
            401 => Err(VaultClientError::Unauthenticated),
            403 => Err(VaultClientError::PermissionDenied(text)),
            404 => Err(VaultClientError::NotFound(text)),
            _ => Err(VaultClientError::Api {
                status: status_code,
                message: text,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// VaultClientBuilder
// ---------------------------------------------------------------------------

impl VaultClientBuilder {
    /// Set the WSLVault endpoint URL.
    pub fn endpoint(mut self, endpoint: &str) -> Self {
        self.config.endpoint = endpoint.to_string();
        self
    }

    /// Set the authentication token (JWT or API key).
    pub fn token(mut self, token: &str) -> Self {
        self.config.token = Some(token.to_string());
        self
    }

    /// Set the tenant ID header (`X-Tenant-Id`) sent on every request.
    pub fn tenant_id(mut self, tenant_id: &str) -> Self {
        self.config.tenant_id = Some(tenant_id.to_string());
        self
    }

    /// Set the per-request timeout in seconds (default: 30).
    pub fn timeout_secs(mut self, secs: u64) -> Self {
        self.config.timeout_secs = secs;
        self
    }

    /// Set the maximum number of retries for transient HTTP errors (default: 3).
    pub fn max_retries(mut self, retries: u32) -> Self {
        self.config.max_retries = retries;
        self
    }

    /// Build the client.
    pub fn build(self) -> Result<VaultClient, VaultClientError> {
        self.config.validate()?;

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(self.config.timeout_secs))
            .build()
            .map_err(|e| VaultClientError::Connection(e.to_string()))?;

        Ok(VaultClient {
            config: self.config,
            http,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape audit-service's `AuditEventView` serialises.
    #[test]
    fn audit_events_parse_the_server_shape() {
        let body = serde_json::json!({
            "events": [{
                "event_id": "evt-001",
                "principal": "user-1",
                "action": "secret.read",
                "resource": "prod/db",
                "outcome": "success",
                "timestamp": "2024-06-01T12:00:00Z",
                "metadata": {"version": 3},
                "verified": true
            }],
            "total": 1
        });
        let resp: AuditQueryResponse = serde_json::from_value(body).unwrap();
        assert_eq!(resp.events[0].event_id, "evt-001");
        assert_eq!(resp.events[0].verified, Some(true));
    }

    /// Every method that puts a caller's path or name in a URL refuses a dot
    /// segment before sending. Nothing listens on the endpoint, so a request
    /// that went out would fail as a connection error, not `InvalidPath`.
    #[tokio::test]
    async fn paths_and_names_with_dot_segments_are_never_sent() {
        let c = VaultClient::builder()
            .endpoint("http://127.0.0.1:1")
            .max_retries(0)
            .build()
            .unwrap();
        macro_rules! refused {
            ($call:expr) => {
                assert!(
                    matches!($call.await, Err(VaultClientError::InvalidPath(_))),
                    "{}",
                    stringify!($call)
                )
            };
        }
        let (p, n) = ("../destroy/x", "..");
        refused!(c.read_secret(p));
        refused!(c.write_secret(p, serde_json::json!({})));
        refused!(c.delete_secret(p, &[]));
        refused!(c.get_policy(n));
        refused!(c.delete_policy(n));
        refused!(c.get_lease(n));
        refused!(c.revoke_lease(n));
        refused!(c.renew_lease(n, 60));
        refused!(c.transit_encrypt(n, "x"));
        refused!(c.transit_decrypt(n, "x"));
        refused!(c.transit_sign(n, "x"));
        refused!(c.transit_verify(n, "x", "y"));
        refused!(c.transit_hmac(n, "x"));
        refused!(c.transit_create_key(n));
        refused!(c.transit_rotate_key(n));
        refused!(c.get_tenant(n));
        refused!(c.delete_tenant(n));
        refused!(c.revoke_api_key(n));
        refused!(c.rotate_api_key(n));
        // One name holding a dot part is refused too, not sent as "..%2Fx".
        refused!(c.get_policy("../x"));
    }
}
