//! High-level WSLVault client.
//!
//! Provides typed methods for every service API exposed by WSLVault:
//! secrets, transit encryption, policy management, audit queries, lease
//! lifecycle, tenant management, and API key management.
//!
//! ## Retry behaviour
//!
//! A request is retried up to `ClientConfig::max_retries` times, and only when
//! repeating it cannot apply it twice:
//!
//! - GET and DELETE: on connect errors, timeouts and 408, 429, 500, 502, 503,
//!   504.
//! - POST: only when it was never sent (the connection could not be made), or
//!   when it was answered 429.
//!
//! A POST that timed out or got a 5xx is not retried: the server may have
//! applied it, and a second secret write adds a second version. The backoff
//! starts at 100 ms and doubles each attempt, capped at 10 s. A 429's
//! `Retry-After` (in seconds) replaces the backoff; one longer than 10 s is not
//! waited out, and the 429 is returned.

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

const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Returns true when the HTTP status code represents a transient error that
/// may resolve on retry. Only a GET or DELETE is retried on one, except 429,
/// which refused the request without applying it.
fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// A 429's `Retry-After` given in seconds; `None` leaves the backoff.
// ponytail: the HTTP-date form is ignored; no WSLVault service sends one.
fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    let value = resp.headers().get(reqwest::header::RETRY_AFTER)?;
    match value.to_str().ok()?.trim().parse::<u64>() {
        Ok(secs) => Some(Duration::from_secs(secs)),
        // Too large to hold: above the cap.
        Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => Some(Duration::MAX),
        Err(_) => None,
    }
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

    /// Delete a secret (soft delete of specific versions; empty deletes the current one).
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
    ///
    /// A key that requires MFA gets a challenge instead of a token, returned as
    /// [`VaultClientError::MfaRequired`]; finish the login with
    /// [`VaultClient::authenticate_mfa`].
    pub async fn authenticate_api_key(
        &self,
        api_key: &str,
    ) -> Result<ApiKeyAuthResponse, VaultClientError> {
        let url = format!("{}/v1/auth/api-key", self.config.endpoint);
        let body = serde_json::json!({ "api_key": api_key });
        let resp: Value = self.post(&url, &body).await?;
        if resp["mfa_required"] == true {
            return Err(VaultClientError::MfaRequired {
                challenge: resp["challenge"].as_str().unwrap_or_default().to_string(),
                expires_in_seconds: resp["expires_in_seconds"].as_u64().unwrap_or_default(),
            });
        }
        serde_json::from_value(resp).map_err(|e| VaultClientError::Serialization(e.to_string()))
    }

    /// Complete a login that [`VaultClient::authenticate_api_key`] answered with
    /// [`VaultClientError::MfaRequired`]: send its `challenge` with a code from
    /// the key's authenticator app (or a recovery code) for a JWT.
    ///
    /// Sent once, whatever `max_retries` says: the server spends the challenge
    /// on arrival, so a wrong code, or a 429 for a key locked out after
    /// repeated wrong codes, needs a fresh `authenticate_api_key`.
    pub async fn authenticate_mfa(
        &self,
        challenge: &str,
        code: &str,
    ) -> Result<ApiKeyAuthResponse, VaultClientError> {
        let url = format!("{}/v1/auth/mfa/totp", self.config.endpoint);
        let body = serde_json::json!({ "challenge": challenge, "code": code });
        let resp = self
            .send(reqwest::Method::POST, &url, Some(&body), true)
            .await?;
        self.handle_response(resp).await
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
        let resp = self.send(reqwest::Method::GET, url, None, false).await?;
        self.handle_response(resp).await
    }

    /// Perform a POST request with a JSON body, deserialising the response.
    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        body: &Value,
    ) -> Result<T, VaultClientError> {
        let resp = self
            .send(reqwest::Method::POST, url, Some(body), false)
            .await?;
        self.handle_response(resp).await
    }

    /// Perform a POST request where a successful response has no body (e.g.
    /// revoke operations that return 204).
    async fn post_empty(&self, url: &str, body: &Value) -> Result<(), VaultClientError> {
        let resp = self
            .send(reqwest::Method::POST, url, Some(body), false)
            .await?;
        self.handle_empty_response(resp).await
    }

    /// Perform a DELETE request where a successful response has no body (204).
    async fn delete_empty(&self, url: &str) -> Result<(), VaultClientError> {
        let resp = self.send(reqwest::Method::DELETE, url, None, false).await?;
        self.handle_empty_response(resp).await
    }

    /// Send a request, retrying with exponential backoff only when repeating
    /// it cannot apply it twice (see the module docs). `once` sends it a single
    /// time.
    ///
    /// Returns the last response, whatever its status, for the caller to map.
    async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<&Value>,
        once: bool,
    ) -> Result<reqwest::Response, VaultClientError> {
        let idempotent = method == reqwest::Method::GET || method == reqwest::Method::DELETE;
        let max_attempts = if once { 1 } else { 1 + self.config.max_retries };
        let mut delay = INITIAL_BACKOFF;

        for attempt in 1..=max_attempts {
            let mut req = self.request(method.clone(), url);
            if let Some(body) = body {
                req = req.json(body);
            }
            let wait = match req.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    // 429 refused the request, so it was not applied.
                    let again = status == 429 || (idempotent && is_retryable_status(status));
                    if !again || attempt == max_attempts {
                        return Ok(resp);
                    }
                    let wait = match retry_after(&resp).filter(|_| status == 429) {
                        Some(wait) if wait > MAX_BACKOFF => return Ok(resp),
                        Some(wait) => wait,
                        None => delay,
                    };
                    tracing::warn!(
                        attempt,
                        max_attempts,
                        %method,
                        status,
                        "transient API error, retrying"
                    );
                    wait
                }
                Err(e) => {
                    // Only a failed connect means nothing was sent. Any later
                    // failure, a timeout included, may come after the server
                    // applied the request.
                    let again = e.is_connect() || (idempotent && e.is_timeout());
                    if !again || attempt == max_attempts {
                        return Err(e.into());
                    }
                    tracing::warn!(
                        attempt,
                        max_attempts,
                        %method,
                        error = %e,
                        "network error, retrying"
                    );
                    delay
                }
            };
            tokio::time::sleep(wait).await;
            delay = (delay * 2).min(MAX_BACKOFF);
        }

        unreachable!("the last attempt always returns")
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

    // -----------------------------------------------------------------------
    // Retries only when repeating cannot apply a request twice
    // -----------------------------------------------------------------------

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;

    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::{Json, Router};

    /// Serve `app` on `listener`, counting the requests it gets.
    fn serve_on(listener: tokio::net::TcpListener, app: Router) -> Arc<AtomicUsize> {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let app = app.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                counter.fetch_add(1, SeqCst);
                next.run(req)
            },
        ));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        calls
    }

    /// A client of `app` served on a local port, and the server's request count.
    async fn stub(app: Router, max_retries: u32) -> (VaultClient, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = serve_on(listener, app);
        let client = VaultClient::builder()
            .endpoint(&url)
            .timeout_secs(1)
            .max_retries(max_retries)
            .build()
            .unwrap();
        (client, calls)
    }

    fn write_ok() -> axum::response::Response {
        Json(serde_json::json!({ "secret_id": "s1", "version": 2 })).into_response()
    }

    fn data() -> Value {
        serde_json::json!({ "k": "v" })
    }

    /// The server may have applied a write it never answered: a second attempt
    /// would add a second version.
    #[tokio::test]
    async fn a_post_that_timed_out_is_not_retried() {
        let app = Router::new().fallback(|| async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            write_ok()
        });
        let (client, calls) = stub(app, 3).await;
        let err = client.write_secret("prod/db", data()).await.unwrap_err();
        assert!(
            matches!(&err, VaultClientError::Http(e) if e.is_timeout()),
            "{err:?}"
        );
        assert_eq!(calls.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn a_post_answered_503_is_not_retried() {
        let app = Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE });
        let (client, calls) = stub(app, 3).await;
        let err = client.write_secret("prod/db", data()).await.unwrap_err();
        assert!(
            matches!(err, VaultClientError::Api { status: 503, .. }),
            "{err:?}"
        );
        assert_eq!(calls.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn a_get_or_delete_answered_503_is_retried() {
        let app = Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE });
        let (client, calls) = stub(app, 2).await;
        let _ = client.read_secret("prod/db").await;
        assert_eq!(calls.load(SeqCst), 3);
        let _ = client.delete_policy("p").await;
        assert_eq!(calls.load(SeqCst), 6);
    }

    /// A 429 refused the request, so even a POST is repeated, after Retry-After.
    #[tokio::test]
    async fn a_post_answered_429_is_retried_after_retry_after() {
        let first = Arc::new(AtomicBool::new(true));
        let app = Router::new().fallback(move || {
            let first = first.clone();
            async move {
                if first.swap(false, SeqCst) {
                    (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "1")]).into_response()
                } else {
                    write_ok()
                }
            }
        });
        let (client, calls) = stub(app, 3).await;
        let start = std::time::Instant::now();
        client.write_secret("prod/db", data()).await.unwrap();
        assert_eq!(calls.load(SeqCst), 2);
        assert!(
            start.elapsed() >= Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
    }

    /// A Retry-After past the backoff cap, or too large to hold, is not waited
    /// out.
    #[tokio::test]
    async fn a_long_retry_after_is_not_waited_out() {
        for retry_after in ["60".to_string(), "9".repeat(400)] {
            let app = Router::new().fallback(move || {
                let retry_after = retry_after.clone();
                async move {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", retry_after)],
                    )
                }
            });
            let (client, calls) = stub(app, 3).await;
            let err = client.read_secret("prod/db").await.unwrap_err();
            assert!(
                matches!(err, VaultClientError::Api { status: 429, .. }),
                "{err:?}"
            );
            assert_eq!(calls.load(SeqCst), 1);
        }
    }

    /// A POST the server read may have been applied, however the connection
    /// failed afterwards: it is not sent again.
    #[tokio::test]
    async fn a_post_the_server_read_is_not_resent() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let deliveries = Arc::new(AtomicUsize::new(0));
        let counter = deliveries.clone();
        // Read each request in full, then close the connection unanswered.
        tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let mut sock = tokio::io::BufReader::new(sock);
                let (mut line, mut length) = (String::new(), 0);
                while line != "\r\n" {
                    line.clear();
                    sock.read_line(&mut line).await.unwrap();
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                sock.read_exact(&mut vec![0; length]).await.unwrap();
                counter.fetch_add(1, SeqCst);
            }
        });
        let client = VaultClient::builder()
            .endpoint(&url)
            .max_retries(3)
            .build()
            .unwrap();
        let err = client.write_secret("prod/db", data()).await.unwrap_err();
        assert!(
            matches!(&err, VaultClientError::Http(e) if !e.is_timeout()),
            "{err:?}"
        );
        assert_eq!(deliveries.load(SeqCst), 1);
    }

    /// A POST that never left the client is safe to send again: the first
    /// attempt finds the port closed, the retry finds the server.
    #[tokio::test]
    async fn a_post_that_was_never_sent_is_retried() {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let client = VaultClient::builder()
            .endpoint(&format!("http://{addr}"))
            .max_retries(3)
            .build()
            .unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
            tx.send(serve_on(
                listener,
                Router::new().fallback(|| async { write_ok() }),
            ))
            .unwrap();
        });
        client.write_secret("prod/db", data()).await.unwrap();
        assert_eq!(rx.await.unwrap().load(SeqCst), 1);
    }

    // -----------------------------------------------------------------------
    // MFA login
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn an_mfa_challenge_is_a_typed_error_and_authenticate_mfa_completes_it() {
        let app = Router::new()
            .route(
                "/v1/auth/api-key",
                axum::routing::post(|| async {
                    Json(serde_json::json!({
                        "mfa_required": true, "challenge": "ch-1", "expires_in_seconds": 120
                    }))
                }),
            )
            .route(
                "/v1/auth/mfa/totp",
                axum::routing::post(|Json(body): Json<Value>| async move {
                    if body != serde_json::json!({ "challenge": "ch-1", "code": "123456" }) {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    Json(serde_json::json!({
                        "token": "jwt-after-mfa", "expires_at": "2026-01-01T00:00:00Z",
                        "tenant_id": "t1", "policies": []
                    }))
                    .into_response()
                }),
            );
        let (client, _) = stub(app, 0).await;

        let err = client.authenticate_api_key("wslv_raw").await.unwrap_err();
        let VaultClientError::MfaRequired {
            challenge,
            expires_in_seconds,
        } = &err
        else {
            panic!("expected MfaRequired, got {err:?}");
        };
        assert_eq!((challenge.as_str(), *expires_in_seconds), ("ch-1", 120));
        assert!(!err.to_string().contains("ch-1"), "{err}");
        assert!(!format!("{err:?}").contains("ch-1"), "{err:?}");

        let resp = client.authenticate_mfa(challenge, "123456").await.unwrap();
        assert_eq!(resp.token, "jwt-after-mfa");
    }

    /// The server spends the challenge on arrival: a retry could only get
    /// "unknown challenge" and hide the lockout.
    #[tokio::test]
    async fn the_mfa_code_is_sent_once() {
        let app = Router::new().fallback(|| async { StatusCode::TOO_MANY_REQUESTS });
        let (client, calls) = stub(app, 3).await;
        let err = client.authenticate_mfa("ch-1", "000000").await.unwrap_err();
        assert!(
            matches!(err, VaultClientError::Api { status: 429, .. }),
            "{err:?}"
        );
        assert_eq!(calls.load(SeqCst), 1);
    }
}
