//! REST API layer for the secret engine using axum.
//!
//! All endpoints mirror the gRPC service surface and speak JSON. The REST API
//! is intended for human operators and tooling that cannot use gRPC directly.
//!
//! # Endpoints
//! | Method | Path                           | Action          |
//! |--------|-------------------------------|-----------------|
//! | GET    | /v1/secret/data/*path         | GetSecret       |
//! | POST   | /v1/secret/data/*path         | PutSecret       |
//! | POST   | /v1/secret/delete/*path       | DeleteSecret    |
//! | POST   | /v1/secret/destroy/*path      | DestroySecret   |
//! | GET    | /v1/secret/metadata/*path     | GetMetadata     |
//! | GET    | /v1/secret/list               | ListSecrets     |
//! | GET    | /v1/secret/rotation-schedule/*path | Read the rotation schedule |
//! | PUT    | /v1/secret/rotation-schedule/*path | Set it          |
//! | DELETE | /v1/secret/rotation-schedule/*path | Clear it        |
//!
//! All endpoints require a `X-Tenant-Id` header to scope the operation.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tracing::{error, info, instrument, warn};

use crate::audit_client::AuditClient;
use crate::crypto_proto;
use crate::kv_store::SecretStoreBackend;
use crate::lease_client::LeaseClient;
use crate::path::normalize_and_validate;
use crate::policy_client::PolicyClient;

use wslvault_core::metrics::collector::{SECRETS_MANAGED, SECRET_OPERATIONS_TOTAL};
use wslvault_core::VaultError;
use wslvault_storage::secret_store::ListedSecret;

// ─── Shared app state ────────────────────────────────────────────────────────

/// State shared across all HTTP handlers.
///
/// `store` is `Arc<dyn SecretStoreBackend>` so the HTTP layer is independent
/// of the specific storage backend (in-memory or PostgreSQL).
/// `audit_client` is used to emit fire-and-forget audit events after every
/// handler completes; failures are logged but never block responses.
/// `policy_client` gates every operation behind an authorization check;
/// if the policy-engine is unreachable the request is denied (fail-closed).
/// `lease_client` is used to optionally attach TTL-based leases to secret
/// reads; if the lease-manager is unreachable the read still succeeds
/// (degraded mode — no lease is attached).
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn SecretStoreBackend>,
    /// Lazily-connected channel to the crypto-service.
    ///
    /// Was a URL that every handler dialled afresh, so each encrypt or decrypt
    /// paid for a TCP plus HTTP/2 handshake before doing any work.
    pub crypto_channel: tonic::transport::Channel,
    pub audit_client: AuditClient,
    pub policy_client: PolicyClient,
    #[allow(dead_code)] // reserved for a future dynamic secret engine
    pub lease_client: LeaseClient,
    /// Optional DB pool for tenant allowed_environments checks on secret write.
    pub tenant_pool: Option<wslvault_storage::pool::DbPool>,
}

// ─── Error helpers ────────────────────────────────────────────────────────────

/// JSON-serializable error body returned on every error response.
#[derive(Debug, Serialize)]
pub(crate) struct ApiError {
    code: &'static str,
    pub(crate) message: String,
}

/// Normalize tags: trim, lowercase, drop empties, dedupe.
fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for t in tags {
        let n = t.trim().to_lowercase();
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// The metadata a native write stores, carrying only the labels the caller
/// named, plus the environment it named, if any.
///
/// Labels left out are kept by the store, and a new secret with no environment
/// gets the tenant's default. This used to resolve the tenant default and empty
/// tags on every write, so updating a secret's value from the CLI or an SDK
/// reset its environment and wiped its tags.
fn write_labels(
    metadata: &std::collections::HashMap<String, String>,
    environment: Option<&str>,
    tags: Option<Vec<String>>,
) -> Result<
    (
        std::collections::HashMap<String, String>,
        Option<wslvault_core::SecretEnvironment>,
    ),
    String,
> {
    let mut meta = metadata.clone();
    let environment = environment
        .or_else(|| metadata.get("environment").map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<wslvault_core::SecretEnvironment>)
        .transpose()?;
    match environment {
        Some(env) => meta.insert("environment".into(), env.as_str().to_string()),
        None => meta.remove("environment"),
    };
    let tags = tags.or_else(|| {
        metadata
            .get("tags")
            .map(|s| s.split(',').map(str::to_string).collect())
    });
    if let Some(tags) = tags {
        meta.insert("tags".into(), normalize_tags(tags).join(","));
    }
    Ok((meta, environment))
}

/// Refuse a write to a deleted tenant, or naming an environment the tenant may
/// not store. Runs on every write; `env` is checked only when named.
///
/// Project tenants (INT/TEST/ACC) cannot write PROD — keep production in a
/// separate tenancy. When no DB pool is configured (in-memory/dev), the check
/// is skipped so local tests keep working.
///
/// The refusal comes back unrendered so the KV v2 mount can answer in Vault's
/// `{"errors": [...]}` shape.
pub(crate) async fn validate_secret_environment(
    state: &AppState,
    tenant_id: &str,
    env: Option<wslvault_core::SecretEnvironment>,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    let Some(pool) = state.tenant_pool.as_ref() else {
        return Ok(());
    };
    let tid: wslvault_core::TenantId = match tenant_id.parse() {
        Ok(t) => t,
        Err(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    code: "invalid_tenant",
                    message: "tenant id is not a valid UUID".into(),
                }),
            ));
        }
    };
    let tenant = match wslvault_storage::tenant_store::get_tenant(pool, &tid).await {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, %tenant_id, "tenant lookup failed during environment check");
            // A missing row can only mean a deleted tenant: `shared.secrets`
            // has a foreign key to `system.tenants`, so a tenant with no row
            // could not write anyway. This used to fail open, which let a
            // soft-deleted tenant keep writing.
            if matches!(e, wslvault_core::VaultError::TenantNotFound { .. }) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        code: "tenant_inactive",
                        message: "this tenant has been deleted".into(),
                    }),
                ));
            }
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ApiError {
                    code: "tenant_lookup_failed",
                    message: "could not verify tenant environment policy".into(),
                }),
            ));
        }
    };
    let Some(env) = env.filter(|e| !tenant.allows_environment(*e)) else {
        return Ok(());
    };
    let allowed: Vec<&str> = tenant
        .allowed_environments
        .iter()
        .map(|e| e.as_str())
        .collect();
    Err((
        StatusCode::BAD_REQUEST,
        Json(ApiError {
            code: "environment_not_allowed",
            message: format!(
                "environment {} is not allowed for tenant '{}' ({:?}). Allowed: {}. \
                 Keep PROD secrets in a separate production tenant \
                 (e.g. project-dta-prod); project tenants hold INT/TEST/ACC only.",
                env.as_str(),
                tenant.slug,
                tenant.tenant_kind,
                allowed.join(", ")
            ),
        }),
    ))
}

/// Convert a `VaultError` to an HTTP response with the appropriate status code.
fn vault_err_to_response(err: VaultError) -> Response {
    let status =
        StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut body = serde_json::json!(ApiError {
        code: err.code(),
        message: err.to_string(),
    });
    // When a blocked writer can retry. Not the rotation's id: confirm needs
    // only that and write access.
    if let VaultError::RotationPending { expires_at, .. } = &err {
        body["expires_at"] = expires_at.to_rfc3339().into();
    }
    (status, Json(body)).into_response()
}

/// The client address for audit records. `build_router`'s
/// `wslvault_core::client_ip` layer sets this header; whatever the caller sent
/// in it is gone by now.
fn extract_client_ip(headers: &HeaderMap) -> String {
    headers
        .get(wslvault_core::client_ip::CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Reject unauthenticated requests **before** any extractor runs.
///
/// Handler-level authentication is not sufficient on its own. Axum runs every
/// extractor in the handler signature first, so a request with a malformed body
/// was answered `422 Unprocessable Entity` — with the expected schema — without
/// ever reaching the handler's own auth check. That both leaks the request shape
/// to an anonymous caller and makes the guarantee depend on each handler
/// remembering to ask.
///
/// As a layer it holds for every route on the router, including any added
/// later, and it runs before body parsing.
async fn require_authenticated(request: Request, next: Next) -> Response {
    if let Err(reason) = wslvault_core::auth::resolve_identity(request.headers()).await {
        // The KV v2 mount speaks Vault's error shape; Vault clients (notably
        // the External Secrets Operator) parse it. The native mount speaks
        // this service's own.
        let path = request.uri().path();
        return if path.starts_with("/v1/kv/") {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "errors": [reason.to_string()] })),
            )
                .into_response()
        } else {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiError {
                    code: "unauthenticated",
                    message: reason.to_string(),
                }),
            )
                .into_response()
        };
    }
    next.run(request).await
}

/// Authenticate the caller and return their verified identity.
///
/// This replaces the previous `extract_tenant_id` / `extract_principal_id` /
/// `extract_policies` trio, which read `X-Tenant-Id`, `X-Principal-Id` and
/// `X-Policies` straight off the request. Those headers are attacker-controlled:
/// any caller who could reach this service could name a tenant and a policy set
/// and be believed, which meant reading or writing any tenant's secrets with no
/// credential at all. The gateway that was supposed to overwrite them does not
/// scrub them, is not configured by the Helm chart, and is not deployed in the
/// live regions.
///
/// Identity now comes from [`wslvault_core::auth::resolve_identity`] — the same
/// verified path the KV v2 mount uses — so a tenant and its policies can only
/// come from a signed token, or from the gateway contract when an operator has
/// explicitly opted in via `VAULT_TRUST_GATEWAY_HEADERS`.
#[allow(clippy::result_large_err)]
async fn authenticate(headers: &HeaderMap) -> Result<wslvault_core::auth::Identity, Response> {
    wslvault_core::auth::resolve_identity(headers)
        .await
        .map_err(|e| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiError {
                    code: "unauthenticated",
                    message: e.to_string(),
                }),
            )
                .into_response()
        })
}

// ─── Request / response bodies ────────────────────────────────────────────────

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PutSecretBody {
    /// Base64-encoded plaintext data to store.
    pub data: String,
    /// Optional check-and-set version. If provided, the write only succeeds when
    /// the current version matches this value.
    pub cas: Option<u32>,
    #[serde(default)]
    pub metadata: std::collections::HashMap<String, String>,
    /// SDLC environment: INT | TEST | ACC | PROD. Defaults to the tenant's default.
    #[serde(default)]
    pub environment: Option<String>,
    /// Free-form category tags (e.g. database, api-key).
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PutSecretResponseBody {
    pub secret_id: String,
    pub version: u32,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GetSecretResponseBody {
    /// Base64-encoded decrypted secret data.
    pub data: String,
    pub version: u32,
    pub created_at: String,
    pub metadata: std::collections::HashMap<String, String>,
    /// Opaque lease identifier assigned by the lease-manager.
    /// `None` when the lease-manager is unavailable (degraded mode) or
    /// when no TTL was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    /// TTL in seconds for the issued lease, when `lease_id` is `Some`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_duration: Option<i64>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeleteVersionsBody {
    #[serde(default)]
    pub versions: Vec<u32>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeleteResponseBody {
    pub count: u32,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MetadataResponseBody {
    pub secret_id: String,
    pub path: String,
    pub engine: String,
    pub current_version: u32,
    pub max_versions: u32,
    pub cas_required: bool,
    pub created_at: String,
    pub updated_at: String,
    pub environment: String,
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub metadata: std::collections::HashMap<String, String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ListSecretItem {
    pub path: String,
    pub environment: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ListResponseBody {
    pub paths: Vec<String>,
    /// Richer listing (env + tags). Empty when the store only returns paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<ListSecretItem>,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListQuery {
    /// Optional path prefix to restrict the listing.
    pub prefix: Option<String>,
    /// Filter by SDLC environment (INT / TEST / ACC / PROD).
    pub environment: Option<String>,
    /// Filter to secrets that include this tag.
    pub tag: Option<String>,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct VersionQuery {
    /// Specific version number to retrieve. Omit to get the current version.
    pub version: Option<u32>,
}

// ─── OpenAPI document ─────────────────────────────────────────────────────────

/// Collects all secret-engine REST paths and schemas into a single OpenAPI document.
///
/// Health probe paths (`/healthz`, `/readyz`) are intentionally excluded here
/// because they are registered on the router in `server.rs` rather than inside
/// `build_router`.  They carry no secrets and do not require authentication.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        get_secret,
        put_secret,
        delete_secret,
        destroy_secret,
        get_metadata,
        list_secrets,
    ),
    components(schemas(
        GetSecretResponseBody,
        PutSecretBody,
        PutSecretResponseBody,
        DeleteVersionsBody,
        DeleteResponseBody,
        MetadataResponseBody,
        ListResponseBody,
        ListSecretItem,
    )),
    tags(
        (name = "secrets", description = "KV secret CRUD operations"),
    ),
    info(
        title = "Secret Engine API",
        version = "0.1.0",
        description = "WSLVault KV secret engine REST API",
    )
)]
pub struct ApiDoc;

// ─── Handlers ─────────────────────────────────────────────────────────────────

/// GET /v1/secret/data/*path
///
/// Retrieve a secret and decrypt it. An optional `?version=N` query parameter
/// selects a specific version; omit it to get the current version.
#[utoipa::path(
    get,
    path = "/v1/secret/data/{path}",
    params(
        ("path" = String, Path, description = "Secret path (e.g. myapp/database)"),
        VersionQuery,
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    responses(
        (status = 200, description = "Secret retrieved and decrypted", body = GetSecretResponseBody),
        (status = 400, description = "Missing or invalid X-Tenant-Id header"),
        (status = 403, description = "Authorization denied by policy-engine"),
        (status = 404, description = "Secret path or version not found, or the version is soft-deleted"),
        (status = 410, description = "The version was destroyed"),
        (status = 503, description = "Crypto-service or policy-engine unavailable"),
    ),
    tag = "secrets"
)]
#[instrument(skip(state, headers), fields(path, tenant_id))]
pub async fn get_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    info!("http get_secret");

    // Authorize the read operation before touching the store.
    let resource = format!("secret/data/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "read", &resource)
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.read",
                &normalized_path,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    let ver_entry = match state
        .store
        .get(&tenant_id, &normalized_path, query.version)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.read",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    // Decrypt the stored ciphertext via the crypto-service.
    let aad = format!("{}:{}", tenant_id, normalized_path).into_bytes();

    let mut crypto_client = crypto_proto::crypto_service_client::CryptoServiceClient::new(
        wslvault_core::grpc_auth::authed(state.crypto_channel.clone()),
    );

    // Crypto-service expects "<dek_id>:<ciphertext_b64>" in the ciphertext_b64 field
    let combined_ciphertext = format!("{}:{}", ver_entry.dek_id, ver_entry.ciphertext);

    let decrypt_resp = match crypto_client
        .decrypt(crypto_proto::DecryptRequest {
            tenant_id: tenant_id.clone(),
            ciphertext_b64: combined_ciphertext,
            aad,
        })
        .await
    {
        Ok(r) => r.into_inner(),
        Err(e) => {
            error!(error = %e, "crypto-service decrypt failed");
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.read",
                    &normalized_path,
                    "failure",
                    &format!("decryption failed: {}", e),
                    "",
                    &client_ip,
                )
                .await;
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiError {
                    code: "decryption_failed",
                    message: format!("decryption failed: {}", e),
                }),
            )
                .into_response();
        }
    };

    let data_b64 = base64_encode(&decrypt_resp.plaintext);

    SECRET_OPERATIONS_TOTAL
        .with_label_values(&["read", &tenant_id, "success"])
        .inc();

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.read",
            &normalized_path,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    let (lease_id, lease_duration): (Option<String>, Option<i64>) = (None, None);

    (
        StatusCode::OK,
        Json(GetSecretResponseBody {
            data: data_b64,
            version: ver_entry.version,
            created_at: ver_entry.created_at.to_rfc3339(),
            metadata: ver_entry.custom_metadata,
            lease_id,
            lease_duration,
        }),
    )
        .into_response()
}

/// POST /v1/secret/data/*path
///
/// Write a new secret version. The request body must include `data` as a
/// base64-encoded string. An optional `cas` field enables optimistic locking.
#[utoipa::path(
    post,
    path = "/v1/secret/data/{path}",
    params(
        ("path" = String, Path, description = "Secret path (e.g. myapp/database)"),
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    request_body = PutSecretBody,
    responses(
        (status = 200, description = "Secret version written", body = PutSecretResponseBody),
        (status = 400, description = "Missing or invalid header, or invalid base64 data"),
        (status = 403, description = "Authorization denied by policy-engine"),
        (status = 409, description = "CAS version mismatch, or a rotation of the secret is pending (`expires_at` in the body)"),
        (status = 503, description = "Crypto-service or policy-engine unavailable"),
    ),
    tag = "secrets"
)]
#[instrument(skip(state, headers, body), fields(path, tenant_id))]
pub async fn put_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<PutSecretBody>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    info!("http put_secret");

    // Authorize the write operation before touching the crypto-service or store.
    let resource = format!("secret/data/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "write", &resource)
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.write",
                &normalized_path,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    // Decode the caller-supplied base64 plaintext.
    let plaintext = match base64_decode(&body.data) {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    code: "validation_error",
                    message: "data field must be valid base64".into(),
                }),
            )
                .into_response();
        }
    };

    if plaintext.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                code: "validation_error",
                message: "data must not be empty".into(),
            }),
        )
            .into_response();
    }

    let (metadata, environment) = match write_labels(
        &body.metadata,
        body.environment.as_deref(),
        body.tags.clone(),
    ) {
        Ok(v) => v,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    code: "invalid_environment",
                    message,
                }),
            )
                .into_response()
        }
    };
    // Always: this is also the deleted-tenant guard.
    if let Err(resp) = validate_secret_environment(&state, &tenant_id, environment).await {
        return resp.into_response();
    }

    let aad = format!("{}:{}", tenant_id, normalized_path).into_bytes();

    let mut crypto_client = crypto_proto::crypto_service_client::CryptoServiceClient::new(
        wslvault_core::grpc_auth::authed(state.crypto_channel.clone()),
    );

    let encrypt_resp = match crypto_client
        .encrypt(crypto_proto::EncryptRequest {
            tenant_id: tenant_id.clone(),
            plaintext,
            aad,
        })
        .await
    {
        Ok(r) => r.into_inner(),
        Err(e) => {
            error!(error = %e, "crypto-service encrypt failed");
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.write",
                    &normalized_path,
                    "failure",
                    &format!("encryption failed: {}", e),
                    "",
                    &client_ip,
                )
                .await;
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiError {
                    code: "encryption_failed",
                    message: format!("encryption failed: {}", e),
                }),
            )
                .into_response();
        }
    };

    let (secret_id, version) = match state
        .store
        .put(
            &tenant_id,
            &normalized_path,
            encrypt_resp.ciphertext_b64,
            encrypt_resp.dek_id,
            body.cas,
            metadata,
            None,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.write",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    SECRET_OPERATIONS_TOTAL
        .with_label_values(&["write", &tenant_id, "success"])
        .inc();
    SECRETS_MANAGED
        .with_label_values(&[tenant_id.as_str(), "kv-v2"])
        .inc();

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.write",
            &normalized_path,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    (
        StatusCode::OK,
        Json(PutSecretResponseBody { secret_id, version }),
    )
        .into_response()
}

/// POST /v1/secret/delete/*path
///
/// Soft-delete secret versions. Pass a JSON body with an optional `versions`
/// array; omit the field to delete the current version.
#[utoipa::path(
    post,
    path = "/v1/secret/delete/{path}",
    params(
        ("path" = String, Path, description = "Secret path to soft-delete"),
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    request_body = DeleteVersionsBody,
    responses(
        (status = 200, description = "Versions soft-deleted", body = DeleteResponseBody),
        (status = 400, description = "Missing X-Tenant-Id header"),
        (status = 403, description = "Authorization denied by policy-engine"),
        (status = 404, description = "Secret path not found"),
    ),
    tag = "secrets"
)]
#[instrument(skip(state, headers, body), fields(path, tenant_id))]
pub async fn delete_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<DeleteVersionsBody>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);
    // A deleted tenant may not change its secrets.
    if let Err(resp) = validate_secret_environment(&state, &tenant_id, None).await {
        return resp.into_response();
    }

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    info!("http delete_secret");

    // Authorize the delete operation before touching the store.
    let resource = format!("secret/data/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "delete", &resource)
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.delete",
                &normalized_path,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    let count = match state
        .store
        .soft_delete(&tenant_id, &normalized_path, &body.versions)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.delete",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    SECRET_OPERATIONS_TOTAL
        .with_label_values(&["delete", &tenant_id, "success"])
        .inc();

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.delete",
            &normalized_path,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    (StatusCode::OK, Json(DeleteResponseBody { count })).into_response()
}

/// POST /v1/secret/destroy/*path
///
/// Permanently destroy secret versions. This is irreversible — the ciphertext
/// is zeroed and data cannot be recovered.
#[utoipa::path(
    post,
    path = "/v1/secret/destroy/{path}",
    params(
        ("path" = String, Path, description = "Secret path to permanently destroy"),
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    request_body = DeleteVersionsBody,
    responses(
        (status = 200, description = "Versions permanently destroyed", body = DeleteResponseBody),
        (status = 400, description = "Missing X-Tenant-Id header"),
        (status = 403, description = "Authorization denied by policy-engine"),
        (status = 404, description = "Secret path not found"),
    ),
    tag = "secrets"
)]
#[instrument(skip(state, headers, body), fields(path, tenant_id))]
pub async fn destroy_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<DeleteVersionsBody>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);
    // A deleted tenant may not change its secrets.
    if let Err(resp) = validate_secret_environment(&state, &tenant_id, None).await {
        return resp.into_response();
    }

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    info!("http destroy_secret");

    // Authorize the destroy operation before touching the store.
    let resource = format!("secret/data/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "delete", &resource)
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.destroy",
                &normalized_path,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    let count = match state
        .store
        .destroy(&tenant_id, &normalized_path, &body.versions)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.destroy",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    SECRET_OPERATIONS_TOTAL
        .with_label_values(&["destroy", &tenant_id, "success"])
        .inc();

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.destroy",
            &normalized_path,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    (StatusCode::OK, Json(DeleteResponseBody { count })).into_response()
}

/// GET /v1/secret/metadata/*path
///
/// Return metadata for a secret path without decrypting any version data.
#[utoipa::path(
    get,
    path = "/v1/secret/metadata/{path}",
    params(
        ("path" = String, Path, description = "Secret path to retrieve metadata for"),
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    responses(
        (status = 200, description = "Secret metadata retrieved", body = MetadataResponseBody),
        (status = 400, description = "Missing X-Tenant-Id header"),
        (status = 403, description = "Authorization denied by policy-engine"),
        (status = 404, description = "Secret path not found"),
    ),
    tag = "secrets"
)]
#[instrument(skip(state, headers), fields(path, tenant_id))]
pub async fn get_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    info!("http get_metadata");

    // Authorize the metadata read before touching the store.
    let resource = format!("secret/metadata/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "read", &resource)
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.metadata.read",
                &normalized_path,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    let entry = match state.store.get_metadata(&tenant_id, &normalized_path).await {
        Ok(e) => e,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.metadata.read",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.metadata.read",
            &normalized_path,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    (
        StatusCode::OK,
        Json(MetadataResponseBody {
            current_version: entry.current_version_number(),
            secret_id: entry.secret_id,
            path: entry.path,
            engine: "kv-v2".to_string(),
            max_versions: entry.max_versions,
            cas_required: entry.cas_required,
            created_at: entry.created_at.to_rfc3339(),
            updated_at: entry.updated_at.to_rfc3339(),
            environment: entry.environment,
            tags: entry.tags,
            metadata: entry.custom_metadata,
        }),
    )
        .into_response()
}

/// GET /v1/secret/list
///
/// List all secret paths under an optional prefix. Supply `?prefix=foo/bar`
/// to restrict the listing.
#[utoipa::path(
    get,
    path = "/v1/secret/list",
    params(
        ListQuery,
        ("x-tenant-id" = String, Header, description = "Tenant identifier (required)"),
    ),
    responses(
        (status = 200, description = "List of secret paths", body = ListResponseBody),
        (status = 400, description = "Missing X-Tenant-Id header or invalid prefix"),
        (status = 403, description = "Authorization denied by policy-engine"),
        (status = 500, description = "The secret store failed"),
    ),
    tag = "secrets"
)]
#[instrument(skip(state, headers), fields(tenant_id, prefix))]
pub async fn list_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);

    let prefix = match query.prefix {
        Some(ref p) if !p.is_empty() => match normalize_and_validate(p) {
            Ok(normalized) => normalized,
            Err(e) => return vault_err_to_response(e),
        },
        _ => String::new(),
    };

    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    tracing::Span::current().record("prefix", &prefix.as_str());
    info!("http list_secrets");

    // Authorize the list operation before touching the store.
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "list", "secret/list")
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.list",
                &prefix,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    // A store error fails the request. It used to be swallowed, so a failed
    // list answered 200 with no secrets. Environment and tags come from the
    // same read: one query, so one failure point.
    let listed = state.store.list(&tenant_id, &prefix).await;
    let mut labelled = match listed {
        Ok(l) => l,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.list",
                    &prefix,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    let env_filter = query
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_uppercase());
    let tag_filter = query
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    labelled.sort_by(|a, b| a.path.cmp(&b.path));
    let mut secrets = Vec::new();
    let mut filtered_paths = Vec::new();
    for ListedSecret {
        path,
        environment,
        tags,
    } in labelled
    {
        let environment = environment.to_string();
        if let Some(ref want) = env_filter {
            if environment.to_uppercase() != *want {
                continue;
            }
        }
        if let Some(ref want_tag) = tag_filter {
            if !tags.iter().any(|t| t.eq_ignore_ascii_case(want_tag)) {
                continue;
            }
        }
        filtered_paths.push(path.clone());
        secrets.push(ListSecretItem {
            path,
            environment,
            tags,
        });
    }

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.list",
            &prefix,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    (
        StatusCode::OK,
        Json(ListResponseBody {
            paths: filtered_paths,
            secrets,
        }),
    )
        .into_response()
}

// ─── Lifecycle request/response bodies ───────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct InitiateRotationBody {
    /// Base64-encoded plaintext for the new (pending) version.
    pub data: String,
    /// Held to the same rules as a rotation schedule's webhook URL.
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Rotation confirmation timeout in seconds (default 86400 = 24 h), within
    /// [`ROTATION_TIMEOUT_SECS`].
    #[serde(default)]
    pub timeout_secs: Option<i32>,
}

/// How long a rotation may wait for its confirmation. A pending rotation
/// refuses every write to its secret, in every region, until it is confirmed
/// or expires, so the window is bounded: a minute at least, a week at most
/// (long enough for a manual confirmation over a weekend). Migration 047
/// clamps to the same range.
pub const ROTATION_TIMEOUT_SECS: std::ops::RangeInclusive<i32> = 60..=7 * 86_400;

fn check_rotation_timeout(timeout_secs: Option<i32>) -> Result<(), VaultError> {
    match timeout_secs {
        Some(t) if !ROTATION_TIMEOUT_SECS.contains(&t) => Err(VaultError::ValidationError {
            field: "timeout_secs".into(),
            reason: format!(
                "must be between {} and {} seconds",
                ROTATION_TIMEOUT_SECS.start(),
                ROTATION_TIMEOUT_SECS.end()
            ),
        }),
        _ => Ok(()),
    }
}

#[derive(Debug, Serialize)]
pub struct InitiateRotationResponse {
    pub rotation_id: String,
    pub new_version: u32,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmRotationBody {
    pub rotation_id: String,
}

#[derive(Debug, Serialize)]
pub struct ConfirmRotationResponse {
    pub old_version: u32,
    pub new_version: u32,
    pub grace_ends_at: String,
}

#[derive(Debug, Deserialize)]
pub struct RollbackBody {
    pub target_version: u32,
    /// As on a write. Absent, the version current when the old value is read.
    pub cas: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct RollbackResponse {
    pub new_version: u32,
}

#[derive(Debug, Serialize)]
pub struct VersionMetaItem {
    pub version: u32,
    pub status: String,
    pub created_by: Option<String>,
    pub created_at: String,
    pub deleted_at: Option<String>,
    pub deprecated_at: Option<String>,
    pub revoked_at: Option<String>,
    pub destroyed: bool,
}

#[derive(Debug, Serialize)]
pub struct ListVersionsResponse {
    pub versions: Vec<VersionMetaItem>,
}

// ─── Lifecycle handlers ───────────────────────────────────────────────────────

/// POST /v1/secret/rotate/*path
///
/// Initiate a two-phase rotation. Encrypts the supplied plaintext and stores
/// it as a `pending` version. Returns `rotation_id` and `new_version`.
/// The calling application must later confirm via POST /v1/secret/confirm/*path.
#[instrument(skip(state, headers, body), fields(path, tenant_id))]
pub async fn initiate_rotation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<InitiateRotationBody>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);
    // A deleted tenant may not change its secrets.
    if let Err(resp) = validate_secret_environment(&state, &tenant_id, None).await {
        return resp.into_response();
    }

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());
    info!("http initiate_rotation");

    if let Err(e) = check_rotation_timeout(body.timeout_secs) {
        return vault_err_to_response(e);
    }
    if let Some(Err(e)) = body.webhook_url.as_deref().map(check_webhook) {
        return vault_err_to_response(e);
    }

    let resource = format!("secret/data/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "write", &resource)
        .await
    {
        state
            .audit_client
            .emit(
                &tenant_id,
                &principal_id,
                "secret.rotation.initiate",
                &normalized_path,
                "failure",
                &e.to_string(),
                "",
                &client_ip,
            )
            .await;
        return vault_err_to_response(e);
    }

    let plaintext = match base64_decode(&body.data) {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    code: "validation_error",
                    message: "data field must be valid base64".into(),
                }),
            )
                .into_response();
        }
    };

    let aad = format!("{}:{}", tenant_id, normalized_path).into_bytes();
    let mut crypto_client = crypto_proto::crypto_service_client::CryptoServiceClient::new(
        wslvault_core::grpc_auth::authed(state.crypto_channel.clone()),
    );

    let encrypt_resp = match crypto_client
        .encrypt(crypto_proto::EncryptRequest {
            tenant_id: tenant_id.clone(),
            plaintext,
            aad,
        })
        .await
    {
        Ok(r) => r.into_inner(),
        Err(e) => {
            error!(error = %e, "crypto-service encrypt failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiError {
                    code: "encryption_failed",
                    message: format!("encryption failed: {}", e),
                }),
            )
                .into_response();
        }
    };

    let (rotation_id, new_version) = match state
        .store
        .initiate_rotation(
            &tenant_id,
            &normalized_path,
            encrypt_resp.ciphertext_b64,
            encrypt_resp.dek_id,
            &principal_id,
            body.webhook_url.as_deref(),
            body.timeout_secs,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.rotation.initiate",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.rotation.initiate",
            &normalized_path,
            "success",
            &rotation_id,
            "",
            &client_ip,
        )
        .await;

    (
        StatusCode::OK,
        Json(InitiateRotationResponse {
            rotation_id,
            new_version,
        }),
    )
        .into_response()
}

/// POST /v1/secret/confirm/*path
///
/// Confirm a pending rotation: activates the new version and deprecates the old.
/// The `rotation_id` returned by initiate_rotation must be included in the body.
#[instrument(skip(state, headers, body), fields(path, tenant_id))]
pub async fn confirm_rotation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<ConfirmRotationBody>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);
    // A deleted tenant may not change its secrets.
    if let Err(resp) = validate_secret_environment(&state, &tenant_id, None).await {
        return resp.into_response();
    }

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    let resource = format!("secret/data/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "write", &resource)
        .await
    {
        return vault_err_to_response(e);
    }

    // The tenant is passed through, not just authorised against. Previously the
    // authorize() call above was the only thing that looked at `tenant_id` on
    // this path: the rotation id then went to the backend unqualified, and
    // `shared.vault_confirm_rotation` resolves it by id alone — so a caller with
    // write permission in their own tenant could confirm a rotation belonging to
    // another one.
    let (old_version, new_version, grace_ends_at) = match state
        .store
        .confirm_rotation(
            &tenant_id,
            &normalized_path,
            &body.rotation_id,
            &principal_id,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.rotation.confirm",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.rotation.confirm",
            &normalized_path,
            "success",
            &body.rotation_id,
            "",
            &client_ip,
        )
        .await;

    (
        StatusCode::OK,
        Json(ConfirmRotationResponse {
            old_version,
            new_version,
            grace_ends_at: grace_ends_at.to_rfc3339(),
        }),
    )
        .into_response()
}

/// POST /v1/secret/rollback/*path
///
/// Roll back to a specific previous version: write its value again as a new
/// version, as a write would (needs read and write on `secret/data/<path>`).
/// A soft-deleted or destroyed version is refused; `cas` is checked as on a
/// write, and defaults to the version that was current when the old value
/// was read.
#[instrument(skip(state, headers, body), fields(path, tenant_id))]
pub async fn rollback_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<RollbackBody>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);
    // A deleted tenant may not change its secrets.
    if let Err(resp) = validate_secret_environment(&state, &tenant_id, None).await {
        return resp.into_response();
    }

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    // A rollback makes an old value current again, so it needs read as well
    // as write on the secret's data, as Vault's does: write alone would let a
    // token make current a value it never knew. (It asked for `rollback`,
    // which no policy can grant, and was refused for every caller.)
    //
    // The old value is decrypted and written again through the write path: a
    // fresh ciphertext (two live versions sharing one are named to peers by
    // no hash, so a destroy of a legacy one could miss them), the tenant's
    // quota, pruning, the replication event, and the secret's labels and
    // metadata left as they are. The CAS is the caller's, or else the current
    // version read with the old value: a write landing in between is not
    // silently replaced.
    let resource = format!("secret/data/{}", normalized_path);
    let rolled_back = async {
        let policy = &state.policy_client;
        policy
            .authorize(&tenant_id, &principal_id, &policies, "read", &resource)
            .await?;
        policy
            .authorize(&tenant_id, &principal_id, &policies, "write", &resource)
            .await?;
        let (target, current) = state
            .store
            .rollback_source(&tenant_id, &normalized_path, body.target_version)
            .await?;
        let aad = format!("{}:{}", tenant_id, normalized_path).into_bytes();
        let mut crypto = crypto_proto::crypto_service_client::CryptoServiceClient::new(
            wslvault_core::grpc_auth::authed(state.crypto_channel.clone()),
        );
        let plaintext = crypto
            .decrypt(crypto_proto::DecryptRequest {
                tenant_id: tenant_id.clone(),
                ciphertext_b64: format!("{}:{}", target.dek_id, target.ciphertext),
                aad: aad.clone(),
            })
            .await
            .map_err(|e| {
                error!(error = %e, "crypto-service decrypt failed");
                VaultError::DecryptionFailed
            })?
            .into_inner()
            .plaintext;
        let sealed = crypto
            .encrypt(crypto_proto::EncryptRequest {
                tenant_id: tenant_id.clone(),
                plaintext,
                aad,
            })
            .await
            .map_err(|e| {
                error!(error = %e, "crypto-service encrypt failed");
                VaultError::EncryptionFailed {
                    reason: e.to_string(),
                }
            })?
            .into_inner();
        let (_, version) = state
            .store
            .put(
                &tenant_id,
                &normalized_path,
                sealed.ciphertext_b64,
                sealed.dek_id,
                Some(body.cas.unwrap_or(current)),
                Default::default(),
                None,
            )
            .await?;
        Ok::<_, VaultError>(version)
    }
    .await;
    let new_version = match rolled_back {
        Ok(v) => v,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.rollback",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.rollback",
            &normalized_path,
            "success",
            &format!("target={} new={}", body.target_version, new_version),
            "",
            &client_ip,
        )
        .await;

    (StatusCode::OK, Json(RollbackResponse { new_version })).into_response()
}

/// GET /v1/secret/versions/*path
///
/// List version metadata for a secret (no ciphertext). Admin and power_admin
/// can see all versions; developer-level callers receive only the current version.
#[instrument(skip(state, headers), fields(path, tenant_id))]
pub async fn list_versions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let wslvault_core::auth::Identity {
        tenant_id,
        principal_id,
        policies,
        superuser,
        ..
    } = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    // A superuser may name the tenant it is acting on; everyone else operates
    // on their own. `crossed` is true only when a superuser reached outside
    // their home tenant, which is audited below rather than passing as routine.
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(
        &wslvault_core::auth::Identity {
            tenant_id: tenant_id.clone(),
            principal_id: principal_id.clone(),
            policies: policies.clone(),
            expires_at: None,
            superuser,
        },
        &headers,
    );
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };

    let resource = format!("secret/metadata/{}", normalized_path);
    if let Err(e) = state
        .policy_client
        .authorize(&tenant_id, &principal_id, &policies, "read", &resource)
        .await
    {
        return vault_err_to_response(e);
    }

    let versions = match state
        .store
        .list_versions(&tenant_id, &normalized_path)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            state
                .audit_client
                .emit(
                    &tenant_id,
                    &principal_id,
                    "secret.versions.list",
                    &normalized_path,
                    "failure",
                    &e.to_string(),
                    "",
                    &client_ip,
                )
                .await;
            return vault_err_to_response(e);
        }
    };

    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            "secret.versions.list",
            &normalized_path,
            "success",
            "",
            "",
            &client_ip,
        )
        .await;

    let items = versions
        .into_iter()
        .map(|v| VersionMetaItem {
            version: v.version,
            status: v.status.as_str().to_string(),
            created_by: v.created_by,
            created_at: v.created_at.to_rfc3339(),
            deleted_at: v.deleted_at.map(|t| t.to_rfc3339()),
            deprecated_at: v.deprecated_at.map(|t| t.to_rfc3339()),
            revoked_at: v.revoked_at.map(|t| t.to_rfc3339()),
            destroyed: v.destroyed,
        })
        .collect();

    (
        StatusCode::OK,
        Json(ListVersionsResponse { versions: items }),
    )
        .into_response()
}

// ─── Rotation schedule ───────────────────────────────────────────────────────

/// How often a scheduled secret must be rotated: an hour at least, ten years
/// at most (the lease-manager's renotify interval has the same ceiling).
pub const ROTATION_INTERVAL_SECS: std::ops::RangeInclusive<i64> = 3600..=10 * 365 * 86_400;

#[derive(Debug, Deserialize)]
pub struct RotationScheduleBody {
    /// How often the secret must be rotated, within [`ROTATION_INTERVAL_SECS`].
    pub interval_seconds: i64,
    /// Where the lease-manager POSTs the reminder once the secret is due:
    /// https on port 443 to a public host, with no user name or password
    /// (`wslvault_core::webhook::check_webhook_url`).
    pub webhook_url: String,
}

#[derive(Debug, Serialize)]
pub struct RotationScheduleResponse {
    pub path: String,
    /// ROTATION_REQUIRED while a schedule is set.
    pub secret_type: String,
    pub interval_seconds: Option<i64>,
    pub webhook_url: Option<String>,
    /// When the reminder is due; an interval after each confirmed rotation.
    pub next_rotation_at: Option<String>,
    pub last_rotated_at: Option<String>,
}

/// Check a schedule; returns its interval as stored.
fn check_rotation_schedule(body: &RotationScheduleBody) -> Result<i32, VaultError> {
    if !ROTATION_INTERVAL_SECS.contains(&body.interval_seconds) {
        return Err(VaultError::ValidationError {
            field: "interval_seconds".into(),
            reason: format!(
                "must be between {} and {} seconds",
                ROTATION_INTERVAL_SECS.start(),
                ROTATION_INTERVAL_SECS.end()
            ),
        });
    }
    check_webhook(&body.webhook_url)?;
    Ok(body.interval_seconds as i32)
}

/// A webhook URL a tenant gives: https on 443 to a public host
/// (`wslvault_core::webhook`).
fn check_webhook(url: &str) -> Result<(), VaultError> {
    wslvault_core::webhook::check_webhook_url(url)
        .map(drop)
        .map_err(|reason| VaultError::ValidationError {
            field: "webhook_url".into(),
            reason,
        })
}

enum ScheduleRequest {
    Read,
    Set(RotationScheduleBody),
    Clear,
}

/// GET /v1/secret/rotation-schedule/*path
pub async fn get_rotation_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    rotation_schedule(state, headers, path, ScheduleRequest::Read).await
}

/// PUT /v1/secret/rotation-schedule/*path with `{interval_seconds, webhook_url}`
pub async fn put_rotation_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(body): Json<RotationScheduleBody>,
) -> Response {
    rotation_schedule(state, headers, path, ScheduleRequest::Set(body)).await
}

/// DELETE /v1/secret/rotation-schedule/*path
pub async fn delete_rotation_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Response {
    rotation_schedule(state, headers, path, ScheduleRequest::Clear).await
}

/// Read, set or clear a secret's rotation schedule: when the lease-manager
/// reminds its webhook to rotate it. See `secret_store::set_rotation_schedule`
/// for what setting and clearing do.
///
/// Authorised against the secret's metadata, as `GET /v1/secret/metadata` and
/// the version list are: `read` to see the schedule, `write` to set or clear
/// it. A schedule touches no value, so it needs no access to the value; Vault
/// likewise asks for metadata access to change a KV secret's metadata.
#[instrument(skip(state, headers, request), fields(path, tenant_id))]
async fn rotation_schedule(
    state: AppState,
    headers: HeaderMap,
    path: String,
    request: ScheduleRequest,
) -> Response {
    let identity = match authenticate(&headers).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let principal_id = identity.principal_id.clone();
    let (tenant_id, crossed_tenant) = wslvault_core::auth::act_as_tenant(&identity, &headers);
    if crossed_tenant {
        warn!(
            principal_id = %principal_id,
            acting_on = %tenant_id,
            "SUPERUSER acting on another tenant"
        );
    }
    let client_ip = extract_client_ip(&headers);
    let (action, event) = match request {
        ScheduleRequest::Read => ("read", "secret.rotation_schedule.read"),
        ScheduleRequest::Set(_) => ("write", "secret.rotation_schedule.set"),
        ScheduleRequest::Clear => ("write", "secret.rotation_schedule.clear"),
    };
    // A deleted tenant may not change its secrets.
    if action == "write" {
        if let Err(resp) = validate_secret_environment(&state, &tenant_id, None).await {
            return resp.into_response();
        }
    }

    let normalized_path = match normalize_and_validate(&path) {
        Ok(p) => p,
        Err(e) => return vault_err_to_response(e),
    };
    tracing::Span::current().record("path", &normalized_path.as_str());
    tracing::Span::current().record("tenant_id", &tenant_id.as_str());

    // Authorised, then checked: a refused caller learns nothing of the rules.
    let resource = format!("secret/metadata/{}", normalized_path);
    let result = match state
        .policy_client
        .authorize(
            &tenant_id,
            &principal_id,
            &identity.policies,
            action,
            &resource,
        )
        .await
    {
        Err(e) => Err(e),
        Ok(()) => match &request {
            ScheduleRequest::Read => {
                state
                    .store
                    .rotation_schedule(&tenant_id, &normalized_path)
                    .await
            }
            ScheduleRequest::Set(body) => match check_rotation_schedule(body) {
                Ok(interval) => {
                    state
                        .store
                        .set_rotation_schedule(
                            &tenant_id,
                            &normalized_path,
                            Some((interval, body.webhook_url.as_str())),
                        )
                        .await
                }
                Err(e) => Err(e),
            },
            ScheduleRequest::Clear => {
                state
                    .store
                    .set_rotation_schedule(&tenant_id, &normalized_path, None)
                    .await
            }
        },
    };
    let (outcome, detail) = match (&result, &request) {
        (Err(e), _) => ("failure", e.to_string()),
        (Ok(_), ScheduleRequest::Set(body)) => (
            "success",
            format!("interval_seconds={}", body.interval_seconds),
        ),
        (Ok(_), _) => ("success", String::new()),
    };
    state
        .audit_client
        .emit(
            &tenant_id,
            &principal_id,
            event,
            &normalized_path,
            outcome,
            &detail,
            "",
            &client_ip,
        )
        .await;
    let meta = match result {
        Ok(m) => m,
        Err(e) => return vault_err_to_response(e),
    };

    (
        StatusCode::OK,
        Json(RotationScheduleResponse {
            path: meta.path,
            secret_type: meta.secret_type.as_str().to_string(),
            interval_seconds: meta.rotation_policy.rotation_interval_seconds,
            webhook_url: meta.rotation_policy.webhook_url,
            next_rotation_at: meta.next_rotation_at.map(|t| t.to_rfc3339()),
            last_rotated_at: meta.last_rotated_at.map(|t| t.to_rfc3339()),
        }),
    )
        .into_response()
}

// ─── Router factory ───────────────────────────────────────────────────────────

/// Build the axum `Router` for the REST API.
///
/// Mounts the Swagger UI at `/swagger-ui` (JSON schema at
/// `/api-docs/openapi.json`) so operators can explore and test the API
/// interactively without external tooling.
///
/// Pass the router into the axum `Server` alongside the health router.
pub fn build_router(
    store: Arc<dyn SecretStoreBackend>,
    crypto_endpoint: String,
    audit_client: AuditClient,
    policy_client: PolicyClient,
    lease_client: LeaseClient,
    tenant_pool: Option<wslvault_storage::pool::DbPool>,
) -> Router {
    use utoipa::OpenApi as _;
    use utoipa_swagger_ui::SwaggerUi;

    let app_state = AppState {
        store,
        crypto_channel: wslvault_core::grpc_channel::lazy_channel(&crypto_endpoint)
            .unwrap_or_else(|e| panic!("crypto-service endpoint is unusable: {e}")),
        audit_client,
        policy_client,
        lease_client,
        tenant_pool,
    };

    Router::new()
        .route("/v1/secret/data/*path", get(get_secret).post(put_secret))
        .route("/v1/secret/delete/*path", post(delete_secret))
        .route("/v1/secret/destroy/*path", post(destroy_secret))
        .route("/v1/secret/metadata/*path", get(get_metadata))
        .route("/v1/secret/list", get(list_secrets))
        .route("/v1/secret/rotate/*path", post(initiate_rotation))
        .route("/v1/secret/confirm/*path", post(confirm_rotation))
        .route("/v1/secret/rollback/*path", post(rollback_secret))
        .route("/v1/secret/versions/*path", get(list_versions))
        .route(
            "/v1/secret/rotation-schedule/*path",
            get(get_rotation_schedule)
                .put(put_rotation_schedule)
                .delete(delete_rotation_schedule),
        )
        // HashiCorp Vault KV v2-compatible surface (mount: /v1/kv/...), so
        // Vault clients — notably the External Secrets Operator — work against
        // wslvault unchanged. Merged here, INSIDE the gateway-auth layer below,
        // so it inherits exactly the same origin protection as the native API.
        .merge(crate::kv2::routes())
        .with_state(app_state)
        // Authentication first: no request reaches a handler — or even a body
        // extractor — without a resolvable identity.
        .layer(axum::middleware::from_fn(require_authenticated))
        // Defence in depth on top of that. Note this check is DISABLED when
        // VAULT_GATEWAY_SECRET is unset, which is the case in every
        // chart-rendered deployment today, so it must never be the only guard.
        .layer(axum::middleware::from_fn_with_state(
            wslvault_core::middleware::GatewayAuth::from_env(),
            wslvault_core::middleware::require_gateway_auth,
        ))
        // Audit records' client address: the peer, or what a trusted proxy
        // forwarded, never a header the caller chose.
        .layer(axum::middleware::from_fn_with_state(
            wslvault_core::client_ip::TrustedProxies::from_env(),
            wslvault_core::client_ip::set_client_ip,
        ))
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
}

// ─── Base64 helpers ───────────────────────────────────────────────────────────

/// Encode bytes to a standard base64 string.
///
/// Uses the standard (padded) alphabet from base64 v0.22.
fn base64_encode(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Decode a standard base64 string to bytes.
fn base64_decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
// ENV_LOCK is deliberately held across `.await`: it serialises mutation of the
// process-wide VAULT_TRUST_GATEWAY_HEADERS var for the whole body of each test,
// which is exactly the window the awaited request reads it in. An async mutex
// would not help — these tests must exclude each other, not yield. Same
// reasoning and same allow as crypto-service/src/root_key.rs.
#[allow(clippy::await_holding_lock)]
mod auth_tests {
    //! Router-level proof that the native `/v1/secret/*` mount cannot be
    //! reached without a credential.
    //!
    //! These exercise the real router — the same `build_router` the binary
    //! serves — rather than the extractor in isolation, because the defect
    //! being pinned was precisely that the router had no authenticating layer
    //! and each handler trusted whatever headers arrived.

    use super::*;
    use crate::audit_client::AuditClient;
    use crate::kv_store::KvStore;
    use crate::lease_client::LeaseClient;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// `VAULT_TRUST_GATEWAY_HEADERS` is process-global; serialise the tests
    /// that depend on its value.
    pub(super) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn test_router() -> Router {
        build_router(
            KvStore::new(),
            "http://127.0.0.1:1".to_string(),
            AuditClient::new("http://127.0.0.1:1".to_string()),
            PolicyClient::new("http://127.0.0.1:1".to_string()),
            LeaseClient::new("http://127.0.0.1:1".to_string()),
            None,
        )
    }

    async fn status_for(req: Request<Body>) -> StatusCode {
        test_router()
            .oneshot(req)
            .await
            .expect("router should respond")
            .status()
    }

    fn get(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut b = Request::builder().uri(uri).method("GET");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Body::empty()).unwrap()
    }

    /// The exploit this whole change exists to close: no credential at all,
    /// just an asserted tenant and an asserted policy set.
    #[tokio::test]
    async fn forged_identity_headers_are_rejected() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");

        let status = status_for(get(
            "/v1/secret/data/prod/db",
            &[("x-tenant-id", "victim-tenant"), ("x-policies", "admin")],
        ))
        .await;

        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "asserting a tenant and a policy set must not authenticate"
        );
    }

    /// The `X-Vault-*` spelling is the same assertion in different clothes.
    #[tokio::test]
    async fn forged_vault_spelling_headers_are_rejected() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");

        let status = status_for(get(
            "/v1/secret/data/prod/db",
            &[
                ("x-vault-tenant-id", "victim-tenant"),
                ("x-vault-policies", "admin"),
            ],
        ))
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// No headers at all is likewise 401, not 400 "missing header".
    #[tokio::test]
    async fn unauthenticated_request_is_rejected() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");

        assert_eq!(
            status_for(get("/v1/secret/data/prod/db", &[])).await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// Every mutating route is covered too — a write or a destroy must not be
    /// reachable on forged headers either.
    #[tokio::test]
    async fn every_native_route_requires_authentication() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");

        let forged = [("x-tenant-id", "victim"), ("x-policies", "admin")];

        for (method, uri) in [
            ("GET", "/v1/secret/data/a/b"),
            ("POST", "/v1/secret/data/a/b"),
            ("POST", "/v1/secret/delete/a/b"),
            ("POST", "/v1/secret/destroy/a/b"),
            ("GET", "/v1/secret/metadata/a/b"),
            ("GET", "/v1/secret/list"),
            ("POST", "/v1/secret/rotate/a/b"),
            ("POST", "/v1/secret/confirm/a/b"),
            ("POST", "/v1/secret/rollback/a/b"),
            ("GET", "/v1/secret/versions/a/b"),
            ("GET", "/v1/secret/rotation-schedule/a/b"),
            ("PUT", "/v1/secret/rotation-schedule/a/b"),
            ("DELETE", "/v1/secret/rotation-schedule/a/b"),
        ] {
            let mut b = Request::builder().uri(uri).method(method);
            for (k, v) in forged {
                b = b.header(k, v);
            }
            // Mutating routes parse a JSON body; send a valid empty object so a
            // 401 cannot be confused with a 400/415 from body rejection.
            let req = b
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();

            assert_eq!(
                status_for(req).await,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} must reject forged identity headers"
            );
        }
    }

    /// The gateway contract still works when an operator explicitly opts in,
    /// so this change does not silently break a correctly-fronted deployment.
    #[tokio::test]
    async fn gateway_contract_still_works_when_enabled() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");

        let status = status_for(get(
            "/v1/secret/data/prod/db",
            &[("x-tenant-id", "acme"), ("x-policies", "reader")],
        ))
        .await;

        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");

        assert_ne!(
            status,
            StatusCode::UNAUTHORIZED,
            "with the flag on, the gateway header contract must still authenticate"
        );
    }

    /// An authenticated request to `revoke-self`: the trusted-gateway contract
    /// gets it past `require_authenticated`, so the status reflects routing
    /// and the handler rather than the auth layer (which answers 401 to any
    /// method, and so cannot tell a missing route from a missing credential).
    async fn revoke_self_status(method: &str) -> StatusCode {
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let req = Request::builder()
            .uri("/v1/auth/token/revoke-self")
            .method(method)
            .header("x-tenant-id", "acme")
            .header("x-policies", "reader")
            .body(Body::empty())
            .unwrap();
        let status = status_for(req).await;
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        status
    }

    /// The HashiCorp Vault Go client — and so the External Secrets Operator —
    /// revokes with `PUT /v1/auth/token/revoke-self`. A POST-only route
    /// answered it with 405 on every reconcile.
    #[tokio::test]
    async fn revoke_self_accepts_put_and_post() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Both reach the handler, which refuses because there is no client
        // token to revoke (identity came from gateway headers).
        assert_eq!(revoke_self_status("PUT").await, StatusCode::BAD_REQUEST);
        assert_eq!(revoke_self_status("POST").await, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn revoke_self_rejects_get() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            revoke_self_status("GET").await,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    /// Vault's KV v2 writes with POST or PUT, and the HashiCorp Go client's
    /// `Logical().Write("kv/data/…")` sends PUT. A POST-only route answered
    /// it with 405.
    #[tokio::test]
    async fn kv2_write_accepts_put_and_post() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let mut statuses = Vec::new();
        for method in ["PUT", "POST"] {
            let req = Request::builder()
                .uri("/v1/kv/data/a/b")
                .method(method)
                .header("x-tenant-id", "acme")
                .header("x-policies", "reader")
                .header("content-type", "application/json")
                // Empty data: the write handler refuses it before any
                // network call, so 400 proves the request reached it.
                .body(Body::from(r#"{"data":{}}"#))
                .unwrap();
            statuses.push(status_for(req).await);
        }
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        assert_eq!(statuses, [StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST]);
    }
}

#[cfg(test)]
// Holds the shared env lock across `.await`, as `auth_tests` does.
#[allow(clippy::await_holding_lock)]
mod client_ip_tests {
    //! The client address audit-service receives, through the real router.

    use super::*;
    use crate::audit_client::audit_proto::audit_service_server::{
        AuditService, AuditServiceServer,
    };
    use crate::audit_client::audit_proto::*;
    use crate::audit_client::AuditClient;
    use crate::kv_store::KvStore;
    use crate::lease_client::LeaseClient;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tower::ServiceExt;

    /// An audit-service that hands over each record's client_ip.
    struct Capture(mpsc::UnboundedSender<String>);

    #[tonic::async_trait]
    impl AuditService for Capture {
        async fn emit_event(
            &self,
            req: tonic::Request<EmitEventRequest>,
        ) -> Result<tonic::Response<EmitEventResponse>, tonic::Status> {
            let _ = self.0.send(req.into_inner().client_ip);
            Ok(tonic::Response::new(EmitEventResponse::default()))
        }
        async fn query_events(
            &self,
            _: tonic::Request<QueryEventsRequest>,
        ) -> Result<tonic::Response<QueryEventsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("test"))
        }
    }

    /// Where a request comes from.
    enum Peer {
        /// Handed to the router with this connect info.
        At(&'static str),
        /// Handed to the router without connect info.
        Unknown,
        /// Sent over TCP from 127.0.0.1 to the router as `server::serve`
        /// serves it.
        Served,
    }

    /// The client_ip of the audit record for one read of `uri`, sent from
    /// `peer` with `headers`, while `VAULT_TRUSTED_PROXIES` is `trusted`. The
    /// policy-engine is unreachable, so the read is refused and audited before
    /// any other dependency is used.
    async fn recorded_ip(uri: &str, trusted: &str, peer: Peer, headers: &[(&str, &str)]) -> String {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(AuditServiceServer::new(Capture(tx)))
                .serve_with_incoming(incoming),
        );

        let _g = super::auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        std::env::set_var(wslvault_core::client_ip::TRUSTED_PROXIES_ENV, trusted);
        let unused = "http://127.0.0.1:1".to_string();
        let router = build_router(
            KvStore::new(),
            unused.clone(),
            AuditClient::new(format!("http://{addr}")),
            PolicyClient::new(unused.clone()),
            LeaseClient::new(unused),
            None,
        );
        std::env::remove_var(wslvault_core::client_ip::TRUSTED_PROXIES_ENV);

        let headers: Vec<_> = [("x-tenant-id", "acme"), ("x-policies", "reader")]
            .iter()
            .chain(headers)
            .collect();
        let status = if let Peer::Served = peer {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(crate::server::serve(listener, router));
            let mut raw = format!("GET {uri} HTTP/1.1\r\nhost: t\r\nconnection: close\r\n");
            for (k, v) in headers {
                raw += &format!("{k}: {v}\r\n");
            }
            let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
            conn.write_all(format!("{raw}\r\n").as_bytes())
                .await
                .unwrap();
            let mut resp = String::new();
            conn.read_to_string(&mut resp).await.unwrap();
            // "HTTP/1.1 503 Service Unavailable ..."
            resp[9..12].parse::<StatusCode>().unwrap()
        } else {
            let mut b = Request::builder().uri(uri);
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            let mut req = b.body(Body::empty()).unwrap();
            if let Peer::At(peer) = peer {
                let peer: std::net::SocketAddr = peer.parse().unwrap();
                req.extensions_mut().insert(ConnectInfo(peer));
            }
            router.oneshot(req).await.unwrap().status()
        };
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        assert!(!status.is_success(), "the read must be refused");

        tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
            .await
            .expect("no audit record arrived")
            .unwrap()
    }

    const SPOOF: [(&str, &str); 2] = [("x-client-ip", "6.6.6.6"), ("x-forwarded-for", "6.6.6.6")];

    /// Both mounts: the native API and the KV v2 one audit separately. The
    /// rotation schedule audits on its own path too.
    const URIS: [&str; 3] = [
        "/v1/secret/data/a",
        "/v1/kv/data/a",
        "/v1/secret/rotation-schedule/a",
    ];

    #[tokio::test]
    async fn with_no_trusted_proxy_the_peer_is_recorded() {
        for uri in URIS {
            let ip = recorded_ip(uri, "", Peer::At("203.0.113.7:4000"), &SPOOF).await;
            assert_eq!(ip, "203.0.113.7", "{uri}");
        }
    }

    #[tokio::test]
    async fn an_untrusted_peer_cannot_forward_an_address() {
        let ip = recorded_ip(
            URIS[0],
            "10.42.16.0/31",
            Peer::At("203.0.113.7:4000"),
            &SPOOF,
        )
        .await;
        assert_eq!(ip, "203.0.113.7");
    }

    /// The trusted hop's own entry is recorded; the client's spoofed entry to
    /// its left, and its X-Client-Ip, are not.
    #[tokio::test]
    async fn the_address_a_trusted_proxy_forwarded_is_recorded() {
        for uri in URIS {
            let ip = recorded_ip(
                uri,
                "10.42.16.0/31",
                Peer::At("10.42.16.1:4000"),
                &[
                    ("x-client-ip", "6.6.6.6"),
                    ("x-forwarded-for", "6.6.6.6, 198.51.100.9"),
                ],
            )
            .await;
            assert_eq!(ip, "198.51.100.9", "{uri}");
        }
    }

    /// Served without connect info, the record has no address rather than
    /// the caller's.
    #[tokio::test]
    async fn without_a_peer_the_callers_header_is_dropped() {
        let ip = recorded_ip(URIS[0], "", Peer::Unknown, &SPOOF).await;
        assert_eq!(ip, "");
    }

    /// Served as `server::run_http` serves it, the TCP peer reaches the audit
    /// record: the caller's X-Client-Ip does not, nor does its X-Forwarded-For
    /// until the peer is a trusted proxy.
    #[tokio::test]
    async fn served_over_tcp_the_socket_peer_is_recorded() {
        for uri in URIS {
            let ip = recorded_ip(uri, "", Peer::Served, &SPOOF).await;
            assert_eq!(ip, "127.0.0.1", "{uri}");
        }
        let ip = recorded_ip(
            URIS[0],
            "127.0.0.1",
            Peer::Served,
            &[
                ("x-client-ip", "6.6.6.6"),
                ("x-forwarded-for", "6.6.6.6, 198.51.100.9"),
            ],
        )
        .await;
        assert_eq!(ip, "198.51.100.9");
    }
}

#[cfg(test)]
mod label_tests {
    #[test]
    fn rotation_timeout_is_bounded() {
        assert!(super::check_rotation_timeout(None).is_ok());
        assert!(super::check_rotation_timeout(Some(60)).is_ok());
        assert!(super::check_rotation_timeout(Some(7 * 86_400)).is_ok());
        for bad in [i32::MIN, -1, 0, 59, 7 * 86_400 + 1, i32::MAX] {
            let err = super::check_rotation_timeout(Some(bad)).unwrap_err();
            assert_eq!(err.http_status(), 400, "{bad}");
        }
    }

    #[tokio::test]
    async fn a_pending_rotation_s_expiry_is_in_the_409() {
        async fn body(err: super::VaultError) -> (u16, serde_json::Value) {
            let resp = super::vault_err_to_response(err);
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice(&bytes).unwrap())
        }
        let expires_at = chrono::DateTime::parse_from_rfc3339("2026-12-17T10:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let (status, json) = body(super::VaultError::RotationPending {
            path: "app/db".into(),
            expires_at,
        })
        .await;
        assert_eq!(status, 409);
        assert_eq!(json["code"], "conflict");
        assert_eq!(json["expires_at"], "2026-12-17T10:00:00+00:00");
        let keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["code", "expires_at", "message"]);

        // Every other error keeps exactly the shape clients parse.
        let (_, json) = body(super::VaultError::CasConflict {
            expected: 1,
            actual: 2,
        })
        .await;
        let keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["code", "message"]);
    }

    use super::write_labels;
    use std::collections::HashMap;
    use wslvault_core::SecretEnvironment;

    /// A value-only update names no labels, so the store keeps the ones the
    /// secret already has.
    #[test]
    fn a_value_only_write_names_no_labels() {
        let (meta, env) = write_labels(&HashMap::new(), None, None).unwrap();
        assert!(meta.is_empty());
        assert_eq!(env, None);
    }

    #[test]
    fn named_labels_are_normalised() {
        let (meta, env) =
            write_labels(&HashMap::new(), Some("prod"), Some(vec![" DB ".into()])).unwrap();
        assert_eq!(env, Some(SecretEnvironment::Prod));
        assert_eq!(meta.get("environment").unwrap(), "PROD");
        assert_eq!(meta.get("tags").unwrap(), "db");
    }

    #[test]
    fn labels_in_metadata_count_as_named() {
        let given = HashMap::from([
            ("environment".to_string(), "test".to_string()),
            ("tags".to_string(), "A,b".to_string()),
            ("owner".to_string(), "billing".to_string()),
        ]);
        let (meta, env) = write_labels(&given, None, None).unwrap();
        assert_eq!(env, Some(SecretEnvironment::Test));
        assert_eq!(meta.get("tags").unwrap(), "a,b");
        assert_eq!(meta.get("owner").unwrap(), "billing");
    }

    #[test]
    fn a_blank_environment_is_not_a_label() {
        let given = HashMap::from([("environment".to_string(), " ".to_string())]);
        let (meta, env) = write_labels(&given, None, None).unwrap();
        assert_eq!(env, None);
        assert!(!meta.contains_key("environment"));
    }

    #[test]
    fn an_unknown_environment_is_refused() {
        assert!(write_labels(&HashMap::new(), Some("staging"), None).is_err());
    }
}

#[cfg(test)]
// Holds the shared env lock across `.await`, as `auth_tests` does.
#[allow(clippy::await_holding_lock)]
mod tenant_guard_tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    /// A pool and a soft-deleted tenant in it. Needs Postgres.
    async fn deleted_tenant() -> Option<(wslvault_storage::pool::DbPool, uuid::Uuid)> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = wslvault_storage::pool::DbPool::connect(&config)
            .await
            .expect("connect");
        let tenant = uuid::Uuid::now_v7();
        // Cross-tenant: the tenant's quota row is row-level secured, so the
        // app role cannot create it unscoped.
        let mut scope = pool
            .begin_cross_tenant("test: create tenant")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.tenants
                 (id, slug, display_name, tier, root_key_id, tenant_kind,
                  allowed_environments, default_environment, deleted_at)
             VALUES ($1, $2, 'deleted', 'shared', 'test', 'project',
                     ARRAY['INT'], 'INT', now())",
        )
        .bind(tenant)
        .bind(format!("deleted-{tenant}"))
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        Some((pool, tenant))
    }

    /// A deleted tenant cannot write, even when the write names no environment:
    /// the environment check is also the deleted-tenant guard.
    #[tokio::test]
    async fn a_deleted_tenant_cannot_write_without_naming_an_environment() {
        let Some((pool, tenant)) = deleted_tenant().await else {
            return;
        };
        let unused = "http://127.0.0.1:1".to_string();
        let state = super::AppState {
            store: crate::kv_store::KvStore::new(),
            crypto_channel: wslvault_core::grpc_channel::lazy_channel(&unused).unwrap(),
            audit_client: crate::audit_client::AuditClient::new(unused.clone()),
            policy_client: crate::policy_client::PolicyClient::new(unused.clone()),
            lease_client: crate::lease_client::LeaseClient::new(unused),
            tenant_pool: Some(pool),
        };
        let refused = super::validate_secret_environment(&state, &tenant.to_string(), None)
            .await
            .unwrap_err();
        assert_eq!(refused.0, StatusCode::FORBIDDEN);
    }

    /// A deleted tenant's still-valid token cannot change its secrets through
    /// the routes that skipped the guard: rotate then confirm wrote a new
    /// current version, and KV v2 write. Nor its rotation schedules. The guard runs before the policy
    /// check, so the unreachable policy-engine here would answer without it.
    #[tokio::test]
    async fn a_deleted_tenant_cannot_rotate_roll_back_or_delete() {
        let Some((pool, tenant)) = deleted_tenant().await else {
            return;
        };
        let _g = super::auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let unused = "http://127.0.0.1:1".to_string();
        let mut answers = Vec::new();
        for (method, uri, body) in [
            ("POST", "/v1/secret/rotate/a/b", r#"{"data":"eA=="}"#),
            ("POST", "/v1/secret/confirm/a/b", r#"{"rotation_id":"r"}"#),
            ("POST", "/v1/secret/rollback/a/b", r#"{"target_version":1}"#),
            ("POST", "/v1/secret/delete/a/b", "{}"),
            ("POST", "/v1/secret/destroy/a/b", "{}"),
            ("POST", "/v1/kv/data/a/b", r#"{"data":{"k":"v"}}"#),
            (
                "PUT",
                "/v1/secret/rotation-schedule/a/b",
                r#"{"interval_seconds":3600,"webhook_url":"https://example.com"}"#,
            ),
            ("DELETE", "/v1/secret/rotation-schedule/a/b", "{}"),
        ] {
            let router = super::build_router(
                crate::kv_store::KvStore::new(),
                unused.clone(),
                crate::audit_client::AuditClient::new(unused.clone()),
                crate::policy_client::PolicyClient::new(unused.clone()),
                crate::lease_client::LeaseClient::new(unused.clone()),
                Some(pool.clone()),
            );
            let req = Request::builder()
                .uri(uri)
                .method(method)
                .header("x-tenant-id", tenant.to_string())
                .header("x-policies", "default")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            answers.push((uri, status, String::from_utf8_lossy(&body).into_owned()));
        }
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        // KV v2 answers a policy refusal with 403 too, so check the reason.
        for (uri, status, body) in answers {
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
            assert!(
                body.contains("this tenant has been deleted"),
                "{uri}: {body}"
            );
        }
    }
}

#[cfg(test)]
// Holds the shared env lock across `.await`, as `auth_tests` does.
#[allow(clippy::await_holding_lock)]
mod rotation_schedule_tests {
    use super::*;
    use crate::kv_store::KvStore;
    use crate::policy_client::tests::{serve, Answer};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use wslvault_storage::pool::DbPool;

    #[test]
    fn the_interval_is_bounded() {
        let check = |interval_seconds| {
            check_rotation_schedule(&RotationScheduleBody {
                interval_seconds,
                webhook_url: "https://example.com/hook".into(),
            })
        };
        assert_eq!(check(3600).unwrap(), 3600);
        assert_eq!(check(315_360_000).unwrap(), 315_360_000);
        for bad in [i64::MIN, -1, 0, 3599, 315_360_001, i64::from(i32::MAX) + 1] {
            assert_eq!(check(bad).unwrap_err().http_status(), 400, "{bad}");
        }
    }

    /// The router, trusting the gateway headers so a test names its tenant,
    /// with a policy-engine that gives `answer`.
    async fn router(
        store: Arc<dyn SecretStoreBackend>,
        answer: Answer,
        pool: Option<DbPool>,
    ) -> (Router, crate::policy_client::tests::Calls) {
        let (policy_url, calls) = serve(answer, None).await;
        let unused = "http://127.0.0.1:1".to_string();
        let router = build_router(
            store,
            unused.clone(),
            AuditClient::new(unused.clone()),
            PolicyClient::new(policy_url),
            LeaseClient::new(unused),
            pool,
        );
        (router, calls)
    }

    /// The schedule of `path`, as `tenant` (through the gateway headers).
    async fn call(
        router: &Router,
        method: &str,
        path: &str,
        tenant: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let headers = [
            ("x-tenant-id", tenant),
            ("x-principal-id", "tester"),
            ("x-policies", "default"),
        ];
        let uri = format!("/v1/secret/rotation-schedule/{path}");
        send(router, method, &uri, &headers, body).await
    }

    async fn send(
        router: &Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .uri(uri)
            .method(method)
            .header("content-type", "application/json");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req
            .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn schedule(interval_seconds: i64, webhook_url: &str) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "interval_seconds": interval_seconds,
            "webhook_url": webhook_url,
        }))
    }

    /// Reading asks for read, and setting or clearing for write, on the
    /// secret's metadata, in the caller's own tenant. A refusal stops there.
    #[tokio::test]
    async fn the_schedule_is_authorised_against_the_secrets_metadata() {
        let _g = auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let (router, calls) = router(KvStore::new(), Answer::Deny, None).await;
        let mut asked = Vec::new();
        for (method, body) in [
            ("GET", None),
            ("PUT", schedule(86_400, "https://example.com/hook")),
            ("DELETE", None),
        ] {
            let (status, _) = call(&router, method, "app/db/", "acme", body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
            let r = calls
                .lock()
                .unwrap()
                .pop()
                .expect("policy-engine was asked");
            asked.push((r.tenant_id, r.action, r.resource));
        }
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        let want = |action: &str| {
            (
                "acme".to_string(),
                action.to_string(),
                "secret/metadata/app/db".to_string(),
            )
        };
        assert_eq!(asked, [want("read"), want("write"), want("write")]);
    }

    /// An interval out of bounds, or a webhook URL that is not https, carries
    /// a password, names a private address or a port but 443, is a 400
    /// naming the field.
    #[tokio::test]
    async fn an_unsafe_schedule_is_refused() {
        let _g = auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let (router, _) = router(KvStore::new(), Answer::Allow, None).await;
        let mut answers = Vec::new();
        for (body, field) in [
            (
                schedule(3599, "https://example.com/hook"),
                "interval_seconds",
            ),
            (
                schedule(315_360_001, "https://example.com/hook"),
                "interval_seconds",
            ),
            (schedule(3600, "http://example.com/hook"), "webhook_url"),
            (
                schedule(3600, "https://u:p@example.com/hook"),
                "webhook_url",
            ),
            (
                schedule(3600, "https://169.254.169.254/latest"),
                "webhook_url",
            ),
            (schedule(3600, "https://[::1]/hook"), "webhook_url"),
            (
                schedule(3600, "https://example.com:8443/hook"),
                "webhook_url",
            ),
        ] {
            let (status, json) = call(&router, "PUT", "app/db", "acme", body).await;
            answers.push((status, json["message"].to_string(), field));
        }
        // A rotation's webhook URL is held to the same rules, as is the
        // in-memory backend's answer: it has no schedules.
        let rotate = serde_json::json!({ "data": "eA==", "webhook_url": "http://example.com" });
        let headers = [
            ("x-tenant-id", "acme"),
            ("x-principal-id", "tester"),
            ("x-policies", "default"),
        ];
        let (status, json) = send(
            &router,
            "POST",
            "/v1/secret/rotate/app/db",
            &headers,
            Some(rotate),
        )
        .await;
        answers.push((status, json["message"].to_string(), "webhook_url"));
        let (unsupported, _) = call(&router, "GET", "app/db", "acme", None).await;
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        for (status, message, field) in answers {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
            assert!(message.contains(field), "{message}");
        }
        assert_eq!(unsupported, StatusCode::NOT_IMPLEMENTED);
    }

    /// A superuser's token acts on the tenant `X-Vault-Act-Tenant` names;
    /// anyone else's header is ignored.
    #[tokio::test]
    async fn a_superuser_acts_on_the_tenant_it_names() {
        use base64::Engine as _;
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let _g = auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        // The system key, published as identity-service does.
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let kid = format!("wslv-{}", uuid::Uuid::now_v7());
        let jwks = serde_json::json!({ "keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": kid,
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key()),
            "wslv_owner": wslvault_core::auth::SYSTEM_KEY_OWNER,
        }]});
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let jwks_url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let app = Router::new().route("/jwks", get(move || async move { Json(jwks) }));
        tokio::spawn(async move { axum::serve(listener, app).await });
        std::env::set_var(wslvault_core::auth::JWKS_URL_ENV, jwks_url);

        let (home, other) = (
            uuid::Uuid::now_v7().to_string(),
            uuid::Uuid::now_v7().to_string(),
        );
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid);
        let claims = serde_json::json!({
            "sub": "root", "tenant_id": home, "policies": [], "superuser": true,
            "exp": chrono::Utc::now().timestamp() + 600,
        });
        let token = encode(&header, &claims, &EncodingKey::from_ed_der(pkcs8.as_ref())).unwrap();
        let bearer = format!("Bearer {token}");

        let (router, calls) = router(KvStore::new(), Answer::Deny, None).await;
        let uri = "/v1/secret/rotation-schedule/app/db";
        let mut asked = Vec::new();
        for (method, body) in [
            ("GET", None),
            ("PUT", schedule(3600, "https://example.com/hook")),
            ("DELETE", None),
        ] {
            let headers = [
                ("authorization", bearer.as_str()),
                ("x-vault-act-tenant", &other),
            ];
            let (status, json) = send(&router, method, uri, &headers, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {json}");
            asked.push(calls.lock().unwrap().pop().expect("asked").tenant_id);
        }
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let headers = [
            ("x-tenant-id", "acme"),
            ("x-principal-id", "tester"),
            ("x-policies", "default"),
            ("x-vault-act-tenant", &other),
        ];
        let (status, _) = send(&router, "GET", uri, &headers, None).await;
        asked.push(calls.lock().unwrap().pop().expect("asked").tenant_id);
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        std::env::remove_var(wslvault_core::auth::JWKS_URL_ENV);

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(asked, [&*other, &*other, &*other, "acme"]);
    }

    /// A pool and two new tenants, when `DATABASE_URL` is set.
    pub(super) async fn db_tenants() -> Option<(DbPool, uuid::Uuid, uuid::Uuid)> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let (a, b) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        // Cross-tenant: a new tenant's quota row is row-level secured.
        let mut scope = pool.begin_cross_tenant("test: tenants").await.unwrap();
        for t in [a, b] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'schedule test', 'shared', 'test')",
            )
            .bind(t)
            .bind(format!("schedule-test-{t}"))
            .execute(scope.conn())
            .await
            .unwrap();
        }
        scope.commit().await.unwrap();
        Some((pool, a, b))
    }

    /// Run `sql` on a secret of `tenant`, in its scope; returns the first
    /// column of its row as text.
    pub(super) async fn sql(
        pool: &DbPool,
        tenant: uuid::Uuid,
        path: &str,
        sql: &str,
    ) -> Option<String> {
        let tid = wslvault_core::TenantId(tenant);
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        let out = sqlx::query_scalar(sql)
            .bind(tenant)
            .bind(path)
            .fetch_optional(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
        out
    }

    async fn updated_at(pool: &DbPool, tenant: uuid::Uuid, path: &str) -> String {
        let q = "SELECT updated_at::text FROM shared.secrets WHERE tenant_id = $1 AND path = $2";
        sql(pool, tenant, path, q).await.unwrap()
    }

    /// Seconds from now to a response's `next_rotation_at`.
    fn due_in(json: &serde_json::Value) -> i64 {
        let at = chrono::DateTime::parse_from_rfc3339(json["next_rotation_at"].as_str().unwrap());
        (at.unwrap().with_timezone(&chrono::Utc) - chrono::Utc::now()).num_seconds()
    }

    /// The whole life of a schedule, in Postgres: set, read, never postponed
    /// by a change, kept by a write, moved by a confirmed rotation, cleared.
    /// None of it moves updated_at (replication's order). Another tenant can
    /// neither see nor change it, and an EPHEMERAL secret takes none.
    #[tokio::test]
    async fn a_schedule_is_set_read_and_cleared_in_its_own_tenant() {
        let Some((pool, a, b)) = db_tenants().await else {
            return;
        };
        let _g = auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let backend = Arc::new(crate::pg_store::PgSecretBackend::new(pool.clone()));
        let (router, _) = router(backend.clone(), Answer::Allow, Some(pool.clone())).await;
        let (ta, tb) = (a.to_string(), b.to_string());
        let put = |tenant: &str, path: &'static str| {
            let (backend, tenant) = (backend.clone(), tenant.to_string());
            async move {
                backend
                    .put(
                        &tenant,
                        path,
                        "ct".into(),
                        "dek".into(),
                        None,
                        Default::default(),
                        None,
                    )
                    .await
                    .unwrap();
            }
        };
        put(&ta, "app/db").await;
        let written_at = updated_at(&pool, a, "app/db").await;
        let hook = "https://example.com/hook";

        let (status, set) = call(&router, "PUT", "app/db", &ta, schedule(86_400, hook)).await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["secret_type"], "ROTATION_REQUIRED");
        assert_eq!(set["interval_seconds"], 86_400);
        assert_eq!(set["webhook_url"], hook);
        assert!((86_340..=86_400).contains(&due_in(&set)), "{set}");
        assert_eq!(
            call(&router, "GET", "app/db", &ta, None).await,
            (StatusCode::OK, set.clone())
        );

        // Another tenant's secret at the same path is its own: setting and
        // clearing its schedule leaves this one alone...
        put(&tb, "app/db").await;
        let (status, theirs) = call(&router, "GET", "app/db", &tb, None).await;
        assert_eq!(
            (status, &theirs["secret_type"]),
            (StatusCode::OK, &"STALE_TTL".into())
        );
        let (_, theirs) = call(&router, "PUT", "app/db", &tb, schedule(3600, hook)).await;
        assert_eq!(theirs["interval_seconds"], 3600, "{theirs}");
        let (_, theirs) = call(&router, "DELETE", "app/db", &tb, None).await;
        assert_eq!(theirs["secret_type"], "STALE_TTL", "{theirs}");
        assert_eq!(call(&router, "GET", "app/db", &ta, None).await.1, set);
        // ...and a secret it does not have is not there for it.
        put(&ta, "app/a-only").await;
        for (method, body) in [
            ("GET", None),
            ("PUT", schedule(3600, hook)),
            ("DELETE", None),
        ] {
            let (status, json) = call(&router, method, "app/a-only", &tb, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {json}");
        }
        let (_, mine) = call(&router, "GET", "app/a-only", &ta, None).await;
        assert_eq!(mine["secret_type"], "STALE_TTL", "{mine}");
        assert_eq!(
            call(&router, "PUT", "app/none", &ta, schedule(3600, hook))
                .await
                .0,
            StatusCode::NOT_FOUND
        );

        // A longer interval or a new webhook does not postpone it...
        let other = "https://hooks.example.com/rotate";
        let (_, later) = call(&router, "PUT", "app/db", &ta, schedule(30 * 86_400, other)).await;
        assert_eq!(
            (&later["interval_seconds"], &later["webhook_url"]),
            (&serde_json::json!(30 * 86_400), &serde_json::json!(other))
        );
        assert_eq!(later["next_rotation_at"], set["next_rotation_at"]);
        // ...a shorter one brings it forward...
        let (_, sooner) = call(&router, "PUT", "app/db", &ta, schedule(7200, hook)).await;
        assert!((7140..=7200).contains(&due_in(&sooner)), "{sooner}");
        // ...and an overdue one stays overdue.
        let q = "UPDATE shared.secrets SET next_rotation_at = now() - interval '1 day'
                 WHERE tenant_id = $1 AND path = $2 RETURNING path";
        sql(&pool, a, "app/db", q).await.unwrap();
        let (_, overdue) = call(&router, "PUT", "app/db", &ta, schedule(7200, hook)).await;
        assert!(due_in(&overdue) < -86_000, "{overdue}");
        // None of it moved updated_at (046): replication orders by it.
        assert_eq!(updated_at(&pool, a, "app/db").await, written_at);

        // A write keeps it (039).
        put(&ta, "app/db").await;
        let (_, kept) = call(&router, "GET", "app/db", &ta, None).await;
        assert_eq!(kept, overdue);

        // A confirmed rotation moves it an interval ahead (047).
        let (rotation, _) = backend
            .initiate_rotation(&ta, "app/db", "ct2".into(), "dek".into(), "t", None, None)
            .await
            .unwrap();
        backend
            .confirm_rotation(&ta, "app/db", &rotation, "t")
            .await
            .unwrap();
        let (_, rotated) = call(&router, "GET", "app/db", &ta, None).await;
        assert!((7140..=7200).contains(&due_in(&rotated)), "{rotated}");
        assert!(rotated["last_rotated_at"].is_string(), "{rotated}");
        let rotated_at = updated_at(&pool, a, "app/db").await;
        assert_ne!(rotated_at, written_at, "a write moves updated_at");

        let cleared = serde_json::json!({
            "path": "app/db",
            "secret_type": "STALE_TTL",
            "interval_seconds": null,
            "webhook_url": null,
            "next_rotation_at": null,
            "last_rotated_at": rotated["last_rotated_at"],
        });
        for _ in 0..2 {
            assert_eq!(
                call(&router, "DELETE", "app/db", &ta, None).await,
                (StatusCode::OK, cleared.clone())
            );
        }
        assert_eq!(updated_at(&pool, a, "app/db").await, rotated_at);

        // A due date left behind on an unscheduled secret is not inherited.
        let q = "UPDATE shared.secrets SET next_rotation_at = now() - interval '1 day'
                 WHERE tenant_id = $1 AND path = $2 RETURNING path";
        sql(&pool, a, "app/db", q).await.unwrap();
        let (_, fresh) = call(&router, "PUT", "app/db", &ta, schedule(3600, hook)).await;
        assert!((3540..=3600).contains(&due_in(&fresh)), "{fresh}");

        // An EPHEMERAL secret takes no schedule, and clearing keeps its type.
        put(&ta, "app/eph").await;
        let q = "UPDATE shared.secrets SET secret_type = 'EPHEMERAL'
                 WHERE tenant_id = $1 AND path = $2 RETURNING path";
        sql(&pool, a, "app/eph", q).await.unwrap();
        let (status, json) = call(&router, "PUT", "app/eph", &ta, schedule(3600, hook)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert!(
            json["message"].as_str().unwrap().contains("EPHEMERAL"),
            "{json}"
        );
        // Clearing removes a schedule set by hand, whatever the type, and
        // keeps the type unless it is ROTATION_REQUIRED.
        let hand_set = "UPDATE shared.secrets SET rotation_interval_seconds = 3600,
                            webhook_url = 'https://example.com/x', next_rotation_at = now()
                        WHERE tenant_id = $1 AND path = $2 RETURNING path";
        for (path, kept) in [("app/eph", "EPHEMERAL"), ("app/a-only", "STALE_TTL")] {
            sql(&pool, a, path, hand_set).await.unwrap();
            let (status, json) = call(&router, "DELETE", path, &ta, None).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(
                [
                    &json["secret_type"],
                    &json["interval_seconds"],
                    &json["webhook_url"],
                    &json["next_rotation_at"]
                ],
                [
                    &serde_json::json!(kept),
                    &serde_json::Value::Null,
                    &serde_json::Value::Null,
                    &serde_json::Value::Null
                ],
                "{path}"
            );
        }

        // Setting or clearing resets the sweep's failure backoff (053).
        let failing = "UPDATE shared.secrets SET rotation_failures = 3, rotation_failed_at = now()
                       WHERE tenant_id = $1 AND path = $2 RETURNING path";
        let failures = "SELECT rotation_failures::text || ',' || (rotation_failed_at IS NULL)
                        FROM shared.secrets WHERE tenant_id = $1 AND path = $2";
        for (method, body) in [("PUT", schedule(3600, hook)), ("DELETE", None)] {
            sql(&pool, a, "app/db", failing).await.unwrap();
            assert_eq!(
                call(&router, method, "app/db", &ta, body).await.0,
                StatusCode::OK
            );
            assert_eq!(
                sql(&pool, a, "app/db", failures).await.as_deref(),
                Some("0,true"),
                "{method}"
            );
        }

        // A secret whose every version is deleted takes no schedule.
        put(&ta, "app/gone").await;
        let delete_all = "UPDATE shared.secret_versions SET deleted_at = now()
                          WHERE secret_id = (SELECT id FROM shared.secrets
                                             WHERE tenant_id = $1 AND path = $2)
                          RETURNING secret_id::text";
        sql(&pool, a, "app/gone", delete_all).await.unwrap();
        let (status, json) = call(&router, "PUT", "app/gone", &ta, schedule(3600, hook)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
    }
}

#[cfg(test)]
// Holds the shared env lock across `.await`, as `auth_tests` does.
#[allow(clippy::await_holding_lock)]
mod list_tests {
    use super::*;
    use crate::audit_client::audit_proto::EmitEventRequest;
    use crate::kv_store::{KvStore, RotationInfo, SecretEntry, VersionEntry, VersionMeta};
    use crate::policy_client::tests::{serve, Answer};
    use axum::body::Body;
    use axum::http::Request;
    use std::collections::HashMap;
    use tower::ServiceExt;

    fn outage() -> VaultError {
        VaultError::Database {
            reason: "connection refused".into(),
        }
    }

    /// Every list fails.
    #[derive(Debug)]
    struct Failing;

    #[async_trait::async_trait]
    impl SecretStoreBackend for Failing {
        async fn list(&self, _: &str, _: &str) -> Result<Vec<ListedSecret>, VaultError> {
            Err(outage())
        }
        async fn get_metadata(&self, _: &str, _: &str) -> Result<SecretEntry, VaultError> {
            unimplemented!()
        }
        async fn get(&self, _: &str, _: &str, _: Option<u32>) -> Result<VersionEntry, VaultError> {
            unimplemented!()
        }
        async fn put(
            &self,
            _: &str,
            _: &str,
            _: String,
            _: String,
            _: Option<u32>,
            _: HashMap<String, String>,
            _: Option<u32>,
        ) -> Result<(String, u32), VaultError> {
            unimplemented!()
        }
        async fn soft_delete(&self, _: &str, _: &str, _: &[u32]) -> Result<u32, VaultError> {
            unimplemented!()
        }
        async fn destroy(&self, _: &str, _: &str, _: &[u32]) -> Result<u32, VaultError> {
            unimplemented!()
        }
        async fn initiate_rotation(
            &self,
            _: &str,
            _: &str,
            _: String,
            _: String,
            _: &str,
            _: Option<&str>,
            _: Option<i32>,
        ) -> Result<(String, u32), VaultError> {
            unimplemented!()
        }
        async fn confirm_rotation(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<(u32, u32, chrono::DateTime<chrono::Utc>), VaultError> {
            unimplemented!()
        }
        async fn rollback_source(
            &self,
            _: &str,
            _: &str,
            _: u32,
        ) -> Result<(VersionEntry, u32), VaultError> {
            unimplemented!()
        }
        async fn list_versions(&self, _: &str, _: &str) -> Result<Vec<VersionMeta>, VaultError> {
            unimplemented!()
        }
        async fn get_active_rotation(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Option<RotationInfo>, VaultError> {
            unimplemented!()
        }
        async fn rotation_schedule(
            &self,
            _: &str,
            _: &str,
        ) -> Result<wslvault_core::types::secret::SecretMetadata, VaultError> {
            unimplemented!()
        }
        async fn set_rotation_schedule(
            &self,
            _: &str,
            _: &str,
            _: Option<(i32, &str)>,
        ) -> Result<wslvault_core::types::secret::SecretMetadata, VaultError> {
            unimplemented!()
        }
    }

    /// `GET /v1/secret/list{query}` through the real router, with a
    /// policy-engine that allows it. Also returns what the audit-service got.
    async fn list(
        store: Arc<dyn SecretStoreBackend>,
        query: &str,
    ) -> (StatusCode, serde_json::Value, Vec<EmitEventRequest>) {
        let (policy, _) = serve(Answer::Allow, None).await;
        let (audit, events) = crate::audit_client::tests::serve().await;
        let unused = "http://127.0.0.1:1".to_string();
        let router = build_router(
            store,
            unused.clone(),
            AuditClient::new(audit),
            PolicyClient::new(policy),
            LeaseClient::new(unused),
            None,
        );
        let _g = super::auth_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
        let req = Request::builder()
            .uri(format!("/v1/secret/list{query}"))
            .header("x-tenant-id", "acme")
            .header("x-policies", "reader")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        // Events are sent from a spawned task: wait for the one this request
        // emits.
        for _ in 0..200 {
            if !events.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let events = events.lock().unwrap().clone();
        (status, serde_json::from_slice(&body).unwrap(), events)
    }

    /// The failure is also audited, as a failed `secret.list`.
    #[tokio::test]
    async fn a_failed_list_is_an_error_not_an_empty_list() {
        let (status, body, events) = list(Arc::new(Failing), "?prefix=app").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        let [event] = events.as_slice() else {
            panic!("one audit event expected: {events:?}");
        };
        assert_eq!(
            (
                event.action.as_str(),
                event.outcome.as_str(),
                event.tenant_id.as_str(),
                event.resource.as_str()
            ),
            ("secret.list", "failure", "acme", "app")
        );
        assert!(
            event.outcome_detail.contains("connection refused"),
            "{event:?}"
        );
    }

    #[tokio::test]
    async fn secrets_are_listed_and_filtered() {
        let store = KvStore::new();
        // Enough paths that hash order is unlikely to be sorted by chance.
        let secrets = [
            ("app/b", "PROD"),
            ("app/e", "INT"),
            ("app/a", "TEST"),
            ("app/f", "INT"),
            ("app/c", "INT"),
            ("app/d", "INT"),
            ("other/c", "PROD"),
        ];
        for (path, env) in secrets {
            let meta = HashMap::from([
                ("environment".to_string(), env.to_string()),
                ("tags".to_string(), format!("{env}-tag")),
            ]);
            SecretStoreBackend::put(
                store.as_ref(),
                "acme",
                path,
                "ct".into(),
                "dek".into(),
                None,
                meta,
                None,
            )
            .await
            .unwrap();
        }
        let (status, body, events) = list(store.clone(), "?prefix=app").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["paths"],
            serde_json::json!(["app/a", "app/b", "app/c", "app/d", "app/e", "app/f"])
        );
        assert_eq!(body["secrets"][1]["environment"], "PROD", "{body}");
        assert_eq!(events[0].outcome, "success");
        let (_, body, _) = list(store.clone(), "?prefix=app&environment=prod").await;
        assert_eq!(body["paths"], serde_json::json!(["app/b"]));
        let (_, body, _) = list(store, "?tag=TEST-TAG").await;
        assert_eq!(body["paths"], serde_json::json!(["app/a"]));
    }
}

#[cfg(test)]
// Holds the shared env lock across `.await`, as `auth_tests` does.
#[allow(clippy::await_holding_lock)]
mod rollback_tests {
    use super::*;
    use crate::audit_client::audit_proto::EmitEventRequest;
    use crate::crypto_proto::crypto_service_server::{CryptoService, CryptoServiceServer};
    use crate::crypto_proto::*;
    use crate::kv_store::KvStore;
    use crate::policy_client::tests::{serve, Answer, Calls};
    use axum::body::Body;
    use serde_json::{json, Value};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tower::ServiceExt;
    use wslvault_storage::pool::DbPool;

    const DATA: &str = "/v1/secret/data/app/db";
    const ROLLBACK: &str = "/v1/secret/rollback/app/db";

    type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;
    type HookSlot = Arc<tokio::sync::Mutex<Option<Hook>>>;

    /// A crypto-service whose every encryption differs, as a fresh nonce makes
    /// it, and which opens a ciphertext only under the AAD it was sealed with.
    /// A hook set in `hook` runs once, inside the next decrypt.
    #[derive(Default)]
    struct Crypto {
        sealed: AtomicU64,
        hook: HookSlot,
    }

    #[tonic::async_trait]
    impl CryptoService for Crypto {
        async fn encrypt(
            &self,
            r: tonic::Request<EncryptRequest>,
        ) -> Result<tonic::Response<EncryptResponse>, tonic::Status> {
            let r = r.into_inner();
            let n = self.sealed.fetch_add(1, Ordering::Relaxed);
            let (aad, plaintext) = (base64_encode(&r.aad), base64_encode(&r.plaintext));
            Ok(tonic::Response::new(EncryptResponse {
                ciphertext_b64: format!("{n}.{aad}.{plaintext}"),
                dek_id: "dek-test".into(),
            }))
        }
        async fn decrypt(
            &self,
            r: tonic::Request<DecryptRequest>,
        ) -> Result<tonic::Response<DecryptResponse>, tonic::Status> {
            if let Some(hook) = self.hook.lock().await.take() {
                hook.await;
            }
            let r = r.into_inner();
            let sealed = r.ciphertext_b64.strip_prefix("dek-test:").unwrap_or("");
            match sealed.split('.').collect::<Vec<_>>()[..] {
                [_, aad, plaintext] if aad == base64_encode(&r.aad) => {
                    Ok(tonic::Response::new(DecryptResponse {
                        plaintext: base64_decode(plaintext).unwrap(),
                    }))
                }
                _ => Err(tonic::Status::invalid_argument("not sealed under this AAD")),
            }
        }
        async fn generate_dek(
            &self,
            _: tonic::Request<GenerateDekRequest>,
        ) -> Result<tonic::Response<GenerateDekResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("test"))
        }
        async fn rotate_key(
            &self,
            _: tonic::Request<RotateKeyRequest>,
        ) -> Result<tonic::Response<RotateKeyResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("test"))
        }
        async fn get_key_descriptor(
            &self,
            _: tonic::Request<GetKeyDescriptorRequest>,
        ) -> Result<tonic::Response<GetKeyDescriptorResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("test"))
        }
    }

    /// The router, with a policy-engine that gives `answer`, the crypto-service
    /// above and an audit-service that records.
    struct Rig {
        router: Router,
        asked: Calls,
        events: Arc<std::sync::Mutex<Vec<EmitEventRequest>>>,
        hook: HookSlot,
    }

    async fn rig(store: Arc<dyn SecretStoreBackend>, answer: Answer, pool: Option<DbPool>) -> Rig {
        let (policy, asked) = serve(answer, None).await;
        let (audit, events) = crate::audit_client::tests::serve().await;
        let crypto = Crypto::default();
        let hook = crypto.hook.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let crypto_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(CryptoServiceServer::new(crypto))
                .serve_with_incoming(incoming),
        );
        let router = build_router(
            store,
            crypto_url,
            AuditClient::new(audit),
            PolicyClient::new(policy),
            LeaseClient::new("http://127.0.0.1:1".into()),
            pool,
        );
        Rig {
            router,
            asked,
            events,
            hook,
        }
    }

    impl Rig {
        /// `method` on `uri` as `tenant`, through the gateway headers.
        async fn send(
            &self,
            method: &str,
            uri: &str,
            tenant: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            // Waiting without blocking the thread: a refused rollback drops
            // its read transaction, whose ROLLBACK sqlx sends from a task on
            // this runtime. Blocked, the transaction stays open, and a table
            // lock queued behind it (`a_list_whose_query_fails_is_an_error`)
            // stalls the test holding ENV_LOCK.
            let _g = loop {
                match super::auth_tests::ENV_LOCK.try_lock() {
                    Ok(g) => break g,
                    Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                    Err(std::sync::TryLockError::WouldBlock) => {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await
                    }
                }
            };
            std::env::set_var("VAULT_TRUST_GATEWAY_HEADERS", "true");
            let req = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header("x-tenant-id", tenant)
                .header("x-principal-id", "tester")
                .header("x-policies", "default")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let resp = self.router.clone().oneshot(req).await.unwrap();
            std::env::remove_var("VAULT_TRUST_GATEWAY_HEADERS");
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or_default())
        }

        async fn roll_back(&self, tenant: &str, body: Value) -> (StatusCode, Value) {
            self.send("POST", ROLLBACK, tenant, body).await
        }

        /// Write `value` to `app/db`; returns its version.
        async fn write(&self, tenant: &str, value: &str) -> u64 {
            let body = json!({ "data": base64_encode(value.as_bytes()) });
            let (status, written) = self.send("POST", DATA, tenant, body).await;
            assert_eq!(status, StatusCode::OK, "{written}");
            written["version"].as_u64().unwrap()
        }

        /// The value of `app/db` a read gets, and its version.
        async fn read(&self, tenant: &str) -> (String, u64) {
            let (status, read) = self.send("GET", DATA, tenant, Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{read}");
            let value = base64_decode(read["data"].as_str().unwrap()).unwrap();
            let value = String::from_utf8(value).unwrap();
            (value, read["version"].as_u64().unwrap())
        }

        /// The outcome and detail of each `secret.rollback` audited, once
        /// there are `n` (events are sent from a spawned task).
        async fn rollbacks_audited(&self, n: usize) -> Vec<(String, String)> {
            for _ in 0..200 {
                let audited: Vec<_> = self
                    .events
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|e| e.action == "secret.rollback" && e.resource == "app/db")
                    .map(|e| (e.outcome.clone(), e.outcome_detail.clone()))
                    .collect();
                if audited.len() >= n {
                    return audited;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            panic!("fewer than {n} rollbacks audited");
        }
    }

    /// A rollback asks for read, then write, on the secret's data, in the
    /// caller's tenant: it makes current a value the caller must be allowed
    /// to know. Either refused is a 403, audited as a failed rollback.
    #[tokio::test]
    async fn a_rollback_needs_read_and_write_on_the_secrets_data() {
        let cases: [(Answer, &[&str], StatusCode); 4] = [
            (Answer::Deny, &["read"], StatusCode::FORBIDDEN),
            (Answer::Grant(&["write"]), &["read"], StatusCode::FORBIDDEN),
            (
                Answer::Grant(&["read"]),
                &["read", "write"],
                StatusCode::FORBIDDEN,
            ),
            // Allowed, it reaches the store: the in-memory one cannot.
            (
                Answer::Grant(&["read", "write"]),
                &["read", "write"],
                StatusCode::NOT_IMPLEMENTED,
            ),
        ];
        for (answer, actions, status) in cases {
            let rig = rig(KvStore::new(), answer, None).await;
            let (got, body) = rig.roll_back("acme", json!({ "target_version": 1 })).await;
            assert_eq!(got, status, "{actions:?}: {body}");
            let asked = rig.asked.lock().unwrap().clone();
            let asked: Vec<_> = asked
                .iter()
                .map(|r| (&*r.tenant_id, &*r.action, &*r.resource))
                .collect();
            let want: Vec<_> = actions
                .iter()
                .map(|action| ("acme", *action, "secret/data/app/db"))
                .collect();
            assert_eq!(asked, want);
            assert_eq!(rig.rollbacks_audited(1).await[0].0, "failure");
        }
    }

    /// A pool, a tenant and a rig on Postgres that allows everything, when
    /// `DATABASE_URL` is set.
    async fn db_rig() -> Option<(
        DbPool,
        uuid::Uuid,
        Arc<crate::pg_store::PgSecretBackend>,
        Rig,
    )> {
        let (pool, tenant, _) = super::rotation_schedule_tests::db_tenants().await?;
        let backend = Arc::new(crate::pg_store::PgSecretBackend::new(pool.clone()));
        let rig = rig(backend.clone(), Answer::Allow, Some(pool.clone())).await;
        Some((pool, tenant, backend, rig))
    }

    /// `sql` on `app/db` of `tenant`, in its scope: the first column as text.
    async fn sql(pool: &DbPool, tenant: uuid::Uuid, sql: &str) -> String {
        super::rotation_schedule_tests::sql(pool, tenant, "app/db", sql)
            .await
            .unwrap()
    }

    /// The last event of `event_type` about `app/db` of `tenant`.
    async fn last_event(pool: &DbPool, tenant: uuid::Uuid, event_type: &str) -> Value {
        let q = format!(
            "SELECT payload::text FROM system.replication_events
             WHERE event_type = '{event_type}' AND payload->>'tenant_id' = $1::text
               AND payload->>'path' = $2
             ORDER BY txid DESC, seq DESC LIMIT 1"
        );
        serde_json::from_str(&sql(pool, tenant, &q).await).unwrap()
    }

    /// The old value comes back as a new version written as a write is: its
    /// own ciphertext, announced as a write without labels is, the secret's
    /// labels and metadata as they were. Neither copy shares a ciphertext, so
    /// a destroy of both names each by its hash, legacy or not.
    #[tokio::test]
    async fn a_rollback_writes_the_old_value_again_as_a_write() {
        let Some((pool, tenant, _, rig)) = db_rig().await else {
            return;
        };
        let t = tenant.to_string();
        let labelled = json!({
            "data": base64_encode(b"one"), "tags": ["db"], "metadata": { "owner": "billing" },
        });
        assert_eq!(rig.send("POST", DATA, &t, labelled).await.0, StatusCode::OK);
        assert_eq!(rig.write(&t, "two").await, 2);
        let labels_q = "SELECT environment || ' ' || array_to_string(tags, ',') || ' '
                               || custom_metadata::text
                        FROM shared.secrets WHERE tenant_id = $1 AND path = $2";
        let labels = sql(&pool, tenant, labels_q).await;
        // v1 as a row from before 056: its id is this region's own.
        let legacy = "UPDATE shared.secret_versions v SET id_shared = NULL
                      FROM shared.secrets s
                      WHERE s.id = v.secret_id AND s.tenant_id = $1 AND s.path = $2
                        AND v.version = 1
                      RETURNING v.id::text";
        sql(&pool, tenant, legacy).await;

        let (status, body) = rig.roll_back(&t, json!({ "target_version": 1 })).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "new_version": 3 }))
        );
        assert_eq!(rig.read(&t).await, ("one".to_string(), 3));
        assert_eq!(sql(&pool, tenant, labels_q).await, labels);
        assert_eq!(
            rig.rollbacks_audited(1).await,
            [("success".to_string(), "target=1 new=3".to_string())]
        );

        let held = "SELECT string_agg(v.id || ' ' || v.ciphertext, ',' ORDER BY v.version)
                    FROM shared.secret_versions v JOIN shared.secrets s ON s.id = v.secret_id
                    WHERE s.tenant_id = $1 AND s.path = $2";
        let held = sql(&pool, tenant, held).await;
        let held: Vec<(&str, &str)> = held
            .split(',')
            .map(|v| v.split_once(' ').unwrap())
            .collect();
        assert_ne!(
            held[0].1, held[2].1,
            "a rollback must not copy a ciphertext"
        );
        let event = last_event(&pool, tenant, "secret_upsert").await;
        assert_eq!(event["version_id"], held[2].0);
        assert_eq!(event["ciphertext"], held[2].1);
        assert_eq!(event["custom_metadata"], json!({}));

        let destroy = json!({ "versions": [1, 3] });
        let (status, body) = rig
            .send("POST", "/v1/secret/destroy/app/db", &t, destroy)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let refs = last_event(&pool, tenant, "secret_destroy").await["version_refs"].clone();
        let named: Vec<_> = refs
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["version"].clone(),
                    r["legacy"].clone(),
                    r["sha256"].is_string(),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                (json!(1), json!(true), true),
                (json!(3), json!(false), true)
            ]
        );
    }

    /// Refused as a read of the version would be (destroyed: 410), or for a
    /// version that is not one to bring back (soft-deleted, a rotation's
    /// candidate: 404); as a write would be (a CAS that does not match, a
    /// write landing between the rollback's read and its write, a pending
    /// rotation: 409). Nothing is written.
    #[tokio::test]
    async fn a_rollback_is_refused_where_a_read_or_a_write_would_be() {
        let Some((pool, tenant, backend, rig)) = db_rig().await else {
            return;
        };
        let t = tenant.to_string();
        for value in ["one", "two", "three"] {
            rig.write(&t, value).await;
        }
        let versions = |versions: &[u32]| json!({ "versions": versions });
        let (status, _) = rig
            .send("POST", "/v1/secret/delete/app/db", &t, versions(&[2]))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = rig
            .send("POST", "/v1/secret/destroy/app/db", &t, versions(&[1]))
            .await;
        assert_eq!(status, StatusCode::OK);
        let refused = |target: u32, cas: Option<u32>| {
            let rig = &rig;
            let t = &t;
            async move {
                let (status, body) = rig
                    .roll_back(t, json!({ "target_version": target, "cas": cas }))
                    .await;
                (
                    status,
                    body["code"].as_str().unwrap_or_default().to_string(),
                )
            }
        };
        let not_found = (StatusCode::NOT_FOUND, "not_found".to_string());
        assert_eq!(refused(2, None).await, not_found);
        let (_, body) = rig.roll_back(&t, json!({ "target_version": 2 })).await;
        let named = body["message"].as_str().unwrap().contains("\"app/db\"");
        assert!(named, "{body}");
        assert_eq!(
            refused(1, None).await,
            (StatusCode::GONE, "version_destroyed".to_string())
        );
        assert_eq!(refused(9, None).await, not_found);
        let cas_conflict = (StatusCode::CONFLICT, "cas_conflict".to_string());
        assert_eq!(refused(3, Some(2)).await, cas_conflict);

        // A write lands after the rollback read version 3 as current.
        let interloper = backend.clone();
        let t2 = t.clone();
        *rig.hook.lock().await = Some(Box::pin(async move {
            interloper
                .put(
                    &t2,
                    "app/db",
                    "x".into(),
                    "dek-test".into(),
                    None,
                    Default::default(),
                    None,
                )
                .await
                .unwrap();
        }));
        assert_eq!(refused(3, None).await, cas_conflict);
        assert!(rig.hook.lock().await.is_none(), "the hook ran");

        let rotate = json!({ "data": base64_encode(b"five") });
        let (status, body) = rig
            .send("POST", "/v1/secret/rotate/app/db", &t, rotate)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = rig.roll_back(&t, json!({ "target_version": 3 })).await;
        assert_eq!(
            (status, &body["code"]),
            (StatusCode::CONFLICT, &json!("conflict"))
        );
        assert!(body["expires_at"].is_string(), "{body}");
        // The candidate is not a version to bring back.
        assert_eq!(refused(5, None).await, not_found);

        let held = "SELECT string_agg(version::text, ',' ORDER BY version)
                    FROM shared.secret_versions v JOIN shared.secrets s ON s.id = v.secret_id
                    WHERE s.tenant_id = $1 AND s.path = $2";
        assert_eq!(sql(&pool, tenant, held).await, "1,2,3,4,5");
        let audited = rig.rollbacks_audited(7).await;
        assert!(
            audited.iter().all(|(outcome, _)| outcome == "failure"),
            "{audited:?}"
        );
    }

    /// As a write, a rollback prunes the versions past the tenth back.
    #[tokio::test]
    async fn a_rollback_prunes_old_versions_as_a_write_does() {
        let Some((pool, tenant, _, rig)) = db_rig().await else {
            return;
        };
        let t = tenant.to_string();
        for n in 1..=10 {
            rig.write(&t, &format!("v{n}")).await;
        }
        let (status, body) = rig.roll_back(&t, json!({ "target_version": 1 })).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "new_version": 11 }))
        );
        assert_eq!(rig.read(&t).await, ("v1".to_string(), 11));
        let held = "SELECT min(version) || '..' || max(version) || ' ' || count(*)
                    FROM shared.secret_versions v JOIN shared.secrets s ON s.id = v.secret_id
                    WHERE s.tenant_id = $1 AND s.path = $2";
        assert_eq!(sql(&pool, tenant, held).await, "2..11 10");
    }

    /// Without a `cas`, a rollback checks the version a write's CAS is checked
    /// against: the current one, even deleted, not the latest a read gives.
    #[tokio::test]
    async fn a_rollback_over_a_deleted_current_version_needs_no_cas() {
        let Some((_, tenant, _, rig)) = db_rig().await else {
            return;
        };
        let t = tenant.to_string();
        for value in ["one", "two", "three"] {
            rig.write(&t, value).await;
        }
        let delete = json!({ "versions": [3] });
        let (status, _) = rig
            .send("POST", "/v1/secret/delete/app/db", &t, delete)
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = rig.roll_back(&t, json!({ "target_version": 1 })).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, json!({ "new_version": 4 }))
        );
        assert_eq!(rig.read(&t).await, ("one".to_string(), 4));
    }

    /// A soft-deleted version reads as absent by number, on both mounts, as
    /// the current version does when deleted: 404 and no data. A destroyed
    /// one stays 410. The other versions, and the latest, read as before.
    #[tokio::test]
    async fn a_deleted_version_is_not_read_by_number() {
        let mut rigs = vec![(
            "acme".to_string(),
            rig(KvStore::new(), Answer::Allow, None).await,
        )];
        if let Some((_, tenant, _, rig)) = db_rig().await {
            rigs.push((tenant.to_string(), rig));
        }
        for (t, rig) in rigs {
            for value in ["one", "two", "three", "four"] {
                rig.write(&t, value).await;
            }
            for (action, version) in [("delete", 2), ("destroy", 1)] {
                let uri = format!("/v1/secret/{action}/app/db");
                let body = json!({ "versions": [version] });
                assert_eq!(rig.send("POST", &uri, &t, body).await.0, StatusCode::OK);
            }
            // (status, value) of a read on `mount`; the error's body says
            // why, in the mount's own shape.
            let read = |mount: &'static str, version: Option<u32>| {
                let (rig, t) = (&rig, &t);
                async move {
                    let q = version.map(|v| format!("?version={v}")).unwrap_or_default();
                    let uri = format!("/v1/{mount}/data/app/db{q}");
                    let (status, body) = rig.send("GET", &uri, t, Value::Null).await;
                    let value = match mount {
                        "secret" => body["data"]
                            .as_str()
                            .map(|d| String::from_utf8(base64_decode(d).unwrap()).unwrap()),
                        _ => body["data"]["data"]["value"].as_str().map(str::to_string),
                    };
                    let why = match mount {
                        "secret" => body["code"].clone(),
                        _ => body["errors"][0].clone(),
                    };
                    assert_eq!(
                        value.is_none(),
                        why.is_string(),
                        "{mount} {version:?}: {body}"
                    );
                    // Not found names the path, on either backend.
                    let text = match mount {
                        "secret" => &body["message"],
                        _ => &body["errors"][0],
                    };
                    if status == StatusCode::NOT_FOUND {
                        let named = text.as_str().unwrap().contains("\"app/db\"");
                        assert!(named, "{mount} {version:?}: {body}");
                    }
                    (status, value)
                }
            };
            let value = |v: &str| (StatusCode::OK, Some(v.to_string()));
            for mount in ["secret", "kv"] {
                assert_eq!(read(mount, Some(2)).await, (StatusCode::NOT_FOUND, None));
                assert_eq!(read(mount, Some(1)).await, (StatusCode::GONE, None));
                assert_eq!(read(mount, Some(3)).await, value("three"));
                assert_eq!(read(mount, Some(4)).await, value("four"));
                assert_eq!(read(mount, None).await, value("four"));
            }
            // The current version deleted, the latest is the one before it.
            let body = json!({ "versions": [] });
            let uri = "/v1/secret/delete/app/db";
            assert_eq!(rig.send("POST", uri, &t, body).await.0, StatusCode::OK);
            for mount in ["secret", "kv"] {
                assert_eq!(read(mount, Some(4)).await, (StatusCode::NOT_FOUND, None));
                assert_eq!(read(mount, None).await, value("three"));
            }
        }
    }
}
