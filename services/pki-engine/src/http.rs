//! Axum REST route handlers for the PKI engine.
//!
//! All routes are under `/v1/pki/` and are scoped to the tenant in the caller's
//! verified token.  CA private key material is encrypted at rest via
//! `key_protect::RootKek`; keys are never returned in API responses.
//!
//! # Blocking operations
//!
//! Certificate generation (rcgen) is synchronous CPU work.  All calls to the
//! `ca` module are wrapped in `tokio::task::spawn_blocking` so they do not
//! stall the async executor.

use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ca;
use crate::error::PkiError;
use crate::key_protect::RootKek;
use crate::policy_client::PolicyClient;
use crate::store::PkiStore;
use crate::types::{IssuedCert, KeyType, KeyUsage, PkiRole, TenantCa};

// ---------------------------------------------------------------------------
// Shared application state
// ---------------------------------------------------------------------------

/// State shared across all axum handlers.
///
/// `store` is type-erased so handlers are agnostic of the concrete backend
/// (in-memory vs PostgreSQL).  `kek` is the service-level root KEK used to
/// encrypt/decrypt CA private keys; it is loaded once at startup.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn PkiStore>,
    pub kek: Arc<RootKek>,
    /// Every handler asks it before acting.
    pub policy: PolicyClient,
}

// ---------------------------------------------------------------------------
// Error response helper
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn pki_error_response(err: PkiError) -> (StatusCode, Json<ErrorBody>) {
    let status = match err.http_status() {
        400 => StatusCode::BAD_REQUEST,
        404 => StatusCode::NOT_FOUND,
        409 => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(ErrorBody {
            error: err.to_string(),
        }),
    )
}

// ---------------------------------------------------------------------------
// Header extraction
// ---------------------------------------------------------------------------

/// The caller's tenant, once policy-engine allows `action` on `resource`.
///
/// The identity comes from a verified token via
/// [`wslvault_core::auth::resolve_identity`]. Authenticating alone used to be
/// enough here, so any token of a tenant, however narrow its policies, could
/// create or replace the tenant's CA and issue certificates from it.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
    resource: &str,
) -> Result<String, (StatusCode, Json<ErrorBody>)> {
    let refuse = |status, error: String| (status, Json(ErrorBody { error }));
    let identity = wslvault_core::auth::resolve_identity(headers)
        .await
        .map_err(|e| refuse(StatusCode::UNAUTHORIZED, e.to_string()))?;
    state
        .policy
        .authorize(
            &identity.tenant_id,
            &identity.principal_id,
            &identity.policies,
            action,
            resource,
        )
        .await
        .map_err(|e| {
            let status = match e {
                wslvault_core::VaultError::PermissionDenied { .. } => StatusCode::FORBIDDEN,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            };
            refuse(status, e.to_string())
        })?;
    Ok(identity.tenant_id)
}

/// A role name must be one path segment and not a glob, or the resource
/// `pki/roles/<name>` could match policy rules meant for other roles: `a/b`
/// slips past a deny on `pki/issue/*`.
fn check_role_name(name: &str) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    if name.is_empty() || name.contains(['/', '*']) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: format!("invalid role name {name:?}: must be non-empty, without '/' or '*'"),
            }),
        ));
    }
    Ok(())
}

/// The key type to generate for a CA or role: `requested`, or ECDSA P-256
/// when absent. An unknown type, or one the engine cannot generate (RSA), is
/// refused rather than replaced.
fn key_type_to_generate(requested: Option<&str>) -> Result<KeyType, PkiError> {
    let key_type: KeyType = requested
        .unwrap_or("ecdsa-p256")
        .parse()
        .map_err(|reason: String| PkiError::invalid("key_type", reason))?;
    if key_type != KeyType::EcdsaP256 {
        return Err(PkiError::invalid(
            "key_type",
            format!("{key_type} is not supported: this engine can only generate ecdsa-p256 keys"),
        ));
    }
    Ok(key_type)
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

/// POST /v1/pki/ca/generate
#[derive(Deserialize, utoipa::ToSchema)]
pub struct GenerateCaRequest {
    /// Subject Common Name of the root CA, e.g. `"Acme Root CA"`.
    pub common_name: String,
    /// Validity period in seconds (default: 3 years = 94_608_000).
    pub ttl_seconds: Option<i64>,
    /// Key type: only `"ecdsa-p256"` (the default); anything else is refused.
    pub key_type: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct GenerateCaResponse {
    pub cert_pem: String,
    pub serial: String,
}

/// GET /v1/pki/ca
#[derive(Serialize, utoipa::ToSchema)]
pub struct GetCaResponse {
    pub cert_pem: String,
}

/// POST /v1/pki/ca/import
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ImportCaRequest {
    /// PEM-encoded CA certificate.
    pub cert_pem: String,
    /// PEM-encoded CA private key.
    pub key_pem: String,
}

/// POST/GET /v1/pki/roles/:name — role creation/update request body.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpsertRoleRequest {
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allow_subdomains: bool,
    #[serde(default)]
    pub allow_bare_domains: bool,
    /// Maximum TTL in seconds (default: 86_400 = 1 day).
    pub max_ttl_seconds: Option<i64>,
    /// Key type for issued leaf certs, and the key type a signed CSR must
    /// have: only `"ecdsa-p256"` (the default); anything else is refused.
    pub key_type: Option<String>,
    /// Usages of every certificate the role issues or signs. Extended key
    /// usages: `"server_auth"`, `"client_auth"`, `"code_signing"`,
    /// `"email_protection"`, `"time_stamping"`, `"ocsp_signing"`; key usages:
    /// `"digital_signature"`, `"key_encipherment"`. Any other value is
    /// refused. Absent: `server_auth` and `client_auth`. A list without an
    /// extended key usage (empty, or key usages only) gives certificates no
    /// usage limit. `key_encipherment` does not belong on an ECDSA key.
    /// Versions before this one read a role holding either key usage as one
    /// with no usages at all.
    #[serde(default)]
    pub key_usages: Option<Vec<String>>,
    #[serde(default)]
    pub allow_ip_sans: bool,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RoleResponse {
    pub name: String,
    pub allowed_domains: Vec<String>,
    pub allow_subdomains: bool,
    pub allow_bare_domains: bool,
    pub max_ttl_seconds: i64,
    pub key_type: String,
    #[schema(value_type = Vec<String>)]
    pub key_usages: Vec<KeyUsage>,
    pub allow_ip_sans: bool,
}

impl From<PkiRole> for RoleResponse {
    fn from(r: PkiRole) -> Self {
        RoleResponse {
            name: r.name,
            allowed_domains: r.allowed_domains,
            allow_subdomains: r.allow_subdomains,
            allow_bare_domains: r.allow_bare_domains,
            max_ttl_seconds: r.max_ttl_seconds,
            key_type: r.key_type.to_string(),
            key_usages: r.key_usages,
            allow_ip_sans: r.allow_ip_sans,
        }
    }
}

/// POST /v1/pki/issue/:role_name
#[derive(Deserialize, utoipa::ToSchema)]
pub struct IssueRequest {
    pub common_name: String,
    #[serde(default)]
    pub alt_names: Vec<String>,
    /// IP address SANs as strings, e.g. `["10.0.0.1"]` (only accepted when the role allows them).
    #[serde(default)]
    pub ip_sans: Vec<String>,
    pub ttl_seconds: Option<i64>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct IssueResponse {
    pub certificate: String,
    pub private_key: String,
    pub ca_chain: String,
    pub serial: String,
    pub expiration: String,
}

/// POST /v1/pki/sign/:role_name
#[derive(Deserialize, utoipa::ToSchema)]
pub struct SignCsrRequest {
    /// PEM-encoded certificate signing request.
    pub csr: String,
    pub ttl_seconds: Option<i64>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SignCsrResponse {
    pub certificate: String,
    pub ca_chain: String,
    pub serial: String,
    pub expiration: String,
}

/// POST /v1/pki/revoke
#[derive(Deserialize, utoipa::ToSchema)]
pub struct RevokeRequest {
    /// Hex-encoded certificate serial number.
    pub serial: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RevokeResponse {
    pub revocation_time: String,
}

// ---------------------------------------------------------------------------
// OpenAPI document
// ---------------------------------------------------------------------------

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        generate_ca_handler,
        get_ca_handler,
        import_ca_handler,
        upsert_role_handler,
        get_role_handler,
        delete_role_handler,
        issue_handler,
        sign_csr_handler,
        revoke_handler,
        crl_handler,
    ),
    components(schemas(
        GenerateCaRequest,
        GenerateCaResponse,
        GetCaResponse,
        ImportCaRequest,
        UpsertRoleRequest,
        RoleResponse,
        IssueRequest,
        IssueResponse,
        SignCsrRequest,
        SignCsrResponse,
        RevokeRequest,
        RevokeResponse,
    )),
    tags(
        (name = "pki-ca", description = "CA management"),
        (name = "pki-roles", description = "Role management"),
        (name = "pki-issue", description = "Certificate issuance"),
        (name = "pki-revoke", description = "Revocation and CRL"),
    ),
    info(
        title = "PKI Engine API",
        version = "0.1.0",
        description = "WSLVault internal certificate authority REST API",
    )
)]
pub struct ApiDoc;

// ---------------------------------------------------------------------------
// CA handlers
// ---------------------------------------------------------------------------

/// POST /v1/pki/ca/generate — generate a self-signed root CA for this tenant.
#[utoipa::path(
    post,
    path = "/v1/pki/ca/generate",
    request_body = GenerateCaRequest,
    responses(
        (status = 201, body = GenerateCaResponse),
        (status = 400, description = "Unknown or unsupported key type"),
        (status = 409, description = "CA already exists for this tenant"),
    ),
    tag = "pki-ca"
)]
pub async fn generate_ca_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GenerateCaRequest>,
) -> impl IntoResponse {
    let tenant_id = match authorize(&state, &headers, "write", "pki/ca").await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let key_type = match key_type_to_generate(body.key_type.as_deref()) {
        Ok(k) => k,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let ttl = body.ttl_seconds.unwrap_or(94_608_000); // 3 years
    let common_name = body.common_name.clone();

    // Certificate generation is CPU-bound; run it on the blocking thread pool.
    let ca_output =
        match tokio::task::spawn_blocking(move || ca::generate_ca(&common_name, ttl, &key_type))
            .await
        {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return pki_error_response(e).into_response(),
            Err(join_err) => {
                return pki_error_response(PkiError::CertGenerationFailed {
                    reason: format!("spawn_blocking panic: {join_err}"),
                })
                .into_response()
            }
        };

    // Encrypt the CA private key at rest.
    let encrypted_key = match state.kek.encrypt_ca_key(&tenant_id, &ca_output.key_pem) {
        Ok(e) => e,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let record = TenantCa {
        tenant_id: tenant_id.clone(),
        cert_pem: ca_output.cert_pem.clone(),
        encrypted_key_b64: encrypted_key,
        key_version: state.kek.version,
        created_at: Utc::now(),
    };

    match state.store.create_ca(record).await {
        Ok(()) => (
            StatusCode::CREATED,
            Json(GenerateCaResponse {
                cert_pem: ca_output.cert_pem,
                serial: ca_output.serial,
            }),
        )
            .into_response(),
        Err(e) => pki_error_response(e).into_response(),
    }
}

/// GET /v1/pki/ca — return the tenant CA certificate (PEM).
#[utoipa::path(
    get,
    path = "/v1/pki/ca",
    responses(
        (status = 200, body = GetCaResponse),
        (status = 404, description = "No CA configured"),
    ),
    tag = "pki-ca"
)]
pub async fn get_ca_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let tenant_id = match authorize(&state, &headers, "read", "pki/ca").await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    match state.store.get_ca(&tenant_id).await {
        Ok(ca) => (
            StatusCode::OK,
            Json(GetCaResponse {
                cert_pem: ca.cert_pem,
            }),
        )
            .into_response(),
        Err(e) => pki_error_response(e).into_response(),
    }
}

/// POST /v1/pki/ca/import — import an existing CA cert + key.
#[utoipa::path(
    post,
    path = "/v1/pki/ca/import",
    request_body = ImportCaRequest,
    responses(
        (status = 200, body = GetCaResponse),
        (status = 400, description = "Not a CA certificate, or a key that is not its own"),
    ),
    tag = "pki-ca"
)]
pub async fn import_ca_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ImportCaRequest>,
) -> impl IntoResponse {
    let tenant_id = match authorize(&state, &headers, "write", "pki/ca").await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = ca::check_ca_import(&body.cert_pem, &body.key_pem) {
        return pki_error_response(e).into_response();
    }

    let encrypted_key = {
        let key_pem_zeroized = Zeroizing::new(body.key_pem.clone());
        match state.kek.encrypt_ca_key(&tenant_id, &key_pem_zeroized) {
            Ok(e) => e,
            Err(e) => return pki_error_response(e).into_response(),
        }
    };

    let record = TenantCa {
        tenant_id: tenant_id.clone(),
        cert_pem: body.cert_pem.clone(),
        encrypted_key_b64: encrypted_key,
        key_version: state.kek.version,
        created_at: Utc::now(),
    };

    match state.store.upsert_ca(record).await {
        Ok(()) => (
            StatusCode::OK,
            Json(GetCaResponse {
                cert_pem: body.cert_pem,
            }),
        )
            .into_response(),
        Err(e) => pki_error_response(e).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Role handlers
// ---------------------------------------------------------------------------

/// POST /v1/pki/roles/:name — create or update a role.
#[utoipa::path(
    post,
    path = "/v1/pki/roles/{name}",
    params(
        ("name" = String, Path, description = "Role name"),
    ),
    request_body = UpsertRoleRequest,
    responses(
        (status = 200, body = RoleResponse),
        (status = 400, description = "Invalid request"),
    ),
    tag = "pki-roles"
)]
pub async fn upsert_role_handler(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpsertRoleRequest>,
) -> impl IntoResponse {
    if let Err(e) = check_role_name(&name) {
        return e.into_response();
    }
    let tenant_id = match authorize(&state, &headers, "write", &format!("pki/roles/{name}")).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    let key_type = match key_type_to_generate(body.key_type.as_deref()) {
        Ok(k) => k,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let key_usages: Vec<KeyUsage> = match body.key_usages.map_or_else(
        || Ok(KeyUsage::DEFAULTS.to_vec()),
        |names| {
            names
                .iter()
                .map(|s| {
                    serde_json::from_value(serde_json::Value::String(s.clone())).map_err(|_| {
                        PkiError::invalid("key_usages", format!("unknown key usage {s:?}"))
                    })
                })
                .collect()
        },
    ) {
        Ok(u) => u,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let now = Utc::now();
    let role = PkiRole {
        tenant_id: tenant_id.clone(),
        name: name.clone(),
        allowed_domains: body.allowed_domains,
        allow_subdomains: body.allow_subdomains,
        allow_bare_domains: body.allow_bare_domains,
        max_ttl_seconds: body.max_ttl_seconds.unwrap_or(86_400),
        key_type,
        key_usages,
        allow_ip_sans: body.allow_ip_sans,
        created_at: now,
        updated_at: now,
    };

    match state.store.upsert_role(role.clone()).await {
        Ok(()) => (StatusCode::OK, Json(RoleResponse::from(role))).into_response(),
        Err(e) => pki_error_response(e).into_response(),
    }
}

/// GET /v1/pki/roles/:name
#[utoipa::path(
    get,
    path = "/v1/pki/roles/{name}",
    params(
        ("name" = String, Path, description = "Role name"),
    ),
    responses(
        (status = 200, body = RoleResponse),
        (status = 404, description = "Role not found"),
    ),
    tag = "pki-roles"
)]
pub async fn get_role_handler(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = check_role_name(&name) {
        return e.into_response();
    }
    let tenant_id = match authorize(&state, &headers, "read", &format!("pki/roles/{name}")).await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    match state.store.get_role(&tenant_id, &name).await {
        Ok(role) => (StatusCode::OK, Json(RoleResponse::from(role))).into_response(),
        Err(e) => pki_error_response(e).into_response(),
    }
}

/// DELETE /v1/pki/roles/:name
#[utoipa::path(
    delete,
    path = "/v1/pki/roles/{name}",
    params(
        ("name" = String, Path, description = "Role name"),
    ),
    responses(
        (status = 204, description = "Role deleted"),
        (status = 404, description = "Role not found"),
    ),
    tag = "pki-roles"
)]
pub async fn delete_role_handler(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(e) = check_role_name(&name) {
        return e.into_response();
    }
    let tenant_id = match authorize(&state, &headers, "delete", &format!("pki/roles/{name}")).await
    {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    match state.store.delete_role(&tenant_id, &name).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => pki_error_response(e).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Issuance handlers
// ---------------------------------------------------------------------------

/// POST /v1/pki/issue/:role_name — issue a leaf certificate.
#[utoipa::path(
    post,
    path = "/v1/pki/issue/{role_name}",
    params(
        ("role_name" = String, Path, description = "Role name"),
    ),
    request_body = IssueRequest,
    responses(
        (status = 200, body = IssueResponse),
        (status = 400, description = "Role constraint violated or invalid params"),
        (status = 404, description = "Role or CA not found"),
        (status = 500, description = "The certificate could not be recorded, so it is not returned"),
    ),
    tag = "pki-issue"
)]
pub async fn issue_handler(
    State(state): State<AppState>,
    Path(role_name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<IssueRequest>,
) -> impl IntoResponse {
    if let Err(e) = check_role_name(&role_name) {
        return e.into_response();
    }
    let tenant_id =
        match authorize(&state, &headers, "write", &format!("pki/issue/{role_name}")).await {
            Ok(t) => t,
            Err(e) => return e.into_response(),
        };

    // Fetch CA and role concurrently to minimise latency.
    let (ca_result, role_result) = tokio::join!(
        state.store.get_ca(&tenant_id),
        state.store.get_role(&tenant_id, &role_name),
    );

    let tenant_ca = match ca_result {
        Ok(c) => c,
        Err(e) => return pki_error_response(e).into_response(),
    };
    let role = match role_result {
        Ok(r) => r,
        Err(e) => return pki_error_response(e).into_response(),
    };

    // Decrypt CA private key.
    let ca_key_bytes = match state
        .kek
        .decrypt_ca_key(&tenant_id, &tenant_ca.encrypted_key_b64)
    {
        Ok(b) => b,
        Err(e) => return pki_error_response(e).into_response(),
    };
    let ca_key_pem = match std::str::from_utf8(&ca_key_bytes) {
        Ok(s) => Zeroizing::new(s.to_string()),
        Err(_) => {
            return pki_error_response(PkiError::KeyEncryptionError {
                reason: "CA key is not valid UTF-8".into(),
            })
            .into_response()
        }
    };

    let ip_sans: Vec<IpAddr> = match body
        .ip_sans
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|_| PkiError::invalid("ip_sans", format!("not an IP address: {s:?}")))
        })
        .collect()
    {
        Ok(ips) => ips,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let ca_cert_pem = tenant_ca.cert_pem.clone();
    let ttl = body.ttl_seconds.unwrap_or(0);
    let common_name = body.common_name.clone();
    let alt_names = body.alt_names.clone();

    let issue_result = tokio::task::spawn_blocking(move || {
        ca::issue_leaf(
            &ca_cert_pem,
            &ca_key_pem,
            &role,
            &common_name,
            &alt_names,
            &ip_sans,
            ttl,
        )
    })
    .await;

    let out = match issue_result {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return pki_error_response(e).into_response(),
        Err(je) => {
            return pki_error_response(PkiError::CertGenerationFailed {
                reason: format!("spawn_blocking panic: {je}"),
            })
            .into_response()
        }
    };

    // Record issued cert.
    let cert_record = IssuedCert {
        id: Uuid::now_v7().to_string(),
        tenant_id: tenant_id.clone(),
        role_name: role_name.clone(),
        serial: out.serial.clone(),
        common_name: body.common_name.clone(),
        not_after: out.not_after,
        revoked_at: None,
        created_at: Utc::now(),
    };

    // A certificate the store has no record of could never be revoked.
    if let Err(e) = state.store.record_cert(cert_record).await {
        tracing::error!(error = %e, "failed to record issued certificate; not returning it");
        return pki_error_response(e).into_response();
    }

    (
        StatusCode::OK,
        Json(IssueResponse {
            certificate: out.cert_pem,
            private_key: out.private_key_pem.as_str().to_string(),
            ca_chain: out.ca_chain_pem,
            serial: out.serial,
            expiration: out.not_after.to_rfc3339(),
        }),
    )
        .into_response()
}

/// POST /v1/pki/sign/:role_name — sign a CSR.
#[utoipa::path(
    post,
    path = "/v1/pki/sign/{role_name}",
    params(
        ("role_name" = String, Path, description = "Role name"),
    ),
    request_body = SignCsrRequest,
    responses(
        (status = 200, body = SignCsrResponse),
        (status = 400, description = "Invalid CSR or role constraint violated"),
        (status = 404, description = "Role or CA not found"),
        (status = 500, description = "The certificate could not be recorded, so it is not returned"),
    ),
    tag = "pki-issue"
)]
pub async fn sign_csr_handler(
    State(state): State<AppState>,
    Path(role_name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SignCsrRequest>,
) -> impl IntoResponse {
    if let Err(e) = check_role_name(&role_name) {
        return e.into_response();
    }
    let tenant_id =
        match authorize(&state, &headers, "write", &format!("pki/sign/{role_name}")).await {
            Ok(t) => t,
            Err(e) => return e.into_response(),
        };

    let (ca_result, role_result) = tokio::join!(
        state.store.get_ca(&tenant_id),
        state.store.get_role(&tenant_id, &role_name),
    );

    let tenant_ca = match ca_result {
        Ok(c) => c,
        Err(e) => return pki_error_response(e).into_response(),
    };
    let role = match role_result {
        Ok(r) => r,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let ca_key_bytes = match state
        .kek
        .decrypt_ca_key(&tenant_id, &tenant_ca.encrypted_key_b64)
    {
        Ok(b) => b,
        Err(e) => return pki_error_response(e).into_response(),
    };
    let ca_key_pem = match std::str::from_utf8(&ca_key_bytes) {
        Ok(s) => Zeroizing::new(s.to_string()),
        Err(_) => {
            return pki_error_response(PkiError::KeyEncryptionError {
                reason: "CA key is not valid UTF-8".into(),
            })
            .into_response()
        }
    };

    let ca_cert_pem = tenant_ca.cert_pem.clone();
    let csr_pem = body.csr.clone();
    let ttl = body.ttl_seconds.unwrap_or(0);

    let sign_result = tokio::task::spawn_blocking(move || {
        ca::sign_csr(&ca_cert_pem, &ca_key_pem, &role, &csr_pem, ttl)
    })
    .await;

    let out = match sign_result {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return pki_error_response(e).into_response(),
        Err(je) => {
            return pki_error_response(PkiError::CertGenerationFailed {
                reason: format!("spawn_blocking panic: {je}"),
            })
            .into_response()
        }
    };

    let cert_record = IssuedCert {
        id: Uuid::now_v7().to_string(),
        tenant_id: tenant_id.clone(),
        role_name: role_name.clone(),
        serial: out.serial.clone(),
        common_name: out.common_name.clone(),
        not_after: out.not_after,
        revoked_at: None,
        created_at: Utc::now(),
    };

    if let Err(e) = state.store.record_cert(cert_record).await {
        tracing::error!(error = %e, "failed to record CSR-signed certificate; not returning it");
        return pki_error_response(e).into_response();
    }

    (
        StatusCode::OK,
        Json(SignCsrResponse {
            certificate: out.cert_pem,
            ca_chain: out.ca_chain_pem,
            serial: out.serial,
            expiration: out.not_after.to_rfc3339(),
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Revocation handlers
// ---------------------------------------------------------------------------

/// POST /v1/pki/revoke — revoke a certificate by serial.
#[utoipa::path(
    post,
    path = "/v1/pki/revoke",
    request_body = RevokeRequest,
    responses(
        (status = 200, body = RevokeResponse),
        (status = 404, description = "Certificate serial not found"),
        (status = 409, description = "Already revoked"),
    ),
    tag = "pki-revoke"
)]
pub async fn revoke_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RevokeRequest>,
) -> impl IntoResponse {
    let tenant_id = match authorize(&state, &headers, "write", "pki/revoke").await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    match state.store.revoke_cert(&tenant_id, &body.serial).await {
        Ok(()) => {
            let now = Utc::now();
            (
                StatusCode::OK,
                Json(RevokeResponse {
                    revocation_time: now.to_rfc3339(),
                }),
            )
                .into_response()
        }
        Err(e) => pki_error_response(e).into_response(),
    }
}

/// GET /v1/pki/crl — return the current CRL in PEM format.
///
/// The CRL is generated on-demand from the revocation records in the store and
/// signed with the tenant CA key.
#[utoipa::path(
    get,
    path = "/v1/pki/crl",
    responses(
        (status = 200, description = "PEM-encoded CRL"),
        (status = 404, description = "CA not configured"),
    ),
    tag = "pki-revoke"
)]
pub async fn crl_handler(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let tenant_id = match authorize(&state, &headers, "read", "pki/crl").await {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    // Before the revocations are read: see ca::build_crl_pem.
    let now = Utc::now();
    let (ca_result, revoked_result) = tokio::join!(
        state.store.get_ca(&tenant_id),
        state.store.list_revoked_certs(&tenant_id),
    );

    let tenant_ca = match ca_result {
        Ok(c) => c,
        Err(e) => return pki_error_response(e).into_response(),
    };
    let revoked_certs = match revoked_result {
        Ok(r) => r,
        Err(e) => return pki_error_response(e).into_response(),
    };

    let ca_key_bytes = match state
        .kek
        .decrypt_ca_key(&tenant_id, &tenant_ca.encrypted_key_b64)
    {
        Ok(b) => b,
        Err(e) => return pki_error_response(e).into_response(),
    };
    let ca_key_pem = match std::str::from_utf8(&ca_key_bytes) {
        Ok(s) => Zeroizing::new(s.to_string()),
        Err(_) => {
            return pki_error_response(PkiError::KeyEncryptionError {
                reason: "CA key is not valid UTF-8".into(),
            })
            .into_response()
        }
    };

    let ca_cert_pem = tenant_ca.cert_pem.clone();

    // Collect (serial_hex, revoked_at) pairs.
    let revoked_entries: Vec<(String, chrono::DateTime<Utc>)> = revoked_certs
        .into_iter()
        .filter_map(|c| c.revoked_at.map(|at| (c.serial, at)))
        .collect();

    let crl_result = tokio::task::spawn_blocking(move || {
        ca::build_crl_pem(&ca_cert_pem, &ca_key_pem, &revoked_entries, now)
    })
    .await;

    match crl_result {
        Ok(Ok(crl_pem)) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/x-pem-file")],
            crl_pem,
        )
            .into_response(),
        Ok(Err(e)) => pki_error_response(e).into_response(),
        Err(je) => pki_error_response(PkiError::CertGenerationFailed {
            reason: format!("CRL generation panic: {je}"),
        })
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryPkiStore;

    #[test]
    fn a_role_name_is_one_literal_segment() {
        assert!(check_role_name("web-prod.v2").is_ok());
        for bad in ["", "a/b", "prod/", "*", "web*"] {
            assert!(check_role_name(bad).is_err(), "{bad:?} must be refused");
        }
    }

    /// A valid token is not enough: with policy-engine unreachable the request
    /// is refused and no CA is created.
    #[tokio::test]
    async fn issuing_a_ca_needs_a_policy_decision() {
        const SECRET: &str = "test-secret-at-least-32-bytes-long!!";
        std::env::set_var("VAULT_JWT_SECRET", SECRET);
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &serde_json::json!({
                "sub": "key-1",
                "tenant_id": "acme",
                "policies": ["default"],
                "exp": Utc::now().timestamp() + 3600,
            }),
            &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap();

        let store = Arc::new(InMemoryPkiStore::new());
        let state = AppState {
            store: store.clone(),
            kek: Arc::new(RootKek::new_for_test([7; 32])),
            policy: PolicyClient::new("http://127.0.0.1:1".into()),
        };
        let generate = |headers: HeaderMap| {
            generate_ca_handler(
                State(state.clone()),
                headers,
                Json(GenerateCaRequest {
                    common_name: "Acme Root".into(),
                    ttl_seconds: None,
                    key_type: None,
                }),
            )
        };

        let anonymous = generate(HeaderMap::new()).await.into_response();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        let refused = generate(headers).await.into_response();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(store.get_ca("acme").await.is_err(), "no CA may be created");
    }

    // ---- Handlers past a policy-engine that allows everything ---------------

    use crate::policy_client::policy_proto::policy_service_server::{
        PolicyService, PolicyServiceServer,
    };
    use crate::policy_client::policy_proto::*;
    use crate::types::IssuedCert;
    use tonic::{Request, Response, Status};

    struct AllowAll;

    #[tonic::async_trait]
    impl PolicyService for AllowAll {
        async fn authorize(
            &self,
            _: Request<AuthorizeRequest>,
        ) -> Result<Response<AuthorizeResponse>, Status> {
            Ok(Response::new(AuthorizeResponse {
                allowed: true,
                ..Default::default()
            }))
        }
        async fn put_policy(
            &self,
            _: Request<PutPolicyRequest>,
        ) -> Result<Response<PutPolicyResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
        async fn delete_policy(
            &self,
            _: Request<DeletePolicyRequest>,
        ) -> Result<Response<DeletePolicyResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
        async fn list_policies(
            &self,
            _: Request<ListPoliciesRequest>,
        ) -> Result<Response<ListPoliciesResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
        async fn get_policy(
            &self,
            _: Request<GetPolicyRequest>,
        ) -> Result<Response<GetPolicyResponse>, Status> {
            Err(Status::unimplemented("test"))
        }
    }

    /// State over `store`, with a policy-engine that allows every request.
    async fn allowed(store: Arc<dyn PkiStore>) -> AppState {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(PolicyServiceServer::new(AllowAll))
                .serve_with_incoming(incoming),
        );
        AppState {
            store,
            kek: Arc::new(RootKek::new_for_test([7; 32])),
            policy: PolicyClient::new(format!("http://{addr}")),
        }
    }

    /// Headers with a token for tenant `acme`.
    fn acme() -> HeaderMap {
        const SECRET: &str = "test-secret-at-least-32-bytes-long!!";
        std::env::set_var("VAULT_JWT_SECRET", SECRET);
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &serde_json::json!({
                "sub": "key-1",
                "tenant_id": "acme",
                "policies": ["default"],
                "exp": Utc::now().timestamp() + 3600,
            }),
            &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers
    }

    async fn body(response: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn generate_ca(state: &AppState, key_type: Option<&str>) -> axum::response::Response {
        generate_ca_handler(
            State(state.clone()),
            acme(),
            Json(GenerateCaRequest {
                common_name: "Acme Root".into(),
                ttl_seconds: None,
                key_type: key_type.map(String::from),
            }),
        )
        .await
        .into_response()
    }

    async fn upsert_role(
        state: &AppState,
        key_type: Option<&str>,
        key_usages: Option<&[&str]>,
    ) -> axum::response::Response {
        upsert_role_handler(
            State(state.clone()),
            Path("web".into()),
            acme(),
            Json(UpsertRoleRequest {
                allowed_domains: vec!["example.com".into()],
                allow_subdomains: true,
                allow_bare_domains: false,
                max_ttl_seconds: None,
                key_type: key_type.map(String::from),
                key_usages: key_usages.map(|u| u.iter().map(|u| u.to_string()).collect()),
                allow_ip_sans: false,
            }),
        )
        .await
        .into_response()
    }

    /// A key type the engine does not know, or cannot generate, is refused
    /// with 400 on a CA and on a role, never replaced by ECDSA.
    #[tokio::test]
    async fn unknown_and_unsupported_key_types_are_refused() {
        let store = Arc::new(InMemoryPkiStore::new());
        let state = allowed(store.clone()).await;

        for key_type in ["rsa-2048", "rsa-4096", "ed25519", "bogus"] {
            let ca = generate_ca(&state, Some(key_type)).await;
            assert_eq!(ca.status(), StatusCode::BAD_REQUEST, "{key_type}");
            assert!(
                body(ca).await.contains("validation error: key_type"),
                "{key_type} must be refused as a request error"
            );
            let role = upsert_role(&state, Some(key_type), Some(&["server_auth"])).await;
            assert_eq!(role.status(), StatusCode::BAD_REQUEST, "{key_type}");
        }
        assert!(store.get_ca("acme").await.is_err());
        assert!(store.get_role("acme", "web").await.is_err());

        let ca = generate_ca(&state, None).await;
        assert_eq!(ca.status(), StatusCode::CREATED);
        let role = upsert_role(&state, Some("ecdsa-p256"), Some(&["server_auth"])).await;
        assert_eq!(role.status(), StatusCode::OK);
    }

    /// An unknown key usage is refused, not dropped.
    #[tokio::test]
    async fn unknown_key_usages_are_refused() {
        let store = Arc::new(InMemoryPkiStore::new());
        let state = allowed(store.clone()).await;

        let role = upsert_role(&state, None, Some(&["server_auth", "server-auth"])).await;
        assert_eq!(role.status(), StatusCode::BAD_REQUEST);
        assert!(body(role).await.contains("server-auth"));
        assert!(store.get_role("acme", "web").await.is_err());

        let role = upsert_role(&state, None, Some(&["server_auth", "client_auth"])).await;
        assert_eq!(role.status(), StatusCode::OK);
        let stored = store.get_role("acme", "web").await.unwrap();
        assert_eq!(
            stored.key_usages,
            vec![KeyUsage::ServerAuth, KeyUsage::ClientAuth]
        );
    }

    /// A role created without key_usages gets Vault's defaults rather than
    /// none (which would leave its certificates good for any usage), and
    /// reading a role returns its key_usages.
    #[tokio::test]
    async fn a_role_without_key_usages_gets_the_defaults_and_shows_them() {
        let store = Arc::new(InMemoryPkiStore::new());
        let state = allowed(store.clone()).await;

        let created = upsert_role(&state, None, None).await;
        assert_eq!(created.status(), StatusCode::OK);
        let defaults = serde_json::json!(["server_auth", "client_auth"]);
        let created: serde_json::Value = serde_json::from_str(&body(created).await).unwrap();
        assert_eq!(created["key_usages"], defaults);

        let read = get_role_handler(State(state.clone()), Path("web".into()), acme())
            .await
            .into_response();
        assert_eq!(read.status(), StatusCode::OK);
        let read: serde_json::Value = serde_json::from_str(&body(read).await).unwrap();
        assert_eq!(read["key_usages"], defaults);
        assert_eq!(
            store.get_role("acme", "web").await.unwrap().key_usages,
            KeyUsage::DEFAULTS.to_vec()
        );
    }

    /// An in-memory store that can be made to fail record_cert, and notes
    /// when it last read the revocations.
    #[derive(Default)]
    struct TestStore {
        inner: InMemoryPkiStore,
        fail_record: bool,
        revocations_read_at: std::sync::Mutex<Option<chrono::DateTime<Utc>>>,
    }

    #[async_trait::async_trait]
    impl PkiStore for TestStore {
        async fn create_ca(&self, ca: TenantCa) -> Result<(), PkiError> {
            self.inner.create_ca(ca).await
        }
        async fn get_ca(&self, tenant_id: &str) -> Result<TenantCa, PkiError> {
            self.inner.get_ca(tenant_id).await
        }
        async fn upsert_ca(&self, ca: TenantCa) -> Result<(), PkiError> {
            self.inner.upsert_ca(ca).await
        }
        async fn upsert_role(&self, role: PkiRole) -> Result<(), PkiError> {
            self.inner.upsert_role(role).await
        }
        async fn get_role(&self, tenant_id: &str, name: &str) -> Result<PkiRole, PkiError> {
            self.inner.get_role(tenant_id, name).await
        }
        async fn delete_role(&self, tenant_id: &str, name: &str) -> Result<(), PkiError> {
            self.inner.delete_role(tenant_id, name).await
        }
        async fn record_cert(&self, cert: IssuedCert) -> Result<(), PkiError> {
            if self.fail_record {
                return Err(PkiError::Vault(wslvault_core::VaultError::Database {
                    reason: "connection reset".into(),
                }));
            }
            self.inner.record_cert(cert).await
        }
        async fn revoke_cert(&self, tenant_id: &str, serial: &str) -> Result<(), PkiError> {
            self.inner.revoke_cert(tenant_id, serial).await
        }
        async fn list_active_certs(&self, tenant_id: &str) -> Result<Vec<IssuedCert>, PkiError> {
            self.inner.list_active_certs(tenant_id).await
        }
        async fn list_revoked_certs(&self, tenant_id: &str) -> Result<Vec<IssuedCert>, PkiError> {
            *self.revocations_read_at.lock().unwrap() = Some(Utc::now());
            self.inner.list_revoked_certs(tenant_id).await
        }
    }

    /// A certificate that could not be recorded could never be revoked, so
    /// it is not returned: issue and sign answer 500 without it.
    #[tokio::test]
    async fn an_unrecorded_certificate_is_not_returned() {
        let state = allowed(Arc::new(TestStore {
            fail_record: true,
            ..Default::default()
        }))
        .await;
        assert_eq!(
            generate_ca(&state, None).await.status(),
            StatusCode::CREATED
        );
        assert_eq!(
            upsert_role(&state, None, None).await.status(),
            StatusCode::OK
        );

        let issued = issue_handler(
            State(state.clone()),
            Path("web".into()),
            acme(),
            Json(IssueRequest {
                common_name: "api.example.com".into(),
                alt_names: vec![],
                ip_sans: vec![],
                ttl_seconds: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(issued.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body(issued).await.contains("BEGIN"));

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["api.example.com".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "api.example.com");
        let csr = params.serialize_request(&key).unwrap().pem().unwrap();
        let signed = sign_csr_handler(
            State(state.clone()),
            Path("web".into()),
            acme(),
            Json(SignCsrRequest {
                csr,
                ttl_seconds: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(signed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body(signed).await.contains("BEGIN"));
    }

    async fn issue(state: &AppState, ip_sans: &[&str]) -> axum::response::Response {
        issue_handler(
            State(state.clone()),
            Path("web".into()),
            acme(),
            Json(IssueRequest {
                common_name: "api.example.com".into(),
                alt_names: vec![],
                ip_sans: ip_sans.iter().map(|ip| ip.to_string()).collect(),
                ttl_seconds: None,
            }),
        )
        .await
        .into_response()
    }

    /// An ip_sans entry that is not an IP address is refused, not dropped.
    #[tokio::test]
    async fn an_invalid_ip_san_is_refused() {
        let state = allowed(Arc::new(InMemoryPkiStore::new())).await;
        generate_ca(&state, None).await;
        upsert_role(&state, None, None).await;

        let r = issue(&state, &["10.0.0.300"]).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert!(body(r).await.contains("10.0.0.300"));
    }

    /// The CRL number grows from one CRL to the next even within a second,
    /// and is taken before the revocations are read.
    #[tokio::test]
    async fn crl_numbers_increase_and_precede_the_revocations_read() {
        let store = Arc::new(TestStore::default());
        let state = allowed(store.clone()).await;
        generate_ca(&state, None).await;
        upsert_role(&state, None, None).await;
        let issued: serde_json::Value =
            serde_json::from_str(&body(issue(&state, &[]).await).await).unwrap();
        let serial = issued["serial"].as_str().unwrap().to_string();

        let crl = |state: AppState| async move {
            let r = crl_handler(State(state), acme()).await.into_response();
            assert_eq!(r.status(), StatusCode::OK);
            let der = ::pem::parse(body(r).await).unwrap().into_contents();
            let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
            let number = u64::try_from(crl.crl_number().unwrap().clone()).unwrap();
            (number, crl.iter_revoked_certificates().count())
        };
        let read_at = || {
            store
                .revocations_read_at
                .lock()
                .unwrap()
                .unwrap()
                .timestamp_micros() as u64
        };

        let (first, listed) = crl(state.clone()).await;
        assert_eq!(listed, 0);
        assert!(first <= read_at(), "the number is taken before the read");
        let revoked = revoke_handler(State(state.clone()), acme(), Json(RevokeRequest { serial }))
            .await
            .into_response();
        assert_eq!(revoked.status(), StatusCode::OK);
        let (second, listed) = crl(state.clone()).await;
        assert_eq!(listed, 1);
        assert!(second > first, "{second} must follow {first}");
        assert!(second <= read_at());
    }

    /// A CA certificate and key, self-signed by rcgen, adjusted by `edit`.
    fn ca_with(edit: impl FnOnce(&mut rcgen::CertificateParams)) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        edit(&mut params);
        (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
    }

    /// Import takes only a CA certificate together with its own private key,
    /// in a form the engine can issue from; anything else is 400 and leaves
    /// the tenant's CA as it was.
    #[tokio::test]
    async fn import_takes_only_a_ca_with_its_own_key() {
        let store = Arc::new(InMemoryPkiStore::new());
        let state = allowed(store.clone()).await;
        let import = |cert_pem: &str, key_pem: &str| {
            import_ca_handler(
                State(state.clone()),
                acme(),
                Json(ImportCaRequest {
                    cert_pem: cert_pem.into(),
                    key_pem: key_pem.into(),
                }),
            )
        };

        let ca = ca::generate_ca("Acme Root", 3600, &KeyType::EcdsaP256).unwrap();
        let other = ca::generate_ca("Other Root", 3600, &KeyType::EcdsaP256).unwrap();
        let role = PkiRole {
            tenant_id: "acme".into(),
            name: "web".into(),
            allowed_domains: vec!["example.com".into()],
            allow_subdomains: true,
            allow_bare_domains: false,
            max_ttl_seconds: 3600,
            key_type: KeyType::EcdsaP256,
            key_usages: vec![KeyUsage::ServerAuth],
            allow_ip_sans: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let leaf = ca::issue_leaf(
            &ca.cert_pem,
            &ca.key_pem,
            &role,
            "api.example.com",
            &[],
            &[],
            3600,
        )
        .unwrap();
        // A CA certificate rcgen cannot rebuild as an issuer: a SAN with a
        // registeredID name (1.2.3.4).
        let unusable = ca_with(|p| {
            p.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                vec![0x30, 0x05, 0x88, 0x03, 0x2a, 0x03, 0x04],
            )]
        });
        let no_cert_sign = ca_with(|p| {
            p.key_usages = vec![
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::CrlSign,
            ]
        });
        let no_crl_sign = ca_with(|p| {
            p.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ]
        });
        let expired = ca_with(|p| {
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        });
        let not_yet_valid = ca_with(|p| {
            p.not_before = rcgen::date_time_ymd(2099, 1, 1);
            p.not_after = rcgen::date_time_ymd(2100, 1, 1);
        });
        // Two OUs (a custom type with the OU OID adds the second); rcgen keeps
        // one when it rebuilds the subject, so a leaf's issuer would differ.
        let two_ous = ca_with(|p| {
            p.distinguished_name
                .push(rcgen::DnType::OrganizationalUnitName, "a");
            p.distinguished_name
                .push(rcgen::DnType::CustomDnType(vec![2, 5, 4, 11]), "b");
        });
        let two_certs = format!("{}{}", ca.cert_pem, other.cert_pem);
        let leading = format!("junk\n{}", ca.cert_pem);
        let trailing = format!("{}junk\n", ca.cert_pem);

        let (cert, key) = ("cert_pem", "key_pem");
        for (what, cert_pem, key_pem, field) in [
            ("not PEM", "not a certificate", ca.key_pem.as_str(), cert),
            (
                "a leaf",
                leaf.cert_pem.as_str(),
                leaf.private_key_pem.as_str(),
                cert,
            ),
            (
                "another CA's key",
                ca.cert_pem.as_str(),
                other.key_pem.as_str(),
                key,
            ),
            ("not a key", ca.cert_pem.as_str(), "not a key", key),
            ("unusable", unusable.0.as_str(), unusable.1.as_str(), cert),
            (
                "no keyCertSign",
                no_cert_sign.0.as_str(),
                no_cert_sign.1.as_str(),
                cert,
            ),
            (
                "no cRLSign",
                no_crl_sign.0.as_str(),
                no_crl_sign.1.as_str(),
                cert,
            ),
            ("expired", expired.0.as_str(), expired.1.as_str(), cert),
            (
                "not yet valid",
                not_yet_valid.0.as_str(),
                not_yet_valid.1.as_str(),
                cert,
            ),
            ("two OUs", two_ous.0.as_str(), two_ous.1.as_str(), cert),
            (
                "two certificates",
                two_certs.as_str(),
                ca.key_pem.as_str(),
                cert,
            ),
            ("leading text", leading.as_str(), ca.key_pem.as_str(), cert),
            (
                "trailing text",
                trailing.as_str(),
                ca.key_pem.as_str(),
                cert,
            ),
        ] {
            let r = import(cert_pem, key_pem).await.into_response();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{what}");
            let text = body(r).await;
            assert!(text.contains(field), "{what}: {text}");
            assert!(store.get_ca("acme").await.is_err(), "{what} was stored");
        }

        let r = import(&ca.cert_pem, &ca.key_pem).await.into_response();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(store.get_ca("acme").await.unwrap().cert_pem, ca.cert_pem);

        // An intermediate CA, whose issuer is not its subject, imports too.
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root = rcgen::CertificateParams::default();
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = root.self_signed(&root_key).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Acme Intermediate");
        let intermediate = params.signed_by(&key, &root, &root_key).unwrap().pem();
        let r = import(&intermediate, &key.serialize_pem())
            .await
            .into_response();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(store.get_ca("acme").await.unwrap().cert_pem, intermediate);
    }

    /// The CRL names its CA by the CA's own subjectKeyIdentifier, so that
    /// verifiers find it: an imported (openssl) CA's is a 20-byte SHA-1,
    /// not the SHA-256 rcgen would derive.
    #[tokio::test]
    async fn the_crl_of_an_imported_ca_carries_its_key_identifier() {
        let state = allowed(Arc::new(InMemoryPkiStore::new())).await;
        let ski = vec![0x5a; 20];
        let (cert_pem, key_pem) =
            ca_with(|p| p.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski.clone()));
        let r = import_ca_handler(
            State(state.clone()),
            acme(),
            Json(ImportCaRequest { cert_pem, key_pem }),
        )
        .await
        .into_response();
        assert_eq!(r.status(), StatusCode::OK);
        upsert_role(&state, None, None).await;
        let issued: serde_json::Value =
            serde_json::from_str(&body(issue(&state, &[]).await).await).unwrap();
        let serial = issued["serial"].as_str().unwrap().to_string();
        let r = revoke_handler(State(state.clone()), acme(), Json(RevokeRequest { serial }))
            .await
            .into_response();
        assert_eq!(r.status(), StatusCode::OK);

        let r = crl_handler(State(state), acme()).await.into_response();
        assert_eq!(r.status(), StatusCode::OK);
        let der = ::pem::parse(body(r).await).unwrap().into_contents();
        let (_, crl) = x509_parser::parse_x509_crl(&der).unwrap();
        assert_eq!(crl.iter_revoked_certificates().count(), 1);
        let aki = crl
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    aki.key_identifier.as_ref().map(|k| k.0)
                }
                _ => None,
            });
        assert_eq!(aki, Some(ski.as_slice()));
    }
}
