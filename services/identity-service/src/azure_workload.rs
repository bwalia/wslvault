//! Azure Workload / Managed Identity authentication.
//!
//! # Flow
//!
//! 1. The client obtains a JWT from the Azure Instance Metadata Service
//!    (IMDS at `169.254.169.254`) or the workload identity webhook, with
//!    the audience set to the WSLVault resource URI.
//! 2. The JWT is sent to WSLVault in the `AzureWorkloadAuth` message.
//! 3. This module fetches Microsoft's OIDC discovery document and JWKS
//!    for the claimed Azure AD tenant, then validates the JWT signature,
//!    audience, issuer, and expiry.
//! 4. The `oid` (object ID) and `tid` (Azure tenant ID) claims are
//!    extracted and mapped to a wslvault principal and tenant.
//!
//! This is equivalent to HashiCorp Vault's `azure` auth method and
//! Azure Key Vault's managed identity authentication.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use tokio::sync::RwLock;
use tracing::info;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the Azure Workload Identity auth backend.
#[derive(Debug, Clone)]
pub struct AzureWorkloadConfig {
    /// Expected audience (`aud`) claim in the Azure JWT.
    /// Typically the WSLVault resource URI (e.g. `api://wslvault`).
    pub expected_audience: String,

    /// Mapping from Azure AD tenant ID → wslvault tenant_id.
    /// The only source of the tenant: an Azure AD tenant with no entry cannot log in.
    pub azure_tenant_map: HashMap<String, String>,

    /// Default policies assigned to Azure workload identities.
    pub default_policies: Vec<String>,

    /// Optional: restrict to specific Azure subscription IDs.
    pub bound_subscription_ids: Vec<String>,

    /// JWKS cache TTL in seconds (default: 3600).
    pub jwks_cache_ttl_seconds: u64,
}

impl Default for AzureWorkloadConfig {
    fn default() -> Self {
        Self {
            expected_audience: "api://wslvault".to_string(),
            azure_tenant_map: HashMap::new(),
            default_policies: Vec::new(),
            bound_subscription_ids: Vec::new(),
            jwks_cache_ttl_seconds: 3600,
        }
    }
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

/// Validates Azure Managed Identity / Workload Identity JWTs.
pub struct AzureWorkloadManager {
    config: AzureWorkloadConfig,
    http_client: reqwest::Client,
    /// Cached JWKS keyed by Azure AD tenant ID.
    jwks_cache: Arc<RwLock<HashMap<String, CachedJwks>>>,
    /// Azure AD's address, `AZURE_AUTHORITY` except in tests.
    authority: String,
}

/// Where Azure AD serves each tenant's discovery document and issues its tokens.
const AZURE_AUTHORITY: &str = "https://login.microsoftonline.com";

struct CachedJwks {
    keys: Vec<JwkKey>,
    fetched_at: chrono::DateTime<Utc>,
}

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// The result of a successful Azure workload identity authentication.
#[derive(Debug, Clone)]
pub struct AzureValidationResult {
    /// Azure AD object ID (the `oid` claim).
    pub object_id: String,
    /// Azure AD tenant ID (the `tid` claim).
    pub azure_tenant_id: String,
    /// The `sub` claim (subject).
    #[allow(dead_code)]
    pub subject: String,
    /// Resolved wslvault tenant_id.
    pub tenant_id: String,
    /// Policies assigned to this identity.
    pub policies: Vec<String>,
    /// Display name derived from the token.
    pub display_name: String,
    /// Optional Azure subscription ID from `xms_mirid` claim.
    pub subscription_id: Option<String>,
}

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// Errors from Azure workload identity authentication.
#[derive(Debug, thiserror::Error)]
pub enum AzureWorkloadError {
    #[error("failed to fetch OIDC discovery: {0}")]
    DiscoveryFailed(String),

    #[error("failed to fetch JWKS: {0}")]
    JwksFetchFailed(String),

    #[error("JWT validation failed: {0}")]
    JwtValidation(String),

    #[error("missing required claim: {0}")]
    MissingClaim(String),

    #[error("Azure AD tenant '{azure_tid}' does not match claimed tenant")]
    TenantMismatch { azure_tid: String },

    #[error("subscription '{subscription_id}' is not in the bound list")]
    UnboundSubscription { subscription_id: String },

    #[error("no matching key found in JWKS for kid '{kid}'")]
    NoMatchingKey { kid: String },

    #[error("cannot resolve wslvault tenant for Azure AD tenant '{azure_tid}'")]
    UnmappedTenant { azure_tid: String },

    #[error("failed to build HTTP client for Azure: {0}")]
    HttpClientBuild(String),
}

impl AzureWorkloadManager {
    /// Builds a manager, returning an error if the HTTP client cannot be
    /// constructed. Fails startup cleanly rather than panicking from within
    /// a constructor.
    pub fn new(config: AzureWorkloadConfig) -> Result<Self, AzureWorkloadError> {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| AzureWorkloadError::HttpClientBuild(e.to_string()))?;

        Ok(Self {
            config,
            http_client,
            jwks_cache: Arc::new(RwLock::new(HashMap::new())),
            authority: AZURE_AUTHORITY.to_string(),
        })
    }

    /// Validates an Azure Managed Identity / Workload Identity JWT.
    pub async fn validate(
        &self,
        jwt: &str,
        claimed_azure_tenant_id: &str,
    ) -> Result<AzureValidationResult, AzureWorkloadError> {
        // The mapping is the only source of the tenant; falling back to the
        // claimed one let any Azure AD tenant pick its wslvault tenant. It is
        // checked first: the claimed tenant picks what is fetched from Azure
        // AD and cached, so an unmapped one let anyone make this service
        // fetch, and grow the cache, at will.
        let tenant_id = self
            .config
            .azure_tenant_map
            .get(claimed_azure_tenant_id)
            .cloned()
            .ok_or_else(|| AzureWorkloadError::UnmappedTenant {
                azure_tid: claimed_azure_tenant_id.to_string(),
            })?;

        // Decode the header to get the kid.
        let header = decode_header(jwt)
            .map_err(|e| AzureWorkloadError::JwtValidation(format!("decode header: {e}")))?;

        let kid = header
            .kid
            .ok_or_else(|| AzureWorkloadError::JwtValidation("missing kid in JWT header".into()))?;

        // Fetch JWKS for the Azure AD tenant.
        let jwks_keys = self.get_jwks(claimed_azure_tenant_id).await?;

        // Find the matching key.
        let jwk = jwks_keys
            .iter()
            .find(|k| k.kid == kid)
            .ok_or_else(|| AzureWorkloadError::NoMatchingKey { kid: kid.clone() })?;

        // Build the decoding key from RSA modulus and exponent.
        let decoding_key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)
            .map_err(|e| AzureWorkloadError::JwtValidation(format!("build key: {e}")))?;

        // Configure validation.
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[&self.config.expected_audience]);
        // Azure AD v2.0 issuer format:
        // https://login.microsoftonline.com/{tenant}/v2.0
        let expected_issuer = format!("{}/{}/v2.0", self.authority, claimed_azure_tenant_id);
        validation.set_issuer(&[&expected_issuer]);
        validation.validate_exp = true;

        // Decode and validate the JWT.
        let token_data = decode::<AzureClaims>(jwt, &decoding_key, &validation)
            .map_err(|e| AzureWorkloadError::JwtValidation(format!("{e}")))?;

        let claims = token_data.claims;

        // Extract required claims.
        let object_id = claims
            .oid
            .ok_or_else(|| AzureWorkloadError::MissingClaim("oid".into()))?;
        let azure_tenant_id = claims
            .tid
            .ok_or_else(|| AzureWorkloadError::MissingClaim("tid".into()))?;

        // Cross-check Azure tenant ID.
        if azure_tenant_id != claimed_azure_tenant_id {
            return Err(AzureWorkloadError::TenantMismatch {
                azure_tid: azure_tenant_id,
            });
        }

        // Extract optional subscription from xms_mirid claim.
        // Format: /subscriptions/{sub}/resourcegroups/{rg}/providers/...
        let subscription_id = claims.xms_mirid.as_deref().and_then(|mirid| {
            mirid
                .strip_prefix("/subscriptions/")
                .and_then(|rest| rest.split('/').next())
                .map(String::from)
        });

        // Check bound subscription if configured.
        // Only the signed token's subscription counts. The caller's claimed one
        // used to stand in when the token had none, and a token with no
        // subscription at all skipped the check.
        if !self.config.bound_subscription_ids.is_empty() {
            let sid = subscription_id.as_deref().unwrap_or_default();
            if !self.config.bound_subscription_ids.iter().any(|b| b == sid) {
                return Err(AzureWorkloadError::UnboundSubscription {
                    subscription_id: sid.to_string(),
                });
            }
        }

        let display_name = claims
            .preferred_username
            .or(claims.name)
            .unwrap_or_else(|| format!("azure:{}", object_id));

        info!(
            object_id = %object_id,
            azure_tenant = %azure_tenant_id,
            display_name = %display_name,
            "Azure workload identity verified"
        );

        Ok(AzureValidationResult {
            object_id,
            azure_tenant_id,
            subject: claims.sub,
            tenant_id,
            policies: self.config.default_policies.clone(),
            display_name,
            subscription_id,
        })
    }

    /// Fetches (and caches) the JWKS keys for the given Azure AD tenant.
    async fn get_jwks(&self, azure_tenant_id: &str) -> Result<Vec<JwkKey>, AzureWorkloadError> {
        // Check cache first.
        {
            let cache = self.jwks_cache.read().await;
            if let Some(cached) = cache.get(azure_tenant_id) {
                let age = (Utc::now() - cached.fetched_at).num_seconds() as u64;
                if age < self.config.jwks_cache_ttl_seconds {
                    return Ok(cached.keys.clone());
                }
            }
        }

        // Fetch OIDC discovery to get jwks_uri.
        let discovery_url = format!(
            "{}/{}/.well-known/openid-configuration",
            self.authority, azure_tenant_id
        );

        let discovery: OidcDiscovery = self
            .http_client
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| AzureWorkloadError::DiscoveryFailed(e.to_string()))?
            .json()
            .await
            .map_err(|e| AzureWorkloadError::DiscoveryFailed(format!("parse: {e}")))?;

        // Fetch JWKS.
        let jwks: JwksResponse = self
            .http_client
            .get(&discovery.jwks_uri)
            .send()
            .await
            .map_err(|e| AzureWorkloadError::JwksFetchFailed(e.to_string()))?
            .json()
            .await
            .map_err(|e| AzureWorkloadError::JwksFetchFailed(format!("parse: {e}")))?;

        // Cache the keys.
        let keys = jwks.keys.clone();
        {
            let mut cache = self.jwks_cache.write().await;
            cache.insert(
                azure_tenant_id.to_string(),
                CachedJwks {
                    keys: jwks.keys,
                    fetched_at: Utc::now(),
                },
            );
        }

        Ok(keys)
    }
}

// ---------------------------------------------------------------------------
// JWT claims and JWKS types
// ---------------------------------------------------------------------------

/// Claims extracted from an Azure AD v2.0 access/ID token.
#[derive(Debug, Deserialize)]
struct AzureClaims {
    /// Subject (unique per application+user).
    sub: String,
    /// Object ID of the managed identity or service principal.
    oid: Option<String>,
    /// Azure AD tenant ID.
    tid: Option<String>,
    /// Audience.
    #[allow(dead_code)]
    aud: Option<String>,
    /// Display name.
    name: Option<String>,
    /// UPN or email.
    preferred_username: Option<String>,
    /// Managed identity resource ID (for extracting subscription info).
    xms_mirid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OidcDiscovery {
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct JwksResponse {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwkKey {
    /// Key ID.
    pub kid: String,
    /// RSA modulus (base64url-encoded).
    pub n: String,
    /// RSA exponent (base64url-encoded).
    pub e: String,
    /// Key type (always "RSA" for Azure AD).
    #[allow(dead_code)]
    pub kty: Option<String>,
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// An RSA key made for these tests only; it signs nothing else.
    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCdSLR4VQfrz3Gw\n\
LFmWHFdAtxISh6+5azUlkbMJN5ra1qL31TYXQ63rLLWECwqojxlGmpysDMb2rOb5\n\
U9svelnLqNXYrp1ZVkSXKZKzJGe+jRi6Ke0TsvIalGnXJenjWjTpghxT6rRQkRx4\n\
j23TkPzhhXTOJ4//qCrhAimn1oGo3ku1J1FhVUOFGRzD8djlCY6DjIV+5vS3Nr2p\n\
VbP5wy/SN94g8Nks9w/IyhDegZZB08jNZkS1sm39qGoWL2ylGjRL1tDSySIXg/v0\n\
UK5xB09cShXZuqHfa/vFZA3ucGYgaNqPTyxL9xnNWVh2PeBmpb+eViRdFKtN0Nmx\n\
zmdNaTQnAgMBAAECggEAAlgLsyIL74G0lLGJ1ujZNrJZEe71DshVjxfFbppmM7iw\n\
eQ0JCf5iNc0Bb379S6xw7f0ZNJ8uyoz3wY4fCBgaBST2UDevSfOKgM4yd3pQFCY6\n\
JhwV17ik+axt31zwnV4XcnC+nKmKF7ackVdh2vNK3CQxrMN+K+CFCGa7Ltsi14di\n\
kf1Iwy2OAC4ZG5Ml7jxDNkKKZ23JV+/U0VgJ3QXCSR/dtwTWu6wYI2OTJ9n1ldS/\n\
mNrDpfTVPuFAP/O8XdcOkpBhWELR8LMQKODh+mTNgB670Rbl/cjJy1MgaET4FNmk\n\
Cy6pGix1Xd+6/eD9mPmJ4maTCPJJPb5bqTnoQEeAgQKBgQDNJz4YgLzHOBZe6QJ7\n\
NeqVGtwiu5lCGTIIjX6ihunHDB2hOAE95cl47KCxL1aHj0+ihA6aoADHvMaGSUp/\n\
2NtmlsvaHKSg0E6ZZgsVmXAVP7/RE+H/kQXxGMOksYMj+NeY/EUfuRirsA6TcVuT\n\
RV/43+li6M30oUcxMJLgVE3oRwKBgQDERDUJ7L6ey3/eyvdb7GfQCEuPJ+f4ECr0\n\
Dtv+eRB10qTwfVLAXVQVKR/Lehpt/N6kYYmCZ1kWsGnk4grCy7KM+f3hv7XW2pqv\n\
ohgdI2ZTjpYq9QOv7pv5K5lRG11aJFHwc8AOzSx8h/Klfik1uS1DALUSqToVM+UH\n\
2WqrntQlIQKBgCxjZUgf8riYJh77A5JtJAiG+0J4nLx0fyLimpfH4SU0NeUAHSSr\n\
Z2BGsq4js/E4zN44/H/wRrrw2XOMwBXRcgdMcWcL84LoD1mZfqR5woqWdIZkau3F\n\
DygPV6V20w0hdmSfkMVAY1oiicTVLh87T3yl1fWUsZtQmfrGq8Dl/MVZAoGADnDO\n\
TjqjE9/5OpVIefT89muF07Sl9rSJ1Ic7XI/fzCuBg0hVTF4Rj7UE593GEA2o/ANJ\n\
MNUV0vuL7xFKpWaDbqf+LBwE7xgKhZ2xlINERiWZmvOIH+u4gi7ZCwSua7F8beq2\n\
WOBzw33lNpP/yDolwGZO7F6TLXgyA8/Vb2cySMECgYEAro2IfEhkG/9gtB73Kq3y\n\
xhbf9ShRRn+hGW0LpvEa0T+e0zthxa+lUHyTYovHqPrRYiYpbCP6wPk7XOnzQBS3\n\
C3Yt9VZb5sSRmAHXqOzNr08Z+dmaV+1fOPKafU0Du33/26TfVqJ5KixJtfTQJVFu\n\
pJrEbfmPI4vE5/2WiA7ehL0=\n\
-----END PRIVATE KEY-----";
    /// Its modulus, base64url, as Azure AD's key set publishes one.
    const TEST_KEY_N: &str = "nUi0eFUH689xsCxZlhxXQLcSEoevuWs1JZGzCTea2tai99U2F0Ot6yy1hAsKqI8ZRpqcrAzG9qzm-VPbL3pZy6jV2K6dWVZElymSsyRnvo0YuintE7LyGpRp1yXp41o06YIcU-q0UJEceI9t05D84YV0zieP_6gq4QIpp9aBqN5LtSdRYVVDhRkcw_HY5QmOg4yFfub0tza9qVWz-cMv0jfeIPDZLPcPyMoQ3oGWQdPIzWZEtbJt_ahqFi9spRo0S9bQ0skiF4P79FCucQdPXEoV2bqh32v7xWQN7nBmIGjaj08sS_cZzVlYdj3gZqW_nlYkXRSrTdDZsc5nTWk0Jw";
    const MAPPED_TID: &str = "5d9a3c1e-2b4f-4e6a-9c8d-7f1e0a2b3c4d";
    const OTHER_TID: &str = "0b6f2e1d-9a8c-4b7e-8d6f-5e4d3c2b1a09";
    const WSLVAULT_TENANT: &str = "01a1d5fc-3bf9-7d73-a62d-b56cf842bf48";

    /// A stand-in Azure AD whose key set holds the test key, and a manager
    /// pointed at it that maps `MAPPED_TID`. Returns the path of every
    /// request the stand-in answers.
    async fn manager_and_stand_in() -> (AzureWorkloadManager, Arc<Mutex<Vec<String>>>) {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (seen, jwks_uri) = (paths.clone(), format!("{base}/keys"));
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            seen.lock().unwrap().push(uri.path().to_string());
            let body = if uri.path().ends_with("/openid-configuration") {
                serde_json::json!({ "jwks_uri": jwks_uri })
            } else {
                serde_json::json!({ "keys": [
                    { "kid": "k1", "kty": "RSA", "n": TEST_KEY_N, "e": "AQAB" }
                ] })
            };
            async move { axum::Json(body) }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut manager = AzureWorkloadManager::new(AzureWorkloadConfig {
            azure_tenant_map: HashMap::from([(MAPPED_TID.into(), WSLVAULT_TENANT.into())]),
            ..AzureWorkloadConfig::default()
        })
        .unwrap();
        manager.authority = base;
        (manager, paths)
    }

    /// A token for `MAPPED_TID` signed with the test key, as Azure AD issues
    /// one, with `changes` applied to its claims (`null` removes a claim).
    fn token(manager: &AzureWorkloadManager, changes: serde_json::Value) -> String {
        let mut claims = serde_json::json!({
            "sub": "subject-1",
            "oid": "object-1",
            "tid": MAPPED_TID,
            "aud": "api://wslvault",
            "iss": format!("{}/{MAPPED_TID}/v2.0", manager.authority),
            "exp": Utc::now().timestamp() + 600,
        });
        for (claim, value) in changes.as_object().unwrap() {
            match value {
                serde_json::Value::Null => claims.as_object_mut().unwrap().remove(claim),
                _ => claims
                    .as_object_mut()
                    .unwrap()
                    .insert(claim.clone(), value.clone()),
            };
        }
        jsonwebtoken::encode(
            &jsonwebtoken::Header {
                kid: Some("k1".into()),
                ..jsonwebtoken::Header::new(Algorithm::RS256)
            },
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(TEST_KEY_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn an_unmapped_azure_tenant_is_refused_before_anything_is_fetched() {
        let (manager, paths) = manager_and_stand_in().await;
        let jwt = token(&manager, serde_json::json!({}));

        for claimed in [OTHER_TID, "../../elsewhere"] {
            let err = manager.validate(&jwt, claimed).await.unwrap_err();
            assert!(
                matches!(err, AzureWorkloadError::UnmappedTenant { .. }),
                "{err}"
            );
        }
        assert!(
            paths.lock().unwrap().is_empty(),
            "nothing fetched for an unmapped tenant"
        );
        assert!(manager.jwks_cache.read().await.is_empty(), "nothing cached");

        // A mapped tenant's keys are fetched from that Azure AD tenant.
        let result = manager.validate(&jwt, MAPPED_TID).await.unwrap();
        assert_eq!(result.tenant_id, WSLVAULT_TENANT);
        assert_eq!(
            *paths.lock().unwrap(),
            [
                format!("/{MAPPED_TID}/.well-known/openid-configuration"),
                "/keys".into()
            ]
        );
        assert_eq!(manager.jwks_cache.read().await.len(), 1);
    }

    /// The tenant is resolved from the claimed Azure AD tenant before the
    /// token is read, so the token must be that tenant's: signed by its keys,
    /// issued by it, and naming it in `tid`.
    #[tokio::test]
    async fn a_token_must_belong_to_the_claimed_azure_tenant() {
        let (mut manager, _) = manager_and_stand_in().await;

        let ok = manager
            .validate(&token(&manager, serde_json::json!({})), MAPPED_TID)
            .await
            .unwrap();
        assert_eq!(
            (
                ok.tenant_id.as_str(),
                ok.azure_tenant_id.as_str(),
                ok.object_id.as_str()
            ),
            (WSLVAULT_TENANT, MAPPED_TID, "object-1")
        );

        let other_issuer = format!("{}/{OTHER_TID}/v2.0", manager.authority);
        let expired = Utc::now().timestamp() - 3600;
        for (why, changes) in [
            (
                "another tenant's tid",
                serde_json::json!({ "tid": OTHER_TID }),
            ),
            ("no tid", serde_json::json!({ "tid": null })),
            (
                "another tenant's issuer",
                serde_json::json!({ "iss": other_issuer }),
            ),
            (
                "another audience",
                serde_json::json!({ "aud": "api://elsewhere" }),
            ),
            ("expired", serde_json::json!({ "exp": expired })),
        ] {
            let err = manager
                .validate(&token(&manager, changes), MAPPED_TID)
                .await
                .unwrap_err();
            let expected = match why {
                "another tenant's tid" => matches!(err, AzureWorkloadError::TenantMismatch { .. }),
                "no tid" => matches!(err, AzureWorkloadError::MissingClaim(_)),
                _ => matches!(err, AzureWorkloadError::JwtValidation(_)),
            };
            assert!(expected, "{why}: {err}");
        }

        // A bound subscription admits only tokens from that subscription.
        manager.config.bound_subscription_ids = vec!["sub-1".into()];
        let mirid = |sub: &str| {
            format!("/subscriptions/{sub}/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id")
        };
        let ok = manager
            .validate(
                &token(&manager, serde_json::json!({ "xms_mirid": mirid("sub-1") })),
                MAPPED_TID,
            )
            .await
            .unwrap();
        assert_eq!(ok.subscription_id.as_deref(), Some("sub-1"));
        for changes in [
            serde_json::json!({ "xms_mirid": mirid("sub-2") }),
            serde_json::json!({}),
        ] {
            let err = manager
                .validate(&token(&manager, changes), MAPPED_TID)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AzureWorkloadError::UnboundSubscription { .. }),
                "{err}"
            );
        }
    }

    #[test]
    fn extract_subscription_from_xms_mirid() {
        let mirid = "/subscriptions/abc-123/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/my-id";
        let sub = mirid
            .strip_prefix("/subscriptions/")
            .and_then(|rest| rest.split('/').next())
            .map(String::from);
        assert_eq!(sub, Some("abc-123".to_string()));
    }

    #[test]
    fn extract_subscription_from_empty_mirid() {
        let mirid = "";
        let sub = mirid
            .strip_prefix("/subscriptions/")
            .and_then(|rest| rest.split('/').next())
            .map(String::from);
        assert_eq!(sub, None);
    }
}
