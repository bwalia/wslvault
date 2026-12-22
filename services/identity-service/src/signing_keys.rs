//! Per-tenant Ed25519 token signing keys.
//!
//! Tokens used to be HS256 under one shared `VAULT_JWT_SECRET`. Because a MAC
//! key both signs and verifies, every service that needed to *check* a token
//! could also *mint* one — secret-engine holds the secret in order to
//! authenticate KV v2 callers, so compromising it yielded the ability to forge
//! a token for any principal in any tenant. And one key covered every tenant,
//! so there was no cryptographic boundary between them at the token layer at
//! all: only a `tenant_id` claim, protected by the key everyone already had.
//!
//! Each tenant now has its own Ed25519 keypair. identity-service holds the
//! private halves and is the only thing that can sign. Everything else fetches
//! public keys from `/v1/identity/.well-known/jwks.json` and can only verify.
//!
//! # Custody
//!
//! Private keys are wrapped by the crypto-service before storage, which puts
//! them under the root KEK and therefore under the seal. A sealed vault cannot
//! unwrap a signing key, so it cannot mint tokens. That falls out of the design
//! rather than being special-cased, and it is the behaviour you want: a sealed
//! vault should not be issuing credentials.
//!
//! Unwrapped keys are cached per process for [`PRIVATE_KEY_TTL`], so the
//! crypto-service is on the path about once per key every 30 s rather than for
//! every token, and a seal stops token issuance within that bound (503).

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use jsonwebtoken::{
    decode, decode_header, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use wslvault_core::types::tenant::TenantId;
use wslvault_core::VaultError;
use wslvault_storage::pool::DbPool;
use wslvault_storage::signing_key_store::{self, SigningKeyRecord};
use wslvault_storage::tenant_store;

use crate::crypto_client::{CryptoClient, CryptoError};
use wslvault_core::auth::JWKS_CACHE_TTL;

/// How long an unwrapped private key signs before the crypto-service is asked
/// for it again.
///
/// This is how long a sealed vault keeps minting tokens for a tenant that
/// logged in just before the seal: sealing is the emergency brake, so it must
/// take effect in seconds. The cost is about one Decrypt per active key per
/// replica per TTL.
pub const PRIVATE_KEY_TTL: Duration = Duration::from_secs(30);

/// kid → private key (PKCS#8) and when it was unwrapped.
type PrivateKeys = RwLock<HashMap<String, (Arc<Zeroizing<Vec<u8>>>, Instant)>>;

/// Every [`PRIVATE_KEY_TTL`], drop the keys unwrapped longer ago than that, so
/// a key leaves memory (zeroed) within two TTLs even if it is never asked for
/// again. Stops once the cache is dropped.
fn spawn_sweeper(cache: Weak<PrivateKeys>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PRIVATE_KEY_TTL);
        loop {
            tick.tick().await;
            let Some(cache) = cache.upgrade() else {
                return;
            };
            cache
                .write()
                .await
                .retain(|_, (_, at)| at.elapsed() < PRIVATE_KEY_TTL);
        }
    });
}

/// AAD binding a wrapped signing key to its `kid`, so a wrapped blob cannot be
/// moved onto another key's row.
fn wrap_aad(kid: &str) -> Vec<u8> {
    format!("wslvault:signing-key:{kid}").into_bytes()
}

/// A key ready to sign with.
pub struct LoadedKey {
    pub kid: String,
    pub encoding: EncodingKey,
}

/// One entry of a JWKS document.
///
/// Ed25519 public keys are published as OKP per RFC 8037.
#[derive(Debug, Clone, Serialize)]
pub struct Jwk {
    pub kty: &'static str,
    pub crv: &'static str,
    pub alg: &'static str,
    #[serde(rename = "use")]
    pub use_: &'static str,
    pub kid: String,
    /// base64url-unpadded public key.
    pub x: String,
    /// Tenant this key signs for, or `system` for the superuser key. Verifiers
    /// check it with `wslvault_core::auth::key_may_sign`.
    #[serde(rename = "wslv_owner")]
    pub owner: String,
}

/// A public key and its `wslv_owner` label.
type OwnedKey = (Vec<u8>, String);

/// The `wslv_owner` label for a key owned by `tenant_id` (`None` = system key).
fn owner_label(tenant_id: Option<Uuid>) -> String {
    tenant_id.map_or_else(
        || wslvault_core::auth::SYSTEM_KEY_OWNER.to_string(),
        |t| t.to_string(),
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// Issues and caches per-tenant signing keys.
#[derive(Clone)]
pub struct SigningKeys {
    pool: DbPool,
    crypto: CryptoClient,
    /// Unwrapped private keys, for [`PRIVATE_KEY_TTL`].
    cache: Arc<PrivateKeys>,
    /// kid → (public key, owner label) and when it was read, for verifying
    /// tokens this service issued.
    public_cache: Arc<RwLock<HashMap<String, (OwnedKey, Instant)>>>,
}

impl SigningKeys {
    /// Needs a Tokio runtime: it starts the task that drops expired keys.
    pub fn new(pool: DbPool, crypto: CryptoClient) -> Self {
        let cache = Arc::default();
        spawn_sweeper(Arc::downgrade(&cache));
        Self {
            pool,
            crypto,
            cache,
            public_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// The signing key for `tenant_id`, generating one on first use.
    ///
    /// `None` signs superuser tokens with the system key: those authorise
    /// across tenants, so signing them with any one tenant's key would let that
    /// key mint cross-tenant authority.
    pub async fn signer_for(&self, tenant_id: Option<&Uuid>) -> Result<LoadedKey, IssueError> {
        let existing = match tenant_id {
            Some(t) => signing_key_store::active_for_tenant(&self.pool, t).await,
            None => signing_key_store::active_system_key(&self.pool).await,
        }
        .map_err(failed)?;

        let record = match existing {
            Some(r) => r,
            None => self.generate(tenant_id).await?,
        };

        let pkcs8 = self.unwrap_key(&record).await?;
        let encoding = EncodingKey::from_ed_der(&pkcs8);
        Ok(LoadedKey {
            kid: record.kid,
            encoding,
        })
    }

    /// The JWT header for a given key. Carries `kid` so verifiers can select.
    pub fn header(kid: &str) -> Header {
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some(kid.to_string());
        h
    }

    /// Verify a token this service issued, whichever key signed it.
    ///
    /// identity-service is the JWKS *issuer*, so it resolves public keys from
    /// its own database rather than HTTP-calling itself. Needed because
    /// anything here that consumes a token — the admin gate, most importantly —
    /// would otherwise still be verifying HS256 only, and would reject every
    /// token the moment issuance moved to per-tenant EdDSA.
    pub async fn verify(&self, token: &str) -> Result<crate::token::TokenClaims, String> {
        let header = decode_header(token).map_err(|e| format!("malformed token header: {e}"))?;
        if header.alg != Algorithm::EdDSA {
            return Err(format!("not an EdDSA token (alg {:?})", header.alg));
        }
        let kid = header
            .kid
            .ok_or_else(|| "EdDSA token carries no kid".to_string())?;

        let (public_key, owner) = self.public_key_for(&kid).await?;

        // Issuer and audience are validated by the caller's own TokenManager
        // config where it matters; here the signature and expiry are what
        // establish that this service issued the token and it is still live.
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_aud = false;

        let claims = decode::<crate::token::TokenClaims>(
            token,
            &DecodingKey::from_ed_der(&public_key),
            &validation,
        )
        .map(|d| d.claims)
        .map_err(|e| format!("invalid token: {e}"))?;
        if !wslvault_core::auth::key_may_sign(Some(&owner), &claims.tenant_id, claims.superuser) {
            return Err(format!("key {kid:?} is not allowed to sign this token"));
        }
        Ok(claims)
    }

    /// Trust `public_key` as `kid`'s, owned by `tenant_id` (`None`: the
    /// system key), without a database row. For tests elsewhere in the crate.
    #[cfg(test)]
    pub(crate) async fn trust(&self, kid: &str, public_key: &[u8], tenant_id: Option<Uuid>) {
        self.public_cache.write().await.insert(
            kid.to_string(),
            (
                (public_key.to_vec(), owner_label(tenant_id)),
                Instant::now(),
            ),
        );
    }

    /// Public key for a `kid`, cached for [`JWKS_CACHE_TTL`], the same time
    /// other services trust their JWKS for. The key is immutable, but its
    /// state is not: a key retired in the database must stop verifying here
    /// too, not only after a restart.
    async fn public_key_for(&self, kid: &str) -> Result<OwnedKey, String> {
        if let Some((hit, read_at)) = self.public_cache.read().await.get(kid) {
            if read_at.elapsed() < JWKS_CACHE_TTL {
                return Ok(hit.clone());
            }
        }

        let record = signing_key_store::by_kid(&self.pool, kid)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("unknown signing key {kid:?}"))?;

        let raw = B64URL
            .decode(&record.public_key)
            .map_err(|e| format!("stored public key is not base64url: {e}"))?;
        if raw.len() != 32 {
            return Err("stored public key is not an Ed25519 key".to_string());
        }

        let entry = (raw, owner_label(record.tenant_id));
        self.public_cache
            .write()
            .await
            .insert(kid.to_string(), (entry.clone(), Instant::now()));
        Ok(entry)
    }

    /// Public keys for every signature a live token might carry.
    pub async fn jwks(&self) -> Result<Jwks, String> {
        let records = signing_key_store::publishable(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Jwks {
            keys: records
                .into_iter()
                .map(|r| Jwk {
                    kty: "OKP",
                    crv: "Ed25519",
                    alg: "EdDSA",
                    use_: "sig",
                    owner: owner_label(r.tenant_id),
                    kid: r.kid,
                    x: r.public_key,
                })
                .collect(),
        })
    }

    /// Generate, wrap and store a new keypair.
    ///
    /// A losing race on the partial unique index means another process created
    /// the key first; re-read rather than failing the login that triggered it.
    async fn generate(&self, tenant_id: Option<&Uuid>) -> Result<SigningKeyRecord, IssueError> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| failed("could not generate an Ed25519 keypair"))?;
        let pkcs8 = Zeroizing::new(pkcs8.as_ref().to_vec());

        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| failed("generated keypair did not parse"))?;
        let public_key = B64URL.encode(pair.public_key().as_ref());

        let kid = format!("wslv-{}", Uuid::now_v7());

        // Wrapped by the crypto-service, so the private half is protected by
        // the root KEK and unavailable while the vault is sealed.
        let wrapped = self
            .crypto
            .wrap(
                tenant_id
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| SYSTEM_WRAP_TENANT.to_string()),
                &pkcs8,
                wrap_aad(&kid),
            )
            .await
            .map_err(crypto_failed)?;

        let record = SigningKeyRecord {
            kid: kid.clone(),
            tenant_id: tenant_id.copied(),
            public_key,
            wrapped_private_key: wrapped,
            state: "active".to_string(),
        };

        match signing_key_store::insert_active(&self.pool, &record).await {
            Ok(()) => {
                info!(
                    kid = %kid,
                    tenant_id = ?tenant_id,
                    "issued a new Ed25519 token signing key"
                );
                Ok(record)
            }
            Err(e) => {
                // Lost the race: somebody else's key is now the active one.
                warn!(error = %e, "signing key insert lost a race; re-reading");
                let existing = match tenant_id {
                    Some(t) => signing_key_store::active_for_tenant(&self.pool, t).await,
                    None => signing_key_store::active_system_key(&self.pool).await,
                }
                .map_err(failed)?;
                existing
                    .ok_or_else(|| failed(format!("could not store or find a signing key: {e}")))
            }
        }
    }

    async fn unwrap_key(
        &self,
        record: &SigningKeyRecord,
    ) -> Result<Arc<Zeroizing<Vec<u8>>>, IssueError> {
        if let Some((hit, at)) = self.cache.read().await.get(&record.kid) {
            if at.elapsed() < PRIVATE_KEY_TTL {
                return Ok(Arc::clone(hit));
            }
        }

        let pkcs8 = self
            .crypto
            .unwrap(
                record
                    .tenant_id
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| SYSTEM_WRAP_TENANT.to_string()),
                &record.wrapped_private_key,
                wrap_aad(&record.kid),
            )
            .await
            .map_err(crypto_failed)?;

        let pkcs8 = Arc::new(Zeroizing::new(pkcs8));
        self.cache
            .write()
            .await
            .insert(record.kid.clone(), (Arc::clone(&pkcs8), Instant::now()));
        Ok(pkcs8)
    }
}

/// Tenant id the crypto-service wraps the SYSTEM signing key under.
///
/// The system key belongs to no tenant, but the crypto-service's envelope API
/// is tenant-scoped by design — that scoping is what stops one tenant reading
/// another's keys. A reserved, well-known id keeps the system key inside that
/// model instead of carving an exception through it.
const SYSTEM_WRAP_TENANT: &str = "00000000-0000-0000-0000-000000000000";

/// Why [`issue`] refused to mint a token. None carries detail: [`issue`]
/// logs it, and a login's response must not repeat it.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The token's tenant does not exist or has been deleted. Each login path
    /// answers this as it answers any other credential for no live tenant,
    /// never as a server error.
    #[error("tenant is not active")]
    TenantInactive,
    /// The tenant could not be looked up (the database is unreachable), or
    /// the crypto-service is sealed or unreachable.
    #[error("token issuance is temporarily unavailable")]
    Unavailable,
    /// Anything else: a key that would not load, a crypto-service refusal.
    #[error("token issuance failed")]
    Failed,
}

impl IssueError {
    pub fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            IssueError::TenantInactive => StatusCode::FORBIDDEN,
            IssueError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            IssueError::Failed => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            IssueError::TenantInactive => "tenant_inactive",
            IssueError::Unavailable => "service_unavailable",
            IssueError::Failed => "token_issuance_failed",
        }
    }
}

/// Log why issuance failed; the caller sees only [`IssueError::Failed`].
fn failed(detail: impl std::fmt::Display) -> IssueError {
    error!(error = %detail, "token issuance failed");
    IssueError::Failed
}

/// A crypto-service failure as [`issue`] reports it: sealed or unreachable is
/// [`IssueError::Unavailable`], as an unreachable database is, whether or not
/// the key had been cached before.
fn crypto_failed(e: CryptoError) -> IssueError {
    if !e.unavailable {
        return failed(e);
    }
    error!(error = %e, "token issuance unavailable: crypto-service");
    IssueError::Unavailable
}

/// Sign a session token. Every login method mints through here.
///
/// With per-tenant keys configured, the token is signed with the tenant's own
/// Ed25519 key, or the system key for a superuser. A key that cannot be loaded
/// is an error, never a quiet downgrade.
///
/// Without them it falls back to HS256 under the shared secret. Every service
/// that verifies such a token holds that secret and so could forge one, which
/// is why verifiers refuse a superuser claim or the platform-administrator
/// policy on it. This refuses to mint them too, rather than hand out a token
/// nothing will accept.
///
/// A deleted tenant gets no token from any login method, under either scheme,
/// whenever tenants live in a database (`DATABASE_URL`). API keys are already
/// filtered at lookup; Kubernetes, LDAP, OIDC, device flow and the cloud
/// logins hold their tenant in configuration, so this is the one place they
/// all pass through.
pub async fn issue(
    token_manager: &crate::token::TokenManager,
    keys: Option<&SigningKeys>,
    subject: &str,
    tenant_id: &str,
    policies: Vec<String>,
    ttl_seconds: i64,
    superuser: bool,
) -> Result<(String, chrono::DateTime<chrono::Utc>), IssueError> {
    issue_as(
        token_manager,
        keys,
        subject,
        tenant_id,
        policies,
        ttl_seconds,
        superuser,
        None,
    )
    .await
}

/// [`issue`], naming how the session signed in (`TokenClaims::login`) on a
/// per-tenant (EdDSA) token. A legacy HS256 token never names it: nothing
/// that requires it accepts HS256.
pub async fn issue_as(
    token_manager: &crate::token::TokenManager,
    keys: Option<&SigningKeys>,
    subject: &str,
    tenant_id: &str,
    policies: Vec<String>,
    ttl_seconds: i64,
    superuser: bool,
    login: Option<&str>,
) -> Result<(String, chrono::DateTime<chrono::Utc>), IssueError> {
    // Under either scheme, wherever tenants live in a database. First:
    // `signer_for` would otherwise mint a deleted tenant a key.
    if let Some(pool) = keys.map(|k| &k.pool).or(token_manager.tenant_pool.as_ref()) {
        // The callers answer 403 without detail, so the reason is logged here.
        let refused = || {
            warn!(%tenant_id, superuser, "token refused: tenant id is not a UUID, or the tenant is missing or deleted");
            IssueError::TenantInactive
        };
        // No live tenant has an id that is not a UUID.
        let tenant = Uuid::parse_str(tenant_id).map_err(|_| refused())?;
        match tenant_store::get_tenant(pool, &TenantId(tenant)).await {
            Ok(_) => {}
            Err(VaultError::TenantNotFound { .. }) => return Err(refused()),
            Err(e @ VaultError::Database { .. }) => {
                error!(error = %e, %tenant_id, "tenant lookup failed during token issuance");
                return Err(IssueError::Unavailable);
            }
            Err(e) => return Err(failed(e)),
        }
    }

    let Some(keys) = keys else {
        if superuser {
            return Err(failed(
                "per-tenant signing keys are required to issue a superuser token",
            ));
        }
        let admin = wslvault_core::auth::admin_policy_name();
        if policies.contains(&admin) {
            return Err(failed(format!(
                "per-tenant signing keys are required to issue a token carrying the \
                 '{admin}' policy"
            )));
        }
        warn!(
            "issuing a legacy HS256 token: per-tenant signing keys are not configured, \
             so any service holding VAULT_JWT_SECRET can forge it"
        );
        return token_manager
            .issue_token(subject, tenant_id, policies, ttl_seconds)
            .map_err(failed);
    };

    let tenant = Uuid::parse_str(tenant_id).map_err(failed)?;
    // Superuser tokens are signed by the system key rather than any tenant's,
    // so no tenant key can mint cross-tenant authority.
    let key_tenant = (!superuser).then_some(tenant);
    let signer = keys.signer_for(key_tenant.as_ref()).await?;
    token_manager
        .issue_token_with_key_as(
            subject,
            tenant_id,
            policies,
            ttl_seconds,
            &signer.encoding,
            SigningKeys::header(&signer.kid),
            superuser,
            login,
        )
        .map_err(failed)
}

/// Verify a token this service issued, under whichever scheme signed it.
///
/// Dispatches on the header's algorithm. Trying EdDSA and falling back to
/// HS256 on any failure would report an unreachable key store as "invalid
/// token" and is harder to reason about.
pub async fn verify(
    token_manager: &crate::token::TokenManager,
    keys: Option<&SigningKeys>,
    token: &str,
) -> Result<crate::token::TokenClaims, wslvault_core::VaultError> {
    let header = decode_header(token).map_err(|e| VaultError::Unauthenticated {
        reason: format!("malformed token header: {e}"),
    })?;
    match (header.alg, keys) {
        (Algorithm::EdDSA, Some(keys)) => keys
            .verify(token)
            .await
            .map_err(|reason| VaultError::Unauthenticated { reason }),
        (Algorithm::EdDSA, None) => Err(VaultError::Unauthenticated {
            reason: "per-tenant signing keys are not configured".into(),
        }),
        _ => token_manager.validate_token(token),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The JWKS as verifiers read it. wslvault-core's
    /// `the_jwks_wire_format_is_read_as_published` reads this same document;
    /// a renamed field on either side breaks one of the two tests.
    #[test]
    fn jwks_wire_format_is_what_verifiers_read() {
        let jwks = Jwks {
            keys: vec![Jwk {
                kty: "OKP",
                crv: "Ed25519",
                alg: "EdDSA",
                use_: "sig",
                kid: "wslv-k1".into(),
                x: B64URL.encode([1u8; 32]),
                owner: owner_label(None),
            }],
        };
        let expected: serde_json::Value = serde_json::from_str(
            r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig",
                "kid":"wslv-k1","x":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                "wslv_owner":"system"}]}"#,
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&jwks).unwrap(), expected);
    }

    #[test]
    fn wrap_aad_binds_to_the_kid() {
        assert_ne!(wrap_aad("kid-a"), wrap_aad("kid-b"));
    }

    /// A key retired in the database stops verifying once its cache entry
    /// expires. Entries used to be cached for the life of the process.
    #[tokio::test]
    async fn a_retired_key_stops_verifying_when_its_cache_entry_expires() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        // `rotating_out` still verifies, and unlike `active` it cannot collide
        // with the one active system key another test may have created.
        let kid = format!("wslv-{}", Uuid::now_v7());
        sqlx::query(
            "INSERT INTO system.tenant_signing_keys
             (kid, tenant_id, public_key, wrapped_private_key, state)
             VALUES ($1, NULL, $2, 'w', 'rotating_out')",
        )
        .bind(&kid)
        .bind(B64URL.encode([1u8; 32]))
        .execute(pool.inner())
        .await
        .expect("insert signing key");
        let keys = SigningKeys::new(pool.clone(), CryptoClient::new("http://127.0.0.1:1"));
        assert!(keys.public_key_for(&kid).await.is_ok());

        sqlx::query("UPDATE system.tenant_signing_keys SET state = 'retired' WHERE kid = $1")
            .bind(&kid)
            .execute(pool.inner())
            .await
            .expect("retire signing key");
        assert!(
            keys.public_key_for(&kid).await.is_ok(),
            "within the TTL the cached key still serves"
        );

        let long_ago = Instant::now()
            .checked_sub(JWKS_CACHE_TTL + std::time::Duration::from_secs(1))
            .unwrap();
        keys.public_cache.write().await.get_mut(&kid).unwrap().1 = long_ago;
        assert!(
            keys.public_key_for(&kid).await.is_err(),
            "a retired key must stop verifying once its entry expires"
        );
        sqlx::query("DELETE FROM system.tenant_signing_keys WHERE kid = $1")
            .bind(&kid)
            .execute(pool.inner())
            .await
            .expect("clean up signing key");
    }

    #[test]
    fn header_carries_the_kid_and_eddsa() {
        let h = SigningKeys::header("kid-1");
        assert_eq!(h.alg, Algorithm::EdDSA);
        assert_eq!(h.kid.as_deref(), Some("kid-1"));
    }

    /// The published `x` must be the public half and nothing else — publishing
    /// a JWKS is only safe because it reveals no signing capability.
    #[test]
    fn generated_public_key_is_the_public_half() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();

        let x = B64URL.encode(pair.public_key().as_ref());
        let decoded = B64URL.decode(&x).unwrap();

        assert_eq!(decoded.len(), 32, "Ed25519 public keys are 32 bytes");
        assert_eq!(decoded, pair.public_key().as_ref());
        assert!(
            !pkcs8.as_ref().windows(32).all(|w| w != decoded.as_slice()),
            "sanity: the public key is derived from this keypair"
        );
    }

    /// A deleted tenant gets no token from any login method: `issue` refuses
    /// it before a signing key is loaded or minted. Needs Postgres.
    #[tokio::test]
    async fn a_deleted_tenant_is_refused_a_token() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect to DATABASE_URL");
        let (deleted, live) = (Uuid::now_v7(), Uuid::now_v7());
        for (tenant, is_deleted) in [(deleted, true), (live, false)] {
            sqlx::query(
                "INSERT INTO system.tenants
                     (id, slug, display_name, tier, root_key_id, tenant_kind,
                      allowed_environments, default_environment, deleted_at)
                 VALUES ($1, $2, 'issue test', 'shared', 'test', 'project',
                         ARRAY['INT'], 'INT', CASE WHEN $3 THEN now() END)",
            )
            .bind(tenant)
            .bind(format!("issue-{tenant}"))
            .bind(is_deleted)
            .execute(pool.inner())
            .await
            .unwrap();
        }

        // The crypto-service is unreachable, so a tenant that passes the check
        // fails at its key instead (503), which tells the two outcomes apart.
        let keys = &SigningKeys::new(pool, CryptoClient::new("http://127.0.0.1:1"));
        let tokens = &crate::token::TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!");
        let mint = |tenant: Uuid, superuser: bool| async move {
            issue(
                tokens,
                Some(keys),
                "sub",
                &tenant.to_string(),
                vec![],
                60,
                superuser,
            )
            .await
        };

        assert!(matches!(
            mint(deleted, false).await,
            Err(IssueError::TenantInactive)
        ));
        assert!(matches!(
            mint(deleted, true).await,
            Err(IssueError::TenantInactive)
        ));
        assert!(matches!(
            mint(live, false).await,
            Err(IssueError::Unavailable)
        ));
        assert!(
            signing_key_store::active_for_tenant(&keys.pool, &deleted)
                .await
                .unwrap()
                .is_none(),
            "no signing key is minted for a deleted tenant"
        );

        // The legacy HS256 path checks too, given the database.
        let mut legacy = tokens.clone();
        legacy.tenant_pool = Some(keys.pool.clone());
        let hs256 = |tenant: Uuid| {
            let legacy = legacy.clone();
            async move { issue(&legacy, None, "sub", &tenant.to_string(), vec![], 60, false).await }
        };
        assert!(matches!(
            hs256(deleted).await,
            Err(IssueError::TenantInactive)
        ));
        assert!(hs256(live).await.is_ok());

        // An unreachable database is a 503, not a 500 or a refusal.
        keys.pool.inner().close().await;
        assert!(matches!(hs256(live).await, Err(IssueError::Unavailable)));
    }

    /// A stand-in crypto-service: AES-256-GCM under one fixed key with exactly
    /// the AAD it is given, answering UNAVAILABLE "vault is sealed" while
    /// `sealed` is set, as crypto-service does.
    mod fake {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        use std::sync::Arc;

        use tonic::{Request, Response, Status};
        use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};

        use crate::crypto_client::crypto_proto::crypto_service_server::{
            CryptoService, CryptoServiceServer,
        };
        use crate::crypto_client::crypto_proto::*;

        const KEY: [u8; 32] = [7; 32];

        #[derive(Default)]
        pub struct Fake {
            pub sealed: AtomicBool,
            pub decrypts: AtomicUsize,
        }

        struct Served(Arc<Fake>);

        impl Served {
            #[allow(clippy::result_large_err)]
            fn admit(&self) -> Result<(), Status> {
                if self.0.sealed.load(SeqCst) {
                    return Err(Status::unavailable("vault is sealed"));
                }
                Ok(())
            }
        }

        #[tonic::async_trait]
        impl CryptoService for Served {
            async fn encrypt(
                &self,
                req: Request<EncryptRequest>,
            ) -> Result<Response<EncryptResponse>, Status> {
                self.admit()?;
                let req = req.into_inner();
                Ok(Response::new(EncryptResponse {
                    ciphertext_b64: encrypt_with_dek(&KEY, &req.plaintext, &req.aad)
                        .unwrap()
                        .ciphertext_b64,
                    dek_id: "fake-dek".into(),
                }))
            }

            async fn decrypt(
                &self,
                req: Request<DecryptRequest>,
            ) -> Result<Response<DecryptResponse>, Status> {
                self.admit()?;
                self.0.decrypts.fetch_add(1, SeqCst);
                let req = req.into_inner();
                let ct = req
                    .ciphertext_b64
                    .strip_prefix("fake-dek:")
                    .ok_or_else(|| Status::not_found("unknown DEK"))?;
                let plaintext = decrypt_with_dek(&KEY, ct, &req.aad)
                    .map_err(|_| Status::internal("decryption operation failed"))?;
                Ok(Response::new(DecryptResponse {
                    plaintext: plaintext.to_vec(),
                }))
            }

            async fn generate_dek(
                &self,
                _: Request<GenerateDekRequest>,
            ) -> Result<Response<GenerateDekResponse>, Status> {
                Err(Status::unimplemented("fake"))
            }

            async fn rotate_key(
                &self,
                _: Request<RotateKeyRequest>,
            ) -> Result<Response<RotateKeyResponse>, Status> {
                Err(Status::unimplemented("fake"))
            }

            async fn get_key_descriptor(
                &self,
                _: Request<GetKeyDescriptorRequest>,
            ) -> Result<Response<GetKeyDescriptorResponse>, Status> {
                Err(Status::unimplemented("fake"))
            }
        }

        /// Serve a fresh fake on a free port; returns its endpoint and handle.
        pub async fn serve() -> (String, Arc<Fake>) {
            let fake = Arc::new(Fake::default());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming =
                tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(CryptoServiceServer::new(Served(fake.clone())))
                    .serve_with_incoming(incoming),
            );
            (format!("http://{addr}"), fake)
        }
    }

    /// A seal stops token issuance within [`PRIVATE_KEY_TTL`], with the same
    /// 503 a cold cache gets; a key cached within the TTL costs no call to the
    /// crypto-service, and an expired one is reloaded into the cache once.
    /// Needs Postgres.
    #[tokio::test]
    async fn a_seal_stops_token_issuance_within_the_key_ttl() {
        use std::sync::atomic::Ordering::SeqCst;

        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect to DATABASE_URL");
        let tenant = Uuid::now_v7();
        // Cross-tenant, as tenant creation is: its quota trigger writes a
        // tenant-scoped row before any tenant scope exists.
        let mut tx = pool
            .begin_cross_tenant("test: create a tenant")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'key cache test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("key-cache-{tenant}"))
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let (endpoint, fake) = fake::serve().await;
        let keys = SigningKeys::new(pool, CryptoClient::new(&endpoint));
        let tokens = crate::token::TokenManager::new(b"test-secret-that-is-at-least-32-bytes!!");
        let tenant = tenant.to_string();
        let mint = || issue(&tokens, Some(&keys), "sub", &tenant, vec![], 60, false);

        let (token, _) = mint().await.expect("a token while crypto-service serves");
        assert_eq!(keys.verify(&token).await.unwrap().tenant_id, tenant);
        let unwraps = fake.decrypts.load(SeqCst);
        assert_eq!(unwraps, 1, "the new key is unwrapped once");
        mint().await.expect("a token from the cached key");
        assert_eq!(
            fake.decrypts.load(SeqCst),
            unwraps,
            "a key cached within the TTL must not cost a call to crypto-service"
        );

        fake.sealed.store(true, SeqCst);
        mint()
            .await
            .expect("within the TTL the cached key still signs: that is the bound");

        let expired = Instant::now()
            .checked_sub(PRIVATE_KEY_TTL + Duration::from_secs(1))
            .unwrap();
        for (_, at) in keys.cache.write().await.values_mut() {
            *at = expired;
        }
        assert!(
            matches!(mint().await, Err(IssueError::Unavailable)),
            "past the TTL a sealed vault must refuse tokens with 503"
        );

        // Unsealed again: the expired entry is reloaded once, then served
        // from the cache, not unwrapped for every token.
        fake.sealed.store(false, SeqCst);
        mint()
            .await
            .expect("a token once crypto-service serves again");
        let reloaded = fake.decrypts.load(SeqCst);
        assert_eq!(reloaded, unwraps + 1, "the expired key is unwrapped again");
        mint().await.expect("a token from the reloaded key");
        assert_eq!(
            fake.decrypts.load(SeqCst),
            reloaded,
            "the reloaded key must replace the expired entry in the cache"
        );
    }

    /// An expired private key leaves memory even if it is never asked for
    /// again; a fresh one stays. The sweeper's first pass runs as soon as the
    /// test yields, so this needs no waiting.
    #[tokio::test]
    async fn expired_private_keys_leave_memory() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let keys = SigningKeys::new(
            DbPool::from_pool(pool),
            CryptoClient::new("http://127.0.0.1:1"),
        );
        let now = Instant::now();
        let expired = now
            .checked_sub(PRIVATE_KEY_TTL + Duration::from_secs(1))
            .unwrap();
        for (kid, at) in [("wslv-expired", expired), ("wslv-fresh", now)] {
            keys.cache
                .write()
                .await
                .insert(kid.into(), (Arc::new(Zeroizing::new(vec![7; 48])), at));
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
        let cache = keys.cache.read().await;
        assert!(
            !cache.contains_key("wslv-expired"),
            "an expired key must leave memory"
        );
        assert!(cache.contains_key("wslv-fresh"), "a fresh key is kept");
    }

    /// A token signed by one tenant's key must not verify under another's.
    /// This is the boundary the shared HS256 secret did not have.
    #[test]
    fn a_key_does_not_verify_another_keys_signature() {
        use jsonwebtoken::{decode, encode, DecodingKey, Validation};

        #[derive(serde::Serialize, serde::Deserialize)]
        struct Claims {
            sub: String,
            exp: i64,
        }

        let rng = ring::rand::SystemRandom::new();
        let a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let b = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let b_pub = Ed25519KeyPair::from_pkcs8(b.as_ref())
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();

        let claims = Claims {
            sub: "p".into(),
            exp: chrono::Utc::now().timestamp() + 3600,
        };
        let token = encode(
            &SigningKeys::header("kid-a"),
            &claims,
            &EncodingKey::from_ed_der(a.as_ref()),
        )
        .unwrap();

        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_aud = false;
        let result = decode::<Claims>(&token, &DecodingKey::from_ed_der(&b_pub), &validation);

        assert!(
            result.is_err(),
            "tenant B's key must not verify tenant A's token"
        );
    }
}
