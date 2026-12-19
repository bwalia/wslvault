//! PostgreSQL-backed transit key store.
//!
//! `PgTransitKeyBackend` implements `TransitKeyStoreBackend` on
//! `system.key_descriptors`, and reads it on every call: transit runs more
//! than one replica, and a key created or rotated through one has to be what
//! the next request sees, whichever replica serves it. This used to be a
//! cache loaded once at startup, so a key created on one pod was unknown to
//! the other until it restarted, and after a rotation the other pod kept
//! encrypting under the old version and computed the next version from its
//! stale copy.
//!
//! # Key wrapping
//!
//! Key material is wrapped by crypto-service under the key's own tenant, with
//! AAD `wslvault:transit-key:{tenant}:{name}:v{version}`, the way
//! identity-service wraps its signing keys (`crypto_wrapped_key`, 052). A
//! sealed vault therefore cannot unwrap them, and transit stops serving them.
//! transit holds no root key only once it is no longer given `VAULT_ROOT_KEY`:
//! that, and dropping the legacy copies, is a later change in which transit
//! verifies every crypto-service copy first. Never blank them by hand.
//!
//! They used to be wrapped under `VAULT_ROOT_KEY`, read from transit's own
//! environment (`wrapped_key`, AAD `transit:{tenant}:{name}:v{version}`).
//! transit is internet-facing, so a compromised pod yielded the root key and
//! the database credentials, which together decrypt every tenant's KEK. While
//! transit is still given `VAULT_ROOT_KEY`:
//!
//! - every version it writes carries that legacy copy too, so transit pods
//!   from before 052 (which read only `wrapped_key`) keep working beside this
//!   one during a rolling deploy, and after a rollback;
//! - a version that has only its legacy copy is given a crypto-service copy
//!   before it is served, so even those versions stop with the seal; and a
//!   sweep at startup does the same for versions nobody reads.
//!
//! Without `VAULT_ROOT_KEY` it writes `""` as the legacy copy, and a version
//! that has only a legacy copy cannot be used (the sweep logs how many).
//!
//! The AAD binds each blob to its tenant, key and version, so a wrapped key
//! cannot be transplanted onto a different key, a different version, or
//! another tenant's row even by someone with write access to the table.
//!
//! # Cache
//!
//! Unwrapped versions are kept for [`UNWRAPPED_KEY_TTL`], so crypto-service is
//! asked about a hot key version about once per TTL per replica rather than on
//! every request. The rows are still read on every request, so a new version
//! or a retirement is seen at once; the cache only spares the unwrap.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::Utc;
use tonic::Status;
use tracing::{error, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};
use wslvault_core::types::key::{
    KeyAlgorithm as CoreKeyAlgorithm, KeyDescriptor, KeyId, KeyPurpose, KeyState,
};
use wslvault_core::types::tenant::TenantId;
use wslvault_core::VaultError;
use wslvault_storage::key_store::{
    insert_named_key_descriptor, list_legacy_only_named_keys, list_named_key_versions,
    max_named_key_version, retire_active_named_key, set_named_key_crypto_wrap, NamedKeyVersion,
};
use wslvault_storage::pool::DbPool;

use crate::crypto_client::{is_sealed, CryptoClient};
use crate::key_store::{
    generate_key_material, KeyAlgorithm, KeyVersion, TransitKey, TransitKeyStoreBackend,
    TransitKeySummary,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Attempt to parse `tenant_id` as a UUID; if it is not a valid UUID (e.g. in
/// tests or legacy callers) derive a deterministic UUID by hashing the raw
/// bytes using ring SHA-256 and taking the first 16 bytes as a UUID v4
/// (random-variant) value.
///
/// This avoids enabling the `v5` uuid crate feature (not in the workspace
/// feature set) while still producing a stable mapping for any string input.
fn tenant_id_to_uuid(tenant_id: &str) -> Uuid {
    Uuid::parse_str(tenant_id).unwrap_or_else(|_| {
        use ring::digest;
        let digest = digest::digest(&digest::SHA256, tenant_id.as_bytes());
        let bytes = digest.as_ref();
        // Take the first 16 bytes and set UUID variant/version bits to make a
        // valid v4 UUID so downstream tooling accepts it without complaint.
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&bytes[..16]);
        // Version 4: top nibble of byte 6 = 0100
        buf[6] = (buf[6] & 0x0f) | 0x40;
        // Variant bits: top two bits of byte 8 = 10
        buf[8] = (buf[8] & 0x3f) | 0x80;
        Uuid::from_bytes(buf)
    })
}

/// Transit's algorithm in the storage layer's vocabulary.
fn to_core(a: KeyAlgorithm) -> CoreKeyAlgorithm {
    match a {
        KeyAlgorithm::Aes256Gcm => CoreKeyAlgorithm::Aes256Gcm,
        KeyAlgorithm::Ed25519 => CoreKeyAlgorithm::Ed25519,
    }
}

/// The reverse of [`to_core`]. `None` for algorithms transit never creates.
fn from_core(a: CoreKeyAlgorithm) -> Option<KeyAlgorithm> {
    match a {
        CoreKeyAlgorithm::Aes256Gcm => Some(KeyAlgorithm::Aes256Gcm),
        CoreKeyAlgorithm::Ed25519 => Some(KeyAlgorithm::Ed25519),
        CoreKeyAlgorithm::ChaCha20Poly1305 | CoreKeyAlgorithm::XChaCha20Poly1305 => None,
    }
}

/// Environment variable holding the base64 32-byte root key that wrapped
/// transit keys before 052. Optional: transit needs it only to read versions
/// that have no crypto-service copy yet, and to keep writing the legacy copy
/// older transit pods read.
const ROOT_KEY_ENV: &str = "VAULT_ROOT_KEY";

/// The legacy root key, if transit is given one.
///
/// # Errors
///
/// Set but not 32 bytes of base64: a key that could unwrap nothing is a
/// misconfiguration, not an absence.
fn load_root_key() -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
    let Ok(encoded) = std::env::var(ROOT_KEY_ENV) else {
        return Ok(None);
    };
    let raw = BASE64
        .decode(encoded.trim())
        .map_err(|e| VaultError::Internal {
            reason: format!("{ROOT_KEY_ENV} is not valid base64: {e}"),
        })?;
    if raw.len() != 32 {
        return Err(VaultError::Internal {
            reason: format!("{ROOT_KEY_ENV} must decode to 32 bytes, got {}", raw.len()),
        });
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(Some(key))
}

/// Legacy AAD binding a blob wrapped under the root key to one key version.
/// The tenant is spelled as the caller spelled it when the key was wrapped.
fn wrap_aad(tenant_id: &str, key_name: &str, version: u32) -> Vec<u8> {
    format!("transit:{tenant_id}:{key_name}:v{version}").into_bytes()
}

/// Wrap 32 bytes of key material under the legacy root key.
fn wrap_material(
    root: &[u8; 32],
    tenant_id: &str,
    key_name: &str,
    version: u32,
    material: &[u8; 32],
) -> Result<String, VaultError> {
    let aad = wrap_aad(tenant_id, key_name, version);
    Ok(encrypt_with_dek(root, material, &aad)?.ciphertext_b64)
}

/// Reverse of [`wrap_material`].
fn unwrap_material(
    root: &[u8; 32],
    tenant_id: &str,
    key_name: &str,
    version: u32,
    wrapped: &str,
) -> Result<[u8; 32], VaultError> {
    let aad = wrap_aad(tenant_id, key_name, version);
    let plaintext = decrypt_with_dek(root, wrapped, &aad)?;
    to_material(&plaintext).ok_or_else(|| VaultError::Internal {
        reason: format!(
            "unwrapped transit key is {} bytes, expected 32",
            plaintext.len()
        ),
    })
}

fn to_material(plaintext: &[u8]) -> Option<[u8; 32]> {
    plaintext.try_into().ok()
}

/// AAD binding a crypto-service copy to exactly one version of one tenant's
/// key. The tenant is the canonical UUID, whatever spelling the caller used.
/// Unambiguous though key names may hold ':': the tenant has a fixed form and
/// the version is the trailing `:v<digits>`.
fn crypto_aad(tenant: &Uuid, key_name: &str, version: u32) -> Vec<u8> {
    format!("wslvault:transit-key:{tenant}:{key_name}:v{version}").into_bytes()
}

/// crypto-service's answer when a blob fails its tag check: wrong AAD, wrong
/// key, or tampered (`vault_error_to_status` in crypto-service's grpc.rs).
const DECRYPTION_FAILED: &str = "decryption operation failed";

/// What crypto-service's refusal to unwrap a stored version means.
///
/// `None`: the blob is not this row's (moved from another row, damaged, or
/// naming a DEK this tenant does not own). The version is skipped, as a legacy
/// copy that fails to unwrap always was, so one bad row cannot take a key's
/// other versions down with it. Only answers crypto-service itself gives for
/// that: a PERMISSION_DENIED, say, comes from something in between (a mesh or
/// a proxy), and must not read as "this key does not exist".
///
/// `Some`: crypto-service could not answer (sealed, unreachable, rejecting
/// our token, failing inside). The request fails with 503: a key that exists
/// must never be reported missing because crypto-service is down.
fn unwrap_failure(status: &Status) -> Option<VaultError> {
    match status.code() {
        tonic::Code::NotFound | tonic::Code::InvalidArgument => None,
        tonic::Code::Internal if status.message() == DECRYPTION_FAILED => None,
        _ => Some(crypto_unavailable(status)),
    }
}

/// A crypto-service failure as the error the request fails with.
fn crypto_unavailable(status: &Status) -> VaultError {
    if is_sealed(status) {
        return VaultError::Sealed;
    }
    error!(
        code = ?status.code(),
        message = status.message(),
        "crypto-service could not serve a transit key"
    );
    VaultError::ServiceUnavailable {
        service: "crypto-service".into(),
    }
}

/// How long an unwrapped key version is served from memory before
/// crypto-service is asked again.
///
/// This bounds how long transit keeps serving after the vault is sealed: at
/// most this long, plus one call in flight. Sealing is the emergency brake, so
/// it should take effect in seconds, not the minutes tokens' public keys are
/// trusted for. And it bounds the cost: about one Decrypt per hot key version
/// per replica per TTL (two replicas with a thousand hot versions: ~67 calls a
/// second of in-memory AES at crypto-service, which secret-engine already
/// calls on every read).
// ponytail: no flush of the whole cache on the first "sealed" answer, no
// single-flight for a cold key, no entry cap. Add them if seal latency or a
// cold-start burst ever shows.
pub const UNWRAPPED_KEY_TTL: Duration = Duration::from_secs(30);

/// Unwrapped versions, by (AAD, crypto-service copy). The AAD is part of the
/// key: a copy moved onto another row must not find the original's entry.
type Unwrapped = HashMap<(Vec<u8>, String), (Zeroizing<[u8; 32]>, Instant)>;
type UnwrapCache = Mutex<Unwrapped>;

/// Transit keys in PostgreSQL, read on every call.
pub struct PgTransitKeyBackend {
    pool: DbPool,
    crypto: CryptoClient,
    /// The legacy root key, while transit is still given `VAULT_ROOT_KEY`.
    legacy_key: Option<Zeroizing<[u8; 32]>>,
    cache: Arc<UnwrapCache>,
}

impl PgTransitKeyBackend {
    /// # Errors
    ///
    /// `VAULT_ROOT_KEY` set but malformed.
    pub fn new(pool: DbPool, crypto: CryptoClient) -> Result<Self, VaultError> {
        let legacy_key = load_root_key()?;
        if legacy_key.is_none() {
            info!("{ROOT_KEY_ENV} not set: transit keys are wrapped by crypto-service only");
        }
        Ok(Self::with_keys(pool, crypto, legacy_key))
    }

    /// Needs a Tokio runtime: it starts the task that drops expired entries.
    fn with_keys(
        pool: DbPool,
        crypto: CryptoClient,
        legacy_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Self {
        let cache: Arc<UnwrapCache> = Arc::default();
        // Expired material leaves memory within two TTLs, whether or not the
        // key is asked for again.
        let weak = Arc::downgrade(&cache);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(UNWRAPPED_KEY_TTL);
            loop {
                tick.tick().await;
                let Some(cache) = weak.upgrade() else { return };
                lock(&cache).retain(|_, (_, at)| at.elapsed() < UNWRAPPED_KEY_TTL);
            }
        });
        Self {
            pool,
            crypto,
            legacy_key,
            cache,
        }
    }

    /// The tenant's keys (or the one named), as stored right now.
    async fn load(
        &self,
        tenant_id: &str,
        name: Option<&str>,
    ) -> Result<BTreeMap<String, TransitKey>, VaultError> {
        let tenant_uuid = tenant_id_to_uuid(tenant_id);
        let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;
        let rows =
            list_named_key_versions(tx.conn(), &tenant_uuid, &KeyPurpose::Transit, name).await?;
        drop(tx); // read only: rolls back
        self.assemble(tenant_id, rows).await
    }

    /// Group stored versions (name, then version order) into keys.
    ///
    /// A version that fails to unwrap is skipped with a WARN rather than
    /// failing the key, so one damaged row cannot make every earlier
    /// ciphertext undecryptable — but it is loud, because that is corruption
    /// or a wrong root key and an operator needs to know. crypto-service
    /// being sealed or unreachable is not that: it fails the call.
    ///
    /// A version with only its legacy copy is given a crypto-service copy
    /// before it is served, and the copy is stored.
    async fn assemble(
        &self,
        tenant_id: &str,
        rows: Vec<NamedKeyVersion>,
    ) -> Result<BTreeMap<String, TransitKey>, VaultError> {
        let tenant_uuid = tenant_id_to_uuid(tenant_id);
        let mut keys: BTreeMap<String, TransitKey> = BTreeMap::new();
        let mut adopted = Vec::new();
        for row in rows {
            let Some(algorithm) = from_core(row.algorithm) else {
                warn!(
                    key_name = %row.key_name,
                    version = row.version,
                    "transit descriptor has an algorithm transit cannot use - skipping"
                );
                continue;
            };
            let material = match &row.crypto_wrapped_key {
                Some(wrapped) => {
                    match self
                        .unwrap_via_crypto(&tenant_uuid, &row.key_name, row.version, wrapped)
                        .await?
                    {
                        Some(m) => m,
                        None => continue,
                    }
                }
                None => {
                    let Some(m) = self.unwrap_legacy(tenant_id, &row) else {
                        continue;
                    };
                    // Served only once crypto-service holds a copy: that is
                    // what makes the seal stop this version too.
                    let wrapped = self
                        .wrap_via_crypto(&tenant_uuid, &row.key_name, row.version, &m)
                        .await?;
                    adopted.push((row.key_name.clone(), row.version, row.wrapped_key, wrapped));
                    *m
                }
            };
            let key = keys
                .entry(row.key_name.clone())
                .or_insert_with(|| TransitKey {
                    name: row.key_name.clone(),
                    versions: Vec::new(),
                    current_version: 0,
                    algorithm,
                    created_at: row.created_at,
                });
            if key.algorithm != algorithm {
                // Versions of one key must agree. A mismatch means a damaged
                // or tampered descriptor; refuse that version rather than
                // mixing a signing seed into a cipher key's history.
                warn!(
                    key_name = %row.key_name,
                    version = row.version,
                    "transit key version disagrees with the key's algorithm - skipping"
                );
                continue;
            }
            key.versions.push(KeyVersion {
                version: row.version,
                material,
            });
            key.current_version = key.current_version.max(row.version);
        }

        if !adopted.is_empty() {
            let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;
            for (name, version, legacy, wrapped) in &adopted {
                set_named_key_crypto_wrap(
                    tx.conn(),
                    &tenant_uuid,
                    &KeyPurpose::Transit,
                    name,
                    *version,
                    legacy,
                    wrapped,
                )
                .await?;
            }
            tx.commit().await?;
            info!(
                %tenant_uuid,
                versions = adopted.len(),
                "transit key versions wrapped by crypto-service on first use"
            );
        }
        Ok(keys)
    }

    /// A version's legacy copy, unwrapped, or `None` (logged) when there is
    /// none this process can use.
    fn unwrap_legacy(&self, tenant_id: &str, row: &NamedKeyVersion) -> Option<Zeroizing<[u8; 32]>> {
        let skip = |why: &str| {
            warn!(
                key_name = %row.key_name,
                version = row.version,
                "transit key version has no crypto-service copy and {why} - skipping \
                 (investigate immediately)"
            );
            None
        };
        let Some(root) = &self.legacy_key else {
            return skip("VAULT_ROOT_KEY, which wraps its legacy copy, is not set");
        };
        if row.wrapped_key.is_empty() {
            return skip("no legacy copy");
        }
        // The legacy AAD names the tenant as the caller did when the key was
        // wrapped, not as the UUID column holds it.
        match unwrap_material(
            root,
            tenant_id,
            &row.key_name,
            row.version,
            &row.wrapped_key,
        ) {
            Ok(m) => Some(Zeroizing::new(m)),
            Err(e) => skip(&format!("its legacy copy does not unwrap ({e})")),
        }
    }

    /// A crypto-service copy, unwrapped. `Ok(None)` (logged) when the copy is
    /// not this row's; `Err` when crypto-service cannot answer.
    async fn unwrap_via_crypto(
        &self,
        tenant: &Uuid,
        key_name: &str,
        version: u32,
        wrapped: &str,
    ) -> Result<Option<[u8; 32]>, VaultError> {
        let entry = (crypto_aad(tenant, key_name, version), wrapped.to_string());
        if let Some((m, at)) = lock(&self.cache).get(&entry) {
            if at.elapsed() < UNWRAPPED_KEY_TTL {
                return Ok(Some(**m));
            }
        }
        let skip = |why: String| {
            warn!(
                key_name,
                version,
                "transit key version does not unwrap via crypto-service ({why}) - skipping \
                 (investigate immediately)"
            );
            Ok(None)
        };
        match self
            .crypto
            .unwrap(&tenant.to_string(), wrapped, &entry.0)
            .await
        {
            Ok(plaintext) => match to_material(&plaintext) {
                Some(m) => {
                    self.remember(entry, &m);
                    Ok(Some(m))
                }
                None => skip(format!("{} bytes, expected 32", plaintext.len())),
            },
            Err(status) => match unwrap_failure(&status) {
                None => skip(status.message().to_string()),
                Some(e) => Err(e),
            },
        }
    }

    /// Wrap a version via crypto-service and prove the copy unwraps to the
    /// same material before it is stored anywhere. That it unwrapped once is
    /// not proof it still does (its DEK can become unloadable later), so
    /// dropping a legacy copy needs its own check of both copies.
    async fn wrap_via_crypto(
        &self,
        tenant: &Uuid,
        key_name: &str,
        version: u32,
        material: &[u8; 32],
    ) -> Result<String, VaultError> {
        let aad = crypto_aad(tenant, key_name, version);
        let wrapped = self
            .crypto
            .wrap(&tenant.to_string(), material, &aad)
            .await
            .map_err(|s| crypto_unavailable(&s))?;
        let back = match self
            .crypto
            .unwrap(&tenant.to_string(), &wrapped, &aad)
            .await
        {
            Ok(back) => back,
            Err(status) => {
                if let Some(e) = unwrap_failure(&status) {
                    return Err(e);
                }
                Zeroizing::new(Vec::new())
            }
        };
        if back.as_slice() != material {
            return Err(VaultError::Internal {
                reason: format!(
                    "crypto-service wrapped transit key {key_name} v{version} into a copy that \
                     does not unwrap to it; nothing was stored"
                ),
            });
        }
        self.remember((aad, wrapped.clone()), material);
        Ok(wrapped)
    }

    fn remember(&self, entry: (Vec<u8>, String), material: &[u8; 32]) {
        lock(&self.cache).insert(entry, (Zeroizing::new(*material), Instant::now()));
    }

    /// Both stored copies of a new version: the legacy one (`""` without
    /// `VAULT_ROOT_KEY`) and crypto-service's. Called with no transaction
    /// open, so no connection is held across the calls to crypto-service.
    async fn wrap_for_storage(
        &self,
        tenant_id: &str,
        key_name: &str,
        version: u32,
        material: &[u8; 32],
    ) -> Result<(String, String), VaultError> {
        let legacy = match &self.legacy_key {
            Some(root) => wrap_material(root, tenant_id, key_name, version, material)?,
            None => String::new(),
        };
        let tenant = tenant_id_to_uuid(tenant_id);
        let wrapped = self
            .wrap_via_crypto(&tenant, key_name, version, material)
            .await?;
        Ok((legacy, wrapped))
    }

    /// Give every version that has only its legacy copy, in every tenant, a
    /// crypto-service copy: the versions nobody reads, which [`Self::assemble`]
    /// would never reach. Returns (stored, left with only their legacy copy).
    ///
    /// Safe to run on several replicas at once, and to repeat: a copy is
    /// stored only onto a row that still has none and still holds the legacy
    /// copy that was unwrapped (`set_named_key_crypto_wrap`). Nothing is ever
    /// removed, so stopping midway (crypto-service sealed, say) leaves every
    /// version as readable as it was.
    ///
    /// A version crypto-service will not wrap while it serves otherwise is
    /// logged and counted as left, and the pass goes on: stopping there would
    /// stop every retry at the same row, and the rows after it would never be
    /// reached.
    ///
    /// # Errors
    ///
    /// The database failed, or crypto-service is unusable as a whole (sealed,
    /// unreachable, rejecting our token): the pass stopped, and the caller
    /// retries it.
    pub async fn migrate_legacy_keys(&self) -> Result<(usize, usize), VaultError> {
        let rows = {
            let mut tx = self
                .pool
                .begin_cross_tenant("transit: wrap legacy keys via crypto-service")
                .await?;
            list_legacy_only_named_keys(tx.conn(), &KeyPurpose::Transit).await?
        };
        let Some(root) = &self.legacy_key else {
            if !rows.is_empty() {
                error!(
                    versions = rows.len(),
                    "transit key versions are wrapped only under {ROOT_KEY_ENV}, which \
                     transit-engine is not given: they cannot be used until it is set again"
                );
            }
            return Ok((0, rows.len()));
        };
        let (mut stored, mut left) = (0, 0);
        for row in rows {
            // The canonical spelling. A version wrapped when a caller spelled
            // its tenant otherwise does not unwrap here; it is migrated when
            // such a caller next reads it.
            let tenant = row.tenant_id.to_string();
            let material = match unwrap_material(
                root,
                &tenant,
                &row.key_name,
                row.version,
                &row.wrapped_key,
            ) {
                Ok(m) => Zeroizing::new(m),
                Err(e) => {
                    warn!(
                        tenant_id = %tenant,
                        key_name = %row.key_name,
                        version = row.version,
                        error = %e,
                        "legacy transit key version does not unwrap under its tenant's \
                         canonical id; left as it is"
                    );
                    left += 1;
                    continue;
                }
            };
            let wrapped = match self
                .wrap_via_crypto(&row.tenant_id, &row.key_name, row.version, &material)
                .await
            {
                Ok(wrapped) => wrapped,
                Err(e) => {
                    // Whether crypto-service fails as a whole or only for this
                    // row, asked the way the readiness gate asks it.
                    if let Err(why) = self.crypto.probe().await {
                        warn!(error = %e, %why, "transit key sweep stopped: crypto-service is unusable");
                        return Err(e);
                    }
                    error!(
                        tenant_id = %tenant,
                        key_name = %row.key_name,
                        version = row.version,
                        error = %e,
                        "crypto-service would not wrap this legacy transit key version; left \
                         with only its legacy copy"
                    );
                    left += 1;
                    continue;
                }
            };
            let mut tx = self.pool.begin_tenant(&TenantId(row.tenant_id)).await?;
            if set_named_key_crypto_wrap(
                tx.conn(),
                &row.tenant_id,
                &KeyPurpose::Transit,
                &row.key_name,
                row.version,
                &row.wrapped_key,
                &wrapped,
            )
            .await?
            {
                stored += 1;
            }
            tx.commit().await?;
        }
        Ok((stored, left))
    }

    /// Run [`Self::migrate_legacy_keys`] in the background until one pass
    /// completes, retrying every minute while crypto-service or the database
    /// is unavailable (they may be restarting alongside this pod).
    pub fn spawn_legacy_migration(self: &Arc<Self>) {
        let backend = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match backend.migrate_legacy_keys().await {
                    Ok((stored, left)) => {
                        if left == 0 {
                            info!(
                                stored,
                                "transit key sweep complete: no legacy-only versions left"
                            );
                        } else {
                            warn!(
                                stored,
                                left,
                                "transit key sweep complete: some versions still have only their \
                                 legacy copy"
                            );
                        }
                        return;
                    }
                    Err(e) => {
                        warn!(error = %e, "transit key sweep stopped; retrying in 60s");
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                }
            }
        });
    }

    /// A descriptor for one new version of a tenant's transit key.
    fn descriptor(tenant_uuid: Uuid, version: u32, algorithm: KeyAlgorithm) -> KeyDescriptor {
        KeyDescriptor {
            id: KeyId::new(),
            version,
            algorithm: to_core(algorithm),
            purpose: KeyPurpose::Transit,
            state: KeyState::Active,
            tenant_id: Some(tenant_uuid.to_string()),
            created_at: Utc::now(),
            rotated_at: None,
            expires_at: None,
        }
    }
}

/// The cache, even after a panic elsewhere left the lock poisoned: every
/// entry is complete on insert, so there is nothing half-written to avoid.
fn lock(cache: &UnwrapCache) -> std::sync::MutexGuard<'_, Unwrapped> {
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// TransitKeyStoreBackend implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl TransitKeyStoreBackend for PgTransitKeyBackend {
    /// Version 1 of a new key. Refused when the tenant already has a key of
    /// that name, including one another replica created a moment ago: the
    /// unique index on (tenant, name, version) decides.
    async fn create_key(
        &self,
        tenant_id: &str,
        key_name: &str,
        algorithm: KeyAlgorithm,
    ) -> Result<(), VaultError> {
        let tenant_uuid = tenant_id_to_uuid(tenant_id);
        let material = Zeroizing::new(generate_key_material());
        let (legacy, wrapped) = self
            .wrap_for_storage(tenant_id, key_name, 1, &material)
            .await?;

        let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;
        let desc = Self::descriptor(tenant_uuid, 1, algorithm);
        if !insert_named_key_descriptor(tx.conn(), &desc, &legacy, &wrapped, key_name).await? {
            return Err(VaultError::ValidationError {
                field: "key_name".into(),
                reason: format!("key '{key_name}' already exists for tenant '{tenant_id}'"),
            });
        }
        tx.commit().await
    }

    async fn get_key(&self, tenant_id: &str, key_name: &str) -> Result<TransitKey, VaultError> {
        self.load(tenant_id, Some(key_name))
            .await?
            .remove(key_name)
            .ok_or_else(|| VaultError::KeyNotFound {
                key_id: format!("{tenant_id}/{key_name}"),
            })
    }

    /// Built from the same unwrapped versions as `get_key`, so a key whose
    /// material cannot be unwrapped is not advertised.
    async fn list_keys(&self, tenant_id: &str) -> Result<Vec<TransitKeySummary>, VaultError> {
        Ok(self
            .load(tenant_id, None)
            .await?
            .values()
            .map(TransitKeySummary::from)
            .collect())
    }

    /// Append the next version: the current active version moves to
    /// `rotating_out` and the new one is inserted as `active`, in one
    /// transaction. The next number comes from the database, not from what
    /// this replica last saw. Two rotations at once (two replicas) both pick
    /// the same number; the unique index lets one in, and the other rolls back
    /// with a 409 the caller can retry.
    ///
    /// Everything before that transaction (reading the key, wrapping the new
    /// version via crypto-service) runs outside it, so no connection is held
    /// across a call to crypto-service. Reading inside it locked nothing
    /// either: the unique index is what decides.
    async fn rotate_key(&self, tenant_id: &str, key_name: &str) -> Result<u32, VaultError> {
        let tenant_uuid = tenant_id_to_uuid(tenant_id);

        // The key has to exist and be usable; a rotation keeps its algorithm
        // (rotating an Ed25519 key into an AES one would hand verifiers a
        // JWKS entry with no matching signer).
        let key = self.get_key(tenant_id, key_name).await?;
        let current = {
            let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;
            max_named_key_version(tx.conn(), &tenant_uuid, key_name)
                .await?
                .unwrap_or(key.current_version)
        };
        let next = current + 1;

        let material = Zeroizing::new(generate_key_material());
        let (legacy, wrapped) = self
            .wrap_for_storage(tenant_id, key_name, next, &material)
            .await?;

        let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;
        retire_active_named_key(tx.conn(), &tenant_uuid, &KeyPurpose::Transit, key_name).await?;
        let desc = Self::descriptor(tenant_uuid, next, key.algorithm);
        if !insert_named_key_descriptor(tx.conn(), &desc, &legacy, &wrapped, key_name).await? {
            // Dropping `tx` rolls the retirement back too.
            return Err(VaultError::CasConflict {
                expected: current,
                actual: next,
            });
        }
        tx.commit().await?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    //! Legacy wrapping round-trip and AAD binding, the crypto-service failure
    //! classification, then (when DATABASE_URL is set) replicas against one
    //! database and a stand-in crypto-service: old-pod compatibility, the
    //! migration of legacy rows, isolation, the seal and the cache.

    use super::*;

    fn root() -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(7))
    }

    fn material() -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_add(3))
    }

    #[test]
    fn wrap_unwrap_round_trips() {
        let wrapped = wrap_material(&root(), "tenant-a", "billing", 1, &material()).unwrap();
        let got = unwrap_material(&root(), "tenant-a", "billing", 1, &wrapped).unwrap();
        assert_eq!(got, material());
    }

    #[test]
    fn wrapped_material_is_not_the_plaintext() {
        let wrapped = wrap_material(&root(), "t", "k", 1, &material()).unwrap();
        let raw = BASE64.decode(&wrapped).unwrap();
        assert!(
            !raw.windows(32).any(|w| w == material()),
            "key material must not appear in the stored blob"
        );
        assert_ne!(wrapped, "TODO:wrap_key_material");
    }

    #[test]
    fn a_wrapped_key_cannot_be_transplanted() {
        let wrapped = wrap_material(&root(), "tenant-a", "billing", 1, &material()).unwrap();

        // Another tenant's row, another key's row, another version's row.
        for (tenant, name, version) in [
            ("tenant-b", "billing", 1),
            ("tenant-a", "payroll", 1),
            ("tenant-a", "billing", 2),
        ] {
            assert!(
                unwrap_material(&root(), tenant, name, version, &wrapped).is_err(),
                "AAD must bind the blob to {tenant}/{name}/v{version}"
            );
        }
    }

    #[test]
    fn a_different_root_key_cannot_unwrap() {
        let wrapped = wrap_material(&root(), "t", "k", 1, &material()).unwrap();
        assert!(unwrap_material(&[0xFF; 32], "t", "k", 1, &wrapped).is_err());
    }

    /// No legacy copy (`""`): an old pod's reader fails to unwrap it, which
    /// it treats as a version to skip, rather than panicking.
    #[test]
    fn an_empty_legacy_copy_does_not_unwrap() {
        assert!(unwrap_material(&root(), "t", "k", 1, "").is_err());
    }

    /// "Not this row's" skips the version; anything that means crypto-service
    /// could not answer fails the request with 503, never a missing key.
    #[test]
    fn crypto_failures_are_told_apart() {
        for skip in [
            Status::not_found("key not found: x"),
            Status::invalid_argument("bad"),
            Status::internal("decryption operation failed"),
        ] {
            assert!(unwrap_failure(&skip).is_none(), "{skip:?} must skip");
        }
        assert!(matches!(
            unwrap_failure(&Status::unavailable("vault is sealed")),
            Some(VaultError::Sealed)
        ));
        for fail in [
            Status::unavailable("tcp connect error"),
            Status::deadline_exceeded("timeout"),
            Status::unauthenticated("internal service credential required"),
            Status::internal("internal service error"),
            Status::unknown("?"),
            // Not crypto-service's answer: a mesh or proxy in between.
            Status::permission_denied("RBAC: access denied"),
        ] {
            assert!(
                matches!(
                    unwrap_failure(&fail),
                    Some(VaultError::ServiceUnavailable { .. })
                ),
                "{fail:?} must fail the request"
            );
        }
    }

    #[test]
    fn root_key_is_optional_but_must_be_well_formed() {
        // Absent: crypto-service only. Present: must be a real key, or a
        // misconfiguration would quietly strand every legacy-only version.
        std::env::remove_var(ROOT_KEY_ENV);
        assert!(load_root_key().unwrap().is_none(), "absent is allowed");

        std::env::set_var(ROOT_KEY_ENV, "not!base64!");
        assert!(load_root_key().is_err(), "malformed root key must fail");

        std::env::set_var(ROOT_KEY_ENV, "");
        assert!(load_root_key().is_err(), "empty root key must fail");

        std::env::set_var(ROOT_KEY_ENV, BASE64.encode([0u8; 16]));
        assert!(load_root_key().is_err(), "short root key must fail");

        std::env::set_var(ROOT_KEY_ENV, BASE64.encode(root()));
        assert_eq!(*load_root_key().unwrap().unwrap(), root());
        std::env::remove_var(ROOT_KEY_ENV);
    }

    // -----------------------------------------------------------------------
    // Against a database. Run when DATABASE_URL is set (CI applies the
    // migrations first); without it there is nothing to test against.
    // -----------------------------------------------------------------------

    use std::str::FromStr;
    use std::sync::atomic::Ordering::SeqCst;

    use wslvault_core::config::DatabaseConfig;

    use crate::crypto_client::fake::{self, Fake};

    /// Held by every test that runs a sweep or needs a legacy-only row to
    /// stay that way: a sweep reaches every tenant's rows, including those of
    /// tests running beside it. Also by the two tests that lock the table
    /// itself, so neither's lock lands inside the other's window.
    static SWEEPS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn config() -> Option<DatabaseConfig> {
        Some(DatabaseConfig {
            url: std::env::var("DATABASE_URL").ok()?,
            ..Default::default()
        })
    }

    fn backend(pool: DbPool, endpoint: &str, legacy: bool) -> PgTransitKeyBackend {
        PgTransitKeyBackend::with_keys(
            pool,
            CryptoClient::new(endpoint).unwrap(),
            legacy.then(|| Zeroizing::new(root())),
        )
    }

    /// Two transit pods against one database and one stand-in
    /// crypto-service, and a fresh tenant.
    struct Rig {
        /// Each backend has its own pool, and both are given the root key.
        a: PgTransitKeyBackend,
        b: PgTransitKeyBackend,
        t: String,
        fake: Arc<Fake>,
        endpoint: String,
    }

    /// `None` only when no database is configured: once one is, any failure
    /// here fails the test rather than skipping it.
    async fn rig() -> Option<Rig> {
        let config = config()?;
        let a = DbPool::connect(&config).await.expect("connect");
        let b = DbPool::connect(&config).await.expect("connect");
        let t = new_tenant(&a).await;
        let (endpoint, fake) = fake::serve().await;
        Some(Rig {
            a: backend(a, &endpoint, true),
            b: backend(b, &endpoint, true),
            t,
            fake,
            endpoint,
        })
    }

    /// Another pod on the same database and crypto-service.
    async fn pod(endpoint: &str, legacy: bool) -> PgTransitKeyBackend {
        let pool = DbPool::connect(&config().unwrap()).await.expect("connect");
        backend(pool, endpoint, legacy)
    }

    async fn new_tenant(pool: &DbPool) -> String {
        let tenant = Uuid::now_v7();
        // Cross-tenant, as tenant creation is: its quota trigger writes a
        // tenant-scoped row before any tenant scope exists.
        let mut tx = pool
            .begin_cross_tenant("test: create a tenant")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'transit test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("transit-test-{tenant}"))
        .execute(tx.conn())
        .await
        .expect("insert tenant");
        tx.commit().await.unwrap();
        tenant.to_string()
    }

    /// (state, version) of every stored version of one key.
    async fn stored(b: &PgTransitKeyBackend, tenant: &str, name: &str) -> Vec<(String, i32)> {
        let tenant = Uuid::parse_str(tenant).unwrap();
        let mut tx = b.pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        sqlx::query_as(
            "SELECT state, version FROM system.key_descriptors
             WHERE tenant_id = $1 AND key_name = $2 ORDER BY version",
        )
        .bind(tenant)
        .bind(name)
        .fetch_all(tx.conn())
        .await
        .unwrap()
    }

    /// (version, legacy copy, crypto-service copy) of every stored version.
    async fn copies(
        b: &PgTransitKeyBackend,
        tenant: &str,
        name: &str,
    ) -> Vec<(i32, String, Option<String>)> {
        let tenant = Uuid::parse_str(tenant).unwrap();
        let mut tx = b.pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        sqlx::query_as(
            "SELECT version, wrapped_key, crypto_wrapped_key FROM system.key_descriptors
             WHERE tenant_id = $1 AND key_name = $2 ORDER BY version",
        )
        .bind(tenant)
        .bind(name)
        .fetch_all(tx.conn())
        .await
        .unwrap()
    }

    /// A version written the way a transit pod from before 052 writes it:
    /// main's column list, so no crypto-service copy, and the material
    /// wrapped under the root key only.
    async fn insert_as_old_pod(
        b: &PgTransitKeyBackend,
        tenant: &str,
        name: &str,
        version: u32,
        state: &str,
        material: &[u8; 32],
    ) {
        let tenant_uuid = Uuid::parse_str(tenant).unwrap();
        let wrapped = wrap_material(&root(), tenant, name, version, material).unwrap();
        let mut tx = b.pool.begin_tenant(&TenantId(tenant_uuid)).await.unwrap();
        sqlx::query(
            "INSERT INTO system.key_descriptors
             (id, version, algorithm, purpose, state, tenant_id, wrapped_key, expires_at, key_name)
             VALUES ($1, $2, 'aes-256-gcm', 'transit', $3, $4, $5, NULL, $6)",
        )
        .bind(Uuid::now_v7())
        .bind(version as i32)
        .bind(state)
        .bind(tenant_uuid)
        .bind(wrapped)
        .bind(name)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    /// Run `sql` on one key's rows across tenants, as someone with write
    /// access to the table could.
    async fn tamper(b: &PgTransitKeyBackend, sql: &str, binds: &[&str]) {
        let mut tx = b.pool.begin_cross_tenant("test: tamper").await.unwrap();
        let mut q = sqlx::query(sql);
        for v in binds {
            q = q.bind(*v);
        }
        q.execute(tx.conn()).await.unwrap();
        tx.commit().await.unwrap();
    }

    /// Make every cached unwrap look older than the TTL.
    fn age_cache(b: &PgTransitKeyBackend) {
        let long_ago = Instant::now()
            .checked_sub(UNWRAPPED_KEY_TTL + Duration::from_secs(1))
            .unwrap();
        for (_, at) in lock(&b.cache).values_mut() {
            *at = long_ago;
        }
    }

    /// The crypto-service AAD, byte for byte: stored copies depend on it.
    #[test]
    fn the_crypto_aad_is_fixed() {
        let tenant = Uuid::parse_str("01890a5d-ac96-774b-bcce-b302099a8057").unwrap();
        assert_eq!(
            crypto_aad(&tenant, "orders:eu", 3),
            b"wslvault:transit-key:01890a5d-ac96-774b-bcce-b302099a8057:orders:eu:v3".to_vec()
        );
    }

    /// The cleanup task drops expired material even if nobody asks for it
    /// again, and keeps fresh material. Its first pass runs as soon as the
    /// test yields, so this needs neither a database nor waiting.
    #[tokio::test]
    async fn expired_material_leaves_memory() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let b = backend(DbPool::from_pool(pool), "http://127.0.0.1:1", false);
        let expired = Instant::now()
            .checked_sub(UNWRAPPED_KEY_TTL + Duration::from_secs(1))
            .unwrap();
        b.remember((b"expired".to_vec(), "c1".into()), &[1; 32]);
        b.remember((b"fresh".to_vec(), "c2".into()), &[2; 32]);
        lock(&b.cache)
            .get_mut(&(b"expired".to_vec(), "c1".to_string()))
            .unwrap()
            .1 = expired;

        tokio::time::sleep(Duration::from_millis(100)).await;
        let cache = lock(&b.cache);
        assert!(
            !cache.contains_key(&(b"expired".to_vec(), "c1".to_string())),
            "expired material must leave memory"
        );
        assert!(cache.contains_key(&(b"fresh".to_vec(), "c2".to_string())));
    }

    #[tokio::test]
    async fn a_key_created_on_one_replica_is_served_by_the_other() {
        let Some(Rig { a, b, t, .. }) = rig().await else {
            return;
        };
        a.create_key(&t, "orders", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();

        let on_a = a.get_key(&t, "orders").await.unwrap();
        let on_b = b.get_key(&t, "orders").await.unwrap();
        assert_eq!(on_b.current_version, 1);
        assert_eq!(on_b.current_material(), on_a.current_material());
        let listed = b.list_keys(&t).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "orders");
        assert_eq!(listed[0].created_at, on_a.created_at);

        // The name is taken for the tenant, whichever replica is asked.
        let err = b
            .create_key(&t, "orders", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::ValidationError { .. }), "{err:?}");
        assert_eq!(stored(&a, &t, "orders").await.len(), 1);
    }

    #[tokio::test]
    async fn a_rotation_on_one_replica_is_seen_by_the_other() {
        let Some(Rig { a, b, t, .. }) = rig().await else {
            return;
        };
        a.create_key(&t, "signing", KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        let v1 = *a.get_key(&t, "signing").await.unwrap().current_material();

        assert_eq!(b.rotate_key(&t, "signing").await.unwrap(), 2);
        // A encrypts (or signs) under the new version straight away, and
        // still holds version 1 for what was written before.
        let on_a = a.get_key(&t, "signing").await.unwrap();
        assert_eq!(on_a.current_version, 2);
        assert_eq!(on_a.versions.len(), 2);
        assert_eq!(on_a.versions[0].material, v1);
        assert_eq!(on_a.algorithm, KeyAlgorithm::Ed25519);

        // A's next rotation numbers from the database, not from what it saw.
        assert_eq!(a.rotate_key(&t, "signing").await.unwrap(), 3);
        assert_eq!(b.get_key(&t, "signing").await.unwrap().current_version, 3);
        assert_eq!(
            stored(&a, &t, "signing").await,
            [
                ("rotating_out".to_string(), 1),
                ("rotating_out".to_string(), 2),
                ("active".to_string(), 3),
            ]
        );
    }

    /// Rotations racing on both replicas: each version number is taken once,
    /// the losers roll back with a conflict, and one version stays active.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_rotations_never_share_a_version() {
        let Some(Rig { a, b, t, .. }) = rig().await else {
            return;
        };
        a.create_key(&t, "race", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        let (a, b) = (Arc::new(a), Arc::new(b));

        let mut tasks = Vec::new();
        for i in 0..8 {
            let backend = if i % 2 == 0 { a.clone() } else { b.clone() };
            let t = t.clone();
            tasks.push(tokio::spawn(
                async move { backend.rotate_key(&t, "race").await },
            ));
        }
        let mut won = Vec::new();
        for task in tasks {
            match task.await.unwrap() {
                Ok(v) => won.push(v),
                Err(VaultError::CasConflict { .. }) => {}
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        won.sort_unstable();
        assert!(!won.is_empty());
        assert_eq!(won, (2..2 + won.len() as u32).collect::<Vec<_>>());

        let rows = stored(&a, &t, "race").await;
        assert_eq!(rows.len(), 1 + won.len(), "a loser left a row: {rows:?}");
        let active: Vec<_> = rows.iter().filter(|(s, _)| s == "active").collect();
        assert_eq!(active, [&("active".to_string(), 1 + won.len() as i32)]);
        let key = b.get_key(&t, "race").await.unwrap();
        assert_eq!(key.current_version, 1 + won.len() as u32);
        assert_eq!(key.versions.len(), 1 + won.len());
    }

    /// The interleaving the race above rarely hits: the loser reads the
    /// versions, the winner commits a rotation, and only then does the loser
    /// retire the active version, which is now the winner's. Its insert
    /// conflicts, and its rollback must put the winner's version back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_rotation_rolls_back_what_it_retired() {
        let Some(Rig { a, t, .. }) = rig().await else {
            return;
        };
        // A trigger's DDL queued behind our SHARE lock would hold the loser
        // before it reads the versions, and it would then rotate cleanly.
        let _guard = SWEEPS.lock().await;
        a.create_key(&t, "held", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        let tenant = Uuid::parse_str(&t).unwrap();

        // The loser has a pool of its own, named so it can be watched.
        let app = format!("transit-loser-{tenant}");
        let opts =
            sqlx::postgres::PgConnectOptions::from_str(&std::env::var("DATABASE_URL").unwrap())
                .unwrap()
                .application_name(&app);
        let loser_pool = DbPool::from_pool(sqlx::PgPool::connect_with(opts).await.unwrap());
        let loser = PgTransitKeyBackend::with_keys(
            loser_pool,
            a.crypto.clone(),
            Some(Zeroizing::new(root())),
        );

        // SHARE lets the loser's reads through and holds its UPDATE.
        let mut winner = a.pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        sqlx::query("LOCK TABLE system.key_descriptors IN SHARE MODE")
            .execute(winner.conn())
            .await
            .unwrap();
        let t2 = t.clone();
        let lost = tokio::spawn(async move { loser.rotate_key(&t2, "held").await });
        let mut waits = 0;
        loop {
            let (n,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE application_name = $1 AND wait_event_type = 'Lock'",
            )
            .bind(&app)
            .fetch_one(a.pool.inner())
            .await
            .unwrap();
            if n == 1 {
                break;
            }
            waits += 1;
            assert!(waits < 200, "the loser never waited on the lock");
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        retire_active_named_key(winner.conn(), &tenant, &KeyPurpose::Transit, "held")
            .await
            .unwrap();
        let legacy = wrap_material(&root(), &t, "held", 2, &material()).unwrap();
        let wrapped = a
            .wrap_via_crypto(&tenant, "held", 2, &material())
            .await
            .unwrap();
        let desc = PgTransitKeyBackend::descriptor(tenant, 2, KeyAlgorithm::Aes256Gcm);
        assert!(
            insert_named_key_descriptor(winner.conn(), &desc, &legacy, &wrapped, "held")
                .await
                .unwrap()
        );
        winner.commit().await.unwrap();

        let err = lost.await.unwrap().unwrap_err();
        assert!(matches!(err, VaultError::CasConflict { .. }), "{err:?}");
        assert_eq!(
            stored(&a, &t, "held").await,
            [("rotating_out".to_string(), 1), ("active".to_string(), 2)]
        );
        assert_eq!(
            a.get_key(&t, "held").await.unwrap().current_material(),
            &material()
        );
    }

    #[tokio::test]
    async fn keys_stay_with_their_tenant() {
        let Some(Rig { a, b, t: t1, .. }) = rig().await else {
            return;
        };
        let t2 = new_tenant(&b.pool).await;
        a.create_key(&t1, "shared-name", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();

        assert!(b.list_keys(&t2).await.unwrap().is_empty());
        assert!(matches!(
            b.get_key(&t2, "shared-name").await,
            Err(VaultError::KeyNotFound { .. })
        ));
        assert!(matches!(
            b.rotate_key(&t2, "shared-name").await,
            Err(VaultError::KeyNotFound { .. })
        ));
        // The same name is free in another tenant, and the two are distinct.
        b.create_key(&t2, "shared-name", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        assert_ne!(
            a.get_key(&t1, "shared-name")
                .await
                .unwrap()
                .current_material(),
            a.get_key(&t2, "shared-name")
                .await
                .unwrap()
                .current_material()
        );
    }

    /// While transit is given the root key, everything it writes carries the
    /// legacy copy a pod from before 052 reads, and it unwraps (with that
    /// pod's reader and AAD) to the same material as the crypto-service copy.
    #[tokio::test]
    async fn new_versions_carry_both_copies() {
        let Some(Rig { a, t, .. }) = rig().await else {
            return;
        };
        a.create_key(&t, "both", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        a.rotate_key(&t, "both").await.unwrap();
        let key = a.get_key(&t, "both").await.unwrap();

        let rows = copies(&a, &t, "both").await;
        assert_eq!(rows.len(), 2);
        for (version, legacy, crypto) in rows {
            let version = version as u32;
            assert!(crypto.is_some(), "v{version} has no crypto-service copy");
            assert_eq!(
                Some(&unwrap_material(&root(), &t, "both", version, &legacy).unwrap()),
                key.material_for_version(version),
                "an old pod would read another key for v{version}"
            );
        }
    }

    /// A version an old pod wrote (no crypto-service copy) is served by a new
    /// pod, which stores a crypto-service copy for it on the way; from then
    /// on a pod without the root key reads it too.
    #[tokio::test]
    async fn an_old_pods_version_is_served_and_adopted() {
        let Some(Rig { a, t, endpoint, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        insert_as_old_pod(&a, &t, "old", 1, "active", &material()).await;

        let key = a.get_key(&t, "old").await.unwrap();
        assert_eq!(key.current_material(), &material());
        let rows = copies(&a, &t, "old").await;
        assert!(rows[0].2.is_some(), "not adopted on first read");
        // The legacy copy is untouched, so old pods read it as before.
        assert_eq!(
            unwrap_material(&root(), &t, "old", 1, &rows[0].1).unwrap(),
            material()
        );

        let no_root = pod(&endpoint, false).await;
        assert_eq!(
            no_root.get_key(&t, "old").await.unwrap().current_material(),
            &material()
        );

        // An old pod rotates it next: the new version is adopted the same way.
        let v2: [u8; 32] = [9; 32];
        tamper(
            &a,
            "UPDATE system.key_descriptors SET state = 'rotating_out'
             WHERE tenant_id = $1::uuid AND key_name = 'old'",
            &[&t],
        )
        .await;
        insert_as_old_pod(&a, &t, "old", 2, "active", &v2).await;
        let key = a.get_key(&t, "old").await.unwrap();
        assert_eq!(key.current_version, 2);
        assert_eq!(key.current_material(), &v2);
        assert_eq!(key.material_for_version(1), Some(&material()));
        assert!(copies(&a, &t, "old").await.iter().all(|r| r.2.is_some()));
    }

    /// A crypto-service copy, unwrapped through `b` (bypassing its cache).
    async fn via_crypto(b: &PgTransitKeyBackend, t: &str, name: &str, v: u32, c: &str) -> Vec<u8> {
        let tenant = Uuid::parse_str(t).unwrap();
        b.crypto
            .unwrap(&tenant.to_string(), c, &crypto_aad(&tenant, name, v))
            .await
            .unwrap()
            .to_vec()
    }

    /// The sweep gives every legacy-only version that is not destroyed a
    /// crypto-service copy (retired ones included), once, even with two
    /// replicas sweeping at once, and leaves what it cannot unwrap alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_sweep_migrates_each_version_once() {
        let Some(Rig {
            a, b, t: t1, fake, ..
        }) = rig().await
        else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        let t2 = new_tenant(&a.pool).await;
        let (k1, k2, j1, gone): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) =
            ([1; 32], [2; 32], [3; 32], [4; 32]);
        insert_as_old_pod(&a, &t1, "k", 1, "rotating_out", &k1).await;
        insert_as_old_pod(&a, &t1, "k", 2, "active", &k2).await;
        insert_as_old_pod(&a, &t2, "j", 1, "retired", &j1).await;
        insert_as_old_pod(&a, &t1, "gone", 1, "destroyed", &gone).await;
        insert_as_old_pod(&a, &t1, "bad", 1, "active", &gone).await;
        tamper(
            &a,
            "UPDATE system.key_descriptors SET wrapped_key = 'not-a-blob'
             WHERE tenant_id = $1::uuid AND key_name = 'bad'",
            &[&t1],
        )
        .await;

        let (ra, rb) = tokio::join!(a.migrate_legacy_keys(), b.migrate_legacy_keys());
        let (ra, rb) = (ra.unwrap(), rb.unwrap());
        assert!(
            ra.1 >= 1 && rb.1 >= 1,
            "the bad version is left: {ra:?} {rb:?}"
        );

        for (t, name, v, m) in [(&t1, "k", 1, k1), (&t1, "k", 2, k2), (&t2, "j", 1, j1)] {
            let row = copies(&a, t, name).await.remove(v - 1);
            let c = row
                .2
                .unwrap_or_else(|| panic!("{name} v{v} was not migrated"));
            assert_eq!(via_crypto(&a, t, name, v as u32, &c).await, m);
        }
        assert!(
            copies(&a, &t1, "gone").await[0].2.is_none(),
            "destroyed touched"
        );
        let gone_aad = crypto_aad(&tenant_id_to_uuid(&t1), "gone", 1);
        assert!(
            !fake.wrapped_aads.lock().unwrap().contains(&gone_aad),
            "a destroyed version was unwrapped and sent to crypto-service"
        );
        assert!(copies(&a, &t1, "bad").await[0].2.is_none());

        // Again: nothing it stored is replaced.
        let before = copies(&a, &t1, "k").await;
        a.migrate_legacy_keys().await.unwrap();
        assert_eq!(copies(&a, &t1, "k").await, before);
    }

    /// crypto-service seals midway: the sweep stops with an error, every
    /// version stays readable as it was (an old pod reads every legacy copy,
    /// and each stored crypto-service copy is the right key), and the next
    /// pass finishes the job.
    #[tokio::test]
    async fn crypto_failing_midway_loses_nothing() {
        let Some(Rig { a, t, fake, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        let keys: Vec<(String, [u8; 32])> = (0..3u8)
            .map(|i| (format!("mid{i}"), [i + 20; 32]))
            .collect();
        for (name, m) in &keys {
            insert_as_old_pod(&a, &t, name, 1, "active", m).await;
        }

        fake.encrypt_budget.store(1, SeqCst);
        assert!(matches!(
            a.migrate_legacy_keys().await,
            Err(VaultError::Sealed)
        ));
        for (name, m) in &keys {
            let (_, legacy, crypto) = copies(&a, &t, name).await.remove(0);
            assert_eq!(&unwrap_material(&root(), &t, name, 1, &legacy).unwrap(), m);
            if let Some(c) = crypto {
                fake.sealed.store(false, SeqCst);
                assert_eq!(&via_crypto(&a, &t, name, 1, &c).await, m);
                fake.sealed.store(true, SeqCst);
            }
        }

        fake.encrypt_budget.store(usize::MAX, SeqCst);
        fake.sealed.store(false, SeqCst);
        a.migrate_legacy_keys().await.unwrap();
        for (name, m) in &keys {
            let c = copies(&a, &t, name).await.remove(0).2.unwrap();
            assert_eq!(&via_crypto(&a, &t, name, 1, &c).await, m);
        }
    }

    /// Nothing is written when crypto-service cannot wrap: no key, no
    /// half-rotated key.
    #[tokio::test]
    async fn create_and_rotate_write_nothing_while_sealed() {
        let Some(Rig { a, t, fake, .. }) = rig().await else {
            return;
        };
        a.create_key(&t, "r", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        fake.sealed.store(true, SeqCst);
        assert!(matches!(
            a.create_key(&t, "new", KeyAlgorithm::Aes256Gcm).await,
            Err(VaultError::Sealed)
        ));
        assert!(stored(&a, &t, "new").await.is_empty());
        // The key itself is still cached, so the rotation fails at the wrap.
        assert!(matches!(
            a.rotate_key(&t, "r").await,
            Err(VaultError::Sealed)
        ));
        assert_eq!(stored(&a, &t, "r").await, [("active".to_string(), 1)]);
    }

    /// A crypto-service copy moved onto another tenant's row, another key's
    /// row, or another version's row does not unwrap there, even while the
    /// original is cached; and the bad version is skipped, not the key.
    #[tokio::test]
    async fn a_moved_copy_does_not_unwrap() {
        let Some(Rig { a, b, t: t1, .. }) = rig().await else {
            return;
        };
        let t2 = new_tenant(&a.pool).await;
        a.create_key(&t1, "k", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        a.rotate_key(&t1, "k").await.unwrap();
        a.create_key(&t1, "other", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        b.create_key(&t2, "k", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        let v1 = *a
            .get_key(&t1, "k")
            .await
            .unwrap()
            .material_for_version(1)
            .unwrap();
        let source = copies(&a, &t1, "k").await.remove(0).2.unwrap();

        // Only the crypto-service copy is left on each target row.
        for (t, name, version) in [(&t2, "k", "1"), (&t1, "other", "1"), (&t1, "k", "2")] {
            tamper(
                &a,
                "UPDATE system.key_descriptors SET crypto_wrapped_key = $1, wrapped_key = ''
                 WHERE tenant_id = $2::uuid AND key_name = $3 AND version = $4::int",
                &[&source, t, name, version],
            )
            .await;
        }

        // `a` has the original cached; `b` has nothing cached.
        for pod in [&a, &b] {
            assert!(
                matches!(
                    pod.get_key(&t2, "k").await,
                    Err(VaultError::KeyNotFound { .. })
                ),
                "served in another tenant"
            );
            assert!(
                matches!(
                    pod.get_key(&t1, "other").await,
                    Err(VaultError::KeyNotFound { .. })
                ),
                "served under another name"
            );
            let k = pod.get_key(&t1, "k").await.unwrap();
            assert_eq!(k.material_for_version(2), None, "served as another version");
            assert_eq!(k.material_for_version(1), Some(&v1));
            assert_eq!(k.current_version, 1);
        }
    }

    /// Sealing stops transit within the TTL: cached keys serve until their
    /// entry expires, then every call fails with 503 "sealed" (not 404), and
    /// a version that has only its legacy copy is not served from it either.
    #[tokio::test]
    async fn sealing_stops_serving_within_the_ttl() {
        let Some(Rig { a, t, fake, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        a.create_key(&t, "s", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        insert_as_old_pod(&a, &t, "legacy-s", 1, "active", &material()).await;
        a.get_key(&t, "s").await.unwrap();

        fake.sealed.store(true, SeqCst);
        assert!(a.get_key(&t, "s").await.is_ok(), "cached within the TTL");

        age_cache(&a);
        for result in [
            a.get_key(&t, "s").await.map(drop),
            a.list_keys(&t).await.map(drop),
            a.get_key(&t, "legacy-s").await.map(drop),
        ] {
            assert!(matches!(result, Err(VaultError::Sealed)), "{result:?}");
        }
        assert!(copies(&a, &t, "legacy-s").await[0].2.is_none());

        fake.sealed.store(false, SeqCst);
        assert!(a.get_key(&t, "s").await.is_ok());
        assert_eq!(
            a.get_key(&t, "legacy-s").await.unwrap().current_material(),
            &material()
        );
    }

    /// A pod asks crypto-service once per version, not once per request.
    #[tokio::test]
    async fn the_cache_spares_crypto_service() {
        let Some(Rig { a, b, t, fake, .. }) = rig().await else {
            return;
        };
        a.create_key(&t, "c", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        a.rotate_key(&t, "c").await.unwrap();

        let before = fake.decrypts.load(SeqCst);
        for _ in 0..3 {
            b.get_key(&t, "c").await.unwrap();
        }
        assert_eq!(fake.decrypts.load(SeqCst) - before, 2, "one per version");
    }

    /// A copy crypto-service hands back that does not unwrap to the key is
    /// never stored: the create fails, and the sweep leaves the version as it
    /// was and counts it.
    #[tokio::test]
    async fn a_bad_wrap_is_never_stored() {
        let Some(Rig { a, t, fake, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        insert_as_old_pod(&a, &t, "old-v", 1, "active", &material()).await;
        fake.corrupt.store(true, SeqCst);
        assert!(a
            .create_key(&t, "v", KeyAlgorithm::Aes256Gcm)
            .await
            .is_err());
        assert!(stored(&a, &t, "v").await.is_empty());
        let (_, left) = a.migrate_legacy_keys().await.unwrap();
        assert!(left >= 1);
        assert!(copies(&a, &t, "old-v").await[0].2.is_none());
    }

    /// The storage guard behind adoption and the sweep: a copy lands only on
    /// the row whose legacy copy was unwrapped, only once, never on a
    /// destroyed row.
    #[tokio::test]
    async fn a_copy_lands_only_on_the_row_it_was_made_for() {
        let Some(Rig { a, t, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        insert_as_old_pod(&a, &t, "g", 1, "active", &material()).await;
        insert_as_old_pod(&a, &t, "gd", 1, "destroyed", &material()).await;
        let legacy = copies(&a, &t, "g").await.remove(0).1;
        let gd_legacy = copies(&a, &t, "gd").await.remove(0).1;
        let tenant = Uuid::parse_str(&t).unwrap();
        let mut tx = a.pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        let conn = tx.conn();
        let kp = KeyPurpose::Transit;
        let set = set_named_key_crypto_wrap;
        assert!(
            !set(conn, &tenant, &kp, "g", 1, "another", "x")
                .await
                .unwrap(),
            "wrote over another legacy copy"
        );
        assert!(set(conn, &tenant, &kp, "g", 1, &legacy, "first")
            .await
            .unwrap());
        assert!(
            !set(conn, &tenant, &kp, "g", 1, &legacy, "second")
                .await
                .unwrap(),
            "replaced a stored copy"
        );
        assert!(
            !set(conn, &tenant, &kp, "gd", 1, &gd_legacy, "x")
                .await
                .unwrap(),
            "wrote onto a destroyed row"
        );
        tx.commit().await.unwrap();
        assert_eq!(copies(&a, &t, "g").await[0].2.as_deref(), Some("first"));
        assert_eq!(copies(&a, &t, "gd").await[0].2, None);
    }

    /// A version whose crypto-service copy does not unwrap is skipped, even
    /// though its legacy copy still would: once a version has a crypto-service
    /// copy, the seal decides whether it is served, never the root key. Both
    /// ways crypto-service refuses a copy: the tag check fails (INTERNAL), and
    /// its DEK cannot be loaded (NOT_FOUND).
    #[tokio::test]
    async fn a_crypto_copy_that_fails_is_never_replaced_by_the_legacy_copy() {
        let Some(Rig { a, b, t, .. }) = rig().await else {
            return;
        };
        for (name, sql) in [
            // v2's crypto-service copy onto v1: its tag check fails there.
            (
                "nf",
                "UPDATE system.key_descriptors v1 SET crypto_wrapped_key = v2.crypto_wrapped_key
                 FROM system.key_descriptors v2
                 WHERE v1.tenant_id = $1::uuid AND v1.key_name = $2 AND v1.version = 1
                   AND v2.tenant_id = v1.tenant_id AND v2.key_name = $2 AND v2.version = 2",
            ),
            // v1's copy names a DEK crypto-service does not have.
            (
                "nf-dek",
                "UPDATE system.key_descriptors SET crypto_wrapped_key = 'gone-' || crypto_wrapped_key
                 WHERE tenant_id = $1::uuid AND key_name = $2 AND version = 1",
            ),
        ] {
            a.create_key(&t, name, KeyAlgorithm::Aes256Gcm)
                .await
                .unwrap();
            a.rotate_key(&t, name).await.unwrap();
            tamper(&a, sql, &[&t, name]).await;
            let (_, legacy, _) = &copies(&a, &t, name).await[0];
            assert!(
                unwrap_material(&root(), &t, name, 1, legacy).is_ok(),
                "{name}: v1's legacy copy is intact, so falling back to it would serve v1"
            );

            let key = b.get_key(&t, name).await.unwrap();
            let versions: Vec<u32> = key.versions.iter().map(|v| v.version).collect();
            assert_eq!(
                versions,
                [2],
                "{name}: v1 must be skipped, not served via its legacy copy"
            );
        }
    }

    /// A version crypto-service refuses to wrap, while it serves everything
    /// else, does not stop the sweep: the versions after it are migrated, and
    /// it is counted as left.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sweep_goes_past_a_version_crypto_service_refuses() {
        let Some(Rig { a, t, fake, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        insert_as_old_pod(&a, &t, "r-a", 1, "active", &[31; 32]).await;
        insert_as_old_pod(&a, &t, "r-b", 1, "active", &[32; 32]).await;
        *fake.refuse_aad.lock().unwrap() = Some(crypto_aad(&tenant_id_to_uuid(&t), "r-a", 1));

        let (_, left) = a.migrate_legacy_keys().await.expect("the pass completes");
        assert!(copies(&a, &t, "r-a").await[0].2.is_none());
        let c = copies(&a, &t, "r-b")
            .await
            .remove(0)
            .2
            .expect("the version after the refused one is migrated");
        assert_eq!(via_crypto(&a, &t, "r-b", 1, &c).await, [32; 32]);

        // Other tenants' rows may be left too, by both passes alike (the
        // lock keeps any new ones out): only the refused row differs.
        *fake.refuse_aad.lock().unwrap() = None;
        let (_, left_after) = a.migrate_legacy_keys().await.unwrap();
        assert!(copies(&a, &t, "r-a").await[0].2.is_some());
        assert_eq!(
            left,
            left_after + 1,
            "the refused version is counted as left"
        );
    }

    /// Storing an adopted copy can fail; then the request fails too, rather
    /// than serving a version whose copy was never written.
    #[tokio::test]
    async fn a_failed_adoption_write_fails_the_request() {
        let Some(Rig { a, t, fake, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        insert_as_old_pod(&a, &t, "aw", 1, "active", &[41; 32]).await;
        fake.nul_dek.store(true, SeqCst);
        assert!(
            a.get_key(&t, "aw").await.is_err(),
            "the copy could not be stored, so the request must fail"
        );
        assert!(copies(&a, &t, "aw").await[0].2.is_none());

        fake.nul_dek.store(false, SeqCst);
        a.get_key(&t, "aw").await.unwrap();
        assert!(copies(&a, &t, "aw").await[0].2.is_some());
    }

    /// So can committing it (a failed UPDATE alone does not show this: a
    /// COMMIT after it just rolls back). A deferred trigger refuses this
    /// tenant's rows at commit. Only the table's owner may add one; as any
    /// other role there is nothing to check.
    #[tokio::test]
    async fn a_failed_adoption_commit_fails_the_request() {
        let Some(Rig { a, t, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        insert_as_old_pod(&a, &t, "ac", 1, "active", &[42; 32]).await;
        let tag = t.replace('-', "");
        let mut tx = a.pool.begin_cross_tenant("test: trigger").await.unwrap();
        for ddl in [
            format!(
                "CREATE FUNCTION public.refuse_{tag}() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN RAISE EXCEPTION 'refused at commit'; END $$"
            ),
            format!(
                "CREATE CONSTRAINT TRIGGER refuse_{tag} AFTER UPDATE ON system.key_descriptors
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.tenant_id = '{t}')
                 EXECUTE FUNCTION public.refuse_{tag}()"
            ),
        ] {
            if let Err(e) = sqlx::query(&ddl).execute(tx.conn()).await {
                eprintln!("skipping: cannot add a trigger as this role ({e})");
                return;
            }
        }
        tx.commit().await.unwrap();

        let refused = a.get_key(&t, "ac").await;
        tamper(
            &a,
            &format!("DROP TRIGGER refuse_{tag} ON system.key_descriptors"),
            &[],
        )
        .await;
        tamper(&a, &format!("DROP FUNCTION public.refuse_{tag}()"), &[]).await;
        assert!(
            refused.is_err(),
            "the copy was not committed, so the request must fail"
        );
        assert!(copies(&a, &t, "ac").await[0].2.is_none());
        a.get_key(&t, "ac").await.unwrap();
        assert!(copies(&a, &t, "ac").await[0].2.is_some());
    }

    /// Without the root key: new versions carry no legacy copy, and a version
    /// that has only one is skipped (and counted by the sweep), never
    /// panicked over.
    #[tokio::test]
    async fn without_the_root_key_only_crypto_copies_are_used() {
        let Some(Rig { a, t, endpoint, .. }) = rig().await else {
            return;
        };
        let _guard = SWEEPS.lock().await;
        let c = pod(&endpoint, false).await;
        c.create_key(&t, "n", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        let (_, legacy, crypto) = copies(&c, &t, "n").await.remove(0);
        assert_eq!(legacy, "");
        assert!(crypto.is_some());
        c.rotate_key(&t, "n").await.unwrap();
        assert_eq!(c.get_key(&t, "n").await.unwrap().versions.len(), 2);

        insert_as_old_pod(&a, &t, "ln", 1, "active", &material()).await;
        assert!(matches!(
            c.get_key(&t, "ln").await,
            Err(VaultError::KeyNotFound { .. })
        ));
        let (stored_now, left) = c.migrate_legacy_keys().await.unwrap();
        assert_eq!(stored_now, 0);
        assert!(left >= 1);
        assert!(copies(&a, &t, "ln").await[0].2.is_none());
    }
}
