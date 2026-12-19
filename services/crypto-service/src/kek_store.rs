//! KEK hierarchy management for the crypto-service.
//!
//! The key hierarchy is:
//!   RootKEK (loaded via a `RootKeyProvider` at startup — env var or AWS KMS)
//!     -> TenantKEK (generated on first request per tenant, wrapped under RootKEK)
//!       -> DEK (generated per-encrypt, wrapped under TenantKEK)
//!
//! All key material in memory is held in `Zeroizing` wrappers so it is wiped on drop.
//!
//! ## Persistence strategy
//!
//! Raw key material is **never** written to the database.  Only the wrapped (AES-256-GCM
//! encrypted) forms are persisted, using the same envelope format as the in-memory
//! representations.  On startup, when a `DbPool` is present, `load_from_db` fetches
//! all active wrapped keys and unwraps them into the in-memory caches so that the
//! service survives pod restarts without losing tenant state.
//!
//! When no `DATABASE_URL` is set the store operates in ephemeral (in-memory only) mode,
//! which remains fully supported for development and testing.

use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rand::RngCore;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};
use wslvault_core::error::VaultError;
use wslvault_core::seal::Seal;
use wslvault_core::types::key::{KeyAlgorithm, KeyDescriptor, KeyId, KeyPurpose, KeyState};
use wslvault_core::types::tenant::TenantId;

use wslvault_storage::key_store::{
    emit_dek_upsert_event, get_key_versions_with_wrapped_key, get_tenant_kek_with_wrapped_key,
    insert_key_descriptor, list_active_keys_with_wrapped_key, list_recent_loadable_keys,
    update_key_state,
};
use wslvault_storage::pool::DbPool;

/// A tenant's Key Encryption Key entry kept in memory.
#[derive(Debug)]
struct TenantKekEntry {
    /// The 32-byte tenant KEK in plaintext form (only held for active use).
    raw_kek: Zeroizing<[u8; 32]>,
    /// The tenant KEK wrapped (encrypted) under the root KEK, for persistence/re-hydration.
    /// Format: base64(nonce || AES-256-GCM ciphertext).
    /// Retained so the in-memory state mirrors what is stored in the database.
    #[allow(dead_code)]
    wrapped_kek_b64: String,
    /// Monotonically increasing version incremented on rotation.
    /// Retained for future rotation support and diagnostic logging.
    #[allow(dead_code)]
    version: u32,
}

/// How many encryptions one DEK serves before it is rolled.
///
/// Well below the birthday bound for random 96-bit nonces under a single
/// AES-GCM key (~2^32 messages), while still collapsing the key table by
/// several orders of magnitude versus one key per operation.
///
/// ponytail: a fixed threshold, not a policy. Make it configurable per tenant
/// if anyone needs a different rotation cadence.
const DEK_MAX_OPERATIONS: u64 = 100_000;

/// How many DEKs to pull into memory at startup.
///
/// Warm-load was unbounded, so boot time and resident memory grew with the
/// total number of keys ever created — which, with the old key-per-encrypt
/// model, meant every secret version ever written. Older keys are hydrated on
/// demand by `hydrate_dek`, so this only needs to cover what is hot.
const WARM_LOAD_DEK_LIMIT: i64 = 10_000;

/// The DEK a tenant's new encryptions currently use.
#[derive(Debug)]
struct CurrentDek {
    key_id: String,
    /// Encryptions served so far. Rolled at [`DEK_MAX_OPERATIONS`].
    operations: u64,
}

/// A DEK entry registered in the in-memory store.
#[derive(Debug)]
struct DekEntry {
    /// The raw 32-byte DEK, kept only for decryption use during its lifetime.
    raw_dek: Zeroizing<[u8; 32]>,
    /// Key material for versions this DEK has been rotated away from, oldest
    /// first.
    ///
    /// Rotation used to overwrite `raw_dek` and drop the old bytes on the
    /// floor. Everything encrypted under the previous version became
    /// permanently undecryptable the instant rotation succeeded — the database
    /// still held the superseded descriptor, but nothing ever read it back.
    /// Decryption now walks newest-first through `raw_dek` then this chain;
    /// AES-GCM's authentication tag makes trying a wrong key a clean miss.
    superseded: Vec<Zeroizing<[u8; 32]>>,
    /// The DEK wrapped under the owning tenant's active KEK.
    /// Format: base64(nonce || AES-256-GCM ciphertext).
    wrapped_dek_b64: String,
    /// Owning tenant.
    tenant_id: String,
    /// Monotonically increasing version (starts at 1).
    version: u32,
    /// String identifier for the DEK.
    #[allow(dead_code)]
    key_id: String,
}

/// Shared, thread-safe key store covering both tenant KEKs and DEKs.
#[derive(Clone, Debug)]
pub struct KekStore {
    inner: Arc<KekStoreInner>,
}

#[derive(Debug)]
struct KekStoreInner {
    /// Root KEK loaded from `VAULT_ROOT_KEY` at startup.
    /// Custody of the root key, held by the seal rather than by this store.
    ///
    /// It used to be a `Zeroizing<[u8; 32]>` field set once at construction
    /// from `VAULT_ROOT_KEY`, so the process was permanently unsealed by
    /// definition and there was nothing to seal. Reading it through the seal
    /// means every operation that needs key material fails with
    /// `VaultError::Sealed` while the vault is sealed, enforced in one place.
    seal: Seal,
    /// Tenant KEK map: tenant_id -> TenantKekEntry.
    tenant_keks: RwLock<HashMap<String, TenantKekEntry>>,
    /// DEK map: key_id -> DekEntry.
    deks: RwLock<HashMap<String, DekEntry>>,
    /// The DEK new encryptions for a tenant currently use, and how many
    /// operations it has served.
    ///
    /// `Encrypt` used to mint a brand-new DEK on EVERY call. Each one inserted
    /// a row into `system.key_descriptors` and an entry into the map above,
    /// neither of which was ever evicted — so memory and boot time grew as
    /// O(total secret versions ever written), and every crypto-service pod
    /// warm-loaded and AES-decrypted the entire history before it could answer
    /// a health check. Writing one secret a hundred times left a hundred
    /// resident keys behind, forever.
    ///
    /// The stated rationale was forward secrecy, and it does not hold: all of
    /// those DEKs are wrapped under the same tenant KEK, so compromising that
    /// one key unwraps every one of them. The per-encrypt DEK bought nothing
    /// the AAD binding did not already provide.
    current_dek: RwLock<HashMap<String, CurrentDek>>,
    /// Optional database connection pool.  When `Some`, all key creation and
    /// rotation events are also persisted to PostgreSQL (wrapped keys only).
    /// When `None`, the store operates in ephemeral in-memory mode.
    db_pool: Option<DbPool>,
}

// Zeroizing<[u8; N]> requires explicit deref (&*) to coerce to &[u8];
// auto-deref does not bridge Deref<Target=[u8; N]> to the unsized slice.
#[allow(clippy::explicit_auto_deref)]
impl KekStore {
    // ------------------------------------------------------------------
    // Provider-facing constructors (preferred)
    // ------------------------------------------------------------------

    /// Create an ephemeral (in-memory only) store from an already-loaded root KEK.
    ///
    /// The `root_kek` value is produced by calling [`RootKeyProvider::load_root_key`]
    /// before constructing the store.  Using an already-decoded key avoids a second
    /// trip to whatever key backend is configured and keeps all raw-byte handling in
    /// one place.
    pub fn with_seal_ephemeral(seal: Seal) -> Self {
        info!("KekStore initialised in ephemeral mode (no DB persistence)");
        Self {
            inner: Arc::new(KekStoreInner {
                seal,
                tenant_keks: RwLock::new(HashMap::new()),
                deks: RwLock::new(HashMap::new()),
                current_dek: RwLock::new(HashMap::new()),
                db_pool: None,
            }),
        }
    }

    /// Create a store with a database connection pool from an already-loaded root KEK.
    ///
    /// The `root_kek` value is produced by calling [`RootKeyProvider::load_root_key`]
    /// before constructing the store.  Persists all newly generated and rotated keys
    /// (wrapped form only) to PostgreSQL so that the in-memory caches can be restored
    /// across restarts via [`load_from_db`].
    pub fn with_seal(seal: Seal, pool: DbPool) -> Result<Self, VaultError> {
        info!("KekStore initialised with database persistence");
        Ok(Self {
            inner: Arc::new(KekStoreInner {
                seal,
                tenant_keks: RwLock::new(HashMap::new()),
                deks: RwLock::new(HashMap::new()),
                current_dek: RwLock::new(HashMap::new()),
                db_pool: Some(pool),
            }),
        })
    }

    // ------------------------------------------------------------------
    // Legacy constructors (backward-compatible, still used by tests)
    // ------------------------------------------------------------------

    /// Initialise the store by loading the root KEK from the `VAULT_ROOT_KEY` env var.
    ///
    /// `VAULT_ROOT_KEY` must be a standard base64-encoded 32-byte key.
    /// Returns a `VaultError::Internal` if the variable is missing or malformed.
    ///
    /// This constructor creates an ephemeral (in-memory only) store with no database
    /// connection.  Prefer constructing via [`select_provider`] + [`with_seal_ephemeral`]
    /// for new code; this method is retained for backward compatibility.
    #[allow(dead_code)]
    pub async fn from_env() -> Result<Self, VaultError> {
        let root_kek = Self::load_root_kek_from_env()?;
        let seal = Seal::new();
        seal.unseal_with_root_key(root_kek).await;
        info!("Root KEK loaded from environment variable (ephemeral mode — no DB persistence)");
        Ok(Self::with_seal_ephemeral(seal))
    }

    /// Initialise the store with a database connection pool, decoding the root KEK
    /// from a base64 string.
    ///
    /// `root_kek_b64` is the standard base64-encoded 32-byte root KEK.  Prefer
    /// constructing via [`select_provider`] + [`with_seal`] for new code; this
    /// method is retained for tests and callers that already hold a base64-encoded key.
    #[allow(dead_code)]
    pub async fn with_db(root_kek_b64: &str, pool: DbPool) -> Result<Self, VaultError> {
        let raw_bytes = BASE64
            .decode(root_kek_b64.trim())
            .map_err(|e| VaultError::Internal {
                reason: format!("VAULT_ROOT_KEY is not valid base64: {e}"),
            })?;

        if raw_bytes.len() != 32 {
            return Err(VaultError::Internal {
                reason: format!(
                    "VAULT_ROOT_KEY must decode to exactly 32 bytes, got {}",
                    raw_bytes.len()
                ),
            });
        }

        let mut root_kek = Zeroizing::new([0u8; 32]);
        root_kek.copy_from_slice(&raw_bytes);

        let seal = Seal::new();
        seal.unseal_with_root_key(root_kek).await;
        Self::with_seal(seal, pool)
    }

    /// Test-only constructor building an ephemeral store from a raw 32-byte
    /// root KEK, with no database pool and no dependency on process env vars
    /// (which would race across parallel tests).
    #[cfg(test)]
    pub(crate) async fn new_ephemeral_for_test(root_kek_bytes: [u8; 32]) -> Self {
        let seal = Seal::new();
        // Tests want an already-open vault.
        seal.unseal_with_root_key(Zeroizing::new(root_kek_bytes))
            .await;
        Self {
            inner: Arc::new(KekStoreInner {
                seal,
                tenant_keks: RwLock::new(HashMap::new()),
                deks: RwLock::new(HashMap::new()),
                current_dek: RwLock::new(HashMap::new()),
                db_pool: None,
            }),
        }
    }

    /// Restore in-memory key caches from the database.
    ///
    /// Loads all active tenant KEKs and DEKs persisted in PostgreSQL, unwraps their
    /// key material using the root KEK (for tenant KEKs) or the appropriate tenant KEK
    /// (for DEKs), and populates the in-memory caches.
    ///
    /// This method is a no-op when the store is running in ephemeral mode (no DB pool).
    ///
    /// # Security contract
    ///
    /// - Only wrapped key material is read from the database; raw key bytes never leave
    ///   this function's stack and are immediately placed in `Zeroizing` wrappers.
    /// - If a wrapped key cannot be unwrapped (e.g. corrupt or tampered envelope), that
    ///   entry is skipped with a warning rather than aborting the entire load.  This
    ///   allows the service to start even if a small number of persisted keys are
    ///   damaged, though operators should investigate any warnings.
    /// - If tenant KEKs are stored but **none** unwraps, the root key is wrong (a
    ///   bad `VAULT_ROOT_KEY`, say) and the load fails. Serving anyway would mint
    ///   KEKs under the wrong key for every tenant touched meanwhile, and those
    ///   tenants would stay unusable once the right key came back.
    pub async fn load_from_db(&self) -> Result<(), VaultError> {
        let pool = match &self.inner.db_pool {
            Some(p) => p,
            None => {
                debug!("No DB pool configured; skipping load_from_db");
                return Ok(());
            }
        };

        // Fails with VaultError::Sealed when the vault is sealed, which is the
        // correct outcome: there is nothing to load without the root key.
        let root_kek = self.inner.seal.root_key().await?;

        // ---- 1. Load tenant KEKs ------------------------------------------------
        let tenant_kek_rows =
            list_active_keys_with_wrapped_key(pool, &KeyPurpose::TenantKek).await?;

        let mut kek_count: usize = 0;

        {
            let mut writer = self.inner.tenant_keks.write().await;
            // `forget_keys` takes this lock after a seal: check under it, so a
            // seal racing this load either stops it or clears what it cached.
            self.ensure_unsealed().await?;

            for row in &tenant_kek_rows {
                let tenant_id = match &row.tenant_id {
                    Some(t) => t.clone(),
                    None => {
                        warn!(
                            key_id = %row.key_id,
                            "Tenant KEK row has no tenant_id — skipping"
                        );
                        continue;
                    }
                };

                // Unwrap the tenant KEK using the root KEK.
                let aad = format!("tenant-kek:{tenant_id}");
                let plaintext = match decrypt_with_dek(&root_kek, &row.wrapped_key, aad.as_bytes())
                {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(
                            key_id = %row.key_id,
                            tenant_id = %tenant_id,
                            error = %e,
                            "Failed to unwrap tenant KEK — skipping (investigate immediately)"
                        );
                        continue;
                    }
                };

                if plaintext.len() != 32 {
                    warn!(
                        key_id = %row.key_id,
                        len = plaintext.len(),
                        "Unwrapped tenant KEK has unexpected length — skipping"
                    );
                    continue;
                }

                let mut raw_kek = Zeroizing::new([0u8; 32]);
                raw_kek.copy_from_slice(&plaintext);

                let entry = TenantKekEntry {
                    raw_kek,
                    wrapped_kek_b64: row.wrapped_key.clone(),
                    version: row.version,
                };

                writer.insert(tenant_id.clone(), entry);
                kek_count += 1;
            }
        }

        let stored = tenant_kek_rows
            .iter()
            .filter(|r| r.tenant_id.is_some())
            .count();
        if stored > 0 && kek_count == 0 {
            return Err(VaultError::Internal {
                reason: format!(
                    "none of the {stored} loadable tenant KEKs in system.key_descriptors \
                     unwraps under this root key. Either the root key (VAULT_ROOT_KEY or \
                     the unsealed key) is wrong for this database, or every KEK here was \
                     wrapped under another key (e.g. a database cloned from another \
                     environment). In the second case, set those rows' state to \
                     'retired'; their tenants' data stays unreadable either way"
                ),
            });
        }

        info!(loaded = kek_count, "Tenant KEKs loaded from database");

        // ---- 2. Load DEKs -------------------------------------------------------
        // Bounded: anything not loaded here is fetched on first use by
        // `hydrate_dek`. Tenant KEKs above are still loaded in full — there is
        // one per tenant, so that set is small and every request needs it.
        let dek_rows =
            list_recent_loadable_keys(pool, &KeyPurpose::DataEncryption, WARM_LOAD_DEK_LIMIT)
                .await?;

        let mut dek_count: usize = 0;

        {
            // Take a read lock on the tenant KEK cache so we can unwrap DEKs.
            let kek_reader = self.inner.tenant_keks.read().await;
            let mut dek_writer = self.inner.deks.write().await;
            self.ensure_unsealed().await?;

            for row in &dek_rows {
                let tenant_id = match &row.tenant_id {
                    Some(t) => t.clone(),
                    None => {
                        warn!(
                            key_id = %row.key_id,
                            "DEK row has no tenant_id — skipping"
                        );
                        continue;
                    }
                };

                // Look up the owning tenant's KEK so we can unwrap the DEK.
                let tenant_kek_entry = match kek_reader.get(&tenant_id) {
                    Some(e) => e,
                    None => {
                        warn!(
                            key_id = %row.key_id,
                            tenant_id = %tenant_id,
                            "No in-memory tenant KEK found for DEK's tenant — skipping"
                        );
                        continue;
                    }
                };

                // DEKs are stored without a stable AAD context because each DEK was
                // originally wrapped with a unique per-DEK context string.  We store
                // the AAD alongside the wrapped key during insert; but since we
                // cannot recover the original context string from the DB alone, we
                // use a stable per-key-id AAD for DEKs loaded at startup.  This is
                // consistent with the rotation AAD pattern already in use.
                let aad = format!("dek:reload:{}", row.key_id);
                let plaintext = match decrypt_with_dek(
                    &tenant_kek_entry.raw_kek,
                    &row.wrapped_key,
                    aad.as_bytes(),
                ) {
                    Ok(p) => p,
                    // A DEK replicated from a peer is wrapped under the shared
                    // root key, not this region's tenant KEK — fall back before
                    // giving up.
                    Err(e) => match self
                        .transport_unwrap_dek(&row.wrapped_key, &row.key_id)
                        .await
                    {
                        Ok(p) => p,
                        Err(_) => {
                            warn!(
                                key_id = %row.key_id,
                                tenant_id = %tenant_id,
                                error = %e,
                                "Failed to unwrap DEK — skipping (investigate immediately)"
                            );
                            continue;
                        }
                    },
                };

                if plaintext.len() != 32 {
                    warn!(
                        key_id = %row.key_id,
                        len = plaintext.len(),
                        "Unwrapped DEK has unexpected length — skipping"
                    );
                    continue;
                }

                let mut raw_dek = Zeroizing::new([0u8; 32]);
                raw_dek.copy_from_slice(&plaintext);

                // Rows arrive version-ASC, and a rotated DEK keeps its key_id
                // across versions. So a repeat key_id here is a SUPERSEDED
                // version of one we have already seen: demote the incumbent
                // into the chain and let the newer row take the active slot.
                // Overwriting instead — which is what this did — is how a
                // restart used to finish the job rotation started and make old
                // ciphertext permanently unreadable.
                match dek_writer.get_mut(&row.key_id) {
                    Some(existing) => {
                        let mut demoted = Zeroizing::new([0u8; 32]);
                        demoted.copy_from_slice(&*existing.raw_dek);
                        existing.superseded.push(demoted);
                        existing.raw_dek = raw_dek;
                        existing.wrapped_dek_b64 = row.wrapped_key.clone();
                        existing.version = row.version;
                    }
                    None => {
                        dek_writer.insert(
                            row.key_id.clone(),
                            DekEntry {
                                raw_dek,
                                superseded: Vec::new(),
                                wrapped_dek_b64: row.wrapped_key.clone(),
                                tenant_id: tenant_id.clone(),
                                version: row.version,
                                key_id: row.key_id.clone(),
                            },
                        );
                    }
                }
                dek_count += 1;
            }
        }

        info!(loaded = dek_count, "DEKs loaded from database");

        Ok(())
    }

    /// Return the tenant KEK for the given tenant: from the cache, else from the
    /// database, else newly generated, wrapped under the root KEK and persisted.
    ///
    /// A cache miss used to mint a fresh KEK straight away and cache it before
    /// trying to persist it. Whenever the tenant already had a KEK in the
    /// database (one this process skipped at load, or one another replica
    /// wrote) the insert hit the unique index and failed, but the new KEK stayed
    /// cached and went on wrapping DEKs that no restart could unwrap. Now the
    /// database is asked first, and nothing reaches the cache before it is
    /// persisted.
    pub async fn get_or_create_tenant_kek(
        &self,
        tenant_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        self.ensure_unsealed().await?;

        // Fast path: tenant KEK already exists in memory.
        {
            let reader = self.inner.tenant_keks.read().await;
            if let Some(entry) = reader.get(tenant_id) {
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(&*entry.raw_kek);
                return Ok(out);
            }
        }

        // Slow path. The database decides which KEK a tenant has, and its
        // unique index on (tenant, purpose, version) settles a race between
        // callers or replicas. No cache lock is held across it: a slow database
        // or a damaged row stalls only this tenant's first touch, not every
        // tenant's lookups.
        let aad = format!("tenant-kek:{tenant_id}");
        let root_kek = self.inner.seal.root_key().await?;
        let (raw_kek, wrapped_kek_b64, version) = match &self.inner.db_pool {
            Some(pool) => {
                self.load_or_mint_tenant_kek(pool, tenant_id, &root_kek)
                    .await?
            }
            None => {
                let raw_kek = generate_random_32_bytes()?;
                let envelope = encrypt_with_dek(&root_kek, &*raw_kek, aad.as_bytes())?;
                (raw_kek, envelope.ciphertext_b64, 1)
            }
        };

        // `forget_keys` takes this lock after a seal, so a KEK cached here is
        // either refused or cleared afterwards. A concurrent caller may have
        // cached one first; return that one, so every DEK this process wraps
        // uses the KEK it keeps (without a database, two callers can mint two).
        let mut writer = self.inner.tenant_keks.write().await;
        self.ensure_unsealed().await?;
        let entry = writer
            .entry(tenant_id.to_string())
            .or_insert(TenantKekEntry {
                raw_kek,
                wrapped_kek_b64,
                version,
            });
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&*entry.raw_kek);
        Ok(out)
    }

    /// The tenant's KEK from the database, or a new one persisted there.
    /// Returns the raw KEK, its wrapped form and its version.
    async fn load_or_mint_tenant_kek(
        &self,
        pool: &DbPool,
        tenant_id: &str,
        root_kek: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, String, u32), VaultError> {
        let aad = format!("tenant-kek:{tenant_id}");
        let tenant = TenantId(
            Uuid::parse_str(tenant_id).map_err(|e| VaultError::Internal {
                reason: format!("tenant_id is not a valid UUID: {e}"),
            })?,
        );
        let mut scope = pool.begin_tenant(&tenant).await?;

        let row = match get_tenant_kek_with_wrapped_key(scope.conn(), &tenant.0).await? {
            Some(row) => row,
            None => {
                // Generate a random 32-byte tenant KEK and wrap it under the
                // root KEK. AAD binds the wrapped key to this tenant so it
                // cannot be transplanted. Persist before caching: a KEK only in
                // memory dies with the process, and so does every DEK wrapped
                // under it.
                let raw_kek = generate_random_32_bytes()?;
                let envelope = encrypt_with_dek(root_kek, &*raw_kek, aad.as_bytes())?;
                let desc = KeyDescriptor {
                    id: KeyId::new(),
                    version: 1,
                    algorithm: KeyAlgorithm::Aes256Gcm,
                    purpose: KeyPurpose::TenantKek,
                    state: KeyState::Active,
                    tenant_id: Some(tenant_id.to_string()),
                    created_at: chrono::Utc::now(),
                    rotated_at: None,
                    expires_at: None,
                };
                let inserted =
                    insert_key_descriptor(scope.conn(), &desc, &envelope.ciphertext_b64, None)
                        .await
                        .map_err(|e| VaultError::Internal {
                            reason: format!("Failed to persist tenant KEK to DB: {e}"),
                        })?;
                if inserted {
                    scope.commit().await?;
                    debug!(tenant_id, "Generated new tenant KEK (version 1)");
                    return Ok((raw_kek, envelope.ciphertext_b64, 1));
                }
                // Another caller or replica persisted one first; use theirs.
                // The unique index covers every state but the re-read loads
                // only active and rotating_out, so finding none here means the
                // tenant's version 1 is retired or destroyed, not a race.
                get_tenant_kek_with_wrapped_key(scope.conn(), &tenant.0)
                    .await?
                    .ok_or_else(|| VaultError::Internal {
                        reason: format!(
                            "tenant {tenant_id} holds a tenant KEK that is not loadable \
                             (retired or destroyed), so no new one can be minted; check the \
                             tenant's purpose = 'tenant_kek' rows in system.key_descriptors \
                             and how they left the active state"
                        ),
                    })?
            }
        };

        // A KEK that exists but will not unwrap means the wrong root key or a
        // damaged row. Minting a replacement would fork the tenant's key
        // hierarchy, so refuse instead.
        let plaintext =
            decrypt_with_dek(root_kek, &row.wrapped_key, aad.as_bytes()).map_err(|e| {
                VaultError::Internal {
                    reason: format!(
                        "tenant KEK for {tenant_id} exists but cannot be unwrapped: {e}"
                    ),
                }
            })?;
        if plaintext.len() != 32 {
            return Err(VaultError::Internal {
                reason: format!("tenant KEK for {tenant_id} has the wrong length"),
            });
        }
        let mut raw_kek = Zeroizing::new([0u8; 32]);
        raw_kek.copy_from_slice(&plaintext);
        debug!(tenant_id, "Tenant KEK loaded from database on demand");
        Ok((raw_kek, row.wrapped_key, row.version))
    }

    /// `VaultError::Sealed` while the vault is sealed.
    ///
    /// Key material cached before a seal used to keep serving, so sealing
    /// changed nothing for any tenant already in memory. Every path that hands
    /// out key material checks this first.
    async fn ensure_unsealed(&self) -> Result<(), VaultError> {
        if self.inner.seal.is_unsealed().await {
            Ok(())
        } else {
            Err(VaultError::Sealed)
        }
    }

    /// Drop every cached key after the vault is sealed, so raw key material
    /// does not outlive the root key in memory. Keys come back from the
    /// database on demand once unsealed.
    ///
    /// The ephemeral store has no other copy of its keys, so it keeps them;
    /// [`ensure_unsealed`] still refuses to hand them out.
    pub async fn forget_keys(&self) {
        if self.inner.db_pool.is_none() {
            return;
        }
        self.inner.tenant_keks.write().await.clear();
        self.inner.deks.write().await.clear();
        self.inner.current_dek.write().await.clear();
        info!("cached key material dropped after seal");
    }

    /// Drop the cached keys of every erased tenant (migration 051). Their
    /// rows are gone, but a cached DEK would still decrypt the tenant's
    /// ciphertext wherever it survives (a backup, an unvacuumed page) for any
    /// caller of `Decrypt`, without the root key, until this pod restarts.
    pub async fn forget_erased_tenants(&self) -> Result<(), VaultError> {
        let Some(pool) = &self.inner.db_pool else {
            return Ok(());
        };
        // The raw pool is fine: system.tenants has no row-level security.
        let erased: std::collections::HashSet<Uuid> =
            wslvault_storage::tenant_store::erased_tenant_ids(pool)
                .await?
                .into_iter()
                .collect();
        if erased.is_empty() {
            return Ok(());
        }
        let kept = |tenant: &str| Uuid::parse_str(tenant).map_or(true, |t| !erased.contains(&t));
        // Looked for under read locks, one at a time, so this runs every few
        // seconds without stalling encryption; written only to evict.
        let keks = self.inner.tenant_keks.read().await.keys().any(|t| !kept(t));
        let deks = self
            .inner
            .deks
            .read()
            .await
            .values()
            .any(|d| !kept(&d.tenant_id));
        let current = self.inner.current_dek.read().await.keys().any(|t| !kept(t));
        if keks {
            self.inner.tenant_keks.write().await.retain(|t, _| kept(t));
        }
        if deks {
            self.inner
                .deks
                .write()
                .await
                .retain(|_, d| kept(&d.tenant_id));
        }
        if current {
            self.inner.current_dek.write().await.retain(|t, _| kept(t));
        }
        Ok(())
    }

    /// Cache a DEK unless the vault was sealed meanwhile. `forget_keys` takes
    /// this lock after `seal()`, so a DEK cached here is either refused or
    /// cleared afterwards; an in-flight call can't put key material back.
    async fn cache_dek(&self, key_id: String, entry: DekEntry) -> Result<(), VaultError> {
        let mut deks = self.inner.deks.write().await;
        self.ensure_unsealed().await?;
        deks.insert(key_id, entry);
        Ok(())
    }

    /// The DEK new encryptions for this tenant should use.
    ///
    /// Reuses the tenant's current DEK until it has served
    /// [`DEK_MAX_OPERATIONS`] encryptions, then mints a fresh one. This is the
    /// difference between a key table that grows with the number of tenants and
    /// one that grew with every write ever made — see [`CurrentDek`].
    ///
    /// Superseded DEKs are NOT discarded: they stay in the store and in the
    /// database so everything encrypted under them still decrypts. Rolling
    /// changes which key new writes use, nothing else.
    pub async fn current_dek_for_encrypt(&self, tenant_id: &str) -> Result<String, VaultError> {
        // Fast path: an existing DEK with budget left.
        {
            let mut current = self.inner.current_dek.write().await;
            if let Some(entry) = current.get_mut(tenant_id) {
                if entry.operations < DEK_MAX_OPERATIONS {
                    entry.operations += 1;
                    return Ok(entry.key_id.clone());
                }
            }
        }

        // Either no DEK yet, or the current one is spent. Mint one.
        //
        // The lock is deliberately released across this: DEK generation touches
        // the database, and holding a tenant-map lock across I/O would serialise
        // every tenant behind one. A concurrent caller may mint a second DEK
        // here; that is harmless — both are valid, both persist, and the loser
        // is simply not adopted as current.
        let key_id = self
            .generate_and_store_dek(tenant_id, "encrypt:current")
            .await?;

        let mut current = self.inner.current_dek.write().await;
        match current.get_mut(tenant_id) {
            // Another caller already installed a fresh one; use theirs and let
            // ours sit as an unused-but-valid key rather than churning again.
            Some(entry) if entry.operations < DEK_MAX_OPERATIONS => {
                entry.operations += 1;
                Ok(entry.key_id.clone())
            }
            _ => {
                current.insert(
                    tenant_id.to_string(),
                    CurrentDek {
                        key_id: key_id.clone(),
                        operations: 1,
                    },
                );
                debug!(tenant_id, key_id, "rolled to a new current DEK");
                Ok(key_id)
            }
        }
    }

    /// Generate a new DEK for the given tenant, wrap it under the tenant KEK,
    /// and register it in the store.  Returns the new key_id.
    ///
    /// Prefer [`current_dek_for_encrypt`] on the encryption path: this mints
    /// unconditionally, which is what made the key table grow without bound.
    ///
    /// When a DB pool is configured, the wrapped DEK descriptor is also written
    /// to PostgreSQL before this function returns.
    pub async fn generate_and_store_dek(
        &self,
        tenant_id: &str,
        context: &str,
    ) -> Result<String, VaultError> {
        let tenant_kek = self.get_or_create_tenant_kek(tenant_id).await?;

        // Generate a random 32-byte DEK.
        let raw_dek = generate_random_32_bytes()?;

        // Assign a stable UUID for this DEK before wrapping so the UUID can be
        // embedded in the AAD, binding the wrapped form to exactly this key_id.
        // This means the reload AAD at startup ("dek:reload:<key_id>") will not
        // match the original context AAD, so DEKs persisted here can only be
        // unwrapped with the reload path in `load_from_db`.
        let key_id = Uuid::now_v7().to_string();

        // Wrap the DEK under the tenant KEK.  AAD binds the wrapped DEK to its
        // stable key_id so it cannot be transplanted to a different DEK entry.
        let aad = format!("dek:reload:{key_id}");
        let envelope = encrypt_with_dek(&tenant_kek, &*raw_dek, aad.as_bytes())?;

        let mut raw_dek_stored = Zeroizing::new([0u8; 32]);
        raw_dek_stored.copy_from_slice(&*raw_dek);

        let entry = DekEntry {
            raw_dek: raw_dek_stored,
            superseded: Vec::new(),
            wrapped_dek_b64: envelope.ciphertext_b64.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            key_id: key_id.clone(),
        };

        // Persist before caching, so a DEK that failed to persist is never
        // handed out.
        if let Some(pool) = &self.inner.db_pool {
            let tenant =
                TenantId(
                    Uuid::parse_str(tenant_id).map_err(|e| VaultError::Internal {
                        reason: format!("tenant_id is not a valid UUID: {e}"),
                    })?,
                );
            let dek_uuid = Uuid::parse_str(&key_id).map_err(|e| VaultError::Internal {
                reason: format!("Generated key_id is not a valid UUID: {e}"),
            })?;

            let desc = KeyDescriptor {
                id: KeyId(dek_uuid),
                version: 1,
                algorithm: KeyAlgorithm::Aes256Gcm,
                purpose: KeyPurpose::DataEncryption,
                state: KeyState::Active,
                tenant_id: Some(tenant_id.to_string()),
                created_at: chrono::Utc::now(),
                rotated_at: None,
                expires_at: None,
            };
            self.persist_dek_version(
                pool,
                &tenant,
                &desc,
                &envelope.ciphertext_b64,
                &raw_dek,
                false,
            )
            .await
            .map_err(|e| match e {
                // Sealed mid-call: UNAVAILABLE, so the caller retries after unseal.
                VaultError::Sealed => e,
                e => VaultError::Internal {
                    reason: format!("Failed to persist DEK to DB: {e}"),
                },
            })?;

            debug!(tenant_id, key_id, "DEK persisted to database");
        }

        self.cache_dek(key_id.clone(), entry).await?;
        debug!(tenant_id, key_id, context, "Generated and stored new DEK");

        Ok(key_id)
    }

    /// Write one DEK version and its `dek_upsert` replication event in one
    /// transaction. With `rotating`, the key's existing versions move to
    /// `rotating_out` in the same transaction.
    ///
    /// The event carries the DEK wrapped under the SHARED ROOT key rather than
    /// this region's tenant KEK (which no peer holds); the peer stores the row
    /// as-is and unwraps it through the root-key fallback in the reload path.
    /// It used to be written separately and only logged on failure, but one DEK
    /// serves up to [`DEK_MAX_OPERATIONS`] encryptions, so a lost event meant a
    /// peer could never decrypt any of them. Now the key and its event commit
    /// together or not at all, and a failure fails the encrypt.
    async fn persist_dek_version(
        &self,
        pool: &DbPool,
        tenant: &TenantId,
        desc: &KeyDescriptor,
        wrapped_b64: &str,
        raw_dek: &[u8; 32],
        rotating: bool,
    ) -> Result<(), VaultError> {
        let key_id = desc.id.0.to_string();
        let dek_wrapped_root = self.transport_wrap_dek(raw_dek, &key_id).await?;
        let region_id = std::env::var("REGION_ID").unwrap_or_else(|_| "default".to_string());
        let tenant_id = tenant.0.to_string();

        let mut scope = pool.begin_tenant(tenant).await?;
        if rotating {
            update_key_state(scope.conn(), &desc.id, &KeyState::RotatingOut).await?;
        }
        // A concurrent rotation of the same key loses here, on the
        // (id, version) primary key, before touching memory. A fresh mint's
        // id is new, so it cannot conflict.
        if !insert_key_descriptor(scope.conn(), desc, wrapped_b64, None).await? {
            return Err(VaultError::Internal {
                reason: format!(
                    "DEK {key_id} version {} already exists (rotated concurrently?); retry",
                    desc.version
                ),
            });
        }
        emit_dek_upsert_event(
            scope.conn(),
            &region_id,
            &tenant_id,
            &key_id,
            desc.version as i32,
            &dek_wrapped_root,
        )
        .await?;
        scope.commit().await
    }

    /// Wrap a raw DEK under the shared root key for cross-region transport.
    /// AAD `dek:transport:<key_id>` matches the fallback used when unwrapping a
    /// replicated DEK row (see `hydrate_dek` / `load_from_db`).
    async fn transport_wrap_dek(&self, raw_dek: &[u8], key_id: &str) -> Result<String, VaultError> {
        let root_kek = self.inner.seal.root_key().await?;
        let aad = format!("dek:transport:{key_id}");
        let envelope = encrypt_with_dek(&root_kek, raw_dek, aad.as_bytes())?;
        Ok(envelope.ciphertext_b64)
    }

    /// Unwrap a DEK that a peer region wrapped for transport under the shared
    /// root key. Mirror of [`transport_wrap_dek`]; used as the fallback when the
    /// tenant-KEK reload unwrap fails because the row was replicated in.
    async fn transport_unwrap_dek(
        &self,
        wrapped_b64: &str,
        key_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let root_kek = self.inner.seal.root_key().await?;
        let aad = format!("dek:transport:{key_id}");
        decrypt_with_dek(&root_kek, wrapped_b64, aad.as_bytes())
    }

    /// Pull one DEK's versions in from the database and cache them.
    ///
    /// The warm-load at boot brings in what is currently in use; anything older
    /// — a key superseded long ago, still needed by ciphertext written under it
    /// — is fetched here on first use instead. Without this the service could
    /// only decrypt what it had loaded eagerly, which is what forced warm-load
    /// to be exhaustive and made boot time grow with total write history.
    ///
    /// Returns `Ok(false)` when the key genuinely does not exist.
    async fn hydrate_dek(&self, key_id: &str) -> Result<bool, VaultError> {
        let Some(pool) = &self.inner.db_pool else {
            return Ok(false);
        };
        let Ok(uuid) = Uuid::parse_str(key_id) else {
            return Ok(false);
        };

        let rows = get_key_versions_with_wrapped_key(pool, &uuid).await?;
        if rows.is_empty() {
            return Ok(false);
        }

        let Some(tenant_id) = rows[0].tenant_id.clone() else {
            return Ok(false);
        };
        let tenant_kek = self.get_or_create_tenant_kek(&tenant_id).await?;

        let mut versions: Vec<(u32, Zeroizing<[u8; 32]>, String)> = Vec::new();
        for row in rows {
            let aad = format!("dek:reload:{}", row.key_id);
            let plaintext = match decrypt_with_dek(&tenant_kek, &row.wrapped_key, aad.as_bytes()) {
                Ok(p) => p,
                // A DEK replicated from a peer is wrapped under the shared root
                // key (AAD dek:transport:<key_id>), not this region's tenant KEK,
                // so the reload unwrap above fails. Fall back to the root key.
                Err(_) => match self
                    .transport_unwrap_dek(&row.wrapped_key, &row.key_id)
                    .await
                {
                    Ok(p) => p,
                    Err(_) => {
                        warn!(
                            key_id,
                            version = row.version,
                            "could not unwrap DEK version — skipping"
                        );
                        continue;
                    }
                },
            };
            if plaintext.len() != 32 {
                continue;
            }
            let mut raw = Zeroizing::new([0u8; 32]);
            raw.copy_from_slice(&plaintext);
            versions.push((row.version, raw, row.wrapped_key));
        }

        if versions.is_empty() {
            return Ok(false);
        }

        // Rows arrive version-ASC; the last is current, the rest are superseded.
        let (version, raw_dek, wrapped_dek_b64) = versions.pop().expect("non-empty");
        let superseded = versions.into_iter().map(|(_, k, _)| k).collect();

        self.cache_dek(
            key_id.to_string(),
            DekEntry {
                raw_dek,
                superseded,
                wrapped_dek_b64,
                tenant_id,
                version,
                key_id: key_id.to_string(),
            },
        )
        .await?;
        Ok(true)
    }

    /// Look up an existing DEK by its key_id. Returns a `VaultError::KeyNotFound`
    /// if no DEK with that id is registered.
    pub async fn get_dek(
        &self,
        key_id: &str,
        tenant_id: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        self.ensure_unsealed().await?;
        if !self.inner.deks.read().await.contains_key(key_id) {
            self.hydrate_dek(key_id).await?;
        }
        let reader = self.inner.deks.read().await;
        let entry = reader.get(key_id).ok_or_else(|| VaultError::KeyNotFound {
            key_id: key_id.to_string(),
        })?;

        // A DEK is owned by exactly one tenant. Without this check, knowing a
        // key_id was enough to decrypt another tenant's data: the caller's
        // tenant_id was accepted, logged, and then ignored. Isolation rested
        // entirely on the layers above rather than on the key store itself.
        //
        // Reports KeyNotFound rather than PermissionDenied so the API cannot be
        // used as an oracle for which key ids exist; the mismatch is logged at
        // WARN so operators still see attempted cross-tenant access.
        if entry.tenant_id != tenant_id {
            warn!(
                key_id,
                requesting_tenant = tenant_id,
                "cross-tenant DEK access denied"
            );
            return Err(VaultError::KeyNotFound {
                key_id: key_id.to_string(),
            });
        }

        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&*entry.raw_dek);
        Ok(out)
    }

    /// Every key version this DEK can decrypt with, newest first.
    ///
    /// The decrypt path must try each in turn: a ciphertext produced before a
    /// rotation is still valid and still readable. AES-GCM authenticates, so a
    /// wrong key fails the tag check cleanly rather than returning garbage,
    /// which makes trying in order both safe and unambiguous.
    ///
    /// Tenant-scoped exactly like [`get_dek`] — a caller that does not own the
    /// key gets `KeyNotFound`, not somebody else's key history.
    pub async fn get_dek_chain(
        &self,
        key_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<Zeroizing<[u8; 32]>>, VaultError> {
        self.ensure_unsealed().await?;
        if !self.inner.deks.read().await.contains_key(key_id) {
            self.hydrate_dek(key_id).await?;
        }
        let reader = self.inner.deks.read().await;
        let entry = reader.get(key_id).ok_or_else(|| VaultError::KeyNotFound {
            key_id: key_id.to_string(),
        })?;

        if entry.tenant_id != tenant_id {
            warn!(
                key_id,
                requesting_tenant = tenant_id,
                "cross-tenant DEK access denied"
            );
            return Err(VaultError::KeyNotFound {
                key_id: key_id.to_string(),
            });
        }

        let mut chain = Vec::with_capacity(1 + entry.superseded.len());
        let mut current = Zeroizing::new([0u8; 32]);
        current.copy_from_slice(&*entry.raw_dek);
        chain.push(current);
        // superseded is oldest-first; walk it backwards so the most recently
        // retired version is tried before older ones.
        for old in entry.superseded.iter().rev() {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&**old);
            chain.push(k);
        }
        Ok(chain)
    }

    /// Return the wrapped DEK (base64 envelope) and version for a key_id.
    /// Used when returning `wrapped_dek` in `GenerateDekResponse`.
    pub async fn get_dek_metadata(
        &self,
        key_id: &str,
        tenant_id: &str,
    ) -> Result<(String, u32), VaultError> {
        let reader = self.inner.deks.read().await;
        let entry = reader.get(key_id).ok_or_else(|| VaultError::KeyNotFound {
            key_id: key_id.to_string(),
        })?;
        // The wrapped DEK is key material, so it is tenant-scoped like get_dek.
        if entry.tenant_id != tenant_id {
            warn!(
                key_id,
                requesting_tenant = tenant_id,
                "cross-tenant DEK metadata access denied"
            );
            return Err(VaultError::KeyNotFound {
                key_id: key_id.to_string(),
            });
        }
        Ok((entry.wrapped_dek_b64.clone(), entry.version))
    }

    /// Version of a DEK, without its key material and without a tenant scope.
    ///
    /// Backs GetKeyDescriptor, whose request carries no tenant_id and which
    /// deliberately exposes no key material — it reports health and version
    /// only. Returning just the version keeps that endpoint unable to reach a
    /// wrapped key even by accident; it still reveals whether a key id exists,
    /// which is the price of an unscoped descriptor lookup.
    pub async fn get_dek_version_unscoped(&self, key_id: &str) -> Result<u32, VaultError> {
        let reader = self.inner.deks.read().await;
        reader
            .get(key_id)
            .map(|e| e.version)
            .ok_or_else(|| VaultError::KeyNotFound {
                key_id: key_id.to_string(),
            })
    }

    /// Rotate the DEK identified by `key_id` for the given tenant.
    ///
    /// Rotation generates a brand-new DEK, wraps it under the current tenant
    /// KEK, and stores it as the next version under the same key id.
    ///
    /// When a DB pool is configured the new version is persisted FIRST, and
    /// only then adopted in memory. The order used to be the reverse, and the
    /// insert always failed (the table was keyed by id alone), so the process
    /// went on encrypting under a version that existed nowhere else.
    ///
    /// Data previously encrypted under an earlier version stays decryptable:
    /// the superseded key material is retained in `DekEntry::superseded` and
    /// `get_dek_chain` hands it to the decrypt path. Rotation changes which key
    /// new writes use; it does not invalidate old ciphertext.
    pub async fn rotate_dek(&self, tenant_id: &str, key_id: &str) -> Result<u32, VaultError> {
        // Verify the key belongs to this tenant, and note the version we rotate from.
        let from_version = {
            let reader = self.inner.deks.read().await;
            let entry = reader.get(key_id).ok_or_else(|| VaultError::KeyNotFound {
                key_id: key_id.to_string(),
            })?;
            if entry.tenant_id != tenant_id {
                return Err(VaultError::PermissionDenied {
                    resource: format!("key:{key_id}"),
                    reason: "key does not belong to the requesting tenant".into(),
                });
            }
            entry.version
        };
        let new_version = from_version + 1;

        let tenant_kek = self.get_or_create_tenant_kek(tenant_id).await?;
        let new_raw_dek = generate_random_32_bytes()?;

        // Use the stable reload AAD so the rotated DEK can be unwrapped by load_from_db.
        let aad = format!("dek:reload:{key_id}");
        let envelope = encrypt_with_dek(&tenant_kek, &*new_raw_dek, aad.as_bytes())?;

        if let Some(pool) = &self.inner.db_pool {
            let key_uuid = Uuid::parse_str(key_id).map_err(|e| VaultError::Internal {
                reason: format!("key_id is not a valid UUID: {e}"),
            })?;
            let tenant =
                TenantId(
                    Uuid::parse_str(tenant_id).map_err(|e| VaultError::Internal {
                        reason: format!("tenant_id is not a valid UUID: {e}"),
                    })?,
                );

            let desc = KeyDescriptor {
                id: KeyId(key_uuid),
                version: new_version,
                algorithm: KeyAlgorithm::Aes256Gcm,
                purpose: KeyPurpose::DataEncryption,
                state: KeyState::Active,
                tenant_id: Some(tenant_id.to_string()),
                created_at: chrono::Utc::now(),
                rotated_at: None,
                expires_at: None,
            };

            // The old versions move to `rotating_out` (which still loads), the
            // new one is added and its event emitted, all in one transaction:
            // peers need the new version, or they cannot read anything written
            // after the rotation.
            self.persist_dek_version(
                pool,
                &tenant,
                &desc,
                &envelope.ciphertext_b64,
                &new_raw_dek,
                true,
            )
            .await
            .map_err(|e| match e {
                VaultError::Sealed => e,
                e => VaultError::Internal {
                    reason: format!("Failed to persist rotated DEK to DB: {e}"),
                },
            })?;

            debug!(
                tenant_id,
                key_id, new_version, "Rotated DEK persisted to database"
            );
        }

        {
            let mut writer = self.inner.deks.write().await;
            self.ensure_unsealed().await?;
            let entry = writer
                .get_mut(key_id)
                .ok_or_else(|| VaultError::KeyNotFound {
                    key_id: key_id.to_string(),
                })?;

            // Only reachable without a database, where nothing else serialises
            // two rotations of one key.
            if entry.version != from_version {
                return Err(VaultError::Internal {
                    reason: format!("DEK {key_id} was rotated concurrently; retry"),
                });
            }

            let mut new_raw_stored = Zeroizing::new([0u8; 32]);
            new_raw_stored.copy_from_slice(&*new_raw_dek);

            // Demote the outgoing key rather than dropping it. Overwriting
            // `raw_dek` here is what made rotation an unrecoverable data-loss
            // operation: every ciphertext written under the previous version
            // became undecryptable the moment this line ran.
            let mut demoted = Zeroizing::new([0u8; 32]);
            demoted.copy_from_slice(&*entry.raw_dek);
            entry.superseded.push(demoted);

            entry.raw_dek = new_raw_stored;
            entry.wrapped_dek_b64 = envelope.ciphertext_b64.clone();
            entry.version = new_version;
        }

        info!(
            tenant_id,
            key_id,
            new_version,
            "DEK rotated — new writes use the new version; earlier versions stay decryptable"
        );

        Ok(new_version)
    }

    /// Unwrap a tenant KEK that was previously wrapped under the root KEK.
    ///
    /// Available for callers that have retrieved a wrapped KEK blob from an
    /// external source (e.g. a backup or audit trail) and need to verify it
    /// can be unwrapped with the current root KEK.  Not used in the standard
    /// `load_from_db` flow, which handles unwrapping internally.
    #[allow(dead_code)]
    pub async fn unwrap_tenant_kek(
        &self,
        tenant_id: &str,
        wrapped_kek_b64: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let aad = format!("tenant-kek:{tenant_id}");
        let root_kek = self.inner.seal.root_key().await?;
        let plaintext = decrypt_with_dek(&root_kek, wrapped_kek_b64, aad.as_bytes())?;

        if plaintext.len() != 32 {
            return Err(VaultError::Internal {
                reason: format!(
                    "Unwrapped tenant KEK has unexpected length {}",
                    plaintext.len()
                ),
            });
        }

        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&plaintext);
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    /// Decode and validate the base64-encoded root KEK from the environment.
    fn load_root_kek_from_env() -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let encoded = std::env::var("VAULT_ROOT_KEY").map_err(|_| VaultError::Internal {
            reason: "VAULT_ROOT_KEY environment variable is not set".into(),
        })?;

        let raw_bytes = BASE64
            .decode(encoded.trim())
            .map_err(|e| VaultError::Internal {
                reason: format!("VAULT_ROOT_KEY is not valid base64: {e}"),
            })?;

        if raw_bytes.len() != 32 {
            return Err(VaultError::Internal {
                reason: format!(
                    "VAULT_ROOT_KEY must decode to exactly 32 bytes, got {}",
                    raw_bytes.len()
                ),
            });
        }

        let mut root_kek = Zeroizing::new([0u8; 32]);
        root_kek.copy_from_slice(&raw_bytes);
        Ok(root_kek)
    }
}

/// Generate 32 cryptographically random bytes using the OS CSPRNG.
fn generate_random_32_bytes() -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::thread_rng()
        .try_fill_bytes(&mut *bytes)
        .map_err(|e| VaultError::EncryptionFailed {
            reason: format!("CSPRNG key generation failed: {e}"),
        })?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_store() -> KekStore {
        // Deterministic non-zero root KEK so tests are reproducible.
        let mut root = [0u8; 32];
        for (i, b) in root.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        KekStore::new_ephemeral_for_test(root).await
    }

    #[tokio::test]
    async fn tenant_kek_is_stable_across_calls() {
        let store = test_store().await;
        let tenant = "tenant-a";

        let kek1 = store.get_or_create_tenant_kek(tenant).await.unwrap();
        let kek2 = store.get_or_create_tenant_kek(tenant).await.unwrap();

        assert_eq!(&*kek1, &*kek2, "same tenant must yield the same KEK");
    }

    #[tokio::test]
    async fn different_tenants_get_different_keks() {
        let store = test_store().await;

        let kek_a = store.get_or_create_tenant_kek("tenant-a").await.unwrap();
        let kek_b = store.get_or_create_tenant_kek("tenant-b").await.unwrap();

        assert_ne!(
            &*kek_a, &*kek_b,
            "distinct tenants must be cryptographically isolated"
        );
    }

    #[tokio::test]
    async fn concurrent_tenant_kek_creation_converges() {
        let store = test_store().await;
        let tenant = "tenant-race";

        // Fire many concurrent first-touch requests for the same tenant. They
        // mint outside the cache lock, so the `entry().or_insert` under it must
        // converge on a single KEK rather than a different key per caller.
        let mut handles = Vec::new();
        for _ in 0..16 {
            let s = store.clone();
            handles.push(tokio::spawn(async move {
                let kek = s.get_or_create_tenant_kek(tenant).await.unwrap();
                *kek
            }));
        }

        let mut keys = Vec::new();
        for h in handles {
            keys.push(h.await.unwrap());
        }

        let first = keys[0];
        assert!(
            keys.iter().all(|k| *k == first),
            "all concurrent callers must observe the same tenant KEK"
        );
    }

    #[tokio::test]
    async fn dek_generate_get_roundtrip() {
        let store = test_store().await;
        let tenant = "tenant-a";

        let key_id = store
            .generate_and_store_dek(tenant, "prod/db/password")
            .await
            .unwrap();

        let dek1 = store.get_dek(&key_id, tenant).await.unwrap();
        let dek2 = store.get_dek(&key_id, tenant).await.unwrap();
        assert_eq!(&*dek1, &*dek2, "fetching a DEK must be deterministic");

        let (wrapped, version) = store.get_dek_metadata(&key_id, tenant).await.unwrap();
        assert!(
            !wrapped.is_empty(),
            "wrapped DEK envelope must be populated"
        );
        assert_eq!(version, 1);
    }

    #[tokio::test]
    async fn each_dek_is_unique() {
        let store = test_store().await;
        let tenant = "tenant-a";

        let id1 = store.generate_and_store_dek(tenant, "ctx").await.unwrap();
        let id2 = store.generate_and_store_dek(tenant, "ctx").await.unwrap();
        assert_ne!(id1, id2, "each DEK must have a distinct key_id");

        let dek1 = store.get_dek(&id1, tenant).await.unwrap();
        let dek2 = store.get_dek(&id2, tenant).await.unwrap();
        assert_ne!(&*dek1, &*dek2, "each DEK must be independent key material");
    }

    /// The guarantee this store must make: a DEK belongs to one tenant, and no
    /// other tenant can reach it even knowing its key_id. Before this, the
    /// caller's tenant_id was accepted and discarded, so any service able to
    /// reach crypto-service could decrypt any tenant's data.
    #[tokio::test]
    async fn dek_is_not_readable_by_another_tenant() {
        let store = test_store().await;
        let key_id = store
            .generate_and_store_dek("tenant-a", "prod/db/password")
            .await
            .unwrap();

        // The owner can read it.
        assert!(store.get_dek(&key_id, "tenant-a").await.is_ok());

        // Another tenant cannot — and is told KeyNotFound, not PermissionDenied,
        // so the API cannot be used to enumerate key ids.
        let denied = store.get_dek(&key_id, "tenant-b").await;
        assert!(
            matches!(denied, Err(VaultError::KeyNotFound { .. })),
            "cross-tenant get_dek must be refused, got {denied:?}"
        );

        // The wrapped key is material too, so metadata is scoped the same way.
        let denied_meta = store.get_dek_metadata(&key_id, "tenant-b").await;
        assert!(
            matches!(denied_meta, Err(VaultError::KeyNotFound { .. })),
            "cross-tenant get_dek_metadata must be refused, got {denied_meta:?}"
        );

        // The unscoped descriptor path still works and yields no key material.
        assert_eq!(store.get_dek_version_unscoped(&key_id).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn get_missing_dek_returns_key_not_found() {
        let store = test_store().await;
        let result = store.get_dek("nonexistent-key-id", "tenant-a").await;
        assert!(matches!(result, Err(VaultError::KeyNotFound { .. })));
    }

    #[tokio::test]
    async fn rotate_dek_changes_key_and_bumps_version() {
        let store = test_store().await;
        let tenant = "tenant-a";

        let key_id = store.generate_and_store_dek(tenant, "ctx").await.unwrap();
        let before = *store.get_dek(&key_id, tenant).await.unwrap();

        let new_version = store.rotate_dek(tenant, &key_id).await.unwrap();
        assert_eq!(new_version, 2, "rotation must increment the version");

        let after = *store.get_dek(&key_id, tenant).await.unwrap();
        assert_ne!(before, after, "rotation must replace the key material");

        let (_, version) = store.get_dek_metadata(&key_id, tenant).await.unwrap();
        assert_eq!(version, 2);
    }

    #[tokio::test]
    async fn rotate_dek_rejects_wrong_tenant() {
        let store = test_store().await;

        let key_id = store
            .generate_and_store_dek("tenant-owner", "ctx")
            .await
            .unwrap();

        let result = store.rotate_dek("tenant-attacker", &key_id).await;
        assert!(
            matches!(result, Err(VaultError::PermissionDenied { .. })),
            "cross-tenant rotation must be denied, got {result:?}"
        );
    }

    #[tokio::test]
    async fn rotate_missing_dek_returns_key_not_found() {
        let store = test_store().await;
        let result = store.rotate_dek("tenant-a", "missing").await;
        assert!(matches!(result, Err(VaultError::KeyNotFound { .. })));
    }

    #[tokio::test]
    async fn unwrap_tenant_kek_roundtrips_and_binds_to_tenant() {
        let store = test_store().await;
        let tenant = "tenant-a";

        // Create a tenant KEK, then reproduce its wrapped form to feed unwrap.
        let raw = store.get_or_create_tenant_kek(tenant).await.unwrap();
        let aad = format!("tenant-kek:{tenant}");
        let root = store.inner.seal.root_key().await.unwrap();
        let envelope = encrypt_with_dek(&root, &*raw, aad.as_bytes()).unwrap();

        let unwrapped = store
            .unwrap_tenant_kek(tenant, &envelope.ciphertext_b64)
            .await
            .unwrap();
        assert_eq!(&*unwrapped, &*raw, "unwrap must recover the original KEK");

        // AAD binds the wrapped KEK to its tenant: unwrapping under a different
        // tenant id must fail authentication.
        let wrong = store
            .unwrap_tenant_kek("tenant-other", &envelope.ciphertext_b64)
            .await;
        assert!(
            wrong.is_err(),
            "tenant-bound KEK must not unwrap under a different tenant"
        );
    }

    #[tokio::test]
    async fn with_db_rejects_non_32_byte_root_key() {
        // A lazily-created pool never opens a connection, so this test does not
        // require a running database. `with_db` validates the root key length
        // before ever touching the pool.
        let pool = sqlx::postgres::PgPool::connect_lazy("postgres://invalid/none")
            .expect("lazy pool construction should not connect");
        let db = DbPool::from_pool(pool);

        let short = BASE64.encode([0u8; 16]);
        let result = KekStore::with_db(&short, db).await;
        assert!(matches!(result, Err(VaultError::Internal { .. })));
    }

    #[tokio::test]
    async fn with_db_rejects_invalid_base64_root_key() {
        let pool = sqlx::postgres::PgPool::connect_lazy("postgres://invalid/none")
            .expect("lazy pool construction should not connect");
        let db = DbPool::from_pool(pool);

        let result = KekStore::with_db("not!valid!base64!", db).await;
        assert!(matches!(result, Err(VaultError::Internal { .. })));
    }

    /// Rotation must not destroy data.
    ///
    /// This is the regression test for the defect where `rotate_dek` overwrote
    /// `raw_dek` in place: a ciphertext written before the rotation became
    /// permanently undecryptable the instant rotation succeeded.
    #[tokio::test]
    async fn ciphertext_survives_dek_rotation() {
        use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};

        let store = test_store().await;
        let tenant = "11111111-1111-1111-1111-111111111111";

        let key_id = store
            .generate_and_store_dek(tenant, "rotation-test")
            .await
            .expect("DEK generation should succeed");

        // Encrypt under version 1.
        let dek_v1 = store.get_dek(&key_id, tenant).await.unwrap();
        let aad = b"tenant:path";
        let envelope = encrypt_with_dek(&dek_v1, b"pre-rotation-secret", aad).unwrap();

        let new_version = store
            .rotate_dek(tenant, &key_id)
            .await
            .expect("rotation should succeed");
        assert_eq!(new_version, 2);

        // The active key really did change...
        let dek_v2 = store.get_dek(&key_id, tenant).await.unwrap();
        assert_ne!(*dek_v1, *dek_v2, "rotation must produce fresh key material");

        // ...and the old ciphertext is still readable via the chain.
        let chain = store.get_dek_chain(&key_id, tenant).await.unwrap();
        assert_eq!(chain.len(), 2, "current + one superseded version");

        let recovered = chain
            .iter()
            .find_map(|k| decrypt_with_dek(k, &envelope.ciphertext_b64, aad).ok())
            .expect("ciphertext written before rotation must still decrypt");
        assert_eq!(recovered.as_slice(), b"pre-rotation-secret");
    }

    /// Two rotations, and the oldest ciphertext still reads.
    #[tokio::test]
    async fn chain_survives_repeated_rotation() {
        use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};

        let store = test_store().await;
        let tenant = "22222222-2222-2222-2222-222222222222";
        let key_id = store
            .generate_and_store_dek(tenant, "multi-rotation")
            .await
            .unwrap();

        let aad = b"aad";
        let v1 = store.get_dek(&key_id, tenant).await.unwrap();
        let ct1 = encrypt_with_dek(&v1, b"first", aad).unwrap();

        store.rotate_dek(tenant, &key_id).await.unwrap();
        let v2 = store.get_dek(&key_id, tenant).await.unwrap();
        let ct2 = encrypt_with_dek(&v2, b"second", aad).unwrap();

        store.rotate_dek(tenant, &key_id).await.unwrap();

        let chain = store.get_dek_chain(&key_id, tenant).await.unwrap();
        assert_eq!(chain.len(), 3);

        for (ct, expected) in [(&ct1, &b"first"[..]), (&ct2, &b"second"[..])] {
            let got = chain
                .iter()
                .find_map(|k| decrypt_with_dek(k, &ct.ciphertext_b64, aad).ok())
                .expect("every prior version must remain decryptable");
            assert_eq!(got.as_slice(), expected);
        }
    }

    /// The version chain is tenant-scoped like every other key accessor.
    #[tokio::test]
    async fn dek_chain_is_not_readable_by_another_tenant() {
        let store = test_store().await;
        let owner = "33333333-3333-3333-3333-333333333333";
        let key_id = store.generate_and_store_dek(owner, "ctx").await.unwrap();
        store.rotate_dek(owner, &key_id).await.unwrap();

        let result = store
            .get_dek_chain(&key_id, "44444444-4444-4444-4444-444444444444")
            .await;
        assert!(
            matches!(result, Err(VaultError::KeyNotFound { .. })),
            "another tenant must not reach the key history"
        );
    }

    // ── The key table must not grow with every write ─────────────────────────

    /// The defect this replaced: `Encrypt` minted a brand-new DEK on every
    /// call, so memory and boot time grew as O(total secret versions written).
    #[tokio::test]
    async fn repeated_encrypts_reuse_one_dek() {
        let store = test_store().await;
        let tenant = "55555555-5555-5555-5555-555555555555";

        let mut ids = std::collections::HashSet::new();
        for _ in 0..500 {
            ids.insert(store.current_dek_for_encrypt(tenant).await.unwrap());
        }

        assert_eq!(
            ids.len(),
            1,
            "500 encryptions must share one DEK, not create 500"
        );
    }

    #[tokio::test]
    async fn each_tenant_gets_its_own_current_dek() {
        let store = test_store().await;
        let a = store
            .current_dek_for_encrypt("66666666-6666-6666-6666-666666666666")
            .await
            .unwrap();
        let b = store
            .current_dek_for_encrypt("77777777-7777-7777-7777-777777777777")
            .await
            .unwrap();
        assert_ne!(a, b, "tenants must not share a DEK");
    }

    /// Rolling changes which key NEW writes use; it must not make existing
    /// ciphertext unreadable.
    #[tokio::test]
    async fn rolling_the_current_dek_keeps_the_old_one_usable() {
        use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};

        let store = test_store().await;
        let tenant = "88888888-8888-8888-8888-888888888888";

        let first_id = store.current_dek_for_encrypt(tenant).await.unwrap();
        let first_key = store.get_dek(&first_id, tenant).await.unwrap();
        let envelope =
            encrypt_with_dek(&first_key, b"written-under-the-first-dek", b"aad").unwrap();

        // Spend the budget so the next call rolls.
        {
            let mut current = store.inner.current_dek.write().await;
            current.get_mut(tenant).unwrap().operations = DEK_MAX_OPERATIONS;
        }

        let second_id = store.current_dek_for_encrypt(tenant).await.unwrap();
        assert_ne!(second_id, first_id, "a spent DEK must be rolled");

        // The superseded key is still registered and still decrypts.
        let recovered = decrypt_with_dek(
            &store.get_dek(&first_id, tenant).await.unwrap(),
            &envelope.ciphertext_b64,
            b"aad",
        )
        .unwrap();
        assert_eq!(recovered.as_slice(), b"written-under-the-first-dek");
    }

    /// The current DEK is still tenant-scoped like every other key accessor.
    #[tokio::test]
    async fn another_tenant_cannot_read_the_current_dek() {
        let store = test_store().await;
        let owner = "99999999-9999-9999-9999-999999999999";
        let key_id = store.current_dek_for_encrypt(owner).await.unwrap();
        assert!(matches!(
            store
                .get_dek(&key_id, "aaaaaaaa-1111-1111-1111-111111111111")
                .await,
            Err(VaultError::KeyNotFound { .. })
        ));
    }

    /// Sealing must stop keys already in memory from being handed out.
    #[tokio::test]
    async fn a_sealed_store_serves_no_cached_keys() {
        let store = test_store().await;
        let tenant = "11111111-2222-3333-4444-555555555555";
        let key_id = store.generate_and_store_dek(tenant, "t").await.unwrap();
        let before = store.get_dek(&key_id, tenant).await.unwrap();

        let root = store.inner.seal.root_key().await.unwrap();
        store.inner.seal.seal().await;
        store.forget_keys().await;
        assert!(matches!(
            store.get_dek(&key_id, tenant).await,
            Err(VaultError::Sealed)
        ));
        assert!(matches!(
            store.get_dek_chain(&key_id, tenant).await,
            Err(VaultError::Sealed)
        ));
        assert!(matches!(
            store.get_or_create_tenant_kek(tenant).await,
            Err(VaultError::Sealed)
        ));

        // The ephemeral store has no other copy, so it kept its keys.
        store.inner.seal.unseal_with_root_key(root).await;
        assert_eq!(&*store.get_dek(&key_id, tenant).await.unwrap(), &*before);
    }

    /// An erased tenant's keys leave the cache, so ciphertext it left behind
    /// no longer decrypts here; another tenant's keys stay. Also on a pod whose
    /// cache holds an erased tenant's DEK but no current DEK for it, as one
    /// that only decrypts (or only served GenerateDek) does. Tenants are made
    /// cross-tenant, so this runs as the app role too.
    #[tokio::test]
    async fn an_erased_tenants_cached_keys_are_dropped() {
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
        let (gone, kept, minted) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        for t in [gone, kept, minted] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, 'kek-erase-' || $1::text, 'x', 'shared', 'x')",
            )
            .bind(t)
            .execute(scope.conn())
            .await
            .unwrap();
        }
        scope.commit().await.unwrap();
        let store = KekStore::with_db(&BASE64.encode([7u8; 32]), pool.clone())
            .await
            .expect("KekStore::with_db");
        let (gone_s, kept_s, minted_s) = (gone.to_string(), kept.to_string(), minted.to_string());
        let gone_dek = store.current_dek_for_encrypt(&gone_s).await.unwrap();
        let kept_dek = store.current_dek_for_encrypt(&kept_s).await.unwrap();
        // Another pod, whose only DEK for `minted` is not its current one.
        let other = KekStore::with_db(&BASE64.encode([7u8; 32]), pool.clone())
            .await
            .expect("KekStore::with_db");
        let minted_dek = other
            .generate_and_store_dek(&minted_s, "test")
            .await
            .unwrap();
        assert!(other.inner.current_dek.read().await.is_empty());

        for t in [gone, minted] {
            let tid = TenantId(t);
            let mut scope = pool.begin_tenant(&tid).await.unwrap();
            sqlx::query("UPDATE system.tenants SET deleted_at = now() WHERE id = $1")
                .bind(t)
                .execute(scope.conn())
                .await
                .unwrap();
            wslvault_storage::tenant_store::erase_tenant(
                scope.conn(),
                &tid,
                "su",
                chrono::Utc::now(),
            )
            .await
            .unwrap();
            scope.commit().await.unwrap();
        }
        for (s, dek, t) in [
            (&store, &gone_dek, &gone_s),
            (&other, &minted_dek, &minted_s),
        ] {
            assert!(
                s.get_dek(dek, t).await.is_ok(),
                "sanity: the cache outlives the rows"
            );
            s.forget_erased_tenants().await.unwrap();
            assert!(matches!(
                s.get_dek(dek, t).await,
                Err(VaultError::KeyNotFound { .. })
            ));
            assert!(!s.inner.tenant_keks.read().await.contains_key(t));
        }
        assert!(!store.inner.current_dek.read().await.contains_key(&gone_s));
        assert!(store.get_dek(&kept_dek, &kept_s).await.is_ok());
        assert!(store.inner.tenant_keks.read().await.contains_key(&kept_s));
    }

    /// A store backed by the CI database, with a fresh tenant row, or `None`
    /// when no database is configured. Once `DATABASE_URL` is set, a setup
    /// failure fails the test instead of passing it silently.
    async fn db_store() -> Option<(KekStore, DbPool, String)> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        let tenant = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'kek test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("kek-test-{tenant}"))
        .execute(pool.inner())
        .await
        .expect("insert test tenant");
        let store = KekStore::with_db(&BASE64.encode([7u8; 32]), pool.clone())
            .await
            .expect("KekStore::with_db");
        Some((store, pool, tenant.to_string()))
    }

    /// A rotated DEK must persist, and a restarted process must see both
    /// versions. The insert used to collide with the id-only primary key.
    #[tokio::test]
    async fn rotation_persists_and_survives_a_restart() {
        let Some((store, pool, tenant)) = db_store().await else {
            return;
        };
        let key_id = store.generate_and_store_dek(&tenant, "t").await.unwrap();
        assert_eq!(store.rotate_dek(&tenant, &key_id).await.unwrap(), 2);
        let chain = store.get_dek_chain(&key_id, &tenant).await.unwrap();

        let restarted = KekStore::with_db(&BASE64.encode([7u8; 32]), pool)
            .await
            .unwrap();
        let reloaded = restarted.get_dek_chain(&key_id, &tenant).await.unwrap();
        assert_eq!(reloaded.len(), 2);
        assert_eq!(&*reloaded[0], &*chain[0], "current version must match");
        assert_eq!(&*reloaded[1], &*chain[1], "superseded version must match");
    }

    /// A wrong root key must stop the warm load. It used to skip every KEK
    /// with a warning and serve, minting KEKs under the wrong key for each
    /// tenant touched meanwhile.
    #[tokio::test]
    async fn a_root_key_that_unwraps_no_stored_kek_fails_the_load() {
        let Some((store, pool, tenant)) = db_store().await else {
            return;
        };
        store.get_or_create_tenant_kek(&tenant).await.unwrap();

        // Every KEK the test suites store is wrapped under [7; 32].
        let wrong = KekStore::with_db(&BASE64.encode([8u8; 32]), pool.clone())
            .await
            .unwrap();
        let err = wrong
            .load_from_db()
            .await
            .expect_err("wrong root key must fail");
        assert!(err.to_string().contains("root key"), "{err}");
        assert!(wrong.inner.tenant_keks.read().await.is_empty());

        let right = KekStore::with_db(&BASE64.encode([7u8; 32]), pool)
            .await
            .unwrap();
        right.load_from_db().await.expect("right root key loads");
    }

    /// A process that has not cached a tenant's KEK must adopt the persisted
    /// one, not mint a second.
    #[tokio::test]
    async fn a_cache_miss_reuses_the_persisted_kek() {
        let Some((store, pool, tenant)) = db_store().await else {
            return;
        };
        let original = store.get_or_create_tenant_kek(&tenant).await.unwrap();

        let other = KekStore::with_db(&BASE64.encode([7u8; 32]), pool)
            .await
            .unwrap();
        let seen = other.get_or_create_tenant_kek(&tenant).await.unwrap();
        assert_eq!(&*seen, &*original);
    }

    /// With a database behind it, sealing drops cached keys, and unsealing
    /// brings the same keys back.
    #[tokio::test]
    async fn keys_dropped_at_seal_come_back_after_unseal() {
        let Some((store, _pool, tenant)) = db_store().await else {
            return;
        };
        let key_id = store.generate_and_store_dek(&tenant, "t").await.unwrap();
        let before = store.get_dek(&key_id, &tenant).await.unwrap();

        let root = store.inner.seal.root_key().await.unwrap();
        store.inner.seal.seal().await;
        store.forget_keys().await;
        assert!(store.inner.deks.read().await.is_empty());
        assert!(store.inner.tenant_keks.read().await.is_empty());

        store.inner.seal.unseal_with_root_key(root).await;
        assert_eq!(&*store.get_dek(&key_id, &tenant).await.unwrap(), &*before);
    }

    async fn count(pool: &DbPool, sql: &str, arg: &str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(arg)
            .fetch_one(pool.inner())
            .await
            .expect("count query")
    }

    /// A DEK and its `dek_upsert` event commit together or not at all. The
    /// event used to be written separately and only logged on failure, so a
    /// lost event left the peer unable to decrypt anything written under a DEK
    /// that serves up to 100k encryptions.
    #[tokio::test]
    async fn a_dek_and_its_replication_event_commit_together() {
        let Some((store, pool, tenant)) = db_store().await else {
            return;
        };
        let key_id = store.generate_and_store_dek(&tenant, "t").await.unwrap();
        let events_for_key = "SELECT count(*) FROM system.replication_events
             WHERE event_type = 'dek_upsert' AND payload->>'key_id' = $1";
        assert_eq!(count(&pool, events_for_key, &key_id).await, 1);

        // Refuse every event for this tenant only, so parallel tests are unaffected.
        let tag = tenant.replace('-', "");
        for ddl in [
            format!(
                "CREATE FUNCTION public.kek_test_refuse_{tag}() RETURNS trigger
                 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'event refused'; END $$"
            ),
            format!(
                "CREATE TRIGGER kek_test_refuse_{tag} BEFORE INSERT ON system.replication_events
                 FOR EACH ROW WHEN (NEW.payload->>'tenant_id' = '{tenant}')
                 EXECUTE FUNCTION public.kek_test_refuse_{tag}()"
            ),
        ] {
            sqlx::query(&ddl).execute(pool.inner()).await.expect(&ddl);
        }

        let deks = "SELECT count(*) FROM system.key_descriptors
             WHERE tenant_id = $1::uuid AND purpose = 'data_encryption'";
        let before = count(&pool, deks, &tenant).await;
        let minted = store.generate_and_store_dek(&tenant, "t").await;
        let rotated = store.rotate_dek(&tenant, &key_id).await;
        let after = count(&pool, deks, &tenant).await;
        let still_active = count(
            &pool,
            "SELECT count(*) FROM system.key_descriptors WHERE id = $1::uuid AND state = 'active'",
            &key_id,
        )
        .await;

        for ddl in [
            format!("DROP TRIGGER kek_test_refuse_{tag} ON system.replication_events"),
            format!("DROP FUNCTION public.kek_test_refuse_{tag}()"),
        ] {
            sqlx::query(&ddl).execute(pool.inner()).await.expect(&ddl);
        }

        assert!(
            minted.is_err(),
            "a DEK whose event is lost must not be used"
        );
        assert!(
            rotated.is_err(),
            "a rotation whose event is lost must not be used"
        );
        assert_eq!(after, before, "no DEK row may outlive its lost event");
        assert_eq!(
            still_active, 1,
            "a failed rotation must not retire the old version"
        );
        assert_eq!(store.rotate_dek(&tenant, &key_id).await.unwrap(), 2);
    }

    /// Another replica's tenant KEK, inserted in a transaction left open, so a
    /// mint of ours blocks on the unique index until it is committed.
    async fn rival_kek_left_open(
        pool: &DbPool,
        tenant: &str,
        raw: &[u8; 32],
    ) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let aad = format!("tenant-kek:{tenant}");
        let envelope = encrypt_with_dek(&[7u8; 32], raw, aad.as_bytes()).unwrap();
        let desc = KeyDescriptor {
            id: KeyId::new(),
            version: 1,
            algorithm: KeyAlgorithm::Aes256Gcm,
            purpose: KeyPurpose::TenantKek,
            state: KeyState::Active,
            tenant_id: Some(tenant.to_string()),
            created_at: chrono::Utc::now(),
            rotated_at: None,
            expires_at: None,
        };
        let mut other = pool.inner().begin().await.unwrap();
        assert!(
            insert_key_descriptor(&mut other, &desc, &envelope.ciphertext_b64, None)
                .await
                .unwrap()
        );
        other
    }

    /// Another replica may persist the tenant's KEK between our read and our
    /// insert. The insert then loses on the unique index, and we must adopt the
    /// winner's KEK rather than fail. While we wait on it, other tenants'
    /// cached KEKs must stay readable: the cache lock used to be held across
    /// these database calls.
    #[tokio::test]
    async fn a_kek_another_replica_persists_mid_mint_is_adopted() {
        let Some((store, pool, tenant)) = db_store().await else {
            return;
        };
        let warm = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'kek test', 'shared', 'test')",
        )
        .bind(warm)
        .bind(format!("kek-test-{warm}"))
        .execute(pool.inner())
        .await
        .expect("insert second tenant");
        let warm = warm.to_string();
        store.get_or_create_tenant_kek(&warm).await.unwrap();

        let theirs = [9u8; 32];
        let other = rival_kek_left_open(&pool, &tenant, &theirs).await;

        // Ours sees no KEK yet, mints one, and its insert waits on the open row.
        let mint = tokio::spawn({
            let (store, tenant) = (store.clone(), tenant.clone());
            async move { store.get_or_create_tenant_kek(&tenant).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let cached = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            store.get_or_create_tenant_kek(&warm),
        )
        .await;
        other.commit().await.unwrap();

        assert!(
            matches!(cached, Ok(Ok(_))),
            "a cached tenant must not wait on another tenant's mint"
        );
        let ours = mint
            .await
            .unwrap()
            .expect("the losing mint must adopt the winner");
        assert_eq!(
            *ours, theirs,
            "the KEK that won the race must be the one used"
        );
        assert_eq!(
            *store.get_or_create_tenant_kek(&tenant).await.unwrap(),
            theirs
        );
    }

    /// A seal that lands while a mint waits on the database must win: the KEK
    /// the mint then adopts must be refused, not cached, or it would outlive
    /// the root key in memory.
    #[tokio::test]
    async fn a_seal_during_a_mint_keeps_the_kek_out_of_the_cache() {
        let Some((store, pool, tenant)) = db_store().await else {
            return;
        };
        let other = rival_kek_left_open(&pool, &tenant, &[9u8; 32]).await;

        let mint = tokio::spawn({
            let (store, tenant) = (store.clone(), tenant.clone());
            async move { store.get_or_create_tenant_kek(&tenant).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        store.inner.seal.seal().await;
        store.forget_keys().await;
        other.commit().await.unwrap();

        assert!(matches!(mint.await.unwrap(), Err(VaultError::Sealed)));
        assert!(store.inner.tenant_keks.read().await.is_empty());
    }
}
