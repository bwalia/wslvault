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
//! Key material is wrapped under the root KEK (`VAULT_ROOT_KEY`, the same key
//! crypto-service uses — deliberately not a fourth independent root secret)
//! with AES-256-GCM before it reaches the database, and unwrapped on read.
//!
//! The AAD binds each blob to `tenant:name:version`, so a wrapped key cannot be
//! transplanted onto a different key, a different version, or another tenant's
//! row even by someone with write access to the table.
//!
//! This used to write the literal string `"TODO:wrap_key_material"` into the
//! `wrapped_key` column and keep the real material in process memory only.
//! Every ciphertext a transit key had ever produced became undecryptable the
//! first time its pod restarted.

use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::Utc;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};
use wslvault_core::types::key::{
    KeyAlgorithm as CoreKeyAlgorithm, KeyDescriptor, KeyId, KeyPurpose, KeyState,
};
use wslvault_core::types::tenant::TenantId;
use wslvault_core::VaultError;
use wslvault_storage::key_store::{
    insert_named_key_descriptor, list_named_key_versions, max_named_key_version,
    retire_active_named_key, NamedKeyVersion,
};
use wslvault_storage::pool::DbPool;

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

/// Environment variable holding the base64 32-byte root KEK.
///
/// Shared with crypto-service on purpose. Custody of key material is already
/// split across `VAULT_ROOT_KEY`, `PKI_ROOT_KEY` and `VAULT_JWT_SECRET`; adding
/// a fourth would make the eventual seal harder, not safer.
const ROOT_KEY_ENV: &str = "VAULT_ROOT_KEY";

/// Load the 32-byte root KEK used to wrap transit key material.
fn load_root_key() -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let encoded = std::env::var(ROOT_KEY_ENV).map_err(|_| VaultError::Internal {
        reason: format!(
            "{ROOT_KEY_ENV} is required by the PostgreSQL transit backend: \
             key material cannot be persisted without a key to wrap it under"
        ),
    })?;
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
    Ok(key)
}

/// AAD binding a wrapped blob to exactly one key version of one tenant's key.
fn wrap_aad(tenant_id: &str, key_name: &str, version: u32) -> Vec<u8> {
    format!("transit:{tenant_id}:{key_name}:v{version}").into_bytes()
}

/// Wrap 32 bytes of key material for storage.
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
    if plaintext.len() != 32 {
        return Err(VaultError::Internal {
            reason: format!(
                "unwrapped transit key is {} bytes, expected 32",
                plaintext.len()
            ),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Transit keys in PostgreSQL, read on every call.
// ponytail: one tenant-scoped SELECT per request; a cache would need
// cross-replica invalidation, add one only if that latency shows.
pub struct PgTransitKeyBackend {
    pool: DbPool,
    /// Root KEK that wraps every persisted key version.
    root_key: Zeroizing<[u8; 32]>,
}

impl PgTransitKeyBackend {
    /// # Errors
    ///
    /// `VAULT_ROOT_KEY` missing or malformed: nothing could be stored safely.
    pub fn new(pool: DbPool) -> Result<Self, VaultError> {
        Ok(Self::with_root_key(pool, load_root_key()?))
    }

    fn with_root_key(pool: DbPool, root_key: Zeroizing<[u8; 32]>) -> Self {
        Self { pool, root_key }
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
        Ok(self.assemble(tenant_id, rows))
    }

    /// Group stored versions (name, then version order) into keys.
    ///
    /// A version that fails to unwrap is skipped with a WARN rather than
    /// failing the key, so one damaged row cannot make every earlier
    /// ciphertext undecryptable — but it is loud, because that is corruption
    /// or a wrong root key and an operator needs to know.
    fn assemble(
        &self,
        tenant_id: &str,
        rows: Vec<NamedKeyVersion>,
    ) -> BTreeMap<String, TransitKey> {
        let mut keys: BTreeMap<String, TransitKey> = BTreeMap::new();
        for row in rows {
            let Some(algorithm) = from_core(row.algorithm) else {
                warn!(
                    key_name = %row.key_name,
                    version = row.version,
                    "transit descriptor has an algorithm transit cannot use - skipping"
                );
                continue;
            };
            // The AAD names the tenant as the caller did when the key was
            // wrapped, not as the UUID column holds it.
            let material = match unwrap_material(
                &self.root_key,
                tenant_id,
                &row.key_name,
                row.version,
                &row.wrapped_key,
            ) {
                Ok(m) => m,
                Err(e) => {
                    warn!(
                        key_name = %row.key_name,
                        version = row.version,
                        error = %e,
                        "failed to unwrap transit key version - skipping (investigate immediately)"
                    );
                    continue;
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
        keys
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
        let wrapped = wrap_material(
            &self.root_key,
            tenant_id,
            key_name,
            1,
            &generate_key_material(),
        )?;

        let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;
        let desc = Self::descriptor(tenant_uuid, 1, algorithm);
        if !insert_named_key_descriptor(tx.conn(), &desc, &wrapped, key_name).await? {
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

    /// Append the next version, in one transaction: the current active
    /// version moves to `rotating_out` and the new one is inserted as
    /// `active`. The next number comes from the database, not from what this
    /// replica last saw. Two rotations at once (two replicas) both pick the
    /// same number; the unique index lets one in, and the other rolls back
    /// with a 409 the caller can retry.
    async fn rotate_key(&self, tenant_id: &str, key_name: &str) -> Result<u32, VaultError> {
        let tenant_uuid = tenant_id_to_uuid(tenant_id);
        let mut tx = self.pool.begin_tenant(&TenantId(tenant_uuid)).await?;

        // The key has to exist and be usable; a rotation keeps its algorithm
        // (rotating an Ed25519 key into an AES one would hand verifiers a
        // JWKS entry with no matching signer).
        let rows = list_named_key_versions(
            tx.conn(),
            &tenant_uuid,
            &KeyPurpose::Transit,
            Some(key_name),
        )
        .await?;
        let key = self
            .assemble(tenant_id, rows)
            .remove(key_name)
            .ok_or_else(|| VaultError::KeyNotFound {
                key_id: format!("{tenant_id}/{key_name}"),
            })?;
        let current = max_named_key_version(tx.conn(), &tenant_uuid, key_name)
            .await?
            .unwrap_or(key.current_version);
        let next = current + 1;

        let wrapped = wrap_material(
            &self.root_key,
            tenant_id,
            key_name,
            next,
            &generate_key_material(),
        )?;
        retire_active_named_key(tx.conn(), &tenant_uuid, &KeyPurpose::Transit, key_name).await?;
        let desc = Self::descriptor(tenant_uuid, next, key.algorithm);
        if !insert_named_key_descriptor(tx.conn(), &desc, &wrapped, key_name).await? {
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
    //! Wrapping round-trip and AAD binding: key material is genuinely wrapped,
    //! and a wrapped blob is bound to exactly one tenant, key and version.
    //! Then two replicas against one database, when DATABASE_URL is set.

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

    // -----------------------------------------------------------------------
    // Two replicas on one database. Run when DATABASE_URL is set (CI applies
    // the migrations first); without it there is nothing to test against.
    // -----------------------------------------------------------------------

    use std::str::FromStr;
    use std::sync::Arc;

    use wslvault_core::config::DatabaseConfig;

    /// Two backends, each with its own pool (two transit pods), and a fresh
    /// tenant. `None` only when no database is configured: once one is, any
    /// failure here fails the test rather than skipping it.
    async fn replicas() -> Option<(PgTransitKeyBackend, PgTransitKeyBackend, String)> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = DatabaseConfig {
            url,
            ..Default::default()
        };
        let a = DbPool::connect(&config).await.expect("connect");
        let b = DbPool::connect(&config).await.expect("connect");
        let tenant = new_tenant(&a).await;
        Some((
            PgTransitKeyBackend::with_root_key(a, Zeroizing::new(root())),
            PgTransitKeyBackend::with_root_key(b, Zeroizing::new(root())),
            tenant,
        ))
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

    #[tokio::test]
    async fn a_key_created_on_one_replica_is_served_by_the_other() {
        let Some((a, b, t)) = replicas().await else {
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
        let Some((a, b, t)) = replicas().await else {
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
        let Some((a, b, t)) = replicas().await else {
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
        let Some((a, _, t)) = replicas().await else {
            return;
        };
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
        let loser = PgTransitKeyBackend::with_root_key(loser_pool, Zeroizing::new(root()));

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
        let wrapped = wrap_material(&root(), &t, "held", 2, &material()).unwrap();
        let desc = PgTransitKeyBackend::descriptor(tenant, 2, KeyAlgorithm::Aes256Gcm);
        assert!(
            insert_named_key_descriptor(winner.conn(), &desc, &wrapped, "held")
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
        let Some((a, b, t1)) = replicas().await else {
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

    #[test]
    fn root_key_must_be_present_and_well_formed() {
        // The backend refuses to start rather than silently persisting
        // placeholders, which is what the old code did.
        std::env::remove_var(ROOT_KEY_ENV);
        assert!(load_root_key().is_err(), "missing root key must fail");

        std::env::set_var(ROOT_KEY_ENV, "not!base64!");
        assert!(load_root_key().is_err(), "malformed root key must fail");

        std::env::set_var(ROOT_KEY_ENV, BASE64.encode([0u8; 16]));
        assert!(load_root_key().is_err(), "short root key must fail");

        std::env::set_var(ROOT_KEY_ENV, BASE64.encode(root()));
        assert_eq!(*load_root_key().unwrap(), root());
        std::env::remove_var(ROOT_KEY_ENV);
    }
}
