//! In-memory transit key store and backend abstraction.
//!
//! Keys are identified by `(tenant_id, key_name)` and may have multiple
//! versions. Only the current version is used for new encryptions; all
//! previous versions remain available for decryption to allow gradual
//! re-encryption (rewrap) of existing ciphertexts.
//!
//! # Backend Architecture
//!
//! The `TransitKeyStoreBackend` trait decouples the HTTP handlers from the
//! concrete storage implementation.  Two implementations are provided:
//!
//! - `InMemoryTransitKeyStore`: pure in-memory map, used when `DATABASE_URL`
//!   is not set (development / testing).
//! - `PgTransitKeyBackend` (in `pg_store`): PostgreSQL, read on every call so
//!   that every replica sees the same keys.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;
use zeroize::ZeroizeOnDrop;

use wslvault_core::VaultError;

/// Type alias for the raw, shared in-memory key map.
///
/// Used internally by `InMemoryTransitKeyStore`.  Consumers outside this
/// module should program to the `TransitKeyStoreBackend` trait instead.
pub type SharedKeyStore = Arc<RwLock<HashMap<(String, String), TransitKey>>>;

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// A single 32-byte key version.  The `ZeroizeOnDrop` derive ensures the raw
/// bytes are wiped when the struct is dropped, preventing key material from
/// lingering in heap memory.
#[derive(Clone, ZeroizeOnDrop)]
pub struct KeyVersion {
    /// 1-based version index, monotonically increasing.
    pub version: u32,
    /// Raw 32-byte AES-256 key material.
    pub material: [u8; 32],
}

impl std::fmt::Debug for KeyVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print raw key bytes in debug output.
        f.debug_struct("KeyVersion")
            .field("version", &self.version)
            .field("material", &"<redacted>")
            .finish()
    }
}

/// The supported key algorithms for transit operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// AES-256-GCM authenticated encryption. Also backs the HMAC-SHA256
    /// `hmac` operation through an HKDF-derived subkey.
    Aes256Gcm,
    /// Ed25519 digital signatures (RFC 8032). The stored material is the
    /// private seed; it is never exported, and only the public key leaves the
    /// service. Sign and verify only: such a key cannot encrypt.
    Ed25519,
}

impl KeyAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyAlgorithm::Aes256Gcm => "aes256-gcm",
            KeyAlgorithm::Ed25519 => "ed25519",
        }
    }

    /// Parse the `type` a caller asks for when creating a key. Accepts the
    /// HashiCorp Vault spellings too, so existing clients can create keys
    /// without translation.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes256-gcm" | "aes256-gcm96" | "aes-256-gcm" => Some(KeyAlgorithm::Aes256Gcm),
            "ed25519" => Some(KeyAlgorithm::Ed25519),
            _ => None,
        }
    }

    /// Whether the key can encrypt, decrypt, rewrap and HMAC.
    pub fn is_symmetric(&self) -> bool {
        matches!(self, KeyAlgorithm::Aes256Gcm)
    }
}

#[allow(dead_code)] // metadata carried for API responses, not read internally
/// A named transit key with multiple versions.
#[derive(Debug, Clone)]
pub struct TransitKey {
    pub name: String,
    /// The key's usable versions, in ascending order. A version that could not
    /// be loaded is missing, so look one up by number, never by position.
    pub versions: Vec<KeyVersion>,
    /// The current (latest) version number. Encryptions always use this version.
    pub current_version: u32,
    pub algorithm: KeyAlgorithm,
    pub created_at: DateTime<Utc>,
}

impl TransitKey {
    /// Returns the raw key material for the current version. Both backends
    /// set `current_version` from a version they hold.
    pub fn current_material(&self) -> &[u8; 32] {
        self.material_for_version(self.current_version)
            .expect("current_version is one of the key's versions")
    }

    /// Returns the raw key material for a specific version, or None if the
    /// key has no usable version of that number.
    pub fn material_for_version(&self, version: u32) -> Option<&[u8; 32]> {
        self.versions
            .iter()
            .find(|kv| kv.version == version)
            .map(|kv| &kv.material)
    }
}

/// What a listing returns: everything about a key except the one thing that
/// must never leave this process. `TransitKey` carries raw material, so it is
/// not a type that can be handed to a serialiser by mistake; this is.
#[derive(Debug, Clone)]
pub struct TransitKeySummary {
    pub name: String,
    pub current_version: u32,
    pub algorithm: KeyAlgorithm,
    pub created_at: DateTime<Utc>,
}

impl From<&TransitKey> for TransitKeySummary {
    fn from(key: &TransitKey) -> Self {
        Self {
            name: key.name.clone(),
            current_version: key.current_version,
            algorithm: key.algorithm,
            created_at: key.created_at,
        }
    }
}

// ---------------------------------------------------------------------------
// Backend trait
// ---------------------------------------------------------------------------

/// Abstraction over transit key storage backends.
///
/// Implementing this trait allows the HTTP handlers to remain agnostic of
/// whether keys are kept purely in memory or persisted to PostgreSQL.
/// All methods mirror the original free-standing functions so that handler
/// code requires only a one-line change.
#[async_trait]
pub trait TransitKeyStoreBackend: Send + Sync {
    /// Create a new named key for the given tenant.
    ///
    /// Returns `VaultError::ValidationError` if the key already exists.
    async fn create_key(
        &self,
        tenant_id: &str,
        key_name: &str,
        algorithm: KeyAlgorithm,
    ) -> Result<(), VaultError>;

    /// Retrieve a transit key by tenant and name.
    ///
    /// Returns a clone so callers hold no references into any internal lock.
    async fn get_key(&self, tenant_id: &str, key_name: &str) -> Result<TransitKey, VaultError>;

    /// Rotate a key by appending a new version and returning the new version number.
    ///
    /// Old versions are retained so that existing ciphertexts can still be
    /// decrypted until a rewrap pass has been completed.
    async fn rotate_key(&self, tenant_id: &str, key_name: &str) -> Result<u32, VaultError>;

    /// Every key belonging to `tenant_id`, name-ordered.
    ///
    /// Scoped to one tenant at the store layer rather than filtered by the
    /// caller: a listing that returned every tenant's key names and left the
    /// handler to trim it is one forgotten filter away from being a
    /// cross-tenant disclosure.
    async fn list_keys(&self, tenant_id: &str) -> Result<Vec<TransitKeySummary>, VaultError>;
}

// ---------------------------------------------------------------------------
// In-memory implementation
// ---------------------------------------------------------------------------

/// Pure in-memory implementation of `TransitKeyStoreBackend`.
///
/// State is not persisted; all keys are lost when the process exits.  This
/// backend is suitable for development, CI, and integration tests where a
/// running PostgreSQL instance is not available.
pub struct InMemoryTransitKeyStore {
    store: SharedKeyStore,
}

impl InMemoryTransitKeyStore {
    /// Create a new, empty in-memory key store.
    pub fn new() -> Self {
        Self {
            store: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Default for InMemoryTransitKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TransitKeyStoreBackend for InMemoryTransitKeyStore {
    async fn create_key(
        &self,
        tenant_id: &str,
        key_name: &str,
        algorithm: KeyAlgorithm,
    ) -> Result<(), VaultError> {
        create_key(&self.store, tenant_id, key_name, algorithm).await
    }

    async fn get_key(&self, tenant_id: &str, key_name: &str) -> Result<TransitKey, VaultError> {
        get_key(&self.store, tenant_id, key_name).await
    }

    async fn rotate_key(&self, tenant_id: &str, key_name: &str) -> Result<u32, VaultError> {
        rotate_key(&self.store, tenant_id, key_name).await
    }

    async fn list_keys(&self, tenant_id: &str) -> Result<Vec<TransitKeySummary>, VaultError> {
        list_keys(&self.store, tenant_id).await
    }
}

// ---------------------------------------------------------------------------
// Convenience constructor (kept for backward-compat with main.rs during
// migration; prefer InMemoryTransitKeyStore::new() directly)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Private helper implementations used by InMemoryTransitKeyStore
// ---------------------------------------------------------------------------

/// Create a new named key for the given tenant inside a `SharedKeyStore`.
///
/// Returns `VaultError::ValidationError` if a key with that name already exists
/// for the tenant.
async fn create_key(
    store: &SharedKeyStore,
    tenant_id: &str,
    key_name: &str,
    algorithm: KeyAlgorithm,
) -> Result<(), VaultError> {
    let mut guard = store.write().await;
    let map_key = (tenant_id.to_string(), key_name.to_string());

    if guard.contains_key(&map_key) {
        return Err(VaultError::ValidationError {
            field: "key_name".into(),
            reason: format!(
                "key '{}' already exists for tenant '{}'",
                key_name, tenant_id
            ),
        });
    }

    let initial_version = KeyVersion {
        version: 1,
        material: generate_key_material(),
    };

    let transit_key = TransitKey {
        name: key_name.to_string(),
        versions: vec![initial_version],
        current_version: 1,
        algorithm,
        created_at: Utc::now(),
    };

    guard.insert(map_key, transit_key);
    Ok(())
}

/// Every key held for `tenant_id`, ordered by name.
///
/// The in-memory backend's listing: the map holds every key.
async fn list_keys(
    store: &SharedKeyStore,
    tenant_id: &str,
) -> Result<Vec<TransitKeySummary>, VaultError> {
    let guard = store.read().await;
    let mut keys: Vec<TransitKeySummary> = guard
        .iter()
        .filter(|((owner, _), _)| owner == tenant_id)
        .map(|(_, key)| TransitKeySummary::from(key))
        .collect();
    keys.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(keys)
}

/// Look up an existing transit key by tenant + name.
///
/// Returns a clone of the key so callers hold no references into the lock.
async fn get_key(
    store: &SharedKeyStore,
    tenant_id: &str,
    key_name: &str,
) -> Result<TransitKey, VaultError> {
    let guard = store.read().await;
    guard
        .get(&(tenant_id.to_string(), key_name.to_string()))
        .cloned()
        .ok_or_else(|| VaultError::KeyNotFound {
            key_id: format!("{}/{}", tenant_id, key_name),
        })
}

/// Rotate a transit key by appending a new version and updating `current_version`.
///
/// Old versions are retained so that existing ciphertexts can still be decrypted.
async fn rotate_key(
    store: &SharedKeyStore,
    tenant_id: &str,
    key_name: &str,
) -> Result<u32, VaultError> {
    let mut guard = store.write().await;
    let map_key = (tenant_id.to_string(), key_name.to_string());

    let key = guard
        .get_mut(&map_key)
        .ok_or_else(|| VaultError::KeyNotFound {
            key_id: format!("{}/{}", tenant_id, key_name),
        })?;

    let new_version = key.current_version + 1;
    key.versions.push(KeyVersion {
        version: new_version,
        material: generate_key_material(),
    });
    key.current_version = new_version;

    Ok(new_version)
}

/// Generate a fresh 32-byte random key using the OS CSPRNG via `ring`.
///
/// Serves both algorithms: 32 uniformly random bytes are a valid AES-256 key
/// and a valid Ed25519 seed.
pub(crate) fn generate_key_material() -> [u8; 32] {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut key = [0u8; 32];
    // ring's SystemRandom only fails if the OS RNG is broken; panic is appropriate.
    rng.fill(&mut key).expect("OS RNG must be available");
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version that could not be loaded leaves a gap (Postgres skips a row
    /// it cannot unwrap, and a rotation numbers past it). Versions are found
    /// by number: the gap is missing, not served by a neighbour's material.
    #[test]
    fn versions_are_found_by_number_across_a_gap() {
        let key = TransitKey {
            name: "k".into(),
            versions: vec![
                KeyVersion {
                    version: 1,
                    material: [1; 32],
                },
                KeyVersion {
                    version: 3,
                    material: [3; 32],
                },
            ],
            current_version: 3,
            algorithm: KeyAlgorithm::Aes256Gcm,
            created_at: Utc::now(),
        };
        assert_eq!(key.current_material(), &[3; 32]);
        assert_eq!(key.material_for_version(1), Some(&[1; 32]));
        assert_eq!(key.material_for_version(2), None);
        assert_eq!(key.material_for_version(4), None);
    }

    /// A listing must never reach past the tenant it was asked for.
    ///
    /// The filter is one line, which is exactly why it is worth pinning: drop
    /// it and every tenant learns every other tenant's key names, with nothing
    /// in the type system to notice.
    #[tokio::test]
    async fn list_keys_is_scoped_to_one_tenant() {
        let store = InMemoryTransitKeyStore::new();
        store
            .create_key("tenant-a", "billing", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        store
            .create_key("tenant-a", "apollo", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        store
            .create_key("tenant-b", "secret-project", KeyAlgorithm::Ed25519)
            .await
            .unwrap();

        let names: Vec<String> = store
            .list_keys("tenant-a")
            .await
            .unwrap()
            .into_iter()
            .map(|k| k.name)
            .collect();

        // Sorted, and tenant-b's key is absent.
        assert_eq!(names, vec!["apollo".to_string(), "billing".to_string()]);

        assert_eq!(store.list_keys("tenant-c").await.unwrap().len(), 0);
    }

    /// Rotation must be visible in the listing — a stale `latest_version` sends
    /// an operator rewrapping against a version that is no longer current.
    #[tokio::test]
    async fn list_keys_reports_the_current_version() {
        let store = InMemoryTransitKeyStore::new();
        store
            .create_key("tenant-a", "billing", KeyAlgorithm::Aes256Gcm)
            .await
            .unwrap();
        store.rotate_key("tenant-a", "billing").await.unwrap();

        let keys = store.list_keys("tenant-a").await.unwrap();
        assert_eq!(keys[0].current_version, 2);
    }

    /// The algorithm is fixed at creation and survives rotation; parsing
    /// accepts both our spelling and HashiCorp Vault's.
    #[tokio::test]
    async fn algorithm_is_kept_across_rotation() {
        let store = InMemoryTransitKeyStore::new();
        store
            .create_key("tenant-a", "idp", KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        store.rotate_key("tenant-a", "idp").await.unwrap();
        let key = store.get_key("tenant-a", "idp").await.unwrap();
        assert_eq!(key.algorithm, KeyAlgorithm::Ed25519);
        assert_eq!(key.current_version, 2);
        assert!(!key.algorithm.is_symmetric());

        assert_eq!(KeyAlgorithm::parse("ED25519"), Some(KeyAlgorithm::Ed25519));
        assert_eq!(
            KeyAlgorithm::parse("aes256-gcm96"),
            Some(KeyAlgorithm::Aes256Gcm)
        );
        assert_eq!(KeyAlgorithm::parse("rsa-2048"), None);
    }
}
