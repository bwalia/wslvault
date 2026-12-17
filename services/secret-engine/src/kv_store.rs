//! In-memory KV store backend for the secret engine.
//!
//! All secret data is stored encrypted (ciphertext only). Plaintext values
//! are never persisted in this struct. The store supports:
//! - Multi-version storage per (tenant_id, path) key
//! - CAS (check-and-set) writes to prevent concurrent overwrites
//! - Configurable max_versions pruning of old versions
//! - Soft delete (marks version deleted without erasing ciphertext)
//! - Hard destroy (zeroes ciphertext and marks version permanently destroyed)

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;
use uuid::Uuid;
use wslvault_core::types::secret::{SecretMetadata, VersionStatus};
use wslvault_core::VaultError;
use wslvault_storage::secret_store::ListedSecret;

/// Version metadata without ciphertext — safe to return to admin callers.
#[derive(Debug, Clone)]
pub struct VersionMeta {
    pub version: u32,
    pub status: VersionStatus,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub deprecated_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub destroyed: bool,
}

/// Rotation record returned from the active-rotation query.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Two-phase rotation is exposed on the Postgres backend only.
pub struct RotationInfo {
    pub rotation_id: String,
    pub secret_id: String,
    pub path: String,
    pub old_version: u32,
    pub new_version: u32,
    pub status: String,
    pub initiated_by: String,
    pub confirmed_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub confirmed_at: Option<DateTime<Utc>>,
    pub grace_ends_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

/// Abstraction over secret storage so the engine can run against
/// in-memory (tests/dev) or PostgreSQL (production) backends.
///
/// Both `KvStore` (in-memory) and `PgSecretBackend` (PostgreSQL) implement
/// this trait, allowing `server.rs` to select the backend at startup based
/// on whether a `DATABASE_URL` environment variable is present.
#[async_trait]
pub trait SecretStoreBackend: Send + Sync + std::fmt::Debug {
    /// Read a secret version. If `version` is `None`, returns the current live
    /// version. A destroyed or soft-deleted version is refused:
    /// see `secret_store::check_readable`.
    async fn get(
        &self,
        tenant_id: &str,
        path: &str,
        version: Option<u32>,
    ) -> Result<VersionEntry, VaultError>;

    /// Write a new secret version, optionally enforcing CAS optimistic locking.
    async fn put(
        &self,
        tenant_id: &str,
        path: &str,
        ciphertext: String,
        dek_id: String,
        cas: Option<u32>,
        custom_metadata: HashMap<String, String>,
        max_versions: Option<u32>,
    ) -> Result<(String, u32), VaultError>;

    /// Mark specific secret versions as deleted without erasing their ciphertext.
    async fn soft_delete(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError>;

    /// Permanently destroy specific secret versions, zeroing their ciphertext.
    async fn destroy(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError>;

    /// List the secrets under a given prefix within a tenant, with their
    /// environment and tags, in one read.
    ///
    /// A failure is an error, never an empty list: "no secrets" during an
    /// outage reads as an empty tenant.
    async fn list(&self, tenant_id: &str, prefix: &str) -> Result<Vec<ListedSecret>, VaultError>;

    /// Retrieve metadata for a secret path without reading any version data.
    async fn get_metadata(&self, tenant_id: &str, path: &str) -> Result<SecretEntry, VaultError>;

    /// Initiate a two-phase rotation: create a pending new version and return
    /// (rotation_id, new_version).
    async fn initiate_rotation(
        &self,
        tenant_id: &str,
        path: &str,
        ciphertext: String,
        dek_id: String,
        initiated_by: &str,
        webhook_url: Option<&str>,
        timeout_secs: Option<i32>,
    ) -> Result<(String, u32), VaultError>;

    /// Confirm a pending rotation by rotation_id. Returns (old_version, new_version,
    /// grace_ends_at).
    ///
    /// `tenant_id` is required even though a rotation id is globally unique:
    /// without it the backend has no way to check that the rotation belongs to
    /// the caller, and confirming another tenant's rotation was possible.
    async fn confirm_rotation(
        &self,
        tenant_id: &str,
        path: &str,
        rotation_id: &str,
        confirmed_by: &str,
    ) -> Result<(u32, u32, chrono::DateTime<chrono::Utc>), VaultError>;

    /// What a rollback to `target_version` writes again, read in one scope:
    /// that version, and the current version a write's CAS names, so a write
    /// landing before the rollback's is not silently replaced. A destroyed or
    /// soft-deleted version is refused as a read of it is; a rotation's
    /// candidate is `SecretNotFound`.
    async fn rollback_source(
        &self,
        tenant_id: &str,
        path: &str,
        target_version: u32,
    ) -> Result<(VersionEntry, u32), VaultError>;

    /// List all version metadata for a secret path (no ciphertext).
    async fn list_versions(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<Vec<VersionMeta>, VaultError>;

    /// Return the active rotation record for a path, if any.
    #[allow(dead_code)]
    async fn get_active_rotation(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<Option<RotationInfo>, VaultError>;

    /// A secret's metadata, which carries its rotation schedule. Postgres
    /// only, as rotations are: the lease-manager's sweep reads it there.
    async fn rotation_schedule(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<SecretMetadata, VaultError>;

    /// Set (`Some((interval_secs, webhook_url))`) or clear (`None`) a secret's
    /// rotation schedule, and return its metadata as it then is.
    async fn set_rotation_schedule(
        &self,
        tenant_id: &str,
        path: &str,
        schedule: Option<(i32, &str)>,
    ) -> Result<SecretMetadata, VaultError>;
}

/// Default maximum number of versions retained per secret when not specified by the caller.
const DEFAULT_MAX_VERSIONS: u32 = 10;

/// Composite key that scopes every secret to a specific tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretKey {
    pub tenant_id: String,
    pub path: String,
}

/// A single stored version of a secret.
///
/// The `ciphertext` field contains the encrypted secret data. When a version is
/// destroyed the ciphertext is replaced with an empty string so key material
/// cannot be recovered.
#[derive(Debug, Clone)]
pub struct VersionEntry {
    /// Monotonically increasing version number starting at 1.
    pub version: u32,
    /// base64-encoded ciphertext produced by the crypto-service.
    pub ciphertext: String,
    /// DEK ID returned by the crypto-service at write time, for key rotation tracking.
    pub dek_id: String,
    pub created_at: DateTime<Utc>,
    /// Set when the version is soft-deleted; ciphertext is retained.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Set when the version is permanently destroyed; ciphertext is zeroed.
    pub destroyed: bool,
    pub custom_metadata: HashMap<String, String>,
}

#[allow(dead_code)] // wire/DTO type: fields exist for serde and validation, not direct reads
/// All state associated with a single secret path.
#[derive(Debug, Clone)]
pub struct SecretEntry {
    /// Stable UUID for this path; does not change across versions.
    pub secret_id: String,
    #[allow(dead_code)]
    pub tenant_id: String,
    pub path: String,
    /// Maximum number of non-destroyed versions to retain.
    pub max_versions: u32,
    /// If true, every write must supply a matching CAS version.
    pub cas_required: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// All versions in ascending order; oldest first.
    pub versions: Vec<VersionEntry>,
    /// SDLC environment (INT / TEST / ACC / PROD).
    pub environment: String,
    /// Category tags.
    pub tags: Vec<String>,
    /// Arbitrary key/value metadata (includes mirrored environment/tags keys).
    pub custom_metadata: HashMap<String, String>,
}

impl SecretEntry {
    /// Return the latest non-destroyed, non-deleted version if one exists.
    pub fn current_version_number(&self) -> u32 {
        self.versions
            .iter()
            .rev()
            .find(|v| !v.destroyed && v.deleted_at.is_none())
            .map(|v| v.version)
            .unwrap_or(0)
    }

    /// Look up a version by number, returning None if it does not exist.
    pub fn get_version(&self, version: u32) -> Option<&VersionEntry> {
        self.versions.iter().find(|v| v.version == version)
    }
}

/// Thread-safe in-memory KV store.
///
/// An `Arc<KvStore>` is shared between the gRPC server, the HTTP server, and any
/// background tasks. All mutation goes through the `RwLock`.
#[derive(Debug, Default)]
pub struct KvStore {
    inner: RwLock<HashMap<SecretKey, SecretEntry>>,
}

impl KvStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(HashMap::new()),
        })
    }

    /// Read a secret version.
    ///
    /// If `version` is `None`, returns the current (latest live) version.
    /// Returns `VaultError::SecretNotFound` if the path does not exist, and
    /// for a version that may not be read: see `secret_store::check_readable`.
    pub async fn get(
        &self,
        tenant_id: &str,
        path: &str,
        version: Option<u32>,
    ) -> Result<VersionEntry, VaultError> {
        let store = self.inner.read().await;
        let key = SecretKey {
            tenant_id: tenant_id.to_string(),
            path: path.to_string(),
        };

        let entry = store.get(&key).ok_or_else(|| VaultError::SecretNotFound {
            path: path.to_string(),
            version,
        })?;

        let target_version = match version {
            Some(v) => v,
            None => entry.current_version_number(),
        };

        if target_version == 0 {
            return Err(VaultError::SecretNotFound {
                path: path.to_string(),
                version: None,
            });
        }

        let ver_entry =
            entry
                .get_version(target_version)
                .ok_or_else(|| VaultError::SecretNotFound {
                    path: path.to_string(),
                    version: Some(target_version),
                })?;

        wslvault_storage::secret_store::check_readable(
            path,
            target_version,
            ver_entry.deleted_at,
            ver_entry.destroyed,
        )?;

        Ok(ver_entry.clone())
    }

    /// Write a new version of a secret.
    ///
    /// When `cas` is `Some(n)` the write succeeds only if the current version
    /// number equals `n`, preventing concurrent overwrites (optimistic locking).
    /// When the path is new and `cas` is `Some(0)`, the write is allowed as the
    /// "create-only" semantic.
    ///
    /// After inserting, versions older than `max_versions` are pruned.
    pub async fn put(
        &self,
        tenant_id: &str,
        path: &str,
        ciphertext: String,
        dek_id: String,
        cas: Option<u32>,
        custom_metadata: HashMap<String, String>,
        max_versions: Option<u32>,
    ) -> Result<(String, u32), VaultError> {
        let mut store = self.inner.write().await;
        let key = SecretKey {
            tenant_id: tenant_id.to_string(),
            path: path.to_string(),
        };
        let now = Utc::now();

        let entry = store.entry(key).or_insert_with(|| SecretEntry {
            secret_id: Uuid::now_v7().to_string(),
            tenant_id: tenant_id.to_string(),
            path: path.to_string(),
            max_versions: max_versions.unwrap_or(DEFAULT_MAX_VERSIONS),
            cas_required: cas.is_some(),
            created_at: now,
            updated_at: now,
            versions: Vec::new(),
            environment: custom_metadata
                .get("environment")
                .cloned()
                .unwrap_or_else(|| "INT".to_string()),
            tags: custom_metadata
                .get("tags")
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            custom_metadata: custom_metadata.clone(),
        });

        // Refresh labels on every write when supplied via reserved metadata keys.
        if let Some(env) = custom_metadata.get("environment") {
            entry.environment = env.clone();
        }
        if let Some(tags) = custom_metadata.get("tags") {
            entry.tags = tags
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect();
        }
        // Same rule as the Postgres store: no metadata keeps what is stored,
        // label keys alone are merged in, anything else replaces it.
        if custom_metadata
            .keys()
            .any(|k| k != "environment" && k != "tags")
        {
            entry.custom_metadata = custom_metadata.clone();
        } else {
            entry.custom_metadata.extend(custom_metadata.clone());
        }

        // Apply max_versions override if provided on this write.
        if let Some(mv) = max_versions {
            entry.max_versions = mv;
        }

        let current = entry.current_version_number();

        // Enforce CAS constraint.
        if let Some(expected) = cas {
            if current != expected {
                return Err(VaultError::CasConflict {
                    expected,
                    actual: current,
                });
            }
        }

        let new_version = current + 1;
        entry.versions.push(VersionEntry {
            version: new_version,
            ciphertext,
            dek_id,
            created_at: now,
            deleted_at: None,
            destroyed: false,
            custom_metadata,
        });
        entry.updated_at = now;

        // Prune oldest live versions when we exceed max_versions.
        let effective_max = entry.max_versions;
        let secret_id = entry.secret_id.clone();

        // Count live (non-destroyed) versions and remove the oldest ones.
        let live_versions: Vec<u32> = entry
            .versions
            .iter()
            .filter(|v| !v.destroyed)
            .map(|v| v.version)
            .collect();

        if live_versions.len() as u32 > effective_max {
            let excess = live_versions.len() as u32 - effective_max;
            let to_remove: std::collections::HashSet<u32> = live_versions
                .iter()
                .take(excess as usize)
                .copied()
                .collect();

            // Remove pruned versions entirely from the list.
            entry.versions.retain(|v| !to_remove.contains(&v.version));
        }

        Ok((secret_id, new_version))
    }

    /// Soft-delete specific versions of a secret.
    ///
    /// Deleted versions are marked with a `deleted_at` timestamp. Their ciphertext
    /// is retained and they can be undeleted (not implemented here but reserved for
    /// future use). Already-deleted or destroyed versions are silently skipped.
    pub async fn soft_delete(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError> {
        let mut store = self.inner.write().await;
        let key = SecretKey {
            tenant_id: tenant_id.to_string(),
            path: path.to_string(),
        };

        let entry = store
            .get_mut(&key)
            .ok_or_else(|| VaultError::SecretNotFound {
                path: path.to_string(),
                version: None,
            })?;

        let now = Utc::now();
        let mut deleted_count: u32 = 0;

        let target_versions: std::collections::HashSet<u32> = if versions.is_empty() {
            // Delete the current live version when no specific versions are given.
            let current = entry.current_version_number();
            if current > 0 {
                std::iter::once(current).collect()
            } else {
                std::collections::HashSet::new()
            }
        } else {
            versions.iter().copied().collect()
        };

        for ver in entry.versions.iter_mut() {
            if target_versions.contains(&ver.version) && !ver.destroyed && ver.deleted_at.is_none()
            {
                ver.deleted_at = Some(now);
                deleted_count += 1;
            }
        }

        Ok(deleted_count)
    }

    /// Permanently destroy specific versions of a secret.
    ///
    /// Destroyed versions have their ciphertext replaced with an empty string.
    /// This operation is irreversible. Already-destroyed versions are silently skipped.
    pub async fn destroy(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError> {
        let mut store = self.inner.write().await;
        let key = SecretKey {
            tenant_id: tenant_id.to_string(),
            path: path.to_string(),
        };

        let entry = store
            .get_mut(&key)
            .ok_or_else(|| VaultError::SecretNotFound {
                path: path.to_string(),
                version: None,
            })?;

        let now = Utc::now();
        let mut destroyed_count: u32 = 0;

        let target_versions: std::collections::HashSet<u32> = if versions.is_empty() {
            // Destroy all non-destroyed versions when no specific versions are given.
            entry
                .versions
                .iter()
                .filter(|v| !v.destroyed)
                .map(|v| v.version)
                .collect()
        } else {
            versions.iter().copied().collect()
        };

        for ver in entry.versions.iter_mut() {
            if target_versions.contains(&ver.version) && !ver.destroyed {
                // Zero out the ciphertext so key material cannot be recovered.
                ver.ciphertext = String::new();
                ver.dek_id = String::new();
                ver.destroyed = true;
                // Mark deleted_at if not already set.
                ver.deleted_at.get_or_insert(now);
                destroyed_count += 1;
            }
        }

        Ok(destroyed_count)
    }

    /// List all secret paths under a given prefix within a tenant.
    ///
    /// Returns only paths that have at least one live (non-destroyed) version.
    /// The prefix should be a normalized path segment, e.g. "prod/database".
    pub async fn list(&self, tenant_id: &str, prefix: &str) -> Vec<ListedSecret> {
        let store = self.inner.read().await;

        store
            .iter()
            .filter(|(k, entry)| {
                k.tenant_id == tenant_id
                    && (prefix.is_empty() || k.path.starts_with(prefix))
                    && entry.versions.iter().any(|v| !v.destroyed)
            })
            .map(|(k, entry)| ListedSecret {
                path: k.path.clone(),
                environment: entry.environment.parse().unwrap_or_default(),
                tags: entry.tags.clone(),
            })
            .collect()
    }

    /// Retrieve the metadata for a secret path without reading any version data.
    pub async fn get_metadata(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<SecretEntry, VaultError> {
        let store = self.inner.read().await;
        let key = SecretKey {
            tenant_id: tenant_id.to_string(),
            path: path.to_string(),
        };

        store
            .get(&key)
            .cloned()
            .ok_or_else(|| VaultError::SecretNotFound {
                path: path.to_string(),
                version: None,
            })
    }
}

/// Implement `SecretStoreBackend` for the in-memory `KvStore` by delegating
/// each method to the existing inherent impl.
///
/// Lifecycle methods (rotate/confirm/rollback) are not supported by the
/// in-memory backend — they return `UnsupportedOperation`. The in-memory
/// backend is only used for dev/test environments where the full PostgreSQL
/// rotation workflow is not required.
#[async_trait]
impl SecretStoreBackend for KvStore {
    async fn get(
        &self,
        tenant_id: &str,
        path: &str,
        version: Option<u32>,
    ) -> Result<VersionEntry, VaultError> {
        self.get(tenant_id, path, version).await
    }

    async fn put(
        &self,
        tenant_id: &str,
        path: &str,
        ciphertext: String,
        dek_id: String,
        cas: Option<u32>,
        custom_metadata: HashMap<String, String>,
        max_versions: Option<u32>,
    ) -> Result<(String, u32), VaultError> {
        self.put(
            tenant_id,
            path,
            ciphertext,
            dek_id,
            cas,
            custom_metadata,
            max_versions,
        )
        .await
    }

    async fn soft_delete(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError> {
        self.soft_delete(tenant_id, path, versions).await
    }

    async fn destroy(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError> {
        self.destroy(tenant_id, path, versions).await
    }

    async fn list(&self, tenant_id: &str, prefix: &str) -> Result<Vec<ListedSecret>, VaultError> {
        Ok(self.list(tenant_id, prefix).await)
    }

    async fn get_metadata(&self, tenant_id: &str, path: &str) -> Result<SecretEntry, VaultError> {
        self.get_metadata(tenant_id, path).await
    }

    async fn initiate_rotation(
        &self,
        _tenant_id: &str,
        _path: &str,
        _ciphertext: String,
        _dek_id: String,
        _initiated_by: &str,
        _webhook_url: Option<&str>,
        _timeout_secs: Option<i32>,
    ) -> Result<(String, u32), VaultError> {
        Err(VaultError::UnsupportedOperation {
            engine_type: "kv_memory".into(),
            operation: "initiate_rotation".into(),
        })
    }

    async fn confirm_rotation(
        &self,
        _tenant_id: &str,
        _path: &str,
        _rotation_id: &str,
        _confirmed_by: &str,
    ) -> Result<(u32, u32, chrono::DateTime<chrono::Utc>), VaultError> {
        Err(VaultError::UnsupportedOperation {
            engine_type: "kv_memory".into(),
            operation: "confirm_rotation".into(),
        })
    }

    async fn rollback_source(
        &self,
        _tenant_id: &str,
        _path: &str,
        _target_version: u32,
    ) -> Result<(VersionEntry, u32), VaultError> {
        Err(VaultError::UnsupportedOperation {
            engine_type: "kv_memory".into(),
            operation: "rollback".into(),
        })
    }

    async fn list_versions(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<Vec<VersionMeta>, VaultError> {
        let entry = self.get_metadata(tenant_id, path).await?;
        Ok(entry
            .versions
            .into_iter()
            .map(|v| VersionMeta {
                version: v.version,
                status: VersionStatus::Active,
                created_by: None,
                created_at: v.created_at,
                deleted_at: v.deleted_at,
                deprecated_at: None,
                revoked_at: None,
                destroyed: v.destroyed,
            })
            .collect())
    }

    async fn get_active_rotation(
        &self,
        _tenant_id: &str,
        _path: &str,
    ) -> Result<Option<RotationInfo>, VaultError> {
        Ok(None)
    }

    async fn rotation_schedule(
        &self,
        _tenant_id: &str,
        _path: &str,
    ) -> Result<SecretMetadata, VaultError> {
        Err(VaultError::UnsupportedOperation {
            engine_type: "kv_memory".into(),
            operation: "rotation_schedule".into(),
        })
    }

    async fn set_rotation_schedule(
        &self,
        _tenant_id: &str,
        _path: &str,
        _schedule: Option<(i32, &str)>,
    ) -> Result<SecretMetadata, VaultError> {
        Err(VaultError::UnsupportedOperation {
            engine_type: "kv_memory".into(),
            operation: "set_rotation_schedule".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn make_store() -> Arc<KvStore> {
        KvStore::new()
    }

    #[tokio::test]
    async fn put_persists_environment_and_tags_in_metadata() {
        let store = make_store().await;
        let mut meta = HashMap::new();
        meta.insert("environment".into(), "TEST".into());
        meta.insert("tags".into(), "database,api-key".into());
        meta.insert("owner".into(), "billing".into());
        store
            .put(
                "t1",
                "app/db",
                "cipher".into(),
                "dek".into(),
                None,
                meta,
                None,
            )
            .await
            .unwrap();

        let entry = store.get_metadata("t1", "app/db").await.unwrap();
        assert_eq!(entry.environment, "TEST");
        assert_eq!(
            entry.tags,
            vec!["database".to_string(), "api-key".to_string()]
        );
        assert_eq!(entry.custom_metadata.get("environment").unwrap(), "TEST");
        assert_eq!(entry.custom_metadata.get("owner").unwrap(), "billing");

        let ver = store.get("t1", "app/db", None).await.unwrap();
        assert_eq!(ver.custom_metadata.get("environment").unwrap(), "TEST");
        assert_eq!(ver.custom_metadata.get("tags").unwrap(), "database,api-key");
    }

    /// A write that names no labels keeps them, and one that names only the
    /// environment keeps the tags and the custom metadata.
    #[tokio::test]
    async fn a_write_keeps_what_it_does_not_name() {
        let store = make_store().await;
        let labelled: HashMap<String, String> = [
            ("environment", "TEST"),
            ("tags", "database"),
            ("owner", "billing"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        store
            .put(
                "t1",
                "app/db",
                "c1".into(),
                "d".into(),
                None,
                labelled,
                None,
            )
            .await
            .unwrap();

        store
            .put(
                "t1",
                "app/db",
                "c2".into(),
                "d".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();
        let entry = store.get_metadata("t1", "app/db").await.unwrap();
        assert_eq!(entry.environment, "TEST");
        assert_eq!(entry.tags, vec!["database".to_string()]);
        assert_eq!(entry.custom_metadata.get("owner").unwrap(), "billing");

        let env_only = HashMap::from([("environment".to_string(), "ACC".to_string())]);
        store
            .put(
                "t1",
                "app/db",
                "c3".into(),
                "d".into(),
                None,
                env_only,
                None,
            )
            .await
            .unwrap();
        let entry = store.get_metadata("t1", "app/db").await.unwrap();
        assert_eq!(entry.environment, "ACC");
        assert_eq!(entry.tags, vec!["database".to_string()]);
        assert_eq!(entry.custom_metadata.get("owner").unwrap(), "billing");
        assert_eq!(entry.custom_metadata.get("environment").unwrap(), "ACC");
    }

    #[tokio::test]
    async fn put_and_get_basic() {
        let store = make_store().await;
        let (_, version) = store
            .put(
                "t1",
                "prod/db/pass",
                "cipher1".into(),
                "dek1".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(version, 1);

        let ver = store.get("t1", "prod/db/pass", None).await.unwrap();
        assert_eq!(ver.version, 1);
        assert_eq!(ver.ciphertext, "cipher1");
    }

    #[tokio::test]
    async fn cas_conflict_is_detected() {
        let store = make_store().await;
        store
            .put(
                "t1",
                "p",
                "c1".into(),
                "d1".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();

        // CAS expects version 0 (not found or create-only), but current is 1.
        let result = store
            .put(
                "t1",
                "p",
                "c2".into(),
                "d2".into(),
                Some(0),
                HashMap::new(),
                None,
            )
            .await;
        assert!(matches!(result, Err(VaultError::CasConflict { .. })));
    }

    #[tokio::test]
    async fn soft_delete_marks_version() {
        let store = make_store().await;
        store
            .put(
                "t1",
                "p",
                "c".into(),
                "d".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();

        let deleted = store.soft_delete("t1", "p", &[1]).await.unwrap();
        assert_eq!(deleted, 1);

        // The version is now deleted; latest live version should be 0.
        let meta = store.get_metadata("t1", "p").await.unwrap();
        assert_eq!(meta.current_version_number(), 0);
    }

    #[tokio::test]
    async fn destroy_zeroes_ciphertext() {
        let store = make_store().await;
        store
            .put(
                "t1",
                "p",
                "secret".into(),
                "dek".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();

        store.destroy("t1", "p", &[1]).await.unwrap();

        let result = store.get("t1", "p", Some(1)).await;
        assert!(matches!(result, Err(VaultError::VersionDestroyed { .. })));
    }
}
