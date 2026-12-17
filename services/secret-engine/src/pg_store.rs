//! PostgreSQL-backed secret store using the `wslvault-storage` crate.
//!
//! `PgSecretBackend` implements `SecretStoreBackend` by delegating every
//! operation to the free-standing async functions in
//! `wslvault_storage::secret_store`.  It is selected at startup when the
//! `DATABASE_URL` environment variable is present; the in-memory `KvStore`
//! is used as a fallback for development and testing environments where no
//! database is available.

use std::collections::HashMap;

use async_trait::async_trait;
use wslvault_core::types::secret::{
    SecretEngine, SecretEnvironment, SecretMetadata, VersionStatus,
};
use wslvault_core::types::tenant::TenantId;
use wslvault_core::VaultError;
use wslvault_storage::pool::DbPool;
use wslvault_storage::secret_store;

use wslvault_storage::quota_store;

use crate::kv_store::{RotationInfo, SecretEntry, SecretStoreBackend, VersionEntry, VersionMeta};

/// Resolve the caller's `versions` argument for a soft delete.
///
/// An empty slice means "the current live version", matching KV v2 semantics
/// and the in-memory [`crate::kv_store::KvStore`] backend.
///
/// This *must* be resolved to concrete version numbers before reaching SQL.
/// The stored function filters with `version = ANY($2)`, and `= ANY('{}')` is
/// false for every row — so forwarding an empty array updates nothing, returns
/// a row count of 0, and the handler answers `200 {"count":0}`. The caller sees
/// a success and the secret is still there. Returning an empty vec here means
/// "nothing to do"; it never means "everything".
fn resolve_soft_delete_targets(requested: &[u32], current_version: u32) -> Vec<u32> {
    if !requested.is_empty() {
        return requested.to_vec();
    }
    // current_version is 0 only when a metadata row exists with no live version.
    if current_version == 0 {
        return Vec::new();
    }
    vec![current_version]
}

/// Resolve the caller's `versions` argument for a destroy.
///
/// An empty slice means "every version not already destroyed", matching the
/// in-memory backend. `live_versions` is consulted only in that case. See
/// [`resolve_soft_delete_targets`] for why the empty case cannot reach SQL.
fn resolve_destroy_targets(requested: &[u32], live_versions: &[u32]) -> Vec<u32> {
    if !requested.is_empty() {
        return requested.to_vec();
    }
    live_versions.to_vec()
}

/// PostgreSQL-backed secret store.
///
/// Each method parses the caller-supplied `tenant_id` string into the
/// strongly-typed `TenantId` newtype and then delegates to the corresponding
/// `wslvault_storage::secret_store` function.  The `DbPool` is `Clone` so
/// `PgSecretBackend` can be cheaply wrapped in an `Arc` and shared across
/// the gRPC and HTTP servers.
#[derive(Debug, Clone)]
pub struct PgSecretBackend {
    pool: DbPool,
    /// Region identifier for tagging replication events. Loaded from `REGION_ID` env.
    region_id: String,
}

impl PgSecretBackend {
    /// Create a new backend from an existing connection pool.
    pub fn new(pool: DbPool) -> Self {
        let region_id = std::env::var("REGION_ID").unwrap_or_else(|_| "default".to_string());
        Self { pool, region_id }
    }

    /// Write a replication event to the outbox, in the write's own transaction.
    ///
    /// It commits or rolls back with the write, so a write is never left
    /// unannounced, and peers never see the event before the write commits:
    /// the outbox serves only events from finished transactions (044). The
    /// event's created_at is the transaction's start, the same now() the
    /// write stamped on the row, so peers order it by the row's own time.
    async fn emit_replication_event(
        &self,
        conn: &mut sqlx::PgConnection,
        event_type: &str,
        payload: serde_json::Value,
    ) -> Result<(), VaultError> {
        sqlx::query(
            r#"
            INSERT INTO system.replication_events (event_type, source_region, payload)
            VALUES ($1, $2, $3)
            "#,
        )
        .bind(event_type)
        .bind(&self.region_id)
        .bind(payload)
        .execute(conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("replication event write failed: {}", e),
        })?;

        Ok(())
    }

    /// Announce a secret's current value, in the write's own transaction.
    ///
    /// Built from the row as written: `updated_at` is when the write took the
    /// row's lock (046), which peers order writes by.
    ///
    /// `version_id` is the version's id, which peers give their copy: deletes
    /// and destroys name versions by it. The version is marked `id_shared`
    /// (056) here, in the same statement: nothing else sets it, so a version
    /// written by a pod that predates 056's code, which announces no id,
    /// stays legacy. Only a version that has just become
    /// current is announced, once: a peer that already holds the id takes the
    /// event as delivered again and skips it, so announcing a version a second
    /// time (to carry new labels, say) would change nothing there.
    ///
    /// `custom_metadata` is the write's own, which sets the secret's labels
    /// (048): peers apply it as this write did. None from a confirmed
    /// rotation, which sets no labels, so peers keep theirs. Not the
    /// row's labels: a write that sets none would carry this region's over
    /// the ones a peer was given.
    async fn announce_current(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: &TenantId,
        path: &str,
        custom_metadata: Option<&HashMap<String, String>>,
    ) -> Result<(), VaultError> {
        sqlx::query(
            r#"
            WITH v AS (
                UPDATE shared.secret_versions v SET id_shared = true
                FROM shared.secrets s
                WHERE v.secret_id = s.id AND v.version = s.current_version
                  AND s.tenant_id = $2 AND s.path = $3
                RETURNING s.tenant_id, s.path, v.id, v.ciphertext, v.dek_id, s.updated_at
            )
            INSERT INTO system.replication_events (event_type, source_region, payload)
            SELECT 'secret_upsert', $1, jsonb_build_object(
                       'tenant_id',       v.tenant_id,
                       'path',            v.path,
                       'version_id',      v.id,
                       'ciphertext',      v.ciphertext,
                       'dek_id',          v.dek_id,
                       'updated_at',      v.updated_at,
                       'custom_metadata', $4::jsonb)
            FROM v
            "#,
        )
        .bind(&self.region_id)
        .bind(tenant_id.as_uuid())
        .bind(path)
        .bind(custom_metadata.map(|m| serde_json::json!(m)))
        .execute(conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("replication event write failed: {}", e),
        })?;
        Ok(())
    }

    /// Parse a raw tenant-id string into the `TenantId` newtype, returning a
    /// structured validation error on failure instead of a generic string error.
    fn parse_tenant_id(tenant_id: &str) -> Result<TenantId, VaultError> {
        tenant_id.parse().map_err(|_| VaultError::ValidationError {
            field: "tenant_id".into(),
            reason: format!("'{}' is not a valid UUID", tenant_id),
        })
    }
}

/// The version stubs `get_metadata` returns, in ascending order:
/// `current_version_number()` scans in reverse and takes the first live hit.
///
/// A pending version is a rotation's candidate, not a version of the secret.
/// Listed, it became `current_version`, and a CAS write sending that number was
/// refused for as long as the rotation lasted, and after: the CAS check runs
/// before an expired rotation is settled.
fn metadata_stubs(history: Vec<wslvault_core::types::secret::VersionMeta>) -> Vec<VersionEntry> {
    let mut versions: Vec<VersionEntry> = history
        .into_iter()
        .filter(|v| v.status != VersionStatus::Pending)
        .map(|v| VersionEntry {
            version: v.version,
            ciphertext: String::new(),
            dek_id: String::new(),
            created_at: v.created_at,
            deleted_at: v.deleted_at,
            destroyed: v.destroyed,
            custom_metadata: HashMap::new(),
        })
        .collect();
    versions.sort_by_key(|v| v.version);
    versions
}

#[async_trait]
impl SecretStoreBackend for PgSecretBackend {
    /// Read a secret version from PostgreSQL.
    ///
    /// When `version` is `None`, resolves the latest version that is neither
    /// soft-deleted nor destroyed — mirroring `SecretEntry::current_version_number()`
    /// in the in-memory backend.
    ///
    /// It deliberately does NOT use `meta.current_version`. That column is a
    /// write pointer that `vault_soft_delete_versions` never moves back, so it
    /// keeps naming a version after that version has been deleted. Reading
    /// through it returned the plaintext of a secret the caller had just
    /// deleted — the delete appeared to do nothing.
    ///
    /// An explicitly requested `Some(version)` is returned even when
    /// soft-deleted (only `destroyed` is an error), matching the in-memory
    /// backend and leaving room for undelete.
    async fn get(
        &self,
        tenant_id: &str,
        path: &str,
        version: Option<u32>,
    ) -> Result<VersionEntry, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        // One scope for all three queries. Besides setting the tenant that RLS
        // resolves against, it makes the metadata read, the version resolution
        // and the version fetch a consistent snapshot — previously a concurrent
        // delete between the second and third query could return a version the
        // second had just certified as live.
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;

        let target_version = match version {
            Some(v) => v,
            None => secret_store::latest_live_version(scope.conn(), &meta.id).await?,
        };

        if target_version == 0 {
            // Every version is deleted or destroyed — the secret reads as absent.
            return Err(VaultError::SecretNotFound {
                path: path.to_string(),
                version: None,
            });
        }

        let sv = secret_store::get_secret_version(scope.conn(), &meta.id, target_version).await?;
        scope.commit().await?;

        Ok(VersionEntry {
            version: sv.version,
            ciphertext: sv.ciphertext,
            dek_id: sv.dek_id,
            created_at: sv.created_at,
            deleted_at: sv.deleted_at,
            destroyed: sv.destroyed,
            custom_metadata: sv.custom_metadata,
        })
    }

    /// Write a new secret version to PostgreSQL via the atomic upsert function.
    ///
    /// Before writing, an advisory quota check is performed against
    /// `shared.tenant_quotas` to reject obviously over-quota writes early.
    /// The `max_versions` argument defaults to 10 when not provided.  The
    /// `cas_required` flag on the secret row is set to `true` whenever a
    /// check-and-set version is supplied by the caller.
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
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;

        // Advisory quota check — reject writes that would exceed tenant limits.
        // Inside the scope: shared.tenant_quotas is row-level secured and a
        // missing row means "allow", so an unscoped check would pass everything.
        if let Err(e) =
            quota_store::check_write_quota(scope.conn(), *tid.as_uuid(), ciphertext.len()).await
        {
            return Err(VaultError::QuotaExceeded {
                reason: e.to_string(),
            });
        }

        let (environment, tags): (Option<SecretEnvironment>, Option<Vec<String>>) =
            secret_store::labels_from_metadata(&custom_metadata);

        let (secret_id, version) = secret_store::upsert_secret_version(
            scope.conn(),
            &tid,
            path,
            &SecretEngine::KvV2,
            &ciphertext,
            &dek_id,
            cas,
            max_versions.unwrap_or(10),
            // Treat the presence of a CAS version as requiring CAS on the row.
            cas.is_some(),
            &custom_metadata,
            environment,
            tags.as_deref(),
        )
        .await?;

        self.announce_current(scope.conn(), &tid, path, Some(&custom_metadata))
            .await?;
        scope.commit().await?;

        Ok((secret_id.to_string(), version))
    }

    /// Soft-delete specific versions in PostgreSQL.
    ///
    /// Requires fetching the stable `secret_id` first because the storage
    /// layer operates on `SecretId`, not on `(tenant_id, path)` pairs.
    ///
    /// An empty `versions` slice means "delete the current live version" — see
    /// [`resolve_soft_delete_targets`] for why that must be resolved here.
    async fn soft_delete(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        // Before choosing versions: see lock_secret.
        secret_store::lock_secret(scope.conn(), &tid, path).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;

        let targets = resolve_soft_delete_targets(versions, meta.current_version);
        if targets.is_empty() {
            return Ok(0);
        }

        let refs = secret_store::version_refs(scope.conn(), &meta.id, &targets).await?;
        let deleted = secret_store::soft_delete_versions(scope.conn(), &meta.id, &targets).await?;
        // The canonical id, as secret_upsert carries it: peers order one
        // secret's events by the tenant id and path they name. Peers act on
        // `version_refs`; `versions`, this region's numbers, is for agents
        // that predate them.
        let payload = serde_json::json!({
            "tenant_id": tid.to_string(),
            "path": path,
            "versions": targets,
            "version_refs": refs,
        });
        self.emit_replication_event(scope.conn(), "secret_delete", payload)
            .await?;
        scope.commit().await?;
        Ok(deleted)
    }

    /// Permanently destroy specific versions in PostgreSQL.
    ///
    /// This operation is irreversible: the storage layer zeroes the ciphertext
    /// column and sets `destroyed = true`.
    ///
    /// An empty `versions` slice means "destroy every version that is not
    /// already destroyed" — see [`resolve_destroy_targets`].
    async fn destroy(
        &self,
        tenant_id: &str,
        path: &str,
        versions: &[u32],
    ) -> Result<u32, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        // Before choosing versions: see lock_secret.
        secret_store::lock_secret(scope.conn(), &tid, path).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;

        // Only pay for the history query on the "destroy everything" path.
        let targets = if versions.is_empty() {
            let history = secret_store::list_version_history(scope.conn(), &tid, path).await?;
            let live: Vec<u32> = history
                .iter()
                .filter(|v| !v.destroyed)
                .map(|v| v.version)
                .collect();
            resolve_destroy_targets(versions, &live)
        } else {
            resolve_destroy_targets(versions, &[])
        };

        if targets.is_empty() {
            return Ok(0);
        }

        // Before the destroy wipes the ciphertext they hash.
        let refs = secret_store::version_refs(scope.conn(), &meta.id, &targets).await?;
        let destroyed = secret_store::destroy_versions(scope.conn(), &meta.id, &targets).await?;
        // As in soft_delete.
        let payload = serde_json::json!({
            "tenant_id": tid.to_string(),
            "path": path,
            "versions": targets,
            "version_refs": refs,
        });
        self.emit_replication_event(scope.conn(), "secret_destroy", payload)
            .await?;
        scope.commit().await?;
        Ok(destroyed)
    }

    /// List secret paths matching a prefix for the given tenant.
    ///
    /// Errors are returned. They used to become an empty list, so during a
    /// database outage every caller was told the tenant had no secrets.
    async fn list(
        &self,
        tenant_id: &str,
        prefix: &str,
    ) -> Result<Vec<secret_store::ListedSecret>, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let listed = secret_store::list_secrets(scope.conn(), &tid, prefix, None, None).await?;
        scope.commit().await?;
        Ok(listed)
    }

    /// Retrieve metadata for a secret path without loading any secret material.
    ///
    /// `versions` is populated with *stubs*: version number and lifecycle flags,
    /// but empty `ciphertext`/`dek_id`. Two reasons it cannot simply be empty:
    ///
    ///  1. `SecretEntry::current_version_number()` derives the version by
    ///     scanning this vec. An empty vec made `GET /v1/secret/metadata/*`
    ///     report `current_version: 0` for every secret that exists.
    ///  2. Callers use the lifecycle flags to reason about deleted/destroyed
    ///     versions, which they cannot do from the count alone.
    ///
    /// The ciphertext is deliberately withheld — a metadata endpoint must not
    /// carry secret material, and no caller of `get_metadata` reads it.
    async fn get_metadata(&self, tenant_id: &str, path: &str) -> Result<SecretEntry, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;
        let history = secret_store::list_version_history(scope.conn(), &tid, path).await?;
        scope.commit().await?;

        let versions = metadata_stubs(history);

        Ok(SecretEntry {
            secret_id: meta.id.to_string(),
            tenant_id: meta.tenant_id.to_string(),
            path: meta.path,
            max_versions: meta.max_versions,
            cas_required: meta.cas_required,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
            versions,
            environment: meta.environment.as_str().to_string(),
            tags: meta.tags,
            custom_metadata: meta.custom_metadata,
        })
    }

    async fn initiate_rotation(
        &self,
        tenant_id: &str,
        path: &str,
        ciphertext: String,
        dek_id: String,
        initiated_by: &str,
        webhook_url: Option<&str>,
        timeout_secs: Option<i32>,
    ) -> Result<(String, u32), VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let out = secret_store::initiate_rotation(
            scope.conn(),
            &tid,
            path,
            &ciphertext,
            &dek_id,
            initiated_by,
            webhook_url,
            timeout_secs,
        )
        .await?;
        scope.commit().await?;
        Ok(out)
    }

    async fn confirm_rotation(
        &self,
        tenant_id: &str,
        path: &str,
        rotation_id: &str,
        confirmed_by: &str,
    ) -> Result<(u32, u32, chrono::DateTime<chrono::Utc>), VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let out =
            secret_store::confirm_rotation(scope.conn(), &tid, path, rotation_id, confirmed_by)
                .await?;
        // The new version is now the value: peers take it as a write.
        self.announce_current(scope.conn(), &tid, path, None)
            .await?;
        scope.commit().await?;
        Ok(out)
    }

    /// `current_version` is the write pointer a write's CAS is checked
    /// against, which names a soft-deleted current version too.
    async fn rollback_source(
        &self,
        tenant_id: &str,
        path: &str,
        target_version: u32,
    ) -> Result<(VersionEntry, u32), VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;
        let sv = secret_store::get_secret_version(scope.conn(), &meta.id, target_version).await?;
        scope.commit().await?;
        // A deleted version stays deleted until it is written again on
        // purpose. A candidate is not a version of the secret yet, and an
        // expired one's value is discarded by the next write.
        if sv.deleted_at.is_some() || sv.status == VersionStatus::Pending {
            return Err(VaultError::SecretNotFound {
                path: path.to_string(),
                version: Some(target_version),
            });
        }
        let entry = VersionEntry {
            version: sv.version,
            ciphertext: sv.ciphertext,
            dek_id: sv.dek_id,
            created_at: sv.created_at,
            deleted_at: sv.deleted_at,
            destroyed: sv.destroyed,
            custom_metadata: sv.custom_metadata,
        };
        Ok((entry, meta.current_version))
    }

    async fn list_versions(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<Vec<VersionMeta>, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let metas = secret_store::list_version_history(scope.conn(), &tid, path).await?;
        scope.commit().await?;
        Ok(metas
            .into_iter()
            .map(|m| VersionMeta {
                version: m.version,
                status: m.status,
                created_by: m.created_by,
                created_at: m.created_at,
                deleted_at: m.deleted_at,
                deprecated_at: m.deprecated_at,
                revoked_at: m.revoked_at,
                destroyed: m.destroyed,
            })
            .collect())
    }

    async fn get_active_rotation(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<Option<RotationInfo>, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let record = secret_store::get_active_rotation(scope.conn(), &tid, path).await?;
        scope.commit().await?;
        Ok(record.map(|r| RotationInfo {
            rotation_id: r.rotation_id,
            secret_id: r.secret_id,
            path: r.path,
            old_version: r.old_version,
            new_version: r.new_version,
            status: r.status,
            initiated_by: r.initiated_by,
            confirmed_by: r.confirmed_by,
            created_at: r.created_at,
            confirmed_at: r.confirmed_at,
            grace_ends_at: r.grace_ends_at,
            expires_at: r.expires_at,
        }))
    }

    async fn rotation_schedule(
        &self,
        tenant_id: &str,
        path: &str,
    ) -> Result<SecretMetadata, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;
        scope.commit().await?;
        Ok(meta)
    }

    /// Not announced to peers: see `secret_store::set_rotation_schedule`.
    async fn set_rotation_schedule(
        &self,
        tenant_id: &str,
        path: &str,
        schedule: Option<(i32, &str)>,
    ) -> Result<SecretMetadata, VaultError> {
        let tid = Self::parse_tenant_id(tenant_id)?;
        let mut scope = self.pool.begin_tenant(&tid).await?;
        secret_store::set_rotation_schedule(scope.conn(), &tid, path, schedule).await?;
        let meta = secret_store::get_secret_metadata(scope.conn(), &tid, path).await?;
        scope.commit().await?;
        Ok(meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // These guard the empty-`versions` contract between the HTTP layer and SQL.
    //
    // The UI sends `{"versions": []}` to mean "delete this secret". The stored
    // function filters with `version = ANY($2)`, which matches zero rows for an
    // empty array — so an unresolved empty slice makes the delete a silent
    // no-op that still answers 200. That shipped once; these tests exist so it
    // cannot ship again without turning red.

    #[test]
    fn metadata_does_not_count_a_rotation_candidate_as_a_version() {
        let at = chrono::Utc::now();
        let meta = |version, status| wslvault_core::types::secret::VersionMeta {
            version,
            status,
            created_by: None,
            created_at: at,
            deleted_at: None,
            deprecated_at: None,
            revoked_at: None,
            destroyed: false,
        };
        let stubs = metadata_stubs(vec![
            meta(3, VersionStatus::Pending),
            meta(2, VersionStatus::Active),
            meta(1, VersionStatus::Deprecated),
        ]);
        assert_eq!(stubs.iter().map(|v| v.version).collect::<Vec<_>>(), [1, 2]);
        let entry = SecretEntry {
            secret_id: String::new(),
            tenant_id: String::new(),
            path: String::new(),
            max_versions: 10,
            cas_required: false,
            created_at: at,
            updated_at: at,
            versions: stubs,
            environment: String::new(),
            tags: vec![],
            custom_metadata: HashMap::new(),
        };
        assert_eq!(entry.current_version_number(), 2);
    }

    #[test]
    fn soft_delete_empty_versions_targets_current_version() {
        assert_eq!(resolve_soft_delete_targets(&[], 7), vec![7]);
    }

    #[test]
    fn soft_delete_empty_versions_never_yields_empty_for_a_live_secret() {
        // The regression itself: an empty result here reaches SQL as `ANY('{}')`
        // and deletes nothing while reporting success.
        for current in 1..=5u32 {
            assert!(
                !resolve_soft_delete_targets(&[], current).is_empty(),
                "empty targets for live version {current} would silently no-op",
            );
        }
    }

    #[test]
    fn soft_delete_explicit_versions_pass_through_untouched() {
        assert_eq!(resolve_soft_delete_targets(&[1, 3], 7), vec![1, 3]);
    }

    #[test]
    fn soft_delete_explicit_versions_win_over_current() {
        // An explicit request must never be silently widened to the current
        // version.
        assert_eq!(resolve_soft_delete_targets(&[2], 9), vec![2]);
    }

    #[test]
    fn soft_delete_no_live_version_is_a_no_op() {
        // current_version == 0 means metadata exists but nothing is live.
        assert!(resolve_soft_delete_targets(&[], 0).is_empty());
    }

    #[test]
    fn destroy_empty_versions_targets_every_live_version() {
        assert_eq!(resolve_destroy_targets(&[], &[1, 2, 3]), vec![1, 2, 3]);
    }

    #[test]
    fn destroy_explicit_versions_pass_through_untouched() {
        assert_eq!(resolve_destroy_targets(&[2], &[1, 2, 3]), vec![2]);
    }

    #[test]
    fn destroy_with_nothing_live_is_a_no_op() {
        assert!(resolve_destroy_targets(&[], &[]).is_empty());
    }

    /// A pool and a new tenant, when `DATABASE_URL` is set.
    /// (id, id_shared) of a secret's versions, by number.
    async fn versions_shared(
        pool: &DbPool,
        tenant: uuid::Uuid,
        path: &str,
    ) -> Vec<(uuid::Uuid, Option<bool>)> {
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        let held = sqlx::query_as(
            "SELECT v.id, v.id_shared FROM shared.secret_versions v
             JOIN shared.secrets s ON s.id = v.secret_id
             WHERE s.tenant_id = $1 AND s.path = $2 ORDER BY v.version",
        )
        .bind(tenant)
        .bind(path)
        .fetch_all(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        held
    }

    async fn db_tenant() -> Option<(DbPool, uuid::Uuid)> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let tenant = uuid::Uuid::now_v7();
        // Cross-tenant: creating a tenant also creates its quota row, which is
        // row-level secured.
        let mut scope = pool
            .begin_cross_tenant("test: create tenant")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'pg_store test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("pg-store-test-{tenant}"))
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        Some((pool, tenant))
    }

    /// A write's event carries the custom metadata that set its labels (048);
    /// one that sets none (KV v2, a rollback) carries an empty map.
    #[tokio::test]
    async fn a_writes_labels_travel_in_its_event() {
        let Some((pool, tenant)) = db_tenant().await else {
            return;
        };
        let backend = PgSecretBackend::new(pool.clone());
        let tid = tenant.to_string();
        let meta = HashMap::from([
            ("environment".to_string(), "TEST".to_string()),
            ("owner".to_string(), "billing".to_string()),
        ]);
        backend
            .put(
                &tid,
                "app/labels",
                "ct".into(),
                "dek".into(),
                None,
                meta.clone(),
                None,
            )
            .await
            .unwrap();
        backend
            .put(
                &tid,
                "app/labels",
                "ct".into(),
                "dek".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();

        let sent: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT payload->'custom_metadata' FROM system.replication_events
             WHERE event_type = 'secret_upsert' AND payload->>'tenant_id' = $1
             ORDER BY txid, seq",
        )
        .bind(&tid)
        .fetch_all(pool.inner())
        .await
        .unwrap();
        assert_eq!(sent, vec![serde_json::json!(meta), serde_json::json!({})]);
    }

    /// Peers learn each version's id when it becomes current, from a write or
    /// a confirmed rotation, and each only once. Deletes and
    /// destroys name versions by id, number and the hash of the ciphertext
    /// they had before a destroy wiped it.
    #[tokio::test]
    async fn events_name_versions_by_id() {
        let Some((pool, tenant)) = db_tenant().await else {
            return;
        };
        let backend = PgSecretBackend::new(pool.clone());
        let tid = tenant.to_string();
        let path = "app/ids";
        for ct in ["c1", "c2"] {
            backend
                .put(
                    &tid,
                    path,
                    ct.into(),
                    "dek".into(),
                    None,
                    HashMap::new(),
                    None,
                )
                .await
                .unwrap();
        }
        // v3 holds v1's ciphertext again, as the SQL rollback copied it.
        backend
            .put(
                &tid,
                path,
                "c1".into(),
                "dek".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();
        let (rotation, _) = backend
            .initiate_rotation(&tid, path, "c4".into(), "dek".into(), "test", None, None)
            .await
            .unwrap();
        let t = TenantId(tenant);
        // Announced versions are shared; the candidate is not, until confirmed.
        let shared = |held: Vec<(uuid::Uuid, Option<bool>)>| -> Vec<Option<bool>> {
            held.into_iter().map(|v| v.1).collect()
        };
        let (y, n) = (Some(true), None);
        assert_eq!(
            shared(versions_shared(&pool, tenant, path).await),
            [y, y, y, n]
        );
        backend
            .confirm_rotation(&tid, path, &rotation, "test")
            .await
            .unwrap();
        let held = versions_shared(&pool, tenant, path).await;
        let ids: Vec<uuid::Uuid> = held.iter().map(|v| v.0).collect();
        assert_eq!(shared(held), [y, y, y, y]);

        // A write by a pod that predates 056's code goes through the SQL
        // function alone and announces no id: its version stays legacy.
        let mut scope = pool.begin_tenant(&t).await.unwrap();
        sqlx::query("SELECT shared.vault_upsert_secret($1, 'app/old-pod', 'kv_v2', 'o1', 'dek')")
            .bind(tenant)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
        assert_eq!(
            shared(versions_shared(&pool, tenant, "app/old-pod").await),
            [n]
        );
        let sent = |event_type: &'static str, field: &'static str| {
            sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT payload->$3 FROM system.replication_events
                 WHERE event_type = $2 AND payload->>'tenant_id' = $1
                 ORDER BY txid, seq",
            )
            .bind(&tid)
            .bind(event_type)
            .bind(field)
            .fetch_all(pool.inner())
        };
        let announced: Vec<serde_json::Value> =
            ids.iter().map(|id| serde_json::json!(id)).collect();
        assert_eq!(
            sent("secret_upsert", "version_id").await.unwrap(),
            announced
        );

        // v1 and v2 as rows from before 056: their ids are this region's own.
        let mut scope = pool.begin_tenant(&t).await.unwrap();
        sqlx::query("UPDATE shared.secret_versions SET id_shared = NULL WHERE id = ANY($1)")
            .bind(&ids[..2])
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();

        // By id, and by its hash where its ciphertext is its own, legacy or
        // not: v3 is v1's copy, so neither carries one.
        let c2 = "9c0abe51c6e6655d81de2d044d4fb194931f058c0426c67c7285d8f5657ed64a";
        let c4 = "0012a3fa000c5dc26ee658c3c58e12cecd58d6455cec3d5621f0c787675b38aa";
        let named = |v: &[usize]| {
            serde_json::json!(v
                .iter()
                .map(|n| {
                    let mut r =
                        serde_json::json!({"id": ids[n - 1], "version": n, "legacy": *n < 3});
                    match n {
                        2 => r["sha256"] = serde_json::json!(c2),
                        4 => r["sha256"] = serde_json::json!(c4),
                        _ => {}
                    }
                    r
                })
                .collect::<Vec<_>>())
        };
        assert_eq!(backend.soft_delete(&tid, path, &[1]).await.unwrap(), 1);
        assert_eq!(
            sent("secret_delete", "version_refs").await.unwrap(),
            vec![named(&[1])]
        );
        // Every version not destroyed, the deleted one included.
        assert_eq!(backend.destroy(&tid, path, &[]).await.unwrap(), 4);
        // Destroyed here already, maybe not at peers: named, by id only.
        assert_eq!(backend.destroy(&tid, path, &[2, 3]).await.unwrap(), 0);
        let destroyed_two = serde_json::json!([
            {"id": ids[1], "version": 2, "legacy": true},
            {"id": ids[2], "version": 3, "legacy": false},
        ]);
        assert_eq!(
            sent("secret_destroy", "version_refs").await.unwrap(),
            vec![named(&[1, 2, 3, 4]), destroyed_two]
        );
        assert_eq!(
            sent("secret_destroy", "versions").await.unwrap(),
            vec![serde_json::json!([4, 3, 2, 1]), serde_json::json!([2, 3])]
        );
    }

    /// A version the rotation grace sweep destroyed here, which peers never
    /// heard of, is still named when the user destroys it.
    #[tokio::test]
    async fn a_destroy_of_a_version_destroyed_here_still_names_it() {
        let Some((pool, tenant)) = db_tenant().await else {
            return;
        };
        let backend = PgSecretBackend::new(pool.clone());
        let tid = tenant.to_string();
        let path = "app/swept";
        for ct in ["c1", "c2"] {
            backend
                .put(
                    &tid,
                    path,
                    ct.into(),
                    "dek".into(),
                    None,
                    HashMap::new(),
                    None,
                )
                .await
                .unwrap();
        }
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        let swept: uuid::Uuid = sqlx::query_scalar(
            "UPDATE shared.secret_versions v SET ciphertext = '', dek_id = '', destroyed = true,
                    status = 'revoked'
             FROM shared.secrets s WHERE s.id = v.secret_id AND s.tenant_id = $1
               AND s.path = $2 AND v.version = 1
             RETURNING v.id",
        )
        .bind(tenant)
        .bind(path)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        backend.destroy(&tid, path, &[1]).await.unwrap();
        let refs: serde_json::Value = sqlx::query_scalar(
            "SELECT payload->'version_refs' FROM system.replication_events
             WHERE event_type = 'secret_destroy' AND payload->>'tenant_id' = $1",
        )
        .bind(&tid)
        .fetch_one(pool.inner())
        .await
        .unwrap();
        assert_eq!(
            refs,
            serde_json::json!([{"id": swept, "version": 1, "legacy": false}])
        );
    }

    /// Deletes and destroys wait for the secret's lock before choosing
    /// versions, as writes take it: a write that reuses an expired rotation's
    /// number and a delete naming that number then reach peers in the order
    /// they took effect here.
    #[tokio::test]
    async fn deletes_and_destroys_wait_for_the_secrets_lock() {
        let Some((pool, tenant)) = db_tenant().await else {
            return;
        };
        let backend = PgSecretBackend::new(pool.clone());
        let tid = tenant.to_string();
        backend
            .put(
                &tid,
                "app/locked",
                "ct".into(),
                "dek".into(),
                None,
                HashMap::new(),
                None,
            )
            .await
            .unwrap();
        for destroy in [false, true] {
            let t = TenantId(tenant);
            let mut writing = pool.begin_tenant(&t).await.unwrap();
            secret_store::lock_secret(writing.conn(), &t, "app/locked")
                .await
                .unwrap();
            let (b, tid) = (backend.clone(), tid.clone());
            let task = tokio::spawn(async move {
                if destroy {
                    b.destroy(&tid, "app/locked", &[]).await
                } else {
                    b.soft_delete(&tid, "app/locked", &[]).await
                }
            });
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let waited = !task.is_finished();
            writing.commit().await.unwrap();
            assert!(
                waited,
                "destroy={destroy} did not wait for the secret's lock"
            );
            assert_eq!(task.await.unwrap().unwrap(), 1, "destroy={destroy}");
        }
    }

    /// A database that cannot be reached is an error, not an empty tenant.
    #[tokio::test]
    async fn a_list_that_cannot_reach_the_database_fails() {
        let dead = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let backend = PgSecretBackend::new(DbPool::from_pool(dead));
        let tenant = uuid::Uuid::now_v7().to_string();
        let err = backend.list(&tenant, "").await.unwrap_err();
        assert!(matches!(err, VaultError::Database { .. }), "{err:?}");
    }

    /// A tenant id that is not a UUID names no tenant here. It is refused (400),
    /// as by every other method, not answered as a tenant with no secrets.
    #[tokio::test]
    async fn a_list_for_a_tenant_id_that_is_not_a_uuid_fails() {
        let unused = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let backend = PgSecretBackend::new(DbPool::from_pool(unused));
        let err = backend.list("not-a-uuid", "").await.unwrap_err();
        assert!(matches!(err, VaultError::ValidationError { .. }), "{err:?}");
    }

    /// A query that fails on a reachable database is an error too. Another
    /// connection holds `shared.secrets` locked, and this pool waits 50 ms
    /// for a lock.
    #[tokio::test]
    async fn a_list_whose_query_fails_is_an_error() {
        let Some((pool, tenant)) = db_tenant().await else {
            return;
        };
        let url = std::env::var("DATABASE_URL").unwrap();
        let impatient = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SET lock_timeout = '50ms'")
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        let backend = PgSecretBackend::new(DbPool::from_pool(impatient));

        let mut locker = pool.inner().begin().await.unwrap();
        sqlx::query("LOCK TABLE shared.secrets IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *locker)
            .await
            .unwrap();
        let listed = backend.list(&tenant.to_string(), "").await;
        locker.rollback().await.unwrap();

        match listed {
            Err(VaultError::Database { reason }) => {
                assert!(reason.contains("lock timeout"), "{reason}")
            }
            other => panic!("expected a database error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn list_returns_the_tenants_secrets_under_the_prefix() {
        let Some((pool, tenant)) = db_tenant().await else {
            return;
        };
        let backend = PgSecretBackend::new(pool);
        let tid = tenant.to_string();
        for (path, env) in [("app/b", "PROD"), ("app/a", "TEST"), ("other/c", "INT")] {
            let meta = HashMap::from([
                ("environment".to_string(), env.to_string()),
                ("tags".to_string(), "x,y".to_string()),
            ]);
            backend
                .put(&tid, path, "ct".into(), "dek".into(), None, meta, None)
                .await
                .unwrap();
        }
        let listed = backend.list(&tid, "app/").await.unwrap();
        let got: Vec<_> = listed
            .iter()
            .map(|s| (s.path.as_str(), s.environment.as_str(), s.tags.clone()))
            .collect();
        let tags = vec!["x".to_string(), "y".to_string()];
        assert_eq!(
            got,
            [("app/a", "TEST", tags.clone()), ("app/b", "PROD", tags)]
        );
        assert_eq!(backend.list(&tid, "").await.unwrap().len(), 3);
    }

    #[test]
    fn resolvers_agree_with_in_memory_backend_semantics() {
        // KvStore::soft_delete with `[]` targets the current version, and
        // KvStore::destroy with `[]` targets all non-destroyed versions. The
        // two backends diverging on this is what produced the original bug, so
        // pin the contract explicitly rather than by convention.
        assert_eq!(resolve_soft_delete_targets(&[], 4), vec![4]);
        assert_eq!(resolve_destroy_targets(&[], &[1, 2, 4]), vec![1, 2, 4]);
    }
}
