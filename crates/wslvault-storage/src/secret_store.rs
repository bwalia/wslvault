//! Secret and secret version CRUD operations.
//!
//! These take a `&mut PgConnection` rather than a `&DbPool` so that every call
//! runs inside a caller-opened [`crate::tenant_scope::ScopedTx`]. The scope
//! sets `app.current_tenant_id`, which is what the row-level security policies
//! on `shared.secrets` and `shared.secret_versions` resolve against.
//!
//! Taking a pool would have made that impossible to guarantee: each query would
//! borrow an arbitrary pooled connection, so the session variable set for one
//! statement need not apply to the next. Requiring a connection means the
//! tenant scope and the query cannot come apart.

use std::collections::HashMap;

use sqlx::{PgConnection, Row};
use uuid::Uuid;

use wslvault_core::types::secret::{
    RotationPolicy, RotationRecord, SecretEngine, SecretEnvironment, SecretMetadata, SecretType,
    SecretVersion, VersionStatus,
};
use wslvault_core::types::tenant::TenantId;
use wslvault_core::VaultError;

fn parse_engine(s: &str) -> SecretEngine {
    match s {
        "transit" => SecretEngine::Transit,
        "dynamic_database" => SecretEngine::DynamicDatabase,
        "ssh" => SecretEngine::Ssh,
        "pki" => SecretEngine::Pki,
        "cloud_aws" => SecretEngine::CloudAws,
        "cloud_gcp" => SecretEngine::CloudGcp,
        "cloud_azure" => SecretEngine::CloudAzure,
        _ => SecretEngine::KvV2,
    }
}

fn engine_str(e: &SecretEngine) -> &'static str {
    match e {
        SecretEngine::KvV2 => "kv_v2",
        SecretEngine::Transit => "transit",
        SecretEngine::DynamicDatabase => "dynamic_database",
        SecretEngine::Ssh => "ssh",
        SecretEngine::Pki => "pki",
        SecretEngine::CloudAws => "cloud_aws",
        SecretEngine::CloudGcp => "cloud_gcp",
        SecretEngine::CloudAzure => "cloud_azure",
    }
}

/// Take the secret's row lock, as every write, rollback and rotation does
/// first. An operation that names version numbers takes it before choosing
/// them: the lock orders it against a write that reuses an expired
/// candidate's number, and the transaction id it assigns orders the two
/// events the same way at every peer. A missing secret takes no lock.
pub async fn lock_secret(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
) -> Result<(), VaultError> {
    sqlx::query(
        "SELECT 1 FROM shared.secrets WHERE tenant_id = $1 AND path = $2 FOR NO KEY UPDATE",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    Ok(())
}

/// Retrieve secret metadata by tenant + path.
pub async fn get_secret_metadata(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
) -> Result<SecretMetadata, VaultError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, path, engine, current_version, max_versions, cas_required,
                custom_metadata, created_at, updated_at,
                COALESCE(environment, 'INT') AS environment,
                COALESCE(tags, '{}') AS tags,
                COALESCE(secret_type, 'STALE_TTL') AS secret_type,
                ttl_seconds, soft_warn_seconds, rotation_interval_seconds,
                grace_period_seconds, webhook_url,
                expires_at, last_rotated_at, next_rotation_at,
                COALESCE(rotation_status, 'none') AS rotation_status
         FROM shared.secrets
         WHERE tenant_id = $1 AND path = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .ok_or_else(|| VaultError::SecretNotFound {
        path: path.to_string(),
        version: None,
    })?;

    let custom_metadata: serde_json::Value = row.get("custom_metadata");
    let custom_map: HashMap<String, String> =
        serde_json::from_value(custom_metadata).unwrap_or_default();

    let environment: SecretEnvironment = row
        .get::<String, _>("environment")
        .parse()
        .unwrap_or_default();
    let tags: Vec<String> = row.get("tags");

    let secret_type: SecretType = row
        .get::<Option<&str>, _>("secret_type")
        .and_then(|s| s.parse().ok())
        .unwrap_or_default();

    let rotation_policy = RotationPolicy {
        ttl_seconds: row.get::<Option<i32>, _>("ttl_seconds").map(|v| v as i64),
        soft_warn_seconds: row
            .get::<Option<i32>, _>("soft_warn_seconds")
            .map(|v| v as i64),
        rotation_interval_seconds: row
            .get::<Option<i32>, _>("rotation_interval_seconds")
            .map(|v| v as i64),
        grace_period_seconds: row
            .get::<Option<i32>, _>("grace_period_seconds")
            .map(|v| v as i64),
        webhook_url: row.get("webhook_url"),
    };

    Ok(SecretMetadata {
        id: wslvault_core::SecretId(row.get::<Uuid, _>("id")),
        tenant_id: TenantId(row.get::<Uuid, _>("tenant_id")),
        path: row.get("path"),
        engine: parse_engine(row.get("engine")),
        current_version: row.get::<i32, _>("current_version") as u32,
        max_versions: row.get::<i32, _>("max_versions") as u32,
        cas_required: row.get("cas_required"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        custom_metadata: custom_map,
        environment,
        tags,
        secret_type,
        rotation_policy,
        expires_at: row.get("expires_at"),
        last_rotated_at: row.get("last_rotated_at"),
        next_rotation_at: row.get("next_rotation_at"),
        rotation_status: row
            .get::<Option<&str>, _>("rotation_status")
            .unwrap_or("none")
            .to_string(),
    })
}

/// The versions a read that names none may serve: neither soft-deleted,
/// destroyed nor pending. One condition for [`latest_live_version`] and
/// [`get_secret_version`], so they cannot disagree.
const LIVE: &str = "deleted_at IS NULL AND destroyed = false AND status <> 'pending'";

/// Highest version of a secret that is neither soft-deleted, destroyed nor
/// pending. Returns 0 when no live version remains.
///
/// Pending is a rotation's unconfirmed value (version `current_version + 1`):
/// a plain read must not serve it before the rotation is confirmed. A read
/// naming its version still gets it until the rotation expires, when 047
/// discards it.
///
/// This exists because `shared.secrets.current_version` is a *write* pointer:
/// `vault_upsert_secret` advances it, but `vault_soft_delete_versions` does not
/// move it back. After deleting the current version the column still names that
/// version, so a reader that trusts it serves data the caller just deleted.
/// This is the SQL equivalent of `SecretEntry::current_version_number()` in the
/// in-memory backend, and the two must agree.
pub async fn latest_live_version(
    conn: &mut PgConnection,
    secret_id: &wslvault_core::SecretId,
) -> Result<u32, VaultError> {
    let row = sqlx::query(&format!(
        "SELECT COALESCE(MAX(version), 0) AS version
         FROM shared.secret_versions
         WHERE secret_id = $1 AND {LIVE}"
    ))
    .bind(secret_id.0)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(row.get::<i32, _>("version") as u32)
}

/// Whether a version's value may be read: a destroyed one is gone (410), a
/// soft-deleted one reads as absent (404), as in Vault KV v2. There is no
/// undelete here. Every read of a version's value asks this, on either
/// backend, so the two cannot disagree. Destroyed first: a destroy stamps
/// `deleted_at` too.
pub fn check_readable(
    path: &str,
    version: u32,
    deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    destroyed: bool,
) -> Result<(), VaultError> {
    if destroyed {
        return Err(VaultError::VersionDestroyed { version });
    }
    if deleted_at.is_some() {
        return Err(VaultError::SecretNotFound {
            path: path.to_string(),
            version: Some(version),
        });
    }
    Ok(())
}

/// Retrieve a version of the secret at `path`, if it may be read: see
/// [`check_readable`]. `None` is the latest live version (see
/// [`latest_live_version`]), chosen and fetched in one statement: chosen
/// first and fetched second, a delete committed between the two made a read
/// fail while an older version was live.
pub async fn get_secret_version(
    conn: &mut PgConnection,
    secret_id: &wslvault_core::SecretId,
    path: &str,
    version: Option<u32>,
) -> Result<SecretVersion, VaultError> {
    let row = sqlx::query(&format!(
        "SELECT version, ciphertext, dek_id, custom_metadata, created_at, deleted_at, destroyed,
                COALESCE(status, 'active') AS status,
                created_by, deprecated_at, revoked_at
         FROM shared.secret_versions
         WHERE secret_id = $1 AND CASE WHEN $2::int IS NULL THEN {LIVE} ELSE version = $2 END
         ORDER BY version DESC
         LIMIT 1"
    ))
    .bind(secret_id.0)
    .bind(version.map(|v| v as i32))
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .ok_or_else(|| VaultError::SecretNotFound {
        path: path.to_string(),
        version,
    })?;

    let version = row.get::<i32, _>("version") as u32;
    let destroyed: bool = row.get("destroyed");
    let deleted_at = row.get("deleted_at");
    check_readable(path, version, deleted_at, destroyed)?;

    let custom_metadata: serde_json::Value = row.get("custom_metadata");
    let custom_map: HashMap<String, String> =
        serde_json::from_value(custom_metadata).unwrap_or_default();

    let status: VersionStatus = row
        .get::<Option<&str>, _>("status")
        .and_then(|s| s.parse().ok())
        .unwrap_or_default();

    Ok(SecretVersion {
        version,
        ciphertext: row.get("ciphertext"),
        dek_id: row.get("dek_id"),
        custom_metadata: custom_map,
        created_at: row.get("created_at"),
        deleted_at,
        destroyed,
        status,
        created_by: row.get("created_by"),
        deprecated_at: row.get("deprecated_at"),
        revoked_at: row.get("revoked_at"),
    })
}

/// A listed secret path with environment and tags (no ciphertext).
#[derive(Debug, Clone)]
pub struct ListedSecret {
    pub path: String,
    pub environment: SecretEnvironment,
    pub tags: Vec<String>,
}

/// List secret paths under a prefix for a given tenant.
pub async fn list_secret_paths(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    prefix: &str,
) -> Result<Vec<String>, VaultError> {
    let items = list_secrets(conn, tenant_id, prefix, None, None).await?;
    Ok(items.into_iter().map(|i| i.path).collect())
}

/// List secrets under a prefix, optionally filtered by environment and/or tag.
///
/// Filters use AND semantics. `tag` matches if it appears in the secret's tags
/// array (`tag = ANY(tags)`).
pub async fn list_secrets(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    prefix: &str,
    environment: Option<&str>,
    tag: Option<&str>,
) -> Result<Vec<ListedSecret>, VaultError> {
    let pattern = format!("{}%", prefix);
    let rows = sqlx::query(
        "SELECT path,
                COALESCE(environment, 'INT') AS environment,
                COALESCE(tags, '{}') AS tags
         FROM shared.secrets
         WHERE tenant_id = $1
           AND path LIKE $2
           AND ($3::text IS NULL OR environment = $3)
           AND ($4::text IS NULL OR $4 = ANY(tags))
         ORDER BY path",
    )
    .bind(tenant_id.as_uuid())
    .bind(&pattern)
    .bind(environment)
    .bind(tag)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let env_s: String = r.get("environment");
            ListedSecret {
                path: r.get("path"),
                environment: env_s.parse().unwrap_or_default(),
                tags: r.get("tags"),
            }
        })
        .collect())
}

/// The labels a write's custom metadata sets: `environment`, and `tags` as a
/// comma-separated list. `None` keeps the stored value: KV v2 and gRPC writes
/// carry no labels.
pub fn labels_from_metadata(
    custom_metadata: &HashMap<String, String>,
) -> (Option<SecretEnvironment>, Option<Vec<String>>) {
    let environment = custom_metadata
        .get("environment")
        .and_then(|s| s.parse().ok());
    let tags = custom_metadata.get("tags").map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect()
    });
    (environment, tags)
}

/// Write a new secret version using the atomic upsert function.
#[allow(clippy::too_many_arguments)]
pub async fn upsert_secret_version(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
    engine: &SecretEngine,
    ciphertext: &str,
    dek_id: &str,
    cas_version: Option<u32>,
    max_versions: u32,
    cas_required: bool,
    custom_metadata: &HashMap<String, String>,
    environment: Option<SecretEnvironment>,
    tags: Option<&[String]>,
) -> Result<(wslvault_core::SecretId, u32), VaultError> {
    let meta_json = serde_json::to_value(custom_metadata).unwrap_or_else(|_| serde_json::json!({}));
    let row =
        sqlx::query("SELECT * FROM shared.vault_upsert_secret($1, $2, $3, $4, $5, $6, $7, $8, $9)")
            .bind(tenant_id.as_uuid())
            .bind(path)
            .bind(engine_str(engine))
            .bind(ciphertext)
            .bind(dek_id)
            .bind(cas_version.map(|v| v as i32))
            .bind(max_versions as i32)
            .bind(cas_required)
            .bind(&meta_json)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| {
                if let Some(conflict) = rotation_pending(&e, path) {
                    return conflict;
                }
                let msg = e.to_string();
                if msg.contains("CAS conflict") {
                    VaultError::CasConflict {
                        expected: cas_version.unwrap_or(0),
                        actual: 0,
                    }
                } else {
                    VaultError::Database { reason: msg }
                }
            })?;

    let secret_id = wslvault_core::SecretId(row.get::<Uuid, _>("secret_id"));
    let new_version = row.get::<i32, _>("new_version") as u32;

    // Persist first-class labels and keep the secrets-row custom_metadata in
    // sync (vault_upsert_secret only writes it on INSERT, not on conflict).
    // Each is kept when the caller did not supply it: KV v2 writes and native
    // value-only writes carry none, and overwriting unconditionally wiped the tags and
    // custom metadata and reset the environment to INT on every such write.
    //
    // A NEW secret with no environment takes the tenant's default. The column
    // default is 'INT', so a KV v2 write into a PROD-only tenant used
    // to create a secret in an environment that tenant may not hold.
    //
    // Custom metadata: none keeps what is stored, the label keys alone are
    // merged into it (a write that sets only the environment must not wipe the
    // rest), and anything else replaces it.
    let meta_update = (!custom_metadata.is_empty()).then_some(&meta_json);
    let replaces_meta = custom_metadata
        .keys()
        .any(|k| k != "environment" && k != "tags");
    sqlx::query(
        "UPDATE shared.secrets
         SET environment = COALESCE(
                 $3,
                 CASE WHEN $6 = 1 THEN
                     (SELECT t.default_environment FROM system.tenants t WHERE t.id = $1)
                 END,
                 environment),
             tags = COALESCE($4, tags),
             custom_metadata = CASE
                 WHEN $5::jsonb IS NULL THEN custom_metadata
                 WHEN $7 THEN $5::jsonb
                 ELSE COALESCE(custom_metadata, '{}'::jsonb) || $5::jsonb
             END
         WHERE tenant_id = $1 AND path = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .bind(environment.map(|e| e.as_str()))
    .bind(tags)
    .bind(meta_update)
    .bind(new_version as i32)
    .bind(replaces_meta)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok((secret_id, new_version))
}

/// Soft-delete secret versions.
pub async fn soft_delete_versions(
    conn: &mut PgConnection,
    secret_id: &wslvault_core::SecretId,
    versions: &[u32],
) -> Result<u32, VaultError> {
    let versions_i32: Vec<i32> = versions.iter().map(|v| *v as i32).collect();
    let row = sqlx::query("SELECT shared.vault_soft_delete_versions($1, $2) AS count")
        .bind(secret_id.0)
        .bind(&versions_i32)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: e.to_string(),
        })?;

    Ok(row.get::<i32, _>("count") as u32)
}

/// Permanently destroy secret versions (irreversible).
pub async fn destroy_versions(
    conn: &mut PgConnection,
    secret_id: &wslvault_core::SecretId,
    versions: &[u32],
) -> Result<u32, VaultError> {
    let versions_i32: Vec<i32> = versions.iter().map(|v| *v as i32).collect();
    let row = sqlx::query("SELECT shared.vault_destroy_versions($1, $2) AS count")
        .bind(secret_id.0)
        .bind(&versions_i32)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: e.to_string(),
        })?;

    Ok(row.get::<i32, _>("count") as u32)
}

/// A version as a delete or destroy names it to peers.
///
/// Each region numbers a secret's versions on its own, so a number names a
/// different version in each region once their histories differ. The id does
/// not: a version announced with its id is held by it everywhere (056
/// `id_shared`). A legacy version (written before 056, or by a pod or agent
/// that predates it) has an id of its own in each region; see
/// [`resolve_version_refs`] for when a peer matches it by number and hash.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VersionRef {
    pub id: Uuid,
    pub version: i32,
    /// The id is this region's own. Absent means false.
    #[serde(default)]
    pub legacy: bool,
    /// Hex SHA-256 of the ciphertext, for a version that is not destroyed and
    /// whose ciphertext no other live version of the secret has here. A hash
    /// shared by two live versions names neither: the SQL rollback copied its
    /// target's ciphertext (secret-engine now writes the value again). Copies
    /// destroyed earlier are invisible to that check: a destroy wipes the
    /// ciphertext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The refs of the given versions, destroyed ones included: what a delete or
/// destroy of them names to peers. A version destroyed here, by an earlier
/// destroy or the rotation grace sweep, which peers never hear of, may still
/// be live there. Call it before destroying, whose wiped ciphertext would
/// hash to nothing.
pub async fn version_refs(
    conn: &mut PgConnection,
    secret_id: &wslvault_core::SecretId,
    versions: &[u32],
) -> Result<Vec<VersionRef>, VaultError> {
    let versions: Vec<i32> = versions.iter().map(|v| *v as i32).collect();
    let rows: Vec<(Uuid, i32, bool, Option<String>)> = sqlx::query_as(
        "SELECT v.id, v.version, v.id_shared IS NOT TRUE,
                CASE WHEN NOT v.destroyed
                      AND NOT EXISTS (SELECT 1 FROM shared.secret_versions o
                                      WHERE o.secret_id = v.secret_id AND o.id <> v.id
                                        AND NOT o.destroyed AND o.ciphertext = v.ciphertext)
                     THEN encode(sha256(convert_to(v.ciphertext, 'UTF8')), 'hex')
                END
         FROM shared.secret_versions v
         WHERE v.secret_id = $1 AND v.version = ANY($2)
         ORDER BY v.version",
    )
    .bind(secret_id.0)
    .bind(&versions)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    Ok(rows
        .into_iter()
        .map(|(id, version, legacy, sha256)| VersionRef {
            id,
            version,
            legacy,
            sha256,
        })
        .collect())
}

/// This region's numbers for the versions a peer's delete or destroy names,
/// in the given secret only.
///
/// A ref matches the version holding its id. Failing that, it matches the
/// version here at its number whose ciphertext hashes the same and is the
/// only live version of the secret with that ciphertext, unless both that
/// version and the ref's are shared: two shared ids that differ are two
/// versions. One side legacy is the mixed-version case: a version written in
/// the region that upgraded first, which the other region's old agent stored
/// under an id of its own. Copies destroyed earlier are invisible to the
/// uniqueness check (a destroy wipes the ciphertext), so a rollback copy that
/// a destroyed copy once shadowed can still be taken for the version named.
/// Any other ref is left out: a version this region never held (the older
/// write, or a rotation's candidate), pruned, or holds without a shared id
/// under another number or beside a live copy of its value.
pub async fn resolve_version_refs(
    conn: &mut PgConnection,
    secret_id: &wslvault_core::SecretId,
    refs: &[VersionRef],
) -> Result<Vec<i32>, VaultError> {
    let ids: Vec<Uuid> = refs.iter().map(|r| r.id).collect();
    let numbers: Vec<i32> = refs.iter().map(|r| r.version).collect();
    let legacy: Vec<bool> = refs.iter().map(|r| r.legacy).collect();
    let hashes: Vec<Option<&str>> = refs.iter().map(|r| r.sha256.as_deref()).collect();
    sqlx::query_scalar(
        "SELECT v.version
         FROM unnest($2::uuid[], $3::int[], $4::bool[], $5::text[])
              AS r(id, version, legacy, sha256)
         JOIN shared.secret_versions v
           ON v.secret_id = $1
          AND (v.id = r.id
               OR ((r.legacy OR v.id_shared IS NOT TRUE)
                   AND v.version = r.version
                   AND encode(sha256(convert_to(v.ciphertext, 'UTF8')), 'hex') = r.sha256
                   AND NOT EXISTS (SELECT 1 FROM shared.secret_versions h
                                   WHERE h.secret_id = $1 AND h.id = r.id)
                   AND NOT EXISTS (SELECT 1 FROM shared.secret_versions o
                                   WHERE o.secret_id = $1 AND o.id <> v.id
                                     AND NOT o.destroyed AND o.ciphertext = v.ciphertext)))",
    )
    .bind(secret_id.0)
    .bind(&ids)
    .bind(&numbers)
    .bind(&legacy)
    .bind(&hashes)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })
}

/// Initiate a two-phase rotation for a secret. Returns (rotation_id, new_version).
pub async fn initiate_rotation(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
    ciphertext: &str,
    dek_id: &str,
    initiated_by: &str,
    webhook_url: Option<&str>,
    timeout_secs: Option<i32>,
) -> Result<(String, u32), VaultError> {
    let row = sqlx::query(
        "SELECT rotation_id, new_version
         FROM shared.vault_initiate_rotation($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .bind(ciphertext)
    .bind(dek_id)
    .bind(initiated_by)
    .bind(webhook_url)
    .bind(timeout_secs)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        if let Some(conflict) = rotation_pending(&e, path) {
            return conflict;
        }
        let msg = e.to_string();
        if msg.contains("secret not found") {
            VaultError::SecretNotFound {
                path: path.to_string(),
                version: None,
            }
        } else {
            VaultError::Database { reason: msg }
        }
    })?;

    let rotation_id: uuid::Uuid = row.get("rotation_id");
    let new_version = row.get::<i32, _>("new_version") as u32;
    Ok((rotation_id.to_string(), new_version))
}

/// Confirm a pending rotation — activates the new version and deprecates the old.
/// Returns (old_version, new_version, grace_ends_at).
/// Confirm a pending rotation.
///
/// `tenant_id` is not decoration. `shared.vault_confirm_rotation` resolves the
/// rotation by id alone (`010_secret_lifecycle.sql`), and the HTTP handler
/// authorised the caller against their own tenant and then passed the bare
/// rotation id through — so a caller holding any valid rotation UUID could
/// confirm another tenant's rotation. The ownership check below closes that
/// directly, rather than waiting for row-level security to be enforced; when it
/// is, the RLS policy on `shared.secret_rotations` becomes a second barrier
/// behind this one.
pub async fn confirm_rotation(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
    rotation_id: &str,
    confirmed_by: &str,
) -> Result<(u32, u32, chrono::DateTime<chrono::Utc>), VaultError> {
    let rid: uuid::Uuid = rotation_id
        .parse()
        .map_err(|_| VaultError::InvalidOperation {
            reason: format!("invalid rotation_id: {rotation_id}"),
        })?;

    // Deliberately reports "not found" rather than "forbidden" for a rotation
    // belonging to someone else: the caller learning that a given UUID exists
    // under another tenant is itself a cross-tenant disclosure.
    // The path must match too. The caller is authorised against the path in
    // the URL, so a rotation on any other secret, even in the same tenant, is
    // one they were never authorised to confirm.
    let owner: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT r.tenant_id FROM shared.secret_rotations r
           JOIN shared.secrets s ON s.id = r.secret_id
          WHERE r.id = $1 AND s.path = $2",
    )
    .bind(rid)
    .bind(path)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    match owner {
        Some((owner_tenant,)) if owner_tenant == *tenant_id.as_uuid() => {}
        _ => {
            return Err(VaultError::RotationNotFound {
                rotation_id: rotation_id.to_string(),
            })
        }
    }

    let row = sqlx::query(
        "SELECT old_version, new_version, grace_ends_at
         FROM shared.vault_confirm_rotation($1, $2)",
    )
    .bind(rid)
    .bind(confirmed_by)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("not found or expired") {
            VaultError::RotationNotFound {
                rotation_id: rotation_id.to_string(),
            }
        } else {
            VaultError::Database { reason: msg }
        }
    })?;

    let old_version = row.get::<i32, _>("old_version") as u32;
    let new_version = row.get::<i32, _>("new_version") as u32;
    let grace_ends_at: chrono::DateTime<chrono::Utc> = row.get("grace_ends_at");
    Ok((old_version, new_version, grace_ends_at))
}

/// Rollback to a previous version (creates a new version row with the same ciphertext).
///
/// secret-engine no longer calls this: two live versions sharing a ciphertext
/// are named to peers by no hash. It writes the old value again instead.
pub async fn rollback_secret(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
    target_version: u32,
    rolled_back_by: &str,
) -> Result<u32, VaultError> {
    let row = sqlx::query("SELECT new_version FROM shared.vault_rollback_secret($1, $2, $3, $4)")
        .bind(tenant_id.as_uuid())
        .bind(path)
        .bind(target_version as i32)
        .bind(rolled_back_by)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            if let Some(conflict) = rotation_pending(&e, path) {
                return conflict;
            }
            let msg = e.to_string();
            if msg.contains("secret not found") {
                VaultError::SecretNotFound {
                    path: path.to_string(),
                    version: None,
                }
            } else if msg.contains("not found or destroyed") {
                VaultError::SecretNotFound {
                    path: path.to_string(),
                    version: Some(target_version),
                }
            } else {
                VaultError::Database { reason: msg }
            }
        })?;

    Ok(row.get::<i32, _>("new_version") as u32)
}

/// Set a secret's rotation schedule (`Some((interval_secs, webhook_url))`) or
/// clear it (`None`). The lease-manager's sweep POSTs a reminder to the
/// webhook once `next_rotation_at` passes; a confirmed rotation moves
/// `next_rotation_at` to an interval after it (047).
///
/// Setting makes the secret ROTATION_REQUIRED, due one interval from now, or
/// when it is already due if that is sooner: changing the interval or the
/// webhook never postpones a reminder, nor silences an overdue one. A longer
/// interval takes effect from the next confirmed rotation.
///
/// Clearing removes the interval, webhook and due date whatever the type
/// (they may have been set by hand), and makes a ROTATION_REQUIRED secret
/// STALE_TTL, the default type and the only other type a schedule can be set
/// on. An EPHEMERAL secret expires rather than rotates: it takes no schedule,
/// and so never loses its type to one. A secret with no live version (every
/// version deleted or destroyed) takes no new schedule either.
///
/// Both reset the sweep's failure backoff (053), so a changed webhook is
/// tried at the next sweep. Neither moves `updated_at`, which 046 moves only
/// with `current_version` and replication orders writes by. Neither is
/// announced to peers: the schedule is this region's, and its lease-manager
/// is the one that reminds.
pub async fn set_rotation_schedule(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
    schedule: Option<(i32, &str)>,
) -> Result<(), VaultError> {
    let db_err = |e: sqlx::Error| VaultError::Database {
        reason: e.to_string(),
    };
    // The secret's lock, as every write takes it: a confirm in flight moves
    // next_rotation_at first, or after this.
    let (secret_id, secret_type): (Uuid, String) = sqlx::query_as(
        "SELECT id, secret_type FROM shared.secrets
         WHERE tenant_id = $1 AND path = $2 FOR NO KEY UPDATE",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or_else(|| VaultError::SecretNotFound {
        path: path.to_string(),
        version: None,
    })?;

    let update = match schedule {
        Some(_) if secret_type == "EPHEMERAL" => {
            return Err(VaultError::InvalidOperation {
                reason: format!(
                    "secret {path} is EPHEMERAL: it expires rather than rotates, \
                     so it takes no rotation schedule"
                ),
            })
        }
        // LEAST skips a NULL: no schedule yet, or one with no due date.
        Some(_) => {
            if latest_live_version(conn, &wslvault_core::SecretId(secret_id)).await? == 0 {
                return Err(VaultError::SecretNotFound {
                    path: path.to_string(),
                    version: None,
                });
            }
            "UPDATE shared.secrets
             SET secret_type = 'ROTATION_REQUIRED',
                 rotation_interval_seconds = $3,
                 webhook_url = $4,
                 next_rotation_at = LEAST(
                     CASE WHEN secret_type = 'ROTATION_REQUIRED' THEN next_rotation_at END,
                     now() + $3 * INTERVAL '1 second'),
                 rotation_failures = 0,
                 rotation_failed_at = NULL
             WHERE tenant_id = $1 AND path = $2"
        }
        None => {
            "UPDATE shared.secrets
             SET secret_type = CASE secret_type
                     WHEN 'ROTATION_REQUIRED' THEN 'STALE_TTL' ELSE secret_type END,
                 rotation_interval_seconds = NULL,
                 webhook_url = NULL,
                 next_rotation_at = NULL,
                 rotation_failures = 0,
                 rotation_failed_at = NULL
             WHERE tenant_id = $1 AND path = $2"
        }
    };
    let mut query = sqlx::query(update).bind(tenant_id.as_uuid()).bind(path);
    if let Some((interval_secs, webhook_url)) = schedule {
        query = query.bind(interval_secs).bind(webhook_url);
    }
    let updated = query
        .execute(&mut *conn)
        .await
        .map_err(db_err)?
        .rows_affected();
    if updated != 1 {
        return Err(VaultError::Database {
            reason: format!("setting the rotation schedule of {path} updated {updated} rows"),
        });
    }
    Ok(())
}

/// The write, rollback or new rotation was refused because a rotation of the
/// secret is still pending: SQLSTATE 55000 with a DETAIL of `{"expires_at"}`,
/// raised by `shared.vault_settle_rotations` (migration 047).
/// A write used to fail as a duplicate-key database error. Anything else is
/// left to the caller's mapping.
fn rotation_pending(e: &sqlx::Error, path: &str) -> Option<VaultError> {
    #[derive(serde::Deserialize)]
    struct Detail {
        expires_at: String,
    }
    let db = e
        .as_database_error()?
        .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()?;
    if db.code() != "55000" {
        return None;
    }
    let detail: Detail = serde_json::from_str(db.detail()?).ok()?;
    Some(VaultError::RotationPending {
        path: path.to_string(),
        expires_at: chrono::DateTime::parse_from_rfc3339(&detail.expires_at)
            .ok()?
            .with_timezone(&chrono::Utc),
    })
}

/// List all versions with lifecycle metadata for a secret (no ciphertext).
pub async fn list_version_history(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
) -> Result<Vec<wslvault_core::types::secret::VersionMeta>, VaultError> {
    let rows = sqlx::query(
        "SELECT version, status, created_by, created_at,
                deleted_at, deprecated_at, revoked_at, destroyed
         FROM shared.vault_list_version_history($1, $2)",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    let versions = rows
        .into_iter()
        .map(|r| {
            let status: VersionStatus = r
                .get::<Option<&str>, _>("status")
                .and_then(|s| s.parse().ok())
                .unwrap_or_default();
            wslvault_core::types::secret::VersionMeta {
                version: r.get::<i32, _>("version") as u32,
                status,
                created_by: r.get("created_by"),
                created_at: r.get("created_at"),
                deleted_at: r.get("deleted_at"),
                deprecated_at: r.get("deprecated_at"),
                revoked_at: r.get("revoked_at"),
                destroyed: r.get("destroyed"),
            }
        })
        .collect();

    Ok(versions)
}

/// Retrieve the active (pending_activation) rotation record for a secret path.
pub async fn get_active_rotation(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    path: &str,
) -> Result<Option<RotationRecord>, VaultError> {
    let row = sqlx::query(
        "SELECT r.id, r.secret_id, r.path, r.old_version, r.new_version,
                r.status, r.initiated_by, r.confirmed_by,
                r.created_at, r.confirmed_at, r.grace_ends_at, r.expires_at
         FROM shared.secret_rotations r
         JOIN shared.secrets s ON s.id = r.secret_id
         WHERE s.tenant_id = $1 AND s.path = $2
           AND r.status = 'pending_activation'
         ORDER BY r.created_at DESC
         LIMIT 1",
    )
    .bind(tenant_id.as_uuid())
    .bind(path)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(row.map(|r| RotationRecord {
        rotation_id: r.get::<uuid::Uuid, _>("id").to_string(),
        secret_id: r.get::<uuid::Uuid, _>("secret_id").to_string(),
        path: r.get("path"),
        old_version: r.get::<i32, _>("old_version") as u32,
        new_version: r.get::<i32, _>("new_version") as u32,
        status: r.get::<&str, _>("status").to_string(),
        initiated_by: r.get::<&str, _>("initiated_by").to_string(),
        confirmed_by: r.get("confirmed_by"),
        created_at: r.get("created_at"),
        confirmed_at: r.get("confirmed_at"),
        grace_ends_at: r.get("grace_ends_at"),
        expires_at: r.get("expires_at"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new secret written without an environment lands in the tenant's
    /// default one, and a later write without one leaves it alone.
    #[tokio::test]
    async fn a_new_secret_takes_the_tenant_default_environment() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = crate::pool::DbPool::connect(&config)
            .await
            .expect("connect to DATABASE_URL");
        let tenant = Uuid::now_v7();
        // Its quota row is inserted by trigger, under RLS for the app role.
        let mut setup = pool.begin_cross_tenant("test: tenant").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants
                 (id, slug, display_name, tier, root_key_id, tenant_kind,
                  allowed_environments, default_environment)
             VALUES ($1, $2, 'env test', 'shared', 'test', 'production', ARRAY['PROD'], 'PROD')",
        )
        .bind(tenant)
        .bind(format!("env-test-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();

        let tid = wslvault_core::TenantId(tenant);
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        for _ in 0..2 {
            upsert_secret_version(
                scope.conn(),
                &tid,
                "app/db",
                &SecretEngine::KvV2,
                "ciphertext",
                &Uuid::now_v7().to_string(),
                None,
                10,
                false,
                &HashMap::new(),
                None,
                None,
            )
            .await
            .unwrap();
        }
        let env: String = sqlx::query_scalar(
            "SELECT environment FROM shared.secrets WHERE tenant_id = $1 AND path = 'app/db'",
        )
        .bind(tenant)
        .fetch_one(&mut *scope.conn())
        .await
        .unwrap();
        assert_eq!(env, "PROD");
    }

    /// A rotation nobody confirms blocks the secret only until it expires
    /// (migration 047): while it is live a write, rollback or new rotation is a
    /// 409 saying when it expires, not a duplicate-key error; once it has
    /// expired the next write settles it, discards its candidate and takes its
    /// number, and a new rotation can start. Rotations a hand fix left behind
    /// are expired, never confirmed, and settling never removes a version that
    /// is not pending. A write also keeps the secret's grace period.
    #[tokio::test]
    async fn an_unconfirmed_rotation_blocks_writes_only_until_it_expires() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = crate::pool::DbPool::connect(&config)
            .await
            .expect("DATABASE_URL is set but the database is unreachable");
        let tenant = Uuid::now_v7();
        // Cross-tenant: creating a tenant also creates its quota row, which is
        // row-level secured, so this works as the app role too.
        let mut scope = pool
            .begin_cross_tenant("test: create tenant")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'rotation test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("rotation-test-{tenant}"))
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let tid = wslvault_core::TenantId(tenant);
        let path = "app/rotated";

        // One transaction per step, as one per request in the service: a
        // refused step aborts its transaction.
        async fn write(pool: &crate::pool::DbPool, tid: &TenantId) -> Result<u32, VaultError> {
            let mut scope = pool.begin_tenant(tid).await.unwrap();
            let (_, v) = upsert_secret_version(
                scope.conn(),
                tid,
                "app/rotated",
                &SecretEngine::KvV2,
                "ciphertext",
                "dek",
                None,
                10,
                false,
                &HashMap::new(),
                None,
                None,
            )
            .await?;
            scope.commit().await.unwrap();
            Ok(v)
        }
        async fn rotate(
            pool: &crate::pool::DbPool,
            tid: &TenantId,
            timeout_secs: Option<i32>,
        ) -> Result<(String, u32), VaultError> {
            let mut scope = pool.begin_tenant(tid).await.unwrap();
            let r = initiate_rotation(
                scope.conn(),
                tid,
                "app/rotated",
                "next",
                "dek",
                "test",
                None,
                timeout_secs,
            )
            .await?;
            scope.commit().await.unwrap();
            Ok(r)
        }
        async fn sql(pool: &crate::pool::DbPool, tid: &TenantId, sql: &str) -> String {
            let mut scope = pool.begin_tenant(tid).await.unwrap();
            let out = sqlx::query_scalar::<_, String>(sql)
                .bind(tid.as_uuid())
                .fetch_optional(scope.conn())
                .await
                .unwrap()
                .unwrap_or_default();
            scope.commit().await.unwrap();
            out
        }
        async fn read(
            pool: &crate::pool::DbPool,
            tid: &TenantId,
            version: Option<u32>,
        ) -> (u32, String) {
            let mut scope = pool.begin_tenant(tid).await.unwrap();
            let meta = get_secret_metadata(scope.conn(), tid, "app/rotated")
                .await
                .unwrap();
            let sv = get_secret_version(scope.conn(), &meta.id, "app/rotated", version)
                .await
                .unwrap();
            scope.commit().await.unwrap();
            (sv.version, sv.ciphertext)
        }
        let expire = "UPDATE shared.secret_rotations SET expires_at = now() - interval '1 second'
                      WHERE tenant_id = $1 AND status = 'pending_activation' RETURNING 'x'";
        let grace = "SELECT grace_period_seconds::text FROM shared.secrets WHERE tenant_id = $1";

        assert_eq!(write(&pool, &tid).await.unwrap(), 1);
        sql(
            &pool,
            &tid,
            "UPDATE shared.secrets SET grace_period_seconds = 120 WHERE tenant_id = $1
             RETURNING 'x'",
        )
        .await;
        assert_eq!(write(&pool, &tid).await.unwrap(), 2);
        assert_eq!(sql(&pool, &tid, grace).await, "120");

        // A live rotation refuses writes, rollbacks and a second rotation,
        // saying when it expires (not its id, which with write access is
        // enough to confirm it). A plain read still serves the confirmed
        // value; naming the pending version reads it.
        assert_eq!(rotate(&pool, &tid, None).await.unwrap().1, 3);
        assert_eq!(read(&pool, &tid, None).await, (2, "ciphertext".into()));
        assert_eq!(read(&pool, &tid, Some(3)).await, (3, "next".into()));
        let refused_by_it = |err: &VaultError| match err {
            VaultError::RotationPending { expires_at, .. } => {
                let left = *expires_at - chrono::Utc::now();
                left > chrono::Duration::hours(23) && left <= chrono::Duration::hours(24)
            }
            _ => false,
        };
        let err = write(&pool, &tid).await.unwrap_err();
        assert!(refused_by_it(&err), "{err:?}");
        assert_eq!(err.http_status(), 409);
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        let err = rollback_secret(scope.conn(), &tid, path, 1, "test")
            .await
            .unwrap_err();
        scope.rollback().await.unwrap();
        assert!(refused_by_it(&err), "{err:?}");
        let err = rotate(&pool, &tid, None).await.unwrap_err();
        assert!(refused_by_it(&err), "{err:?}");

        // Expired: the next write settles it, discards its candidate and takes
        // the version it held, as every peer numbers it.
        assert_eq!(sql(&pool, &tid, expire).await, "x");
        assert_eq!(write(&pool, &tid).await.unwrap(), 3);
        let state = "SELECT r.status || '/' || s.rotation_status || '/' ||
                            (SELECT count(*) FROM shared.secret_versions v
                             WHERE v.secret_id = s.id AND v.status = 'pending')
                     FROM shared.secret_rotations r JOIN shared.secrets s ON s.id = r.secret_id
                     WHERE r.tenant_id = $1 ORDER BY r.created_at DESC LIMIT 1";
        assert_eq!(sql(&pool, &tid, state).await, "expired/none/0");
        assert_eq!(read(&pool, &tid, None).await, (3, "ciphertext".into()));

        // A rotation can start again after one expired, settle on its own
        // expiry, and still be confirmed normally. Its window is clamped to a
        // minute .. a week.
        let window = "SELECT round(extract(epoch FROM expires_at - created_at))::text
                      FROM shared.secret_rotations
                      WHERE tenant_id = $1 AND status = 'pending_activation'";
        assert_eq!(rotate(&pool, &tid, Some(1)).await.unwrap().1, 4);
        assert_eq!(sql(&pool, &tid, window).await, "60");
        assert_eq!(sql(&pool, &tid, expire).await, "x");
        let (rotation, pending) = rotate(&pool, &tid, Some(i32::MAX)).await.unwrap();
        assert_eq!(pending, 4);
        assert_eq!(sql(&pool, &tid, window).await, "604800");
        let confirm = |rotation: String| {
            let pool = pool.clone();
            let tid = tid.clone();
            async move {
                let mut scope = pool.begin_tenant(&tid).await.unwrap();
                let r =
                    confirm_rotation(scope.conn(), &tid, "app/rotated", &rotation, "test").await?;
                scope.commit().await.unwrap();
                Ok::<_, VaultError>(r)
            }
        };
        let (old, new, _) = confirm(rotation).await.unwrap();
        assert_eq!((old, new), (3, 4));
        assert_eq!(read(&pool, &tid, None).await, (4, "next".into()));
        assert_eq!(write(&pool, &tid).await.unwrap(), 5);
        assert_eq!(sql(&pool, &tid, grace).await, "120");

        // A hand fix on 046 removed a rotation's candidate and let writes
        // through: version 6 is now a real value and 7 is current, but the
        // rotation is still pending. Confirming it would move current_version
        // back to 6, so it is refused, and the next write expires it.
        let (stale, pending) = rotate(&pool, &tid, None).await.unwrap();
        assert_eq!(pending, 6);
        let hand_fix = "WITH s AS (SELECT id FROM shared.secrets WHERE tenant_id = $1),
                 six AS (UPDATE shared.secret_versions v SET status = 'active', ciphertext = 'six'
                         FROM s WHERE v.secret_id = s.id AND v.version = 6
                         RETURNING v.secret_id),
                 seven AS (INSERT INTO shared.secret_versions
                               (secret_id, version, ciphertext, dek_id, status)
                           SELECT secret_id, 7, 'seven', 'dek', 'active' FROM six
                           RETURNING secret_id)
             UPDATE shared.secrets SET current_version = 7 FROM seven
             WHERE shared.secrets.id = seven.secret_id RETURNING 'x'";
        assert_eq!(sql(&pool, &tid, hand_fix).await, "x");
        let refused = confirm(stale).await.unwrap_err();
        assert!(
            matches!(refused, VaultError::RotationNotFound { .. }),
            "{refused:?}"
        );
        assert_eq!(refused.http_status(), 404);
        // So is an id nobody holds; a malformed one is the caller's mistake.
        let unknown = confirm(uuid::Uuid::now_v7().to_string()).await.unwrap_err();
        assert_eq!(unknown.http_status(), 404, "{unknown:?}");
        let malformed = confirm("not-a-uuid".into()).await.unwrap_err();
        assert_eq!(malformed.http_status(), 400, "{malformed:?}");
        assert_eq!(write(&pool, &tid).await.unwrap(), 8);
        assert_eq!(sql(&pool, &tid, state).await, "expired/none/0");
        assert_eq!(read(&pool, &tid, Some(6)).await, (6, "six".into()));

        // A hand fix that activated the candidate but left current_version
        // below it: settling expires the rotation but never removes a version
        // that is not pending. The write fails on the duplicate, for a human,
        // rather than delete a value someone meant to keep.
        assert_eq!(rotate(&pool, &tid, None).await.unwrap().1, 9);
        let activate = "UPDATE shared.secret_versions v SET status = 'active', ciphertext = 'nine'
                        FROM shared.secrets s
                        WHERE s.tenant_id = $1 AND v.secret_id = s.id AND v.version = 9
                        RETURNING 'x'";
        assert_eq!(sql(&pool, &tid, activate).await, "x");
        let err = write(&pool, &tid).await.unwrap_err();
        assert!(matches!(err, VaultError::Database { .. }), "{err:?}");
        assert_eq!(read(&pool, &tid, Some(9)).await, (9, "nine".into()));
        let finish = "UPDATE shared.secrets SET current_version = 9 WHERE tenant_id = $1
                      RETURNING 'x'";
        assert_eq!(sql(&pool, &tid, finish).await, "x");
        assert_eq!(write(&pool, &tid).await.unwrap(), 10);
        assert_eq!(read(&pool, &tid, Some(9)).await, (9, "nine".into()));

        // Settling skips a rotation that something else holds rather than
        // wait on it, which could deadlock. It counts as pending meanwhile.
        assert_eq!(rotate(&pool, &tid, None).await.unwrap().1, 11);
        assert_eq!(sql(&pool, &tid, expire).await, "x");
        let mut holding = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query(
            "SELECT 1 FROM shared.secret_rotations
             WHERE tenant_id = $1 AND status = 'pending_activation' FOR UPDATE",
        )
        .bind(tenant)
        .execute(holding.conn())
        .await
        .unwrap();
        let mut writing = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '3s'")
            .execute(writing.conn())
            .await
            .unwrap();
        let err = upsert_secret_version(
            writing.conn(),
            &tid,
            path,
            &SecretEngine::KvV2,
            "ciphertext",
            "dek",
            None,
            10,
            false,
            &HashMap::new(),
            None,
            None,
        )
        .await
        .unwrap_err();
        // Roll back before the next write: a dropped transaction's ROLLBACK is
        // sent later, by the task returning its connection to the pool, so its
        // locks could still be held and the write would see the rotation pending.
        writing.rollback().await.unwrap();
        holding.rollback().await.unwrap();
        assert!(matches!(err, VaultError::RotationPending { .. }), "{err:?}");
        assert_eq!(write(&pool, &tid).await.unwrap(), 11);

        // A deleted candidate is no longer pending: confirming it would serve
        // here a value no peer has. Confirm refuses it, and the next write
        // expires the rotation and takes its number.
        let (deleted, pending) = rotate(&pool, &tid, None).await.unwrap();
        assert_eq!(pending, 12);
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        let meta = get_secret_metadata(scope.conn(), &tid, path).await.unwrap();
        let n = soft_delete_versions(scope.conn(), &meta.id, &[12]).await;
        scope.commit().await.unwrap();
        assert_eq!(n.unwrap(), 1);
        let refused = confirm(deleted).await;
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(write(&pool, &tid).await.unwrap(), 12);
        assert_eq!(sql(&pool, &tid, state).await, "expired/none/0");

        // Confirm takes the secret's lock before the rotation's, as writes,
        // deletes and destroys do, so none of them can deadlock with it:
        // while a write holds the secret, a confirm waits holding nothing.
        let (rotation, pending) = rotate(&pool, &tid, None).await.unwrap();
        assert_eq!(pending, 13);
        let mut writing = pool.begin_tenant(&tid).await.unwrap();
        lock_secret(writing.conn(), &tid, path).await.unwrap();
        let confirming = tokio::spawn(confirm(rotation));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let mut probe = pool.begin_tenant(&tid).await.unwrap();
        let held = sqlx::query(
            "SELECT 1 FROM shared.secret_rotations
             WHERE tenant_id = $1 AND status = 'pending_activation' FOR UPDATE NOWAIT",
        )
        .bind(tenant)
        .execute(probe.conn())
        .await;
        probe.rollback().await.unwrap();
        writing.rollback().await.unwrap();
        assert!(held.is_ok(), "confirm locked the rotation first: {held:?}");
        assert_eq!(confirming.await.unwrap().unwrap().1, 13);
        assert_eq!(write(&pool, &tid).await.unwrap(), 14);

        // A hand fix that moved current_version to the candidate but left it
        // pending: settling never removes current_version or anything below.
        assert_eq!(rotate(&pool, &tid, None).await.unwrap().1, 15);
        let promote = "UPDATE shared.secrets SET current_version = 15 WHERE tenant_id = $1
                       RETURNING 'x'";
        assert_eq!(sql(&pool, &tid, promote).await, "x");
        assert_eq!(sql(&pool, &tid, expire).await, "x");
        assert_eq!(write(&pool, &tid).await.unwrap(), 16);
        assert_eq!(read(&pool, &tid, Some(15)).await, (15, "next".into()));
    }

    /// Destroying a version rewrites the outbox events that carry its value
    /// (057), found by the version_id they name: no ciphertext or DEK id,
    /// marked destroyed, the rest kept. Another version's events are left,
    /// a rollback's copy of the same value included, and so is an event that
    /// names no version_id. The rotation sweep's revoke scrubs the same way.
    #[tokio::test]
    async fn destroying_a_version_scrubs_its_value_from_the_outbox() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = crate::pool::DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but the database is unreachable");
        let tenant = Uuid::now_v7();
        let mut scope = pool.begin_cross_tenant("test: tenant").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, 'scrub-test-' || $1::text, 'scrub test', 'shared', 'test')",
        )
        .bind(tenant)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let tid = wslvault_core::TenantId(tenant);
        let path = "app/scrubbed";
        let ct = |n: u32| format!("ct-{tenant}-{n}");

        // Versions 1, 2 and 4, and 3, a rollback to 1 with its value.
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        for n in [1, 2, 0, 4] {
            if n == 0 {
                rollback_secret(scope.conn(), &tid, path, 1, "test")
                    .await
                    .unwrap();
                continue;
            }
            upsert_secret_version(
                scope.conn(),
                &tid,
                path,
                &SecretEngine::KvV2,
                &ct(n),
                "dek",
                None,
                10,
                false,
                &HashMap::new(),
                None,
                None,
            )
            .await
            .unwrap();
        }
        let meta = get_secret_metadata(scope.conn(), &tid, path).await.unwrap();
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM shared.secret_versions WHERE secret_id = $1 ORDER BY version",
        )
        .bind(meta.id.0)
        .fetch_all(scope.conn())
        .await
        .unwrap();
        // Announced as secret-engine does, version 1 twice, and once more by a
        // producer that names no version_id.
        let mut events = Vec::new();
        for (version_id, value) in [
            (Some(ids[0]), ct(1)),
            (Some(ids[0]), ct(1)),
            (Some(ids[1]), ct(2)),
            (Some(ids[2]), ct(1)),
            (Some(ids[3]), ct(4)),
            (None, ct(1)),
        ] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO system.replication_events (event_type, source_region, payload)
                 VALUES ('secret_upsert', 'here',
                         jsonb_strip_nulls(jsonb_build_object(
                             'tenant_id', $1::uuid, 'path', $2::text, 'version_id', $3::uuid,
                             'ciphertext', $4::text, 'dek_id', 'dek', 'updated_at', now())))
                 RETURNING id",
            )
            .bind(tenant)
            .bind(path)
            .bind(version_id)
            .bind(value)
            .fetch_one(scope.conn())
            .await
            .unwrap();
            events.push(id);
        }
        scope.commit().await.unwrap();

        let scrubbed = || async {
            let mut scrubbed = Vec::new();
            for (i, id) in events.iter().enumerate() {
                let p: serde_json::Value = sqlx::query_scalar(
                    "SELECT payload FROM system.replication_events WHERE id = $1",
                )
                .bind(id)
                .fetch_one(pool.inner())
                .await
                .unwrap();
                if p.get("ciphertext").is_none() {
                    assert_eq!(p.get("dek_id"), None, "{p}");
                    assert_eq!(p["destroyed"], true, "{p}");
                    assert_eq!(p["path"], path, "{p}");
                    assert!(p.get("version_id").is_some() && p.get("updated_at").is_some());
                    scrubbed.push(i);
                }
            }
            scrubbed
        };
        let destroy = |versions: &'static [u32]| {
            let (pool, tid, sid) = (pool.clone(), tid.clone(), meta.id.clone());
            async move {
                let mut scope = pool.begin_tenant(&tid).await.unwrap();
                destroy_versions(scope.conn(), &sid, versions)
                    .await
                    .unwrap();
                scope.commit().await.unwrap();
            }
        };
        assert_eq!(scrubbed().await, Vec::<usize>::new());
        destroy(&[1]).await;
        assert_eq!(scrubbed().await, [0, 1]);
        // Only the destroy scrubs: a soft delete, an announce's id_shared, or
        // a rewrite that keeps a value (a re-encryption) leaves the events.
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        let n = soft_delete_versions(scope.conn(), &meta.id, &[2]).await;
        sqlx::query(
            "UPDATE shared.secret_versions SET id_shared = true, ciphertext = ciphertext || '-re'
             WHERE secret_id = $1 AND NOT destroyed",
        )
        .bind(meta.id.0)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        assert_eq!(n.unwrap(), 1);
        assert_eq!(scrubbed().await, [0, 1]);
        destroy(&[2, 3]).await;
        assert_eq!(scrubbed().await, [0, 1, 2, 3]);

        // Version 4's grace period after a confirmed rotation ends. Rolled
        // back: the sweep revokes every tenant's.
        let mut sweep = pool.begin_cross_tenant("test: sweep").await.unwrap();
        sqlx::query(
            "INSERT INTO shared.secret_rotations
                 (secret_id, tenant_id, path, old_version, new_version, status, initiated_by,
                  grace_ends_at)
             VALUES ($1, $2, $3, 4, 5, 'confirmed', 'test', now() - interval '1 hour')",
        )
        .bind(meta.id.0)
        .bind(tenant)
        .bind(path)
        .execute(sweep.conn())
        .await
        .unwrap();
        sqlx::query("SELECT shared.vault_revoke_deprecated_versions(100000)")
            .execute(sweep.conn())
            .await
            .unwrap();
        let revoked: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM system.replication_events WHERE id = $1")
                .bind(events[4])
                .fetch_one(sweep.conn())
                .await
                .unwrap();
        assert_eq!(revoked.get("ciphertext"), None, "{revoked}");
        assert_eq!(revoked["destroyed"], true, "{revoked}");
        sweep.rollback().await.unwrap();
        assert_eq!(scrubbed().await, [0, 1, 2, 3]);

        // Pruning an event takes its version map with it.
        let mapped = "SELECT count(*) FROM system.replication_event_versions WHERE event_id = $1";
        let count = |id| {
            sqlx::query_scalar::<_, i64>(mapped)
                .bind(id)
                .fetch_one(pool.inner())
        };
        assert_eq!(count(events[0]).await.unwrap(), 1);
        sqlx::query("DELETE FROM system.replication_events WHERE id = $1")
            .bind(events[0])
            .execute(pool.inner())
            .await
            .unwrap();
        assert_eq!(count(events[0]).await.unwrap(), 0);

        // A destroy never scrubs the stub a prune left, though it raced the
        // prune and holds a map row to it.
        sqlx::query(
            "UPDATE system.replication_events SET payload = '{\"pruned\": true}' WHERE id = $1",
        )
        .bind(events[4])
        .execute(pool.inner())
        .await
        .unwrap();
        destroy(&[4]).await;
        let stub: serde_json::Value =
            sqlx::query_scalar("SELECT payload FROM system.replication_events WHERE id = $1")
                .bind(events[4])
                .fetch_one(pool.inner())
                .await
                .unwrap();
        assert_eq!(stub, serde_json::json!({"pruned": true}));

        // A version_id that is not a UUID maps nothing, and never fails the
        // write that emits it.
        for bad in [
            serde_json::json!(null),
            serde_json::json!("not-a-uuid"),
            serde_json::json!(5),
        ] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO system.replication_events (event_type, source_region, payload)
                 VALUES ('secret_upsert', 'here', jsonb_build_object('version_id', $1::jsonb))
                 RETURNING id",
            )
            .bind(&bad)
            .fetch_one(pool.inner())
            .await
            .unwrap_or_else(|e| panic!("version_id {bad} failed the write: {e}"));
            assert_eq!(count(id).await.unwrap(), 0);
        }
    }
}
