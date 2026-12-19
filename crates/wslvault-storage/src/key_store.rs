//! Key descriptor storage operations.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::pool::DbPool;
use wslvault_core::types::key::{KeyAlgorithm, KeyDescriptor, KeyId, KeyPurpose, KeyState};
use wslvault_core::VaultError;

fn parse_algorithm(s: &str) -> KeyAlgorithm {
    match s {
        "chacha20-poly1305" => KeyAlgorithm::ChaCha20Poly1305,
        "xchacha20-poly1305" => KeyAlgorithm::XChaCha20Poly1305,
        "ed25519" => KeyAlgorithm::Ed25519,
        _ => KeyAlgorithm::Aes256Gcm,
    }
}

fn algorithm_str(a: &KeyAlgorithm) -> &'static str {
    match a {
        KeyAlgorithm::Aes256Gcm => "aes-256-gcm",
        KeyAlgorithm::ChaCha20Poly1305 => "chacha20-poly1305",
        KeyAlgorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
        KeyAlgorithm::Ed25519 => "ed25519",
    }
}

fn parse_purpose(s: &str) -> KeyPurpose {
    match s {
        "root_kek" => KeyPurpose::RootKek,
        "tenant_kek" => KeyPurpose::TenantKek,
        "data_encryption" => KeyPurpose::DataEncryption,
        "signing" => KeyPurpose::Signing,
        "transit" => KeyPurpose::Transit,
        _ => KeyPurpose::DataEncryption,
    }
}

fn purpose_str(p: &KeyPurpose) -> &'static str {
    match p {
        KeyPurpose::RootKek => "root_kek",
        KeyPurpose::TenantKek => "tenant_kek",
        KeyPurpose::DataEncryption => "data_encryption",
        KeyPurpose::Signing => "signing",
        KeyPurpose::Transit => "transit",
    }
}

fn parse_state(s: &str) -> KeyState {
    match s {
        "rotating_out" => KeyState::RotatingOut,
        "retired" => KeyState::Retired,
        "destroyed" => KeyState::Destroyed,
        _ => KeyState::Active,
    }
}

fn state_str(s: &KeyState) -> &'static str {
    match s {
        KeyState::Active => "active",
        KeyState::RotatingOut => "rotating_out",
        KeyState::Retired => "retired",
        KeyState::Destroyed => "destroyed",
    }
}

/// Retrieve a key descriptor by ID.
pub async fn get_key_descriptor(
    pool: &DbPool,
    key_id: &KeyId,
) -> Result<KeyDescriptor, VaultError> {
    let row = sqlx::query(
        "SELECT id, version, algorithm, purpose, state, tenant_id, created_at, rotated_at, expires_at
         FROM system.key_descriptors WHERE id = $1",
    )
    .bind(key_id.0)
    .fetch_optional(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .ok_or_else(|| VaultError::KeyNotFound {
        key_id: key_id.to_string(),
    })?;

    Ok(KeyDescriptor {
        id: KeyId(row.get::<Uuid, _>("id")),
        version: row.get::<i32, _>("version") as u32,
        algorithm: parse_algorithm(row.get("algorithm")),
        purpose: parse_purpose(row.get("purpose")),
        state: parse_state(row.get("state")),
        tenant_id: row
            .get::<Option<Uuid>, _>("tenant_id")
            .map(|u| u.to_string()),
        created_at: row.get("created_at"),
        rotated_at: row.get("rotated_at"),
        expires_at: row.get("expires_at"),
    })
}

/// Get the active key for a given tenant and purpose.
pub async fn get_active_key(
    pool: &DbPool,
    tenant_id: &Uuid,
    purpose: &KeyPurpose,
) -> Result<KeyDescriptor, VaultError> {
    let row = sqlx::query(
        "SELECT id, version, algorithm, purpose, state, tenant_id, created_at, rotated_at, expires_at
         FROM system.key_descriptors
         WHERE tenant_id = $1 AND purpose = $2 AND state = 'active'
         ORDER BY version DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(purpose_str(purpose))
    .fetch_optional(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .ok_or_else(|| VaultError::KeyNotFound {
        key_id: format!("{}:{:?}", tenant_id, purpose),
    })?;

    Ok(KeyDescriptor {
        id: KeyId(row.get::<Uuid, _>("id")),
        version: row.get::<i32, _>("version") as u32,
        algorithm: parse_algorithm(row.get("algorithm")),
        purpose: parse_purpose(row.get("purpose")),
        state: parse_state(row.get("state")),
        tenant_id: row
            .get::<Option<Uuid>, _>("tenant_id")
            .map(|u| u.to_string()),
        created_at: row.get("created_at"),
        rotated_at: row.get("rotated_at"),
        expires_at: row.get("expires_at"),
    })
}

/// Insert a new key descriptor.
///
/// `Ok(false)` when a unique index already holds the row: the same key id and
/// version, or (for a tenant KEK) another KEK of that version for the tenant.
/// Nothing is written then; the caller decides whether that is a lost race.
pub async fn insert_key_descriptor(
    conn: &mut PgConnection,
    desc: &KeyDescriptor,
    wrapped_key: &str,
    parent_key_id: Option<&Uuid>,
) -> Result<bool, VaultError> {
    let res = sqlx::query(
        "INSERT INTO system.key_descriptors
         (id, version, algorithm, purpose, state, tenant_id, wrapped_key, parent_key_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT DO NOTHING",
    )
    .bind(desc.id.0)
    .bind(desc.version as i32)
    .bind(algorithm_str(&desc.algorithm))
    .bind(purpose_str(&desc.purpose))
    .bind(state_str(&desc.state))
    .bind(
        desc.tenant_id
            .as_ref()
            .and_then(|s| Uuid::parse_str(s).ok()),
    )
    .bind(wrapped_key)
    .bind(parent_key_id)
    .bind(desc.expires_at)
    .execute(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(res.rows_affected() == 1)
}

/// Emit a `dek_upsert` replication event carrying a data-encryption key wrapped
/// under the SHARED ROOT key (not the per-region tenant KEK, which never leaves
/// its region). A peer region's replication-agent inserts the row verbatim, and
/// its crypto-service unwraps it via the root-key fallback in the reload path.
///
/// Without this, a secret written in one region replicated its ciphertext and
/// `dek_id` to peers but not the key material, so peers failed to decrypt it
/// with "key not found". Write it in the same transaction as the key's row:
/// a DEK without its event is one the peer can never decrypt.
pub async fn emit_dek_upsert_event(
    conn: &mut PgConnection,
    source_region: &str,
    tenant_id: &str,
    key_id: &str,
    version: i32,
    dek_wrapped_root: &str,
) -> Result<(), VaultError> {
    let payload = serde_json::json!({
        "tenant_id": tenant_id,
        "key_id": key_id,
        "version": version,
        "algorithm": "aes-256-gcm",
        "dek_wrapped_root": dek_wrapped_root,
    });

    sqlx::query(
        "INSERT INTO system.replication_events (event_type, source_region, payload)
         VALUES ('dek_upsert', $1, $2)",
    )
    .bind(source_region)
    .bind(payload)
    .execute(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(())
}

/// Insert a descriptor for a key addressed by NAME rather than by id.
///
/// Transit keys are looked up as `/v1/transit/keys/:name`, so the name has to
/// be persisted or the key cannot be found again after a restart.
///
/// `wrapped_key` is the legacy copy under the root key (`""` for none) and
/// `crypto_wrapped_key` the copy wrapped by crypto-service (052).
///
/// `Ok(false)` when that tenant already holds this version of the name
/// (`uq_key_descriptors_tenant_name_version`): the key exists, or another
/// replica rotated it first. Nothing is written then.
pub async fn insert_named_key_descriptor(
    conn: &mut PgConnection,
    desc: &KeyDescriptor,
    wrapped_key: &str,
    crypto_wrapped_key: &str,
    key_name: &str,
) -> Result<bool, VaultError> {
    let inserted = sqlx::query(
        "INSERT INTO system.key_descriptors
         (id, version, algorithm, purpose, state, tenant_id, wrapped_key, expires_at, key_name,
          crypto_wrapped_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT DO NOTHING",
    )
    .bind(desc.id.0)
    .bind(desc.version as i32)
    .bind(algorithm_str(&desc.algorithm))
    .bind(purpose_str(&desc.purpose))
    .bind(state_str(&desc.state))
    .bind(
        desc.tenant_id
            .as_ref()
            .and_then(|s| Uuid::parse_str(s).ok()),
    )
    .bind(wrapped_key)
    .bind(desc.expires_at)
    .bind(key_name)
    .bind(crypto_wrapped_key)
    .execute(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .rows_affected();

    Ok(inserted == 1)
}

/// One stored version of a key addressed by name.
#[derive(Debug)]
pub struct NamedKeyVersion {
    pub key_name: String,
    pub version: u32,
    pub algorithm: KeyAlgorithm,
    /// The material, wrapped by its owner. For transit: the legacy copy under
    /// the root key, `""` when there is none.
    pub wrapped_key: String,
    /// The material wrapped by crypto-service; `None` until migrated (052).
    pub crypto_wrapped_key: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Every usable version (`active` or `rotating_out`) of a tenant's named keys
/// of one purpose, or of the one key `name`, ordered by name then version.
pub async fn list_named_key_versions(
    conn: &mut PgConnection,
    tenant_id: &Uuid,
    purpose: &KeyPurpose,
    name: Option<&str>,
) -> Result<Vec<NamedKeyVersion>, VaultError> {
    let rows = sqlx::query(
        "SELECT key_name, version, algorithm, wrapped_key, crypto_wrapped_key, created_at
         FROM system.key_descriptors
         WHERE tenant_id = $1 AND purpose = $2 AND key_name IS NOT NULL
           AND ($3::text IS NULL OR key_name = $3)
           AND state IN ('active', 'rotating_out')
         ORDER BY key_name, version",
    )
    .bind(tenant_id)
    .bind(purpose_str(purpose))
    .bind(name)
    .fetch_all(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(rows
        .into_iter()
        .map(|row| NamedKeyVersion {
            key_name: row.get("key_name"),
            version: row.get::<i32, _>("version") as u32,
            algorithm: parse_algorithm(row.get("algorithm")),
            wrapped_key: row.get("wrapped_key"),
            crypto_wrapped_key: row.get("crypto_wrapped_key"),
            created_at: row.get("created_at"),
        })
        .collect())
}

/// Store the crypto-service copy of one named key version that has only its
/// legacy copy (052).
///
/// Written only onto the row whose legacy copy is `legacy_wrapped`, the one
/// the caller unwrapped, and only while it has no copy yet: replicas that
/// migrate the same row at once keep the first, and a row destroyed and
/// recreated meanwhile is left alone. Never onto a destroyed row.
///
/// `Ok(false)` when nothing was written for one of those reasons.
pub async fn set_named_key_crypto_wrap(
    conn: &mut PgConnection,
    tenant_id: &Uuid,
    purpose: &KeyPurpose,
    name: &str,
    version: u32,
    legacy_wrapped: &str,
    crypto_wrapped: &str,
) -> Result<bool, VaultError> {
    let updated = sqlx::query(
        "UPDATE system.key_descriptors SET crypto_wrapped_key = $6
         WHERE tenant_id = $1 AND purpose = $2 AND key_name = $3 AND version = $4
           AND state <> 'destroyed' AND crypto_wrapped_key IS NULL AND wrapped_key = $5",
    )
    .bind(tenant_id)
    .bind(purpose_str(purpose))
    .bind(name)
    .bind(version as i32)
    .bind(legacy_wrapped)
    .bind(crypto_wrapped)
    .execute(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .rows_affected();
    Ok(updated == 1)
}

/// A named key version that has only its legacy copy.
#[derive(Debug)]
pub struct LegacyNamedKey {
    pub tenant_id: Uuid,
    pub key_name: String,
    pub version: u32,
    pub wrapped_key: String,
}

/// Every named key version of `purpose`, in any tenant, with a legacy copy
/// and no crypto-service copy yet, destroyed ones excepted.
///
/// Spans tenants: open the connection with `begin_cross_tenant`.
// ponytail: one unbatched SELECT; transit rows number tenants x keys x
// versions. Page by (tenant_id, key_name, version) if that passes ~10^5.
pub async fn list_legacy_only_named_keys(
    conn: &mut PgConnection,
    purpose: &KeyPurpose,
) -> Result<Vec<LegacyNamedKey>, VaultError> {
    let rows = sqlx::query(
        "SELECT tenant_id, key_name, version, wrapped_key FROM system.key_descriptors
         WHERE purpose = $1 AND key_name IS NOT NULL AND tenant_id IS NOT NULL
           AND state <> 'destroyed' AND crypto_wrapped_key IS NULL AND wrapped_key <> ''
         ORDER BY tenant_id, key_name, version",
    )
    .bind(purpose_str(purpose))
    .fetch_all(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    Ok(rows
        .into_iter()
        .map(|row| LegacyNamedKey {
            tenant_id: row.get("tenant_id"),
            key_name: row.get("key_name"),
            version: row.get::<i32, _>("version") as u32,
            wrapped_key: row.get("wrapped_key"),
        })
        .collect())
}

/// The highest version ever stored under a tenant's key name, in any state:
/// a new version must not reuse a retired or destroyed one's number.
pub async fn max_named_key_version(
    conn: &mut PgConnection,
    tenant_id: &Uuid,
    name: &str,
) -> Result<Option<u32>, VaultError> {
    let max: Option<i32> = sqlx::query_scalar(
        "SELECT max(version) FROM system.key_descriptors
         WHERE tenant_id = $1 AND key_name = $2",
    )
    .bind(tenant_id)
    .bind(name)
    .fetch_one(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    Ok(max.map(|v| v as u32))
}

/// Move a named key's `active` version(s) to `rotating_out`, ahead of
/// inserting the next one in the same transaction.
pub async fn retire_active_named_key(
    conn: &mut PgConnection,
    tenant_id: &Uuid,
    purpose: &KeyPurpose,
    name: &str,
) -> Result<(), VaultError> {
    sqlx::query(
        "UPDATE system.key_descriptors SET state = 'rotating_out', rotated_at = now()
         WHERE tenant_id = $1 AND purpose = $2 AND key_name = $3 AND state = 'active'",
    )
    .bind(tenant_id)
    .bind(purpose_str(purpose))
    .bind(name)
    .execute(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    Ok(())
}

/// A persisted key descriptor together with its wrapped (encrypted) key material.
///
/// Raw key bytes are never included here — only the wrapped form that must be
/// decrypted by the holder of the appropriate KEK before use.
#[derive(Debug)]
pub struct PersistedKeyEntry {
    /// Key identifier as a UUID string.
    pub key_id: String,
    /// Tenant that owns this key; `None` for root-scope keys.
    pub tenant_id: Option<String>,
    /// Monotonically increasing version counter.
    pub version: u32,
    /// The wrapped (encrypted) key material stored as a base64 envelope.
    pub wrapped_key: String,
    /// Caller-facing name, for keys addressed by name (transit). `None` for
    /// DEKs and KEKs.
    pub key_name: Option<String>,
    /// What the material is for. Transit keys can now be AES-256-GCM or
    /// Ed25519, and the two must never be confused on reload: treating a
    /// signing seed as a cipher key (or the reverse) is a silent downgrade.
    pub algorithm: KeyAlgorithm,
}

/// Fetch one key's wrapped material by id.
///
/// Supports lazy loading: the crypto-service warm-loads a bounded set at boot
/// and reaches for anything else on demand, rather than pulling every key ever
/// created into memory before it can serve a request.
pub async fn get_key_with_wrapped_key(
    pool: &DbPool,
    key_id: &Uuid,
) -> Result<Option<PersistedKeyEntry>, VaultError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, version, wrapped_key, key_name, algorithm
         FROM system.key_descriptors
         WHERE id = $1 AND state IN ('active', 'rotating_out')
         ORDER BY version DESC
         LIMIT 1",
    )
    .bind(key_id)
    .fetch_optional(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(row.map(|row| PersistedKeyEntry {
        key_name: row.get::<Option<String>, _>("key_name"),
        key_id: row.get::<Uuid, _>("id").to_string(),
        tenant_id: row
            .get::<Option<Uuid>, _>("tenant_id")
            .map(|u| u.to_string()),
        version: row.get::<i32, _>("version") as u32,
        wrapped_key: row.get("wrapped_key"),
        algorithm: parse_algorithm(row.get("algorithm")),
    }))
}

/// The newest loadable tenant KEK for one tenant, if any.
///
/// The crypto-service consults this before minting a KEK it has not cached:
/// a second KEK for the same tenant cannot be persisted (the unique index on
/// tenant, purpose and version refuses it) and would strand every DEK wrapped
/// under it.
pub async fn get_tenant_kek_with_wrapped_key(
    conn: &mut PgConnection,
    tenant_id: &Uuid,
) -> Result<Option<PersistedKeyEntry>, VaultError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, version, wrapped_key, key_name, algorithm
         FROM system.key_descriptors
         WHERE tenant_id = $1 AND purpose = 'tenant_kek'
           AND state IN ('active', 'rotating_out')
         ORDER BY version DESC
         LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(row.map(|row| PersistedKeyEntry {
        key_name: row.get::<Option<String>, _>("key_name"),
        key_id: row.get::<Uuid, _>("id").to_string(),
        tenant_id: row
            .get::<Option<Uuid>, _>("tenant_id")
            .map(|u| u.to_string()),
        version: row.get::<i32, _>("version") as u32,
        wrapped_key: row.get("wrapped_key"),
        algorithm: parse_algorithm(row.get("algorithm")),
    }))
}

/// Every stored version of one key id, oldest first.
///
/// The decrypt path needs the whole chain: a ciphertext written before a
/// rotation is still valid and still has to be readable.
pub async fn get_key_versions_with_wrapped_key(
    pool: &DbPool,
    key_id: &Uuid,
) -> Result<Vec<PersistedKeyEntry>, VaultError> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, version, wrapped_key, key_name, algorithm
         FROM system.key_descriptors
         WHERE id = $1 AND state IN ('active', 'rotating_out')
         ORDER BY version ASC",
    )
    .bind(key_id)
    .fetch_all(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(rows
        .into_iter()
        .map(|row| PersistedKeyEntry {
            key_name: row.get::<Option<String>, _>("key_name"),
            key_id: row.get::<Uuid, _>("id").to_string(),
            tenant_id: row
                .get::<Option<Uuid>, _>("tenant_id")
                .map(|u| u.to_string()),
            version: row.get::<i32, _>("version") as u32,
            wrapped_key: row.get("wrapped_key"),
            algorithm: parse_algorithm(row.get("algorithm")),
        })
        .collect())
}

/// Load all active keys of the given purpose from the database, returning
/// each entry together with its wrapped key material.
///
/// Used by the crypto-service on startup to rehydrate its in-memory key caches
/// from persisted state without ever writing raw key bytes to the database.
pub async fn list_active_keys_with_wrapped_key(
    pool: &DbPool,
    purpose: &KeyPurpose,
) -> Result<Vec<PersistedKeyEntry>, VaultError> {
    list_loadable_keys_with_wrapped_key(pool, purpose).await
}

/// Every key version the service must be able to *decrypt* with, not merely
/// the current one.
///
/// `rotating_out` is included deliberately. Loading only `active` rows was one
/// half of the reason a DEK rotation destroyed data: `rotate_dek` overwrote the
/// in-memory key and the superseded version — still present in the database,
/// still needed by every ciphertext written before the rotation — was never
/// read back. Ordering is version ASC so callers can build a newest-last chain.
///
/// `retired` and `destroyed` are excluded: those states are the deliberate
/// end of a key's life, and an operator who set them meant it.
pub async fn list_loadable_keys_with_wrapped_key(
    pool: &DbPool,
    purpose: &KeyPurpose,
) -> Result<Vec<PersistedKeyEntry>, VaultError> {
    list_recent_loadable_keys(pool, purpose, i64::MAX).await
}

/// The most recently created `limit` keys of a purpose, oldest-version-first
/// within each key.
///
/// Warm-load used to be unbounded: every crypto-service pod read EVERY key ever
/// created and AES-decrypted each one before it could answer a health check, so
/// startup time and resident memory grew with total write history. With lazy
/// hydration available for anything older, boot only needs what is actually hot.
pub async fn list_recent_loadable_keys(
    pool: &DbPool,
    purpose: &KeyPurpose,
    limit: i64,
) -> Result<Vec<PersistedKeyEntry>, VaultError> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, version, wrapped_key, key_name, algorithm FROM (
             SELECT id, tenant_id, version, wrapped_key, key_name, algorithm, created_at
             FROM system.key_descriptors
             WHERE purpose = $1 AND state IN ('active', 'rotating_out')
             ORDER BY created_at DESC
             LIMIT $2
         ) recent
         ORDER BY version ASC",
    )
    .bind(purpose_str(purpose))
    .bind(limit)
    .fetch_all(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    let entries = rows
        .into_iter()
        .map(|row| PersistedKeyEntry {
            key_name: row.get::<Option<String>, _>("key_name"),
            key_id: row.get::<Uuid, _>("id").to_string(),
            tenant_id: row
                .get::<Option<Uuid>, _>("tenant_id")
                .map(|u| u.to_string()),
            version: row.get::<i32, _>("version") as u32,
            wrapped_key: row.get("wrapped_key"),
            algorithm: parse_algorithm(row.get("algorithm")),
        })
        .collect();

    Ok(entries)
}

/// Transition a key to a new state (e.g. active -> rotating_out -> retired -> destroyed).
pub async fn update_key_state(
    conn: &mut PgConnection,
    key_id: &KeyId,
    new_state: &KeyState,
) -> Result<(), VaultError> {
    sqlx::query("UPDATE system.key_descriptors SET state = $2, rotated_at = now() WHERE id = $1")
        .bind(key_id.0)
        .bind(state_str(new_state))
        .execute(conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: e.to_string(),
        })?;

    Ok(())
}
