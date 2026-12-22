//! Passkeys (WebAuthn credentials) of API keys — `shared.webauthn_credentials` (059).
//!
//! Only public keys are stored: a passkey's private key never leaves the
//! authenticator. Each function takes the caller's scoped connection.

use sqlx::PgConnection;
use uuid::Uuid;

use wslvault_core::VaultError;

/// Copy `from`'s live passkeys to `to`, the key that replaces it.
///
/// Each keeps its credential id, user handle, label and counter, so the same
/// authenticator signs in to the new key. The copies are announced with it,
/// by the same trigger as a new passkey. Returns how many were copied.
pub async fn carry(conn: &mut PgConnection, from: Uuid, to: Uuid) -> Result<u64, VaultError> {
    let copied = sqlx::query(
        "INSERT INTO shared.webauthn_credentials
             (api_key_id, tenant_id, cred_id, user_handle, passkey, label, backup_eligible,
              created_at, updated_at, last_used_at)
         SELECT $2, tenant_id, cred_id, user_handle, passkey, label, backup_eligible,
                created_at, updated_at, last_used_at
           FROM shared.webauthn_credentials
          WHERE api_key_id = $1 AND revoked_at IS NULL",
    )
    .bind(from)
    .bind(to)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not carry the passkeys: {e}"),
    })?;
    Ok(copied.rows_affected())
}

/// A live passkey of a key, as stored.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StoredPasskey {
    pub api_key_id: Uuid,
    pub tenant_id: Uuid,
    pub cred_id: Vec<u8>,
    pub user_handle: Uuid,
    /// The WebAuthn library's `Passkey`, serialised: public key and counter.
    pub passkey: serde_json::Value,
    pub label: String,
    pub backup_eligible: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

const COLUMNS: &str = "api_key_id, tenant_id, cred_id, user_handle, passkey, label, \
                       backup_eligible, created_at, last_used_at";

fn db_err(what: &str, e: sqlx::Error) -> VaultError {
    VaultError::Database {
        reason: format!("could not {what}: {e}"),
    }
}

/// The key's live passkeys, oldest first.
pub async fn list(
    conn: &mut PgConnection,
    api_key_id: Uuid,
) -> Result<Vec<StoredPasskey>, VaultError> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM shared.webauthn_credentials
          WHERE api_key_id = $1 AND revoked_at IS NULL ORDER BY created_at, cred_id"
    ))
    .bind(api_key_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| db_err("read the passkeys", e))
}

/// The user handle the key's passkeys share, revoked ones included, if it
/// has any.
pub async fn user_handle(
    conn: &mut PgConnection,
    api_key_id: Uuid,
) -> Result<Option<Uuid>, VaultError> {
    sqlx::query_scalar(
        "SELECT user_handle FROM shared.webauthn_credentials
          WHERE api_key_id = $1 ORDER BY created_at LIMIT 1",
    )
    .bind(api_key_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| db_err("read the passkeys", e))
}

/// Add a passkey to a live key, and require a second factor of the key from
/// now on, as confirming an authenticator does.
///
/// The update comes first: it locks the key's row, so a rotation (which
/// revokes that row and copies the key's passkeys) either finishes first, and
/// this finds the key revoked, or waits for this and copies the new one.
pub async fn add(conn: &mut PgConnection, p: &StoredPasskey) -> Result<(), VaultError> {
    let live = sqlx::query(
        "UPDATE shared.api_keys SET mfa_required = true
          WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
    )
    .bind(p.api_key_id)
    .bind(p.tenant_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| db_err("require a second factor of the key", e))?;
    if live.rows_affected() != 1 {
        return Err(VaultError::ValidationError {
            field: "api_key".into(),
            reason: "the key has been revoked".into(),
        });
    }
    sqlx::query(
        "INSERT INTO shared.webauthn_credentials
             (api_key_id, tenant_id, cred_id, user_handle, passkey, label, backup_eligible)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(p.api_key_id)
    .bind(p.tenant_id)
    .bind(&p.cred_id)
    .bind(p.user_handle)
    .bind(&p.passkey)
    .bind(&p.label)
    .bind(p.backup_eligible)
    .execute(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => VaultError::ValidationError {
            field: "passkey".into(),
            reason: "this passkey is already registered to the key".into(),
        },
        other => db_err("store the passkey", other),
    })?;
    Ok(())
}

/// Rename a live passkey. Stamped after its previous label, so the rename
/// wins in every region even where a peer's clock runs ahead. `false` if the
/// key holds no such live passkey.
pub async fn rename(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    cred_id: &[u8],
    label: &str,
) -> Result<bool, VaultError> {
    let done = sqlx::query(
        "UPDATE shared.webauthn_credentials
            SET label = $3,
                updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
          WHERE api_key_id = $1 AND cred_id = $2 AND revoked_at IS NULL",
    )
    .bind(api_key_id)
    .bind(cred_id)
    .bind(label)
    .execute(&mut *conn)
    .await
    .map_err(|e| db_err("rename the passkey", e))?;
    Ok(done.rows_affected() == 1)
}

/// Revoke a live passkey, in every region. `false` if the key holds no such
/// live passkey.
pub async fn revoke(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    cred_id: &[u8],
) -> Result<bool, VaultError> {
    let done = sqlx::query(
        "UPDATE shared.webauthn_credentials SET revoked_at = now()
          WHERE api_key_id = $1 AND cred_id = $2 AND revoked_at IS NULL",
    )
    .bind(api_key_id)
    .bind(cred_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| db_err("revoke the passkey", e))?;
    Ok(done.rows_affected() == 1)
}

/// Store a sign-in: the passkey document with its new counter, and when.
/// Neither is announced to other regions.
pub async fn record_use(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    cred_id: &[u8],
    passkey: Option<&serde_json::Value>,
) -> Result<(), VaultError> {
    sqlx::query(
        "UPDATE shared.webauthn_credentials
            SET passkey = COALESCE($3, passkey), last_used_at = now()
          WHERE api_key_id = $1 AND cred_id = $2",
    )
    .bind(api_key_id)
    .bind(cred_id)
    .bind(passkey)
    .execute(&mut *conn)
    .await
    .map_err(|e| db_err("record the passkey's use", e))?;
    Ok(())
}

/// The live passkeys with this credential id, of live keys of live tenants:
/// a sign-in that names no key. Normally one; two only while a rotation's
/// revocation has yet to reach this region.
///
/// The credential is what names the tenant, so the caller's connection is a
/// declared cross-tenant one (`begin_cross_tenant`).
pub async fn find_for_sign_in(
    conn: &mut PgConnection,
    cred_id: &[u8],
) -> Result<Vec<StoredPasskey>, VaultError> {
    sqlx::query_as(
        "SELECT w.api_key_id, w.tenant_id, w.cred_id, w.user_handle, w.passkey, w.label,
                w.backup_eligible, w.created_at, w.last_used_at
           FROM shared.webauthn_credentials w
           JOIN shared.api_keys k ON k.id = w.api_key_id
           JOIN system.tenants t ON t.id = w.tenant_id
          WHERE w.cred_id = $1 AND w.revoked_at IS NULL
            AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
            AND t.deleted_at IS NULL",
    )
    .bind(cred_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| db_err("look up the passkey", e))
}

/// What a passkey is registered under, as the user's device shows it: the
/// key's name and its tenant's slug and display name.
pub async fn account_names(
    conn: &mut PgConnection,
    api_key_id: Uuid,
) -> Result<Option<(String, String, String)>, VaultError> {
    sqlx::query_as(
        "SELECT k.name, t.slug, t.display_name
           FROM shared.api_keys k JOIN system.tenants t ON t.id = k.tenant_id
          WHERE k.id = $1",
    )
    .bind(api_key_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| db_err("read the key's name", e))
}
