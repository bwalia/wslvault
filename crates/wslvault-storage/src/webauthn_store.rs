//! Passkeys (WebAuthn credentials) of API keys — `shared.webauthn_credentials` (059).
//!
//! Only public keys are stored: a passkey's private key never leaves the
//! authenticator. Each function takes the caller's scoped connection, and
//! names the tenant as well as the key: RLS is not enforced yet (CLAUDE.md),
//! so the tenant filter is what keeps one tenant's scope off another's rows.

use sqlx::PgConnection;
use uuid::Uuid;

use wslvault_core::VaultError;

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

/// The most live passkeys one key may hold. Every login of the key carries
/// all of them (the browser's list, the ceremony held in memory), and so does
/// every replicated change of them, so the number has to stay small; two or
/// three devices is the expected case.
pub const MAX_PASSKEYS_PER_KEY: i64 = 20;

fn db_err(what: &str, e: sqlx::Error) -> VaultError {
    VaultError::Database {
        reason: format!("could not {what}: {e}"),
    }
}

/// The key's live passkeys, oldest first.
pub async fn list(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
) -> Result<Vec<StoredPasskey>, VaultError> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM shared.webauthn_credentials
          WHERE tenant_id = $1 AND api_key_id = $2 AND revoked_at IS NULL
          ORDER BY created_at, cred_id"
    ))
    .bind(tenant_id)
    .bind(api_key_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| db_err("read the passkeys", e))
}

/// One live passkey of the key, locked until the caller's transaction ends:
/// a sign-in verifies against it and stores its new counter, so two sign-ins
/// with one passkey are checked one after the other. `None` if the key holds
/// no such live passkey (removed since the sign-in began, say).
pub async fn lock_passkey(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
    cred_id: &[u8],
) -> Result<Option<StoredPasskey>, VaultError> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM shared.webauthn_credentials
          WHERE tenant_id = $1 AND api_key_id = $2 AND cred_id = $3 AND revoked_at IS NULL
          FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(api_key_id)
    .bind(cred_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| db_err("lock the passkey", e))
}

/// The user handle the key's passkeys share, revoked ones included, if it
/// has any.
pub async fn user_handle(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
) -> Result<Option<Uuid>, VaultError> {
    sqlx::query_scalar(
        "SELECT user_handle FROM shared.webauthn_credentials
          WHERE tenant_id = $1 AND api_key_id = $2 ORDER BY created_at LIMIT 1",
    )
    .bind(tenant_id)
    .bind(api_key_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| db_err("read the passkeys", e))
}

/// Add a passkey to a live key, and require a second factor of the key from
/// now on, as confirming an authenticator does.
///
/// The update comes first: it locks the key's row, so a rotation (which
/// revokes that row) either finishes first, and this finds the key revoked,
/// or waits for this, and two adds count the key's passkeys one after the
/// other: a key already holding [`MAX_PASSKEYS_PER_KEY`] is refused
/// (`QuotaExceeded`). A credential id any key holds or held, in any tenant,
/// is refused (WebAuthn §7.1): an authenticator of one's own can name any id.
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
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shared.webauthn_credentials
          WHERE tenant_id = $1 AND api_key_id = $2 AND revoked_at IS NULL",
    )
    .bind(p.tenant_id)
    .bind(p.api_key_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| db_err("count the key's passkeys", e))?;
    if held >= MAX_PASSKEYS_PER_KEY {
        return Err(VaultError::QuotaExceeded { reason: too_many() });
    }
    let taken: bool = sqlx::query_scalar("SELECT shared.webauthn_credential_taken($1)")
        .bind(&p.cred_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| db_err("check the credential id", e))?;
    if taken {
        return Err(VaultError::ValidationError {
            field: "passkey".into(),
            reason: "this passkey is already registered".into(),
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
            reason: "this passkey is already registered".into(),
        },
        other => db_err("store the passkey", other),
    })?;
    Ok(())
}

/// Why a key is refused another passkey.
pub fn too_many() -> String {
    format!(
        "this key already has {MAX_PASSKEYS_PER_KEY} passkeys: remove one before adding another"
    )
}

/// Lock a live key's row, which adding a passkey also takes first, before a
/// decision that depends on the key's passkeys: removing its last factor, or
/// confirming an authenticator beside a passkey. Its `mfa_required`, or
/// `None` if the key is revoked or not the tenant's.
pub async fn lock_key(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    tenant_id: Uuid,
) -> Result<Option<bool>, VaultError> {
    sqlx::query_scalar(
        "SELECT mfa_required FROM shared.api_keys
          WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(api_key_id)
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| db_err("lock the key", e))
}

/// Rename a live passkey. A trigger stamps `updated_at` after the previous
/// label's, so the rename wins in every region even where a peer's clock runs
/// ahead (059). `false` if the key holds no such live passkey.
pub async fn rename(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
    cred_id: &[u8],
    label: &str,
) -> Result<bool, VaultError> {
    let done = sqlx::query(
        "UPDATE shared.webauthn_credentials
            SET label = $4
          WHERE tenant_id = $1 AND api_key_id = $2 AND cred_id = $3 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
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
    tenant_id: Uuid,
    api_key_id: Uuid,
    cred_id: &[u8],
) -> Result<bool, VaultError> {
    let done = sqlx::query(
        "UPDATE shared.webauthn_credentials SET revoked_at = now()
          WHERE tenant_id = $1 AND api_key_id = $2 AND cred_id = $3 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(api_key_id)
    .bind(cred_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| db_err("revoke the passkey", e))?;
    Ok(done.rows_affected() == 1)
}

/// Store a sign-in: the passkey document with its new counter, and when.
/// Neither is announced to other regions. `false` if the passkey is no
/// longer live: the sign-in must then fail.
pub async fn record_use(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
    cred_id: &[u8],
    passkey: Option<&serde_json::Value>,
) -> Result<bool, VaultError> {
    let done = sqlx::query(
        "UPDATE shared.webauthn_credentials
            SET passkey = COALESCE($4, passkey), last_used_at = now()
          WHERE tenant_id = $1 AND api_key_id = $2 AND cred_id = $3 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(api_key_id)
    .bind(cred_id)
    .bind(passkey)
    .execute(&mut *conn)
    .await
    .map_err(|e| db_err("record the passkey's use", e))?;
    Ok(done.rows_affected() == 1)
}

/// The live passkeys with this credential id and user handle, of live keys
/// of live tenants: a sign-in that names no key. At most one, unless two
/// regions registered the same id at once.
///
/// The credential is what names the tenant, so the caller's connection is a
/// declared cross-tenant one (`begin_cross_tenant`).
pub async fn find_for_sign_in(
    conn: &mut PgConnection,
    cred_id: &[u8],
    user_handle: Uuid,
) -> Result<Vec<StoredPasskey>, VaultError> {
    sqlx::query_as(
        "SELECT w.api_key_id, w.tenant_id, w.cred_id, w.user_handle, w.passkey, w.label,
                w.backup_eligible, w.created_at, w.last_used_at
           FROM shared.webauthn_credentials w
           JOIN shared.api_keys k ON k.id = w.api_key_id
           JOIN system.tenants t ON t.id = w.tenant_id
          WHERE w.cred_id = $1 AND w.user_handle = $2 AND w.revoked_at IS NULL
            AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
            AND t.deleted_at IS NULL",
    )
    .bind(cred_id)
    .bind(user_handle)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| db_err("look up the passkey", e))
}

/// What a passkey is registered under, as the user's device shows it: the
/// key's name and its tenant's slug and display name.
pub async fn account_names(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    api_key_id: Uuid,
) -> Result<Option<(String, String, String)>, VaultError> {
    sqlx::query_as(
        "SELECT k.name, t.slug, t.display_name
           FROM shared.api_keys k JOIN system.tenants t ON t.id = k.tenant_id
          WHERE k.tenant_id = $1 AND k.id = $2",
    )
    .bind(tenant_id)
    .bind(api_key_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| db_err("read the key's name", e))
}
