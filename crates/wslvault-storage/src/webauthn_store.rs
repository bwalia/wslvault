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
