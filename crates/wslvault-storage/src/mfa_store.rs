//! TOTP enrolments and recovery codes — `shared.mfa_totp`, `shared.mfa_recovery_codes`.
//!
//! The TOTP secret arrives here already wrapped by the crypto-service, so this
//! module never sees one in the clear. Recovery codes are stored as SHA-256
//! hashes for the same reason API keys are: neither table should be a
//! credential store.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

use wslvault_core::VaultError;

/// A TOTP enrolment.
#[derive(Debug, Clone)]
pub struct TotpEnrolment {
    pub api_key_id: Uuid,
    pub tenant_id: Uuid,
    /// Wrapped by the crypto-service. Opaque here.
    pub wrapped_secret: String,
    /// Highest TOTP step already accepted. A code at or below this is a replay.
    pub last_used_step: i64,
    /// `None` while enrolment is issued but unproven.
    pub confirmed_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl TotpEnrolment {
    /// Whether this enrolment can satisfy a login challenge.
    ///
    /// An unconfirmed enrolment must not: the user has been shown a secret but
    /// has not proven they can generate codes from it, so treating it as active
    /// would lock them out of their own account.
    pub fn is_active(&self) -> bool {
        self.confirmed_at.is_some()
    }
}

pub async fn find(
    conn: &mut PgConnection,
    api_key_id: Uuid,
) -> Result<Option<TotpEnrolment>, VaultError> {
    let row = sqlx::query(
        "SELECT api_key_id, tenant_id, wrapped_secret, last_used_step, confirmed_at
         FROM shared.mfa_totp WHERE api_key_id = $1",
    )
    .bind(api_key_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("mfa lookup failed: {e}"),
    })?;

    Ok(row.map(|r| TotpEnrolment {
        api_key_id: r.get("api_key_id"),
        tenant_id: r.get("tenant_id"),
        wrapped_secret: r.get("wrapped_secret"),
        last_used_step: r.get::<i64, _>("last_used_step"),
        confirmed_at: r.get("confirmed_at"),
    }))
}

/// Begin enrolment, replacing any unconfirmed attempt.
///
/// Re-enrolling over a *confirmed* enrolment is refused: that would let anyone
/// holding the API key silently swap out the second factor, which defeats the
/// point of having one. Removing MFA is a deliberate act via [`delete`].
pub async fn upsert_pending(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    tenant_id: Uuid,
    wrapped_secret: &str,
) -> Result<(), VaultError> {
    let result = sqlx::query(
        "INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret)
         VALUES ($1, $2, $3)
         ON CONFLICT (api_key_id) DO UPDATE
             SET wrapped_secret = EXCLUDED.wrapped_secret,
                 last_used_step = 0,
                 confirmed_at   = NULL
             WHERE shared.mfa_totp.confirmed_at IS NULL",
    )
    .bind(api_key_id)
    .bind(tenant_id)
    .bind(wrapped_secret)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not start MFA enrolment: {e}"),
    })?;

    if result.rows_affected() == 0 {
        return Err(VaultError::ValidationError {
            field: "mfa".into(),
            reason: "this key already has a confirmed authenticator; remove it before re-enrolling"
                .into(),
        });
    }
    Ok(())
}

/// Mark an enrolment confirmed, and make the key actually demand it.
///
/// Both updates commit together. `mfa_required` was previously only ever
/// written by the INSERT in `api_key_store` (see its `mfa_required ||
/// is_superuser` bind), so a key created without it stayed exempt no matter
/// what the holder enrolled — the UI told them "signing in with this key now
/// asks for a code" and it did not. Enrolling is the act of asking for the
/// protection, so it is what turns it on.
///
/// Splitting these across two statements would leave a window either way round:
/// required with nothing enrolled locks the holder out, enrolled without
/// required silently leaves them unprotected while telling them otherwise.
///
/// The enrolment row must exist. Setting `mfa_required` with no confirmed
/// authenticator is the lock-out case above, so a missing row rolls the
/// transaction back rather than flipping the flag alone.
///
/// Setting `mfa_required` true can never violate `superuser_requires_mfa`
/// (025_superuser.sql) — that constraint only forbids the false case.
pub async fn confirm(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    wrapped_secret: &str,
    step: i64,
) -> Result<(), VaultError> {
    // Only a pending enrolment: confirming twice must not rewind
    // `last_used_step`, which is the replay defence. And only the secret the
    // code was checked against: a re-enrol racing this request swaps in a new
    // secret the holder has never seen, and confirming that locks them out.
    let confirmed = sqlx::query(
        "UPDATE shared.mfa_totp
         SET confirmed_at = now(), last_used_step = $2
         WHERE api_key_id = $1 AND confirmed_at IS NULL AND wrapped_secret = $3",
    )
    .bind(api_key_id)
    .bind(step)
    .bind(wrapped_secret)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not confirm MFA enrolment: {e}"),
    })?;

    if confirmed.rows_affected() == 0 {
        return Err(VaultError::ValidationError {
            field: "mfa".into(),
            reason: "no enrolment to confirm".into(),
        });
    }

    // Not on a revoked key: a confirm that waited for a rotation would
    // otherwise leave the holder's authenticator on the key it replaced.
    let required = sqlx::query(
        "UPDATE shared.api_keys SET mfa_required = true WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(api_key_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not enable MFA on the key: {e}"),
    })?;
    if required.rows_affected() != 1 {
        return Err(VaultError::ValidationError {
            field: "api_key".into(),
            reason: "the key has been revoked".into(),
        });
    }

    Ok(())
}

/// Record a successfully used step, rejecting replays.
///
/// The `WHERE last_used_step < $2` is the replay defence, and it is in the
/// database rather than the application on purpose: two concurrent requests
/// presenting the same code both read the same `last_used_step`, so checking in
/// Rust and then writing would let both through. Here the second update matches
/// no row and the caller sees `false`.
pub async fn try_consume_step(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    step: i64,
) -> Result<bool, VaultError> {
    let result = sqlx::query(
        "UPDATE shared.mfa_totp SET last_used_step = $2
         WHERE api_key_id = $1 AND last_used_step < $2",
    )
    .bind(api_key_id)
    .bind(step)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not record the MFA step: {e}"),
    })?;

    Ok(result.rows_affected() > 0)
}

/// How long the key stays locked out after too many wrong codes, in seconds
/// rounded up and at most `max_secs`, or `None` if it is not locked out. A
/// lock set by hand to `'infinity'` is reported as `max_secs`.
///
/// Locks the enrolment row until the transaction ends. Without that, parallel
/// guesses all read the count before any of them recorded a failure, so a
/// burst of requests got far more than the allowed number of tries. With it,
/// they queue and each sees the failures before it.
pub async fn locked_out_for(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    max_secs: i64,
) -> Result<Option<i64>, VaultError> {
    // Epochs, not `locked_until - now()`: an infinite timestamp cannot be
    // subtracted, and that error made a hand-set lock answer 503.
    let remaining: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT CASE WHEN locked_until > now()
                     THEN LEAST(
                         ceil(extract(epoch FROM locked_until) - extract(epoch FROM now())),
                         $2
                     )::bigint END
         FROM shared.mfa_totp WHERE api_key_id = $1
         FOR UPDATE",
    )
    .bind(api_key_id)
    .bind(max_secs)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not read the MFA lockout: {e}"),
    })?;
    Ok(remaining.flatten())
}

/// Count a wrong code. Reaching `max_failures` locks the key for `lock_secs`,
/// and each further failure doubles the lock, up to `max_lock_secs`, until a
/// correct code clears the count.
///
/// The count never decays on its own. A plain renewal gave a holder of the
/// API key one more guess every `lock_secs` for ever (96 a day at 15 minutes);
/// doubling brings that down to about one a day once the cap is reached.
pub async fn record_failed_code(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    max_failures: i32,
    lock_secs: i32,
    max_lock_secs: i32,
) -> Result<(), VaultError> {
    // The exponent stops at 20 only so the shift cannot overflow: the cap is
    // reached long before. The count stops one short of the largest int:
    // incrementing that raised an error, which rolled the failure back.
    sqlx::query(
        "UPDATE shared.mfa_totp
            SET failed_attempts = LEAST(failed_attempts, 2147483646) + 1,
                locked_until = CASE WHEN LEAST(failed_attempts, 2147483646) + 1 >= $2
                                    THEN now() + LEAST(
                                        $3::bigint << LEAST(
                                            LEAST(failed_attempts, 2147483646) + 1 - $2,
                                            20
                                        ),
                                        $4::bigint
                                    ) * interval '1 second'
                                    ELSE locked_until END
          WHERE api_key_id = $1",
    )
    .bind(api_key_id)
    .bind(max_failures)
    .bind(lock_secs)
    .bind(max_lock_secs)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not record the failed MFA code: {e}"),
    })?;
    Ok(())
}

/// Reset the failure count after a correct code.
pub async fn clear_failed_codes(
    conn: &mut PgConnection,
    api_key_id: Uuid,
) -> Result<(), VaultError> {
    sqlx::query(
        "UPDATE shared.mfa_totp SET failed_attempts = 0, locked_until = NULL
          WHERE api_key_id = $1 AND (failed_attempts > 0 OR locked_until IS NOT NULL)",
    )
    .bind(api_key_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not reset the MFA failure count: {e}"),
    })?;
    Ok(())
}

/// Copy `from`'s confirmed enrolment and recovery codes to `to`, the key that
/// replaces it, with the TOTP secret re-wrapped for `to` (the wrap binds the
/// key id).
///
/// Everything else is kept as it is: the replay window (`last_used_step`),
/// the wrong-code count and lockout with the times that order them across
/// regions (055), and which recovery codes are spent. A new
/// key must not be a way to reset any of them. A confirmed enrolment is
/// inserted, so it replicates as one, by the same trigger as a confirmation.
///
/// Errors if `from` has no confirmed enrolment: the caller checked that it
/// does, in this transaction, before re-wrapping its secret.
pub async fn carry_enrolment(
    conn: &mut PgConnection,
    from: Uuid,
    to: Uuid,
    wrapped_for_to: &str,
) -> Result<(), VaultError> {
    let copied = sqlx::query(
        "INSERT INTO shared.mfa_totp
             (api_key_id, tenant_id, wrapped_secret, last_used_step, confirmed_at,
              failed_attempts, locked_until, last_failed_at, cleared_at)
         SELECT $2, tenant_id, $3, last_used_step, confirmed_at, failed_attempts, locked_until,
                last_failed_at, cleared_at
           FROM shared.mfa_totp
          WHERE api_key_id = $1 AND confirmed_at IS NOT NULL",
    )
    .bind(from)
    .bind(to)
    .bind(wrapped_for_to)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not carry the MFA enrolment: {e}"),
    })?;
    if copied.rows_affected() != 1 {
        return Err(VaultError::ValidationError {
            field: "mfa".into(),
            reason: "no confirmed enrolment to carry".into(),
        });
    }

    sqlx::query(
        "INSERT INTO shared.mfa_recovery_codes (api_key_id, tenant_id, code_hash, used_at, created_at)
         SELECT $2, tenant_id, code_hash, used_at, created_at
           FROM shared.mfa_recovery_codes WHERE api_key_id = $1",
    )
    .bind(from)
    .bind(to)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not carry the recovery codes: {e}"),
    })?;
    Ok(())
}

/// Remove an enrolment and its recovery codes.
///
/// In this region only. Replication never removes an enrolment (a peer
/// without one has only not heard of it), so a peer's next event for this key
/// restores it here unless it is removed in every region.
pub async fn delete(conn: &mut PgConnection, api_key_id: Uuid) -> Result<(), VaultError> {
    sqlx::query("DELETE FROM shared.mfa_totp WHERE api_key_id = $1")
        .bind(api_key_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("could not remove MFA enrolment: {e}"),
        })?;
    Ok(())
}

/// Replace this key's recovery codes with a fresh set.
pub async fn replace_recovery_codes(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    tenant_id: Uuid,
    hashes: &[String],
) -> Result<(), VaultError> {
    // No transaction of its own: the caller's ScopedTx already makes the
    // delete and the re-insert one atomic unit, and nesting one inside it
    // would be a savepoint pretending to be a transaction.
    sqlx::query("DELETE FROM shared.mfa_recovery_codes WHERE api_key_id = $1")
        .bind(api_key_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("could not clear old recovery codes: {e}"),
        })?;

    for hash in hashes {
        sqlx::query(
            "INSERT INTO shared.mfa_recovery_codes (api_key_id, tenant_id, code_hash)
             VALUES ($1, $2, $3)",
        )
        .bind(api_key_id)
        .bind(tenant_id)
        .bind(hash)
        .execute(&mut *conn)
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("could not store a recovery code: {e}"),
        })?;
    }

    Ok(())
}

/// How many recovery codes a key holds, and how many are still usable.
///
/// Counts only — the codes themselves are unrecoverable by design, and a hash
/// of a sixteen-character secret from a known alphabet is the secret, so
/// neither ever leaves this table.
pub async fn count_recovery_codes(
    conn: &mut PgConnection,
    api_key_id: Uuid,
) -> Result<(i64, i64), VaultError> {
    let row = sqlx::query(
        "SELECT count(*) AS total, count(*) FILTER (WHERE used_at IS NULL) AS unused
         FROM shared.mfa_recovery_codes WHERE api_key_id = $1",
    )
    .bind(api_key_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not count recovery codes: {e}"),
    })?;

    Ok((row.get("total"), row.get("unused")))
}

/// Burn a recovery code. Returns whether an unused one matched.
///
/// Single-use is enforced by `used_at IS NULL` in the UPDATE rather than a
/// read-then-write, so two requests racing the same code cannot both succeed.
pub async fn consume_recovery_code(
    conn: &mut PgConnection,
    api_key_id: Uuid,
    code_hashes: &[String],
) -> Result<bool, VaultError> {
    // Several candidate hashes, not one: a code typed today is hashed in the
    // canonical form, while rows written before separators were normalised hold
    // the hyphenated hash and cannot be recomputed. Matching any of them is
    // what keeps existing recovery codes working across that change.
    //
    // Still exactly one row: `used_at IS NULL` and the unique code, so a single
    // statement both finds and spends it and two concurrent attempts cannot
    // both succeed.
    let result = sqlx::query(
        "UPDATE shared.mfa_recovery_codes SET used_at = now()
         WHERE api_key_id = $1 AND code_hash = ANY($2) AND used_at IS NULL",
    )
    .bind(api_key_id)
    .bind(code_hashes)
    .execute(&mut *conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not consume a recovery code: {e}"),
    })?;

    Ok(result.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wslvault_core::types::tenant::TenantId;

    const MINUTE: i64 = 60;
    const DAY: i64 = 24 * 60 * MINUTE;

    /// Seconds the key is locked for past this transaction's `now()`.
    async fn lock_secs(conn: &mut PgConnection, key: Uuid) -> Option<i64> {
        sqlx::query_scalar(
            "SELECT extract(epoch FROM locked_until - now())::bigint
             FROM shared.mfa_totp WHERE api_key_id = $1",
        )
        .bind(key)
        .fetch_one(conn)
        .await
        .unwrap()
    }

    async fn fail(conn: &mut PgConnection, key: Uuid, times: usize) -> Vec<Option<i64>> {
        let mut locks = Vec::new();
        for _ in 0..times {
            record_failed_code(&mut *conn, key, 5, 15 * 60, 24 * 60 * 60)
                .await
                .unwrap();
            locks.push(lock_secs(conn, key).await);
        }
        locks
    }

    /// A tenant and a key in it, committed.
    async fn new_key(pool: &crate::pool::DbPool) -> (Uuid, Uuid) {
        let (tenant, key) = (Uuid::now_v7(), Uuid::now_v7());
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'mfa lockout test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("mfa-lockout-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'k', $3, 'wslv_mfa', 'test')",
        )
        .bind(key)
        .bind(tenant)
        .bind(key.as_bytes().to_vec())
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        (tenant, key)
    }

    async fn remove(pool: &crate::pool::DbPool, tenant: Uuid, key: Uuid) {
        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for (sql, id) in [
            ("DELETE FROM shared.api_keys WHERE id = $1", key),
            ("DELETE FROM system.tenants WHERE id = $1", tenant),
        ] {
            sqlx::query(sql)
                .bind(id)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    /// The lockout check holds the enrolment row until its transaction ends,
    /// so parallel guesses queue: a second check waits for the first guess to
    /// be recorded rather than reading the count before it. Needs Postgres.
    #[tokio::test]
    async fn the_lockout_check_holds_the_row() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = crate::pool::DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        let (tenant, key) = new_key(&pool).await;
        let mut setup = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        upsert_pending(setup.conn(), key, tenant, "w")
            .await
            .unwrap();
        setup.commit().await.unwrap();

        let mut first = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        assert_eq!(locked_out_for(first.conn(), key, DAY).await.unwrap(), None);
        let mut second = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(second.conn())
            .await
            .unwrap();
        let waited = locked_out_for(second.conn(), key, DAY).await;
        second.rollback().await.unwrap();
        first.rollback().await.unwrap();
        remove(&pool, tenant, key).await;
        assert!(
            waited.is_err(),
            "the second check must wait for the first transaction: {waited:?}"
        );
    }

    /// The 5th wrong code locks for 15 minutes and each one after it doubles
    /// the lock, up to a day. A correct code starts the count again. Needs
    /// Postgres; skipped when DATABASE_URL is unset. Runs in a tenant scope,
    /// so it passes as the RLS-bound app role too.
    #[tokio::test]
    async fn each_wrong_code_past_the_threshold_doubles_the_lock() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = crate::pool::DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        let (tenant, key) = new_key(&pool).await;

        // One transaction, so `now()` stands still and the locks are exact.
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        upsert_pending(scope.conn(), key, tenant, "w")
            .await
            .unwrap();
        let schedule = fail(scope.conn(), key, 13).await;
        let expected: Vec<Option<i64>> = [None, None, None, None]
            .into_iter()
            .chain([15, 30, 60, 120, 240, 480, 960, 1440, 1440].map(|m| Some(m * MINUTE)))
            .collect();
        assert_eq!(schedule, expected);
        assert_eq!(
            locked_out_for(scope.conn(), key, DAY).await.unwrap(),
            Some(1440 * MINUTE)
        );

        // However long the count has run, the lock stays a day. (Shifted
        // without a bound, this count would wrap the lock to 0.)
        sqlx::query(
            "UPDATE shared.mfa_totp SET failed_attempts = 2000000002 WHERE api_key_id = $1",
        )
        .bind(key)
        .execute(scope.conn())
        .await
        .unwrap();
        assert_eq!(fail(scope.conn(), key, 1).await, [Some(1440 * MINUTE)]);

        // At the largest count, a wrong code still counts and locks: the
        // increment used to overflow, and its error undid the failure.
        sqlx::query("UPDATE shared.mfa_totp SET failed_attempts = $2 WHERE api_key_id = $1")
            .bind(key)
            .bind(i32::MAX)
            .execute(scope.conn())
            .await
            .unwrap();
        assert_eq!(fail(scope.conn(), key, 1).await, [Some(1440 * MINUTE)]);

        // A lock set by hand to 'infinity' is a lock, reported as the cap.
        sqlx::query("UPDATE shared.mfa_totp SET locked_until = 'infinity' WHERE api_key_id = $1")
            .bind(key)
            .execute(scope.conn())
            .await
            .unwrap();
        assert_eq!(
            locked_out_for(scope.conn(), key, DAY).await.unwrap(),
            Some(DAY)
        );

        // A correct code clears it, and the next lock is 15 minutes again.
        clear_failed_codes(scope.conn(), key).await.unwrap();
        assert_eq!(locked_out_for(scope.conn(), key, DAY).await.unwrap(), None);
        assert_eq!(
            fail(scope.conn(), key, 6).await,
            [None, None, None, None, Some(15 * MINUTE), Some(30 * MINUTE)]
        );
        scope.rollback().await.unwrap();
        remove(&pool, tenant, key).await;
    }
}
