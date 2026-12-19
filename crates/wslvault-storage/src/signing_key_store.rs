//! Per-tenant token signing keys — `system.tenant_signing_keys`.
//!
//! See `024_tenant_signing_keys.sql` for why these exist. In short: tokens were
//! HS256 under one shared secret, so every service that could verify a token
//! could also mint one, and there was no cryptographic boundary between tenants
//! at the token layer.
//!
//! This module stores key *records*. It never sees a private key in the clear —
//! the caller wraps it before handing it over and unwraps after reading it back.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::pool::DbPool;
use wslvault_core::VaultError;

/// One signing key as stored.
#[derive(Debug, Clone)]
pub struct SigningKeyRecord {
    /// JWT `kid`. How a verifier selects this key.
    pub kid: String,
    /// Owning tenant, or `None` for the system key that signs superuser tokens.
    pub tenant_id: Option<Uuid>,
    /// base64url-unpadded Ed25519 public key — the `x` of an OKP JWK.
    pub public_key: String,
    /// PKCS#8 private key, wrapped by the crypto-service. Opaque here.
    pub wrapped_private_key: String,
    pub state: String,
}

/// The tenant's active signing key, or `None` if it has never signed anything.
pub async fn active_for_tenant(
    pool: &DbPool,
    tenant_id: &Uuid,
) -> Result<Option<SigningKeyRecord>, VaultError> {
    fetch_one(
        pool,
        "SELECT kid, tenant_id, public_key, wrapped_private_key, state
         FROM system.tenant_signing_keys
         WHERE tenant_id = $1 AND state = 'active'",
        Some(tenant_id),
    )
    .await
}

/// The active system key, which signs superuser tokens.
///
/// Superuser tokens are not bound to one tenant, so signing them with a
/// tenant's key would be a category error — and would let that tenant's key
/// mint cross-tenant authority.
pub async fn active_system_key(pool: &DbPool) -> Result<Option<SigningKeyRecord>, VaultError> {
    fetch_one(
        pool,
        "SELECT kid, tenant_id, public_key, wrapped_private_key, state
         FROM system.tenant_signing_keys
         WHERE tenant_id IS NULL AND state = 'active'",
        None,
    )
    .await
}

async fn fetch_one(
    pool: &DbPool,
    sql: &str,
    tenant_id: Option<&Uuid>,
) -> Result<Option<SigningKeyRecord>, VaultError> {
    let mut q = sqlx::query(sql);
    if let Some(t) = tenant_id {
        q = q.bind(t);
    }
    let row = q
        .fetch_optional(pool.inner())
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("signing key lookup failed: {e}"),
        })?;

    Ok(row.map(|r| SigningKeyRecord {
        kid: r.get("kid"),
        tenant_id: r.get::<Option<Uuid>, _>("tenant_id"),
        public_key: r.get("public_key"),
        wrapped_private_key: r.get("wrapped_private_key"),
        state: r.get("state"),
    }))
}

/// Keys of a live tenant, and the system key. A deleted tenant's keys are
/// left out even if they were never retired: its tenant was deleted before
/// deletion retired keys, or by an older pod during a rollout, or a login
/// created the key just as the tenant was deleted.
const LIVE_OWNER: &str = "(k.tenant_id IS NULL OR EXISTS (
        SELECT 1 FROM system.tenants t WHERE t.id = k.tenant_id AND t.deleted_at IS NULL))";

/// Look up one key by `kid`, if it is published (see [`publishable`]).
///
/// Verification needs `rotating_out` keys too: a token signed before a
/// rotation is still valid until its own `exp`. A `retired` key is not: it
/// used to verify here, regardless of state, while every other service's JWKS
/// had already dropped it, so retiring a compromised key left identity-service
/// accepting tokens it signed.
pub async fn by_kid(pool: &DbPool, kid: &str) -> Result<Option<SigningKeyRecord>, VaultError> {
    let row = sqlx::query(&format!(
        "SELECT kid, tenant_id, public_key, wrapped_private_key, state
         FROM system.tenant_signing_keys k
         WHERE kid = $1 AND state IN ('active', 'rotating_out') AND {LIVE_OWNER}"
    ))
    .bind(kid)
    .fetch_optional(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("signing key lookup failed: {e}"),
    })?;

    Ok(row.map(|r| SigningKeyRecord {
        kid: r.get("kid"),
        tenant_id: r.get::<Option<Uuid>, _>("tenant_id"),
        public_key: r.get("public_key"),
        wrapped_private_key: r.get("wrapped_private_key"),
        state: r.get("state"),
    }))
}

/// Every key a live token might have been signed with. Backs the JWKS endpoint.
///
/// `rotating_out` keys are included deliberately: dropping them the moment a
/// new key is issued would invalidate every token already in flight. A
/// deleted tenant's keys are not (see [`LIVE_OWNER`]).
pub async fn publishable(pool: &DbPool) -> Result<Vec<SigningKeyRecord>, VaultError> {
    let rows = sqlx::query(&format!(
        "SELECT kid, tenant_id, public_key, wrapped_private_key, state
         FROM system.tenant_signing_keys k
         WHERE state IN ('active', 'rotating_out') AND {LIVE_OWNER}
         ORDER BY created_at DESC"
    ))
    .fetch_all(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not list signing keys: {e}"),
    })?;

    Ok(rows
        .into_iter()
        .map(|r| SigningKeyRecord {
            kid: r.get("kid"),
            tenant_id: r.get::<Option<Uuid>, _>("tenant_id"),
            public_key: r.get("public_key"),
            wrapped_private_key: r.get("wrapped_private_key"),
            state: r.get("state"),
        })
        .collect())
}

/// Insert a newly generated key as the tenant's active one.
///
/// Races are resolved by the partial unique index on `(tenant_id) WHERE state =
/// 'active'`: two processes generating a first key for the same tenant at once
/// means one insert fails, and the caller re-reads rather than ending up with
/// two "active" keys that verifiers would have to choose between.
pub async fn insert_active(pool: &DbPool, key: &SigningKeyRecord) -> Result<(), VaultError> {
    sqlx::query(
        "INSERT INTO system.tenant_signing_keys
             (kid, tenant_id, algorithm, public_key, wrapped_private_key, state)
         VALUES ($1, $2, 'EdDSA', $3, $4, 'active')",
    )
    .bind(&key.kid)
    .bind(key.tenant_id)
    .bind(&key.public_key)
    .bind(&key.wrapped_private_key)
    .execute(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not store signing key: {e}"),
    })?;
    Ok(())
}

/// Retire a key so it stops signing but keeps verifying.
///
/// Rotation is deliberately two-phase. Deleting the old key immediately would
/// invalidate every token already issued under it; `rotating_out` keeps it in
/// JWKS until those expire naturally.
pub async fn mark_rotating_out(pool: &DbPool, kid: &str) -> Result<(), VaultError> {
    sqlx::query(
        "UPDATE system.tenant_signing_keys
         SET state = 'rotating_out', retired_at = now()
         WHERE kid = $1 AND state = 'active'",
    )
    .bind(kid)
    .execute(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not retire signing key: {e}"),
    })?;
    Ok(())
}

/// Retire every signing key of `tenant`, when it is deleted.
///
/// A retired key leaves the JWKS and stops verifying everywhere once caches
/// expire (`JWKS_CACHE_TTL`), including in a service with no revocation check.
/// The prompt cut-off is the revocation check, which refuses a deleted
/// tenant's tokens on the next request; this is the backstop. The system key
/// (`tenant_id IS NULL`) is never matched.
pub async fn retire_tenant_keys(conn: &mut PgConnection, tenant: Uuid) -> Result<(), VaultError> {
    sqlx::query(
        "UPDATE system.tenant_signing_keys
         SET state = 'retired', retired_at = COALESCE(retired_at, now())
         WHERE tenant_id = $1 AND state IN ('active', 'rotating_out')",
    )
    .bind(tenant)
    .execute(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("could not retire the tenant's signing keys: {e}"),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retiring a key must stop it verifying. `rotating_out` keys still verify,
    /// since tokens they signed are valid until their own `exp`.
    #[tokio::test]
    async fn a_retired_key_is_not_found_for_verification() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        let tenant = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'signing key test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("sk-test-{tenant}"))
        .execute(pool.inner())
        .await
        .expect("insert test tenant");
        for state in ["rotating_out", "retired"] {
            sqlx::query(
                "INSERT INTO system.tenant_signing_keys
                 (kid, tenant_id, public_key, wrapped_private_key, state)
                 VALUES ($1, $2, 'x', 'w', $3)",
            )
            .bind(format!("{state}-{tenant}"))
            .bind(tenant)
            .bind(state)
            .execute(pool.inner())
            .await
            .expect("insert signing key");
        }

        let rotating_out = by_kid(&pool, &format!("rotating_out-{tenant}")).await;
        assert!(rotating_out.unwrap().is_some());
        let retired = by_kid(&pool, &format!("retired-{tenant}")).await;
        assert!(retired.unwrap().is_none());

        // The rotating_out row would otherwise be published in a dev DB's JWKS.
        for sql in [
            "DELETE FROM system.tenant_signing_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(pool.inner())
                .await
                .expect("clean up");
        }
    }

    /// Deleting a tenant retires its keys, active and rotating out, and no
    /// other tenant's: `publishable` (the JWKS) and `by_kid` drop them. A
    /// second delete changes nothing.
    /// Runs in scopes, so it passes as the RLS-bound app role too.
    #[tokio::test]
    async fn a_deleted_tenants_keys_are_retired_and_no_others() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        let (deleted, kept) = (Uuid::now_v7(), Uuid::now_v7());
        let mut scope = pool.begin_cross_tenant("test setup").await.unwrap();
        for tenant in [deleted, kept] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'signing key test', 'shared', 'test')",
            )
            .bind(tenant)
            .bind(format!("sk-retire-{tenant}"))
            .execute(scope.conn())
            .await
            .expect("insert test tenant");
            for state in ["active", "rotating_out"] {
                sqlx::query(
                    "INSERT INTO system.tenant_signing_keys
                     (kid, tenant_id, public_key, wrapped_private_key, state)
                     VALUES ($1, $2, 'x', 'w', $3)",
                )
                .bind(format!("{state}-{tenant}"))
                .bind(tenant)
                .bind(state)
                .execute(scope.conn())
                .await
                .expect("insert signing key");
            }
        }
        scope.commit().await.unwrap();

        let id = wslvault_core::types::tenant::TenantId(deleted);
        crate::tenant_store::soft_delete_tenant(&pool, &id)
            .await
            .expect("delete tenant");
        assert!(matches!(
            crate::tenant_store::soft_delete_tenant(&pool, &id).await,
            Err(VaultError::TenantNotFound { .. })
        ));

        // Read in a scope: `publishable` uses the raw pool, which the app
        // role's RLS leaves empty.
        let mut scope = pool.begin_cross_tenant("test check").await.unwrap();
        let mut states: Vec<(String, String)> = sqlx::query_as(
            "SELECT kid, state FROM system.tenant_signing_keys WHERE tenant_id = ANY($1)",
        )
        .bind(vec![deleted, kept])
        .fetch_all(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        states.sort();
        let mut expected = vec![
            (format!("active-{deleted}"), "retired".to_string()),
            (format!("rotating_out-{deleted}"), "retired".to_string()),
            (format!("active-{kept}"), "active".to_string()),
            (format!("rotating_out-{kept}"), "rotating_out".to_string()),
        ];
        expected.sort();
        assert_eq!(states, expected);

        let mut scope = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM system.tenant_signing_keys WHERE tenant_id = ANY($1)",
            "DELETE FROM system.tenants WHERE id = ANY($1)",
        ] {
            sqlx::query(sql)
                .bind(vec![deleted, kept])
                .execute(scope.conn())
                .await
                .expect("clean up");
        }
        scope.commit().await.unwrap();
    }

    /// A deleted tenant's keys are neither served nor found for verification,
    /// even while still active: deleted before deletion retired keys, by an
    /// older pod, or created by a login racing the delete. The system key and
    /// a live tenant's keys still are. Reads on the raw pool, so it fails as
    /// the app role until those reads are scoped (not fixed here).
    #[tokio::test]
    async fn a_deleted_tenants_keys_are_not_served() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect DATABASE_URL");
        let (live, deleted) = (Uuid::now_v7(), Uuid::now_v7());
        let kid = |owner: &str| format!("served-{owner}-{live}");
        let mut scope = pool.begin_cross_tenant("test setup").await.unwrap();
        for tenant in [live, deleted] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'signing key test', 'shared', 'test')",
            )
            .bind(tenant)
            .bind(format!("sk-served-{tenant}"))
            .execute(scope.conn())
            .await
            .expect("insert test tenant");
        }
        // Deleted without retiring its keys, as an older pod does.
        sqlx::query("UPDATE system.tenants SET deleted_at = now() WHERE id = $1")
            .bind(deleted)
            .execute(scope.conn())
            .await
            .unwrap();
        // The system key as `rotating_out`: only one system key may be active.
        for (owner, tenant, state) in [
            ("live", Some(live), "active"),
            ("deleted", Some(deleted), "active"),
            ("system", None, "rotating_out"),
        ] {
            sqlx::query(
                "INSERT INTO system.tenant_signing_keys
                 (kid, tenant_id, public_key, wrapped_private_key, state)
                 VALUES ($1, $2, 'x', 'w', $3)",
            )
            .bind(kid(owner))
            .bind(tenant)
            .bind(state)
            .execute(scope.conn())
            .await
            .expect("insert signing key");
        }
        scope.commit().await.unwrap();

        let served: Vec<String> = publishable(&pool)
            .await
            .unwrap()
            .into_iter()
            .map(|k| k.kid)
            .collect();
        let mut found = vec![];
        for owner in ["live", "deleted", "system"] {
            found.push((
                served.contains(&kid(owner)),
                by_kid(&pool, &kid(owner)).await.unwrap().is_some(),
            ));
        }

        let mut scope = pool.begin_cross_tenant("test cleanup").await.unwrap();
        sqlx::query("DELETE FROM system.tenant_signing_keys WHERE kid = ANY($1)")
            .bind(vec![kid("live"), kid("deleted"), kid("system")])
            .execute(scope.conn())
            .await
            .expect("clean up");
        sqlx::query("DELETE FROM system.tenants WHERE id = ANY($1)")
            .bind(vec![live, deleted])
            .execute(scope.conn())
            .await
            .expect("clean up");
        scope.commit().await.unwrap();
        // (served in the JWKS, found for verification) for live, deleted, system.
        assert_eq!(found, [(true, true), (false, false), (true, true)]);
    }
}
