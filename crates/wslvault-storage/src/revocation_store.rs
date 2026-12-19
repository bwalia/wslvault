//! Durable token revocation — `system.revoked_tokens`.
//!
//! The identity-service held revocations in a process-local
//! `Arc<RwLock<HashSet<String>>>` until this module existed. That made
//! "revoke this token" untrue in three separate ways: the set lived in one
//! pod (the chart runs two, so revoking on A left the token live on B), it was
//! erased by every restart and rolling deploy, and nothing ever evicted an
//! entry, so it grew without bound. secret-engine never consulted it at all.
//!
//! # What is stored
//!
//! Only the SHA-256 of the raw token, hex-encoded — never the token. This
//! table would otherwise be a live credential store, and a database dump would
//! hand over working tokens. A hash is sufficient because revocation only ever
//! answers "is *this* token revoked", never "list them".
//!
//! # Revocations expire
//!
//! A revocation only has to outlive the token it revokes. Past the token's own
//! `exp` the JWT validator rejects it regardless, so [`reap_expired`] deletes
//! rows whose `expires_at` has passed. That is what keeps the table bounded.

use sqlx::Row;

use crate::pool::DbPool;
use wslvault_core::VaultError;

/// Hex-encoded SHA-256 of a raw token string.
///
/// Callers pass the raw token; hashing happens here so no caller can
/// accidentally persist the token itself.
pub fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Record a revocation. Idempotent — revoking twice is not an error.
///
/// `expires_at` is the token's own `exp` claim, as a Unix timestamp. It is
/// what makes the row reapable later; passing a value in the past means the
/// row is eligible for immediate reaping, which is harmless because the token
/// is already expired.
pub async fn revoke(
    pool: &DbPool,
    token: &str,
    tenant_id: &str,
    principal_id: &str,
    expires_at_unix: i64,
) -> Result<(), VaultError> {
    let expires_at = chrono::DateTime::from_timestamp(expires_at_unix, 0).ok_or_else(|| {
        VaultError::ValidationError {
            field: "expires_at".into(),
            reason: format!("token exp {expires_at_unix} is not a representable timestamp"),
        }
    })?;

    sqlx::query(
        "INSERT INTO system.revoked_tokens
             (token_hash, tenant_id, principal_id, expires_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (token_hash) DO NOTHING",
    )
    .bind(token_hash(token))
    .bind(tenant_id)
    .bind(principal_id)
    .bind(expires_at)
    .execute(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("failed to record token revocation: {e}"),
    })?;

    Ok(())
}

/// Record a revocation from a pre-computed token hash (lease-manager callback).
///
/// Same table as [`revoke`]. Idempotent. Do not pass a raw JWT.
pub async fn revoke_by_hash(
    pool: &DbPool,
    token_hash: &str,
    tenant_id: &str,
    principal_id: &str,
    expires_at_unix: i64,
) -> Result<(), VaultError> {
    if token_hash.len() != 64 || !token_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(VaultError::ValidationError {
            field: "token_hash".into(),
            reason: "token_hash must be 64 hex characters (SHA-256)".into(),
        });
    }

    let expires_at = chrono::DateTime::from_timestamp(expires_at_unix, 0).ok_or_else(|| {
        VaultError::ValidationError {
            field: "expires_at".into(),
            reason: format!("token exp {expires_at_unix} is not a representable timestamp"),
        }
    })?;

    sqlx::query(
        "INSERT INTO system.revoked_tokens
             (token_hash, tenant_id, principal_id, expires_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (token_hash) DO NOTHING",
    )
    .bind(token_hash)
    .bind(tenant_id)
    .bind(principal_id)
    .bind(expires_at)
    .execute(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("failed to record token revocation by hash: {e}"),
    })?;

    Ok(())
}

/// Whether this token must be refused: it has been revoked, `tenant_id` (the
/// token's own verified claim) names no live tenant, or `principal_id` (its
/// verified `sub`) names a revoked API key of that tenant.
///
/// Deleting a tenant only stamps `deleted_at`, and its tokens stayed valid
/// until `exp` (an hour for a login, longer for a service account). Asking
/// here, on every request, cuts them off as soon as the deletion commits, in
/// this region or, once replicated, in a peer, whatever key or secret signed
/// them. A missing tenant is refused as a deleted one is: no token can be
/// issued for it either (`signing_keys::issue`).
///
/// An API-key login's `sub` is the key's id. Revoking the key (or rotating it,
/// which revokes it) only stamps `revoked_at`, so its tokens stayed valid for
/// up to an hour; asking here cuts them off too. Only a key that exists and is
/// revoked is refused: a service account's `sub` is a UUID that is no key's
/// id, and the other login methods' are not UUIDs (`k8s:…`, `oidc:…`, a DN).
/// A key row is deleted only by erasing its tenant, which must be deleted
/// first, and the tenant check refuses that.
///
/// Propagates database errors rather than returning `false`. The caller must
/// **fail closed** on the error: answering "not revoked" because the database
/// was briefly unreachable is precisely the behaviour that made the old
/// in-memory implementation unsafe (a poisoned lock was treated as
/// "not revoked").
pub async fn is_revoked(
    pool: &DbPool,
    token: &str,
    tenant_id: &str,
    principal_id: &str,
) -> Result<bool, VaultError> {
    // No tenant has an id that is not a UUID.
    let Ok(tenant) = uuid::Uuid::parse_str(tenant_id) else {
        return Ok(true);
    };
    // NULL for a principal that is not a UUID: it matches no key.
    let api_key = uuid::Uuid::parse_str(principal_id).ok();
    // `token_hash` is `char(64)` and the hash is bound as `text`: without the
    // cast Postgres compares `token_hash::text` and scans the whole table on
    // every authenticated request (376 ms at 200k rows, 0.1 ms with it).
    //
    // The raw pool: under a role that RLS applies to (`wslvault_app`), the
    // rows of `revoked_tokens` and `api_keys` are invisible here and those two
    // checks fail open. Blocks the RLS switch; the planned fix is a SECURITY
    // DEFINER `system.token_refused`.
    let row = sqlx::query(
        "SELECT EXISTS (
             SELECT 1 FROM system.revoked_tokens
             WHERE token_hash = $1::bpchar AND expires_at > now()
         ) OR NOT EXISTS (
             SELECT 1 FROM system.tenants
             WHERE id = $2 AND deleted_at IS NULL
         ) OR EXISTS (
             SELECT 1 FROM shared.api_keys
             WHERE id = $3 AND tenant_id = $2 AND revoked_at IS NOT NULL
         ) AS revoked",
    )
    .bind(token_hash(token))
    .bind(tenant)
    .bind(api_key)
    .fetch_one(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: format!("revocation lookup failed: {e}"),
    })?;

    Ok(row.try_get::<bool, _>("revoked").unwrap_or(true))
}

/// Delete revocations for tokens that have since expired on their own.
///
/// Returns the number of rows reaped. Safe to run concurrently from any
/// replica.
pub async fn reap_expired(pool: &DbPool) -> Result<i64, VaultError> {
    let row = sqlx::query("SELECT system.reap_expired_revocations() AS reaped")
        .fetch_one(pool.inner())
        .await
        .map_err(|e| VaultError::Database {
            reason: format!("revocation reaper failed: {e}"),
        })?;

    Ok(row.try_get::<i64, _>("reaped").unwrap_or(0))
}

/// Wire this pool into `resolve_identity` so every HTTP handler that uses it
/// rejects revoked JWTs, those of revoked API keys and those of deleted
/// tenants. Call once at service startup when DATABASE_URL is set.
pub fn install_auth_revocation_checker(pool: DbPool) {
    wslvault_core::auth::set_token_revocation(std::sync::Arc::new(Checker(pool)));
}

struct Checker(DbPool);

#[async_trait::async_trait]
impl wslvault_core::auth::TokenRevocation for Checker {
    async fn is_revoked(
        &self,
        token: &str,
        tenant_id: &str,
        principal_id: &str,
    ) -> Result<bool, wslvault_core::auth::AuthFailure> {
        match is_revoked(&self.0, token, tenant_id, principal_id).await {
            Ok(v) => Ok(v),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "revocation lookup failed — denying (fail-closed)"
                );
                Err(wslvault_core::auth::AuthFailure(
                    "token revocation list is unavailable".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_and_distinct() {
        assert_eq!(token_hash("abc"), token_hash("abc"));
        assert_ne!(token_hash("abc"), token_hash("abd"));
    }

    #[test]
    fn hash_is_hex_sha256() {
        let h = token_hash("token");
        assert_eq!(h.len(), 64, "SHA-256 hex is 64 characters");
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// The raw token must never appear in what we persist.
    #[test]
    fn hash_does_not_contain_the_token() {
        let token = "wslv-super-secret-token-value";
        assert!(!token_hash(token).contains("secret"));
    }

    /// Deleting a tenant cuts off the tokens it already holds, and only its
    /// own. A tenant that does not exist, or an id that is not a UUID, is
    /// refused too. Skipped when DATABASE_URL is unset.
    #[tokio::test]
    async fn a_deleted_tenants_token_is_refused() {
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
        let (live, deleted) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let mut scope = pool.begin_cross_tenant("test setup").await.unwrap();
        for tenant in [live, deleted] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'revocation test', 'shared', 'test')",
            )
            .bind(tenant)
            .bind(format!("revocation-test-{tenant}"))
            .execute(scope.conn())
            .await
            .expect("insert test tenant");
        }
        scope.commit().await.unwrap();
        crate::tenant_store::soft_delete_tenant(
            &pool,
            &wslvault_core::types::tenant::TenantId(deleted),
        )
        .await
        .expect("delete tenant");

        // Never revoked: only the tenant decides.
        let token = format!("token-{live}");
        let refused = |tenant: String| {
            let (pool, token) = (&pool, &token);
            async move { is_revoked(pool, token, &tenant, "ci").await.unwrap() }
        };
        assert!(!refused(live.to_string()).await, "a live tenant's token");
        assert!(
            !refused(live.to_string().to_uppercase()).await,
            "any spelling of the id"
        );
        assert!(
            refused(deleted.to_string()).await,
            "a deleted tenant's token"
        );
        assert!(
            refused(uuid::Uuid::now_v7().to_string()).await,
            "no such tenant"
        );
        assert!(refused("acme".into()).await, "not a tenant id");

        // Through the checker every service installs. Not installed: only one
        // test may install it (`a_revoked_keys_tokens_are_refused`), since it
        // keeps the pool of the test runtime that installed it.
        let checker = Checker(pool.clone());
        let checked = |tenant: uuid::Uuid| {
            let (checker, token) = (&checker, &token);
            async move {
                use wslvault_core::auth::TokenRevocation;
                checker
                    .is_revoked(token, &tenant.to_string(), "ci")
                    .await
                    .unwrap()
            }
        };
        assert!(!checked(live).await);
        assert!(checked(deleted).await);

        // An explicit revocation of a live tenant's token. Last: the app role
        // cannot see `system.revoked_tokens` yet (RLS, not fixed here).
        revoke(&pool, &token, &live.to_string(), "ci", i64::from(i32::MAX))
            .await
            .expect("revoke");
        assert!(refused(live.to_string()).await, "a revoked token");
        assert!(checked(live).await);
        assert!(
            !is_revoked(&pool, "another token", &live.to_string(), "ci")
                .await
                .unwrap(),
            "only that token"
        );

        let mut scope = pool.begin_cross_tenant("test cleanup").await.unwrap();
        sqlx::query("DELETE FROM system.tenants WHERE id = ANY($1)")
            .bind(vec![live, deleted])
            .execute(scope.conn())
            .await
            .expect("clean up");
        sqlx::query("DELETE FROM system.revoked_tokens WHERE token_hash = $1::bpchar")
            .bind(token_hash(&token))
            .execute(scope.conn())
            .await
            .expect("clean up");
        scope.commit().await.unwrap();
    }

    /// Revoking an API key cuts off the tokens it already issued, and only
    /// those: a `sub` that is another key, no key, or not a UUID at all is
    /// unaffected, and so is a token of another tenant. Under a role RLS applies to, the check cannot see the key
    /// and lets the token through (see `is_revoked`); this pins that too.
    /// Skipped when DATABASE_URL is unset.
    #[tokio::test]
    async fn a_revoked_keys_tokens_are_refused() {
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
        let (tenant, elsewhere, key, other) = (
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
        );
        let mut scope = pool.begin_cross_tenant("test setup").await.unwrap();
        for id in [tenant, elsewhere] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'revoked key test', 'shared', 'test')",
            )
            .bind(id)
            .bind(format!("revoked-key-test-{id}"))
            .execute(scope.conn())
            .await
            .expect("insert test tenant");
        }
        for id in [key, other] {
            sqlx::query(
                "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
                 VALUES ($1, $2, $3, $4, 'wslv_rev', 'test')",
            )
            .bind(id)
            .bind(tenant)
            .bind(id.to_string())
            .bind(id.as_bytes().to_vec())
            .execute(scope.conn())
            .await
            .expect("insert test key");
        }
        scope.commit().await.unwrap();

        // A token as identity-service issues it for an API-key login.
        std::env::set_var(
            wslvault_core::auth::JWT_SECRET_ENV,
            "revocation-test-secret-at-least-32-bytes",
        );
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &serde_json::json!({
                "sub": key.to_string(),
                "tenant_id": tenant.to_string(),
                "policies": [],
                "exp": chrono::Utc::now().timestamp() + 3600,
            }),
            &jsonwebtoken::EncodingKey::from_secret(b"revocation-test-secret-at-least-32-bytes"),
        )
        .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        // The only test that installs it: the checker keeps this test
        // runtime's pool, which no other test's runtime can use.
        install_auth_revocation_checker(pool.clone());
        let t = tenant.to_string();
        let refused = |sub: String| {
            let (pool, token, t) = (&pool, &token, &t);
            async move { is_revoked(pool, token, t, &sub).await.unwrap() }
        };

        assert!(!refused(key.to_string()).await, "a live key's token");
        wslvault_core::auth::resolve_identity(&headers)
            .await
            .expect("a live key's token is accepted");

        let mut scope = pool.begin_cross_tenant("test revoke").await.unwrap();
        sqlx::query("UPDATE shared.api_keys SET revoked_at = now() WHERE id = $1")
            .bind(key)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();

        // Whether this role sees key rows through the raw pool: not when RLS
        // applies to it, as it does to `wslvault_app`.
        let visible: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM shared.api_keys WHERE id = $1)")
                .bind(key)
                .fetch_one(pool.inner())
                .await
                .unwrap();
        assert_eq!(
            refused(key.to_string()).await,
            visible,
            "a revoked key's token"
        );
        assert_eq!(
            wslvault_core::auth::is_token_revoked(&token, &t, &key.to_string())
                .await
                .unwrap(),
            visible,
            "through the checker every service installs"
        );
        assert_eq!(
            wslvault_core::auth::resolve_identity(&headers)
                .await
                .is_err(),
            visible,
            "through resolve_identity"
        );
        assert!(!refused(other.to_string()).await, "another key's token");
        assert!(
            !refused(uuid::Uuid::now_v7().to_string()).await,
            "a UUID that is no key: a service account's"
        );
        assert!(!refused("oidc:x:y".into()).await, "not a UUID");
        assert!(
            !is_revoked(&pool, &token, &elsewhere.to_string(), &key.to_string())
                .await
                .unwrap(),
            "another tenant's token"
        );

        let mut scope = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = ANY($1)",
            "DELETE FROM system.tenants WHERE id = ANY($1)",
        ] {
            sqlx::query(sql)
                .bind(vec![tenant, elsewhere])
                .execute(scope.conn())
                .await
                .expect("clean up");
        }
        scope.commit().await.unwrap();
    }

    /// A lookup that fails refuses the token. An unreachable database must not
    /// read as "not revoked". Needs no database: the pool points at a closed
    /// port.
    #[tokio::test]
    async fn the_checker_refuses_when_the_lookup_fails() {
        use wslvault_core::auth::TokenRevocation;
        let unreachable = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
            .unwrap();
        let checker = Checker(DbPool::from_pool(unreachable));
        let tenant = uuid::Uuid::now_v7().to_string();
        assert!(checker.is_revoked("token", &tenant, "ci").await.is_err());
    }
}
