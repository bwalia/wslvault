//! Tenant CRUD operations against the system.tenants table.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::pool::DbPool;
use wslvault_core::types::secret::SecretEnvironment;
use wslvault_core::types::tenant::{Tenant, TenantId, TenantKind, TenantTier};
use wslvault_core::VaultError;

/// Map a tier string from the database to the enum.
fn parse_tier(s: &str) -> TenantTier {
    match s {
        "dedicated" => TenantTier::Dedicated,
        "sovereign" => TenantTier::Sovereign,
        _ => TenantTier::Shared,
    }
}

/// Map the enum to a database tier string.
fn tier_str(tier: &TenantTier) -> &'static str {
    match tier {
        TenantTier::Shared => "shared",
        TenantTier::Dedicated => "dedicated",
        TenantTier::Sovereign => "sovereign",
    }
}

fn parse_kind(s: &str) -> TenantKind {
    s.parse().unwrap_or(TenantKind::Project)
}

fn parse_env_list(raw: Vec<String>) -> Vec<SecretEnvironment> {
    raw.into_iter()
        .filter_map(|s| s.parse::<SecretEnvironment>().ok())
        .collect()
}

fn env_list_strs(envs: &[SecretEnvironment]) -> Vec<String> {
    envs.iter().map(|e| e.as_str().to_string()).collect()
}

fn parse_env(s: &str) -> SecretEnvironment {
    s.parse().unwrap_or(SecretEnvironment::Int)
}

const TENANT_COLS: &str = "id, slug, display_name, tier, root_key_id, tenant_kind, \
     allowed_environments, default_environment, tags, created_at, updated_at, deleted_at";

fn row_to_tenant(row: sqlx::postgres::PgRow) -> Tenant {
    let allowed: Vec<String> = row.get("allowed_environments");
    let default_env: String = row.get("default_environment");
    let tags: Vec<String> = row.get("tags");
    let kind_s: String = row.get("tenant_kind");
    Tenant {
        id: TenantId(row.get::<Uuid, _>("id")),
        slug: row.get("slug"),
        display_name: row.get("display_name"),
        tier: parse_tier(row.get("tier")),
        root_key_id: row.get("root_key_id"),
        tenant_kind: parse_kind(&kind_s),
        allowed_environments: {
            let parsed = parse_env_list(allowed);
            if parsed.is_empty() {
                parse_kind(&kind_s).default_allowed()
            } else {
                parsed
            }
        },
        default_environment: parse_env(&default_env),
        tags,
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        deleted_at: row.get("deleted_at"),
    }
}

/// Retrieve a tenant by its ID.
/// A soft-deleted tenant is reported as not found, like `get_tenant_by_slug`.
pub async fn get_tenant(pool: &DbPool, tenant_id: &TenantId) -> Result<Tenant, VaultError> {
    let row = sqlx::query(&format!(
        "SELECT {TENANT_COLS} FROM system.tenants WHERE id = $1 AND deleted_at IS NULL"
    ))
    .bind(tenant_id.as_uuid())
    .fetch_optional(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .ok_or_else(|| VaultError::TenantNotFound {
        tenant_id: tenant_id.to_string(),
    })?;

    Ok(row_to_tenant(row))
}

/// Retrieve a tenant by its slug.
pub async fn get_tenant_by_slug(pool: &DbPool, slug: &str) -> Result<Tenant, VaultError> {
    let row = sqlx::query(&format!(
        "SELECT {TENANT_COLS} FROM system.tenants WHERE slug = $1 AND deleted_at IS NULL"
    ))
    .bind(slug)
    .fetch_optional(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?
    .ok_or_else(|| VaultError::TenantNotFound {
        tenant_id: slug.to_string(),
    })?;

    Ok(row_to_tenant(row))
}

/// Create a new tenant.
pub async fn create_tenant(pool: &DbPool, tenant: &Tenant) -> Result<(), VaultError> {
    sqlx::query(
        "INSERT INTO system.tenants (
            id, slug, display_name, tier, root_key_id,
            tenant_kind, allowed_environments, default_environment, tags
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(tenant.id.as_uuid())
    .bind(&tenant.slug)
    .bind(&tenant.display_name)
    .bind(tier_str(&tenant.tier))
    .bind(&tenant.root_key_id)
    .bind(tenant.tenant_kind.as_str())
    .bind(env_list_strs(&tenant.allowed_environments))
    .bind(tenant.default_environment.as_str())
    .bind(&tenant.tags)
    .execute(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(())
}

/// Soft-delete a tenant by stamping `deleted_at`.
///
/// Only affects rows that are not already deleted; returns `TenantNotFound`
/// when no active row matches so callers can distinguish a no-op from success.
pub async fn soft_delete_tenant(pool: &DbPool, tenant_id: &TenantId) -> Result<(), VaultError> {
    let result = sqlx::query(
        "UPDATE system.tenants SET deleted_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(tenant_id.as_uuid())
    .execute(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    if result.rows_affected() == 0 {
        return Err(VaultError::TenantNotFound {
            tenant_id: tenant_id.to_string(),
        });
    }

    Ok(())
}

/// List all active tenants.
pub async fn list_tenants(pool: &DbPool) -> Result<Vec<Tenant>, VaultError> {
    let rows = sqlx::query(&format!(
        "SELECT {TENANT_COLS} FROM system.tenants WHERE deleted_at IS NULL ORDER BY slug"
    ))
    .fetch_all(pool.inner())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    Ok(rows.into_iter().map(row_to_tenant).collect())
}

/// A tenant's slug and whether it is deleted, erased or not, for an
/// erasure's checks. `None` when there is no such tenant.
pub async fn erasure_target(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
) -> Result<Option<(String, bool)>, VaultError> {
    let row = sqlx::query(
        "SELECT slug, deleted_at IS NOT NULL AS deleted FROM system.tenants WHERE id = $1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    Ok(row.map(|r| (r.get("slug"), r.get("deleted"))))
}

/// What `system.erase_tenant` did (migration 051).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Erasure {
    pub slug: String,
    /// When the tenant was first erased: a re-run keeps it.
    pub erased_at: chrono::DateTime<chrono::Utc>,
    pub erased_by: String,
    pub already_erased: bool,
    /// Rows deleted per table; for `system.replication_events`, events
    /// redacted.
    pub counts: std::collections::BTreeMap<String, i64>,
}

/// Erase a deleted tenant for good, in the caller's transaction: its secrets,
/// keys, policies and every other row it owns go, its replication events are
/// redacted, and its row stays as a tombstone. See migration 051.
///
/// `TenantNotFound` when there is no such tenant, `InvalidOperation` when it
/// is not deleted. Safe to run again.
pub async fn erase_tenant(
    conn: &mut PgConnection,
    tenant_id: &TenantId,
    erased_by: &str,
    erased_at: chrono::DateTime<chrono::Utc>,
) -> Result<Erasure, VaultError> {
    let done: serde_json::Value = sqlx::query_scalar("SELECT system.erase_tenant($1, $2, $3)")
        .bind(tenant_id.as_uuid())
        .bind(erased_by)
        .bind(erased_at)
        .fetch_one(conn)
        .await
        .map_err(|e| {
            let code = e.as_database_error().and_then(|d| d.code());
            match code.as_deref() {
                Some("P0002") => VaultError::TenantNotFound {
                    tenant_id: tenant_id.to_string(),
                },
                Some("55000") => VaultError::InvalidOperation {
                    reason: "the tenant is not deleted: delete it before erasing it".into(),
                },
                _ => VaultError::Database {
                    reason: e.to_string(),
                },
            }
        })?;
    serde_json::from_value(done).map_err(|e| VaultError::Internal {
        reason: format!("unexpected result from system.erase_tenant: {e}"),
    })
}

/// Every erased tenant. `system.tenants` is not row-level secured.
pub async fn erased_tenant_ids(pool: &DbPool) -> Result<Vec<Uuid>, VaultError> {
    sqlx::query_scalar("SELECT id FROM system.tenants WHERE erased_at IS NOT NULL")
        .fetch_all(pool.inner())
        .await
        .map_err(|e| VaultError::Database {
            reason: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> Option<DbPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        Some(
            DbPool::connect(&config)
                .await
                .expect("connect DATABASE_URL"),
        )
    }

    /// A tenant with a row in every table an erasure empties, a dedicated
    /// schema, replication events and parked events naming it, and the
    /// audit record and revoked token an erasure keeps. Cross-tenant, as the
    /// app role cannot otherwise create a tenant (its quota row is secured).
    async fn seed(pool: &DbPool, deleted: bool) -> Uuid {
        let t = Uuid::now_v7();
        let mut scope = pool.begin_cross_tenant("test: seed tenant").await.unwrap();
        let c = scope.conn();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id, tags)
             VALUES ($1, $2, 'Erasure Test Ltd', 'dedicated', 'rk-test', '{acme,eu}')",
        )
        .bind(t)
        .bind(format!("erase-{t}"))
        .execute(&mut *c)
        .await
        .unwrap();
        let secret = Uuid::now_v7();
        let key = Uuid::now_v7();
        let statements = [
            // shared.tenant_invitations' policy has no bypass.
            "SELECT set_config('app.current_tenant_id', $1::text, true)",
            "INSERT INTO shared.secrets (id, tenant_id, path, engine) VALUES ($2, $1, 'app/db', 'kv_v2')",
            "INSERT INTO shared.secret_versions (secret_id, version, ciphertext, dek_id)
             VALUES ($2, 1, 'ct', 'dek')",
            "INSERT INTO shared.secret_rotations
             (secret_id, tenant_id, path, old_version, new_version, initiated_by)
             VALUES ($2, $1, 'app/db', 1, 2, 'test')",
            "INSERT INTO shared.leases
             (id, tenant_id, target_type, target_data, ttl_seconds, max_ttl_seconds, expires_at)
             VALUES ($2, $1, 'token', '{}', 60, 60, now() + interval '1 hour')",
            "INSERT INTO shared.policies (tenant_id, name, document) VALUES ($1, 'ops', '{}')",
            "INSERT INTO shared.principals (id, tenant_id, display_name, auth_method)
             VALUES ($2, $1, 'p', 'api_key')",
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($3, $1, 'k', decode(md5($1::text), 'hex'), 'wslv_abc', 'test')",
            "INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret) VALUES ($3, $1, 'w')",
            "INSERT INTO shared.mfa_recovery_codes (api_key_id, tenant_id, code_hash)
             VALUES ($3, $1, md5($1::text))",
            "INSERT INTO shared.tenant_invitations
             (id, tenant_id, email, token_hash, created_by, expires_at)
             VALUES ($2, $1, 'a@example.com', md5($1::text), 'test', now() + interval '1 hour')",
            "INSERT INTO system.sync_jobs (integration_id, connector_type, direction, tenant_id)
             VALUES ('i', 'aws', 'pull', $1)",
            "INSERT INTO system.tenant_signing_keys (kid, tenant_id, public_key, wrapped_private_key)
             VALUES ('kid-' || $1::text, $1, 'pk', 'w')",
            "INSERT INTO system.key_descriptors (id, tenant_id, algorithm, purpose, wrapped_key)
             VALUES ($3, $1, 'aes-256-gcm', 'data_encryption', 'w')",
            "SELECT system.provision_tenant_schema($1)",
            "INSERT INTO pki.pki_ca (tenant_id, cert_pem, encrypted_key_b64) VALUES ($1, 'c', 'k')",
            "INSERT INTO pki.pki_roles (tenant_id, name) VALUES ($1, 'web')",
            "INSERT INTO pki.pki_certs (tenant_id, role_name, serial, not_after)
             VALUES ($1, 'web', $1::text, now())",
            "INSERT INTO shared.scim_users (id, user_name, tenant_id) VALUES ($2::text, 'u', $1::text)",
            "INSERT INTO shared.scim_groups (id, display_name, tenant_id)
             VALUES ($3::text, 'g', $1::text)",
            "INSERT INTO shared.scim_group_members (group_id, user_id) VALUES ($3::text, $2::text)",
            "INSERT INTO shared.audit_events (id, tenant_id, principal_id, action, resource, outcome)
             VALUES ($2, $1, 'p', 'secret.write', 'app/db', 'success')",
            "INSERT INTO system.revoked_tokens (token_hash, tenant_id, expires_at)
             VALUES (md5($1::text) || md5($1::text), $1::text, now() + interval '1 hour')",
            "INSERT INTO system.replication_events (event_type, source_region, payload)
             VALUES ('secret_upsert', 'test', jsonb_build_object('tenant_id', $1, 'ciphertext', 'ct')),
                    ('dek_upsert', 'test', jsonb_build_object('tenant_id', $1, 'wrapped', 'w'))",
            "INSERT INTO system.replication_parked (peer_region, event_id, entity, event, error)
             VALUES ('peer', $2, 'secret:' || $1::text || ':app/db',
                     jsonb_build_object('payload', jsonb_build_object('tenant_id', $1)), 'x'),
                    ('peer', $3, 'tenant:' || $1::text, '{}', 'x')",
        ];
        for sql in statements {
            // Bind no more parameters than the statement has.
            let mut q = sqlx::query(sql).bind(t);
            if sql.contains("$2") || sql.contains("$3") {
                q = q.bind(secret);
            }
            if sql.contains("$3") {
                q = q.bind(key);
            }
            q.execute(&mut *c)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        if deleted {
            sqlx::query("UPDATE system.tenants SET deleted_at = now() WHERE id = $1")
                .bind(t)
                .execute(&mut *c)
                .await
                .unwrap();
        }
        scope.commit().await.unwrap();
        t
    }

    /// Rows a tenant has in each table an erasure empties, and in those it
    /// keeps.
    async fn rows(pool: &DbPool, t: Uuid) -> std::collections::BTreeMap<String, i64> {
        let mut scope = pool.begin_cross_tenant("test: count rows").await.unwrap();
        sqlx::query("SELECT set_config('app.current_tenant_id', $1::text, true)")
            .bind(t)
            .execute(scope.conn())
            .await
            .unwrap();
        let tables: Vec<String> = sqlx::query_scalar("SELECT unnest(system.erasable_tables())")
            .fetch_all(scope.conn())
            .await
            .unwrap();
        let mut out = std::collections::BTreeMap::new();
        for tbl in tables {
            let n: i64 =
                sqlx::query_scalar(&format!("SELECT count(*) FROM {tbl} WHERE tenant_id = $1"))
                    .bind(t)
                    .fetch_one(scope.conn())
                    .await
                    .unwrap();
            out.insert(tbl, n);
        }
        for (name, sql) in [
            (
                "shared.secret_versions",
                "SELECT count(*) FROM shared.secret_versions v
                 JOIN shared.secrets s ON s.id = v.secret_id WHERE s.tenant_id = $1",
            ),
            (
                "shared.scim_users",
                "SELECT count(*) FROM shared.scim_users WHERE tenant_id = $1::text",
            ),
            (
                "shared.scim_groups",
                "SELECT count(*) FROM shared.scim_groups WHERE tenant_id = $1::text",
            ),
            (
                "dedicated schema",
                "SELECT count(*) FROM pg_namespace
                 WHERE nspname = 'tenant_' || replace($1::text, '-', '')",
            ),
            (
                "unredacted events",
                "SELECT count(*) FROM system.replication_events
                 WHERE event_type <> 'tenant_erase' AND NOT payload ? 'redacted'
                   AND (payload->>'tenant_id' = $1::text OR payload->>'id' = $1::text)",
            ),
            (
                "parked events",
                "SELECT count(*) FROM system.replication_parked
                 WHERE event->'payload'->>'tenant_id' = $1::text
                    OR entity = 'tenant:' || $1::text",
            ),
            (
                "kept: audit events",
                "SELECT count(*) FROM shared.audit_events WHERE tenant_id = $1",
            ),
            (
                "kept: revoked tokens",
                "SELECT count(*) FROM system.revoked_tokens WHERE tenant_id = $1::text",
            ),
            (
                "tenant_erase events",
                "SELECT count(*) FROM system.replication_events
                 WHERE event_type = 'tenant_erase' AND payload->>'tenant_id' = $1::text",
            ),
        ] {
            let n: i64 = sqlx::query_scalar(sql)
                .bind(t)
                .fetch_one(scope.conn())
                .await
                .unwrap();
            out.insert(name.to_string(), n);
        }
        out
    }

    async fn erase(pool: &DbPool, t: Uuid) -> Result<Erasure, VaultError> {
        let tid = TenantId(t);
        let mut scope = pool.begin_tenant(&tid).await?;
        let done = erase_tenant(scope.conn(), &tid, "root-key-id", chrono::Utc::now()).await?;
        scope.commit().await?;
        Ok(done)
    }

    /// An erasure empties every table of the tenant's rows, drops its
    /// dedicated schema, redacts its replication events and drops its parked
    /// ones, keeps its audit record and revoked tokens, scrubs its row down
    /// to a tombstone, and announces itself once. Another tenant keeps
    /// everything. Running it again changes nothing but announces it again.
    #[tokio::test]
    async fn an_erasure_removes_what_the_tenant_owns_and_nothing_else() {
        let Some(pool) = pool().await else {
            return;
        };
        let a = seed(&pool, true).await;
        let b = seed(&pool, true).await;
        let before = rows(&pool, a).await;
        assert!(
            before
                .iter()
                .all(|(k, n)| *n >= 1 || k.contains("tenant_erase")),
            "the fixture misses a table: {before:?}"
        );

        let done = erase(&pool, a).await.unwrap();
        assert!(!done.already_erased);
        assert_eq!(done.slug, format!("erase-{a}"));
        assert_eq!(done.erased_by, "root-key-id");
        for (tbl, n) in &before {
            if let Some(counted) = done.counts.get(tbl) {
                assert_eq!(counted, n, "{tbl}");
            }
        }
        assert_eq!(
            done.counts["system.replication_events"],
            before["unredacted events"]
        );
        assert_eq!(done.counts["system.replication_parked"], 2);

        let after = rows(&pool, a).await;
        for (k, n) in &after {
            let want = match k.as_str() {
                "kept: audit events" | "kept: revoked tokens" | "tenant_erase events" => 1,
                _ => 0,
            };
            assert_eq!(*n, want, "{k}");
        }
        assert_eq!(
            rows(&pool, b).await,
            before,
            "the other tenant lost something"
        );

        let row = sqlx::query(
            "SELECT slug, display_name, tags, root_key_id, erased_at, erased_by,
                    deleted_at IS NOT NULL AS deleted
             FROM system.tenants WHERE id = $1",
        )
        .bind(a)
        .fetch_one(pool.inner())
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("display_name"), done.slug);
        assert!(row.get::<Vec<String>, _>("tags").is_empty());
        assert_eq!(row.get::<String, _>("root_key_id"), "");
        assert_eq!(row.get::<String, _>("erased_by"), "root-key-id");
        assert!(row.get::<bool, _>("deleted"));
        let erased_at: chrono::DateTime<chrono::Utc> = row.get("erased_at");

        let again = erase(&pool, a).await.unwrap();
        assert!(again.already_erased);
        assert_eq!(again.erased_at, erased_at);
        assert!(again.counts.values().all(|n| *n == 0), "{:?}", again.counts);
        assert_eq!(rows(&pool, a).await["tenant_erase events"], 2);
    }

    /// Every table with a tenant_id column is emptied by an erasure or kept
    /// on purpose, and every table an erasure empties refuses new rows for an
    /// erased tenant. A table added later fails this until it is listed in
    /// `system.erasable_tables()` (migration 051) or below.
    #[tokio::test]
    async fn every_table_holding_tenant_rows_is_erased_or_kept_on_purpose() {
        let Some(pool) = pool().await else {
            return;
        };
        const KEPT: [&str; 5] = [
            "shared.audit_events",
            "shared.audit_events_default",
            "system.revoked_tokens",
            // keyed by text: erased by their own statement
            "shared.scim_users",
            "shared.scim_groups",
        ];
        let erasable: Vec<String> = sqlx::query_scalar("SELECT unnest(system.erasable_tables())")
            .fetch_all(pool.inner())
            .await
            .unwrap();
        let holding: Vec<String> = sqlx::query_scalar(
            "SELECT c.table_schema || '.' || c.table_name
             FROM information_schema.columns c
             JOIN information_schema.tables t USING (table_schema, table_name)
             WHERE c.column_name = 'tenant_id' AND t.table_type = 'BASE TABLE'
               AND c.table_schema IN ('shared', 'system', 'pki')",
        )
        .fetch_all(pool.inner())
        .await
        .unwrap();
        for tbl in &holding {
            assert!(
                erasable.contains(tbl) || KEPT.contains(&tbl.as_str()),
                "{tbl} holds tenant rows an erasure neither deletes nor keeps on purpose"
            );
        }
        for tbl in &erasable {
            let guarded: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_trigger
                 WHERE tgrelid = $1::regclass AND tgname = 'trg_refuse_erased_tenant')",
            )
            .bind(tbl)
            .fetch_one(pool.inner())
            .await
            .unwrap();
            assert!(guarded, "{tbl} takes rows for an erased tenant");
        }
    }

    async fn add_policy(pool: &DbPool, t: Uuid, name: &str) -> Result<(), VaultError> {
        let tid = TenantId(t);
        let mut scope = pool.begin_tenant(&tid).await?;
        sqlx::query(
            "INSERT INTO shared.policies (tenant_id, name, document) VALUES ($1, $2, '{}')",
        )
        .bind(t)
        .bind(name)
        .execute(scope.conn())
        .await
        .map_err(|e| VaultError::Database {
            reason: e.to_string(),
        })?;
        scope.commit().await
    }

    /// Nothing lands behind an erasure: a write for the tenant started while
    /// the erasure runs waits for it, then is refused, as is any later one.
    /// Another tenant's writes go through.
    #[tokio::test]
    async fn an_erased_tenant_takes_no_new_rows() {
        let Some(pool) = pool().await else {
            return;
        };
        let a = seed(&pool, true).await;
        let b = seed(&pool, true).await;
        let tid = TenantId(a);
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        erase_tenant(scope.conn(), &tid, "root", chrono::Utc::now())
            .await
            .unwrap();

        let racing = tokio::spawn({
            let pool = pool.clone();
            async move { add_policy(&pool, a, "late").await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            !racing.is_finished(),
            "the write did not wait for the erasure"
        );
        scope.commit().await.unwrap();
        let err = racing.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("was erased"), "{err}");

        let err = add_policy(&pool, a, "later").await.unwrap_err();
        assert!(err.to_string().contains("was erased"), "{err}");
        add_policy(&pool, b, "fine").await.unwrap();
        assert_eq!(rows(&pool, a).await["shared.policies"], 0);
    }

    /// Only a deleted tenant can be erased, never the system tenant.
    #[tokio::test]
    async fn only_a_deleted_tenant_can_be_erased() {
        let Some(pool) = pool().await else {
            return;
        };
        let live = seed(&pool, false).await;
        assert!(matches!(
            erase(&pool, live).await,
            Err(VaultError::InvalidOperation { .. })
        ));
        assert_eq!(rows(&pool, live).await["shared.secrets"], 1);
        assert!(matches!(
            erase(&pool, Uuid::now_v7()).await,
            Err(VaultError::TenantNotFound { .. })
        ));
        let err = erase(&pool, Uuid::nil()).await.unwrap_err();
        assert!(err.to_string().contains("system tenant"), "{err}");
    }
}
