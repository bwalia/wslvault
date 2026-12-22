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

/// Soft-delete a tenant by stamping `deleted_at`, and retire its signing keys
/// in the same transaction.
///
/// Only affects rows that are not already deleted; returns `TenantNotFound`
/// when no active row matches so callers can distinguish a no-op from success.
///
/// Every service with a revocation check refuses each of the tenant's existing
/// tokens from the next request (`revocation_store::is_revoked`). Retiring the
/// keys also takes them out of the JWKS, for verifiers that have no
/// revocation check.
///
/// Refused with `InvalidOperation` while the tenant holds an active superuser
/// API key.
pub async fn soft_delete_tenant(pool: &DbPool, tenant_id: &TenantId) -> Result<(), VaultError> {
    // The tenant's own scope: its signing keys are under RLS.
    let mut scope = pool.begin_tenant(tenant_id).await?;
    let result = sqlx::query(
        "UPDATE system.tenants SET deleted_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(tenant_id.as_uuid())
    .execute(scope.conn())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;

    if result.rows_affected() == 0 {
        return Err(VaultError::TenantNotFound {
            tenant_id: tenant_id.to_string(),
        });
    }

    // Its superuser keys would stop working with it, in every region, and
    // nothing restores a deleted tenant. If they are the platform's only
    // ones, no one could administer it again. The caller revokes them first.
    // This sees every key committed before it runs. It does not stop one
    // created concurrently: the update's row lock (FOR NO KEY UPDATE) does not
    // conflict with the FOR KEY SHARE an api_keys insert's foreign key takes,
    // and `create_key` reads the tenant without a lock. Closing that needs a
    // `FOR SHARE` on the tenant row inside the create's transaction.
    let holds_superuser: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM shared.api_keys
             WHERE tenant_id = $1 AND is_superuser AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at >= now()))",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(scope.conn())
    .await
    .map_err(|e| VaultError::Database {
        reason: e.to_string(),
    })?;
    if holds_superuser {
        return Err(VaultError::InvalidOperation {
            reason: "this tenant holds an active superuser API key, which deleting the \
                     tenant would disable in every region, and a deleted tenant cannot be \
                     restored. Revoke its superuser keys first"
                .into(),
        });
    }

    crate::signing_key_store::retire_tenant_keys(scope.conn(), *tenant_id.as_uuid()).await?;
    scope.commit().await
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
/// `ServiceUnavailable` when it gave up on a lock, as [`erase_tenant`] does.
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
    .map_err(|e| erasure_error(&e, tenant_id))?;
    Ok(row.map(|r| (r.get("slug"), r.get("deleted"))))
}

/// An erasure's database error as the error it fails with.
fn erasure_error(e: &sqlx::Error, tenant_id: &TenantId) -> VaultError {
    let code = e.as_database_error().and_then(|d| d.code());
    erasure_error_for(code.as_deref(), tenant_id).unwrap_or_else(|| VaultError::Database {
        reason: e.to_string(),
    })
}

/// What an erasure's SQLSTATE means, when it means more than a failure.
fn erasure_error_for(code: Option<&str>, tenant_id: &TenantId) -> Option<VaultError> {
    Some(match code? {
        "P0002" => VaultError::TenantNotFound {
            tenant_id: tenant_id.to_string(),
        },
        "55000" => VaultError::InvalidOperation {
            reason: "the tenant is not deleted: delete it before erasing it".into(),
        },
        // The caller's lock_timeout, or a deadlock: nothing was erased.
        "55P03" | "40P01" => VaultError::ServiceUnavailable {
            service: "the tenant's rows are locked by another transaction; retry".into(),
        },
        _ => return None,
    })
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
        .map_err(|e| erasure_error(&e, tenant_id))?;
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

    /// One insert of a row naming tenant `$1` into each table an erasure
    /// empties, parents first. `$2` and `$3` are fresh ids.
    const GUARDED: [(&str, &str); 19] = [
        (
            "shared.secrets",
            "INSERT INTO shared.secrets (id, tenant_id, path, engine) VALUES ($2, $1, 'app/db', 'kv_v2')",
        ),
        (
            "shared.secret_rotations",
            "INSERT INTO shared.secret_rotations
             (secret_id, tenant_id, path, old_version, new_version, initiated_by)
             VALUES ($2, $1, 'app/db', 1, 2, 'test')",
        ),
        (
            "shared.leases",
            "INSERT INTO shared.leases
             (id, tenant_id, target_type, target_data, ttl_seconds, max_ttl_seconds, expires_at)
             VALUES ($2, $1, 'token', '{}', 60, 60, now() + interval '1 hour')",
        ),
        (
            "shared.policies",
            "INSERT INTO shared.policies (tenant_id, name, document) VALUES ($1, 'ops', '{}')",
        ),
        (
            "system.policy_tombstones",
            "INSERT INTO system.policy_tombstones (tenant_id, name, deleted_at)
             VALUES ($1, 'gone', now())",
        ),
        (
            "shared.principals",
            "INSERT INTO shared.principals (id, tenant_id, display_name, auth_method)
             VALUES ($2, $1, 'p', 'api_key')",
        ),
        (
            "shared.api_keys",
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($3, $1, 'k', decode(md5($3::text), 'hex'), 'wslv_abc', 'test')",
        ),
        (
            "shared.mfa_totp",
            "INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret) VALUES ($3, $1, 'w')",
        ),
        (
            "shared.mfa_recovery_codes",
            "INSERT INTO shared.mfa_recovery_codes (api_key_id, tenant_id, code_hash)
             VALUES ($3, $1, md5($3::text))",
        ),
        (
            "shared.webauthn_credentials",
            "INSERT INTO shared.webauthn_credentials
             (api_key_id, tenant_id, cred_id, user_handle, passkey, label, backup_eligible)
             VALUES ($3, $1, '\\x01', $2, '{}', 'k', true)",
        ),
        (
            "shared.tenant_invitations",
            "INSERT INTO shared.tenant_invitations
             (id, tenant_id, email, token_hash, created_by, expires_at)
             VALUES ($2, $1, 'a@example.com', md5($2::text), 'test', now() + interval '1 hour')",
        ),
        (
            "shared.tenant_quotas",
            "INSERT INTO shared.tenant_quotas (tenant_id) VALUES ($1)
             ON CONFLICT (tenant_id) DO NOTHING",
        ),
        (
            "system.sync_jobs",
            "INSERT INTO system.sync_jobs (integration_id, connector_type, direction, tenant_id)
             VALUES ('i', 'aws', 'pull', $1)",
        ),
        (
            "system.tenant_signing_keys",
            "INSERT INTO system.tenant_signing_keys (kid, tenant_id, public_key, wrapped_private_key)
             VALUES ('kid-' || $3::text, $1, 'pk', 'w')",
        ),
        (
            "system.key_descriptors",
            "INSERT INTO system.key_descriptors (id, tenant_id, algorithm, purpose, wrapped_key)
             VALUES ($3, $1, 'aes-256-gcm', 'data_encryption', 'w')",
        ),
        (
            "system.tenant_schemas",
            "INSERT INTO system.tenant_schemas (tenant_id, schema_name, tier)
             VALUES ($1, 'tenant_' || replace($1::text, '-', ''), 'dedicated')",
        ),
        (
            "pki.pki_ca",
            "INSERT INTO pki.pki_ca (tenant_id, cert_pem, encrypted_key_b64) VALUES ($1, 'c', 'k')",
        ),
        (
            "pki.pki_roles",
            "INSERT INTO pki.pki_roles (tenant_id, name) VALUES ($1, 'web')",
        ),
        (
            "pki.pki_certs",
            "INSERT INTO pki.pki_certs (tenant_id, role_name, serial, not_after)
             VALUES ($1, 'web', $2::text, now())",
        ),
    ];

    /// Rows an erasure must not delete, or that hang off the guarded ones.
    const EXTRAS: [&str; 9] = [
        "INSERT INTO shared.secret_versions (secret_id, version, ciphertext, dek_id)
         VALUES ($2, 1, 'ct', 'dek')",
        "INSERT INTO shared.scim_users (id, user_name, tenant_id) VALUES ($2::text, 'u', $1::text)",
        "INSERT INTO shared.scim_groups (id, display_name, tenant_id) VALUES ($3::text, 'g', $1::text)",
        "INSERT INTO shared.scim_group_members (group_id, user_id) VALUES ($3::text, $2::text)",
        "INSERT INTO shared.audit_events (id, tenant_id, principal_id, action, resource, outcome)
         VALUES ($2, $1, 'p', 'secret.write', 'app/db', 'success')",
        "INSERT INTO system.revoked_tokens (token_hash, tenant_id, expires_at)
         VALUES (md5($2::text) || md5($3::text), $1::text, now() + interval '1 hour')",
        // The tenant id in every spelling Uuid::parse_str accepts: early
        // emitters wrote the caller's string as given.
        "INSERT INTO system.replication_events (event_type, source_region, payload)
         VALUES ('secret_upsert', 'test', jsonb_build_object('tenant_id', $1, 'ciphertext', 'ct')),
                ('dek_upsert', 'test', jsonb_build_object('tenant_id', $1, 'wrapped', 'w')),
                ('secret_upsert', 'test',
                 jsonb_build_object('tenant_id', upper($1::text), 'ciphertext', 'ct')),
                ('dek_upsert', 'test',
                 jsonb_build_object('tenant_id', replace($1::text, '-', ''), 'wrapped', 'w')),
                ('dek_upsert', 'test',
                 jsonb_build_object('tenant_id', '{' || $1::text || '}', 'wrapped', 'w')),
                ('secret_upsert', 'test',
                 jsonb_build_object('tenant_id', 'urn:uuid:' || $1::text, 'ciphertext', 'ct')),
                ('tenant_update', 'test',
                 jsonb_build_object('id', upper(replace($1::text, '-', '')), 'slug', 's'))",
        "INSERT INTO system.replication_parked (peer_region, event_id, entity, event, error)
         VALUES ('peer', $2, 'secret:' || upper(replace($1::text, '-', '')) || ':app/db',
                 jsonb_build_object('payload',
                     jsonb_build_object('tenant_id', upper(replace($1::text, '-', '')))),
                 'x'),
                ('peer', $3, 'tenant:{' || upper($1::text) || '}', '{}', 'x')",
        "SELECT system.provision_tenant_schema($1)",
    ];

    /// Whether the connecting role may insert into pki. Production does not
    /// grant wslvault_app that (051 grants SELECT and DELETE), so the
    /// fixtures leave pki out under it.
    async fn may_seed_pki(conn: &mut PgConnection) -> bool {
        sqlx::query_scalar("SELECT has_table_privilege('pki.pki_ca', 'INSERT')")
            .fetch_one(conn)
            .await
            .unwrap()
    }

    /// Run `sql` with the tenant and two fresh ids bound, as many as it takes.
    async fn run(conn: &mut PgConnection, sql: &str, t: Uuid) -> Result<(), sqlx::Error> {
        let mut q = sqlx::query(sql).bind(t);
        if sql.contains("$2") || sql.contains("$3") {
            q = q.bind(Uuid::now_v7());
        }
        if sql.contains("$3") {
            q = q.bind(Uuid::now_v7());
        }
        q.execute(conn).await.map(|_| ())
    }

    /// A tenant with a row in every table an erasure empties, a dedicated
    /// schema, replication events and parked events naming it, and the
    /// audit record and revoked token an erasure keeps. Cross-tenant, as the
    /// app role cannot otherwise create a tenant (its quota row is secured).
    async fn seed(pool: &DbPool, deleted: bool) -> Uuid {
        let t = Uuid::now_v7();
        let (secret, key) = (Uuid::now_v7(), Uuid::now_v7());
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
        // shared.tenant_invitations' policy has no bypass.
        sqlx::query("SELECT set_config('app.current_tenant_id', $1::text, true)")
            .bind(t)
            .execute(&mut *c)
            .await
            .unwrap();
        let pki = may_seed_pki(c).await;
        let statements = GUARDED
            .iter()
            // provision_tenant_schema, in EXTRAS, writes the registry row.
            .filter(|(tbl, _)| *tbl != "system.tenant_schemas" && (pki || !tbl.starts_with("pki.")))
            .map(|(_, sql)| *sql)
            .chain(EXTRAS);
        for sql in statements {
            // The same ids throughout, so children find their parents.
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
                "SELECT count(*) FROM system.replication_events,
                     LATERAL (SELECT ARRAY[$1::text, replace($1::text, '-', ''),
                                           '{' || $1::text || '}', 'urn:uuid:' || $1::text]) a(s)
                 WHERE event_type <> 'tenant_erase' AND NOT payload ? 'redacted'
                   AND (lower(payload->>'tenant_id') = ANY (a.s)
                        OR lower(payload->>'id') = ANY (a.s))",
            ),
            // Each spelling, named, matched as written.
            (
                "unredacted spellings",
                "SELECT count(DISTINCT coalesce(payload->>'tenant_id', payload->>'id'))
                 FROM system.replication_events
                 WHERE event_type <> 'tenant_erase' AND NOT payload ? 'redacted'
                   AND coalesce(payload->>'tenant_id', payload->>'id') IN
                       ($1::text, upper($1::text), replace($1::text, '-', ''),
                        '{' || $1::text || '}', 'urn:uuid:' || $1::text,
                        upper(replace($1::text, '-', '')))",
            ),
            (
                "parked events",
                "SELECT count(*) FROM system.replication_parked,
                     LATERAL (SELECT ARRAY[$1::text, replace($1::text, '-', ''),
                                           '{' || $1::text || '}', 'urn:uuid:' || $1::text]) a(s)
                 WHERE lower(event->'payload'->>'tenant_id') = ANY (a.s)
                    OR (starts_with(entity, 'tenant:') AND lower(substr(entity, 8)) = ANY (a.s))",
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
    /// dedicated schema, redacts its replication events (its id in every
    /// spelling) and drops its parked ones, keeps its audit record and revoked
    /// tokens, scrubs its row down to a tombstone, and announces itself once.
    /// Another tenant keeps everything. Running it again changes nothing but
    /// announces it again.
    #[tokio::test]
    async fn an_erasure_removes_what_the_tenant_owns_and_nothing_else() {
        let Some(pool) = pool().await else {
            return;
        };
        let pki = may_seed_pki(&mut *pool.inner().acquire().await.unwrap()).await;
        let a = seed(&pool, true).await;
        let b = seed(&pool, true).await;
        let before = rows(&pool, a).await;
        for (k, n) in &before {
            let seeded = !k.contains("tenant_erase") && (pki || !k.starts_with("pki."));
            assert_eq!(*n >= 1, seeded, "the fixture misses {k}: {before:?}");
        }
        assert_eq!(before["unredacted spellings"], 6, "{before:?}");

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

        // Re-announcing sends this erasure again, with the first one's time.
        let mut scope = pool.begin_cross_tenant("test: reannounce").await.unwrap();
        let sent: i64 = sqlx::query_scalar("SELECT system.reannounce_erasures()")
            .fetch_one(scope.conn())
            .await
            .unwrap();
        let resent: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT payload FROM system.replication_events
             WHERE event_type = 'tenant_erase' AND payload->>'tenant_id' = $1::text
             ORDER BY txid DESC, seq DESC LIMIT 1",
        )
        .bind(a)
        .fetch_optional(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        assert!(sent >= 1);
        let resent = resent.unwrap();
        assert_eq!(
            serde_json::from_value::<chrono::DateTime<chrono::Utc>>(resent["erased_at"].clone())
                .unwrap(),
            erased_at
        );
        assert_eq!(resent["tenant"]["slug"], done.slug);
        assert_eq!(rows(&pool, a).await["tenant_erase events"], 3);
        assert_eq!(
            rows(&pool, b).await["tenant_erase events"],
            0,
            "b is deleted, not erased: nothing may announce its erasure"
        );
    }

    /// Every table that holds a tenant's rows, by a column naming a tenant or
    /// a foreign key to system.tenants, in any schema but the dedicated
    /// tenant_* ones, is emptied by an erasure or kept on purpose. Read from
    /// pg_catalog: information_schema hides tables the role cannot use. A
    /// table added later fails this until it is listed in
    /// `system.erasable_tables()` (migration 051) or below.
    #[tokio::test]
    async fn every_table_holding_tenant_rows_is_erased_or_kept_on_purpose() {
        let Some(pool) = pool().await else {
            return;
        };
        const KEPT: [&str; 6] = [
            "shared.audit_events",
            "shared.audit_events_default",
            "system.revoked_tokens",
            // keyed by text: erased by their own statement
            "shared.scim_users",
            "shared.scim_groups",
            // the tombstone itself (tenant_kind)
            "system.tenants",
        ];
        let erasable: Vec<String> = sqlx::query_scalar("SELECT unnest(system.erasable_tables())")
            .fetch_all(pool.inner())
            .await
            .unwrap();
        let holding: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT n.nspname || '.' || c.relname
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_attribute a ON a.attrelid = c.oid
             WHERE c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
               AND a.attname LIKE '%tenant%'
               AND n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND n.nspname NOT LIKE 'pg\\_%' AND n.nspname NOT LIKE 'tenant\\_%'
             UNION
             SELECT DISTINCT n.nspname || '.' || c.relname
             FROM pg_constraint k
             JOIN pg_class c ON c.oid = k.conrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE k.contype = 'f' AND k.confrelid = 'system.tenants'::regclass
               AND n.nspname NOT LIKE 'tenant\\_%'",
        )
        .fetch_all(pool.inner())
        .await
        .unwrap();
        assert!(
            holding.contains(&"shared.secrets".to_string()),
            "{holding:?}"
        );
        for tbl in &holding {
            assert!(
                erasable.contains(tbl) || KEPT.contains(&tbl.as_str()),
                "{tbl} holds tenant rows an erasure neither deletes nor keeps on purpose"
            );
        }
        let mut guarded: Vec<&str> = GUARDED.iter().map(|(t, _)| *t).collect();
        let mut listed: Vec<&str> = erasable.iter().map(String::as_str).collect();
        guarded.sort_unstable();
        listed.sort_unstable();
        assert_eq!(
            guarded, listed,
            "the insert-guard test must cover every erasable table"
        );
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
    /// the erasure runs waits for it, then is refused, as is any later one,
    /// into every table an erasure empties, each by an enabled
    /// BEFORE INSERT FOR EACH ROW trigger. Another tenant's writes go through.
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

        let pki = may_seed_pki(&mut *pool.inner().acquire().await.unwrap()).await;
        for (tbl, sql) in GUARDED {
            let guard: Option<(i16, String)> = sqlx::query_as(
                "SELECT tgtype, tgenabled::text FROM pg_trigger
                 WHERE tgrelid = $1::regclass AND tgname = 'trg_refuse_erased_tenant'
                   AND tgfoid = 'system.refuse_erased_tenant'::regproc",
            )
            .bind(tbl)
            .fetch_optional(pool.inner())
            .await
            .unwrap();
            let (tgtype, enabled) = guard.unwrap_or_else(|| panic!("{tbl} has no guard"));
            // ROW (1) | BEFORE (2) | INSERT (4); 'O' or 'A': fires on inserts.
            assert_eq!(tgtype & 7, 7, "{tbl}: not BEFORE INSERT FOR EACH ROW");
            assert!(
                ["O", "A"].contains(&enabled.as_str()),
                "{tbl}: guard disabled"
            );
            if tbl.starts_with("pki.") && !pki {
                continue;
            }
            let mut scope = pool.begin_cross_tenant("test: late insert").await.unwrap();
            sqlx::query("SELECT set_config('app.current_tenant_id', $1::text, true)")
                .bind(a)
                .execute(scope.conn())
                .await
                .unwrap();
            let err = run(scope.conn(), sql, a).await.unwrap_err();
            assert!(err.to_string().contains("was erased"), "{tbl}: {err}");
        }
        add_policy(&pool, b, "fine").await.unwrap();
        assert_eq!(rows(&pool, a).await["shared.policies"], 0);
    }

    /// Only a deleted tenant can be erased, never the system tenant, and an
    /// erasure that cannot take the tenant's locks in time says so.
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

        let gone = seed(&pool, true).await;
        let tid = TenantId(gone);
        let mut holder = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query("SELECT 1 FROM shared.secrets WHERE tenant_id = $1 FOR UPDATE")
            .bind(gone)
            .execute(holder.conn())
            .await
            .unwrap();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(scope.conn())
            .await
            .unwrap();
        assert!(matches!(
            erase_tenant(scope.conn(), &tid, "root", chrono::Utc::now()).await,
            Err(VaultError::ServiceUnavailable { .. })
        ));
        drop(scope);
        holder.rollback().await.unwrap();
        assert_eq!(rows(&pool, gone).await["shared.secrets"], 1);

        // The check before it too: a plain read waits only behind a table
        // lock, such as a migration's ALTER of system.tenants.
        let mut holder = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query("LOCK TABLE system.tenants IN ACCESS EXCLUSIVE MODE")
            .execute(holder.conn())
            .await
            .unwrap();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '100ms'")
            .execute(scope.conn())
            .await
            .unwrap();
        let target = erasure_target(scope.conn(), &tid).await;
        drop(scope);
        holder.rollback().await.unwrap();
        assert!(
            matches!(target, Err(VaultError::ServiceUnavailable { .. })),
            "{target:?}"
        );
    }

    /// What each SQLSTATE an erasure can meet means. A deadlock (40P01) is
    /// hard to provoke on purpose, so it is checked here.
    #[test]
    fn erasure_errors_are_told_apart() {
        let t = TenantId(Uuid::now_v7());
        for busy in ["55P03", "40P01"] {
            assert!(
                matches!(
                    erasure_error_for(Some(busy), &t),
                    Some(VaultError::ServiceUnavailable { .. })
                ),
                "{busy}"
            );
        }
        assert!(matches!(
            erasure_error_for(Some("P0002"), &t),
            Some(VaultError::TenantNotFound { .. })
        ));
        assert!(matches!(
            erasure_error_for(Some("55000"), &t),
            Some(VaultError::InvalidOperation { .. })
        ));
        assert!(erasure_error_for(Some("23505"), &t).is_none());
        assert!(erasure_error_for(None, &t).is_none());
    }
}
