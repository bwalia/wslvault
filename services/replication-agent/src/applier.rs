//! Applies remote replication events to the local database.

use std::collections::HashMap;

use sqlx::PgConnection;
use tracing::{debug, error, info, warn};
use wslvault_core::types::secret::{SecretEngine, SecretEnvironment};
use wslvault_core::types::tenant::{TenantId, TenantKind};
use wslvault_storage::pool::DbPool;
use wslvault_storage::secret_store;

use crate::conflict::{self, ConflictContext, Resolution};
use crate::consumer::ReplicationEvent;

/// Apply a single replication event to the local database.
///
/// Uses the configured conflict resolution strategy when the local database
/// already has a version of the affected secret.
pub async fn apply_event(
    pool: &DbPool,
    event: &ReplicationEvent,
    conflict_strategy: &str,
    local_region: &str,
) -> anyhow::Result<()> {
    // The applier is cross-tenant by nature: a peer region's event stream
    // carries every tenant's writes, and this process has no caller whose
    // tenant it could adopt. It says so once, here, rather than each query
    // quietly relying on the connecting role being exempt from RLS.
    //
    // The transaction is also why an event now applies atomically. Several of
    // the handlers below read the local row, decide a conflict outcome, then
    // write — steps that were previously separate statements on separate pooled
    // connections, so a failure between them left the event half-applied and a
    // concurrent write could land in the gap.
    let mut scope = pool
        .begin_cross_tenant("replication applier: peer events span all tenants")
        .await?;

    let result = apply_event_inner(scope.conn(), event, conflict_strategy, local_region).await;

    match result {
        Ok(()) => {
            scope.commit().await?;
            Ok(())
        }
        Err(e) => {
            if let Err(rb) = scope.rollback().await {
                warn!(error = %rb, "rollback failed after replication apply error");
            }
            Err(e)
        }
    }
}

async fn apply_event_inner(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
    conflict_strategy: &str,
    local_region: &str,
) -> anyhow::Result<()> {
    if event.event_type != "tenant_erase" && erased_or_redacted(pool, event).await? {
        debug!(
            event_id = %event.id,
            event_type = %event.event_type,
            "skipped an event of an erased tenant"
        );
        return Ok(());
    }
    match event.event_type.as_str() {
        "tenant_erase" => apply_tenant_erase(pool, event).await,
        "dek_upsert" => apply_dek_upsert(pool, event).await,
        "secret_upsert" => apply_secret_upsert(pool, event, conflict_strategy, local_region).await,
        "secret_delete" => apply_secret_delete(pool, event).await,
        "secret_destroy" => apply_secret_destroy(pool, event).await,
        "key_rotate" => apply_key_rotate(pool, event).await,
        "policy_update" => apply_policy_update(pool, event).await,
        "policy_delete" => apply_policy_delete(pool, event).await,
        "tenant_update" => apply_tenant_update(pool, event).await,
        "api_key_upsert" => apply_api_key_upsert(pool, event).await,
        "region_failover" => {
            info!(
                source = %event.source_region,
                "received region_failover event (informational, no local action required)"
            );
            Ok(())
        }
        "region_promote" => apply_region_promote(pool, event, local_region).await,
        other => {
            warn!(
                event_type = other,
                "unknown replication event type, skipping"
            );
            Ok(())
        }
    }
}

/// The event was redacted by an erasure at its origin, or names a tenant
/// erased here (051). Either way nothing of it may be written: a late event
/// must not bring an erased tenant's data back.
async fn erased_or_redacted(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<bool> {
    if event.payload.get("redacted").is_some() {
        return Ok(true);
    }
    let key = if event.event_type == "tenant_update" {
        "id"
    } else {
        "tenant_id"
    };
    let Some(tenant) = event.payload[key]
        .as_str()
        .and_then(|t| uuid::Uuid::parse_str(t).ok())
    else {
        return Ok(false);
    };
    // Locked, so an erasure here either committed before this read or waits
    // for this event's transaction, and scrubs what it wrote.
    Ok(sqlx::query_scalar(
        "SELECT erased_at IS NOT NULL FROM system.tenants WHERE id = $1 FOR KEY SHARE",
    )
    .bind(tenant)
    .fetch_optional(&mut *pool)
    .await?
    .unwrap_or(false))
}

/// Apply a `tenant_erase` event (051): erase the tenant here as its origin
/// did. A tenant this region never heard of gets its row too, as a
/// tombstone, so no late event can recreate it. Applying it again is
/// harmless.
async fn apply_tenant_erase(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    let field = |k: &str| {
        event.payload[k]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing {k} in tenant_erase payload"))
    };
    let tenant_id: uuid::Uuid = field("tenant_id")?.parse()?;
    let erased_by = field("erased_by")?;
    let erased_at: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(event.payload["erased_at"].clone())?;
    let row = &event.payload["tenant"];
    let slug = row["slug"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tenant.slug in tenant_erase payload"))?;

    // The tenant_update this would emit is announced by the erasure itself.
    // A lock held elsewhere fails the event, which parks and is retried,
    // rather than stalling every peer's stream behind it.
    sqlx::query("SET LOCAL app.replication_agent = 'true'")
        .execute(&mut *pool)
        .await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *pool)
        .await?;
    // erase_tenant erases only a deleted tenant, as at the origin. If another
    // tenant here holds the slug, the tombstone is named `<slug>-<its id>`.
    // Not the first 8 characters of the id, as a clashing API key's name is
    // (045): tenant ids are v7, so those are a ~65 s creation-time bucket,
    // and a taken suffix would park this event for good.
    sqlx::query(
        "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id, deleted_at)
         SELECT $1, s, s, $3, '', $4
         FROM (SELECT CASE WHEN EXISTS (SELECT 1 FROM system.tenants WHERE slug = $2 AND id <> $1)
                           THEN $2 || '-' || $1::text ELSE $2 END AS s) n
         ON CONFLICT (id) DO UPDATE
         SET deleted_at = COALESCE(system.tenants.deleted_at, EXCLUDED.deleted_at)",
    )
    .bind(tenant_id)
    .bind(slug)
    .bind(row["tier"].as_str().unwrap_or("shared"))
    .bind(serde_json::from_value(row["deleted_at"].clone()).unwrap_or(erased_at))
    .execute(&mut *pool)
    .await?;
    let done: serde_json::Value = sqlx::query_scalar("SELECT system.erase_tenant($1, $2, $3)")
        .bind(tenant_id)
        .bind(erased_by)
        .bind(erased_at)
        .fetch_one(&mut *pool)
        .await?;
    let counts = &done["counts"];
    let source = &event.source_region;
    if done["already_erased"] == true {
        debug!(%tenant_id, slug, %source, %counts, "a tenant erasure was delivered again");
    } else {
        warn!(%tenant_id, slug, erased_by, %source, %counts, "erased a tenant, as its origin region did");
    }
    Ok(())
}

/// When the write an event announces took effect at its origin: the time in
/// its payload (`field`), which is the row's own (046), or, from a peer that
/// predates 046, when the event was written. In microseconds, as Postgres
/// stores it, so it compares equal to the same time read back from a row.
fn written_at(event: &ReplicationEvent, field: &str) -> chrono::DateTime<chrono::Utc> {
    use chrono::SubsecRound as _;
    serde_json::from_value(event.payload[field].clone())
        .unwrap_or(event.created_at)
        .trunc_subsecs(6)
}

/// Apply a `dek_upsert` event: install a peer region's data-encryption key so
/// secrets replicated from that region can be decrypted locally.
///
/// The DEK arrives wrapped under the SHARED ROOT key (the per-region tenant KEK
/// never leaves its region), so the row is stored verbatim; the local
/// crypto-service unwraps it through its root-key fallback on first use. The
/// insert is idempotent — a DEK already present (native or previously
/// replicated) is left untouched, so this never disturbs local key material.
async fn apply_dek_upsert(pool: &mut PgConnection, event: &ReplicationEvent) -> anyhow::Result<()> {
    let field = |k: &str| {
        event.payload[k]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing {k} in dek_upsert payload"))
    };
    let tenant_id = field("tenant_id")?;
    let key_id = field("key_id")?;
    let dek_wrapped_root = field("dek_wrapped_root")?;
    let algorithm = event.payload["algorithm"].as_str().unwrap_or("aes-256-gcm");
    let version = event.payload["version"].as_i64().unwrap_or(1) as i32;

    sqlx::query(
        r#"
        INSERT INTO system.key_descriptors
            (id, version, algorithm, purpose, state, tenant_id, wrapped_key)
        VALUES ($1::uuid, $2, $3, 'data_encryption', 'active', $4::uuid, $5)
        ON CONFLICT (id, version) DO NOTHING
        "#,
    )
    .bind(key_id)
    .bind(version)
    .bind(algorithm)
    .bind(tenant_id)
    .bind(dek_wrapped_root)
    .execute(&mut *pool)
    .await?;

    debug!(key_id, tenant_id, "applied dek_upsert (peer DEK installed)");
    Ok(())
}

async fn apply_secret_upsert(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
    conflict_strategy: &str,
    local_region: &str,
) -> anyhow::Result<()> {
    let tenant_id = event.payload["tenant_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tenant_id in secret_upsert payload"))?;
    let path = event.payload["path"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing path in secret_upsert payload"))?;
    // The version was destroyed at its origin after this event was written,
    // and its value scrubbed from the outbox (057). It lands destroyed, as it
    // is there, and takes the origin's id like any other version (056): a
    // later delete or destroy naming it finds it, and the secret's numbers
    // keep step with the origin's for refs that go by number. A destroyed
    // version's ciphertext and DEK id are empty, and nothing reads them.
    let destroyed = event.payload["destroyed"] == serde_json::Value::Bool(true);
    let value = |k: &str| {
        if destroyed {
            return Ok("");
        }
        event.payload[k]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing {k} in secret_upsert payload"))
    };
    let ciphertext = value("ciphertext")?;
    let dek_id = value("dek_id")?;

    let remote_updated_at = written_at(event, "updated_at");
    let remote_vc: HashMap<String, i64> =
        serde_json::from_value(event.vector_clock.clone()).unwrap_or_default();
    // The version's id at its origin, which the copy here takes: peers'
    // deletes and destroys name versions by it. None from a peer that
    // predates it. One that cannot be read is no reason to lose the write.
    let version_id = event.payload.get("version_id").and_then(|v| {
        let id = v.as_str().and_then(|s| uuid::Uuid::parse_str(s).ok());
        if id.is_none() {
            error!(event_id = %event.id, path, version_id = %v,
                "unreadable version_id in secret_upsert; the version keeps an id of its own here");
        }
        id
    });

    // The local row, locked until the event is applied, so a local write
    // cannot land between the decision and the write and be overwritten.
    // Last, whether its current version was announced with an id (056).
    type LocalRow = (
        chrono::DateTime<chrono::Utc>,
        serde_json::Value,
        Option<String>,
        i32,
        i32,
        Option<bool>,
    );
    let local_meta: Option<LocalRow> = sqlx::query_as(
        r#"
            SELECT s.updated_at, s.vector_clock, s.origin_region, s.current_version,
                   s.max_versions,
                   (SELECT v.id_shared FROM shared.secret_versions v
                    WHERE v.secret_id = s.id AND v.version = s.current_version)
            FROM shared.secrets s
            WHERE s.tenant_id = $1::uuid AND s.path = $2
            FOR NO KEY UPDATE
            "#,
    )
    .bind(tenant_id)
    .bind(path)
    .fetch_optional(&mut *pool)
    .await?;
    // There is no row to lock when the secret is new here. The write then
    // checks it is still at version 0, so a local write that created the
    // secret meanwhile fails this event, which is parked and decided again.
    let read_version = local_meta.as_ref().map_or(0, |m| m.3);
    // The history this region keeps for the secret; 10, the default, for a
    // new one.
    let max_versions = local_meta.as_ref().map_or(10, |m| m.4);

    if let Some((local_ts, local_vc_json, origin, _, _, current_shared)) = local_meta {
        // This very write, delivered again (a re-delivered page or a parked
        // retry). Every apply adds a version, so applying it twice would too.
        // A local write leaves origin_region as the last peer write set it,
        // so a time and origin that match can also be the peer's next write,
        // made in the same microsecond as one here. A current version with a
        // shared id is not this write: the applier gives it this write's id,
        // checked below, and a local write its own.
        if local_ts == remote_updated_at
            && origin.as_deref() == Some(&event.source_region)
            && current_shared != Some(true)
        {
            debug!(path, "secret_upsert already applied");
            return Ok(());
        }
        // The same, whatever was written since: each version is announced
        // once, when it becomes current, so a version held here under its
        // origin's id is this very write.
        if let Some(id) = version_id {
            let held: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM shared.secret_versions v
                                JOIN shared.secrets s ON s.id = v.secret_id
                                WHERE v.id = $1 AND s.tenant_id = $2::uuid AND s.path = $3)",
            )
            .bind(id)
            .bind(tenant_id)
            .bind(path)
            .fetch_one(&mut *pool)
            .await?;
            if held {
                debug!(path, %id, "secret_upsert already applied");
                return Ok(());
            }
        }

        let local_vc: HashMap<String, i64> =
            serde_json::from_value(local_vc_json).unwrap_or_default();

        let ctx = ConflictContext {
            local_updated_at: Some(local_ts),
            remote_updated_at,
            local_vector_clock: local_vc,
            remote_vector_clock: remote_vc,
            local_region: local_region.to_string(),
            remote_region: event.source_region.clone(),
        };

        // Every conflict is counted by outcome. ManualReview in particular is
        // silent data divergence — the write is skipped and the regions stay
        // different — so it needs to be visible on a dashboard, not only in a
        // log line nobody is tailing.
        let resolution = conflict::resolve(conflict_strategy, &ctx);
        crate::metrics::CONFLICTS_TOTAL
            .with_label_values(&[
                event.source_region.as_str(),
                match resolution {
                    Resolution::KeepLocal => "keep_local",
                    Resolution::ManualReview => "manual_review",
                    Resolution::AcceptRemote => "accept_remote",
                },
            ])
            .inc();

        match resolution {
            Resolution::KeepLocal => {
                debug!(path, "conflict resolved: keeping local version");
                return Ok(());
            }
            Resolution::ManualReview => {
                warn!(path, "conflict requires manual review, skipping");
                return Ok(());
            }
            Resolution::AcceptRemote => {
                debug!(path, "conflict resolved: accepting remote version");
            }
        }
    }

    // Keep updated_at as the origin wrote it (046), and the write unannounced.
    sqlx::query("SET LOCAL app.replication_agent = 'true'")
        .execute(&mut *pool)
        .await?;

    // The write's custom metadata, which sets the secret's labels (048).
    // Empty (keep this region's labels) from a rollback, a confirmed rotation
    // or a peer that predates 048.
    let custom_metadata: HashMap<String, String> =
        serde_json::from_value::<Option<_>>(event.payload["custom_metadata"].clone())
            .unwrap_or_else(|e| {
                warn!(event_id = %event.id, path, error = %e,
                    "unreadable custom_metadata in secret_upsert; applying the write without labels");
                None
            })
            .unwrap_or_default();
    let (environment, tags) = secret_store::labels_from_metadata(&custom_metadata);

    // Apply the remote write as the origin applied it, at the version read
    // above.
    let tid: TenantId = tenant_id
        .parse()
        .map_err(|e| anyhow::anyhow!("bad tenant_id in secret_upsert payload: {e}"))?;
    let (secret_id, version) = secret_store::upsert_secret_version(
        pool,
        &tid,
        path,
        &SecretEngine::KvV2,
        ciphertext,
        dek_id,
        Some(read_version as u32),
        max_versions as u32,
        false,
        &custom_metadata,
        environment,
        tags.as_deref(),
    )
    .await?;

    // The version takes its origin's id, and says so (056 id_shared): peers'
    // deletes name it by that id alone. It is re-keyed in the transaction that
    // inserted it, before any event names it. No foreign key references a
    // version's id and the encryption context ({tenant}:{path}) leaves it out;
    // anything added that keys on it, a trigger say, must allow for this.
    // Without it (a peer that predates it, or one that cannot be read) or
    // where another secret holds it (a peer's bug), the version keeps an id
    // of its own and is marked legacy; the write still applies.
    let shared: bool = sqlx::query_scalar(
        "UPDATE shared.secret_versions v
         SET id = CASE WHEN t.take THEN $1 ELSE v.id END, id_shared = t.take
         FROM (SELECT $1::uuid IS NOT NULL
                      AND NOT EXISTS (SELECT 1 FROM shared.secret_versions
                                      WHERE id = $1) AS take) t
         WHERE v.secret_id = $2 AND v.version = $3
         RETURNING t.take",
    )
    .bind(version_id)
    .bind(secret_id.0)
    .bind(version as i32)
    .fetch_one(&mut *pool)
    .await?;
    if let (Some(id), false) = (version_id, shared) {
        error!(event_id = %event.id, path, %id,
            "secret_upsert names a version id another secret holds; the version keeps an id of its own here");
    }

    // Stamp the row with the origin's write time, which vault_upsert_secret
    // set to now(): the next write from the origin is ordered against it.
    sqlx::query(
        r#"
        UPDATE shared.secrets
        SET origin_region = $1, vector_clock = $2, updated_at = $5
        WHERE tenant_id = $3::uuid AND path = $4
        "#,
    )
    .bind(&event.source_region)
    .bind(&event.vector_clock)
    .bind(tenant_id)
    .bind(path)
    .bind(remote_updated_at)
    .execute(&mut *pool)
    .await?;

    if destroyed {
        secret_store::destroy_versions(pool, &secret_id, &[version]).await?;
    }

    info!(
        path,
        source_region = %event.source_region,
        destroyed,
        "replicated secret_upsert"
    );

    Ok(())
}

async fn apply_secret_delete(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    let tenant_id = event.payload["tenant_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tenant_id"))?;
    let path = event.payload["path"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing path"))?;

    // The secret's lock before its versions', as every local writer and
    // confirm takes it: the other order can deadlock with a confirm here.
    let secret_id: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM shared.secrets WHERE tenant_id = $1::uuid AND path = $2
         FOR NO KEY UPDATE",
    )
    .bind(tenant_id)
    .bind(path)
    .fetch_optional(&mut *pool)
    .await?;

    if let Some((sid,)) = secret_id {
        let versions = local_versions(pool, sid, event).await?;
        if !versions.is_empty() {
            sqlx::query("SELECT shared.vault_soft_delete_versions($1, $2)")
                .bind(sid)
                .bind(&versions)
                .execute(&mut *pool)
                .await?;
        }
    }

    info!(
        path,
        source_region = %event.source_region,
        "replicated secret_delete"
    );
    Ok(())
}

async fn apply_secret_destroy(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    let tenant_id = event.payload["tenant_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tenant_id"))?;
    let path = event.payload["path"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing path"))?;

    // The secret's lock before its versions', as every local writer and
    // confirm takes it: the other order can deadlock with a confirm here.
    let secret_id: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM shared.secrets WHERE tenant_id = $1::uuid AND path = $2
         FOR NO KEY UPDATE",
    )
    .bind(tenant_id)
    .bind(path)
    .fetch_optional(&mut *pool)
    .await?;

    if let Some((sid,)) = secret_id {
        let versions = local_versions(pool, sid, event).await?;
        if !versions.is_empty() {
            sqlx::query("SELECT shared.vault_destroy_versions($1, $2)")
                .bind(sid)
                .bind(&versions)
                .execute(&mut *pool)
                .await?;
        }
    }

    info!(
        path,
        source_region = %event.source_region,
        "replicated secret_destroy"
    );
    Ok(())
}

/// This region's numbers for the versions a peer's `secret_delete` or
/// `secret_destroy` names, in the secret whose row the caller has locked.
///
/// By `version_refs` (see `secret_store::resolve_version_refs`), never by
/// this region's numbers, which name other versions once the regions'
/// histories differ. A ref that matches nothing is skipped, logged and
/// counted; it does not fail the event, which would park it, and every later
/// event for the secret, for good. Where this region holds the version
/// without a shared id and the fallback cannot match it, it stays readable
/// here: see CLAUDE.md. A peer that predates refs (no `version_refs`, or
/// null) names only its own numbers, which are used as before. Refs that
/// cannot be read fail the event: a destroy is not dropped silently.
async fn local_versions(
    pool: &mut PgConnection,
    secret_id: uuid::Uuid,
    event: &ReplicationEvent,
) -> anyhow::Result<Vec<i32>> {
    let Some(refs) = event.payload.get("version_refs").filter(|r| !r.is_null()) else {
        return Ok(serde_json::from_value(event.payload["versions"].clone()).unwrap_or_default());
    };
    let refs: Vec<secret_store::VersionRef> = serde_json::from_value(refs.clone())
        .map_err(|e| anyhow::anyhow!("unreadable version_refs in {}: {e}", event.event_type))?;
    let versions =
        secret_store::resolve_version_refs(pool, &wslvault_core::SecretId(secret_id), &refs)
            .await?;
    let unmatched = refs.len().saturating_sub(versions.len());
    if unmatched > 0 {
        crate::metrics::VERSION_REFS_UNMATCHED
            .with_label_values(&[event.source_region.as_str(), event.event_type.as_str()])
            .inc_by(unmatched as u64);
        warn!(
            event_id = %event.id,
            event_type = %event.event_type,
            path = event.payload["path"].as_str().unwrap_or_default(),
            unmatched,
            "a peer named versions this secret does not hold here; nothing done for them"
        );
    }
    Ok(versions)
}

/// Apply a `key_rotate` replication event.
///
/// # Why this is not implemented
///
/// Key material in WSLVault is wrapped (envelope-encrypted) by a region-local
/// root Key Encryption Key (KEK).  The root KEK never leaves its region — it
/// is either held in memory (env provider) or protected by a region-local AWS
/// KMS key.  This means:
///
/// 1. A ciphertext blob wrapped by region A's root KEK is UNREADABLE in
///    region B, which has a different root KEK.
/// 2. Replicating wrapped key material cross-region would therefore produce
///    garbage that cannot be decrypted, silently corrupting the keyring.
///
/// Safe cross-region key rotation requires out-of-band key exchange (e.g.
/// Shamir Secret Sharing or a multi-region KMS with a shared CMK).  That
/// mechanism is not yet implemented.  Until it is, each region performs its
/// own independent key rotation and does NOT replicate key material.
///
/// Peer regions receive this warning so operators are aware that a rotation
/// occurred in the originating region and can decide whether manual remediation
/// is needed.
async fn apply_key_rotate(
    _pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    warn!(
        source_region = %event.source_region,
        key_id = ?event.payload.get("key_id"),
        "UNSAFE to replicate key_rotate cross-region: key material is wrapped by \
         a region-local root KEK and cannot be decrypted by this region. \
         Each region manages its own key hierarchy independently. \
         If you intended to rotate keys in all regions, trigger rotation on each region separately."
    );
    Ok(())
}

/// Apply a `policy_update` replication event.
///
/// Performs a last-write-wins upsert of the policy document into
/// `shared.policies` using the event's `created_at` timestamp as the
/// write timestamp.  If a local policy with the same (tenant_id, name) already
/// exists and was modified more recently, the remote event is discarded.
///
/// The replication applier bypasses RLS by operating as a cross-tenant
/// service role; it does NOT set `app.current_tenant_id`.
async fn apply_policy_update(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    let tenant_id = event.payload["tenant_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tenant_id in policy_update payload"))?;
    let name = event.payload["name"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing name in policy_update payload"))?;
    let document = event
        .payload
        .get("document")
        .ok_or_else(|| anyhow::anyhow!("missing document in policy_update payload"))?
        .clone();

    let remote_updated_at = written_at(event, "updated_at");

    // Check whether the local policy exists and when it was last updated.
    let local_updated_at: Option<(chrono::DateTime<chrono::Utc>,)> = sqlx::query_as(
        "SELECT updated_at FROM shared.policies WHERE tenant_id = $1::uuid AND name = $2",
    )
    .bind(tenant_id)
    .bind(name)
    .fetch_optional(&mut *pool)
    .await?;

    if let Some((local_ts,)) = local_updated_at {
        // LWW: discard remote if the local copy is strictly newer.
        // On a timestamp tie the ON CONFLICT … WHERE clause in the upsert below
        // is `updated_at <= EXCLUDED.updated_at`, which accepts the remote write
        // (idempotent replay).  That is the safe choice — a replayed event with
        // the same document is harmless.
        if local_ts > remote_updated_at {
            debug!(
                tenant_id,
                policy = name,
                "policy_update discarded: local copy is newer (LWW)"
            );
            return Ok(());
        }
    }

    // Mark this session as originating from the replication-agent so that the
    // DB trigger (015_replication_event_triggers.sql) skips emitting a new
    // outbox event, preventing cross-region replication loops.
    sqlx::query("SET LOCAL app.replication_agent = 'true'")
        .execute(&mut *pool)
        .await?;

    // Upsert the policy.  We rely on the `(tenant_id, name)` unique constraint
    // and set `updated_at` to the remote event's timestamp so a future replay
    // with the same timestamp is idempotent. The insert trigger (054) takes
    // the policy's lock and then its row, as every writer does, so a delete
    // in flight commits first; it then drops this write if the policy was
    // deleted here at or after it.
    let written = sqlx::query(
        r#"
        INSERT INTO shared.policies (tenant_id, name, document, updated_at)
        VALUES ($1::uuid, $2, $3, $4)
        ON CONFLICT (tenant_id, name) DO UPDATE
            SET document   = EXCLUDED.document,
                updated_at = EXCLUDED.updated_at
        WHERE shared.policies.updated_at <= EXCLUDED.updated_at
        "#,
    )
    .bind(tenant_id)
    .bind(name)
    .bind(&document)
    .bind(remote_updated_at)
    .execute(&mut *pool)
    .await?
    .rows_affected();
    if written == 0 {
        info!(
            tenant_id,
            policy = name,
            source_region = %event.source_region,
            "policy_update discarded: superseded here by a delete at or after it, \
             or by a newer write"
        );
        return Ok(());
    }

    info!(
        tenant_id,
        policy = name,
        source_region = %event.source_region,
        "replicated policy_update"
    );

    Ok(())
}

/// Apply a `policy_delete` event from a peer region.
///
/// Last-write-wins against the local copy, like `policy_update`: a policy
/// updated here after the peer deleted it survives. Otherwise the delete
/// leaves a tombstone (054), even when the policy hasn't arrived here yet, so
/// no write of it older than the delete lands later.
async fn apply_policy_delete(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    let tenant_id = event.payload["tenant_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tenant_id in policy_delete payload"))?;
    let name = event.payload["name"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing name in policy_delete payload"))?;

    let deleted_at = written_at(event, "deleted_at");

    // Every write of this policy takes the same lock (054's insert trigger).
    // One still in flight would be invisible to the delete below, and land
    // beside the tombstone.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('wslvault:policy'),
                                      hashtext($1::uuid::text || '/' || $2))",
    )
    .bind(tenant_id)
    .bind(name)
    .execute(&mut *pool)
    .await?;

    // Keep the delete trigger from emitting this delete back to its source.
    sqlx::query("SET LOCAL app.replication_agent = 'true'")
        .execute(&mut *pool)
        .await?;

    let removed = sqlx::query(
        "DELETE FROM shared.policies
         WHERE tenant_id = $1::uuid AND name = $2 AND updated_at <= $3",
    )
    .bind(tenant_id)
    .bind(name)
    .bind(deleted_at)
    .execute(&mut *pool)
    .await?
    .rows_affected();

    // The tombstone, unless a newer write survived the delete. Of two
    // deletes, the later time stands.
    let tombstone = sqlx::query(
        "INSERT INTO system.policy_tombstones AS t (tenant_id, name, deleted_at)
         SELECT $1::uuid, $2, $3
         WHERE NOT EXISTS (SELECT 1 FROM shared.policies
                           WHERE tenant_id = $1::uuid AND name = $2)
         ON CONFLICT (tenant_id, name) DO UPDATE
             SET deleted_at = GREATEST(t.deleted_at, EXCLUDED.deleted_at)",
    )
    .bind(tenant_id)
    .bind(name)
    .bind(deleted_at)
    .execute(&mut *pool)
    .await?
    .rows_affected();

    if tombstone == 0 {
        info!(
            tenant_id,
            policy = name,
            source_region = %event.source_region,
            "policy_delete discarded: the policy was written here after it"
        );
        return Ok(());
    }
    info!(
        tenant_id,
        policy = name,
        removed,
        source_region = %event.source_region,
        "replicated policy_delete"
    );
    Ok(())
}

/// Apply a `tenant_update` replication event.
///
/// Performs a last-write-wins upsert of the tenant record into
/// `system.tenants`.  The `deleted_at` field is preserved if the local copy
/// carries a deletion timestamp that the remote event does not.
///
/// Note: `system.tenants` does NOT have row-level security, so no session
/// variable needs to be set before writing.
/// Apply an `api_key_upsert` event from a peer region.
///
/// API keys used to exist only in the region that minted them, so a key issued
/// against region A returned `key_not_found` on region B and a failover
/// invalidated every login at once. They now replicate like policies and
/// tenants.
///
/// Only the SHA-256 hash travels — the raw key is returned once at mint time
/// and never stored anywhere — so this carries exactly what the table already
/// holds.
///
/// `last_used_at` is deliberately not replicated: it is per-region telemetry,
/// and feeding it into the conflict key would have two regions overwriting each
/// other on every authentication.
///
/// The key's MFA flags and enrolment travel in the same event (042), so a key
/// that demands a second factor where it was minted demands it here too.
async fn apply_api_key_upsert(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    use base64::Engine as _;

    let field = |k: &str| -> anyhow::Result<String> {
        event.payload[k]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("missing {k} in api_key_upsert payload"))
    };

    let id = field("id")?;
    let tenant_id = field("tenant_id")?;
    let name = field("name")?;
    let key_prefix = field("key_prefix")?;
    let created_by = field("created_by")?;
    let key_hash = base64::engine::general_purpose::STANDARD
        .decode(field("key_hash_b64")?)
        .map_err(|e| anyhow::anyhow!("key_hash_b64 is not valid base64: {e}"))?;

    let policies: Vec<String> =
        serde_json::from_value(event.payload["policies"].clone()).unwrap_or_default();
    let path_prefixes: Vec<String> =
        serde_json::from_value(event.payload["path_prefixes"].clone()).unwrap_or_default();
    let expires_at: Option<chrono::DateTime<chrono::Utc>> =
        serde_json::from_value(event.payload["expires_at"].clone()).unwrap_or(None);
    let revoked_at: Option<chrono::DateTime<chrono::Utc>> =
        serde_json::from_value(event.payload["revoked_at"].clone()).unwrap_or(None);
    let rate_limit = event.payload["rate_limit_per_minute"]
        .as_i64()
        .unwrap_or(60) as i32;
    // `None` from a peer that predates 042.
    let mfa_required = event.payload["mfa_required"].as_bool();
    let is_superuser = event.payload["is_superuser"].as_bool();
    // When the peer last edited the key's own fields; null for a key it never
    // edited. A peer that predates 045 sends none: its event is ordered by
    // when it was written, so a late or re-delivered one cannot undo a newer
    // edit.
    let updated_at: Option<chrono::DateTime<chrono::Utc>> = match event.payload.get("updated_at") {
        None => Some(event.created_at),
        Some(v) => serde_json::from_value(v.clone()).unwrap_or(None),
    };

    // Stop the local trigger re-emitting this write as a fresh outbox event,
    // which would bounce the row between regions forever.
    sqlx::query("SET LOCAL app.replication_agent = 'true'")
        .execute(&mut *pool)
        .await?;

    // The enrolment row before the key's, as identity-service takes them (a
    // rotation, a confirm, a login): in the other order a rotation and this
    // event deadlock, and one of them fails. A key with no enrolment row here
    // has nothing to take yet.
    sqlx::query("SELECT 1 FROM shared.mfa_totp WHERE api_key_id = $1::uuid FOR UPDATE")
        .bind(&id)
        .execute(&mut *pool)
        .await?;

    // The name can be taken here by another active key: two regions minted
    // the same name before either heard of the other's key. The key's name is
    // then kept apart here, rather than the event failing for good. Names are
    // VARCHAR(255).
    let unique_name = format!(
        "{}-{}",
        name.chars().take(246).collect::<String>(),
        &id[..8.min(id.len())]
    );

    // A key this region has never held arrives whole.
    let insert = |name: String| {
        sqlx::query(
            r#"
            INSERT INTO shared.api_keys
                (id, tenant_id, name, key_hash, key_prefix, path_prefixes, policies,
                 created_by, created_at, expires_at, revoked_at, rate_limit_per_minute,
                 mfa_required, is_superuser, updated_at)
            VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, now(), $9, $10, $11,
                    COALESCE($12, false), COALESCE($13, false), $14)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(id.clone())
        .bind(tenant_id.clone())
        .bind(name)
        .bind(key_hash.clone())
        .bind(key_prefix.clone())
        .bind(path_prefixes.clone())
        .bind(policies.clone())
        .bind(created_by.clone())
        .bind(expires_at)
        .bind(revoked_at)
        .bind(rate_limit)
        .bind(mfa_required)
        .bind(is_superuser)
        .bind(updated_at)
    };
    if name_clash(pool, insert(name.clone())).await? {
        warn!(key_id = %id, name = %name, renamed = %unique_name,
            "a peer's key has the name of another active key here; renamed it here");
        insert(unique_name.clone()).execute(&mut *pool).await?;
    }

    // The key's own fields: the newest edit wins. A peer that never edited
    // them (null) holds a copy, not an edit.
    let fields = |name: Option<String>| {
        sqlx::query(
            r#"
            UPDATE shared.api_keys SET
                name                  = COALESCE($2, name),
                key_hash              = $3,
                key_prefix            = $4,
                path_prefixes         = $5,
                policies              = $6,
                expires_at            = $7,
                rate_limit_per_minute = $8,
                updated_at            = $9
            WHERE id = $1::uuid
              AND $9::timestamptz IS NOT NULL
              AND (updated_at IS NULL OR updated_at < $9)
            "#,
        )
        .bind(id.clone())
        .bind(name)
        .bind(key_hash.clone())
        .bind(key_prefix.clone())
        .bind(path_prefixes.clone())
        .bind(policies.clone())
        .bind(expires_at)
        .bind(rate_limit)
        .bind(updated_at)
    };
    if name_clash(pool, fields(Some(name.clone()))).await? {
        warn!(key_id = %id, name = %name, renamed = %unique_name,
            "a peer renamed this key to the name of another active key here; renamed it here");
        fields(Some(unique_name.clone()))
            .execute(&mut *pool)
            .await?;
    }

    // A key renamed here for a clash takes its name back once the name is
    // free, from an event carrying the key's current fields.
    name_clash(
        pool,
        sqlx::query(
            "UPDATE shared.api_keys SET name = $2
             WHERE id = $1::uuid AND name = $3 AND updated_at IS NOT DISTINCT FROM $4",
        )
        .bind(&id)
        .bind(&name)
        .bind(&unique_name)
        .bind(updated_at),
    )
    .await?;

    // What only moves one way. A peer can revoke a key, require its second
    // factor, or mark it superuser; it can never undo any of them. A copy that
    // predates 042 says "not required" because it never heard otherwise, and
    // re-announced on a rename it used to strip MFA from the key everywhere.
    sqlx::query(
        r#"
        UPDATE shared.api_keys SET
            revoked_at   = COALESCE(revoked_at, $2),
            mfa_required = mfa_required OR COALESCE($3, false),
            is_superuser = is_superuser OR COALESCE($4, false)
        WHERE id = $1::uuid
        "#,
    )
    .bind(&id)
    .bind(revoked_at)
    .bind(mfa_required)
    .bind(is_superuser)
    .execute(&mut *pool)
    .await?;

    // Null when the peer holds no enrolment, which never removes one here:
    // nothing in the product removes an authenticator, so a peer without one
    // has only not heard of it yet.
    if let Some(mfa) = event.payload.get("mfa").filter(|m| !m.is_null()) {
        apply_api_key_mfa(pool, &id, &tenant_id, mfa, event.created_at).await?;
    }

    // Absent when the peer holds none, or predates 059. That removes nothing
    // here either: a passkey is revoked, never deleted.
    if let Some(passkeys) = event.payload.get("passkeys").filter(|p| !p.is_null()) {
        apply_api_key_passkeys(pool, &id, &tenant_id, passkeys).await?;
    }

    debug!(key_id = %id, key_prefix = %key_prefix, "replicated api key");
    Ok(())
}

/// Merge a peer's passkeys for a key (059) into this region's.
///
/// A passkey this region does not hold is added. On one it holds, the label
/// edited last wins (a tie goes to the greater label, compared bytewise,
/// so both regions keep the same one whatever their collation), and
/// revocation only moves one way. The `passkey` document is never
/// overwritten: its signature counter is per region. A passkey the peer
/// does not list is left alone.
async fn apply_api_key_passkeys(
    pool: &mut PgConnection,
    key_id: &str,
    tenant_id: &str,
    passkeys: &serde_json::Value,
) -> anyhow::Result<()> {
    if !passkeys.is_array() {
        anyhow::bail!("invalid passkeys in api_key_upsert payload: not an array");
    }
    sqlx::query(
        r#"
        INSERT INTO shared.webauthn_credentials AS w
            (api_key_id, tenant_id, cred_id, user_handle, passkey, label, backup_eligible,
             created_at, updated_at, revoked_at)
        SELECT $1::uuid, $2::uuid, decode(r.cred_id, 'hex'), r.user_handle, r.passkey, r.label,
               r.backup_eligible, r.created_at, r.updated_at, r.revoked_at
        FROM jsonb_to_recordset($3::jsonb) AS r(
            cred_id text, user_handle uuid, passkey jsonb, label text, backup_eligible boolean,
            created_at timestamptz, updated_at timestamptz, revoked_at timestamptz)
        ON CONFLICT (api_key_id, cred_id) DO UPDATE SET
            label      = CASE WHEN (EXCLUDED.updated_at, EXCLUDED.label COLLATE "C")
                                     > (w.updated_at, w.label COLLATE "C")
                              THEN EXCLUDED.label ELSE w.label END,
            updated_at = GREATEST(w.updated_at, EXCLUDED.updated_at),
            revoked_at = COALESCE(w.revoked_at, EXCLUDED.revoked_at)
        "#,
    )
    .bind(key_id)
    .bind(tenant_id)
    .bind(passkeys)
    .execute(&mut *pool)
    .await
    .map_err(|e| anyhow::anyhow!("could not apply the key's passkeys: {e}"))?;
    Ok(())
}

/// Run `query` in a savepoint, and say whether it failed only because an
/// active key in the tenant already has its name. Any other error is returned.
async fn name_clash(
    pool: &mut PgConnection,
    query: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
) -> anyhow::Result<bool> {
    sqlx::query("SAVEPOINT api_key_name")
        .execute(&mut *pool)
        .await?;
    match query.execute(&mut *pool).await {
        Ok(_) => Ok(false),
        Err(sqlx::Error::Database(e))
            if e.constraint() == Some("idx_api_keys_tenant_name_active") =>
        {
            sqlx::query("ROLLBACK TO SAVEPOINT api_key_name")
                .execute(&mut *pool)
                .await?;
            Ok(true)
        }
        Err(e) => Err(e.into()),
    }
}

/// A peer's enrolment for a key: 042's `mfa` payload.
#[derive(serde::Deserialize)]
struct PeerMfa {
    wrapped_secret: String,
    confirmed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    recovery_codes: Vec<PeerRecoveryCode>,
}

#[derive(serde::Deserialize)]
struct PeerRecoveryCode {
    /// Absent from a peer that predates 045.
    created_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, PartialEq)]
enum Enrolment {
    /// Install the peer's authenticator.
    Take,
    /// Keep this region's. `same` when the peer holds that one too.
    Keep { same: bool },
}

/// Which authenticator a key keeps when a peer's enrolment arrives.
///
/// Only a confirmed one replicates. A pending enrolment is confirmed in the
/// region it was started in; one from a peer is ignored (045 stops sending
/// them; a peer still on 042 sends them).
///
/// Between confirmed ones, the first confirmed wins. Nothing in the product
/// replaces a confirmed authenticator, so a second one confirmed elsewhere can
/// only come from a region that never heard of the first: one holding a stale
/// copy of the key, where whoever has the key alone could enrol their own.
fn decide(
    local: Option<(&str, Option<chrono::DateTime<chrono::Utc>>)>,
    peer: &PeerMfa,
) -> Enrolment {
    let same = local.is_some_and(|(secret, _)| secret == peer.wrapped_secret);
    let Some(there) = peer.confirmed_at else {
        return Enrolment::Keep { same };
    };
    match local {
        None | Some((_, None)) => Enrolment::Take,
        Some((_, Some(here))) if there < here => Enrolment::Take,
        _ => Enrolment::Keep { same },
    }
}

/// Whether a peer's recovery codes for the same authenticator replace this
/// region's: when they were generated later. A peer that predates 045 sends
/// no created_at, so nothing says when its set was generated: it fills an
/// empty set here, and never replaces one, which may have been regenerated
/// since.
fn newer_codes(
    peer: &[PeerRecoveryCode],
    local_newest: Option<chrono::DateTime<chrono::Utc>>,
) -> bool {
    if peer.is_empty() {
        return false;
    }
    match peer
        .iter()
        .map(|c| c.created_at)
        .collect::<Option<Vec<_>>>()
    {
        None => local_newest.is_none(),
        Some(at) => local_newest.is_none_or(|here| at.into_iter().any(|t| t > here)),
    }
}

/// Bring this key's enrolment and recovery codes in line with a peer's, as
/// far as [`decide`] allows.
///
/// The TOTP secret arrives wrapped under a tenant DEK that replicates on its
/// own (`dek_upsert`), so it is stored as received. Its replay window and
/// wrong-code lockout merge with this region's (055): see the merge below.
///
/// A recovery code spent anywhere stays spent. `used_at` is never cleared, or a
/// late event could hand a used break-glass code back to whoever holds it.
async fn apply_api_key_mfa(
    pool: &mut PgConnection,
    key_id: &str,
    tenant_id: &str,
    mfa: &serde_json::Value,
    announced_at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<()> {
    let peer: PeerMfa = serde_json::from_value(mfa.clone())
        .map_err(|e| anyhow::anyhow!("invalid mfa in api_key_upsert payload: {e}"))?;
    let mfa = mfa.to_string();

    let local: Option<(String, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT wrapped_secret, confirmed_at FROM shared.mfa_totp
         WHERE api_key_id = $1::uuid FOR UPDATE",
    )
    .bind(key_id)
    .fetch_optional(&mut *pool)
    .await?;

    let same = match decide(local.as_ref().map(|(s, c)| (s.as_str(), *c)), &peer) {
        Enrolment::Keep { same: false } => {
            if peer.confirmed_at.is_some() {
                error!(
                    key_id,
                    "a peer holds a different authenticator for this key, confirmed after this \
                     region's; keeping this region's"
                );
            }
            return Ok(());
        }
        Enrolment::Take => {
            let same = local
                .as_ref()
                .is_some_and(|(secret, _)| *secret == peer.wrapped_secret);
            if let Some((_, Some(_))) = local.as_ref().filter(|_| !same) {
                error!(
                    key_id,
                    "a peer holds a different authenticator for this key, confirmed before \
                     this region's; replacing this region's with it"
                );
            }
            // A different authenticator drops this region's replay window and
            // lockout: failures run up against the one it replaces say
            // nothing about it. The merge below brings in the peer's.
            sqlx::query(
                r#"
                INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret, confirmed_at)
                VALUES ($1::uuid, $2::uuid, $3, $4)
                ON CONFLICT (api_key_id) DO UPDATE SET
                    wrapped_secret  = EXCLUDED.wrapped_secret,
                    confirmed_at    = EXCLUDED.confirmed_at,
                    last_used_step  = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                           THEN shared.mfa_totp.last_used_step ELSE 0 END,
                    failed_attempts = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                           THEN shared.mfa_totp.failed_attempts ELSE 0 END,
                    locked_until    = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                           THEN shared.mfa_totp.locked_until END,
                    last_failed_at  = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                           THEN shared.mfa_totp.last_failed_at END,
                    cleared_at      = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                           THEN shared.mfa_totp.cleared_at END
                "#,
            )
            .bind(key_id)
            .bind(tenant_id)
            .bind(&peer.wrapped_secret)
            .bind(peer.confirmed_at)
            .execute(&mut *pool)
            .await?;
            same
        }
        Enrolment::Keep { same: true } => true,
    };

    // The replay window and lockout (055): never weaker than either side's.
    // A side's failures and lock count unless the other side saw a correct
    // code after its last failure, as a correct code clears them in one
    // region. A field the peer does not send (it predates 055) is NULL, which
    // changes nothing here. In SQL, not serde: a lock set by hand is
    // 'infinity', which Postgres reads and chrono does not.
    //
    // Failures or a lock here with no time predate 055 and were missed by its
    // backfill: dated now, as the backfill dates them. Taking the peer's older
    // time instead would let its next event, even a re-delivery, lift the lock.
    sqlx::query(
        r#"
        UPDATE shared.mfa_totp t SET
            last_used_step  = GREATEST(t.last_used_step, p.last_used_step),
            failed_attempts = GREATEST(
                CASE WHEN h.failed_at <= p.cleared_at THEN 0 ELSE t.failed_attempts END,
                CASE WHEN p.last_failed_at <= t.cleared_at THEN 0 ELSE p.failed_attempts END),
            locked_until    = GREATEST(
                CASE WHEN h.failed_at <= p.cleared_at THEN NULL ELSE t.locked_until END,
                CASE WHEN p.last_failed_at <= t.cleared_at THEN NULL ELSE p.locked_until END),
            last_failed_at  = GREATEST(h.failed_at, p.last_failed_at),
            cleared_at      = GREATEST(t.cleared_at, p.cleared_at)
        FROM jsonb_to_record($2::jsonb) AS p(
            last_used_step bigint, failed_attempts integer, locked_until timestamptz,
            last_failed_at timestamptz, cleared_at timestamptz),
            (SELECT COALESCE(last_failed_at,
                             CASE WHEN failed_attempts > 0 OR locked_until IS NOT NULL
                                  THEN clock_timestamp() END) AS failed_at
               FROM shared.mfa_totp WHERE api_key_id = $1::uuid) AS h
        WHERE t.api_key_id = $1::uuid
        "#,
    )
    .bind(key_id)
    .bind(&mfa)
    .execute(&mut *pool)
    .await?;

    // A different authenticator brings its own codes. For the same one, the
    // set generated last wins.
    let take_codes = if same {
        let local_newest: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT max(created_at) FROM shared.mfa_recovery_codes WHERE api_key_id = $1::uuid",
        )
        .bind(key_id)
        .fetch_one(&mut *pool)
        .await?;
        newer_codes(&peer.recovery_codes, local_newest)
    } else {
        true
    };

    if take_codes {
        sqlx::query(
            r#"
            DELETE FROM shared.mfa_recovery_codes
            WHERE api_key_id = $1::uuid
              AND code_hash NOT IN (
                  SELECT code_hash
                  FROM jsonb_to_recordset($2::jsonb -> 'recovery_codes') AS r(code_hash text)
              )
            "#,
        )
        .bind(key_id)
        .bind(&mfa)
        .execute(&mut *pool)
        .await?;
    }

    // With the peer's set: add its codes. With this region's: only mark spent
    // the codes the peer has seen spent.
    sqlx::query(
        r#"
        INSERT INTO shared.mfa_recovery_codes (api_key_id, tenant_id, code_hash, used_at, created_at)
        SELECT $1::uuid, $2::uuid, r.code_hash, r.used_at, COALESCE(r.created_at, $5)
        FROM jsonb_to_recordset($3::jsonb -> 'recovery_codes')
             AS r(code_hash text, used_at timestamptz, created_at timestamptz)
        WHERE $4
           OR EXISTS (SELECT 1 FROM shared.mfa_recovery_codes c
                      WHERE c.api_key_id = $1::uuid AND c.code_hash = r.code_hash)
        ON CONFLICT (api_key_id, code_hash) DO UPDATE SET
            used_at = COALESCE(shared.mfa_recovery_codes.used_at, EXCLUDED.used_at)
        "#,
    )
    .bind(key_id)
    .bind(tenant_id)
    .bind(&mfa)
    .bind(take_codes)
    // A peer that predates 045 sends no created_at. Its set is dated when the
    // authenticator was confirmed, the earliest it can have been generated,
    // so it never counts as newer than a set generated since.
    .bind(peer.confirmed_at.unwrap_or(announced_at))
    .execute(&mut *pool)
    .await?;

    Ok(())
}

/// A tenant's environment settings and tags in a `tenant_update` payload
/// (048), typed as `system.tenants`' CHECK constraints allow them.
#[derive(serde::Deserialize)]
struct TenantLabels {
    tenant_kind: TenantKind,
    allowed_environments: Vec<SecretEnvironment>,
    default_environment: SecretEnvironment,
    tags: Vec<String>,
}

async fn apply_tenant_update(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
) -> anyhow::Result<()> {
    let tenant_id = event.payload["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing id in tenant_update payload"))?;
    let slug = event.payload["slug"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing slug in tenant_update payload"))?;
    let display_name = event.payload["display_name"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing display_name in tenant_update payload"))?;
    let tier = event.payload["tier"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing tier in tenant_update payload"))?;
    let root_key_id = event.payload["root_key_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing root_key_id in tenant_update payload"))?;
    let deleted_at: Option<chrono::DateTime<chrono::Utc>> =
        serde_json::from_value(event.payload["deleted_at"].clone()).unwrap_or(None);
    // The tenant's environment settings and tags (048), applied with the rest
    // of the row. A peer that predates 048 sends none: this region's are kept.
    // A set this table would refuse is kept out too, rather than failing the
    // event and every later one for the tenant.
    let labels = event.payload.get("tenant_kind").and_then(|_| {
        serde_json::from_value::<TenantLabels>(event.payload.clone())
            .ok()
            .filter(|l| l.allowed_environments.contains(&l.default_environment))
            .or_else(|| {
                error!(
                    tenant_id,
                    "tenant_update carries environment settings or tags this region \
                     cannot hold; kept this region's"
                );
                None
            })
    });

    let remote_updated_at = written_at(event, "updated_at");

    // LWW check against local `updated_at`.
    let local_updated_at: Option<(chrono::DateTime<chrono::Utc>,)> =
        sqlx::query_as("SELECT updated_at FROM system.tenants WHERE id = $1::uuid")
            .bind(tenant_id)
            .fetch_optional(&mut *pool)
            .await?;

    // Prevent the DB trigger from emitting a new outbox event for this
    // replication-originated write (see 015_replication_event_triggers.sql).
    sqlx::query("SET LOCAL app.replication_agent = 'true'")
        .execute(&mut *pool)
        .await?;

    // A deletion is never undone by a peer, and applies even from an event
    // older than a local edit: nothing in the product restores a tenant, so a
    // peer's copy without it has only not heard of it yet. It retires this
    // region's signing keys for the tenant, as a local deletion does (signing
    // keys are not replicated).
    if deleted_at.is_some() {
        sqlx::query(
            "UPDATE system.tenants SET deleted_at = $2
             WHERE id = $1::uuid AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .bind(deleted_at)
        .execute(&mut *pool)
        .await?;
        let tenant = uuid::Uuid::parse_str(tenant_id)?;
        wslvault_storage::signing_key_store::retire_tenant_keys(&mut *pool, tenant).await?;
    }

    if let Some((local_ts,)) = local_updated_at {
        if local_ts > remote_updated_at {
            debug!(
                tenant_id,
                "tenant_update discarded: local copy is newer (LWW)"
            );
            return Ok(());
        }
    }

    // Upsert the tenant.  If the row already exists and the local `updated_at`
    // is newer, the WHERE clause on the DO UPDATE ensures it is a no-op.
    // Without settings in the event, a row this region holds keeps its own,
    // and a new one takes the column defaults (035).
    let labels = labels.as_ref();
    sqlx::query(
        r#"
        INSERT INTO system.tenants
            (id, slug, display_name, tier, root_key_id, updated_at, deleted_at,
             tenant_kind, allowed_environments, default_environment, tags)
        VALUES
            ($1::uuid, $2, $3, $4, $5, $6, $7,
             COALESCE($8::text, 'project'),
             COALESCE($9::text[], ARRAY['INT', 'TEST', 'ACC']),
             COALESCE($10::text, 'INT'),
             COALESCE($11::text[], '{}'))
        ON CONFLICT (id) DO UPDATE
            SET slug         = EXCLUDED.slug,
                display_name = EXCLUDED.display_name,
                tier         = EXCLUDED.tier,
                root_key_id  = EXCLUDED.root_key_id,
                updated_at   = EXCLUDED.updated_at,
                deleted_at   = COALESCE(system.tenants.deleted_at, EXCLUDED.deleted_at),
                tenant_kind          = COALESCE($8, system.tenants.tenant_kind),
                allowed_environments = COALESCE($9, system.tenants.allowed_environments),
                default_environment  = COALESCE($10, system.tenants.default_environment),
                tags                 = COALESCE($11, system.tenants.tags)
        WHERE system.tenants.updated_at <= EXCLUDED.updated_at
        "#,
    )
    .bind(tenant_id)
    .bind(slug)
    .bind(display_name)
    .bind(tier)
    .bind(root_key_id)
    .bind(remote_updated_at)
    .bind(deleted_at)
    .bind(labels.map(|l| l.tenant_kind.as_str()))
    .bind(labels.map(|l| {
        l.allowed_environments
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>()
    }))
    .bind(labels.map(|l| l.default_environment.as_str()))
    .bind(labels.map(|l| &l.tags))
    .execute(&mut *pool)
    .await?;

    info!(
        tenant_id,
        slug,
        source_region = %event.source_region,
        "replicated tenant_update"
    );

    Ok(())
}

/// Apply a `region_promote` event: promote the specified region to `active`
/// status in the local `system.regions` table, and log it (the agent has no
/// audit client; see below).
///
/// If the promoted region is THIS region (`local_region`), we additionally
/// mark all other regions as `degraded` so that the gateway stops routing
/// writes to the old primary.  The region-health poller will update their
/// actual status based on subsequent health checks.
async fn apply_region_promote(
    pool: &mut PgConnection,
    event: &ReplicationEvent,
    local_region: &str,
) -> anyhow::Result<()> {
    let target_region = event.payload["target_region"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing target_region in region_promote payload"))?;
    let initiated_by = event.payload["initiated_by"]
        .as_str()
        .unwrap_or(&event.source_region);

    info!(
        target_region,
        initiated_by,
        source_region = %event.source_region,
        local_region,
        "processing region_promote event"
    );

    // Mark the promoted region as active.
    sqlx::query(
        r#"
        UPDATE system.regions
        SET status = 'active', last_seen = now()
        WHERE id = $1
        "#,
    )
    .bind(target_region)
    .execute(&mut *pool)
    .await?;

    // If this is the promoted region, also mark the initiating (old primary)
    // region as degraded so it stops receiving write traffic until it
    // recovers and re-registers itself as active.
    if target_region == local_region && initiated_by != local_region {
        sqlx::query(
            r#"
            UPDATE system.regions
            SET status = 'degraded', last_seen = now()
            WHERE id = $1 AND id != $2
            "#,
        )
        .bind(initiated_by)
        .bind(local_region)
        .execute(&mut *pool)
        .await?;

        info!(
            demoted_region = initiated_by,
            promoted_region = local_region,
            "this region has been promoted to primary; former primary marked degraded"
        );
    }

    // Logged, not written to shared.audit_events: a row inserted here carries
    // no signature and no chain position, so it shows in the nil tenant's log
    // as a record that can never verify. This agent has no audit client.
    // ponytail: a promotion reaches no audit log (region-health's promote
    // handler doesn't emit one either); emit it there via audit gRPC if needed.
    warn!(
        target_region,
        initiated_by,
        source_region = %event.source_region,
        local_region,
        "region_promote applied: region status updated"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local write that is in flight while a peer's older write is applied
    /// keeps its value, whether it creates the secret or updates it.
    #[tokio::test]
    async fn a_local_write_in_flight_is_not_overwritten() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let tenant = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'replication test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("repl-race-{tenant}"))
        .execute(db)
        .await
        .unwrap();
        let peer_write = |at: chrono::DateTime<chrono::Utc>| ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "secret_upsert".into(),
            source_region: "peer".into(),
            payload: serde_json::json!({
                "tenant_id": tenant.to_string(), "path": "app/race",
                "ciphertext": "peer", "dek_id": "dek-test", "updated_at": at,
            }),
            vector_clock: serde_json::json!({}),
            created_at: at,
            txid: None,
            seq: None,
        };
        let local_write = |ciphertext: &'static str| {
            sqlx::query(
                "SELECT shared.vault_upsert_secret($1, 'app/race', 'kv_v2', $2, 'dek-test')",
            )
            .bind(tenant)
            .bind(ciphertext)
        };
        let current = || {
            sqlx::query_as::<_, (i32, String)>(
                "SELECT s.current_version, v.ciphertext
                 FROM shared.secrets s
                 JOIN shared.secret_versions v
                   ON v.secret_id = s.id AND v.version = s.current_version
                 WHERE s.tenant_id = $1 AND s.path = 'app/race'",
            )
            .bind(tenant)
            .fetch_one(db)
        };
        // Apply `event` while `local` holds its write open, wait until the
        // apply is blocked on it, then commit the local write.
        let race = |mut local: sqlx::Transaction<'static, sqlx::Postgres>, event| {
            let pool = pool.clone();
            async move {
                let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *local)
                    .await
                    .unwrap();
                let db = pool.inner().clone();
                let apply =
                    tokio::spawn(async move { apply_event(&pool, &event, "lww", "here").await });
                let blocked = || {
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                        WHERE $1 = ANY(pg_blocking_pids(pid)))",
                    )
                    .bind(pid)
                    .fetch_one(&db)
                };
                for _ in 0..200 {
                    if blocked().await.unwrap() {
                        break;
                    }
                    assert!(
                        !apply.is_finished(),
                        "the apply did not wait for the local write"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                assert!(
                    blocked().await.unwrap(),
                    "the apply never blocked on the local write"
                );
                local.commit().await.unwrap();
                apply.await.unwrap()
            }
        };

        // A peer's write made before a local write creates the secret here:
        // it fails rather than land on top, and decided again, loses.
        let before_create = chrono::Utc::now() - chrono::Duration::seconds(10);
        let mut local = db.begin().await.unwrap();
        local_write("created").execute(&mut *local).await.unwrap();
        assert!(race(local, peer_write(before_create)).await.is_err());
        apply_event(&pool, &peer_write(before_create), "lww", "here")
            .await
            .unwrap();
        assert_eq!(current().await.unwrap(), (1, "created".into()));

        // A peer's write newer than the row, but older than a local update in
        // flight: the update wins.
        let before_update = chrono::Utc::now();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let mut local = db.begin().await.unwrap();
        local_write("updated").execute(&mut *local).await.unwrap();
        race(local, peer_write(before_update)).await.unwrap();
        assert_eq!(current().await.unwrap(), (2, "updated".into()));

        // A peer's writes keep as much history as this region keeps for the
        // secret, not a fixed 10 versions.
        sqlx::query("UPDATE shared.secrets SET max_versions = 50 WHERE tenant_id = $1")
            .bind(tenant)
            .execute(db)
            .await
            .unwrap();
        let start = chrono::Utc::now();
        for i in 1..=11 {
            apply_event(
                &pool,
                &peer_write(start + chrono::Duration::seconds(i)),
                "lww",
                "here",
            )
            .await
            .unwrap();
        }
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM shared.secret_versions v
             JOIN shared.secrets s ON s.id = v.secret_id
             WHERE s.tenant_id = $1 AND s.path = 'app/race'",
        )
        .bind(tenant)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(kept, 13);
    }

    /// A peer's writes apply in the order they took effect there, a
    /// re-delivered one adds nothing, and a tenant deletion sticks.
    #[tokio::test]
    async fn a_peers_writes_keep_their_order() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let tenant = uuid::Uuid::now_v7();
        let slug = format!("repl-order-{tenant}");
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'replication test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(&slug)
        .execute(db)
        .await
        .unwrap();
        let pool = &pool;
        let apply = move |event: ReplicationEvent| async move {
            apply_event(pool, &event, "lww", "here").await.unwrap();
        };
        let event = |event_type: &str, payload, created_at| ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: event_type.into(),
            source_region: "peer".into(),
            payload,
            vector_clock: serde_json::json!({}),
            created_at,
            txid: None,
            seq: None,
        };
        // With nanoseconds, which Postgres does not store.
        let now = chrono::Utc::now() + chrono::Duration::nanoseconds(789);
        let write = |ciphertext: &str, at| {
            event(
                "secret_upsert",
                serde_json::json!({
                    "tenant_id": tenant.to_string(), "path": "app/db",
                    "ciphertext": ciphertext, "dek_id": "dek-test",
                }),
                at,
            )
        };

        // Two writes the peer made a few seconds apart, both applied after
        // the second: the first's apply time must not shadow the second.
        let second = write("two", now - chrono::Duration::seconds(5));
        apply(write("one", now - chrono::Duration::seconds(10))).await;
        apply(second.clone()).await;
        // The second delivered again adds no version.
        apply(second.clone()).await;
        // Writes are ordered by when they took effect at the origin, which
        // the payload carries, not by when their event was written.
        let mut stale = write("stale", now + chrono::Duration::seconds(30));
        stale.payload["updated_at"] =
            serde_json::to_value(now - chrono::Duration::seconds(7)).unwrap();
        apply(stale).await;
        let (version, updated_at, ciphertext): (i32, chrono::DateTime<chrono::Utc>, String) =
            sqlx::query_as(
                "SELECT s.current_version, s.updated_at, v.ciphertext
                 FROM shared.secrets s
                 JOIN shared.secret_versions v
                   ON v.secret_id = s.id AND v.version = s.current_version
                 WHERE s.tenant_id = $1 AND s.path = 'app/db'",
            )
            .bind(tenant)
            .fetch_one(db)
            .await
            .unwrap();
        assert_eq!(
            (version, updated_at, ciphertext.as_str()),
            (2, written_at(&second, "updated_at"), "two")
        );

        // A tenant deletion applies even from an event older than the local
        // row, and a newer copy without it does not undo it. It retires the
        // tenant's signing keys here, and no other tenant's.
        let other = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'replication test', 'shared', 'test')",
        )
        .bind(other)
        .bind(format!("repl-order-{other}"))
        .execute(db)
        .await
        .unwrap();
        for owner in [tenant, other] {
            sqlx::query(
                "INSERT INTO system.tenant_signing_keys
                 (kid, tenant_id, public_key, wrapped_private_key, state)
                 VALUES ($1, $2, 'x', 'w', 'active')",
            )
            .bind(format!("repl-order-{owner}"))
            .bind(owner)
            .execute(db)
            .await
            .unwrap();
        }
        let tenant_update = |deleted_at: Option<chrono::DateTime<chrono::Utc>>, at| {
            event(
                "tenant_update",
                serde_json::json!({
                    "id": tenant.to_string(), "slug": slug, "display_name": "replication test",
                    "tier": "shared", "root_key_id": "test", "deleted_at": deleted_at,
                }),
                at,
            )
        };
        let long_ago = now - chrono::Duration::minutes(10);
        apply(tenant_update(Some(long_ago), long_ago)).await;
        apply(tenant_update(None, now + chrono::Duration::seconds(1))).await;
        let deleted_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT deleted_at FROM system.tenants WHERE id = $1")
                .bind(tenant)
                .fetch_one(db)
                .await
                .unwrap();
        assert_eq!(
            deleted_at,
            Some(chrono::SubsecRound::trunc_subsecs(long_ago, 6))
        );
        let states: Vec<(uuid::Uuid, String)> = sqlx::query_as(
            "SELECT tenant_id, state FROM system.tenant_signing_keys
             WHERE tenant_id = ANY($1) ORDER BY tenant_id = $2 DESC",
        )
        .bind(vec![tenant, other])
        .bind(tenant)
        .fetch_all(db)
        .await
        .unwrap();
        assert_eq!(
            states,
            [
                (tenant, "retired".to_string()),
                (other, "active".to_string())
            ]
        );
        sqlx::query("DELETE FROM system.tenant_signing_keys WHERE tenant_id = ANY($1)")
            .bind(vec![tenant, other])
            .execute(db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM system.tenants WHERE id = $1")
            .bind(other)
            .execute(db)
            .await
            .unwrap();
    }

    /// A local policy delete emits `policy_delete`; applying a peer's
    /// `policy_delete` removes the policy and emits nothing back.
    #[tokio::test]
    async fn policy_deletes_replicate_without_echoing() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let tenant = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'replication test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("repl-test-{tenant}"))
        .execute(db)
        .await
        .unwrap();
        let emitted = move |name: &'static str| {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM system.replication_events
                 WHERE event_type = 'policy_delete'
                   AND payload->>'tenant_id' = $1 AND payload->>'name' = $2",
            )
            .bind(tenant.to_string())
            .bind(name)
            .fetch_one(db)
        };
        let insert = move |name: &'static str| {
            sqlx::query(
                "INSERT INTO shared.policies (tenant_id, name, document) VALUES ($1, $2, '{}')",
            )
            .bind(tenant)
            .bind(name)
            .execute(db)
        };

        // A local delete is announced.
        insert("local").await.unwrap();
        sqlx::query("DELETE FROM shared.policies WHERE tenant_id = $1 AND name = 'local'")
            .bind(tenant)
            .execute(db)
            .await
            .unwrap();
        assert_eq!(emitted("local").await.unwrap(), 1);

        // A peer's delete is applied, and not announced again.
        insert("peer").await.unwrap();
        let event = ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "policy_delete".into(),
            source_region: "peer".into(),
            payload: serde_json::json!({ "tenant_id": tenant.to_string(), "name": "peer" }),
            vector_clock: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            txid: None,
            seq: None,
        };
        apply_event(&pool, &event, "lww", "local").await.unwrap();
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM shared.policies WHERE tenant_id = $1 AND name = 'peer'",
        )
        .bind(tenant)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(left, 0, "the peer's delete must apply");
        assert_eq!(emitted("peer").await.unwrap(), 0, "and must not echo");
    }

    /// policy-engine's and identity's write (`policy_store::put_policy`).
    const PUT_POLICY: &str = "INSERT INTO shared.policies (tenant_id, name, document)
         VALUES ($1, $2, '{}')
         ON CONFLICT (tenant_id, name)
         DO UPDATE SET document = EXCLUDED.document, updated_at = now()";

    /// A tenant for the policy tests, inserted as the app role may.
    async fn policy_tenant(pool: &DbPool) -> uuid::Uuid {
        let t = uuid::Uuid::now_v7();
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'policy tombstones', 'shared', 'test')",
        )
        .bind(t)
        .bind(format!("repl-tomb-{t}"))
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        t
    }

    /// Run `sql` (tenant, name bound) as a local write of the tenant.
    async fn local_policy_write(pool: &DbPool, t: uuid::Uuid, sql: &str, name: &str) {
        let mut scope = pool.begin_tenant(&TenantId(t)).await.unwrap();
        sqlx::query(sql)
            .bind(t)
            .bind(name)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
    }

    /// The policy's updated_at, its tombstone's deleted_at, and how many
    /// events this region announced for the tenant.
    async fn policy_state(
        pool: &DbPool,
        t: uuid::Uuid,
        name: &str,
    ) -> (
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
        i64,
    ) {
        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        sqlx::query_as(
            "SELECT (SELECT updated_at FROM shared.policies WHERE tenant_id = $1 AND name = $2),
                    (SELECT deleted_at FROM system.policy_tombstones
                     WHERE tenant_id = $1 AND name = $2),
                    (SELECT count(*) FROM system.replication_events
                     WHERE payload->>'tenant_id' = $1::text)",
        )
        .bind(t)
        .bind(name)
        .fetch_one(scope.conn())
        .await
        .unwrap()
    }

    fn policy_update(
        t: uuid::Uuid,
        name: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> ReplicationEvent {
        peer_event(
            "policy_update",
            serde_json::json!({
                "tenant_id": t, "name": name, "document": {"from": "peer"}, "updated_at": at,
            }),
        )
    }

    fn policy_delete(
        t: uuid::Uuid,
        name: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> ReplicationEvent {
        peer_event(
            "policy_delete",
            serde_json::json!({ "tenant_id": t, "name": name, "deleted_at": at }),
        )
    }

    /// Run `work` while `holder` keeps its transaction open. Once `work` is
    /// blocked on it, commit `holder`, and return what `work` returned.
    async fn behind<T: Send + 'static>(
        pool: &DbPool,
        mut holder: wslvault_storage::tenant_scope::ScopedTx<'_>,
        work: impl std::future::Future<Output = T> + Send + 'static,
    ) -> T {
        let task = tokio::spawn(work);
        blocked_on(pool, &mut holder, &task).await;
        holder.commit().await.unwrap();
        task.await.unwrap()
    }

    /// Wait until `task` is blocked on `holder`'s transaction.
    async fn blocked_on<T>(
        pool: &DbPool,
        holder: &mut wslvault_storage::tenant_scope::ScopedTx<'_>,
        task: &tokio::task::JoinHandle<T>,
    ) {
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(holder.conn())
            .await
            .unwrap();
        let blocked = || {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                WHERE $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(pool.inner())
        };
        for _ in 0..200 {
            if blocked().await.unwrap() {
                break;
            }
            assert!(
                !task.is_finished(),
                "it did not wait for the open transaction"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            blocked().await.unwrap(),
            "it never blocked on the open transaction"
        );
    }

    /// The policy's lock, as 054's insert trigger and the applier take it.
    const LOCK_POLICY: &str = "SELECT pg_advisory_xact_lock(hashtext('wslvault:policy'),
                                       hashtext($1::uuid::text || '/' || $2))";

    /// A local delete leaves a tombstone at exactly the time its event tells
    /// the peer. A peer's write no newer than that is dropped, ties included,
    /// and a newer one lands and clears the tombstone. Nothing is echoed.
    #[tokio::test]
    async fn a_local_delete_keeps_a_peers_older_write_out() {
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        local_policy_write(&pool, t, PUT_POLICY, "p").await;
        local_policy_write(
            &pool,
            t,
            "DELETE FROM shared.policies WHERE tenant_id = $1 AND name = $2",
            "p",
        )
        .await;

        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let sent: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT (payload->>'deleted_at')::timestamptz FROM system.replication_events
             WHERE event_type = 'policy_delete' AND payload->>'tenant_id' = $1::text",
        )
        .bind(t)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let (row, tomb, events) = policy_state(&pool, t, "p").await;
        assert_eq!(
            (row, tomb),
            (None, Some(sent)),
            "the tombstone holds what the peer is sent"
        );

        for at in [sent - chrono::Duration::seconds(1), sent] {
            apply_event(&pool, &policy_update(t, "p", at), "lww", "here")
                .await
                .unwrap();
            assert_eq!(
                policy_state(&pool, t, "p").await,
                (None, Some(sent), events),
                "a peer's write at {at} brought back a policy deleted at {sent}"
            );
        }

        let after = sent + chrono::Duration::microseconds(1);
        apply_event(&pool, &policy_update(t, "p", after), "lww", "here")
            .await
            .unwrap();
        assert_eq!(
            policy_state(&pool, t, "p").await,
            (Some(after), None, events)
        );
    }

    /// A local delete of a peer's write stamped in our future (the peer's
    /// clock runs ahead) is timed after that write, so the peer's
    /// `DELETE ... WHERE updated_at <= D` removes it there too, rather than
    /// keep it live where it was deleted here.
    #[tokio::test]
    async fn a_local_delete_follows_a_peers_write_from_its_future() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        let ahead = (chrono::Utc::now() + chrono::Duration::hours(1)).trunc_subsecs(6);
        apply_event(&pool, &policy_update(t, "p", ahead), "lww", "here")
            .await
            .unwrap();
        local_policy_write(
            &pool,
            t,
            "DELETE FROM shared.policies WHERE tenant_id = $1 AND name = $2",
            "p",
        )
        .await;

        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let sent: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT (payload->>'deleted_at')::timestamptz FROM system.replication_events
             WHERE event_type = 'policy_delete' AND payload->>'tenant_id' = $1::text",
        )
        .bind(t)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let after = ahead + chrono::Duration::microseconds(1);
        assert_eq!(
            sent, after,
            "the delete was timed before the write it removed"
        );
        let (row, tomb, _) = policy_state(&pool, t, "p").await;
        assert_eq!((row, tomb), (None, Some(after)));
    }

    /// A peer's delete leaves a tombstone even before its policy arrives,
    /// and keeps the later of two deletes. It loses to a newer local write,
    /// and leaves no tombstone beside it; a tie goes to the delete.
    #[tokio::test]
    async fn a_peers_delete_leaves_a_tombstone_unless_a_newer_write_survives() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        let deleted = chrono::Utc::now().trunc_subsecs(6);

        apply_event(&pool, &policy_delete(t, "early", deleted), "lww", "here")
            .await
            .unwrap();
        let older = deleted - chrono::Duration::seconds(10);
        apply_event(&pool, &policy_delete(t, "early", older), "lww", "here")
            .await
            .unwrap();
        apply_event(&pool, &policy_update(t, "early", older), "lww", "here")
            .await
            .unwrap();
        assert_eq!(
            policy_state(&pool, t, "early").await,
            (None, Some(deleted), 0),
            "the late create landed, or the older delete moved the tombstone back"
        );

        local_policy_write(&pool, t, PUT_POLICY, "kept").await;
        let (Some(written), None, _) = policy_state(&pool, t, "kept").await else {
            panic!("no local policy");
        };
        let before = written - chrono::Duration::microseconds(1);
        apply_event(&pool, &policy_delete(t, "kept", before), "lww", "here")
            .await
            .unwrap();
        let (row, tomb, _) = policy_state(&pool, t, "kept").await;
        assert_eq!((row, tomb), (Some(written), None));

        apply_event(&pool, &policy_delete(t, "kept", written), "lww", "here")
            .await
            .unwrap();
        let (row, tomb, _) = policy_state(&pool, t, "kept").await;
        assert_eq!((row, tomb), (None, Some(written)));
    }

    /// A local re-create clears the tombstone and is stamped after it, even
    /// when the peer's clock runs ahead, and tells the peer that time.
    #[tokio::test]
    async fn a_local_recreate_clears_the_tombstone_and_follows_it() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        let ahead = (chrono::Utc::now() + chrono::Duration::hours(1)).trunc_subsecs(6);
        apply_event(&pool, &policy_delete(t, "p", ahead), "lww", "here")
            .await
            .unwrap();

        local_policy_write(&pool, t, PUT_POLICY, "p").await;
        let stamped = ahead + chrono::Duration::microseconds(1);
        assert_eq!(policy_state(&pool, t, "p").await, (Some(stamped), None, 1));
        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let sent: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT (payload->>'updated_at')::timestamptz FROM system.replication_events
             WHERE event_type = 'policy_update' AND payload->>'tenant_id' = $1::text",
        )
        .bind(t)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        assert_eq!(sent, stamped);
    }

    /// A peer's write that meets a local delete in flight waits for it, and
    /// then loses to its tombstone rather than recreate the policy.
    #[tokio::test]
    async fn a_peers_write_waits_for_a_local_delete_in_flight() {
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        local_policy_write(&pool, t, PUT_POLICY, "p").await;

        let mut deleting = pool.begin_tenant(&TenantId(t)).await.unwrap();
        sqlx::query("DELETE FROM shared.policies WHERE tenant_id = $1 AND name = 'p'")
            .bind(t)
            .execute(deleting.conn())
            .await
            .unwrap();
        let deleted: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT deleted_at FROM system.policy_tombstones WHERE tenant_id = $1 AND name = 'p'",
        )
        .bind(t)
        .fetch_one(deleting.conn())
        .await
        .unwrap();
        // Newer than the row it deletes, older than the delete.
        let write = policy_update(t, "p", deleted - chrono::Duration::microseconds(1));
        let applier = pool.clone();
        behind(&pool, deleting, async move {
            apply_event(&applier, &write, "lww", "here").await
        })
        .await
        .unwrap();
        assert_eq!(policy_state(&pool, t, "p").await, (None, Some(deleted), 2));
    }

    /// A peer's delete that meets a local create in flight waits for it, and
    /// then deletes it: the policy never survives beside its tombstone.
    #[tokio::test]
    async fn a_peers_delete_waits_for_a_local_create_in_flight() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        let ahead = (chrono::Utc::now() + chrono::Duration::hours(1)).trunc_subsecs(6);

        let mut creating = pool.begin_tenant(&TenantId(t)).await.unwrap();
        sqlx::query(PUT_POLICY)
            .bind(t)
            .bind("p")
            .execute(creating.conn())
            .await
            .unwrap();
        let delete = policy_delete(t, "p", ahead);
        let applier = pool.clone();
        behind(&pool, creating, async move {
            apply_event(&applier, &delete, "lww", "here").await
        })
        .await
        .unwrap();
        let (row, tomb, _) = policy_state(&pool, t, "p").await;
        assert_eq!((row, tomb), (None, Some(ahead)));
    }

    /// A local create that meets a peer's delete in flight (here, a
    /// transaction doing what the applier does) waits for it, and then
    /// follows its tombstone rather than survive beside it.
    #[tokio::test]
    async fn a_local_create_waits_for_a_peers_delete_in_flight() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        let ahead = (chrono::Utc::now() + chrono::Duration::hours(1)).trunc_subsecs(6);

        let mut applying = pool
            .begin_cross_tenant("test: a peer's delete")
            .await
            .unwrap();
        sqlx::query(LOCK_POLICY)
            .bind(t)
            .bind("p")
            .execute(applying.conn())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.policy_tombstones (tenant_id, name, deleted_at)
             VALUES ($1, 'p', $2)",
        )
        .bind(t)
        .bind(ahead)
        .execute(applying.conn())
        .await
        .unwrap();
        let local = pool.clone();
        behind(&pool, applying, async move {
            local_policy_write(&local, t, PUT_POLICY, "p").await
        })
        .await;
        let (row, tomb, _) = policy_state(&pool, t, "p").await;
        assert_eq!(
            (row, tomb),
            (Some(ahead + chrono::Duration::microseconds(1)), None)
        );
    }

    /// A local create and a local delete of one policy, either in flight
    /// when the other starts, never leave the policy live beside its
    /// tombstone: a create waits for a delete and follows its tombstone, and
    /// a delete waits for a create and deletes what it wrote.
    #[tokio::test]
    async fn a_local_create_and_delete_never_leave_both() {
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        const DELETE: &str = "DELETE FROM shared.policies WHERE tenant_id = $1 AND name = $2";
        local_policy_write(&pool, t, PUT_POLICY, "p").await;

        let mut deleting = pool.begin_tenant(&TenantId(t)).await.unwrap();
        sqlx::query(DELETE)
            .bind(t)
            .bind("p")
            .execute(deleting.conn())
            .await
            .unwrap();
        let deleted: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "SELECT deleted_at FROM system.policy_tombstones WHERE tenant_id = $1 AND name = 'p'",
        )
        .bind(t)
        .fetch_one(deleting.conn())
        .await
        .unwrap();
        let local = pool.clone();
        behind(&pool, deleting, async move {
            local_policy_write(&local, t, PUT_POLICY, "p").await
        })
        .await;
        let (Some(created), tomb, _) = policy_state(&pool, t, "p").await else {
            panic!("the create was lost");
        };
        assert_eq!(
            tomb, None,
            "the create left the delete's tombstone beside it"
        );
        assert!(
            created > deleted,
            "the create came before the delete it overrode"
        );

        let mut creating = pool.begin_tenant(&TenantId(t)).await.unwrap();
        let written: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar(&format!("{PUT_POLICY} RETURNING updated_at"))
                .bind(t)
                .bind("p")
                .fetch_one(creating.conn())
                .await
                .unwrap();
        let local = pool.clone();
        behind(&pool, creating, async move {
            local_policy_write(&local, t, DELETE, "p").await
        })
        .await;
        let (row, Some(tomb), _) = policy_state(&pool, t, "p").await else {
            panic!("the delete left no tombstone");
        };
        assert_eq!(row, None, "the policy outlived its delete");
        assert!(
            tomb > written,
            "the delete came before the write it removed"
        );
    }

    /// A peer's write takes the policy's lock before its row (in 054's
    /// trigger), as every writer does: a local write holding the lock and
    /// then taking the row does not deadlock with it.
    #[tokio::test]
    async fn a_peers_write_takes_the_policy_lock_before_its_row() {
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        local_policy_write(&pool, t, PUT_POLICY, "p").await;
        let (Some(written), None, _) = policy_state(&pool, t, "p").await else {
            panic!("no local policy");
        };

        let mut local = pool.begin_tenant(&TenantId(t)).await.unwrap();
        sqlx::query(LOCK_POLICY)
            .bind(t)
            .bind("p")
            .execute(local.conn())
            .await
            .unwrap();
        let later = written + chrono::Duration::seconds(1);
        let write = policy_update(t, "p", later);
        let applier = pool.clone();
        let task = tokio::spawn(async move { apply_event(&applier, &write, "lww", "here").await });
        blocked_on(&pool, &mut local, &task).await;
        sqlx::query("SELECT 1 FROM shared.policies WHERE tenant_id = $1 AND name = 'p' FOR UPDATE")
            .bind(t)
            .execute(local.conn())
            .await
            .expect("the local write deadlocked with the peer's");
        local.commit().await.unwrap();
        task.await.unwrap().unwrap();
        let (row, _, _) = policy_state(&pool, t, "p").await;
        assert_eq!(row, Some(later));
    }

    /// The upsert a replication-agent from before 054 runs, which takes no
    /// lock of its own, waits for a peer's delete in flight all the same
    /// (the insert trigger takes the lock), and then loses to its tombstone.
    #[tokio::test]
    async fn an_old_agents_write_waits_for_a_peers_delete_in_flight() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        let ahead = (chrono::Utc::now() + chrono::Duration::hours(1)).trunc_subsecs(6);

        let mut applying = pool
            .begin_cross_tenant("test: a peer's delete")
            .await
            .unwrap();
        sqlx::query(LOCK_POLICY)
            .bind(t)
            .bind("p")
            .execute(applying.conn())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO system.policy_tombstones (tenant_id, name, deleted_at)
             VALUES ($1, 'p', $2)",
        )
        .bind(t)
        .bind(ahead)
        .execute(applying.conn())
        .await
        .unwrap();
        let old = pool.clone();
        behind(&pool, applying, async move {
            let mut scope = old.begin_cross_tenant("test: an old agent").await.unwrap();
            sqlx::query("SET LOCAL app.replication_agent = 'true'")
                .execute(scope.conn())
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO shared.policies (tenant_id, name, document, updated_at)
                 VALUES ($1, 'p', '{}', now())
                 ON CONFLICT (tenant_id, name) DO UPDATE
                     SET document = EXCLUDED.document, updated_at = EXCLUDED.updated_at
                 WHERE shared.policies.updated_at <= EXCLUDED.updated_at",
            )
            .bind(t)
            .execute(scope.conn())
            .await
            .unwrap();
            scope.commit().await.unwrap();
        })
        .await;
        let (row, tomb, _) = policy_state(&pool, t, "p").await;
        assert_eq!((row, tomb), (None, Some(ahead)));
    }

    /// A local write of a policy during its tenant's erasure waits for the
    /// erasure holding no lock on the policy (054's trigger fires after the
    /// insert guard), so the erasure deletes the policy rather than deadlock.
    #[tokio::test]
    async fn a_write_during_its_tenants_erasure_holds_nothing_it_needs() {
        let Some(pool) = db().await else { return };
        let t = policy_tenant(&pool).await;
        local_policy_write(&pool, t, PUT_POLICY, "p").await;

        // What system.erase_tenant takes first, and then deletes.
        let mut erasing = pool.begin_cross_tenant("test: an erasure").await.unwrap();
        sqlx::query("SELECT 1 FROM system.tenants WHERE id = $1 FOR UPDATE")
            .bind(t)
            .execute(erasing.conn())
            .await
            .unwrap();
        let local = pool.clone();
        let task = tokio::spawn(async move {
            local_policy_write(&local, t, PUT_POLICY, "p").await;
        });
        blocked_on(&pool, &mut erasing, &task).await;
        sqlx::query("DELETE FROM shared.policies WHERE tenant_id = $1")
            .bind(t)
            .execute(erasing.conn())
            .await
            .expect("the erasure deadlocked with the write");
        erasing.commit().await.unwrap();
        task.await.unwrap();
    }

    type HeldLabels = (String, Vec<String>, String, Vec<String>);

    fn tenant_labels(kind: &str, allowed: &[&str], default: &str, tags: &[&str]) -> HeldLabels {
        (
            kind.into(),
            allowed.iter().map(|e| e.to_string()).collect(),
            default.into(),
            tags.iter().map(|t| t.to_string()).collect(),
        )
    }

    async fn held_labels(db: &sqlx::PgPool, tenant: uuid::Uuid) -> HeldLabels {
        sqlx::query_as(
            "SELECT tenant_kind, allowed_environments, default_environment, tags
             FROM system.tenants WHERE id = $1",
        )
        .bind(tenant)
        .fetch_one(db)
        .await
        .unwrap()
    }

    /// A tenant's environment settings and tags replicate with it (048),
    /// last-write-wins like the rest of the row. A peer that sends none leaves
    /// them as they are, and a set this region cannot hold is left out without
    /// failing the event.
    #[tokio::test]
    async fn a_tenants_environments_and_tags_replicate() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let tenant = uuid::Uuid::now_v7();
        let slug = format!("repl-labels-{tenant}");
        // The peer's row at `at`, with the settings in `labels`; None as from
        // a peer that predates 048.
        let update = |at: chrono::DateTime<chrono::Utc>, labels: Option<HeldLabels>| {
            let mut payload = serde_json::json!({
                "id": tenant.to_string(), "slug": slug, "display_name": "labels test",
                "tier": "shared", "root_key_id": "test", "updated_at": at, "deleted_at": null,
            });
            if let Some((kind, allowed, default, tags)) = labels {
                payload["tenant_kind"] = kind.into();
                payload["allowed_environments"] = allowed.into();
                payload["default_environment"] = default.into();
                payload["tags"] = tags.into();
            }
            ReplicationEvent {
                id: uuid::Uuid::now_v7(),
                event_type: "tenant_update".into(),
                source_region: "peer".into(),
                payload,
                vector_clock: serde_json::json!({}),
                created_at: at,
                txid: None,
                seq: None,
            }
        };
        let pool = &pool;
        let apply = move |event: ReplicationEvent| async move {
            apply_event(pool, &event, "lww", "here").await.unwrap();
        };
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        let production = tenant_labels("production", &["PROD"], "PROD", &["team:dta"]);

        // A tenant new here arrives with its settings.
        apply(update(now, Some(production.clone()))).await;
        assert_eq!(held_labels(db, tenant).await, production);

        // A peer that predates 048 sends none: they are kept, not reset.
        apply(update(now + secs(1), None)).await;
        assert_eq!(held_labels(db, tenant).await, production);

        // An older copy does not undo them.
        apply(update(
            now - secs(1),
            Some(tenant_labels("project", &["INT"], "INT", &[])),
        ))
        .await;
        assert_eq!(held_labels(db, tenant).await, production);

        // A newer one replaces them, and delivered again changes nothing.
        let project = tenant_labels("project", &["INT", "TEST"], "TEST", &[]);
        let newer = update(now + secs(2), Some(project.clone()));
        apply(newer.clone()).await;
        apply(newer).await;
        assert_eq!(held_labels(db, tenant).await, project);

        // A set this table refuses (the default is not allowed): the rest of
        // the row applies and the event does not fail.
        let mut refused = update(
            now + secs(3),
            Some(tenant_labels("project", &["INT"], "PROD", &[])),
        );
        refused.payload["display_name"] = "renamed".into();
        apply(refused).await;
        assert_eq!(held_labels(db, tenant).await, project);
        let name: String =
            sqlx::query_scalar("SELECT display_name FROM system.tenants WHERE id = $1")
                .bind(tenant)
                .fetch_one(db)
                .await
                .unwrap();
        assert_eq!(name, "renamed");

        // A production tenant holding a lower environment breaks no
        // constraint: it is copied as it is, not judged here.
        let odd = tenant_labels("production", &["INT"], "INT", &[]);
        apply(update(now + secs(4), Some(odd.clone()))).await;
        assert_eq!(held_labels(db, tenant).await, odd);

        // A tenant new here from a peer that predates 048 takes the defaults.
        let other = uuid::Uuid::now_v7();
        let mut old = update(now, None);
        old.payload["id"] = other.to_string().into();
        old.payload["slug"] = format!("repl-labels-{other}").into();
        apply(old).await;
        assert_eq!(
            held_labels(db, other).await,
            tenant_labels("project", &["INT", "TEST", "ACC"], "INT", &[])
        );

        // None of it is announced back.
        let echoed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM system.replication_events
             WHERE event_type = 'tenant_update' AND payload->>'id' = $1",
        )
        .bind(tenant.to_string())
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(echoed, 0);
    }

    /// A tenant's own events carry its settings, and re-announcing (048)
    /// writes a live tenant whose settings are not the defaults again, as its
    /// last write. That heals a peer's copy from before 048 even when the peer
    /// stamped the copy later than the original (its applier before 046 did).
    #[tokio::test]
    async fn reannounced_tenants_heal_a_peers_copy() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let (prod, plain, gone) = (
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
        );
        // Written an hour ago at the origin.
        for (id, kind, deleted) in [
            (prod, "production", false),
            (plain, "project", false),
            (gone, "production", true),
        ] {
            let env = if kind == "production" { "PROD" } else { "INT" };
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id,
                     tenant_kind, allowed_environments, default_environment, deleted_at,
                     updated_at)
                 VALUES ($1, $2, 'reannounce test', 'shared', 'test', $3,
                     CASE WHEN $3 = 'production' THEN ARRAY['PROD']
                          ELSE ARRAY['INT', 'TEST', 'ACC'] END,
                     $4, CASE WHEN $5 THEN now() END, now() - interval '1 hour')",
            )
            .bind(id)
            .bind(format!("reannounce-{id}"))
            .bind(kind)
            .bind(env)
            .bind(deleted)
            .execute(db)
            .await
            .unwrap();
        }
        let sent = |id: uuid::Uuid| {
            sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT payload FROM system.replication_events
                 WHERE event_type = 'tenant_update' AND payload->>'id' = $1
                 ORDER BY txid, seq",
            )
            .bind(id.to_string())
        };
        let created = sent(prod).fetch_all(db).await.unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0]["tenant_kind"], "production");
        assert_eq!(
            created[0]["allowed_environments"],
            serde_json::json!(["PROD"])
        );

        // Not in the applier's transactions, where nothing would be sent.
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SET LOCAL app.replication_agent = 'true'")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(sqlx::query("SELECT system.reannounce_tenants()")
            .execute(&mut *tx)
            .await
            .is_err());
        tx.rollback().await.unwrap();

        // Re-announced in a transaction rolled back after, so other tests'
        // tenants are not re-sent under them.
        let mut tx = db.begin().await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT system.reannounce_tenants()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(count >= 1);
        let resent = sent(prod).fetch_all(&mut *tx).await.unwrap();
        assert_eq!(resent.len(), 2, "the production tenant is re-sent");
        let at = |p: &serde_json::Value| {
            serde_json::from_value::<chrono::DateTime<chrono::Utc>>(p["updated_at"].clone())
                .unwrap()
        };
        assert!(at(&resent[1]) > chrono::Utc::now() - chrono::Duration::minutes(1));
        let mut unchanged = resent[1].clone();
        unchanged["updated_at"] = created[0]["updated_at"].clone();
        assert_eq!(unchanged, created[0], "unchanged but for its time");
        assert_eq!(sent(plain).fetch_all(&mut *tx).await.unwrap().len(), 1);
        assert_eq!(sent(gone).fetch_all(&mut *tx).await.unwrap().len(), 1);
        tx.rollback().await.unwrap();

        // A peer's copy from before 048, with the defaults, stamped when the
        // peer applied it: later than the original.
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SET LOCAL app.replication_agent = 'true'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE system.tenants SET tenant_kind = 'project',
                 allowed_environments = ARRAY['INT', 'TEST', 'ACC'], default_environment = 'INT',
                 updated_at = now() - interval '30 minutes'
             WHERE id = $1",
        )
        .bind(prod)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let defaults = tenant_labels("project", &["INT", "TEST", "ACC"], "INT", &[]);
        let event = |payload: &serde_json::Value| ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "tenant_update".into(),
            source_region: "peer".into(),
            payload: payload.clone(),
            vector_clock: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            txid: None,
            seq: None,
        };

        // Sent again at the original's time, it loses to that copy.
        apply_event(&pool, &event(&created[0]), "lww", "here")
            .await
            .unwrap();
        assert_eq!(held_labels(db, prod).await, defaults);

        // Re-announced, it wins.
        apply_event(&pool, &event(&resent[1]), "lww", "here")
            .await
            .unwrap();
        assert_eq!(
            held_labels(db, prod).await,
            tenant_labels("production", &["PROD"], "PROD", &[])
        );
        let now_at: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT updated_at FROM system.tenants WHERE id = $1")
                .bind(prod)
                .fetch_one(db)
                .await
                .unwrap();
        assert_eq!(now_at, at(&resent[1]));
    }

    /// The labels a write sets (048) apply at the peer as they did at the
    /// origin; a write that sets none leaves the peer's alone.
    #[tokio::test]
    async fn a_writes_labels_replicate_with_it() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let tenant = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'replication test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("repl-secret-labels-{tenant}"))
        .execute(db)
        .await
        .unwrap();
        // A peer's write at `at`; `meta` None leaves custom_metadata out.
        let write = |at: chrono::DateTime<chrono::Utc>, meta: Option<serde_json::Value>| {
            let mut payload = serde_json::json!({
                "tenant_id": tenant.to_string(), "path": "app/labels",
                "ciphertext": "peer", "dek_id": "dek-test", "updated_at": at,
            });
            if let Some(meta) = meta {
                payload["custom_metadata"] = meta;
            }
            ReplicationEvent {
                id: uuid::Uuid::now_v7(),
                event_type: "secret_upsert".into(),
                source_region: "peer".into(),
                payload,
                vector_clock: serde_json::json!({}),
                created_at: at,
                txid: None,
                seq: None,
            }
        };
        let pool = &pool;
        let apply = move |event: ReplicationEvent| async move {
            apply_event(pool, &event, "lww", "here").await.unwrap();
        };
        type Labels = (String, Vec<String>, serde_json::Value, serde_json::Value);
        let held = || {
            sqlx::query_as::<_, Labels>(
                "SELECT s.environment, s.tags, s.custom_metadata, v.custom_metadata
                 FROM shared.secrets s
                 JOIN shared.secret_versions v
                   ON v.secret_id = s.id AND v.version = s.current_version
                 WHERE s.tenant_id = $1 AND s.path = 'app/labels'",
            )
            .bind(tenant)
            .fetch_one(db)
        };
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;

        // A write that labels the secret.
        let labelled = serde_json::json!({
            "environment": "PROD", "tags": "db, api-key", "owner": "billing",
        });
        apply(write(now, Some(labelled.clone()))).await;
        let tags = vec!["db".to_string(), "api-key".to_string()];
        assert_eq!(
            held().await.unwrap(),
            (
                "PROD".into(),
                tags.clone(),
                labelled.clone(),
                labelled.clone()
            )
        );

        // A write that sets none (KV v2, a rollback) carries an empty map, a
        // confirmed rotation null, a peer that predates 048 nothing: the
        // labels stay.
        apply(write(now + secs(1), Some(serde_json::json!({})))).await;
        apply(write(now + secs(2), Some(serde_json::Value::Null))).await;
        apply(write(now + secs(3), None)).await;
        assert_eq!(
            held().await.unwrap(),
            ("PROD".into(), tags.clone(), labelled, serde_json::json!({}))
        );

        // A write that sets only the environment keeps the tags, and merges
        // into the custom metadata, as at the origin.
        let env_only = serde_json::json!({ "environment": "TEST" });
        apply(write(now + secs(4), Some(env_only.clone()))).await;
        assert_eq!(
            held().await.unwrap(),
            (
                "TEST".into(),
                tags,
                serde_json::json!({
                    "environment": "TEST", "tags": "db, api-key", "owner": "billing",
                }),
                env_only,
            )
        );
    }

    /// A tenant for the version tests, created as the app role may.
    async fn versions_tenant(pool: &DbPool) -> uuid::Uuid {
        let tenant = uuid::Uuid::now_v7();
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, 'repl-versions-' || $1::text, 'versions', 'shared', 'test')",
        )
        .bind(tenant)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        tenant
    }

    /// A secret's versions here.
    #[derive(Debug, Clone, sqlx::FromRow)]
    struct Held {
        version: i32,
        id: uuid::Uuid,
        ciphertext: String,
        deleted: bool,
        destroyed: bool,
        id_shared: Option<bool>,
    }

    async fn versions_held(pool: &DbPool, tenant: uuid::Uuid, path: &str) -> Vec<Held> {
        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let held = sqlx::query_as(
            "SELECT v.version, v.id, v.ciphertext, v.deleted_at IS NOT NULL AS deleted,
                    v.destroyed, v.id_shared
             FROM shared.secret_versions v JOIN shared.secrets s ON s.id = v.secret_id
             WHERE s.tenant_id = $1 AND s.path = $2 ORDER BY v.version",
        )
        .bind(tenant)
        .bind(path)
        .fetch_all(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        held
    }

    /// (number, deleted, destroyed) of each version held.
    async fn removed(pool: &DbPool, tenant: uuid::Uuid, path: &str) -> Vec<(i32, bool, bool)> {
        versions_held(pool, tenant, path)
            .await
            .into_iter()
            .map(|v| (v.version, v.deleted, v.destroyed))
            .collect()
    }

    /// Run `sql` with the tenant and path bound, cross-tenant.
    async fn on_secret(pool: &DbPool, tenant: uuid::Uuid, path: &str, sql: &str) {
        let mut scope = pool.begin_cross_tenant("test: write").await.unwrap();
        sqlx::query(sql)
            .bind(tenant)
            .bind(path)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
    }

    /// A write made here by this release, not replicated.
    async fn local_write(pool: &DbPool, tenant: uuid::Uuid, path: &str, ciphertext: &str) {
        let mut scope = pool.begin_cross_tenant("test: write").await.unwrap();
        sqlx::query("SELECT shared.vault_upsert_secret($1, $2, 'kv_v2', $3, 'dek-test')")
            .bind(tenant)
            .bind(path)
            .bind(ciphertext)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
        announced(pool, tenant, path).await;
    }

    /// Mark the current version shared, as secret-engine does when it
    /// announces it.
    async fn announced(pool: &DbPool, tenant: uuid::Uuid, path: &str) {
        on_secret(
            pool,
            tenant,
            path,
            "UPDATE shared.secret_versions v SET id_shared = true FROM shared.secrets s
             WHERE s.id = v.secret_id AND s.tenant_id = $1 AND s.path = $2
               AND v.version = s.current_version",
        )
        .await;
    }

    /// Mark versions as rows from before 056, whose ids are this region's own.
    async fn as_legacy(pool: &DbPool, tenant: uuid::Uuid, path: &str, versions: &[i32]) {
        let mut scope = pool.begin_cross_tenant("test: legacy").await.unwrap();
        sqlx::query(
            "UPDATE shared.secret_versions v SET id_shared = NULL FROM shared.secrets s
             WHERE s.id = v.secret_id AND s.tenant_id = $1 AND s.path = $2
               AND v.version = ANY($3)",
        )
        .bind(tenant)
        .bind(path)
        .bind(versions)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
    }

    /// A peer's write that took effect `at`. `id` None leaves version_id out,
    /// as a peer that predates it does.
    fn peer_write(
        tenant: uuid::Uuid,
        path: &str,
        ciphertext: &str,
        id: Option<serde_json::Value>,
        at: chrono::DateTime<chrono::Utc>,
    ) -> ReplicationEvent {
        let mut payload = serde_json::json!({
            "tenant_id": tenant.to_string(), "path": path,
            "ciphertext": ciphertext, "dek_id": "dek-test", "updated_at": at,
        });
        if let Some(id) = id {
            payload["version_id"] = id;
        }
        peer_event("secret_upsert", payload)
    }

    /// The ref the version held here at `number` is named by, computed as the
    /// producer computes it, with the peer's own id and number for it.
    async fn ref_as(
        pool: &DbPool,
        tenant: uuid::Uuid,
        path: &str,
        number: u32,
        id: uuid::Uuid,
        version: i32,
    ) -> secret_store::VersionRef {
        let mut scope = pool.begin_cross_tenant("test: refs").await.unwrap();
        let sid: uuid::Uuid =
            sqlx::query_scalar("SELECT id FROM shared.secrets WHERE tenant_id = $1 AND path = $2")
                .bind(tenant)
                .bind(path)
                .fetch_one(scope.conn())
                .await
                .unwrap();
        let mut refs =
            secret_store::version_refs(scope.conn(), &wslvault_core::SecretId(sid), &[number])
                .await
                .unwrap();
        scope.commit().await.unwrap();
        let mut named = refs.remove(0);
        (named.id, named.version) = (id, version);
        named
    }

    /// A ref with a hash, as a peer sends it for a version whose ciphertext is
    /// `ciphertext`, one of the few these tests use.
    fn hashed_ref(
        id: uuid::Uuid,
        version: i32,
        ciphertext: &str,
        legacy: bool,
    ) -> serde_json::Value {
        let sha256 = match ciphertext {
            "lone" => "86c0173f4f9cb6988a9847caa91f75dfff44fcd58d259f7d7b5a73680787bcbd",
            "mine" => "3fd30542fe3f61b14bd4a4b2dc0b6fb30fa6f63ebce52dd1778aaa8c4dc02cff",
            "dup" => "9eb6203435cb3e0033f544e3bf6f1b74b138c765fc489a38a092e8f7adbd9638",
            "C" => "6b23c0d5f35d1b11f9b683f0b0a617355deb11277d91ae091d399c655b87940d",
            "same" => "0967115f2813a3541eaef77de9d9d5773f1c0c04314b0bbfe4ff3b3b1c55b5d5",
            other => panic!("no hash for {other}"),
        };
        serde_json::json!({"id": id, "version": version, "legacy": legacy, "sha256": sha256})
    }

    /// A peer's delete or destroy of one secret. `refs` None leaves
    /// version_refs out, as a peer that predates them does.
    fn peer_removal(
        event_type: &str,
        tenant: uuid::Uuid,
        path: &str,
        versions: &[i32],
        refs: Option<serde_json::Value>,
    ) -> ReplicationEvent {
        let mut payload = serde_json::json!({
            "tenant_id": tenant.to_string(), "path": path, "versions": versions,
        });
        if let Some(refs) = refs {
            payload["version_refs"] = refs;
        }
        peer_event(event_type, payload)
    }

    /// Where the regions number a secret's versions differently, a peer's
    /// delete and destroy reach the versions it named, not the ones that have
    /// its numbers here, and a destroy of a version the peer had destroyed
    /// already (the grace sweep) still reaches it here. A peer's write
    /// delivered again adds nothing, even after later writes, under a strategy
    /// that would accept it, and when its version was destroyed here.
    #[tokio::test]
    async fn a_peers_deletes_and_destroys_reach_the_versions_it_named() {
        let Some(pool) = db().await else {
            return;
        };
        let tenant = versions_tenant(&pool).await;
        let path = "app/ids";
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        let (x1, x2, x3) = (
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
        );

        // Here: our own v1, then the peer's writes as v2 and v3. The peer
        // never took ours (it lost there), so it numbers its writes 1 and 2.
        local_write(&pool, tenant, path, "mine").await;
        let first = peer_write(
            tenant,
            path,
            "peer-1",
            Some(serde_json::json!(x1)),
            now + secs(1),
        );
        let second = peer_write(
            tenant,
            path,
            "peer-2",
            Some(serde_json::json!(x2)),
            now + secs(2),
        );
        for event in [&first, &second] {
            apply_event(&pool, event, "lww", "here").await.unwrap();
        }
        let held = versions_held(&pool, tenant, path).await;
        let ids: Vec<_> = held.iter().map(|v| (v.id, v.id_shared)).collect();
        assert_eq!(ids[1..], [(x1, Some(true)), (x2, Some(true))], "{held:?}");

        let delete = ref_as(&pool, tenant, path, 3, x2, 2).await;
        let delete = peer_removal(
            "secret_delete",
            tenant,
            path,
            &[2],
            Some(serde_json::json!([delete])),
        );
        apply_event(&pool, &delete, "lww", "here").await.unwrap();
        let destroy = ref_as(&pool, tenant, path, 2, x1, 1).await;
        let destroy = peer_removal(
            "secret_destroy",
            tenant,
            path,
            &[1],
            Some(serde_json::json!([destroy])),
        );
        apply_event(&pool, &destroy, "lww", "here").await.unwrap();
        let expected = vec![(1, false, false), (2, true, true), (3, true, false)];
        assert_eq!(removed(&pool, tenant, path).await, expected);

        // Both writes again, after both: "vector_clock" accepts them (secret
        // events carry no clock), but their versions are here already. The
        // first is older than the row, so only its id says it is applied,
        // though it was destroyed here.
        for event in [&first, &second] {
            apply_event(&pool, event, "vector_clock", "here")
                .await
                .unwrap();
        }
        assert_eq!(removed(&pool, tenant, path).await, expected);

        // A third write, which the grace sweep destroyed at the peer without
        // a word; the user's destroy there names it by id, without a hash.
        let third = peer_write(
            tenant,
            path,
            "peer-3",
            Some(serde_json::json!(x3)),
            now + secs(3),
        );
        apply_event(&pool, &third, "lww", "here").await.unwrap();
        let swept = serde_json::json!([{"id": x3, "version": 3, "legacy": false}]);
        let destroy = peer_removal("secret_destroy", tenant, path, &[3], Some(swept));
        apply_event(&pool, &destroy, "lww", "here").await.unwrap();
        assert_eq!(removed(&pool, tenant, path).await[3], (4, true, true));
    }

    /// A ref reaches only the version it names, in its own secret: by id, or
    /// the version here at its number whose ciphertext hashes the same and is
    /// its own, unless both ids are shared. Anything else is skipped and
    /// counted, and the event still applies.
    #[tokio::test]
    async fn a_version_ref_reaches_only_the_version_it_names() {
        let Some(pool) = db().await else {
            return;
        };
        let (tenant, other) = (versions_tenant(&pool).await, versions_tenant(&pool).await);
        let path = "app/refs";
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        let (same, theirs) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let peer = |ct: &str, id: Option<uuid::Uuid>, at: i64| {
            peer_write(
                tenant,
                path,
                ct,
                id.map(|id| serde_json::json!(id)),
                now + secs(at),
            )
        };
        // v1 ours. v2 a peer's that arrived without its id. v3 ours from
        // before 056, and v4 the peer's with the same ciphertext (its
        // rollback to it, say). v5 and v6 a peer's, without ids, holding one
        // value twice. v7 a peer's without its id.
        local_write(&pool, tenant, path, "mine").await;
        apply_event(&pool, &peer("legacy", None, 1), "lww", "here")
            .await
            .unwrap();
        local_write(&pool, tenant, path, "same").await;
        as_legacy(&pool, tenant, path, &[3]).await;
        apply_event(&pool, &peer("same", Some(same), 60), "lww", "here")
            .await
            .unwrap();
        for (ct, at) in [("dup", 61), ("dup", 62), ("lone", 63)] {
            apply_event(&pool, &peer(ct, None, at), "lww", "here")
                .await
                .unwrap();
        }
        let shared: Vec<_> = versions_held(&pool, tenant, path)
            .await
            .iter()
            .map(|v| v.id_shared)
            .collect();
        let (t, f) = (Some(true), Some(false));
        assert_eq!(shared, [t, f, None, t, f, f, f]);
        // Another tenant holds a version by the id `theirs`, at number 1.
        let their_write = peer_write(other, path, "theirs", Some(serde_json::json!(theirs)), now);
        apply_event(&pool, &their_write, "lww", "here")
            .await
            .unwrap();

        let source = format!("peer-{}", uuid::Uuid::now_v7());
        let destroy = |refs: serde_json::Value| {
            let mut event = peer_removal("secret_destroy", tenant, path, &[1], Some(refs));
            event.source_region = source.clone();
            event
        };
        let unmatched = || {
            crate::metrics::VERSION_REFS_UNMATCHED
                .with_label_values(&[source.as_str(), "secret_destroy"])
                .get()
        };
        let stray = uuid::Uuid::now_v7;
        let lone = hashed_ref(stray(), 7, "lone", true);
        let mut lone_unhashed = lone.clone();
        lone_unhashed["sha256"] = serde_json::Value::Null;
        for (why, refs) in [
            // v2 is legacy at that number, with another value.
            (
                "other value",
                serde_json::json!([hashed_ref(stray(), 2, "lone", true)]),
            ),
            // Refs that name nothing are not read as "use the numbers".
            ("no refs", serde_json::json!([])),
            // Another tenant's version id.
            ("foreign", serde_json::json!([{"id": theirs, "version": 9}])),
            // v1 has that value, but its id and the ref's are both shared:
            // two versions.
            (
                "both shared",
                serde_json::json!([hashed_ref(stray(), 1, "mine", false)]),
            ),
            ("no hash", serde_json::json!([lone_unhashed])),
            // v5's value is v6's too: the hash names neither.
            (
                "value held twice",
                serde_json::json!([hashed_ref(stray(), 5, "dup", true)]),
            ),
        ] {
            apply_event(&pool, &destroy(refs), "lww", "here")
                .await
                .unwrap_or_else(|e| panic!("{why}: {e}"));
            let live = removed(&pool, tenant, path).await;
            assert!(live.iter().all(|v| !v.1 && !v.2), "{why}: {live:?}");
        }
        assert_eq!(unmatched(), 5);
        assert_eq!(removed(&pool, other, path).await, [(1, false, false)]);

        // A legacy version: by number and hash, as the producer computes it.
        let named = ref_as(&pool, tenant, path, 2, stray(), 2).await;
        apply_event(
            &pool,
            &destroy(serde_json::json!([named, lone])),
            "lww",
            "here",
        )
        .await
        .unwrap();
        // By id, though v3 has the ref's number and, v4 destroyed, holds its
        // value alone. (A rotation candidate made before 056 and confirmed
        // after it is legacy at its origin and shared here.)
        let by_id = serde_json::json!([{"id": same, "version": 4}]);
        apply_event(&pool, &destroy(by_id), "lww", "here")
            .await
            .unwrap();
        let copied = serde_json::json!([{"id": same, "version": 3, "legacy": true,
            "sha256": hashed_ref(same, 3, "same", true)["sha256"]}]);
        apply_event(&pool, &destroy(copied), "lww", "here")
            .await
            .unwrap();
        assert_eq!(
            removed(&pool, tenant, path).await,
            [
                (1, false, false),
                (2, true, true),
                (3, false, false),
                (4, true, true),
                (5, false, false),
                (6, false, false),
                (7, true, true),
            ]
        );
        assert_eq!(unmatched(), 5);
    }

    /// Both regions roll back to v1 at about the same time. Ours is newer,
    /// so the peer's copy lost here, and the peer took ours. The peer's
    /// destroy of its copy must not reach ours, which holds the same value
    /// at the same number: not while v1 holds it too, nor once v1 is pruned
    /// and the peer's ref carries the hash. Both copies' ids are shared, so
    /// they are two versions. (Where one side made its copy with code that
    /// predates 056, see `a_copy_destroyed_earlier_hides_a_shared_value`.)
    #[tokio::test]
    async fn a_rollback_copy_is_not_taken_for_another() {
        let Some(pool) = db().await else {
            return;
        };
        let tenant = versions_tenant(&pool).await;
        let path = "app/rollbacks";
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        let (a, b, x) = (
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
        );
        for (ct, id, at) in [("C", a, now - secs(60)), ("D", b, now - secs(59))] {
            let w = peer_write(tenant, path, ct, Some(serde_json::json!(id)), at);
            apply_event(&pool, &w, "lww", "here").await.unwrap();
        }
        on_secret(
            &pool,
            tenant,
            path,
            "SELECT shared.vault_rollback_secret($1, $2, 1, 'test')",
        )
        .await;
        announced(&pool, tenant, path).await;
        let theirs = peer_write(
            tenant,
            path,
            "C",
            Some(serde_json::json!(x)),
            now - secs(30),
        );
        apply_event(&pool, &theirs, "lww", "here").await.unwrap();
        assert_eq!(removed(&pool, tenant, path).await.len(), 3);

        // As the peer names its copy, with the hash it sends once the value
        // is its copy's alone there.
        let as_sent = serde_json::json!([hashed_ref(x, 3, "C", false)]);
        let prune_v1 = "DELETE FROM shared.secret_versions v USING shared.secrets s
                        WHERE s.id = v.secret_id AND s.tenant_id = $1 AND s.path = $2
                          AND v.version = 1";
        for pruned in [false, true] {
            if pruned {
                on_secret(&pool, tenant, path, prune_v1).await;
            }
            let destroy = peer_removal("secret_destroy", tenant, path, &[3], Some(as_sent.clone()));
            apply_event(&pool, &destroy, "lww", "here").await.unwrap();
            let live = removed(&pool, tenant, path).await;
            assert!(
                live.iter().all(|v| !v.2),
                "pruned={pruned}: our rollback was destroyed: {live:?}"
            );
        }
    }

    /// The upgrade window, both ways. A version written in the region that
    /// upgraded first is announced with its id, but the other region's old
    /// agent stored it under an id of its own: NULL there once 056 ran, like
    /// every row from before 056. Where the numbers agree and the value is
    /// the version's own, a delete or destroy from either side reaches it.
    #[tokio::test]
    async fn a_version_written_during_the_upgrade_is_removed_both_ways() {
        let Some(pool) = db().await else {
            return;
        };
        let tenant = versions_tenant(&pool).await;
        let path = "app/upgrade";
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        let refs = |ct: &str, version: i32, legacy: bool| {
            Some(serde_json::json!([hashed_ref(
                uuid::Uuid::now_v7(),
                version,
                ct,
                legacy
            )]))
        };

        // The peer upgraded first: its v1 and v2 reached this region's old
        // agent. Its destroy of v2 names its own, shared, id.
        for (ct, at) in [("mine", 1), ("lone", 2)] {
            let write = peer_write(tenant, path, ct, None, now + secs(at));
            apply_event(&pool, &write, "lww", "here").await.unwrap();
        }
        as_legacy(&pool, tenant, path, &[1, 2]).await;
        let destroy = peer_removal("secret_destroy", tenant, path, &[2], refs("lone", 2, false));
        apply_event(&pool, &destroy, "lww", "here").await.unwrap();
        assert_eq!(
            removed(&pool, tenant, path).await,
            [(1, false, false), (2, true, true)]
        );

        // This region upgraded first: its v3 reached the peer's old agent,
        // so the peer's delete names an id of the peer's own.
        local_write(&pool, tenant, path, "dup").await;
        let delete = peer_removal("secret_delete", tenant, path, &[3], refs("dup", 3, true));
        apply_event(&pool, &delete, "lww", "here").await.unwrap();
        assert_eq!(
            removed(&pool, tenant, path).await,
            [(1, false, false), (2, true, true), (3, true, false)]
        );
    }

    /// The limit of the uniqueness check: a destroy wipes the ciphertext, so
    /// copies destroyed earlier are invisible to it. This region's rollback
    /// copy (v3, C) lost at the peer; v4 is the peer's winning copy (C). All
    /// from before 056. Users here destroy v1 and v4, keeping v3. The peer
    /// destroys its own copy (its v3, our v4), which holds C alone there and,
    /// now, here: by number and hash the ref reaches our v3, a version the
    /// peer never held. Shared ids on both sides prevent it
    /// (`a_rollback_copy_is_not_taken_for_another`); one side is enough to
    /// allow it, as during the upgrade.
    #[tokio::test]
    async fn a_copy_destroyed_earlier_hides_a_shared_value() {
        let Some(pool) = db().await else {
            return;
        };
        let tenant = versions_tenant(&pool).await;
        let path = "app/hidden";
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        for (ct, at) in [("C", -60), ("D", -59)] {
            let write = peer_write(tenant, path, ct, None, now + secs(at));
            apply_event(&pool, &write, "lww", "here").await.unwrap();
        }
        on_secret(
            &pool,
            tenant,
            path,
            "SELECT shared.vault_rollback_secret($1, $2, 1, 'test')",
        )
        .await;
        let theirs = peer_write(tenant, path, "C", None, now + secs(30));
        apply_event(&pool, &theirs, "lww", "here").await.unwrap();
        as_legacy(&pool, tenant, path, &[1, 2, 3, 4]).await;
        on_secret(
            &pool,
            tenant,
            path,
            "SELECT shared.vault_destroy_versions(
                 (SELECT id FROM shared.secrets WHERE tenant_id = $1 AND path = $2), ARRAY[1, 4])",
        )
        .await;
        let refs = serde_json::json!([hashed_ref(uuid::Uuid::now_v7(), 3, "C", true)]);
        let destroy = peer_removal("secret_destroy", tenant, path, &[3], Some(refs));
        apply_event(&pool, &destroy, "lww", "here").await.unwrap();
        assert_eq!(
            removed(&pool, tenant, path).await,
            [
                (1, true, true),
                (2, false, false),
                (3, true, true),
                (4, true, true)
            ]
        );
    }

    /// A peer that predates refs names its numbers, which apply as before,
    /// and so does a null `version_refs`. Refs that cannot be read fail the
    /// event, which parks, rather than drop a destroy.
    #[tokio::test]
    async fn refs_absent_null_or_unreadable() {
        let Some(pool) = db().await else {
            return;
        };
        let tenant = versions_tenant(&pool).await;
        let path = "app/forms";
        for ct in ["v1", "v2", "v3"] {
            local_write(&pool, tenant, path, ct).await;
        }
        let numbers_only = peer_removal("secret_delete", tenant, path, &[1], None);
        apply_event(&pool, &numbers_only, "lww", "here")
            .await
            .unwrap();
        let null = peer_removal(
            "secret_delete",
            tenant,
            path,
            &[2],
            Some(serde_json::Value::Null),
        );
        apply_event(&pool, &null, "lww", "here").await.unwrap();
        let oops = peer_removal(
            "secret_destroy",
            tenant,
            path,
            &[3],
            Some(serde_json::json!("oops")),
        );
        assert!(apply_event(&pool, &oops, "lww", "here").await.is_err());
        assert_eq!(
            removed(&pool, tenant, path).await,
            [(1, true, false), (2, true, false), (3, false, false)]
        );
    }

    /// A version id another secret holds, or one that is not a UUID, is a
    /// peer's bug: the write still applies, under an id of its own here,
    /// marked legacy, rather than park every later event for the secret. So
    /// does a write from a peer that predates ids.
    #[tokio::test]
    async fn a_version_id_that_cannot_be_taken_still_applies_the_write() {
        let Some(pool) = db().await else {
            return;
        };
        let (tenant, other) = (versions_tenant(&pool).await, versions_tenant(&pool).await);
        let path = "app/clash";
        let now = chrono::Utc::now();
        let secs = chrono::Duration::seconds;
        let theirs = uuid::Uuid::now_v7();
        let their_write = peer_write(other, path, "theirs", Some(serde_json::json!(theirs)), now);
        apply_event(&pool, &their_write, "lww", "here")
            .await
            .unwrap();

        // The second write finds the secret here: the id is not taken for
        // this write delivered again either.
        for (i, id) in [
            Some(serde_json::json!("not-a-uuid")),
            Some(serde_json::json!(theirs)),
            None,
        ]
        .into_iter()
        .enumerate()
        {
            let write = peer_write(tenant, path, &format!("w{i}"), id, now + secs(i as i64));
            apply_event(&pool, &write, "lww", "here").await.unwrap();
        }
        let held = versions_held(&pool, tenant, path).await;
        assert_eq!(
            held.iter()
                .map(|v| (v.version, v.ciphertext.as_str(), v.id_shared))
                .collect::<Vec<_>>(),
            [
                (1, "w0", Some(false)),
                (2, "w1", Some(false)),
                (3, "w2", Some(false))
            ]
        );
        assert_ne!(held[1].id, theirs);
        let theirs_held = &versions_held(&pool, other, path).await[0];
        assert_eq!(
            (theirs_held.id, theirs_held.id_shared),
            (theirs, Some(true))
        );
    }

    /// A local write leaves origin_region as the peer's last write set it. A
    /// peer's next write, stamped the same microsecond as one here (both
    /// clocks behind the row, so both took its time plus 1 µs), matched that
    /// by time and origin and was dropped as delivered again, uncounted: each
    /// region kept its own value. It goes to the tie-break now, with or
    /// without a version id, and a write delivered again is still skipped.
    #[tokio::test]
    async fn a_peers_write_in_the_same_microsecond_as_ours_is_not_a_redelivery() {
        use chrono::SubsecRound as _;
        let Some(pool) = db().await else { return };
        let tenant = versions_tenant(&pool).await;
        let path = "app/tie";
        let id = || Some(serde_json::json!(uuid::Uuid::now_v7()));

        // The peer's first write, from a clock ahead of this region's.
        let t0 = (chrono::Utc::now() + chrono::Duration::hours(1)).trunc_subsecs(6);
        let first = peer_write(tenant, path, "p0", id(), t0);
        apply_event(&pool, &first, "lww", "here").await.unwrap();

        // Each round: a write here, then the peer's, at the same time. "here"
        // sorts before "peer", so the tie goes to the peer's.
        for (i, id) in [id(), None].into_iter().enumerate() {
            local_write(&pool, tenant, path, &format!("mine{i}")).await;
            let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
            let tie: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
                "SELECT updated_at FROM shared.secrets WHERE tenant_id = $1 AND path = $2",
            )
            .bind(tenant)
            .bind(path)
            .fetch_one(scope.conn())
            .await
            .unwrap();
            scope.commit().await.unwrap();
            let after = chrono::Duration::microseconds(i as i64 + 1);
            assert_eq!(tie, t0 + after, "the local write took the row's time");

            let theirs = peer_write(tenant, path, &format!("p{}", i + 1), id, tie);
            apply_event(&pool, &theirs, "lww", "here").await.unwrap();
            // Delivered again, it adds nothing: by its id, or, without one,
            // by its time and origin.
            apply_event(&pool, &theirs, "lww", "here").await.unwrap();
        }
        let held = versions_held(&pool, tenant, path).await;
        let values: Vec<_> = held.iter().map(|v| v.ciphertext.as_str()).collect();
        assert_eq!(values, ["p0", "mine0", "p1", "mine1", "p2"]);
    }

    /// An agent that predates 056 applied a peer's write that names a
    /// version id under an id of its own, marked neither way (NULL). Delivered
    /// again, after the upgrade, its id matches nothing here, so only its time
    /// and origin say it is applied already.
    #[tokio::test]
    async fn a_write_an_old_agent_applied_is_not_applied_again() {
        let Some(pool) = db().await else { return };
        let tenant = versions_tenant(&pool).await;
        let path = "app/old-agent";
        local_write(&pool, tenant, path, "mine").await;
        let at = chrono::Utc::now() + chrono::Duration::hours(1);
        let id = Some(serde_json::json!(uuid::Uuid::now_v7()));
        let theirs = peer_write(tenant, path, "p", id, at);
        apply_event(&pool, &theirs, "lww", "here").await.unwrap();
        on_secret(
            &pool,
            tenant,
            path,
            "UPDATE shared.secret_versions v SET id = gen_random_uuid() FROM shared.secrets s
             WHERE s.id = v.secret_id AND s.tenant_id = $1 AND s.path = $2 AND v.version = 2",
        )
        .await;
        as_legacy(&pool, tenant, path, &[2]).await;

        apply_event(&pool, &theirs, "lww", "here").await.unwrap();
        let held = versions_held(&pool, tenant, path).await;
        let values: Vec<_> = held.iter().map(|v| v.ciphertext.as_str()).collect();
        assert_eq!(values, ["mine", "p"]);
    }

    /// A peer's erasure erases the tenant here, without announcing it again,
    /// and applies twice harmlessly; a tenant never heard of here gets a
    /// tombstone. Afterwards the tenant's late events, and any event a peer
    /// redacted, are skipped rather than writing anything.
    #[tokio::test]
    async fn a_peers_erasure_applies_and_nothing_comes_back() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let (known, unknown, other) = (
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
        );
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        for t in [known, other] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id, tags)
                 VALUES ($1, 'repl-erase-' || $1::text, 'Name', 'shared', 'rk', '{a}')",
            )
            .bind(t)
            .execute(scope.conn())
            .await
            .unwrap();
        }
        sqlx::query("SELECT shared.vault_upsert_secret($1, 'app/db', 'kv_v2', 'ct', 'dek-test')")
            .bind(known)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();

        let now = chrono::Utc::now();
        let event = |event_type: &str, payload: serde_json::Value| ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: event_type.into(),
            source_region: "peer".into(),
            payload,
            vector_clock: serde_json::json!({}),
            created_at: now,
            txid: None,
            seq: None,
        };
        let erase = |t: uuid::Uuid| {
            event(
                "tenant_erase",
                serde_json::json!({
                    "tenant_id": t, "erased_at": now, "erased_by": "su", "counts": {},
                    "tenant": {"id": t, "slug": format!("repl-erase-{t}"), "tier": "shared",
                               "deleted_at": now},
                }),
            )
        };
        let apply = |e: ReplicationEvent| {
            let pool = pool.clone();
            async move { apply_event(&pool, &e, "lww", "here").await.unwrap() }
        };
        let count = |sql: &'static str, t: uuid::Uuid| {
            let pool = pool.clone();
            async move {
                let mut scope = pool.begin_cross_tenant("test: count").await.unwrap();
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(t)
                    .fetch_one(scope.conn())
                    .await
                    .unwrap()
            }
        };
        let secrets = "SELECT count(*) FROM shared.secrets WHERE tenant_id = $1";
        let policies = "SELECT count(*) FROM shared.policies WHERE tenant_id = $1";
        let erased = "SELECT count(*) FROM system.tenants
                      WHERE id = $1 AND erased_at IS NOT NULL AND deleted_at IS NOT NULL
                        AND display_name = slug AND tags = '{}'";
        let announced = "SELECT count(*) FROM system.replication_events
                         WHERE payload->>'tenant_id' = $1::text OR payload->>'id' = $1::text";
        let before = count(announced, known).await;

        apply(erase(known)).await;
        apply(erase(known)).await;
        apply(erase(unknown)).await;
        assert_eq!(count(secrets, known).await, 0);
        assert_eq!(count(erased, known).await, 1);
        assert_eq!(count(erased, unknown).await, 1);
        assert_eq!(
            count(announced, unknown).await,
            0,
            "a peer's erasure was re-announced"
        );

        // Late events for the erased tenant, and a redacted one for another.
        let tid = known.to_string();
        apply(event(
            "secret_upsert",
            serde_json::json!({
                "tenant_id": tid, "path": "app/late", "ciphertext": "peer",
                "dek_id": "dek-test", "updated_at": now,
            }),
        ))
        .await;
        apply(event(
            "policy_update",
            serde_json::json!({
                "tenant_id": tid, "name": "late", "document": {}, "updated_at": now,
            }),
        ))
        .await;
        apply(event(
            "tenant_update",
            serde_json::json!({
                "id": tid, "slug": format!("repl-erase-{known}"), "display_name": "Back",
                "tier": "shared", "root_key_id": "rk", "deleted_at": null,
                "updated_at": now + chrono::Duration::hours(1),
            }),
        ))
        .await;
        apply(event(
            "policy_update",
            serde_json::json!({ "tenant_id": other.to_string(), "redacted": true }),
        ))
        .await;
        assert_eq!(count(secrets, known).await, 0);
        assert_eq!(count(policies, known).await, 0);
        assert_eq!(count(erased, known).await, 1);
        assert_eq!(count(policies, other).await, 0);
        assert_eq!(
            count(announced, known).await,
            before,
            "an erased tenant was announced"
        );
    }

    async fn db() -> Option<DbPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        Some(
            DbPool::connect(&wslvault_core::config::DatabaseConfig {
                url,
                ..Default::default()
            })
            .await
            .expect("DATABASE_URL is set but unreachable"),
        )
    }

    fn peer_event(event_type: &str, payload: serde_json::Value) -> ReplicationEvent {
        ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: event_type.into(),
            source_region: "peer".into(),
            payload,
            vector_clock: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            txid: None,
            seq: None,
        }
    }

    /// A peer's write whose version was destroyed there before this region
    /// read it arrives scrubbed (057): no ciphertext or DEK id, and
    /// `destroyed`. It lands as a destroyed version under its origin's id,
    /// shared (056), so this region numbers the secret's versions as its
    /// origin does and reads the same live value, and a destroy naming it by
    /// id matches it; that destroy, and the event delivered again, change
    /// nothing.
    #[tokio::test]
    async fn a_scrubbed_write_lands_destroyed() {
        let Some(pool) = db().await else { return };
        let tenant = uuid::Uuid::now_v7();
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, 'repl-scrubbed-' || $1::text, 'scrubbed', 'shared', 'test')",
        )
        .bind(tenant)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let path = "app/scrubbed";
        let t0 = chrono::Utc::now();
        let write = |payload: serde_json::Value, secs: i64| {
            let mut payload = payload;
            payload["tenant_id"] = serde_json::json!(tenant.to_string());
            payload["path"] = serde_json::json!(path);
            payload["updated_at"] = serde_json::json!(t0 + chrono::Duration::seconds(secs));
            peer_event("secret_upsert", payload)
        };
        let (one, two) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let live = write(
            serde_json::json!({"ciphertext": "one", "dek_id": "dek-1", "version_id": one}),
            1,
        );
        // The scrub keeps the version's id (057 only drops the value).
        let scrubbed = write(serde_json::json!({"destroyed": true, "version_id": two}), 2);
        // The versions held here, with the id each took and whether it is
        // shared, and the live one a read takes.
        let held = || async {
            let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
            let held: Vec<(i32, String, String, bool, uuid::Uuid, Option<bool>)> = sqlx::query_as(
                "SELECT v.version, v.ciphertext, v.dek_id, v.destroyed, v.id, v.id_shared
                 FROM shared.secret_versions v JOIN shared.secrets s ON s.id = v.secret_id
                 WHERE s.tenant_id = $1 AND s.path = $2 ORDER BY v.version",
            )
            .bind(tenant)
            .bind(path)
            .fetch_all(scope.conn())
            .await
            .unwrap();
            let sid: uuid::Uuid = sqlx::query_scalar(
                "SELECT id FROM shared.secrets WHERE tenant_id = $1 AND path = $2",
            )
            .bind(tenant)
            .bind(path)
            .fetch_one(scope.conn())
            .await
            .unwrap();
            let latest =
                secret_store::latest_live_version(scope.conn(), &wslvault_core::SecretId(sid))
                    .await
                    .unwrap();
            scope.commit().await.unwrap();
            (held, latest, sid)
        };
        let expected = vec![
            (
                1,
                "one".to_string(),
                "dek-1".to_string(),
                false,
                one,
                Some(true),
            ),
            (2, String::new(), String::new(), true, two, Some(true)),
        ];
        for event in [&live, &scrubbed, &scrubbed] {
            apply_event(&pool, event, "lww", "here").await.unwrap();
        }
        let (versions, latest, sid) = held().await;
        assert_eq!((versions, latest), (expected.clone(), 1));
        // A peer's destroy names it by its id, which matches it here.
        let refs = serde_json::json!([{"id": two, "version": 2, "legacy": false}]);
        let mut scope = pool.begin_cross_tenant("test: refs").await.unwrap();
        let matched = secret_store::resolve_version_refs(
            scope.conn(),
            &wslvault_core::SecretId(sid),
            &serde_json::from_value::<Vec<secret_store::VersionRef>>(refs.clone()).unwrap(),
        )
        .await
        .unwrap();
        scope.rollback().await.unwrap();
        assert_eq!(matched, [2]);
        let destroy = peer_removal("secret_destroy", tenant, path, &[2], Some(refs));
        apply_event(&pool, &destroy, "lww", "here").await.unwrap();
        let (versions, latest, _) = held().await;
        assert_eq!((versions, latest), (expected, 1));
    }

    /// A peer's erasure of a tenant this region never held, whose slug
    /// another tenant here has, still erases: the tombstone takes a
    /// suffixed slug, and the tenant's parked events go with it. Even when
    /// `<slug>-<first 8 chars of its id>` is taken too, as it is by a tenant
    /// of the same slug created within the same ~65 s.
    #[tokio::test]
    async fn a_peers_erasure_takes_a_slug_held_here() {
        let Some(pool) = db().await else { return };
        let (held, gone) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let slug = format!("repl-clash-{held}");
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        for (id, taken) in [
            (held, slug.clone()),
            (
                uuid::Uuid::now_v7(),
                format!("{slug}-{}", &gone.to_string()[..8]),
            ),
        ] {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'Holder', 'shared', 'rk')",
            )
            .bind(id)
            .bind(taken)
            .execute(scope.conn())
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO system.replication_parked (peer_region, event_id, entity, event, error)
             VALUES ('peer', $2, 'secret:' || $1::text || ':app/db',
                     jsonb_build_object('payload', jsonb_build_object('tenant_id', $1)), 'x')",
        )
        .bind(gone)
        .bind(uuid::Uuid::now_v7())
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();

        let now = chrono::Utc::now();
        apply_event(
            &pool,
            &peer_event(
                "tenant_erase",
                serde_json::json!({
                    "tenant_id": gone, "erased_at": now, "erased_by": "su", "counts": {},
                    "tenant": {"id": gone, "slug": slug, "tier": "shared", "deleted_at": now},
                }),
            ),
            "lww",
            "here",
        )
        .await
        .expect("an erasure whose slug is held here must still apply");

        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let tombstone: (String, bool) =
            sqlx::query_as("SELECT slug, erased_at IS NOT NULL FROM system.tenants WHERE id = $1")
                .bind(gone)
                .fetch_one(scope.conn())
                .await
                .unwrap();
        assert_eq!(tombstone, (format!("{slug}-{gone}"), true));
        let holder: (String, String, bool) = sqlx::query_as(
            "SELECT slug, display_name, erased_at IS NULL AND deleted_at IS NULL
             FROM system.tenants WHERE id = $1",
        )
        .bind(held)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        assert_eq!(holder, (slug, "Holder".into(), true));
        let parked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM system.replication_parked
             WHERE event->'payload'->>'tenant_id' = $1::text",
        )
        .bind(gone)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        assert_eq!(parked, 0, "the erased tenant's parked events stayed");
    }

    /// A peer's erasure that meets a lock gives up rather than stall every
    /// peer's stream: the event fails, to be parked and retried.
    #[tokio::test]
    async fn a_peers_erasure_gives_up_on_a_lock() {
        let Some(pool) = db().await else { return };
        let t = uuid::Uuid::now_v7();
        let slug = format!("repl-locked-{t}");
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id, deleted_at)
             VALUES ($1, $2, 'Name', 'shared', 'rk', now())",
        )
        .bind(t)
        .bind(&slug)
        .execute(scope.conn())
        .await
        .unwrap();
        sqlx::query("SELECT shared.vault_upsert_secret($1, 'app/db', 'kv_v2', 'ct', 'dek-test')")
            .bind(t)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();

        let mut holder = pool.begin_cross_tenant("test: hold").await.unwrap();
        sqlx::query("SELECT 1 FROM shared.secrets WHERE tenant_id = $1 FOR UPDATE")
            .bind(t)
            .execute(holder.conn())
            .await
            .unwrap();
        let now = chrono::Utc::now();
        let erase = peer_event(
            "tenant_erase",
            serde_json::json!({
                "tenant_id": t, "erased_at": now, "erased_by": "su", "counts": {},
                "tenant": {"id": t, "slug": slug, "tier": "shared", "deleted_at": now},
            }),
        );
        let applied = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            apply_event(&pool, &erase, "lww", "here"),
        )
        .await
        .expect("the erasure waited on the lock");
        assert!(applied.is_err(), "an erasure behind a lock succeeded");
        drop(holder);

        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let erased: bool =
            sqlx::query_scalar("SELECT erased_at IS NOT NULL FROM system.tenants WHERE id = $1")
                .bind(t)
                .fetch_one(scope.conn())
                .await
                .unwrap();
        assert!(!erased);
    }

    /// A peer's tenant_update racing an erasure here waits for it, and then
    /// writes nothing: the tombstone stays scrubbed.
    #[tokio::test]
    async fn a_tenant_update_racing_an_erasure_waits_for_it() {
        let Some(pool) = db().await else { return };
        let t = uuid::Uuid::now_v7();
        let slug = format!("repl-race-{t}");
        let mut scope = pool.begin_cross_tenant("test: seed").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id, deleted_at)
             VALUES ($1, $2, 'Name', 'shared', 'rk', now())",
        )
        .bind(t)
        .bind(&slug)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();

        let mut erasing = pool.begin_cross_tenant("test: erase").await.unwrap();
        sqlx::query("SELECT system.erase_tenant($1, 'su', now())")
            .bind(t)
            .execute(erasing.conn())
            .await
            .unwrap();
        let update = peer_event(
            "tenant_update",
            serde_json::json!({
                "id": t.to_string(), "slug": slug, "display_name": "Back", "tier": "shared",
                "root_key_id": "rk", "deleted_at": null,
                "updated_at": chrono::Utc::now() + chrono::Duration::hours(1),
            }),
        );
        let applying = tokio::spawn({
            let pool = pool.clone();
            async move { apply_event(&pool, &update, "lww", "here").await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !applying.is_finished(),
            "the update did not wait for the erasure"
        );
        erasing.commit().await.unwrap();
        applying.await.unwrap().unwrap();

        let mut scope = pool.begin_cross_tenant("test: read").await.unwrap();
        let row: (String, bool) = sqlx::query_as(
            "SELECT display_name, deleted_at IS NOT NULL AND erased_at IS NOT NULL
             FROM system.tenants WHERE id = $1",
        )
        .bind(t)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        assert_eq!(row, (slug, true), "the update un-scrubbed the tombstone");
    }
}

#[cfg(test)]
mod api_key_mfa_tests {
    use super::*;

    /// A key's MFA state reaches the peer in one event, a spent recovery code
    /// stays spent there, and applying it emits nothing back.
    #[tokio::test]
    async fn a_keys_mfa_state_replicates_with_it() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();
        let tenant = uuid::Uuid::now_v7();
        let key = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'mfa replication test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("mfa-repl-{tenant}"))
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'root', $3, 'wslv_test', 'test')",
        )
        .bind(key)
        .bind(tenant)
        .bind(key.as_bytes().to_vec())
        .execute(db)
        .await
        .unwrap();

        // Enrol and confirm, as identity-service does: one transaction.
        let mut tx = db.begin().await.unwrap();
        for sql in [
            "INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret, confirmed_at)
             VALUES ($1, $2, 'dek:wrapped', now())",
            "UPDATE shared.api_keys SET mfa_required = true, is_superuser = true
             WHERE id = $1 AND tenant_id = $2",
            "INSERT INTO shared.mfa_recovery_codes (api_key_id, tenant_id, code_hash)
             VALUES ($1, $2, repeat('a', 64)), ($1, $2, repeat('b', 64))",
        ] {
            sqlx::query(sql)
                .bind(key)
                .bind(tenant)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();

        let payloads: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT payload FROM system.replication_events
             WHERE event_type = 'api_key_upsert' AND payload->>'id' = $1
             ORDER BY created_at, id",
        )
        .bind(key.to_string())
        .fetch_all(db)
        .await
        .unwrap();
        assert_eq!(
            payloads.len(),
            2,
            "one event for the key, one for its enrolment"
        );
        let mut payload = payloads[1].clone();
        assert_eq!(payload["mfa_required"], serde_json::json!(true));
        assert_eq!(payload["mfa"]["wrapped_secret"], "dek:wrapped");

        // Apply it as a peer would see it: a key this region has never held.
        let peer_key = uuid::Uuid::now_v7();
        payload["id"] = peer_key.to_string().into();
        payload["key_hash_b64"] = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(peer_key.as_bytes())
        }
        .into();
        payload["name"] = "peer".into();
        let event_at = |payload: serde_json::Value, created_at| ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "api_key_upsert".into(),
            source_region: "peer".into(),
            payload,
            vector_clock: serde_json::json!({}),
            created_at,
            txid: None,
            seq: None,
        };
        let event = |payload| event_at(payload, chrono::Utc::now());
        apply_event(&pool, &event(payload.clone()), "lww", "local")
            .await
            .unwrap();

        let (required, superuser): (bool, bool) =
            sqlx::query_as("SELECT mfa_required, is_superuser FROM shared.api_keys WHERE id = $1")
                .bind(peer_key)
                .fetch_one(db)
                .await
                .unwrap();
        assert!(
            required && superuser,
            "the peer must demand the second factor"
        );
        let confirmed: bool = sqlx::query_scalar(
            "SELECT confirmed_at IS NOT NULL FROM shared.mfa_totp
             WHERE api_key_id = $1 AND wrapped_secret = 'dek:wrapped'",
        )
        .bind(peer_key)
        .fetch_one(db)
        .await
        .unwrap();
        assert!(confirmed, "and hold the authenticator to check it with");

        // A code spent here survives a replay of the event that predates it.
        sqlx::query(
            "UPDATE shared.mfa_recovery_codes SET used_at = now()
             WHERE api_key_id = $1 AND code_hash = repeat('a', 64)",
        )
        .bind(peer_key)
        .execute(db)
        .await
        .unwrap();
        let echoes_before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM system.replication_events WHERE payload->>'id' = $1",
        )
        .bind(peer_key.to_string())
        .fetch_one(db)
        .await
        .unwrap();
        apply_event(&pool, &event(payload.clone()), "lww", "local")
            .await
            .unwrap();
        let spent: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM shared.mfa_recovery_codes
             WHERE api_key_id = $1 AND used_at IS NOT NULL",
        )
        .bind(peer_key)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(spent, 1, "a spent recovery code must stay spent");
        let echoes_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM system.replication_events WHERE payload->>'id' = $1",
        )
        .bind(peer_key.to_string())
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(echoes_before, echoes_after, "applying must not echo");

        // 042's bug: a peer holding a copy from before 042 renames the key. Its
        // copy says "no enrolment, not required, not superuser". The rename
        // applies; none of that does.
        let later = chrono::Utc::now() + chrono::Duration::seconds(5);
        let mut stale = payload.clone();
        stale["name"] = "renamed".into();
        stale["updated_at"] = serde_json::to_value(later).unwrap();
        stale["mfa"] = serde_json::Value::Null;
        stale["mfa_required"] = false.into();
        stale["is_superuser"] = false.into();
        apply_event(&pool, &event(stale.clone()), "lww", "local")
            .await
            .unwrap();
        let state = move || {
            sqlx::query_as::<_, (String, bool, bool, String, i64)>(
                "SELECT k.name, k.mfa_required, k.is_superuser, t.wrapped_secret,
                        (SELECT count(*) FROM shared.mfa_recovery_codes c
                         WHERE c.api_key_id = k.id)
                 FROM shared.api_keys k JOIN shared.mfa_totp t ON t.api_key_id = k.id
                 WHERE k.id = $1",
            )
            .bind(peer_key)
            .fetch_one(db)
        };
        let (name, required, superuser, secret, codes) = state().await.unwrap();
        assert_eq!(name, "renamed", "a newer edit of the key's fields applies");
        assert!(
            required && superuser && secret == "dek:wrapped" && codes == 2,
            "but a stale copy never strips the second factor"
        );

        // An older edit does not undo a newer one.
        let mut older = stale.clone();
        older["name"] = "older".into();
        older["updated_at"] = serde_json::to_value(later - chrono::Duration::seconds(60)).unwrap();
        apply_event(&pool, &event(older), "lww", "local")
            .await
            .unwrap();
        assert_eq!(state().await.unwrap().0, "renamed");

        // An authenticator confirmed later in a region that held a stale copy,
        // where the key alone was enough to enrol one, does not replace the
        // first, and its recovery codes are not taken either.
        let mut usurper = payload.clone();
        usurper["mfa"] = serde_json::json!({
            "wrapped_secret": "dek:other",
            "confirmed_at": later,
            "recovery_codes": [{ "code_hash": "c".repeat(64), "used_at": null, "created_at": later }],
        });
        apply_event(&pool, &event(usurper), "lww", "local")
            .await
            .unwrap();
        let (_, _, _, secret, codes) = state().await.unwrap();
        assert_eq!((secret.as_str(), codes), ("dek:wrapped", 2));

        // A peer that predates 045 sends no updated_at: its edit is ordered by
        // when it was written, so a late one does not undo a newer edit.
        let mut legacy = payload.clone();
        legacy.as_object_mut().unwrap().remove("updated_at");
        legacy["name"] = "legacy".into();
        let late = event_at(legacy.clone(), later - chrono::Duration::seconds(30));
        apply_event(&pool, &late, "lww", "local").await.unwrap();
        assert_eq!(state().await.unwrap().0, "renamed");
        let newer = event_at(legacy, later + chrono::Duration::seconds(1));
        apply_event(&pool, &newer, "lww", "local").await.unwrap();
        assert_eq!(state().await.unwrap().0, "legacy");

        // A peer's pending enrolment is ignored: it is confirmed where it was
        // started, and must never displace a confirmed one.
        let mut pending = payload.clone();
        pending["mfa"] = serde_json::json!({
            "wrapped_secret": "dek:pending",
            "confirmed_at": null,
            "recovery_codes": [{ "code_hash": "p".repeat(64), "used_at": null, "created_at": later }],
        });
        apply_event(&pool, &event(pending), "lww", "local")
            .await
            .unwrap();
        let (_, _, _, secret, codes) = state().await.unwrap();
        assert_eq!((secret.as_str(), codes), ("dek:wrapped", 2));

        // One confirmed before this region's replaces it, with its codes.
        let earlier = chrono::Utc::now() - chrono::Duration::hours(1);
        let mut first = payload.clone();
        first["mfa"] = serde_json::json!({
            "wrapped_secret": "dek:first",
            "confirmed_at": earlier,
            "recovery_codes": [{ "code_hash": "d".repeat(64), "used_at": null, "created_at": earlier }],
        });
        apply_event(&pool, &event(first.clone()), "lww", "local")
            .await
            .unwrap();
        let (_, _, _, secret, codes) = state().await.unwrap();
        assert_eq!((secret.as_str(), codes), ("dek:first", 1));

        // A set regenerated later for the same authenticator replaces it.
        first["mfa"]["recovery_codes"] = serde_json::json!([
            { "code_hash": "e".repeat(64), "used_at": null, "created_at": later },
            { "code_hash": "f".repeat(64), "used_at": null, "created_at": later },
        ]);
        apply_event(&pool, &event(first.clone()), "lww", "local")
            .await
            .unwrap();
        let regenerated: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM shared.mfa_recovery_codes
             WHERE api_key_id = $1 AND code_hash IN (repeat('e', 64), repeat('f', 64))",
        )
        .bind(peer_key)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!((regenerated, state().await.unwrap().4), (2, 2));
        let codes_now = move || {
            sqlx::query_scalar::<_, String>(
                "SELECT string_agg(left(code_hash, 1), '' ORDER BY code_hash)
                 FROM shared.mfa_recovery_codes WHERE api_key_id = $1",
            )
            .bind(peer_key)
            .fetch_one(db)
        };

        // The same authenticator, from an event confirmed even earlier: it is
        // taken, but its older code set does not replace the newer one.
        let mut older_set = first.clone();
        older_set["mfa"]["confirmed_at"] =
            serde_json::to_value(earlier - chrono::Duration::minutes(1)).unwrap();
        older_set["mfa"]["recovery_codes"] = serde_json::json!([
            { "code_hash": "g".repeat(64), "used_at": null,
              "created_at": earlier - chrono::Duration::minutes(1) },
        ]);
        apply_event(&pool, &event(older_set), "lww", "local")
            .await
            .unwrap();
        assert_eq!(codes_now().await.unwrap(), "ef");

        // Nor does a set from a peer that predates 045, even announced after
        // it: nothing says when that set was generated.
        let mut legacy_set = first.clone();
        legacy_set["mfa"]["recovery_codes"] =
            serde_json::json!([{ "code_hash": "h".repeat(64), "used_at": null }]);
        apply_event(
            &pool,
            &event_at(legacy_set, later + chrono::Duration::minutes(5)),
            "lww",
            "local",
        )
        .await
        .unwrap();
        assert_eq!(codes_now().await.unwrap(), "ef");

        // A rename to a name another active key holds here is kept apart, and
        // the rest of the event still applies.
        let holder = uuid::Uuid::now_v7();
        sqlx::query(
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'taken', $3, 'wslv_tkn', 'test')",
        )
        .bind(holder)
        .bind(tenant)
        .bind(uuid::Uuid::now_v7().as_bytes().to_vec())
        .execute(db)
        .await
        .unwrap();
        let mut clash = first;
        clash["name"] = "taken".into();
        clash["updated_at"] = serde_json::to_value(later + chrono::Duration::seconds(5)).unwrap();
        clash["policies"] = serde_json::json!(["clashed"]);
        apply_event(&pool, &event(clash.clone()), "lww", "local")
            .await
            .unwrap();
        let named = |id: uuid::Uuid| {
            sqlx::query_as::<_, (String, Vec<String>)>(
                "SELECT name, policies FROM shared.api_keys WHERE id = $1",
            )
            .bind(id)
            .fetch_one(db)
        };
        let kept_apart = format!("taken-{}", &peer_key.to_string()[..8]);
        assert_eq!(
            named(peer_key).await.unwrap(),
            (kept_apart.clone(), vec!["clashed".into()])
        );

        // It takes the name back with the next event for the key once the
        // name is free.
        apply_event(&pool, &event(clash.clone()), "lww", "local")
            .await
            .unwrap();
        assert_eq!(named(peer_key).await.unwrap().0, kept_apart, "still taken");
        sqlx::query("UPDATE shared.api_keys SET revoked_at = now() WHERE id = $1")
            .bind(holder)
            .execute(db)
            .await
            .unwrap();
        apply_event(&pool, &event(clash.clone()), "lww", "local")
            .await
            .unwrap();
        assert_eq!(named(peer_key).await.unwrap().0, "taken");

        // A key the peer minted under a name an active key holds here arrives
        // under a name kept apart, rather than failing for good.
        let newcomer = uuid::Uuid::now_v7();
        let mint = |id: uuid::Uuid, name: &str| {
            let mut minted = clash.clone();
            minted["id"] = id.to_string().into();
            minted["name"] = name.into();
            minted["key_hash_b64"] = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(id.as_bytes())
            }
            .into();
            event(minted)
        };
        apply_event(&pool, &mint(newcomer, "taken"), "lww", "local")
            .await
            .unwrap();
        assert_eq!(
            named(newcomer).await.unwrap().0,
            format!("taken-{}", &newcomer.to_string()[..8])
        );
        // A name already as long as a name can be still fits once kept apart.
        let long = "n".repeat(255);
        let (first_long, second_long) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        for id in [first_long, second_long] {
            apply_event(&pool, &mint(id, &long), "lww", "local")
                .await
                .unwrap();
        }
        assert_eq!(
            named(second_long).await.unwrap().0,
            format!("{}-{}", &long[..246], &second_long.to_string()[..8])
        );

        // A key with only a pending enrolment announces none.
        let half = uuid::Uuid::now_v7();
        for sql in [
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'half', $3, 'wslv_hlf', 'test')",
            "INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret)
             VALUES ($1, $2, 'dek:half')",
        ] {
            sqlx::query(sql)
                .bind(half)
                .bind(tenant)
                .bind(half.as_bytes().to_vec())
                .execute(db)
                .await
                .unwrap();
        }
        let announced: bool =
            sqlx::query_scalar("SELECT system.api_key_replication_payload($1) ? 'mfa'")
                .bind(half)
                .fetch_one(db)
                .await
                .unwrap();
        assert!(!announced, "a pending enrolment is not announced");
    }
}

#[cfg(test)]
mod enrolment_tests {
    use super::*;

    fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(secs, 0).unwrap()
    }

    fn peer(secret: &str, confirmed: Option<i64>) -> PeerMfa {
        PeerMfa {
            wrapped_secret: secret.into(),
            confirmed_at: confirmed.map(at),
            recovery_codes: Vec::new(),
        }
    }

    #[test]
    fn the_first_confirmed_authenticator_wins() {
        let here = Some(("mine", Some(at(100))));
        assert_eq!(
            decide(here, &peer("theirs", Some(200))),
            Enrolment::Keep { same: false }
        );
        assert_eq!(decide(here, &peer("theirs", Some(50))), Enrolment::Take);
        assert_eq!(
            decide(here, &peer("mine", Some(100))),
            Enrolment::Keep { same: true }
        );
    }

    #[test]
    fn a_peers_pending_enrolment_is_ignored() {
        assert_eq!(
            decide(None, &peer("theirs", None)),
            Enrolment::Keep { same: false }
        );
        assert_eq!(
            decide(Some(("mine", None)), &peer("theirs", None)),
            Enrolment::Keep { same: false }
        );
        assert_eq!(
            decide(Some(("mine", Some(at(100)))), &peer("theirs", None)),
            Enrolment::Keep { same: false }
        );
        // A confirmed one replaces a pending one here, or fills a gap.
        assert_eq!(
            decide(Some(("mine", None)), &peer("theirs", Some(100))),
            Enrolment::Take
        );
        assert_eq!(decide(None, &peer("theirs", Some(100))), Enrolment::Take);
    }

    #[test]
    fn a_later_recovery_code_set_replaces_an_earlier_one() {
        let set = |created: Option<i64>| {
            vec![PeerRecoveryCode {
                created_at: created.map(at),
            }]
        };
        assert!(newer_codes(&set(Some(200)), Some(at(100))));
        assert!(!newer_codes(&set(Some(100)), Some(at(100))));
        assert!(newer_codes(&set(Some(100)), None));
        assert!(!newer_codes(&[], None), "an empty set replaces nothing");
        // A peer that predates 045 sends no created_at: its set only fills an
        // empty one.
        assert!(newer_codes(&set(None), None));
        assert!(!newer_codes(&set(None), Some(at(100))));
    }
}

#[cfg(test)]
mod mfa_state_tests {
    //! 055: a key's replay window and lockout cross regions, and a peer's
    //! event takes the key's enrolment row before the key's. Need Postgres;
    //! skipped when DATABASE_URL is unset. Every row goes through a scope, so
    //! they pass as the RLS-bound app role too.
    use super::*;
    use wslvault_storage::mfa_store;

    /// Times in a test are seconds past this, in 2030: ahead of the clock.
    const BASE: f64 = 1_900_000_000.0;

    /// An enrolment's replay window and lockout.
    #[derive(Debug, Clone, Copy, PartialEq)]
    struct State {
        step: i64,
        failed: i32,
        locked: Option<f64>,
        failed_at: Option<f64>,
        cleared: Option<f64>,
    }

    const CLEAR: State = State {
        step: 0,
        failed: 0,
        locked: None,
        failed_at: None,
        cleared: None,
    };

    fn time(secs: Option<f64>) -> serde_json::Value {
        match secs {
            None => serde_json::Value::Null,
            Some(s) if s.is_infinite() => "infinity".into(),
            Some(s) => chrono::DateTime::from_timestamp((BASE + s) as i64, 0)
                .unwrap()
                .to_rfc3339()
                .into(),
        }
    }

    /// A peer's `mfa` for `secret`, confirmed at `confirmed`, with `state` as
    /// 055 sends it, or none as a peer before 055.
    fn peer_mfa(secret: &str, confirmed: f64, state: Option<State>) -> serde_json::Value {
        let mut mfa = serde_json::json!({
            "wrapped_secret": secret,
            "confirmed_at": time(Some(confirmed)),
            "recovery_codes": [],
        });
        if let Some(s) = state {
            mfa["last_used_step"] = s.step.into();
            mfa["failed_attempts"] = s.failed.into();
            mfa["locked_until"] = time(s.locked);
            mfa["last_failed_at"] = time(s.failed_at);
            mfa["cleared_at"] = time(s.cleared);
        }
        mfa
    }

    fn from_peer(payload: serde_json::Value) -> ReplicationEvent {
        ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "api_key_upsert".into(),
            source_region: "peer".into(),
            payload,
            vector_clock: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            txid: None,
            seq: None,
        }
    }

    /// A peer's api_key_upsert for `key`: a copy of its fields, and `mfa`.
    fn upsert(tenant: uuid::Uuid, key: uuid::Uuid, mfa: serde_json::Value) -> ReplicationEvent {
        use base64::Engine as _;
        from_peer(serde_json::json!({
            "id": key.to_string(),
            "tenant_id": tenant.to_string(),
            "name": "k",
            "key_hash_b64": base64::engine::general_purpose::STANDARD.encode(key.as_bytes()),
            "key_prefix": "wslv_mfa",
            "created_by": "test",
            "updated_at": null,
            "mfa": mfa,
        }))
    }

    async fn apply(pool: &DbPool, event: ReplicationEvent) -> anyhow::Result<()> {
        apply_event(pool, &event, "lww", "local").await
    }

    async fn pool() -> Option<DbPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        Some(
            DbPool::connect(&config)
                .await
                .expect("DATABASE_URL is set but unreachable"),
        )
    }

    /// A tenant, and a key in it enrolled with `secret`: confirmed at
    /// `confirmed`, or pending.
    async fn enrolled(
        pool: &DbPool,
        secret: &str,
        confirmed: Option<f64>,
    ) -> (uuid::Uuid, uuid::Uuid) {
        let (tenant, key) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'mfa state test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("mfa-state-{tenant}"))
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
        sqlx::query(
            "INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret, confirmed_at)
             VALUES ($1, $2, $3, to_timestamp($4 + $5))",
        )
        .bind(key)
        .bind(tenant)
        .bind(secret)
        .bind(confirmed)
        .bind(BASE)
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        (tenant, key)
    }

    async fn remove(pool: &DbPool, tenant: uuid::Uuid) {
        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }

    /// Set the enrolment's state as the applier writes it: unstamped, and
    /// announced to no one.
    async fn set_state(pool: &DbPool, key: uuid::Uuid, s: State) {
        let mut scope = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query("SET LOCAL app.replication_agent = 'true'")
            .execute(scope.conn())
            .await
            .unwrap();
        sqlx::query(
            "UPDATE shared.mfa_totp
                SET last_used_step = $2, failed_attempts = $3,
                    locked_until = to_timestamp($4 + $7),
                    last_failed_at = to_timestamp($5 + $7),
                    cleared_at = to_timestamp($6 + $7)
              WHERE api_key_id = $1",
        )
        .bind(key)
        .bind(s.step)
        .bind(s.failed)
        .bind(s.locked)
        .bind(s.failed_at)
        .bind(s.cleared)
        .bind(BASE)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
    }

    async fn state(pool: &DbPool, key: uuid::Uuid) -> State {
        let mut scope = pool.begin_cross_tenant("test read").await.unwrap();
        let (step, failed, locked, failed_at, cleared) =
            sqlx::query_as::<_, (i64, i32, Option<f64>, Option<f64>, Option<f64>)>(
                "SELECT last_used_step, failed_attempts,
                        extract(epoch FROM locked_until)::float8 - $2,
                        extract(epoch FROM last_failed_at)::float8 - $2,
                        extract(epoch FROM cleared_at)::float8 - $2
                   FROM shared.mfa_totp WHERE api_key_id = $1",
            )
            .bind(key)
            .bind(BASE)
            .fetch_one(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
        State {
            step,
            failed,
            locked,
            failed_at,
            cleared,
        }
    }

    async fn secret(pool: &DbPool, key: uuid::Uuid) -> String {
        let mut scope = pool.begin_cross_tenant("test read").await.unwrap();
        let secret =
            sqlx::query_scalar("SELECT wrapped_secret FROM shared.mfa_totp WHERE api_key_id = $1")
                .bind(key)
                .fetch_one(scope.conn())
                .await
                .unwrap();
        scope.commit().await.unwrap();
        secret
    }

    /// The key's api_key_upsert payloads, oldest first.
    async fn sent(pool: &DbPool, key: uuid::Uuid) -> Vec<serde_json::Value> {
        sqlx::query_scalar(
            "SELECT payload FROM system.replication_events
             WHERE event_type = 'api_key_upsert' AND payload->>'id' = $1
             ORDER BY created_at, id",
        )
        .bind(key.to_string())
        .fetch_all(pool.inner())
        .await
        .unwrap()
    }

    /// A local state, then a peer's event for the same authenticator.
    async fn merged(pool: &DbPool, here: State, peer: Option<State>) -> State {
        let (tenant, key) = enrolled(pool, "dek:w", Some(0.0)).await;
        set_state(pool, key, here).await;
        apply(pool, upsert(tenant, key, peer_mfa("dek:w", 0.0, peer)))
            .await
            .unwrap();
        let after = state(pool, key).await;
        remove(pool, tenant).await;
        after
    }

    /// A login's step, a wrong code's count and lock, and a correct code's
    /// clear each announce the key once, and a peer applying the events ends
    /// in the same state, as a key it never held (a rotation's) too. A
    /// pending enrolment's attempts announce nothing.
    #[tokio::test]
    async fn a_logins_replay_window_and_lockout_reach_the_peer() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:w", Some(0.0)).await;
        let tid = TenantId(tenant);
        let before = sent(&pool, key).await.len();

        // One transaction each, as identity-service commits them.
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        assert!(mfa_store::try_consume_step(scope.conn(), key, 100)
            .await
            .unwrap());
        scope.commit().await.unwrap();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        for _ in 0..5 {
            mfa_store::record_failed_code(scope.conn(), key, 5, 900, 86_400)
                .await
                .unwrap();
        }
        scope.commit().await.unwrap();
        let locked = state(&pool, key).await;
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        mfa_store::clear_failed_codes(scope.conn(), key)
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let cleared = state(&pool, key).await;

        assert_eq!(locked.failed, 5);
        assert!(locked.locked.is_some() && locked.failed_at.is_some() && locked.cleared.is_none());
        assert_eq!((cleared.failed, cleared.locked), (0, None));
        assert!(
            cleared.cleared > locked.failed_at,
            "a correct code is stamped after the failures it clears: {cleared:?}"
        );
        let sent_here = sent(&pool, key).await;
        assert_eq!(sent_here.len(), before + 3, "one event per transaction");
        let [login, wrong, right] = [0, 1, 2].map(|i| sent_here[before + i]["mfa"].clone());
        assert_eq!(login["last_used_step"], 100);
        assert_eq!(wrong["failed_attempts"], 5);
        assert!(wrong["locked_until"].is_string() && wrong["last_failed_at"].is_string());
        assert_eq!(right["failed_attempts"], 0);
        assert!(right["locked_until"].is_null() && right["cleared_at"].is_string());

        // The peer: the key's copy, under an id it never held.
        let copy = uuid::Uuid::now_v7();
        let as_copy = |i: usize| {
            use base64::Engine as _;
            let mut payload = sent_here[before + i].clone();
            payload["id"] = copy.to_string().into();
            payload["name"] = "copy".into();
            payload["key_hash_b64"] = base64::engine::general_purpose::STANDARD
                .encode(copy.as_bytes())
                .into();
            from_peer(payload)
        };
        apply(&pool, as_copy(1)).await.unwrap();
        let copy_locked = state(&pool, copy).await;
        apply(&pool, as_copy(2)).await.unwrap();
        let copy_cleared = state(&pool, copy).await;
        let echoes = sent(&pool, copy).await.len();

        // A pending enrolment's attempts stay where it was started.
        let (other, pending) = enrolled(&pool, "dek:pending", None).await;
        let quiet = sent(&pool, pending).await.len();
        let mut scope = pool.begin_tenant(&TenantId(other)).await.unwrap();
        mfa_store::record_failed_code(scope.conn(), pending, 5, 900, 86_400)
            .await
            .unwrap();
        assert!(mfa_store::try_consume_step(scope.conn(), pending, 7)
            .await
            .unwrap());
        scope.commit().await.unwrap();
        let mut scope = pool.begin_tenant(&TenantId(other)).await.unwrap();
        mfa_store::clear_failed_codes(scope.conn(), pending)
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let pending_sent = sent(&pool, pending).await.len();

        remove(&pool, tenant).await;
        remove(&pool, other).await;
        assert_eq!(copy_locked, locked, "the peer is locked as this region is");
        assert_eq!(copy_cleared, cleared, "and cleared by the correct code");
        assert_eq!(echoes, 0, "applying announces nothing back");
        assert_eq!(
            pending_sent, quiet,
            "a pending enrolment's attempts announce nothing"
        );
    }

    /// A peer raises this region's replay window and lockout, and clears
    /// failures only with a correct code entered after them. A re-delivered,
    /// late or pre-055 event weakens nothing.
    #[tokio::test]
    async fn a_peer_never_weakens_the_replay_window_or_lockout() {
        let Some(pool) = pool().await else {
            return;
        };
        let here = State {
            step: 100,
            failed: 6,
            locked: Some(5000.0),
            failed_at: Some(10.0),
            cleared: Some(1.0),
        };
        let late = State {
            step: 90,
            failed: 2,
            locked: None,
            failed_at: Some(5.0),
            cleared: Some(1.0),
        };
        assert_eq!(merged(&pool, here, Some(late)).await, here, "a late event");
        assert_eq!(merged(&pool, here, None).await, here, "an event before 055");

        let busier = State {
            step: 120,
            failed: 7,
            locked: Some(9000.0),
            failed_at: Some(12.0),
            cleared: Some(1.0),
        };
        assert_eq!(merged(&pool, here, Some(busier)).await, busier);

        // A correct code the peer took after the failures here clears them...
        let right = State {
            step: 130,
            failed: 0,
            locked: None,
            failed_at: Some(5.0),
            cleared: Some(20.0),
        };
        assert_eq!(
            merged(&pool, here, Some(right)).await,
            State {
                step: 130,
                failed_at: Some(10.0),
                ..right
            }
        );
        // ...but not failures here after it.
        let since = State {
            failed_at: Some(30.0),
            ..here
        };
        assert_eq!(
            merged(&pool, since, Some(right)).await,
            State {
                step: 130,
                cleared: Some(20.0),
                ..since
            }
        );

        // A correct code here drops the peer's failures before it, not after.
        let cleared_here = State {
            step: 100,
            failed: 0,
            locked: None,
            failed_at: Some(10.0),
            cleared: Some(20.0),
        };
        let earlier = State {
            step: 50,
            failed: 5,
            locked: Some(5000.0),
            failed_at: Some(15.0),
            cleared: None,
        };
        assert_eq!(
            merged(&pool, cleared_here, Some(earlier)).await,
            State {
                failed_at: Some(15.0),
                ..cleared_here
            }
        );
        let later = State {
            failed_at: Some(25.0),
            ..earlier
        };
        assert_eq!(
            merged(&pool, cleared_here, Some(later)).await,
            State {
                failed: 5,
                locked: Some(5000.0),
                failed_at: Some(25.0),
                ..cleared_here
            }
        );

        // A lock set by hand to 'infinity' reaches the peer.
        let forever = State {
            locked: Some(f64::INFINITY),
            failed_at: Some(12.0),
            ..here
        };
        assert_eq!(merged(&pool, here, Some(forever)).await, forever);
    }

    /// The state goes with the authenticator. One the peer confirmed first
    /// replaces this region's, with the peer's state for it; one it confirmed
    /// later is not taken, and neither is its state.
    #[tokio::test]
    async fn a_different_authenticator_brings_its_own_state() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:mine", Some(100.0)).await;
        // A correct code here after the peer's failures with its own.
        set_state(
            &pool,
            key,
            State {
                step: 500,
                failed: 0,
                locked: None,
                failed_at: Some(50.0),
                cleared: Some(70.0),
            },
        )
        .await;
        let theirs = State {
            step: 300,
            failed: 1,
            locked: None,
            failed_at: Some(60.0),
            cleared: None,
        };
        apply(
            &pool,
            upsert(tenant, key, peer_mfa("dek:theirs", 10.0, Some(theirs))),
        )
        .await
        .unwrap();
        let took = (secret(&pool, key).await, state(&pool, key).await);

        let another = State {
            step: 999,
            failed: 5,
            locked: Some(5000.0),
            failed_at: Some(80.0),
            cleared: None,
        };
        apply(
            &pool,
            upsert(tenant, key, peer_mfa("dek:another", 200.0, Some(another))),
        )
        .await
        .unwrap();
        let kept = (secret(&pool, key).await, state(&pool, key).await);
        remove(&pool, tenant).await;

        assert_eq!(took, ("dek:theirs".to_string(), theirs));
        assert_eq!(kept, took);
    }

    /// A wrong code here after a correct code merged from a peer whose clock
    /// runs ahead still counts as after it. The applier's writes keep the
    /// peer's times.
    #[tokio::test]
    async fn a_wrong_code_here_counts_after_a_peers_correct_one() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:w", Some(0.0)).await;
        let long_ago = State {
            failed: 2,
            failed_at: Some(-200_000_000.0),
            ..CLEAR
        };
        set_state(&pool, key, long_ago).await;
        let peer = State {
            cleared: Some(0.0),
            ..CLEAR
        };
        apply(
            &pool,
            upsert(tenant, key, peer_mfa("dek:w", 0.0, Some(peer))),
        )
        .await
        .unwrap();
        let merged = state(&pool, key).await;
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        mfa_store::record_failed_code(scope.conn(), key, 5, 900, 86_400)
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let failed = state(&pool, key).await;
        remove(&pool, tenant).await;

        assert_eq!(
            merged,
            State {
                failed: 0,
                cleared: Some(0.0),
                ..long_ago
            }
        );
        assert_eq!(failed.failed, 1);
        assert!(
            failed.failed_at > failed.cleared,
            "the failure is stamped after the correct code: {failed:?}"
        );
    }

    /// identity-service takes a key's enrolment row before the key's row (a
    /// rotation, a confirm). A peer's event for the key does too: it waits
    /// for a rotation in flight, which goes on to revoke the key and commits,
    /// and then applies. In the other order the two deadlocked, and one of
    /// them failed.
    #[tokio::test]
    async fn a_peers_event_waits_for_a_rotation_instead_of_deadlocking() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:w", Some(0.0)).await;
        let mut rotation = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
        sqlx::query("SELECT 1 FROM shared.mfa_totp WHERE api_key_id = $1 FOR UPDATE")
            .bind(key)
            .execute(rotation.conn())
            .await
            .unwrap();
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(rotation.conn())
            .await
            .unwrap();

        let event = upsert(
            tenant,
            key,
            peer_mfa(
                "dek:w",
                0.0,
                Some(State {
                    failed: 3,
                    failed_at: Some(1.0),
                    ..CLEAR
                }),
            ),
        );
        let applying = {
            let pool = pool.clone();
            tokio::spawn(async move { apply(&pool, event).await })
        };
        // Until the event is seen waiting on the rotation (or 5 s pass).
        let mut waited = false;
        for _ in 0..50 {
            waited = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                  WHERE $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(pool.inner())
            .await
            .unwrap();
            if waited || applying.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        // The rotation revokes the key, as `replace_in_db` does next.
        sqlx::query("SET LOCAL lock_timeout = '3s'")
            .execute(rotation.conn())
            .await
            .unwrap();
        let revoked = sqlx::query("UPDATE shared.api_keys SET revoked_at = now() WHERE id = $1")
            .bind(key)
            .execute(rotation.conn())
            .await;
        let committed = match &revoked {
            Ok(_) => rotation.commit().await.map_err(|e| e.to_string()),
            Err(e) => {
                let _ = rotation.rollback().await;
                Err(e.to_string())
            }
        };
        let applied = applying.await.unwrap();
        let after = state(&pool, key).await;
        remove(&pool, tenant).await;

        assert!(waited, "the event waited for the rotation's enrolment row");
        assert!(committed.is_ok(), "the rotation committed: {committed:?}");
        assert!(applied.is_ok(), "and the event applied: {applied:?}");
        assert_eq!(after.failed, 3);
    }

    /// Seconds past BASE in 2020: before the clock.
    const PAST: f64 = -300_000_000.0;

    /// A row with failures and a lock but no time for them, as every row from
    /// before 055 was, is dated when it is written (055 dates the existing
    /// ones at the migration). A peer's correct code from before then, after a
    /// wrong one, can't lift the lock, however often it is delivered. Left
    /// undated, the first delivery took the peer's older times and the second
    /// lifted the lock.
    #[tokio::test]
    async fn a_lock_from_before_055_survives_a_peers_older_correct_code() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:w", Some(0.0)).await;
        let undated = State {
            step: 100,
            failed: 6,
            locked: Some(5000.0),
            failed_at: None,
            cleared: None,
        };
        set_state(&pool, key, undated).await;
        lock_survives_older_correct_code(&pool, tenant, key).await;
    }

    /// The same, for a row no trigger has seen since: one from before 055
    /// that its backfill missed. The applier dates it now, so a peer's correct
    /// code from before now can't lift its lock, and one from after can.
    #[tokio::test]
    async fn a_lock_the_backfill_missed_survives_a_peers_older_correct_code() {
        let Some(pool) = pool().await else {
            return;
        };
        let Some((tenant, key)) = missed_by_the_backfill(&pool).await else {
            return;
        };
        lock_survives_older_correct_code(&pool, tenant, key).await;

        let Some((tenant, key)) = missed_by_the_backfill(&pool).await else {
            return;
        };
        let right_since = State {
            cleared: Some(10.0),
            ..CLEAR
        };
        apply(
            &pool,
            upsert(tenant, key, peer_mfa("dek:w", 0.0, Some(right_since))),
        )
        .await
        .unwrap();
        let cleared = state(&pool, key).await;
        remove(&pool, tenant).await;
        assert_eq!((cleared.failed, cleared.locked), (0, None), "{cleared:?}");
    }

    /// A key whose lock (6 failures, until 5000) has no time, written past
    /// 055's trigger as before 055. None unless this is the table's owner,
    /// the only role that can disable the trigger.
    async fn missed_by_the_backfill(pool: &DbPool) -> Option<(uuid::Uuid, uuid::Uuid)> {
        let (tenant, key) = enrolled(pool, "dek:w", Some(0.0)).await;
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        let disable = "ALTER TABLE shared.mfa_totp DISABLE TRIGGER trg_mfa_totp_touch";
        if let Err(e) = sqlx::query(disable).execute(setup.conn()).await {
            let denied = e
                .as_database_error()
                .is_some_and(|d| d.code().as_deref() == Some("42501"));
            assert!(denied, "{e}");
            eprintln!("skipped: not the owner of shared.mfa_totp");
            setup.rollback().await.unwrap();
            remove(pool, tenant).await;
            return None;
        }
        sqlx::query("SET LOCAL app.replication_agent = 'true'")
            .execute(setup.conn())
            .await
            .unwrap();
        sqlx::query(
            "UPDATE shared.mfa_totp
                SET last_used_step = 100, failed_attempts = 6,
                    locked_until = to_timestamp($2 + 5000)
              WHERE api_key_id = $1",
        )
        .bind(key)
        .bind(BASE)
        .execute(setup.conn())
        .await
        .unwrap();
        // The deferred emit trigger runs now (a no-op under the flag): a
        // table with trigger events pending can't be altered.
        for sql in [
            "SET CONSTRAINTS ALL IMMEDIATE",
            "ALTER TABLE shared.mfa_totp ENABLE TRIGGER trg_mfa_totp_touch",
        ] {
            sqlx::query(sql).execute(setup.conn()).await.unwrap();
        }
        setup.commit().await.unwrap();
        let missed = state(pool, key).await;
        if missed.failed_at.is_some() {
            remove(pool, tenant).await;
            panic!("the row was dated on the way in: {missed:?}");
        }
        Some((tenant, key))
    }

    /// A peer's wrong code then correct one, both from before the clock,
    /// delivered twice to `key`, whose lock (6 failures, until 5000) survives
    /// each delivery, dated after the peer's code. Removes `tenant`.
    async fn lock_survives_older_correct_code(pool: &DbPool, tenant: uuid::Uuid, key: uuid::Uuid) {
        let typo_then_right = State {
            step: 50,
            failed: 0,
            locked: None,
            failed_at: Some(PAST + 5.0),
            cleared: Some(PAST + 10.0),
        };
        let mut after = Vec::new();
        for _ in 0..2 {
            apply(
                pool,
                upsert(tenant, key, peer_mfa("dek:w", 0.0, Some(typo_then_right))),
            )
            .await
            .unwrap();
            after.push(state(pool, key).await);
        }
        remove(pool, tenant).await;

        for s in after {
            assert_eq!(
                (s.failed, s.locked),
                (6, Some(5000.0)),
                "the lock survives: {s:?}"
            );
            assert!(
                s.failed_at > s.cleared,
                "dated after the peer's code: {s:?}"
            );
        }
    }

    /// Through the triggers, as identity-service and an operator write: a
    /// lock set by hand alone is stamped and announced; a correct code is
    /// stamped after the last failure, even one dated ahead of the clock; and
    /// a count without its time is dated when it is written: a copy
    /// (carry_enrolment on a pod from before 055), or one written after a
    /// correct code dated ahead of the clock, which it is dated after.
    #[tokio::test]
    async fn the_times_are_stamped_through_the_triggers() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:w", Some(0.0)).await;
        let tid = TenantId(tenant);
        let old = State {
            failed: 2,
            failed_at: Some(PAST),
            ..CLEAR
        };
        set_state(&pool, key, old).await;
        let before = sent(&pool, key).await.len();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query("UPDATE shared.mfa_totp SET locked_until = 'infinity' WHERE api_key_id = $1")
            .bind(key)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let by_hand = state(&pool, key).await;
        let announced = sent(&pool, key).await;

        // A failure dated ahead of the clock, then a correct code here.
        let ahead = State {
            failed: 3,
            failed_at: Some(0.0),
            ..CLEAR
        };
        set_state(&pool, key, ahead).await;
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        mfa_store::clear_failed_codes(scope.conn(), key)
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let cleared = state(&pool, key).await;

        // A count with no time, after a correct code dated ahead of the
        // clock: as a hand edit, or a peer's row its backfill missed, leaves it.
        let no_time = State {
            failed: 1,
            cleared: Some(10.0),
            ..CLEAR
        };
        set_state(&pool, key, no_time).await;
        let undated = state(&pool, key).await;

        // The rotation of a pod from before 055: main's carry_enrolment.
        set_state(&pool, key, by_hand).await;
        let copy = uuid::Uuid::now_v7();
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'rotated', $3, 'wslv_mfa', 'test')",
        )
        .bind(copy)
        .bind(tenant)
        .bind(copy.as_bytes().to_vec())
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let mut scope = pool.begin_tenant(&tid).await.unwrap();
        sqlx::query(
            "INSERT INTO shared.mfa_totp
                 (api_key_id, tenant_id, wrapped_secret, last_used_step, confirmed_at,
                  failed_attempts, locked_until)
             SELECT $2, tenant_id, $3, last_used_step, confirmed_at, failed_attempts, locked_until
               FROM shared.mfa_totp
              WHERE api_key_id = $1 AND confirmed_at IS NOT NULL",
        )
        .bind(key)
        .bind(copy)
        .bind("dek:rewrapped")
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let carried = state(&pool, copy).await;
        remove(&pool, tenant).await;

        assert_eq!((by_hand.failed, by_hand.locked), (2, Some(f64::INFINITY)));
        assert!(
            by_hand.failed_at > old.failed_at,
            "a lock set alone is stamped: {by_hand:?}"
        );
        assert_eq!(announced.len(), before + 1, "and announced");
        assert_eq!(announced[before]["mfa"]["locked_until"], "infinity");
        assert_eq!((cleared.failed, cleared.locked), (0, None));
        assert!(
            cleared.cleared > ahead.failed_at,
            "a correct code is stamped after the last failure: {cleared:?}"
        );
        assert_eq!((carried.failed, carried.locked), (2, Some(f64::INFINITY)));
        assert!(
            carried.failed_at.is_some(),
            "a copy without its times is dated: {carried:?}"
        );
        assert!(
            undated.failed_at > undated.cleared,
            "a count without its time is dated after the last clear: {undated:?}"
        );
    }

    /// The times go with the authenticator. One taken by an applier from
    /// before 055 (main's statement, which resets the count and lock only)
    /// starts with none; a writer that sets them keeps what it set; and a
    /// pending enrolment restarted with a new secret keeps its own.
    #[tokio::test]
    async fn a_replaced_authenticator_leaves_its_times_behind() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = enrolled(&pool, "dek:mine", Some(100.0)).await;
        let mine = State {
            step: 500,
            failed: 0,
            locked: None,
            failed_at: Some(50.0),
            cleared: Some(70.0),
        };
        set_state(&pool, key, mine).await;
        let mut scope = pool.begin_cross_tenant("old applier").await.unwrap();
        sqlx::query("SET LOCAL app.replication_agent = 'true'")
            .execute(scope.conn())
            .await
            .unwrap();
        sqlx::query(
            r#"
            INSERT INTO shared.mfa_totp (api_key_id, tenant_id, wrapped_secret, confirmed_at)
            VALUES ($1::uuid, $2::uuid, $3, $4)
            ON CONFLICT (api_key_id) DO UPDATE SET
                wrapped_secret  = EXCLUDED.wrapped_secret,
                confirmed_at    = EXCLUDED.confirmed_at,
                last_used_step  = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                       THEN shared.mfa_totp.last_used_step ELSE 0 END,
                failed_attempts = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                       THEN shared.mfa_totp.failed_attempts ELSE 0 END,
                locked_until    = CASE WHEN shared.mfa_totp.wrapped_secret = EXCLUDED.wrapped_secret
                                       THEN shared.mfa_totp.locked_until END
            "#,
        )
        .bind(key)
        .bind(tenant)
        .bind("dek:theirs")
        .bind(chrono::Utc::now())
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let taken = state(&pool, key).await;

        let mut scope = pool.begin_cross_tenant("an applier").await.unwrap();
        sqlx::query("SET LOCAL app.replication_agent = 'true'")
            .execute(scope.conn())
            .await
            .unwrap();
        sqlx::query(
            "UPDATE shared.mfa_totp
                SET wrapped_secret = 'dek:another',
                    last_failed_at = to_timestamp($2 + 80), cleared_at = to_timestamp($2 + 90)
              WHERE api_key_id = $1",
        )
        .bind(key)
        .bind(BASE)
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        let set = state(&pool, key).await;

        let (other, pending) = enrolled(&pool, "dek:pending", None).await;
        let half = State {
            failed: 2,
            failed_at: Some(5.0),
            cleared: Some(1.0),
            ..CLEAR
        };
        set_state(&pool, pending, half).await;
        let mut scope = pool.begin_tenant(&TenantId(other)).await.unwrap();
        mfa_store::upsert_pending(scope.conn(), pending, other, "dek:again")
            .await
            .unwrap();
        scope.commit().await.unwrap();
        let restarted = state(&pool, pending).await;
        remove(&pool, tenant).await;
        remove(&pool, other).await;

        assert_eq!(taken, CLEAR, "the old applier's take leaves no times");
        assert_eq!(
            (set.failed_at, set.cleared),
            (Some(80.0), Some(90.0)),
            "times a writer sets are kept"
        );
        assert_eq!(restarted, half, "a pending enrolment keeps its own");
    }
}

#[cfg(test)]
mod passkey_tests {
    //! 059: a key's passkeys travel inside its api_key_upsert. Need Postgres;
    //! skipped when DATABASE_URL is unset.
    use super::*;

    /// Seconds past 2030-03-17, as RFC 3339.
    fn at(secs: i64) -> String {
        chrono::DateTime::from_timestamp(1_900_000_000 + secs, 0)
            .unwrap()
            .to_rfc3339()
    }

    fn passkey(
        cred: &str,
        label: &str,
        updated: i64,
        revoked: Option<i64>,
        counter: u32,
    ) -> serde_json::Value {
        serde_json::json!({
            "cred_id": cred,
            "user_handle": "33333333-3333-3333-3333-333333333333",
            "passkey": { "cred": { "counter": counter } },
            "label": label,
            "backup_eligible": true,
            "created_at": at(0),
            "updated_at": at(updated),
            "revoked_at": revoked.map(at),
        })
    }

    /// A peer's api_key_upsert for `key`, carrying `passkeys` if not null.
    fn upsert(
        tenant: uuid::Uuid,
        key: uuid::Uuid,
        passkeys: serde_json::Value,
    ) -> ReplicationEvent {
        use base64::Engine as _;
        let mut payload = serde_json::json!({
            "id": key.to_string(),
            "tenant_id": tenant.to_string(),
            "name": "k",
            "key_hash_b64": base64::engine::general_purpose::STANDARD.encode(key.as_bytes()),
            "key_prefix": "wslv_pk",
            "created_by": "test",
            "updated_at": null,
        });
        if !passkeys.is_null() {
            payload["passkeys"] = passkeys;
        }
        ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "api_key_upsert".into(),
            source_region: "peer".into(),
            payload,
            vector_clock: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            txid: None,
            seq: None,
        }
    }

    async fn pool() -> Option<DbPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        Some(
            DbPool::connect(&config)
                .await
                .expect("DATABASE_URL is set but unreachable"),
        )
    }

    /// (label, counter, revoked) of each of the key's passkeys, by cred_id.
    async fn held(pool: &DbPool, key: uuid::Uuid) -> Vec<(String, String, i64, bool)> {
        let mut scope = pool.begin_cross_tenant("test read").await.unwrap();
        let rows: Vec<(String, String, i64, bool)> = sqlx::query_as(
            "SELECT encode(cred_id, 'hex'), label, (passkey->'cred'->>'counter')::bigint,
                    revoked_at IS NOT NULL
               FROM shared.webauthn_credentials WHERE api_key_id = $1 ORDER BY cred_id",
        )
        .bind(key)
        .fetch_all(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        rows
    }

    #[tokio::test]
    async fn a_peers_passkeys_merge_without_undoing_anything_here() {
        let Some(pool) = pool().await else {
            return;
        };
        let (tenant, key) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'passkey test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("passkey-{tenant}"))
        .execute(setup.conn())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO shared.api_keys (id, tenant_id, name, key_hash, key_prefix, created_by)
             VALUES ($1, $2, 'k', $3, 'wslv_pk', 'test')",
        )
        .bind(key)
        .bind(tenant)
        .bind(key.as_bytes().to_vec())
        .execute(setup.conn())
        .await
        .unwrap();
        // Held here: labelled at 100, signed in with 7 times.
        sqlx::query(
            "INSERT INTO shared.webauthn_credentials
                 (api_key_id, tenant_id, cred_id, user_handle, passkey, label, backup_eligible,
                  updated_at)
             VALUES ($1, $2, '\\xaa', '33333333-3333-3333-3333-333333333333',
                     '{\"cred\":{\"counter\":7}}', 'Mac', true, $3::timestamptz)",
        )
        .bind(key)
        .bind(tenant)
        .bind(at(100))
        .execute(setup.conn())
        .await
        .unwrap();
        setup.commit().await.unwrap();
        let apply = |passkeys: serde_json::Value| {
            let event = upsert(tenant, key, passkeys);
            let pool = pool.clone();
            async move { apply_event(&pool, &event, "lww", "local").await }
        };
        let outbox = || async {
            let mut scope = pool.begin_cross_tenant("test read").await.unwrap();
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM system.replication_events
                  WHERE event_type = 'api_key_upsert' AND payload->>'id' = $1",
            )
            .bind(key.to_string())
            .fetch_one(scope.conn())
            .await
            .unwrap();
            scope.commit().await.unwrap();
            n
        };
        let announced = outbox().await;

        // An older label and another counter for ours; a passkey we lack.
        apply(serde_json::json!([
            passkey("aa", "Old", 50, None, 99),
            passkey("bb", "Phone", 10, None, 0),
        ]))
        .await
        .unwrap();
        let s = |c: &str, l: &str, n: i64, r: bool| (c.to_string(), l.to_string(), n, r);
        assert_eq!(
            held(&pool, key).await,
            vec![s("aa", "Mac", 7, false), s("bb", "Phone", 0, false)],
            "an older label loses, the counter here stays, a new passkey arrives"
        );

        apply(serde_json::json!([passkey("aa", "Work", 200, None, 99)]))
            .await
            .unwrap();
        assert_eq!(held(&pool, key).await[0], s("aa", "Work", 7, false));

        // A tie goes to the greater label, in both regions.
        apply(serde_json::json!([passkey("aa", "Zed", 200, None, 99)]))
            .await
            .unwrap();
        apply(serde_json::json!([passkey("aa", "Abe", 200, None, 99)]))
            .await
            .unwrap();
        assert_eq!(held(&pool, key).await[0], s("aa", "Zed", 7, false));

        // Revocation moves one way.
        apply(serde_json::json!([passkey(
            "aa",
            "Zed",
            200,
            Some(300),
            99
        )]))
        .await
        .unwrap();
        apply(serde_json::json!([passkey("aa", "Zed", 400, None, 99)]))
            .await
            .unwrap();
        assert_eq!(held(&pool, key).await[0], s("aa", "Zed", 7, true));

        // A peer listing none, or predating 059, removes nothing.
        apply(serde_json::json!(null)).await.unwrap();
        assert_eq!(held(&pool, key).await.len(), 2);

        assert!(
            apply(serde_json::json!({"aa": 1})).await.is_err(),
            "a malformed list fails the event"
        );
        assert_eq!(
            outbox().await,
            announced,
            "what the applier writes is not announced back"
        );

        let mut cleanup = pool.begin_cross_tenant("test cleanup").await.unwrap();
        for sql in [
            "DELETE FROM shared.api_keys WHERE tenant_id = $1",
            "DELETE FROM system.tenants WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .execute(cleanup.conn())
                .await
                .unwrap();
        }
        cleanup.commit().await.unwrap();
    }
}
