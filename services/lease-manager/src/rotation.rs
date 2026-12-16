//! Automated secret rotation sweep for the lease-manager service.
//!
//! Two background loops:
//!
//! 1. **Rotation sweep** (default every 60 s) — queries
//!    `shared.secrets` for `ROTATION_REQUIRED` secrets whose
//!    `next_rotation_at <= now()` and for each due secret either:
//!    - dispatches a webhook notification (when `webhook_url` is set), or
//!    - performs a full PostgreSQL dynamic credential rotation through the
//!      two-phase `vault_initiate_rotation` / `vault_confirm_rotation`
//!      protocol (for `secret_type = 'ROTATION_REQUIRED'` secrets that also
//!      have a `pg_rotation_db_url` entry in `secret_metadata`).
//!
//! 2. **Deprecated version cleanup** (default every 3600 s) — calls
//!    `shared.vault_revoke_deprecated_versions()` to zero out ciphertext of
//!    old versions whose grace period has expired.
//!
//! Both loops run only on the cluster leader when a `LeaderElector` is provided.
//!
//! # Environment variables
//!
//! | Variable | Default | Description |
//! |---|---|---|
//! | `ROTATION_SWEEP_INTERVAL_SECS` | 60 | Rotation sweep cadence (seconds) |
//! | `VERSION_CLEANUP_INTERVAL_SECS` | 3600 | Deprecated-version cleanup cadence (seconds) |
//! | `ROTATION_WEBHOOK_TIMEOUT_SECS` | 10 | Per-attempt HTTP POST timeout for webhooks |
//! | `ROTATION_WEBHOOK_MAX_RETRIES` | 3 | Maximum webhook delivery attempts |
//! | `ROTATION_RENOTIFY_SECS` | 86400 | Remind again after this long if nothing was rotated (sweep interval .. 10 years) |

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde::Serialize;
use sqlx::PgPool;
use tracing::{debug, error, info, warn};
use wslvault_cluster::leader::LeaderElector;
use wslvault_core::webhook::{check_webhook_url, is_public};
use wslvault_storage::tenant_scope::ScopedTx;

use crate::rotation_metrics::{
    ROTATIONS_TRIGGERED_TOTAL, ROTATION_SWEEP_RUNS_TOTAL, VERSIONS_REVOKED_TOTAL,
    WEBHOOKS_DISPATCHED_TOTAL,
};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Runtime configuration read once from environment variables at service start.
#[derive(Debug, Clone)]
pub struct RotationConfig {
    /// How often the rotation sweep runs (seconds).
    pub sweep_interval_secs: u64,
    /// How often the deprecated-version cleanup runs (seconds).
    pub cleanup_interval_secs: u64,
    /// HTTP POST timeout per webhook delivery attempt (seconds).
    pub webhook_timeout_secs: u64,
    /// Maximum webhook delivery attempts per secret per sweep cycle.
    pub webhook_max_retries: u32,
    /// Remind again after this long while a due secret is still not rotated
    /// (seconds), within the sweep interval .. [`MAX_RENOTIFY_SECS`].
    pub renotify_secs: u64,
}

/// Ten years. Far above it `now() - interval` leaves the timestamp range and
/// every sweep fails.
pub const MAX_RENOTIFY_SECS: u64 = 10 * 365 * 86400;

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            sweep_interval_secs: 60,
            cleanup_interval_secs: 3600,
            webhook_timeout_secs: 10,
            webhook_max_retries: 3,
            renotify_secs: 86400,
        }
    }
}

impl RotationConfig {
    /// Read configuration from environment variables, falling back to defaults.
    pub fn from_env() -> Self {
        fn parse_env(name: &str, default: u64) -> u64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        }

        // Below the sweep interval every sweep (or every other) reminds again.
        let sweep_interval_secs = parse_env("ROTATION_SWEEP_INTERVAL_SECS", 60);
        let wanted = parse_env("ROTATION_RENOTIFY_SECS", 86400);
        let renotify_secs = wanted.max(sweep_interval_secs).min(MAX_RENOTIFY_SECS);
        if renotify_secs != wanted {
            warn!(
                wanted,
                renotify_secs,
                "ROTATION_RENOTIFY_SECS is outside sweep interval .. 10 years: clamped"
            );
        }

        Self {
            sweep_interval_secs,
            cleanup_interval_secs: parse_env("VERSION_CLEANUP_INTERVAL_SECS", 3600),
            webhook_timeout_secs: parse_env("ROTATION_WEBHOOK_TIMEOUT_SECS", 10),
            webhook_max_retries: parse_env("ROTATION_WEBHOOK_MAX_RETRIES", 3) as u32,
            renotify_secs,
        }
    }
}

// ---------------------------------------------------------------------------
// DB row type
// ---------------------------------------------------------------------------

/// A row returned by the rotation-due query.
// `rotation_interval_seconds` is selected for future automated PG rotation;
// suppress dead-code lint until that path is wired.
#[allow(dead_code)]
#[derive(Debug, sqlx::FromRow)]
struct DueSecret {
    id: uuid::Uuid,
    path: String,
    tenant_id: uuid::Uuid,
    secret_type: String,
    webhook_url: Option<String>,
    rotation_interval_seconds: Option<i32>,
}

// ---------------------------------------------------------------------------
// Webhook payload
// ---------------------------------------------------------------------------

/// JSON body posted to a secret's webhook URL when its rotation is due.
#[derive(Debug, Serialize)]
pub struct WebhookPayload {
    pub tenant_id: String,
    pub path: String,
    pub secret_type: String,
    pub rotation_due_at: String,
    pub triggered_at: String,
}

// ---------------------------------------------------------------------------
// Spawn helpers (public API)
// ---------------------------------------------------------------------------

/// Spawn both the rotation sweep and the deprecated-version cleanup loops.
///
/// Both tasks share the same `PgPool`; the `LeaderElector` prevents duplicate
/// work when multiple replicas run concurrently.
pub fn spawn_rotation_tasks(
    pool: PgPool,
    elector: Option<Arc<LeaderElector>>,
    config: RotationConfig,
) -> (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let sweep_handle = spawn_rotation_sweep(pool.clone(), elector.clone(), config.clone());
    let cleanup_handle = spawn_version_cleanup(pool, elector, config);
    (sweep_handle, cleanup_handle)
}

// ---------------------------------------------------------------------------
// Rotation sweep loop
// ---------------------------------------------------------------------------

fn spawn_rotation_sweep(
    pool: PgPool,
    elector: Option<Arc<LeaderElector>>,
    config: RotationConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        info!(
            interval_seconds = config.sweep_interval_secs,
            "rotation sweep task started"
        );

        // Build an HTTP client once; reuse across iterations.
        let http_client = match webhook_client(Duration::from_secs(config.webhook_timeout_secs)) {
            Ok(c) => c,
            Err(e) => {
                error!(error = %e, "failed to build reqwest client; rotation sweep disabled");
                return;
            }
        };

        let mut interval = tokio::time::interval(Duration::from_secs(config.sweep_interval_secs));

        loop {
            interval.tick().await;

            // Only the leader performs rotation sweeps to avoid duplicate work.
            if let Some(ref elector) = elector {
                if !elector.is_leader() {
                    debug!("rotation sweep skipped: not the leader");
                    continue;
                }
            }

            run_rotation_sweep(&pool, &http_client, &config).await;
        }
    })
}

/// Sweep query for secrets due for a rotation reminder (migration 050).
///
/// Liveness is not filtered here: `shared.secrets` has no row-level state
/// column (per-version liveness lives on `shared.secret_versions.status`).
/// `rotation_status` is not read either: initiate, confirm and settle own it.
///
/// A deleted tenant's secrets are not reminded. A live rotation means the app
/// is acting on the reminder. An expired one does
/// not hold the reminder back: the app's next initiate settles it. Otherwise a
/// due secret is reminded if it never was, if it was last reminded before
/// `next_rotation_at` (a confirm moved it), or longer ago than `$1` seconds.
const DUE_SECRETS_QUERY: &str = r#"
        SELECT
            s.id,
            s.path,
            s.tenant_id,
            s.secret_type,
            s.webhook_url,
            s.rotation_interval_seconds
        FROM shared.secrets s
        WHERE s.secret_type = 'ROTATION_REQUIRED'
          AND s.next_rotation_at <= now()
          AND EXISTS (
              SELECT 1 FROM system.tenants t
              WHERE t.id = s.tenant_id AND t.deleted_at IS NULL)
          AND NOT EXISTS (
              SELECT 1 FROM shared.secret_rotations r
              WHERE r.secret_id = s.id
                AND r.status = 'pending_activation'
                AND r.expires_at > now())
          AND (s.rotation_notified_at IS NULL
               OR s.rotation_notified_at < s.next_rotation_at
               OR s.rotation_notified_at < now() - make_interval(secs => $1))
"#;

/// Secrets due for a reminder, across every tenant.
///
/// The sweep looks across every tenant by design: it is a scheduler, not a
/// request, so there is no caller whose tenant it could inherit. Under
/// row-level security an unscoped read would return nothing at all and the
/// sweep would silently stop reminding anyone, so the bypass is stated.
///
/// Scoped tightly to the query: the caller then makes outbound webhook calls,
/// and holding a transaction open across network I/O would pin a pooled
/// connection for the length of a remote timeout.
async fn fetch_due_secrets(pool: &PgPool, renotify_secs: u64) -> anyhow::Result<Vec<DueSecret>> {
    let mut scope = ScopedTx::cross_tenant(pool, "rotation sweep: scans all tenants").await?;
    let rows = sqlx::query_as::<_, DueSecret>(DUE_SECRETS_QUERY)
        .bind(renotify_secs as f64)
        .fetch_all(scope.conn())
        .await?;
    scope.commit().await?;
    Ok(rows)
}

/// Record that a secret's reminder was delivered, in its own short
/// cross-tenant scope.
///
/// Cross-tenant for the same reason the sweep query is: this runs on a timer,
/// not on behalf of a tenant. Kept as its own transaction so the webhook call
/// that precedes it never happens with a transaction open. It leaves
/// `rotation_status` and `updated_at` alone (046 moves `updated_at` only with
/// `current_version`, and replication orders secrets by it).
async fn mark_notified(pool: &PgPool, secret_id: uuid::Uuid) -> anyhow::Result<()> {
    let mut scope = ScopedTx::cross_tenant(pool, "rotation sweep: record reminder").await?;
    let updated =
        sqlx::query("UPDATE shared.secrets SET rotation_notified_at = now() WHERE id = $1")
            .bind(secret_id)
            .execute(scope.conn())
            .await?
            .rows_affected();
    // Secrets are never hard-deleted: no row means a scope that cannot see it,
    // and the reminder would repeat every sweep.
    anyhow::ensure!(
        updated == 1,
        "recording the reminder updated {updated} rows, not 1"
    );
    scope.commit().await?;
    Ok(())
}

/// Execute one rotation sweep cycle: query due secrets and dispatch notifications
/// or perform automatic rotation.
async fn run_rotation_sweep(pool: &PgPool, http_client: &reqwest::Client, config: &RotationConfig) {
    let due_secrets = match fetch_due_secrets(pool, config.renotify_secs).await {
        Ok(v) => v,
        Err(e) => {
            error!(error = %e, "rotation sweep query failed");
            ROTATION_SWEEP_RUNS_TOTAL
                .with_label_values(&["error"])
                .inc();
            return;
        }
    };
    // An unrecorded reminder is sent again on the next sweep: count the run
    // as an error so it shows beyond the log.
    let mut run_result = "success";

    let count = due_secrets.len();
    if count > 0 {
        info!(
            due_count = count,
            "rotation sweep found secrets due for rotation"
        );
    } else {
        debug!("rotation sweep: no secrets due for rotation this cycle");
    }

    for secret in due_secrets {
        let secret_type = secret.secret_type.clone();

        // When a webhook URL is present, send a notification and let the
        // calling application drive the two-phase rotation protocol.
        if let Some(ref url) = secret.webhook_url {
            let payload = WebhookPayload {
                tenant_id: secret.tenant_id.to_string(),
                path: secret.path.clone(),
                secret_type: secret_type.clone(),
                // next_rotation_at is <= now by definition; record current time
                // as the actual trigger timestamp.
                rotation_due_at: Utc::now().to_rfc3339(),
                triggered_at: Utc::now().to_rfc3339(),
            };

            let dispatched =
                dispatch_webhook_with_retry(http_client, url, &payload, config.webhook_max_retries)
                    .await;

            if dispatched {
                // Record the reminder so the next sweep does not send it again.
                // The calling app will POST to /v1/secret/rotate to initiate
                // the two-phase protocol.
                if let Err(e) = mark_notified(pool, secret.id).await {
                    error!(
                        secret_id = %secret.id,
                        error = %e,
                        "failed to record rotation reminder after webhook dispatch"
                    );
                    run_result = "error";
                }
                WEBHOOKS_DISPATCHED_TOTAL
                    .with_label_values(&["success"])
                    .inc();
                ROTATIONS_TRIGGERED_TOTAL
                    .with_label_values(&[secret_type.as_str(), "success"])
                    .inc();
            } else {
                WEBHOOKS_DISPATCHED_TOTAL
                    .with_label_values(&["failure"])
                    .inc();
                ROTATIONS_TRIGGERED_TOTAL
                    .with_label_values(&[secret_type.as_str(), "error"])
                    .inc();
            }
        } else {
            // No webhook — automatic internal rotation is not implemented for
            // non-PostgreSQL secret types in this sweep.  Log and skip.
            // PostgreSQL dynamic-credential rotation via PostgresCredentialRotator
            // requires an admin DB URL stored per-secret which is not yet in the
            // schema; wire it when that column is added.
            debug!(
                secret_id = %secret.id,
                path = %secret.path,
                "no webhook_url configured; skipping automated rotation"
            );
            ROTATIONS_TRIGGERED_TOTAL
                .with_label_values(&[secret_type.as_str(), "error"])
                .inc();
        }
    }

    ROTATION_SWEEP_RUNS_TOTAL
        .with_label_values(&[run_result])
        .inc();
}

// ---------------------------------------------------------------------------
// Webhook delivery with retry + exponential back-off
// ---------------------------------------------------------------------------

/// The client webhooks are sent with. A tenant chooses the URL, and this
/// service sends from inside the cluster, so it reaches only public
/// addresses (see `wslvault_core::webhook`):
/// - every name is resolved by [`PublicOnly`], which refuses it if any of its
///   addresses is not public, and the connection goes to an address it
///   checked: a name that resolves elsewhere a moment later (DNS rebinding)
///   cannot move it;
/// - no redirects, which could lead anywhere;
/// - no proxy, which would resolve the name itself, unchecked.
///
/// A literal address never reaches the resolver: `dispatch_webhook_with_retry`
/// checks it first.
fn webhook_client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
        .build()
}

/// Resolves a name only to public addresses: one that has any other address
/// is refused outright.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let name = name.as_str().to_string();
        Box::pin(async move {
            // Port 0: the connection takes the URL's.
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            only_public(&name, &addrs)?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Refuse `name` if any address it resolves to is not public: a name that
/// mixes one in is not one a tenant's webhook should have.
fn only_public(name: &str, addrs: &[SocketAddr]) -> Result<(), String> {
    match addrs.iter().find(|a| !is_public(a.ip())) {
        Some(bad) => Err(format!(
            "{name} resolves to {}, which is not a public address",
            bad.ip()
        )),
        None => Ok(()),
    }
}

/// POST `payload` to `url` with up to `max_retries` attempts.
///
/// Uses exponential back-off: 1 s → 2 s → 4 s … (capped internally by the
/// client timeout on each attempt). Returns `true` if any attempt succeeded.
///
/// A URL that is not https, carries a user name or password, or names an
/// address that is not public is refused without a call: it was set before
/// secret-engine checked it, or by hand.
async fn dispatch_webhook_with_retry(
    client: &reqwest::Client,
    url: &str,
    payload: &WebhookPayload,
    max_retries: u32,
) -> bool {
    if let Err(reason) = check_webhook_url(url) {
        warn!(url, reason, "refusing to send a rotation webhook");
        return false;
    }
    let mut delay_secs: u64 = 1;

    for attempt in 1..=max_retries.max(1) {
        match client.post(url).json(payload).send().await {
            Ok(resp) if resp.status().is_success() => {
                info!(
                    url = url,
                    attempt = attempt,
                    status = resp.status().as_u16(),
                    "webhook delivered successfully"
                );
                return true;
            }
            Ok(resp) => {
                warn!(
                    url = url,
                    attempt = attempt,
                    status = resp.status().as_u16(),
                    "webhook returned non-success status"
                );
            }
            Err(e) => {
                warn!(url = url, attempt = attempt, error = %e, "webhook delivery failed");
            }
        }

        if attempt < max_retries.max(1) {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            delay_secs = (delay_secs * 2).min(30);
        }
    }

    error!(
        url = url,
        max_retries = max_retries,
        "webhook delivery exhausted all retries"
    );
    false
}

// ---------------------------------------------------------------------------
// Deprecated version cleanup loop
// ---------------------------------------------------------------------------

fn spawn_version_cleanup(
    pool: PgPool,
    elector: Option<Arc<LeaderElector>>,
    config: RotationConfig,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        info!(
            interval_seconds = config.cleanup_interval_secs,
            "deprecated version cleanup task started"
        );

        let mut interval = tokio::time::interval(Duration::from_secs(config.cleanup_interval_secs));

        loop {
            interval.tick().await;

            // Only the leader runs cleanup.
            if let Some(ref elector) = elector {
                if !elector.is_leader() {
                    debug!("version cleanup sweep skipped: not the leader");
                    continue;
                }
            }

            run_version_cleanup(&pool).await;
        }
    })
}

/// Execute one deprecated-version cleanup cycle.
///
/// Calls `shared.vault_revoke_deprecated_versions()` with the default batch
/// size (100). The function returns the UUIDs of rotation records that were
/// completed; we count them for metrics and audit logging.
async fn run_version_cleanup(pool: &PgPool) {
    // Cross-tenant: the cleanup sweeps deprecated versions for every tenant on a
    // timer. shared.vault_revoke_deprecated_versions is SECURITY INVOKER, so it
    // runs under the caller's RLS context and would find nothing without this.
    let mut cleanup_scope =
        match ScopedTx::cross_tenant(pool, "version cleanup: sweeps all tenants").await {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "version cleanup could not open a cross-tenant scope");
                return;
            }
        };

    // vault_revoke_deprecated_versions returns SETOF UUID (the rotation record IDs
    // that were transitioned to 'completed').
    let result: Result<Vec<uuid::Uuid>, sqlx::Error> =
        sqlx::query_scalar("SELECT shared.vault_revoke_deprecated_versions(100)")
            .fetch_all(cleanup_scope.conn())
            .await;

    if let Err(e) = cleanup_scope.commit().await {
        error!(error = %e, "version cleanup commit failed");
        return;
    }

    match result {
        Ok(ids) => {
            let revoked_count = ids.len() as i64;
            if revoked_count > 0 {
                info!(
                    revoked_count,
                    "deprecated version cleanup: revoked old secret versions"
                );
            } else {
                debug!("deprecated version cleanup: no versions to revoke this cycle");
            }
            VERSIONS_REVOKED_TOTAL.inc_by(revoked_count as u64);
        }
        Err(e) => {
            error!(error = %e, "deprecated version cleanup query failed");
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    // -------------------------------------------------------------------------
    // 1. Which secrets the sweep reminds (migration 050)
    //
    //    Run against Postgres; skipped when DATABASE_URL is unset. Each test
    //    makes its own tenant, so they ignore every other row. Setup runs in
    //    cross-tenant scopes, so they pass as the RLS-bound app role too.
    // -------------------------------------------------------------------------

    async fn test_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        Some(
            PgPool::connect(&url)
                .await
                .expect("DATABASE_URL is set but the database is unreachable"),
        )
    }

    async fn new_tenant(pool: &PgPool) -> uuid::Uuid {
        let tenant = uuid::Uuid::now_v7();
        let mut scope = ScopedTx::cross_tenant(pool, "test").await.unwrap();
        sqlx::query(
            "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
             VALUES ($1, $2, 'rotation sweep test', 'shared', 'test')",
        )
        .bind(tenant)
        .bind(format!("rotation-sweep-{tenant}"))
        .execute(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        tenant
    }

    /// A secret of `tenant` at `path`. `due` and `notified` are seconds from
    /// now (negative: in the past); `rotation`, when set, adds a rotation in
    /// that status expiring that many seconds from now.
    async fn new_secret(
        pool: &PgPool,
        tenant: uuid::Uuid,
        path: &str,
        secret_type: &str,
        status: &str,
        due: Option<f64>,
        notified: Option<f64>,
        rotation: Option<(&str, f64)>,
    ) -> uuid::Uuid {
        let id = uuid::Uuid::now_v7();
        let mut scope = ScopedTx::cross_tenant(pool, "test").await.unwrap();
        sqlx::query(
            "INSERT INTO shared.secrets
                 (id, tenant_id, path, engine, secret_type, rotation_status, updated_at,
                  next_rotation_at, rotation_notified_at)
             VALUES ($1, $2, $3, 'kv_v2', $4, $5, '2026-01-01T00:00:00Z',
                     now() + make_interval(secs => $6), now() + make_interval(secs => $7))",
        )
        .bind(id)
        .bind(tenant)
        .bind(path)
        .bind(secret_type)
        .bind(status)
        .bind(due)
        .bind(notified)
        .execute(scope.conn())
        .await
        .unwrap();
        if let Some((rotation_status, expires)) = rotation {
            sqlx::query(
                "INSERT INTO shared.secret_rotations
                     (secret_id, tenant_id, path, old_version, new_version, initiated_by,
                      status, expires_at)
                 VALUES ($1, $2, $3, 1, 2, 'test', $4, now() + make_interval(secs => $5))",
            )
            .bind(id)
            .bind(tenant)
            .bind(path)
            .bind(rotation_status)
            .bind(expires)
            .execute(scope.conn())
            .await
            .unwrap();
        }
        scope.commit().await.unwrap();
        id
    }

    /// Paths of `tenant`'s secrets the sweep would remind now.
    async fn due_paths(pool: &PgPool, tenant: uuid::Uuid, renotify_secs: u64) -> Vec<String> {
        let mut paths: Vec<String> = fetch_due_secrets(pool, renotify_secs)
            .await
            .unwrap()
            .into_iter()
            .filter(|s| s.tenant_id == tenant)
            .map(|s| s.path)
            .collect();
        paths.sort();
        paths
    }

    /// A due secret is reminded until a rotation is under way, and again once
    /// a confirm has moved next_rotation_at or the renotify interval has
    /// passed. rotation_status plays no part. A deleted tenant's secrets are
    /// not reminded.
    #[tokio::test]
    async fn the_sweep_reminds_until_a_rotation_is_under_way() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let tenant = new_tenant(&pool).await;
        const H: f64 = 3600.0;
        const REQ: &str = "ROTATION_REQUIRED";
        const LIVE: Option<(&str, f64)> = Some(("pending_activation", H));
        const EXPIRED: Option<(&str, f64)> = Some(("pending_activation", -60.0));
        // Its window is still open, but it is over.
        const CONFIRMED: Option<(&str, f64)> = Some(("confirmed", H));
        // path, type, rotation_status, due, notified, rotation, reminded
        #[rustfmt::skip]
        let cases = [
            ("never-reminded", REQ, "none", Some(-H), None, None, true),
            // The old sweep's mark, which 050 resets only without a rotation.
            ("marked-by-old-sweep", REQ, "pending", Some(-H), None, None, true),
            ("reminded-since-due", REQ, "none", Some(-H), Some(-600.0), None, false),
            // A confirm moved next_rotation_at past the last reminder.
            ("confirmed-since", REQ, "confirmed", Some(-60.0), Some(-600.0), None, true),
            // Nothing happened for longer than the renotify interval.
            ("reminded-long-ago", REQ, "none", Some(-24.0 * H), Some(-2.0 * H), None, true),
            ("live-rotation", REQ, "pending", Some(-H), None, LIVE, false),
            ("expired-rotation", REQ, "pending", Some(-H), None, EXPIRED, true),
            ("confirmed-rotation", REQ, "confirmed", Some(-H), None, CONFIRMED, true),
            ("not-rotation-required", "STALE_TTL", "none", Some(-H), None, None, false),
            ("not-yet-due", REQ, "none", Some(H), None, None, false),
            ("no-schedule", REQ, "none", None, None, None, false),
        ];
        for (path, kind, status, due, notified, rotation, _) in cases {
            new_secret(&pool, tenant, path, kind, status, due, notified, rotation).await;
        }
        let mut expected: Vec<String> = cases
            .iter()
            .filter(|c| c.6)
            .map(|c| c.0.to_string())
            .collect();
        expected.sort();
        assert_eq!(due_paths(&pool, tenant, H as u64).await, expected);
        // The longest renotify interval is still a valid timestamp offset.
        fetch_due_secrets(&pool, MAX_RENOTIFY_SECS).await.unwrap();

        let gone = new_tenant(&pool).await;
        new_secret(&pool, gone, "app/db", REQ, "none", Some(-H), None, None).await;
        assert_eq!(due_paths(&pool, gone, H as u64).await, ["app/db"]);
        let mut scope = ScopedTx::cross_tenant(&pool, "test").await.unwrap();
        sqlx::query("UPDATE system.tenants SET deleted_at = now() WHERE id = $1")
            .bind(gone)
            .execute(scope.conn())
            .await
            .unwrap();
        scope.commit().await.unwrap();
        assert!(due_paths(&pool, gone, H as u64).await.is_empty());
    }

    /// Recording a reminder stops the next sweep from sending it again, and
    /// leaves rotation_status and updated_at (replication's order) alone.
    /// Recording one for a secret it cannot find is an error.
    #[tokio::test]
    async fn a_recorded_reminder_is_not_sent_again() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let tenant = new_tenant(&pool).await;
        let id = new_secret(
            &pool,
            tenant,
            "app/db",
            "ROTATION_REQUIRED",
            "confirmed",
            Some(-60.0),
            None,
            None,
        )
        .await;
        async fn state(pool: &PgPool, id: uuid::Uuid) -> (String, String, bool) {
            let mut scope = ScopedTx::cross_tenant(pool, "test").await.unwrap();
            let row = sqlx::query_as(
                "SELECT updated_at::text, rotation_status, rotation_notified_at IS NOT NULL
                 FROM shared.secrets WHERE id = $1",
            )
            .bind(id)
            .fetch_one(scope.conn())
            .await
            .unwrap();
            scope.commit().await.unwrap();
            row
        }
        let (updated_at, status, notified) = state(&pool, id).await;
        assert!(!notified);
        assert_eq!(due_paths(&pool, tenant, 3600).await, ["app/db"]);

        mark_notified(&pool, id).await.unwrap();

        assert_eq!(state(&pool, id).await, (updated_at, status, true));
        assert!(due_paths(&pool, tenant, 3600).await.is_empty());
        assert!(mark_notified(&pool, uuid::Uuid::now_v7()).await.is_err());
    }

    // -------------------------------------------------------------------------
    // 2. Webhook payload construction
    //
    //    Verify that the payload serialises all required fields.
    // -------------------------------------------------------------------------
    #[test]
    fn test_webhook_payload_construction() {
        let now = Utc::now();
        let payload = WebhookPayload {
            tenant_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            path: "prod/db/password".to_string(),
            secret_type: "ROTATION_REQUIRED".to_string(),
            rotation_due_at: now.to_rfc3339(),
            triggered_at: now.to_rfc3339(),
        };

        let json = serde_json::to_value(&payload).expect("payload must be serialisable");

        assert_eq!(json["tenant_id"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(json["path"], "prod/db/password");
        assert_eq!(json["secret_type"], "ROTATION_REQUIRED");
        assert!(
            json["rotation_due_at"].is_string(),
            "rotation_due_at must be a string"
        );
        assert!(
            json["triggered_at"].is_string(),
            "triggered_at must be a string"
        );
    }

    // Serialise the env-var tests so they don't interfere with each other
    // when cargo runs tests in parallel threads within the same process.
    static ENV_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn clear_rotation_env_vars() {
        std::env::remove_var("ROTATION_SWEEP_INTERVAL_SECS");
        std::env::remove_var("VERSION_CLEANUP_INTERVAL_SECS");
        std::env::remove_var("ROTATION_WEBHOOK_TIMEOUT_SECS");
        std::env::remove_var("ROTATION_WEBHOOK_MAX_RETRIES");
        std::env::remove_var("ROTATION_RENOTIFY_SECS");
    }

    // -------------------------------------------------------------------------
    // 3. RotationConfig reads defaults correctly
    // -------------------------------------------------------------------------
    #[test]
    fn test_rotation_config_defaults() {
        let _guard = ENV_TEST_MUTEX.lock().unwrap();
        clear_rotation_env_vars();

        let config = RotationConfig::from_env();
        assert_eq!(config.sweep_interval_secs, 60);
        assert_eq!(config.cleanup_interval_secs, 3600);
        assert_eq!(config.webhook_timeout_secs, 10);
        assert_eq!(config.webhook_max_retries, 3);
        assert_eq!(config.renotify_secs, 86400);
    }

    /// ROTATION_RENOTIFY_SECS is clamped to the sweep interval .. ten years.
    #[test]
    fn test_renotify_is_clamped() {
        let _guard = ENV_TEST_MUTEX.lock().unwrap();
        clear_rotation_env_vars();
        std::env::set_var("ROTATION_SWEEP_INTERVAL_SECS", "120");
        let renotify = |secs: &str| {
            std::env::set_var("ROTATION_RENOTIFY_SECS", secs);
            RotationConfig::from_env().renotify_secs
        };
        let got = ["0", "119", "120", "315360000", "315360001", "200000000000"].map(renotify);
        clear_rotation_env_vars();
        assert_eq!(MAX_RENOTIFY_SECS, 315_360_000);
        assert_eq!(got, [120, 120, 120, 315_360_000, 315_360_000, 315_360_000]);
    }

    // -------------------------------------------------------------------------
    // 4. RotationConfig reads overrides from environment
    // -------------------------------------------------------------------------
    #[test]
    fn test_rotation_config_from_env_overrides() {
        let _guard = ENV_TEST_MUTEX.lock().unwrap();
        clear_rotation_env_vars();

        std::env::set_var("ROTATION_SWEEP_INTERVAL_SECS", "120");
        std::env::set_var("VERSION_CLEANUP_INTERVAL_SECS", "7200");
        std::env::set_var("ROTATION_WEBHOOK_TIMEOUT_SECS", "5");
        std::env::set_var("ROTATION_WEBHOOK_MAX_RETRIES", "5");
        std::env::set_var("ROTATION_RENOTIFY_SECS", "600");

        let config = RotationConfig::from_env();

        clear_rotation_env_vars();

        assert_eq!(config.sweep_interval_secs, 120);
        assert_eq!(config.cleanup_interval_secs, 7200);
        assert_eq!(config.webhook_timeout_secs, 5);
        assert_eq!(config.webhook_max_retries, 5);
        assert_eq!(config.renotify_secs, 600);
    }

    // -------------------------------------------------------------------------
    // 5. dispatch_webhook_with_retry max_retries edge case
    //
    //    Ensure max_retries = 0 is treated as 1 attempt (never panic, no divide
    //    by zero or infinite loop).
    // -------------------------------------------------------------------------
    #[tokio::test]
    async fn test_dispatch_webhook_max_retries_zero_treated_as_one() {
        // Point at a port that should refuse connections quickly.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();

        let payload = WebhookPayload {
            tenant_id: "test".to_string(),
            path: "test/path".to_string(),
            secret_type: "ROTATION_REQUIRED".to_string(),
            rotation_due_at: Utc::now().to_rfc3339(),
            triggered_at: Utc::now().to_rfc3339(),
        };

        // max_retries = 0 → treated as 1 attempt via .max(1); must not hang.
        // An https URL, which passes the URL check: the attempt fails on the
        // address, as a plain client's would on the refused connection.
        let result =
            dispatch_webhook_with_retry(&client, "https://localhost:19999", &payload, 0).await;
        assert!(!result, "expected false when all delivery attempts fail");
    }

    /// A webhook never reaches an address that is not public: not one named
    /// literally, nor a name that resolves to one (localhost), nor over plain
    /// http. A server listening there gets no connection.
    #[tokio::test]
    async fn a_webhook_reaches_only_public_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = webhook_client(Duration::from_secs(2)).unwrap();
        let payload = WebhookPayload {
            tenant_id: "test".to_string(),
            path: "test/path".to_string(),
            secret_type: "ROTATION_REQUIRED".to_string(),
            rotation_due_at: Utc::now().to_rfc3339(),
            triggered_at: Utc::now().to_rfc3339(),
        };
        for url in [
            format!("https://127.0.0.1:{port}/hook"),
            format!("https://localhost:{port}/hook"),
            format!("http://127.0.0.1:{port}/hook"),
        ] {
            assert!(
                !dispatch_webhook_with_retry(&client, &url, &payload, 1).await,
                "{url}"
            );
        }
        let connected = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(connected.is_err(), "a webhook connected to 127.0.0.1");

        let refused = reqwest::dns::Resolve::resolve(&PublicOnly, "localhost".parse().unwrap())
            .await
            .err()
            .expect("localhost must not resolve");
        assert!(
            refused.to_string().contains("not a public address"),
            "{refused}"
        );
    }

    /// One address that is not public refuses the name, whatever else it has.
    #[test]
    fn a_name_with_any_private_address_is_refused() {
        let addrs = |ips: &[&str]| -> Vec<SocketAddr> {
            ips.iter()
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0))
                .collect()
        };
        assert!(only_public("a", &addrs(&["8.8.8.8", "2606:4700::1111"])).is_ok());
        for mixed in [
            ["8.8.8.8", "127.0.0.1"],
            ["10.0.0.1", "8.8.8.8"],
            ["8.8.8.8", "fd00:ec2::254"],
        ] {
            assert!(only_public("a", &addrs(&mixed)).is_err(), "{mixed:?}");
        }
    }
}
