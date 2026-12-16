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
//! A sweep can outlast a leadership change, so it asks again before each
//! reminder and leaves the rest to the new leader. Reminders are still
//! at-least-once: one already in flight is not recalled, and the elector's
//! flag can lag a lost lock by up to one heartbeat.
//!
//! # Environment variables
//!
//! | Variable | Default | Description |
//! |---|---|---|
//! | `ROTATION_SWEEP_INTERVAL_SECS` | 60 | Rotation sweep cadence (seconds) |
//! | `VERSION_CLEANUP_INTERVAL_SECS` | 3600 | Deprecated-version cleanup cadence (seconds) |
//! | `ROTATION_WEBHOOK_TIMEOUT_SECS` | 10 | HTTP POST timeout for a webhook (it gets 3 s to connect) |
//! | `ROTATION_RENOTIFY_SECS` | 86400 | Remind again after this long if nothing was rotated (sweep interval .. 10 years) |
//!
//! A webhook is tried once per sweep. One that fails is tried again after
//! twice the sweep interval, then four times, and so on, up to
//! `ROTATION_RENOTIFY_SECS` (053). A sweep sends at most
//! [`PER_TENANT_PER_SWEEP`] reminders per tenant, every tenant's first before
//! anyone's second, [`WEBHOOK_CONCURRENCY`] at a time: a tenant whose webhooks
//! hang delays the others by about one timeout per round, not one per webhook.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::StreamExt;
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
    /// HTTP POST timeout per webhook (seconds).
    pub webhook_timeout_secs: u64,
    /// Remind again after this long while a due secret is still not rotated
    /// (seconds), within the sweep interval .. [`MAX_RENOTIFY_SECS`].
    pub renotify_secs: u64,
}

/// Ten years. Far above it `now() - interval` leaves the timestamp range and
/// every sweep fails.
pub const MAX_RENOTIFY_SECS: u64 = 10 * 365 * 86400;

/// Reminders a sweep sends at most per tenant. The rest wait for the next.
pub const PER_TENANT_PER_SWEEP: i64 = 10;

/// Webhooks a sweep has in flight at once.
pub const WEBHOOK_CONCURRENCY: usize = 16;

/// How long a webhook may take to connect, within its timeout.
const WEBHOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            sweep_interval_secs: 60,
            cleanup_interval_secs: 3600,
            webhook_timeout_secs: 10,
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
        let timeout = Duration::from_secs(config.webhook_timeout_secs);
        let http_client = match webhook_client(timeout).build() {
            Ok(c) => c,
            Err(e) => {
                error!(error = %e, "failed to build reqwest client; rotation sweep disabled");
                return;
            }
        };

        let mut interval = tokio::time::interval(Duration::from_secs(config.sweep_interval_secs));
        // Only the leader sweeps, to avoid duplicate reminders.
        let leading = || elector.as_ref().is_none_or(|e| e.is_leader());

        loop {
            interval.tick().await;

            if !leading() {
                debug!("rotation sweep skipped: not the leader");
                continue;
            }

            run_rotation_sweep(&pool, &http_client, &config, &leading).await;
        }
    })
}

/// Sweep query for secrets due for a rotation reminder (migrations 050, 053).
///
/// A deleted tenant's secrets are not reminded, nor a secret whose every
/// version is deleted or destroyed (a soft-deleted secret: `shared.secrets`
/// has no state of its own). A live rotation means the app is acting on the
/// reminder. An expired one does not hold the reminder back: the app's next
/// initiate settles it. `rotation_status` is not read: initiate, confirm and
/// settle own it. Otherwise a due secret is reminded if it never was, if it
/// was last reminded before `next_rotation_at` (a confirm moved it), or
/// longer ago than `$1` seconds.
///
/// A secret whose last reminder failed waits `$2` (the sweep interval) times
/// 2^failures, at most `$1`. Each tenant gets at most `$3` secrets, ranked
/// soonest due first (any without a webhook last), and the rows come rank by
/// rank: every tenant's first before anyone's second.
const DUE_SECRETS_QUERY: &str = r#"
        SELECT id, path, tenant_id, secret_type, webhook_url, rotation_interval_seconds
        FROM (
            SELECT
                s.id,
                s.path,
                s.tenant_id,
                s.secret_type,
                s.webhook_url,
                s.rotation_interval_seconds,
                s.next_rotation_at,
                row_number() OVER (
                    PARTITION BY s.tenant_id
                    ORDER BY s.webhook_url IS NULL, s.next_rotation_at, s.id) AS rank
            FROM shared.secrets s
            WHERE s.secret_type = 'ROTATION_REQUIRED'
              AND s.next_rotation_at <= now()
              AND EXISTS (
                  SELECT 1 FROM system.tenants t
                  WHERE t.id = s.tenant_id AND t.deleted_at IS NULL)
              AND EXISTS (
                  SELECT 1 FROM shared.secret_versions v
                  WHERE v.secret_id = s.id
                    AND v.deleted_at IS NULL
                    AND NOT v.destroyed
                    AND v.status <> 'pending')
              AND NOT EXISTS (
                  SELECT 1 FROM shared.secret_rotations r
                  WHERE r.secret_id = s.id
                    AND r.status = 'pending_activation'
                    AND r.expires_at > now())
              AND (s.rotation_notified_at IS NULL
                   OR s.rotation_notified_at < s.next_rotation_at
                   OR s.rotation_notified_at < now() - make_interval(secs => $1))
              AND (s.rotation_failed_at IS NULL
                   OR s.rotation_failed_at < now() - make_interval(secs =>
                          LEAST($1, $2 * power(2, LEAST(s.rotation_failures, 40)))))
        ) due
        WHERE rank <= $3
        ORDER BY rank, next_rotation_at, id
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
async fn fetch_due_secrets(
    pool: &PgPool,
    config: &RotationConfig,
) -> anyhow::Result<Vec<DueSecret>> {
    let mut scope = ScopedTx::cross_tenant(pool, "rotation sweep: scans all tenants").await?;
    let rows = sqlx::query_as::<_, DueSecret>(DUE_SECRETS_QUERY)
        .bind(config.renotify_secs as f64)
        .bind(config.sweep_interval_secs as f64)
        .bind(PER_TENANT_PER_SWEEP)
        .fetch_all(scope.conn())
        .await?;
    scope.commit().await?;
    Ok(rows)
}

/// Record how a secret's reminder went, in its own short cross-tenant scope:
/// delivered, so the next sweep does not send it again, or failed, which
/// backs the next try off (053).
///
/// Cross-tenant for the same reason the sweep query is: this runs on a timer,
/// not on behalf of a tenant. Kept as its own transaction so the webhook call
/// that precedes it never happens with a transaction open. It leaves
/// `rotation_status` and `updated_at` alone (046 moves `updated_at` only with
/// `current_version`, and replication orders secrets by it).
async fn record_reminder(
    pool: &PgPool,
    secret_id: uuid::Uuid,
    delivered: bool,
) -> anyhow::Result<()> {
    let update = if delivered {
        "UPDATE shared.secrets
         SET rotation_notified_at = now(), rotation_failures = 0, rotation_failed_at = NULL
         WHERE id = $1"
    } else {
        "UPDATE shared.secrets
         SET rotation_failures = rotation_failures + 1, rotation_failed_at = now()
         WHERE id = $1"
    };
    let mut scope = ScopedTx::cross_tenant(pool, "rotation sweep: record reminder").await?;
    let updated = sqlx::query(update)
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

/// Execute one rotation sweep cycle: query due secrets and send their
/// reminders, [`WEBHOOK_CONCURRENCY`] at a time, while `leading` holds.
async fn run_rotation_sweep(
    pool: &PgPool,
    http_client: &reqwest::Client,
    config: &RotationConfig,
    leading: &(impl Fn() -> bool + Sync),
) {
    let due_secrets = match fetch_due_secrets(pool, config).await {
        Ok(v) => v,
        Err(e) => {
            error!(error = %e, "rotation sweep query failed");
            ROTATION_SWEEP_RUNS_TOTAL
                .with_label_values(&["error"])
                .inc();
            return;
        }
    };

    let count = due_secrets.len();
    if count > 0 {
        info!(
            due_count = count,
            "rotation sweep found secrets due for rotation"
        );
    } else {
        debug!("rotation sweep: no secrets due for rotation this cycle");
    }

    // An unrecorded outcome repeats the reminder, or its failure's backoff,
    // on the next sweep: count the run as an error so it shows beyond the log.
    let recorded = remind_all(pool, http_client, due_secrets, leading).await;

    ROTATION_SWEEP_RUNS_TOTAL
        .with_label_values(&[if recorded { "success" } else { "error" }])
        .inc();
}

/// Send `due`'s reminders, [`WEBHOOK_CONCURRENCY`] at a time. False if an
/// outcome could not be recorded.
async fn remind_all(
    pool: &PgPool,
    client: &reqwest::Client,
    due: Vec<DueSecret>,
    leading: &(impl Fn() -> bool + Sync),
) -> bool {
    futures::stream::iter(due)
        .map(|secret| remind(pool, client, secret, leading))
        .buffer_unordered(WEBHOOK_CONCURRENCY)
        .fold(true, |all, ok| async move { all && ok })
        .await
}

/// Send one secret's reminder and record how it went. False if that could
/// not be recorded.
///
/// Leadership is asked again first: a sweep can take ⌈due / 16⌉ timeouts,
/// longer than a heartbeat, and a new leader's sweep sends what this one has
/// not recorded. The flag is in memory, so asking costs nothing.
async fn remind(
    pool: &PgPool,
    client: &reqwest::Client,
    secret: DueSecret,
    leading: &(impl Fn() -> bool + Sync),
) -> bool {
    if !leading() {
        debug!(secret_id = %secret.id, "no longer the leader: reminder left to the new one");
        return true;
    }
    let secret_type = secret.secret_type.as_str();
    let Some(url) = secret.webhook_url.as_deref() else {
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
            .with_label_values(&[secret_type, "error"])
            .inc();
        return true;
    };

    // The app that gets it POSTs to /v1/secret/rotate to start the two-phase
    // protocol.
    let delivered = dispatch_webhook(client, &secret, url).await;
    WEBHOOKS_DISPATCHED_TOTAL
        .with_label_values(&[if delivered { "success" } else { "failure" }])
        .inc();
    ROTATIONS_TRIGGERED_TOTAL
        .with_label_values(&[secret_type, if delivered { "success" } else { "error" }])
        .inc();

    if let Err(e) = record_reminder(pool, secret.id, delivered).await {
        error!(
            secret_id = %secret.id,
            tenant_id = %secret.tenant_id,
            delivered,
            error = %e,
            "failed to record a rotation reminder's outcome"
        );
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Webhook delivery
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
/// A literal address never reaches the resolver: `dispatch_webhook` checks it
/// first.
fn webhook_client(timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(WEBHOOK_CONNECT_TIMEOUT.min(timeout))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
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

/// POST `secret`'s reminder to `url`, once: the sweep's backoff retries it.
/// Returns whether it was delivered.
///
/// A URL that is not https, carries a user name or password, or names an
/// address that is not public is refused without a call: it was set before
/// secret-engine checked it, or by hand.
///
/// Logs name the secret, its tenant and the URL's host, never the URL: its
/// path or query can be a credential (many webhook services work that way),
/// and one set by hand can carry a password. A failure logs its causes (see
/// [`causes`]).
async fn dispatch_webhook(client: &reqwest::Client, secret: &DueSecret, url: &str) -> bool {
    let (secret_id, tenant_id) = (secret.id, secret.tenant_id);
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    if let Err(reason) = check_webhook_url(url) {
        warn!(%secret_id, %tenant_id, host, reason, "refusing to send a rotation webhook");
        return false;
    }
    let payload = WebhookPayload {
        tenant_id: tenant_id.to_string(),
        path: secret.path.clone(),
        secret_type: secret.secret_type.clone(),
        // next_rotation_at is <= now by definition; record current time
        // as the actual trigger timestamp.
        rotation_due_at: Utc::now().to_rfc3339(),
        triggered_at: Utc::now().to_rfc3339(),
    };
    match client.post(url).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => {
            let status = resp.status().as_u16();
            info!(%secret_id, %tenant_id, host, status, "rotation webhook delivered");
            true
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            warn!(%secret_id, %tenant_id, host, status, "rotation webhook refused the reminder");
            false
        }
        Err(e) => {
            let error = causes(e);
            warn!(%secret_id, %tenant_id, host, error, "rotation webhook not delivered");
            false
        }
    }
}

/// A failed send's message and every cause under it, `: `-joined. reqwest's
/// own message is only "error sending request": a refused name (a private
/// address), a timeout and a TLS failure differ only in the causes. The URL is
/// dropped; no cause carries its path or query (tested), only, at most, the
/// host, which the log names anyway.
fn causes(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        text = format!("{text}: {c}");
        cause = c.source();
    }
    text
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
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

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
        // A live version: the sweep skips a secret whose every version is deleted.
        sqlx::query(
            "INSERT INTO shared.secret_versions (secret_id, version, ciphertext, dek_id)
             VALUES ($1, 1, 'ct', 'dek')",
        )
        .bind(id)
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

    /// The sweep's config, with a 60 s sweep interval.
    fn renotify(renotify_secs: u64) -> RotationConfig {
        RotationConfig {
            renotify_secs,
            ..Default::default()
        }
    }

    /// Run `sql` on a secret, by its id, in a cross-tenant scope.
    async fn on_secret(pool: &PgPool, id: uuid::Uuid, sql: &str) {
        let mut scope = ScopedTx::cross_tenant(pool, "test").await.unwrap();
        let n = sqlx::query(sql)
            .bind(id)
            .execute(scope.conn())
            .await
            .unwrap()
            .rows_affected();
        assert!(n > 0, "{sql}");
        scope.commit().await.unwrap();
    }

    /// Paths of `tenant`'s secrets the sweep would remind now.
    async fn due_paths(pool: &PgPool, tenant: uuid::Uuid, renotify_secs: u64) -> Vec<String> {
        let mut paths: Vec<String> = fetch_due_secrets(pool, &renotify(renotify_secs))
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
        fetch_due_secrets(&pool, &renotify(MAX_RENOTIFY_SECS))
            .await
            .unwrap();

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

        record_reminder(&pool, id, true).await.unwrap();

        assert_eq!(state(&pool, id).await, (updated_at, status, true));
        assert!(due_paths(&pool, tenant, 3600).await.is_empty());
        for delivered in [true, false] {
            assert!(record_reminder(&pool, uuid::Uuid::now_v7(), delivered)
                .await
                .is_err());
        }
    }

    /// A secret whose every version is deleted or destroyed is not reminded.
    #[tokio::test]
    async fn a_deleted_secret_is_not_reminded() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let tenant = new_tenant(&pool).await;
        let req = "ROTATION_REQUIRED";
        let deleted = new_secret(
            &pool,
            tenant,
            "deleted",
            req,
            "none",
            Some(-60.0),
            None,
            None,
        );
        let destroyed = new_secret(
            &pool,
            tenant,
            "destroyed",
            req,
            "none",
            Some(-60.0),
            None,
            None,
        );
        let (deleted, destroyed) = (deleted.await, destroyed.await);
        assert_eq!(
            due_paths(&pool, tenant, 3600).await,
            ["deleted", "destroyed"]
        );
        let version = "UPDATE shared.secret_versions SET status = 'pending' WHERE secret_id = $1";
        on_secret(&pool, deleted, version).await;
        assert_eq!(due_paths(&pool, tenant, 3600).await, ["destroyed"]);
        on_secret(&pool, deleted, "UPDATE shared.secret_versions SET status = 'active', deleted_at = now() WHERE secret_id = $1").await;
        on_secret(
            &pool,
            destroyed,
            "UPDATE shared.secret_versions SET destroyed = true WHERE secret_id = $1",
        )
        .await;
        assert!(due_paths(&pool, tenant, 3600).await.is_empty());
    }

    /// A failed reminder waits twice the sweep interval, then four times, and
    /// so on, at most the renotify interval. A delivered one resets it.
    #[tokio::test]
    async fn a_failed_reminder_backs_off() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let tenant = new_tenant(&pool).await;
        let id = new_secret(
            &pool,
            tenant,
            "app/db",
            "ROTATION_REQUIRED",
            "none",
            Some(-60.0),
            None,
            None,
        )
        .await;
        record_reminder(&pool, id, false).await.unwrap();
        // The sweep interval is 60 s, the renotify interval an hour.
        let due_after = |failures: i32, ago: i32| {
            let pool = pool.clone();
            async move {
                let sql = format!(
                    "UPDATE shared.secrets SET rotation_failures = {failures},
                         rotation_failed_at = now() - interval '{ago} seconds'
                     WHERE id = $1"
                );
                on_secret(&pool, id, &sql).await;
                !due_paths(&pool, tenant, 3600).await.is_empty()
            }
        };
        assert!(
            due_paths(&pool, tenant, 3600).await.is_empty(),
            "just failed"
        );
        assert_eq!(
            [
                due_after(1, 110).await,
                due_after(1, 130).await,
                due_after(3, 470).await,
                due_after(3, 490).await,
                due_after(40, 3590).await,
                due_after(40, 3610).await,
                // 2^failures overflows past about 1024: the clamp keeps the
                // query working.
                due_after(i32::MAX, 3590).await,
                due_after(i32::MAX, 3610).await,
            ],
            [false, true, false, true, false, true, false, true]
        );
        due_after(5, 0).await;
        record_reminder(&pool, id, true).await.unwrap();
        let mut scope = ScopedTx::cross_tenant(&pool, "test").await.unwrap();
        let reset: (i32, bool) = sqlx::query_as(
            "SELECT rotation_failures, rotation_failed_at IS NULL FROM shared.secrets WHERE id = $1",
        )
        .bind(id)
        .fetch_one(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        assert_eq!(reset, (0, true));
    }

    /// A sweep takes at most PER_TENANT_PER_SWEEP secrets of a tenant, and
    /// every tenant's first before anyone's second. A tenant's secrets with a
    /// webhook go first: one without sends nothing.
    #[tokio::test]
    async fn a_tenant_gets_a_bounded_share_of_each_sweep() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (busy, quiet) = (new_tenant(&pool).await, new_tenant(&pool).await);
        let req = "ROTATION_REQUIRED";
        for i in 0..PER_TENANT_PER_SWEEP + 2 {
            let due = Some(-7200.0 - i as f64);
            new_secret(
                &pool,
                busy,
                &format!("s{i:02}"),
                req,
                "none",
                due,
                None,
                None,
            )
            .await;
        }
        new_secret(&pool, quiet, "late", req, "none", Some(-60.0), None, None).await;
        let hooked = new_secret(&pool, busy, "hooked", req, "none", Some(-60.0), None, None).await;
        on_secret(
            &pool,
            hooked,
            "UPDATE shared.secrets SET webhook_url = 'https://hooks.example.com/r' WHERE id = $1",
        )
        .await;

        let due = fetch_due_secrets(&pool, &renotify(3600)).await.unwrap();
        let at = |tenant| -> Vec<usize> {
            (0..due.len())
                .filter(|&i| due[i].tenant_id == tenant)
                .collect()
        };
        let (busy_at, quiet_at) = (at(busy), at(quiet));
        assert_eq!(busy_at.len(), PER_TENANT_PER_SWEEP as usize);
        assert_eq!(quiet_at.len(), 1);
        assert!(
            quiet_at[0] < busy_at[1],
            "the quiet tenant's only secret waits behind the busy one's second"
        );
        // The one with a webhook, though due last; then soonest due first.
        assert_eq!(due[busy_at[0]].path, "hooked");
        assert_eq!(
            due[busy_at[1]].path,
            format!("s{:02}", PER_TENANT_PER_SWEEP + 1)
        );
    }

    /// A host that accepts connections and never answers. Returns its address
    /// and two counters: the connections it has had, and the most it has held
    /// open at once.
    async fn hanging_host() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (total, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (all, peak, open) = (total.clone(), most.clone(), Arc::new(AtomicUsize::new(0)));
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                all.fetch_add(1, SeqCst);
                peak.fetch_max(open.fetch_add(1, SeqCst) + 1, SeqCst);
                let open = open.clone();
                tokio::spawn(async move {
                    // Held until the client gives up and closes it.
                    let _ = tokio::io::copy(&mut sock, &mut tokio::io::sink()).await;
                    open.fetch_sub(1, SeqCst);
                });
            }
        });
        (addr, total, most)
    }

    /// `tenants` new tenants with `each` due secrets apiece, whose webhooks go
    /// to `host`. Returns the tenants and their due secrets in sweep order:
    /// only these, so that other tests' due rows, which a real sweep would
    /// also send, take none of the test's webhook slots.
    async fn hooked_tenants(
        pool: &PgPool,
        host: &str,
        tenants: usize,
        each: usize,
    ) -> (Vec<uuid::Uuid>, Vec<DueSecret>) {
        let mut made = Vec::new();
        for _ in 0..tenants {
            let tenant = new_tenant(pool).await;
            for i in 0..each {
                let req = "ROTATION_REQUIRED";
                let path = format!("s{i}");
                let id =
                    new_secret(pool, tenant, &path, req, "none", Some(-60.0), None, None).await;
                let hook = format!(
                    "UPDATE shared.secrets SET webhook_url = 'https://{host}/{i}' WHERE id = $1"
                );
                on_secret(pool, id, &hook).await;
            }
            made.push(tenant);
        }
        let due = fetch_due_secrets(pool, &renotify(3600)).await.unwrap();
        let due = due
            .into_iter()
            .filter(|s| made.contains(&s.tenant_id))
            .collect();
        (made, due)
    }

    /// The failure count of each of `ids`, read after `tenants` are marked
    /// deleted: their rows are then out of every later sweep's way, even when
    /// the caller's assertions fail.
    async fn failures_and_retire(
        pool: &PgPool,
        ids: &[uuid::Uuid],
        tenants: &[uuid::Uuid],
    ) -> Vec<i32> {
        let mut scope = ScopedTx::cross_tenant(pool, "test").await.unwrap();
        sqlx::query("UPDATE system.tenants SET deleted_at = now() WHERE id = ANY($1)")
            .bind(tenants)
            .execute(scope.conn())
            .await
            .unwrap();
        let failures = sqlx::query_scalar(
            "SELECT rotation_failures FROM shared.secrets WHERE id = ANY($1) ORDER BY id",
        )
        .bind(ids)
        .fetch_all(scope.conn())
        .await
        .unwrap();
        scope.commit().await.unwrap();
        failures
    }

    /// A sweep sends WEBHOOK_CONCURRENCY webhooks at once, and records each
    /// failure. Its webhooks hang: a host that accepts and never answers.
    #[tokio::test]
    async fn the_sweep_sends_a_bounded_number_of_webhooks_at_once() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (addr, total, most) = hanging_host().await;
        // A name only this run uses, pointed at the listener. The URL names no
        // port, so the connection takes the listener's.
        let host = format!("hang-{}.test", uuid::Uuid::now_v7());
        let client = webhook_client(Duration::from_millis(500))
            .resolve(&host, addr)
            .build()
            .unwrap();
        let (tenants, due) = hooked_tenants(&pool, &host, 3, 8).await;
        let ids: Vec<uuid::Uuid> = due.iter().map(|s| s.id).collect();

        let recorded = remind_all(&pool, &client, due, &|| true).await;

        let failures = failures_and_retire(&pool, &ids, &tenants).await;
        assert!(recorded);
        assert_eq!(ids.len(), 24);
        assert_eq!(total.load(SeqCst), 24);
        assert_eq!(most.load(SeqCst), WEBHOOK_CONCURRENCY);
        assert_eq!(failures, [1; 24]);
    }

    /// A sweep that stops being the leader sends nothing more and records
    /// nothing for what it left: the new leader's sweep sends those. Here
    /// leadership moves once the first WEBHOOK_CONCURRENCY are in flight.
    #[tokio::test]
    async fn a_sweep_stops_sending_when_leadership_moves() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let (addr, total, _) = hanging_host().await;
        let host = format!("hang-{}.test", uuid::Uuid::now_v7());
        let client = webhook_client(Duration::from_millis(300))
            .resolve(&host, addr)
            .build()
            .unwrap();
        let (tenants, due) = hooked_tenants(&pool, &host, 2, 10).await;
        let ids: Vec<uuid::Uuid> = due.iter().map(|s| s.id).collect();
        let leading = || total.load(SeqCst) < WEBHOOK_CONCURRENCY;

        let recorded = remind_all(&pool, &client, due, &leading).await;

        let mut failures = failures_and_retire(&pool, &ids, &tenants).await;
        failures.sort();
        assert!(recorded);
        assert_eq!(total.load(SeqCst), WEBHOOK_CONCURRENCY);
        assert_eq!(failures, [[0; 4].as_slice(), &[1; 16]].concat());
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
        std::env::set_var("ROTATION_RENOTIFY_SECS", "600");

        let config = RotationConfig::from_env();

        clear_rotation_env_vars();

        assert_eq!(config.sweep_interval_secs, 120);
        assert_eq!(config.cleanup_interval_secs, 7200);
        assert_eq!(config.webhook_timeout_secs, 5);
        assert_eq!(config.renotify_secs, 600);
    }

    /// A secret due now, with a webhook to `url`.
    fn due_secret(url: &str) -> DueSecret {
        DueSecret {
            id: uuid::Uuid::now_v7(),
            path: "test/path".into(),
            tenant_id: uuid::Uuid::now_v7(),
            secret_type: "ROTATION_REQUIRED".into(),
            webhook_url: Some(url.into()),
            rotation_interval_seconds: Some(3600),
        }
    }

    /// A webhook goes direct, never through the proxy the environment names:
    /// the proxy would resolve the name itself, unchecked. The client reads
    /// the environment when it is built, so only that is serialised with the
    /// other tests that set variables.
    #[tokio::test]
    async fn a_webhook_ignores_the_environments_proxy() {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let client = {
            let _guard = ENV_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            let vars = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
            for var in vars {
                std::env::set_var(var, &proxy_url);
            }
            let client = webhook_client(Duration::from_secs(2)).build();
            for var in vars {
                std::env::remove_var(var);
            }
            client.unwrap()
        };
        let url = "https://x.invalid/hook";
        assert!(!dispatch_webhook(&client, &due_secret(url), url).await);
        let connected = tokio::time::timeout(Duration::from_millis(200), proxy.accept()).await;
        assert!(connected.is_err(), "the webhook went through the proxy");
    }

    /// A webhook never reaches an address that is not public: not one named
    /// literally, nor a name that resolves to one (localhost), nor over plain
    /// http. Nor a port but 443, the only one the cluster lets it out on:
    /// `hooks.test` stands for a public name, resolved past the check. A
    /// server listening there gets no connection.
    #[tokio::test]
    async fn a_webhook_reaches_only_public_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let port = addr.port();
        let client = webhook_client(Duration::from_secs(2))
            .resolve("hooks.test", addr)
            .build()
            .unwrap();
        for url in [
            format!("https://127.0.0.1:{port}/hook"),
            format!("http://127.0.0.1:{port}/hook"),
            format!("https://hooks.test:{port}/hook"),
        ] {
            assert!(
                !dispatch_webhook(&client, &due_secret(&url), &url).await,
                "{url}"
            );
        }
        // Past the URL check, the client's own resolver refuses localhost.
        let url = format!("https://localhost:{port}/hook");
        assert!(client.post(&url).send().await.is_err());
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

    /// A failed send logs its cause, which reqwest's own message ("error
    /// sending request") leaves out: a name refused for a private address, a
    /// TLS failure, a timeout and a refused connection each read differently.
    /// The log names the host, never the URL's path or query.
    #[tokio::test]
    async fn a_failed_webhook_logs_its_cause_without_the_url() {
        use tokio::io::AsyncWriteExt;
        // Answers in plain HTTP, which no TLS handshake accepts, and hangs up.
        let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = plain.accept().await.unwrap();
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        let (hang_addr, _, _) = hanging_host().await;
        // Nothing listens on port 1 (tcpmux) on a test machine.
        let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let client = webhook_client(Duration::from_millis(500))
            .resolve("plain.test", plain_addr)
            .resolve("hang.test", hang_addr)
            .resolve("closed.test", closed)
            .build()
            .unwrap();
        // What is logged on the test's thread, where the runtime runs every
        // future.
        #[derive(Clone, Default)]
        struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Logs {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Logs::default();
        let writer = logs.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish(),
        );

        let mut errors = Vec::new();
        for (host, cause) in [
            ("localhost", "which is not a public address"),
            ("plain.test", "client error (Connect)"),
            ("hang.test", "timed out"),
            ("closed.test", "Connection refused"),
        ] {
            let url = format!("https://{host}/secret-path?token=hunter2");
            assert!(!dispatch_webhook(&client, &due_secret(&url), &url).await);
            let line = String::from_utf8(std::mem::take(&mut *logs.0.lock().unwrap())).unwrap();
            assert!(line.contains("rotation webhook not delivered"), "{line}");
            assert!(line.contains(&format!("host=\"{host}\"")), "{line}");
            assert!(line.contains(cause), "{line}");
            assert!(
                !line.contains("secret-path") && !line.contains("hunter2"),
                "{line}"
            );
            errors.push(line.split(" error=").nth(1).unwrap_or_default().to_owned());
        }
        errors.sort();
        errors.dedup();
        assert_eq!(errors.len(), 4, "{errors:?}");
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
