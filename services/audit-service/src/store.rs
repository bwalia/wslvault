//! Audit event store abstraction and in-memory backend.
//!
//! Defines the `AuditStoreBackend` trait so that both the in-memory store
//! (used in tests and when no `DATABASE_URL` is configured) and the
//! PostgreSQL backend can be used interchangeably by the gRPC handlers.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Timelike, Utc};
use serde_json::Value as JsonValue;
use tokio::sync::{RwLock, Semaphore};
use uuid::Uuid;

/// A single immutable audit record.
///
/// The `signature` field is populated by the integrity module before the
/// record is inserted; it covers all other fields so that any post-hoc
/// tampering would be detectable.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub id: Uuid,
    pub tenant_id: String,
    pub principal_id: String,
    /// Structured action identifier, e.g. "secret.read", "auth.login".
    pub action: String,
    /// Path or resource the action targeted.
    pub resource: String,
    /// High-level outcome: "success", "failure", "denied".
    pub outcome: String,
    /// Human-readable detail accompanying the outcome.
    pub outcome_detail: String,
    /// Arbitrary structured context supplied by the emitting service.
    pub details: JsonValue,
    /// IP address of the originating client, if known.
    pub client_ip: String,
    /// HMAC-SHA256 signature covering all other fields and the chain position.
    pub signature: String,
    pub timestamp: DateTime<Utc>,
    /// Per-tenant monotonic position in the hash chain. Assigned on append.
    pub seq: i64,
    /// Signature of the preceding record in this tenant's chain; empty for the
    /// genesis record.
    pub prev_hash: String,
    /// Whether this record's signature verified when it was read back.
    ///
    /// `None` on records that have not been through a verifying read — the
    /// append path, and the in-memory backend. Never serialised into the
    /// signature; it is a property of the read, not of the record.
    pub verified: Option<bool>,
}

impl AuditRecord {
    /// The record in one canonical form. The append path signs it and the read
    /// path normalises what Postgres hands back before checking, so a
    /// signature computed now still verifies after a round trip.
    ///
    /// Every record read back from Postgres failed verification: the column
    /// types rewrite three signed fields on the way through. A UUID comes back
    /// lowercase; an `inet` comes back from `::text` as `10.0.0.1/32`; and
    /// sqlx stores microseconds, so a nanosecond timestamp comes back changed.
    /// Signing the normalised form makes the signed and stored values agree.
    pub fn normalized(mut self) -> Self {
        if let Ok(u) = Uuid::parse_str(&self.tenant_id) {
            self.tenant_id = u.to_string();
        }
        self.client_ip = canonical_ip(&self.client_ip);
        self.timestamp = self
            .timestamp
            .with_nanosecond(self.timestamp.nanosecond() / 1_000 * 1_000)
            .unwrap_or(self.timestamp);
        self
    }
}

/// An address in one canonical form (Rust's `IpAddr` display), or empty.
///
/// Postgres prints some IPv6 forms differently (`::1:2` as `::0.1.0.2`), so
/// the read path puts what it reads back through this too.
///
/// Empty is stored as NULL. A value that is not an address used to fail the
/// `::inet` cast and lose the whole audit event; now only the address is lost.
fn canonical_ip(raw: &str) -> String {
    let raw = raw.trim();
    let host = raw
        .strip_suffix("/32")
        .or_else(|| raw.strip_suffix("/128"))
        .unwrap_or(raw);
    host.parse::<std::net::IpAddr>()
        .or_else(|_| host.parse::<std::net::SocketAddr>().map(|s| s.ip()))
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

/// Abstraction over audit storage so that in-memory and PostgreSQL backends
/// can be swapped without modifying the gRPC handlers.
#[async_trait]
pub trait AuditStoreBackend: Send + Sync {
    /// Append a single audit record to the store.
    ///
    /// This returned `()` — the trait was infallible by design — so a failed
    /// insert was logged and the audited operation succeeded anyway. Vault
    /// guarantees the opposite: if the event cannot be recorded, the operation
    /// does not happen. Returning `Result` puts that decision back with the
    /// caller instead of hiding it here.
    async fn insert_record(&self, record: AuditRecord) -> Result<(), String>;

    /// Query records with optional filters.
    ///
    /// Returns `(page, total_count)` where `total_count` is the number of
    /// matching records before applying `limit`/`offset`.  `limit == 0`
    /// means "return all".
    ///
    /// Fallible for the same reason: returning an empty page on a database
    /// error told an operator investigating an incident that nothing had
    /// happened.
    #[allow(clippy::too_many_arguments)]
    async fn query_events(
        &self,
        tenant_id: &str,
        start_time: Option<DateTime<Utc>>,
        end_time: Option<DateTime<Utc>>,
        action_filter: Option<&str>,
        principal_filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<AuditRecord>, usize), String>;

    /// Structural breaks in a tenant's chain: sequence gaps, a record whose
    /// `prev_hash` does not match its predecessor, or a chain whose oldest
    /// records are missing. Empty means intact.
    async fn chain_breaks(&self, _tenant_id: &str) -> Result<Vec<(i64, String)>, String> {
        Ok(Vec::new())
    }
}

/// Check `tenant_id`'s chain for structural damage and log any break.
///
/// Per-record signature verification catches edits; this is what catches
/// deletions and reordering. The result is logged rather than returned because
/// neither read surface has a field for it: the gRPC response is a
/// HashiCorp-compatible shape, and the HTTP view reports per-record `verified`.
pub async fn report_chain_breaks(store: &dyn AuditStoreBackend, tenant_id: &str) {
    match store.chain_breaks(tenant_id).await {
        Ok(breaks) => {
            for (at_seq, reason) in &breaks {
                tracing::error!(
                    tenant_id = %tenant_id,
                    at_seq,
                    reason = %reason,
                    "AUDIT CHAIN BROKEN — records have been removed or reordered"
                );
            }
        }
        Err(e) => tracing::error!(
            tenant_id = %tenant_id,
            error = %e,
            "could not verify the audit chain"
        ),
    }
}

/// How often a tenant's chain is checked at most. The check scans the
/// tenant's whole audit log, seconds at a million rows.
const CHAIN_CHECK_INTERVAL: Duration = Duration::from_secs(600);

/// Check the tenant's chain in the background, at most once per
/// [`CHAIN_CHECK_INTERVAL`], and one check at a time across all tenants.
/// Breaks are logged; the read that triggered it is unaffected.
///
/// Reading the log is what triggers it, since nothing else would run the check
/// at all. It must not run inline, or in parallel: the UI reads the first page
/// on every load and refocus, and scans of large chains holding the pooled
/// connections would make audit writes time out and go unrecorded. A read
/// that finds a check already running skips; that tenant is checked on a
/// later read.
/// ponytail: a full scan each time; check from a verified checkpoint if a
/// chain grows large enough for one scan per interval to matter.
pub fn check_chain_soon(store: Arc<dyn AuditStoreBackend>, tenant_id: String) {
    static RUNNING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));
    let Ok(permit) = RUNNING.clone().try_acquire_owned() else {
        return;
    };
    if !chain_check_due(&tenant_id) {
        return;
    }
    tokio::spawn(async move {
        let _permit = permit;
        report_chain_breaks(store.as_ref(), &tenant_id).await;
    });
}

/// Whether the tenant's chain is due a check, recording that one starts now.
fn chain_check_due(tenant_id: &str) -> bool {
    static LAST: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if last
        .get(tenant_id)
        .is_some_and(|t| now.duration_since(*t) < CHAIN_CHECK_INTERVAL)
    {
        return false;
    }
    last.insert(tenant_id.to_string(), now);
    true
}

// ---------------------------------------------------------------------------
// In-memory backend
// ---------------------------------------------------------------------------

/// Type alias kept for internal use by `InMemoryAuditStore`.
pub type SharedAuditStore = Arc<RwLock<Vec<AuditRecord>>>;

/// In-memory implementation of `AuditStoreBackend`.
///
/// All records live in a heap-allocated `Vec` protected by a `tokio::RwLock`.
/// This backend is used when `DATABASE_URL` is not set.
pub struct InMemoryAuditStore {
    inner: SharedAuditStore,
}

impl InMemoryAuditStore {
    /// Construct a new, empty in-memory store.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(Vec::new())),
        }
    }
}

impl Default for InMemoryAuditStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl AuditStoreBackend for InMemoryAuditStore {
    async fn insert_record(&self, mut record: AuditRecord) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        // Keep the in-memory backend chain-shaped so behaviour matches the
        // Postgres one; the signature is still computed by the caller.
        record.seq = guard.len() as i64 + 1;
        record.prev_hash = guard
            .last()
            .map(|r| r.signature.clone())
            .unwrap_or_default();
        guard.push(record);
        Ok(())
    }

    async fn query_events(
        &self,
        tenant_id: &str,
        start_time: Option<DateTime<Utc>>,
        end_time: Option<DateTime<Utc>>,
        action_filter: Option<&str>,
        principal_filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<AuditRecord>, usize), String> {
        let guard = self.inner.read().await;

        let matching: Vec<&AuditRecord> = guard
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .filter(|r| start_time.is_none_or(|t| r.timestamp >= t))
            .filter(|r| end_time.is_none_or(|t| r.timestamp <= t))
            .filter(|r| {
                action_filter
                    .map(|f| f.is_empty() || r.action == f)
                    .unwrap_or(true)
            })
            .filter(|r| {
                principal_filter
                    .map(|f| f.is_empty() || r.principal_id == f)
                    .unwrap_or(true)
            })
            .collect();

        let total = matching.len();

        let page: Vec<AuditRecord> = matching
            .into_iter()
            .skip(offset)
            .take(if limit == 0 { usize::MAX } else { limit })
            .cloned()
            .collect();

        Ok((page, total))
    }
}

#[cfg(test)]
mod normalize_tests {
    use super::*;

    /// The chain check scans a tenant's whole log, so reads may trigger it at
    /// most once per interval per tenant, whatever the read rate.
    #[test]
    fn a_tenants_chain_is_checked_at_most_once_per_interval() {
        let (a, b) = ("chain-check-test-a", "chain-check-test-b");
        assert!(chain_check_due(a));
        assert!(
            !chain_check_due(a),
            "a second read within the interval must not scan"
        );
        assert!(chain_check_due(b), "another tenant has its own interval");
    }

    #[test]
    fn addresses_take_one_canonical_form() {
        assert_eq!(canonical_ip("10.0.0.1"), "10.0.0.1");
        assert_eq!(canonical_ip("10.0.0.1/32"), "10.0.0.1");
        assert_eq!(canonical_ip("10.0.0.1:5432"), "10.0.0.1");
        assert_eq!(canonical_ip("2001:DB8:0:0::1"), "2001:db8::1");
        assert_eq!(canonical_ip("2001:db8::1/128"), "2001:db8::1");
        assert_eq!(canonical_ip(""), "");
        assert_eq!(
            canonical_ip("unknown"),
            "",
            "not an address: stored as NULL"
        );
    }

    #[test]
    fn normalizing_matches_what_postgres_returns() {
        let tenant = Uuid::now_v7();
        let r = AuditRecord {
            id: Uuid::now_v7(),
            tenant_id: tenant.to_string().to_uppercase(),
            principal_id: "p".into(),
            action: "a".into(),
            resource: "r".into(),
            outcome: "success".into(),
            outcome_detail: String::new(),
            details: serde_json::json!({}),
            client_ip: "10.0.0.1".into(),
            signature: String::new(),
            timestamp: DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap(),
            seq: 0,
            prev_hash: String::new(),
            verified: None,
        }
        .normalized();
        assert_eq!(r.tenant_id, tenant.to_string());
        assert_eq!(r.timestamp.nanosecond(), 123_456_000);
    }
}
