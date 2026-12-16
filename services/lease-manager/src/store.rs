//! Lease store abstraction and in-memory backend.
//!
//! Defines the `LeaseStoreBackend` trait so that both the in-memory store
//! (used in tests and when no `DATABASE_URL` is configured) and the
//! PostgreSQL backend can be used interchangeably by the gRPC handlers and
//! the background expiration task.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;
use uuid::Uuid;

/// Newtype wrapper for lease identifiers so they cannot be confused with other
/// UUID fields at compile time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LeaseId(pub Uuid);

impl LeaseId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for LeaseId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for LeaseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::str::FromStr for LeaseId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

/// Current lifecycle state of a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Active,
    Expired,
    Revoked,
}

impl LeaseState {
    /// Returns the string representation used in proto responses.
    pub fn as_str(&self) -> &'static str {
        match self {
            LeaseState::Active => "active",
            LeaseState::Expired => "expired",
            LeaseState::Revoked => "revoked",
        }
    }
}

/// Full lease record used by the service layer.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LeaseRecord {
    pub id: LeaseId,
    pub tenant_id: String,
    /// Human-readable label for what this lease protects (e.g. "dynamic_secret").
    pub target_type: String,
    /// Opaque JSON blob describing the concrete target (path, role, etc.).
    pub target_data: String,
    pub state: LeaseState,
    /// Current TTL at the time of last renewal, in seconds.
    pub ttl_seconds: i64,
    /// Hard upper bound; a renewal that would exceed this is clamped to max_ttl.
    pub max_ttl_seconds: i64,
    pub renewable: bool,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Set when state transitions to Revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

impl LeaseRecord {
    /// Remaining lifetime in seconds; 0 when the lease has already expired.
    pub fn remaining_seconds(&self) -> i64 {
        let delta = self.expires_at.signed_duration_since(Utc::now());
        delta.num_seconds().max(0)
    }

    /// Operator-facing label derived from `target_data`.
    pub fn target_label(&self) -> String {
        serde_json::from_str::<wslvault_core::types::lease::LeaseTarget>(&self.target_data)
            .map(|t| t.label())
            .unwrap_or_else(|_| self.target_type.clone())
    }

    /// The principal whose login created this lease. Only token leases record
    /// one, and not rows written before `principal_id` existed.
    pub fn owner(&self) -> Option<String> {
        match serde_json::from_str(&self.target_data).ok()? {
            wslvault_core::types::lease::LeaseTarget::Token { principal_id, .. }
                if !principal_id.is_empty() =>
            {
                Some(principal_id)
            }
            _ => None,
        }
    }

    /// Token-lease revocation payload: (token_hash, principal_id, expires_at unix).
    pub fn token_revocation(&self) -> Option<(String, String, i64)> {
        if self.target_type != "token" {
            return None;
        }
        let target: wslvault_core::types::lease::LeaseTarget =
            serde_json::from_str(&self.target_data).ok()?;
        match target {
            // The revocation must outlive the JWT. The lease's own expiry was
            // used alone, and the lease TTL is capped at max_ttl, so a longer
            // token came back to life once its revocation row was reaped.
            wslvault_core::types::lease::LeaseTarget::Token {
                token_id,
                principal_id,
                token_expires_at,
            } => Some((
                token_id,
                principal_id,
                self.expires_at.timestamp().max(token_expires_at),
            )),
            _ => None,
        }
    }
}

/// Why a store call failed.
///
/// Typed so that handlers can tell a missing lease from a failing database: a
/// client reads 404 on revoke as "already gone", so an outage must never look
/// like one.
#[derive(Debug)]
pub enum StoreError {
    NotFound,
    /// The lease exists, but the operation does not apply to it (not active,
    /// not renewable).
    Rejected(String),
    /// The database failed; nothing is known about the lease. Retry later.
    Unavailable(String),
    /// A lease could not be converted to or from its stored form.
    Internal(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::NotFound => f.write_str("lease not found"),
            StoreError::Rejected(m) | StoreError::Unavailable(m) | StoreError::Internal(m) => {
                f.write_str(m)
            }
        }
    }
}

/// Why a lease could not be revoked.
#[derive(Debug)]
pub enum RevokeError {
    /// The lease backs a token, and identity-service could not be told to
    /// revoke it.
    IdentityUnavailable(String),
    Store(StoreError),
}

/// Revoke a lease, revoking the token it backs (if any) first.
///
/// Marking a token lease revoked without putting the token on identity's
/// revocation list leaves the JWT working until its exp, while the caller is
/// told it was revoked. That is refused rather than reported as success. HTTP
/// and gRPC both come through here; gRPC used to skip the token entirely.
pub async fn revoke_lease_and_token(
    store: &dyn LeaseStoreBackend,
    identity: Option<&crate::identity_client::IdentityClient>,
    record: &LeaseRecord,
) -> Result<(), RevokeError> {
    if record.state == LeaseState::Revoked {
        return Ok(());
    }
    if let Some((hash, principal_id, expires_at)) = record.token_revocation() {
        let client = identity.ok_or_else(|| {
            RevokeError::IdentityUnavailable(
                "IDENTITY_SERVICE_GRPC is unset, so the lease's token cannot be revoked".into(),
            )
        })?;
        client
            .revoke_token_by_hash(&hash, &record.tenant_id, &principal_id, expires_at)
            .await
            .map_err(RevokeError::IdentityUnavailable)?;
    }
    store
        .revoke_lease(&record.id)
        .await
        .map_err(RevokeError::Store)
}

// ---------------------------------------------------------------------------
// Trait definition
// ---------------------------------------------------------------------------

/// Abstraction over lease storage so that in-memory and PostgreSQL backends
/// can be swapped without modifying the gRPC handlers or expiration task.
#[async_trait]
pub trait LeaseStoreBackend: Send + Sync {
    /// Insert a new lease, returning its assigned `LeaseId`.
    async fn insert_lease(&self, record: LeaseRecord) -> Result<LeaseId, StoreError>;

    /// Retrieve a lease by ID. `Ok(None)` only when it does not exist.
    async fn get_lease(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError>;

    /// Renew a lease, extending its expiry by `increment_secs`, and return the
    /// updated record.
    async fn renew_lease(
        &self,
        lease_id: &LeaseId,
        increment_secs: i64,
    ) -> Result<LeaseRecord, StoreError>;

    /// Transition a lease to the Revoked state.
    async fn revoke_lease(&self, lease_id: &LeaseId) -> Result<(), StoreError>;

    /// List all leases for a tenant, optionally filtered by state string.
    async fn list_leases(
        &self,
        tenant_id: &str,
        state_filter: Option<&str>,
    ) -> Result<Vec<LeaseRecord>, StoreError>;

    /// Active leases whose `expires_at` has passed, without mutating them.
    /// Used so token-lease identity callbacks can fail closed and retry.
    async fn list_stale_active_leases(&self) -> Result<Vec<LeaseRecord>, StoreError>;

    /// Transition an active lease to Expired.
    async fn mark_expired(&self, lease_id: &LeaseId) -> Result<(), StoreError>;
}

// ---------------------------------------------------------------------------
// In-memory backend
// ---------------------------------------------------------------------------

/// Internal map type used by `InMemoryLeaseStore`.
type InnerMap = Arc<RwLock<HashMap<LeaseId, LeaseRecord>>>;

/// In-memory implementation of `LeaseStoreBackend`.
///
/// All lease records live in a heap-allocated `HashMap` protected by a
/// `tokio::RwLock`.  This backend is used when `DATABASE_URL` is not set.
pub struct InMemoryLeaseStore {
    inner: InnerMap,
}

impl InMemoryLeaseStore {
    /// Construct a new, empty in-memory store.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Default for InMemoryLeaseStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl LeaseStoreBackend for InMemoryLeaseStore {
    async fn insert_lease(&self, record: LeaseRecord) -> Result<LeaseId, StoreError> {
        let id = record.id.clone();
        let mut guard = self.inner.write().await;
        guard.insert(id.clone(), record);
        Ok(id)
    }

    async fn get_lease(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        let guard = self.inner.read().await;
        Ok(guard.get(lease_id).cloned())
    }

    async fn renew_lease(
        &self,
        lease_id: &LeaseId,
        increment_secs: i64,
    ) -> Result<LeaseRecord, StoreError> {
        let mut guard = self.inner.write().await;
        let record = guard.get_mut(lease_id).ok_or(StoreError::NotFound)?;

        if record.state != LeaseState::Active {
            return Err(StoreError::Rejected(format!(
                "lease {} is not active",
                lease_id
            )));
        }

        if !record.renewable {
            return Err(StoreError::Rejected(format!(
                "lease {} is not renewable",
                lease_id
            )));
        }

        let max_expires_at = record.issued_at + chrono::Duration::seconds(record.max_ttl_seconds);
        let proposed_expires_at = Utc::now() + chrono::Duration::seconds(increment_secs);
        // Clamp proposed expiry to the hard upper bound.
        let new_expires_at = proposed_expires_at.min(max_expires_at);

        record.expires_at = new_expires_at;
        record.ttl_seconds = increment_secs;

        Ok(record.clone())
    }

    async fn revoke_lease(&self, lease_id: &LeaseId) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        let record = guard.get_mut(lease_id).ok_or(StoreError::NotFound)?;

        record.state = LeaseState::Revoked;
        record.revoked_at = Some(Utc::now());
        Ok(())
    }

    async fn list_leases(
        &self,
        tenant_id: &str,
        state_filter: Option<&str>,
    ) -> Result<Vec<LeaseRecord>, StoreError> {
        let guard = self.inner.read().await;
        Ok(guard
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .filter(|r| {
                // An empty filter string means "return all".
                state_filter
                    .map(|s| s.is_empty() || r.state.as_str() == s)
                    .unwrap_or(true)
            })
            .cloned()
            .collect())
    }

    async fn list_stale_active_leases(&self) -> Result<Vec<LeaseRecord>, StoreError> {
        let now = Utc::now();
        let guard = self.inner.read().await;
        Ok(guard
            .values()
            .filter(|r| r.state == LeaseState::Active && r.expires_at <= now)
            .cloned()
            .collect())
    }

    async fn mark_expired(&self, lease_id: &LeaseId) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        let record = guard.get_mut(lease_id).ok_or(StoreError::NotFound)?;
        if record.state == LeaseState::Active {
            record.state = LeaseState::Expired;
        }
        Ok(())
    }
}

#[cfg(test)]
/// A store that is down for writes, and for reads too unless it holds a
/// lease: `Down(Some(lease))` reads that lease, then fails the write.
pub(crate) struct Down(pub(crate) Option<LeaseRecord>);

#[cfg(test)]
#[async_trait]
impl LeaseStoreBackend for Down {
    async fn insert_lease(&self, _: LeaseRecord) -> Result<LeaseId, StoreError> {
        Err(StoreError::Unavailable("down".into()))
    }
    async fn get_lease(&self, _: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        match &self.0 {
            Some(lease) => Ok(Some(lease.clone())),
            None => Err(StoreError::Unavailable("down".into())),
        }
    }
    async fn renew_lease(&self, _: &LeaseId, _: i64) -> Result<LeaseRecord, StoreError> {
        Err(StoreError::Unavailable("down".into()))
    }
    async fn revoke_lease(&self, _: &LeaseId) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("down".into()))
    }
    async fn list_leases(&self, _: &str, _: Option<&str>) -> Result<Vec<LeaseRecord>, StoreError> {
        Err(StoreError::Unavailable("down".into()))
    }
    async fn list_stale_active_leases(&self) -> Result<Vec<LeaseRecord>, StoreError> {
        Err(StoreError::Unavailable("down".into()))
    }
    async fn mark_expired(&self, _: &LeaseId) -> Result<(), StoreError> {
        Err(StoreError::Unavailable("down".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_lease(lease_expires_at: i64, token_expires_at: i64) -> LeaseRecord {
        let target = wslvault_core::types::lease::LeaseTarget::Token {
            token_id: "a".repeat(64),
            principal_id: "p".into(),
            token_expires_at,
        };
        LeaseRecord {
            id: LeaseId::new(),
            tenant_id: "t".into(),
            target_type: "token".into(),
            target_data: serde_json::to_string(&target).unwrap(),
            state: LeaseState::Active,
            ttl_seconds: 60,
            max_ttl_seconds: 60,
            renewable: true,
            issued_at: Utc::now(),
            expires_at: DateTime::from_timestamp(lease_expires_at, 0).unwrap(),
            revoked_at: None,
        }
    }

    /// A revocation must last until the later of the lease and the token.
    #[test]
    fn a_token_revocation_outlives_both_lease_and_token() {
        let (_, _, until) = token_lease(1_000, 5_000).token_revocation().unwrap();
        assert_eq!(
            until, 5_000,
            "a capped lease must not cut the revocation short"
        );

        let (_, _, until) = token_lease(9_000, 5_000).token_revocation().unwrap();
        assert_eq!(until, 9_000);

        // Rows written before token_expires_at existed fall back to the lease.
        let (_, _, until) = token_lease(1_000, 0).token_revocation().unwrap();
        assert_eq!(until, 1_000);
    }
}
