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

/// Why a lease could not be revoked.
#[derive(Debug)]
pub enum RevokeError {
    /// The lease backs a token, and identity-service could not be told to
    /// revoke it.
    IdentityUnavailable(String),
    NotFound,
    Internal(String),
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
    store.revoke_lease(&record.id).await.map_err(|e| {
        if e.contains("not found") {
            RevokeError::NotFound
        } else {
            RevokeError::Internal(e)
        }
    })
}

// ---------------------------------------------------------------------------
// Trait definition
// ---------------------------------------------------------------------------

/// Abstraction over lease storage so that in-memory and PostgreSQL backends
/// can be swapped without modifying the gRPC handlers or expiration task.
#[async_trait]
pub trait LeaseStoreBackend: Send + Sync {
    /// Insert a new lease, returning its assigned `LeaseId`.
    async fn insert_lease(&self, record: LeaseRecord) -> Result<LeaseId, String>;

    /// Retrieve a lease by ID.  Returns `None` when the lease does not exist.
    async fn get_lease(&self, lease_id: &LeaseId) -> Option<LeaseRecord>;

    /// Renew a lease, extending its expiry by `increment_secs`.
    ///
    /// Returns the updated record on success, or an error string describing
    /// why the renewal was rejected.
    async fn renew_lease(
        &self,
        lease_id: &LeaseId,
        increment_secs: i64,
    ) -> Result<LeaseRecord, String>;

    /// Transition a lease to the Revoked state.
    async fn revoke_lease(&self, lease_id: &LeaseId) -> Result<(), String>;

    /// List all leases for a tenant, optionally filtered by state string.
    async fn list_leases(&self, tenant_id: &str, state_filter: Option<&str>) -> Vec<LeaseRecord>;

    /// Sweep active leases whose wall-clock expiry has passed, transitioning
    /// them to Expired.  Returns the IDs of all leases that were expired.
    async fn expire_stale_leases(&self) -> Vec<LeaseId>;

    /// Active leases whose `expires_at` has passed, without mutating them.
    /// Used so token-lease identity callbacks can fail closed and retry.
    async fn list_stale_active_leases(&self) -> Vec<LeaseRecord>;

    /// Transition an active lease to Expired.
    async fn mark_expired(&self, lease_id: &LeaseId) -> Result<(), String>;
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
    async fn insert_lease(&self, record: LeaseRecord) -> Result<LeaseId, String> {
        let id = record.id.clone();
        let mut guard = self.inner.write().await;
        guard.insert(id.clone(), record);
        Ok(id)
    }

    async fn get_lease(&self, lease_id: &LeaseId) -> Option<LeaseRecord> {
        let guard = self.inner.read().await;
        guard.get(lease_id).cloned()
    }

    async fn renew_lease(
        &self,
        lease_id: &LeaseId,
        increment_secs: i64,
    ) -> Result<LeaseRecord, String> {
        let mut guard = self.inner.write().await;
        let record = guard
            .get_mut(lease_id)
            .ok_or_else(|| format!("lease not found: {}", lease_id))?;

        if record.state != LeaseState::Active {
            return Err(format!("lease {} is not active", lease_id));
        }

        if !record.renewable {
            return Err(format!("lease {} is not renewable", lease_id));
        }

        let max_expires_at = record.issued_at + chrono::Duration::seconds(record.max_ttl_seconds);
        let proposed_expires_at = Utc::now() + chrono::Duration::seconds(increment_secs);
        // Clamp proposed expiry to the hard upper bound.
        let new_expires_at = proposed_expires_at.min(max_expires_at);

        record.expires_at = new_expires_at;
        record.ttl_seconds = increment_secs;

        Ok(record.clone())
    }

    async fn revoke_lease(&self, lease_id: &LeaseId) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        let record = guard
            .get_mut(lease_id)
            .ok_or_else(|| format!("lease not found: {}", lease_id))?;

        record.state = LeaseState::Revoked;
        record.revoked_at = Some(Utc::now());
        Ok(())
    }

    async fn list_leases(&self, tenant_id: &str, state_filter: Option<&str>) -> Vec<LeaseRecord> {
        let guard = self.inner.read().await;
        guard
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .filter(|r| {
                // An empty filter string means "return all".
                state_filter
                    .map(|s| s.is_empty() || r.state.as_str() == s)
                    .unwrap_or(true)
            })
            .cloned()
            .collect()
    }

    async fn expire_stale_leases(&self) -> Vec<LeaseId> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        let mut expired_ids = Vec::new();

        for record in guard.values_mut() {
            if record.state == LeaseState::Active && record.expires_at <= now {
                record.state = LeaseState::Expired;
                expired_ids.push(record.id.clone());
            }
        }

        expired_ids
    }

    async fn list_stale_active_leases(&self) -> Vec<LeaseRecord> {
        let now = Utc::now();
        let guard = self.inner.read().await;
        guard
            .values()
            .filter(|r| r.state == LeaseState::Active && r.expires_at <= now)
            .cloned()
            .collect()
    }

    async fn mark_expired(&self, lease_id: &LeaseId) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        let record = guard
            .get_mut(lease_id)
            .ok_or_else(|| format!("lease not found: {}", lease_id))?;
        if record.state == LeaseState::Active {
            record.state = LeaseState::Expired;
        }
        Ok(())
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
