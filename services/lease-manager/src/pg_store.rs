//! PostgreSQL-backed implementation of `LeaseStoreBackend`.
//!
//! Delegates all storage operations to `wslvault_storage::lease_store`,
//! converting between the service-layer `LeaseRecord` type and the storage
//! crate's `wslvault_core::types::lease::Lease` type.
//!
//! Conversion notes:
//! - `tenant_id` in `LeaseRecord` is a plain `String`; the storage layer
//!   expects a `TenantId` (UUID wrapper).  A non-UUID tenant has no leases.
//! - `target_data` is stored as an opaque JSON blob in `LeaseRecord`.  The
//!   storage layer requires a strongly typed `LeaseTarget`.  We store the
//!   blob as `{"DynamicSecret": {<target_data payload>}}` or fall back to a
//!   generic `Token` variant when the JSON cannot be deserialized.
//! - Storage errors become [`StoreError`]: a missing row is `NotFound`, a
//!   database failure `Unavailable`, so an outage never reads as "not found".

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tracing::error;
use uuid::Uuid;

use wslvault_core::types::lease::{Lease, LeaseTarget};
use wslvault_core::types::lease::{LeaseId as CoreLeaseId, LeaseState as CoreLeaseState};
use wslvault_core::types::tenant::TenantId;
use wslvault_core::VaultError;
use wslvault_storage::lease_store;
use wslvault_storage::pool::DbPool;

use crate::store::{LeaseId, LeaseRecord, LeaseState, LeaseStoreBackend, StoreError};

/// PostgreSQL-backed lease store.
pub struct PgLeaseBackend {
    pool: DbPool,
}

impl PgLeaseBackend {
    /// Construct a new `PgLeaseBackend` using the provided connection pool.
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }
}

// ---------------------------------------------------------------------------
// Type conversion helpers
// ---------------------------------------------------------------------------

/// Convert a service-layer `LeaseState` to the core `LeaseState`.
fn to_core_state(state: LeaseState) -> CoreLeaseState {
    match state {
        LeaseState::Active => CoreLeaseState::Active,
        LeaseState::Expired => CoreLeaseState::Expired,
        LeaseState::Revoked => CoreLeaseState::Revoked,
    }
}

/// Convert a core `LeaseState` to the service-layer `LeaseState`.
fn from_core_state(state: CoreLeaseState) -> LeaseState {
    match state {
        CoreLeaseState::Active | CoreLeaseState::Renewing => LeaseState::Active,
        CoreLeaseState::Expired => LeaseState::Expired,
        CoreLeaseState::Revoked => LeaseState::Revoked,
    }
}

/// Convert a `LeaseRecord` to a core `Lease`.
///
/// `tenant_id` must be a valid UUID string.  `target_data` is attempted to be
/// deserialized as a `LeaseTarget`; on failure a synthetic
/// `LeaseTarget::Token` variant carrying the raw data string is used so that
/// the row can still be persisted.
fn record_to_core_lease(record: &LeaseRecord) -> Result<Lease, String> {
    let tenant_uuid = Uuid::parse_str(&record.tenant_id)
        .map_err(|e| format!("invalid tenant_id UUID '{}': {}", record.tenant_id, e))?;

    // Try to deserialize target_data as a LeaseTarget JSON value.
    let target: LeaseTarget = serde_json::from_str(&record.target_data).unwrap_or_else(|_| {
        // Fall back to a Token variant carrying the opaque data string.
        LeaseTarget::Token {
            token_id: record.target_data.clone(),
            principal_id: String::new(),
            token_expires_at: 0,
        }
    });

    Ok(Lease {
        id: CoreLeaseId(record.id.0),
        tenant_id: TenantId(tenant_uuid),
        target,
        state: to_core_state(record.state),
        ttl_seconds: record.ttl_seconds.max(0) as u64,
        max_ttl_seconds: record.max_ttl_seconds.max(0) as u64,
        renewable: record.renewable,
        issued_at: record.issued_at,
        expires_at: record.expires_at,
        revoked_at: record.revoked_at,
    })
}

/// Convert a core `Lease` back to a service-layer `LeaseRecord`.
///
/// `target_data` is serialized from the `LeaseTarget`; `target_type` is
/// derived from the enum variant name.
fn core_lease_to_record(lease: Lease) -> LeaseRecord {
    let tenant_id = lease.tenant_id.to_string();

    let target_type = match &lease.target {
        LeaseTarget::Token { .. } => "token",
        LeaseTarget::DynamicSecret { .. } => "dynamic_secret",
        LeaseTarget::ServiceCredential { .. } => "service_credential",
    }
    .to_string();

    // Serialize target to JSON; fall back to empty object on error.
    let target_data = serde_json::to_string(&lease.target).unwrap_or_else(|_| "{}".to_string());

    LeaseRecord {
        id: LeaseId(lease.id.0),
        tenant_id,
        target_type,
        target_data,
        state: from_core_state(lease.state),
        ttl_seconds: lease.ttl_seconds as i64,
        max_ttl_seconds: lease.max_ttl_seconds as i64,
        renewable: lease.renewable,
        issued_at: lease.issued_at,
        expires_at: lease.expires_at,
        revoked_at: lease.revoked_at,
    }
}

// ---------------------------------------------------------------------------
// LeaseStoreBackend implementation
// ---------------------------------------------------------------------------

/// A storage error as the store's typed error. Only `LeaseNotFound` is a miss.
/// `Database` is what a retry can fix (see `lease_store::query_err`), so an
/// outage, never "not found"; a constraint violation arrives as `Internal`.
fn store_err(e: VaultError) -> StoreError {
    match e {
        VaultError::LeaseNotFound { .. } => StoreError::NotFound,
        VaultError::Database { reason } => StoreError::Unavailable(reason),
        other => StoreError::Internal(other.to_string()),
    }
}

#[async_trait]
impl LeaseStoreBackend for PgLeaseBackend {
    async fn insert_lease(&self, record: LeaseRecord) -> Result<LeaseId, StoreError> {
        let id = record.id.clone();
        let core_lease = record_to_core_lease(&record).map_err(|err| {
            error!(
                lease_id = %id,
                error = %err,
                "failed to convert LeaseRecord to core Lease for storage"
            );
            StoreError::Internal(err)
        })?;
        lease_store::create_lease(&self.pool, &core_lease)
            .await
            .map_err(|e| {
                error!(lease_id = %id, error = %e, "failed to persist lease to PostgreSQL");
                store_err(e)
            })?;
        Ok(id)
    }

    async fn get_lease(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        let core_id = CoreLeaseId(lease_id.0);
        match lease_store::get_lease(&self.pool, &core_id).await {
            Ok(core_lease) => Ok(Some(core_lease_to_record(core_lease))),
            Err(VaultError::LeaseNotFound { .. }) => Ok(None),
            Err(err) => {
                error!(
                    lease_id = %lease_id,
                    error = %err,
                    "unexpected error retrieving lease from PostgreSQL"
                );
                Err(store_err(err))
            }
        }
    }

    async fn renew_lease(
        &self,
        lease_id: &LeaseId,
        increment_secs: i64,
    ) -> Result<LeaseRecord, StoreError> {
        // Fetch the current record so we can compute the new expiry against
        // max_ttl_seconds and return the updated LeaseRecord to the caller.
        let record = self
            .get_lease(lease_id)
            .await?
            .ok_or(StoreError::NotFound)?;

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
        let new_expires_at = proposed_expires_at.min(max_expires_at);

        let core_id = CoreLeaseId(lease_id.0);
        lease_store::renew_lease(
            &self.pool,
            &core_id,
            new_expires_at,
            increment_secs.max(0) as u64,
        )
        .await
        .map_err(|e| match e {
            // The UPDATE matches only an active lease: it left that state
            // between the read above and here.
            VaultError::LeaseNotFound { .. } => {
                StoreError::Rejected(format!("lease {} is not active", lease_id))
            }
            e => store_err(e),
        })?;

        // Re-fetch after update so the returned record reflects the persisted state.
        self.get_lease(lease_id).await?.ok_or_else(|| {
            StoreError::Internal(format!("lease {} vanished after renewal", lease_id))
        })
    }

    async fn revoke_lease(&self, lease_id: &LeaseId) -> Result<(), StoreError> {
        let core_id = CoreLeaseId(lease_id.0);
        lease_store::revoke_lease(&self.pool, &core_id)
            .await
            .map_err(store_err)
    }

    async fn list_leases(
        &self,
        tenant_id: &str,
        state_filter: Option<&str>,
    ) -> Result<Vec<LeaseRecord>, StoreError> {
        // Leases are created only for UUID tenants, so a caller whose tenant
        // is not one has none.
        let Ok(tenant) = Uuid::parse_str(tenant_id).map(TenantId) else {
            return Ok(Vec::new());
        };

        lease_store::list_leases(&self.pool, &tenant, state_filter)
            .await
            .map(|leases| leases.into_iter().map(core_lease_to_record).collect())
            .map_err(|err| {
                error!(error = %err, "failed to list leases from PostgreSQL");
                store_err(err)
            })
    }

    async fn list_stale_active_leases(&self) -> Result<Vec<LeaseRecord>, StoreError> {
        const BATCH_SIZE: i32 = 500;
        lease_store::list_stale_leases(&self.pool, BATCH_SIZE)
            .await
            .map(|leases| leases.into_iter().map(core_lease_to_record).collect())
            .map_err(store_err)
    }

    async fn mark_expired(&self, lease_id: &LeaseId) -> Result<(), StoreError> {
        let core_id = CoreLeaseId(lease_id.0);
        lease_store::mark_lease_expired(&self.pool, &core_id)
            .await
            .map_err(store_err)
    }
}

// Silence dead-code warnings for conversion helpers that may only be used in
// one direction during normal operation.
#[allow(dead_code)]
fn _ensure_types_used(_dt: DateTime<Utc>) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database outage must not read as a missing lease: a client takes 404
    /// on revoke for "already gone". Needs Postgres.
    #[tokio::test]
    async fn an_outage_is_not_a_missing_lease() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let pool = DbPool::connect(&config)
            .await
            .expect("connect to DATABASE_URL");
        let store = PgLeaseBackend::new(pool.clone());
        let missing = LeaseId::new();

        assert!(store.get_lease(&missing).await.unwrap().is_none());
        assert!(matches!(
            store.revoke_lease(&missing).await,
            Err(StoreError::NotFound)
        ));

        // A refusal that a retry cannot fix is not an outage: a lease for a
        // tenant that does not exist breaks `leases_tenant_id_fkey`.
        let now = Utc::now();
        let orphan = LeaseRecord {
            id: LeaseId::new(),
            tenant_id: Uuid::now_v7().to_string(),
            target_type: "token".into(),
            target_data: serde_json::to_string(&wslvault_core::types::lease::LeaseTarget::Token {
                token_id: "a".repeat(64),
                principal_id: "p".into(),
                token_expires_at: 0,
            })
            .unwrap(),
            state: crate::store::LeaseState::Active,
            ttl_seconds: 60,
            max_ttl_seconds: 60,
            renewable: true,
            issued_at: now,
            expires_at: now + chrono::Duration::seconds(60),
            revoked_at: None,
        };
        assert!(matches!(
            store.insert_lease(orphan).await,
            Err(StoreError::Internal(_))
        ));

        pool.inner().close().await;
        assert!(matches!(
            store.get_lease(&missing).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            store.revoke_lease(&missing).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            store.renew_lease(&missing, 60).await,
            Err(StoreError::Unavailable(_))
        ));
        let tenant = Uuid::now_v7().to_string();
        assert!(matches!(
            store.list_leases(&tenant, None).await,
            Err(StoreError::Unavailable(_))
        ));
        assert!(matches!(
            store.list_stale_active_leases().await,
            Err(StoreError::Unavailable(_))
        ));
    }
}
