//! PostgreSQL-backed implementation of `AuditStoreBackend`.
//!
//! Delegates all storage operations to `wslvault_storage::audit_store`,
//! converting between the service-level `AuditRecord` type and the storage
//! crate's `StoredAuditEvent` type.
//!
//! Any errors returned by the storage layer are logged and swallowed for
//! `insert_record` (to match the infallible in-memory signature), and
//! converted to empty result sets for queries.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tracing::error;

use wslvault_storage::audit_store::{self, StoredAuditEvent};
use wslvault_storage::pool::DbPool;

use crate::store::{AuditRecord, AuditStoreBackend};

/// PostgreSQL-backed audit store.
///
/// Uses a shared `DbPool` cloned from the service's connection pool.
pub struct PgAuditBackend {
    pool: DbPool,
    signer: crate::integrity::AuditSigner,
}

impl PgAuditBackend {
    /// Construct a new `PgAuditBackend` using the provided connection pool.
    pub fn new(pool: DbPool, signer: crate::integrity::AuditSigner) -> Self {
        Self { pool, signer }
    }
}

/// Convert an `AuditRecord` (service layer) into a `StoredAuditEvent` (storage layer).
fn record_to_stored(record: AuditRecord) -> StoredAuditEvent {
    StoredAuditEvent {
        id: record.id,
        tenant_id: record.tenant_id,
        principal_id: record.principal_id,
        action: record.action,
        resource: record.resource,
        outcome: record.outcome,
        outcome_detail: record.outcome_detail,
        details: record.details,
        client_ip: record.client_ip,
        signature: record.signature,
        timestamp: record.timestamp,
        seq: record.seq,
        prev_hash: record.prev_hash,
    }
}

/// Convert a `StoredAuditEvent` (storage layer) back into an `AuditRecord` (service layer).
fn stored_to_record(event: StoredAuditEvent) -> AuditRecord {
    AuditRecord {
        id: event.id,
        tenant_id: event.tenant_id,
        principal_id: event.principal_id,
        action: event.action,
        resource: event.resource,
        outcome: event.outcome,
        outcome_detail: event.outcome_detail,
        details: event.details,
        client_ip: event.client_ip,
        signature: event.signature,
        timestamp: event.timestamp,
        seq: event.seq,
        prev_hash: event.prev_hash,
        verified: None,
    }
}

#[async_trait]
impl AuditStoreBackend for PgAuditBackend {
    /// Persist the record to PostgreSQL, linked into the tenant's hash chain.
    ///
    /// Errors propagate. This used to log and return `()`, so a failed insert
    /// left the audited operation succeeding with no record of it — the exact
    /// inverse of what an audit log is for.
    ///
    /// The signature is computed inside the storage transaction, once the
    /// chain position is known, so it commits to `seq` and `prev_hash` as well
    /// as the record's own fields.
    async fn insert_record(&self, record: AuditRecord) -> Result<(), String> {
        let record = record.normalized();
        let signing_key = self.signer.key_for(&record.tenant_id);
        let record_for_signing = record.clone();
        let event = record_to_stored(record);

        audit_store::insert_event_chained(&self.pool, &event, move |seq, prev_hash| {
            crate::integrity::sign_event_chained(&record_for_signing, &signing_key, seq, prev_hash)
        })
        .await
        .map(|_| ())
        .map_err(|err| {
            error!(
                event_id = %event.id,
                error = %err,
                "failed to persist audit event to PostgreSQL"
            );
            err.to_string()
        })
    }

    async fn chain_breaks(&self, tenant_id: &str) -> Result<Vec<(i64, String)>, String> {
        audit_store::audit_chain_breaks(&self.pool, tenant_id)
            .await
            .map_err(|e| e.to_string())
    }

    /// Query events from PostgreSQL with optional filters, verifying each
    /// record's signature as it is read.
    ///
    /// A database error now propagates. It used to be logged and turned into an
    /// empty page, so an operator investigating an incident was shown "no
    /// events" — indistinguishable from "nothing happened" — when the truth was
    /// that the query had failed.
    ///
    /// Records whose signature does not verify are returned with
    /// `verified: Some(false)` rather than dropped: silently hiding them would
    /// let an attacker who tampered with a record also make it disappear from
    /// the answer.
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
        // The storage layer uses i32 for limit/offset; clamp to i32::MAX.
        let pg_limit = limit.min(i32::MAX as usize) as i32;
        let pg_offset = offset.min(i32::MAX as usize) as i32;

        match audit_store::query_events(
            &self.pool,
            Some(tenant_id),
            start_time,
            end_time,
            action_filter,
            principal_filter,
            pg_limit,
            pg_offset,
        )
        .await
        {
            Ok((events, total)) => {
                let mut tampered = 0usize;
                let records: Vec<AuditRecord> = events
                    .into_iter()
                    .map(|e| {
                        let mut r = stored_to_record(e);
                        let sig = r.signature.clone();
                        // Keyed by the stored tenant id, which is what signed it.
                        let key = self.signer.key_for(&r.tenant_id);
                        let ok = crate::integrity::verify_signature(&r, &key, &sig);
                        if !ok {
                            tampered += 1;
                        }
                        r.verified = Some(ok);
                        r
                    })
                    .collect();

                if tampered > 0 {
                    error!(
                        tenant_id = %tenant_id,
                        tampered,
                        "audit records failed signature verification — the log has been modified"
                    );
                }
                Ok((records, total as usize))
            }
            Err(err) => {
                error!(
                    tenant_id = %tenant_id,
                    error = %err,
                    "failed to query audit events from PostgreSQL"
                );
                Err(err.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::AuditStoreBackend;

    /// A record written through Postgres must verify when read back. Every
    /// one used to come back `verified: false`.
    #[tokio::test]
    async fn a_record_verifies_after_a_postgres_round_trip() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let config = wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        };
        let Ok(pool) = DbPool::connect(&config).await else {
            return;
        };
        let store = PgAuditBackend::new(pool, crate::integrity::AuditSigner::from_key(&[9u8; 32]));
        let tenant = uuid::Uuid::now_v7();
        let record = AuditRecord {
            id: uuid::Uuid::now_v7(),
            // Uppercase, an inet, and a nanosecond timestamp: the three
            // fields Postgres hands back changed.
            tenant_id: tenant.to_string().to_uppercase(),
            principal_id: "user-1".into(),
            action: "secret.read".into(),
            resource: "secret/app".into(),
            outcome: "success".into(),
            outcome_detail: String::new(),
            details: serde_json::json!({ "b": 1, "a": [1.5, "x"] }),
            client_ip: "10.0.0.1".into(),
            signature: String::new(),
            timestamp: chrono::Utc::now(),
            seq: 0,
            prev_hash: String::new(),
            verified: None,
        };
        store.insert_record(record).await.unwrap();

        let (records, _) = store
            .query_events(&tenant.to_string(), None, None, None, None, 10, 0)
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].verified, Some(true), "{:?}", records[0]);
        assert_eq!(records[0].client_ip, "10.0.0.1");
    }
}
