//! Replication event producer: serves this region's outbox to peer regions.
//!
//! A peer resumes from the position (`txid`, `seq`) of the last event it
//! applied. Only events whose transaction is older than every transaction still
//! running are served, so no event can appear behind a position a peer has
//! already read past (044_replication_cursor.sql).

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Json;
use serde::Deserialize;
use tracing::{error, warn};
use wslvault_storage::pool::DbPool;

use crate::consumer::ReplicationEvent;

#[derive(Deserialize, Default)]
pub struct EventsQuery {
    /// The requesting region's ID (so we exclude their own events).
    pub source_region: Option<String>,
    /// The position of the last event the peer applied.
    pub after_txid: Option<i64>,
    pub after_event_seq: Option<i64>,
    /// That event's id, which must still be in this outbox.
    pub after_event_id: Option<uuid::Uuid>,
    /// The pre-044 cursor: how many events the peer has received. Served by
    /// the old query, unless `cursor=v2` asks for it to be turned into a
    /// position first.
    pub after_seq: Option<i64>,
    pub cursor: Option<String>,
    /// Maximum number of events to return.
    pub limit: Option<i64>,
    /// The newest migration the peer's applier knows (51: `tenant_erase`).
    /// Absent from an agent that predates 051.
    pub applier: Option<i64>,
}

type Row = (
    uuid::Uuid,
    String,
    String,
    serde_json::Value,
    serde_json::Value,
    chrono::DateTime<chrono::Utc>,
    i64,
    i64,
);

/// Erases a tenant (051). Only an applier that knows it may be served it.
const TENANT_ERASE_EVENT: &str = "tenant_erase";

const COLUMNS: &str =
    "id, event_type, source_region, payload, vector_clock, created_at, txid::text::bigint, seq";

/// Serve pending replication events for a peer region.
///
/// `GET /v1/replication/events?source_region=X&after_txid=T&after_event_seq=S&limit=100`
pub async fn get_events_handler(
    State(pool): State<DbPool>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<ReplicationEvent>>, (StatusCode, String)> {
    let Some(region) = q.source_region.as_deref() else {
        return Ok(Json(Vec::new()));
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let offset = q.after_seq.unwrap_or(0);
    // Only an agent from before 044, rolled back to, sends a negative offset:
    // the stored form of a frozen offset (consumer.rs `stored_offset`). Served
    // from anywhere, it would replay through an applier that undoes newer
    // API key edits. Refuse until it is rolled forward; not with 409, which
    // tells an upgraded agent to halt.
    if offset < 0 {
        let msg = "this peer's agent predates 044 but its cursor is a position: roll it \
                   forward to resume replication from here"
            .to_string();
        warn!(peer = region, "{msg}");
        return Err((StatusCode::BAD_REQUEST, msg));
    }
    let db = pool.inner();

    // The last event the peer read from here must still be here. If not, this
    // database was restored, or failed over and lost its last commits, and its
    // transaction ids may be reused below the peer's position: serving from
    // there could skip events, so say so instead.
    if let (Some(txid), Some(seq), Some(id)) = (q.after_txid, q.after_event_seq, q.after_event_id) {
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM system.replication_events
                            WHERE txid = $1::bigint::text::xid8 AND seq = $2 AND id = $3)",
        )
        .bind(txid)
        .bind(seq)
        .bind(id)
        .fetch_one(db)
        .await
        .map_err(|e| internal("check the replication position", e))?;
        if !held {
            let msg = format!(
                "event {id} at position ({txid}, {seq}) is not in this outbox: was this \
                 database restored, or did it fail over? Reset the peer's cursor in \
                 system.region_sequences to replay"
            );
            error!(peer = region, "{msg}");
            return Err((StatusCode::CONFLICT, msg));
        }
    }

    let foreign = foreign_txids(db)
        .await
        .map_err(|e| internal("check the outbox's transaction ids", e))?;
    if foreign {
        let msg = "this outbox holds transaction ids from another cluster (a logical \
                   restore?): run UPDATE system.replication_events SET txid = '1' on it"
            .to_string();
        error!(peer = region, "{msg}");
        return Err((StatusCode::SERVICE_UNAVAILABLE, msg));
    }

    let rows: Result<Vec<Row>, sqlx::Error> = match (q.after_txid, q.after_event_seq) {
        (Some(txid), Some(seq)) => {
            sqlx::query_as(&format!(
                "SELECT {COLUMNS} FROM system.replication_events
                 WHERE source_region <> $1
                   AND (txid, seq) > ($2::bigint::text::xid8, $3)
                   AND txid < pg_snapshot_xmin(pg_current_snapshot())
                 ORDER BY replication_events.txid, replication_events.seq
                 LIMIT $4"
            ))
            .bind(region)
            .bind(txid)
            .bind(seq)
            .bind(limit)
            .fetch_all(db)
            .await
        }
        // A peer upgrading from the offset cursor. Resume at the first event
        // created no earlier than the one its offset names: that re-serves the
        // events sharing that created_at, which the old query skipped, and
        // re-applying an event is harmless.
        _ if q.cursor.as_deref() == Some("v2") => {
            sqlx::query_as(&format!(
                "SELECT {COLUMNS} FROM system.replication_events
                 WHERE source_region <> $1
                   AND (txid, seq) >= (
                       SELECT txid, seq FROM system.replication_events
                       WHERE created_at >= COALESCE(
                           (SELECT created_at FROM system.replication_events
                            ORDER BY created_at OFFSET $2 LIMIT 1),
                           '-infinity')
                       ORDER BY txid, seq LIMIT 1)
                   AND txid < pg_snapshot_xmin(pg_current_snapshot())
                 ORDER BY replication_events.txid, replication_events.seq
                 LIMIT $3"
            ))
            .bind(region)
            .bind(offset)
            .bind(limit)
            .fetch_all(db)
            .await
        }
        // A peer that predates 044. Its own arithmetic expects this query.
        _ => {
            sqlx::query_as(&format!(
                "SELECT {COLUMNS} FROM system.replication_events
                 WHERE source_region <> $1
                   AND created_at > COALESCE(
                       (SELECT created_at FROM system.replication_events
                        ORDER BY created_at OFFSET $2 LIMIT 1),
                       '1970-01-01'::timestamptz)
                 ORDER BY created_at ASC
                 LIMIT $3"
            ))
            .bind(region)
            .bind(offset)
            .bind(limit)
            .fetch_all(db)
            .await
        }
    };
    let mut rows = rows.map_err(|e| internal("read the replication outbox", e))?;

    // An agent that predates 051 skips an event type it does not know and
    // moves on, so a tenant erased here would keep its data in its region for
    // good. Serve it what comes before the first erasure, then hold its stream
    // there until it is rolled forward. Not with 409, which halts an agent.
    let held = rows
        .iter()
        .position(|r| r.1 == TENANT_ERASE_EVENT)
        .filter(|_| q.applier.unwrap_or(0) < 51);
    crate::metrics::PEER_HELD
        .with_label_values(&[region])
        .set(if held.is_some() { 1.0 } else { 0.0 });
    if let Some(at) = held {
        let msg = format!(
            "holding replication to peer {region} at a tenant erasure: its agent predates \
             051 and would skip it. Roll that agent forward to resume"
        );
        warn!(peer = region, "{msg}");
        if at == 0 {
            return Err((StatusCode::BAD_REQUEST, msg));
        }
        rows.truncate(at);
    }

    // A short page looks like "caught up" to the peer even when committed
    // events are being held back behind an older open transaction. Report how
    // long the oldest of them has waited.
    let positioned = q.after_txid.is_some() || q.cursor.as_deref() == Some("v2");
    if positioned && (rows.len() as i64) < limit {
        let held: Option<f64> = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM now() - min(created_at))::float8
             FROM system.replication_events
             WHERE txid >= pg_snapshot_xmin(pg_current_snapshot())",
        )
        .fetch_one(db)
        .await
        .map_err(|e| internal("measure the held-back outbox", e))?;
        crate::metrics::OUTBOX_HELD_SECONDS.set(held.unwrap_or(0.0).max(0.0));
    }

    Ok(Json(
        rows.into_iter()
            .map(
                |(id, event_type, source_region, payload, vector_clock, created_at, txid, seq)| {
                    ReplicationEvent {
                        id,
                        event_type,
                        source_region,
                        payload,
                        vector_clock,
                        created_at,
                        txid: Some(txid),
                        seq: Some(seq),
                    }
                },
            )
            .collect(),
    ))
}

/// Events carrying transaction ids this cluster has not reached came from
/// another one: a logical restore (pg_dump) that was not rebaselined. They
/// would be held back, and newer events served ahead of them.
async fn foreign_txids<'e>(db: impl sqlx::PgExecutor<'e>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(txid) >= pg_snapshot_xmax(pg_current_snapshot()), false)
         FROM system.replication_events",
    )
    .fetch_one(db)
    .await
}

fn internal(what: &str, e: sqlx::Error) -> (StatusCode, String) {
    error!(error = %e, "could not {what}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("could not {what}"),
    )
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
                .expect("DATABASE_URL is set but unreachable"),
        )
    }

    async fn page(pool: &DbPool, after: (i64, i64), marker: &str) -> Vec<String> {
        let Json(events) = get_events_handler(
            State(pool.clone()),
            Query(EventsQuery {
                source_region: Some("peer".into()),
                after_txid: Some(after.0),
                after_event_seq: Some(after.1),
                limit: Some(1000),
                applier: Some(51),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        events
            .into_iter()
            .filter(|e| e.payload["marker"] == marker)
            .map(|e| e.payload["n"].as_str().unwrap().to_owned())
            .collect()
    }

    /// A transaction that began first but commits last must not be skipped:
    /// nothing after it is served until it ends, and then both are, in order.
    #[tokio::test]
    async fn a_late_commit_is_not_skipped() {
        let Some(pool) = pool().await else {
            return;
        };
        let db = pool.inner();
        let marker = uuid::Uuid::now_v7().to_string();
        let insert = "INSERT INTO system.replication_events (event_type, source_region, payload)
                      VALUES ('region_failover', 'here', jsonb_build_object('marker', $1::text, 'n', $2::text))";

        let start: (i64, i64) = sqlx::query_as(
            "SELECT txid::text::bigint, seq FROM system.replication_events
             ORDER BY txid DESC, seq DESC LIMIT 1",
        )
        .fetch_optional(db)
        .await
        .unwrap()
        .unwrap_or((0, 0));

        let mut slow = db.begin().await.unwrap();
        sqlx::query(insert)
            .bind(&marker)
            .bind("slow")
            .execute(&mut *slow)
            .await
            .unwrap();
        sqlx::query(insert)
            .bind(&marker)
            .bind("fast")
            .execute(db)
            .await
            .unwrap();

        assert!(
            page(&pool, start, &marker).await.is_empty(),
            "nothing may be served past an open transaction"
        );
        slow.commit().await.unwrap();
        // Another test's open transaction can hold the outbox back briefly.
        let mut served = Vec::new();
        for _ in 0..50 {
            served = page(&pool, start, &marker).await;
            if served.len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(served, ["slow", "fast"]);
    }

    /// A position whose event this outbox no longer holds (a restore, or a
    /// failover that lost commits) is refused, not served from.
    #[tokio::test]
    async fn a_position_from_another_history_is_refused() {
        let Some(pool) = pool().await else {
            return;
        };
        let (txid, seq, id): (i64, i64, uuid::Uuid) = sqlx::query_as(
            "INSERT INTO system.replication_events (event_type, source_region, payload)
             VALUES ('region_failover', 'here', '{}')
             RETURNING txid::text::bigint, seq, id",
        )
        .fetch_one(pool.inner())
        .await
        .unwrap();
        let ask = |id| {
            get_events_handler(
                State(pool.clone()),
                Query(EventsQuery {
                    source_region: Some("peer".into()),
                    after_txid: Some(txid),
                    after_event_seq: Some(seq),
                    after_event_id: Some(id),
                    applier: Some(51),
                    ..Default::default()
                }),
            )
        };
        assert!(ask(id).await.is_ok());
        let refused = ask(uuid::Uuid::now_v7()).await.unwrap_err();
        assert_eq!(refused.0, StatusCode::CONFLICT);
    }

    /// A rolled-back agent's stored offset is refused, not served from: it
    /// would replay the outbox through the old applier.
    #[tokio::test]
    async fn a_rolled_back_agents_offset_is_refused() {
        let Some(pool) = pool().await else {
            return;
        };
        sqlx::query(
            "INSERT INTO system.replication_events (event_type, source_region, payload)
             VALUES ('region_failover', 'here', '{}')",
        )
        .execute(pool.inner())
        .await
        .unwrap();
        let ask = |after_seq| {
            get_events_handler(
                State(pool.clone()),
                Query(EventsQuery {
                    source_region: Some("peer".into()),
                    after_seq: Some(after_seq),
                    // Not held at an erasure another test left in the outbox.
                    applier: Some(51),
                    ..Default::default()
                }),
            )
        };
        assert!(ask(0).await.is_ok());
        let refused = ask(-1).await.unwrap_err();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
    }

    /// Events restored from another cluster, ahead of this one's transaction
    /// ids, are noticed; rebaselining them clears it.
    #[tokio::test]
    async fn a_restored_outbox_is_noticed() {
        let Some(pool) = pool().await else {
            return;
        };
        let mut tx = pool.inner().begin().await.unwrap();
        assert!(!foreign_txids(&mut *tx).await.unwrap());
        sqlx::query(
            "INSERT INTO system.replication_events (event_type, source_region, payload, txid)
             VALUES ('region_failover', 'elsewhere', '{}', '999999999999')",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(foreign_txids(&mut *tx).await.unwrap());
        sqlx::query(
            "UPDATE system.replication_events SET txid = '1' WHERE source_region = 'elsewhere'",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        assert!(!foreign_txids(&mut *tx).await.unwrap());
    }

    /// An agent that predates 051 is served the events before a tenant
    /// erasure, then held there with a 400 (not a 409, which halts it); one
    /// that applies erasures is served past it.
    #[tokio::test]
    async fn an_old_agent_is_held_at_a_tenant_erasure() {
        let Some(pool) = pool().await else {
            return;
        };
        let marker = uuid::Uuid::now_v7().to_string();
        let start: (i64, i64) = sqlx::query_as(
            "SELECT txid::text::bigint, seq FROM system.replication_events
             ORDER BY txid DESC, seq DESC LIMIT 1",
        )
        .fetch_optional(pool.inner())
        .await
        .unwrap()
        .unwrap_or((0, 0));
        let mut tx = pool.inner().begin().await.unwrap();
        for (event_type, n) in [
            ("region_failover", "before"),
            ("tenant_erase", "erase"),
            ("region_failover", "after"),
        ] {
            sqlx::query(
                "INSERT INTO system.replication_events (event_type, source_region, payload)
                 VALUES ($1, 'here', jsonb_build_object('marker', $2::text, 'n', $3::text))",
            )
            .bind(event_type)
            .bind(&marker)
            .bind(n)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();

        let ask = |after: (i64, i64), applier: Option<i64>| {
            let (pool, marker) = (pool.clone(), marker.clone());
            async move {
                get_events_handler(
                    State(pool),
                    Query(EventsQuery {
                        source_region: Some("old-peer".into()),
                        after_txid: Some(after.0),
                        after_event_seq: Some(after.1),
                        limit: Some(1000),
                        applier,
                        ..Default::default()
                    }),
                )
                .await
                .map(|Json(events)| {
                    events
                        .into_iter()
                        .filter(|e| e.payload["marker"] == marker)
                        .map(|e| (e.payload["n"].as_str().unwrap().to_owned(), e.txid, e.seq))
                        .collect::<Vec<_>>()
                })
            }
        };
        // Another test's open transaction can hold the outbox back briefly.
        let mut new = Vec::new();
        for _ in 0..50 {
            new = ask(start, Some(51)).await.unwrap();
            if new.len() == 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let names: Vec<&str> = new.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["before", "erase", "after"]);
        let before = (new[0].1.unwrap(), new[0].2.unwrap());
        let held = || {
            crate::metrics::PEER_HELD
                .with_label_values(&["old-peer"])
                .get()
        };
        assert_eq!(held(), 0.0);

        // Asked from just before "before", so no other test's erasure is
        // served first.
        let old = ask((before.0, before.1 - 1), None).await.unwrap();
        let names: Vec<&str> = old.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            names,
            ["before"],
            "an old agent was served a tenant erasure"
        );
        assert_eq!(held(), 1.0);
        let refused = ask(before, None).await.unwrap_err();
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
        assert!(refused.1.contains("old-peer"), "{}", refused.1);
        assert_eq!(ask(before, Some(51)).await.unwrap().len(), 2);
        assert_eq!(held(), 0.0);
    }
}
