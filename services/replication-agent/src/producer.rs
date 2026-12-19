//! Replication event producer: serves this region's outbox to peer regions.
//!
//! A peer resumes from the position (`txid`, `seq`) of the last event it
//! applied. Only events whose transaction is older than every transaction still
//! running are served, so no event can appear behind a position a peer has
//! already read past (044_replication_cursor.sql).
//!
//! The outbox keeps 14 days of the events every peer has read (057): see
//! [`run_pruner`].

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Json;
use serde::Deserialize;
use sqlx::PgConnection;
use tracing::{debug, error, info, warn};
use wslvault_cluster::leader::LeaderElector;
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

    let foreign = foreign_txids(db)
        .await
        .map_err(|e| internal("check the outbox's transaction ids", e))?;
    if foreign {
        let msg = "this outbox holds transaction ids from another cluster (a logical \
                   restore?): run SELECT system.rebaseline_outbox(); on it, never the older \
                   UPDATE system.replication_events SET txid = '1'"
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

    // Checked after the read, so the read cannot have missed events that a
    // prune committed before it: such a prune shows here.
    let after = q.after_txid.zip(q.after_event_seq);
    let mut conn = db
        .acquire()
        .await
        .map_err(|e| internal("check the replication position", e))?;
    if let Some(msg) = refusal(&mut conn, after, q.after_event_id)
        .await
        .map_err(|e| internal("check the replication position", e))?
    {
        error!(peer = region, "{msg}");
        return Err((StatusCode::CONFLICT, msg));
    }
    // Only a position verified above: that of an event this outbox holds, or
    // of the stub.
    if let (Some(after), Some(_)) = (after, q.after_event_id) {
        record_read(&mut conn, region, after)
            .await
            .map_err(|e| internal("record the peer's position", e))?;
    }
    drop(conn);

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
/// would be held back, and newer events served ahead of them. So would the
/// position the outbox was pruned up to, after a rebaseline that missed it.
async fn foreign_txids<'e>(db: impl sqlx::PgExecutor<'e>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(txid) >= pg_snapshot_xmax(pg_current_snapshot()), false)
         FROM (SELECT max(txid) AS txid FROM system.replication_events
               UNION ALL SELECT txid FROM system.replication_pruned) t",
    )
    .fetch_one(db)
    .await
}

/// Why a peer may not be served from the position it asks from (`after`,
/// with the id of the event there), or from an offset (`after` None).
async fn refusal(
    conn: &mut PgConnection,
    after: Option<(i64, i64)>,
    id: Option<uuid::Uuid>,
) -> Result<Option<String>, sqlx::Error> {
    // The events before the stub were pruned. A peer that had not read up to
    // it would be served past them. One at the stub is checked below: the
    // stub stays in the outbox.
    if let Some((txid, seq, stub)) = pruned_to(&mut *conn).await? {
        if after.is_none_or(|at| at < (txid, seq)) {
            return Ok(Some(format!(
                "this outbox no longer holds the events after this peer's position: it keeps \
                 {RETENTION_DAYS} days of the events every peer has read, and has pruned up to \
                 ({txid}, {seq}). To resume from there, losing what was pruned, set cursor_txid \
                 = '{txid}', cursor_seq = {seq}, cursor_event_id = '{stub}' and halted_reason = \
                 NULL in the peer's row of system.region_sequences; or rebuild the peer region \
                 from a copy of this database"
            )));
        }
    }
    // The last event the peer read from here must still be here. If not, this
    // database was restored, or failed over and lost its last commits, and its
    // transaction ids may be reused below the peer's position: serving from
    // there could skip events, so say so instead.
    if let (Some((txid, seq)), Some(id)) = (after, id) {
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM system.replication_events
                            WHERE txid = $1::bigint::text::xid8 AND seq = $2 AND id = $3)",
        )
        .bind(txid)
        .bind(seq)
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        if !held {
            return Ok(Some(format!(
                "event {id} at position ({txid}, {seq}) is not in this outbox: was this \
                 database restored, or did it fail over? Reset the peer's cursor in \
                 system.region_sequences to replay"
            )));
        }
    }
    Ok(None)
}

/// The position and id of the newest event pruned, if the outbox has been
/// pruned. Kept in a row of its own, not read off the head of the outbox: a
/// rebaseline can reorder what is left (system.rebaseline_outbox()).
async fn pruned_to(conn: &mut PgConnection) -> Result<Option<(i64, i64, uuid::Uuid)>, sqlx::Error> {
    sqlx::query_as("SELECT txid::text::bigint, seq, event_id FROM system.replication_pruned")
        .fetch_optional(conn)
        .await
}

/// Record that `peer` has read up to `at`. When it last moved is kept while
/// it asks from the same position.
async fn record_read(
    conn: &mut PgConnection,
    peer: &str,
    at: (i64, i64),
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO system.replication_peer_reads AS r (peer_region, txid, seq)
         VALUES ($1, $2::bigint::text::xid8, $3)
         ON CONFLICT (peer_region) DO UPDATE
         SET txid = EXCLUDED.txid, seq = EXCLUDED.seq, moved_at = now()
         WHERE (r.txid, r.seq) IS DISTINCT FROM (EXCLUDED.txid, EXCLUDED.seq)",
    )
    .bind(peer)
    .bind(at.0)
    .bind(at.1)
    .execute(conn)
    .await?;
    Ok(())
}

/// How long the outbox keeps an event every peer has read, and how long a
/// peer whose position has not moved holds back the events it has not.
pub const RETENTION_DAYS: i32 = 14;
const PRUNE_EVERY: Duration = Duration::from_secs(600);
/// Per batch, each its own transaction.
const PRUNE_BATCH: i64 = 1000;
/// Between batches, to spread the WAL a backlog makes, and standby lag.
const PRUNE_PAUSE: Duration = Duration::from_millis(100);
/// Per run: a backlog of millions drains over several runs.
const PRUNE_BUDGET: Duration = Duration::from_secs(180);

/// Prune the outbox every 10 minutes, on the leader, and report each peer's
/// state, on every replica. The first run waits one interval, so peers have
/// recorded their positions with this agent. `peers`: the configured peers'
/// region ids, which they send as `source_region`.
pub async fn run_pruner(pool: DbPool, elector: Arc<LeaderElector>, peers: Vec<String>) {
    let mut every =
        tokio::time::interval_at(tokio::time::Instant::now() + PRUNE_EVERY, PRUNE_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        if elector.is_leader() {
            if let Err(e) = prune(&pool, || elector.is_leader(), &peers).await {
                error!(error = %e, "could not prune the replication outbox; trying again next run");
            }
        }
        if let Err(e) = report_peers(&pool).await {
            error!(error = %e, "could not report the peers' replication positions");
        }
    }
}

/// One run: batches until nothing more is due, the budget is spent or
/// leadership is lost (`leading`).
async fn prune(
    pool: &DbPool,
    leading: impl Fn() -> bool,
    peers: &[String],
) -> Result<(), sqlx::Error> {
    seed_peers(&mut *pool.inner().acquire().await?, peers).await?;
    let started = std::time::Instant::now();
    let cutoff = chrono::Utc::now() - chrono::Duration::days(RETENTION_DAYS.into());
    let (mut deleted, mut batches, mut done) = (0, 0, false);
    while started.elapsed() < PRUNE_BUDGET && leading() {
        let mut tx = pool.inner().begin().await?;
        let n = prune_batch(&mut tx, cutoff).await?;
        tx.commit().await?;
        if n == 0 {
            done = true;
            break;
        }
        deleted += n;
        batches += 1;
        tokio::time::sleep(PRUNE_PAUSE).await;
    }
    if deleted > 0 {
        info!(
            deleted,
            batches,
            seconds = started.elapsed().as_secs(),
            more_due = !done,
            "pruned the replication outbox"
        );
    } else {
        debug!("nothing in the replication outbox is due for pruning");
    }
    Ok(())
}

/// A configured peer that has not asked from a position here holds the
/// outbox back as having read nothing, until it does, or for 14 days. Peers
/// upgrading from an agent before 044 ask by offset, which records nothing:
/// without this the first runs would prune what they have not read.
async fn seed_peers(conn: &mut PgConnection, peers: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO system.replication_peer_reads (peer_region, txid, seq)
         SELECT unnest($1::text[]), '0', 0
         ON CONFLICT (peer_region) DO NOTHING",
    )
    .bind(peers)
    .execute(conn)
    .await?;
    Ok(())
}

/// The head of the outbox, up to a batch: what [`prune_batch`] may delete.
/// ORDER BY names the table's columns: the bare names would be the bigint
/// outputs, and the sort would not use idx_replication_events_cursor but read
/// the whole outbox. No event can join this prefix later: those of
/// transactions older than every one still running are all there.
const PRUNE_HEAD: &str = "SELECT txid::text::bigint, seq, id, created_at < $3
     FROM system.replication_events
     WHERE txid < pg_snapshot_xmin(pg_current_snapshot())
       AND ($1::bigint IS NULL OR (txid, seq) <= ($1::bigint::text::xid8, $2))
     ORDER BY replication_events.txid, replication_events.seq
     LIMIT $4";

/// Delete up to a batch of the oldest events that are older than `cutoff`
/// and that every peer whose position moved in the last RETENTION_DAYS has
/// read, in the caller's transaction. The newest of them stays as a stub:
/// see [`refusal`]. Returns how many it deleted, 0 once nothing is due.
async fn prune_batch(
    conn: &mut PgConnection,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> Result<u64, sqlx::Error> {
    // One pruner at a time: a deposed leader may be finishing a run.
    let ours: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtext('wslvault:replication'), hashtext('prune'))",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !ours {
        return Ok(0);
    }
    // Row locks only, held by a scrub or an erasure: wait briefly, then try
    // again next run.
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(&mut *conn)
        .await?;
    // The least advanced peer that is still moving.
    let horizon: Option<(i64, i64)> = sqlx::query_as(
        "SELECT txid::text::bigint, seq FROM system.replication_peer_reads
         WHERE moved_at > now() - make_interval(days => $1)
         ORDER BY replication_peer_reads.txid, replication_peer_reads.seq LIMIT 1",
    )
    .bind(RETENTION_DAYS)
    .fetch_optional(&mut *conn)
    .await?;
    let head: Vec<(i64, i64, uuid::Uuid, bool)> = sqlx::query_as(PRUNE_HEAD)
        .bind(horizon.map(|h| h.0))
        .bind(horizon.map(|h| h.1))
        .bind(cutoff)
        .bind(PRUNE_BATCH)
        .fetch_all(&mut *conn)
        .await?;
    let Some(&(txid, seq, stub, _)) = head.iter().take_while(|e| e.3).last() else {
        return Ok(0);
    };
    let deleted = sqlx::query(
        "DELETE FROM system.replication_events WHERE (txid, seq) < ($1::bigint::text::xid8, $2)",
    )
    .bind(txid)
    .bind(seq)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if deleted == 0 {
        // Only the stub is due.
        return Ok(0);
    }
    sqlx::query(
        "UPDATE system.replication_events SET payload = '{\"pruned\": true}' WHERE id = $1",
    )
    .bind(stub)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM system.replication_event_versions WHERE event_id = $1")
        .bind(stub)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO system.replication_pruned (txid, seq, event_id)
         VALUES ($1::bigint::text::xid8, $2, $3)
         ON CONFLICT (id) DO UPDATE
         SET txid = EXCLUDED.txid, seq = EXCLUDED.seq, event_id = EXCLUDED.event_id,
             pruned_at = now()",
    )
    .bind(txid)
    .bind(seq)
    .bind(stub)
    .execute(&mut *conn)
    .await?;
    Ok(deleted)
}

/// A peer that has read from here, as [`peer_states`] reports it.
#[derive(Debug, PartialEq)]
struct PeerState {
    peer: String,
    /// Pruning has passed its position: it is refused until reset.
    pruned_past: bool,
    /// How old the next event it has to read is; 0 when it has read every
    /// event it can be served.
    unread_seconds: f64,
    moved_at: chrono::DateTime<chrono::Utc>,
}

async fn peer_states(conn: &mut PgConnection) -> Result<Vec<PeerState>, sqlx::Error> {
    let rows: Vec<(String, bool, f64, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        // Every event here is this region's own (the applier's writes are not
        // announced), so the next one after a peer's position is the next it
        // has to read.
        "SELECT r.peer_region,
                COALESCE((SELECT (p.txid, p.seq) > (r.txid, r.seq)
                          FROM system.replication_pruned p), false),
                COALESCE((SELECT EXTRACT(EPOCH FROM now() - e.created_at)::float8
                          FROM system.replication_events e
                          WHERE (e.txid, e.seq) > (r.txid, r.seq)
                            AND e.txid < pg_snapshot_xmin(pg_current_snapshot())
                          ORDER BY e.txid, e.seq LIMIT 1), 0),
                r.moved_at
         FROM system.replication_peer_reads r
         ORDER BY r.peer_region",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(peer, pruned_past, unread, moved_at)| PeerState {
            peer,
            pruned_past,
            unread_seconds: unread.max(0.0),
            moved_at,
        })
        .collect())
}

async fn report_peers(pool: &DbPool) -> Result<(), sqlx::Error> {
    let states = peer_states(&mut *pool.inner().acquire().await?).await?;
    // Peers whose rows were deleted drop out.
    crate::metrics::PEER_PRUNED_PAST.reset();
    crate::metrics::PEER_UNREAD_SECONDS.reset();
    for state in states {
        let peer = [state.peer.as_str()];
        crate::metrics::PEER_PRUNED_PAST
            .with_label_values(&peer)
            .set(if state.pruned_past { 1.0 } else { 0.0 });
        crate::metrics::PEER_UNREAD_SECONDS
            .with_label_values(&peer)
            .set(state.unread_seconds);
        if state.pruned_past {
            warn!(
                peer = %state.peer,
                moved_at = %state.moved_at,
                "the replication outbox has been pruned past this peer's position: it will \
                 halt when it next asks. Delete its row in system.replication_peer_reads if \
                 the region is gone for good"
            );
        }
    }
    Ok(())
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
        // Its served request records a position (057).
        let _one = PRUNING.lock().await;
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

    /// An event placed at the head of the outbox, below every real
    /// transaction id, written at `created` (a year).
    async fn head_event(
        pool: &DbPool,
        marker: &str,
        n: &str,
        created: i32,
    ) -> (i64, i64, uuid::Uuid) {
        sqlx::query_as(
            "INSERT INTO system.replication_events
                 (event_type, source_region, payload, txid, created_at)
             VALUES ('region_failover', 'here', jsonb_build_object('marker', $1::text, 'n', $2::text),
                     '2', make_timestamptz($3, 1, 1, 0, 0, 0, 'UTC'))
             RETURNING txid::text::bigint, seq, id",
        )
        .bind(marker)
        .bind(n)
        .bind(created)
        .fetch_one(pool.inner())
        .await
        .unwrap()
    }

    /// Pruning, and what it leaves, inside one transaction that is rolled
    /// back: the shared outbox is left as it was. One test at a time takes the
    /// pruner's lock. So does every test whose request records a peer's
    /// position: that row would move the horizon, and the count of positions,
    /// in a test running beside it.
    static PRUNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The outbox is pruned up to the lowest position a peer that has moved
    /// in the last 14 days has read, and only as far as events are old enough.
    /// The newest event pruned stays as a stub: a peer that read it is served
    /// on, one behind it, or asking by offset, is refused as pruned past, not
    /// as lost.
    #[tokio::test]
    async fn the_outbox_keeps_what_a_live_peer_has_not_read() {
        let Some(pool) = pool().await else {
            return;
        };
        let _one = PRUNING.lock().await;
        let marker = uuid::Uuid::now_v7().to_string();
        let mut e = Vec::new();
        for (n, year) in [
            ("1", 2000),
            ("2", 2000),
            ("3", 2000),
            ("4", 2002),
            ("5", 2000),
        ] {
            e.push(head_event(&pool, &marker, n, year).await);
        }
        let pos = |i: usize| (e[i].0, e[i].1);
        let cutoff = chrono::DateTime::parse_from_rfc3339("2001-01-01T00:00:00Z")
            .unwrap()
            .to_utc();

        let mut tx = pool.inner().begin().await.unwrap();
        let peer = |name: &'static str, at: (i64, i64), days_still: i32| {
            sqlx::query(
                "INSERT INTO system.replication_peer_reads (peer_region, txid, seq, moved_at)
                 VALUES ($1, $2::bigint::text::xid8, $3, now() - make_interval(days => $4))
                 ON CONFLICT (peer_region) DO UPDATE
                 SET txid = EXCLUDED.txid, seq = EXCLUDED.seq, moved_at = EXCLUDED.moved_at",
            )
            .bind(name)
            .bind(at.0)
            .bind(at.1)
            .bind(days_still)
        };
        for table in ["replication_peer_reads", "replication_pruned"] {
            sqlx::query(&format!("DELETE FROM system.{table}"))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        // Clear what is ahead of these events: 044's, and earlier runs'.
        sqlx::query(
            "DELETE FROM system.replication_events WHERE (txid, seq) < ($1::bigint::text::xid8, $2)",
        )
        .bind(e[0].0)
        .bind(e[0].1)
        .execute(&mut *tx)
        .await
        .unwrap();
        // A peer that has not moved for 15 days holds nothing back; of those
        // that have, the least advanced does.
        peer("gone", pos(0), 15).execute(&mut *tx).await.unwrap();
        peer("live", pos(1), 0).execute(&mut *tx).await.unwrap();
        peer("ahead", pos(4), 0).execute(&mut *tx).await.unwrap();
        async fn drain(tx: &mut PgConnection, cutoff: chrono::DateTime<chrono::Utc>) -> u64 {
            let mut total = 0;
            loop {
                match prune_batch(tx, cutoff).await.unwrap() {
                    0 => return total,
                    n => total += n,
                }
            }
        }
        // What is left of the marked events: n, and whether it is the stub.
        async fn left(
            tx: &mut PgConnection,
            marker: &str,
            e: &[(i64, i64, uuid::Uuid)],
        ) -> Vec<(usize, bool)> {
            let mut out = Vec::new();
            for (i, (_, _, id)) in e.iter().enumerate() {
                let payload: Option<serde_json::Value> = sqlx::query_scalar(
                    "SELECT payload FROM system.replication_events WHERE id = $1",
                )
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .unwrap();
                if let Some(p) = payload {
                    let stub = p == serde_json::json!({"pruned": true});
                    assert!(stub || p["marker"] == marker, "{p}");
                    out.push((i + 1, stub));
                }
            }
            out
        }

        // Each event carries a version's value, as far as the scrub knows.
        for (_, _, id) in &e {
            sqlx::query(
                "INSERT INTO system.replication_event_versions (version_id, event_id)
                 VALUES (gen_random_uuid(), $1)",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        let mapped = |id: uuid::Uuid| {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM system.replication_event_versions WHERE event_id = $1",
            )
            .bind(id)
        };

        assert!(drain(&mut tx, cutoff).await > 0);
        assert_eq!(
            left(&mut tx, &marker, &e).await,
            [(2, true), (3, false), (4, false), (5, false)],
            "pruned past what the live peer has read, or held back by the gone one"
        );
        // The stub carries no value: no destroy is to scrub it.
        assert_eq!(mapped(e[1].2).fetch_one(&mut *tx).await.unwrap(), 0);
        assert_eq!(mapped(e[2].2).fetch_one(&mut *tx).await.unwrap(), 1);

        // The live peer reads on; event 4 is younger than the cutoff.
        peer("live", pos(4), 0).execute(&mut *tx).await.unwrap();
        drain(&mut tx, cutoff).await;
        assert_eq!(
            left(&mut tx, &marker, &e).await,
            [(3, true), (4, false), (5, false)],
            "pruned an event younger than the cutoff"
        );
        sqlx::query("UPDATE system.replication_events SET created_at = '2000-01-01' WHERE id = $1")
            .bind(e[3].2)
            .execute(&mut *tx)
            .await
            .unwrap();
        drain(&mut tx, cutoff).await;
        assert_eq!(left(&mut tx, &marker, &e).await, [(5, true)]);
        assert_eq!(pruned_to(&mut tx).await.unwrap(), Some(e[4]));

        // A peer that read up to the stub is served on; one behind it, or
        // asking by offset, is refused as pruned past.
        let (txid, seq, stub) = e[4];
        assert_eq!(
            refusal(&mut tx, Some((txid, seq)), Some(stub))
                .await
                .unwrap(),
            None
        );
        for (after, id) in [
            (Some(pos(0)), Some(e[0].2)),
            (Some(pos(3)), Some(e[3].2)),
            (None, None),
        ] {
            let refused = refusal(&mut tx, after, id)
                .await
                .unwrap()
                .expect("served past a gap");
            assert!(
                refused.contains(&format!("pruned up to ({txid}, {seq})"))
                    && refused.contains(&format!(
                        "cursor_txid = '{txid}', cursor_seq = {seq}, cursor_event_id = '{stub}'"
                    )),
                "{refused}"
            );
        }
        // At the stub's position but another event: another history.
        let lost = refusal(&mut tx, Some((txid, seq)), Some(uuid::Uuid::now_v7()))
            .await
            .unwrap()
            .expect("served another history");
        assert!(lost.contains("restored"), "{lost}");

        // The gone peer is reported pruned past, and how old the next event
        // it has to read is (the stub's, from 2000); one with nothing left to
        // read reports 0.
        peer("caught-up", (i64::MAX / 2, 0), 0)
            .execute(&mut *tx)
            .await
            .unwrap();
        let states = peer_states(&mut tx).await.unwrap();
        let state = |name: &str| states.iter().find(|s| s.peer == name).unwrap();
        assert!(state("gone").pruned_past);
        assert!(state("gone").unread_seconds > 20.0 * 365.0 * 86400.0);
        assert!(!state("live").pruned_past);
        assert!(!state("caught-up").pruned_past);
        assert_eq!(state("caught-up").unread_seconds, 0.0);

        // An event after the stub whose transaction began later but took its
        // seq earlier. The older rebaseline (txid only) puts it ahead of the
        // stub: what is left is refused, not served past the gap.
        let x: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO system.replication_events (event_type, source_region, payload, seq)
             VALUES ('region_failover', 'here', jsonb_build_object('marker', $1::text), $2)
             RETURNING id",
        )
        .bind(&marker)
        .bind(e[3].1)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE system.replication_events SET txid = '1'")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(refusal(&mut tx, None, None).await.unwrap().is_some());
        let states = peer_states(&mut tx).await.unwrap();
        assert!(states.iter().any(|s| s.peer == "gone" && s.pruned_past));

        // The rebaseline after a logical restore keeps the stub, and the
        // position pruned up to, below every event left, whatever their
        // order was.
        sqlx::query("SELECT system.rebaseline_outbox()")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(pruned_to(&mut tx).await.unwrap(), Some((1, 0, stub)));
        // The old cluster's positions would let the prune pass what no peer
        // here has read, and keep configured peers from being seeded.
        let positions: i64 =
            sqlx::query_scalar("SELECT count(*) FROM system.replication_peer_reads")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(positions, 0);
        let head: (i64, i64, uuid::Uuid) = sqlx::query_as(
            "SELECT txid::text::bigint, seq, id FROM system.replication_events
             ORDER BY replication_events.txid, replication_events.seq LIMIT 1",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(head, (1, 0, stub));
        assert_eq!(
            refusal(&mut tx, Some((1, 0)), Some(stub)).await.unwrap(),
            None
        );
        assert_eq!(
            refusal(&mut tx, Some((1, e[3].1)), Some(x)).await.unwrap(),
            None
        );
        assert!(refusal(&mut tx, None, None).await.unwrap().is_some());
        // Restored, the position pruned up to keeps the old cluster's
        // transaction id until the rebaseline: this outbox is not served.
        assert!(!foreign_txids(&mut *tx).await.unwrap());
        sqlx::query("UPDATE system.replication_pruned SET txid = '999999999999'")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(foreign_txids(&mut *tx).await.unwrap());
        tx.rollback().await.unwrap();
    }

    /// The prune never passes an event of a transaction still running: one
    /// that took its id before events that committed would land below the
    /// stub, behind a peer that read up to it. A configured peer that has not
    /// asked from a position holds everything back; once no peer is moving,
    /// nothing is held back.
    #[tokio::test]
    async fn the_prune_waits_for_running_transactions_and_new_peers() {
        let Some(pool) = pool().await else {
            return;
        };
        let _one = PRUNING.lock().await;
        let db = pool.inner();
        let insert = "INSERT INTO system.replication_events
                          (event_type, source_region, payload, created_at)
                      VALUES ('region_failover', 'here', '{}', '2000-01-01')
                      RETURNING txid::text::bigint, seq, id";
        let mut slow = db.begin().await.unwrap();
        sqlx::query("SELECT pg_current_xact_id()")
            .execute(&mut *slow)
            .await
            .unwrap();
        let mut done = db.begin().await.unwrap();
        let mut e = Vec::new();
        for _ in 0..3 {
            e.push(
                sqlx::query_as::<_, (i64, i64, uuid::Uuid)>(insert)
                    .fetch_one(&mut *done)
                    .await
                    .unwrap(),
            );
        }
        done.commit().await.unwrap();
        sqlx::query(insert).execute(&mut *slow).await.unwrap();
        let cutoff = chrono::DateTime::parse_from_rfc3339("2001-01-01T00:00:00Z")
            .unwrap()
            .to_utc();

        let mut tx = db.begin().await.unwrap();
        for table in ["replication_peer_reads", "replication_pruned"] {
            sqlx::query(&format!("DELETE FROM system.{table}"))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        // Clear what is ahead of these events: earlier runs', and other
        // tests' (young: they would stop the prune).
        let ahead = "DELETE FROM system.replication_events
                     WHERE (txid, seq) < ($1::bigint::text::xid8, $2)";
        sqlx::query(ahead)
            .bind(e[0].0)
            .bind(e[0].1)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(prune_batch(&mut tx, cutoff).await.unwrap(), 0);
        assert_eq!(pruned_to(&mut tx).await.unwrap(), None);
        slow.rollback().await.unwrap();
        // Other tests' transactions run in this cluster too: wait for those
        // older than the events to end.
        let settled = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !sqlx::query_scalar::<_, bool>(
            "SELECT $1::bigint::text::xid8 < pg_snapshot_xmin(pg_current_snapshot())",
        )
        .bind(e[2].0)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
        {
            assert!(
                std::time::Instant::now() < settled,
                "a transaction never ended"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // Their events, committed since, are ahead of these too.
        sqlx::query(ahead)
            .bind(e[0].0)
            .bind(e[0].1)
            .execute(&mut *tx)
            .await
            .unwrap();

        seed_peers(&mut tx, &["new".to_string()]).await.unwrap();
        assert_eq!(
            prune_batch(&mut tx, cutoff).await.unwrap(),
            0,
            "pruned what a new peer has not read"
        );
        sqlx::query(
            "UPDATE system.replication_peer_reads SET moved_at = now() - interval '15 days'",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        seed_peers(&mut tx, &["new".to_string()]).await.unwrap();
        assert_eq!(prune_batch(&mut tx, cutoff).await.unwrap(), 2);
        assert_eq!(pruned_to(&mut tx).await.unwrap(), Some(e[2]));
        tx.rollback().await.unwrap();
    }

    /// A run gives each configured peer that has not asked from a position
    /// yet a position before every event, which holds the outbox for it
    /// (the_prune_waits_for_running_transactions_and_new_peers): an agent
    /// upgraded from before 044 asks by offset at first, which records
    /// nothing. One already recorded keeps its position.
    #[tokio::test]
    async fn a_run_holds_the_outbox_for_peers_not_yet_seen() {
        let Some(pool) = pool().await else {
            return;
        };
        let _one = PRUNING.lock().await;
        let marker = uuid::Uuid::now_v7();
        let (unseen, seen) = (format!("unseen-{marker}"), format!("seen-{marker}"));
        sqlx::query(
            "INSERT INTO system.replication_peer_reads (peer_region, txid, seq)
             VALUES ($1, '5', 5)",
        )
        .bind(&seen)
        .execute(pool.inner())
        .await
        .unwrap();
        let ran = prune(&pool, || true, &[unseen.clone(), seen.clone()]).await;
        let positions: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT peer_region, txid::text::bigint, seq FROM system.replication_peer_reads
             WHERE peer_region = ANY($1) ORDER BY peer_region DESC",
        )
        .bind(vec![unseen.clone(), seen.clone()])
        .fetch_all(pool.inner())
        .await
        .unwrap();
        sqlx::query("DELETE FROM system.replication_peer_reads WHERE peer_region = ANY($1)")
            .bind(vec![unseen.clone(), seen.clone()])
            .execute(pool.inner())
            .await
            .unwrap();
        ran.unwrap();
        assert_eq!(positions, [(unseen, 0, 0), (seen, 5, 5)]);
    }

    /// The prune reads the head of the outbox along its index, never the
    /// whole outbox and a sort.
    #[tokio::test]
    async fn the_prune_reads_the_head_of_the_outbox_by_its_index() {
        let Some(pool) = pool().await else {
            return;
        };
        let mut tx = pool.inner().begin().await.unwrap();
        // The plan, not the outbox's size, is under test: on a near-empty
        // outbox a scan and a sort cost little. Without either, only an
        // ordered index scan needs no sort.
        for off in ["enable_seqscan", "enable_bitmapscan"] {
            sqlx::query(&format!("SET LOCAL {off} = off"))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        for horizon in [None, Some((1_i64, 1_i64))] {
            let plan: Vec<String> = sqlx::query_scalar(&format!("EXPLAIN {PRUNE_HEAD}"))
                .bind(horizon.map(|h| h.0))
                .bind(horizon.map(|h| h.1))
                .bind(chrono::Utc::now())
                .bind(PRUNE_BATCH)
                .fetch_all(&mut *tx)
                .await
                .unwrap();
            let plan = plan.join("\n");
            assert!(
                plan.contains("idx_replication_events_cursor") && !plan.contains("Sort"),
                "{plan}"
            );
        }
        tx.rollback().await.unwrap();
    }

    /// A served request records the peer's position; asking from the same
    /// position again does not count as moving, so a stuck peer stops holding
    /// the outbox back.
    #[tokio::test]
    async fn a_peers_position_is_recorded_when_it_moves() {
        let Some(pool) = pool().await else {
            return;
        };
        let _one = PRUNING.lock().await;
        let peer = format!("rec-{}", uuid::Uuid::now_v7());
        let mut at = Vec::new();
        for _ in 0..2 {
            at.push(
                sqlx::query_as::<_, (i64, i64, uuid::Uuid)>(
                    "INSERT INTO system.replication_events (event_type, source_region, payload)
                     VALUES ('region_failover', 'here', '{}')
                     RETURNING txid::text::bigint, seq, id",
                )
                .fetch_one(pool.inner())
                .await
                .unwrap(),
            );
        }
        let ask = |(txid, seq, id): (i64, i64, Option<uuid::Uuid>)| {
            get_events_handler(
                State(pool.clone()),
                Query(EventsQuery {
                    source_region: Some(peer.clone()),
                    after_txid: Some(txid),
                    after_event_seq: Some(seq),
                    after_event_id: id,
                    applier: Some(51),
                    ..Default::default()
                }),
            )
        };
        let recorded = || {
            sqlx::query_as::<_, (i64, i64, bool)>(
                "SELECT txid::text::bigint, seq, moved_at < now() - interval '1 day'
                 FROM system.replication_peer_reads WHERE peer_region = $1",
            )
            .bind(&peer)
            .fetch_optional(pool.inner())
        };
        let with_id = |(txid, seq, id): (i64, i64, uuid::Uuid)| (txid, seq, Some(id));
        // A position that names no event, or an event this outbox does not
        // hold, is not recorded: it was not verified.
        let _ = ask((at[1].0, at[1].1, None)).await.unwrap();
        assert!(ask((at[1].0, at[1].1, Some(uuid::Uuid::now_v7())))
            .await
            .is_err());
        assert_eq!(recorded().await.unwrap(), None);
        let _ = ask(with_id(at[0])).await.unwrap();
        assert_eq!(recorded().await.unwrap(), Some((at[0].0, at[0].1, false)));
        sqlx::query(
            "UPDATE system.replication_peer_reads SET moved_at = now() - interval '15 days'
             WHERE peer_region = $1",
        )
        .bind(&peer)
        .execute(pool.inner())
        .await
        .unwrap();
        let _ = ask(with_id(at[0])).await.unwrap();
        assert_eq!(
            recorded().await.unwrap(),
            Some((at[0].0, at[0].1, true)),
            "asking from the same position counted as moving"
        );
        let _ = ask(with_id(at[1])).await.unwrap();
        assert_eq!(recorded().await.unwrap(), Some((at[1].0, at[1].1, false)));
        sqlx::query("DELETE FROM system.replication_peer_reads WHERE peer_region = $1")
            .bind(&peer)
            .execute(pool.inner())
            .await
            .unwrap();
    }
}
