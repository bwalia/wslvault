//! Replication event consumer — polls peer regions and applies remote events.

use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, error, info, warn};
use wslvault_cluster::leader::LeaderElector;
use wslvault_storage::pool::DbPool;

use crate::applier;
use crate::config::ReplicationAgentConfig;

/// Main consumer loop. Runs indefinitely, polling each peer region for new
/// replication events and applying them locally.
///
/// Only the leader instance (per leader election) actively consumes. Followers
/// sleep and re-check leadership each interval.
pub async fn run_consumer_loop(
    pool: DbPool,
    config: ReplicationAgentConfig,
    elector: Arc<LeaderElector>,
) {
    let poll_interval = Duration::from_millis(config.poll_interval_ms);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build HTTP client");

    info!(
        local_region = %config.local_region,
        peer_count = config.peer_endpoints.len(),
        poll_interval_ms = config.poll_interval_ms,
        "replication consumer loop started"
    );

    loop {
        tokio::time::sleep(poll_interval).await;

        if !elector.is_leader() {
            debug!("replication consumer: not the leader, skipping poll");
            continue;
        }

        for peer in &config.peer_endpoints {
            match fetch_and_apply_events(&client, &pool, peer, &config).await {
                Ok(count) => {
                    if count > 0 {
                        info!(
                            peer_region = %peer.region_id,
                            events_applied = count,
                            "replicated events from peer"
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        peer_region = %peer.region_id,
                        error = %e,
                        "failed to replicate from peer"
                    );
                }
            }
        }
    }
}

/// Where this region has read up to in one peer's outbox.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
struct Cursor {
    /// The pre-044 offset: how many events have been received. Kept so a peer
    /// that has not been upgraded can still be read, or one rolled back.
    offset: i64,
    /// The position (`txid`, `seq`) of the last event applied, once the peer
    /// serves positions (044_replication_cursor.sql).
    position: Option<(i64, i64)>,
}

impl Cursor {
    fn query(&self) -> String {
        match self.position {
            Some((txid, seq)) => format!(
                "after_seq={}&after_txid={txid}&after_event_seq={seq}",
                self.offset
            ),
            // Ask an upgraded peer to turn the offset into a position. A peer
            // that predates 044 ignores `cursor` and serves the offset.
            None => format!("after_seq={}&cursor=v2", self.offset),
        }
    }

    /// The cursor once `applied`, the start of a page, has been applied.
    fn advance(self, applied: &[ReplicationEvent]) -> Self {
        let position = match applied.last() {
            Some(ReplicationEvent {
                txid: Some(txid),
                seq: Some(seq),
                ..
            }) => Some((*txid, *seq)),
            _ => self.position,
        };
        Cursor {
            offset: self.offset + applied.len() as i64,
            position,
        }
    }
}

/// Fetch events from a single peer and apply them locally.
async fn fetch_and_apply_events(
    client: &reqwest::Client,
    pool: &DbPool,
    peer: &crate::config::PeerEndpoint,
    config: &ReplicationAgentConfig,
) -> anyhow::Result<usize> {
    let cursor = get_cursor(pool, &peer.region_id).await?;

    let url = format!(
        "{}/v1/replication/events?source_region={}&{}&limit={}",
        peer.url,
        config.local_region,
        cursor.query(),
        config.batch_size
    );

    let mut req = client.get(&url);
    if let Some(token) = config.peer_token.as_deref() {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("peer {} returned status {status}: {body}", peer.region_id);
    }

    let events: Vec<ReplicationEvent> = resp.json().await?;

    // Replication lag: how far behind the peer's newest event we are at the
    // moment we finish reading it. Measured from the event's own created_at so
    // it reflects end-to-end staleness (produce -> poll -> apply), not just the
    // request round trip. Reported per peer, since a mesh can be healthy toward
    // one region and lagging toward another.
    let newest = events.iter().map(|e| e.created_at).max();

    // In order, stopping at the first failure: the cursor must never move past
    // an event that did not apply, or that event is lost for good. It is
    // retried on the next poll. One that can never apply stalls this peer
    // until an operator moves the cursor past it.
    let mut applied = 0;
    for event in &events {
        match applier::apply_event(pool, event, &config.conflict_strategy, &config.local_region)
            .await
        {
            Ok(()) => {
                applied += 1;
                crate::metrics::EVENTS_APPLIED
                    .with_label_values(&[peer.region_id.as_str(), "applied"])
                    .inc();
            }
            Err(e) => {
                crate::metrics::EVENTS_APPLIED
                    .with_label_values(&[peer.region_id.as_str(), "failed"])
                    .inc();
                error!(
                    peer_region = %peer.region_id,
                    event_id = %event.id,
                    event_type = %event.event_type,
                    txid = ?event.txid,
                    seq = ?event.seq,
                    error = %e,
                    "replication event did not apply; replication from this peer waits \
                     for it. To skip it, set this peer's cursor_txid and cursor_seq in \
                     system.region_sequences to the event's txid and seq"
                );
                break;
            }
        }
    }

    if let Some(newest) = newest {
        let lag_ms = (chrono::Utc::now() - newest).num_milliseconds().max(0) as f64;
        // (source_region, dest_region): the peer produced it, we consumed it.
        crate::metrics::REPLICATION_LAG_MS
            .with_label_values(&[peer.region_id.as_str(), config.local_region.as_str()])
            .set(lag_ms);
    }

    // A poll that returns nothing means we are caught up with this peer. Record
    // it so a flat-lining lag gauge is distinguishable from an agent that has
    // simply stopped polling.
    crate::metrics::POLLS_TOTAL
        .with_label_values(&[peer.region_id.as_str()])
        .inc();
    debug!(peer = %peer.region_id, applied, "replication poll complete");

    if applied > 0 {
        save_cursor(pool, &peer.region_id, cursor.advance(&events[..applied])).await?;
    }

    Ok(applied)
}

async fn get_cursor(pool: &DbPool, region_id: &str) -> anyhow::Result<Cursor> {
    let row: Option<(i64, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT sequence, cursor_txid::text::bigint, cursor_seq
         FROM system.region_sequences WHERE region_id = $1",
    )
    .bind(region_id)
    .fetch_optional(pool.inner())
    .await?;

    Ok(match row {
        Some((offset, Some(txid), Some(seq))) => Cursor {
            offset,
            position: Some((txid, seq)),
        },
        Some((offset, _, _)) => Cursor {
            offset,
            position: None,
        },
        None => Cursor::default(),
    })
}

async fn save_cursor(pool: &DbPool, region_id: &str, cursor: Cursor) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO system.region_sequences
            (region_id, sequence, cursor_txid, cursor_seq, updated_at)
        VALUES ($1, $2, $3::bigint::text::xid8, $4, now())
        ON CONFLICT (region_id) DO UPDATE SET
            sequence    = EXCLUDED.sequence,
            cursor_txid = EXCLUDED.cursor_txid,
            cursor_seq  = EXCLUDED.cursor_seq,
            updated_at  = now()
        "#,
    )
    .bind(region_id)
    .bind(cursor.offset)
    .bind(cursor.position.map(|p| p.0))
    .bind(cursor.position.map(|p| p.1))
    .execute(pool.inner())
    .await?;

    Ok(())
}

/// A replication event as received from a peer region's API.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ReplicationEvent {
    pub id: uuid::Uuid,
    pub event_type: String,
    pub source_region: String,
    pub payload: serde_json::Value,
    pub vector_clock: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The event's position in the peer's outbox. Absent from a peer that
    /// predates 044.
    pub txid: Option<i64>,
    pub seq: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(position: Option<(i64, i64)>) -> ReplicationEvent {
        ReplicationEvent {
            id: uuid::Uuid::now_v7(),
            event_type: "region_failover".into(),
            source_region: "peer".into(),
            payload: serde_json::json!({}),
            vector_clock: serde_json::json!({}),
            created_at: chrono::Utc::now(),
            txid: position.map(|p| p.0),
            seq: position.map(|p| p.1),
        }
    }

    #[test]
    fn a_new_cursor_asks_the_peer_to_convert_its_offset() {
        let fresh = Cursor {
            offset: 7,
            position: None,
        };
        assert_eq!(fresh.query(), "after_seq=7&cursor=v2");
        let moved = fresh.advance(&[event(Some((90, 4))), event(Some((91, 5)))]);
        assert_eq!(
            moved,
            Cursor {
                offset: 9,
                position: Some((91, 5)),
            }
        );
        assert_eq!(moved.query(), "after_seq=9&after_txid=91&after_event_seq=5");
    }

    #[test]
    fn a_peer_without_positions_keeps_the_offset_moving() {
        let cursor = Cursor {
            offset: 3,
            position: Some((50, 1)),
        };
        assert_eq!(
            cursor.advance(&[event(None)]),
            Cursor {
                offset: 4,
                position: Some((50, 1)),
            }
        );
    }

    /// The JSON a peer that predates 044 sends still parses.
    #[test]
    fn an_old_peers_events_still_parse() {
        let old: ReplicationEvent = serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::now_v7(),
            "event_type": "region_failover",
            "source_region": "peer",
            "payload": {},
            "vector_clock": {},
            "created_at": chrono::Utc::now(),
        }))
        .unwrap();
        assert_eq!((old.txid, old.seq), (None, None));
    }
}
