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
    /// The pre-044 offset: how many events have been received the old way.
    /// Frozen once the peer serves positions, so rolling either side back
    /// replays from there rather than skipping.
    offset: i64,
    /// The position (`txid`, `seq`) of the last event handled, once the peer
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

    /// The cursor once a page of events has been handled.
    fn advance(self, page: &[ReplicationEvent]) -> Self {
        match page.last() {
            Some(ReplicationEvent {
                txid: Some(txid),
                seq: Some(seq),
                ..
            }) => Cursor {
                offset: self.offset,
                position: Some((*txid, *seq)),
            },
            Some(_) => Cursor {
                offset: self.offset + page.len() as i64,
                position: self.position,
            },
            None => self,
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
    let (cursor, halted) = get_cursor(pool, &peer.region_id).await?;
    let halted_gauge = crate::metrics::PEER_HALTED.with_label_values(&[peer.region_id.as_str()]);
    if let Some(reason) = halted {
        halted_gauge.set(1.0);
        debug!(peer = %peer.region_id, reason, "replication from this peer is halted");
        return Ok(0);
    }
    halted_gauge.set(0.0);

    retry_parked(pool, peer, config).await?;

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
    if status == reqwest::StatusCode::CONFLICT {
        // The peer has never assigned our position: its database was
        // restored. Carrying on once its transaction ids catch up would skip
        // everything in between, so stop until an operator says where to
        // resume.
        let reason = match resp.text().await {
            Ok(body) if !body.is_empty() => body,
            _ => format!("peer refused our position ({status})"),
        };
        sqlx::query(
            "UPDATE system.region_sequences SET halted_reason = $2, updated_at = now()
             WHERE region_id = $1",
        )
        .bind(&peer.region_id)
        .bind(&reason)
        .execute(pool.inner())
        .await?;
        error!(
            peer_region = %peer.region_id,
            reason,
            "halted replication from this peer. To resume, set its cursor_txid and \
             cursor_seq in system.region_sequences (both NULL to start from its \
             `sequence` offset) and clear halted_reason"
        );
        return Ok(0);
    }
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

    // An event that does not apply is parked, not passed over: it is kept and
    // retried, and the stream carries on. Positions follow the order
    // transactions first wrote, not the order they committed, so an event can
    // arrive before one it depends on; parking lets the later one land first.
    // If parking itself fails the page is not marked read, and it is fetched
    // and applied again next poll.
    for event in &events {
        match applier::apply_event(pool, event, &config.conflict_strategy, &config.local_region)
            .await
        {
            Ok(()) => {
                crate::metrics::EVENTS_APPLIED
                    .with_label_values(&[peer.region_id.as_str(), "applied"])
                    .inc();
            }
            Err(e) => {
                crate::metrics::EVENTS_APPLIED
                    .with_label_values(&[peer.region_id.as_str(), "failed"])
                    .inc();
                park(pool, &peer.region_id, event, &e).await?;
                error!(
                    peer_region = %peer.region_id,
                    event_id = %event.id,
                    event_type = %event.event_type,
                    error = %e,
                    "replication event did not apply; parked in system.replication_parked \
                     and retried every 30 s. Delete its row there to give up on it"
                );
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
    debug!(peer = %peer.region_id, events = events.len(), "replication poll complete");

    if !events.is_empty() {
        save_cursor(pool, &peer.region_id, cursor.advance(&events)).await?;
    }

    Ok(events.len())
}

/// Keep an event that did not apply, to retry it.
async fn park(
    pool: &DbPool,
    peer_region: &str,
    event: &ReplicationEvent,
    error: &anyhow::Error,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO system.replication_parked (peer_region, event_id, event, error)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (peer_region, event_id) DO UPDATE SET
            attempts        = system.replication_parked.attempts + 1,
            error           = EXCLUDED.error,
            last_attempt_at = now()
        "#,
    )
    .bind(peer_region)
    .bind(event.id)
    .bind(serde_json::to_value(event)?)
    .bind(format!("{error:#}"))
    .execute(pool.inner())
    .await?;
    Ok(())
}

/// Retry this peer's parked events, in the order they were parked, at most
/// every 30 s each. An event that applies is removed.
async fn retry_parked(
    pool: &DbPool,
    peer: &crate::config::PeerEndpoint,
    config: &ReplicationAgentConfig,
) -> anyhow::Result<()> {
    let due: Vec<(uuid::Uuid, serde_json::Value)> = sqlx::query_as(
        "SELECT event_id, event FROM system.replication_parked
         WHERE peer_region = $1 AND last_attempt_at < now() - interval '30 seconds'
         ORDER BY parked_at
         LIMIT 100",
    )
    .bind(&peer.region_id)
    .fetch_all(pool.inner())
    .await?;

    for (event_id, event) in due {
        let event: ReplicationEvent = serde_json::from_value(event)?;
        match applier::apply_event(
            pool,
            &event,
            &config.conflict_strategy,
            &config.local_region,
        )
        .await
        {
            Ok(()) => {
                sqlx::query(
                    "DELETE FROM system.replication_parked
                     WHERE peer_region = $1 AND event_id = $2",
                )
                .bind(&peer.region_id)
                .bind(event_id)
                .execute(pool.inner())
                .await?;
                info!(peer_region = %peer.region_id, %event_id, "parked replication event applied");
            }
            Err(e) => {
                debug!(peer_region = %peer.region_id, %event_id, error = %e, "parked event still does not apply");
                park(pool, &peer.region_id, &event, &e).await?;
            }
        }
    }

    let parked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM system.replication_parked WHERE peer_region = $1")
            .bind(&peer.region_id)
            .fetch_one(pool.inner())
            .await?;
    crate::metrics::PARKED_EVENTS
        .with_label_values(&[peer.region_id.as_str()])
        .set(parked as f64);
    Ok(())
}

/// The cursor for a peer, and why replication from it is halted, if it is.
async fn get_cursor(pool: &DbPool, region_id: &str) -> anyhow::Result<(Cursor, Option<String>)> {
    // (sequence, cursor_txid, cursor_seq, halted_reason)
    type Row = (i64, Option<i64>, Option<i64>, Option<String>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT sequence, cursor_txid::text::bigint, cursor_seq, halted_reason
         FROM system.region_sequences WHERE region_id = $1",
    )
    .bind(region_id)
    .fetch_optional(pool.inner())
    .await?;

    Ok(match row {
        Some((offset, txid, seq, halted)) => (
            Cursor {
                offset,
                position: txid.zip(seq),
            },
            halted,
        ),
        None => (Cursor::default(), None),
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
                offset: 7,
                position: Some((91, 5)),
            },
            "the offset stays put once positions are served, so a rollback replays"
        );
        assert_eq!(moved.query(), "after_seq=7&after_txid=91&after_event_seq=5");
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

    /// An event that does not apply is parked and applied later, the stream
    /// moves past it, and a peer that refuses our position halts replication
    /// until an operator resets it.
    #[tokio::test]
    async fn a_failed_event_is_parked_and_a_refused_position_halts() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = DbPool::connect(&wslvault_core::config::DatabaseConfig {
            url,
            ..Default::default()
        })
        .await
        .expect("DATABASE_URL is set but unreachable");
        let db = pool.inner();

        let (present, missing) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let add_tenant = |id: uuid::Uuid| {
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'replication test', 'shared', 'test')",
            )
            .bind(id)
            .bind(format!("repl-park-{id}"))
            .execute(db)
        };
        add_tenant(present).await.unwrap();
        let policy = |tenant: uuid::Uuid, seq: i64| ReplicationEvent {
            event_type: "policy_update".into(),
            payload: serde_json::json!({
                "tenant_id": tenant.to_string(), "name": "parked", "document": {}
            }),
            ..event(Some((100, seq)))
        };
        let (early, late) = (policy(missing, 1), policy(present, 2));
        let parked_id = early.id;

        // A peer that serves both events, then refuses the position after them.
        let hits = Arc::new(AtomicUsize::new(0));
        let page = serde_json::to_value([early, late]).unwrap();
        let app = axum::Router::new().route(
            "/v1/replication/events",
            axum::routing::get({
                let hits = hits.clone();
                move |uri: axum::http::Uri| async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if uri.query().unwrap_or("").contains("after_txid=100") {
                        Err((axum::http::StatusCode::CONFLICT, "restored".to_string()))
                    } else {
                        Ok(axum::Json(page))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = crate::config::PeerEndpoint {
            region_id: format!("park-test-{}", uuid::Uuid::now_v7()),
            url: format!("http://{}", listener.local_addr().unwrap()),
        };
        tokio::spawn(async move { axum::serve(listener, app).await });
        let config = ReplicationAgentConfig {
            local_region: "here".into(),
            listen_addr: String::new(),
            peer_endpoints: vec![peer.clone()],
            poll_interval_ms: 500,
            batch_size: 100,
            conflict_strategy: "lww".into(),
            peer_token: None,
        };
        let client = reqwest::Client::new();
        let poll = || fetch_and_apply_events(&client, &pool, &peer, &config);
        let parked = || {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM system.replication_parked
                 WHERE peer_region = $1 AND event_id = $2",
            )
            .bind(&peer.region_id)
            .bind(parked_id)
            .fetch_one(db)
        };
        let applied = |tenant: uuid::Uuid| {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM shared.policies WHERE tenant_id = $1 AND name = 'parked'",
            )
            .bind(tenant)
            .fetch_one(db)
        };

        // The event for a tenant that does not exist yet is parked; the next
        // one applies, and the cursor moves past both.
        assert_eq!(poll().await.unwrap(), 2);
        assert_eq!(parked().await.unwrap(), 1);
        assert_eq!(applied(present).await.unwrap(), 1);
        let (cursor, halted) = get_cursor(&pool, &peer.region_id).await.unwrap();
        assert_eq!(
            cursor,
            Cursor {
                offset: 0,
                position: Some((100, 2)),
            }
        );
        assert_eq!(halted, None);

        // Once its tenant exists the parked event applies on retry. Then the
        // peer refuses the position, and replication from it halts.
        add_tenant(missing).await.unwrap();
        sqlx::query(
            "UPDATE system.replication_parked SET last_attempt_at = now() - interval '1 minute'
             WHERE peer_region = $1",
        )
        .bind(&peer.region_id)
        .execute(db)
        .await
        .unwrap();
        assert_eq!(poll().await.unwrap(), 0);
        assert_eq!(parked().await.unwrap(), 0);
        assert_eq!(applied(missing).await.unwrap(), 1);
        let (_, halted) = get_cursor(&pool, &peer.region_id).await.unwrap();
        assert_eq!(halted.as_deref(), Some("restored"));

        // A halted peer is not polled.
        let before = hits.load(Ordering::SeqCst);
        assert_eq!(poll().await.unwrap(), 0);
        assert_eq!(hits.load(Ordering::SeqCst), before);
    }
}
