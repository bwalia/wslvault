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
    /// Frozen once the peer serves positions, so a peer rolled back to before
    /// 044 replays from there rather than skipping. This agent rolled back
    /// does not replay: see [`stored_offset`].
    offset: i64,
    /// The last event handled, once the peer serves positions
    /// (044_replication_cursor.sql): its (`txid`, `seq`) and its id, which the
    /// peer checks it still holds.
    position: Option<(i64, i64, uuid::Uuid)>,
}

impl Cursor {
    fn query(&self) -> String {
        match self.position {
            Some((txid, seq, id)) => format!(
                "after_seq={}&after_txid={txid}&after_event_seq={seq}&after_event_id={id}",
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
                id,
                ..
            }) => Cursor {
                offset: self.offset,
                position: Some((*txid, *seq, *id)),
            },
            Some(_) => Cursor {
                offset: self.offset + page.len() as i64,
                position: self.position,
            },
            None => self,
        }
    }
}

/// What an event writes. Events that write the same thing apply in the order
/// the peer serves them: one is never applied while an earlier one waits.
fn entity(event: &ReplicationEvent) -> String {
    let field = |k: &str| event.payload[k].as_str().unwrap_or_default();
    match event.event_type.as_str() {
        "secret_upsert" | "secret_delete" | "secret_destroy" => {
            format!("secret:{}:{}", field("tenant_id"), field("path"))
        }
        "policy_update" | "policy_delete" => {
            format!("policy:{}:{}", field("tenant_id"), field("name"))
        }
        "api_key_upsert" => format!("api_key:{}", field("id")),
        "tenant_update" => format!("tenant:{}", field("id")),
        // Not behind the tenant's parked updates: an erasure supersedes them
        // (and deletes them), and creates the tenant's row if it is missing.
        "tenant_erase" => format!("tenant_erase:{}", field("tenant_id")),
        "dek_upsert" => format!("dek:{}", field("key_id")),
        // Region and key events: one stream each.
        other => other.to_string(),
    }
}

/// Fetch events from a single peer and apply them locally.
async fn fetch_and_apply_events(
    client: &reqwest::Client,
    pool: &DbPool,
    peer: &crate::config::PeerEndpoint,
    config: &ReplicationAgentConfig,
) -> anyhow::Result<usize> {
    // One agent at a time works a peer's stream: a deposed leader finishing a
    // page must not interleave with the new one. The lock belongs to this
    // transaction and goes with it however this ends; the cursor is saved in
    // it, so if its connection dies the page is not marked read. (Two keys:
    // the one-key form shares its key space with other advisory locks.)
    let mut lock = pool.inner().begin().await?;
    let ours: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtext('wslvault:replication'), hashtext($1))",
    )
    .bind(&peer.region_id)
    .fetch_one(&mut *lock)
    .await?;
    if !ours {
        debug!(peer = %peer.region_id, "another agent is replicating from this peer");
        return Ok(0);
    }
    match poll_peer(client, pool, peer, config, &mut lock).await {
        Ok(applied) => {
            lock.commit().await?;
            Ok(applied)
        }
        Err(e) => {
            if let Err(rb) = lock.rollback().await {
                warn!(peer_region = %peer.region_id, error = %rb, "could not release the replication lock");
            }
            Err(e)
        }
    }
}

async fn poll_peer(
    client: &reqwest::Client,
    pool: &DbPool,
    peer: &crate::config::PeerEndpoint,
    config: &ReplicationAgentConfig,
    lock: &mut sqlx::PgConnection,
) -> anyhow::Result<usize> {
    let (cursor, halted) = get_cursor(pool, &peer.region_id).await?;
    let halted_gauge = crate::metrics::PEER_HALTED.with_label_values(&[peer.region_id.as_str()]);
    if let Some(reason) = halted {
        halted_gauge.set(1.0);
        debug!(peer = %peer.region_id, reason, "replication from this peer is halted");
        return Ok(0);
    }
    halted_gauge.set(0.0);

    let mut waiting = retry_parked(pool, peer, config).await?;

    let url = format!(
        // `applier=51`: this agent applies tenant erasures (producer.rs).
        "{}/v1/replication/events?source_region={}&{}&limit={}&applier=51",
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
        // The peer no longer holds the last event we read from it: its
        // database was restored, or it failed over and lost its last commits.
        // Its transaction ids may be reused below our position, so carrying on
        // could skip events. Stop until an operator resets the cursor.
        let reason = match resp.text().await {
            Ok(body) if !body.is_empty() => body,
            _ => format!("peer refused our position ({status})"),
        };
        halt(pool, &peer.region_id, &reason).await?;
        error!(
            peer_region = %peer.region_id,
            reason,
            "halted replication from this peer. To replay its outbox, delete its rows in \
             system.replication_parked, then set sequence to 0, and cursor_txid, cursor_seq, \
             cursor_event_id and halted_reason to NULL, in its row of system.region_sequences; \
             unless the reason says its outbox was pruned: then follow the reason"
        );
        return Ok(0);
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("peer {} returned status {status}: {body}", peer.region_id);
    }

    let events: Vec<ReplicationEvent> = resp.json().await?;

    // The stub of a pruned outbox (057), which a peer's agent from before 057
    // serves: the events before it are gone. Apply nothing, keep the cursor,
    // and halt, rather than carry on past the gap.
    if let Some(stub) = events
        .iter()
        .find(|e| e.payload.get("pruned") == Some(&serde_json::json!(true)))
    {
        let position = match (stub.txid, stub.seq) {
            (Some(txid), Some(seq)) => format!(
                "set cursor_txid = '{txid}', cursor_seq = {seq}, cursor_event_id = '{}' and \
                 halted_reason = NULL in its row of system.region_sequences",
                stub.id
            ),
            _ => "roll its agent forward, then follow what it says".to_string(),
        };
        let reason = format!(
            "this peer's outbox has been pruned up to event {}, but its agent predates 057 \
             and served it: the events this region had not read before it are gone. To \
             resume, losing them, {position}; or rebuild this region from a copy of the \
             peer's database",
            stub.id
        );
        halt(pool, &peer.region_id, &reason).await?;
        error!(peer_region = %peer.region_id, reason, "halted replication from this peer");
        return Ok(0);
    }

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
    // Later events for the same entity are parked behind it, so a late retry
    // never lands on top of a newer write. If parking itself fails the page is
    // not marked read, and it is fetched and applied again next poll.
    for event in &events {
        let entity = entity(event);
        if waiting.contains(&entity) {
            park(pool, &peer.region_id, event, &entity, None).await?;
            continue;
        }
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
                park(pool, &peer.region_id, event, &entity, Some(&e)).await?;
                error!(
                    peer_region = %peer.region_id,
                    event_id = %event.id,
                    event_type = %event.event_type,
                    error = %e,
                    "replication event did not apply; parked in system.replication_parked \
                     with later events for the same entity, and retried with backoff. \
                     Delete its row there to give up on it"
                );
                waiting.insert(entity);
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
        save_cursor(lock, &peer.region_id, cursor.advance(&events)).await?;
    }

    let parked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM system.replication_parked WHERE peer_region = $1")
            .bind(&peer.region_id)
            .fetch_one(pool.inner())
            .await?;
    crate::metrics::PARKED_EVENTS
        .with_label_values(&[peer.region_id.as_str()])
        .set(parked as f64);

    Ok(events.len())
}

/// Stop replicating from a peer until an operator clears `reason`. A peer
/// with no cursor saved yet gets a row for it.
async fn halt(pool: &DbPool, region_id: &str, reason: &str) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO system.region_sequences (region_id, halted_reason) VALUES ($1, $2)
         ON CONFLICT (region_id) DO UPDATE
         SET halted_reason = EXCLUDED.halted_reason, updated_at = now()",
    )
    .bind(region_id)
    .bind(reason)
    .execute(pool.inner())
    .await?;
    Ok(())
}

/// Keep an event to apply later: one that failed (`error`), or one waiting
/// behind an earlier parked event for the same entity.
async fn park(
    pool: &DbPool,
    peer_region: &str,
    event: &ReplicationEvent,
    entity: &str,
    error: Option<&anyhow::Error>,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO system.replication_parked
            (peer_region, event_id, entity, txid, seq, event, error, attempts)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (peer_region, event_id) DO UPDATE SET
            txid            = COALESCE(system.replication_parked.txid, EXCLUDED.txid),
            seq             = COALESCE(system.replication_parked.seq, EXCLUDED.seq),
            attempts        = system.replication_parked.attempts + EXCLUDED.attempts,
            error           = CASE WHEN EXCLUDED.attempts > 0 THEN EXCLUDED.error
                                   ELSE system.replication_parked.error END,
            last_attempt_at = CASE WHEN EXCLUDED.attempts > 0 THEN now()
                                   ELSE system.replication_parked.last_attempt_at END
        "#,
    )
    .bind(peer_region)
    .bind(event.id)
    .bind(entity)
    .bind(event.txid)
    .bind(event.seq)
    .bind(serde_json::to_value(event)?)
    .bind(match error {
        Some(e) => format!("{e:#}"),
        None => "waiting for an earlier event for the same entity".to_string(),
    })
    .bind(i32::from(error.is_some()))
    .execute(pool.inner())
    .await?;
    Ok(())
}

/// Retry this peer's parked events, each entity's in the order the peer wrote
/// them, and return the entities that still have events waiting.
///
/// An entity's first event is retried with backoff: 30 s after each failed
/// attempt, times the number of attempts, at most an hour. Once it applies,
/// the events behind it follow at once.
async fn retry_parked(
    pool: &DbPool,
    peer: &crate::config::PeerEndpoint,
    config: &ReplicationAgentConfig,
) -> anyhow::Result<std::collections::HashSet<String>> {
    // Each parked entity's first event, and whether its retry is due.
    let heads: Vec<(String, bool)> = sqlx::query_as(
        "SELECT DISTINCT ON (entity) entity,
                last_attempt_at < now() - LEAST(attempts, 120) * interval '30 seconds'
         FROM system.replication_parked
         WHERE peer_region = $1
         ORDER BY entity, txid NULLS FIRST, seq NULLS FIRST, parked_at",
    )
    .bind(&peer.region_id)
    .fetch_all(pool.inner())
    .await?;

    let mut waiting = std::collections::HashSet::new();
    // Bounds the time one poll spends here.
    let mut budget = 500;
    for (entity, due) in heads {
        if !due || budget == 0 {
            waiting.insert(entity);
            continue;
        }
        loop {
            let next: Option<(uuid::Uuid, serde_json::Value)> = sqlx::query_as(
                "SELECT event_id, event FROM system.replication_parked
                 WHERE peer_region = $1 AND entity = $2
                 ORDER BY txid NULLS FIRST, seq NULLS FIRST, parked_at
                 LIMIT 1",
            )
            .bind(&peer.region_id)
            .bind(&entity)
            .fetch_optional(pool.inner())
            .await?;
            let Some((event_id, event)) = next else {
                break;
            };
            if budget == 0 {
                waiting.insert(entity);
                break;
            }
            budget -= 1;
            let event: ReplicationEvent = match serde_json::from_value(event) {
                Ok(event) => event,
                Err(e) => {
                    error!(
                        peer_region = %peer.region_id, %event_id, error = %e,
                        "a parked replication event no longer parses; delete its row in \
                         system.replication_parked to let its entity's later events apply"
                    );
                    waiting.insert(entity);
                    break;
                }
            };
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
                    park(pool, &peer.region_id, &event, &entity, Some(&e)).await?;
                    waiting.insert(entity);
                    break;
                }
            }
        }
    }
    Ok(waiting)
}

/// The offset as `region_sequences.sequence` holds it. Once the peer serves
/// positions it is stored as `-(offset + 1)`. An agent from before 044, rolled
/// back to, sends it to the peer as its offset and is served nothing (an
/// upgraded peer refuses it; one from before 044 fails on a negative OFFSET),
/// so it applies nothing: it would otherwise replay every event since the frozen
/// offset through its applier, which applies an API key's fields whatever
/// their age and so undoes newer edits. Replication from the peer pauses
/// until the agent is rolled forward, which resumes from the position.
fn stored_offset(cursor: &Cursor) -> i64 {
    match cursor.position {
        Some(_) => -(cursor.offset + 1),
        None => cursor.offset,
    }
}

/// The offset from `region_sequences.sequence`; see [`stored_offset`].
fn read_offset(stored: i64) -> i64 {
    if stored < 0 {
        -(stored + 1)
    } else {
        stored
    }
}

/// The cursor for a peer, and why replication from it is halted, if it is.
async fn get_cursor(pool: &DbPool, region_id: &str) -> anyhow::Result<(Cursor, Option<String>)> {
    // (sequence, cursor_txid, cursor_seq, cursor_event_id, halted_reason)
    type Row = (
        i64,
        Option<i64>,
        Option<i64>,
        Option<uuid::Uuid>,
        Option<String>,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT sequence, cursor_txid::text::bigint, cursor_seq, cursor_event_id, halted_reason
         FROM system.region_sequences WHERE region_id = $1",
    )
    .bind(region_id)
    .fetch_optional(pool.inner())
    .await?;

    Ok(match row {
        Some((stored, txid, seq, id, halted)) => (
            Cursor {
                offset: read_offset(stored),
                position: txid.zip(seq).zip(id).map(|((t, s), i)| (t, s, i)),
            },
            halted,
        ),
        None => (Cursor::default(), None),
    })
}

async fn save_cursor(
    conn: &mut sqlx::PgConnection,
    region_id: &str,
    cursor: Cursor,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"
        INSERT INTO system.region_sequences
            (region_id, sequence, cursor_txid, cursor_seq, cursor_event_id, updated_at)
        VALUES ($1, $2, $3::bigint::text::xid8, $4, $5, now())
        ON CONFLICT (region_id) DO UPDATE SET
            sequence        = EXCLUDED.sequence,
            cursor_txid     = EXCLUDED.cursor_txid,
            cursor_seq      = EXCLUDED.cursor_seq,
            cursor_event_id = EXCLUDED.cursor_event_id,
            updated_at      = now()
        "#,
    )
    .bind(region_id)
    .bind(stored_offset(&cursor))
    .bind(cursor.position.map(|p| p.0))
    .bind(cursor.position.map(|p| p.1))
    .bind(cursor.position.map(|p| p.2))
    .execute(conn)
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

    /// A tenant's erasure is its own stream: it never waits behind the
    /// tenant's parked updates, nor behind another tenant's erasure.
    #[test]
    fn an_erasure_waits_behind_nothing() {
        let with = |event_type: &str, payload| ReplicationEvent {
            event_type: event_type.into(),
            payload,
            ..event(None)
        };
        let erase = |t: &str| entity(&with("tenant_erase", serde_json::json!({ "tenant_id": t })));
        assert_eq!(erase("t1"), "tenant_erase:t1");
        assert_ne!(erase("t1"), erase("t2"));
        assert_ne!(
            erase("t1"),
            entity(&with("tenant_update", serde_json::json!({ "id": "t1" })))
        );
    }

    #[test]
    fn a_new_cursor_asks_the_peer_to_convert_its_offset() {
        let fresh = Cursor {
            offset: 7,
            position: None,
        };
        assert_eq!(fresh.query(), "after_seq=7&cursor=v2");
        let last = event(Some((91, 5)));
        let moved = fresh.advance(&[event(Some((90, 4))), last.clone()]);
        assert_eq!(
            moved,
            Cursor {
                offset: 7,
                position: Some((91, 5, last.id)),
            },
            "the offset stays put once positions are served, so a rollback replays"
        );
        assert_eq!(
            moved.query(),
            format!(
                "after_seq=7&after_txid=91&after_event_seq=5&after_event_id={}",
                last.id
            )
        );
    }

    #[test]
    fn a_peer_without_positions_keeps_the_offset_moving() {
        let id = uuid::Uuid::now_v7();
        let cursor = Cursor {
            offset: 3,
            position: Some((50, 1, id)),
        };
        assert_eq!(
            cursor.advance(&[event(None)]),
            Cursor {
                offset: 4,
                position: Some((50, 1, id)),
            }
        );
    }

    /// Once the peer serves positions, an agent from before 044 reads an offset
    /// that the peer serves nothing from; this agent reads its own back.
    #[test]
    fn a_rolled_back_agent_cannot_replay() {
        let id = uuid::Uuid::now_v7();
        for offset in [0, 1, 41] {
            let old_way = Cursor {
                offset,
                position: None,
            };
            assert_eq!(stored_offset(&old_way), offset);
            let positioned = Cursor {
                offset,
                position: Some((50, 1, id)),
            };
            assert!(stored_offset(&positioned) < 0);
            assert_eq!(read_offset(stored_offset(&positioned)), offset);
            assert_eq!(read_offset(stored_offset(&old_way)), offset);
        }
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

    /// An event that does not apply is parked and applied later, with the
    /// later events for the same entity in order behind it; the stream moves
    /// past them; and a peer that refuses our position halts replication until
    /// an operator resets it.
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
        let policy = |event_type: &str, tenant: uuid::Uuid, seq: i64| ReplicationEvent {
            event_type: event_type.into(),
            payload: serde_json::json!({
                "tenant_id": tenant.to_string(), "name": "parked", "document": {}
            }),
            ..event(Some((100, seq)))
        };
        // The second applies at once. The third, a delete for the same policy
        // as the first, would apply too, as a no-op, and leave the policy the
        // first creates on retry: it must wait behind the first instead.
        let early = policy("policy_update", missing, 1);
        let late = policy("policy_update", present, 2);
        let delete = policy("policy_delete", missing, 3);
        let (parked_id, last) = (early.id, delete.id);

        // A peer that serves the events, then refuses the position after them.
        let hits = Arc::new(AtomicUsize::new(0));
        let page = serde_json::to_value([early, late, delete]).unwrap();
        let app = axum::Router::new().route(
            "/v1/replication/events",
            axum::routing::get({
                let hits = hits.clone();
                move |uri: axum::http::Uri| async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    // Without it a peer holds this agent at a tenant erasure.
                    if !uri.query().unwrap_or("").contains("applier=51") {
                        Err((axum::http::StatusCode::BAD_REQUEST, "held".to_string()))
                    } else if uri.query().unwrap_or("").contains("after_txid=100") {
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
                "SELECT count(*) FROM system.replication_parked WHERE peer_region = $1",
            )
            .bind(&peer.region_id)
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
        assert_eq!(poll().await.unwrap(), 3);
        assert_eq!(parked().await.unwrap(), 2);
        assert_eq!(applied(present).await.unwrap(), 1);
        let attempted: i32 = sqlx::query_scalar(
            "SELECT attempts FROM system.replication_parked WHERE event_id = $1",
        )
        .bind(parked_id)
        .fetch_one(db)
        .await
        .unwrap();
        assert_eq!(attempted, 1);
        let (cursor, halted) = get_cursor(&pool, &peer.region_id).await.unwrap();
        assert_eq!(
            cursor,
            Cursor {
                offset: 0,
                position: Some((100, 3, last)),
            }
        );
        assert_eq!(halted, None);
        let stored: i64 =
            sqlx::query_scalar("SELECT sequence FROM system.region_sequences WHERE region_id = $1")
                .bind(&peer.region_id)
                .fetch_one(db)
                .await
                .unwrap();
        assert_eq!(
            stored, -1,
            "an agent from before 044 reads no usable offset"
        );

        // Once its tenant exists the parked event applies on retry, and then
        // the delete behind it. Then the peer refuses the position, and
        // replication from it halts.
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
        assert_eq!(applied(missing).await.unwrap(), 0, "applied in order");
        let (_, halted) = get_cursor(&pool, &peer.region_id).await.unwrap();
        assert_eq!(halted.as_deref(), Some("restored"));

        // A halted peer is not polled.
        let before = hits.load(Ordering::SeqCst);
        assert_eq!(poll().await.unwrap(), 0);
        assert_eq!(hits.load(Ordering::SeqCst), before);
    }

    /// A peer's agent from before 057 serves the stub of its pruned outbox:
    /// the events before it are gone. Nothing in the page applies, the cursor
    /// stays, and replication from the peer halts, naming the stub to resume
    /// from. A refusal halts a peer with no cursor saved yet as well.
    #[tokio::test]
    async fn a_served_stub_halts_replication() {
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

        // The stub, then an event that would fail and park if applied. The
        // stub may carry more: a destroy that raced the prune marks it.
        let stub = ReplicationEvent {
            event_type: "policy_update".into(),
            payload: serde_json::json!({"pruned": true, "destroyed": true}),
            ..event(Some((100, 7)))
        };
        let next = ReplicationEvent {
            event_type: "policy_update".into(),
            payload: serde_json::json!({
                "tenant_id": uuid::Uuid::now_v7().to_string(), "name": "after-stub", "document": {}
            }),
            ..event(Some((100, 8)))
        };
        let stub_id = stub.id;
        let page = serde_json::to_value([stub, next]).unwrap();
        // The page first, then a refusal.
        let hits = Arc::new(AtomicUsize::new(0));
        let app = axum::Router::new().route(
            "/v1/replication/events",
            axum::routing::get({
                let hits = hits.clone();
                move || async move {
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(axum::Json(page))
                    } else {
                        Err((axum::http::StatusCode::CONFLICT, "pruned".to_string()))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let peer = |name: &str| crate::config::PeerEndpoint {
            region_id: format!("{name}-{}", uuid::Uuid::now_v7()),
            url: url.clone(),
        };
        let (served, refused) = (peer("stub-test"), peer("stub-test-new"));
        let config = ReplicationAgentConfig {
            local_region: "here".into(),
            listen_addr: String::new(),
            peer_endpoints: vec![served.clone(), refused.clone()],
            poll_interval_ms: 500,
            batch_size: 100,
            conflict_strategy: "lww".into(),
            peer_token: None,
        };
        let client = reqwest::Client::new();

        assert_eq!(
            fetch_and_apply_events(&client, &pool, &served, &config)
                .await
                .unwrap(),
            0
        );
        let (cursor, halted) = get_cursor(&pool, &served.region_id).await.unwrap();
        assert_eq!(cursor, Cursor::default(), "the cursor moved past the gap");
        let halted = halted.expect("not halted at the stub");
        assert!(
            halted.contains(&format!(
                "cursor_txid = '100', cursor_seq = 7, cursor_event_id = '{stub_id}'"
            )),
            "{halted}"
        );
        let parked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM system.replication_parked WHERE peer_region = $1",
        )
        .bind(&served.region_id)
        .fetch_one(pool.inner())
        .await
        .unwrap();
        assert_eq!(parked, 0, "applied the stub's page");

        fetch_and_apply_events(&client, &pool, &refused, &config)
            .await
            .unwrap();
        let (_, halted) = get_cursor(&pool, &refused.region_id).await.unwrap();
        assert_eq!(halted.as_deref(), Some("pruned"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
