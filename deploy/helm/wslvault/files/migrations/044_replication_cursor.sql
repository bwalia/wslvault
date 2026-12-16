-- 044_replication_cursor.sql
--
-- Give the replication outbox a position a peer can resume from without
-- skipping events, and somewhere to keep events that fail to apply.
--
-- WHY
--   Peers paged the outbox with "created_at after the row at OFFSET n", and
--   advanced n by the number of rows they received. That lost events three ways:
--     * created_at is the writing transaction's start time, so every event one
--       transaction writes shares it. A page that ended inside such a group
--       skipped the rest of the group for good.
--     * A transaction that started earlier but committed later inserted its
--       events behind a cursor that had already moved past them.
--     * OFFSET 0 names the first event, and the query asked for events after it,
--       so the first event was never served at all.
--   And an event that failed to apply was logged and passed over.
--
-- HOW
--   Every event records the transaction that wrote it (txid) and a sequence
--   number (seq). Peers read in (txid, seq) order, and are served only events
--   whose transaction is older than every transaction still running. Those
--   transactions have finished, so no event can ever appear behind a position
--   a peer has already read past: anything written later belongs to a
--   transaction that is still running or has not started, and sorts after it.
--
--   The cost is lag, never loss: one long-running write transaction anywhere
--   in the Postgres cluster (transaction ids are cluster-wide) holds the outbox
--   back until it ends. The producer reports how long, as
--   vault_replication_outbox_held_seconds.
--
--   (txid, seq) is the order transactions first wrote, not the order they
--   committed, so an event can arrive before one it depends on (a policy
--   before its tenant). A peer that cannot apply an event parks it in
--   replication_parked, with every later event for the same entity behind it,
--   retries it with backoff, and carries on with everything else.
--
--   Events that already exist take txid 1, below every real transaction id,
--   numbered in created_at order and, within a transaction, insertion order:
--   the order the old cursor served them in. A writer already running when
--   this migration takes its lock has a real transaction id, so it sorts
--   after them.
--
--   region_sequences keeps the old offset (`sequence`), frozen once a peer
--   serves positions, so a peer rolled back replays rather than skips. It is
--   then stored as -(offset + 1): an agent rolled back to before 044 is served
--   nothing from it, and pauses, rather than replay every event since through
--   its applier, which undoes newer API key edits.
--   A peer checks it still holds the last event a reader had from it
--   (cursor_event_id). If not (its database was restored, or it failed over
--   and lost its last commits), its transaction ids may be reused below the
--   reader's position, and halted_reason stops replication from it until an
--   operator resets the cursor.
--
--   After restoring a database logically (pg_dump), its events keep the old
--   cluster's transaction ids, which the new one has not reached: run
--   `UPDATE system.replication_events SET txid = '1'` there before it serves
--   peers, then reset the peers' cursors to replay it.

-- The backfill below holds the outbox's lock while it renumbers every event,
-- and outbox writes (secret writes among them) wait for it. Check the size
-- first: SELECT count(*) FROM system.replication_events.
--
-- Queue behind a long transaction for at most this long, rather than block
-- every outbox write behind the queued lock. The migration job retries.
SET lock_timeout = '10s';

ALTER TABLE system.replication_events
    ADD COLUMN IF NOT EXISTS txid xid8 NOT NULL DEFAULT '1',
    ADD COLUMN IF NOT EXISTS seq  bigint;

ALTER TABLE system.replication_events
    ALTER COLUMN txid SET DEFAULT pg_current_xact_id();

CREATE SEQUENCE IF NOT EXISTS system.replication_events_seq
    OWNED BY system.replication_events.seq;

UPDATE system.replication_events e
SET seq = o.n
FROM (
    SELECT ctid, row_number() OVER (ORDER BY created_at, ctid) AS n
    FROM system.replication_events
    WHERE seq IS NULL
) o
WHERE e.ctid = o.ctid;

SELECT setval(
    'system.replication_events_seq',
    COALESCE((SELECT max(seq) FROM system.replication_events), 0) + 1,
    false
);

ALTER TABLE system.replication_events
    ALTER COLUMN seq SET DEFAULT nextval('system.replication_events_seq'),
    ALTER COLUMN seq SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_replication_events_cursor
    ON system.replication_events (txid, seq);

ALTER TABLE system.region_sequences
    ADD COLUMN IF NOT EXISTS cursor_txid     xid8,
    ADD COLUMN IF NOT EXISTS cursor_seq      bigint,
    ADD COLUMN IF NOT EXISTS cursor_event_id uuid,
    ADD COLUMN IF NOT EXISTS halted_reason   text;

-- Events from a peer kept to apply later: ones that failed, and the later
-- events for the same entity, which wait behind them. Delete a row to give up
-- on an event.
CREATE TABLE IF NOT EXISTS system.replication_parked (
    peer_region     text        NOT NULL,
    event_id        uuid        NOT NULL,
    -- What the event writes (a secret, policy, key, tenant, DEK); one
    -- entity's events apply in the order the peer serves them; a peer that
    -- predates 044 sends no position, and its events come first.
    entity          text        NOT NULL,
    txid            bigint,
    seq             bigint,
    event           jsonb       NOT NULL,
    error           text        NOT NULL,
    attempts        integer     NOT NULL DEFAULT 1,
    parked_at       timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (peer_region, event_id)
);
CREATE INDEX IF NOT EXISTS idx_replication_parked_entity
    ON system.replication_parked
       (peer_region, entity, txid NULLS FIRST, seq NULLS FIRST, parked_at);
