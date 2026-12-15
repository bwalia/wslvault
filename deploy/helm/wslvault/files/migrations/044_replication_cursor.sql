-- 044_replication_cursor.sql
--
-- Give the replication outbox a position a peer can resume from without
-- skipping events.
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
--   in the database holds the outbox back until it ends.
--
--   Events that already exist take this migration's transaction id, numbered in
--   created_at order: the order the old cursor served them in.
--
--   region_sequences keeps the old offset (`sequence`), so a region can still
--   read from a peer that has not been upgraded, and gains the new position.
--
--   A database restored from a dump into a new cluster restarts transaction
--   ids below the positions peers hold. The peer API answers such a position
--   with 409 rather than an empty page, so the stall is visible.

ALTER TABLE system.replication_events
    ADD COLUMN IF NOT EXISTS txid xid8,
    ADD COLUMN IF NOT EXISTS seq  bigint;

CREATE SEQUENCE IF NOT EXISTS system.replication_events_seq
    OWNED BY system.replication_events.seq;

UPDATE system.replication_events e
SET txid = pg_current_xact_id(),
    seq  = o.n
FROM (
    SELECT id, row_number() OVER (ORDER BY created_at, id) AS n
    FROM system.replication_events
) o
WHERE e.id = o.id
  AND e.seq IS NULL;

SELECT setval(
    'system.replication_events_seq',
    COALESCE((SELECT max(seq) FROM system.replication_events), 0) + 1,
    false
);

ALTER TABLE system.replication_events
    ALTER COLUMN txid SET DEFAULT pg_current_xact_id(),
    ALTER COLUMN txid SET NOT NULL,
    ALTER COLUMN seq  SET DEFAULT nextval('system.replication_events_seq'),
    ALTER COLUMN seq  SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_replication_events_cursor
    ON system.replication_events (txid, seq);

ALTER TABLE system.region_sequences
    ADD COLUMN IF NOT EXISTS cursor_txid xid8,
    ADD COLUMN IF NOT EXISTS cursor_seq  bigint;
