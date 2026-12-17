-- 057: the replication outbox keeps 14 days of the events every peer has
-- read, and destroying a secret version wipes its value from the outbox too.
--
-- WHY
--   Nothing ever deleted from system.replication_events, so it grew forever.
--   Its secret_upsert events carry a version's ciphertext and DEK id. A
--   destroy (vault_destroy_versions), and the rotation sweep's revoke after a
--   grace period (vault_revoke_deprecated_versions), wipe the ciphertext in
--   shared.secret_versions for good, but the outbox kept a copy of it.
--
-- HOW
--   Pruning is the replication-agent's (producer.rs); this file adds what it
--   needs, and the scrub.
--   - system.replication_peer_reads holds the position each peer last asked
--     from, which it has read up to, and when that position last moved. The
--     agent's leader deletes events older than 14 days that every peer whose
--     position moved in the last 14 days has read, oldest first, in small
--     batches, along idx_replication_events_cursor. A peer that has not moved
--     for 14 days (gone, halted, or stuck) no longer holds them back. Each
--     configured peer gets a row as having read nothing, so one that has not
--     asked since the upgrade holds everything back for its first 14 days.
--   - system.replication_pruned holds the position the outbox has been
--     pruned up to: the newest event pruned. A peer that last read that event
--     is served what follows; one that last read an earlier event, or asks by
--     offset, is refused with 409, which halts it, rather than served past a
--     gap. The event itself stays as a stub, its payload {"pruned": true},
--     which is never served; an agent from before 057 that serves it anyway
--     halts the agent it serves (consumer.rs).
--
--   NEVER rebaseline this outbox after a logical restore (pg_dump) with the
--   UPDATE system.replication_events SET txid = '1' that 044 describes: it
--   leaves system.replication_pruned behind, and the producer then refuses
--   every peer. Run SELECT system.rebaseline_outbox(); instead.
--   - system.replication_event_versions maps a version's id to the
--     secret_upsert events that carry its value: the version_id they name.
--     A trigger on the outbox fills it; an event's rows go when it is pruned.
--   - When an UPDATE wipes a version's ciphertext (a destroy, a revoke, or
--     the replication applier destroying what a peer destroyed), a trigger
--     rewrites that version's events without ciphertext and dek_id and with
--     "destroyed": true, in the same transaction: an index lookup, not a
--     scan of the outbox. A peer applies such an event as a destroyed
--     version. Events written by producers that do not name version_id are
--     not mapped: their values leave the outbox when they are pruned.
--   Versions dropped by max_versions are deleted, not destroyed, and are
--   not scrubbed: they too leave with pruning.
--
--   An applier that predates this finds no ciphertext in a scrubbed event,
--   fails it and parks it, with the secret's later events behind it, until
--   the agent is rolled forward, which applies them.

-- The migration job runs this file in one transaction. Creating the
-- triggers, and the foreign key to the outbox, locks shared.secret_versions
-- and the outbox against writes until it commits. Nothing here scans a
-- table, so that is brief; queue behind an open transaction for at most this
-- long rather than block every write behind the queued lock. The migration
-- job retries.
SET lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS system.replication_peer_reads (
    peer_region text        PRIMARY KEY,
    txid        xid8        NOT NULL,
    seq         bigint      NOT NULL,
    moved_at    timestamptz NOT NULL DEFAULT now()
);

-- One row once the outbox has been pruned: the newest event pruned.
CREATE TABLE IF NOT EXISTS system.replication_pruned (
    id        int         PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    txid      xid8        NOT NULL,
    seq       bigint      NOT NULL,
    event_id  uuid        NOT NULL,
    pruned_at timestamptz NOT NULL DEFAULT now()
);

-- After a logical restore: the restored events keep the old cluster's
-- transaction ids. Put them below every transaction id here, in the order
-- they were written (seq is one sequence), with the stub, and the position
-- pruned up to, below them all. Peers' positions here go: they name the old
-- cluster's.
CREATE OR REPLACE FUNCTION system.rebaseline_outbox()
RETURNS void
LANGUAGE sql
AS $$
    UPDATE system.replication_events
    SET txid = '1',
        seq = CASE WHEN id = (SELECT event_id FROM system.replication_pruned) THEN 0 ELSE seq END;
    UPDATE system.replication_pruned SET txid = '1', seq = 0;
    DELETE FROM system.replication_peer_reads;
$$;

-- Rewrite the outbox events that carry a version's value once that value is
-- destroyed. Never the stub: a prune that turns the event into it while
-- this waits on its lock leaves the map row in this snapshot, and the
-- condition is checked again against the row the prune wrote.
CREATE OR REPLACE FUNCTION system.scrub_destroyed_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE system.replication_events e
    SET payload = (e.payload - 'ciphertext' - 'dek_id') || '{"destroyed": true}'::jsonb
    FROM system.replication_event_versions m
    WHERE m.version_id = OLD.id
      AND e.id = m.event_id
      AND NOT e.payload ? 'pruned';
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS secret_versions_scrub_outbox ON shared.secret_versions;
CREATE TRIGGER secret_versions_scrub_outbox
    AFTER UPDATE OF ciphertext ON shared.secret_versions
    FOR EACH ROW
    WHEN (OLD.ciphertext <> '' AND NEW.ciphertext = '')
    EXECUTE FUNCTION system.scrub_destroyed_version();

-- The outbox's locks last: they stop every write that emits an event.
CREATE TABLE IF NOT EXISTS system.replication_event_versions (
    version_id uuid NOT NULL,
    event_id   uuid NOT NULL REFERENCES system.replication_events (id) ON DELETE CASCADE,
    PRIMARY KEY (version_id, event_id)
);
-- For the cascade when an event is pruned.
CREATE INDEX IF NOT EXISTS idx_replication_event_versions_event
    ON system.replication_event_versions (event_id);

CREATE OR REPLACE FUNCTION system.map_event_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO system.replication_event_versions (version_id, event_id)
    VALUES ((NEW.payload->>'version_id')::uuid, NEW.id);
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS replication_events_map_version ON system.replication_events;
CREATE TRIGGER replication_events_map_version
    AFTER INSERT ON system.replication_events
    FOR EACH ROW
    -- Only a version_id that casts: a trigger must never fail a user's write.
    WHEN (NEW.event_type = 'secret_upsert'
          AND (NEW.payload->>'version_id')
              ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
    EXECUTE FUNCTION system.map_event_version();

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        RAISE NOTICE 'role wslvault_app does not exist: skipping its grants';
        RETURN;
    END IF;
    GRANT SELECT, INSERT, UPDATE, DELETE
        ON system.replication_peer_reads, system.replication_pruned,
           system.replication_event_versions
        TO wslvault_app;
END $$;
