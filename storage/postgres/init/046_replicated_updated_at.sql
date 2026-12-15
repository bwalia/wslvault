-- 046_replicated_updated_at.sql
--
-- Keep the origin's write time on rows the replication applier writes.
--
-- WHY
--   Secrets, policies and tenants replicate last-write-wins: a peer's event
--   applies only if it is newer than the local row's updated_at. But the
--   BEFORE UPDATE trigger from 001 stamped every update with now(), including
--   the applier's. A replicated row therefore carried the time it was applied,
--   not the time it was written, and the next event for it from the same
--   region, written before that moment, lost to it. Two writes to one secret
--   within the replication lag (normally under a second) left the peer with
--   the first.
--
-- HOW
--   The trigger leaves updated_at alone in the applier's transactions, which
--   set app.replication_agent; the applier sets it to the event's time.
--   secret-engine now writes its events in the write's own transaction, so an
--   event's created_at is the same now() the write stamped on the row.

CREATE OR REPLACE FUNCTION system.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NEW;
    END IF;
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
