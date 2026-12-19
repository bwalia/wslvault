-- 046_replicated_updated_at.sql
--
-- Order replicated writes by when they took effect, and keep that time on the
-- rows the replication applier writes.
--
-- WHY
--   Secrets, policies and tenants replicate last-write-wins: a peer's event
--   applies only if it is newer than the local row's updated_at. Three things
--   broke that:
--     * The BEFORE UPDATE trigger from 001 stamped every update with now(),
--       the applier's included. A replicated row carried the time it was
--       applied, so the next write from the same region, made before that
--       moment, lost to it: two writes to one secret within the replication
--       lag left the peer with the first.
--     * now() is when the writing transaction began, not when it took the
--       row's lock. A transaction that began first but wrote second left its
--       value at the origin with the earlier time, and peers kept the other.
--     * Secret rotation bookkeeping (the lease-manager's sweep, initiating a
--       rotation) moved a secret's updated_at without changing its value or
--       announcing anything, so a peer's write made before it was dropped.
--
-- HOW
--   * update_updated_at() stamps the time the row's lock is held
--     (clock_timestamp()), never earlier than the row's previous time, and
--     leaves updated_at alone in the applier's transactions
--     (app.replication_agent), where the applier sets the origin's time.
--   * A secret's updated_at moves only when its current version changes: the
--     time its value last changed. Metadata-only edits (tags, environment,
--     custom metadata) no longer move it.
--   * Events carry that time in their payload (updated_at; a policy delete's
--     deleted_at), and peers order by it. secret-engine builds its events from
--     the written row.
--
--   Re-pointing the secrets trigger takes an ACCESS EXCLUSIVE lock on
--   shared.secrets. It is held briefly, but while it queues behind an open
--   transaction on the table, every secret read queues behind it.

-- Queue for at most this long, rather than block every secret read behind the
-- queued lock. The migration job retries.
SET lock_timeout = '10s';

CREATE OR REPLACE FUNCTION system.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NEW;
    END IF;
    NEW.updated_at := GREATEST(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION system.trg_secret_touch()
RETURNS TRIGGER AS $$
BEGIN
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NEW;
    END IF;
    IF NEW.current_version IS DISTINCT FROM OLD.current_version THEN
        NEW.updated_at := GREATEST(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    ELSE
        NEW.updated_at := OLD.updated_at;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_secrets_updated_at ON shared.secrets;
CREATE TRIGGER trg_secrets_updated_at
    BEFORE UPDATE ON shared.secrets
    FOR EACH ROW EXECUTE FUNCTION system.trg_secret_touch();

-- 041's policy delete event, plus when the delete took effect: no earlier than
-- the policy's last write, so a peer applies it after that write.
CREATE OR REPLACE FUNCTION system.trg_emit_policy_delete_replication_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    -- A delete applied by the replication-agent must not echo back.
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN OLD;
    END IF;

    INSERT INTO system.replication_events
        (event_type, source_region, payload, vector_clock)
    VALUES (
        'policy_delete',
        system.current_region_id(),
        jsonb_build_object(
            'tenant_id',  OLD.tenant_id,
            'name',       OLD.name,
            'deleted_at', GREATEST(clock_timestamp(), OLD.updated_at + interval '1 microsecond')
        ),
        '{}'::jsonb
    );

    RETURN OLD;
END;
$$;
