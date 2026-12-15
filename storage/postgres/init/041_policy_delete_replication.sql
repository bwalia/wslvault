-- WSLVault: replicate policy deletes.
--
-- The policy trigger (015) fires on INSERT OR UPDATE only. A policy deleted
-- in one region kept granting access in every other region indefinitely.
-- This adds a 'policy_delete' event and an AFTER DELETE trigger that emits
-- it; the replication-agent applies it with the same loop guard and
-- last-write-wins rule as policy_update.

ALTER TABLE system.replication_events
    DROP CONSTRAINT IF EXISTS replication_events_event_type_check;

ALTER TABLE system.replication_events
    ADD CONSTRAINT replication_events_event_type_check
    CHECK (event_type IN (
        'secret_upsert', 'secret_delete', 'secret_destroy',
        'key_rotate', 'policy_update', 'policy_delete', 'tenant_update',
        'region_failover', 'region_promote',
        'api_key_upsert',
        'dek_upsert'
    ));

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
            'tenant_id', OLD.tenant_id,
            'name',      OLD.name
        ),
        '{}'::jsonb
    );

    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_policies_delete_replication ON shared.policies;
CREATE TRIGGER trg_policies_delete_replication
    AFTER DELETE ON shared.policies
    FOR EACH ROW EXECUTE FUNCTION system.trg_emit_policy_delete_replication_event();
