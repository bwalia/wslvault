-- 048_replicate_tenant_labels.sql
--
-- Replicate a tenant's environment settings and tags.
--
-- WHY
--   tenant_update events (015) carry a tenant's id, slug, display name, tier,
--   root key id and times, but not the columns 035 added: tenant_kind,
--   allowed_environments, default_environment and tags. A peer created the
--   tenant with the column defaults, a project tenant holding INT/TEST/ACC, so
--   a production tenant refused PROD writes there.
--
-- HOW
--   The event carries them, and the applier
--   (services/replication-agent/src/applier.rs) applies them with the rest of
--   the row, last-write-wins on updated_at. An event from a peer that predates
--   048 carries none, and the applier keeps what it holds. An applier that
--   predates 048 ignores them.
--
--   Tenants already copied with the defaults stay that way until their next
--   event, and the product never edits a tenant's environments or tags. Once
--   every region runs 048, run in each region:
--       SELECT system.reannounce_tenants();
--   It re-sends every live tenant whose environment settings or tags are not
--   the defaults, as its own last write (same updated_at), so a peer takes it
--   only over a copy no newer. Not run here: a peer that has not yet upgraded
--   would apply the event without the new fields, and not get it again.

-- A tenant_update event's payload, from the tenant's row.
CREATE OR REPLACE FUNCTION system.tenant_replication_payload(t system.tenants)
RETURNS jsonb
LANGUAGE sql
STABLE
SET search_path = pg_catalog
AS $$
    SELECT jsonb_build_object(
        'id',                   t.id,
        'slug',                 t.slug,
        'display_name',         t.display_name,
        'tier',                 t.tier,
        'root_key_id',          t.root_key_id,
        'updated_at',           t.updated_at,
        'deleted_at',           t.deleted_at,
        'tenant_kind',          t.tenant_kind,
        'allowed_environments', t.allowed_environments,
        'default_environment',  t.default_environment,
        'tags',                 t.tags
    );
$$;

-- 015's trigger function, with the payload above.
CREATE OR REPLACE FUNCTION system.trg_emit_tenant_replication_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Skip replication-agent-originated writes to prevent loops.
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NEW;
    END IF;

    INSERT INTO system.replication_events
        (event_type, source_region, payload, vector_clock)
    VALUES (
        'tenant_update',
        system.current_region_id(),
        system.tenant_replication_payload(NEW),
        '{}'::jsonb
    );

    RETURN NEW;
END;
$$;

-- Re-send live tenants whose environment settings or tags differ from the
-- column defaults; returns how many. A copy a peer made before 048 holds the
-- defaults, so it is never re-sent over the tenant's own region's.
CREATE OR REPLACE FUNCTION system.reannounce_tenants()
RETURNS bigint
LANGUAGE sql
SET search_path = pg_catalog
AS $$
    WITH sent AS (
        INSERT INTO system.replication_events
            (event_type, source_region, payload, vector_clock)
        SELECT 'tenant_update', system.current_region_id(),
               system.tenant_replication_payload(t), '{}'::jsonb
        FROM system.tenants t
        WHERE t.deleted_at IS NULL
          AND (t.tenant_kind, t.allowed_environments, t.default_environment, t.tags)
              IS DISTINCT FROM
              ('project', ARRAY['INT', 'TEST', 'ACC'], 'INT', ARRAY[]::text[])
        RETURNING 1
    )
    SELECT count(*) FROM sent;
$$;
