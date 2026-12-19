-- 054: a policy delete leaves a tombstone, so a peer's older write can't
-- bring the policy back.
--
-- WHY
--   Policies replicate last-write-wins on updated_at (046). A delete removed
--   the row and left nothing behind, so the replication applier had nothing
--   to weigh a peer's policy_update against, and inserted it. An update older
--   than the delete that arrived after it re-created the policy, and the
--   access an admin had removed with it. That happens on a concurrent edit in
--   the peer region, an event read out of order (044's positions follow
--   transaction start), a parked event retried, or a peer's outbox replayed
--   from 0. A peer's delete that arrived before its policy was lost the same
--   way.
--
-- HOW
--   * system.policy_tombstones holds (tenant_id, name, deleted_at) for each
--     deleted policy until it is created again. It is a table of its own, so
--     nothing that reads shared.policies (policy-engine, an old pod during
--     the rollout, a rolled-back release) can take a tombstone for a live
--     policy. No foreign key to system.tenants: a peer's delete may arrive
--     before its tenant does.
--   * Tombstones are kept for good. One that expired would let any older
--     write back in, and writes arrive arbitrarily late: parked events are
--     retried until they apply, and a peer's outbox can be replayed from 0.
--     A row is small, a re-create removes it, and an erasure removes its
--     tenant's.
--   * A local delete stores its time, D = GREATEST(clock_timestamp(),
--     OLD.updated_at + 1us), as the tombstone and sends that same D as the
--     policy_delete event's deleted_at, so both regions hold one value.
--   * trg_tombstone_policy, BEFORE INSERT on shared.policies. It fires for
--     INSERT ... ON CONFLICT DO UPDATE too, before the conflict is found.
--     - A write by the replication applier (app.replication_agent) no newer
--       than a tombstone is dropped. RETURN NULL skips the conflict update
--       too, and the applier upserts only when no row exists or the row is
--       older, so no live row is skipped this way. Ties go to the delete, as
--       they do in the applier's DELETE ... WHERE updated_at <= D. A newer
--       write removes the tombstone and lands.
--     - A local write removes the tombstone and is stamped after it, so a
--       re-create is newer than the delete it overrides even when the peer's
--       clock runs ahead.
--     It lives in the database, not the applier, so a replication-agent
--     older than this migration, during the rollout or after a rollback,
--     obeys it too.
--   * Every write, the applier's included (old or new), takes a
--     transaction-scoped advisory lock on the policy's name and then locks
--     its row, in the trigger. The applier takes the same advisory lock
--     before it applies a peer's delete; a local delete holds the row. A
--     delete in flight, local or a peer's, then commits before the write
--     reads the tombstone. Without them a create racing a delete was blind
--     to the delete's tombstone, and the policy stayed live beside it.
--   * The trigger is named to fire after trg_refuse_erased_tenant (triggers
--     fire in name order), so a write during its tenant's erasure waits for
--     the erasure holding no lock on the policy, and is then refused.
--   * The applier writes the tombstone for a peer's delete when no newer row
--     survives it: the delete trigger stays silent in its transactions.
--   * Backfill: each policy this region deleted (a policy_delete in its own
--     outbox) and holds no live row for gets a tombstone at its last delete.
--     Events from before 046 carry no deleted_at: their created_at stands in,
--     as it does in the applier. Redacted events (051) name no policy and are
--     skipped.
--   * system.erasable_tables() lists the new table, which carries the insert
--     guard, so an erasure removes the tenant's tombstones. A later migration
--     that redefines erasable_tables() must keep it in the list.
--
--   Known limits:
--   - A local delete of a deleted tenant's policy during that tenant's
--     erasure can deadlock with it: the delete holds the policy row, and its
--     tombstone insert waits on the tenant row (the insert guard's FOR KEY
--     SHARE), which the erasure holds FOR UPDATE while it waits for the
--     policy row. Postgres breaks the deadlock by failing one of the two;
--     retry it.
--   - A statement inserting many policies takes one advisory lock per row,
--     held to the end of the transaction. Some 20 000 in one transaction
--     exhaust the shared lock table (max_locks_per_transaction x
--     max_connections slots, at the defaults). While it is full, lock
--     requests fail in every session on the cluster, not only the bulk
--     load's. No product path does this; batch any bulk load of policies.
--
--   The backfill scans the outbox, which is never pruned, once. It runs
--   after the CREATE TRIGGER, whose lock on shared.policies is held until
--   this file commits: policy writes (not reads) wait for the scan, 2-3 s per
--   million outbox events with a warm cache (measured on PG 15), longer from
--   a cold disk. In this order no delete commits between the scan and the new
--   triggers.

-- The migration job runs this file in one transaction. Queue behind an open
-- transaction on shared.policies for at most this long, rather than hold
-- every policy write behind the queued lock. The migration job retries.
SET lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS system.policy_tombstones (
    tenant_id  UUID NOT NULL,
    name       TEXT NOT NULL,
    deleted_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, name)
);

ALTER TABLE system.policy_tombstones ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy_tombstones ON system.policy_tombstones;
CREATE POLICY tenant_isolation_policy_tombstones ON system.policy_tombstones
    USING (shared.rls_tenant_visible(tenant_id))
    WITH CHECK (shared.rls_tenant_visible(tenant_id));

CREATE OR REPLACE TRIGGER trg_refuse_erased_tenant BEFORE INSERT ON system.policy_tombstones
    FOR EACH ROW EXECUTE FUNCTION system.refuse_erased_tenant();

-- 051's list, plus the tombstones.
CREATE OR REPLACE FUNCTION system.erasable_tables()
RETURNS text[]
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT ARRAY[
        'shared.tenant_quotas',
        'shared.tenant_invitations',
        'shared.mfa_recovery_codes',
        'shared.mfa_totp',
        'shared.api_keys',
        'shared.secret_rotations',
        'shared.secrets',
        'shared.leases',
        'shared.policies',
        'system.policy_tombstones',
        'shared.principals',
        'system.sync_jobs',
        'system.tenant_signing_keys',
        'system.key_descriptors',
        'system.tenant_schemas',
        'pki.pki_certs',
        'pki.pki_roles',
        'pki.pki_ca'
    ];
$$;

-- 046's policy delete event, plus the tombstone. The event carries the time
-- the tombstone holds.
CREATE OR REPLACE FUNCTION system.trg_emit_policy_delete_replication_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    deleted TIMESTAMPTZ;
BEGIN
    -- A delete applied by the replication-agent must not echo back, and the
    -- applier writes its tombstone itself. An erasure writes none.
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN OLD;
    END IF;

    INSERT INTO system.policy_tombstones AS t (tenant_id, name, deleted_at)
    VALUES (OLD.tenant_id, OLD.name,
            GREATEST(clock_timestamp(), OLD.updated_at + interval '1 microsecond'))
    ON CONFLICT (tenant_id, name) DO UPDATE
        SET deleted_at = GREATEST(t.deleted_at, EXCLUDED.deleted_at)
    RETURNING t.deleted_at INTO deleted;

    INSERT INTO system.replication_events
        (event_type, source_region, payload, vector_clock)
    VALUES (
        'policy_delete',
        system.current_region_id(),
        jsonb_build_object(
            'tenant_id',  OLD.tenant_id,
            'name',       OLD.name,
            'deleted_at', deleted
        ),
        '{}'::jsonb
    );

    RETURN OLD;
END;
$$;

-- See the header.
CREATE OR REPLACE FUNCTION system.trg_policy_tombstone()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    from_peer BOOLEAN := coalesce(current_setting('app.replication_agent', true) = 'true', false);
    deleted   TIMESTAMPTZ;
BEGIN
    -- The policy's lock, then its row, as the applier takes them (see the
    -- header): a delete in flight commits first, and its tombstone is read
    -- below.
    PERFORM pg_advisory_xact_lock(hashtext('wslvault:policy'),
                                  hashtext(NEW.tenant_id::text || '/' || NEW.name));
    PERFORM 1 FROM shared.policies p
    WHERE p.tenant_id = NEW.tenant_id AND p.name = NEW.name
    FOR UPDATE;

    SELECT t.deleted_at INTO deleted
    FROM system.policy_tombstones t
    WHERE t.tenant_id = NEW.tenant_id AND t.name = NEW.name
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    IF from_peer THEN
        IF NEW.updated_at <= deleted THEN
            RETURN NULL;
        END IF;
    ELSE
        NEW.updated_at := GREATEST(NEW.updated_at, deleted + interval '1 microsecond');
    END IF;

    DELETE FROM system.policy_tombstones t
    WHERE t.tenant_id = NEW.tenant_id AND t.name = NEW.name;
    RETURN NEW;
END;
$$;

-- CREATE OR REPLACE, not DROP and CREATE: a DROP of the existing trigger (a
-- second run) would hold ACCESS EXCLUSIVE, stopping policy reads too, until
-- the backfill below commits.
CREATE OR REPLACE TRIGGER trg_tombstone_policy
    BEFORE INSERT ON shared.policies
    FOR EACH ROW EXECUTE FUNCTION system.trg_policy_tombstone();

-- After the CREATE TRIGGER: see the header.
INSERT INTO system.policy_tombstones (tenant_id, name, deleted_at)
SELECT (e.payload->>'tenant_id')::uuid,
       e.payload->>'name',
       max(coalesce((e.payload->>'deleted_at')::timestamptz, e.created_at))
FROM system.replication_events e
WHERE e.event_type = 'policy_delete'
  AND e.payload ? 'name'
  AND NOT EXISTS (
      SELECT 1 FROM shared.policies p
      WHERE p.tenant_id = (e.payload->>'tenant_id')::uuid
        AND p.name = e.payload->>'name'
  )
GROUP BY 1, 2
ON CONFLICT (tenant_id, name) DO NOTHING;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        RAISE NOTICE 'role wslvault_app does not exist: skipping its grants';
        RETURN;
    END IF;
    GRANT SELECT, INSERT, UPDATE, DELETE ON system.policy_tombstones TO wslvault_app;
END $$;
