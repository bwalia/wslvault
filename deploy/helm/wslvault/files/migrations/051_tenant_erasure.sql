-- 051: a soft-deleted tenant can be erased for good (POST /v1/tenants/:id/erase).
--
-- WHY
--   Deleting a tenant only sets deleted_at, and since #131 nothing, not even a
--   superuser acting as the tenant, may delete or destroy a deleted tenant's
--   secrets. So a deleted tenant's data could never be removed short of
--   editing the tables by hand.
--
--   Deleting the tenant's rows is not enough on its own:
--   - The replication outbox is never pruned. Its secret_upsert events carry
--     the ciphertext, and its dek_upsert events carry each DEK wrapped under
--     the shared root key, not under the tenant KEK. With the root key, the
--     outbox alone reads every secret the tenant ever wrote.
--   - A peer region stores replicated DEKs wrapped under the root key too, so
--     destroying a tenant KEK protects nothing there: the DEK rows must go.
--   - A peer's late event, an old pod mid-rollout, a still-valid token at
--     transit, pki or policy-engine (none of them checks deleted_at), or the
--     crypto-service minting a key on a cache miss would recreate rows.
--
-- HOW
--   system.erase_tenant(tenant, erased_by, erased_at), in the caller's
--   transaction:
--   - refuses the system tenant, a missing tenant and a tenant not deleted;
--   - locks the tenant row FOR UPDATE, which conflicts with the FOR KEY SHARE
--     every insert naming the tenant takes (its foreign key, and the guard
--     below), so nothing lands behind the deletes;
--   - drops a dedicated schema (013), then deletes the tenant's rows from
--     every table in system.erasable_tables(), secret versions and SCIM
--     included, children first so each count is that table's own rows;
--   - redacts the tenant's outbox events in place to {tenant_id, redacted}.
--     The rows stay: a peer resumes from the id of the last event it read,
--     and a missing one halts it (044). tenant_erase events are kept whole.
--     Tenant ids are matched in every spelling Uuid::parse_str accepts
--     (hyphenated, simple, braced, urn:uuid:, any case): early emitters
--     (secret-engine's events, crypto-service's first dek_upsert and its
--     rotated DEKs' dek_upsert until 173d73a) checked
--     the caller's string with it and then wrote it as given. Only a spelling
--     of this tenant's id matches;
--   - deletes the tenant's events parked here, matched the same way;
--   - keeps the tenant row as a tombstone, so its id and slug are never
--     reused and audit records still name it, and scrubs what describes it:
--     display_name becomes the slug, tags are emptied, root_key_id (free
--     text) is cleared;
--   - sets app.replication_agent for the rest of the transaction, so the
--     erasure leaves this region as one tenant_erase event rather than a
--     policy_delete per policy and a tenant_update; with the setting already
--     on (the replication applier) it emits nothing;
--   - returns {slug, erased_at, erased_by, already_erased, counts}.
--   Running it again is harmless: it deletes nothing, keeps the first
--   erasure's erased_at and erased_by, and announces the erasure again.
--
--   system.refuse_erased_tenant() refuses every insert naming an erased
--   tenant into the erasable tables, from any writer. It locks the tenant row
--   FOR KEY SHARE unconditionally: an erasure in progress is waited for and
--   its outcome read. Filtering on erased_at in the locking query would not
--   wait, since the row it sees is not yet erased.
--
--   system.reannounce_erasures() sends a tenant_erase again for every tenant
--   erased here. A replication agent rolled back below 051 loses erasures:
--   its retry loop drops a parked tenant_erase as applied, and its producer
--   serves them to older peers, which skip them. After rolling every agent
--   forward again, run it in every region; a peer that already erased the
--   tenant applies it as a no-op.
--
--   Kept on purpose: shared.audit_events (HMAC-chained per tenant; deleting
--   breaks verification), system.revoked_tokens (deleting one would un-revoke
--   a token still within its TTL; they expire and are reaped).
--
--   The new event type is added NOT VALID: every existing row satisfied the
--   narrower check, and validating would hold the outbox's ACCESS EXCLUSIVE
--   lock for a full scan, blocking every write that emits an event.
--
--   wslvault_app gets USAGE on pki and SELECT, DELETE on its tables, which an
--   erasure needs. Only that: pki has no row-level security.
--
--   Erasure reaches backups and WAL archives only when they expire: they hold
--   the tenant's keys wrapped under the root key.

-- The migration job runs this file in one transaction, holding the locks the
-- ALTERs and CREATE TRIGGERs take until it commits. Queue behind an open
-- transaction for at most this long rather than block writes behind the
-- queued lock. The migration job retries. The ALTERs of system.tenants and
-- of the outbox come last: their ACCESS EXCLUSIVE locks stop every insert
-- naming a tenant, or emitting an event, so they are not held while the
-- triggers below queue for their tables.
--
-- So this file MUST be applied as one transaction (Helm's migration job runs
-- psql --single-transaction; by hand, use psql -1). The insert guard is
-- created before the erased_at column it reads. Run statement by statement
-- (autocommit), a failure between the two, such as the ALTER of
-- system.tenants hitting the lock timeout, leaves the guard live on every
-- erasable table with no column to read: every insert into those tables
-- (secrets, API keys, policies, leases, keys, and tenant creation, which
-- writes a quota row) fails with "column t.erased_at does not exist" until
-- the file is run again to the end. A fresh database, where nothing holds a
-- lock, is not at risk.
SET lock_timeout = '10s';

-- The tables an erasure empties by their uuid tenant_id, children before
-- parents: each count is then that table's own rows, not a cascade's. Every
-- one carries the insert guard below. A table added later that holds tenant
-- data goes here (the completeness test in tenant_store.rs fails until it
-- does, or is kept on purpose there).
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

-- SECURITY DEFINER: a locking read needs UPDATE on system.tenants, which an
-- inserting role need not have.
CREATE OR REPLACE FUNCTION system.refuse_erased_tenant()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    erased TIMESTAMPTZ;
BEGIN
    SELECT t.erased_at INTO erased
    FROM system.tenants t
    WHERE t.id = NEW.tenant_id
    FOR KEY SHARE;

    IF erased IS NOT NULL THEN
        RAISE EXCEPTION 'tenant % was erased at %: nothing may be written for it',
            NEW.tenant_id, erased;
    END IF;
    RETURN NEW;
END;
$$;

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY system.erasable_tables() LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS trg_refuse_erased_tenant ON %s', tbl);
        EXECUTE format(
            'CREATE TRIGGER trg_refuse_erased_tenant BEFORE INSERT ON %s '
            'FOR EACH ROW EXECUTE FUNCTION system.refuse_erased_tenant()', tbl);
    END LOOP;
END $$;

-- SECURITY INVOKER: the caller's privileges and row-level security apply.
CREATE OR REPLACE FUNCTION system.erase_tenant(
    p_tenant    UUID,
    p_erased_by TEXT,
    p_erased_at TIMESTAMPTZ
)
RETURNS JSONB
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    from_peer BOOLEAN := coalesce(current_setting('app.replication_agent', true) = 'true', false);
    t         system.tenants;
    already   BOOLEAN;
    n         BIGINT;
    counts    JSONB := '{}'::jsonb;
    tbl       TEXT;
    -- Every spelling Uuid::parse_str accepts, lower-cased (see the header).
    -- A list, so the outbox scan costs one lower() per event, as before;
    -- normalising each event's id instead (translate, replace) doubled it.
    spellings TEXT[] := ARRAY[p_tenant::text, replace(p_tenant::text, '-', ''),
                              '{' || p_tenant::text || '}', 'urn:uuid:' || p_tenant::text];
BEGIN
    IF p_tenant = '00000000-0000-0000-0000-000000000000'::uuid THEN
        RAISE EXCEPTION 'the system tenant cannot be erased' USING ERRCODE = '42501';
    END IF;

    -- FOR UPDATE, not the FOR NO KEY UPDATE an UPDATE takes: see the header.
    SELECT * INTO t FROM system.tenants WHERE id = p_tenant FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant % does not exist', p_tenant USING ERRCODE = 'P0002';
    END IF;
    IF t.deleted_at IS NULL THEN
        RAISE EXCEPTION 'tenant % is not deleted: delete it before erasing it', p_tenant
            USING ERRCODE = '55000';
    END IF;
    already := t.erased_at IS NOT NULL;

    -- Silence the row triggers' replication events, and updated_at, for the
    -- rest of this transaction (the deferred MFA triggers fire at commit).
    PERFORM set_config('app.replication_agent', 'true', true);

    PERFORM system.deprovision_tenant_schema(p_tenant);

    DELETE FROM shared.secret_versions v
    USING shared.secrets s
    WHERE v.secret_id = s.id AND s.tenant_id = p_tenant;
    GET DIAGNOSTICS n = ROW_COUNT;
    counts := counts || jsonb_build_object('shared.secret_versions', n);

    FOREACH tbl IN ARRAY system.erasable_tables() LOOP
        EXECUTE format('DELETE FROM %s WHERE tenant_id = $1', tbl) USING p_tenant;
        GET DIAGNOSTICS n = ROW_COUNT;
        counts := counts || jsonb_build_object(tbl, n);
    END LOOP;

    -- SCIM keys tenants by text; group members go with their group or user.
    DELETE FROM shared.scim_groups WHERE tenant_id = p_tenant::text;
    GET DIAGNOSTICS n = ROW_COUNT;
    counts := counts || jsonb_build_object('shared.scim_groups', n);
    DELETE FROM shared.scim_users WHERE tenant_id = p_tenant::text;
    GET DIAGNOSTICS n = ROW_COUNT;
    counts := counts || jsonb_build_object('shared.scim_users', n);

    -- ponytail: a sequential scan of an outbox that is never pruned, seconds
    -- per million events. Index payload->>'tenant_id' if outboxes grow far
    -- past that (building it in a migration locks the outbox).
    UPDATE system.replication_events
    SET payload = jsonb_build_object('tenant_id', p_tenant, 'redacted', true)
    WHERE event_type <> 'tenant_erase'
      AND NOT payload ? 'redacted'
      AND (lower(payload->>'tenant_id') = ANY (spellings)
           OR (event_type = 'tenant_update' AND lower(payload->>'id') = ANY (spellings)));
    GET DIAGNOSTICS n = ROW_COUNT;
    counts := counts || jsonb_build_object('system.replication_events', n);

    -- A parked tenant_update names its tenant only in its entity, 'tenant:<id>'
    -- with the id as the event spelled it.
    DELETE FROM system.replication_parked
    WHERE lower(event->'payload'->>'tenant_id') = ANY (spellings)
       OR (starts_with(entity, 'tenant:') AND lower(substr(entity, 8)) = ANY (spellings));
    GET DIAGNOSTICS n = ROW_COUNT;
    counts := counts || jsonb_build_object('system.replication_parked', n);

    IF NOT already THEN
        UPDATE system.tenants
        SET erased_at    = p_erased_at,
            erased_by    = p_erased_by,
            display_name = slug,
            tags         = '{}',
            root_key_id  = ''
        WHERE id = p_tenant
        RETURNING * INTO t;
    END IF;

    IF NOT from_peer THEN
        INSERT INTO system.replication_events
            (event_type, source_region, payload, vector_clock)
        VALUES (
            'tenant_erase',
            system.current_region_id(),
            jsonb_build_object(
                'tenant_id', p_tenant,
                'erased_at', t.erased_at,
                'erased_by', t.erased_by,
                'counts',    counts,
                'tenant',    system.tenant_replication_payload(t)
            ),
            '{}'::jsonb
        );
    END IF;

    RETURN jsonb_build_object(
        'slug',           t.slug,
        'erased_at',      t.erased_at,
        'erased_by',      t.erased_by,
        'already_erased', already,
        'counts',         counts
    );
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        RAISE NOTICE 'role wslvault_app does not exist: skipping its pki grants';
        RETURN;
    END IF;
    GRANT USAGE ON SCHEMA pki TO wslvault_app;
    GRANT SELECT, DELETE ON ALL TABLES IN SCHEMA pki TO wslvault_app;
END $$;

ALTER TABLE system.tenants
    ADD COLUMN IF NOT EXISTS erased_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS erased_by TEXT;

ALTER TABLE system.tenants DROP CONSTRAINT IF EXISTS tenants_erased_check;
ALTER TABLE system.tenants ADD CONSTRAINT tenants_erased_check CHECK (
    (erased_at IS NULL) = (erased_by IS NULL)
    AND (erased_at IS NULL OR deleted_at IS NOT NULL)
);

ALTER TABLE system.replication_events
    DROP CONSTRAINT IF EXISTS replication_events_event_type_check;

ALTER TABLE system.replication_events
    ADD CONSTRAINT replication_events_event_type_check
    CHECK (event_type IN (
        'secret_upsert', 'secret_delete', 'secret_destroy',
        'key_rotate', 'policy_update', 'policy_delete', 'tenant_update',
        'region_failover', 'region_promote',
        'api_key_upsert',
        'dek_upsert',
        'tenant_erase'
    )) NOT VALID;

-- See the header. Returns how many erasures it sent.
CREATE OR REPLACE FUNCTION system.reannounce_erasures()
RETURNS BIGINT
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    n BIGINT;
BEGIN
    INSERT INTO system.replication_events
        (event_type, source_region, payload, vector_clock)
    SELECT 'tenant_erase',
           system.current_region_id(),
           jsonb_build_object(
               'tenant_id', t.id,
               'erased_at', t.erased_at,
               'erased_by', t.erased_by,
               'counts',    '{}'::jsonb,
               'tenant',    system.tenant_replication_payload(t)
           ),
           '{}'::jsonb
    FROM system.tenants t
    WHERE t.erased_at IS NOT NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END;
$$;
