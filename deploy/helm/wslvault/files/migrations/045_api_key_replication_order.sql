-- 045_api_key_replication_order.sql
--
-- Order API key replication, and stop it stripping MFA.
--
-- WHY
--   An api_key_upsert carries the key's whole row, and a peer applied it over
--   whatever it held, newer or not. Two things went wrong:
--     * Concurrent edits in two regions crossed, and each region kept the
--       other's.
--     * A region holding a copy from before 042 (no MFA state) re-announced
--       that copy on any ordinary edit, a rename or a policy change. The
--       region that minted the key then deleted the key's authenticator and
--       stopped demanding it (042 replicated "no enrolment" as a removal).
--
-- HOW
--   updated_at records when the key's own fields (name, hash, prefix, path
--   prefixes, policies, expiry, rate limit) were last edited in this region.
--   It is NULL for a key never edited here, which includes every key that
--   exists before this migration. A peer applies those fields only from an
--   edit newer than its own; a NULL from a peer is a copy, not an edit.
--
--   Revocation and MFA state only move one way through replication, and the
--   applier (services/replication-agent/src/applier.rs) enforces it:
--   revocation, mfa_required and is_superuser are never undone by a peer, an
--   enrolment is never removed by one, and a confirmed authenticator is never
--   replaced by one confirmed later elsewhere. Nothing in the product removes
--   an authenticator, so "no enrolment" from a peer only ever means the peer
--   has not heard of it.
--
--   The payload gains updated_at, and each recovery code's created_at, which
--   orders regenerated sets. It leaves out `mfa` unless the key has a
--   confirmed enrolment, and mfa_required / is_superuser when false: a peer
--   still running 042's applier reads "absent" as "keep what you have", where
--   it read null and false as "remove", and it installs any enrolment it is
--   sent over its own, so a pending one would replace a confirmed one there.
--   A pending enrolment is confirmed where it was started.
--
--   These guarantees hold between regions that run 045. An event from a peer
--   still on 042 has no updated_at, and is ordered by when it was written: it
--   can still undo an edit made here that it never saw. Its recovery codes
--   carry no created_at, so they fill an empty set and never replace one:
--   don't regenerate recovery codes until every region runs 045.
--
--   Re-announcing existing keys to bring peers up to date is left to a later
--   migration, to run once every region applies these rules: a peer still on
--   042's applier would overwrite an enrolment, or undo a rotation it has
--   that this region missed, with whatever a re-announce carried.
--
--   Statements here only change the schema and functions, and no row is
--   rewritten, so the ACCESS EXCLUSIVE lock on api_keys is held briefly.
--   Waiting for it is another matter: while it queues behind an open
--   transaction on api_keys, every login queues behind it.

-- Queue for at most this long, rather than block every login behind the
-- queued lock. The migration job retries.
SET lock_timeout = '10s';

-- No default: a key is NULL until it is edited. The applier from before 045,
-- still running while this migration lands, inserts a peer's key without
-- updated_at; a default would date that copy as an edit made here then.
ALTER TABLE shared.api_keys
    ADD COLUMN IF NOT EXISTS updated_at timestamptz;

CREATE OR REPLACE FUNCTION system.trg_api_key_touch()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    -- The applier sets updated_at to the edit it is applying.
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NEW;
    END IF;

    -- The time of the write, not of the transaction's start, and never
    -- earlier than the edit it replaces, so a skewed clock or a transaction
    -- that began before a replicated edit landed still wins.
    IF ROW(NEW.name, NEW.key_hash, NEW.key_prefix, NEW.path_prefixes,
           NEW.policies, NEW.expires_at, NEW.rate_limit_per_minute)
       IS DISTINCT FROM
       ROW(OLD.name, OLD.key_hash, OLD.key_prefix, OLD.path_prefixes,
           OLD.policies, OLD.expires_at, OLD.rate_limit_per_minute)
    THEN
        NEW.updated_at := GREATEST(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_api_keys_touch ON shared.api_keys;
CREATE TRIGGER trg_api_keys_touch
    BEFORE UPDATE ON shared.api_keys
    FOR EACH ROW EXECUTE FUNCTION system.trg_api_key_touch();

-- 042's payload, plus updated_at and each recovery code's created_at, without
-- the fields 042's applier would read as removals (see HOW).
-- CREATE OR REPLACE keeps 043's REVOKE; it is repeated below regardless.
CREATE OR REPLACE FUNCTION system.api_key_replication_payload(key_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT p - ARRAY_REMOVE(ARRAY[
        CASE WHEN p -> 'mfa' = 'null'::jsonb THEN 'mfa' END,
        CASE WHEN p -> 'mfa_required' = 'false'::jsonb THEN 'mfa_required' END,
        CASE WHEN p -> 'is_superuser' = 'false'::jsonb THEN 'is_superuser' END
    ], NULL)
    FROM (
    SELECT jsonb_build_object(
        'id',            k.id,
        'tenant_id',     k.tenant_id,
        'name',          k.name,
        -- bytea is not valid JSON; encode the hash for transport.
        'key_hash_b64',  encode(k.key_hash, 'base64'),
        'key_prefix',    k.key_prefix,
        'path_prefixes', k.path_prefixes,
        'policies',      k.policies,
        'created_by',    k.created_by,
        'created_at',    k.created_at,
        'updated_at',    k.updated_at,
        'expires_at',    k.expires_at,
        'revoked_at',    k.revoked_at,
        'rate_limit_per_minute', k.rate_limit_per_minute,
        'mfa_required',  k.mfa_required,
        'is_superuser',  k.is_superuser,
        'mfa', (
            SELECT jsonb_build_object(
                'wrapped_secret', t.wrapped_secret,
                'confirmed_at',   t.confirmed_at,
                'recovery_codes', COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'code_hash',  c.code_hash,
                        'used_at',    c.used_at,
                        'created_at', c.created_at
                    ) ORDER BY c.code_hash)
                    FROM shared.mfa_recovery_codes c
                    WHERE c.api_key_id = k.id
                ), '[]'::jsonb)
            )
            FROM shared.mfa_totp t
            WHERE t.api_key_id = k.id AND t.confirmed_at IS NOT NULL
        )
    )
    AS p
    FROM shared.api_keys k
    WHERE k.id = key_id
    ) payload;
$$;

REVOKE EXECUTE ON FUNCTION system.api_key_replication_payload(uuid) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        REVOKE EXECUTE ON FUNCTION system.api_key_replication_payload(uuid)
            FROM wslvault_app;
    END IF;
END $$;
