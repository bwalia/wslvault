-- 055_mfa_state_replication.sql
--
-- Share a key's TOTP replay window and wrong-code lockout between regions.
--
-- WHY
--   042 replicates a key's enrolment, but not what a login writes to it:
--   last_used_step, failed_attempts and locked_until stayed in the region
--   that wrote them. So:
--     * A TOTP code used in one region was accepted once more in another
--       for as long as the code was valid, about 90 s.
--     * Each region gave its own 5 wrong guesses and then its own doubling
--       locks (#152), and its escalation never saw the other's failures.
--     * A rotated key's enrolment reached a peer with all three reset.
--
-- HOW
--   The payload's `mfa` carries the three, plus two times stamped here:
--   last_failed_at, when a wrong code (or a lock set by hand) last landed,
--   and cleared_at, when a correct code (or a hand clear) last cleared the
--   count. The applier (services/replication-agent/src/applier.rs) merges
--   them so a peer can never weaken what a region holds:
--     * last_used_step and the stamps: the later of the two.
--     * failed_attempts and locked_until: the larger of the two, each side
--       counting only if its last failure is later than the other side's
--       cleared_at. A region's failures are dropped only when the other
--       saw a correct code after them, as a correct code clears them in
--       one region. An attacker cannot move cleared_at, and a replayed or
--       late event carries no newer one than was already merged.
--   A field an older peer does not send is NULL, and drops nothing.
--
--   The stamps are set by a trigger, not the service, so identity pods from
--   before this migration, and hand edits, are stamped too. Each is at least
--   a microsecond after the other's current value: a failure here counts as
--   after a correct code merged from a peer whose clock runs ahead.
--
--   Failures or a lock with no last_failed_at are dated now: every such row
--   here, and any written later without one (an older pod's carry_enrolment
--   copies the count but not the times). Later than they happened, so a
--   peer's correct code can only drop them if it came after this. Left NULL,
--   the merge would take the peer's older time, and the peer's next event,
--   even a re-delivery, would lift the lock.
--
--   An applier from before this migration that takes a peer's different
--   authenticator resets its count and lock, but not the times: the trigger
--   drops those too, so the authenticator inherits nothing from the one it
--   replaces.
--
--   An mfa_totp update now re-announces the key when it moves one of the
--   three on a confirmed enrolment: one event per TOTP login and per wrong
--   code. A pending enrolment's counters stay where it was started, as the
--   enrolment does (045 sends only confirmed ones). Recovery code use
--   already replicates (042).
--
--   The event type and its CHECK are unchanged. An applier from before this
--   migration ignores the new fields, and keeps each region's state apart
--   as before.

-- Adding nullable columns without a default rewrites nothing, but takes an
-- ACCESS EXCLUSIVE lock on mfa_totp, so every MFA login queues behind it
-- while it waits. Wait at most this long; the migration job retries.
SET lock_timeout = '10s';

ALTER TABLE shared.mfa_totp
    ADD COLUMN IF NOT EXISTS last_failed_at timestamptz,
    ADD COLUMN IF NOT EXISTS cleared_at     timestamptz;

-- Failures and locks from before this migration, dated now (see HOW).
-- Before the functions below are replaced, so it announces nothing: 042's
-- trigger ignores these columns.
UPDATE shared.mfa_totp SET last_failed_at = now()
 WHERE last_failed_at IS NULL AND (failed_attempts > 0 OR locked_until IS NOT NULL);

CREATE OR REPLACE FUNCTION system.trg_mfa_totp_touch()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        -- A different authenticator taken without its times (an applier
        -- from before 055) starts with none. One whose writer set the times
        -- keeps them.
        IF NEW.confirmed_at IS NOT NULL
           AND NEW.wrapped_secret IS DISTINCT FROM OLD.wrapped_secret
           AND NEW.cleared_at IS NOT DISTINCT FROM OLD.cleared_at
           AND NEW.last_failed_at IS NOT DISTINCT FROM OLD.last_failed_at
        THEN
            NEW.cleared_at := NULL;
            NEW.last_failed_at := NULL;
        END IF;

        -- The applier sets both times to what it merged.
        IF current_setting('app.replication_agent', true) IS DISTINCT FROM 'true'
           AND ROW(NEW.failed_attempts, NEW.locked_until)
               IS DISTINCT FROM ROW(OLD.failed_attempts, OLD.locked_until)
        THEN
            IF NEW.failed_attempts = 0 AND NEW.locked_until IS NULL THEN
                NEW.cleared_at := GREATEST(clock_timestamp(),
                                           OLD.last_failed_at + interval '1 microsecond');
            ELSE
                NEW.last_failed_at := GREATEST(clock_timestamp(),
                                               OLD.cleared_at + interval '1 microsecond');
            END IF;
        END IF;
    END IF;

    -- Failures or a lock with no time, from any writer: dated now (see HOW).
    IF (NEW.failed_attempts > 0 OR NEW.locked_until IS NOT NULL)
       AND NEW.last_failed_at IS NULL
    THEN
        NEW.last_failed_at := GREATEST(clock_timestamp(),
                                       NEW.cleared_at + interval '1 microsecond');
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_mfa_totp_touch ON shared.mfa_totp;
CREATE TRIGGER trg_mfa_totp_touch
    BEFORE INSERT OR UPDATE ON shared.mfa_totp
    FOR EACH ROW EXECUTE FUNCTION system.trg_mfa_totp_touch();

-- 045's payload, with the enrolment's replay and lockout state.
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
                'wrapped_secret',  t.wrapped_secret,
                'confirmed_at',    t.confirmed_at,
                'last_used_step',  t.last_used_step,
                'failed_attempts', t.failed_attempts,
                'locked_until',    t.locked_until,
                'last_failed_at',  t.last_failed_at,
                'cleared_at',      t.cleared_at,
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

-- 042's trigger function, also announcing a login's or a wrong code's
-- changes to a confirmed enrolment.
CREATE OR REPLACE FUNCTION system.trg_emit_api_key_mfa_replication_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NULL;
    END IF;

    -- Nested, not ANDed: each branch names columns only one table has, and
    -- PL/pgSQL resolves every field in an expression before evaluating it.
    IF TG_OP = 'UPDATE' THEN
        IF TG_TABLE_NAME = 'mfa_totp' THEN
            IF NEW.wrapped_secret IS NOT DISTINCT FROM OLD.wrapped_secret
               AND NEW.confirmed_at IS NOT DISTINCT FROM OLD.confirmed_at
               -- A pending enrolment's counters stay here, as it does.
               AND (NEW.confirmed_at IS NULL
                    OR ROW(NEW.last_used_step, NEW.failed_attempts, NEW.locked_until)
                       IS NOT DISTINCT FROM
                       ROW(OLD.last_used_step, OLD.failed_attempts, OLD.locked_until))
            THEN
                RETURN NULL;
            END IF;
        ELSIF NEW.used_at IS NOT DISTINCT FROM OLD.used_at THEN
            RETURN NULL;
        END IF;
    END IF;

    IF TG_OP = 'DELETE' THEN
        PERFORM system.emit_api_key_replication_event(OLD.api_key_id);
    ELSE
        PERFORM system.emit_api_key_replication_event(NEW.api_key_id);
    END IF;
    RETURN NULL;
END;
$$;
