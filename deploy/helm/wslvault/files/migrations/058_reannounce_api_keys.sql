-- 058_reannounce_api_keys.sql
--
-- Send every live key's MFA state to the other regions again.
--
-- WHY
--   Until 042, an api_key_upsert carried neither mfa_required nor the key's
--   authenticator, so a peer stored every replicated key without MFA. 042
--   announces a key's MFA state only when the key or its authenticator
--   changes, and 045 left re-announcing existing keys "to a later migration,
--   to run once every region applies these rules". None was written. So a key
--   enrolled before its region ran 042 kept no second factor in the other
--   regions: its holder could sign in there with the key alone, until the
--   key's next TOTP login (which announces it, 055) or edit.
--
--   Found in production on 20 December 2026: 15 live keys that demanded a TOTP
--   code in region-a signed in to region-b without one. They were re-announced
--   by hand, as below, and region-b took their MFA state within seconds.
--
-- HOW
--   system.reannounce_api_keys(region) queues one api_key_upsert, from the
--   region named, for every live key with a confirmed authenticator. A peer
--   running 045 or later merges it as it does any event for the key: the
--   authenticator is taken when the peer has none (between two confirmed ones
--   the first confirmed wins), mfa_required and is_superuser are only ever
--   set, and the replay window and lockout only rise (055). So a repeat run,
--   or a run in a region whose copy is behind, takes nothing away.
--
--   The key's own fields (name, policies, ...) ride along, ordered by the
--   payload's updated_at like any event. A key last edited before 045 has
--   none, and its event is ordered by when it was written: it would undo an
--   edit of those fields made in another region and not yet received here.
--   So run it when no key edits are in flight.
--
--   The region is a parameter because the events are stamped with it
--   (system.current_region_id(), from app.region_id), and a psql or migration
--   session sets none: its events would say "unknown".
--
-- RUN
--   Not run here: a peer still on 042's applier would replace an enrolment
--   with whatever the event carried. Once every region runs 058, run in each
--   region, naming that region's REGION_ID:
--       SELECT system.reannounce_api_keys('region-a');
--   It returns how many keys it announced. Then check that
--       SELECT k.id, k.mfa_required, m.confirmed_at IS NOT NULL
--       FROM shared.api_keys k LEFT JOIN shared.mfa_totp m ON m.api_key_id = k.id
--       WHERE k.revoked_at IS NULL ORDER BY k.id
--   gives the same rows in every region.

CREATE OR REPLACE FUNCTION system.reannounce_api_keys(region text)
RETURNS bigint
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    sent bigint := 0;
    key  uuid;
BEGIN
    IF region IS NULL OR btrim(region) = '' OR region = 'unknown' THEN
        RAISE EXCEPTION 'name the region these events come from (its REGION_ID)';
    END IF;
    -- The replication agent's own session: what it writes is not re-sent.
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RAISE EXCEPTION 'app.replication_agent is set: nothing would be sent';
    END IF;

    PERFORM set_config('app.region_id', region, true);

    FOR key IN
        SELECT k.id
        FROM shared.api_keys k
        JOIN shared.mfa_totp m ON m.api_key_id = k.id
        WHERE k.revoked_at IS NULL
          AND m.confirmed_at IS NOT NULL
        ORDER BY k.id
    LOOP
        PERFORM system.emit_api_key_replication_event(key);
        sent := sent + 1;
    END LOOP;
    RETURN sent;
END;
$$;

-- Its events carry each key's hash and wrapped TOTP secret, like the
-- triggers' (043): only the owner runs it. 029's default privileges grant
-- EXECUTE on new functions to wslvault_app too.
REVOKE EXECUTE ON FUNCTION system.reannounce_api_keys(text) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION system.reannounce_api_keys(text) '
                'FROM wslvault_app';
    END IF;
END $$;
