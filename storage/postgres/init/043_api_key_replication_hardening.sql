-- 043_api_key_replication_hardening.sql
--
-- Lock down 042's payload functions.
--
-- system.api_key_replication_payload(uuid) and
-- system.emit_api_key_replication_event(uuid) are SECURITY DEFINER, so they
-- run past row-level security. PostgreSQL grants EXECUTE on new functions to
-- PUBLIC, and 029's default privileges grant it to wslvault_app too. Once
-- services run as that role, any of them could call the payload function with
-- another tenant's key id and read its key hash, wrapped TOTP secret and
-- recovery code hashes, or queue forged replication events.
--
-- Only the triggers need them. The trigger functions are SECURITY DEFINER as
-- well, so they call these as the owner, who keeps EXECUTE. PostgreSQL does not
-- check EXECUTE on the trigger functions themselves when a trigger fires.
--
-- A later `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA system` (as 029 runs)
-- would hand these back: repeat these REVOKEs after any such grant.
--
-- Not here: re-announcing keys whose MFA state predates 042. The replication
-- cursor can skip events and api_key_upsert has no ordering, so a backfill now
-- could be lost or roll a peer back to an older enrolment. It ships with the
-- replication fixes.

REVOKE EXECUTE ON FUNCTION system.api_key_replication_payload(uuid) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION system.emit_api_key_replication_event(uuid) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION system.api_key_replication_payload(uuid) '
                'FROM wslvault_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION system.emit_api_key_replication_event(uuid) '
                'FROM wslvault_app';
    END IF;
END $$;
