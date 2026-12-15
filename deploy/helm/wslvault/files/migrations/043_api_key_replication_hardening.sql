-- 043_api_key_replication_hardening.sql
--
-- Two follow-ups to 042.
--
-- 1. Lock down the payload functions.
--
--   system.api_key_replication_payload(uuid) and
--   system.emit_api_key_replication_event(uuid) are SECURITY DEFINER, so they
--   run past row-level security. PostgreSQL grants EXECUTE on new functions to
--   PUBLIC, and 029's default privileges grant it to wslvault_app too. Once
--   services run as that role, any of them could call the payload function with
--   another tenant's key id and read its key hash, wrapped TOTP secret and
--   recovery code hashes, or queue forged replication events.
--
--   Only the triggers need them. The trigger functions are SECURITY DEFINER as
--   well, so they call these as the owner, who keeps EXECUTE.
--
-- 2. Re-announce keys whose MFA state never reached the peer.
--
--   042 makes every later change carry the key's MFA state. A key that has not
--   changed since then still sits on the peer as 017 left it: mfa_required and
--   is_superuser false, no enrolment. So it logs in there without a second
--   factor until something touches it.
--
--   Only keys that hold MFA state here are re-announced. Re-announcing every
--   key would be unsafe: a region holding a stale pre-042 copy would send
--   "no MFA", and the origin region would apply it, clearing mfa_required and
--   deleting the enrolment. A stale copy has neither flag set and no
--   enrolment, so it is never sent.
--
--   One case still converges oddly: a key enrolled separately in two regions
--   (two different TOTP secrets) ends with each region holding the other's
--   enrolment. Both authenticator entries keep working, one per region, and a
--   re-enrolment in either region settles it.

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

SELECT system.emit_api_key_replication_event(k.id)
FROM shared.api_keys k
WHERE k.mfa_required
   OR k.is_superuser
   OR EXISTS (
        SELECT 1 FROM shared.mfa_totp t
        WHERE t.api_key_id = k.id AND t.confirmed_at IS NOT NULL
   );
