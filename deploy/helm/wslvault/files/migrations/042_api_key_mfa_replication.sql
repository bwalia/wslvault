-- 042_api_key_mfa_replication.sql
--
-- Replicate a key's MFA state together with the key.
--
-- WHY
--   017 replicates API keys, but its payload predates 025/026: it leaves out
--   mfa_required and is_superuser, and nothing replicated shared.mfa_totp or
--   shared.mfa_recovery_codes. A peer region stored every replicated key with
--   mfa_required = false, so a root key that demands a TOTP code in the region
--   that minted it logged in on the peer with the key alone.
--
-- HOW
--   The api_key_upsert payload now carries the key's whole MFA state: both
--   flags, plus `mfa` — the wrapped TOTP secret, when it was confirmed, and the
--   recovery code hashes with their used_at — or null when the key has no
--   enrolment. Flags and enrolment arrive in one event, so a peer never applies
--   "required" without the authenticator (locking the holder out) or the
--   authenticator without "required" (leaving them unprotected).
--
--   The TOTP secret travels wrapped, exactly as stored. It is wrapped under a
--   tenant DEK, which already replicates via dek_upsert (028), the same way a
--   secret's ciphertext does.
--
--   Changes to the MFA tables re-announce the key. The triggers are deferred
--   to commit and emit at most once per key per transaction, so confirming an
--   enrolment (two tables) or regenerating ten recovery codes is one event
--   carrying the final state rather than eleven carrying intermediate ones.
--
--   Not replicated: last_used_step changes on every login and would flood the
--   outbox, so each region keeps its own replay window; last_used_at for 017's
--   reason. The event type is unchanged, so the CHECK list is untouched.

-- The whole replicated state of one key, read at commit. NULL once the key is
-- gone (a cascade delete from api_keys reaches the MFA tables too).
CREATE OR REPLACE FUNCTION system.api_key_replication_payload(key_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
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
                        'code_hash', c.code_hash,
                        'used_at',   c.used_at
                    ) ORDER BY c.code_hash)
                    FROM shared.mfa_recovery_codes c
                    WHERE c.api_key_id = k.id
                ), '[]'::jsonb)
            )
            FROM shared.mfa_totp t
            WHERE t.api_key_id = k.id
        )
    )
    FROM shared.api_keys k
    WHERE k.id = key_id;
$$;

-- Queue one api_key_upsert for this key, unless this transaction already did.
CREATE OR REPLACE FUNCTION system.emit_api_key_replication_event(key_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    marker  text := 'app.api_key_emitted_' || replace(key_id::text, '-', '');
    payload jsonb;
BEGIN
    IF current_setting(marker, true) = 'true' THEN
        RETURN;
    END IF;

    payload := system.api_key_replication_payload(key_id);
    IF payload IS NULL THEN
        RETURN;
    END IF;

    INSERT INTO system.replication_events
        (event_type, source_region, payload, vector_clock)
    VALUES ('api_key_upsert', system.current_region_id(), payload, '{}'::jsonb);

    PERFORM set_config(marker, 'true', true);
END;
$$;

CREATE OR REPLACE FUNCTION system.trg_emit_api_key_replication_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER   -- runs with definer's privileges so no BYPASSRLS is needed
SET search_path = pg_catalog
AS $$
BEGIN
    -- Skip writes made BY the replication-agent, or region A and region B
    -- would bounce the same row back and forth forever.
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NULL;
    END IF;

    -- last_used_at is updated on every authentication. Without this guard each
    -- login would emit a replication event, so a busy region would flood the
    -- outbox with rows that change nothing a peer needs.
    IF TG_OP = 'UPDATE'
       AND NEW.key_hash      IS NOT DISTINCT FROM OLD.key_hash
       AND NEW.policies      IS NOT DISTINCT FROM OLD.policies
       AND NEW.path_prefixes IS NOT DISTINCT FROM OLD.path_prefixes
       AND NEW.expires_at    IS NOT DISTINCT FROM OLD.expires_at
       AND NEW.revoked_at    IS NOT DISTINCT FROM OLD.revoked_at
       AND NEW.name          IS NOT DISTINCT FROM OLD.name
       AND NEW.rate_limit_per_minute IS NOT DISTINCT FROM OLD.rate_limit_per_minute
       AND NEW.mfa_required  IS NOT DISTINCT FROM OLD.mfa_required
       AND NEW.is_superuser  IS NOT DISTINCT FROM OLD.is_superuser
    THEN
        RETURN NULL;
    END IF;

    PERFORM system.emit_api_key_replication_event(NEW.id);
    RETURN NULL;
END;
$$;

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

    -- Per-login bookkeeping (last_used_step, attempt counters) changes nothing
    -- a peer needs. Only the enrolment itself and recovery code use do.
    -- Nested, not ANDed: each branch names columns only one table has, and
    -- PL/pgSQL resolves every field in an expression before evaluating it.
    IF TG_OP = 'UPDATE' THEN
        IF TG_TABLE_NAME = 'mfa_totp' THEN
            IF NEW.wrapped_secret IS NOT DISTINCT FROM OLD.wrapped_secret
               AND NEW.confirmed_at IS NOT DISTINCT FROM OLD.confirmed_at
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

-- Deferred, so the payload is read once the transaction's writes are final.
DROP TRIGGER IF EXISTS trg_api_keys_replication ON shared.api_keys;
CREATE CONSTRAINT TRIGGER trg_api_keys_replication
    AFTER INSERT OR UPDATE ON shared.api_keys
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION system.trg_emit_api_key_replication_event();

DROP TRIGGER IF EXISTS trg_mfa_totp_replication ON shared.mfa_totp;
CREATE CONSTRAINT TRIGGER trg_mfa_totp_replication
    AFTER INSERT OR UPDATE OR DELETE ON shared.mfa_totp
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION system.trg_emit_api_key_mfa_replication_event();

DROP TRIGGER IF EXISTS trg_mfa_recovery_codes_replication ON shared.mfa_recovery_codes;
CREATE CONSTRAINT TRIGGER trg_mfa_recovery_codes_replication
    AFTER INSERT OR UPDATE OR DELETE ON shared.mfa_recovery_codes
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION system.trg_emit_api_key_mfa_replication_event();
