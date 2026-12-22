-- 059_webauthn_credentials.sql
--
-- Passkeys (WebAuthn credentials) of an API key, and their replication.
--
-- WHY
--   A key's second factor so far is a TOTP authenticator (026). A passkey is
--   one that cannot be phished: the browser binds each signature to the site
--   that asked for it. This migration only stores them; identity-service
--   registers and checks them, and only where VAULT_WEBAUTHN_RP_ID is set.
--
-- HOW
--   * One row per (key, credential). The credential's public key and its
--     signature counter are the `passkey` document, as the WebAuthn library
--     serialises it. Public keys are not secrets, so nothing is wrapped.
--   * `user_handle` is the WebAuthn user id the authenticator stored at
--     registration, and returns at a sign-in without an API key. It is a
--     random id, shared by every passkey of one key. A sign-in looks the
--     credential up by its id and this handle together.
--   * A credential id is registered once, on one key: identity asks
--     shared.webauthn_credential_taken() first, across tenants (WebAuthn
--     §7.1), so nobody can register another account's credential id.
--   * A rotation does NOT carry passkeys, though it carries the TOTP
--     authenticator (#159). Rotating is how a leaked key is replaced, and a
--     passkey signs in without the key: one registered by whoever held the
--     leaked key would sign in to its replacement. The revoked key keeps its
--     rows; nothing signs in through a revoked key. The holder registers
--     passkeys again from the new key's session.
--   * A passkey is never deleted by the product: removing one sets
--     revoked_at, which, like a key's, only moves one way.
--   * They replicate inside the key's own api_key_upsert event, as the TOTP
--     enrolment does (042), not as a new event type: a replication-agent
--     from before this migration ignores the field (and a re-announce
--     repairs that, below), where it would drop an unknown event type for
--     good. The payload carries a key's passkeys, revoked ones included, and
--     leaves the field out when it has none, so every existing key's events
--     are unchanged.
--   * The applier (services/replication-agent/src/applier.rs) adds a passkey
--     it does not hold. On one it holds, the newer label wins (updated_at,
--     which a trigger stamps whenever the label changes; a tie goes to the
--     greater label, bytewise) and revocation moves one way. It never overwrites `passkey`: the
--     signature counter in it is per region, as last_used_step was before
--     055. A cloned hardware key is then caught per region, and synced
--     passkeys (iCloud, Google) send no counter at all.
--   * A new passkey, a rename and a revocation re-announce the key. A
--     sign-in, which updates only `passkey` and last_used_at, does not.
--   * system.erasable_tables() lists the table, with the insert guard, and
--     system.reannounce_api_keys() (058) also sends keys holding a passkey.
--
--   Rollout: identity-service registers no passkey until it is configured,
--   so nothing is sent before every region runs this release. If a
--   replication-agent from before this migration ever applied a peer's
--   passkey events (a rollback), run SELECT system.reannounce_api_keys(
--   '<REGION_ID>') in each region once every agent is rolled forward.

-- The table is new, but the foreign key and the trigger on the key's
-- function take locks on shared.api_keys. Wait at most this long; the
-- migration job retries.
SET lock_timeout = '10s';

CREATE TABLE IF NOT EXISTS shared.webauthn_credentials (
    api_key_id      UUID        NOT NULL REFERENCES shared.api_keys(id) ON DELETE CASCADE,
    tenant_id       UUID        NOT NULL REFERENCES system.tenants(id),
    -- The authenticator's credential id: what a sign-in names.
    cred_id         BYTEA       NOT NULL CHECK (octet_length(cred_id) BETWEEN 1 AND 1023),
    user_handle     UUID        NOT NULL,
    -- The WebAuthn library's Passkey: public key, algorithm, counter, flags.
    -- An object: a JSON null would reach a peer as SQL NULL and park
    -- every later event for the key.
    passkey         JSONB       NOT NULL CHECK (jsonb_typeof(passkey) = 'object'),
    label           TEXT        NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
    -- true: a synced passkey (iCloud Keychain, Google Password Manager).
    -- false: bound to one device, such as a security key.
    backup_eligible BOOLEAN     NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- When the label last changed: orders renames across regions.
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Per region, never replicated.
    last_used_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    PRIMARY KEY (api_key_id, cred_id)
);

COMMENT ON TABLE shared.webauthn_credentials IS
    'Passkeys of API keys. Replicated inside api_key_upsert (059); '
    'the counter in passkey is per region.';

-- A sign-in without an API key looks the credential up by its id (and the
-- user handle the authenticator returns).
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_cred ON shared.webauthn_credentials (cred_id);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_tenant
    ON shared.webauthn_credentials (tenant_id);

ALTER TABLE shared.webauthn_credentials ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_webauthn_credentials ON shared.webauthn_credentials;
CREATE POLICY tenant_isolation_webauthn_credentials ON shared.webauthn_credentials
    USING (shared.rls_tenant_visible(tenant_id))
    WITH CHECK (shared.rls_tenant_visible(tenant_id));

CREATE OR REPLACE TRIGGER trg_refuse_erased_tenant BEFORE INSERT ON shared.webauthn_credentials
    FOR EACH ROW EXECUTE FUNCTION system.refuse_erased_tenant();

-- 054's list, plus the passkeys, before the keys they belong to.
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
        'shared.webauthn_credentials',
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

-- 055's payload, with the key's passkeys. cred_id travels as hex: base64
-- from encode() breaks lines every 76 characters.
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
        CASE WHEN p -> 'passkeys' = 'null'::jsonb THEN 'passkeys' END,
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
        ),
        'passkeys', (
            SELECT jsonb_agg(jsonb_build_object(
                'cred_id',         encode(w.cred_id, 'hex'),
                'user_handle',     w.user_handle,
                'passkey',         w.passkey,
                'label',           w.label,
                'backup_eligible', w.backup_eligible,
                'created_at',      w.created_at,
                'updated_at',      w.updated_at,
                'revoked_at',      w.revoked_at
            ) ORDER BY w.cred_id)
            FROM shared.webauthn_credentials w
            WHERE w.api_key_id = k.id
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

-- A rename is stamped with the time of the write, never earlier than the
-- one it replaces, as 045 stamps a key's edits: it orders renames across
-- regions. The applier sets updated_at itself.
CREATE OR REPLACE FUNCTION system.trg_webauthn_credentials_touch()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NEW;
    END IF;
    IF NEW.label IS DISTINCT FROM OLD.label THEN
        NEW.updated_at := GREATEST(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_webauthn_credentials_touch ON shared.webauthn_credentials;
CREATE TRIGGER trg_webauthn_credentials_touch
    BEFORE UPDATE ON shared.webauthn_credentials
    FOR EACH ROW EXECUTE FUNCTION system.trg_webauthn_credentials_touch();

-- Whether any key, in any tenant, holds (or held) this credential id. A
-- registration asks before it stores one. SECURITY DEFINER, so it answers
-- across tenants under RLS too: it runs as the table's owner, whom RLS
-- passes while it is not forced; it says only yes or no. (Not `SET
-- app.bypass_rls` on the function: only a superuser may set a custom
-- parameter there, and the migration runs as the owner. Forcing RLS will
-- need this function's owner exempted.)
CREATE OR REPLACE FUNCTION shared.webauthn_credential_taken(p_cred_id bytea)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT EXISTS (SELECT 1 FROM shared.webauthn_credentials WHERE cred_id = p_cred_id);
$$;

REVOKE EXECUTE ON FUNCTION shared.webauthn_credential_taken(bytea) FROM PUBLIC;

-- A new passkey, a rename or a revocation announces the key, once per
-- transaction (042's emitter), at commit.
CREATE OR REPLACE FUNCTION system.trg_emit_webauthn_replication_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE'
       AND NEW.label IS NOT DISTINCT FROM OLD.label
       AND NEW.revoked_at IS NOT DISTINCT FROM OLD.revoked_at
    THEN
        RETURN NULL;
    END IF;
    PERFORM system.emit_api_key_replication_event(NEW.api_key_id);
    RETURN NULL;
END;
$$;

REVOKE EXECUTE ON FUNCTION system.trg_emit_webauthn_replication_event() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_webauthn_credentials_replication ON shared.webauthn_credentials;
CREATE CONSTRAINT TRIGGER trg_webauthn_credentials_replication
    AFTER INSERT OR UPDATE OF label, revoked_at ON shared.webauthn_credentials
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION system.trg_emit_webauthn_replication_event();

-- 058's repair, also sending live keys that hold a passkey.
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
    IF current_setting('app.replication_agent', true) = 'true' THEN
        RAISE EXCEPTION 'app.replication_agent is set: nothing would be sent';
    END IF;
    PERFORM set_config('app.region_id', region, true);
    FOR key IN
        SELECT k.id
        FROM shared.api_keys k
        WHERE k.revoked_at IS NULL
          AND (EXISTS (SELECT 1 FROM shared.mfa_totp m
                       WHERE m.api_key_id = k.id AND m.confirmed_at IS NOT NULL)
               OR EXISTS (SELECT 1 FROM shared.webauthn_credentials w
                          WHERE w.api_key_id = k.id))
        ORDER BY k.id
    LOOP
        PERFORM system.emit_api_key_replication_event(key);
        sent := sent + 1;
    END LOOP;
    RETURN sent;
END;
$$;

REVOKE EXECUTE ON FUNCTION system.reannounce_api_keys(text) FROM PUBLIC;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wslvault_app') THEN
        RAISE NOTICE 'role wslvault_app does not exist: skipping its grants';
        RETURN;
    END IF;
    EXECUTE 'REVOKE EXECUTE ON FUNCTION system.reannounce_api_keys(text) FROM wslvault_app';
    -- DELETE for an erasure (051).
    GRANT SELECT, INSERT, UPDATE, DELETE ON shared.webauthn_credentials TO wslvault_app;
    GRANT EXECUTE ON FUNCTION shared.webauthn_credential_taken(bytea) TO wslvault_app;
END $$;
