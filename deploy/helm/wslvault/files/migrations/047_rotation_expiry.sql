-- 047: an unconfirmed secret rotation no longer blocks writes to its secret
-- forever, and a write no longer resets the secret's grace period.
--
-- WHY
--   vault_initiate_rotation adds version current_version + 1 as 'pending' and
--   leaves current_version alone until the rotation is confirmed. Every write
--   and rollback in between tried to add that same version number and failed
--   on UNIQUE (secret_id, version), a database error (HTTP 500); replicated
--   writes parked behind it. Nothing ever expired a rotation: once expires_at
--   passed, confirm refused it ("not found or expired") and a new initiate
--   refused because one was still pending, so the secret stayed unwritable, in
--   every region, until someone edited the tables by hand.
--
--   039 left a sibling of its secret_type bug: p_grace_secs defaulted to 3600
--   and the conflict branch kept EXCLUDED's value, so every write reset a
--   custom grace period to 3600.
--
-- HOW
--   Each function that adds a version (write, rollback, initiate) first
--   settles the secret's rotations with vault_settle_rotations: a rotation past
--   its expires_at is marked 'expired' and its pending version is kept as a
--   deleted version (current_version never pointed at it). It stays readable
--   by number, a rollback to it makes it current, and the version pruning
--   removes it in time. While a rotation is still live, all three fail with
--   SQLSTATE 55000 (object_not_in_prerequisite_state) and a DETAIL of
--   {"rotation_id", "expires_at"}; secret-engine answers 409 with both, and a
--   replicated write parks and retries.
--
--   A new version is numbered past every version the secret has (max + 1), not
--   current_version + 1, so a kept candidate never collides with the next write.
--   That also frees a secret whose pending version was orphaned by a hand fix
--   before this migration. Numbers can therefore skip one; nothing compares
--   them across regions (the replication applier's CAS is against its own
--   region's current_version).
--   A rotation's confirmation window is now bounded to a minute .. a week
--   (timeout_secs was unbounded: 2^31 s locked a secret until 2095), and
--   rotations already pending are capped at a week from when they started.
--   p_grace_secs now defaults to NULL: a new secret gets 3600, an existing one
--   keeps its own.
--
--   Same signatures for the write, rollback and initiate functions, so every
--   caller, the replication applier included, is unchanged. No table changes:
--   'expired' is already a rotation status (010).

-- Expire this secret's rotations whose confirmation window has passed, and
-- refuse (SQLSTATE 55000) if one is still pending. Callers hold the secret's
-- row lock.
--
-- A rotation that another transaction is confirming right now is locked: it is
-- skipped rather than waited on, and so counts as pending. Waiting would
-- deadlock, because confirm locks the rotation before the secret.
CREATE OR REPLACE FUNCTION shared.vault_settle_rotations(p_secret_id UUID, p_path TEXT)
RETURNS VOID AS $$
DECLARE
    v_expired INTEGER[];
    v_live    RECORD;
BEGIN
    WITH due AS (
        SELECT r.id
        FROM shared.secret_rotations r
        WHERE r.secret_id = p_secret_id
          AND r.status = 'pending_activation'
          AND r.expires_at <= now()
        FOR UPDATE SKIP LOCKED
    ), expired AS (
        UPDATE shared.secret_rotations r
        SET status = 'expired'
        FROM due
        WHERE r.id = due.id
        RETURNING r.new_version
    )
    SELECT array_agg(e.new_version) INTO v_expired FROM expired e;

    -- Kept, deleted: the candidate may already be in use downstream.
    IF v_expired IS NOT NULL THEN
        UPDATE shared.secret_versions sv
        SET deleted_at = COALESCE(sv.deleted_at, now())
        WHERE sv.secret_id = p_secret_id
          AND sv.version = ANY (v_expired)
          AND sv.status = 'pending';
    END IF;

    SELECT r.id, r.expires_at INTO v_live
    FROM shared.secret_rotations r
    WHERE r.secret_id = p_secret_id
      AND r.status = 'pending_activation'
    ORDER BY r.created_at DESC
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'rotation % of secret % is pending until %: confirm it or wait for it to expire',
                v_live.id, p_path, v_live.expires_at
            USING ERRCODE = 'object_not_in_prerequisite_state',
                  DETAIL = json_build_object(
                      'rotation_id', v_live.id,
                      'expires_at', to_char(v_live.expires_at AT TIME ZONE 'UTC',
                                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text;
    END IF;

    -- The rotation never happened: let the lease-manager's sweep, which picks
    -- only 'none', notify again.
    IF v_expired IS NOT NULL THEN
        UPDATE shared.secrets
        SET rotation_status = 'none'
        WHERE id = p_secret_id AND rotation_status = 'pending';
    END IF;
END;
$$ LANGUAGE plpgsql;

-- The number for a secret's next version: past every version it has, so an
-- expired rotation's kept candidate is never reused. Callers hold the secret's
-- row lock.
CREATE OR REPLACE FUNCTION shared.vault_next_version(p_secret_id UUID, p_current INTEGER)
RETURNS INTEGER AS $$
    SELECT GREATEST(p_current, COALESCE(max(sv.version), 0)) + 1
    FROM shared.secret_versions sv
    WHERE sv.secret_id = p_secret_id;
$$ LANGUAGE sql STABLE;

-- 039's write, plus the rotation check and the grace period kept.
CREATE OR REPLACE FUNCTION shared.vault_upsert_secret(
    p_tenant_id         UUID,
    p_path              TEXT,
    p_engine            TEXT,
    p_ciphertext        TEXT,
    p_dek_id            TEXT,
    p_cas_version       INTEGER DEFAULT NULL,
    p_max_versions      INTEGER DEFAULT 10,
    p_cas_required      BOOLEAN DEFAULT false,
    p_custom_meta       JSONB DEFAULT '{}',
    p_created_by        TEXT DEFAULT NULL,
    p_secret_type       TEXT DEFAULT NULL,
    p_ttl_seconds       INTEGER DEFAULT NULL,
    p_rotation_interval INTEGER DEFAULT NULL,
    p_grace_secs        INTEGER DEFAULT NULL,
    p_webhook_url       TEXT DEFAULT NULL
) RETURNS TABLE (
    secret_id           UUID,
    new_version         INTEGER
) AS $$
DECLARE
    v_secret_id         UUID;
    v_current_ver       INTEGER;
    v_new_version       INTEGER;
    v_expires_at        TIMESTAMPTZ;
    v_next_rotation_at  TIMESTAMPTZ;
BEGIN
    -- Compute TTL-based expiry
    v_expires_at := CASE
        WHEN p_ttl_seconds IS NOT NULL
        THEN now() + (p_ttl_seconds * INTERVAL '1 second')
        ELSE NULL
    END;

    -- Compute next rotation time
    v_next_rotation_at := CASE
        WHEN p_rotation_interval IS NOT NULL
        THEN now() + (p_rotation_interval * INTERVAL '1 second')
        ELSE NULL
    END;

    -- Upsert the secret metadata
    INSERT INTO shared.secrets (
        id, tenant_id, path, engine, current_version, max_versions, cas_required,
        custom_metadata, secret_type, ttl_seconds, rotation_interval_seconds,
        grace_period_seconds, webhook_url, expires_at, next_rotation_at
    )
    VALUES (
        gen_random_uuid(), p_tenant_id, p_path, p_engine, 0, p_max_versions, p_cas_required,
        p_custom_meta, COALESCE(p_secret_type, 'STALE_TTL'), p_ttl_seconds, p_rotation_interval,
        COALESCE(p_grace_secs, 3600), p_webhook_url, v_expires_at, v_next_rotation_at
    )
    ON CONFLICT (tenant_id, path) DO UPDATE SET
        updated_at = now(),
        -- Lifecycle fields change only when the caller passes them.
        secret_type = COALESCE(p_secret_type, shared.secrets.secret_type),
        ttl_seconds = COALESCE(EXCLUDED.ttl_seconds, shared.secrets.ttl_seconds),
        rotation_interval_seconds = COALESCE(
            EXCLUDED.rotation_interval_seconds, shared.secrets.rotation_interval_seconds),
        -- p_grace_secs, not EXCLUDED: EXCLUDED holds the new-secret default.
        grace_period_seconds = COALESCE(p_grace_secs, shared.secrets.grace_period_seconds),
        webhook_url  = COALESCE(EXCLUDED.webhook_url, shared.secrets.webhook_url),
        expires_at   = COALESCE(EXCLUDED.expires_at, shared.secrets.expires_at),
        next_rotation_at = COALESCE(
            EXCLUDED.next_rotation_at, shared.secrets.next_rotation_at)
    RETURNING id, current_version INTO v_secret_id, v_current_ver;

    -- CAS check
    IF p_cas_version IS NOT NULL AND p_cas_version != v_current_ver THEN
        RAISE EXCEPTION 'CAS conflict: expected version %, got %', p_cas_version, v_current_ver
            USING ERRCODE = '40001';
    END IF;

    PERFORM shared.vault_settle_rotations(v_secret_id, p_path);

    v_new_version := shared.vault_next_version(v_secret_id, v_current_ver);

    INSERT INTO shared.secret_versions
        (secret_id, version, ciphertext, dek_id, custom_metadata, status, created_by)
    VALUES
        (v_secret_id, v_new_version, p_ciphertext, p_dek_id, p_custom_meta, 'active', p_created_by);

    UPDATE shared.secrets SET current_version = v_new_version WHERE id = v_secret_id;

    -- Prune old versions beyond max_versions
    DELETE FROM shared.secret_versions sv
    WHERE sv.secret_id = v_secret_id
      AND sv.version   <= (v_new_version - p_max_versions)
      AND sv.destroyed = false;

    RETURN QUERY SELECT v_secret_id, v_new_version;
END;
$$ LANGUAGE plpgsql;

-- Rotations started before this migration had no upper bound.
UPDATE shared.secret_rotations
SET expires_at = created_at + INTERVAL '7 days'
WHERE status = 'pending_activation'
  AND expires_at > created_at + INTERVAL '7 days';

-- 010's initiate, settling expired rotations before refusing a second one,
-- with a bounded confirmation window.
CREATE OR REPLACE FUNCTION shared.vault_initiate_rotation(
    p_tenant_id     UUID,
    p_path          TEXT,
    p_ciphertext    TEXT,
    p_dek_id        TEXT,
    p_initiated_by  TEXT,
    p_webhook_url   TEXT DEFAULT NULL,
    p_timeout_secs  INTEGER DEFAULT 86400   -- 24h default confirmation window
) RETURNS TABLE (
    rotation_id     UUID,
    new_version     INTEGER
) AS $$
DECLARE
    v_secret_id     UUID;
    v_old_version   INTEGER;
    v_new_version   INTEGER;
    v_rotation_id   UUID;
BEGIN
    -- Look up the secret
    SELECT id, current_version
    INTO v_secret_id, v_old_version
    FROM shared.secrets
    WHERE tenant_id = p_tenant_id AND path = p_path
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'secret not found: %', p_path
            USING ERRCODE = 'P0002';
    END IF;

    -- Reject if there is already a live pending rotation
    PERFORM shared.vault_settle_rotations(v_secret_id, p_path);

    -- Insert the new version in 'pending' status (not yet active)
    v_new_version := shared.vault_next_version(v_secret_id, v_old_version);
    INSERT INTO shared.secret_versions
        (secret_id, version, ciphertext, dek_id, status, created_by)
    VALUES
        (v_secret_id, v_new_version, p_ciphertext, p_dek_id, 'pending', p_initiated_by);

    -- Create the rotation record
    v_rotation_id := gen_random_uuid();
    INSERT INTO shared.secret_rotations
        (id, secret_id, tenant_id, path, old_version, new_version,
         initiated_by, webhook_url, expires_at)
    VALUES
        (v_rotation_id, v_secret_id, p_tenant_id, p_path,
         v_old_version, v_new_version, p_initiated_by, p_webhook_url,
         -- COALESCE: callers may pass an explicit NULL, which would bypass the
         -- parameter default and violate the NOT NULL constraint on expires_at.
         -- Bounded to a minute .. a week, as secret-engine checks: a pending
         -- rotation refuses every write to the secret until it expires.
         now() + (LEAST(GREATEST(COALESCE(p_timeout_secs, 86400), 60), 604800)
                  * INTERVAL '1 second'));

    -- Update secrets table rotation_status
    UPDATE shared.secrets
    SET rotation_status = 'pending'
    WHERE id = v_secret_id;

    RETURN QUERY SELECT v_rotation_id, v_new_version;
END;
$$ LANGUAGE plpgsql;

-- 010's rollback, with the rotation check: it adds a version like a write.
CREATE OR REPLACE FUNCTION shared.vault_rollback_secret(
    p_tenant_id     UUID,
    p_path          TEXT,
    p_target_version INTEGER,
    p_rolled_back_by TEXT
) RETURNS TABLE (
    new_version     INTEGER
) AS $$
DECLARE
    v_secret_id     UUID;
    v_current_ver   INTEGER;
    v_new_version   INTEGER;
    v_ciphertext    TEXT;
    v_dek_id        TEXT;
BEGIN
    SELECT id, current_version
    INTO v_secret_id, v_current_ver
    FROM shared.secrets
    WHERE tenant_id = p_tenant_id AND path = p_path
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'secret not found: %', p_path USING ERRCODE = 'P0002';
    END IF;

    PERFORM shared.vault_settle_rotations(v_secret_id, p_path);

    -- Fetch the target version's encrypted data
    SELECT ciphertext, dek_id
    INTO v_ciphertext, v_dek_id
    FROM shared.secret_versions
    WHERE secret_id = v_secret_id
      AND version   = p_target_version
      AND destroyed = false;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'version % not found or destroyed for secret %',
            p_target_version, p_path USING ERRCODE = 'P0002';
    END IF;

    v_new_version := shared.vault_next_version(v_secret_id, v_current_ver);

    -- Copy the target version's ciphertext into a brand-new version row
    INSERT INTO shared.secret_versions
        (secret_id, version, ciphertext, dek_id, status, created_by,
         custom_metadata)
    SELECT
        v_secret_id,
        v_new_version,
        v_ciphertext,
        v_dek_id,
        'active',
        p_rolled_back_by,
        custom_metadata
    FROM shared.secret_versions
    WHERE secret_id = v_secret_id AND version = p_target_version;

    -- Deprecate the previously-active version
    UPDATE shared.secret_versions
    SET status = 'deprecated', deprecated_at = now()
    WHERE secret_id = v_secret_id AND version = v_current_ver AND status = 'active';

    -- Advance current version pointer
    UPDATE shared.secrets
    SET current_version = v_new_version
    WHERE id = v_secret_id;

    RETURN QUERY SELECT v_new_version;
END;
$$ LANGUAGE plpgsql;
