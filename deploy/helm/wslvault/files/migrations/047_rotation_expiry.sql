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
--   settles the secret's rotations with vault_settle_rotations:
--   - A rotation past its expires_at is marked 'expired', and so is one whose
--     candidate is no longer a live pending row (deleted, destroyed, or
--     removed or activated by a hand fix on 046): confirming that one would
--     move current_version backwards or serve a deleted value. confirm
--     refuses such a rotation too, and takes the secret's lock first, as
--     every write, delete and destroy does.
--   - Every pending version above current_version that no live rotation holds
--     is discarded: an expired rotation's candidate, or one orphaned by a hand
--     fix. Its value is gone. It is not kept because version numbers must stay
--     aligned between regions: a candidate never replicates, every region
--     numbers a new version current_version + 1, and secret_delete and
--     secret_destroy events name version numbers. A kept number would put this
--     region a version ahead of its peers for good, and a peer would then
--     delete or destroy the wrong version.
--   - While a rotation is still live, all three fail with SQLSTATE 55000
--     (object_not_in_prerequisite_state) and a DETAIL of {"expires_at"};
--     secret-engine answers 409 with it, and a replicated write parks and
--     retries. The rotation's id is not given out: confirm needs only it and
--     write access.
--   Rotations a hand fix left behind are expired when this migration runs.
--   A rotation's confirmation window is now bounded to a minute .. a week
--   (timeout_secs was unbounded: 2^31 s locked a secret until 2095), and
--   rotations already pending are capped at a week from when they started.
--   p_grace_secs now defaults to NULL: a new secret gets 3600, an existing one
--   keeps its own.
--
--   Same signatures for the write, rollback, initiate and confirm functions,
--   so every caller, the replication applier included, is unchanged. No table
--   changes: 'expired' is already a rotation status (010).

-- Expire this secret's rotations that are past their window or whose
-- candidate is no longer pending, discard pending versions no live rotation
-- holds, and refuse (SQLSTATE 55000) if a rotation is still pending. Callers
-- hold the secret's row lock.
--
-- Confirm, like every caller, takes the secret's lock first, so no rotation
-- of this secret is locked here. If one ever is, it is skipped rather than
-- waited on, and so counts as pending: waiting could deadlock.
CREATE OR REPLACE FUNCTION shared.vault_settle_rotations(p_secret_id UUID, p_path TEXT)
RETURNS VOID AS $$
DECLARE
    v_expired    INTEGER;
    v_live_until TIMESTAMPTZ;
BEGIN
    WITH due AS (
        SELECT r.id
        FROM shared.secret_rotations r
        WHERE r.secret_id = p_secret_id
          AND r.status = 'pending_activation'
          AND (r.expires_at <= now()
               OR NOT EXISTS (
                   SELECT 1 FROM shared.secret_versions sv
                   WHERE sv.secret_id = r.secret_id
                     AND sv.version = r.new_version
                     AND sv.status = 'pending'
                     AND sv.deleted_at IS NULL))
        FOR UPDATE SKIP LOCKED
    ), expired AS (
        UPDATE shared.secret_rotations r
        SET status = 'expired'
        FROM due
        WHERE r.id = due.id
        RETURNING r.id
    )
    SELECT count(*) INTO v_expired FROM expired;

    -- Discarded, not kept: see the header. Only pending rows above
    -- current_version, which no read serves and the next write needs.
    DELETE FROM shared.secret_versions sv
    USING shared.secrets s
    WHERE s.id = p_secret_id
      AND sv.secret_id = s.id
      AND sv.status = 'pending'
      AND sv.version > s.current_version
      AND NOT EXISTS (
          SELECT 1 FROM shared.secret_rotations r
          WHERE r.secret_id = sv.secret_id
            AND r.new_version = sv.version
            AND r.status = 'pending_activation');

    SELECT r.expires_at INTO v_live_until
    FROM shared.secret_rotations r
    WHERE r.secret_id = p_secret_id
      AND r.status = 'pending_activation'
    ORDER BY r.created_at DESC
    LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'a rotation of secret % is pending until %: confirm it or wait for it to expire',
                p_path, v_live_until
            USING ERRCODE = 'object_not_in_prerequisite_state',
                  DETAIL = json_build_object(
                      'expires_at', to_char(v_live_until AT TIME ZONE 'UTC',
                                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text;
    END IF;

    -- The rotation never happened: let the lease-manager's sweep, which picks
    -- only 'none', notify again.
    IF v_expired > 0 THEN
        UPDATE shared.secrets
        SET rotation_status = 'none'
        WHERE id = p_secret_id AND rotation_status = 'pending';
    END IF;
END;
$$ LANGUAGE plpgsql;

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

    v_new_version := v_current_ver + 1;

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

-- Rotations a hand fix on 046 left pending after removing or activating their
-- candidate: expire them now, as settle and confirm would, rather than lock
-- their secrets again until they expire.
WITH stale AS (
    UPDATE shared.secret_rotations r
    SET status = 'expired'
    WHERE r.status = 'pending_activation'
      AND NOT EXISTS (
          SELECT 1 FROM shared.secret_versions sv
          WHERE sv.secret_id = r.secret_id
            AND sv.version = r.new_version
            AND sv.status = 'pending'
            AND sv.deleted_at IS NULL)
    RETURNING r.id, r.secret_id
)
UPDATE shared.secrets s
SET rotation_status = 'none'
WHERE s.id IN (SELECT secret_id FROM stale)
  AND s.rotation_status = 'pending'
  AND NOT EXISTS (
      SELECT 1 FROM shared.secret_rotations r
      WHERE r.secret_id = s.id
        AND r.status = 'pending_activation'
        AND r.id NOT IN (SELECT id FROM stale));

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
    v_new_version := v_old_version + 1;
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

    v_new_version := v_current_ver + 1;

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

-- 010's confirm, taking the secret's lock first and refusing a rotation whose
-- candidate is no longer a live pending row.
CREATE OR REPLACE FUNCTION shared.vault_confirm_rotation(
    p_rotation_id   UUID,
    p_confirmed_by  TEXT
) RETURNS TABLE (
    old_version     INTEGER,
    new_version     INTEGER,
    grace_ends_at   TIMESTAMPTZ
) AS $$
DECLARE
    v_secret_id     UUID;
    v_old_ver       INTEGER;
    v_new_ver       INTEGER;
    v_grace_secs    INTEGER;
    v_grace_end     TIMESTAMPTZ;
BEGIN
    -- The secret first, as writes, deletes and destroys lock it: taking the
    -- rotation's and its versions' locks first could deadlock with them.
    PERFORM 1
    FROM shared.secrets s
    JOIN shared.secret_rotations sr ON sr.secret_id = s.id
    WHERE sr.id = p_rotation_id
    FOR NO KEY UPDATE OF s;

    -- Lock and validate the rotation record. Columns are alias-qualified
    -- because the RETURNS TABLE output names old_version/new_version would
    -- otherwise make the references ambiguous.
    SELECT sr.secret_id, sr.old_version, sr.new_version
    INTO v_secret_id, v_old_ver, v_new_ver
    FROM shared.secret_rotations sr
    WHERE sr.id = p_rotation_id
      AND sr.status = 'pending_activation'
      AND sr.expires_at > now()
      -- Its candidate must still be the live pending row it added: one
      -- removed or activated by hand would move current_version backwards,
      -- and a deleted one would be served here but not at a peer.
      AND EXISTS (
          SELECT 1 FROM shared.secret_versions sv
          WHERE sv.secret_id = sr.secret_id
            AND sv.version = sr.new_version
            AND sv.status = 'pending'
            AND sv.deleted_at IS NULL)
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'rotation % not found or expired', p_rotation_id
            USING ERRCODE = 'P0002';
    END IF;

    -- Fetch grace period from the secret
    SELECT COALESCE(grace_period_seconds, 3600)
    INTO v_grace_secs
    FROM shared.secrets
    WHERE id = v_secret_id;

    v_grace_end := now() + (v_grace_secs * INTERVAL '1 second');

    -- Activate the new version
    UPDATE shared.secret_versions
    SET status = 'active'
    WHERE secret_id = v_secret_id AND version = v_new_ver;

    -- Deprecate the old version
    UPDATE shared.secret_versions
    SET status = 'deprecated', deprecated_at = now()
    WHERE secret_id = v_secret_id AND version = v_old_ver;

    -- Advance the secret's current_version pointer
    UPDATE shared.secrets
    SET current_version  = v_new_ver,
        rotation_status  = 'confirmed',
        last_rotated_at  = now(),
        next_rotation_at = CASE
            WHEN rotation_interval_seconds IS NOT NULL
            THEN now() + (rotation_interval_seconds * INTERVAL '1 second')
            ELSE NULL
        END
    WHERE id = v_secret_id;

    -- Mark the rotation confirmed
    UPDATE shared.secret_rotations
    SET status        = 'confirmed',
        confirmed_by  = p_confirmed_by,
        confirmed_at  = now(),
        grace_ends_at = v_grace_end
    WHERE id = p_rotation_id;

    RETURN QUERY SELECT v_old_ver, v_new_ver, v_grace_end;
END;
$$ LANGUAGE plpgsql;
