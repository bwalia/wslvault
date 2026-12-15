-- 039: keep a secret's secret_type across writes.
--
-- vault_upsert_secret set secret_type = EXCLUDED.secret_type on conflict, and
-- p_secret_type defaulted to 'STALE_TTL'. No caller passes it, so every write
-- silently reset ROTATION_REQUIRED or EPHEMERAL secrets to STALE_TTL, which
-- also took them out of the rotation sweep. The parameter now defaults to NULL
-- and an existing row keeps its type unless one is passed. Same signature, so
-- every caller, the replication applier included, keeps working.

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
    p_grace_secs        INTEGER DEFAULT 3600,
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
        p_grace_secs, p_webhook_url, v_expires_at, v_next_rotation_at
    )
    ON CONFLICT (tenant_id, path) DO UPDATE SET
        updated_at = now(),
        -- Lifecycle fields change only when the caller passes them. secret_type
        -- used to take EXCLUDED unconditionally, and since no caller passes it,
        -- every write reset it to the default 'STALE_TTL'.
        secret_type = COALESCE(p_secret_type, shared.secrets.secret_type),
        ttl_seconds = COALESCE(EXCLUDED.ttl_seconds, shared.secrets.ttl_seconds),
        rotation_interval_seconds = COALESCE(
            EXCLUDED.rotation_interval_seconds, shared.secrets.rotation_interval_seconds),
        grace_period_seconds = COALESCE(
            EXCLUDED.grace_period_seconds, shared.secrets.grace_period_seconds),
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
