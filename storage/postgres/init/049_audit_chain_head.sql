-- WSLVault: report a tenant's audit chain whose oldest records are missing.
-- Migration: 049_audit_chain_head.sql
--
-- audit_chain_breaks (022) compared each record with the one before it, and
-- the first remaining record has none. Deleting a tenant's oldest records
-- therefore passed: the survivors still link to each other. A chain must start
-- at its genesis record, seq 1 with an empty prev_hash (see
-- insert_event_chained), so anything else at the head is reported too.
--
-- Same signature and attributes as 022; only the check changes. Truncating
-- the newest records is still undetectable from inside the table.

CREATE OR REPLACE FUNCTION shared.audit_chain_breaks(p_tenant_id uuid)
    RETURNS TABLE (at_seq bigint, reason text)
    LANGUAGE sql STABLE
AS $$
    WITH ordered AS (
        SELECT seq, signature, prev_hash,
               lag(seq)       OVER (ORDER BY seq) AS prior_seq,
               lag(signature) OVER (ORDER BY seq) AS prior_signature
        FROM shared.audit_events
        WHERE tenant_id = p_tenant_id AND seq IS NOT NULL
    )
    SELECT seq,
           CASE
               WHEN prior_seq IS NULL AND seq <> 1
                   THEN 'chain does not start at its first record: the oldest records are missing'
               WHEN prior_seq IS NULL
                   THEN 'the first record carries a prev_hash: it was altered'
               WHEN seq <> prior_seq + 1
                   THEN 'sequence gap: records are missing'
               ELSE 'prev_hash does not match the preceding record'
           END
    FROM ordered
    WHERE (prior_seq IS NULL AND (seq <> 1 OR prev_hash IS DISTINCT FROM ''))
       OR (prior_seq IS NOT NULL AND seq <> prior_seq + 1)
       OR (prior_signature IS NOT NULL AND prev_hash IS DISTINCT FROM prior_signature);
$$;
