-- 050: the lease-manager's rotation sweep reminds a secret again: after each
-- confirmed rotation, after a reminder nobody acted on, and after a rotation
-- that was started and abandoned.
--
-- WHY
--   The sweep picked ROTATION_REQUIRED secrets past next_rotation_at with
--   rotation_status = 'none' and, once a webhook was delivered, set it to
--   'pending'. Nothing but a rotation moved it back:
--   - vault_confirm_rotation sets 'confirmed' and moves next_rotation_at
--     ahead, so the sweep never picked the secret again: one reminder, ever.
--   - An app that got the webhook but never initiated a rotation left the
--     secret 'pending' with no rotation behind it. 047's settle resets
--     rotation_status only when it expires a rotation, so the secret was
--     never reminded again.
--   - A rotation initiated and abandoned past its expires_at kept the secret
--     'pending' until a write, rollback or initiate on it settled it.
--
-- HOW
--   rotation_notified_at records when the sweep last delivered a reminder.
--   The sweep no longer reads or writes rotation_status; initiate, confirm
--   and settle own it. A secret is due when next_rotation_at has passed, no
--   live rotation (pending_activation, not yet past expires_at) exists, and
--   its tenant is not deleted, and it was never reminded, or last reminded
--   before next_rotation_at (a confirm moved it), or longer ago than the
--   sweep's ROTATION_RENOTIFY_SECS (a day by default).
--
--   Secrets the old sweep marked 'pending' with no rotation in progress are
--   set back to 'none' here, and count as reminded now: the old sweep has
--   reminded them, so the new one waits ROTATION_RENOTIFY_SECS. An old pod
--   still running may remind them once more, as it sees 'none'. One with a
--   pending_activation rotation, live or expired, keeps 'pending': settle
--   resets it when it expires the rotation.
--
--   Neither update moves updated_at: 046's trigger moves it only with
--   current_version, and replication orders secrets by it. The old sweep
--   ignores the new column, so it keeps working until its pod is replaced.

-- Adding the column takes an ACCESS EXCLUSIVE lock on shared.secrets, and the
-- migration job runs this file in one transaction, so the lock is held until
-- the UPDATE below commits: every secret read and write waits for it, about a
-- second per million secrets. Queue behind an open transaction for at most
-- this long, rather than block every secret read behind the queued lock. The
-- migration job retries.
SET lock_timeout = '10s';

ALTER TABLE shared.secrets ADD COLUMN IF NOT EXISTS rotation_notified_at TIMESTAMPTZ;

UPDATE shared.secrets s
SET rotation_status = 'none',
    rotation_notified_at = COALESCE(s.rotation_notified_at, now())
WHERE s.rotation_status = 'pending'
  AND NOT EXISTS (
      SELECT 1 FROM shared.secret_rotations r
      WHERE r.secret_id = s.id
        AND r.status = 'pending_activation');
