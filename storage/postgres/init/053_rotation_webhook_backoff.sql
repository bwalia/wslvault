-- 053: a rotation webhook that fails is retried with a growing backoff,
-- not on every sweep.
--
-- WHY
--   The lease-manager sweep (050) picks every due ROTATION_REQUIRED secret
--   each minute and POSTs its reminder. A webhook that fails (a host that
--   never answers, a URL it refuses) left nothing behind, so the next sweep
--   tried it again: every minute, with a warning each time, and a tenant
--   with many such secrets held the sweep up for every other tenant.
--
-- HOW
--   rotation_failures counts the reminders that failed since the last one
--   delivered, and rotation_failed_at records when the last one failed. The
--   sweep skips a secret until rotation_failed_at plus its sweep interval
--   times 2^rotation_failures has passed, capped at ROTATION_RENOTIFY_SECS. A
--   delivered reminder, and setting or clearing the schedule, reset both.
--
--   Neither column moves updated_at (046 moves it only with current_version)
--   or is replicated: each region's sweep sends its own reminders. Adding a
--   nullable column, and one with a constant default, changes only the
--   catalog. An older lease-manager or secret-engine ignores both columns.

-- Adding columns takes an ACCESS EXCLUSIVE lock on shared.secrets, held only
-- for the catalog change. Queue behind an open transaction for at most this
-- long, rather than block every secret read behind the queued lock. The
-- migration job retries.
SET lock_timeout = '10s';

ALTER TABLE shared.secrets
    ADD COLUMN IF NOT EXISTS rotation_failures INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS rotation_failed_at TIMESTAMPTZ;
