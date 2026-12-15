-- 038: durable per-key lockout for wrong MFA codes.
--
-- Each login challenge is single-use, but a holder of the API key can open a
-- new challenge for free, and /v1/auth/mfa/totp/recovery-codes takes a code
-- directly. Together they allowed unlimited guesses at a 6-digit code, and a
-- hit on the recovery-codes route mints a fresh set of recovery codes: a
-- permanent bypass. Counting failures here, rather than in process memory,
-- holds across replicas and restarts.

ALTER TABLE shared.mfa_totp
    ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS locked_until    TIMESTAMPTZ;
