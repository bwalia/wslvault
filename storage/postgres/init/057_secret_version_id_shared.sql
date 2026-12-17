-- 057: mark which secret versions share their id with every region.
--
-- WHY
--   Peers name a secret's versions by id in deletes and destroys, because
--   each region numbers versions on its own (#163). A replicated version
--   takes its origin's id. A version written before that, or replicated
--   without its id, has an id of its own in each region: a peer finds it only
--   by its number and a hash of its ciphertext. That match is not an
--   identity: a rollback copies its target's ciphertext, so two versions of a
--   secret can share a hash. One region's rollback copy at version 3 could
--   then match the other region's own rollback copy at version 3, and a
--   destroy of the first would wipe the second, a version nobody chose.
--
-- HOW
--   id_shared says whether a version's id is the one every region holds it
--   by. Rows that exist now stay NULL: legacy, the id is this region's own.
--   Every row inserted from now on defaults to true; the replication applier
--   sets it explicitly, true when it gave the version its origin's id and
--   false when it could not. A peer falls back to number and hash only for a
--   legacy version named as legacy, whose hash no other live version of the
--   secret shares in either region.
--
--   Both statements change the catalog only: a nullable column without a
--   default, then a default for future rows. Neither rewrites the table, but
--   each briefly takes an ACCESS EXCLUSIVE lock on shared.secret_versions,
--   which queues every secret read while it waits behind an open transaction.

-- Queue for at most this long, rather than block every secret read behind the
-- queued lock. The migration job retries.
SET lock_timeout = '10s';

ALTER TABLE shared.secret_versions ADD COLUMN IF NOT EXISTS id_shared BOOLEAN;
ALTER TABLE shared.secret_versions ALTER COLUMN id_shared SET DEFAULT true;

COMMENT ON COLUMN shared.secret_versions.id_shared IS
    'true: every region holds this version by this id. false or NULL (rows '
    'from before 057): the id is this region''s own; peers match the version '
    'by number and ciphertext hash, and only where that hash is unique.';
