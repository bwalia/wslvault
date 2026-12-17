-- 057: mark which secret versions share their id with every region.
--
-- WHY
--   Peers name a secret's versions by id in deletes and destroys, because
--   each region numbers versions on its own (#163). A version announced with
--   its id is held by that id in every region. A version written before that,
--   or by a pod or agent that predates it, has an id of its own in each
--   region: a peer finds it only by its number and a hash of its ciphertext.
--   That match is not an identity: a rollback copies its target's
--   ciphertext, so two versions of a secret can share a hash. One region's
--   rollback copy at version 3 could then match the other region's own
--   rollback copy at version 3, and a destroy of the first would wipe the
--   second, a version nobody chose.
--
-- HOW
--   id_shared says whether a version's id is the one every region holds it
--   by. secret-engine sets it true when it announces the version with its id;
--   the replication applier sets it true when it gave a replicated version
--   its origin's id, false when it could not. Anything else stays NULL:
--   every row from before 057, and every row written or replicated by a pod
--   that predates this release. There is deliberately no default, because
--   such a pod announces no id. Both NULL and false mean legacy.
--
--   A peer falls back to number and hash unless both its version and the
--   one named are shared (two shared ids that differ are two versions), and
--   only where no other live version of the secret holds that ciphertext in
--   either region. A destroy wipes the ciphertext, so copies destroyed
--   earlier are invisible to that check: a copy they once shadowed can still
--   be taken for the version named.
--
--   The statement changes the catalog only: a nullable column without a
--   default rewrites nothing. It briefly takes an ACCESS EXCLUSIVE lock on
--   shared.secret_versions, which queues every secret read while it waits
--   behind an open transaction.

-- Queue for at most this long, rather than block every secret read behind the
-- queued lock. The migration job retries.
SET lock_timeout = '10s';

ALTER TABLE shared.secret_versions ADD COLUMN IF NOT EXISTS id_shared BOOLEAN;

COMMENT ON COLUMN shared.secret_versions.id_shared IS
    'true: every region holds this version by this id (announced with it, or '
    'given its origin''s). false or NULL (rows from before 057, or written by '
    'older pods): the id is this region''s own; peers match the version by '
    'number and ciphertext hash, only where that hash is unique among live '
    'versions.';
