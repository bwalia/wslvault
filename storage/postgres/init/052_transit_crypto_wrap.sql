-- 052: transit keys are wrapped by crypto-service, not under VAULT_ROOT_KEY.
--
-- WHY
--   transit-engine wrapped every transit key version under VAULT_ROOT_KEY,
--   which it read from its own environment. transit is internet-facing, so a
--   compromised transit pod yielded the root key and the database credentials:
--   together they decrypt every tenant's KEK, and so every secret, offline and
--   for good. Sealing the vault did not stop transit either, because it held
--   the root key itself.
--
-- HOW
--   crypto_wrapped_key holds each version wrapped by crypto-service under the
--   key's own tenant ("<dek_id>:<base64>"), with AAD
--   wslvault:transit-key:<tenant uuid>:<key name>:v<version>, the way
--   identity-service wraps its signing keys. transit reads that copy, so once
--   it no longer has VAULT_ROOT_KEY its keys sit under the seal.
--
--   wrapped_key keeps the legacy copy under VAULT_ROOT_KEY for as long as
--   transit is still given that variable: transit pods older than 052 read
--   only that column, and they keep working beside new pods during a rolling
--   deploy and after a rollback. New pods write both copies while they have
--   the variable, and '' ("no legacy copy") once it is removed. An old pod
--   reads '' as a version that does not unwrap and skips it.
--
--   Rows written before 052 have only the legacy copy (NULL here). New pods
--   add the crypto-service copy the first time they read a key, and a sweep at
--   their startup does the rest. Progress, per region (transit keys do not
--   replicate): the versions that still lack a crypto-service copy.
--
--     SELECT tenant_id, key_name, version, state FROM system.key_descriptors
--     WHERE purpose = 'transit' AND key_name IS NOT NULL
--       AND state <> 'destroyed' AND crypto_wrapped_key IS NULL;
--
--   No rows there is NOT enough to drop the legacy copies: a crypto-service
--   copy that exists can still fail to unwrap (transit then skips that
--   version), and blanking its legacy copy would lose the key for good.
--   Never blank wrapped_key by hand. Removing VAULT_ROOT_KEY from transit and
--   the legacy copies is a separate, later change in which transit itself
--   unwraps both copies of each version, compares them, and only then blanks
--   the legacy one, row by row.
--
--   No index: the sweep and that query filter on key_name IS NOT NULL, which
--   idx_key_descriptors_tenant_name (transit rows only) serves.

-- Adding a nullable column without a default changes only the catalog, but it
-- takes an ACCESS EXCLUSIVE lock on system.key_descriptors, which every DEK
-- lookup and insert waits behind. Queue behind an open transaction for at most
-- this long; the migration job retries.
SET lock_timeout = '10s';

ALTER TABLE system.key_descriptors ADD COLUMN IF NOT EXISTS crypto_wrapped_key TEXT;

COMMENT ON COLUMN system.key_descriptors.crypto_wrapped_key IS
    'Transit only: the key material wrapped by crypto-service under the row''s tenant, '
    '"<dek_id>:<base64>", AAD wslvault:transit-key:<tenant>:<name>:v<version>. '
    'NULL: not migrated yet, and wrapped_key holds the only copy.';
