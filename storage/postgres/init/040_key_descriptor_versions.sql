-- WSLVault: key the descriptor table by (id, version).
--
-- DEK rotation keeps the key id and stores each version as its own row, and
-- every reader (get_key_versions_with_wrapped_key, the reload in
-- load_from_db) already expects several rows per id. The primary key was
-- `id` alone, so the insert for version 2 failed, and that happened after
-- the in-memory key had already moved to version 2. New writes were then
-- encrypted under a key that existed nowhere but process memory.
--
-- parent_key_id's foreign key needs a unique index on id alone. No code
-- path ever sets the column, so the constraint is dropped and the column
-- kept.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'system.key_descriptors'::regclass
          AND contype = 'p'
          AND array_length(conkey, 1) = 1
    ) THEN
        ALTER TABLE system.key_descriptors
            DROP CONSTRAINT IF EXISTS key_descriptors_parent_key_id_fkey;
        ALTER TABLE system.key_descriptors
            DROP CONSTRAINT key_descriptors_pkey;
        ALTER TABLE system.key_descriptors
            ADD CONSTRAINT key_descriptors_pkey PRIMARY KEY (id, version);
    END IF;
END $$;
