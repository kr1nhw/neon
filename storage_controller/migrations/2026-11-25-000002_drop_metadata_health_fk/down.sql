-- Re-add the foreign key (PostgreSQL only; GaussDB distributed does not support FKs).
--
-- The up migration dropped the FK because GaussDB cannot enforce one. While the
-- constraint was absent the rows it would have cascaded had to be deleted by the
-- application; anything written by a build that missed one of those paths is an
-- orphan now, and ADD CONSTRAINT would reject the whole table because of it. Such
-- a row describes a shard that no longer exists, so delete it first, then
-- recreate the FK. Nothing is lost: the parent row is already gone.
--
-- Safe to run more than once: the whole body is skipped when the FK is present.
DO $$
DECLARE
    orphans bigint;
BEGIN
    -- Match this particular constraint by name instead of "any foreign key on
    -- the table": an unrelated FK added later would make NOT EXISTS false and
    -- silently skip the re-add below. Both spellings are listed because the
    -- original baseline created the FK without an explicit name, so PostgreSQL
    -- generated metadata_health_tenant_id_shard_number_shard_count_fkey, while
    -- the ALTER below uses the explicit metadata_health_tenant_shard_fkey.
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'metadata_health'::regclass
          AND contype = 'f'
          AND conname IN (
              'metadata_health_tenant_id_shard_number_shard_count_fkey',
              'metadata_health_tenant_shard_fkey'
          )
    ) THEN
        DELETE FROM metadata_health mh
        WHERE NOT EXISTS (
            SELECT 1 FROM tenant_shards ts
            WHERE ts.tenant_id = mh.tenant_id
              AND ts.shard_number = mh.shard_number
              AND ts.shard_count = mh.shard_count
        );
        GET DIAGNOSTICS orphans = ROW_COUNT;
        IF orphans > 0 THEN
            RAISE NOTICE 'metadata_health: removed % orphan row(s) before re-adding the foreign key', orphans;
        END IF;

        ALTER TABLE metadata_health
            ADD CONSTRAINT metadata_health_tenant_shard_fkey
            FOREIGN KEY (tenant_id, shard_number, shard_count)
            REFERENCES tenant_shards (tenant_id, shard_number, shard_count)
            ON DELETE CASCADE;
    END IF;
END $$;
