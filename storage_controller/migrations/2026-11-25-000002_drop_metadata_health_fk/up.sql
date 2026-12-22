-- Drop the metadata_health -> tenant_shards foreign key.
--
-- The code now deletes metadata_health rows explicitly in delete_tenant,
-- complete_shard_split and abort_shard_split. Removing the FK keeps the DDL
-- portable: GaussDB in distributed mode does not support foreign keys.
--
-- Note: use a FOR loop rather than `SELECT ... INTO`: GaussDB raises P0002
-- ("Query does not return rows when INTO is processed") when SELECT INTO finds
-- no rows, whereas PostgreSQL silently sets NULL.
DO $$
DECLARE
    cname text;
BEGIN
    FOR cname IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'metadata_health'::regclass
          AND contype = 'f'
    LOOP
        EXECUTE format('ALTER TABLE metadata_health DROP CONSTRAINT %I', cname);
    END LOOP;
END $$;
