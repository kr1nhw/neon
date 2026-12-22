-- Revert to `pg_lsn` (PostgreSQL only; GaussDB has no `pg_lsn` type and cannot
-- run this migration: the guard would match the BIGINT column and the ALTER below
-- would fail. Roll back a GaussDB deployment by restoring a dump instead.)
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_type t ON t.oid = a.atttypid
        WHERE n.nspname = current_schema()
          AND c.relname = 'timelines'
          AND a.attname = 'start_lsn'
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND t.typname = 'int8'
    ) THEN
        EXECUTE 'ALTER TABLE timelines ALTER COLUMN start_lsn TYPE pg_lsn '
             || 'USING (''0/0''::pg_lsn + start_lsn::numeric)';
    END IF;
END $$;
