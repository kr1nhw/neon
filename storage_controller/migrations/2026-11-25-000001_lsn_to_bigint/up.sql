-- Portable LSN representation: GaussDB has no `pg_lsn` type.
--
-- Fresh databases (PostgreSQL and GaussDB) create `timelines.start_lsn` as BIGINT
-- directly (see 2025-02-14-160526_safekeeper_timelines). This migration converts
-- existing PostgreSQL databases where the column is still `pg_lsn`. On GaussDB the
-- DO block is a no-op because `pg_lsn` does not exist there.
--
-- The value is preserved bit for bit: `pg_lsn` is stored as a raw 8 byte integer,
-- `(v - '0/0'::pg_lsn)` yields that integer exactly, and casting the resulting
-- numeric to bigint does not round. Only the *text* form changes: the column now
-- prints as a decimal integer instead of `0/1A2B3C4`, so a logical dump taken
-- before this migration (`COPY timelines ...` with `0/1A2B3C4` literals) must be
-- converted before it is restored into the new schema. An in-place upgrade does
-- not go through a dump and is not affected.
--
-- LSNs are u64 but never exceed 2^63 in practice (~8 EiB of WAL); the Rust side
-- verifies both directions (`i64::try_from`) instead of silently truncating.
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
          AND t.typname = 'pg_lsn'
    ) THEN
        EXECUTE 'ALTER TABLE timelines ALTER COLUMN start_lsn TYPE BIGINT '
             || 'USING (start_lsn - ''0/0''::pg_lsn)::bigint';
    END IF;
END $$;
