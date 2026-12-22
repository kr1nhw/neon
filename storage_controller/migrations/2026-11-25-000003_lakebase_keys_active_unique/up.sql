-- Enforce "at most one active key version per LakeBase tenant".
--
-- GaussDB's SERIALIZABLE is really REPEATABLE READ (no SSI), so two concurrent
-- activations of different versions do not abort each other and could leave two
-- rows with is_active = true. The application now deactivates other versions
-- before activating, and retries on 23505; this unique partial index is the
-- database-level backstop.

-- 1) Keep only the highest active version if historical duplicates exist.
UPDATE lakebase_keys k
SET is_active = false
WHERE k.is_active
  AND EXISTS (
      SELECT 1
      FROM lakebase_keys newer
      WHERE newer.lakebase_tenant_id = k.lakebase_tenant_id
        AND newer.is_active
        AND newer.key_version > k.key_version
  );

-- 2) The old non-unique partial index covers the same predicate; replace it.
DROP INDEX IF EXISTS idx_lakebase_keys_active;

CREATE UNIQUE INDEX idx_lakebase_keys_active_unique
    ON lakebase_keys (lakebase_tenant_id)
    WHERE is_active;
