DROP INDEX IF EXISTS idx_lakebase_keys_active_unique;

CREATE INDEX IF NOT EXISTS idx_lakebase_keys_active
    ON lakebase_keys (lakebase_tenant_id)
    WHERE is_active;
