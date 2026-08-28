-- 密钥下发与轮换：SC 不再落 DEK 明文（合规），新增 active 标记标识当前版本。
-- 设计：docs/unified-encryption/key-delivery-rotation-change-plan.md

ALTER TABLE lakebase_keys DROP COLUMN plain_key;
ALTER TABLE lakebase_keys ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX idx_lakebase_keys_active ON lakebase_keys (lakebase_tenant_id) WHERE is_active;
