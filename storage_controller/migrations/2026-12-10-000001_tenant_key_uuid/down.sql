-- 回滚 C-DDL-1：`neon_tenant_id` UUID -> BYTEA。
--
-- 仅适用于原生 PG（集中式）目标：GaussDB 分布式形态下 BYTEA 不可作为 hash 分布
-- 类型，主键列无法回改成 BYTEA（42809），本脚本在分布式上会失败，属预期——
-- 分布式目标是单向的 UUID 形态（见设计文档 3.7.5 "回滚边界"）。
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'tenant_key_mapping'
          AND column_name = 'neon_tenant_id'
          AND data_type = 'uuid'
    ) THEN
        EXECUTE 'ALTER TABLE tenant_key_mapping '
             || 'ALTER COLUMN neon_tenant_id TYPE BYTEA '
             || 'USING decode(replace(neon_tenant_id::text, ''-'', ''''), ''hex'')';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'key_access_audit'
          AND column_name = 'neon_tenant_id'
          AND data_type = 'uuid'
    ) THEN
        EXECUTE 'ALTER TABLE key_access_audit '
             || 'ALTER COLUMN neon_tenant_id TYPE BYTEA '
             || 'USING decode(replace(neon_tenant_id::text, ''-'', ''''), ''hex'')';
    END IF;
END $$;
