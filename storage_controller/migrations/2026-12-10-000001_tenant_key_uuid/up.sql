-- C-DDL-1：`tenant_key_mapping.neon_tenant_id` / `key_access_audit.neon_tenant_id`
-- 由 BYTEA 改为 UUID。
--
-- 背景：GaussDB 分布式形态下 BYTEA 不是可 hash 分布类型，以 BYTEA 作主键的建表
-- 语句会直接失败（42809 `Column ... is not a hash distributable data type`）。
-- 因此 `2026-08-21-000001_lakebase_keys` 的建表语句已就地改为 UUID，新建库（原生
-- PG、GaussDB 集中式、GaussDB 分布式）都直接得到 UUID 列，两侧共用同一份 DDL。
--
-- 本迁移只服务"建表迁移已按旧定义（BYTEA）执行过"的环境，典型为升级前的原生 PG
-- 与 GaussDB 集中式；GaussDB 分布式不可能存在旧定义的表（建表阶段就失败），因此在
-- 分布式上等价于 no-op，可以安全地包含在同一份迁移集内。
--
-- 注意：`encode(..., 'hex')::uuid` 只接受 16 字节（也接受 32 位带连字符/不带连字符
-- 的十六进制文本）；旧实现统一按 16 字节写入（`TenantId::as_arr()`），若历史数据
-- 长度不符会在此处报错并整体回滚，不会写出半转换状态。
-- 可移植性要点（与 2026-11-25-000001/000002 保持一致）：
--   1. 判据必须限定在当前 schema：information_schema 里可能有同名表的历史副本，
--      否则别的 schema 里残留的 BYTEA 列会让本库的 UUID 列被误判为待转换。
--   2. 转换语句用 EXECUTE 动态执行：GaussDB 在准备 DO 体时就会解析静态语句，
--      若本库该列已是 UUID，静态 `encode(neon_tenant_id, ..)` 会直接报错
--      `Function encode(uuid, unknown) does not exist`，动态执行则只在真正需要时解析。
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'tenant_key_mapping'
          AND column_name = 'neon_tenant_id'
          AND data_type = 'bytea'
    ) THEN
        EXECUTE 'ALTER TABLE tenant_key_mapping '
             || 'ALTER COLUMN neon_tenant_id TYPE UUID '
             || 'USING encode(neon_tenant_id, ''hex'')::uuid';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'key_access_audit'
          AND column_name = 'neon_tenant_id'
          AND data_type = 'bytea'
    ) THEN
        EXECUTE 'ALTER TABLE key_access_audit '
             || 'ALTER COLUMN neon_tenant_id TYPE UUID '
             || 'USING encode(neon_tenant_id, ''hex'')::uuid';
    END IF;
END $$;
