-- M6 密钥服务化：storage_controller 作为密钥注册/存储面
-- 设计见 docs/unified-encryption/api-design.md（外部推入式，仅 2 个管理面接口）

-- 每 (lakebase_tenant_id, key_version) 一行；enc_key 为 CMK 封装密文，plain_key 为明文兜底（S-1）
CREATE TABLE lakebase_keys (
    lakebase_tenant_id TEXT        NOT NULL,
    key_version        INTEGER     NOT NULL,
    key_id             TEXT        NOT NULL,
    enc_key            BYTEA       NOT NULL,
    plain_key          BYTEA       NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (lakebase_tenant_id, key_version)
);

-- Neon 层 tenant -> LakeBase 层租户映射（数据面解析入口）
CREATE TABLE tenant_key_mapping (
    neon_tenant_id     BYTEA       NOT NULL,
    lakebase_tenant_id TEXT        NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (neon_tenant_id)
);
CREATE INDEX idx_tenant_key_mapping_lakebase ON tenant_key_mapping (lakebase_tenant_id);

-- 管理面写入/推入审计（只记元数据，不记 key 内容）
CREATE TABLE key_access_audit (
    id                 BIGSERIAL   PRIMARY KEY,
    lakebase_tenant_id TEXT        NOT NULL,
    neon_tenant_id     BYTEA,
    requester          TEXT        NOT NULL,
    action             TEXT        NOT NULL,
    key_version        INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_key_access_audit_lakebase ON key_access_audit (lakebase_tenant_id, created_at DESC);
