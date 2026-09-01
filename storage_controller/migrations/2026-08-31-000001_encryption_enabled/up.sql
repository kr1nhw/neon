-- 租户级加密开关：NULL=未知（首次请求时调 encryption-info 回填），true/false=已确认
ALTER TABLE tenant_key_mapping
ADD COLUMN encryption_enabled BOOLEAN DEFAULT NULL;
