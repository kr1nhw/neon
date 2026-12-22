CREATE TABLE metadata_health (
  tenant_id VARCHAR NOT NULL,
  shard_number INTEGER NOT NULL,
  shard_count INTEGER NOT NULL,
  PRIMARY KEY(tenant_id, shard_number, shard_count),
  -- No foreign key: GaussDB (distributed) does not support FKs, and we delete
  -- metadata_health rows explicitly in delete_tenant / complete_shard_split /
  -- abort_shard_split. Keeping the DDL portable lets one migration set serve
  -- both PostgreSQL and GaussDB.
  healthy BOOLEAN NOT NULL DEFAULT TRUE,
  last_scrubbed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


INSERT INTO metadata_health(tenant_id, shard_number, shard_count)
SELECT tenant_id, shard_number, shard_count FROM tenant_shards;
