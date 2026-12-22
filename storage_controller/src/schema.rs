// @generated automatically by Diesel CLI.
//
// Hand-edited (do not let `diesel print-schema` revert these): the columns whose
// physical type differs between PostgreSQL and GaussDB use the OID-less portable
// SQL types instead of `Int8`/`Uuid`. See `storage_controller/src/portable_sql.rs`.
//   * tenant_key_mapping.neon_tenant_id   -> PortableUuid (Rust type NeonTenantId)
//   * key_access_audit.neon_tenant_id     -> Nullable<PortableUuid> (Rust type NeonTenantId)
//   * timelines.start_lsn                 -> PortableLsn

diesel::table! {
    controllers (address, started_at) {
        address -> Varchar,
        started_at -> Timestamptz,
    }
}

diesel::table! {
    hadron_safekeepers (sk_node_id) {
        sk_node_id -> Int8,
        listen_http_addr -> Varchar,
        listen_http_port -> Int4,
        listen_pg_addr -> Varchar,
        listen_pg_port -> Int4,
    }
}

diesel::table! {
    hadron_timeline_safekeepers (timeline_id, sk_node_id) {
        timeline_id -> Varchar,
        sk_node_id -> Int8,
        legacy_endpoint_id -> Nullable<Uuid>,
    }
}

diesel::table! {
    metadata_health (tenant_id, shard_number, shard_count) {
        tenant_id -> Varchar,
        shard_number -> Int4,
        shard_count -> Int4,
        healthy -> Bool,
        last_scrubbed_at -> Timestamptz,
    }
}

diesel::table! {
    nodes (node_id) {
        node_id -> Int8,
        scheduling_policy -> Varchar,
        listen_http_addr -> Varchar,
        listen_http_port -> Int4,
        listen_pg_addr -> Varchar,
        listen_pg_port -> Int4,
        availability_zone_id -> Varchar,
        listen_https_port -> Nullable<Int4>,
        lifecycle -> Varchar,
        listen_grpc_addr -> Nullable<Varchar>,
        listen_grpc_port -> Nullable<Int4>,
    }
}

diesel::table! {
    safekeeper_timeline_pending_ops (tenant_id, timeline_id, sk_id) {
        sk_id -> Int8,
        tenant_id -> Varchar,
        timeline_id -> Varchar,
        generation -> Int4,
        op_kind -> Varchar,
    }
}

diesel::table! {
    safekeepers (id) {
        id -> Int8,
        region_id -> Text,
        version -> Int8,
        host -> Text,
        port -> Int4,
        http_port -> Int4,
        availability_zone_id -> Text,
        scheduling_policy -> Varchar,
        https_port -> Nullable<Int4>,
    }
}

diesel::table! {
    tenant_shards (tenant_id, shard_number, shard_count) {
        tenant_id -> Varchar,
        shard_number -> Int4,
        shard_count -> Int4,
        shard_stripe_size -> Int4,
        generation -> Nullable<Int4>,
        generation_pageserver -> Nullable<Int8>,
        placement_policy -> Varchar,
        splitting -> Int2,
        config -> Text,
        scheduling_policy -> Varchar,
        preferred_az_id -> Nullable<Varchar>,
    }
}

diesel::table! {
    timeline_imports (tenant_id, timeline_id) {
        tenant_id -> Varchar,
        timeline_id -> Varchar,
        shard_statuses -> Jsonb,
    }
}

diesel::table! {
    lakebase_keys (lakebase_tenant_id, key_version) {
        lakebase_tenant_id -> Text,
        key_version -> Int4,
        key_id -> Text,
        enc_key -> Bytea,
        is_active -> Bool,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use crate::portable_sql::PortableUuid;

    tenant_key_mapping (neon_tenant_id) {
        neon_tenant_id -> PortableUuid,
        lakebase_tenant_id -> Text,
        created_at -> Timestamptz,
        encryption_enabled -> Nullable<Bool>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use crate::portable_sql::PortableUuid;

    key_access_audit (id) {
        id -> Int8,
        lakebase_tenant_id -> Text,
        neon_tenant_id -> Nullable<PortableUuid>,
        requester -> Text,
        action -> Text,
        key_version -> Nullable<Int4>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use crate::portable_sql::PortableLsn;

    timelines (tenant_id, timeline_id) {
        tenant_id -> Varchar,
        timeline_id -> Varchar,
        start_lsn -> PortableLsn,
        generation -> Int4,
        sk_set -> Array<Nullable<Int8>>,
        new_sk_set -> Nullable<Array<Nullable<Int8>>>,
        cplane_notified_generation -> Int4,
        deleted_at -> Nullable<Timestamptz>,
        sk_set_notified_generation -> Int4,
    }
}

diesel::allow_tables_to_appear_in_same_query!(
    controllers,
    hadron_safekeepers,
    hadron_timeline_safekeepers,
    key_access_audit,
    lakebase_keys,
    metadata_health,
    nodes,
    safekeeper_timeline_pending_ops,
    safekeepers,
    tenant_key_mapping,
    tenant_shards,
    timeline_imports,
    timelines,
);
