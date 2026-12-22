use metrics::core::{AtomicF64, AtomicU64, Collector, GenericCounter, GenericGauge};
use metrics::proto::MetricFamily;
use metrics::{
    IntCounter, IntCounterVec, IntGauge, IntGaugeVec, UIntGaugeVec, register_gauge, register_int_counter,
    register_int_counter_vec, register_int_gauge, register_int_gauge_vec, register_uint_gauge_vec,
};
use once_cell::sync::Lazy;

pub(crate) static INSTALLED_EXTENSIONS: Lazy<UIntGaugeVec> = Lazy::new(|| {
    register_uint_gauge_vec!(
        "compute_installed_extensions",
        "Number of databases where the version of extension is installed",
        &["extension_name", "version", "owned_by_superuser"]
    )
    .expect("failed to define a metric")
});

// Normally, any HTTP API request is described by METHOD (e.g. GET, POST, etc.) + PATH,
// but for all our APIs we defined a 'slug'/method/operationId in the OpenAPI spec.
// And it's fair to call it a 'RPC' (Remote Procedure Call).
pub enum CPlaneRequestRPC {
    GetConfig,
}

impl CPlaneRequestRPC {
    pub fn as_str(&self) -> &str {
        match self {
            CPlaneRequestRPC::GetConfig => "GetConfig",
        }
    }
}

pub const UNKNOWN_HTTP_STATUS: &str = "unknown";

pub(crate) static CPLANE_REQUESTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "compute_ctl_cplane_requests_total",
        "Total number of control plane requests made by compute_ctl by status",
        &["rpc", "http_status"]
    )
    .expect("failed to define a metric")
});

/// Total number of failed database migrations. Per-compute, this is actually a boolean metric,
/// either empty or with a single value (1, migration_id) because we stop at the first failure.
/// Yet, the sum over the fleet will provide the total number of failures.
pub(crate) static DB_MIGRATION_FAILED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "compute_ctl_db_migration_failed_total",
        "Total number of failed database migrations",
        &["migration_id"]
    )
    .expect("failed to define a metric")
});

pub(crate) static REMOTE_EXT_REQUESTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "compute_ctl_remote_ext_requests_total",
        "Total number of requests made by compute_ctl to download extensions from S3 proxy by status",
        &["http_status", "filename"]
    )
    .expect("failed to define a metric")
});

// Size of audit log directory in bytes
pub(crate) static AUDIT_LOG_DIR_SIZE: Lazy<GenericGauge<AtomicF64>> = Lazy::new(|| {
    register_gauge!(
        "compute_audit_log_dir_size",
        "Size of audit log directory in bytes",
    )
    .expect("failed to define a metric")
});

// Report that `compute_ctl` is up and what's the current compute status.
pub(crate) static COMPUTE_CTL_UP: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "compute_ctl_up",
        "Whether compute_ctl is running",
        &["build_tag", "status"]
    )
    .expect("failed to define a metric")
});

pub(crate) static PG_CURR_DOWNTIME_MS: Lazy<GenericGauge<AtomicF64>> = Lazy::new(|| {
    register_gauge!(
        "compute_pg_current_downtime_ms",
        "Non-cumulative duration of Postgres downtime in ms; resets after successful check",
    )
    .expect("failed to define a metric")
});

pub(crate) static PG_TOTAL_DOWNTIME_MS: Lazy<GenericCounter<AtomicU64>> = Lazy::new(|| {
    register_int_counter!(
        "compute_pg_downtime_ms_total",
        "Cumulative duration of Postgres downtime in ms",
    )
    .expect("failed to define a metric")
});

pub(crate) static LFC_PREWARMS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "compute_ctl_lfc_prewarms_total",
        "Total number of LFC prewarms requested by compute_ctl or autoprewarm option",
    )
    .expect("failed to define a metric")
});

pub(crate) static LFC_PREWARM_ERRORS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "compute_ctl_lfc_prewarm_errors_total",
        "Total number of LFC prewarm errors",
    )
    .expect("failed to define a metric")
});

pub(crate) static LFC_OFFLOADS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "compute_ctl_lfc_offloads_total",
        "Total number of LFC offloads requested by compute_ctl or lfc_offload_period_seconds option",
    )
    .expect("failed to define a metric")
});

pub(crate) static LFC_OFFLOAD_ERRORS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "compute_ctl_lfc_offload_errors_total",
        "Total number of LFC offload errors",
    )
    .expect("failed to define a metric")
});

/// Whether the in-pod PgBouncer pooler process is currently running (1) or not (0).
pub(crate) static PGBOUNCER_UP: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "compute_ctl_pgbouncer_up",
        "Whether the in-pod PgBouncer pooler process is running",
    )
    .expect("failed to define a metric")
});

/// Total number of unexpected PgBouncer exits restarted by compute_ctl.
pub(crate) static PGBOUNCER_RESTARTS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "compute_ctl_pgbouncer_restarts_total",
        "Total number of PgBouncer restarts performed by compute_ctl",
    )
    .expect("failed to define a metric")
});

pub fn collect() -> Vec<MetricFamily> {
    let mut metrics = COMPUTE_CTL_UP.collect();
    metrics.extend(INSTALLED_EXTENSIONS.collect());
    metrics.extend(CPLANE_REQUESTS_TOTAL.collect());
    metrics.extend(REMOTE_EXT_REQUESTS_TOTAL.collect());
    metrics.extend(DB_MIGRATION_FAILED.collect());
    metrics.extend(AUDIT_LOG_DIR_SIZE.collect());
    metrics.extend(PG_CURR_DOWNTIME_MS.collect());
    metrics.extend(PG_TOTAL_DOWNTIME_MS.collect());
    metrics.extend(LFC_PREWARMS.collect());
    metrics.extend(LFC_PREWARM_ERRORS.collect());
    metrics.extend(LFC_OFFLOADS.collect());
    metrics.extend(LFC_OFFLOAD_ERRORS.collect());
    metrics.extend(PGBOUNCER_UP.collect());
    metrics.extend(PGBOUNCER_RESTARTS.collect());
    metrics
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family<'a>(metrics: &'a [MetricFamily], name: &str) -> &'a MetricFamily {
        metrics
            .iter()
            .find(|family| family.get_name() == name)
            .unwrap_or_else(|| panic!("the {name} metric must be collected"))
    }

    #[test]
    fn collect_exports_the_pgbouncer_metrics() {
        // Initialize both lazy metrics without changing their value, so that a
        // concurrently running test can never observe a state we introduced here.
        PGBOUNCER_UP.set(PGBOUNCER_UP.get());
        PGBOUNCER_RESTARTS.inc_by(0);

        let metrics = collect();
        let up = family(&metrics, "compute_ctl_pgbouncer_up");
        assert_eq!(
            up.get_metric().len(),
            1,
            "the pgbouncer up gauge must have a single series"
        );
        let up_value = up.get_metric()[0].get_gauge().get_value();
        assert!(
            up_value == 0.0 || up_value == 1.0,
            "the pgbouncer up gauge must report a boolean, got {up_value}"
        );

        let restarts = family(&metrics, "compute_ctl_pgbouncer_restarts_total");
        assert_eq!(
            restarts.get_metric().len(),
            1,
            "the pgbouncer restart counter must have a single series"
        );
        assert!(
            restarts.get_metric()[0].get_counter().get_value() >= 0.0,
            "a counter must never report a negative value"
        );
    }
}
