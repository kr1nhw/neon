//! 连接配额的运行参数覆写：复用 `lb:proxy:admission:runtime` 快照，按 `conn_*` 字段覆盖下发值/进程默认。
//!
//! 逐字段判定：字段存在且在区间内才覆盖，缺省/越界/类型错回退到下一优先级（控制面 `quota` 段，
//! 再退进程默认）；来源不进触发式日志的一等字段，只在该字段值变化时打一条 `admission_runtime_tuning`。
//! 读取失败沿用运行参数快照的滞回语义：连续 [`READ_FAILURE_FALLBACK_THRESHOLD`] 次失败才整体
//! 丢弃覆写值，期间任一次成功读取即清零计数。
//!
//! `conn_quota_short_circuit` 是运维放通开关：置位时连接配额不判定、不占租约、不读键，行为与
//! 未启用一致。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use parking_lot::Mutex;
use serde_json::Value;

use super::config::{
    CONN_ACTIVE_LIMIT_RANGE, CONN_BURST_RANGE, CONN_MAX_QUEUED_RANGE, CONN_QUEUE_TIMEOUT_MS_RANGE,
    CONN_RATE_RANGE, CONN_WAKE_BURST_RANGE, CONN_WAKE_RATE_RANGE, EffectiveQuota, in_range,
};
use crate::admission::runtime_snapshot::READ_FAILURE_FALLBACK_THRESHOLD;

/// 运行参数快照里连接配额字段的键名（英文，snake_case）。
pub(crate) const CONN_ACTIVE_LIMIT_FIELD: &str = "conn_active_limit";
pub(crate) const CONN_RATE_FIELD: &str = "conn_rate";
pub(crate) const CONN_BURST_FIELD: &str = "conn_burst";
pub(crate) const CONN_MAX_QUEUED_FIELD: &str = "conn_max_queued";
pub(crate) const CONN_QUEUE_TIMEOUT_MS_FIELD: &str = "conn_queue_timeout_ms";
pub(crate) const CONN_WAKE_RATE_FIELD: &str = "conn_wake_rate";
pub(crate) const CONN_WAKE_BURST_FIELD: &str = "conn_wake_burst";
pub(crate) const CONN_SHORT_CIRCUIT_FIELD: &str = "conn_quota_short_circuit";

/// 一次快照解析出的覆写值：`None` = 该字段未提供/非法，回退到下发值或进程默认。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuntimeOverride {
    pub(crate) active_limit: Option<u32>,
    pub(crate) connection_rate: Option<u32>,
    pub(crate) connection_burst: Option<u32>,
    pub(crate) max_queued: Option<u32>,
    pub(crate) queue_timeout_ms: Option<u64>,
    pub(crate) wake_rate: Option<u32>,
    pub(crate) wake_burst: Option<u32>,
    pub(crate) short_circuit: bool,
}

/// 连接配额的运行参数覆写状态（进程内原子量，热路径只读内存）。
pub(crate) struct ConnQuotaRuntime {
    overrides: Mutex<RuntimeOverride>,
    short_circuit: AtomicBool,
    read_failures: AtomicU32,
    fallback_active: AtomicBool,
    /// 坏值告警去重：同一字段的同一坏值只在变化时打一条。
    bad_values: Mutex<HashMap<String, String>>,
}

impl ConnQuotaRuntime {
    pub(crate) fn new() -> Self {
        Self {
            overrides: Mutex::new(RuntimeOverride::default()),
            short_circuit: AtomicBool::new(false),
            read_failures: AtomicU32::new(0),
            fallback_active: AtomicBool::new(false),
            bad_values: Mutex::new(HashMap::new()),
        }
    }

    /// 把一次成功读取的快照落到覆写值；`None`（键被收回）立即全部回到未覆盖。
    pub(crate) fn apply_snapshot(&self, raw: Option<&str>) {
        self.read_failures.store(0, Ordering::Relaxed);
        if self.fallback_active.swap(false, Ordering::Relaxed) {
            tracing::info!(
                event = "conn_quota_runtime_read_recovered",
                "conn quota runtime snapshot readable again, leaving the fallback"
            );
        }
        let parsed = match raw {
            Some(raw) => parse_snapshot(raw, &self.bad_values),
            None => RuntimeOverride::default(),
        };
        self.short_circuit
            .store(parsed.short_circuit, Ordering::Relaxed);
        *self.overrides.lock() = parsed;
    }

    /// 读取失败：连续失败达到阈值才整体丢弃覆写值（fail-closed 回到下发值/进程默认）。
    pub(crate) fn apply_read_failure(&self) {
        let failures = self.read_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures < READ_FAILURE_FALLBACK_THRESHOLD {
            return;
        }
        if !self.fallback_active.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                event = "conn_quota_runtime_read_failed",
                consecutive_failures = failures,
                "conn quota runtime snapshot unreadable, falling back to the delivered values"
            );
        }
        self.short_circuit.store(false, Ordering::Relaxed);
        *self.overrides.lock() = RuntimeOverride::default();
    }

    /// 运维放通开关（连接配额不判定、不占租约）。
    pub(crate) fn short_circuit(&self) -> bool {
        self.short_circuit.load(Ordering::Relaxed)
    }

    /// 是否带有任何 `conn_*` 覆写：进程未配置配额但快照给了覆写值时，1s 刷新仍需运行。
    pub(crate) fn has_override(&self) -> bool {
        let overrides = self.overrides.lock();
        overrides.active_limit.is_some()
            || overrides.connection_rate.is_some()
            || overrides.connection_burst.is_some()
            || overrides.max_queued.is_some()
            || overrides.queue_timeout_ms.is_some()
            || overrides.wake_rate.is_some()
            || overrides.wake_burst.is_some()
    }

    /// 一次快照解析结果与生效值合并：覆写 > 下发值 > 进程默认。
    pub(crate) fn merge(&self, base: EffectiveQuota) -> EffectiveQuota {
        let overrides = self.overrides.lock().clone();
        EffectiveQuota {
            active_limit: overrides.active_limit.unwrap_or(base.active_limit),
            connection_rate: overrides.connection_rate.unwrap_or(base.connection_rate),
            connection_burst: overrides.connection_burst.unwrap_or(base.connection_burst),
            max_queued: overrides.max_queued.unwrap_or(base.max_queued),
            queue_timeout_ms: overrides.queue_timeout_ms.unwrap_or(base.queue_timeout_ms),
            wake_rate: overrides.wake_rate.unwrap_or(base.wake_rate),
            wake_burst: overrides.wake_burst.unwrap_or(base.wake_burst),
        }
    }
}

/// 解析快照 JSON：只认 `conn_*` 字段，其余键忽略（`auth_guard`/握手参数由既有解析负责）。
///
/// 整体不是 JSON 对象时视为「未提供任何覆写值」（不是错误：同一份快照可能只带其它字段）。
pub(crate) fn parse_snapshot(
    raw: &str,
    bad_values: &Mutex<HashMap<String, String>>,
) -> RuntimeOverride {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) else {
        return RuntimeOverride::default();
    };
    let active_limit = field_u32(
        &obj,
        CONN_ACTIVE_LIMIT_FIELD,
        CONN_ACTIVE_LIMIT_RANGE,
        bad_values,
    );
    let connection_rate = field_u32(&obj, CONN_RATE_FIELD, CONN_RATE_RANGE, bad_values);
    let connection_burst = field_u32(&obj, CONN_BURST_FIELD, CONN_BURST_RANGE, bad_values);
    let max_queued = field_u32(
        &obj,
        CONN_MAX_QUEUED_FIELD,
        CONN_MAX_QUEUED_RANGE,
        bad_values,
    );
    let queue_timeout_ms = field_u64(
        &obj,
        CONN_QUEUE_TIMEOUT_MS_FIELD,
        CONN_QUEUE_TIMEOUT_MS_RANGE,
        bad_values,
    );
    let wake_rate = field_u32(&obj, CONN_WAKE_RATE_FIELD, CONN_WAKE_RATE_RANGE, bad_values);
    let wake_burst = field_u32(
        &obj,
        CONN_WAKE_BURST_FIELD,
        CONN_WAKE_BURST_RANGE,
        bad_values,
    );
    let short_circuit = obj
        .get(CONN_SHORT_CIRCUIT_FIELD)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    note_unknown_conn_fields(&obj, bad_values);
    RuntimeOverride {
        active_limit,
        connection_rate,
        connection_burst,
        max_queued,
        queue_timeout_ms,
        wake_rate,
        wake_burst,
        short_circuit,
    }
}

/// 未识别的 `conn_*` 顶层键只告警一次（按字段名去重）：拼写错误不会静默失效。
fn note_unknown_conn_fields(
    obj: &serde_json::Map<String, Value>,
    bad_values: &Mutex<HashMap<String, String>>,
) {
    const KNOWN: [&str; 8] = [
        CONN_ACTIVE_LIMIT_FIELD,
        CONN_RATE_FIELD,
        CONN_BURST_FIELD,
        CONN_MAX_QUEUED_FIELD,
        CONN_QUEUE_TIMEOUT_MS_FIELD,
        CONN_WAKE_RATE_FIELD,
        CONN_WAKE_BURST_FIELD,
        CONN_SHORT_CIRCUIT_FIELD,
    ];
    for key in obj.keys() {
        if !key.starts_with("conn_") || KNOWN.contains(&key.as_str()) {
            continue;
        }
        let mut seen = bad_values.lock();
        if seen.contains_key(key) {
            continue;
        }
        seen.insert(key.clone(), String::new());
        tracing::warn!(
            event = "conn_quota_runtime_unknown_field",
            field = %key,
            "unknown conn_* field in the runtime snapshot is ignored"
        );
    }
}

fn field_u64(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    range: (u64, u64),
    bad_values: &Mutex<HashMap<String, String>>,
) -> Option<u64> {
    match obj.get(field) {
        None => None,
        Some(value) => {
            let parsed = value.as_u64().and_then(|raw| in_range(raw, range));
            note_bad_value(field, value, parsed.is_none(), bad_values, range);
            parsed
        }
    }
}

fn field_u32(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    range: (u64, u64),
    bad_values: &Mutex<HashMap<String, String>>,
) -> Option<u32> {
    field_u64(obj, field, range, bad_values).map(|raw| raw as u32)
}

/// 越界/类型错的 WARN：同一字段的同一坏值只在变化时打一条，避免 1s 刷新的重复告警。
fn note_bad_value(
    field: &'static str,
    value: &Value,
    bad: bool,
    bad_values: &Mutex<HashMap<String, String>>,
    range: (u64, u64),
) {
    let rendered = value.to_string();
    let mut bad_values = bad_values.lock();
    if !bad {
        bad_values.remove(field);
        return;
    }
    if bad_values.get(field) == Some(&rendered) {
        return;
    }
    bad_values.insert(field.to_owned(), rendered.clone());
    tracing::warn!(
        event = "conn_quota_runtime_snapshot_clamped",
        field,
        value = %rendered,
        min = range.0,
        max = range.1,
        "conn quota runtime value out of range; falling back to the delivered value"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::conn_quota::ConnQuotaConfig;

    fn runtime() -> ConnQuotaRuntime {
        ConnQuotaRuntime::new()
    }

    fn process_defaults() -> EffectiveQuota {
        EffectiveQuota::from_process(ConnQuotaConfig {
            active_limit: 100,
            connection_rate: 10,
            connection_burst: 20,
            max_queued: 10,
            queue_timeout_ms: 3_000,
            wake_rate: 200,
            wake_burst: 400,
        })
    }

    #[test]
    fn invalid_fields_fall_back_per_field() {
        let rt = runtime();
        rt.apply_snapshot(Some(
            r#"{"conn_active_limit": 500, "conn_rate": 0, "conn_burst": "bad",
                "conn_quota_short_circuit": true}"#,
        ));
        let merged = rt.merge(process_defaults());
        assert_eq!(
            merged.active_limit, 500,
            "a valid field overrides the delivered value"
        );
        assert_eq!(
            merged.connection_rate, 0,
            "an explicitly delivered 0 is a valid value"
        );
        assert_eq!(
            merged.connection_burst, 20,
            "a bad field keeps the delivered value"
        );
        assert_eq!(merged.max_queued, 10);
        assert!(rt.short_circuit());
    }

    #[test]
    fn out_of_range_is_rejected_not_clamped() {
        let rt = runtime();
        rt.apply_snapshot(Some(r#"{"conn_active_limit": 100001}"#));
        assert_eq!(
            rt.merge(process_defaults()).active_limit,
            100,
            "an out-of-range value must fall back, not clamp to the boundary"
        );
    }

    #[test]
    fn retracting_the_key_clears_overrides_and_short_circuit() {
        let rt = runtime();
        rt.apply_snapshot(Some(
            r#"{"conn_active_limit": 500, "conn_quota_short_circuit": true}"#,
        ));
        assert!(rt.short_circuit());
        rt.apply_snapshot(None);
        assert!(!rt.short_circuit());
        assert_eq!(rt.merge(process_defaults()).active_limit, 100);
    }

    #[test]
    fn read_failure_only_falls_back_after_the_threshold() {
        let rt = runtime();
        rt.apply_snapshot(Some(r#"{"conn_active_limit": 500}"#));
        rt.apply_read_failure();
        rt.apply_read_failure();
        assert_eq!(
            rt.merge(process_defaults()).active_limit,
            500,
            "one or two failed reads must keep the last successful overrides"
        );
        rt.apply_read_failure();
        assert_eq!(
            rt.merge(process_defaults()).active_limit,
            100,
            "the third consecutive failure falls back"
        );
        rt.apply_snapshot(Some(r#"{"conn_active_limit": 700}"#));
        assert_eq!(rt.merge(process_defaults()).active_limit, 700);
    }

    #[test]
    #[tracing_test::traced_test]
    fn unknown_conn_fields_are_ignored_and_warned_once() {
        let rt = runtime();
        let raw = r#"{"conn_rate": 5, "conn_actve_limit": 10, "other": 1}"#;
        rt.apply_snapshot(Some(raw));
        rt.apply_snapshot(Some(raw));
        let merged = rt.merge(process_defaults());
        assert_eq!(merged.connection_rate, 5, "known fields still apply");
        assert_eq!(
            merged.active_limit, 100,
            "a misspelled conn_* field must not change the delivered value"
        );
        logs_assert(|lines: &[&str]| {
            let warnings = lines
                .iter()
                .filter(|line| {
                    line.contains("conn_quota_runtime_unknown_field")
                        && line.contains("conn_actve_limit")
                })
                .count();
            assert_eq!(
                warnings, 1,
                "unknown field warn must be emitted once: {lines:?}"
            );
            Ok(())
        });
    }
}
