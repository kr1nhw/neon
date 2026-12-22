//! Prometheus metrics + 结构化日志辅助函数（密钥缓存 / key service）。
//!
//! 静态注册到 prometheus 默认 registry，pageserver / safekeeper 的
//! `/metrics` 输出会自动包含这些指标。
//!
//! M6 起节点不直连 KMS：原 KMS / key DB（data_keys）指标与日志限流机制
//! 随直连 KMS 线（dew / key_manager / key_store / warmup）一并移除；
//! KMS 可用性观测职责转移到管理面（lakebase-ops，外部组件）。

use metrics::{
    HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
    register_histogram_vec, register_int_counter, register_int_counter_vec,
    register_int_gauge, register_int_gauge_vec,
};
use once_cell::sync::Lazy;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 微秒级 bucket，便于观察缓存查找与 key-service 请求延迟。
pub(crate) const MICROS_BUCKETS: &[f64] = &[
    1e-6, 2e-6, 5e-6, 1e-5, 2e-5, 5e-5, 1e-4, 2e-4, 5e-4, 1e-3, 2e-3, 5e-3, 1e-2, 5e-2, 1e-1, 5e-1,
    1.0, 5.0,
];

// ---------------- 密钥缓存 ----------------

pub(crate) static KEY_CACHE_ENTRIES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "key_cache_entries",
        "Current number of entries in the plaintext data key cache"
    )
    .expect("Failed to register key_cache_entries gauge")
});

pub(crate) static KEY_CACHE_HITS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "key_cache_hits_total",
        "Number of key cache lookups that hit a live entry"
    )
    .expect("Failed to register key_cache_hits_total counter")
});

pub(crate) static KEY_CACHE_MISSES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "key_cache_misses_total",
        "Number of key cache lookups that missed (absent or expired)"
    )
    .expect("Failed to register key_cache_misses_total counter")
});

pub(crate) static KEY_CACHE_EXPIRIES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "key_cache_expiries_total",
        "Number of cache entries removed because their TTL expired"
    )
    .expect("Failed to register key_cache_expiries_total counter")
});

pub(crate) static KEY_CACHE_EVICTIONS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "key_cache_evictions_total",
        "Number of cache entries evicted by the LRU capacity limit"
    )
    .expect("Failed to register key_cache_evictions_total counter")
});

pub(crate) static KEY_CACHE_LOOKUP_DURATION_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "key_cache_lookup_duration_seconds",
        "Key cache lookup latency, by result (hit/miss)",
        &["result"],
        MICROS_BUCKETS.to_vec()
    )
    .expect("Failed to register key_cache_lookup_duration_seconds histogram vec")
});

pub(crate) static KEY_CACHE_SWEEPS_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "key_cache_sweeps_total",
        "Number of background sweeper runs that purged expired entries"
    )
    .expect("Failed to register key_cache_sweeps_total counter")
});

// ---------------- key service (storage controller) ----------------

pub(crate) static KEY_SERVICE_REQUESTS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "key_service_requests_total",
        "Key-service (storage controller) requests, by tenant and result class",
        &["tenant", "result"]
    )
    .expect("Failed to register key_service_requests_total counter vec")
});

pub(crate) static KEY_SERVICE_MISSING_KEY_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "key_service_missing_key_total",
        "Requests that hit a tenant with no registered key (404)",
        &["tenant"]
    )
    .expect("Failed to register key_service_missing_key_total counter vec")
});

pub(crate) static KEY_SERVICE_REQUEST_DURATION_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "key_service_request_duration_seconds",
        "Key-service request latency, by tenant",
        &["tenant"],
        MICROS_BUCKETS.to_vec()
    )
    .expect("Failed to register key_service_request_duration_seconds histogram vec")
});

pub(crate) static KEY_SERVICE_LAST_SUCCESS_TIMESTAMP_SECONDS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "key_service_last_success_timestamp_seconds",
        "Unix timestamp of the last successful key-service request, by tenant",
        &["tenant"]
    )
    .expect("Failed to register key_service_last_success_timestamp_seconds gauge vec")
});

/// Last successful key-service request moment (for health last-ok).
static KEY_SERVICE_LAST_OK: Mutex<Option<Instant>> = Mutex::new(None);
/// Recent key-service request outcomes: (instant, ok).
static KEY_SERVICE_RECENT_OUTCOMES: Mutex<VecDeque<(Instant, bool)>> = Mutex::new(VecDeque::new());
/// Recent 404 (tenant with no registered key) instants.
static KEY_SERVICE_RECENT_MISSING: Mutex<VecDeque<Instant>> = Mutex::new(VecDeque::new());

/// Record one key-service request outcome (metrics + structured log).
pub(crate) fn record_key_service_request(
    tenant_hex: &str,
    ok: bool,
    error_class: Option<&'static str>,
    error_msg: Option<String>,
    latency: Duration,
) {
    let result = if ok { "ok" } else { error_class.unwrap_or("unknown") };
    KEY_SERVICE_REQUESTS_TOTAL
        .with_label_values(&[tenant_hex, result])
        .inc();
    if !ok && error_class == Some("not_found") {
        KEY_SERVICE_MISSING_KEY_TOTAL
            .with_label_values(&[tenant_hex])
            .inc();
    }
    KEY_SERVICE_REQUEST_DURATION_SECONDS
        .with_label_values(&[tenant_hex])
        .observe(latency.as_secs_f64());
    let latency_us = latency.as_micros() as u64;

    if ok {
        KEY_SERVICE_LAST_SUCCESS_TIMESTAMP_SECONDS
            .with_label_values(&[tenant_hex])
            .set(unix_now());
        KEY_SERVICE_LAST_OK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(Instant::now());
        tracing::debug!(
            event = "key_service.request",
            component = "key_service",
            tenant_id = %tenant_hex,
            result = "ok",
            latency_us,
            "key service request ok"
        );
    } else {
        tracing::warn!(
            event = "key_service.request",
            component = "key_service",
            tenant_id = %tenant_hex,
            result,
            error_msg = %error_msg.unwrap_or_default(),
            latency_us,
            "key service request failed"
        );
    }

    // Health rolling window
    {
        let mut q = KEY_SERVICE_RECENT_OUTCOMES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_RECENT_ENTRIES {
            q.pop_front();
        }
        q.push_back((Instant::now(), ok));
    }
    if !ok && error_class == Some("not_found") {
        push_recent(&KEY_SERVICE_RECENT_MISSING);
    }
}

/// Seconds since the last successful key-service request (None if never).
pub(crate) fn key_service_last_ok_age_secs() -> Option<u64> {
    let now = Instant::now();
    KEY_SERVICE_LAST_OK
        .lock()
        .ok()
        .and_then(|g| g.map(|t| now.duration_since(t).as_secs()))
}

/// Error rate in the recent window (0.0~1.0; 0 when no requests).
pub(crate) fn key_service_error_rate_5m() -> f64 {
    let mut q = KEY_SERVICE_RECENT_OUTCOMES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    prune_outcomes(&mut q);
    if q.is_empty() {
        return 0.0;
    }
    let total = q.len() as f64;
    let failed = q.iter().filter(|(_, ok)| !ok).count() as f64;
    failed / total
}

/// Number of 404s (tenant with no key) in the recent window.
pub(crate) fn key_service_missing_5m() -> u64 {
    let mut q = KEY_SERVICE_RECENT_MISSING
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    prune_instants(&mut q) as u64
}

// ---------------- 健康检查滚动窗口（P1） ----------------

/// 健康检查统计窗口（5 分钟）。
pub(crate) const RECENT_WINDOW: Duration = Duration::from_secs(300);

/// 滚动窗口最大条目数（key-service 请求只在缓存 miss 时发生，量级很低）。
const MAX_RECENT_ENTRIES: usize = 10_000;

fn push_recent(q: &Mutex<VecDeque<Instant>>) {
    let mut guard = q.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_RECENT_ENTRIES {
        guard.pop_front();
    }
    guard.push_back(Instant::now());
}

fn prune_outcomes(q: &mut VecDeque<(Instant, bool)>) -> usize {
    let cutoff = Instant::now() - RECENT_WINDOW;
    while q.front().is_some_and(|(t, _)| *t < cutoff) {
        q.pop_front();
    }
    q.len()
}

fn prune_instants(q: &mut VecDeque<Instant>) -> usize {
    let cutoff = Instant::now() - RECENT_WINDOW;
    while q.front().is_some_and(|t| *t < cutoff) {
        q.pop_front();
    }
    q.len()
}

/// 截断日志错误消息，避免刷屏时输出超大文本。
pub(crate) fn truncate_msg(s: &str) -> String {
    s.chars().take(200).collect()
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_drops_entries_outside_the_window() {
        // 窗口裁剪只看时间戳，用局部 VecDeque 即可，不触碰全局滚动窗口。
        let fresh = Instant::now();
        let old = fresh - RECENT_WINDOW - Duration::from_secs(1);

        let mut outcomes: VecDeque<(Instant, bool)> = VecDeque::new();
        outcomes.push_back((old, false));
        outcomes.push_back((old, true));
        outcomes.push_back((fresh, true));
        assert_eq!(
            prune_outcomes(&mut outcomes),
            1,
            "only the fresh entry stays"
        );
        assert_eq!(outcomes.front().map(|(t, _)| *t), Some(fresh));

        let mut instants: VecDeque<Instant> = VecDeque::new();
        instants.push_back(old);
        instants.push_back(old);
        instants.push_back(fresh);
        assert_eq!(prune_instants(&mut instants), 1, "only the fresh 404 stays");
        assert_eq!(instants.front(), Some(&fresh));
    }
}
