//! 加密子系统健康聚合（P1）。
//!
//! 供 pageserver / safekeeper 的 `/v1/health` 使用：基于 neon-kms 指标静态与
//! 进程内 5 分钟滚动窗口计算密钥缓存 / key-service 状态（判定规则见
//! ops-monitoring.md §6）。
//!
//! M6 起节点不直连 KMS：KMS / key DB 检查分支已随直连 KMS 线移除，
//! 健康状态由 storage-controller 拉取结果（last-ok 窗口、错误率、
//! 404 "tenant 无密钥" 计数）与本地缓存命中率派生。

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct EncryptionHealth {
    /// "ok" | "degraded" | "failed" | "disabled"（未启用加密）。
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checks: Option<HealthChecks>,
    pub ts: u64,
}

impl EncryptionHealth {
    /// 加密子系统未启用时的响应（无检查项）。
    pub fn disabled() -> Self {
        Self {
            status: "disabled",
            checks: None,
            ts: crate::metrics::unix_now() as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthChecks {
    pub cache: CacheHealth,
    pub key_service: Option<KeyServiceHealth>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheHealth {
    pub status: &'static str,
    pub entries: u64,
    pub hit_rate: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyServiceHealth {
    pub status: &'static str,
    pub last_ok_age_secs: Option<u64>,
    pub error_rate_5m: f64,
    pub missing_5m: u64,
}

/// last-ok 判定阈值：key-service 无成功记录超过该秒数视为 degraded。
const LAST_OK_DEGRADED_THRESHOLD_SECS: u64 = 300;

/// Key-service mode health: no direct KMS/key DB checks; the encryption health
/// is derived from storage-controller fetch outcomes (last-ok window, error
/// rate, and 404 "tenant has no key" count) plus local cache hit rate.
pub fn compute_key_service() -> EncryptionHealth {
    let checks = HealthChecks {
        cache: cache_health(),
        key_service: Some(key_service_health()),
    };
    let status = worst_status(&checks);
    EncryptionHealth {
        status,
        checks: Some(checks),
        ts: crate::metrics::unix_now() as u64,
    }
}

fn cache_health() -> CacheHealth {
    let entries = crate::metrics::KEY_CACHE_ENTRIES.get().max(0) as u64;
    let hits = crate::metrics::KEY_CACHE_HITS_TOTAL.get();
    let misses = crate::metrics::KEY_CACHE_MISSES_TOTAL.get();
    let total = hits + misses;
    let hit_rate = if total > 0 {
        hits as f64 / total as f64
    } else {
        1.0
    };
    let status = if total > 0 && hit_rate < 0.5 {
        "degraded"
    } else {
        "ok"
    };
    CacheHealth {
        status,
        entries,
        hit_rate,
    }
}

fn key_service_health() -> KeyServiceHealth {
    let last_ok_age_secs = crate::metrics::key_service_last_ok_age_secs();
    let error_rate_5m = crate::metrics::key_service_error_rate_5m();
    let missing_5m = crate::metrics::key_service_missing_5m();
    let status = if error_rate_5m > 0.5 {
        "failed"
    } else if last_ok_age_secs.map_or(true, |age| age > LAST_OK_DEGRADED_THRESHOLD_SECS)
        || missing_5m > 0
    {
        "degraded"
    } else {
        "ok"
    };
    KeyServiceHealth {
        status,
        last_ok_age_secs,
        error_rate_5m,
        missing_5m,
    }
}

fn worst_status(checks: &HealthChecks) -> &'static str {
    let rank = |s: &str| match s {
        "failed" => 3,
        "degraded" => 2,
        _ => 1,
    };
    let key_service_status = checks
        .key_service
        .as_ref()
        .map(|k| k.status)
        .unwrap_or("ok");
    let worst = [checks.cache.status, key_service_status]
        .into_iter()
        .map(rank)
        .max()
        .unwrap_or(1);
    match worst {
        3 => "failed",
        2 => "degraded",
        _ => "ok",
    }
}
