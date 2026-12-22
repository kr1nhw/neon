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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};
    use std::time::Duration;

    /// 健康聚合读取的是 crate 级全局指标（计数器 / 滚动窗口），驱动这些
    /// 全局状态的用例彼此之间不能交错执行。
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_tests() -> MutexGuard<'static, ()> {
        // 让 tracing 宏的字段表达式在测试里真正求值（见 test_support）。
        crate::test_support::install_tracing();
        TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    const TENANT: &str = "0123456789abcdef0123456789abcdef";

    fn record_ok(n: usize) {
        for _ in 0..n {
            crate::metrics::record_key_service_request(
                TENANT,
                true,
                None,
                None,
                Duration::from_micros(120),
            );
        }
    }

    fn record_err(n: usize, class: &'static str) {
        for _ in 0..n {
            crate::metrics::record_key_service_request(
                TENANT,
                false,
                Some(class),
                Some("test error".to_string()),
                Duration::from_micros(120),
            );
        }
    }

    fn checks(
        cache_status: &'static str,
        key_service_status: Option<&'static str>,
    ) -> HealthChecks {
        HealthChecks {
            cache: CacheHealth {
                status: cache_status,
                entries: 3,
                hit_rate: 0.75,
            },
            key_service: key_service_status.map(|status| KeyServiceHealth {
                status,
                last_ok_age_secs: Some(1),
                error_rate_5m: 0.0,
                missing_5m: 0,
            }),
        }
    }

    #[test]
    fn disabled_response_omits_checks_and_stamps_now() {
        let before = crate::metrics::unix_now() as u64;
        let health = EncryptionHealth::disabled();
        let after = crate::metrics::unix_now() as u64;

        assert_eq!(health.status, "disabled");
        assert!(health.checks.is_none());
        assert!(
            health.ts >= before && health.ts <= after,
            "ts {} outside [{before}, {after}]",
            health.ts
        );

        let json = serde_json::to_value(&health).unwrap();
        assert_eq!(json["status"], "disabled");
        assert_eq!(json["ts"], health.ts);
        // `checks` is skipped when absent, so monitoring clients see no
        // half-filled check block for a disabled subsystem.
        assert!(json.get("checks").is_none(), "unexpected checks: {json}");
    }

    #[test]
    fn check_structs_serialize_expected_fields() {
        let cache = CacheHealth {
            status: "degraded",
            entries: 42,
            hit_rate: 0.25,
        };
        let json = serde_json::to_value(&cache).unwrap();
        assert_eq!(json["status"], "degraded");
        assert_eq!(json["entries"], 42);
        assert!((json["hit_rate"].as_f64().unwrap() - 0.25).abs() < 1e-9);

        let without_last_ok = KeyServiceHealth {
            status: "degraded",
            last_ok_age_secs: None,
            error_rate_5m: 0.1,
            missing_5m: 2,
        };
        let json = serde_json::to_value(&without_last_ok).unwrap();
        // A key service that never succeeded serializes `last_ok_age_secs` as
        // `null` (the field is present, not omitted).
        assert!(
            json["last_ok_age_secs"].is_null(),
            "unexpected last_ok_age_secs: {json}"
        );
        assert_eq!(json["status"], "degraded");
        assert_eq!(json["missing_5m"], 2);
        assert!((json["error_rate_5m"].as_f64().unwrap() - 0.1).abs() < 1e-9);

        let with_last_ok = KeyServiceHealth {
            last_ok_age_secs: Some(7),
            ..without_last_ok
        };
        let json = serde_json::to_value(&with_last_ok).unwrap();
        assert_eq!(json["last_ok_age_secs"], 7);
    }

    #[test]
    fn worst_status_returns_highest_rank() {
        // 纯函数：不触碰全局指标，因此无需 TEST_LOCK。
        let cases = [
            ("ok", None, "ok"),
            ("ok", Some("ok"), "ok"),
            ("degraded", Some("ok"), "degraded"),
            ("ok", Some("degraded"), "degraded"),
            ("degraded", Some("degraded"), "degraded"),
            ("ok", Some("failed"), "failed"),
            ("failed", Some("ok"), "failed"),
            ("degraded", Some("failed"), "failed"),
            // 未知状态按最低等级（1）参与比较。
            ("unknown", None, "ok"),
            ("unknown", Some("unknown"), "ok"),
            ("unknown", Some("degraded"), "degraded"),
        ];
        for (cache_status, key_service_status, expected) in cases {
            let checks = checks(cache_status, key_service_status);
            assert_eq!(
                worst_status(&checks),
                expected,
                "cache={cache_status} key_service={key_service_status:?}"
            );
        }
    }

    #[test]
    fn compute_key_service_report_is_self_consistent() {
        let _guard = lock_tests();
        let before = crate::metrics::unix_now() as u64;
        let health = compute_key_service();
        let after = crate::metrics::unix_now() as u64;

        assert!(
            health.ts >= before && health.ts <= after,
            "ts {} outside [{before}, {after}]",
            health.ts
        );
        let checks = health.checks.as_ref().expect("key-service checks present");
        assert!(
            checks.key_service.is_some(),
            "key-service check must be reported"
        );
        // 聚合状态必须等于各项状态的最坏值，避免两条独立计算路径漂移。
        assert_eq!(health.status, worst_status(checks));
        assert!(
            ["ok", "degraded", "failed"].contains(&health.status),
            "unexpected status {}",
            health.status
        );

        let cache = &checks.cache;
        assert!(
            (0.0..=1.0).contains(&cache.hit_rate),
            "hit_rate {} out of range",
            cache.hit_rate
        );
        assert!(["ok", "degraded"].contains(&cache.status));
        let ks = checks.key_service.as_ref().unwrap();
        assert!(
            (0.0..=1.0).contains(&ks.error_rate_5m),
            "error_rate_5m {} out of range",
            ks.error_rate_5m
        );
        assert!(["ok", "degraded", "failed"].contains(&ks.status));

        let json = serde_json::to_value(&health).unwrap();
        assert!(json["checks"]["cache"]["entries"].is_u64(), "{json}");
        assert!(
            json["checks"]["key_service"]["missing_5m"].is_u64(),
            "{json}"
        );
    }

    #[test]
    fn cache_health_degrades_when_misses_dominate() {
        let _guard = lock_tests();
        // 计数器只增不减：补足到「miss 远多于 hit」即可稳定得到低命中率。
        let hits = crate::metrics::KEY_CACHE_HITS_TOTAL.get();
        crate::metrics::KEY_CACHE_MISSES_TOTAL.inc_by(hits + 1_000_000);

        crate::metrics::KEY_CACHE_ENTRIES.set(5);
        let health = cache_health();
        // gauge 与其他 crate 用例共享，允许并发写入落在读取窗口内。
        let observed = crate::metrics::KEY_CACHE_ENTRIES.get().max(0) as u64;
        assert!(
            health.entries == 5 || health.entries == observed,
            "entries {} (set 5, gauge {observed})",
            health.entries
        );
        assert!(
            health.hit_rate < 0.5,
            "hit_rate {} should be below 0.5",
            health.hit_rate
        );
        assert_eq!(health.status, "degraded");
    }

    #[test]
    fn cache_health_ok_when_hits_dominate() {
        let _guard = lock_tests();
        // 让 hit 数超过当前累计 miss 数，命中率必然 > 0.5。
        let misses = crate::metrics::KEY_CACHE_MISSES_TOTAL.get();
        crate::metrics::KEY_CACHE_HITS_TOTAL.inc_by(misses + 1_000_000);

        let health = cache_health();
        assert!(
            health.hit_rate > 0.5,
            "hit_rate {} should be above 0.5",
            health.hit_rate
        );
        assert_eq!(health.status, "ok");
    }

    #[test]
    fn key_service_fails_when_error_rate_exceeds_half() {
        let _guard = lock_tests();
        // 窗口上限为 MAX_RECENT_ENTRIES(=10_000)，写满后旧结果（含其他用例
        // 记录的成功请求）会被挤出去，错误率即可确定性地接近 1.0。
        record_err(10_000, "client");

        let health = key_service_health();
        assert!(
            health.error_rate_5m > 0.5,
            "error_rate_5m {} should be above 0.5",
            health.error_rate_5m
        );
        assert_eq!(health.status, "failed");
    }

    #[test]
    fn key_service_degrades_on_recent_missing_key() {
        let _guard = lock_tests();
        // 先用成功请求填满窗口，把此前用例写入的失败结果挤掉，再记录一次
        // 404（tenant 无密钥）：错误率仍然很低，但缺少密钥即视为 degraded。
        record_ok(10_000);
        record_err(1, "not_found");

        let health = key_service_health();
        assert!(
            health.error_rate_5m <= 0.5,
            "error_rate_5m {} should stay low",
            health.error_rate_5m
        );
        assert!(
            health.missing_5m >= 1,
            "expected at least one missing-key entry"
        );
        assert_eq!(health.status, "degraded");
        assert!(
            health
                .last_ok_age_secs
                .is_some_and(|age| age <= LAST_OK_DEGRADED_THRESHOLD_SECS),
            "last_ok_age_secs {:?} should be fresh",
            health.last_ok_age_secs
        );
    }

    #[test]
    fn recent_missing_window_is_capped() {
        let _guard = lock_tests();
        // 缺钥窗口与结果窗口共用 MAX_RECENT_ENTRIES 上限:写满后最旧的记录被
        // 丢弃,窗口长度不会随请求量无限增长。
        record_err(10_001, "not_found");

        assert_eq!(
            crate::metrics::key_service_missing_5m(),
            10_000,
            "missing-key window must be capped at MAX_RECENT_ENTRIES"
        );
        let health = key_service_health();
        assert_eq!(health.missing_5m, 10_000);
        assert!(health.error_rate_5m > 0.5, "{:?}", health.error_rate_5m);
        assert_eq!(health.status, "failed");
    }
}
