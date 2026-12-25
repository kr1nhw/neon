//! 闸门 1/2 运行参数热调（C2）、分闸门短路（C3）与 console 阈值热调（C7）的建连/判定链路用例。
//!
//! 驱动的是生产同一批函数：
//! - 热调生效链路用 `AdmissionRuntime::with_runtime_reader_for_test` + `start_background` 起的
//!   同一个 1s 循环（内存读取替身注入快照），删掉 `refresh_runtime_snapshot` 调用或改错键名即红；
//! - 判定语义用 `apply_runtime_snapshot_for_test` 落生产同一份解析/生效函数，再调准入判定。
//!
//! 覆盖：快照覆盖进程参数、非法值回退、读失败 fail-closed 回退、坏值告警沿触发、scope1 放行、
//! scope2 放大但不放通、短路 gauge 变化、console 阈值热调改判定。

use std::sync::Arc;
use std::time::Duration;

use crate::admission::AdmissionConfig;
use crate::admission::runtime::AdmissionRuntime;
use crate::admission::runtime_snapshot::{ADMISSION_RUNTIME_KEY, RuntimeSnapshotReader};
use crate::config::PublicAccessConfig;
use crate::context::RequestContext;
use crate::pglb::handshake::HandshakeError;
use crate::pglb::{ClientRequestError, admit_and_handshake};
use crate::proxy::handshake_guard::{HandshakeBudgetError, HandshakeStage};

use super::{admission_config, short_circuit_gauge_lock, test_ip};

/// 运行参数快照读取端口的内存替身：记录收到的键，并按当前设定返回结果。
struct FakeRuntimeReader {
    keys: std::sync::Mutex<Vec<String>>,
    response: std::sync::Mutex<Result<Option<String>, ()>>,
}

impl FakeRuntimeReader {
    fn new(response: Result<Option<String>, ()>) -> Self {
        Self {
            keys: std::sync::Mutex::new(Vec::new()),
            response: std::sync::Mutex::new(response),
        }
    }

    fn set(&self, response: Result<Option<String>, ()>) {
        *self.response.lock().expect("fake runtime reader state") = response;
    }

    fn recorded_keys(&self) -> Vec<String> {
        self.keys
            .lock()
            .expect("fake runtime reader key log")
            .clone()
    }
}

#[async_trait::async_trait]
impl RuntimeSnapshotReader for FakeRuntimeReader {
    async fn get_runtime(&self, key: &str) -> Result<Option<String>, ()> {
        self.keys
            .lock()
            .expect("fake runtime reader key log")
            .push(key.to_owned());
        self.response
            .lock()
            .expect("fake runtime reader state")
            .clone()
    }
}

/// 在生产 1s 轮询上做有界推进：每次推进一个周期并让出执行权，直到 `done` 成立。
async fn advance_ticks_until(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..32 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        if done() {
            return true;
        }
    }
    false
}

/// 快照里某条序列的值（按行首前缀匹配，取行尾数值）。
fn metric_value(text: &str, prefix: &str) -> f64 {
    text.lines()
        .find(|line| line.starts_with(prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// 短路 gauge 当前值（进程级单例；调用方须持 [`short_circuit_gauge_lock`]）。
fn scope_gauge(scope: &str) -> i64 {
    let prefix = format!("admission_short_circuit_enabled{{scopes=\"{scope}\"}}");
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse().ok())
        .unwrap_or(0)
}

/// 准入阶段 1 短路 gauge 当前值（调用方须持 [`short_circuit_gauge_lock`]）。
fn scope1_gauge() -> i64 {
    scope_gauge("1")
}

/// 准入阶段 2 短路 gauge 当前值（调用方须持 [`short_circuit_gauge_lock`]）。
fn scope2_gauge() -> i64 {
    scope_gauge("2")
}

/// 已打出的事件条数（`tracing_test` 每条断言只给到捕获到的日志行）。
fn event_count(lines: &[&str], needle: &str) -> usize {
    lines.iter().filter(|line| line.contains(needle)).count()
}

/// 运行参数变化行：按事件名 `event = "admission_runtime_tuning"` 过滤，与同文件其余事件同一口径。
///
/// 只按消息文本过滤时事件改名不会红；事件名是这份断言的一部分。
fn tuning_changes<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    const TUNING_EVENT: &str = "event=\"admission_runtime_tuning\"";
    lines
        .iter()
        .copied()
        .filter(|line| line.contains(TUNING_EVENT))
        .collect()
}

fn default_runtime() -> Arc<AdmissionRuntime> {
    Arc::new(AdmissionRuntime::new(
        AdmissionConfig::from(&PublicAccessConfig::default()),
        None,
    ))
}

/// 用例 1：快照值覆盖进程参数（抽样 per_ip_limit / tls_timeout_ms / max_startup_bytes /
/// console 阈值四个字段），走生产 1s 轮询链路。
#[tokio::test(start_paused = true)]
async fn snapshot_overrides_process_parameters_via_the_polling_loop() {
    let _guard = short_circuit_gauge_lock().await;
    let json = r#"{
        "per_ip_limit": 7,
        "tls_timeout_ms": 20000,
        "max_startup_bytes": 2048,
        "console_per_ip_failures_per_min": 99
    }"#;
    let reader = Arc::new(FakeRuntimeReader::new(Ok(Some(json.to_owned()))));
    let port: Arc<dyn RuntimeSnapshotReader> =
        Arc::clone(&reader) as Arc<dyn RuntimeSnapshotReader>;
    let rt = Arc::new(AdmissionRuntime::with_runtime_reader_for_test(
        AdmissionConfig::from(&PublicAccessConfig::default()),
        port,
    ));

    let handles = rt.start_background();
    assert!(
        advance_ticks_until(|| rt.unauth_limit() == 7).await,
        "the production 1s loop must apply the snapshot per_ip_limit"
    );

    // 键名是链路的一部分：轮询必须读文档里那个键。
    let keys = reader.recorded_keys();
    assert!(
        !keys.is_empty(),
        "the loop must have polled the runtime key"
    );
    assert!(
        keys.iter().all(|key| key == ADMISSION_RUNTIME_KEY),
        "every poll must read the documented runtime key: {keys:?}"
    );

    let budget = rt.handshake_budget();
    assert_eq!(budget.tls_timeout, Duration::from_secs(20));
    assert_eq!(budget.max_startup_bytes, 2048);
    assert_eq!(rt.console_limit_for_test(), 99);
    // 未覆盖的字段保持进程默认（startup 5s、auth 10s、max_auth_bytes 10240）。
    assert_eq!(budget.startup_timeout, Duration::from_secs(5));
    assert_eq!(budget.auth_timeout, Duration::from_secs(10));
    assert_eq!(budget.max_auth_bytes, 10 * 1024);

    for handle in &handles {
        handle.abort();
    }
}

/// 用例 2：快照非法值（越界 / 空 / 类型错）回退进程参数并打 WARN；整体非法时两个短路开关
/// 也必须按 fail-closed 撤销（数值与放通/放大一起回退，不能保留旧的短路状态）。
#[tokio::test]
#[tracing_test::traced_test]
async fn invalid_snapshot_values_fall_back_to_process_defaults() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();

    // 越界（per_ip_limit=0、tls 超时低于下界）、类型错（字符串/布尔）、空值。
    let json = r#"{
        "per_ip_limit": 0,
        "tls_timeout_ms": 5,
        "startup_timeout_ms": "fast",
        "max_startup_bytes": true,
        "max_auth_bytes": null,
        "console_per_ip_failures_per_min": 1001
    }"#;
    rt.apply_runtime_snapshot_for_test(Some(json));

    let budget = rt.handshake_budget();
    assert_eq!(rt.unauth_limit(), 50, "per_ip_limit=0 must fall back");
    assert_eq!(budget.tls_timeout, Duration::from_secs(10));
    assert_eq!(budget.startup_timeout, Duration::from_secs(5));
    assert_eq!(budget.max_startup_bytes, 10 * 1024);
    assert_eq!(budget.max_auth_bytes, 10 * 1024);
    assert_eq!(rt.console_limit_for_test(), 30);
    assert!(
        logs_contain("admission_runtime_snapshot_clamped"),
        "an out-of-range or wrong-type snapshot field must log a WARN"
    );

    // 非 JSON 对象（空串 / 坏 JSON / 数组）：先落一份非默认生效值（两个短路开关都置位），
    // 再输入 malformed，逐项断言真的回到进程默认——数值回退与短路撤销都要断言：把 malformed
    // 处理改成 no-op（保留旧值/旧短路）时这些断言必红。
    for malformed in ["", "not-json", "[1,2,3]"] {
        rt.apply_runtime_snapshot_for_test(Some(
            r#"{"per_ip_limit": 7, "tls_timeout_ms": 20000, "console_per_ip_failures_per_min": 99,
                "unauth_limit_short_circuit": true, "handshake_budget_short_circuit": true}"#,
        ));
        assert_eq!(
            rt.unauth_limit(),
            7,
            "precondition: the non-default snapshot must take effect"
        );
        assert_eq!(
            rt.handshake_budget().tls_timeout,
            Duration::from_secs(60),
            "precondition: the snapshot value takes effect (scope 2 amplifies 20s to the 60s cap)"
        );
        assert_eq!(rt.console_limit_for_test(), 99);
        assert_eq!(
            scope1_gauge(),
            1,
            "precondition: scope 1 must be short-circuited"
        );
        assert_eq!(
            scope2_gauge(),
            1,
            "precondition: scope 2 must be short-circuited"
        );

        rt.apply_runtime_snapshot_for_test(Some(malformed));
        // 先断言短路撤销：malformed 时两个开关与预算放大都必须回到关闭/不放大。
        assert_eq!(
            scope1_gauge(),
            0,
            "malformed {malformed:?} must revoke the scope 1 short circuit (fail-closed)"
        );
        assert_eq!(
            scope2_gauge(),
            0,
            "malformed {malformed:?} must revoke the scope 2 short circuit (fail-closed)"
        );
        assert_eq!(
            rt.handshake_budget().startup_timeout,
            Duration::from_secs(5),
            "malformed {malformed:?} must cancel the scope 2 budget amplification"
        );
        assert_eq!(
            rt.unauth_limit(),
            50,
            "malformed {malformed:?} must fall back to the process default"
        );
        assert_eq!(
            rt.handshake_budget().tls_timeout,
            Duration::from_secs(10),
            "malformed {malformed:?} must fall back to the process default"
        );
        assert_eq!(
            rt.console_limit_for_test(),
            30,
            "malformed {malformed:?} must fall back to the process default"
        );
    }
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_malformed"),
            3,
            "each malformed snapshot must warn once under its own event: {lines:?}"
        );
        assert_eq!(
            event_count(lines, "reason=\"malformed\""),
            3,
            "the malformed event must carry reason=\"malformed\": {lines:?}"
        );
        Ok(())
    });
}

/// 用例 2b：快照坏值的 WARN 沿触发——同一坏值重复刷新只打一条，值变化或恢复后再坏重新打。
///
/// 快照每 1s 解析一次，坏值恒定存在时逐 tick 重复告警会淹没真正的生效值变化日志；这里按
/// 「同一坏值只一条、值变化再一条」钉住 [`crate::admission::snapshot_warn`] 的去重口径。
#[tokio::test]
#[tracing_test::traced_test]
async fn invalid_snapshot_warnings_fire_on_change_only() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();
    let out_of_range = r#"{"per_ip_limit": 0}"#;

    // 同一份坏快照连续刷新三次：只打一条 WARN。
    for _ in 0..3 {
        rt.apply_runtime_snapshot_for_test(Some(out_of_range));
    }
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            1,
            "an unchanged bad value must warn exactly once: {lines:?}"
        );
        Ok(())
    });

    // 同一字段换了坏值：重新打一条。
    let changed_bad = r#"{"per_ip_limit": 1001}"#;
    for _ in 0..2 {
        rt.apply_runtime_snapshot_for_test(Some(changed_bad));
    }
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            2,
            "a changed bad value must warn again: {lines:?}"
        );
        Ok(())
    });

    // 字段恢复合法后再次变坏，且坏值与上次完全相同：必须重新打一条。用同一坏值才能钉住「恢复
    // 清记忆」——删掉 field_recovered 时 mark_field 命中旧值，这条断言变红。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 7}"#));
    assert_eq!(rt.unauth_limit(), 7);
    rt.apply_runtime_snapshot_for_test(Some(changed_bad));
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            3,
            "the same bad value after a recovery must warn again: {lines:?}"
        );
        Ok(())
    });

    // 整体非法按原文去重：同一份原文重复刷新只一条；中间恢复为合法 JSON 对象后，同一份坏原文
    // 再次出现必须重新告警（删掉 object_recovered 时 malformed 计数停在 1）。整体非法是独立事件，
    // 不混进单字段越界的 clamped 计数。
    for _ in 0..2 {
        rt.apply_runtime_snapshot_for_test(Some("not-json"));
    }
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 7}"#));
    rt.apply_runtime_snapshot_for_test(Some("not-json"));
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_malformed"),
            2,
            "malformed snapshots are deduplicated by raw text, not across a recovery: {lines:?}"
        );
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            3,
            "malformed snapshots must not be counted as single-field clamps: {lines:?}"
        );
        Ok(())
    });
}

/// 用例 3：快照读取失败 fail-closed——连续失败达到滞回阈值的那个周期，覆盖值与放通一起回到进程
/// 参数，读取持续失败期间不能维持上次成功读取置上的闸门 1 放通；单次/两次抖动不翻转（用例 3b）。
#[tokio::test(start_paused = true)]
async fn snapshot_read_failure_falls_back_to_process_parameters() {
    let _guard = short_circuit_gauge_lock().await;
    let override_json =
        r#"{"per_ip_limit": 7, "tls_timeout_ms": 20000, "unauth_limit_short_circuit": true}"#;
    let reader = Arc::new(FakeRuntimeReader::new(Ok(Some(override_json.to_owned()))));
    let port: Arc<dyn RuntimeSnapshotReader> =
        Arc::clone(&reader) as Arc<dyn RuntimeSnapshotReader>;
    let rt = Arc::new(AdmissionRuntime::with_runtime_reader_for_test(
        AdmissionConfig::from(&PublicAccessConfig::default()),
        port,
    ));

    let handles = rt.start_background();
    assert!(
        advance_ticks_until(|| rt.unauth_limit() == 7).await,
        "the snapshot must take effect before the read failure is injected"
    );
    assert_eq!(rt.handshake_budget().tls_timeout, Duration::from_secs(20));
    assert_eq!(scope1_gauge(), 1, "the snapshot must enable scope 1");

    // 键被收回（Ok(None)）：覆盖值与短路一起撤销（既有语义不变）。
    reader.set(Ok(None));
    assert!(
        advance_ticks_until(|| rt.unauth_limit() == 50).await,
        "a removed runtime key must restore the process default"
    );
    assert_eq!(scope1_gauge(), 0, "removing the key must revoke scope 1");

    // 快照再次生效后读失败：连续失败达到阈值后回到进程参数，不能「保持当前生效值」。
    reader.set(Ok(Some(override_json.to_owned())));
    assert!(
        advance_ticks_until(|| rt.unauth_limit() == 7).await,
        "the snapshot must take effect again before the read failure"
    );
    assert_eq!(scope1_gauge(), 1);
    reader.set(Err(()));
    assert!(
        advance_ticks_until(|| rt.unauth_limit() == 50).await,
        "consecutive failed snapshot reads must fall back to the process default (fail-closed)"
    );
    assert_eq!(
        rt.handshake_budget().tls_timeout,
        Duration::from_secs(10),
        "a failed read must cancel the snapshot overrides"
    );
    assert_eq!(
        scope1_gauge(),
        0,
        "a failed read must revoke the scope 1 short circuit (fail-closed)"
    );

    for handle in &handles {
        handle.abort();
    }
}

/// 用例 3b：读失败滞回——抖动 1—2 次不改变生效值（数值与放通状态都不逐 tick 翻转），连续
/// [`crate::admission::runtime_snapshot::READ_FAILURE_FALLBACK_THRESHOLD`] 次失败才整体回落，
/// 恢复一次成功读取即回到快照值；进入/退出回落两个沿各打一条日志。
#[tokio::test]
#[tracing_test::traced_test]
async fn snapshot_read_failure_needs_consecutive_failures() {
    let _guard = short_circuit_gauge_lock().await;
    let override_json =
        r#"{"per_ip_limit": 7, "tls_timeout_ms": 20000, "unauth_limit_short_circuit": true}"#;
    let rt = default_runtime();
    rt.apply_runtime_snapshot_for_test(Some(override_json));
    assert_eq!(rt.unauth_limit(), 7);
    assert_eq!(rt.handshake_budget().tls_timeout, Duration::from_secs(20));
    assert_eq!(scope1_gauge(), 1);

    // 抖动 1 次：生效值与放通状态都不动。
    rt.apply_runtime_read_failure_for_test();
    assert_eq!(
        rt.unauth_limit(),
        7,
        "one failed read must not flip the effective value"
    );
    assert_eq!(rt.handshake_budget().tls_timeout, Duration::from_secs(20));
    assert_eq!(
        scope1_gauge(),
        1,
        "one failed read must not flip the short circuit"
    );

    // 成功读取清零计数：再连续失败两次仍不回落（阈值从零重计）。
    rt.apply_runtime_snapshot_for_test(Some(override_json));
    rt.apply_runtime_read_failure_for_test();
    rt.apply_runtime_read_failure_for_test();
    assert_eq!(
        rt.unauth_limit(),
        7,
        "two consecutive failed reads must still be tolerated"
    );
    assert_eq!(rt.handshake_budget().tls_timeout, Duration::from_secs(20));
    assert_eq!(scope1_gauge(), 1);

    // 第三次连续失败：整体回落到进程参数并撤销放通。
    rt.apply_runtime_read_failure_for_test();
    assert_eq!(
        rt.unauth_limit(),
        50,
        "the third consecutive failed read must fall back"
    );
    assert_eq!(rt.handshake_budget().tls_timeout, Duration::from_secs(10));
    assert_eq!(
        scope1_gauge(),
        0,
        "the fallback must revoke the scope 1 short circuit (fail-closed)"
    );

    // 回落期间继续失败：生效值保持回落态，不重复打日志。
    rt.apply_runtime_read_failure_for_test();
    rt.apply_runtime_read_failure_for_test();
    assert_eq!(rt.unauth_limit(), 50);

    // 恢复一次成功读取：清零计数并回到快照值。
    rt.apply_runtime_snapshot_for_test(Some(override_json));
    assert_eq!(
        rt.unauth_limit(),
        7,
        "one successful read must leave the fallback"
    );
    assert_eq!(scope1_gauge(), 1);

    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_read_failed"),
            1,
            "exactly one log on entering the fallback, under its own event: {lines:?}"
        );
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_read_recovered"),
            1,
            "exactly one log on leaving the fallback, under its own event: {lines:?}"
        );
        assert_eq!(
            event_count(lines, "consecutive_failures=3"),
            1,
            "the fallback log must carry the reached failure count: {lines:?}"
        );
        // 两个沿各带自己的 reason：读失败/恢复不是参数值变化，不与字段变化事件混用。
        assert_eq!(event_count(lines, "reason=\"read_failed\""), 1, "{lines:?}");
        assert_eq!(
            event_count(lines, "reason=\"read_recovered\""),
            1,
            "{lines:?}"
        );
        // 读失败回落写入的是进程默认：回落触发的值变化日志来源必须是 process_default。
        let fallback_changes: Vec<&str> = tuning_changes(lines)
            .into_iter()
            .filter(|line| line.contains("source=\"process_default\""))
            .collect();
        assert!(
            fallback_changes
                .iter()
                .any(|line| line.contains("key=\"per_ip_limit\"") && line.contains("new=50")),
            "the read-failure fallback must be sourced from the process defaults: {lines:?}"
        );
        Ok(())
    });

    // 进程级 gauge 是单例：收尾归零，避免污染其它用例。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"unauth_limit_short_circuit": false}"#));
}

/// 用例 2b：告警记忆随快照状态清理——坏值 → 键被收回 → 同一坏值、坏值 → 整体非法 → 同一坏值，
/// 都必须再次告警。不清字段级记忆时 `mark_field` 命中旧值，这两次会静默。
#[tokio::test]
#[tracing_test::traced_test]
async fn warning_memory_is_cleared_by_key_removal_and_malformed_snapshots() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();
    let bad_limit = r#"{"per_ip_limit": 1001}"#;

    // 坏值 → 键被收回 → 同一坏值。
    rt.apply_runtime_snapshot_for_test(Some(bad_limit));
    rt.apply_runtime_snapshot_for_test(None);
    rt.apply_runtime_snapshot_for_test(Some(bad_limit));
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            2,
            "key removal must clear the field memory: {lines:?}"
        );
        Ok(())
    });

    // 坏值 → 整体非法 → 同一坏值。
    let bad_tls = r#"{"tls_timeout_ms": 5}"#;
    rt.apply_runtime_snapshot_for_test(Some(bad_tls));
    rt.apply_runtime_snapshot_for_test(Some("not-json"));
    rt.apply_runtime_snapshot_for_test(Some(bad_tls));
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_malformed"),
            1,
            "{lines:?}"
        );
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            4,
            "a malformed snapshot must clear the field memory: {lines:?}"
        );
        Ok(())
    });
}

/// 用例 2c：变更日志的来源由写入分支决定——合法快照显式写入等于进程默认的值，来源必须记成
/// `redis_snapshot`；键被收回走兜底分支，同一数值的来源记成 `process_default`。
#[tokio::test]
#[tracing_test::traced_test]
async fn explicit_default_snapshot_value_is_sourced_from_the_snapshot() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();

    // per_ip_limit 进程默认 50：先改到 7，再由合法快照显式写回 50（值等于默认，来源仍是快照）。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 7}"#));
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 50}"#));
    assert_eq!(rt.unauth_limit(), 50);

    // 再改到 7 后收回键：同一数值 50 由兜底分支写入，来源是 process_default。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 7}"#));
    rt.apply_runtime_snapshot_for_test(None);
    assert_eq!(rt.unauth_limit(), 50);

    logs_assert(|lines: &[&str]| {
        let changes = tuning_changes(lines);
        assert_eq!(changes.len(), 4, "four value changes: {lines:?}");
        assert!(
            changes[1].contains("new=50") && changes[1].contains("source=\"redis_snapshot\""),
            "a snapshot explicitly writing the default value is still sourced from redis: {}",
            changes[1]
        );
        assert!(
            changes[3].contains("new=50") && changes[3].contains("source=\"process_default\""),
            "a value restored by the removed-key branch is sourced from the process defaults: {}",
            changes[3]
        );
        Ok(())
    });
}

/// 用例 2d：来源逐字段判定——同一字段由合法快照写入记 `redis_snapshot`，字段缺省/越界与整体
/// 非法拿到的进程默认值记 `process_default`。
///
/// 序列对齐检视意见：快照从 `{"per_ip_limit":7}` 改成 `{}` 时生效值回到 50，来源必须是
/// `process_default`；一律记 `redis_snapshot` 会让运维按 source 判断「快照是否生效」得到相反结论。
#[tokio::test]
#[tracing_test::traced_test]
async fn snapshot_source_is_decided_per_field() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();

    // ① 合法快照写入 7：50 → 7，来源快照。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 7}"#));
    assert_eq!(rt.unauth_limit(), 7);

    // ② 字段缺省（`{}`）：7 → 50，值来自进程默认，来源必须记 process_default。
    rt.apply_runtime_snapshot_for_test(Some(r#"{}"#));
    assert_eq!(rt.unauth_limit(), 50);

    // ③ 合法快照写入 8：50 → 8，来源快照。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 8}"#));
    assert_eq!(rt.unauth_limit(), 8);

    // ④ 越界（0 低于下界）：8 → 50，值来自进程默认，来源 process_default。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 0}"#));
    assert_eq!(rt.unauth_limit(), 50);

    // ⑤ 再次合法写入 9：50 → 9，来源快照。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 9}"#));
    assert_eq!(rt.unauth_limit(), 9);

    // ⑥ 整体非法：9 → 50，全参数回退进程默认，来源 process_default。
    rt.apply_runtime_snapshot_for_test(Some("not-json"));
    assert_eq!(rt.unauth_limit(), 50);

    logs_assert(|lines: &[&str]| {
        let changes = tuning_changes(lines);
        assert_eq!(
            changes.len(),
            6,
            "one change log per per_ip_limit transition: {lines:?}"
        );
        let expected = [
            ("new=7", "redis_snapshot"),
            ("new=50", "process_default"),
            ("new=8", "redis_snapshot"),
            ("new=50", "process_default"),
            ("new=9", "redis_snapshot"),
            ("new=50", "process_default"),
        ];
        for (index, (value, source)) in expected.iter().enumerate() {
            assert!(
                changes[index].contains(value)
                    && changes[index].contains(&format!("source=\"{source}\"")),
                "change #{index} must be {value} sourced from {source}: {}",
                changes[index]
            );
        }
        // 事件名与字段集分开：越界走 clamped，整体非法走 malformed。
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            1,
            "{lines:?}"
        );
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_malformed"),
            1,
            "{lines:?}"
        );
        Ok(())
    });
}

/// 用例 2e：同一次刷新内两个字段同时变化、来源各不相同——合法字段记 `redis_snapshot`，越界字段
/// 回退进程默认记 `process_default`，两条 tuning 行各带自己的来源。
///
/// 用例 2d 的六段序列每次刷新只有一个字段变化，其余字段缺省且等于进程默认（`old == new` 不落
/// tuning 行），把来源改成「整轮刷新单一来源」（任一字段合法即全记 `redis_snapshot`）仍会全绿。
/// 这里让同一个 tick 内的 `per_ip_limit`（合法）与 `tls_timeout_ms`（越界）同时变化，两条日志
/// 的来源必须分开判定。
///
/// 第一段先落非默认的 tls 值：越界回退的目标值等于当前值时 `store_*` 新旧相等不落行，
/// `process_default` 那条就打不出来。
#[tokio::test]
#[tracing_test::traced_test]
async fn snapshot_source_is_decided_per_field_within_one_refresh() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();

    // ① 先落非默认的合法值：tls 默认 10s → 20s，来源快照。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"tls_timeout_ms": 20000}"#));
    assert_eq!(
        rt.handshake_budget().tls_timeout,
        Duration::from_secs(20),
        "precondition: the non-default snapshot value must take effect"
    );

    // ② 同一 tick 内两字段同时变化：per_ip_limit 50 → 11（合法），tls 20s → 5ms（越界，回退默认 10s）。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"per_ip_limit": 11, "tls_timeout_ms": 5}"#));
    assert_eq!(rt.unauth_limit(), 11);
    assert_eq!(
        rt.handshake_budget().tls_timeout,
        Duration::from_secs(10),
        "the out-of-range tls value must fall back to the process default"
    );

    logs_assert(|lines: &[&str]| {
        let changes = tuning_changes(lines);
        assert_eq!(
            changes.len(),
            3,
            "one change in the first refresh and two in the second: {lines:?}"
        );
        assert!(
            changes[0].contains("key=\"tls_timeout_ms\"")
                && changes[0].contains("old=10000")
                && changes[0].contains("new=20000")
                && changes[0].contains("source=\"redis_snapshot\""),
            "the legal snapshot value must be sourced from redis: {}",
            changes[0]
        );
        // 同一 tick 的两条：合法字段记快照，越界字段记进程默认。
        assert!(
            changes[1].contains("key=\"per_ip_limit\"")
                && changes[1].contains("old=50")
                && changes[1].contains("new=11")
                && changes[1].contains("source=\"redis_snapshot\""),
            "a legal field in a mixed refresh is still sourced from redis: {}",
            changes[1]
        );
        assert!(
            changes[2].contains("key=\"tls_timeout_ms\"")
                && changes[2].contains("old=20000")
                && changes[2].contains("new=10000")
                && changes[2].contains("source=\"process_default\""),
            "an out-of-range field in the same refresh must be sourced from the process defaults: {}",
            changes[2]
        );
        // 越界字段打一条 clamped（沿触发）；本段只有 tls 一个越界字段。
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            1,
            "the single out-of-range field must warn once: {lines:?}"
        );
        Ok(())
    });
}

/// 用例 4a：scope1 短路放通——占满上限后仍放行，撤销后回到拒绝。
#[tokio::test]
async fn scope1_short_circuit_admits_over_the_limit() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = Arc::new(AdmissionRuntime::new(admission_config(1, 10 * 1024), None));
    let ip = test_ip();

    let held = rt.admit_unauth(ip).await.expect("occupy the only slot");
    assert!(
        rt.admit_unauth(ip).await.is_err(),
        "scope 1 must reject at the limit before the short circuit"
    );

    rt.apply_runtime_snapshot_for_test(Some(r#"{"unauth_limit_short_circuit": true}"#));
    let over = rt
        .admit_unauth(ip)
        .await
        .expect("scope 1 short circuit admits over the limit");

    rt.apply_runtime_snapshot_for_test(Some(r#"{"unauth_limit_short_circuit": false}"#));
    assert!(
        rt.admit_unauth(ip).await.is_err(),
        "revoking the short circuit must restore the limit"
    );
    drop(over);
    drop(held);
}

/// 非 scope2 下，热调放大的三段阶段预算之和超过静态总超时时，外层总超时随生效预算上抬，
/// 阶段预算不会被外层总超时提前截断；硬上限保持在 90s。
#[tokio::test]
async fn non_scope2_total_timeout_covers_hot_tuned_phase_budgets() {
    let rt = default_runtime();
    assert_eq!(
        rt.handshake_total_timeout(Duration::from_secs(15)),
        Duration::from_secs(26),
        "default phases 10+5+10 plus 1s margin must lift the 15s static total"
    );
    rt.apply_runtime_snapshot_for_test(Some(
        r#"{"tls_timeout_ms": 30000, "startup_timeout_ms": 15000, "auth_timeout_ms": 30000}"#,
    ));
    let budget = rt.handshake_budget();
    assert_eq!(budget.tls_timeout, Duration::from_secs(30));
    assert_eq!(budget.startup_timeout, Duration::from_secs(15));
    assert_eq!(budget.auth_timeout, Duration::from_secs(30));
    let total = rt.handshake_total_timeout(Duration::from_secs(15));
    let phases = budget.tls_timeout + budget.startup_timeout + budget.auth_timeout;
    assert!(
        total >= phases,
        "the outer total timeout must cover the effective stage budgets: {total:?} < {phases:?}"
    );
    assert!(
        total <= Duration::from_secs(90),
        "the derived outer total timeout must stay under the 90s hard cap: {total:?}"
    );
}

/// 用例 4b：scope2 短路「放大预算但不放通」——超时连接仍在放大后的预算处断开并记拒绝。
#[tokio::test(start_paused = true)]
async fn scope2_short_circuit_amplifies_budget_but_still_disconnects() {
    let _guard = short_circuit_gauge_lock().await;
    // 进程 startup_timeout=1s；scope2 放大 ×10 → 10s（封顶 60s 内）。
    let cfg = PublicAccessConfig {
        handshake_startup_timeout: Duration::from_secs(1),
        ..PublicAccessConfig::default()
    };
    let rt = Arc::new(AdmissionRuntime::new(AdmissionConfig::from(&cfg), None));
    rt.apply_runtime_snapshot_for_test(Some(r#"{"handshake_budget_short_circuit": true}"#));

    let budget = rt.handshake_budget();
    assert_eq!(
        budget.startup_timeout,
        Duration::from_secs(10),
        "scope2 must amplify the startup budget x10"
    );
    // 报文上限不放大（资源保护不放宽）。
    assert_eq!(budget.max_startup_bytes, 10 * 1024);

    let rejections_before = rt.rejections_recorded_for_test();
    let budget_rejections_before = rt.handshake_budget_rejections_for_test();

    // 外层总超时同口径放大（基准 5s → 50s），不会先于放大后的 startup 预算（10s）截断。
    // 基准取 5s 而不是 15s：漏放大外层总超时时，静默连接会在 5s 而非 10s 断开，下面的耗时与
    // 错误类型断言即会失败——15s 基准下漏放大仍是 15s > 10s，用例照样全绿。
    let total_timeout = rt.handshake_total_timeout(Duration::from_secs(5));
    assert_eq!(
        total_timeout,
        Duration::from_secs(50),
        "scope2 must amplify the outer handshake total timeout together with the stage budgets"
    );

    // 客户端一个字节都不发：在放大后的 startup 预算（10s）处断开，而不是被放通。
    let (_client, server) = tokio::io::duplex(8192);
    let admission = Arc::clone(&rt);
    let started = tokio::time::Instant::now();
    let handshake = tokio::spawn(async move {
        admit_and_handshake(
            &admission,
            crate::admission::AdmissionEntry::Tcp,
            &RequestContext::test(),
            server,
            None,
            false,
            total_timeout,
        )
        .await
    });
    // 先让子任务被轮询并注册握手超时定时器，再分步推进暂停的虚拟时钟：
    // 9s 时静默连接必须仍然存活，最后 1s 才在放大后的 10s 预算处断开。
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(9)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(
        !handshake.is_finished(),
        "the silent client must not disconnect before the amplified 10s startup budget"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let outcome = handshake.await.expect("join");

    assert_eq!(
        started.elapsed(),
        Duration::from_secs(10),
        "the silent client must disconnect at the amplified startup budget"
    );
    let err = outcome
        .err()
        .expect("scope2 amplifies the budget but must not admit a silent client");
    assert!(
        matches!(
            err,
            ClientRequestError::Handshake(HandshakeError::Budget(HandshakeBudgetError::Timeout {
                stage: HandshakeStage::Startup
            }))
        ),
        "the disconnect must be a startup-stage budget timeout: {err:?}"
    );
    assert_eq!(
        rt.handshake_budget_rejections_for_test() - budget_rejections_before,
        1,
        "scope2 must still record a handshake-budget rejection (not a bypass)"
    );
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "the amplified-budget disconnect must be recorded exactly once"
    );
}

/// 用例 5：短路开关切换有指标 gauge 变化（`admission_short_circuit_enabled{scopes="1"|"2"}`）。
///
/// gauge 是进程级单例且只在状态变化时落值：新运行时短路恒为 false，置 true 必落 1、
/// 回 false 必落 0。全程持串行锁，断言只可能由被测代码满足。
#[tokio::test]
async fn short_circuit_toggle_changes_the_gauge() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();

    rt.apply_runtime_snapshot_for_test(Some(
        r#"{"unauth_limit_short_circuit": true, "handshake_budget_short_circuit": true}"#,
    ));
    let on = crate::metrics::snapshot_text();
    assert_eq!(
        metric_value(&on, "admission_short_circuit_enabled{scopes=\"1\"}"),
        1.0,
        "scope1 gauge must rise to 1: {on}"
    );
    assert_eq!(
        metric_value(&on, "admission_short_circuit_enabled{scopes=\"2\"}"),
        1.0,
        "scope2 gauge must rise to 1: {on}"
    );

    rt.apply_runtime_snapshot_for_test(Some(
        r#"{"unauth_limit_short_circuit": false, "handshake_budget_short_circuit": false}"#,
    ));
    let off = crate::metrics::snapshot_text();
    assert_eq!(
        metric_value(&off, "admission_short_circuit_enabled{scopes=\"1\"}"),
        0.0,
        "scope1 gauge must fall back to 0: {off}"
    );
    assert_eq!(
        metric_value(&off, "admission_short_circuit_enabled{scopes=\"2\"}"),
        0.0,
        "scope2 gauge must fall back to 0: {off}"
    );
}

/// 用例 6：console 阈值热调生效——改快照后判定阈值变化（同一水位先命中后放行）。
#[tokio::test]
async fn console_threshold_hot_tuning_changes_the_judgement() {
    let _guard = short_circuit_gauge_lock().await;
    let rt = default_runtime();
    let ctx = RequestContext::test();
    let ip = test_ip().to_string();

    // 阈值收紧到 2：记 2 次 console 失败即命中。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"console_per_ip_failures_per_min": 2}"#));
    assert_eq!(rt.console_limit_for_test(), 2);
    rt.record_console_auth_failure(&ip, "-");
    rt.record_console_auth_failure(&ip, "-");
    assert!(
        rt.check_console_auth_budget_with_policy(&ctx, None, &ip, "-", "app_rw")
            .is_err(),
        "with threshold 2 the second console failure must hit"
    );

    // 阈值放宽到 100：同一水位（2）不再命中。
    rt.apply_runtime_snapshot_for_test(Some(r#"{"console_per_ip_failures_per_min": 100}"#));
    assert_eq!(rt.console_limit_for_test(), 100);
    assert!(
        rt.check_console_auth_budget_with_policy(&ctx, None, &ip, "-", "app_rw")
            .is_ok(),
        "raising the threshold must let the same watermark pass"
    );
}
