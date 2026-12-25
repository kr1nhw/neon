use super::{
    ADMISSION_STOP_KEY, IDLE_REFRESH_TICKS, KillSwitch, StopKeyReader, StopKeyState, test_lock,
};

fn metric(scope: &str) -> Option<f64> {
    let prefix = format!("admission_kill_switch_enabled{{scope=\"{scope}\"}}");
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse().ok())
}

struct DbAOn;

#[async_trait::async_trait]
impl StopKeyReader for DbAOn {
    async fn get_stop(&self, key: &str) -> Result<StopKeyState, ()> {
        if key == format!("{ADMISSION_STOP_KEY}:db-a") {
            Ok(StopKeyState {
                value: Some("1".to_owned()),
                ttl_seconds: 1800,
            })
        } else {
            Ok(StopKeyState::missing())
        }
    }
}

/// 全局键放通闸门 1 与闸门 3；真实闸门判定由 runtime 的停机开关用例覆盖。
#[tokio::test]
async fn global_key_bypasses_stage_one_and_stage_three() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    assert!(switch.apply_global(Some("1"), 1800));
    assert!(switch.is_stopped(), "stage 1 uses the global switch");
    assert!(switch.is_stopped_for("db-a"), "stage 3 uses it too");
    assert!(!switch.apply_global(None, -2));
}

/// 两个库都达到预算后只放通指定库；同 IP 的闸门 1 仍按未认证并发上限拒绝。
#[tokio::test]
async fn db_key_only_bypasses_its_own_stage_three() {
    let _guard = test_lock().await;
    let cfg = crate::config::PublicAccessConfig {
        per_ip_limit: 1,
        auth_per_ip_failures_per_min: 100,
        auth_per_db_user_failures_per_min: 100,
        auth_per_db_failures_per_min: 1,
        ..crate::config::PublicAccessConfig::default()
    };
    let rt = crate::admission::runtime::AdmissionRuntime::new(
        crate::admission::AdmissionConfig::from(&cfg),
        None,
    );
    let switch = rt.kill_switch();
    let ip = "10.0.0.7";
    let held = rt
        .admit_unauth(ip.parse().expect("ip"))
        .await
        .expect("slot");
    let ctx = crate::context::RequestContext::test();
    for scope in ["db-a", "db-b"] {
        rt.record_auth_failure(ip, scope, "app_rw");
        assert!(
            rt.check_auth_budget_with_policy(&ctx, None, ip, scope, "app_rw")
                .is_err()
        );
    }

    switch.refresh_from(&DbAOn).await;
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, ip, "db-a", "app_rw")
            .is_ok()
    );
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, ip, "db-b", "app_rw")
            .is_err()
    );
    assert!(rt.admit_unauth(ip.parse().expect("ip")).await.is_err());
    switch.apply_db("db-a", None, -2);
    drop(held);
}

/// 全局键只要存在就优先；删除全局键后才回到各库自己的状态。
#[tokio::test]
async fn global_key_has_priority_over_db_keys() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    switch.apply_db("db-a", Some("1"), 1800);
    switch.apply_db("db-b", Some("0"), 1800);
    switch.apply_global(Some("0"), 1800);
    assert!(!switch.is_stopped_for("db-a"));
    switch.apply_global(Some("1"), 1800);
    assert!(switch.is_stopped_for("db-b"));
    switch.apply_global(None, -2);
    assert!(switch.is_stopped_for("db-a"));
    assert!(!switch.is_stopped_for("db-b"));
    switch.apply_db("db-a", None, -2);
}

/// 同一状态重复刷新不重复告警；无 TTL/长 TTL 提示随唯一的上升沿事件落出。
#[tokio::test]
#[tracing_test::traced_test]
async fn state_changes_log_one_warn_and_update_gauges() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    switch.apply_global(None, -2);
    switch.apply_db("db-log", None, -2);
    switch.apply_global(Some("1"), -1);
    switch.apply_global(Some("true"), -1);
    switch.apply_db("db-log", Some("on"), 3601);
    switch.apply_db("db-log", Some("1"), 3601);

    assert_eq!(metric("global"), Some(1.0));
    assert_eq!(metric("db"), Some(1.0));
    logs_assert(|lines: &[&str]| {
        let events: Vec<_> = lines
            .iter()
            .filter(|line| line.contains("admission_kill_switch_changed"))
            .collect();
        assert_eq!(events.len(), 2, "one WARN per rising edge: {events:?}");
        assert!(events[0].contains("scope=\"global\""));
        assert!(events[0].contains("project_id=\"-\""));
        assert!(events[0].contains("value=true"));
        assert!(events[0].contains("previous=false"));
        assert!(events[0].contains("ttl_seconds=-1"));
        assert!(events[0].contains("ttl_warning=\"no_ttl\""));
        assert!(events[1].contains("scope=\"db\""));
        assert!(events[1].contains("project_id=\"db-log\""));
        assert!(events[1].contains("ttl_seconds=3601"));
        assert!(events[1].contains("ttl_warning=\"long_ttl\""));
        Ok(())
    });

    switch.apply_global(None, -2);
    switch.apply_db("db-log", None, -2);
    assert_eq!(metric("global"), Some(0.0));
    assert_eq!(metric("db"), Some(0.0));
    logs_assert(|lines: &[&str]| {
        let count = lines
            .iter()
            .filter(|line| line.contains("admission_kill_switch_changed"))
            .count();
        assert_eq!(count, 4, "each falling edge also logs exactly once");
        Ok(())
    });
}

/// 键过期、被删除或读取失败都落成同一个缺失状态，不保持放通。
#[tokio::test]
async fn missing_keys_fall_back_to_closed() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    switch.apply_global(Some("on"), 1800);
    assert!(!switch.apply_global(None, -2));
    assert!(!switch.is_stopped());
    switch.apply_db("db-a", Some("1"), 1800);
    assert!(!switch.apply_db("db-a", None, -2));
    assert!(!switch.is_stopped_for("db-a"));
}

#[tokio::test]
async fn stop_values_remain_case_insensitive() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    for value in ["1", "true", "TRUE", "on", " On "] {
        assert!(switch.apply(Some(value)), "value {value} must stop");
    }
    for value in ["0", "false", "off", "", "  ", "enabled"] {
        assert!(!switch.apply(Some(value)), "value {value} must resume");
    }
    switch.apply_global(None, -2);
}

/// 登记表跟随活跃库：`MISSING` 条目空闲超过保留周期后淘汰，不再每 tick 轮询；判定路径下次
/// 命中时重新登记。删掉刷新末尾的淘汰，这条用例会停在「仍然登记」上变红。
#[tokio::test]
async fn idle_missing_registrations_are_evicted() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    assert!(!switch.is_stopped_for("db-idle"));
    for _ in 0..IDLE_REFRESH_TICKS - 1 {
        switch.refresh_from(&DbAOn).await;
    }
    assert_eq!(
        switch.registered_db_count_for_test(),
        1,
        "a registered key must stay inside the idle window"
    );

    switch.refresh_from(&DbAOn).await;
    assert_eq!(
        switch.registered_db_count_for_test(),
        0,
        "a missing key idle for the whole window must be evicted"
    );

    // 淘汰后判定路径重新登记，后台下一轮刷新又能读到该库的键。
    assert!(!switch.is_stopped_for("db-idle"));
    assert_eq!(switch.registered_db_count_for_test(), 1);
}

/// 保留周期按活跃度计：持续有流量的库即使 Redis 里没有键也不会被淘汰。
#[tokio::test]
async fn active_registrations_survive_the_idle_window() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    for _ in 0..IDLE_REFRESH_TICKS + 5 {
        assert!(!switch.is_stopped_for("db-live"));
        switch.refresh_from(&DbAOn).await;
    }
    assert_eq!(
        switch.registered_db_count_for_test(),
        1,
        "a key hit by the judgement path must stay registered"
    );
}

/// 淘汰只作用于 `MISSING` 条目：`ENABLED` 的库级键长期没有流量也保持登记与放通。
#[tokio::test]
async fn enabled_registrations_are_not_evicted() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    switch.apply_db("db-a", Some("1"), 1800);
    for _ in 0..=IDLE_REFRESH_TICKS {
        switch.refresh_from(&DbAOn).await;
    }
    assert_eq!(switch.registered_db_count_for_test(), 1);
    assert!(switch.is_stopped_for("db-a"));
    assert_eq!(metric("db"), Some(1.0));
    switch.apply_db("db-a", None, -2);
}

/// 已打出的事件条数。
fn event_count(lines: &[&str], needle: &str) -> usize {
    lines.iter().filter(|line| line.contains(needle)).count()
}

/// 读取恒定失败（模拟 Redis 持续故障）。
struct FailingStopKey;

#[async_trait::async_trait]
impl StopKeyReader for FailingStopKey {
    async fn get_stop(&self, _key: &str) -> Result<StopKeyState, ()> {
        Err(())
    }
}

/// 读取恒定成功且键不存在（模拟故障恢复）。
struct HealthyStopKey;

#[async_trait::async_trait]
impl StopKeyReader for HealthyStopKey {
    async fn get_stop(&self, _key: &str) -> Result<StopKeyState, ()> {
        Ok(StopKeyState::missing())
    }
}

/// 读失败 WARN 沿触发：持续故障期间每个登记键只打一条，恢复时各打一条，不按刷新周期重复。
///
/// 全局键 + 一个库级键每轮读 2 个键；去掉去重后 3 轮故障会打出 6 条而不是 2 条。
#[tokio::test]
#[tracing_test::traced_test]
async fn read_failure_warnings_fire_on_the_edges_only() {
    let _guard = test_lock().await;
    let switch = KillSwitch::new();
    // 判定路径登记一个库级键；加上全局键，每轮刷新读 2 个键。
    assert!(!switch.is_stopped_for("db-read"));

    // 持续故障 3 个周期：每个键只在进入失败态时打一条。
    for _ in 0..3 {
        switch.refresh_from(&FailingStopKey).await;
    }
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_kill_switch_read_failed"),
            2,
            "one WARN per key on entering the failure state: {lines:?}"
        );
        Ok(())
    });

    // 恢复后再持续 2 个周期：每个键只在退出失败态时各打一条。
    for _ in 0..2 {
        switch.refresh_from(&HealthyStopKey).await;
    }
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_kill_switch_read_failed"),
            2,
            "persistent failure must not repeat the WARN: {lines:?}"
        );
        assert_eq!(
            event_count(lines, "admission_kill_switch_read_recovered"),
            2,
            "one recovery WARN per key: {lines:?}"
        );
        Ok(())
    });
}
