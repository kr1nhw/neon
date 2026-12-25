//! 门面用例：关闭/放通/灰度/生效参数优先级/租约生命周期/副本清单刷新节拍/控制面策略独立生效。

use super::super::config::{ConnQuotaConfig, REPLICA_ALIVE_WINDOW};
use super::super::controller::{ConnQuota, QuotaDecision, REPLICA_REFRESH_TICKS};
use super::super::keys::CONN_QUOTA_ENABLE_KEY;
use super::super::memory_store::MemoryQuotaStore;
use super::super::store::{AcquireOutcome, QuotaReject, QuotaStore};
use super::{
    FLOAT_TOLERANCE, config, ctx_with_db, effective, quota_with_store, request_with_replicas,
};
use crate::admission::AdmissionEntry;
use crate::control_plane::messages::ConnQuotaPolicy;

fn policy(active_limit: u32) -> ConnQuotaPolicy {
    policy_with_enabled(active_limit, None)
}

fn policy_with_enabled(active_limit: u32, enabled: Option<bool>) -> ConnQuotaPolicy {
    ConnQuotaPolicy {
        active_limit,
        connection_rate: 40,
        connection_burst: 80,
        max_queued: 40,
        queue_timeout_ms: 3_000,
        wake_rate: 200,
        wake_burst: 400,
        flavor: "2cu".to_owned(),
        enabled,
    }
}

/// 进程默认 `active_limit = 0` 且无控制面策略/快照覆写/覆盖键时关闭：不判定、不占租约。
#[tokio::test]
async fn process_default_zero_disables_the_quota() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = super::super::controller::ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    assert!(!quota.configured());
    assert!(matches!(
        quota.resolve(&ctx_with_db("db-1")),
        QuotaDecision::Disabled
    ));
    assert_eq!(store.acquire_calls(), 0);
}

/// 关闭态的 1s 刷新短路：不读 epoch、启用覆盖键与副本清单，也不写全局 epoch 键。
///
/// 删掉 `refresh` 入口的 `configured()` 判断，四个脚本调用计数都会变成非 0（Redis 重启后
/// `EPOCH_CHECK_LUA` 的 `INCR` 还会写出 `lb:admission:epoch`）。
#[tokio::test]
async fn disabled_quota_refresh_reads_nothing() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = super::super::controller::ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    quota.refresh().await;
    quota.refresh().await;
    assert_eq!(store.epoch_calls(), 0, "a disabled quota must not read the epoch");
    assert_eq!(
        store.get_key_calls(),
        0,
        "a disabled quota must not read the enablement keys"
    );
    assert_eq!(
        store.replicas_calls(),
        0,
        "a disabled quota must not read the replica list"
    );
    assert_eq!(
        store.wake_calls(),
        0,
        "a disabled quota must not touch the wake bucket"
    );
    assert_eq!(store.epoch(), None, "a disabled quota must not install an epoch");
}

/// 库实例未解析（`project_id` 还没有）时不判定。
#[tokio::test]
async fn unresolved_db_is_not_judged() {
    let (quota, store) = quota_with_store(config());
    let ctx = crate::context::RequestContext::test();
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    assert_eq!(store.acquire_calls(), 0);
}

/// 启用判定：全局键优先，键缺失且无控制面 enabled 时关闭。
#[tokio::test]
async fn gray_switch_global_wins_and_default_is_off() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = super::super::controller::ConnQuota::new(config());
    quota.attach_store(store);
    quota.apply_epoch_for_test(1, false);
    let ctx = ctx_with_db("db-1");
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Disabled),
        "without a gray key the quota stays off"
    );
    quota.apply_enablement_for_test(None, &[("db-1", "1")]);
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));
    quota.apply_enablement_for_test(Some("0"), &[("db-1", "1")]);
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Disabled),
        "an existing global key wins over the db key"
    );
}

/// 运行参数覆写优先于下发值，下发值优先于进程默认；非法覆写逐字段回退。
#[tokio::test]
async fn runtime_override_beats_delivered_value() {
    let (quota, _store) = quota_with_store(config());
    let ctx = ctx_with_db("db-1");
    quota.apply_epoch_for_test(1, false);
    ctx.set_conn_quota_policy(Some(policy(300)));
    match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => {
            assert_eq!(
                enforced.quota.active_limit, 300,
                "the delivered value is used"
            );
            assert_eq!(enforced.quota.connection_rate, 40);
        }
        other => panic!("expected enforced, got {other:?}"),
    }
    quota.apply_runtime_snapshot(Some(r#"{"conn_active_limit": 777, "conn_rate": 55}"#));
    match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => {
            assert_eq!(enforced.quota.active_limit, 777);
            assert_eq!(enforced.quota.connection_rate, 55);
            assert_eq!(
                enforced.quota.connection_burst, 80,
                "fields without an override keep the delivered value"
            );
        }
        other => panic!("expected enforced, got {other:?}"),
    }
    // 非法值逐字段回退到下发值；键被收回后回到下发值。
    quota.apply_runtime_snapshot(Some(r#"{"conn_active_limit": 100001}"#));
    match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => assert_eq!(enforced.quota.active_limit, 300),
        other => panic!("expected enforced, got {other:?}"),
    }
    ctx.set_conn_quota_policy(None);
    quota.apply_runtime_snapshot(None);
    match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => {
            assert_eq!(enforced.quota.active_limit, config().active_limit);
        }
        other => panic!("expected enforced, got {other:?}"),
    }
}

/// 运维放通：不判定、不占租约。
#[tokio::test]
async fn short_circuit_bypasses_the_quota() {
    let (quota, _store) = quota_with_store(config());
    quota.apply_epoch_for_test(1, false);
    quota.apply_runtime_snapshot(Some(r#"{"conn_quota_short_circuit": true}"#));
    assert!(quota.short_circuit_for_test());
    assert!(matches!(
        quota.resolve(&ctx_with_db("db-1")),
        QuotaDecision::Bypassed
    ));
}

/// 租约 grant/release 维护本副本活跃计数与共享侧额度。
#[tokio::test(start_paused = true)]
async fn lease_release_returns_both_local_and_shared_slots() {
    let (quota, store) = quota_with_store(config());
    quota.apply_epoch_for_test(1, false);
    let ctx = ctx_with_db("db-1");
    let lease = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the quota is free");
    assert_eq!(quota.active_local_for_test(), 1);
    assert_eq!(store.active_total("db-1"), 1);
    lease.release();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(quota.active_local_for_test(), 0);
    assert_eq!(store.active_total("db-1"), 0);
}

/// epoch 变化撤销老会话：心跳任务发出撤销信号，前端据此关闭。
#[tokio::test(start_paused = true)]
async fn epoch_change_revokes_the_lease() {
    let (quota, _store) = quota_with_store(config());
    quota.apply_epoch_for_test(1, false);
    let ctx = ctx_with_db("db-1");
    let lease = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the quota is free");
    let revoked = lease.revoked();
    assert!(!*revoked.borrow());
    // 先让心跳任务建立起自己的定时器，再推进时间（暂停时钟下这样才确定）。
    tokio::task::yield_now().await;
    quota.apply_epoch_for_test(2, true);
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    assert!(
        *revoked.borrow(),
        "a session from the old epoch must be revoked"
    );
    lease.release();
}

/// 租约创建后立即发生 epoch 变更：心跳任务启动先检查一次 epoch_revoked，不等首个 10s 周期。
#[tokio::test(start_paused = true)]
async fn epoch_change_before_the_first_heartbeat_tick_revokes_immediately() {
    let (quota, _store) = quota_with_store(config());
    quota.apply_epoch_for_test(1, false);
    let ctx = ctx_with_db("db-1");
    let lease = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the quota is free");
    let revoked = lease.revoked();
    // 不先 yield：心跳任务尚未运行，此时变更 epoch，启动检查必须立即撤销。
    quota.apply_epoch_for_test(2, true);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        *revoked.borrow(),
        "the heartbeat must check epoch_revoked before entering its 10s interval"
    );
    lease.release();
}

/// 心跳失败不立即断开：到本副本租约期限才撤销。
#[tokio::test(start_paused = true)]
async fn heartbeat_failure_waits_for_the_lease_deadline() {
    let (quota, store) = quota_with_store(config());
    quota.apply_epoch_for_test(1, false);
    let ctx = ctx_with_db("db-1");
    let lease = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the quota is free");
    let revoked = lease.revoked();
    tokio::task::yield_now().await;
    store.set_heartbeat_lost(true);
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    assert!(
        !*revoked.borrow(),
        "a failed heartbeat inside the lease window must not close the session"
    );
    tokio::time::advance(std::time::Duration::from_secs(21)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    assert!(
        *revoked.borrow(),
        "after the lease window the session must be closed"
    );
    lease.release();
}

/// Redis 不可用：拒绝新连接（fail-closed，barrier 语义）。
#[tokio::test(start_paused = true)]
async fn unavailable_store_rejects_new_connections() {
    let (quota, store) = quota_with_store(config());
    let ctx = ctx_with_db("db-1");
    store.set_unavailable(true);
    let err = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("an unavailable store must fail closed");
    assert_eq!(err.reject(), QuotaReject::Barrier);
}

/// 唤醒拒绝计数（指标）：`admission_conn_quota_wake_rejected_total` 随拒绝累加。
#[tokio::test(start_paused = true)]
async fn wake_rejection_is_counted() {
    let _lock = super::metric_lock().await;
    let before = super::metric_value("admission_conn_quota_wake_rejected_total");
    let mut cfg = config();
    // 显式启用唤醒桶（容量 1、不补令牌）并预置为空。
    cfg.wake_rate = 0;
    cfg.wake_burst = 1;
    let (quota, store) = quota_with_store(cfg);
    store.set_wake_tokens("db-1", 0.0);
    let ctx = ctx_with_db("db-1");
    let _ = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("wake limited");
    let after = super::metric_value("admission_conn_quota_wake_rejected_total");
    assert!(
        (after - before - 1.0).abs() < FLOAT_TOLERANCE,
        "a wake rejection must increment the dedicated counter"
    );
}

/// 副本清单按 [`REPLICA_REFRESH_TICKS`] 的节拍刷新：新副本在下一个完整周期才进入清单。
///
/// `tick % REPLICA_REFRESH_TICKS == 0` 的首个触发点是 0，所以第一次 `refresh` 就续期并读到副本表；
/// 之后每满一个周期读一次。改成每拍都读时，第二次注入的对端会提前一个周期出现在清单里。
#[tokio::test(start_paused = true)]
async fn replica_list_follows_the_refresh_cadence() {
    let (quota, store) = quota_with_store(config());
    // 替身的副本表由 `replicas()` 续期：这里替对端心跳一次，等价于另一副本刚上报过。
    store
        .replicas("pod-peer", REPLICA_ALIVE_WINDOW)
        .await
        .expect("replica refresh");
    assert!(
        quota.replicas_for_test().is_empty(),
        "the replica list stays empty before the first refresh"
    );
    quota.refresh().await;
    assert!(
        quota
            .replicas_for_test()
            .iter()
            .any(|pod| pod == "pod-peer"),
        "the first refresh runs on the tick-0 boundary"
    );

    // 第一个周期之后再上报的对端：要等到下一个完整周期才会被读到。
    store
        .replicas("pod-late", REPLICA_ALIVE_WINDOW)
        .await
        .expect("replica refresh");
    for _ in 1..REPLICA_REFRESH_TICKS {
        quota.refresh().await;
    }
    assert!(
        !quota
            .replicas_for_test()
            .iter()
            .any(|pod| pod == "pod-late"),
        "the replica list must not be re-read before the refresh cycle elapses"
    );
    quota.refresh().await;
    let pods = quota.replicas_for_test();
    assert!(
        pods.iter().any(|pod| pod == "pod-late") && pods.iter().any(|pod| pod == "pod-peer"),
        "a full refresh cycle must pick up every live replica"
    );
}

/// 求和覆盖对端副本：对端先占一条租约后，本副本的下一次占用按同库求和被拒。
///
/// 副本清单刷新之后才带得上对端；只看本副本计数时这里会放行（跨副本超卖）。
#[tokio::test(start_paused = true)]
async fn a_peer_lease_counts_toward_the_local_limit() {
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 0;
    cfg.connection_rate = 0;
    cfg.connection_burst = 0;
    let (quota, store) = quota_with_store(cfg);
    // 对端上报心跳后先占一条租约（对端的请求按同一份副本清单求和）。
    store
        .replicas("pod-peer", REPLICA_ALIVE_WINDOW)
        .await
        .expect("replica refresh");
    let peer = request_with_replicas(&store, "s-peer", "pod-peer", cfg, &["pod-peer"]);
    assert_eq!(
        store.acquire(&peer).await,
        AcquireOutcome::Granted { active: 1 },
        "the peer replica must obtain its lease first"
    );
    // 一次刷新让本副本看到对端，下一次占用即按同库求和判定。
    quota.refresh().await;
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("the peer lease must be summed into the local limit");
    assert_eq!(err.reject(), QuotaReject::Exhausted);
}

/// 只有老控制面策略（`enabled` 缺省即 `P=None`）：首次判定关闭，刷新读到库级覆盖键 `on`
/// 后转为判定并真的占用共享额度；首次采纳 epoch 不进入屏障。
#[tokio::test(start_paused = true)]
async fn control_plane_policy_enforces_after_the_gray_key_is_read() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    assert!(!quota.configured(), "the process default must stay off");
    assert!(
        !quota.has_runtime_override(),
        "there is no snapshot override"
    );
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy(200)));
    quota.prepare(&ctx).await;
    assert_eq!(
        quota.current_epoch(),
        Some(1),
        "the first prepare installs the epoch eagerly"
    );
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Disabled),
        "without a db override and with P=None the first decision stays disabled"
    );
    assert_eq!(store.acquire_calls(), 0);
    assert!(
        quota.may_enforce(),
        "an observed control-plane policy must keep the refresh running"
    );
    // 老控制面只下发数值段：库级覆盖键启用之后才真正生效。
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "on");
    quota.refresh().await;
    assert!(
        store.get_key_calls() > 0,
        "the refresh must read the override keys once a db is registered"
    );
    let enforced = match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => enforced,
        other => panic!("the delivered policy must enforce once the db key is read: {other:?}"),
    };
    assert_eq!(
        enforced.quota.active_limit, 200,
        "the control plane derives the limit"
    );
    assert_eq!(
        enforced.epoch, 1,
        "the first adopted epoch must not hold the connection in a barrier"
    );
    assert_eq!(
        store.acquire_calls(),
        0,
        "resolving alone must not call the acquire script"
    );
    quota
        .admit(&ctx, &enforced, "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the quota has room for one session");
    assert_eq!(
        store.acquire_calls(),
        1,
        "the enforced path must call the acquire script"
    );
}

/// 反向：老控制面策略（`P=None`）且库级覆盖键未下发或为 0 时仍恒关闭，不占用共享额度。
#[tokio::test(start_paused = true)]
async fn control_plane_policy_alone_stays_disabled() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy(200)));
    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    assert!(
        store.get_key_calls() > 0,
        "the refresh must still read the override keys"
    );
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Disabled),
        "without the db override the delivered legacy policy must not enforce"
    );
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "0");
    quota.refresh().await;
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Disabled),
        "an explicit off value must keep the db disabled"
    );
    assert_eq!(
        store.acquire_calls(),
        0,
        "a disabled quota must not call the acquire script"
    );
}

/// 管理面 `enabled=true`、进程默认 0、Redis 无覆盖键：首请求预热后直接 `Enforced`，不是 `Barrier`。
#[tokio::test(start_paused = true)]
async fn control_plane_enabled_true_enforces_on_first_request() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));

    quota.prepare(&ctx).await;
    assert_eq!(
        store.epoch(),
        Some(1),
        "the first eligible request must pre-warm the epoch"
    );
    let enforced = match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => enforced,
        other => {
            panic!("P=true with no override keys must enforce on the first request: {other:?}")
        }
    };
    assert_eq!(enforced.quota.active_limit, 200);
    assert_eq!(enforced.epoch, 1);
    assert_eq!(
        store.acquire_calls(),
        0,
        "resolving alone must not call the acquire script"
    );
}

/// 管理面 `enabled=false` 且无覆盖键：关闭且不占租约；策略登记后刷新仍会读取覆盖键。
#[tokio::test(start_paused = true)]
async fn control_plane_enabled_false_without_overrides_is_disabled() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(false))));

    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    assert_eq!(store.acquire_calls(), 0);
    assert!(
        quota.may_enforce() && store.get_key_calls() > 0,
        "a registered policy keeps the override keys polled"
    );
}

/// 判定表：库级覆盖键优先于控制面配置（`D=On` 覆盖 `P=false`，`D=Off` 覆盖 `P=true`）。
#[tokio::test(start_paused = true)]
async fn db_override_wins_over_control_plane_enabled() {
    for (db_value, policy_enabled, expect_enforced) in [
        ("on", Some(false), true),
        ("1", Some(false), true),
        ("0", Some(true), false),
        ("off", Some(true), false),
    ] {
        let store = std::sync::Arc::new(MemoryQuotaStore::default());
        let quota = ConnQuota::new(ConnQuotaConfig::default());
        quota.attach_store(store.clone());
        store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), db_value);
        let ctx = ctx_with_db("db-1");
        ctx.set_conn_quota_policy(Some(policy_with_enabled(200, policy_enabled)));

        quota.prepare(&ctx).await;
        let decision = quota.resolve(&ctx);
        if expect_enforced {
            assert!(
                matches!(decision, QuotaDecision::Enforced(_)),
                "db override {db_value} must enable even with P={policy_enabled:?}"
            );
        } else {
            assert!(
                matches!(decision, QuotaDecision::Disabled),
                "db override {db_value} must disable even with P={policy_enabled:?}"
            );
        }
    }
}

/// 判定表：全局覆盖键屏蔽库级键与控制面配置（`G=Off` 全关，`G=On` 全开）。
#[tokio::test(start_paused = true)]
async fn global_override_wins_over_db_and_policy() {
    // G=Off 屏蔽 P=true 与 D=On。
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "0");
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "1");
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));
    quota.prepare(&ctx).await;
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Disabled),
        "the global off override must win over P=true and D=On"
    );

    // G=On 屏蔽 P=false 与 D=Off。
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "0");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(false))));
    quota.prepare(&ctx).await;
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)),
        "the global on override must win over P=false and D=Off"
    );
}

/// 判定表：`P=None`（老控制面或段解析失败）只认库级/全局覆盖键，无键即关闭。
#[tokio::test(start_paused = true)]
async fn legacy_policy_none_follows_overrides_only() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy(200)));
    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));

    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "1");
    quota.refresh().await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));
}

/// 段解析失败整段退化为 `None`：进程默认 `active_limit>0` 且 `D=On` 时按进程参数判定；
/// 进程默认 0 时关闭。解析失败不承诺必然关闭。
#[tokio::test(start_paused = true)]
async fn malformed_policy_falls_back_to_process_parameters_and_overrides() {
    // 进程默认 active_limit=2，库级覆盖键开：按进程默认参数 Enforced。
    let (quota, _store) = quota_with_store(config());
    quota.apply_epoch_for_test(1, false);
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(None);
    match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => {
            assert_eq!(enforced.quota.active_limit, config().active_limit)
        }
        other => panic!("process parameters plus D override must still enforce: {other:?}"),
    }

    // 进程默认 0、无策略段、无覆盖键：关闭。
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(None);
    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
}

/// 管理面 `enabled=true` 首请求遇到 Redis 不可用：epoch 保持未知，按 `Barrier` fail-closed。
#[tokio::test(start_paused = true)]
async fn control_plane_enabled_true_first_request_with_unavailable_store_is_barred() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    store.set_unavailable(true);
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));

    quota.prepare(&ctx).await;
    assert_eq!(quota.current_epoch(), None);
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Barrier(_)));
    assert_eq!(store.acquire_calls(), 0);
}

/// 管理面 `enabled=true` 首请求读到库级 `D=Off`：首请求即关闭。
#[tokio::test(start_paused = true)]
async fn control_plane_enabled_true_first_request_with_db_off_is_disabled() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "0");
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));

    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    assert_eq!(store.acquire_calls(), 0);
}

/// 运行快照覆写仍优先于控制面下发的数值；`P=true` 下生效上限取快照值。
#[tokio::test(start_paused = true)]
async fn runtime_snapshot_overrides_policy_when_policy_enabled() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    quota.apply_runtime_snapshot(Some(r#"{"conn_active_limit": 777}"#));
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));
    quota.prepare(&ctx).await;
    match quota.resolve(&ctx) {
        QuotaDecision::Enforced(enforced) => assert_eq!(enforced.quota.active_limit, 777),
        other => panic!("the runtime snapshot must override the delivered active_limit: {other:?}"),
    }
}

/// 运维放通只在门禁开启后生效：`P=false` 且无覆盖时仍为 `Disabled`，不返回 `Bypassed`；
/// 门禁在放通前置位时保持缓存状态，放通期间不再读取存储。
#[tokio::test(start_paused = true)]
async fn short_circuit_requires_the_enable_gate_to_be_open() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(config());
    quota.attach_store(store.clone());
    quota.apply_runtime_snapshot(Some(r#"{"conn_quota_short_circuit": true}"#));
    let ctx = ctx_with_db("db-off");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(false))));
    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    assert_eq!(
        store.get_key_calls(),
        0,
        "bypass with a closed gate must not observe storage"
    );

    let enabled_store = std::sync::Arc::new(MemoryQuotaStore::default());
    enabled_store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    let enabled_quota = ConnQuota::new(config());
    enabled_quota.attach_store(enabled_store.clone());
    enabled_quota.refresh().await;
    enabled_quota.apply_runtime_snapshot(Some(r#"{"conn_quota_short_circuit": true}"#));
    let enabled_ctx = ctx_with_db("db-on");
    enabled_ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(false))));
    enabled_quota.prepare(&enabled_ctx).await;
    assert!(matches!(
        enabled_quota.resolve(&enabled_ctx),
        QuotaDecision::Bypassed
    ));
}

/// 定向预热：已登记多个库时，新库首请求只读全局键与该库键，不随登记数量线性放大。
#[tokio::test(start_paused = true)]
async fn prepare_scopes_reads_to_the_requested_db() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    for index in 1..=5 {
        let ctx = ctx_with_db(&format!("db-{index}"));
        ctx.set_conn_quota_policy(Some(policy(200)));
        assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    }
    let before = store.get_key_calls();
    let ctx = ctx_with_db("db-6");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));

    quota.prepare(&ctx).await;

    assert_eq!(
        store.get_key_calls() - before,
        2,
        "prewarm must read only the global key and the requested db key"
    );
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));
}

/// Redis 读失败后的 1s 故障窗口内，后续连接的 prepare 不再重复同步访问存储。
#[tokio::test(start_paused = true)]
async fn prepare_backs_off_inside_the_store_failure_window() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    store.set_unavailable(true);
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-1");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));

    quota.prepare(&ctx).await;
    let epoch_calls = store.epoch_calls();
    let key_calls = store.get_key_calls();
    assert!(epoch_calls >= 1, "the first prepare must probe the store");
    quota.prepare(&ctx).await;

    assert_eq!(store.epoch_calls(), epoch_calls);
    assert_eq!(store.get_key_calls(), key_calls);
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Barrier(_)));
}

/// 副本清单读取失败：保留上一份成功清单但标记不健康，`resolve` 按屏障 fail-closed；
/// 下一次刷新立即重试（不等 10 拍周期），恢复成功后才重新放行。
#[tokio::test(start_paused = true)]
async fn replica_refresh_failure_bars_new_connections_until_recovery() {
    let (quota, store) = quota_with_store(config());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    store
        .replicas("pod-peer", REPLICA_ALIVE_WINDOW)
        .await
        .expect("replica refresh");
    quota.refresh().await;
    assert!(quota.replicas_ok_for_test());
    assert!(matches!(
        quota.resolve(&ctx_with_db("db-1")),
        QuotaDecision::Enforced(_)
    ));
    assert!(
        quota
            .replicas_for_test()
            .iter()
            .any(|pod| pod == "pod-peer"),
        "the first successful refresh must cache the peer list"
    );

    store.set_replicas_unavailable(true);
    for _ in 0..REPLICA_REFRESH_TICKS {
        quota.refresh().await;
    }
    assert!(!quota.replicas_ok_for_test());
    assert!(
        quota
            .replicas_for_test()
            .iter()
            .any(|pod| pod == "pod-peer"),
        "a failed refresh must keep the last successful replica list"
    );
    assert!(
        matches!(
            quota.resolve(&ctx_with_db("db-1")),
            QuotaDecision::Barrier(_)
        ),
        "an unhealthy replica view must fail closed instead of summing only the local pod"
    );

    let calls_after_failure = store.replicas_calls();
    quota.refresh().await;
    assert_eq!(
        store.replicas_calls(),
        calls_after_failure + 1,
        "a failed replica refresh must be retried on the very next tick"
    );

    store.set_replicas_unavailable(false);
    quota.refresh().await;
    assert!(quota.replicas_ok_for_test());
    assert!(matches!(
        quota.resolve(&ctx_with_db("db-1")),
        QuotaDecision::Enforced(_)
    ));
    assert!(
        quota
            .replicas_for_test()
            .iter()
            .any(|pod| pod == quota.pod_id()),
        "the recovered refresh must replace the cached list with the fresh one"
    );
}

/// 并发首次 `prepare` 交错：每个库的定向刷新结果在锁内按库标记 loaded，后到的请求不能
/// 拿着别的库的加载结果跳过自己的覆盖键读取。
///
/// 两个库同时做首个请求：`db-off` 是 `D=Off + P=true`（必须关闭），`db-on` 是
/// `D=On + P=false`（必须启用）。如果并发请求看到未加载的默认 `Missing` 就返回，
/// 前者会误按 `P=true` 启用、后者会误按 `P=false` 关闭。
#[tokio::test]
async fn concurrent_prepare_reads_each_db_override_under_the_lock() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-off"), "0");
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-on"), "1");
    store.set_key_check_yield(true);
    let quota = ConnQuota::new(ConnQuotaConfig::default());
    quota.attach_store(store.clone());
    let ctx_off = ctx_with_db("db-off");
    ctx_off.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));
    let ctx_on = ctx_with_db("db-on");
    ctx_on.set_conn_quota_policy(Some(policy_with_enabled(200, Some(false))));

    tokio::join!(quota.prepare(&ctx_off), quota.prepare(&ctx_on));

    assert!(
        matches!(quota.resolve(&ctx_off), QuotaDecision::Disabled),
        "db-off must stay disabled after its override key is read"
    );
    assert!(
        matches!(quota.resolve(&ctx_on), QuotaDecision::Enforced(_)),
        "db-on must be enabled after its override key is read"
    );
}

async fn prepare_and_resolve(
    quota: &ConnQuota,
    ctx: &crate::context::RequestContext,
) -> QuotaDecision {
    quota.prepare(ctx).await;
    quota.resolve(ctx)
}

/// 同一首次出现的库并发两个 `prepare`：先到的请求在 `refresh_one` 写回前让出执行权，
/// 后到者必须等 `prepare_refresh_lock` 并在加载完成后按显式库级键判定，不能拿控制面策略
/// 拼出相反的 `Missing` 缺省结果。
async fn assert_concurrent_first_prepare_honors_override(
    db_id: &str,
    override_value: &str,
    policy_enabled: bool,
    expect_enforced: bool,
) {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:{db_id}"), override_value);
    let quota = ConnQuota::new(config());
    quota.attach_store(store.clone());
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    let reads_before = store.get_key_calls();
    store.set_key_check_yield(true);
    let ctx = ctx_with_db(db_id);
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(policy_enabled))));

    let (first, second) = tokio::join!(
        prepare_and_resolve(&quota, &ctx),
        prepare_and_resolve(&quota, &ctx),
    );

    if expect_enforced {
        assert!(
            matches!(first, QuotaDecision::Enforced(_)),
            "the first concurrent request must honor the explicit On override: {first:?}"
        );
        assert!(
            matches!(second, QuotaDecision::Enforced(_)),
            "the waiting request must also see the explicit On override: {second:?}"
        );
    } else {
        assert!(
            matches!(first, QuotaDecision::Disabled),
            "the first concurrent request must honor the explicit Off override: {first:?}"
        );
        assert!(
            matches!(second, QuotaDecision::Disabled),
            "the waiting request must also see the explicit Off override: {second:?}"
        );
    }
    assert_eq!(
        store.get_key_calls() - reads_before,
        2,
        "both prepares must share one global+db key read"
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_first_prepare_honors_explicit_off_override_with_policy_enabled() {
    assert_concurrent_first_prepare_honors_override("db-off", "0", true, false).await;
}

#[tokio::test(start_paused = true)]
async fn concurrent_first_prepare_honors_explicit_on_override_with_policy_disabled() {
    assert_concurrent_first_prepare_honors_override("db-on", "1", false, true).await;
}

fn active_gauge_value(pod_id: &str) -> f64 {
    let prefix = format!("admission_conn_quota_active{{pod_id=\"{pod_id}\"}}");
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// 并发 grant/release 时活跃 gauge 与原子计数始终一致：中间态等于已授予总数，结束后归零。
///
/// 绝对水位 `set` 会让先读原子量、后写 gauge 的旧值覆盖新值；这里 8 个线程同时授予、
/// 读数后再同时释放，断言任一阶段 gauge 都等于真实计数。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_grants_and_releases_keep_the_active_gauge_equal_to_the_counter() {
    let _lock = super::metric_lock().await;
    let pod = format!("pod-gauge-{}", std::process::id());
    let mut quota = ConnQuota::new(config());
    std::sync::Arc::get_mut(&mut quota)
        .expect("fresh quota is uniquely owned")
        .pod_id = pod.clone();
    let threads = 8usize;
    let per_thread = 500usize;
    let total = threads * per_thread;

    // 第一次并发阶段：所有线程完成 grant 后在 arrived 等主线程读数，读数后才放行 release。
    let start = std::sync::Arc::new(std::sync::Barrier::new(threads + 1));
    let arrived = std::sync::Arc::new(std::sync::Barrier::new(threads + 1));
    let go = std::sync::Arc::new(std::sync::Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let quota = std::sync::Arc::clone(&quota);
            let start = std::sync::Arc::clone(&start);
            let arrived = std::sync::Arc::clone(&arrived);
            let go = std::sync::Arc::clone(&go);
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..per_thread {
                    quota.on_grant_for_test();
                }
                arrived.wait();
                go.wait();
                for _ in 0..per_thread {
                    quota.spawn_release_for_test("db-1", "session");
                }
            })
        })
        .collect();
    start.wait();
    arrived.wait();
    assert_eq!(
        quota.active_local_for_test() as usize,
        total,
        "all grants must complete before the mid-point check"
    );
    assert_eq!(
        active_gauge_value(&pod) as usize,
        total,
        "the active gauge must match the atomic counter after concurrent grants"
    );
    go.wait();
    for handle in handles {
        handle.join().expect("grant thread must not panic");
    }
    assert_eq!(quota.active_local_for_test(), 0);
    assert_eq!(
        active_gauge_value(&pod) as usize,
        0,
        "the active gauge must return to zero after every release"
    );

    // 排队 gauge 与本地排队计数同步：并发入队/出队后分别回到基线。
    let baseline = super::metric_value("admission_conn_quota_queued");
    let start = std::sync::Arc::new(std::sync::Barrier::new(threads + 1));
    let arrived = std::sync::Arc::new(std::sync::Barrier::new(threads + 1));
    let go = std::sync::Arc::new(std::sync::Barrier::new(threads + 1));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let quota = std::sync::Arc::clone(&quota);
            let start = std::sync::Arc::clone(&start);
            let arrived = std::sync::Arc::clone(&arrived);
            let go = std::sync::Arc::clone(&go);
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..per_thread {
                    quota.queued_add_for_test();
                }
                arrived.wait();
                go.wait();
                for _ in 0..per_thread {
                    quota.queued_remove_for_test();
                }
            })
        })
        .collect();
    start.wait();
    arrived.wait();
    assert_eq!(
        quota.queued_local_for_test() as usize,
        total,
        "all queued events must be applied before the mid-point check"
    );
    let queued = super::metric_value("admission_conn_quota_queued");
    assert!(
        (queued - (baseline + total as f64)).abs() < 1e-9,
        "the queued gauge must match the concurrent queued events: {queued}"
    );
    go.wait();
    for handle in handles {
        handle.join().expect("queued thread must not panic");
    }
    assert_eq!(quota.queued_local_for_test(), 0);
    let queued = super::metric_value("admission_conn_quota_queued");
    assert!(
        (queued - baseline).abs() < 1e-9,
        "the queued gauge must return to its baseline after every leave: {queued}"
    );
}

/// 运维放通优先于预热与刷新：prepare/resolve 不读存储、不登记新库；已登记库全部加载后刷新也跳过读取。
#[tokio::test(start_paused = true)]
async fn short_circuit_bypass_does_zero_storage_io() {
    let (quota, store) = quota_with_store(config());
    quota.apply_runtime_snapshot(Some(r#"{"conn_quota_short_circuit": true}"#));
    let ctx = ctx_with_db("db-2");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(true))));

    quota.prepare(&ctx).await;
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Bypassed),
        "an enabled db must be bypassed while short circuit is set"
    );
    assert_eq!(
        store.epoch_calls(),
        0,
        "prepare on bypass must not read epoch"
    );
    assert_eq!(
        store.get_key_calls(),
        0,
        "prepare/resolve on bypass must not read enablement keys"
    );
    assert_eq!(
        store.replicas_calls(),
        0,
        "prepare/resolve on bypass must not read the replica list"
    );
    assert_eq!(store.acquire_calls(), 0);

    // 已登记库在放通前都已加载：刷新直接短路，零存储往返。
    quota.refresh().await;
    assert_eq!(
        store.epoch_calls(),
        0,
        "bypass refresh must skip epoch reads"
    );
    assert_eq!(
        store.get_key_calls(),
        0,
        "bypass refresh must skip enablement key reads"
    );
    assert_eq!(
        store.replicas_calls(),
        0,
        "bypass refresh must skip replica reads"
    );
}

/// 放通期间即使存在已登记未加载库且存储不可用，刷新也零存储调用；解除放通后恢复读取。
#[tokio::test(start_paused = true)]
async fn short_circuit_bypass_skips_refresh_with_unloaded_db_and_unavailable_store() {
    let store = std::sync::Arc::new(MemoryQuotaStore::default());
    store.set_unavailable(true);
    let quota = ConnQuota::new(config());
    quota.attach_store(store.clone());
    let ctx = ctx_with_db("db-off");
    ctx.set_conn_quota_policy(Some(policy_with_enabled(200, Some(false))));
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));

    quota.apply_runtime_snapshot(Some(r#"{"conn_quota_short_circuit": true}"#));
    quota.prepare(&ctx).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Disabled));
    for _ in 0..3 {
        quota.refresh().await;
    }
    assert_eq!(
        store.epoch_calls(),
        0,
        "bypass refresh must skip epoch reads"
    );
    assert_eq!(
        store.get_key_calls(),
        0,
        "bypass refresh must skip enablement reads even with an unloaded db"
    );
    assert_eq!(
        store.replicas_calls(),
        0,
        "bypass refresh must skip replica reads"
    );
    assert_eq!(store.acquire_calls(), 0);
    assert_eq!(store.wake_calls(), 0);
    assert_eq!(store.epoch(), None, "bypass must not install an epoch");

    quota.apply_runtime_snapshot(None);
    quota.refresh().await;
    assert!(
        store.epoch_calls() >= 1,
        "refresh must resume reading the store once bypass is cleared"
    );
    assert!(store.get_key_calls() >= 1);
    assert!(store.replicas_calls() >= 1);
}
