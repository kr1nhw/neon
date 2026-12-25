//! 唤醒令牌用例：桶空时拒绝且不触发占用；配额拒绝回补令牌；console 入口不扣令牌。

use std::time::Duration;

use super::super::config::ConnQuotaConfig;
use super::super::store::{AcquireOutcome, QuotaReject, QuotaStore, WakeOutcome};
use super::{FLOAT_TOLERANCE, config, ctx_with_db, effective, quota_with_store_at_epoch, request};
use crate::admission::AdmissionEntry;

/// 桶空后按小于 1/rate 的间隔连续取令牌：小数余量持续累积，按速率放行而不是永远限速。
#[tokio::test]
async fn rapid_partial_wake_refills_accumulate_to_the_rate() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let ttl = super::super::config::LEASE_TTL;
    store.set_wake_tokens("db-1", 0.0);
    assert_eq!(
        store.wake_take("db-1", 10, 20, ttl).await,
        WakeOutcome::Limited
    );
    store.advance(Duration::from_millis(50));
    assert_eq!(
        store.wake_take("db-1", 10, 20, ttl).await,
        WakeOutcome::Limited,
        "half a token must stay below the grant threshold"
    );
    store.advance(Duration::from_millis(50));
    assert_eq!(
        store.wake_take("db-1", 10, 20, ttl).await,
        WakeOutcome::Granted,
        "two 50ms partial refills at rate 10/s must accumulate to one token"
    );
    store.advance(Duration::from_millis(50));
    assert_eq!(
        store.wake_take("db-1", 10, 20, ttl).await,
        WakeOutcome::Limited
    );
    store.advance(Duration::from_millis(50));
    assert_eq!(
        store.wake_take("db-1", 10, 20, ttl).await,
        WakeOutcome::Granted,
        "the bucket must keep granting one token per 100ms"
    );
}

/// 唤醒令牌不足：连接按 `wake_limited` 拒绝，且不进入占用流程（唤醒调用方由上层保证不发起）。
#[tokio::test(start_paused = true)]
async fn empty_wake_bucket_rejects_without_touching_the_quota() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    // 显式启用唤醒桶（容量 1、不补令牌）并预置为空：这才是「桶空」，不是「不限唤醒」。
    cfg.wake_rate = 0;
    cfg.wake_burst = 1;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    store.set_wake_tokens("db-1", 0.0);
    let ctx = ctx_with_db("db-1");
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("an empty wake bucket must reject");
    assert_eq!(err.reject(), QuotaReject::WakeLimited);
    assert_eq!(
        store.acquire_calls(),
        0,
        "a wake-limited connection must not reach the lease script"
    );
    assert_eq!(store.active_total("db-1"), 0);
}

/// 只配 `active_limit`（其余参数 0）：唤醒与速率桶都不判定，连接按活跃上限放行。
///
/// 去掉「两项都为 0 = 不限」后，第一条连接就会因 `wake_limited` 被拒（`admit` 返回
/// `WakeLimited`），本用例失败；`wake_calls` 仍为 0 证明不限唤醒时连脚本都不读。
#[tokio::test(start_paused = true)]
async fn active_limit_alone_admits_without_bucket_rejections() {
    let cfg = ConnQuotaConfig {
        active_limit: 2,
        ..ConnQuotaConfig::default()
    };
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let ctx = ctx_with_db("db-1");
    let second_ctx = ctx_with_db("db-1");
    let first = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the first connection must not be rejected by an all-zero wake bucket");
    let second = quota
        .admit(&second_ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the second connection must pass the disabled bucket too");
    assert_eq!(store.active_total("db-1"), 2);
    assert_eq!(
        store.wake_calls(),
        0,
        "an unlimited wake bucket must not cost a redis round trip"
    );
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("a third connection must hit the active limit");
    assert_eq!(
        err.reject(),
        QuotaReject::Exhausted,
        "the third connection must be rejected by active_limit, not by a bucket"
    );
    first.release();
    second.release();
}

/// 配额拒绝时回补唤醒令牌：一次拒绝不消耗唤醒预算。
#[tokio::test(start_paused = true)]
async fn quota_rejection_refunds_the_wake_token() {
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 0;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let ctx = ctx_with_db("db-1");
    store.set_wake_tokens("db-1", 10.0);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    let wake_before = store.wake_tokens("db-1");
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("a full quota with no queue must reject");
    assert_eq!(err.reject(), QuotaReject::Exhausted);
    assert!(
        (store.wake_tokens("db-1") - wake_before).abs() < FLOAT_TOLERANCE,
        "the wake token must be refunded when the quota rejects"
    );
    assert_eq!(
        store.wake_calls(),
        1,
        "a tcp connection must read the shared wake bucket exactly once"
    );
    assert_eq!(
        store.wake_refund_calls(),
        1,
        "a token that was taken must be refunded exactly once"
    );
}

/// 「不限唤醒」的部署在配额拒绝时不产生回补命令：没取过令牌就不回补。
///
/// 回补无条件执行时，`active_limit` 打满的拒绝风暴里每一条拒绝都会多一次 `HINCRBY` 与
/// `EXPIRE`；这里断言唤醒桶零读取、回补零调用。
#[tokio::test(start_paused = true)]
async fn an_unlimited_wake_bucket_refunds_nothing_on_a_quota_rejection() {
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 0;
    cfg.wake_rate = 0;
    cfg.wake_burst = 0;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    // 先占满上限（直接走共享状态，不经 `admit`，避免消耗唤醒预算）。
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a full quota with no queue must reject");
    assert_eq!(err.reject(), QuotaReject::Exhausted);
    assert_eq!(
        store.wake_calls(),
        0,
        "an unlimited wake bucket must not be read at all"
    );
    assert_eq!(
        store.wake_refund_calls(),
        0,
        "no token was taken, so a rejection must not refund one"
    );
}

/// 只配 `wake_rate`（`wake_burst = 0`）：唤醒桶容量取 `max(rate, 1)`，首连被放行。
///
/// 容量仍按 `burst` 取（零容量）时首连按 `wake_limited` 被拒，本用例在 `admit` 处失败。
#[tokio::test(start_paused = true)]
async fn a_zero_burst_wake_bucket_lets_the_configured_rate_through() {
    let _lock = super::metric_lock().await;
    let cfg = ConnQuotaConfig {
        active_limit: 4,
        wake_rate: 1,
        ..ConnQuotaConfig::default()
    };
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let lease = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect("a rate-only wake bucket must let the first connection through");
    assert_eq!(
        store.wake_calls(),
        1,
        "the rate-only wake bucket is still read once"
    );
    let second = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a rate-only wake bucket holds max(rate, 1) = 1 token");
    assert_eq!(second.reject(), QuotaReject::WakeLimited);
    lease.release();
}

/// 正常放行消耗一个唤醒令牌（不误回补）。
#[tokio::test(start_paused = true)]
async fn granted_session_consumes_one_wake_token() {
    let (quota, store) = quota_with_store_at_epoch(config());
    store.set_wake_tokens("db-1", 10.0);
    let ctx = ctx_with_db("db-1");
    let lease = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("the quota is free");
    assert_eq!(
        store.wake_calls(),
        1,
        "a tcp connection must read the shared wake bucket exactly once"
    );
    assert!(
        (store.wake_tokens("db-1") - 9.0).abs() < FLOAT_TOLERANCE,
        "a granted session consumes exactly one wake token"
    );
    lease.release();
}

/// console 入口不扣唤醒令牌：桶键只按库计、与 TCP 入口共用，取令牌会污染同库桶。
///
/// console-redirect 入口由控制台侧唤醒（本入口的 `wake_compute` 是本地空实现），取令牌只会
/// 把同库的 `wake_rate`/`wake_burst` 打空，让 TCP 新连接反被 `wake_limited` 拒。这里把桶预置
/// 为空：console 会话必须拿到租约（活跃额度照旧占用），且共享桶零读取、零回补、数值不变；
/// 同一个空桶对随后的 TCP 连接仍然生效，证明 console 放行不是把桶整体关掉。
#[tokio::test(start_paused = true)]
async fn a_console_entry_never_consumes_a_wake_token() {
    // 本用例末尾让 TCP 入口命中唤醒限速，会累加进程级拒绝计数：先取锁，避免与指标用例互相污染。
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.wake_rate = 0;
    cfg.wake_burst = 1;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    store.set_wake_tokens("db-1", 0.0);
    let console_lease = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Console,
        )
        .await
        .expect("the console entry must not be rejected by the shared wake bucket");
    assert_eq!(
        store.wake_calls(),
        0,
        "the console entry must not read the shared wake bucket"
    );
    assert_eq!(
        store.wake_refund_calls(),
        0,
        "the console entry must not refill the shared wake bucket"
    );
    assert!(
        store.wake_tokens("db-1").abs() < FLOAT_TOLERANCE,
        "the shared wake bucket must stay untouched by the console entry"
    );
    assert_eq!(
        store.active_total("db-1"),
        1,
        "a console session still holds an active lease"
    );
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("the same empty bucket must still limit a tcp connection");
    assert_eq!(err.reject(), QuotaReject::WakeLimited);
    console_lease.release();
}

/// 回补后的令牌数按配置容量封顶：重复回补不会把桶抬高到 `wake_burst` 之上。
#[tokio::test]
async fn wake_refund_never_exceeds_the_configured_burst() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    store.set_wake_tokens("db-1", 5.0);
    store.wake_refund("db-1", 0, 5).await;
    assert!(
        (store.wake_tokens("db-1") - 5.0).abs() < FLOAT_TOLERANCE,
        "a refund must cap tokens at the configured burst"
    );
    store.set_wake_tokens("db-1", 0.0);
    store.wake_refund("db-1", 0, 5).await;
    assert!(
        (store.wake_tokens("db-1") - 1.0).abs() < FLOAT_TOLERANCE,
        "refunding an empty bucket restores exactly one token"
    );
}

/// 准入链路把生效容量 `wake_burst`（而非 `wake_rate`）传给回补：桶预置在容量上限、被拒绝后
/// 必须回到上限。回补错传 `wake_rate` 时令牌会掉到 10。
#[tokio::test(start_paused = true)]
async fn acquire_refund_caps_at_the_configured_burst_on_quota_rejection() {
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 0;
    cfg.wake_rate = 10;
    cfg.wake_burst = 20;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    store.set_wake_tokens("db-1", 20.0);
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a full quota with no queue must reject");
    assert_eq!(err.reject(), QuotaReject::Exhausted);
    assert!(
        (store.wake_tokens("db-1") - 20.0).abs() < FLOAT_TOLERANCE,
        "a rejected connection must refund the wake token up to wake_burst: {}",
        store.wake_tokens("db-1")
    );
}

/// 只配 `wake_rate`（`wake_burst = 0`）时回补容量取 `max(rate, 1)`：桶预置在容量上限 10、
/// 被拒绝后回到 10；回补错传 `wake_burst` 会把令牌清到 0。
#[tokio::test(start_paused = true)]
async fn acquire_refund_caps_at_the_rate_when_burst_is_zero() {
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 0;
    cfg.wake_rate = 10;
    cfg.wake_burst = 0;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    store.set_wake_tokens("db-1", 10.0);
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a full quota with no queue must reject");
    assert_eq!(err.reject(), QuotaReject::Exhausted);
    assert!(
        (store.wake_tokens("db-1") - 10.0).abs() < FLOAT_TOLERANCE,
        "a zero-burst wake bucket must refund up to max(wake_rate, 1): {}",
        store.wake_tokens("db-1")
    );
}

/// 高频取令牌时小数余量持续累积：速率 10/s、每 80ms 取一次，25 次共 2s 应恰好放行 20 次。
///
/// 每次限速都把余量向下取整（或把补充锚点重置到当前时刻）会丢掉 0.8/秒级的余量，
/// 长期放行速率远低于配置值。
#[tokio::test]
async fn wake_rate_keeps_fractional_tokens_across_frequent_limited_calls() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let ttl = super::super::config::LEASE_TTL;
    store.set_wake_tokens("db-1", 0.0);
    let mut granted = 0;
    for _ in 0..25 {
        store.advance(Duration::from_millis(80));
        if store.wake_take("db-1", 10, 20, ttl).await == WakeOutcome::Granted {
            granted += 1;
        }
    }
    assert_eq!(
        granted, 20,
        "25 calls 80ms apart at rate 10/s must accumulate to exactly 20 tokens"
    );
}

/// 建连速率桶与唤醒桶同口径：高频尝试时保留小数余量与补充锚点。
#[tokio::test]
async fn connection_rate_bucket_keeps_fractional_tokens_across_frequent_calls() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = ConnQuotaConfig {
        active_limit: 100,
        connection_rate: 10,
        connection_burst: 0,
        max_queued: 0,
        queue_timeout_ms: 3_000,
        wake_rate: 0,
        wake_burst: 0,
    };
    for index in 0..10 {
        assert!(matches!(
            store
                .acquire(&request(&store, &format!("drain-{index}"), "pod-a", cfg))
                .await,
            AcquireOutcome::Granted { .. }
        ));
    }
    let mut granted = 0;
    for index in 0..25 {
        store.advance(Duration::from_millis(80));
        if matches!(
            store
                .acquire(&request(&store, &format!("probe-{index}"), "pod-a", cfg))
                .await,
            AcquireOutcome::Granted { .. }
        ) {
            granted += 1;
        }
    }
    assert_eq!(
        granted, 20,
        "the connection rate bucket must preserve fractional refill just like the wake bucket"
    );
}

/// 令牌桶 TTL 与租约 TTL 解耦：`rate = 0` 的纯突发桶持久化，闲置超过租约周期也不会回满；
/// `rate > 0` 时 TTL 至少覆盖自然补满窗口（即使该窗口大于 30s 租约）。
#[tokio::test]
async fn token_buckets_keep_state_past_the_lease_ttl() {
    let ttl = super::super::config::LEASE_TTL;

    // 唤醒桶 rate = 0：持久化，闲置 31s 后仍是空桶。
    let store = super::super::memory_store::MemoryQuotaStore::default();
    assert_eq!(
        store.wake_take("db-1", 0, 1, ttl).await,
        WakeOutcome::Granted
    );
    assert_eq!(
        store.wake_bucket_ttl_left("db-1"),
        None,
        "a pure-burst wake bucket must not carry an expiry"
    );
    store.advance(ttl + Duration::from_secs(1));
    assert_eq!(
        store.wake_take("db-1", 0, 1, ttl).await,
        WakeOutcome::Limited,
        "idling past the lease TTL must not reset a pure-burst wake bucket to full"
    );

    // 唤醒桶 rate > 0：补满窗口 100s 大于租约 30s，TTL 覆盖 100s 窗口。
    assert_eq!(
        store.wake_take("db-2", 1, 100, ttl).await,
        WakeOutcome::Granted
    );
    let ttl_left = store
        .wake_bucket_ttl_left("db-2")
        .expect("a rate bucket carries an expiry");
    assert!(
        ttl_left > ttl && ttl_left >= Duration::from_secs(100),
        "a rate bucket TTL must cover the refill window: {ttl_left:?}"
    );

    // 建连速率桶 rate = 0 + burst 5：持久化，闲置 31s 后第 6 次仍按 rate_limited 拒绝。
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let burst_only = ConnQuotaConfig {
        active_limit: 100,
        connection_rate: 0,
        connection_burst: 5,
        max_queued: 0,
        queue_timeout_ms: 3_000,
        wake_rate: 0,
        wake_burst: 0,
    };
    for index in 0..5 {
        assert!(matches!(
            store
                .acquire(&request(&store, &format!("b-{index}"), "pod-a", burst_only))
                .await,
            AcquireOutcome::Granted { .. }
        ));
    }
    assert_eq!(
        store.rate_bucket_ttl_left("db-1"),
        None,
        "a pure-burst connection bucket must persist"
    );
    store.advance(ttl + Duration::from_secs(1));
    assert!(
        matches!(
            store
                .acquire(&request(&store, "b-after-idle", "pod-a", burst_only))
                .await,
            AcquireOutcome::Rejected {
                reason: QuotaReject::RateLimited,
                ..
            }
        ),
        "a pure-burst connection bucket must stay exhausted after idling past the lease TTL"
    );

    // 建连速率桶 rate > 0：补满窗口 100s 大于租约 30s。
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let long_window = ConnQuotaConfig {
        active_limit: 100,
        connection_rate: 1,
        connection_burst: 100,
        max_queued: 0,
        queue_timeout_ms: 3_000,
        wake_rate: 0,
        wake_burst: 0,
    };
    assert!(matches!(
        store
            .acquire(&request(&store, "long-1", "pod-a", long_window))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    let ttl_left = store
        .rate_bucket_ttl_left("db-1")
        .expect("a rate bucket carries an expiry");
    assert!(
        ttl_left > ttl && ttl_left >= Duration::from_secs(100),
        "a connection rate bucket TTL must cover the refill window: {ttl_left:?}"
    );
}
