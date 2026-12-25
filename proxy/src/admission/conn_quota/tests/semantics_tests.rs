//! 共享状态的语义用例：占用上限、释放回归、双副本求和、令牌桶、队列与心跳。
//!
//! 内存替身与 Lua 脚本同语义（见 `memory_store` 的模块注释）：这些用例断言的是判定行为
//! （求和、上限、令牌、队列顺序、epoch 撤销），不是脚本字面量。

use super::super::config::ConnQuotaConfig;
use super::super::store::{
    AcquireOutcome, EpochOutcome, HeartbeatOutcome, PollOutcome, QuotaReject, QuotaStore,
    WakeOutcome,
};
use super::{config, request, request_with_replicas};

fn cfg_with(active_limit: u32, rate: u32, burst: u32, max_queued: u32) -> ConnQuotaConfig {
    ConnQuotaConfig {
        active_limit,
        connection_rate: rate,
        connection_burst: burst,
        max_queued,
        ..config()
    }
}

/// 上限被占满时拒绝，水位取全部副本求和后的真实值。
#[tokio::test]
async fn acquire_rejects_after_the_active_limit() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 100, 100, 2);
    assert_eq!(
        store.acquire(&request(&store, "s1", "pod-a", cfg)).await,
        AcquireOutcome::Granted { active: 1 }
    );
    assert_eq!(
        store.acquire(&request(&store, "s2", "pod-a", cfg)).await,
        AcquireOutcome::Granted { active: 2 }
    );
    assert_eq!(
        store.acquire(&request(&store, "s3", "pod-a", cfg)).await,
        AcquireOutcome::Queued {
            active: 2,
            position: 1
        },
        "the third session must wait in the bounded queue, reporting the summed watermark"
    );
    let no_queue = cfg_with(2, 100, 100, 0);
    assert_eq!(
        store
            .acquire(&request(&store, "s4", "pod-a", no_queue))
            .await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Exhausted,
            active: 2,
        },
        "without a queue an over-limit connection is rejected with the real watermark"
    );
}

/// 释放一个额度后回归：下一次占用成功。
#[tokio::test]
async fn release_returns_one_slot() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(1, 100, 100, 0);
    assert!(matches!(
        store.acquire(&request(&store, "s1", "pod-a", cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    assert!(matches!(
        store.acquire(&request(&store, "s2", "pod-a", cfg)).await,
        AcquireOutcome::Rejected { .. }
    ));
    store.release("db-1", "pod-a", "s1").await;
    assert_eq!(store.active("db-1", "pod-a"), 0);
    assert_eq!(
        store.acquire(&request(&store, "s3", "pod-a", cfg)).await,
        AcquireOutcome::Granted { active: 1 },
        "the released slot must be usable again"
    );
}

/// 内存替身的 epoch 镜像按租约 TTL 过期、心跳续期；镜像过期后新 epoch 才放行，且持久速率桶
/// 在 epoch 变化时按满容量重置（与 Lua 的桶 epoch 语义一致）。
#[tokio::test]
async fn epoch_mirror_expiry_resets_the_persistent_rate_bucket_for_a_new_epoch() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 0, 1, 0);
    store.set_epoch(Some(1));
    assert_eq!(
        store.acquire(&request(&store, "old", "pod-a", cfg)).await,
        AcquireOutcome::Granted { active: 1 },
        "the old epoch starts from the full burst bucket"
    );
    let mut new_epoch = request(&store, "new", "pod-a", cfg);
    new_epoch.epoch = 2;
    assert_eq!(
        store.acquire(&new_epoch).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::EpochMismatch,
            active: 0,
        },
        "an unexpired old epoch mirror must reject the new epoch"
    );

    store.advance(std::time::Duration::from_secs(20));
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "old", 1, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::Ok,
        "a live old-epoch session heartbeat must renew the mirror inside the lease window"
    );
    assert_eq!(
        store.acquire(&new_epoch).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::EpochMismatch,
            active: 0,
        },
        "the heartbeated mirror must still reject the new epoch"
    );

    store.advance(std::time::Duration::from_secs(31));
    new_epoch.now_ms = store.now();
    assert_eq!(
        store.acquire(&new_epoch).await,
        AcquireOutcome::Granted { active: 1 },
        "after mirror/usage expiry the new epoch must be granted with a reset bucket"
    );
    let mut second = new_epoch.clone();
    second.session_id = "second".to_owned();
    second.now_ms = store.now();
    assert_eq!(
        store.acquire(&second).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::RateLimited,
            active: 1,
        },
        "the reset bucket must grant exactly one burst token for the new epoch"
    );
}

/// Redis 清空：全局 epoch、镜像、usage、队列、令牌桶、副本表与只读键一起清掉，epoch_serial 高水位保留。
#[tokio::test]
async fn epoch_key_wipe_clears_old_epoch_state_and_keeps_reinstall_serial() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 0, 1, 0);
    store.set_key(super::super::keys::CONN_QUOTA_ENABLE_KEY, "on");
    store.set_epoch(Some(1));
    assert!(matches!(
        store.acquire(&request(&store, "old", "pod-a", cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(store.active_total("db-1"), 1);

    store.set_epoch(None);
    assert_eq!(store.epoch(), None);
    assert_eq!(store.active_total("db-1"), 0);
    assert_eq!(
        store
            .get_key(super::super::keys::CONN_QUOTA_ENABLE_KEY)
            .await,
        Ok(None),
        "read-only keys are cleared with the rest of the wiped Redis keyspace"
    );
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "old", 1, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::Gone,
        "old-epoch heartbeat must not revive the wiped lease"
    );
    assert_eq!(
        store.epoch_check(None).await,
        EpochOutcome::Installed { epoch: 2 },
        "reinstall must keep the monotonic serial high-water mark"
    );
    let mut new_epoch = request(&store, "new", "pod-a", cfg);
    new_epoch.epoch = 2;
    assert_eq!(
        store.acquire(&new_epoch).await,
        AcquireOutcome::Granted { active: 1 },
        "a new epoch must grant immediately after the wipe reinstall"
    );
}

/// 双副本求和：只看本副本会超卖，求和后第三个占用被拒。
#[tokio::test]
async fn dual_replica_counters_are_summed_across_pods() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 100, 100, 0);
    let replicas = ["pod-a", "pod-b"];
    assert!(matches!(
        store
            .acquire(&request_with_replicas(&store, "s1", "pod-a", cfg, &replicas))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    assert!(matches!(
        store
            .acquire(&request_with_replicas(&store, "s2", "pod-b", cfg, &replicas))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(
        store
            .acquire(&request_with_replicas(&store, "s3", "pod-a", cfg, &replicas))
            .await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Exhausted,
            active: 2,
        },
        "pod-a alone holds one lease; the limit is only enforced by summing pod-b"
    );
    assert_eq!(store.active_total("db-1"), 2);
}

/// 副本清单不含本副本：替身与生产 `usage_pods` 同一归一化（补回本副本），并计入对端占用。
#[tokio::test]
async fn a_replica_list_without_the_local_pod_is_normalized_to_include_local() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 100, 100, 0);
    assert_eq!(
        store
            .acquire(&request_with_replicas(
                &store,
                "peer",
                "pod-b",
                cfg,
                &["pod-b"],
            ))
            .await,
        AcquireOutcome::Granted { active: 1 },
        "the peer replica first holds one lease"
    );
    assert_eq!(
        store
            .acquire(&request_with_replicas(
                &store,
                "local",
                "pod-a",
                cfg,
                &["pod-b"],
            ))
            .await,
        AcquireOutcome::Granted { active: 2 },
        "the missing local pod is normalized back in and the peer lease is summed"
    );
    assert_eq!(
        store
            .acquire(&request_with_replicas(
                &store,
                "third",
                "pod-a",
                cfg,
                &["pod-b"],
            ))
            .await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Exhausted,
            active: 2,
        },
        "the normalized list must still enforce the shared active limit"
    );
}

/// 令牌桶：容量耗尽后按 `rate_limited` 拒绝（上限远未满）。
#[tokio::test]
async fn token_bucket_rejects_when_exhausted() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(100, 0, 1, 0);
    assert!(matches!(
        store.acquire(&request(&store, "s1", "pod-a", cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(
        store.acquire(&request(&store, "s2", "pod-a", cfg)).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::RateLimited,
            active: 1,
        },
        "with rate 0 the only token is the initial burst capacity"
    );
    // 补令牌后恢复：rate 100/s，推进 50ms 补 5 个。
    let cfg = cfg_with(100, 100, 1, 0);
    store.advance(std::time::Duration::from_millis(50));
    assert!(matches!(
        store.acquire(&request(&store, "s3", "pod-a", cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
}

/// `rate > 0` 而 `burst = 0`：按速率匀速放行，不是零容量桶。
///
/// 容量口径是 `max(rate, 1)`：`rate = 1` 时容量 1，首连放行、紧接的第二连按 `rate_limited`
/// 拒绝、推进 1s 补回一个令牌后再放行。照旧把 `burst` 当容量（零容量）时首连就被拒，本用例的
/// 第一条断言即红。
#[tokio::test]
async fn a_zero_burst_connection_bucket_lets_the_configured_rate_through() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(100, 1, 0, 0);
    assert_eq!(
        store.acquire(&request(&store, "s1", "pod-a", cfg)).await,
        AcquireOutcome::Granted { active: 1 },
        "the first connection must pass a rate-only bucket"
    );
    assert_eq!(
        store.acquire(&request(&store, "s2", "pod-a", cfg)).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::RateLimited,
            active: 1,
        },
        "a rate-only bucket holds max(rate, 1) tokens, so an immediate second connection is limited"
    );
    store.advance(std::time::Duration::from_secs(1));
    assert_eq!(
        store.acquire(&request(&store, "s3", "pod-a", cfg)).await,
        AcquireOutcome::Granted { active: 2 },
        "one second later the bucket has refilled exactly one token"
    );
}

/// 队满立即拒绝；释放后队首出队并占用，队列顺序按入队时刻。
#[tokio::test]
async fn queue_is_bounded_and_fifo() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(1, 100, 100, 2);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", "pod-a", cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(
        store.acquire(&request(&store, "q1", "pod-a", cfg)).await,
        AcquireOutcome::Queued {
            active: 1,
            position: 1
        }
    );
    assert_eq!(
        store.acquire(&request(&store, "q2", "pod-a", cfg)).await,
        AcquireOutcome::Queued {
            active: 1,
            position: 2
        }
    );
    assert_eq!(
        store.acquire(&request(&store, "q3", "pod-a", cfg)).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Exhausted,
            active: 1,
        },
        "a full queue rejects immediately"
    );
    assert_eq!(
        store.queue_members("db-1"),
        vec!["q1".to_owned(), "q2".to_owned()]
    );

    // 队尾轮询：不是队首（水位带回真实求和值 1）。
    assert_eq!(
        store.queue_poll(&request(&store, "q2", "pod-a", cfg)).await,
        PollOutcome::NotHead {
            active: 1,
            position: 2
        }
    );
    store.release("db-1", "pod-a", "holder").await;
    assert_eq!(
        store.queue_poll(&request(&store, "q1", "pod-a", cfg)).await,
        PollOutcome::Granted { active: 1 }
    );
    assert_eq!(store.queue_members("db-1"), vec!["q2".to_owned()]);
    store.release("db-1", "pod-a", "q1").await;
    assert_eq!(
        store.queue_poll(&request(&store, "q2", "pod-a", cfg)).await,
        PollOutcome::Granted { active: 1 }
    );
    assert!(store.queue_members("db-1").is_empty());
}

/// 队列轮询不得在 epoch 镜像缺失时凭旧 epoch 授予：镜像 30s 过期后必须按 epoch_mismatch
/// 出队拒绝，不能把过期队列成员重新登记为有效租约。
#[tokio::test]
async fn queue_poll_requires_a_live_matching_epoch_mirror() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let mut cfg = cfg_with(1, 100, 100, 4);
    cfg.queue_timeout_ms = 60_000;
    assert_eq!(
        store
            .acquire(&request(&store, "holder", "pod-a", cfg))
            .await,
        AcquireOutcome::Granted { active: 1 }
    );
    assert_eq!(
        store
            .acquire(&request(&store, "waiter", "pod-a", cfg))
            .await,
        AcquireOutcome::Queued {
            active: 1,
            position: 1
        }
    );
    // 在镜像过期前轮询一次，把队列键 TTL 续到 30s 以后；随后释放 holder 让占用归零。
    store.advance(std::time::Duration::from_secs(20));
    assert_eq!(
        store
            .queue_poll(&request(&store, "waiter", "pod-a", cfg))
            .await,
        PollOutcome::NotHead {
            active: 1,
            position: 1
        }
    );
    store.release("db-1", "pod-a", "holder").await;
    // 越过镜像 30s TTL，队列成员仍在自己的超时窗口内。
    store.advance(std::time::Duration::from_secs(11));
    assert_eq!(
        store
            .queue_poll(&request(&store, "waiter", "pod-a", cfg))
            .await,
        PollOutcome::Rejected {
            reason: QuotaReject::EpochMismatch,
            active: 0,
        },
        "a missing epoch mirror must reject instead of granting a stale epoch"
    );
    assert!(store.queue_members("db-1").is_empty());
    assert_eq!(store.active_total("db-1"), 0);
}

/// 队首失效（pod 崩溃/会话取消）后按龄回收：后续等待者补位并出队，不会被饿死。
///
/// 去掉按龄回收，队首成员永远留在 ZSET 里：q2 轮询拿到 `NotHead{position:1}`，
/// 额度空出也不会被它占用。
#[tokio::test]
async fn a_stale_queue_head_is_reclaimed_and_the_next_waiter_proceeds() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(1, 100, 100, 2);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", "pod-a", cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    // 队首成员入队后「崩溃」：不再轮询。
    assert_eq!(
        store
            .acquire(&request(&store, "stale-head", "pod-a", cfg))
            .await,
        AcquireOutcome::Queued {
            active: 1,
            position: 1
        }
    );
    // 半个超时后第二名等待者入队；再推半个超时，队首已失效而第二名仍在自己的预算内。
    store.advance(std::time::Duration::from_millis(60));
    assert_eq!(
        store
            .acquire(&request(&store, "waiter", "pod-a", cfg))
            .await,
        AcquireOutcome::Queued {
            active: 1,
            position: 2
        }
    );
    store.advance(std::time::Duration::from_millis(160));
    // 额度空出：等待者轮询时应先回收失效队首，自己成为队首并拿到租约。
    store.release("db-1", "pod-a", "holder").await;
    assert_eq!(
        store
            .queue_poll(&request(&store, "waiter", "pod-a", cfg))
            .await,
        PollOutcome::Granted { active: 1 },
        "a waiting session must proceed once the stale head is reclaimed"
    );
    assert_eq!(store.queue_members("db-1"), Vec::<String>::new());
}

/// 脚本执行了但返回错误：占用只活到自己的租约到期，不会被别的会话心跳续期。
///
/// 计数若回到单一计数器并由任意心跳续期，`active_total` 会在 31s 后仍为 2（幽灵占用永久偏高）；
/// 这里断言它在租约到期后回落到 1，且真实会话的心跳不会把幽灵一起续上。
#[tokio::test]
async fn an_executed_but_failed_acquire_expires_with_its_lease() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 100, 100, 0);
    // 一条真实租约（会被心跳续期）。
    assert!(matches!(
        store.acquire(&request(&store, "real", "pod-a", cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    // 一条「脚本已执行、响应丢失」的占用：调用方看到 Unavailable，但账本已记下。
    store.set_fail_after_execute(true);
    assert_eq!(
        store
            .acquire(&request(&store, "phantom", "pod-a", cfg))
            .await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Unavailable,
            active: 1,
        }
    );
    store.set_fail_after_execute(false);
    assert_eq!(store.active_total("db-1"), 2);

    // 20s 时真实会话心跳：只续自己，不续幽灵。
    store.advance(std::time::Duration::from_secs(20));
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "real", 1, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::Ok
    );
    // 31s：幽灵的租约已到期，真实会话仍被续期。
    store.advance(std::time::Duration::from_secs(11));
    assert_eq!(
        store.active_total("db-1"),
        1,
        "the phantom lease must expire instead of being renewed by other sessions"
    );
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "real", 1, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::Ok,
        "the registered lease must stay renewable"
    );
}

/// 已出队的成员再轮询返回 `gone`（超时/断连路径会主动出队）。
#[tokio::test]
async fn polling_a_gone_member_reports_gone() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(1, 100, 100, 2);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", "pod-a", cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    store.queue_leave("db-1", "gone-session").await;
    assert_eq!(
        store
            .queue_poll(&request(&store, "gone-session", "pod-a", cfg))
            .await,
        PollOutcome::Gone
    );
}

/// 心跳续期本副本计数键 TTL；epoch 不一致返回 `epoch_mismatch`。
#[tokio::test]
async fn heartbeat_renews_lease_and_detects_epoch_change() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    let cfg = cfg_with(2, 100, 100, 0);
    assert!(matches!(
        store.acquire(&request(&store, "s1", "pod-a", cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "s1", 1, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::Ok
    );
    store.advance(std::time::Duration::from_secs(15));
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "s1", 1, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::Ok
    );
    let ttl = store
        .ttl_left("db-1", "pod-a")
        .expect("lease key must exist");
    assert_eq!(
        ttl,
        super::super::config::LEASE_TTL,
        "heartbeat must renew the TTL"
    );
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", "s1", 2, super::super::config::LEASE_TTL)
            .await,
        HeartbeatOutcome::EpochMismatch,
        "a heartbeat from another epoch must be revoked"
    );
}

/// 唤醒令牌桶：预置 0 个令牌即被限速；0/0 的组合是「不限唤醒」而不是零容量。
#[tokio::test]
async fn wake_bucket_limits_when_empty() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    store.set_wake_tokens("db-1", 0.0);
    assert_eq!(
        store
            .wake_take("db-1", 0, 1, super::super::config::LEASE_TTL)
            .await,
        WakeOutcome::Limited
    );
    store.set_wake_tokens("db-1", 1.0);
    assert_eq!(
        store
            .wake_take("db-1", 0, 1, super::super::config::LEASE_TTL)
            .await,
        WakeOutcome::Granted
    );
    assert_eq!(
        store
            .wake_take("db-1", 0, 0, super::super::config::LEASE_TTL)
            .await,
        WakeOutcome::Granted,
        "an all-zero wake bucket means unlimited, not zero capacity"
    );
}
