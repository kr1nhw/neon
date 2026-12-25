//! 排队链路用例：等待超时、拒绝原因、唤醒令牌回补、先到者优先（先进先出）。

use std::time::Duration;

use super::super::memory_store::MemoryQuotaStore;
use super::super::store::{AcquireOutcome, PollOutcome, QuotaReject, QuotaStore};
use super::{FLOAT_TOLERANCE, config, ctx_with_db, effective, quota_with_store_at_epoch, request};
use crate::admission::AdmissionEntry;

/// 排队超过 `queue_timeout_ms` 拒绝 `queue_timeout`，并把唤醒令牌回补。
#[tokio::test(start_paused = true)]
async fn queue_wait_times_out_and_refunds_the_wake_token() {
    let _lock = super::metric_lock().await;
    let (quota, store) = quota_with_store_at_epoch(config());
    let ctx = ctx_with_db("db-1");
    store.set_wake_tokens("db-1", 10.0);
    // 上限 2 已被占满（同一副本两次占用）。
    for session in ["s1", "s2"] {
        assert!(matches!(
            store
                .acquire(&request(&store, session, quota.pod_id(), config()))
                .await,
            AcquireOutcome::Granted { .. }
        ));
    }
    let wake_before = store.wake_tokens("db-1");
    let err = quota
        .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("a full quota with a bounded queue must time out");
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    // 后台回补唤醒令牌，并让 Drop 里派生的出队任务跑完。
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        (store.wake_tokens("db-1") - wake_before).abs() < FLOAT_TOLERANCE,
        "a queue timeout must refund the wake token"
    );
    assert!(store.queue_members("db-1").is_empty());
}

/// 排队等待期间不占活跃额度：等待者不算进本副本计数。
#[tokio::test(start_paused = true)]
async fn queued_sessions_do_not_consume_active_quota() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 100;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let ctx = ctx_with_db("db-1");
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("the queue wait must expire");
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    assert_eq!(
        store.active_total("db-1"),
        1,
        "the waiting session must not add an active lease"
    );
    // 超时路径已出队：让 Drop 里派生的出队任务跑完。
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.queue_members("db-1"),
        Vec::<String>::new(),
        "a timed-out waiter must leave the queue"
    );
}

/// 队首等待者在额度释放后拿到租约；`poll_calls` 证明走了共享队列轮询而不是直接占用。
#[tokio::test(start_paused = true)]
async fn queue_head_is_granted_after_a_release() {
    let _lock = super::metric_lock().await;
    let (quota, store) = quota_with_store_at_epoch(config());
    let ctx = ctx_with_db("db-1");
    let pod = quota.pod_id().to_owned();
    for session in ["s1", "s2"] {
        assert!(matches!(
            store
                .acquire(&request(&store, session, &pod, config()))
                .await,
            AcquireOutcome::Granted { .. }
        ));
    }
    let release_pod = pod.clone();
    let release_store = store.clone();
    let waiter = tokio::spawn(async move {
        let lease = quota
            .admit(&ctx, &effective(config()), "app_rw", AdmissionEntry::Tcp)
            .await
            .expect("the queue head must be granted after a release");
        (lease, quota)
    });
    // 让等待者先入队，再释放一个额度。
    tokio::time::sleep(Duration::from_millis(20)).await;
    release_store.release("db-1", &release_pod, "s1").await;
    let (lease, quota) = waiter.await.expect("waiter task must not panic");
    assert!(
        store.poll_calls() > 0,
        "the waiter must go through queue_poll"
    );
    assert_eq!(store.active_total("db-1"), 2);
    lease.release();
    drop(quota);
}

/// 排队超时事件里的 `active` 是真实求和水位，不是生效上限。
///
/// 先按上限 3 直接落 3 条租约，再按上限 2 的判定入队：超时那一刻真实水位是 3、上限是 2。
/// 把 `active_limit` 当 active 上报时事件里是 `active=2`，本用例的 `active=3` 断言变红。
#[tokio::test(start_paused = true)]
async fn a_queue_timeout_event_reports_the_summed_watermark() {
    let _lock = super::metric_lock().await;
    let mut pre_cfg = config();
    pre_cfg.active_limit = 3;
    pre_cfg.max_queued = 0;
    let mut cfg = config();
    cfg.active_limit = 2;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 100;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let pod = quota.pod_id().to_owned();
    for session in ["s1", "s2", "s3"] {
        assert!(matches!(
            store
                .acquire(&request(&store, session, &pod, pre_cfg))
                .await,
            AcquireOutcome::Granted { .. }
        ));
    }

    let ctx = ctx_with_db("db-1");
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("the queue wait must expire");
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);

    let request_id = format!("request_id={}", ctx.session_id());
    let events = crate::logging::admission_events_for_test();
    let event = events
        .iter()
        .find(|line| {
            line.contains(&request_id) && line.contains("conn_quota_reason=queue_timeout")
        })
        .unwrap_or_else(|| panic!("the queue timeout must emit a structured event: {events:?}"));
    assert_eq!(
        event_field(event, "active"),
        Some("3"),
        "the event must report the summed watermark, not the limit: {event}"
    );
    assert_eq!(
        event_field(event, "limit"),
        Some("2"),
        "the event must report the enforced limit: {event}"
    );
    assert_eq!(
        event_field(event, "active_limit"),
        Some("2"),
        "the event must carry the enforced quota active_limit: {event}"
    );
    assert_eq!(
        event_field(event, "entry"),
        Some("tcp"),
        "the event must carry the entry that judged the connection: {event}"
    );
    // 负向校验：缺少独立 `limit` 字段时，`active_limit=2` 不能满足对 `limit` 的断言。
    let without_limit = "active=3 active_limit=2 entry=tcp";
    assert_eq!(
        event_field(without_limit, "limit"),
        None,
        "a substring match on active_limit must not satisfy the limit field"
    );
}

/// 按空白切分结构化事件的 `key=value` token，取完整键名对应的值。
fn event_field<'a>(event: &'a str, key: &str) -> Option<&'a str> {
    event.split_whitespace().find_map(|token| {
        let (name, value) = token.split_once('=')?;
        (name == key).then_some(value)
    })
}

/// 后到者不得越过队列里的先到者：先到者排队、额度空出后仍由它先取得。
///
/// 去掉「共享队列非空且自己不是队首」这条判定后，`latecomer` 会在额度空出时直接取得租约，
/// 先到者 `early` 只能排到 `queue_timeout_ms` 被拒——持续新建连就能把先到者饿死。
#[tokio::test]
async fn a_latecomer_does_not_overtake_a_queued_waiter() {
    let store = MemoryQuotaStore::default();
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 1_000;
    let pod = "pod-a";
    assert!(matches!(
        store.acquire(&request(&store, "holder", pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(
        store.acquire(&request(&store, "early", pod, cfg)).await,
        AcquireOutcome::Queued {
            active: 1,
            position: 1
        },
        "the second connection must wait behind the holder"
    );
    store.release("db-1", pod, "holder").await;
    // 额度空出，但先到者仍在队列里：后到者必须先排队，不能直接授予。
    store.advance(Duration::from_millis(10));
    assert_eq!(
        store.acquire(&request(&store, "latecomer", pod, cfg)).await,
        AcquireOutcome::Queued {
            active: 0,
            position: 2
        },
        "a free slot must not let a latecomer overtake the queued waiter"
    );
    assert_eq!(
        store.queue_members("db-1"),
        vec!["early".to_owned(), "latecomer".to_owned()],
        "the queue must keep the arrival order"
    );
    // 队首先取得，后到者继续等待。
    assert_eq!(
        store.queue_poll(&request(&store, "early", pod, cfg)).await,
        PollOutcome::Granted { active: 1 },
        "the queued waiter must be granted before the latecomer"
    );
    assert_eq!(
        store.queue_members("db-1"),
        vec!["latecomer".to_owned()],
        "the latecomer must stay queued behind the granted waiter"
    );
    // 不排队（`max_queued = 0`）时，越队请求仍按「直接拒绝」收口，不因队列非空改成排队。
    let mut no_queue = cfg;
    no_queue.max_queued = 0;
    store.release("db-1", pod, "early").await;
    assert_eq!(
        store
            .acquire(&request(&store, "another", pod, no_queue))
            .await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Exhausted,
            active: 0,
        },
        "without a queue a session that would wait behind the head must be rejected"
    );
}

/// 队首留在队列里时不因队列非空而饿死：额度空出后队首的下一次取得直接授予。
///
/// 若把「队列非空」当作一律排队，队首每次 `acquire` 都只会拿到自己的排队位次，只能等
/// `queue_timeout_ms` 超时，永远轮不到 `queue_poll` 授予。
#[tokio::test]
async fn a_queued_head_is_granted_directly_when_a_slot_frees_up() {
    let store = MemoryQuotaStore::default();
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 2;
    cfg.queue_timeout_ms = 1_000;
    let pod = "pod-a";
    assert!(matches!(
        store.acquire(&request(&store, "holder", pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    assert_eq!(
        store.acquire(&request(&store, "head", pod, cfg)).await,
        AcquireOutcome::Queued {
            active: 1,
            position: 1
        }
    );
    store.release("db-1", pod, "holder").await;
    assert_eq!(
        store.acquire(&request(&store, "head", pod, cfg)).await,
        AcquireOutcome::Granted { active: 1 },
        "the queue head must be granted directly once a slot frees up"
    );
    assert!(
        store.queue_members("db-1").is_empty(),
        "the granted head must leave the queue"
    );
}

/// 短于轮询间隔的排队超时：只等到 deadline，不多睡一个 50ms 周期，也不发起任何轮询。
#[tokio::test(start_paused = true)]
async fn sub_poll_interval_queue_timeout_does_not_poll_or_over_sleep() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 25;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    let started = tokio::time::Instant::now();
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a 25ms queue timeout must expire");
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(25) && elapsed < Duration::from_millis(50),
        "the wait must stop at the deadline instead of a full poll interval: {elapsed:?}"
    );
    assert_eq!(
        store.poll_calls(),
        0,
        "the deadline passed before the first poll was due"
    );
}

/// 轮询返回 Granted 时已经越过 deadline：释放刚取得的租约、不计本副本活跃，并按超时拒绝。
#[tokio::test(start_paused = true)]
async fn late_grant_after_the_deadline_is_released_and_timed_out() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 80;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let pod = quota.pod_id().to_owned();
    assert!(matches!(
        store.acquire(&request(&store, "holder", &pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    store.set_poll_delay(Duration::from_millis(40));
    let release_store = store.clone();
    let release_pod = pod.clone();
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        release_store.release("db-1", &release_pod, "holder").await;
    });
    let ctx = ctx_with_db("db-1");
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("a grant returned after the deadline must time out");
    releaser.await.expect("releaser must not panic");
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    assert!(
        store.poll_calls() >= 1,
        "the waiter must have reached queue_poll before timing out"
    );
    assert_eq!(
        store.active_total("db-1"),
        0,
        "a late grant must release the lease it just obtained"
    );
    assert_eq!(
        quota.active_local_for_test(),
        0,
        "a late grant must not count as a local active session"
    );
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(store.queue_members("db-1").is_empty());
}

/// 旧 epoch 排队者在屏障期被拒绝并立即出队：轮询前/返回后复核本地 epoch，不能用旧 epoch 取得租约。
#[tokio::test(start_paused = true)]
async fn old_epoch_waiter_is_rejected_during_barrier_and_leaves_the_queue() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 500;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    quota.apply_epoch_for_test(1, false);
    let pod = quota.pod_id().to_owned();
    assert!(matches!(
        store.acquire(&request(&store, "holder", &pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    let ctx = ctx_with_db("db-1");
    let waiter_session = ctx.session_id().to_string();
    let waiter_quota = quota.clone();
    let waiter = tokio::spawn(async move {
        waiter_quota
            .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        store.queue_members("db-1"),
        vec![waiter_session],
        "the waiter must be queued before the epoch changes"
    );
    quota.apply_epoch_for_test(2, true);
    let err = waiter
        .await
        .expect("waiter task must not panic")
        .expect_err("the old-epoch waiter must be rejected during the recovery barrier");
    assert_eq!(err.reject(), QuotaReject::EpochMismatch);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(store.queue_members("db-1").is_empty());
    assert_eq!(
        store.active_total("db-1"),
        1,
        "only the holder stays active"
    );
    assert_eq!(quota.active_local_for_test(), 0);
}

/// 屏障期晚到的旧 epoch 授予必须被回收：不仅拒绝超时等待者，也不得留下共享租约或本地计数。
#[tokio::test(start_paused = true)]
async fn old_epoch_late_grant_in_barrier_is_released_and_rejected() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 500;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    quota.apply_epoch_for_test(1, false);
    let pod = quota.pod_id().to_owned();
    assert!(matches!(
        store.acquire(&request(&store, "holder", &pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    store.set_poll_delay(Duration::from_millis(100));
    let enforced = effective(cfg);
    let waiter_quota = quota.clone();
    let waiter = tokio::spawn(async move {
        waiter_quota
            .admit(
                &ctx_with_db("db-1"),
                &enforced,
                "app_rw",
                AdmissionEntry::Tcp,
            )
            .await
    });
    let change_quota = quota.clone();
    let change_store = store.clone();
    let change_pod = pod.clone();
    let changer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(70)).await;
        change_store.release("db-1", &change_pod, "holder").await;
        change_quota.apply_epoch_for_test(2, true);
    });
    let err = waiter
        .await
        .expect("waiter task must not panic")
        .expect_err("a grant returned after the epoch changed must be rejected");
    changer.await.expect("epoch changer must not panic");
    assert_eq!(err.reject(), QuotaReject::EpochMismatch);
    assert!(
        store.poll_calls() >= 1,
        "the waiter must have reached queue_poll"
    );
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-1"),
        0,
        "the late old-epoch grant must release the lease it just obtained"
    );
    assert_eq!(quota.active_local_for_test(), 0);
    assert!(store.queue_members("db-1").is_empty());
}

/// 慢轮询越过 deadline：在截止时刻准时返回超时并清掉队列成员，不等待慢轮询返回。
#[tokio::test(start_paused = true)]
async fn slow_queue_poll_times_out_at_the_deadline() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 80;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    assert!(matches!(
        store
            .acquire(&request(&store, "holder", quota.pod_id(), cfg))
            .await,
        AcquireOutcome::Granted { .. }
    ));
    store.set_poll_delay(Duration::from_millis(500));
    let started = tokio::time::Instant::now();
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a slow poll must still time out at the deadline");
    let elapsed = started.elapsed();
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    assert!(
        elapsed >= Duration::from_millis(80) && elapsed < Duration::from_millis(100),
        "the timeout must be reported at the deadline, not after the slow poll: {elapsed:?}"
    );
    assert!(store.poll_calls() >= 1);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-1"),
        1,
        "only the holder may stay active"
    );
    assert_eq!(quota.active_local_for_test(), 0);
    assert!(store.queue_members("db-1").is_empty());
}

/// 轮询在截止前已授予、响应被拖过 deadline：立即释放补偿回收租约，晚到结果再幂等回收一次；
/// 慢释放既不能把超时上报拖后，也不能让额度长期悬挂。
#[tokio::test(start_paused = true)]
async fn post_grant_reply_past_deadline_is_reclaimed_promptly() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 80;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let pod = quota.pod_id().to_owned();
    assert!(matches!(
        store.acquire(&request(&store, "holder", &pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    store.set_poll_result_delay(Duration::from_millis(100));
    store.set_release_delay(Duration::from_millis(30));
    let release_store = store.clone();
    let release_pod = pod.clone();
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        release_store.release("db-1", &release_pod, "holder").await;
    });
    let started = tokio::time::Instant::now();
    let err = quota
        .admit(
            &ctx_with_db("db-1"),
            &effective(cfg),
            "app_rw",
            AdmissionEntry::Tcp,
        )
        .await
        .expect_err("a reply delayed past the deadline must time out");
    releaser.await.expect("releaser must not panic");
    let elapsed = started.elapsed();
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    assert!(
        elapsed >= Duration::from_millis(80) && elapsed < Duration::from_millis(100),
        "slow reply/release must not delay the timeout report: {elapsed:?}"
    );
    assert!(store.poll_calls() >= 1);
    assert_eq!(quota.active_local_for_test(), 0);
    // 让超时分支启动的补偿任务先在当前时刻登记 30ms 延迟，再推进暂停时钟。
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    // 补偿释放配置了 30ms 延迟：越过后租约必须已被回收。
    tokio::time::advance(Duration::from_millis(31)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-1"),
        0,
        "the deadline compensation must release the executed grant promptly"
    );
    // 晚到的 Granted 结果到达后再次回收，不改变最终状态。
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(store.active_total("db-1"), 0);
    assert!(store.queue_members("db-1").is_empty());
}

/// Gone 分支的重新占用跨过 deadline：按时拒绝，后台晚到授予由观察任务回收，不留下租约。
#[tokio::test(start_paused = true)]
async fn gone_branch_acquire_past_deadline_is_timed_out_and_reclaimed() {
    let _lock = super::metric_lock().await;
    let mut cfg = config();
    cfg.active_limit = 1;
    cfg.max_queued = 4;
    cfg.queue_timeout_ms = 80;
    let (quota, store) = quota_with_store_at_epoch(cfg);
    let pod = quota.pod_id().to_owned();
    assert!(matches!(
        store.acquire(&request(&store, "holder", &pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));
    let ctx = ctx_with_db("db-1");
    let waiter_session = ctx.session_id().to_string();
    let release_store = store.clone();
    let release_pod = pod.clone();
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        release_store.release("db-1", &release_pod, "holder").await;
    });
    let leave_store = store.clone();
    let leaver = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        leave_store.queue_leave("db-1", &waiter_session).await;
    });
    let delay_store = store.clone();
    let delay_setter = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        delay_store.set_acquire_delay(Duration::from_millis(200));
    });
    let started = tokio::time::Instant::now();
    let err = quota
        .admit(&ctx, &effective(cfg), "app_rw", AdmissionEntry::Tcp)
        .await
        .expect_err("a slow Gone-branch acquire must time out at the deadline");
    releaser.await.expect("releaser must not panic");
    leaver.await.expect("leaver must not panic");
    delay_setter.await.expect("delay setter must not panic");
    let elapsed = started.elapsed();
    assert_eq!(err.reject(), QuotaReject::QueueTimeout);
    assert!(
        elapsed >= Duration::from_millis(80) && elapsed < Duration::from_millis(100),
        "the Gone-branch acquire must be cut off at the deadline: {elapsed:?}"
    );
    assert!(store.acquire_calls() >= 2);
    assert_eq!(quota.active_local_for_test(), 0);

    // 后台 acquire 在 t=250ms 授予：观察任务回收，不得留下活跃租约或队列成员。
    tokio::time::advance(Duration::from_millis(210)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-1"),
        0,
        "a late Gone-branch grant must be released by the cleanup observer"
    );
    assert!(store.queue_members("db-1").is_empty());
}
