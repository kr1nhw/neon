//! epoch 恢复屏障时序用例：并发刷新串行化、迟到结果与屏障锚点。

use std::time::Duration;

use super::{config, ctx_with_db, quota_with_store};

/// 旧 `Ok` 结果在 `Stale` 之后到达：`refresh_lock` 让后一趟等前一趟完成，旧结果无法回退新 epoch
/// 或清掉新屏障。
#[tokio::test(start_paused = true)]
async fn serialized_refresh_prevents_a_delayed_old_ok_from_rolling_back_a_stale_epoch() {
    use std::sync::Arc;

    use super::super::controller::QuotaDecision;
    use super::super::keys::CONN_QUOTA_ENABLE_KEY;

    let (quota, store) = quota_with_store(config());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    store.set_epoch(Some(1));
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    let ctx = ctx_with_db("db-1");
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));

    let (entered, release) = store.hold_next_epoch_check();
    let first = {
        let quota = Arc::clone(&quota);
        tokio::spawn(async move { quota.refresh().await })
    };
    entered.await.expect("first refresh must reach epoch_check");
    let calls_after_first = store.epoch_calls();
    store.set_epoch(Some(2));
    let second = {
        let quota = Arc::clone(&quota);
        tokio::spawn(async move { quota.refresh().await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.epoch_calls(),
        calls_after_first,
        "the second refresh must wait on refresh_lock until the first returns"
    );
    release.send(()).expect("release the delayed epoch_check");
    first.await.expect("first refresh must not panic");
    second.await.expect("second refresh must not panic");
    assert_eq!(quota.current_epoch(), Some(2));
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Barrier(_)));
    assert!(quota.epoch_revoked(1));
    assert!(!quota.epoch_revoked(2));
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));
}

async fn delayed_barrier_anchor_case(reinstall: bool) {
    use std::sync::Arc;

    use super::super::controller::QuotaDecision;
    use super::super::keys::CONN_QUOTA_ENABLE_KEY;

    let (quota, store) = quota_with_store(config());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    store.set_epoch(Some(1));
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    let ctx = ctx_with_db("db-1");
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));

    if reinstall {
        store.set_epoch(None);
        store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    } else {
        store.set_epoch(Some(2));
    }
    let (entered, release) = store.hold_next_epoch_check();
    let first = {
        let quota = Arc::clone(&quota);
        tokio::spawn(async move { quota.refresh().await })
    };
    entered
        .await
        .expect("delayed refresh must reach epoch_check");
    tokio::time::advance(Duration::from_secs(61)).await;
    let calls_while_held = store.epoch_calls();
    let second = {
        let quota = Arc::clone(&quota);
        tokio::spawn(async move { quota.refresh().await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.epoch_calls(),
        calls_while_held,
        "a concurrent refresh must wait for the in-flight Stale/Installed result"
    );
    release.send(()).expect("release the delayed epoch_check");
    first.await.expect("first refresh must not panic");
    second.await.expect("second refresh must not panic");
    // 另一次稳定的 Ok 刷新在屏障到期前都不能清掉刚建立的屏障。
    quota.refresh().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(quota.current_epoch(), Some(2));
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Barrier(_)),
        "the barrier must anchor at result receipt (t=61s), not at request start"
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));
}

#[tokio::test(start_paused = true)]
async fn delayed_stale_barrier_anchors_at_response_receipt() {
    delayed_barrier_anchor_case(false).await;
}

#[tokio::test(start_paused = true)]
async fn delayed_installed_barrier_anchors_at_response_receipt() {
    delayed_barrier_anchor_case(true).await;
}

/// 旧 `Ok` 在屏障到期后才返回，与新 `Stale` 并发：串行刷新先清掉到期屏障，再应用更新 epoch 的
/// 新屏障；迟到的旧 `Ok` 不能把 epoch 回退或漏掉新屏障。
#[tokio::test(start_paused = true)]
async fn late_ok_expiry_clear_cannot_erase_the_newer_stale_barrier() {
    use std::sync::Arc;

    use super::super::controller::QuotaDecision;
    use super::super::keys::CONN_QUOTA_ENABLE_KEY;

    let (quota, store) = quota_with_store(config());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    store.set_epoch(Some(1));
    quota.refresh().await;
    let ctx = ctx_with_db("db-1");
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));

    store.set_epoch(Some(2));
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(2));
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Barrier(_)));

    let (entered, release) = store.hold_next_epoch_check();
    let old_ok = {
        let quota = Arc::clone(&quota);
        tokio::spawn(async move { quota.refresh().await })
    };
    entered
        .await
        .expect("old Ok refresh must reach epoch_check");
    tokio::time::advance(Duration::from_secs(61)).await;
    store.set_epoch(Some(3));
    let calls_while_held = store.epoch_calls();
    let new_stale = {
        let quota = Arc::clone(&quota);
        tokio::spawn(async move { quota.refresh().await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.epoch_calls(),
        calls_while_held,
        "the new Stale refresh must wait until the delayed old Ok finishes"
    );
    release.send(()).expect("release the delayed old Ok");
    old_ok.await.expect("old Ok refresh must not panic");
    new_stale.await.expect("new Stale refresh must not panic");

    assert_eq!(quota.current_epoch(), Some(3));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        matches!(quota.resolve(&ctx), QuotaDecision::Barrier(_)),
        "the newer Stale barrier must survive the expiry clear anchored at receipt"
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(quota.resolve(&ctx), QuotaDecision::Enforced(_)));
}
