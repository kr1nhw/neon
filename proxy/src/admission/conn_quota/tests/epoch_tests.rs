//! epoch 恢复屏障用例：首次采纳不进入屏障、已知 epoch 变化/清空进入屏障、读失败 fail-closed、
//! 屏障后放行、老会话撤销。

use std::time::Duration;

use super::super::store::{EpochOutcome, QuotaStore};
use super::{config, ctx_with_db, quota_with_store};

/// 首次采纳：刷新前 epoch 未知按屏障 fail-closed；刷新安装新 epoch 后直接放行，不进入 60s 屏障。
#[tokio::test(start_paused = true)]
async fn unknown_epoch_fails_closed_then_fresh_install_admits() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    // 首次判定：epoch 还没读到过，按屏障 fail-closed 拒新。
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "an unknown epoch must be treated as the recovery barrier"
    );
    // 首次刷新：全局 epoch 缺失 → 安装并直接采纳（此前没有已计数的本副本会话）。
    quota.refresh().await;
    assert_eq!(store.epoch(), Some(1), "a missing epoch must be installed");
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "a fresh replica adopting its first epoch must be admitted immediately"
    );
}

/// 首次采纳已有 epoch（其他副本已安装、键未清空）：直接沿用，不进入屏障。
#[tokio::test(start_paused = true)]
async fn fresh_process_adopts_an_existing_epoch_without_barrier() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    store.set_epoch(Some(5));
    assert_eq!(
        store.epoch_check(None).await,
        EpochOutcome::Stale { epoch: 5 }
    );
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(5));
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "a fresh replica joining an existing epoch must not enter the barrier"
    );
}

/// 并发首次刷新：两路刷新都在本地 epoch 未知时发出请求，其中一路安装 epoch 后，
/// 另一路收到 Stale 也不能被误判为“已参与计数的恢复场景”而进入 60s 屏障。
#[tokio::test(start_paused = true)]
async fn overlapping_first_refreshes_do_not_enter_barrier() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    store.set_epoch_check_yield(true);
    let ctx = ctx_with_db("db-1");

    tokio::join!(quota.refresh(), quota.refresh());

    assert_eq!(quota.current_epoch(), Some(1));
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "concurrent first refreshes must not enter the recovery barrier"
    );
}

/// 老会话：会话 epoch 与当前 epoch 不一致即撤销；新会话不受影响。
#[tokio::test(start_paused = true)]
async fn old_sessions_are_revoked_after_an_epoch_change() {
    let (quota, _store) = quota_with_store(config());
    let ctx = ctx_with_db("db-1");
    quota.apply_epoch_for_test(1, false);
    let enforced = match quota.resolve(&ctx) {
        super::super::controller::QuotaDecision::Enforced(enforced) => enforced,
        other => panic!("the quota must be enforced: {other:?}"),
    };
    assert!(!quota.epoch_revoked(enforced.epoch));
    // Redis 重置后安装了新 epoch。
    quota.apply_epoch_for_test(enforced.epoch + 1, true);
    assert!(
        quota.epoch_revoked(enforced.epoch),
        "a session from the old epoch must be revoked"
    );
    assert!(!quota.epoch_revoked(enforced.epoch + 1));
}

/// 首次刷新读失败：epoch 仍按未知处理（屏障拒新），不能写成已知 0 放行；恢复后首次采纳直接放行。
#[tokio::test(start_paused = true)]
async fn failed_first_epoch_read_keeps_the_barrier() {
    let (quota, store) = quota_with_store(config());
    let ctx = ctx_with_db("db-1");
    store.set_unavailable(true);
    assert_eq!(store.epoch_check(None).await, EpochOutcome::Unavailable);
    quota.refresh().await;
    assert_eq!(
        quota.current_epoch(),
        None,
        "a failed epoch read must not invent a known epoch"
    );
    assert_eq!(
        store.epoch(),
        None,
        "a failed epoch read must not install one"
    );
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "an unknown epoch must stay fail-closed after a failed refresh"
    );
    store.set_unavailable(false);
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    quota.refresh().await;
    assert_eq!(
        quota.current_epoch(),
        Some(1),
        "the next successful refresh installs and adopts the epoch"
    );
    assert_eq!(store.epoch(), Some(1));
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "the recovered first adoption must admit without a barrier"
    );
}

/// 已有 epoch 后读失败：保留当前 epoch 供既有会话撤销，但立刻阻断新连接直到成功刷新。
#[tokio::test(start_paused = true)]
async fn failed_epoch_read_after_adoption_blocks_until_a_successful_refresh() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));
    store.set_unavailable(true);
    assert_eq!(store.epoch_check(Some(1)).await, EpochOutcome::Unavailable);
    quota.refresh().await;
    assert_eq!(
        quota.current_epoch(),
        Some(1),
        "a failed read must retain the known epoch for revoking existing sessions"
    );
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "an adopted epoch whose read failed must bar new connections"
    );
    store.set_unavailable(false);
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "a successful refresh clears the unhealthy block"
    );
}

/// 已参与计数的进程遇到远端 epoch 值变化（`Stale`）：从观测时刻进入 60s 屏障，到期后恢复判定。
#[tokio::test(start_paused = true)]
async fn changed_epoch_after_adoption_enters_barrier() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));

    store.set_epoch(Some(2));
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(2));
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "a replica that already counted sessions must bar admission after an epoch change"
    );

    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));
}

/// epoch 变更进入屏障时推进已登记库的 epoch 镜像：旧 epoch 请求在脚本内即被拒绝，
/// 不必等旧 lease 的 30s 镜像自然过期。
#[tokio::test(start_paused = true)]
async fn adopting_a_new_epoch_advances_registered_db_mirrors() {
    use super::super::store::{AcquireOutcome, QuotaReject};
    use super::request;

    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    let cfg = config();
    let pod = quota.pod_id().to_owned();
    assert!(matches!(
        store.acquire(&request(&store, "old", &pod, cfg)).await,
        AcquireOutcome::Granted { .. }
    ));

    store.set_epoch(Some(2));
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(2));
    assert_eq!(
        store
            .acquire(&request(&store, "old-again", &pod, cfg))
            .await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::EpochMismatch,
            active: 0,
        },
        "the epoch mirror of a registered db must advance when a new epoch is adopted"
    );
}

/// 已参与计数的进程遇到 epoch 键被清空后重装（`Installed`）：即使新值相同也进入 60s 屏障。
#[tokio::test(start_paused = true)]
async fn wiped_epoch_key_after_adoption_enters_barrier() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    quota.refresh().await;
    assert_eq!(store.epoch(), Some(1));
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));

    store.set_epoch(None);
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    quota.refresh().await;
    let reinstalled = store
        .epoch()
        .expect("a missing epoch key must be reinstalled");
    assert!(
        reinstalled > 1,
        "reinstalling a wiped epoch key must publish a fresh unique epoch, got {reinstalled}"
    );
    assert_eq!(
        quota.current_epoch(),
        Some(reinstalled),
        "the replica must adopt the freshly installed epoch"
    );
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "a replica that already counted sessions must bar admission after its epoch key was wiped"
    );

    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));
}

/// 屏障期间读失败不延长原截止时刻，但保持不可用阻断直到成功刷新；恢复后无需再等一个完整屏障。
#[tokio::test(start_paused = true)]
async fn failed_epoch_read_during_barrier_blocks_until_recovery_without_extending_it() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    quota.refresh().await;
    store.set_epoch(Some(2));
    quota.refresh().await;
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Barrier(_)
    ));
    tokio::time::advance(Duration::from_secs(30)).await;
    store.set_unavailable(true);
    quota.refresh().await;
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "an unavailable epoch must keep blocking after the barrier deadline"
    );
    store.set_unavailable(false);
    quota.refresh().await;
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "a successful refresh after the original deadline must not restart a full barrier"
    );
}

/// Redis 清空后首次 epoch 读取失败：保留旧 epoch 但阻断新连接；恢复后的首个请求在重新读到
/// epoch（安装新值并进入屏障）前仍被拒绝，重新采纳后继续受 60s 屏障约束。
#[tokio::test(start_paused = true)]
async fn redis_wipe_then_failed_epoch_read_stays_barred_after_recovery() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    quota.refresh().await;
    assert_eq!(quota.current_epoch(), Some(1));
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));

    // Redis 清空后第一次刷新读取失败。
    store.set_epoch(None);
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    store.set_unavailable(true);
    quota.refresh().await;
    assert_eq!(
        quota.current_epoch(),
        Some(1),
        "the known old epoch must stay available for revoking sessions"
    );
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "an unavailable epoch after adoption must bar new connections"
    );

    // Redis 恢复但尚未成功刷新 epoch：首个请求仍必须被屏障拒绝。
    store.set_unavailable(false);
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "the first request after Redis recovery must stay barred until epoch is re-read"
    );

    quota.refresh().await;
    let reinstalled = store
        .epoch()
        .expect("the wiped epoch key must be reinstalled");
    assert!(reinstalled > 1);
    assert_eq!(quota.current_epoch(), Some(reinstalled));
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Barrier(_)
        ),
        "reinstalling after the wipe must enter the recovery barrier"
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));
}

/// 内存替身读失败返回 Unavailable 且不改动已存 epoch；恢复后按缺失安装新 epoch。
#[tokio::test]
async fn memory_epoch_check_reports_unavailable_without_adopting() {
    let store = super::super::memory_store::MemoryQuotaStore::default();
    store.set_unavailable(true);
    assert_eq!(store.epoch_check(None).await, EpochOutcome::Unavailable);
    assert_eq!(store.epoch_check(Some(1)).await, EpochOutcome::Unavailable);
    assert_eq!(store.epoch(), None);
    store.set_unavailable(false);
    assert_eq!(
        store.epoch_check(None).await,
        EpochOutcome::Installed { epoch: 1 }
    );
    assert_eq!(store.epoch(), Some(1));
}

/// 已有 epoch 且与预期一致时不重新进入屏障（每秒刷新不反复切屏障）。
#[tokio::test(start_paused = true)]
async fn stable_epoch_does_not_re_enter_the_barrier() {
    let (quota, store) = quota_with_store(config());
    store.set_key(
        &format!("{}:db-1", super::super::keys::CONN_QUOTA_ENABLE_KEY),
        "on",
    );
    let ctx = ctx_with_db("db-1");
    assert_eq!(
        store.epoch_check(None).await,
        EpochOutcome::Installed { epoch: 1 }
    );
    // 让门面采纳 epoch=1 并走出屏障。
    quota.apply_epoch_for_test(1, false);
    quota.refresh().await;
    assert!(matches!(
        quota.resolve(&ctx),
        super::super::controller::QuotaDecision::Enforced(_)
    ));
    tokio::time::advance(Duration::from_secs(5)).await;
    quota.refresh().await;
    assert!(
        matches!(
            quota.resolve(&ctx),
            super::super::controller::QuotaDecision::Enforced(_)
        ),
        "an unchanged epoch must not re-enter the barrier"
    );
}

/// 多副本同时经历 epoch 键清空：旧副本看到重装的新值后都进入屏障，旧 epoch 的存活会话被撤销；
/// 屏障到期后两副本同时恢复。
#[tokio::test(start_paused = true)]
async fn old_replicas_enter_barrier_when_a_wiped_epoch_is_reinstalled() {
    use std::sync::Arc;

    use super::super::controller::{ConnQuota, QuotaDecision};
    use super::super::memory_store::MemoryQuotaStore;

    let store = Arc::new(MemoryQuotaStore::default());
    let replica_a = ConnQuota::new(config());
    replica_a.attach_store(store.clone());
    replica_a.apply_enablement_for_test(None, &[("db-1", "on")]);
    let replica_b = ConnQuota::new(config());
    replica_b.attach_store(store.clone());
    replica_b.apply_enablement_for_test(None, &[("db-1", "on")]);
    store.set_key(super::super::keys::CONN_QUOTA_ENABLE_KEY, "on");
    let ctx = ctx_with_db("db-1");

    // 两个副本都先采纳同一旧 epoch=1，并各自放行会话。
    replica_a.refresh().await;
    replica_b.refresh().await;
    assert_eq!(replica_a.current_epoch(), Some(1));
    assert_eq!(replica_b.current_epoch(), Some(1));
    assert!(matches!(
        replica_a.resolve(&ctx),
        QuotaDecision::Enforced(_)
    ));
    assert!(matches!(
        replica_b.resolve(&ctx),
        QuotaDecision::Enforced(_)
    ));

    // Redis 清空并重装 epoch：覆盖键随清空移除，按运维重播后 A/B 分别重装与观察新值并进入屏障。
    store.set_epoch(None);
    store.set_key(super::super::keys::CONN_QUOTA_ENABLE_KEY, "on");
    replica_a.refresh().await;
    let reinstalled = store
        .epoch()
        .expect("the wiped epoch key must be reinstalled");
    assert!(
        reinstalled > 1,
        "the reinstalled epoch must not reuse the old epoch 1, got {reinstalled}"
    );
    assert_eq!(replica_a.current_epoch(), Some(reinstalled));
    assert!(
        matches!(replica_a.resolve(&ctx), QuotaDecision::Barrier(_)),
        "replica A must enter the recovery barrier after the key wipe"
    );
    assert!(
        replica_a.epoch_revoked(1),
        "replica A must revoke sessions from the old epoch"
    );

    replica_b.refresh().await;
    assert_eq!(
        replica_b.current_epoch(),
        Some(reinstalled),
        "replica B must adopt the same reinstalled epoch as replica A"
    );
    assert!(
        matches!(replica_b.resolve(&ctx), QuotaDecision::Barrier(_)),
        "replica B holding old epoch 1 must observe Stale and enter the barrier"
    );
    assert!(
        replica_b.epoch_revoked(1),
        "replica B must revoke sessions from the old epoch"
    );

    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(matches!(
        replica_a.resolve(&ctx),
        QuotaDecision::Enforced(_)
    ));
    assert!(matches!(
        replica_b.resolve(&ctx),
        QuotaDecision::Enforced(_)
    ));
}

/// 两副本真实持有旧 epoch 租约：Redis 清空重装后旧租约被撤销，屏障结束后新 epoch 正常授予。
#[tokio::test(start_paused = true)]
async fn two_replicas_holding_old_leases_revoke_and_grant_after_wipe() {
    use std::sync::Arc;

    use super::super::config::LEASE_TTL;
    use super::super::controller::{ConnQuota, QuotaDecision};
    use super::super::keys::CONN_QUOTA_ENABLE_KEY;
    use super::super::memory_store::MemoryQuotaStore;
    use super::super::store::HeartbeatOutcome;
    use crate::admission::AdmissionEntry;

    let store = Arc::new(MemoryQuotaStore::default());
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    let mut replica_a = ConnQuota::new(config());
    Arc::get_mut(&mut replica_a)
        .expect("fresh quota is uniquely owned")
        .pod_id = "pod-a".to_owned();
    replica_a.attach_store(store.clone());
    let mut replica_b = ConnQuota::new(config());
    Arc::get_mut(&mut replica_b)
        .expect("fresh quota is uniquely owned")
        .pod_id = "pod-b".to_owned();
    replica_b.attach_store(store.clone());

    replica_a.refresh().await;
    replica_b.refresh().await;
    assert_eq!(replica_a.current_epoch(), Some(1));
    assert_eq!(replica_b.current_epoch(), Some(1));
    let ctx_a = ctx_with_db("db-1");
    let ctx_b = ctx_with_db("db-1");
    let enforced_a = match replica_a.resolve(&ctx_a) {
        QuotaDecision::Enforced(enforced) => enforced,
        other => panic!("replica A must be enforced before the wipe: {other:?}"),
    };
    let enforced_b = match replica_b.resolve(&ctx_b) {
        QuotaDecision::Enforced(enforced) => enforced,
        other => panic!("replica B must be enforced before the wipe: {other:?}"),
    };
    let lease_a = replica_a
        .admit(&ctx_a, &enforced_a, "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("replica A must hold its lease");
    let lease_b = replica_b
        .admit(&ctx_b, &enforced_b, "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("replica B must hold its lease");
    assert_eq!(store.active_total("db-1"), 2);
    let session_a = ctx_a.session_id().to_string();
    let revoked_a = lease_a.revoked();
    let revoked_b = lease_b.revoked();
    assert!(!*revoked_a.borrow());
    assert!(!*revoked_b.borrow());
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    store.set_epoch(None);
    store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
    replica_a.refresh().await;
    replica_b.refresh().await;
    let reinstalled = store.epoch().expect("the wiped epoch must be reinstalled");
    assert!(reinstalled > 1);
    assert_eq!(replica_a.current_epoch(), Some(reinstalled));
    assert_eq!(replica_b.current_epoch(), Some(reinstalled));
    assert!(matches!(
        replica_a.resolve(&ctx_a),
        QuotaDecision::Barrier(_)
    ));
    assert!(matches!(
        replica_b.resolve(&ctx_b),
        QuotaDecision::Barrier(_)
    ));
    assert!(replica_a.epoch_revoked(1));
    assert!(replica_b.epoch_revoked(1));
    assert_eq!(
        store
            .heartbeat("db-1", "pod-a", &session_a, 1, LEASE_TTL)
            .await,
        HeartbeatOutcome::EpochMismatch,
        "the advanced epoch mirror must reject the old session heartbeat"
    );

    tokio::time::advance(Duration::from_secs(10)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        *revoked_a.borrow(),
        "replica A's old-epoch lease must be revoked"
    );
    assert!(
        *revoked_b.borrow(),
        "replica B's old-epoch lease must be revoked"
    );
    assert!(matches!(
        replica_a.resolve(&ctx_a),
        QuotaDecision::Barrier(_)
    ));

    tokio::time::advance(Duration::from_secs(51)).await;
    assert!(matches!(
        replica_a.resolve(&ctx_a),
        QuotaDecision::Enforced(_)
    ));
    assert!(matches!(
        replica_b.resolve(&ctx_b),
        QuotaDecision::Enforced(_)
    ));
    let ctx_new = ctx_with_db("db-1");
    let enforced_new = match replica_a.resolve(&ctx_new) {
        QuotaDecision::Enforced(enforced) => enforced,
        other => panic!("replica A must admit after the barrier: {other:?}"),
    };
    let new_lease = replica_a
        .admit(&ctx_new, &enforced_new, "app_rw", AdmissionEntry::Tcp)
        .await
        .expect("a new epoch session must be granted after the barrier");
    assert_eq!(store.active_total("db-1"), 1);
    drop(new_lease);
    drop(lease_a);
    drop(lease_b);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}
