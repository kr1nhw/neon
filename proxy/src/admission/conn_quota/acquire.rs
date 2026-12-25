//! 连接配额的准入编排：唤醒令牌 → 占用/排队 → 租约，以及排队期间的出队守护。
//!
//! 与 `controller` 同属 [`super::controller::ConnQuota`] 的实现（拆文件只为单文件长度与职责边界）：
//! 本文件只处理「一条已判定受配额约束的会话」从取令牌到拿到租约的路径，生效参数合并、灰度与
//! epoch 屏障在 `controller`。

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use super::config::{LEASE_TTL, QUEUE_POLL_INTERVAL};
use super::controller::{ConnQuota, Enforced};
use super::events::{self, ConnQuotaRejected};
use super::lease::ConnQuotaLease;
use super::redis_store::acquire_request;
use super::store::{
    AcquireOutcome, PollOutcome, QuotaReject, QuotaStore, WakeOutcome, now_epoch_ms,
};
use crate::admission::AdmissionEntry;
use crate::context::RequestContext;
use crate::metrics::{
    conn_quota_active_add, conn_quota_queued_add, observe_conn_quota_queue_wait,
    record_conn_quota_wake_rejected,
};

impl ConnQuota {
    /// 屏障/不可用路径的对客拒绝（不排队）。
    pub(crate) fn reject_barrier(
        &self,
        ctx: &RequestContext,
        enforced: &Enforced,
        role: &str,
        reject: QuotaReject,
        entry: AdmissionEntry,
    ) -> ConnQuotaRejected {
        events::record_rejection(
            ctx,
            reject,
            None,
            &enforced.quota,
            None,
            &enforced.db_id,
            role,
            entry,
        );
        ConnQuotaRejected::new(reject)
    }

    /// 认证成功后的准入：唤醒令牌 → 占用/排队 → 租约。
    ///
    /// 唤醒令牌先取，配额拒绝时回补（认证失败/配额拒绝都不消耗唤醒预算）；排队期间只轮询
    /// 共享队列，不占活跃额度、不触发唤醒。回补只在真的取到过令牌时发生（`wake_taken`）：
    /// 「不限唤醒」的部署在拒绝风暴里不会额外产生一次 Redis 写。
    ///
    /// 取令牌只在 [`AdmissionEntry::wakes_compute`] 为真的入口发生：console-redirect 入口由
    /// 控制台侧唤醒，本入口不触发计算唤醒，扣桶只会打空同库的 `wake_rate`/`wake_burst`、
    /// 把 TCP 新连接误拒成 `wake_limited`，并让指标把控制台会话量呈现成唤醒风暴。entry 为
    /// console 时既不读桶、不占令牌，也不回补；活跃额度与排队判定照旧（console 会话仍占
    /// `active_limit`）。
    pub(crate) async fn admit(
        self: &Arc<Self>,
        ctx: &RequestContext,
        enforced: &Enforced,
        role: &str,
        entry: AdmissionEntry,
    ) -> Result<ConnQuotaLease, ConnQuotaRejected> {
        let Some(store) = self.store() else {
            return Err(self.reject_barrier(ctx, enforced, role, QuotaReject::Barrier, entry));
        };
        let session_id = ctx.session_id().to_string();
        let quota = enforced.quota;
        // 唤醒令牌与「真的会触发计算唤醒」一一对应：console 入口不读桶、不占令牌、不回补。
        // 唤醒桶两项都为 0 = 不限唤醒：同样不读桶、不占令牌，也不回补。
        let mut wake_taken = false;
        if entry.wakes_compute() && quota.wake_bucket_enabled() {
            match store
                .wake_take(
                    &enforced.db_id,
                    quota.wake_rate,
                    quota.wake_token_cap(),
                    LEASE_TTL,
                )
                .await
            {
                WakeOutcome::Granted => wake_taken = true,
                WakeOutcome::Limited => {
                    record_conn_quota_wake_rejected();
                    events::record_rejection(
                        ctx,
                        QuotaReject::WakeLimited,
                        None,
                        &quota,
                        None,
                        &enforced.db_id,
                        role,
                        entry,
                    );
                    return Err(ConnQuotaRejected::new(QuotaReject::WakeLimited));
                }
                WakeOutcome::Unavailable => {
                    // 桶不可读：与 epoch 屏障同一个对外理由（fail-closed 拒新，不放通）。
                    return Err(self.reject_barrier(
                        ctx,
                        enforced,
                        role,
                        QuotaReject::Barrier,
                        entry,
                    ));
                }
            }
        }
        let acquired = match self.acquire_with_queue(&store, enforced, &session_id).await {
            Ok(()) if self.epoch_revoked(enforced.epoch) => {
                // 紧邻租约创建前再复核本地 epoch：已变化就回收刚取得的共享额度，不能启动旧 epoch 心跳。
                spawn_release_compensation(&store, &enforced.db_id, &self.pod_id, &session_id);
                Err((QuotaReject::EpochMismatch, None, None))
            }
            outcome => outcome,
        };
        match acquired {
            Ok(()) => {
                self.on_grant();
                Ok(ConnQuotaLease::grant(self, enforced, &session_id))
            }
            Err((reject, active, wait_ms)) => {
                // 配额拒绝不消耗唤醒预算：只在真的取到过令牌时回补。排队超时已到截止时刻，
                // 回补交给后台任务，避免慢 Redis 再把拒绝上报拖过 deadline。
                if wake_taken {
                    if matches!(reject, QuotaReject::QueueTimeout) {
                        let store = Arc::clone(&store);
                        let db_id = enforced.db_id.clone();
                        let rate = quota.wake_rate;
                        let cap = quota.wake_token_cap();
                        tokio::spawn(async move {
                            store.wake_refund(&db_id, rate, cap).await;
                        });
                    } else {
                        store
                            .wake_refund(&enforced.db_id, quota.wake_rate, quota.wake_token_cap())
                            .await;
                    }
                }
                // 账本读数失败（Redis 不可用、副本清单装配错误）没有水位可报：与 epoch 屏障收口成
                // 同一个对外理由，事件记 `barrier` 且 `active` 落 `-`，不把「读不到」写成「配额用尽」。
                if matches!(
                    reject,
                    QuotaReject::Unavailable | QuotaReject::ReplicasMismatch
                ) {
                    return Err(self.reject_barrier(
                        ctx,
                        enforced,
                        role,
                        QuotaReject::Barrier,
                        entry,
                    ));
                }
                events::record_rejection(
                    ctx,
                    reject,
                    active,
                    &quota,
                    wait_ms,
                    &enforced.db_id,
                    role,
                    entry,
                );
                Err(ConnQuotaRejected::new(reject))
            }
        }
    }

    fn request(&self, enforced: &Enforced, session_id: &str) -> super::store::AcquireRequest {
        acquire_request(
            session_id.to_owned(),
            enforced.db_id.clone(),
            self.pod_id.clone(),
            now_epoch_ms(),
            enforced.epoch,
            &enforced.quota,
            self.replicas.read().clone(),
        )
    }

    /// 占用或排队：队首轮询每 50ms 一次，超过 `queue_timeout_ms` 拒绝并出队。
    ///
    /// 排队期间每次脚本返回都带回求和后的真实水位（[`AcquireOutcome::Queued`] /
    /// [`PollOutcome::NotHead`]），超时拒绝用它填事件；确实没读到时传 `None`（事件落 `-`），
    /// 不再把 `active_limit` 当水位上报。
    ///
    /// 轮询与 Gone 分支的重新占用都放到独立任务并在 `deadline` 处截断等待：超时上报不被
    /// 慢 Redis 拖过截止时刻；被截断的任务若晚到授予，由清理观察任务回收其租约（Gone 分支
    /// 晚到入队也会再次出队），调用方取消时同样由 `PendingOperation` 的 Drop 接管清理。
    async fn acquire_with_queue(
        &self,
        store: &Arc<dyn QuotaStore>,
        enforced: &Enforced,
        session_id: &str,
    ) -> Result<(), (QuotaReject, Option<u32>, Option<u64>)> {
        let mut req = self.request(enforced, session_id);
        if self.epoch_revoked(enforced.epoch) {
            return Err((QuotaReject::EpochMismatch, None, None));
        }
        match store.acquire(&req).await {
            AcquireOutcome::Granted { active } => {
                if self.epoch_revoked(enforced.epoch) {
                    spawn_release_compensation(store, &enforced.db_id, &self.pod_id, session_id);
                    return Err((QuotaReject::EpochMismatch, Some(active), None));
                }
                Ok(())
            }
            AcquireOutcome::Rejected { reason, active } => {
                if self.epoch_revoked(enforced.epoch) {
                    return Err((QuotaReject::EpochMismatch, Some(active), None));
                }
                Err((reason, Some(active), None))
            }
            AcquireOutcome::Queued { active, .. } => {
                let mut watermark = Some(active);
                let started = Instant::now();
                let deadline = started + Duration::from_millis(enforced.quota.queue_timeout_ms);
                let ticket = QueueTicket::new(store, self, &enforced.db_id, session_id);
                loop {
                    if self.epoch_revoked(enforced.epoch) {
                        return Err((
                            QuotaReject::EpochMismatch,
                            watermark,
                            Some(started.elapsed().as_millis() as u64),
                        ));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(queue_timeout(started, watermark));
                    }
                    // 最多睡到 deadline：短于轮询间隔的 queue_timeout 不会多等一个完整周期，
                    // 也不会在 deadline 之后才发起轮询。
                    let sleep_for = (deadline - now).min(QUEUE_POLL_INTERVAL);
                    tokio::time::sleep(sleep_for).await;
                    if Instant::now() >= deadline {
                        return Err(queue_timeout(started, watermark));
                    }
                    if self.epoch_revoked(enforced.epoch) {
                        return Err((
                            QuotaReject::EpochMismatch,
                            watermark,
                            Some(started.elapsed().as_millis() as u64),
                        ));
                    }
                    req.now_ms = now_epoch_ms();
                    let poll_task = {
                        let store = Arc::clone(store);
                        let req = req.clone();
                        tokio::spawn(async move { store.queue_poll(&req).await })
                    };
                    let mut pending = PendingOperation::new(
                        store,
                        &enforced.db_id,
                        &self.pod_id,
                        session_id,
                        poll_task,
                        poll_late_cleanup,
                    );
                    let outcome = match tokio::time::timeout_at(deadline, pending.handle_mut())
                        .await
                    {
                        Ok(joined) => {
                            pending.disarm();
                            match joined {
                                Ok(outcome) => outcome,
                                Err(_) => {
                                    observe_conn_quota_queue_wait(started.elapsed().as_secs_f64());
                                    return Err((
                                        QuotaReject::Unavailable,
                                        watermark,
                                        Some(started.elapsed().as_millis() as u64),
                                    ));
                                }
                            }
                        }
                        Err(_) => {
                            spawn_release_compensation(
                                store,
                                &enforced.db_id,
                                &self.pod_id,
                                session_id,
                            );
                            return Err(queue_timeout(started, watermark));
                        }
                    };
                    let epoch_revoked = self.epoch_revoked(enforced.epoch);
                    match outcome {
                        PollOutcome::Granted { active } => {
                            // 轮询脚本执行期间本地 epoch 已变化：刚取得的旧 epoch 租约属于晚到授予，
                            // 必须回收并拒绝，不能把旧 epoch 会话带过恢复屏障。
                            if epoch_revoked {
                                ticket.disarm();
                                spawn_release_compensation(
                                    store,
                                    &enforced.db_id,
                                    &self.pod_id,
                                    session_id,
                                );
                                return Err((
                                    QuotaReject::EpochMismatch,
                                    Some(active),
                                    Some(started.elapsed().as_millis() as u64),
                                ));
                            }
                            // 共享侧脚本执行完可能已经越过 deadline：刚取得的租约必须立刻释放，
                            // 不能把超时等待者以 granted 返回（也不计本副本 active）。
                            if Instant::now() >= deadline {
                                ticket.disarm();
                                spawn_release_compensation(
                                    store,
                                    &enforced.db_id,
                                    &self.pod_id,
                                    session_id,
                                );
                                return Err(queue_timeout(started, Some(active)));
                            }
                            ticket.disarm();
                            observe_conn_quota_queue_wait(started.elapsed().as_secs_f64());
                            return Ok(());
                        }
                        PollOutcome::NotHead { active, .. } => {
                            watermark = Some(active);
                            if epoch_revoked {
                                return Err((
                                    QuotaReject::EpochMismatch,
                                    watermark,
                                    Some(started.elapsed().as_millis() as u64),
                                ));
                            }
                        }
                        PollOutcome::Gone => {
                            if epoch_revoked {
                                return Err((
                                    QuotaReject::EpochMismatch,
                                    watermark,
                                    Some(started.elapsed().as_millis() as u64),
                                ));
                            }
                            // 队列成员被 TTL 回收或别的路径清掉：重新走一次占用前复核本地 epoch。
                            if self.epoch_revoked(enforced.epoch) {
                                return Err((
                                    QuotaReject::EpochMismatch,
                                    watermark,
                                    Some(started.elapsed().as_millis() as u64),
                                ));
                            }
                            if Instant::now() >= deadline {
                                return Err(queue_timeout(started, watermark));
                            }
                            req.now_ms = now_epoch_ms();
                            let acquire_task = {
                                let store = Arc::clone(store);
                                let req = req.clone();
                                tokio::spawn(async move { store.acquire(&req).await })
                            };
                            let mut pending = PendingOperation::new(
                                store,
                                &enforced.db_id,
                                &self.pod_id,
                                session_id,
                                acquire_task,
                                acquire_late_cleanup,
                            );
                            let outcome =
                                match tokio::time::timeout_at(deadline, pending.handle_mut()).await
                                {
                                    Ok(joined) => {
                                        pending.disarm();
                                        match joined {
                                            Ok(outcome) => outcome,
                                            Err(_) => {
                                                observe_conn_quota_queue_wait(
                                                    started.elapsed().as_secs_f64(),
                                                );
                                                return Err((
                                                    QuotaReject::Unavailable,
                                                    watermark,
                                                    Some(started.elapsed().as_millis() as u64),
                                                ));
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        spawn_release_compensation(
                                            store,
                                            &enforced.db_id,
                                            &self.pod_id,
                                            session_id,
                                        );
                                        return Err(queue_timeout(started, watermark));
                                    }
                                };
                            let epoch_revoked_after_acquire = self.epoch_revoked(enforced.epoch);
                            match outcome {
                                AcquireOutcome::Granted { active } => {
                                    if epoch_revoked_after_acquire {
                                        ticket.disarm();
                                        spawn_release_compensation(
                                            store,
                                            &enforced.db_id,
                                            &self.pod_id,
                                            session_id,
                                        );
                                        return Err((
                                            QuotaReject::EpochMismatch,
                                            Some(active),
                                            Some(started.elapsed().as_millis() as u64),
                                        ));
                                    }
                                    if Instant::now() >= deadline {
                                        ticket.disarm();
                                        spawn_release_compensation(
                                            store,
                                            &enforced.db_id,
                                            &self.pod_id,
                                            session_id,
                                        );
                                        return Err(queue_timeout(started, Some(active)));
                                    }
                                    ticket.disarm();
                                    observe_conn_quota_queue_wait(started.elapsed().as_secs_f64());
                                    return Ok(());
                                }
                                AcquireOutcome::Queued { active, .. } => {
                                    watermark = Some(active);
                                    if epoch_revoked_after_acquire {
                                        return Err((
                                            QuotaReject::EpochMismatch,
                                            watermark,
                                            Some(started.elapsed().as_millis() as u64),
                                        ));
                                    }
                                }
                                AcquireOutcome::Rejected { reason, active } => {
                                    if epoch_revoked_after_acquire {
                                        return Err((
                                            QuotaReject::EpochMismatch,
                                            Some(active),
                                            Some(started.elapsed().as_millis() as u64),
                                        ));
                                    }
                                    let wait = started.elapsed();
                                    observe_conn_quota_queue_wait(wait.as_secs_f64());
                                    return Err((
                                        reason,
                                        Some(active),
                                        Some(wait.as_millis() as u64),
                                    ));
                                }
                            }
                        }
                        PollOutcome::Rejected { reason, active } => {
                            let wait = started.elapsed();
                            if epoch_revoked {
                                return Err((
                                    QuotaReject::EpochMismatch,
                                    Some(active),
                                    Some(wait.as_millis() as u64),
                                ));
                            }
                            observe_conn_quota_queue_wait(wait.as_secs_f64());
                            return Err((reason, Some(active), Some(wait.as_millis() as u64)));
                        }
                    }
                }
            }
        }
    }

    /// 建连成功：本副本活跃计数与 gauge 同步 +1。
    fn on_grant(&self) {
        self.active_local.fetch_add(1, Ordering::Relaxed);
        conn_quota_active_add(&self.pod_id, 1);
    }

    /// 断连/租约结束：异步释放共享侧额度并回落本副本计数与 gauge。
    pub(crate) fn spawn_release(&self, db_id: &str, session_id: &str) {
        self.active_local.fetch_sub(1, Ordering::Relaxed);
        conn_quota_active_add(&self.pod_id, -1);
        let Some(store) = self.store() else {
            return;
        };
        let db_id = db_id.to_owned();
        let pod_id = self.pod_id.clone();
        let session_id = session_id.to_owned();
        tokio::spawn(async move {
            store.release(&db_id, &pod_id, &session_id).await;
        });
    }

    fn queued_add(&self) {
        self.queued_local.fetch_add(1, Ordering::Relaxed);
        conn_quota_queued_add(1);
    }

    fn queued_remove(&self) {
        self.queued_local.fetch_sub(1, Ordering::Relaxed);
        conn_quota_queued_add(-1);
    }

    #[cfg(test)]
    pub(super) fn on_grant_for_test(&self) {
        self.on_grant();
    }

    #[cfg(test)]
    pub(super) fn spawn_release_for_test(&self, db_id: &str, session_id: &str) {
        self.spawn_release(db_id, session_id);
    }

    #[cfg(test)]
    pub(super) fn queued_add_for_test(&self) {
        self.queued_add();
    }

    #[cfg(test)]
    pub(super) fn queued_remove_for_test(&self) {
        self.queued_remove();
    }
}

fn queue_timeout(
    started: Instant,
    watermark: Option<u32>,
) -> (QuotaReject, Option<u32>, Option<u64>) {
    let wait = started.elapsed();
    observe_conn_quota_queue_wait(wait.as_secs_f64());
    (
        QuotaReject::QueueTimeout,
        watermark,
        Some(wait.as_millis() as u64),
    )
}

/// 超时/取消后仍在后台执行的存储操作可能已经产生租约或队列成员，晚到结果按类型收尾。
#[derive(Clone, Copy)]
enum LateCleanup {
    None,
    Release,
    QueueLeave,
}

fn poll_late_cleanup(outcome: &PollOutcome) -> LateCleanup {
    match outcome {
        PollOutcome::Granted { .. } => LateCleanup::Release,
        _ => LateCleanup::None,
    }
}

fn acquire_late_cleanup(outcome: &AcquireOutcome) -> LateCleanup {
    match outcome {
        AcquireOutcome::Granted { .. } => LateCleanup::Release,
        AcquireOutcome::Queued { .. } => LateCleanup::QueueLeave,
        AcquireOutcome::Rejected { .. } => LateCleanup::None,
    }
}

fn spawn_release_compensation(
    store: &Arc<dyn QuotaStore>,
    db_id: &str,
    pod_id: &str,
    session_id: &str,
) {
    let store = Arc::clone(store);
    let db_id = db_id.to_owned();
    let pod_id = pod_id.to_owned();
    let session_id = session_id.to_owned();
    tokio::spawn(async move {
        store.release(&db_id, &pod_id, &session_id).await;
    });
}

/// 已提交到后台的排队存储操作：正常收到结果前若调用方超时/取消，Drop 把句柄交给清理观察任务。
struct PendingOperation<T: Send + 'static> {
    store: Arc<dyn QuotaStore>,
    db_id: String,
    pod_id: String,
    session_id: String,
    handle: Option<tokio::task::JoinHandle<T>>,
    late_cleanup: fn(&T) -> LateCleanup,
}

impl<T: Send + 'static> PendingOperation<T> {
    fn new(
        store: &Arc<dyn QuotaStore>,
        db_id: &str,
        pod_id: &str,
        session_id: &str,
        handle: tokio::task::JoinHandle<T>,
        late_cleanup: fn(&T) -> LateCleanup,
    ) -> Self {
        Self {
            store: Arc::clone(store),
            db_id: db_id.to_owned(),
            pod_id: pod_id.to_owned(),
            session_id: session_id.to_owned(),
            handle: Some(handle),
            late_cleanup,
        }
    }

    fn handle_mut(&mut self) -> &mut tokio::task::JoinHandle<T> {
        self.handle
            .as_mut()
            .expect("a live pending operation must hold its handle")
    }

    fn disarm(&mut self) {
        self.handle.take();
    }
}

impl<T: Send + 'static> Drop for PendingOperation<T> {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let db_id = self.db_id.clone();
        let pod_id = self.pod_id.clone();
        let session_id = self.session_id.clone();
        let late_cleanup = self.late_cleanup;
        tokio::spawn(async move {
            let Ok(outcome) = handle.await else {
                return;
            };
            match late_cleanup(&outcome) {
                LateCleanup::Release => {
                    store.release(&db_id, &pod_id, &session_id).await;
                }
                LateCleanup::QueueLeave => {
                    store.queue_leave(&db_id, &session_id).await;
                }
                LateCleanup::None => {}
            }
        });
    }
}

/// 排队期间的出队守护：等待被取消（连接断开）或超时时清掉自己的队列成员，并回落排队 gauge。
struct QueueTicket<'a> {
    store: Arc<dyn QuotaStore>,
    owner: &'a ConnQuota,
    db_id: String,
    session_id: String,
    armed: bool,
}

impl<'a> QueueTicket<'a> {
    fn new(
        store: &Arc<dyn QuotaStore>,
        owner: &'a ConnQuota,
        db_id: &str,
        session_id: &str,
    ) -> Self {
        owner.queued_add();
        Self {
            store: Arc::clone(store),
            owner,
            db_id: db_id.to_owned(),
            session_id: session_id.to_owned(),
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for QueueTicket<'_> {
    fn drop(&mut self) {
        self.owner.queued_remove();
        if !self.armed {
            return;
        }
        // Drop 不能 await：出队命令交给后台任务，确保连接断开时立即释放队列成员。
        let store = Arc::clone(&self.store);
        let db_id = self.db_id.clone();
        let session_id = self.session_id.clone();
        tokio::spawn(async move {
            store.queue_leave(&db_id, &session_id).await;
        });
    }
}
