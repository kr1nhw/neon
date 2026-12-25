//! 会话租约：[`ConnQuotaLease`] 随建连成功创建，持有心跳任务与撤销信号。
//!
//! - granted 后每 10s 心跳一次，续本副本计数键的 30s TTL；
//! - 心跳返回 `epoch_mismatch`（或进程内 epoch 已变）即撤销：发撤销信号、关前端连接，事件
//!   `conn_quota_epoch_revoked`；
//! - 心跳失败但未到租约期限时只记指标与日志，不立即断开；超过本副本租约期限仍未恢复才撤销，
//!   避免 Redis 抖动把存量会话成批打断；
//! - Drop 时中止心跳并异步释放本副本额度（断连即释放）。

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::config::LEASE_HEARTBEAT_INTERVAL;
use super::controller::{ConnQuota, Enforced};
use super::events;
use super::store::HeartbeatOutcome;
use crate::metrics::{ConnQuotaLeaseAbnormal, record_conn_quota_lease_abnormal};

/// 一条已建连会话的连接配额租约。
pub(crate) struct ConnQuotaLease {
    quota: Arc<ConnQuota>,
    db_id: String,
    session_id: String,
    epoch: u64,
    revoked: watch::Receiver<bool>,
    heartbeat: Option<JoinHandle<()>>,
    released: bool,
}

impl ConnQuotaLease {
    /// 建连成功后创建租约并启动心跳任务。
    pub(crate) fn grant(quota: &Arc<ConnQuota>, enforced: &Enforced, session_id: &str) -> Self {
        let (tx, rx) = watch::channel(false);
        let heartbeat = ConnQuotaLease::spawn_heartbeat(
            Arc::clone(quota),
            enforced.db_id.clone(),
            session_id.to_owned(),
            enforced.epoch,
            tx,
        );
        Self {
            quota: Arc::clone(quota),
            db_id: enforced.db_id.clone(),
            session_id: session_id.to_owned(),
            epoch: enforced.epoch,
            revoked: rx,
            heartbeat: Some(heartbeat),
            released: false,
        }
    }

    fn spawn_heartbeat(
        quota: Arc<ConnQuota>,
        db_id: String,
        session_id: String,
        epoch: u64,
        tx: watch::Sender<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(LEASE_HEARTBEAT_INTERVAL);
            // 第一次 tick 立即触发：拿到租约的那一刻就续一次，避免首跳被计为迟到。
            ticker.tick().await;
            // 进入 10s 周期前先复核一次本地 epoch：创建后立刻变更的 epoch 不必等首个心跳周期。
            if quota.epoch_revoked(epoch) {
                events::log_epoch_revoked(&db_id, &session_id, epoch, quota.current_epoch());
                record_conn_quota_lease_abnormal(ConnQuotaLeaseAbnormal::EpochMismatch);
                let _ = tx.send(true);
                return;
            }
            let mut last_ok = Instant::now();
            loop {
                ticker.tick().await;
                if quota.epoch_revoked(epoch) {
                    events::log_epoch_revoked(&db_id, &session_id, epoch, quota.current_epoch());
                    record_conn_quota_lease_abnormal(ConnQuotaLeaseAbnormal::EpochMismatch);
                    let _ = tx.send(true);
                    return;
                }
                let Some(store) = quota.store() else {
                    return;
                };
                match store
                    .heartbeat(
                        &db_id,
                        quota.pod_id(),
                        &session_id,
                        epoch,
                        super::config::LEASE_TTL,
                    )
                    .await
                {
                    HeartbeatOutcome::Ok => last_ok = Instant::now(),
                    HeartbeatOutcome::EpochMismatch => {
                        events::log_epoch_revoked(
                            &db_id,
                            &session_id,
                            epoch,
                            quota.current_epoch(),
                        );
                        record_conn_quota_lease_abnormal(ConnQuotaLeaseAbnormal::EpochMismatch);
                        let _ = tx.send(true);
                        return;
                    }
                    HeartbeatOutcome::Gone => {
                        record_conn_quota_lease_abnormal(ConnQuotaLeaseAbnormal::HeartbeatFailed);
                        let age = Instant::now().saturating_duration_since(last_ok);
                        if age >= super::config::LEASE_TTL {
                            events::log_lease_expired(&db_id, &session_id, duration_ms(age));
                            let _ = tx.send(true);
                            return;
                        }
                        events::log_heartbeat_failed(&db_id, &session_id, duration_ms(age));
                    }
                }
            }
        })
    }

    /// 撤销信号（`true` 表示租约已撤销，前端连接应关闭）。
    pub(crate) fn revoked(&self) -> watch::Receiver<bool> {
        self.revoked.clone()
    }

    /// 显式释放（连接正常结束与 Drop 都走同一条幂等路径）。
    #[cfg(test)]
    pub(crate) fn release(mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Some(handle) = self.heartbeat.take() {
            handle.abort();
        }
        self.quota.spawn_release(&self.db_id, &self.session_id);
    }
}

impl Drop for ConnQuotaLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        if let Some(handle) = self.heartbeat.take() {
            handle.abort();
        }
        self.quota.spawn_release(&self.db_id, &self.session_id);
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl std::fmt::Debug for ConnQuotaLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnQuotaLease")
            .field("db_id", &self.db_id)
            .field("session_id", &self.session_id)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}
