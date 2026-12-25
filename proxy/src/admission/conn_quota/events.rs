//! 连接配额的对客拒绝、结构化事件与租约异常日志。
//!
//! 拒绝原因与指标标签统一取自 [`QuotaReject`]；对客文案是固定的英文句子（客户端可见），
//! 结构化事件复用准入拒绝事件的字段白名单，追加 `conn_quota_reason` / `queue_wait_ms` /
//! `active_limit` 三列。事件里的 `admission_stage` 列沿用既有字段语义，取值为 `conn_quota`（表示本次判定
//! 属于连接配额而非前三个闸门）。

use std::fmt;

use super::config::EffectiveQuota;
use super::store::QuotaReject;
use crate::admission::{AdmissionEntry, AdmissionEvent};
use crate::context::RequestContext;
use crate::error::ErrorKind;

/// 连接配额拒绝事件在 `admission_stage` 列上的取值。
pub(crate) const CONN_QUOTA_EVENT_LABEL: &str = "conn_quota";

/// 对客拒绝（`PqStream::throw_error` 的 `UserFacingError`）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnQuotaRejected {
    reject: QuotaReject,
}

impl ConnQuotaRejected {
    pub(crate) fn new(reject: QuotaReject) -> Self {
        Self { reject }
    }

    #[cfg(test)]
    pub(crate) fn reject(self) -> QuotaReject {
        self.reject
    }

    /// 对客文案：按原因给出固定英文句子，不携带上限/水位等内部数值。
    fn message(self) -> &'static str {
        match self.reject {
            QuotaReject::Exhausted => "too many connections (quota)",
            QuotaReject::QueueTimeout => "connection queue timeout",
            QuotaReject::RateLimited => "connection rate limited",
            QuotaReject::WakeLimited => "connection wake rate limited",
            QuotaReject::Barrier | QuotaReject::Unavailable | QuotaReject::ReplicasMismatch => {
                "connection quota unavailable"
            }
            QuotaReject::EpochMismatch => "connection quota revoked",
        }
    }
}

impl fmt::Display for ConnQuotaRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ConnQuotaRejected {}

impl crate::error::ReportableError for ConnQuotaRejected {
    fn get_error_kind(&self) -> ErrorKind {
        ErrorKind::RateLimit
    }
}

impl crate::error::UserFacingError for ConnQuotaRejected {}

/// 落一次对客拒绝：结构化事件 + 指标（连接配额维 + 准入拒绝维 + 准入结果维）。
///
/// `active` 是本轮判定读到的真实水位；屏障/唤醒拒绝这类没有读数的路径传 `None`，事件里落 `-`，
/// 不用上限或 0 冒充读数值。`entry` 是真实入口（TCP / console-redirect），与同一份判定共用。
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_rejection(
    ctx: &RequestContext,
    reject: QuotaReject,
    active: Option<u32>,
    quota: &EffectiveQuota,
    queue_wait_ms: Option<u64>,
    db_id: &str,
    role: &str,
    entry: AdmissionEntry,
) {
    let reason = reject.reject_reason();
    crate::metrics::record_conn_quota_rejection(reason, db_id);
    let event = AdmissionEvent::from_context_with(
        ctx,
        reason,
        active.unwrap_or(0),
        quota.active_limit,
        db_id,
        true,
        role,
        entry,
    )
    .with_conn_quota(reject.as_str(), queue_wait_ms, quota.active_limit);
    let event = match active {
        Some(_) => event,
        None => event.with_active_unknown(),
    };
    crate::logging::log_admission_event_with_label(CONN_QUOTA_EVENT_LABEL, event);
}

/// 老会话被 epoch 撤销：前端统一关闭，事件里保留会话 epoch 与当前 epoch 便于排查。
pub(crate) fn log_epoch_revoked(
    db_id: &str,
    session_id: &str,
    session_epoch: u64,
    current_epoch: Option<u64>,
) {
    tracing::warn!(
        event = "conn_quota_epoch_revoked",
        db_id,
        session_id,
        session_epoch,
        current_epoch = current_epoch.unwrap_or(0),
        "conn quota session epoch revoked; closing the client connection"
    );
}

/// 心跳失败但未到租约期限：只留日志与指标（不立即断开存量会话）。
pub(crate) fn log_heartbeat_failed(db_id: &str, session_id: &str, age_ms: u64) {
    tracing::warn!(
        event = "conn_quota_lease_heartbeat_failed",
        db_id,
        session_id,
        age_ms,
        "conn quota lease heartbeat failed; keeping the session until the lease expires"
    );
}

/// 租约到期：心跳持续失败超过本副本租约期限，关闭前端连接。
pub(crate) fn log_lease_expired(db_id: &str, session_id: &str, age_ms: u64) {
    tracing::warn!(
        event = "conn_quota_lease_expired",
        db_id,
        session_id,
        age_ms,
        "conn quota lease expired; closing the client connection"
    );
}
