//! 连接配额用例：共享状态语义、生效参数合并、灰度开关、epoch 屏障、排队与租约撤销。

mod controller_tests;
mod epoch_barrier_tests;
mod epoch_tests;
mod live_redis;
mod queue_tests;
mod semantics_tests;
mod wake_tests;

/// 浮点断言容差：令牌值约 10.0 时 `f64::EPSILON` 过小，易受浮点舍入影响。
pub(crate) const FLOAT_TOLERANCE: f64 = 1e-9;

use std::sync::Arc;

use super::config::{ConnQuotaConfig, EffectiveQuota};
use super::controller::{ConnQuota, Enforced};
use super::memory_store::MemoryQuotaStore;

/// 用例串行锁：进程级计数器会被并发用例同时累加，读数的断言必须先取锁。
pub(crate) async fn metric_lock() -> tokio::sync::MutexGuard<'static, ()> {
    crate::metrics::conn_quota_wake_rejected_test_lock().await
}

/// 读回 Prometheus 文本里某条无标签指标的累计值（缺行按 0 计）。
pub(crate) fn metric_value(name: &str) -> f64 {
    let text = crate::metrics::snapshot_text();
    text.lines()
        .filter(|line| line.starts_with(name) && !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|value| value.parse::<f64>().ok())
        .sum()
}

/// 测试用默认参数：上限 2、速率 100/s、容量 100、队列 2、超时 200ms、唤醒 100/s、容量 100。
pub(crate) fn config() -> ConnQuotaConfig {
    ConnQuotaConfig {
        active_limit: 2,
        connection_rate: 100,
        connection_burst: 100,
        max_queued: 2,
        queue_timeout_ms: 200,
        wake_rate: 100,
        wake_burst: 100,
    }
}

/// 装配一个接入内存状态的门面，并启用库级灰度（`db-1`）。
pub(crate) fn quota_with_store(cfg: ConnQuotaConfig) -> (Arc<ConnQuota>, Arc<MemoryQuotaStore>) {
    let store = Arc::new(MemoryQuotaStore::default());
    let quota = ConnQuota::new(cfg);
    quota.attach_store(store.clone());
    quota.apply_enablement_for_test(None, &[("db-1", "on")]);
    (quota, store)
}

/// 装配门面并预先采纳 epoch=1，供绕过 `resolve` 直接调用 `admit` 的用例使用。
pub(crate) fn quota_with_store_at_epoch(
    cfg: ConnQuotaConfig,
) -> (Arc<ConnQuota>, Arc<MemoryQuotaStore>) {
    let (quota, store) = quota_with_store(cfg);
    quota.apply_epoch_for_test(1, false);
    (quota, store)
}

/// 测试用生效参数（与 [`config`] 同值）。
pub(crate) fn effective(cfg: ConnQuotaConfig) -> Enforced {
    Enforced {
        db_id: "db-1".to_owned(),
        epoch: 1,
        quota: EffectiveQuota::from_process(cfg),
    }
}

/// 已解析库实例（`db-1`）的请求上下文。
pub(crate) fn ctx_with_db(db: &str) -> crate::context::RequestContext {
    let ctx = crate::context::RequestContext::test();
    let project: crate::types::ProjectId = db.into();
    ctx.set_project_id(crate::intern::ProjectIdInt::from(&project));
    ctx
}

/// 一次占用请求（`now_ms` 取内存账本时钟，保证可复现），副本清单只含本副本。
pub(crate) fn request(
    store: &MemoryQuotaStore,
    session: &str,
    pod: &str,
    cfg: ConnQuotaConfig,
) -> super::store::AcquireRequest {
    request_with_replicas(store, session, pod, cfg, &[pod])
}

/// 一次占用请求：副本清单由用例给出（含本副本，与生产 `replicas()` 的返回同口径）。
pub(crate) fn request_with_replicas(
    store: &MemoryQuotaStore,
    session: &str,
    pod: &str,
    cfg: ConnQuotaConfig,
    replicas: &[&str],
) -> super::store::AcquireRequest {
    super::store::AcquireRequest {
        session_id: session.to_owned(),
        db_id: "db-1".to_owned(),
        pod_id: pod.to_owned(),
        now_ms: store.now(),
        epoch: 1,
        active_limit: cfg.active_limit,
        connection_rate: cfg.connection_rate,
        connection_burst: cfg.connection_burst,
        max_queued: cfg.max_queued,
        queue_timeout_ms: cfg.queue_timeout_ms,
        replicas: replicas.iter().map(|pod| (*pod).to_owned()).collect(),
    }
}
