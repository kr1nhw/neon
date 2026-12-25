//! 连接配额（认证后活跃会话配额）：跨副本租约、共享有界队列、唤醒令牌桶与 epoch 恢复屏障。
//!
//! 判定位置在认证成功之后、建连/唤醒之前：会话必须先解析出库实例（控制面的 `project_id`），
//! 配额键按库分桶。启用判定：合并后 `active_limit > 0` 后，全局/库级 Redis 应急覆盖键优先；
//! 两者都缺失时按控制面 `quota.enabled`（缺省关闭）。判定为关闭时整条链路不占租约。
//!
//! 子模块：
//! - [`config`]：进程默认值、区间、生效参数；
//! - [`keys`]：Redis 键（同库同 slot 的 hash tag）；
//! - [`scripts`]：原子 Lua（占用/释放/心跳/队列/唤醒/epoch/副本）；
//! - [`store`]：共享状态端口，[`redis_store`] 是生产实现、`memory_store` 是离线语义替身；
//! - [`epoch`]：全局 epoch 与 60s 恢复屏障；
//! - [`enablement`]：启用判定（控制面策略 + 全局/库级应急覆盖键）；
//! - [`runtime`]：运行参数快照覆写与读失败滞回；
//! - [`events`]：对客拒绝文案、结构化事件与租约异常日志；
//! - [`lease`]：会话租约与心跳/撤销；
//! - [`controller`]：生效判定与占用/排队编排。

mod acquire;
pub(crate) mod config;
mod controller;
mod enablement;
mod epoch;
mod events;
mod keys;
mod lease;
mod redis_store;
mod runtime;
mod scripts;
mod store;

#[cfg(test)]
mod memory_store;
#[cfg(test)]
mod tests;

pub(crate) use config::ConnQuotaConfig;
pub(crate) use controller::{ConnQuota, QuotaDecision};
pub(crate) use lease::ConnQuotaLease;
pub(crate) use store::QuotaReject;

#[cfg(test)]
pub(crate) use store::QuotaStore;

#[cfg(test)]
pub(crate) use memory_store::MemoryQuotaStore;

/// 生产装配入口：用共享 Redis 构造连接配额状态（`runtime::redis` 只调这一处）。
pub(crate) fn redis_store_for(
    shared: std::sync::Arc<crate::admission::shared_redis::SharedRedis>,
) -> std::sync::Arc<dyn store::QuotaStore> {
    redis_store::RedisQuotaStore::new(shared)
}
