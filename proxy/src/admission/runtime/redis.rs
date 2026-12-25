//! 共享 Redis 接线：未认证并发上限与认证失败预算的跨副本计数与 Redis 失败比观测。
//!
//! 这里只处理"共享 Redis 可用/不可用"的分支；不可用时闸门内部退回本地账本
//! （fail-closed，不放通）。调用/失败计数在 [`crate::admission::shared_redis::SharedRedis`]
//! 的每次命令调用点自增（成功/失败都记），本模块只负责把失败比换算成 Redis 失败比的 Gauge。

use std::sync::Arc;

use super::AdmissionRuntime;
use super::background::StopKeyReader;
use crate::admission::AdmissionConfig;
use crate::admission::runtime_snapshot::RuntimeSnapshotReader;
use crate::admission::shared_redis::{RedisAuthFailWriter, RedisIpCounter, SharedRedis};
use crate::metrics::RedisFailureReason;

impl AdmissionRuntime {
    /// 生产装配（共享 Redis 可用）：未认证并发上限与认证失败预算走跨副本共享计数；Redis 不可用时 fail-closed。
    pub(crate) fn with_shared_redis(config: AdmissionConfig, shared: Arc<SharedRedis>) -> Self {
        // 未认证并发上限的共享集合是带过期时刻的 ZSET：每个成员按自己的 score 过期，键 TTL 与键内
        // 最新成员的过期时刻对齐，只在集合整体空闲后回收空键。
        let counter = RedisIpCounter::new(Arc::clone(&shared), config.unauth.ip_counter_ttl);
        // 停机开关的读取端口复用同一个句柄：1s 循环据此刷新未认证并发上限与认证失败预算的放通状态。
        let stop_reader: Arc<dyn StopKeyReader> = Arc::clone(&shared) as Arc<dyn StopKeyReader>;
        // 运行参数快照的读取端口同样复用该句柄：1s 循环据此热调闸门 1/2 参数与 console 阈值。
        let runtime_reader: Arc<dyn RuntimeSnapshotReader> =
            Arc::clone(&shared) as Arc<dyn RuntimeSnapshotReader>;
        let mut runtime = Self::new(config, Some(counter));
        // 连接配额复用同一个共享 Redis：租约/队列/唤醒桶/epoch 都走它的 EVALSHA 脚本链路。
        runtime
            .conn_quota
            .attach_store(crate::admission::conn_quota::redis_store_for(Arc::clone(&shared)));
        let auth_fail_writer = RedisAuthFailWriter::new(Arc::clone(&shared));
        runtime.auth_guard.set_writer(Arc::clone(&auth_fail_writer));
        // console 入口的独立维与口令失败维共用同一个写入器，只是键前缀不同。
        runtime.console_auth.set_writer(auth_fail_writer);
        runtime.stop_reader = Some(stop_reader);
        runtime.runtime_reader = Some(runtime_reader);
        runtime.redis = Some(shared);
        runtime
    }

    /// Redis 命令失败比（0—100 整数百分比；按 `timeout` / `redis_error` 分别落值）。
    pub(super) fn update_redis_failure_ratio(&self) {
        let Some(shared) = &self.redis else {
            return;
        };
        let stats = shared.call_stats();
        if let Some(percent) = stats.failure_percent(true) {
            crate::metrics::set_redis_failure_ratio(RedisFailureReason::Timeout, percent);
        }
        if let Some(percent) = stats.failure_percent(false) {
            crate::metrics::set_redis_failure_ratio(RedisFailureReason::RedisError, percent);
        }
    }

    /// Redis 失败比的原始命令统计（用例断言「值真的变了」）。
    #[cfg(test)]
    pub(crate) fn redis_call_stats_for_test(
        &self,
    ) -> Option<crate::admission::shared_redis::RedisCallStats> {
        self.redis.as_ref().map(|shared| shared.call_stats())
    }
}
