//! 共享 Redis 接线：准入的第二个 `RedisKVClient`（与取消键路径的客户端分开）。
//!
//! 共享实例默认复用 Proxy 主链路的 Redis（LakeBase 部署为 Cluster 模式），
//! `PROXY_ADMISSION_REDIS_URL` 可覆盖为独立单机实例；两者都没有时未认证并发上限与认证失败预算走本地账本。
//!
//! 计数口径：未认证并发上限本地与共享侧都是**并发占用**语义（进入登记持有者成员 / 释放删自己的
//! 成员），键 TTL 只作进程崩溃后的兜底回落；认证失败预算是窗口内的失败次数（INCR + TTL，仅失败时写）。
//! 认证失败预算在库实例未确定（scope 为占位值）时只记来源 IP 维，1s 回读带回每维剩余 TTL，
//! 合并进本地水位时按它继承共享键的窗口起点。
//!
//! Cluster 约束（决定了命令形状）：跨 slot 的多键命令被服务端拒绝（`CROSSSLOT`），redis-rs
//! 的 Cluster 连接还会在本地就把跨 slot 的 Pipeline 判错。因此库维度键 `role` / `global`
//! 带 hash tag `{<tenant>:<db>}` 落在同一 slot（可一条两键脚本原子写、一条 Pipeline 批量读），
//! 而跨库共享的来源 IP 键用单键命令。
//!
//! 子模块：`unauth_counter`（未认证 IP 并发占用）、`authfail_counter`（失败预算三维计数）；
//! `unauth_ledger`（仅测试：与未认证并发上限脚本同语义的内存账本）。

pub(crate) mod authfail_counter;
pub(crate) mod unauth_counter;

#[cfg(test)]
mod unauth_ledger;

pub(crate) use authfail_counter::{AuthFailReadKey, RedisAuthFailWriter};
pub(crate) use unauth_counter::RedisIpCounter;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Mutex;

use crate::redis::kv_ops::{RedisKVClient, RedisKVClientError};

/// 连接失败后的退避上限：超过该值不再放大，热路径最多每 5s 重试一次。
const MAX_CONNECT_BACKOFF: Duration = Duration::from_secs(5);

/// 共享 Redis 的命令统计（失败比按 `timeout` / `redis_error` 分类）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RedisCallStats {
    pub(crate) calls: u64,
    pub(crate) timeouts: u64,
    pub(crate) errors: u64,
}

impl RedisCallStats {
    /// 失败比（0—100 整数百分比）；无调用时 `None`（保持上一周期值）。
    pub(crate) fn failure_percent(&self, timeouts: bool) -> Option<i64> {
        if self.calls == 0 {
            return None;
        }
        let failures = if timeouts { self.timeouts } else { self.errors };
        Some((failures as f64 * 100.0 / self.calls as f64).round() as i64)
    }
}

/// 连接级退避状态：失败后到 `next_attempt_at` 之前不再尝试重连。
#[derive(Debug, Default)]
struct ConnectBackoff {
    attempt: u32,
    next_attempt_at: Option<tokio::time::Instant>,
}

/// 共享 Redis 句柄：一个连接 + 脚本超时（`redis.command_timeout`，默认 200ms）。
pub(crate) struct SharedRedis {
    client: Mutex<RedisKVClient>,
    command_timeout: Duration,
    /// 连接是否为 Cluster 拓扑（决定回读的命令形状：Cluster 不能跨 slot 批量）。
    cluster: bool,
    /// 上次命令因连接问题失败 → 下次调用前先重连（避免 Redis 抖动后永久降级）。
    dirty: AtomicBool,
    /// 重连退避（失败不阻塞热路径：退避窗口内直接快速失败）。
    backoff: parking_lot::Mutex<ConnectBackoff>,
    calls: AtomicU64,
    timeouts: AtomicU64,
    errors: AtomicU64,
}

impl SharedRedis {
    pub(crate) fn new(client: RedisKVClient, command_timeout: Duration) -> Arc<Self> {
        let cluster = client.is_cluster();
        Arc::new(Self {
            client: Mutex::new(client),
            command_timeout,
            cluster,
            dirty: AtomicBool::new(false),
            backoff: parking_lot::Mutex::new(ConnectBackoff::default()),
            calls: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        })
    }

    /// 是否 Cluster 拓扑（启动日志与回读路径都按它分叉）。
    pub(crate) fn is_cluster(&self) -> bool {
        self.cluster
    }

    /// 建立/重建连接（装配期重试与懒重连共用；失败返回错误文本供启动日志）。
    ///
    /// 连接超时与命令超时一致（`redis.command_timeout`），失败后按指数退避（上限 5s）
    /// 记录下次可重试时刻；退避窗口内的调用快速失败，不占用热路径。
    pub(crate) async fn connect(&self) -> Result<(), String> {
        let mut client = self.client.lock().await;
        if let Some(wait) = self.backoff_remaining() {
            return Err(format!("redis reconnect backoff, retry in {wait:?}"));
        }
        match tokio::time::timeout(self.command_timeout, client.try_connect()).await {
            Ok(Ok(())) => {
                self.dirty.store(false, Ordering::Relaxed);
                self.reset_connect_backoff();
                Ok(())
            }
            Ok(Err(err)) => {
                self.dirty.store(true, Ordering::Relaxed);
                self.record_connect_failure();
                Err(err.to_string())
            }
            Err(_) => {
                self.dirty.store(true, Ordering::Relaxed);
                self.record_connect_failure();
                Err(format!(
                    "redis connect timed out after {:?}",
                    self.command_timeout
                ))
            }
        }
    }

    /// 惰性重连：上次失败（dirty）时先重连；重连失败或仍在退避窗口则本次按不可用处理。
    async fn ensure_connected(&self, client: &mut RedisKVClient) -> Result<(), RedisKVClientError> {
        if !self.dirty.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Some(retry_in) = self.backoff_remaining() {
            return Err(RedisKVClientError::Backoff { retry_in });
        }
        match tokio::time::timeout(self.command_timeout, client.try_connect()).await {
            Ok(Ok(())) => {
                self.dirty.store(false, Ordering::Relaxed);
                self.reset_connect_backoff();
                Ok(())
            }
            Ok(Err(err)) => {
                self.record_connect_failure();
                Err(err)
            }
            Err(_) => {
                self.record_connect_failure();
                Err(RedisKVClientError::Timeout(self.command_timeout))
            }
        }
    }

    fn backoff_remaining(&self) -> Option<Duration> {
        let backoff = self.backoff.lock();
        let next = backoff.next_attempt_at?;
        let now = tokio::time::Instant::now();
        (next > now).then(|| next.saturating_duration_since(now))
    }

    fn record_connect_failure(&self) {
        let mut backoff = self.backoff.lock();
        backoff.attempt = backoff.attempt.saturating_add(1);
        let delay = connect_backoff(self.command_timeout, backoff.attempt);
        backoff.next_attempt_at = Some(tokio::time::Instant::now() + delay);
    }

    fn reset_connect_backoff(&self) {
        let mut backoff = self.backoff.lock();
        backoff.attempt = 0;
        backoff.next_attempt_at = None;
    }

    /// 记录一次命令调用结果：成功/失败都计调用数，失败按 `timeout` / 其余错误分类。
    fn record_result<T>(&self, result: &Result<T, RedisKVClientError>) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        match result {
            Ok(_) => {}
            Err(err) if err.is_timeout() => {
                self.timeouts.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Redis 失败比命令统计（1s 观测任务换算失败比）。
    pub(crate) fn call_stats(&self) -> RedisCallStats {
        RedisCallStats {
            calls: self.calls.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }

    /// 执行一段 Lua；失败原因原样返回，由调用方按「超时 / 其它错误」分别降级。
    ///
    /// 返回带分类的 [`RedisKVClientError`]：未认证并发上限的进入侧要按超时做补偿——
    /// 超时只取消了客户端 future，进入脚本可能已在 Redis 执行完
    /// （见 `UnauthConnectionLimiter::acquire_async` 按持有者 token 做的精确补偿）。
    pub(crate) async fn eval(
        &self,
        code: &'static str,
        keys: &[String],
        args: &[String],
    ) -> Result<redis::Value, RedisKVClientError> {
        let result = self
            .eval_inner(code, keys, args)
            .await
            .inspect_err(|_| self.dirty.store(true, Ordering::Relaxed));
        self.record_result(&result);
        result
    }

    async fn eval_inner(
        &self,
        code: &'static str,
        keys: &[String],
        args: &[String],
    ) -> Result<redis::Value, RedisKVClientError> {
        let mut client = self.client.lock().await;
        self.ensure_connected(&mut client).await?;
        client
            .eval_script(code, keys, args, self.command_timeout)
            .await
    }

    /// 只读查询（水位回读等低频路径）。
    pub(crate) async fn query<T: redis::FromRedisValue>(
        &self,
        q: &impl crate::redis::kv_ops::Queryable,
    ) -> Result<T, ()> {
        let result = self
            .query_inner(q)
            .await
            .inspect_err(|_| self.dirty.store(true, Ordering::Relaxed));
        self.record_result(&result);
        result.map_err(|_| ())
    }

    async fn query_inner<T: redis::FromRedisValue>(
        &self,
        q: &impl crate::redis::kv_ops::Queryable,
    ) -> Result<T, RedisKVClientError> {
        let mut client = self.client.lock().await;
        self.ensure_connected(&mut client).await?;
        // 只读查询同样按 `redis.command_timeout` 封顶：`RedisKVClient::query` 内含重连与
        // 100ms 等待重试，端点 TCP 仍连通但不再回包时这个 future 可能永不就绪，
        // 会长期占住连接锁，未认证并发上限的 `eval` 与 1s 刷新都卡在同一把锁上（契约 2.4）。
        match tokio::time::timeout(self.command_timeout, client.query(q)).await {
            Ok(result) => result,
            Err(_) => Err(RedisKVClientError::Timeout(self.command_timeout)),
        }
    }
}

/// 重连退避：`command_timeout × 2^(n−1)`，下限 100ms、上限 [`MAX_CONNECT_BACKOFF`]。
fn connect_backoff(command_timeout: Duration, attempt: u32) -> Duration {
    let base = command_timeout.max(Duration::from_millis(100));
    let factor = 1u32
        .checked_shl(attempt.saturating_sub(1).min(16))
        .unwrap_or(u32::MAX);
    base.saturating_mul(factor).min(MAX_CONNECT_BACKOFF)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod unauth_renewal_test;
