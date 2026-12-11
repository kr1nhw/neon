use std::time::Duration;

use futures::FutureExt;
use redis::aio::ConnectionLike;
use redis::{Cmd, FromRedisValue, Pipeline, RedisError, RedisResult};

use super::connection_with_credentials_provider::ConnectionWithCredentialsProvider;
use crate::redis::connection_with_credentials_provider::ConnectionProviderError;

#[derive(thiserror::Error, Debug)]
pub enum RedisKVClientError {
    #[error(transparent)]
    Redis(#[from] RedisError),
    #[error(transparent)]
    ConnectionProvider(#[from] ConnectionProviderError),
    /// 单次脚本调用超过 `redis.command_timeout`（默认 200ms），由调用方按降级处理。
    #[error("redis script timed out after {0:?}")]
    Timeout(Duration),
    /// 连接级失败后的指数退避窗口内：本次直接快速失败，不阻塞建连热路径。
    #[error("redis reconnect backoff, retry in {retry_in:?}")]
    Backoff { retry_in: Duration },
}

impl RedisKVClientError {
    /// 是否按超时归类（Redis 失败比的 `reason="timeout"`）。
    pub(crate) fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }
}

pub struct RedisKVClient {
    client: ConnectionWithCredentialsProvider,
}

#[allow(async_fn_in_trait)]
pub trait Queryable {
    async fn query<T: FromRedisValue>(&self, conn: &mut impl ConnectionLike) -> RedisResult<T>;
}

impl Queryable for Pipeline {
    async fn query<T: FromRedisValue>(&self, conn: &mut impl ConnectionLike) -> RedisResult<T> {
        self.query_async(conn).await
    }
}

impl Queryable for Cmd {
    async fn query<T: FromRedisValue>(&self, conn: &mut impl ConnectionLike) -> RedisResult<T> {
        self.query_async(conn).await
    }
}

impl RedisKVClient {
    pub fn new(client: ConnectionWithCredentialsProvider) -> Self {
        Self { client }
    }

    pub async fn try_connect(&mut self) -> Result<(), RedisKVClientError> {
        self.client
            .connect()
            .boxed()
            .await
            .inspect_err(|e| tracing::error!("failed to connect to redis: {e}"))
            .map_err(Into::into)
    }

    pub(crate) fn credentials_refreshed(&self) -> bool {
        self.client.credentials_refreshed()
    }

    pub(crate) fn is_cluster(&self) -> bool {
        self.client.is_cluster()
    }

    pub(crate) async fn query<T: FromRedisValue>(
        &mut self,
        q: &impl Queryable,
    ) -> Result<T, RedisKVClientError> {
        let e = match q.query(&mut self.client).await {
            Ok(t) => return Ok(t),
            Err(e) => e,
        };

        tracing::debug!("failed to run query: {e}");
        match e.retry_method() {
            redis::RetryMethod::Reconnect => {
                tracing::info!("Redis client is disconnected. Reconnecting...");
                self.try_connect().await?;
            }
            redis::RetryMethod::RetryImmediately => {}
            redis::RetryMethod::WaitAndRetry => {
                // somewhat arbitrary.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            _ => Err(e)?,
        }

        Ok(q.query(&mut self.client).await?)
    }

    /// 执行一段 Lua 脚本（`EVALSHA` 优先，`NOSCRIPT` 回退 `EVAL`）。
    ///
    /// 整次调用（含 `NOSCRIPT` 回退）以 `redis.command_timeout`（默认 200ms）封顶：外层
    /// [`bounded`] 包住首次 `EVALSHA` 与回退的 `EVAL`，两者共用同一个截止时刻，回退只消耗
    /// 剩余预算。超时返回 [`RedisKVClientError::Timeout`]，由准入侧映射为 `RedisUnavailable`
    /// 并走降级，不在建连路径上无限阻塞（契约 2.4、准入契约）。
    ///
    /// 两次各给一份满额 `timeout` 会让最坏耗时变成 `2 * timeout`，准入侧按单次调用封顶
    /// 估出来的降级时延随之失效。
    ///
    /// Cluster 下 `SCRIPT LOAD` 落到随机节点，`EVALSHA` 在未缓存脚本的节点上会返回 `NOSCRIPT`
    /// （redis-rs 内部只做一次 load+重试），因此收到 `NOSCRIPT` 后改用 `EVAL`：脚本随命令
    /// 下发、按首键路由到目标节点，不依赖节点本地缓存，结果确定。
    pub(crate) async fn eval_script(
        &mut self,
        code: &'static str,
        keys: &[String],
        args: &[String],
        timeout: Duration,
    ) -> Result<redis::Value, RedisKVClientError> {
        let script = redis::Script::new(code);
        bounded(timeout, async {
            let mut invocation = script.prepare_invoke();
            for key in keys {
                invocation.key(key);
            }
            for arg in args {
                invocation.arg(arg);
            }
            match invocation.invoke_async(&mut self.client).await {
                Ok(value) => Ok(value),
                Err(err) if err.kind() == redis::ErrorKind::NoScriptError => {
                    self.eval_script_body(code, keys, args).await
                }
                Err(err) => Err(err.into()),
            }
        })
        .await
    }

    /// `NOSCRIPT` 的回退路径：把脚本文本随 `EVAL` 一起下发。
    ///
    /// 不设自己的超时：调用方的 [`bounded`] 已经给整次调用（含本次回退）一个截止时刻，
    /// 回退只能消耗剩余预算。
    async fn eval_script_body(
        &mut self,
        code: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<redis::Value, RedisKVClientError> {
        let mut cmd = redis::cmd("EVAL");
        cmd.arg(code).arg(keys.len());
        for key in keys {
            cmd.arg(key);
        }
        for arg in args {
            cmd.arg(arg);
        }
        cmd.query_async(&mut self.client).await.map_err(Into::into)
    }
}

/// 把一次 Redis 调用（含内部的 `NOSCRIPT` 回退）封顶在同一个 `timeout` 内。
///
/// 截止时刻只有一次：回退不再另起一份满额预算，整次调用的墙钟耗时不会超过 `timeout`。
async fn bounded<T, F>(timeout: Duration, call: F) -> Result<T, RedisKVClientError>
where
    F: std::future::Future<Output = Result<T, RedisKVClientError>>,
{
    match tokio::time::timeout(timeout, call).await {
        Ok(result) => result,
        Err(_) => Err(RedisKVClientError::Timeout(timeout)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{RedisKVClientError, bounded};

    /// `NOSCRIPT` 回退与首次调用共用同一个截止时刻：首次消耗接近预算时，回退没有第二份
    /// 满额预算，总耗时不超 1× `timeout`。
    ///
    /// 把 `bounded` 改回「每次调用各包一层超时」，本例总耗时会变成 340ms 而不是 200ms。
    #[tokio::test(start_paused = true)]
    async fn noscript_fallback_shares_one_deadline() {
        let timeout = Duration::from_millis(200);
        let started = tokio::time::Instant::now();
        let err = bounded(timeout, async {
            // 首次 EVALSHA 消耗接近预算。
            tokio::time::sleep(Duration::from_millis(190)).await;
            // 回退 EVAL：若再拿一份满额预算，这里还要 150ms，总耗时 340ms。
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok::<(), RedisKVClientError>(())
        })
        .await
        .expect_err("the whole call must be bounded by one timeout");

        assert_eq!(
            started.elapsed(),
            timeout,
            "the NOSCRIPT fallback must not get a second full timeout"
        );
        assert!(
            matches!(err, RedisKVClientError::Timeout(t) if t == timeout),
            "a bounded call must surface the configured timeout: {err:?}"
        );
    }

    /// 结构断言：`eval_script` 的整段（含 `eval_script_body` 回退调用）在同一个 `bounded`
    /// 里执行，`eval_script_body` 不接收超时参数。
    ///
    /// Redis 客户端没有可注入的替身，无法在单测里驱动真实 `EVALSHA`→`NOSCRIPT`→`EVAL`
    /// 序列；这里直接锁住生产源码的结构，删掉外层封顶或把超时重新下沉到回退路径都会失败。
    #[test]
    fn eval_script_wraps_the_whole_fallback_in_one_deadline() {
        const SOURCE: &str = include_str!("kv_ops.rs");
        let production = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("production source");
        let body = production
            .split("pub(crate) async fn eval_script(")
            .nth(1)
            .expect("eval_script must exist");
        let body = body
            .split("async fn eval_script_body(")
            .next()
            .expect("eval_script_body must follow eval_script");

        assert!(
            body.contains("bounded(timeout, async {"),
            "the whole eval_script body (incl. the fallback) must sit behind one deadline"
        );
        assert!(
            body.contains("self.eval_script_body(code, keys, args).await"),
            "the NOSCRIPT fallback must call the timeout-less body"
        );
        assert!(
            !body.contains("tokio::time::timeout"),
            "no per-call timeout may remain inside eval_script"
        );
    }
}
