//! 未认证并发上限的共享计数：单键 Lua，Cluster 下合法（只碰一个键）。
//!
//! 键内是**带过期时刻的持有者集合**（ZSET）：member 是本次占用的 token，score 是该成员
//! 自己的过期时刻（epoch ms）。进入时先清掉 score 已过期的成员再登记自己，因此崩溃、滚动
//! 发布或释放丢失留下的无主成员由进入侧回收，不依赖整键 TTL。
//! 计数取 `ZCARD`，因此不会出现负值，也不会把同 IP 其他持有者的占用一起删掉。

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::rate_limiter::unauth_limiter::{
    CounterEnterError, IpCounterToken, SharedIpCounter,
};
use crate::redis::keys::admission::unauth_ip_key;

use super::SharedRedis;

/// 未认证并发上限的进入脚本：先按成员自己的过期时刻清掉已过期成员，再登记本次持有者，返回并发水位。
///
/// `KEYS[1]=lb:unauth:ip:{ip}`，`ARGV[1]=ttl_ms`，`ARGV[2]=持有者 token`，
/// `ARGV[3]=当前时刻（epoch ms）`。
///
/// 成员自带过期时刻（score = `ARGV[3] + ARGV[1]`）。无主成员（崩溃、滚动发布、
/// `UnauthGuard::drop` 的 fire-and-forget 释放丢失）的回收由进入侧的 `ZREMRANGEBYSCORE`
/// 承担：同一 IP 的下一次进入在登记前就按 score 把它们清掉，因此残留成员不会把该来源 IP
/// 长期挡在 fail-closed。
///
/// 键 TTL 始终覆盖键内最新成员的过期时刻：`PTTL` 小于 `ttl` 时把它续到这个成员的 score。
/// 续的只是键的寿命，任何成员的寿命都由它自己的 score 决定，所以键被续期不会延长已过期成员
/// 的停留时间，键也不会在仍有成员占用时提前到期。返回的 `ZCARD` 是并发水位。
pub(crate) const UNAUTH_ENTER_LUA: &str = r"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[3])
redis.call('ZADD', KEYS[1], ARGV[3] + ARGV[1], ARGV[2])
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[1]) then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return redis.call('ZCARD', KEYS[1])
";

/// 未认证并发上限的续期脚本：只把自己成员的过期时刻刷到 `now + ttl`，返回刷新后的水位。
///
/// `KEYS[1]=lb:unauth:ip:{ip}`，`ARGV[1]=持有者 token`，`ARGV[2]=当前时刻（epoch ms）`，
/// `ARGV[3]=ttl_ms`。
///
/// 成员仍在时用 `ZADD XX` 改自己的 score（不会延长同 IP 其他持有者），并把键 TTL 续到
/// `ttl`；成员已不在（键过期或被回收）时返回 `-1`，由调用方用 [`UNAUTH_REREGISTER_LUA`]
/// 重新登记。续期只看成员自己，因此持有中的占用不会因为超过 `ip_counter_ttl` 被别的副本
/// 当成无主残留清掉。
pub(crate) const UNAUTH_RENEW_LUA: &str = r"
if not redis.call('ZSCORE', KEYS[1], ARGV[1]) then
  return -1
end
redis.call('ZADD', KEYS[1], 'XX', ARGV[2] + ARGV[3], ARGV[1])
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('PEXPIRE', KEYS[1], ARGV[3])
end
return redis.call('ZCARD', KEYS[1])
";

/// 未认证并发上限的重新登记脚本：把仍被持有的占用写回共享集合，返回登记后的水位。
///
/// `KEYS[1]=lb:unauth:ip:{ip}`，`ARGV` 与 [`UNAUTH_RENEW_LUA`] 同序：`[持有者 token, 当前时刻
/// （epoch ms）, ttl_ms]`。
///
/// 续期发现成员已不在（键到期或被进入侧回收）时由续期任务调用。登记不带 `XX`，也不做
/// `ZREMRANGEBYSCORE`：这条连接早已通过进入判定，重新登记只恢复共享水位里本就该有的那一份，
/// 不清同 IP 的其他成员。返回的 `ZCARD` 供调用方在超过上限时记结构化事件。
pub(crate) const UNAUTH_REREGISTER_LUA: &str = r"
redis.call('ZADD', KEYS[1], ARGV[2] + ARGV[3], ARGV[1])
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('PEXPIRE', KEYS[1], ARGV[3])
end
return redis.call('ZCARD', KEYS[1])
";

/// 未认证并发上限的释放脚本：只删自己的成员。
///
/// `KEYS[1]=lb:unauth:ip:{ip}`，`ARGV[1]=持有者 token`。键不存在（键 TTL 已到期）或成员已
/// 不在（自己的过期时刻已过并被进入侧清掉）时 `ZREM` 是 no-op；`ZCARD` 不可能为负，最后一个
/// 成员删除后 Redis 自动回收空集合。释放、超限撤销与超时补偿都只带自己的 token，被拒绝的
/// 进入不会在键里留下成员。
pub(crate) const UNAUTH_RELEASE_LUA: &str = r"
redis.call('ZREM', KEYS[1], ARGV[1])
return redis.call('ZCARD', KEYS[1])
";

/// 进入脚本的 ARGV：`[ttl_ms, 持有者 token, 当前时刻(epoch ms)]`，顺序由脚本里的
/// `ARGV[1..=3]` 决定。
pub(super) fn enter_args(ttl_ms: u64, token: &IpCounterToken, now_ms: u64) -> Vec<String> {
    vec![ttl_ms.to_string(), token.as_member(), now_ms.to_string()]
}

/// 脚本里 `now_ms` 的取值：当前 epoch 毫秒，成员 score 由脚本算成 `now_ms + ttl_ms`。
///
/// 成员之间按各自 score 比较，跨副本即按各机器时钟比较，因此依赖机器对时；时钟偏差远小于
/// `ip_counter_ttl` 时不影响判定。
fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// 未认证并发上限的 Redis 版按 IP 并发占用计数（跨副本聚合；进入登记带过期时刻的成员，
/// 释放只删自己的成员）。
pub(crate) struct RedisIpCounter {
    shared: Arc<SharedRedis>,
    ttl_ms: u64,
}

impl RedisIpCounter {
    pub(crate) fn new(shared: Arc<SharedRedis>, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            shared,
            ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
        })
    }
}

#[async_trait::async_trait]
impl SharedIpCounter for RedisIpCounter {
    async fn increment(
        &self,
        ip: IpAddr,
        _ttl: Duration,
        token: &IpCounterToken,
    ) -> Result<u32, CounterEnterError> {
        let keys = vec![unauth_ip_key(ip)];
        let args = enter_args(self.ttl_ms, token, now_epoch_ms());
        match self.shared.eval(UNAUTH_ENTER_LUA, &keys, &args).await {
            Ok(redis::Value::Int(count)) => Ok(u32::try_from(count).unwrap_or(u32::MAX)),
            Ok(redis::Value::BulkString(bytes)) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(CounterEnterError::Unavailable),
            Ok(_) => Err(CounterEnterError::Unavailable),
            // 超时只取消了客户端 future，脚本可能已在服务端执行完：由调用方用同一 token
            // 做补偿（见 `UnauthConnectionLimiter::acquire_async`），这里只做分类。
            Err(err) if err.is_timeout() => Err(CounterEnterError::Timeout),
            Err(_) => Err(CounterEnterError::Unavailable),
        }
    }

    async fn renew(&self, ip: IpAddr, ttl: Duration, token: &IpCounterToken) -> Result<bool, ()> {
        let keys = vec![unauth_ip_key(ip)];
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let args = vec![
            token.as_member(),
            now_epoch_ms().to_string(),
            ttl_ms.to_string(),
        ];
        match self.shared.eval(UNAUTH_RENEW_LUA, &keys, &args).await {
            // 正数：刷新后的水位；-1：成员已不在，由调用方重新登记。
            Ok(redis::Value::Int(n)) => Ok(n >= 0),
            Ok(redis::Value::BulkString(bytes)) => {
                let parsed = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok());
                parsed.map(|n| n >= 0).ok_or(())
            }
            Ok(_) => Err(()),
            Err(_) => Err(()),
        }
    }

    async fn reregister(
        &self,
        ip: IpAddr,
        ttl: Duration,
        token: &IpCounterToken,
    ) -> Result<u32, ()> {
        let keys = vec![unauth_ip_key(ip)];
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let args = vec![
            token.as_member(),
            now_epoch_ms().to_string(),
            ttl_ms.to_string(),
        ];
        match self.shared.eval(UNAUTH_REREGISTER_LUA, &keys, &args).await {
            Ok(redis::Value::Int(count)) => Ok(u32::try_from(count).unwrap_or(u32::MAX)),
            Ok(redis::Value::BulkString(bytes)) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(()),
            Ok(_) => Err(()),
            Err(_) => Err(()),
        }
    }

    async fn decrement(&self, ip: IpAddr, token: &IpCounterToken) -> Result<(), ()> {
        let keys = vec![unauth_ip_key(ip)];
        let args = vec![token.as_member()];
        self.shared
            .eval(UNAUTH_RELEASE_LUA, &keys, &args)
            .await
            .map(|_| ())
            .map_err(|_| ())
    }
}
