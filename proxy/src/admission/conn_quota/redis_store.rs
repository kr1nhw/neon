//! 连接配额的 Redis 实现：把 [`QuotaStore`] 的每个方法落到 [`super::scripts`] 的一条 Lua 上。
//!
//! 所有命令都走既有 [`SharedRedis::eval`]：脚本随 `EVALSHA` 加载、`NOSCRIPT` 回退 `EVAL`，
//! 超时（`redis.command_timeout`，默认 200ms）与连接重连退避复用同一套；失败一律按
//! [`QuotaReject::Unavailable`] / `Err(())` 收口，由调用方 fail-closed，不在建连路径上重试。
//!
//! 失败不需要额外补偿命令：usage 键是「会话 -> 到期时刻」的集合，脚本若已执行但响应丢失，
//! 那条占用只活到自己的租约到期（心跳只续已登记且未过期的会话），不会把计数长期抬高。

use std::sync::Arc;
use std::time::Duration;

use redis::Value;

use super::keys;
use super::scripts;
use super::store::{
    AcquireOutcome, AcquireRequest, EpochOutcome, HeartbeatOutcome, PollOutcome, QuotaReject,
    QuotaStore, WakeOutcome, usage_pods,
};
use crate::admission::shared_redis::SharedRedis;

/// Redis 版连接配额状态。
pub(crate) struct RedisQuotaStore {
    shared: Arc<SharedRedis>,
}

impl RedisQuotaStore {
    pub(crate) fn new(shared: Arc<SharedRedis>) -> Arc<Self> {
        Arc::new(Self { shared })
    }

    /// 组装租约脚本的键：本副本 usage、epoch 镜像、共享队列、速率令牌桶、其余存活副本 usage。
    ///
    /// `pods` 来自 [`usage_pods`]（第 0 项是本副本），因此 `keys.len() - 4` 恒等于
    /// [`scripts::LEASE_ARGV_OTHER_REPLICAS`] 那个参数的取值。键与参数必须由同一份清单生成，
    /// 否则脚本的副本数校验会与调用方口径分叉；空清单按空键集防御返回，不触发下标/下溢。
    fn lease_keys(db_id: &str, pods: &[String]) -> Vec<String> {
        let Some((local_pod, other_pods)) = pods.split_first() else {
            return Vec::new();
        };
        let mut keys = Vec::with_capacity(scripts::LEASE_KEY_PREFIX + other_pods.len());
        keys.push(keys::usage_key(db_id, local_pod));
        keys.push(keys::rate_key(db_id));
        keys.push(keys::queue_key(db_id));
        keys.push(keys::rate_bucket_key(db_id));
        for pod in other_pods {
            keys.push(keys::usage_key(db_id, pod));
        }
        debug_assert_eq!(
            keys.len(),
            scripts::LEASE_KEY_PREFIX + other_pods.len(),
            "the key layout must stay: usage, epoch mirror, queue, rate bucket, then the other replicas"
        );
        keys
    }

    /// 租约脚本的 ARGV（`acquire` 与 `queue_poll` 同序）。
    ///
    /// 第 [`scripts::LEASE_ARGV_OTHER_REPLICAS`] 项是「其余副本数」（不含本副本），与
    /// [`Self::lease_keys`] 生成的 `KEYS[4..]` 数量同义。
    fn lease_args(req: &AcquireRequest, ttl: Duration, other_replicas: usize) -> Vec<String> {
        let args = vec![
            req.session_id.clone(),
            req.pod_id.clone(),
            req.now_ms.to_string(),
            req.active_limit.to_string(),
            req.connection_rate.to_string(),
            req.connection_burst.to_string(),
            req.max_queued.to_string(),
            req.queue_timeout_ms.to_string(),
            req.epoch.to_string(),
            other_replicas.to_string(),
            ttl_seconds(ttl),
        ];
        debug_assert_eq!(
            args.len(),
            scripts::LEASE_ARGV_OTHER_REPLICAS + 2,
            "the replica count must stay at its documented ARGV index"
        );
        args
    }

    /// 一次判定的键与参数（同一份副本清单生成，口径不会分叉）。
    fn lease_command(req: &AcquireRequest, ttl: Duration) -> (Vec<String>, Vec<String>) {
        let pods = usage_pods(&req.pod_id, &req.replicas);
        let keys = Self::lease_keys(&req.db_id, &pods);
        let args = Self::lease_args(req, ttl, pods.len().saturating_sub(1));
        (keys, args)
    }
}

/// Lua 脚本统一以**整秒**接收 TTL/存活窗口（脚本内用 `EXPIRE`，毫秒 score 由 `ttl * 1000`
/// 换算）；当前调用方传入的 `LEASE_TTL` 与 `REPLICA_ALIVE_WINDOW` 都是整秒常量，这里显式按秒
/// 转成参数，避免与毫秒单位混淆。
fn ttl_seconds(duration: Duration) -> String {
    duration.as_secs().to_string()
}

/// 64 位整数读数：`Int` 或十进制 `BulkString`（脚本返回混合类型时两种都可能出现）。
fn value_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Int(n) => Some(*n),
        Value::BulkString(bytes) => std::str::from_utf8(bytes).ok()?.parse::<i64>().ok(),
        Value::SimpleString(text) => text.parse::<i64>().ok(),
        _ => None,
    }
}

/// 脚本返回的文本读数。
fn value_str(value: &Value) -> Option<&str> {
    match value {
        Value::BulkString(bytes) => std::str::from_utf8(bytes).ok(),
        Value::SimpleString(text) => Some(text),
        _ => None,
    }
}

/// 把租约脚本的 `{code, active, text, position}` 拆成结果。
///
/// `active`/`position` 必须是合法的非负 `u32`；负数或溢出视为响应损坏返回 `None`，
/// 由调用方按 `Unavailable` fail-closed，不把异常值伪装成极大有效水位/位置。
fn lease_outcome(value: &Value) -> Option<(i64, u32, String, u32)> {
    let Value::Array(items) = value else {
        return None;
    };
    if items.len() < 4 {
        return None;
    }
    let code = value_i64(&items[0])?;
    let active = u32::try_from(value_i64(&items[1])?).ok()?;
    let text = value_str(&items[2])?.to_owned();
    let position = u32::try_from(value_i64(&items[3])?).ok()?;
    Some((code, active, text, position))
}

/// 把 epoch 脚本的 `{code, epoch, text}` 拆成结果：状态文本在**第 3 个元素**。
///
/// `code`/`epoch` 是 RESP 整数（[`value_str`] 对 `Value::Int` 返回 `None`），只有文本能映射成
/// 状态；按第 1 个元素取会让 `ok`/`barrier_started` 两个分支永不可达，成功执行也落成 `Stale`：
/// 调用方每秒续期 60s 恢复屏障，灰度的库新连接全部按屏障被拒。非数组、缺少或非法的 epoch、
/// 缺失或未知的状态文本都属于解析失败，返回 [`EpochOutcome::Unavailable`]，不合成 epoch 值。
fn epoch_outcome(value: &Value) -> EpochOutcome {
    let Value::Array(items) = value else {
        return EpochOutcome::Unavailable;
    };
    let Some(epoch) = items
        .get(1)
        .and_then(value_i64)
        .and_then(|raw| u64::try_from(raw).ok())
    else {
        return EpochOutcome::Unavailable;
    };
    match items.get(2).and_then(value_str) {
        Some("ok") => EpochOutcome::Ok { epoch },
        Some("barrier_started") => EpochOutcome::Installed { epoch },
        Some("stale") => EpochOutcome::Stale { epoch },
        _ => EpochOutcome::Unavailable,
    }
}

/// 脚本内部原因 → 拒绝原因。
fn rejection(text: &str) -> QuotaReject {
    match text {
        "queue_exhausted" => QuotaReject::Exhausted,
        "rate_limited" => QuotaReject::RateLimited,
        "epoch_mismatch" => QuotaReject::EpochMismatch,
        "replicas_mismatch" => QuotaReject::ReplicasMismatch,
        _ => QuotaReject::Unavailable,
    }
}

#[async_trait::async_trait]
impl QuotaStore for RedisQuotaStore {
    async fn acquire(&self, req: &AcquireRequest) -> AcquireOutcome {
        let (keys, args) = Self::lease_command(req, super::config::LEASE_TTL);
        match self.shared.eval(scripts::ACQUIRE_LUA, &keys, &args).await {
            Ok(value) => match lease_outcome(&value) {
                Some((1, active, _, _)) => AcquireOutcome::Granted { active },
                Some((2, active, _, position)) => AcquireOutcome::Queued { active, position },
                Some((_, active, text, _)) => AcquireOutcome::Rejected {
                    reason: rejection(&text),
                    active,
                },
                None => AcquireOutcome::Rejected {
                    reason: QuotaReject::Unavailable,
                    active: 0,
                },
            },
            Err(_) => AcquireOutcome::Rejected {
                reason: QuotaReject::Unavailable,
                active: 0,
            },
        }
    }

    async fn release(&self, db_id: &str, pod_id: &str, session_id: &str) {
        let keys = vec![keys::usage_key(db_id, pod_id)];
        let args = vec![session_id.to_owned()];
        drop(self.shared.eval(scripts::RELEASE_LUA, &keys, &args).await);
    }

    async fn heartbeat(
        &self,
        db_id: &str,
        pod_id: &str,
        session_id: &str,
        epoch: u64,
        ttl: Duration,
    ) -> HeartbeatOutcome {
        let keys = vec![keys::usage_key(db_id, pod_id), keys::rate_key(db_id)];
        let args = vec![
            session_id.to_owned(),
            pod_id.to_owned(),
            epoch.to_string(),
            ttl_seconds(ttl),
        ];
        match self.shared.eval(scripts::HEARTBEAT_LUA, &keys, &args).await {
            Ok(Value::Array(items)) => match items.last().and_then(value_str) {
                Some("ok") => HeartbeatOutcome::Ok,
                Some("epoch_mismatch") => HeartbeatOutcome::EpochMismatch,
                _ => HeartbeatOutcome::Gone,
            },
            Ok(_) => HeartbeatOutcome::Gone,
            // 心跳失败不立即判定为撤销：调用方按本地租约期限决定何时关前端。
            Err(_) => HeartbeatOutcome::Gone,
        }
    }

    async fn queue_poll(&self, req: &AcquireRequest) -> PollOutcome {
        let (keys, args) = Self::lease_command(req, super::config::LEASE_TTL);
        match self
            .shared
            .eval(scripts::QUEUE_POLL_LUA, &keys, &args)
            .await
        {
            Ok(value) => match lease_outcome(&value) {
                Some((1, active, _, _)) => PollOutcome::Granted { active },
                Some((2, active, _, position)) => PollOutcome::NotHead { active, position },
                Some((3, _, _, _)) => PollOutcome::Gone,
                Some((_, active, text, _)) => PollOutcome::Rejected {
                    reason: rejection(&text),
                    active,
                },
                None => PollOutcome::Rejected {
                    reason: QuotaReject::Unavailable,
                    active: 0,
                },
            },
            Err(_) => PollOutcome::Rejected {
                reason: QuotaReject::Unavailable,
                active: 0,
            },
        }
    }

    async fn queue_leave(&self, db_id: &str, session_id: &str) {
        let keys = vec![keys::queue_key(db_id)];
        let args = vec![session_id.to_owned()];
        drop(
            self.shared
                .eval(scripts::QUEUE_LEAVE_LUA, &keys, &args)
                .await,
        );
    }

    async fn wake_take(&self, db_id: &str, rate: u32, burst: u32, ttl: Duration) -> WakeOutcome {
        let keys = vec![keys::wake_key(db_id)];
        let args = vec![rate.to_string(), burst.to_string(), ttl_seconds(ttl)];
        match self.shared.eval(scripts::WAKE_TAKE_LUA, &keys, &args).await {
            Ok(Value::Int(1)) => WakeOutcome::Granted,
            Ok(Value::Int(_)) => WakeOutcome::Limited,
            Ok(Value::BulkString(bytes)) => match std::str::from_utf8(&bytes) {
                Ok("1") => WakeOutcome::Granted,
                _ => WakeOutcome::Limited,
            },
            // 唤醒桶读不到时 fail-closed：不因为 Redis 抖动放大唤醒预算，按 barrier 语义拒新。
            _ => WakeOutcome::Unavailable,
        }
    }

    async fn wake_refund(&self, db_id: &str, rate: u32, cap: u32) {
        let keys = vec![keys::wake_key(db_id)];
        let args = vec![
            rate.to_string(),
            cap.to_string(),
            ttl_seconds(super::config::LEASE_TTL),
        ];
        drop(
            self.shared
                .eval(scripts::WAKE_REFUND_LUA, &keys, &args)
                .await,
        );
    }

    async fn epoch_check(&self, expected: Option<u64>) -> EpochOutcome {
        let keys = vec![keys::EPOCH_KEY.to_owned()];
        let args = vec![expected.unwrap_or(0).to_string()];
        let Ok(value) = self
            .shared
            .eval(scripts::EPOCH_CHECK_LUA, &keys, &args)
            .await
        else {
            // 读不到 epoch 时返回不可用：调用方保持原有状态，首次刷新仍按未知 epoch 拒新。
            return EpochOutcome::Unavailable;
        };
        epoch_outcome(&value)
    }

    async fn set_epoch_mirror(&self, db_id: &str, epoch: u64, ttl: Duration) {
        let keys = vec![keys::rate_key(db_id)];
        let args = vec![epoch.to_string(), ttl_seconds(ttl)];
        drop(
            self.shared
                .eval(scripts::SET_EPOCH_MIRROR_LUA, &keys, &args)
                .await,
        );
    }

    async fn replicas(&self, pod_id: &str, alive_window: Duration) -> Result<Vec<String>, ()> {
        let keys = vec![keys::REPLICAS_KEY.to_owned()];
        let args = vec![
            super::store::now_epoch_ms().to_string(),
            pod_id.to_owned(),
            ttl_seconds(alive_window),
        ];
        let Ok(value) = self.shared.eval(scripts::REPLICAS_LUA, &keys, &args).await else {
            // 失败不能退化成「只有本副本」：那会低估存活副本并放大跨副本上限。调用方据此
            // 保持上一份成功清单或 fail-closed，并在下一拍重试。
            return Err(());
        };
        let Value::Array(items) = value else {
            return Err(());
        };
        let mut pods = Vec::with_capacity(items.len());
        for item in &items {
            let Some(pod) = value_str(item) else {
                return Err(());
            };
            pods.push(pod.to_owned());
        }
        if pods.is_empty() || !pods.iter().any(|pod| pod == pod_id) {
            return Err(());
        }
        Ok(pods)
    }

    async fn get_key(&self, key: &str) -> Result<Option<String>, ()> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(key);
        self.shared.query::<Option<String>>(&cmd).await
    }
}

/// `AcquireRequest` 的构造辅助：生产路径只用调用方给的真实字段，不做任何默认填充。
///
/// `connection_burst` 传的是**生效容量**（[`super::config::EffectiveQuota::connection_token_cap`]）：
/// `burst = 0` 是「无突发、仅按速率匀速放行」，脚本要拿到 `max(rate, 1)` 而不是 0。
pub(crate) fn acquire_request(
    session_id: String,
    db_id: String,
    pod_id: String,
    now_ms: i64,
    epoch: u64,
    quota: &super::config::EffectiveQuota,
    replicas: Vec<String>,
) -> AcquireRequest {
    AcquireRequest {
        session_id,
        db_id,
        pod_id,
        now_ms,
        epoch,
        active_limit: quota.active_limit,
        connection_rate: quota.connection_rate,
        connection_burst: quota.connection_token_cap(),
        max_queued: quota.max_queued,
        queue_timeout_ms: quota.queue_timeout_ms,
        replicas,
    }
}

#[cfg(test)]
mod tests {
    use redis::Value;

    use super::{RedisQuotaStore, epoch_outcome, lease_outcome};
    use crate::admission::conn_quota::config::{EffectiveQuota, LEASE_TTL};
    use crate::admission::conn_quota::keys;
    use crate::admission::conn_quota::redis_store::acquire_request;
    use crate::admission::conn_quota::scripts::{LEASE_ARGV_OTHER_REPLICAS, LEASE_KEY_PREFIX};
    use crate::admission::conn_quota::store::{
        AcquireOutcome, AcquireRequest, EpochOutcome, QuotaStore,
    };

    fn request(replicas: &[&str]) -> AcquireRequest {
        let quota = EffectiveQuota {
            active_limit: 10,
            connection_rate: 10,
            connection_burst: 10,
            max_queued: 4,
            queue_timeout_ms: 1_000,
            wake_rate: 10,
            wake_burst: 10,
        };
        acquire_request(
            "s1".to_owned(),
            "db-1".to_owned(),
            "pod-a".to_owned(),
            1,
            1,
            &quota,
            replicas.iter().map(|pod| (*pod).to_owned()).collect(),
        )
    }

    /// 解析层：脚本返回 `{code, epoch, text}`，状态文本在第 3 个元素。
    ///
    /// 三种返回各走一次：`ok` 与 `barrier_started` 只有按第 3 个元素取文本才可达；改回按第 1 个
    /// 元素取（RESP 整数，`value_str` 返回 `None`）时这两条断言立刻变红——这正是「成功执行也落
    /// `Stale`、屏障每秒续期」的回归点。
    #[test]
    fn epoch_status_text_is_read_from_the_third_element() {
        let ok = Value::Array(vec![
            Value::Int(1),
            Value::BulkString(b"7".to_vec()),
            Value::BulkString(b"ok".to_vec()),
        ]);
        assert_eq!(epoch_outcome(&ok), EpochOutcome::Ok { epoch: 7 });

        let installed = Value::Array(vec![
            Value::Int(0),
            Value::BulkString(b"3".to_vec()),
            Value::BulkString(b"barrier_started".to_vec()),
        ]);
        assert_eq!(
            epoch_outcome(&installed),
            EpochOutcome::Installed { epoch: 3 },
            "a freshly installed epoch must enter the recovery barrier"
        );

        let stale = Value::Array(vec![
            Value::Int(0),
            Value::BulkString(b"9".to_vec()),
            Value::BulkString(b"stale".to_vec()),
        ]);
        assert_eq!(
            epoch_outcome(&stale),
            EpochOutcome::Stale { epoch: 9 },
            "only an explicitly stale epoch may adopt a new value"
        );

        // 非数组、缺文本、未知状态文本或非法 epoch 都是解析失败：返回 Unavailable（保持状态），
        // 不回退调用方预期值、不合成 epoch 0，也不把未知状态误判为 Stale。
        assert_eq!(epoch_outcome(&Value::Int(1)), EpochOutcome::Unavailable);
        assert_eq!(
            epoch_outcome(&Value::Array(vec![Value::Int(1), Value::Int(7)])),
            EpochOutcome::Unavailable,
            "a reply without a status text must be unavailable"
        );
        assert_eq!(
            epoch_outcome(&Value::Array(vec![
                Value::Int(1),
                Value::BulkString(b"7".to_vec()),
                Value::BulkString(b"unknown".to_vec()),
            ])),
            EpochOutcome::Unavailable,
            "an unknown status text must not mutate the epoch or barrier"
        );
        assert_eq!(
            epoch_outcome(&Value::Array(vec![
                Value::Int(1),
                Value::BulkString(b"not-a-number".to_vec()),
                Value::BulkString(b"ok".to_vec()),
            ])),
            EpochOutcome::Unavailable,
            "an unparseable epoch value must not fall back to epoch 0"
        );
        assert_eq!(
            epoch_outcome(&Value::Array(vec![
                Value::Int(1),
                Value::Int(-1),
                Value::BulkString(b"ok".to_vec()),
            ])),
            EpochOutcome::Unavailable,
            "a negative epoch value must be unavailable"
        );
    }

    /// 租约脚本的 `{code, active, text, position}` 解析：`active` 在第 2 个元素，队首位置在第 4 个。
    #[test]
    fn lease_outcome_reads_the_summed_watermark_and_the_position() {
        let queued = Value::Array(vec![
            Value::Int(2),
            Value::Int(5),
            Value::BulkString(b"queued".to_vec()),
            Value::Int(2),
        ]);
        assert_eq!(
            lease_outcome(&queued),
            Some((2, 5, "queued".to_owned(), 2)),
            "the queue outcome must carry the summed watermark, not only the position"
        );
        assert_eq!(lease_outcome(&Value::Array(vec![Value::Int(1)])), None);
        for bad in [
            Value::Array(vec![
                Value::Int(2),
                Value::Int(-1),
                Value::BulkString(b"queued".to_vec()),
                Value::Int(1),
            ]),
            Value::Array(vec![
                Value::Int(2),
                Value::Int(i64::from(u32::MAX) + 1),
                Value::BulkString(b"queued".to_vec()),
                Value::Int(1),
            ]),
            Value::Array(vec![
                Value::Int(2),
                Value::Int(1),
                Value::BulkString(b"queued".to_vec()),
                Value::Int(-1),
            ]),
        ] {
            assert_eq!(
                lease_outcome(&bad),
                None,
                "negative or overflowing active/position must fail parsing"
            );
        }
    }

    /// 空副本清单不会触发下标/下溢 panic；返回空键集，由 Redis 报错路径 fail-closed。
    #[test]
    fn lease_keys_of_an_empty_replica_list_does_not_panic() {
        assert!(RedisQuotaStore::lease_keys("db-1", &[]).is_empty());
    }

    /// 键数与参数同源：`KEYS[4..]` 的数量等于第 10 个参数（其余副本数）。
    ///
    /// 调用方若改成 `replicas.len()`（含本副本），这里立刻失败——这正是「差 1」的回归点。
    #[test]
    fn lease_keys_and_args_agree_on_the_other_replica_count() {
        for replicas in [
            vec!["pod-a"],
            vec!["pod-a", "pod-b"],
            vec!["pod-a", "pod-b", "pod-c"],
            // 顺序无关，重复项按同一份清单去重。
            vec!["pod-c", "pod-a", "pod-b", "pod-b"],
        ] {
            let req = request(&replicas);
            let (keys, args) = RedisQuotaStore::lease_command(&req, LEASE_TTL);
            let expected = keys.len() - LEASE_KEY_PREFIX;
            assert_eq!(
                args[LEASE_ARGV_OTHER_REPLICAS],
                expected.to_string(),
                "the replica count argument must match the number of other usage keys for {replicas:?}"
            );
            assert_eq!(
                args[LEASE_ARGV_OTHER_REPLICAS + 1],
                LEASE_TTL.as_secs().to_string(),
                "Lua receives TTL in whole seconds"
            );
            // 本副本的键永远在 KEYS[1]。
            assert_eq!(keys[0], keys::usage_key("db-1", "pod-a"));
        }
    }

    /// 副本清单不含本副本时，替身与 Redis 侧一样经 `usage_pods` 归一化补回本副本后求和。
    #[tokio::test]
    async fn replica_list_without_the_local_pod_is_normalized_to_include_local() {
        let store = crate::admission::conn_quota::memory_store::MemoryQuotaStore::default();
        let req = request(&["pod-b", "pod-c"]);
        assert_eq!(
            store.acquire(&req).await,
            AcquireOutcome::Granted { active: 1 },
            "replicas without the local pod must normalize like Redis lease_command"
        );
        assert_eq!(store.active("db-1", "pod-a"), 1);
    }
}
