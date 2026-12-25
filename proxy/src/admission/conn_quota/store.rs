//! 连接配额的共享状态端口：[`QuotaStore`] 把原子脚本与内存替身收敛到同一组语义。
//!
//! 生产实现是 [`super::redis_store::RedisQuotaStore`]（Lua 脚本，见 [`super::scripts`]）；
//! 离线用例用内存替身（[`super::memory_store::MemoryQuotaStore`]），两边对同一组输入给出同一组
//! 结果类型。调用方（[`super::controller::ConnQuota`]）只依赖本 trait，不感知键与脚本。

use std::time::Duration;

use async_trait::async_trait;

use crate::admission::RejectReason;

/// 连接配额的内部拒绝原因：在 [`RejectReason`] 的 `conn_quota_*` 值域之外多两个「不可用」语义。
///
/// - `EpochMismatch` 只在租约心跳/取令牌路径出现，由调用方关前端连接，不落对客拒绝；
/// - `ReplicasMismatch` 是副本清单与脚本键数不一致（调用装配错误）：fail-closed，不冒充 epoch；
/// - `Unavailable` 是 Redis 不可用或租约键不可读的 fail-closed 收口，对客按 barrier 归因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuotaReject {
    Exhausted,
    QueueTimeout,
    RateLimited,
    WakeLimited,
    Barrier,
    EpochMismatch,
    ReplicasMismatch,
    Unavailable,
}

impl QuotaReject {
    /// 对客结构化事件里的 `conn_quota_reason` 取值（snake_case）。
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Exhausted => "queue_exhausted",
            Self::QueueTimeout => "queue_timeout",
            Self::RateLimited => "rate_limited",
            Self::WakeLimited => "wake_limited",
            Self::Barrier => "barrier",
            Self::EpochMismatch => "epoch_mismatch",
            Self::ReplicasMismatch => "replicas_mismatch",
            Self::Unavailable => "unavailable",
        }
    }

    /// 映射到准入拒绝原因（指标 `reason` 标签与结构化事件 `reason` 字段）。
    ///
    /// `EpochMismatch` 与 `Unavailable` 不产生对客拒绝原因：前者关前端连接，后者按 `barrier`
    /// 归因（Redis 不可用期间连接配额 fail-closed 拒新，与 epoch 屏障同一个对外理由）。
    /// `ReplicasMismatch` 是内部装配错误，同样按 `barrier` 归因，不新增对客原因值。
    pub(crate) fn reject_reason(self) -> RejectReason {
        match self {
            Self::Exhausted => RejectReason::ConnQuotaExhausted,
            Self::QueueTimeout => RejectReason::ConnQuotaQueueTimeout,
            Self::RateLimited => RejectReason::ConnQuotaRateLimited,
            Self::WakeLimited => RejectReason::ConnQuotaWakeLimited,
            Self::Barrier | Self::EpochMismatch | Self::ReplicasMismatch | Self::Unavailable => {
                RejectReason::ConnQuotaBarrier
            }
        }
    }
}

/// 参与求和的副本清单（含本副本）：`[本副本, 其余存活副本（去重后按 pod_id 排序）]`。
///
/// 租约脚本的 `KEYS[1]` 是本副本 usage、`KEYS[4..]` 是其余副本 usage，因此本函数返回的第 0 项
/// 对应 `KEYS[1]`，其余项对应 `KEYS[4..]`；`len() - 1` 就是脚本里的 `#KEYS - 3`，也是
/// [`super::scripts::LEASE_ARGV_OTHER_REPLICAS`] 那个参数必须携带的值。键构造与参数构造都走这里，
/// 副本数口径不会再分叉。
pub(crate) fn usage_pods(pod_id: &str, replicas: &[String]) -> Vec<String> {
    let mut pods = vec![pod_id.to_owned()];
    let mut others: Vec<String> = replicas
        .iter()
        .filter(|pod| pod.as_str() != pod_id)
        .cloned()
        .collect();
    others.sort();
    others.dedup();
    pods.extend(others);
    pods
}

/// 一次取令牌/排队请求：租约本身按 `db_id` 分库、按 `pod_id` 分副本。
#[derive(Clone, Debug)]
pub(crate) struct AcquireRequest {
    pub(crate) session_id: String,
    pub(crate) db_id: String,
    pub(crate) pod_id: String,
    /// 调用方单调时钟（毫秒）；脚本内的令牌补充另取 Redis `TIME`。
    pub(crate) now_ms: i64,
    pub(crate) epoch: u64,
    pub(crate) active_limit: u32,
    pub(crate) connection_rate: u32,
    /// 连接速率桶的**生效容量**（`burst = 0` 时由 [`super::config::token_cap`] 归一化为
    /// `max(rate, 1)`）；两项都为 0 表示不限速，脚本据此跳过桶判定。
    pub(crate) connection_burst: u32,
    pub(crate) max_queued: u32,
    pub(crate) queue_timeout_ms: u64,
    /// 本副本 + 最近一次（≤ `REPLICA_REFRESH_TICKS` 个刷新周期的 1s 节拍）刷新到的存活副本：
    /// 其余副本的 usage 键由它决定，求和覆盖这份清单里的全部副本。
    ///
    /// 副本表每 10 个刷新周期续期一次（存活窗口 30s），因此刚启动的副本最多有一个刷新周期的
    /// 不可见窗口，这段时间里各在线副本按「本副本 + 已看到的副本」求和——上限不会被放大到
    /// 无限，但可能在窗口内超出 `active_limit` 一个副本的量级。窗口与窗口后收敛的口径见
    /// `controller::REPLICA_REFRESH_TICKS`。
    pub(crate) replicas: Vec<String>,
}

/// 建连配额判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquireOutcome {
    Granted { active: u32 },
    /// 已入队（额度已满，或共享队列非空且自己不是队首）：`active` 是入队时全部存活副本求和后
    /// 的真实水位，`position` 是队首位置（1 起，与 `queue_poll` 同一口径）。
    Queued { active: u32, position: u32 },
    Rejected { reason: QuotaReject, active: u32 },
}

/// 队列轮询结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollOutcome {
    Granted { active: u32 },
    /// 还不是队首或额度仍满：`active` 是本轮求和后的真实水位（不拿上限冒充），
    /// 调用方据此填排队超时事件。
    NotHead { active: u32, position: u32 },
    Gone,
    Rejected { reason: QuotaReject, active: u32 },
}

/// 租约心跳结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeartbeatOutcome {
    Ok,
    EpochMismatch,
    /// 本副本计数键已不在（TTL 到期或键被清）：额度已回收，调用方按期限关闭前端。
    Gone,
}

/// 唤醒令牌桶结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeOutcome {
    Granted,
    Limited,
    /// 桶不可读（Redis 不可用/超时）：按 fail-closed 归入 barrier 语义，不当作限速。
    Unavailable,
}

/// epoch 检查结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EpochOutcome {
    /// 全局 epoch 与调用方预期一致。
    Ok { epoch: u64 },
    /// 全局 epoch 缺失，本次安装了全新 epoch：进入恢复屏障。
    Installed { epoch: u64 },
    /// 全局 epoch 已变成别的值：采纳新值并进入恢复屏障。
    Stale { epoch: u64 },
    /// 本次读取或解析失败：不采纳任何 epoch 值，调用方保持上一状态（首次读取失败时 epoch 仍未知，
    /// 按屏障 fail-closed 拒新）。
    Unavailable,
}

/// 连接配额的共享状态端口。
#[async_trait]
pub(crate) trait QuotaStore: Send + Sync {
    /// 原子占用：epoch 校验 → 求和存活副本 → 比上限/共享队列（非队首则入队）→ 补速率令牌
    /// → 本副本 +1。
    ///
    /// 队列非空时只有队首可以直接取得：后到者一律入队，不能越过先到者插队；`max_queued = 0`
    /// 时不排队，直接拒绝。
    async fn acquire(&self, req: &AcquireRequest) -> AcquireOutcome;

    /// 释放本副本一条会话租约（按 session 幂等：未登记时是 no-op，不多扣别的会话）。
    async fn release(&self, db_id: &str, pod_id: &str, session_id: &str);

    /// 租约心跳：续本副本计数键 TTL；epoch 与共享侧不一致时返回 `EpochMismatch`。
    async fn heartbeat(
        &self,
        db_id: &str,
        pod_id: &str,
        session_id: &str,
        epoch: u64,
        ttl: Duration,
    ) -> HeartbeatOutcome;

    /// 队列轮询：队首且额度/令牌可用时出队并占用，否则报队首位置或成员已不在。
    async fn queue_poll(&self, req: &AcquireRequest) -> PollOutcome;

    /// 连接断开/排队超时时离开队列（幂等）。
    async fn queue_leave(&self, db_id: &str, session_id: &str);

    /// 取一个唤醒令牌。
    async fn wake_take(&self, db_id: &str, rate: u32, burst: u32, ttl: Duration) -> WakeOutcome;

    /// 回补一个唤醒令牌（认证失败或配额拒绝路径，单次写入并按容量 `cap` 封顶）。
    ///
    /// `rate` 与 `cap` 一起决定桶 TTL：`rate > 0` 覆盖补满窗口，`rate = 0` 持久化。
    async fn wake_refund(&self, db_id: &str, rate: u32, cap: u32);

    /// 检查/安装全局 epoch；Redis 不可用或响应无法解析时返回 [`EpochOutcome::Unavailable`]。
    async fn epoch_check(&self, expected: Option<u64>) -> EpochOutcome;

    /// 推进分库 epoch 镜像到新 epoch（epoch 变更进入恢复屏障时调用）。
    /// 写入失败由调用方忽略：热路径的本地 epoch 复核仍会拒绝旧排队者。
    async fn set_epoch_mirror(&self, db_id: &str, epoch: u64, ttl: Duration);

    /// 登记本副本心跳并返回存活副本清单（含本副本）；脚本执行/解析失败返回 `Err(())`，
    /// 调用方不得把失败当成「只有本副本」继续放行。
    async fn replicas(&self, pod_id: &str, alive_window: Duration) -> Result<Vec<String>, ()>;

    /// 读一个只读键（库级灰度开关等）；`Ok(None)` 是键不存在，`Err(())` 是读取失败。
    async fn get_key(&self, key: &str) -> Result<Option<String>, ()>;
}

/// 当前 epoch 毫秒：共享键的 score 与队列排队时刻用它，跨副本按各机器时钟比较。
pub(crate) fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}
