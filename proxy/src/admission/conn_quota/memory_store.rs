//! 连接配额共享状态的内存替身（仅测试）：与 [`super::scripts`] 的 Lua 同语义。
//!
//! 离线用例无法执行 Lua，也没有可连的 Redis，因此把脚本语义固化成可注入时钟的内存实现：
//! 每个副本的 usage 是「会话 -> 到期时刻」的集合（与脚本的 ZSET 同构）、速率/唤醒令牌按调用方
//! 时钟补充、队列按 `score` 排序并按 `queue_timeout_ms` 回收过期成员、epoch 缺失时安装新值。
//! 用例据此断言「双副本求和」「释放回归」「队列入队/出队/超时/队满/队首失效」「心跳续期与
//! epoch 撤销」「Redis 不可用时 fail-closed」「脚本执行了但返回错误时占用不再被续期」这些行为。
//!
//! 先进先出与脚本同一判定：`active < active_limit` 但共享队列非空时，只有队首可以直接授予；
//! 后到者一律入队（`max_queued = 0` 时直接拒绝），因此新连接不能越过先到者插队。
//!
//! 副本清单与脚本同一套口径：`AcquireRequest.replicas` 含本副本，求和范围由
//! [`super::store::usage_pods`] 决定（本副本 + 其余存活副本）；清单缺少本副本时与
//! `RedisQuotaStore::lease_command` 一样先归一化补回本副本，不产生两套语义。
//!
//! 时间轴是账本创建时刻起的毫秒数：`advance` 推进时钟，`now` 读当前时刻，用例据此
//! 不必等待真实时钟。

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

use super::store::{
    AcquireOutcome, AcquireRequest, EpochOutcome, HeartbeatOutcome, PollOutcome, QuotaReject,
    QuotaStore, WakeOutcome, usage_pods,
};

/// 一个副本的 usage 键：`session -> 到期时刻`，以及键自身的过期时刻。
#[derive(Clone, Debug, Default)]
struct PodUsage {
    sessions: HashMap<String, i64>,
    expires_at: i64,
}

/// 一个令牌桶：令牌数、上次补充时刻、桶键过期时刻与写入时的 epoch。
///
/// 连接速率桶沿用 Redis 脚本的 epoch 语义：桶记录的 epoch 与请求不一致时按满容量重置；
/// 唤醒桶脚本不写 epoch，保持 `None`，不随 epoch 重置。
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    ts: i64,
    expires_at: Option<i64>,
    epoch: Option<u64>,
}

/// 某库的 epoch 镜像（对应 Redis `KEYS[2]`）：值随租约 TTL 过期，存活心跳续期。
#[derive(Clone, Debug)]
struct EpochMirror {
    epoch: String,
    expires_at: i64,
}

#[derive(Default)]
struct State {
    usage: HashMap<(String, String), PodUsage>,
    rate: HashMap<String, Bucket>,
    epoch_of_db: HashMap<String, EpochMirror>,
    queue: HashMap<String, BTreeSet<(i64, String)>>,
    queue_expires: HashMap<String, i64>,
    wake: HashMap<String, Bucket>,
    epoch: Option<u64>,
    epoch_serial: u64,
    replica_heartbeats: HashMap<String, i64>,
    keys: HashMap<String, String>,
}

struct EpochCheckGate {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

/// 与 Lua 同语义的内存版连接配额状态。
pub(crate) struct MemoryQuotaStore {
    state: Mutex<State>,
    clock: AtomicI64,
    fail: AtomicBool,
    fail_after_execute: AtomicBool,
    fail_heartbeat: AtomicBool,
    fail_replicas: AtomicBool,
    epoch_yield: AtomicBool,
    key_yield: AtomicBool,
    poll_delay_ms: AtomicU64,
    poll_result_delay_ms: AtomicU64,
    acquire_delay_ms: AtomicU64,
    release_delay_ms: AtomicU64,
    epoch_gate: Mutex<Option<EpochCheckGate>>,
    acquire_calls: AtomicU32,
    poll_calls: AtomicU32,
    wake_calls: AtomicU32,
    wake_refund_calls: AtomicU32,
    epoch_calls: AtomicU32,
    replicas_calls: AtomicU32,
    get_key_calls: AtomicU32,
}

impl Default for MemoryQuotaStore {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            clock: AtomicI64::new(1_000_000),
            fail: AtomicBool::new(false),
            fail_after_execute: AtomicBool::new(false),
            fail_heartbeat: AtomicBool::new(false),
            fail_replicas: AtomicBool::new(false),
            epoch_yield: AtomicBool::new(false),
            key_yield: AtomicBool::new(false),
            poll_delay_ms: AtomicU64::new(0),
            poll_result_delay_ms: AtomicU64::new(0),
            acquire_delay_ms: AtomicU64::new(0),
            release_delay_ms: AtomicU64::new(0),
            epoch_gate: Mutex::new(None),
            acquire_calls: AtomicU32::new(0),
            poll_calls: AtomicU32::new(0),
            wake_calls: AtomicU32::new(0),
            wake_refund_calls: AtomicU32::new(0),
            epoch_calls: AtomicU32::new(0),
            replicas_calls: AtomicU32::new(0),
            get_key_calls: AtomicU32::new(0),
        }
    }
}

impl MemoryQuotaStore {
    /// 账本时间轴上的当前时刻（毫秒）。
    pub(crate) fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    /// 推进时钟。
    pub(crate) fn advance(&self, duration: Duration) {
        let delta = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
        self.clock.fetch_add(delta, Ordering::SeqCst);
    }

    /// 故障注入：所有命令按 Redis 不可用返回（不执行）。
    pub(crate) fn set_unavailable(&self, unavailable: bool) {
        self.fail.store(unavailable, Ordering::SeqCst);
    }

    /// 故障注入：命令先执行、再按 Redis 不可用返回（模拟「脚本执行了但响应没回来」）。
    pub(crate) fn set_fail_after_execute(&self, fail: bool) {
        self.fail_after_execute.store(fail, Ordering::SeqCst);
    }

    /// 故障注入：心跳按会话未登记/已过期返回 `Gone`（心跳失败不撤销连接，由租约期限决定）。
    pub(crate) fn set_heartbeat_lost(&self, lost: bool) {
        self.fail_heartbeat.store(lost, Ordering::SeqCst);
    }

    /// 故障注入：仅副本清单读取失败（`replicas()` 返回 `Err`），其余命令正常。
    pub(crate) fn set_replicas_unavailable(&self, unavailable: bool) {
        self.fail_replicas.store(unavailable, Ordering::SeqCst);
    }

    /// 让 `epoch_check` 在读取状态前让出一次执行权，用于构造并发首次刷新交错。
    pub(crate) fn set_epoch_check_yield(&self, yield_before: bool) {
        self.epoch_yield.store(yield_before, Ordering::SeqCst);
    }

    /// 让 `get_key` 在读取状态前让出一次执行权，用于构造并发 `prepare` 交错。
    pub(crate) fn set_key_check_yield(&self, yield_before: bool) {
        self.key_yield.store(yield_before, Ordering::SeqCst);
    }

    /// 让 `queue_poll` 在读取状态前等待指定时长，用于构造「轮询返回时已过 deadline」。
    pub(crate) fn set_poll_delay(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.poll_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// 让 `queue_poll` 在状态已落账后延迟返回，用于构造「脚本已授予但响应跨过 deadline」。
    pub(crate) fn set_poll_result_delay(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.poll_result_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// 让 `acquire` 在读取状态前等待指定时长，用于构造 Gone 分支重新占用慢返回。
    pub(crate) fn set_acquire_delay(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.acquire_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// 让 `release` 在释放前等待指定时长，用于验证超时路径不会被慢释放拖住。
    pub(crate) fn set_release_delay(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.release_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// 挂起下一次 `epoch_check` 的响应：返回（进入通知接收端，放行发送端）。
    ///
    /// 状态结果在挂起前已按当前 epoch 计算并落账，放行后返回同一个结果，用于确定性构造
    /// 「旧结果晚返回」与「屏障到期后才收到 Stale/Installed」交错。
    pub(crate) fn hold_next_epoch_check(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.epoch_gate.lock() = Some(EpochCheckGate {
            entered: entered_tx,
            release: release_rx,
        });
        (entered_rx, release_tx)
    }

    /// 注入只读键（库级灰度开关等；1s 刷新从这里读）。
    pub(crate) fn set_key(&self, key: &str, value: &str) {
        self.state
            .lock()
            .keys
            .insert(key.to_owned(), value.to_owned());
    }

    /// 删除只读键（模拟运维 `DEL` 应急覆盖键）。
    pub(crate) fn remove_key(&self, key: &str) {
        self.state.lock().keys.remove(key);
    }

    /// 直接设置远端 epoch 键。
    ///
    /// `Some` 模拟其他副本已安装或 epoch 值变化（不动分库租约状态）；`None` 模拟 Redis 清空
    /// （重启/FLUSHDB）：同时清掉全局 epoch、分库 epoch 镜像、usage、队列、令牌桶、副本表与
    /// 只读键，保留 `epoch_serial` 高水位与调用计数，保证重装 epoch 不回到旧值。
    pub(crate) fn set_epoch(&self, epoch: Option<u64>) {
        let mut state = self.state.lock();
        if let Some(epoch) = epoch {
            state.epoch_serial = state.epoch_serial.max(epoch);
            state.epoch = Some(epoch);
        } else {
            state.epoch = None;
            state.usage.clear();
            state.epoch_of_db.clear();
            state.rate.clear();
            state.queue.clear();
            state.queue_expires.clear();
            state.wake.clear();
            state.replica_heartbeats.clear();
            state.keys.clear();
        }
    }

    /// 某副本当前活跃会话数。
    pub(crate) fn active(&self, db_id: &str, pod_id: &str) -> u32 {
        let now = self.now();
        let mut state = self.state.lock();
        active_in_pod(&mut state, db_id, pod_id, now)
    }

    /// 全部副本的活跃计数之和（双副本求和的观测点）。
    pub(crate) fn active_total(&self, db_id: &str) -> u32 {
        let now = self.now();
        let mut state = self.state.lock();
        let pods: Vec<String> = state
            .usage
            .keys()
            .filter(|(db, _)| db == db_id)
            .map(|(_, pod)| pod.clone())
            .collect();
        pods.iter()
            .map(|pod| active_in_pod(&mut state, db_id, pod, now))
            .sum()
    }

    /// 占用脚本的调用次数（断言「唤醒拒绝不进占用脚本」）。
    pub(crate) fn acquire_calls(&self) -> u32 {
        self.acquire_calls.load(Ordering::SeqCst)
    }

    /// 队列轮询脚本的调用次数（断言排队路径真的走了共享队列）。
    pub(crate) fn poll_calls(&self) -> u32 {
        self.poll_calls.load(Ordering::SeqCst)
    }

    /// 唤醒令牌脚本的调用次数（断言关闭态与不限唤醒时零往返）。
    pub(crate) fn wake_calls(&self) -> u32 {
        self.wake_calls.load(Ordering::SeqCst)
    }

    /// 唤醒令牌回补的调用次数（断言「不限唤醒」的部署在配额拒绝时不产生回补命令）。
    pub(crate) fn wake_refund_calls(&self) -> u32 {
        self.wake_refund_calls.load(Ordering::SeqCst)
    }

    /// epoch 检查脚本的调用次数（断言关闭态零往返）。
    pub(crate) fn epoch_calls(&self) -> u32 {
        self.epoch_calls.load(Ordering::SeqCst)
    }

    /// 副本清单脚本的调用次数（断言关闭态零往返）。
    pub(crate) fn replicas_calls(&self) -> u32 {
        self.replicas_calls.load(Ordering::SeqCst)
    }

    /// 只读键读取次数（断言关闭态零往返）。
    pub(crate) fn get_key_calls(&self) -> u32 {
        self.get_key_calls.load(Ordering::SeqCst)
    }

    /// 预置唤醒令牌（测试构造「桶已耗尽」的初始状态）。预置桶不设过期，便于用例固定初始桶。
    pub(crate) fn set_wake_tokens(&self, db_id: &str, tokens: f64) {
        let mut state = self.state.lock();
        state.wake.insert(
            db_id.to_owned(),
            Bucket {
                tokens,
                ts: self.now(),
                expires_at: None,
                epoch: None,
            },
        );
    }

    pub(crate) fn wake_tokens(&self, db_id: &str) -> f64 {
        let now = self.now();
        let mut state = self.state.lock();
        take_bucket(&mut state.wake, db_id, now).map_or(0.0, |bucket| bucket.tokens)
    }

    /// 唤醒桶距过期的剩余时间（`None` = 持久化/桶不存在）。
    pub(crate) fn wake_bucket_ttl_left(&self, db_id: &str) -> Option<Duration> {
        let now = self.now();
        let state = self.state.lock();
        state
            .wake
            .get(db_id)
            .and_then(|bucket| bucket.expires_at)
            .map(|expires_at| Duration::from_millis((expires_at - now).max(0) as u64))
    }

    /// 速率桶距过期的剩余时间（`None` = 持久化/桶不存在）。
    pub(crate) fn rate_bucket_ttl_left(&self, db_id: &str) -> Option<Duration> {
        let now = self.now();
        let state = self.state.lock();
        state
            .rate
            .get(db_id)
            .and_then(|bucket| bucket.expires_at)
            .map(|expires_at| Duration::from_millis((expires_at - now).max(0) as u64))
    }

    /// 该库当前队列里的 session 顺序（队首在前）。
    pub(crate) fn queue_members(&self, db_id: &str) -> Vec<String> {
        let now = self.now();
        let mut state = self.state.lock();
        purge_queue(&mut state, db_id, now);
        state
            .queue
            .get(db_id)
            .map(|queue| queue.iter().map(|(_, session)| session.clone()).collect())
            .unwrap_or_default()
    }

    /// 当前安装的 epoch（测试断言）。
    pub(crate) fn epoch(&self) -> Option<u64> {
        self.state.lock().epoch
    }

    /// 键的剩余 TTL（等价于 Redis `PTTL`；测试断言心跳续期）。
    pub(crate) fn ttl_left(&self, db_id: &str, pod_id: &str) -> Option<Duration> {
        let now = self.now();
        let mut state = self.state.lock();
        purge_usage(&mut state, now);
        state
            .usage
            .get(&(db_id.to_owned(), pod_id.to_owned()))
            .map(|usage| Duration::from_millis((usage.expires_at - now).max(0) as u64))
    }

    fn refill(bucket: Option<Bucket>, now: i64, rate: f64, burst: f64) -> f64 {
        match bucket {
            None => burst,
            Some(bucket) => {
                let delta = (now - bucket.ts).max(0) as f64 / 1000.0;
                (bucket.tokens + delta * rate).min(burst)
            }
        }
    }

    /// 按 `queue_timeout_ms` 回收过期队列成员：队首失效（崩溃/取消）后后续等待者补位。
    fn purge_stale_queue(state: &mut State, db_id: &str, now: i64, timeout_ms: u64) {
        purge_queue(state, db_id, now);
        let timeout_ms = i64::try_from(timeout_ms).unwrap_or(i64::MAX);
        if let Some(queue) = state.queue.get_mut(db_id) {
            queue.retain(|(enqueued_at, _)| *enqueued_at > now - timeout_ms);
        }
    }

    /// `queue_poll` 的状态转移（同步执行）；响应延迟由外层包装模拟。
    fn queue_poll_state(&self, req: &AcquireRequest) -> PollOutcome {
        let now = self.now();
        let mut state = self.state.lock();
        purge_mirrors(&mut state, now);
        Self::purge_stale_queue(&mut state, &req.db_id, now, req.queue_timeout_ms);
        let Some(position) = queue_position(&mut state, &req.db_id, &req.session_id, now) else {
            return PollOutcome::Gone;
        };
        // 水位先算再报位置：`not_head` 也带回真实求和值，调用方填排队超时事件时不必拿上限冒充。
        let active = sum_active(&mut state, req, now);
        if position > 1 {
            state
                .queue_expires
                .insert(req.db_id.clone(), now + ttl_secs() * 1000);
            return PollOutcome::NotHead { active, position };
        }
        if state
            .epoch_of_db
            .get(&req.db_id)
            .is_none_or(|mirror| mirror.epoch != req.epoch.to_string())
        {
            if let Some(queue) = state.queue.get_mut(&req.db_id) {
                queue.retain(|(_, session)| session != &req.session_id);
            }
            return PollOutcome::Rejected {
                reason: QuotaReject::EpochMismatch,
                active: 0,
            };
        }
        if active >= req.active_limit {
            state
                .queue_expires
                .insert(req.db_id.clone(), now + ttl_secs() * 1000);
            return PollOutcome::NotHead {
                active,
                position: 1,
            };
        }
        if req.connection_rate > 0 || req.connection_burst > 0 {
            let cap = f64::from(super::config::token_cap(
                req.connection_rate,
                req.connection_burst,
            ));
            let bucket = take_rate_bucket(&mut state, &req.db_id, req.epoch, now);
            let refilled = Self::refill(bucket, now, f64::from(req.connection_rate), cap);
            let expires_at = bucket_expires_at(req.connection_rate, cap, now, ttl_secs() * 1000);
            if refilled + 1e-9 < 1.0 {
                let original = bucket.unwrap_or(Bucket {
                    tokens: cap,
                    ts: now,
                    expires_at: None,
                    epoch: None,
                });
                state.rate.insert(
                    req.db_id.clone(),
                    Bucket {
                        tokens: original.tokens,
                        ts: original.ts,
                        expires_at,
                        epoch: Some(req.epoch),
                    },
                );
                return PollOutcome::Rejected {
                    reason: QuotaReject::RateLimited,
                    active,
                };
            }
            state.rate.insert(
                req.db_id.clone(),
                Bucket {
                    tokens: (refilled - 1.0).max(0.0),
                    ts: now,
                    expires_at,
                    epoch: Some(req.epoch),
                },
            );
        } else {
            state.rate.remove(&req.db_id);
        }
        let granted = grant(&mut state, req, ttl_secs(), now, active);
        PollOutcome::Granted { active: granted }
    }
}

/// 令牌桶 TTL：`rate > 0` 覆盖自然补满窗口并至少保留一个租约周期；`rate = 0` 持久化。
fn bucket_expires_at(rate: u32, cap: f64, now: i64, lease_ms: i64) -> Option<i64> {
    if rate == 0 {
        return None;
    }
    let window_ms = ((cap / f64::from(rate)).ceil() as i64).max(1) * 1000;
    Some(now + lease_ms.max(window_ms + 1000))
}

/// 取出未过期的桶；已过期的桶按 Redis TTL 语义删除。
fn take_bucket(map: &mut HashMap<String, Bucket>, db_id: &str, now: i64) -> Option<Bucket> {
    match map.get(db_id).copied() {
        Some(bucket) if bucket.expires_at.is_none_or(|expires_at| expires_at > now) => Some(bucket),
        Some(_) => {
            map.remove(db_id);
            None
        }
        None => None,
    }
}

/// 连接速率桶：缺失、过期或 epoch 不一致都按空桶处理（调用方从满容量重算并写回新 epoch）。
fn take_rate_bucket(state: &mut State, db_id: &str, epoch: u64, now: i64) -> Option<Bucket> {
    take_bucket(&mut state.rate, db_id, now).filter(|bucket| {
        bucket
            .epoch
            .is_none_or(|bucket_epoch| bucket_epoch == epoch)
    })
}

/// 清掉已过期的分库 epoch 镜像（与 usage/镜像键 TTL 同寿命，存活心跳会续期）。
fn purge_mirrors(state: &mut State, now: i64) {
    state
        .epoch_of_db
        .retain(|_, mirror| mirror.expires_at > now);
}

/// 清掉已过期的会话与到期时刻已过的 usage 键。
fn purge_usage(state: &mut State, now: i64) {
    state
        .usage
        .retain(|_, usage| usage.expires_at > now && !usage.sessions.is_empty());
    for usage in state.usage.values_mut() {
        usage.sessions.retain(|_, expires_at| *expires_at > now);
    }
}

/// 清掉过期队列。
fn purge_queue(state: &mut State, db_id: &str, now: i64) {
    if state
        .queue_expires
        .get(db_id)
        .is_some_and(|expires| *expires <= now)
    {
        state.queue.remove(db_id);
        state.queue_expires.remove(db_id);
    }
}

/// 某副本当前活跃会话数（先清过期会话）。
fn active_in_pod(state: &mut State, db_id: &str, pod_id: &str, now: i64) -> u32 {
    purge_usage(state, now);
    state
        .usage
        .get(&(db_id.to_owned(), pod_id.to_owned()))
        .map_or(0, |usage| {
            u32::try_from(usage.sessions.len()).unwrap_or(u32::MAX)
        })
}

/// 队列成员位置（1 起）；不在队列为 `None`。
fn queue_position(state: &mut State, db_id: &str, session: &str, now: i64) -> Option<u32> {
    purge_queue(state, db_id, now);
    let queue = state.queue.get(db_id)?;
    queue
        .iter()
        .position(|(_, member)| member == session)
        .map(|index| u32::try_from(index + 1).unwrap_or(u32::MAX))
}

/// 共享队列非空且本会话不是队首：后到者不得越过先到者直接授予。
///
/// 与 [`super::scripts::ACQUIRE_LUA`] 的 `queue_len > 0 and rank ~= 0` 同一判定。队首留在队列里
/// 时返回 `false`：它可以直接取得，不会因为「队列非空」把自己饿死（`queue_poll` 只授予队首）。
fn waits_behind_the_queue(state: &mut State, req: &AcquireRequest, now: i64) -> bool {
    purge_queue(state, &req.db_id, now);
    let queued = state.queue.get(&req.db_id).map_or(0, BTreeSet::len);
    queued > 0 && queue_position(state, &req.db_id, &req.session_id, now) != Some(1)
}

/// 按 `usage_pods` 的清单求和：与 Redis 侧 `lease_command` 使用同一份归一化清单
/// （缺失本副本时补回本副本），不会在替身与生产之间产生 `replicas_mismatch` 语义分叉。
fn sum_active(state: &mut State, req: &AcquireRequest, now: i64) -> u32 {
    purge_usage(state, now);
    usage_pods(&req.pod_id, &req.replicas)
        .iter()
        .map(|pod| {
            state
                .usage
                .get(&(req.db_id.clone(), pod.clone()))
                .map_or(0, |usage| {
                    u32::try_from(usage.sessions.len()).unwrap_or(u32::MAX)
                })
        })
        .sum()
}

/// 登记一条会话租约：写入到期时刻并记录所属 usage 键的 TTL。
fn grant(state: &mut State, req: &AcquireRequest, ttl_secs: i64, now: i64, active: u32) -> u32 {
    let key = (req.db_id.clone(), req.pod_id.clone());
    let expires_at = now + ttl_secs * 1000;
    let entry = state.usage.entry(key).or_default();
    entry.expires_at = expires_at;
    entry.sessions.insert(req.session_id.clone(), expires_at);
    state.epoch_of_db.insert(
        req.db_id.clone(),
        EpochMirror {
            epoch: req.epoch.to_string(),
            expires_at,
        },
    );
    if let Some(queue) = state.queue.get_mut(&req.db_id) {
        queue.retain(|(_, session)| session != &req.session_id);
    }
    active.saturating_add(1)
}

fn ttl_secs() -> i64 {
    i64::try_from(super::config::LEASE_TTL.as_secs()).unwrap_or(30)
}

#[async_trait::async_trait]
impl QuotaStore for MemoryQuotaStore {
    async fn acquire(&self, req: &AcquireRequest) -> AcquireOutcome {
        self.acquire_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return AcquireOutcome::Rejected {
                reason: QuotaReject::Unavailable,
                active: 0,
            };
        }
        let delay_ms = self.acquire_delay_ms.load(Ordering::SeqCst);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let now = self.now();
        let mut state = self.state.lock();
        purge_mirrors(&mut state, now);
        if let Some(mirror) = state.epoch_of_db.get(&req.db_id)
            && mirror.epoch != req.epoch.to_string()
        {
            return AcquireOutcome::Rejected {
                reason: QuotaReject::EpochMismatch,
                active: 0,
            };
        }
        Self::purge_stale_queue(&mut state, &req.db_id, now, req.queue_timeout_ms);
        let active = sum_active(&mut state, req, now);
        if active >= req.active_limit || waits_behind_the_queue(&mut state, req, now) {
            if req.max_queued == 0 {
                return AcquireOutcome::Rejected {
                    reason: QuotaReject::Exhausted,
                    active,
                };
            }
            purge_queue(&mut state, &req.db_id, now);
            let position = queue_position(&mut state, &req.db_id, &req.session_id, now);
            if position.is_none() {
                let len = state.queue.get(&req.db_id).map_or(0, BTreeSet::len);
                if u32::try_from(len).unwrap_or(u32::MAX) >= req.max_queued {
                    return AcquireOutcome::Rejected {
                        reason: QuotaReject::Exhausted,
                        active,
                    };
                }
                state
                    .queue
                    .entry(req.db_id.clone())
                    .or_default()
                    .insert((req.now_ms, req.session_id.clone()));
            }
            state
                .queue_expires
                .insert(req.db_id.clone(), now + ttl_secs() * 1000);
            let position =
                queue_position(&mut state, &req.db_id, &req.session_id, now).unwrap_or(1);
            return AcquireOutcome::Queued { active, position };
        }
        if req.connection_rate > 0 || req.connection_burst > 0 {
            let cap = f64::from(super::config::token_cap(
                req.connection_rate,
                req.connection_burst,
            ));
            let bucket = take_rate_bucket(&mut state, &req.db_id, req.epoch, now);
            let refilled = Self::refill(bucket, now, f64::from(req.connection_rate), cap);
            let expires_at = bucket_expires_at(req.connection_rate, cap, now, ttl_secs() * 1000);
            if refilled + 1e-9 < 1.0 {
                let original = bucket.unwrap_or(Bucket {
                    tokens: cap,
                    ts: now,
                    expires_at: None,
                    epoch: None,
                });
                state.rate.insert(
                    req.db_id.clone(),
                    Bucket {
                        tokens: original.tokens,
                        ts: original.ts,
                        expires_at,
                        epoch: Some(req.epoch),
                    },
                );
                return AcquireOutcome::Rejected {
                    reason: QuotaReject::RateLimited,
                    active,
                };
            }
            state.rate.insert(
                req.db_id.clone(),
                Bucket {
                    tokens: (refilled - 1.0).max(0.0),
                    ts: now,
                    expires_at,
                    epoch: Some(req.epoch),
                },
            );
        } else {
            state.rate.remove(&req.db_id);
        }
        let granted = grant(&mut state, req, ttl_secs(), now, active);
        if self.fail_after_execute.load(Ordering::SeqCst) {
            // 模拟「脚本已执行、响应没回来」：占用真的落在账本里，但调用方看到的是 Unavailable。
            return AcquireOutcome::Rejected {
                reason: QuotaReject::Unavailable,
                active,
            };
        }
        AcquireOutcome::Granted { active: granted }
    }

    async fn release(&self, db_id: &str, pod_id: &str, session_id: &str) {
        let delay_ms = self.release_delay_ms.load(Ordering::SeqCst);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let now = self.now();
        let mut state = self.state.lock();
        purge_usage(&mut state, now);
        let key = (db_id.to_owned(), pod_id.to_owned());
        let Some(usage) = state.usage.get_mut(&key) else {
            return;
        };
        if usage.sessions.remove(session_id).is_none() {
            return;
        }
        if usage.sessions.is_empty() {
            state.usage.remove(&key);
        }
    }

    async fn heartbeat(
        &self,
        db_id: &str,
        pod_id: &str,
        session_id: &str,
        epoch: u64,
        _ttl: Duration,
    ) -> HeartbeatOutcome {
        if self.fail.load(Ordering::SeqCst) || self.fail_heartbeat.load(Ordering::SeqCst) {
            return HeartbeatOutcome::Gone;
        }
        let now = self.now();
        let mut state = self.state.lock();
        purge_mirrors(&mut state, now);
        purge_usage(&mut state, now);
        if let Some(mirror) = state.epoch_of_db.get(db_id)
            && mirror.epoch != epoch.to_string()
        {
            return HeartbeatOutcome::EpochMismatch;
        }
        let renewed = match state.usage.get_mut(&(db_id.to_owned(), pod_id.to_owned())) {
            Some(usage) if usage.sessions.contains_key(session_id) => {
                let expires_at = now + ttl_secs() * 1000;
                usage.sessions.insert(session_id.to_owned(), expires_at);
                usage.expires_at = expires_at;
                Some(expires_at)
            }
            // 未登记（或已过期）的会话不续期：脚本执行了但响应丢失的占用只能活到自己的租约到期。
            _ => None,
        };
        match renewed {
            Some(expires_at) => {
                if let Some(mirror) = state.epoch_of_db.get_mut(db_id) {
                    mirror.expires_at = expires_at;
                }
                HeartbeatOutcome::Ok
            }
            None => HeartbeatOutcome::Gone,
        }
    }

    async fn queue_poll(&self, req: &AcquireRequest) -> PollOutcome {
        self.poll_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return PollOutcome::Rejected {
                reason: QuotaReject::Unavailable,
                active: 0,
            };
        }
        let delay_ms = self.poll_delay_ms.load(Ordering::SeqCst);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let outcome = self.queue_poll_state(req);
        let result_delay_ms = self.poll_result_delay_ms.load(Ordering::SeqCst);
        if result_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(result_delay_ms)).await;
        }
        outcome
    }

    async fn queue_leave(&self, db_id: &str, session_id: &str) {
        let mut state = self.state.lock();
        if let Some(queue) = state.queue.get_mut(db_id) {
            queue.retain(|(_, session)| session != session_id);
        }
    }

    async fn wake_take(&self, db_id: &str, rate: u32, burst: u32, ttl: Duration) -> WakeOutcome {
        self.wake_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return WakeOutcome::Unavailable;
        }
        // 两项都为 0 = 不限唤醒：不建桶、不消耗、不写键。
        if rate == 0 && burst == 0 {
            return WakeOutcome::Granted;
        }
        // 启用后的 `burst = 0` 是「仅按速率匀速放行」：容量取 `max(rate, 1)`，与脚本同口径。
        let cap = f64::from(super::config::token_cap(rate, burst));
        let lease_ms = i64::try_from(ttl.as_millis()).unwrap_or(ttl_secs() * 1000);
        let now = self.now();
        let mut state = self.state.lock();
        let bucket = take_bucket(&mut state.wake, db_id, now);
        let refilled = Self::refill(bucket, now, f64::from(rate), cap);
        let expires_at = bucket_expires_at(rate, cap, now, lease_ms);
        if refilled + 1e-9 < 1.0 {
            // 保留原 tokens 与 ts：下次调用按 now - ts 继续累积，不重复计入已累积的余量。
            let original = bucket.unwrap_or(Bucket {
                tokens: cap,
                ts: now,
                expires_at: None,
                epoch: None,
            });
            state.wake.insert(
                db_id.to_owned(),
                Bucket {
                    tokens: original.tokens,
                    ts: original.ts,
                    expires_at,
                    epoch: None,
                },
            );
            return WakeOutcome::Limited;
        }
        state.wake.insert(
            db_id.to_owned(),
            Bucket {
                tokens: (refilled - 1.0).max(0.0),
                ts: now,
                expires_at,
                epoch: None,
            },
        );
        WakeOutcome::Granted
    }

    async fn wake_refund(&self, db_id: &str, rate: u32, cap: u32) {
        self.wake_refund_calls.fetch_add(1, Ordering::SeqCst);
        let now = self.now();
        let mut state = self.state.lock();
        let existing = take_bucket(&mut state.wake, db_id, now);
        let (tokens, ts) = existing.map_or((0.0, now), |bucket| (bucket.tokens, bucket.ts));
        let expires_at = bucket_expires_at(rate, f64::from(cap), now, ttl_secs() * 1000);
        state.wake.insert(
            db_id.to_owned(),
            Bucket {
                tokens: (tokens + 1.0).min(f64::from(cap)),
                ts,
                expires_at,
                epoch: None,
            },
        );
    }

    async fn epoch_check(&self, expected: Option<u64>) -> EpochOutcome {
        self.epoch_calls.fetch_add(1, Ordering::SeqCst);
        if self.epoch_yield.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return EpochOutcome::Unavailable;
        }
        let gate = self.epoch_gate.lock().take();
        let outcome = {
            let mut state = self.state.lock();
            match (state.epoch, expected) {
                (Some(current), Some(expected)) if current == expected => {
                    EpochOutcome::Ok { epoch: current }
                }
                (Some(current), _) => EpochOutcome::Stale { epoch: current },
                (None, _) => {
                    let installed = state.epoch_serial.saturating_add(1).max(1);
                    state.epoch_serial = installed;
                    state.epoch = Some(installed);
                    EpochOutcome::Installed { epoch: installed }
                }
            }
        };
        if let Some(gate) = gate {
            let _ = gate.entered.send(());
            let _ = gate.release.await;
        }
        outcome
    }

    async fn set_epoch_mirror(&self, db_id: &str, epoch: u64, ttl: Duration) {
        let now = self.now();
        let expires_at = now + i64::try_from(ttl.as_millis()).unwrap_or(ttl_secs() * 1000);
        self.state.lock().epoch_of_db.insert(
            db_id.to_owned(),
            EpochMirror {
                epoch: epoch.to_string(),
                expires_at,
            },
        );
    }

    async fn replicas(&self, pod_id: &str, alive_window: Duration) -> Result<Vec<String>, ()> {
        self.replicas_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) || self.fail_replicas.load(Ordering::SeqCst) {
            return Err(());
        }
        let now = self.now();
        let window = i64::try_from(alive_window.as_millis()).unwrap_or(30_000);
        let mut state = self.state.lock();
        state
            .replica_heartbeats
            .retain(|_, heartbeat| *heartbeat + window > now);
        state.replica_heartbeats.insert(pod_id.to_owned(), now);
        let mut pods: Vec<String> = state.replica_heartbeats.keys().cloned().collect();
        pods.sort();
        Ok(pods)
    }

    async fn get_key(&self, key: &str) -> Result<Option<String>, ()> {
        self.get_key_calls.fetch_add(1, Ordering::SeqCst);
        if self.key_yield.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(());
        }
        let state = self.state.lock();
        Ok(state.keys.get(key).cloned())
    }
}
