//! 未认证并发上限：按来源 IP 的未认证连接并发占用计数（共享 Redis 主路径 + 本地账本）。
//!
//! 计数口径是**并发占用**：`count` 只由 acquire 增加、由 guard Drop（或超限回退）减少；
//! 窗口/TTL 只用于清理空闲条目与进程崩溃后的兜底回落，不会把仍被 guard 持有的占用清零。
//! 本地账本与共享 Redis 使用同一上限、同一语义，开关共享 Redis 不改变判定结果。
//!
//! 共享侧每个占用都带持有者标识（[`IpCounterToken`]）：进入时登记成员，成员自带过期时刻，
//! 释放与超时补偿只删自己那一个成员，同 IP 的其他持有者不会被误删。成员持有期间按
//! `ip_counter_ttl / 2` 续期（成员被回收后重新登记），因此仍在认证中的连接不会因为成员过期
//! 被别的副本回收；没有释放的无主成员会在 ≤ `ip_counter_ttl` 内被进入侧回收。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

use crate::admission::UnauthConfig;
use crate::rate_limiter::unauth_renewal::renew_held_member;

/// 本地账本开始回收空闲条目的长度阈值。
const LOCAL_MAP_SOFT_LIMIT: usize = 4096;
/// 本地账本硬上限：只回收空闲（count==0）条目，仍被占用的条目不会被驱逐。
const LOCAL_MAP_HARD_LIMIT: usize = 8192;

/// 未认证并发上限的判定结果；`Allowed` 携带的 guard 在会话结束 Drop 时归还并发占用。
///
/// `Rejected` 带上判定时的真实并发水位（`active`）：拒绝恰好发生在该 IP 的并发占用已达
/// 上限时，结构化事件与拒绝计数的 `active`/`limit` 要填这个水位，不能用常量 0 占位。
pub(crate) enum UnauthOutcome {
    Allowed(UnauthGuard),
    Rejected { active: u32 },
}

/// 共享计数进入失败：只有超时意味着「脚本可能已在服务端执行完」，需要按持有者标识补偿。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CounterEnterError {
    /// 客户端 future 被取消，脚本可能已经记上这次占用。
    Timeout,
    /// 命令没到服务端或服务端明确报错，本次占用未生效。
    Unavailable,
}

/// 未认证并发上限的占用持有者标识。
///
/// 每次 acquire 前生成一个 128 位随机值：跨进程、跨副本都不碰撞，序列化成 32 位定长十六进制
/// 串后作为共享集合的成员（ZSET 的 member）。多副本同时进入不会落成同一个成员，也就不存在
/// 一个副本的占用覆盖另一个副本占用的可能。释放与超时补偿都只带自己的 token，所以只会删掉
/// 自己那一个成员。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct IpCounterToken(u128);

impl IpCounterToken {
    pub(crate) fn new() -> Self {
        Self(rand::random())
    }

    /// 写进共享集合的成员名：定长十六进制串（ZSET 的 member 是字符串）。
    pub(crate) fn as_member(&self) -> String {
        format!("{:032x}", self.0)
    }
}

/// 共享的按 IP 并发计数（生产实现走 Redis Lua，跨副本聚合）。
///
/// 进入时登记一个持有者成员，该成员自带过期时刻；持有期间由 guard 周期续期；释放时只删
/// 自己的成员。无主成员由进入侧的成员级回收清理，键 TTL 与键内最新成员的过期时刻对齐、
/// 作为最后兜底。
#[async_trait::async_trait]
pub(crate) trait SharedIpCounter: Send + Sync {
    /// 进入：登记本次占用，返回当前并发占用数（含本次）。
    async fn increment(
        &self,
        ip: IpAddr,
        ttl: Duration,
        token: &IpCounterToken,
    ) -> Result<u32, CounterEnterError>;
    /// 续期：把本成员的过期时刻刷到 `now + ttl`，返回成员是否仍在集合里。
    ///
    /// 只续自己的成员（`ZADD XX`），不会延长同 IP 其他持有者的占用；返回 `Ok(false)` 说明
    /// 成员已不在（键过期或被回收），由 [`Self::reregister`] 把仍被持有的占用写回。
    async fn renew(&self, ip: IpAddr, ttl: Duration, token: &IpCounterToken) -> Result<bool, ()>;
    /// 重新登记：成员被回收后，把仍被 guard 持有的这一份占用写回共享集合（token 不变）。
    ///
    /// 只写自己的成员，不清同 IP 的其他成员，也不参与进入判定；返回登记后的共享水位。
    async fn reregister(&self, ip: IpAddr, ttl: Duration, token: &IpCounterToken) -> Result<u32, ()>;
    /// 释放：只删自己的成员；键已过期（TTL 兜底）或成员已不在时 no-op，绝不产生负计数。
    async fn decrement(&self, ip: IpAddr, token: &IpCounterToken) -> Result<(), ()>;
}

/// 本地账本里的单 IP 并发占用。
#[derive(Clone, Copy)]
struct IpWindow {
    count: u32,
    /// 最近一次 acquire/release 的时间：仅用于空闲条目回收，不参与计数清零。
    last_used: tokio::time::Instant,
}

pub(crate) struct UnauthConnectionLimiter {
    /// 上限以原子量承载：运行参数快照热调时经 [`Self::set_limit_handle`] 换入共享句柄，
    /// 判定处读到的永远是最新生效值（进程参数兜底）。
    limit: Arc<AtomicU32>,
    ttl: Duration,
    shared: Option<Arc<dyn SharedIpCounter>>,
    local: Arc<Mutex<HashMap<IpAddr, IpWindow>>>,
}

impl UnauthConnectionLimiter {
    pub(crate) fn new(config: &UnauthConfig, shared: Arc<dyn SharedIpCounter>) -> Self {
        Self {
            limit: Arc::new(AtomicU32::new(config.per_ip_limit)),
            ttl: config.ip_counter_ttl,
            shared: Some(shared),
            local: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 共享计数不可用（未配置共享 Redis）时的本地模式：只按本地账本判定，fail-closed。
    pub(crate) fn local_only(config: &UnauthConfig) -> Self {
        Self {
            limit: Arc::new(AtomicU32::new(config.per_ip_limit)),
            ttl: config.ip_counter_ttl,
            shared: None,
            local: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 装配期接上运行参数热调的阈值句柄：此后上限判定读共享原子量，改快照即改上限。
    pub(crate) fn set_limit_handle(&mut self, limit: Arc<AtomicU32>) {
        self.limit = limit;
    }

    /// 生产路径：本地并发占用 → 共享并发占用（跨副本聚合）→ 达限回退本地槽位并拒绝。
    ///
    /// Redis 不可用时不放通：退回本地账本判定（本地槽位已占，仍按同一上限限制）。
    pub(crate) async fn acquire_async(&self, ip: IpAddr) -> UnauthOutcome {
        if let Err(active) = self.take_local_slot(ip) {
            return UnauthOutcome::Rejected { active };
        }
        let Some(shared) = &self.shared else {
            return self.guard(ip);
        };
        // 持有者标识在进入前生成：失败/超时补偿都靠它只删自己那一个成员。
        let token = IpCounterToken::new();
        match shared.increment(ip, self.ttl, &token).await {
            Ok(count) if count <= self.limit.load(Ordering::Acquire) => {
                self.guard_with_shared(ip, Arc::clone(shared), token)
            }
            Ok(count) => {
                // 超限：撤销本次共享占用的自增（只删自己的成员），再归还本地槽位。
                // `active` 按撤销后的存活水位上报（本次占用已回退），与本地账本的前置判定
                // 「返回自增前的水位」同口径，避免同一物理水位在两条路径上差 1。
                self.release_local(ip);
                let _ = shared.decrement(ip, &token).await;
                UnauthOutcome::Rejected {
                    active: count.saturating_sub(1),
                }
            }
            Err(err) => {
                // 超时只取消了客户端 future，脚本可能已在服务端记上这次占用：按本次持有者
                // 标识精确撤销（成员不存在时 ZREM 是 no-op，不会扣到同 IP 其他持有者）。
                // 非超时错误说明命令没到服务端，不做按 IP 扣减；即使脚本已在服务端登记，
                // 该成员也会在自己的过期时刻被进入侧回收，不会长期占住名额。
                if err == CounterEnterError::Timeout {
                    let _ = shared.decrement(ip, &token).await;
                }
                tracing::warn!(
                    gate = "unauth",
                    reason = "redis_unavailable",
                    "shared ip counter unavailable, fall back to local ledger"
                );
                self.guard(ip)
            }
        }
    }

    fn guard(&self, ip: IpAddr) -> UnauthOutcome {
        UnauthOutcome::Allowed(UnauthGuard {
            local: Arc::clone(&self.local),
            ip,
            shared: None,
        })
    }

    /// 运维停机（`lb:proxy:admission:stop`）下的放通路径：照常占一个本地槽位，
    /// 但不做上限判定、不触共享计数。
    ///
    /// 仍然记账的理由有两个：一是 guard 的 Drop 要按同口径归还，否则会扣到同 IP 其他持有者；
    /// 二是闸门恢复后本地计数从当前水位继续，不会出现「放通期没记，恢复瞬间集体放行」。
    pub(crate) fn acquire_unbounded(&self, ip: IpAddr) -> UnauthOutcome {
        self.take_local_slot_unbounded(ip);
        self.guard(ip)
    }

    fn guard_with_shared(
        &self,
        ip: IpAddr,
        shared: Arc<dyn SharedIpCounter>,
        token: IpCounterToken,
    ) -> UnauthOutcome {
        let renewal = self.spawn_renewal(ip, Arc::clone(&shared), token);
        UnauthOutcome::Allowed(UnauthGuard {
            local: Arc::clone(&self.local),
            ip,
            shared: Some(SharedOccupancy {
                counter: shared,
                token,
                renewal,
            }),
        })
    }

    /// 持有期间按 `ip_counter_ttl / 2` 续期共享成员；成员被回收后重新登记，guard Drop 时 abort。
    ///
    /// 成员只在进入时写一次过期时刻，而未认证阶段可能持续到握手三段预算与控制面请求超时
    /// 之和，超过 `ip_counter_ttl` 时同 IP 的下一次进入会把这名仍在持有中的成员当成无主残留
    /// 清掉，跨副本上限就退化成「上限 × 副本数」。周期与重新登记的语义见
    /// [`crate::rate_limiter::unauth_renewal`]。
    fn spawn_renewal(
        &self,
        ip: IpAddr,
        counter: Arc<dyn SharedIpCounter>,
        token: IpCounterToken,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        Some(handle.spawn(renew_held_member(
            counter,
            ip,
            self.ttl,
            self.limit.load(Ordering::Acquire),
            token,
        )))
    }

    /// 本地账本占一个并发槽位；达限返回 `Err(当前并发占用)` 供拒绝事件填真实水位。
    ///
    /// 窗口不会重置仍有占用的计数。
    fn take_local_slot(&self, ip: IpAddr) -> Result<(), u32> {
        let now = tokio::time::Instant::now();
        let mut local = self.local.lock();
        if local.len() >= LOCAL_MAP_SOFT_LIMIT {
            recycle_idle(&mut local, self.ttl, now);
        }
        match local.get_mut(&ip) {
            Some(window) if window.count >= self.limit.load(Ordering::Acquire) => Err(window.count),
            Some(window) => {
                window.count += 1;
                window.last_used = now;
                Ok(())
            }
            None => {
                local.insert(
                    ip,
                    IpWindow {
                        count: 1,
                        last_used: now,
                    },
                );
                Ok(())
            }
        }
    }

    /// 停机放通路径的本地占位：与 [`Self::take_local_slot`] 同一本账，只是不判上限。
    fn take_local_slot_unbounded(&self, ip: IpAddr) {
        let now = tokio::time::Instant::now();
        let mut local = self.local.lock();
        if local.len() >= LOCAL_MAP_SOFT_LIMIT {
            recycle_idle(&mut local, self.ttl, now);
        }
        match local.get_mut(&ip) {
            Some(window) => {
                window.count = window.count.saturating_add(1);
                window.last_used = now;
            }
            None => {
                local.insert(
                    ip,
                    IpWindow {
                        count: 1,
                        last_used: now,
                    },
                );
            }
        }
    }

    fn release_local(&self, ip: IpAddr) {
        let now = tokio::time::Instant::now();
        let mut local = self.local.lock();
        if let Some(window) = local.get_mut(&ip) {
            window.count = window.count.saturating_sub(1);
            window.last_used = now;
        }
    }

    #[cfg(test)]
    pub(crate) fn local_entries_for_test(&self) -> usize {
        self.local.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn local_count_for_test(&self, ip: IpAddr) -> u32 {
        self.local.lock().get(&ip).map_or(0, |window| window.count)
    }
}

/// 回收空闲条目：窗口外且无占用的条目先删；仍超过硬上限时按 `last_used` 从旧到新驱逐空闲条目。
///
/// 仍有占用的条目不会被驱逐（否则会低估并发、放宽上限）。
fn recycle_idle(local: &mut HashMap<IpAddr, IpWindow>, ttl: Duration, now: tokio::time::Instant) {
    local.retain(|_, window| {
        window.count > 0 || now.saturating_duration_since(window.last_used) < ttl
    });
    if local.len() <= LOCAL_MAP_HARD_LIMIT {
        return;
    }
    let mut idle: Vec<(tokio::time::Instant, IpAddr)> = local
        .iter()
        .filter(|(_, window)| window.count == 0)
        .map(|(ip, window)| (window.last_used, *ip))
        .collect();
    idle.sort_by_key(|(last_used, _)| *last_used);
    let excess = local.len() - LOCAL_MAP_HARD_LIMIT;
    for (_, ip) in idle.into_iter().take(excess) {
        local.remove(&ip);
    }
}

/// 未认证连接 guard：Drop 时归还本地槽位，并异步归还共享侧的**自己那一个**占用。
///
/// 共享侧释放是 fire-and-forget：失败或进程直接退出只影响跨副本聚合的即时精度，该成员会在
/// 自己的过期时刻被进入侧回收，不需要这次释放成功。
/// 持有期间由 [`crate::rate_limiter::unauth_renewal::renew_held_member`] 起的小任务给成员续期，
/// Drop 时先 abort 它，避免释放之后又写回一个成员。
///
/// Drop 只在当前线程有可用 runtime 时异步归还共享占用；无 runtime（普通线程里析构、
/// 运行时已关机）时不做释放，该成员由自己的过期时刻与共享键 TTL 兜底回收（best-effort）。
pub(crate) struct UnauthGuard {
    local: Arc<Mutex<HashMap<IpAddr, IpWindow>>>,
    ip: IpAddr,
    /// 共享侧占用：计数器、本次持有者标识与续期任务。
    shared: Option<SharedOccupancy>,
}

/// 共享侧占用的持有信息（释放与续期都只碰自己的成员）。
struct SharedOccupancy {
    counter: Arc<dyn SharedIpCounter>,
    token: IpCounterToken,
    renewal: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for UnauthGuard {
    fn drop(&mut self) {
        {
            let now = tokio::time::Instant::now();
            let mut local = self.local.lock();
            if let Some(window) = local.get_mut(&self.ip) {
                window.count = window.count.saturating_sub(1);
                window.last_used = now;
            }
        }
        if let Some(shared) = self.shared.take() {
            if let Some(renewal) = shared.renewal {
                renewal.abort();
            }
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let ip = self.ip;
                // `Handle::try_current` 成功不代表运行时还能 `spawn`：关机过程中 `spawn` 会
                // panic，而 Drop 里的 panic 若发生在栈展开期会直接 abort 进程。这里只兜住
                // 这一次 spawn 的 panic，不改变 Drop 的顺序与语义；释放失败的成员由 TTL 回收。
                let spawn = std::panic::AssertUnwindSafe(|| {
                    handle.spawn(async move {
                        let _ = shared.counter.decrement(ip, &shared.token).await;
                    });
                });
                // 绑定到 `_spawned`：`catch_unwind` 的返回值含 JoinHandle，立即丢弃会触发
                // `let_underscore_drop`（crate 级 deny）；任务本身 detach，无需等待。
                let _spawned = std::panic::catch_unwind(spawn);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::{
        CounterEnterError, IpCounterToken, SharedIpCounter, UnauthConfig, UnauthConnectionLimiter,
        UnauthOutcome,
    };

    fn config(limit: u32) -> UnauthConfig {
        UnauthConfig {
            per_ip_limit: limit,
            ip_counter_ttl: Duration::from_secs(30),
        }
    }

    fn limiter(limit: u32) -> UnauthConnectionLimiter {
        UnauthConnectionLimiter::local_only(&config(limit))
    }

    /// 只记账的共享计数器：断言「达限的本地前置判定之后不再打共享侧」。
    struct CountingCounter(Arc<AtomicUsize>);

    #[async_trait::async_trait]
    impl SharedIpCounter for CountingCounter {
        async fn increment(
            &self,
            _ip: IpAddr,
            _ttl: Duration,
            _token: &IpCounterToken,
        ) -> Result<u32, CounterEnterError> {
            let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(u32::try_from(n).unwrap_or(u32::MAX))
        }

        async fn renew(
            &self,
            _ip: IpAddr,
            _ttl: Duration,
            _token: &IpCounterToken,
        ) -> Result<bool, ()> {
            Ok(true)
        }

        async fn decrement(&self, _ip: IpAddr, _token: &IpCounterToken) -> Result<(), ()> {
            Ok(())
        }

        async fn reregister(
            &self,
            _ip: IpAddr,
            _ttl: Duration,
            _token: &IpCounterToken,
        ) -> Result<u32, ()> {
            Ok(1)
        }
    }

    /// 未认证上限是「同一 IP 的并发未认证连接数」，因此用例必须持有 guard：
    /// `matches!` 里的临时值会在匹配后立即 Drop 并归还槽位，无法表达并发占用。
    #[tokio::test]
    async fn allows_until_limit_then_rejects_same_ip() {
        let limiter = limiter(3);
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..3 {
            match limiter.acquire_async(ip).await {
                UnauthOutcome::Allowed(guard) => held.push(guard),
                UnauthOutcome::Rejected { .. } => panic!("acquire under limit must be allowed"),
            }
        }
        assert!(matches!(
            limiter.acquire_async(ip).await,
            UnauthOutcome::Rejected { .. }
        ));
        drop(held);
    }

    #[tokio::test]
    async fn other_ip_is_unaffected() {
        let limiter = limiter(1);
        let bad: IpAddr = "10.0.0.7".parse().unwrap();
        let good: IpAddr = "10.0.0.8".parse().unwrap();
        let _held = match limiter.acquire_async(bad).await {
            UnauthOutcome::Allowed(guard) => guard,
            UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
        };
        assert!(matches!(
            limiter.acquire_async(bad).await,
            UnauthOutcome::Rejected { .. }
        ));
        let _good = match limiter.acquire_async(good).await {
            UnauthOutcome::Allowed(guard) => guard,
            UnauthOutcome::Rejected { .. } => panic!("other ip must not be affected"),
        };
    }

    /// 达限后本地前置判定直接拒绝，不再打共享侧（每建连固定 2 次往返的预算）。
    #[tokio::test]
    async fn rejected_connections_do_not_increment_shared_counter() {
        let calls = Arc::new(AtomicUsize::new(0));
        let limiter =
            UnauthConnectionLimiter::new(&config(1), Arc::new(CountingCounter(Arc::clone(&calls))));
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let _held = match limiter.acquire_async(ip).await {
            UnauthOutcome::Allowed(guard) => guard,
            UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
        };
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            limiter.acquire_async(ip).await,
            UnauthOutcome::Rejected { .. }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn guard_drop_releases_local_slot() {
        let limiter = limiter(1);
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        {
            let _guard = match limiter.acquire_async(ip).await {
                UnauthOutcome::Allowed(g) => g,
                UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
            };
        }
        assert!(matches!(
            limiter.acquire_async(ip).await,
            UnauthOutcome::Allowed(_)
        ));
    }

    /// 窗口（TTL）过期不得把仍被 guard 持有的并发占用清零。
    #[tokio::test(start_paused = true)]
    async fn window_expiry_does_not_clear_live_guards() {
        let limiter = limiter(3);
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..3 {
            match limiter.acquire_async(ip).await {
                UnauthOutcome::Allowed(guard) => held.push(guard),
                UnauthOutcome::Rejected { .. } => panic!("under limit"),
            }
        }
        // 超过 ip_counter_ttl（30s）后，guard 仍存活 → 计数不能被窗口过期清零。
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(
            matches!(
                limiter.acquire_async(ip).await,
                UnauthOutcome::Rejected { .. }
            ),
            "the slots of live guards must not be cleared by window expiry"
        );
        assert_eq!(limiter.local_count_for_test(ip), 3);
        drop(held);
        assert!(matches!(
            limiter.acquire_async(ip).await,
            UnauthOutcome::Allowed(_)
        ));
    }

    /// 长跑回收：唯一 IP 只增不删会被空闲条目回收限制住，且不影响仍被占用的条目。
    #[tokio::test(start_paused = true)]
    async fn idle_entries_are_recycled_after_window() {
        let limiter = limiter(8);
        let base: u32 = u32::from_be_bytes([10, 1, 0, 0]);
        // 建连后立即释放：留下大量 count==0 的历史 IP 条目。
        for index in 0..super::LOCAL_MAP_SOFT_LIMIT + 16 {
            let ip = IpAddr::from((base + index as u32).to_be_bytes());
            let guard = match limiter.acquire_async(ip).await {
                UnauthOutcome::Allowed(guard) => guard,
                UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
            };
            drop(guard);
        }
        assert!(limiter.local_entries_for_test() >= super::LOCAL_MAP_SOFT_LIMIT);
        // 窗口过去后再来一次建连：空闲条目被回收，表不会单调增长。
        tokio::time::advance(Duration::from_secs(61)).await;
        let ip: IpAddr = "10.9.9.9".parse().unwrap();
        let _guard = match limiter.acquire_async(ip).await {
            UnauthOutcome::Allowed(guard) => guard,
            UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
        };
        let entries = limiter.local_entries_for_test();
        assert!(
            entries <= 2,
            "idle entries must be reclaimed, current entry count {entries} (including the newly acquired one)"
        );
    }

    /// 仍被占用的条目达到硬上限时不会被驱逐（不能低估并发）。
    #[tokio::test(start_paused = true)]
    async fn live_entries_are_not_evicted_by_recycling() {
        let limiter = limiter(8);
        let base: u32 = u32::from_be_bytes([10, 2, 0, 0]);
        let mut held = Vec::new();
        for index in 0..super::LOCAL_MAP_SOFT_LIMIT + 16 {
            let ip = IpAddr::from((base + index as u32).to_be_bytes());
            match limiter.acquire_async(ip).await {
                UnauthOutcome::Allowed(guard) => held.push((ip, guard)),
                UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
            }
        }
        tokio::time::advance(Duration::from_secs(61)).await;
        // 触发一次回收：仍有占用的条目必须全部保留。
        let extra: IpAddr = "10.9.9.9".parse().unwrap();
        let _extra_guard = match limiter.acquire_async(extra).await {
            UnauthOutcome::Allowed(guard) => guard,
            UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
        };
        for (ip, _guard) in &held {
            assert!(
                limiter.local_count_for_test(*ip) > 0,
                "a still-held ip {ip} must not be cleared"
            );
        }
    }

    /// 无 tokio runtime 的线程里 Drop 带共享占用的 guard：不 panic，释放交给 TTL 兜底。
    ///
    /// Drop 在普通线程（没有 runtime 上下文）里执行时 `Handle::try_current()` 返回 `Err`，
    /// 共享释放被跳过；这里断言析构本身不会 panic——`Drop` 里 panic 会 abort 进程。
    #[tokio::test]
    async fn dropping_a_shared_guard_without_a_runtime_does_not_panic() {
        let calls = Arc::new(AtomicUsize::new(0));
        let limiter =
            UnauthConnectionLimiter::new(&config(3), Arc::new(CountingCounter(Arc::clone(&calls))));
        let ip: IpAddr = "10.0.0.7".parse().expect("ip literal");
        let guard = match limiter.acquire_async(ip).await {
            UnauthOutcome::Allowed(guard) => guard,
            UnauthOutcome::Rejected { .. } => panic!("first acquire must pass"),
        };

        // 普通线程没有 runtime 上下文：Drop 只能跳过共享释放，不能 panic。
        std::thread::spawn(move || drop(guard))
            .join()
            .expect("dropping a shared guard without a tokio runtime must not panic");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the fixture must have taken a shared slot, otherwise the Drop path is not exercised"
        );
    }
}
