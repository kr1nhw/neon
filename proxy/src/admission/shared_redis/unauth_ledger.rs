//! 未认证并发上限共享计数的内存模型：与 `unauth_counter` 的两段 Lua 同语义
//! （`ZREMRANGEBYSCORE` + `ZADD` + 键 TTL 覆盖最新成员 / `ZREM` + `ZCARD`），供用例按真实
//! enter/release 序列断言语义。
//!
//! 离线用例无法执行 Lua，因此把脚本语义固化成可注入时间的假实现：集合成员各自带过期时刻
//! （脚本里的 score），进入时先清掉已过期成员，键 TTL 续到键内最新成员的过期时刻。
//! `UnauthConnectionLimiter` 与 `UnauthGuard` 通过 [`SharedIpCounter`] 驱动它，断言
//! 「进入 N 次释放 1 次后计数 N-1」「计数为 0 时释放不产生负值」「成员寿命不因后续进入延长」
//! 「过期成员被回收后水位按实际成员数计」「键不会早于仍在占用的成员到期」
//! 「超时补偿只删自己的成员」这些行为，而不是脚本里的字面量。
//!
//! 时间轴是本账本创建时刻起的毫秒数（[`UnauthLedger::now_ms`]）：`*_at` 辅助接收显式的
//! `now_ms`，用例据此直接推进时间，不必等待真实时钟。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

use crate::admission::UnauthConfig;
use crate::rate_limiter::unauth_limiter::{
    CounterEnterError, IpCounterToken, SharedIpCounter, UnauthConnectionLimiter, UnauthGuard,
    UnauthOutcome,
};

struct LedgerState {
    entries: Mutex<HashMap<IpAddr, Entry>>,
    /// 时间零点：账本时间轴上的 `now_ms` 从这里起算。
    base: tokio::time::Instant,
    /// 故障注入：下一次进入在记账之后返回超时（脚本已执行、客户端 future 被取消）。
    timeout_after_apply: AtomicBool,
    /// 观测：续期脚本的调用次数。
    renew_calls: AtomicU32,
    /// 观测：重新登记脚本的调用次数。
    reregister_calls: AtomicU32,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            base: tokio::time::Instant::now(),
            timeout_after_apply: AtomicBool::new(false),
            renew_calls: AtomicU32::new(0),
            reregister_calls: AtomicU32::new(0),
        }
    }
}

#[derive(Default)]
struct Entry {
    /// 成员 → 自己的过期时刻（毫秒，时间轴同 [`LedgerState::base`]）。
    members: HashMap<IpCounterToken, u64>,
    /// 键 TTL 的到期时刻：只在集合由空变非空时设置，等价于脚本里的条件 `PEXPIRE`。
    expires_at_ms: Option<u64>,
}

impl Entry {
    /// 等价于「键过期 + `ZREMRANGEBYSCORE`」：键到期即整体消失，否则只清自身已过期的成员。
    fn purge(&mut self, now_ms: u64) {
        if self.expires_at_ms.is_some_and(|at| at <= now_ms) {
            self.members.clear();
            self.expires_at_ms = None;
            return;
        }
        self.members.retain(|_, deadline| *deadline > now_ms);
    }

    /// 等价于 `ZCARD`。
    fn count(&self) -> u32 {
        u32::try_from(self.members.len()).unwrap_or(u32::MAX)
    }
}

/// 毫秒读数：`Duration` 超出 `u64` 毫秒时钳到 `u64::MAX`。
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// 与 Redis 两段脚本同语义的内存账本（克隆句柄共享同一份状态）。
#[derive(Clone, Default)]
pub(super) struct UnauthLedger(Arc<LedgerState>);

impl UnauthLedger {
    /// 账本时间轴上的当前时刻（毫秒）。
    pub(super) fn now_ms(&self) -> u64 {
        millis(tokio::time::Instant::now().saturating_duration_since(self.0.base))
    }

    /// 当前并发占用数：过期成员与已到期的键都按 0 计。
    pub(super) fn count(&self, ip: IpAddr) -> u32 {
        self.count_at(ip, self.now_ms())
    }

    /// 指定时刻的并发占用数。
    pub(super) fn count_at(&self, ip: IpAddr, now_ms: u64) -> u32 {
        let mut entries = self.0.entries.lock();
        let Some(entry) = entries.get_mut(&ip) else {
            return 0;
        };
        entry.purge(now_ms);
        entry.count()
    }

    /// 键的剩余 TTL（等价于 Redis `PTTL`）；未登记或键已到期为 `None`。
    pub(super) fn ttl_left(&self, ip: IpAddr) -> Option<Duration> {
        self.ttl_left_at(ip, self.now_ms())
    }

    /// 指定时刻的键剩余 TTL。
    pub(super) fn ttl_left_at(&self, ip: IpAddr, now_ms: u64) -> Option<Duration> {
        let mut entries = self.0.entries.lock();
        let entry = entries.get_mut(&ip)?;
        entry.purge(now_ms);
        entry
            .expires_at_ms
            .map(|at| Duration::from_millis(at.saturating_sub(now_ms)))
    }

    /// 等价于进入脚本：清过期成员 → 登记本成员（过期时刻 = `now_ms + ttl`）→ 键 TTL 续到
    /// 最新成员的过期时刻（等价于脚本里的 `PTTL < ttl` 判断）→ 返回并发水位。
    pub(super) fn enter_at(
        &self,
        ip: IpAddr,
        ttl: Duration,
        token: &IpCounterToken,
        now_ms: u64,
    ) -> u32 {
        let deadline = now_ms.saturating_add(millis(ttl));
        let mut entries = self.0.entries.lock();
        let entry = entries.entry(ip).or_default();
        entry.purge(now_ms);
        entry.members.insert(*token, deadline);
        // 与脚本的 `if PTTL < ttl then PEXPIRE` 同一条件：键寿命覆盖键内最新成员。
        entry.expires_at_ms = Some(match entry.expires_at_ms {
            Some(at) => at.max(deadline),
            None => deadline,
        });
        entry.count()
    }

    /// 等价于释放脚本：只删自己的成员，集合空了就连键一起回收。
    pub(super) fn release_at(&self, ip: IpAddr, token: &IpCounterToken, now_ms: u64) -> u32 {
        let mut entries = self.0.entries.lock();
        let Some(entry) = entries.get_mut(&ip) else {
            return 0;
        };
        entry.purge(now_ms);
        entry.members.remove(token);
        let count = entry.count();
        if count == 0 {
            entries.remove(&ip);
        }
        count
    }

    /// 等价于续期脚本：成员仍在时把它的过期时刻刷到 `now_ms + ttl`，键 TTL 跟到最新成员，
    /// 返回成员是否仍在集合里。成员已过期（被本次清理或键到期）时返回 false。
    pub(super) fn renew_at(
        &self,
        ip: IpAddr,
        token: &IpCounterToken,
        ttl: Duration,
        now_ms: u64,
    ) -> bool {
        let deadline = now_ms.saturating_add(millis(ttl));
        let mut entries = self.0.entries.lock();
        let Some(entry) = entries.get_mut(&ip) else {
            return false;
        };
        entry.purge(now_ms);
        let Some(slot) = entry.members.get_mut(token) else {
            return false;
        };
        *slot = deadline;
        entry.expires_at_ms = Some(match entry.expires_at_ms {
            Some(at) => at.max(deadline),
            None => deadline,
        });
        true
    }

    /// 等价于重新登记脚本：只写回自己的成员（过期时刻 = `now_ms + ttl`），不清未到期的其他成员；
    /// 键已到期时等于新建集合。键 TTL 跟到最新成员，返回登记后的集合大小。
    pub(super) fn reregister_at(
        &self,
        ip: IpAddr,
        token: &IpCounterToken,
        ttl: Duration,
        now_ms: u64,
    ) -> u32 {
        let deadline = now_ms.saturating_add(millis(ttl));
        let mut entries = self.0.entries.lock();
        let entry = entries.entry(ip).or_default();
        if entry.expires_at_ms.is_some_and(|at| at <= now_ms) {
            entry.members.clear();
            entry.expires_at_ms = None;
        }
        entry.members.insert(*token, deadline);
        entry.expires_at_ms = Some(match entry.expires_at_ms {
            Some(at) => at.max(deadline),
            None => deadline,
        });
        entry.count()
    }

    /// 故障注入：下一次进入在记账之后返回超时。
    pub(super) fn arm_timeout_after_apply(&self) {
        self.0.timeout_after_apply.store(true, Ordering::SeqCst);
    }

    /// 故障注入：该 IP 的成员已被回收（键到期，或被其他副本的进入按过期时刻清掉）。
    ///
    /// paused 时钟下续期总是准点，无法复现「一次续期晚于成员过期时刻」，由用例直接回收。
    pub(super) fn evict(&self, ip: IpAddr) {
        self.0.entries.lock().remove(&ip);
    }

    /// 观测：续期脚本的调用次数。
    pub(super) fn renew_calls(&self) -> u32 {
        self.0.renew_calls.load(Ordering::SeqCst)
    }

    /// 观测：重新登记脚本的调用次数。
    pub(super) fn reregister_calls(&self) -> u32 {
        self.0.reregister_calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl SharedIpCounter for UnauthLedger {
    async fn increment(
        &self,
        ip: IpAddr,
        ttl: Duration,
        token: &IpCounterToken,
    ) -> Result<u32, CounterEnterError> {
        let count = self.enter_at(ip, ttl, token, self.now_ms());
        if self.0.timeout_after_apply.swap(false, Ordering::SeqCst) {
            return Err(CounterEnterError::Timeout);
        }
        Ok(count)
    }

    async fn renew(&self, ip: IpAddr, ttl: Duration, token: &IpCounterToken) -> Result<bool, ()> {
        self.0.renew_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.renew_at(ip, token, ttl, self.now_ms()))
    }

    async fn decrement(&self, ip: IpAddr, token: &IpCounterToken) -> Result<(), ()> {
        self.release_at(ip, token, self.now_ms());
        Ok(())
    }

    async fn reregister(
        &self,
        ip: IpAddr,
        ttl: Duration,
        token: &IpCounterToken,
    ) -> Result<u32, ()> {
        self.0.reregister_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.reregister_at(ip, token, ttl, self.now_ms()))
    }
}

fn config(limit: u32) -> UnauthConfig {
    UnauthConfig {
        per_ip_limit: limit,
        ip_counter_ttl: Duration::from_secs(30),
    }
}

fn test_ip() -> IpAddr {
    "10.0.0.7".parse().expect("ip literal")
}

fn allowed(outcome: UnauthOutcome) -> UnauthGuard {
    match outcome {
        UnauthOutcome::Allowed(guard) => guard,
        UnauthOutcome::Rejected { .. } => panic!("acquire under the limit must be allowed"),
    }
}

/// guard Drop 的共享侧释放是 spawn 出来的：让出若干次确保它跑完。
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// 进入 N 次、释放 1 次后共享计数为 N-1（真实 enter/release 序列，不是脚本字面量）。
#[tokio::test]
async fn enter_n_times_release_once_leaves_n_minus_one() {
    let ledger = UnauthLedger::default();
    let limiter = UnauthConnectionLimiter::new(&config(8), Arc::new(ledger.clone()));
    let ip = test_ip();

    let mut guards = Vec::new();
    for _ in 0..3 {
        guards.push(allowed(limiter.acquire_async(ip).await));
    }
    assert_eq!(ledger.count(ip), 3, "three enters must count three occupancies");

    drop(guards.pop());
    settle().await;
    assert_eq!(
        ledger.count(ip),
        2,
        "one release must subtract exactly one occupancy"
    );
}

/// 计数为 0 时释放不产生负值：键缺失/已过期时释放脚本是 no-op。
#[tokio::test(start_paused = true)]
async fn release_at_zero_never_goes_negative() {
    let ledger = UnauthLedger::default();
    let ip = test_ip();
    let token = IpCounterToken::new();

    // 键从未建立：释放是 no-op，不会建出计数。
    assert!(ledger.decrement(ip, &token).await.is_ok());
    assert_eq!(ledger.count(ip), 0);

    // 进入一次后过期，再由旧持有者释放：计数仍是 0，不会回绕成极大值。
    assert_eq!(
        ledger
            .increment(ip, Duration::from_secs(30), &token)
            .await
            .expect("enter"),
        1
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(ledger.decrement(ip, &token).await.is_ok());
    assert_eq!(ledger.count(ip), 0, "a release must never produce a negative count");
}

/// 键 TTL 覆盖键内最新成员的过期时刻：后续进入把键续到自己的到期时刻，
/// 但每个成员的寿命只由自己的过期时刻决定。
#[tokio::test(start_paused = true)]
async fn key_ttl_covers_the_newest_member() {
    let ledger = UnauthLedger::default();
    let ip = test_ip();
    let ttl = Duration::from_secs(30);

    ledger
        .increment(ip, ttl, &IpCounterToken::new())
        .await
        .expect("enter");
    assert_eq!(ledger.ttl_left(ip), Some(ttl));

    // 走到 TTL 的一半再进入一次：键续到这个成员的到期时刻（还剩整 30s），
    // 前一个成员仍按自己的到期时刻（还剩 15s）过期。
    tokio::time::advance(Duration::from_secs(15)).await;
    ledger
        .increment(ip, ttl, &IpCounterToken::new())
        .await
        .expect("enter");
    assert_eq!(
        ledger.ttl_left(ip),
        Some(ttl),
        "the key must not expire before the newest member"
    );
    assert_eq!(ledger.count(ip), 2);
}

/// 键过期后新持有者重建：旧持有者的释放不得删掉新持有者的计数。
#[tokio::test(start_paused = true)]
async fn expired_key_does_not_let_an_old_holder_remove_a_new_holder() {
    let ledger = UnauthLedger::default();
    let ip = test_ip();
    let old = IpCounterToken::new();
    let new = IpCounterToken::new();

    assert_eq!(
        ledger
            .increment(ip, Duration::from_secs(30), &old)
            .await
            .expect("enter"),
        1
    );
    // 旧成员在自己的过期时刻过后不再计入（键一并到期回收），新持有者重新建立集合。
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(ledger.count(ip), 0);
    assert_eq!(
        ledger
            .increment(ip, Duration::from_secs(30), &new)
            .await
            .expect("enter"),
        1
    );

    // 旧持有者释放：只删自己的成员（已不在），新持有者的计数必须保留。
    assert!(ledger.decrement(ip, &old).await.is_ok());
    assert_eq!(
        ledger.count(ip),
        1,
        "an old holder must not delete the new holder's occupancy"
    );
}

/// 进入超时后按本次持有者标识补偿：只扣自己那一个占用，不碰同 IP 其他持有者。
#[tokio::test]
async fn timeout_compensation_removes_only_the_timed_out_holder() {
    let ledger = UnauthLedger::default();
    let limiter = UnauthConnectionLimiter::new(&config(8), Arc::new(ledger.clone()));
    let ip = test_ip();

    let held = allowed(limiter.acquire_async(ip).await);
    assert_eq!(ledger.count(ip), 1);

    // 下一次进入：脚本已记上成员，但客户端只看到超时（等价于 Redis 命令超时）。
    ledger.arm_timeout_after_apply();
    let fallback = allowed(limiter.acquire_async(ip).await);
    settle().await;
    assert_eq!(
        ledger.count(ip),
        1,
        "the timed-out enter must be compensated with its own token only"
    );

    drop(held);
    settle().await;
    assert_eq!(ledger.count(ip), 0);
    drop(fallback);
}
