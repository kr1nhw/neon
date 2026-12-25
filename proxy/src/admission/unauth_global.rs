//! 进程级未认证并发上限：单进程内「已 accept、尚未完成认证」的连接总数上限。
//!
//! 与按来源 IP 的未认证上限是两个互不替代的维度。按 IP 的上限按来源桶各自判定，攻击者换 IP
//! 就能让每个桶都停在阈值以下，连接总数仍然把进程自身的任务、内存与 FD 打满；本上限只用进程内
//! 原子计数判定，不读 Redis、不按来源分桶，判定成本与攻击者使用的 IP 数量无关。
//!
//! 执行点在 accept 之后、spawn 任务与 TLS 计算之前：取不到额度就直接关闭 socket，不分配任务、
//! 不读协议头，与 lakeon 的同名上限口径一致。额度由 [`UnauthGlobalGuard`] 的 Drop 归还，归属
//! 「未认证占位」的生命周期——认证成功或失败、或握手阶段结束即归还，已认证会话不占额度；
//! 拒绝、超时、取消等提前返回路径同样由 Drop 兜住，不在业务分支里手工归还。
//!
//! 计数口径是并发占用：`in_use` 只由取额度增加、由 guard Drop 减少，进程重启即清零——它保护的
//! 是进程自身的内存与任务数，不需要跨副本聚合。因此运维停机开关不绕过本上限：停机开关的语义是
//! 放通「按来源/按库」的判定，而把进程自身的保护也放通，等于让洪泛直接把进程打崩。

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// `--admission-unauth-global-limit` 的默认值：单进程未认证连接总数的上限。
///
/// 1024 与 lakeon 的同名上限同量级：正常业务的未认证窗口只有一次握手往返，水位远低于它；
/// 而洪泛时它是进程自我保护的最后一层。区间见 `binary::admission_args`。
pub(crate) const DEFAULT_UNAUTH_GLOBAL_LIMIT: u32 = 1024;

/// 取额度失败的判定结果：达限时的阈值与真实占用水位。
///
/// 拒绝恰好发生在占用水位已达 `limit` 时，结构化事件与拒绝计数要填这两个真值，不用常量占位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnauthGlobalReject {
    limit: u32,
    in_use: u32,
}

impl UnauthGlobalReject {
    pub(crate) fn new(limit: u32, in_use: u32) -> Self {
        Self { limit, in_use }
    }

    /// 该维度的阈值（结构化事件的 `limit` 字段）。
    pub(crate) fn limit(self) -> u32 {
        self.limit
    }

    /// 拒绝时的占用水位（结构化事件的 `in_use` 字段）。
    pub(crate) fn in_use(self) -> u32 {
        self.in_use
    }
}

/// 进程级未认证并发计数：进程内原子量，不跨副本聚合。
pub(crate) struct UnauthGlobalLimiter {
    /// 阈值只在进程启动时装配（进程参数），运行期不变。
    limit: u32,
    /// 当前占用水位；与 guard 共享，guard Drop 时归还。
    in_use: Arc<AtomicU32>,
}

impl UnauthGlobalLimiter {
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            limit,
            in_use: Arc::new(AtomicU32::new(0)),
        }
    }

    /// 当前生效的阈值（拒绝事件与运维查询用）。
    pub(crate) fn limit(&self) -> u32 {
        self.limit
    }

    /// 当前占用水位。
    pub(crate) fn in_use(&self) -> u32 {
        self.in_use.load(Ordering::Relaxed)
    }

    /// 取一个进程级未认证额度：达限立即拒绝，不等待、不排队、不重试。
    ///
    /// 用 CAS 而不是「先 fetch_add 再回滚」：达限时水位不会被短暂顶到 `limit + 1`，
    /// gauge 与拒绝事件的 `in_use` 都不会出现越限的假象。归还由 [`UnauthGlobalGuard`] 的 Drop
    /// 负责，异常/超时/取消路径与正常路径是同一份归还。
    pub(crate) fn try_acquire(&self) -> Result<UnauthGlobalGuard, UnauthGlobalReject> {
        let mut current = self.in_use.load(Ordering::Relaxed);
        loop {
            if current >= self.limit {
                return Err(UnauthGlobalReject::new(self.limit, current));
            }
            match self.in_use.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    crate::metrics::unauth_global_in_use_inc();
                    return Ok(UnauthGlobalGuard {
                        in_use: Arc::clone(&self.in_use),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

/// 进程级未认证额度的占用：Drop 归还并发额度并回落 gauge。
///
/// 持有者的生命周期与「未认证占位」一致：连接认证完成（成功或失败）、握手阶段结束、连接被
/// 拒绝或取消，都由持有处离开作用域时归还；已认证会话不再持有本 guard。
#[derive(Debug)]
pub(crate) struct UnauthGlobalGuard {
    in_use: Arc<AtomicU32>,
}

impl Drop for UnauthGlobalGuard {
    fn drop(&mut self) {
        self.in_use.fetch_sub(1, Ordering::AcqRel);
        crate::metrics::unauth_global_in_use_dec();
    }
}

/// 进程级未认证指标的用例串行锁。
///
/// gauge 与拒绝计数都是进程级单例：同一测试二进制里凡会取/归还额度或触发拒绝的用例都先取这把锁，
/// 读写它的断言才只可能由被测代码满足。用 tokio 的异步锁：用例会在持锁期间 await，标准库的锁
/// 不允许跨 await 持有。
#[cfg(test)]
pub(crate) async fn unauth_global_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

#[cfg(test)]
mod tests {
    use super::{unauth_global_test_lock, UnauthGlobalLimiter, DEFAULT_UNAUTH_GLOBAL_LIMIT};

    fn limiter(limit: u32) -> UnauthGlobalLimiter {
        UnauthGlobalLimiter::new(limit)
    }

    /// 默认值与 lakeon 的口径一致：单进程 1024 个并发未认证连接。
    #[test]
    fn default_limit_matches_the_process_wide_contract() {
        assert_eq!(DEFAULT_UNAUTH_GLOBAL_LIMIT, 1024);
    }

    /// 上限内并发全部放行：每个额度都真的占住一个并发位置。
    #[tokio::test]
    async fn allows_up_to_limit_and_counts_every_holder() {
        let _serial = unauth_global_test_lock().await;
        let limiter = limiter(3);
        let held: Vec<_> = (0..3)
            .map(|_| {
                limiter
                    .try_acquire()
                    .expect("a connection under the limit must be admitted")
            })
            .collect();
        assert_eq!(
            limiter.in_use(),
            3,
            "every admitted connection must hold its own slot"
        );
        drop(held);
        assert_eq!(
            limiter.in_use(),
            0,
            "dropping all holders must return every slot"
        );
    }

    /// 超过上限的部分立即拒绝：不等待、不排队，且带阈值与真实占用水位。
    #[tokio::test]
    async fn rejects_over_the_limit_with_the_real_water_level() {
        let _serial = unauth_global_test_lock().await;
        let limiter = limiter(2);
        let _first = limiter.try_acquire().expect("first slot");
        let _second = limiter.try_acquire().expect("second slot");
        let reject = limiter
            .try_acquire()
            .expect_err("a connection over the limit must be rejected immediately");
        assert_eq!(reject.limit(), 2, "the rejection must carry the limit");
        assert_eq!(
            reject.in_use(),
            2,
            "the rejection must carry the real water level, not a constant"
        );
        assert_eq!(
            limiter.in_use(),
            2,
            "a rejected attempt must not advance the water level"
        );
    }

    /// 释放后额度回归：归还几个就能再进几个，且不会超发。
    #[tokio::test]
    async fn released_quota_is_reusable() {
        let _serial = unauth_global_test_lock().await;
        let limiter = limiter(3);
        let mut held: Vec<_> = (0..3)
            .map(|_| limiter.try_acquire().expect("under the limit"))
            .collect();
        assert!(
            limiter.try_acquire().is_err(),
            "the limit must be reached before the release"
        );
        held.pop();
        let _again = limiter
            .try_acquire()
            .expect("the released slot must be reusable");
        assert_eq!(limiter.in_use(), 3);
        assert!(
            limiter.try_acquire().is_err(),
            "a released slot must not be handed out twice"
        );
    }

    /// 已认证会话不占额度：认证一结束（guard 被 Drop）占用即回落，新的未认证连接立刻可用。
    #[tokio::test]
    async fn completed_sessions_do_not_keep_the_quota() {
        let _serial = unauth_global_test_lock().await;
        let limiter = limiter(1);
        {
            let _unauth = limiter.try_acquire().expect("the only slot");
            assert_eq!(limiter.in_use(), 1);
            assert!(
                limiter.try_acquire().is_err(),
                "the slot is held while the connection is unauthenticated"
            );
        }
        assert_eq!(
            limiter.in_use(),
            0,
            "authentication completion must return the quota of an established session"
        );
        let _next = limiter
            .try_acquire()
            .expect("the next unauthenticated connection must pass");
    }

    /// 提前返回（`?`/`return`）与取消路径都由 Drop 归还，不在业务分支里手工记账。
    #[tokio::test]
    async fn early_return_paths_release_the_quota() {
        let _serial = unauth_global_test_lock().await;

        fn handshake_fails(limiter: &UnauthGlobalLimiter) -> Result<(), &'static str> {
            let _unauth = limiter.try_acquire().map_err(|_| "global limit reached")?;
            Err("handshake failed")
        }

        let limiter = limiter(1);
        assert_eq!(handshake_fails(&limiter), Err("handshake failed"));
        assert_eq!(
            limiter.in_use(),
            0,
            "an error path must return the quota too, otherwise the limit leaks"
        );
        assert!(
            limiter.try_acquire().is_ok(),
            "the quota of the failed connection must be reusable"
        );
    }
}
