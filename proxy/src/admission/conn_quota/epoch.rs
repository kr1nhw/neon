//! epoch 恢复屏障：全局 epoch 只由 1s 刷新循环读写，热路径只读内存。
//!
//! Redis 重启/键被清空后，分副本计数从零重建，跨副本求和会短暂低估真实占用。为了让这段窗口
//! 里的新连接不被放行、老会话又能被识别出来，全局 epoch 承担两个职责：
//!
//! - 进程首次采纳 epoch（进程内尚无 epoch）时直接采纳：Redis 无键则原子安装一个按 Redis
//!   `TIME` 微秒生成的全局唯一新 epoch（`SET NX` 占位），已有键则沿用，不进入恢复屏障。此类
//!   进程此前未参与计数，没有本副本会话会因状态重建被低估；运行中的其他副本持有旧 epoch，
//!   由它们承担屏障；
//! - 已参与计数的进程遇到 epoch 变化，或 Redis 键被清空后重装（`Installed`），进入 60s 恢复屏障：
//!   屏障内连接配额一律拒绝，不做排队；屏障结束后恢复正常判定；
//! - 老会话的心跳把自己的 epoch 与当前 epoch 比较，不一致即撤销（关前端连接）。
//!
//! 本模块只做状态机；Redis 读写经 [`QuotaStore::epoch_check`]，由调用方在 1s 循环里驱动。

use parking_lot::Mutex;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;

use super::config::EPOCH_BARRIER;
use super::store::EpochOutcome;

/// 全局 epoch 的进程内视图（当前 epoch、屏障截止时刻与进入沿日志状态）。
///
/// 状态放在同一把互斥锁里：`adopt` 在一次临界区内同时更新 epoch 与屏障，`view` 一次快照读出
/// 二者，`resolve` 不会看到「新 epoch 已发布但屏障尚未建立」的半状态；刷新经 `refresh_lock`
/// 串行，晚到的旧 `Ok` 不能覆盖或清掉较新的 `Stale`/`Installed` 屏障。
pub(crate) struct EpochState {
    inner: Mutex<EpochInner>,
    refresh_lock: AsyncMutex<()>,
}

#[derive(Default)]
struct EpochInner {
    current: Option<u64>,
    /// 屏障截止时刻：`None` 表示不在屏障内。
    barrier_until: Option<Instant>,
    /// 屏障进入沿只打一次日志：持续期间每秒刷新不重复打。
    barrier_logged: bool,
    /// 已采纳 epoch 后读取失败：在新一次成功读取前阻止新连接，但保留旧 epoch 供既有会话撤销使用。
    unhealthy: bool,
}

impl Default for EpochState {
    fn default() -> Self {
        Self::new()
    }
}

impl EpochState {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(EpochInner::default()),
            refresh_lock: AsyncMutex::new(()),
        }
    }

    /// 当前已采纳的 epoch；`None` 表示还没有读到过。
    pub(crate) fn current(&self) -> Option<u64> {
        self.inner.lock().current
    }

    /// 原子快照：当前 epoch 与 `now` 时刻是否按屏障阻断新连接（恢复屏障期内或 epoch 不可用）。
    ///
    /// `resolve` 用它一次读出两项判定依据，避免分两次加锁读到跨版本组合。已采纳 epoch 后读取
    /// 失败时 `unhealthy` 置位，即使恢复屏障的自然截止时刻已过也必须阻断到下一次成功刷新。
    pub(crate) fn view(&self, now: Instant) -> (Option<u64>, bool) {
        let inner = self.inner.lock();
        (
            inner.current,
            inner.unhealthy || inner.barrier_until.is_some_and(|until| now < until),
        )
    }

    /// 是否处于恢复屏障（`now` 早于屏障截止时刻）。
    #[cfg(test)]
    pub(crate) fn in_barrier(&self, now: Instant) -> bool {
        self.view(now).1
    }

    /// 直接采纳一个 epoch（测试注入与刷新共用）；`barrier` 为真时进入/续期恢复屏障。
    ///
    /// epoch 与屏障在同一临界区发布；`barrier = false` 只在屏障为空或已自然到期时清理截止
    /// 时刻，不会提前解除仍有效的屏障。
    pub(crate) fn adopt(&self, epoch: u64, barrier: bool, now: Instant) {
        let mut inner = self.inner.lock();
        let previous = inner.current;
        inner.current = Some(epoch);
        inner.unhealthy = false;
        if barrier {
            inner.barrier_until = Some(now + EPOCH_BARRIER);
            if !inner.barrier_logged {
                inner.barrier_logged = true;
                tracing::warn!(
                    event = "conn_quota_epoch_barrier",
                    epoch,
                    previous = previous.unwrap_or(0),
                    barrier_ms = EPOCH_BARRIER.as_millis() as u64,
                    "conn quota epoch installed or changed; entering the recovery barrier"
                );
            }
        } else if inner.barrier_until.is_none_or(|until| now >= until) {
            // 屏障自然到期：清掉截止时刻，并在退出沿打一条恢复日志。
            inner.barrier_until = None;
            if inner.barrier_logged {
                inner.barrier_logged = false;
                tracing::info!(
                    event = "conn_quota_epoch_barrier_recovered",
                    epoch,
                    "conn quota epoch stable; leaving the recovery barrier"
                );
            }
        }
    }

    /// 刷新：读一次全局 epoch，按结果采纳并决定是否进入屏障。
    ///
    /// 并发刷新由 `refresh_lock` 串行化：后到者在前一趟完成后重新读取本地期望值再发请求，
    /// 不会用更早的 `expected` 结果覆盖较新状态（例如旧 `Ok` 清掉刚建立的屏障）。
    ///
    /// 本进程从未采纳过 epoch（`current()` 为 `None`）时直接采纳，不进入屏障：首次参与计数的
    /// 副本此前没有会话需要重建，沿用既有键或安装新键都不会造成本副本低估。已采纳过 epoch 的
    /// 进程遇到 `Stale`（值变化）或 `Installed`（键被清空后重装）时进入 60s 恢复屏障。
    ///
    /// 读失败（`epoch_check` 返回 [`EpochOutcome::Unavailable`]）：从未采纳过 epoch 时保持
    /// 「未知」继续按屏障 fail-closed 拒新；已采纳过 epoch 时保留旧 epoch 并置 `unhealthy`，
    /// 让 `resolve` 立即按屏障拒新，直到下一次成功返回 `Ok`/`Stale`/`Installed` 才解除。
    /// 这样 Redis 被清空后首次读取失败的窗口不会把旧 epoch 当作健康状态继续放行。
    ///
    /// 返回值第二项是本次新建立恢复屏障时采纳的 epoch（用于推进已登记库的 epoch 镜像）。
    /// 屏障/恢复采用的是「实际收到结果」的时刻：`Instant::now()` 在持锁且 `epoch_check`
    /// 返回后才采样，排队等锁或慢 Redis 的耗时不会把屏障起点提前到过期前。
    pub(crate) async fn refresh(
        &self,
        store: &dyn super::store::QuotaStore,
    ) -> (bool, Option<u64>) {
        let _guard = self.refresh_lock.lock().await;
        let expected = self.current();
        match store.epoch_check(expected).await {
            EpochOutcome::Ok { epoch } => {
                self.adopt(epoch, false, Instant::now());
                (true, None)
            }
            EpochOutcome::Installed { epoch } | EpochOutcome::Stale { epoch } => {
                // 已参与计数的进程遇到状态重建（键被清空重装或值变化）进入屏障；
                // 首次采纳的进程没有已计数会话，直接采纳。判断依据是串行化后本次请求前的
                // 本地状态，并发首次刷新由 refresh_lock 串行读取，不会被误判为恢复场景。
                let barrier = expected.is_some();
                self.adopt(epoch, barrier, Instant::now());
                (true, barrier.then_some(epoch))
            }
            EpochOutcome::Unavailable => {
                if let Some(epoch) = expected {
                    let mut inner = self.inner.lock();
                    if !inner.unhealthy {
                        inner.unhealthy = true;
                        tracing::warn!(
                            event = "conn_quota_epoch_unhealthy",
                            epoch,
                            "conn quota epoch read failed after adoption; blocking new connections until a successful refresh"
                        );
                    }
                }
                (false, None)
            }
        }
    }

    /// 老会话是否已被撤销：会话 epoch 与当前 epoch 不一致即为撤销。
    ///
    /// 当前 epoch 未知时保守判为撤销（屏障期本就不该有被放行的会话）。
    pub(crate) fn revoked(&self, session_epoch: u64) -> bool {
        self.current() != Some(session_epoch)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn missing_epoch_enters_barrier_and_expires() {
        let state = EpochState::new();
        let now = Instant::now();
        state.adopt(1, true, now);
        assert_eq!(state.current(), Some(1));
        assert!(
            state.in_barrier(now),
            "a freshly installed epoch must bar admission"
        );

        assert!(
            !state.in_barrier(now + EPOCH_BARRIER + Duration::from_millis(1)),
            "the barrier must lift after its window"
        );
    }

    #[test]
    fn revoked_sessions_are_the_ones_with_another_epoch() {
        let state = EpochState::new();
        let now = Instant::now();
        state.adopt(7, true, now);
        assert!(!state.revoked(7));
        assert!(state.revoked(6), "a session from an older epoch is revoked");
        assert!(
            EpochState::new().revoked(1),
            "an unknown epoch conservatively revokes"
        );
    }

    #[test]
    fn stable_epoch_does_not_re_enter_the_barrier() {
        let state = EpochState::new();
        let now = Instant::now();
        state.adopt(3, true, now);
        state.adopt(3, false, now + EPOCH_BARRIER);
        assert!(!state.in_barrier(now + EPOCH_BARRIER));
        assert!(!state.revoked(3));
    }

    #[test]
    fn a_stable_epoch_does_not_clear_an_active_barrier() {
        let state = EpochState::new();
        let now = Instant::now();
        state.adopt(2, true, now);
        state.adopt(2, false, now + Duration::from_secs(30));
        assert!(
            state.in_barrier(now + Duration::from_secs(31)),
            "a stable Ok refresh inside the barrier window must not lift it early"
        );
        assert_eq!(state.view(now + Duration::from_secs(31)).0, Some(2));
        state.adopt(2, false, now + EPOCH_BARRIER + Duration::from_millis(1));
        assert!(!state.in_barrier(now + EPOCH_BARRIER + Duration::from_millis(1)));
    }

    #[test]
    fn view_snapshots_epoch_and_barrier_together() {
        let state = EpochState::new();
        let now = Instant::now();
        assert_eq!(state.view(now), (None, false));
        state.adopt(9, true, now);
        assert_eq!(state.view(now), (Some(9), true));
        assert_eq!(
            state.view(now + EPOCH_BARRIER + Duration::from_millis(1)),
            (Some(9), false)
        );
    }
}
