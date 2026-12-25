//! 连接配额的门面：生效参数合并、启用判定、epoch 屏障、唤醒令牌、排队与租约创建。
//!
//! 调用方只有一处（`proxy::apply_conn_quota`，TCP 与 console-redirect 认证成功之后）：
//! 先 [`ConnQuota::prepare`] 在首个可能启用的请求上预热（同步读一次 epoch 与覆盖键），
//! 再由 [`ConnQuota::resolve`] 决定这条连接是关闭、放通、屏障还是正常判定。合并后
//! `active_limit = 0`、库未解析或运维放通时两条路径都零额外 Redis 往返；控制面
//! `quota.enabled=true` 配合合法下发参数时无需 Redis 键即可正常启用。
//!
//! 1s 刷新循环驱动 [`ConnQuota::refresh`]：全局 epoch、全局/库级覆盖键、存活副本清单。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;

use super::config::{
    CONN_BURST_RANGE, CONN_MAX_QUEUED_RANGE, CONN_QUEUE_TIMEOUT_MS_RANGE, CONN_RATE_RANGE,
    CONN_WAKE_BURST_RANGE, CONN_WAKE_RATE_RANGE, ConnQuotaConfig, EffectiveQuota, LEASE_TTL,
    POLICY_ACTIVE_LIMIT_RANGE, REPLICA_ALIVE_WINDOW, in_range,
};
use super::enablement::Enablement;
use super::epoch::EpochState;
use super::runtime::ConnQuotaRuntime;
use super::store::QuotaStore;
use crate::context::RequestContext;

/// 副本清单的刷新节拍：1s 刷新循环每这么多拍续期并重读一次副本表（`REPLICAS_KEY`）。
///
/// 与 [`REPLICA_ALIVE_WINDOW`] 配套看：副本表 10s 心跳、成员在 30s 存活窗口（3 拍）内有效，
/// 本副本缓存的副本清单因此最多滞后一个刷新周期（10s）。这段时间里跨副本求和只覆盖「本副本 +
/// 上一次看到的副本」，新加入的副本在窗口内不可见——水位只少算不多算，`active_limit` 不会被放大。
///
/// 不改成每拍：副本表本身就是 10s 心跳，读得比心跳更密不会得到更新鲜的成员；每副本每秒多一次
/// Redis 写（以及其余副本 usage 键的读放大），相对 10s 的收敛进度收益不抵成本。
pub(crate) const REPLICA_REFRESH_TICKS: u32 = 10;

/// 一条会话真正生效的连接配额（db_id + epoch + 参数）。
#[derive(Clone, Debug)]
pub(crate) struct Enforced {
    pub(crate) db_id: String,
    pub(crate) epoch: u64,
    pub(crate) quota: EffectiveQuota,
}

/// `resolve` 的三态：不判定 / 运维放通 / 屏障拒绝 / 正常判定。
#[derive(Clone, Debug)]
pub(crate) enum QuotaDecision {
    /// 关闭：库未解析、合并后 `active_limit = 0`，或启用判定为关（控制面 `enabled` 未开且
    /// 无开启覆盖键）。
    Disabled,
    /// 运维放通：不判定、不占租约、不读键。
    Bypassed,
    /// epoch 恢复屏障或 Redis 不可用：拒新，不排队。
    Barrier(Enforced),
    /// 正常判定。
    Enforced(Enforced),
}

/// 连接配额门面（`Arc` 挂在 `AdmissionRuntime` 上被建连链路共享）。
pub(crate) struct ConnQuota {
    config: ConnQuotaConfig,
    pub(super) pod_id: String,
    pub(super) store: RwLock<Option<Arc<dyn QuotaStore>>>,
    epoch: EpochState,
    enablement: Enablement,
    runtime: ConnQuotaRuntime,
    pub(super) replicas: RwLock<Vec<String>>,
    /// 最近一次副本清单读取是否成功；失败时 `resolve` fail-closed，并在下一拍立即重试。
    replicas_ok: AtomicBool,
    pub(super) active_local: AtomicI64,
    pub(super) queued_local: AtomicI64,
    refresh_ticks: AtomicU32,
    prepare_refresh_lock: AsyncMutex<()>,
    last_store_failure: Mutex<Option<Instant>>,
}

impl ConnQuota {
    /// 生产/测试装配：进程默认值来自 `--admission-conn-*`，Redis 与应急覆盖键由调用方接。
    pub(crate) fn new(config: ConnQuotaConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            pod_id: pod_id(),
            store: RwLock::new(None),
            epoch: EpochState::new(),
            enablement: Enablement::new(),
            runtime: ConnQuotaRuntime::new(),
            replicas: RwLock::new(Vec::new()),
            replicas_ok: AtomicBool::new(true),
            active_local: AtomicI64::new(0),
            queued_local: AtomicI64::new(0),
            refresh_ticks: AtomicU32::new(0),
            prepare_refresh_lock: AsyncMutex::new(()),
            last_store_failure: Mutex::new(None),
        })
    }

    /// 接上共享 Redis 的配额状态（生产装配；测试注入内存替身）。
    pub(crate) fn attach_store(&self, store: Arc<dyn QuotaStore>) {
        *self.store.write() = Some(store);
    }

    pub(crate) fn store(&self) -> Option<Arc<dyn QuotaStore>> {
        self.store.read().clone()
    }

    pub(crate) fn pod_id(&self) -> &str {
        &self.pod_id
    }

    /// 进程是否配置了连接配额（只看进程默认，决定唤醒预取是否让位给配额判定）。
    pub(crate) fn configured(&self) -> bool {
        self.config.configured()
    }

    /// 快照是否提供了任何 `conn_*` 覆写（关闭态仍需要刷新以观察快照生效）。
    pub(crate) fn has_runtime_override(&self) -> bool {
        self.runtime.has_override()
    }

    /// 是否还有可能进入判定：进程配置、快照覆写、已登记库（观测到可启用参数），三者之一成立即为真。
    ///
    /// 关闭态的零往返短路（[`Self::refresh`]）与唤醒预取是否让位给配额判定都用它。控制面下发的
    /// `quota` 段按请求携带（`RequestContext` 里暂存），进程级以 `Enablement` 的登记表记录
    /// 「已见过合并后 `active_limit > 0` 的库」（[`Self::prepare`] / [`Self::resolve`] 在
    /// `quota.enabled()` 成立后调用 `observe`），因此本方法只回答「值不值得继续观察」；
    /// 真正是否判定仍由 [`Self::resolve`] 按判定表决定。
    pub(crate) fn may_enforce(&self) -> bool {
        self.configured() || self.has_runtime_override() || !self.enablement.registered().is_empty()
    }

    pub(crate) fn current_epoch(&self) -> Option<u64> {
        self.epoch.current()
    }

    /// 运维放通开关当前是否置位（入口可在预热前直接跳过）。
    pub(crate) fn short_circuit(&self) -> bool {
        self.runtime.short_circuit()
    }

    /// 会话 epoch 是否已被撤销（心跳任务每跳先看进程内 epoch，再看 Redis 心跳结果）。
    pub(crate) fn epoch_revoked(&self, session_epoch: u64) -> bool {
        self.epoch.revoked(session_epoch)
    }

    /// 运行参数快照（成功读取）：`conn_*` 字段覆盖下发值/进程默认。
    pub(crate) fn apply_runtime_snapshot(&self, raw: Option<&str>) {
        self.runtime.apply_snapshot(raw);
    }

    /// 运行参数快照读取失败：沿用既有滞回语义。
    pub(crate) fn apply_runtime_read_failure(&self) {
        self.runtime.apply_read_failure();
    }

    /// 1s 刷新：epoch、全局/库级覆盖键、存活副本清单（副本表每 [`REPLICA_REFRESH_TICKS`] 拍续期一次）。
    ///
    /// 进程未配置、快照无覆写、且还没有登记库（没有请求合并出过 `active_limit > 0`）时直接短路：
    /// 关闭态零 Redis 往返，也不会在 Redis 重启后由 `EPOCH_CHECK_LUA` 安装全局 epoch 键。
    ///
    /// 登记由 [`Self::prepare`] / [`Self::resolve`] 在合并后 `active_limit > 0` 时调用
    /// `Enablement::observe` 完成；控制面只下发数值段、进程参数保持 0 时同样会登记并刷新，
    /// 再按判定表决定是否启用（控制面 `enabled`、库级/全局覆盖键）。
    pub(crate) async fn refresh(&self) {
        let reachable = self.refresh_inner(None).await;
        self.record_store_reachability(reachable);
    }

    /// 刷新主体：`only_db = Some(db_id)` 时覆盖键只读全局键与该库键，限制首个请求的同步等待。
    async fn refresh_inner(&self, only_db: Option<&str>) -> bool {
        if !self.may_enforce() {
            return true;
        }
        // 运维放通期间无条件跳过刷新：不读 epoch、覆盖键与副本清单，后台没有存储副作用；
        // 解除放通后下一次后台刷新或首请求会恢复读取。
        if self.runtime.short_circuit() {
            return true;
        }
        let Some(store) = self.store() else {
            return true;
        };
        let (epoch_ok, barrier_epoch) = self.epoch.refresh(store.as_ref()).await;
        if let Some(epoch) = barrier_epoch {
            // epoch 已变化进入屏障：把已登记库的镜像推进到新 epoch，旧 epoch 的排队轮询/占用
            // 会在脚本内立即看到 epoch_mismatch，不必等其它副本各自的 1s 刷新。
            for db_id in self.enablement.registered() {
                store.set_epoch_mirror(&db_id, epoch, LEASE_TTL).await;
            }
        }
        let keys_ok = match only_db {
            Some(db_id) => self.enablement.refresh_one(store.as_ref(), db_id).await,
            None => self.enablement.refresh(store.as_ref()).await,
        };
        let tick = self.refresh_ticks.fetch_add(1, Ordering::Relaxed);
        let replicas_failed = !self.replicas_ok.load(Ordering::Relaxed);
        if tick % REPLICA_REFRESH_TICKS == 0 || replicas_failed {
            match store.replicas(&self.pod_id, REPLICA_ALIVE_WINDOW).await {
                Ok(pods) => {
                    *self.replicas.write() = pods;
                    self.replicas_ok.store(true, Ordering::Relaxed);
                }
                Err(()) => {
                    // 保留上一份成功清单，但标记不健康；resolve 在恢复前 fail-closed，
                    // 下一次刷新立即重试而不是等下一个 10 拍周期。
                    self.replicas_ok.store(false, Ordering::Relaxed);
                }
            }
        }
        epoch_ok && keys_ok
    }

    fn record_store_reachability(&self, reachable: bool) {
        let mut failure = self.last_store_failure.lock();
        if reachable {
            *failure = None;
        } else {
            *failure = Some(Instant::now());
        }
    }

    fn within_store_failure_window(&self) -> bool {
        self.last_store_failure.lock().is_some_and(|failed_at| {
            Instant::now().duration_since(failed_at) < Duration::from_secs(1)
        })
    }

    /// 首个可能启用的请求上的同步预热：登记库；新登记或 epoch 未知时立即定向刷新一次。
    ///
    /// 必须由调用方在 [`Self::resolve`] 之前 `await`。没有预热时，首个读请求要么在下一拍
    /// 后台刷新前看不到库级/全局覆盖键，要么因 epoch 尚未采纳返回 `Barrier` 误拒新。
    /// 定向刷新只读全局键与当前库键，不随已登记库数量放大；Redis 刚失败过的 1s 窗口内跳过
    /// 同步读取，由 1s 后台刷新重试，避免每个连接都叠加一次存储超时。
    /// 存储未挂载时无 Redis 往返；Redis 不可用时 `refresh` 不改变 epoch 未知状态，`resolve`
    /// 仍按 `Barrier` fail-closed。
    pub(crate) async fn prepare(&self, ctx: &RequestContext) {
        // 运维放通优先于预热：不登记、不读 epoch/keys/replicas，建连不等待存储。
        if self.runtime.short_circuit() {
            return;
        }
        let Some((db_id, _quota, _policy_enabled)) = self.candidate(ctx) else {
            return;
        };
        self.enablement.observe(&db_id);
        if self.enablement.is_loaded(&db_id) && self.epoch.current().is_some() {
            return;
        }
        let _guard = self.prepare_refresh_lock.lock().await;
        // 锁内重查加载状态而不是依赖本地 `newly`：并发首请求若已被前一趟定向刷新加载完成，
        // 这里直接使用其结果；未加载时必须由本趟完成，不能提前返回看到默认的 Missing。
        if self.enablement.is_loaded(&db_id) && self.epoch.current().is_some() {
            return;
        }
        if self.within_store_failure_window() {
            return;
        }
        let reachable = self.refresh_inner(Some(&db_id)).await;
        self.record_store_reachability(reachable);
    }

    /// 生效判定：关闭 → 放通 → 屏障 → 正常，顺序即设计口径。
    pub(crate) fn resolve(&self, ctx: &RequestContext) -> QuotaDecision {
        let Some((db_id, quota, policy_enabled)) = self.candidate(ctx) else {
            return QuotaDecision::Disabled;
        };
        let enabled = self.enablement.effective_enabled(&db_id, policy_enabled);
        // 运维放通优先于登记：放通路径零观察、零存储往返；门禁已开返回 Bypassed，
        // 门禁未开仍按 Disabled 收口，不把关闭误当放通。
        if self.runtime.short_circuit() {
            return if enabled {
                QuotaDecision::Bypassed
            } else {
                QuotaDecision::Disabled
            };
        }
        // 登记在 `active_limit > 0` 且未放通时进行；门禁关闭时仍登记，让后台刷新能读到
        // 之后改为开启的覆盖键（放通期间不登记，解除放通后的刷新/首请求再恢复观察）。
        self.enablement.observe(&db_id);
        if !enabled {
            return QuotaDecision::Disabled;
        }
        let (current, in_barrier) = self.epoch.view(Instant::now());
        let enforced = Enforced {
            db_id,
            epoch: current.unwrap_or(0),
            quota,
        };
        // epoch 还没读到过（进程刚起或存储不可用）同样按屏障处理：fail-closed 拒新，
        // 不用「不知道 epoch」的状态放行连接。
        if current.is_none() || in_barrier {
            return QuotaDecision::Barrier(enforced);
        }
        if !self.replicas_ok.load(Ordering::Relaxed) {
            return QuotaDecision::Barrier(enforced);
        }
        QuotaDecision::Enforced(enforced)
    }

    /// 合并进程默认、下发段与运行快照；只有库实例已解析且 `active_limit > 0` 时返回候选。
    ///
    /// 返回值：库实例 ID、生效参数、控制面 `quota.enabled`（`None` = 老控制面/段解析失败）。
    fn candidate(&self, ctx: &RequestContext) -> Option<(String, EffectiveQuota, Option<bool>)> {
        if !ctx.budget_scope_known() {
            return None;
        }
        let policy = ctx.conn_quota_policy();
        let base = merge_policy(EffectiveQuota::from_process(self.config), policy.as_ref());
        let quota = self.runtime.merge(base);
        if !quota.enabled() {
            return None;
        }
        Some((
            ctx.budget_scope(),
            quota,
            policy.as_ref().and_then(|policy| policy.enabled),
        ))
    }

    #[cfg(test)]
    pub(crate) fn apply_enablement_for_test(&self, global: Option<&str>, per_db: &[(&str, &str)]) {
        self.enablement.apply_global(global);
        for (db, value) in per_db {
            self.enablement.observe(db);
            self.enablement.apply_db(db, Some(value));
            self.enablement.mark_loaded(db);
        }
    }

    #[cfg(test)]
    pub(crate) fn apply_epoch_for_test(&self, epoch: u64, barrier: bool) {
        self.epoch.adopt(epoch, barrier, Instant::now());
    }

    #[cfg(test)]
    pub(crate) fn active_local_for_test(&self) -> u32 {
        self.active_local.load(Ordering::Relaxed).max(0) as u32
    }

    #[cfg(test)]
    pub(crate) fn queued_local_for_test(&self) -> i64 {
        self.queued_local.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn replicas_ok_for_test(&self) -> bool {
        self.replicas_ok.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn short_circuit_for_test(&self) -> bool {
        self.short_circuit()
    }

    /// 本副本缓存的存活副本清单：与 `request()` 填进 `AcquireRequest.replicas` 的是同一份。
    #[cfg(test)]
    pub(crate) fn replicas_for_test(&self) -> Vec<String> {
        self.replicas.read().clone()
    }
}

/// 下发段叠加：逐字段合法才覆盖进程默认（越界回退进程默认）。
fn merge_policy(
    process: EffectiveQuota,
    policy: Option<&crate::control_plane::messages::ConnQuotaPolicy>,
) -> EffectiveQuota {
    let Some(policy) = policy else {
        return process;
    };
    let active_limit = in_range(u64::from(policy.active_limit), POLICY_ACTIVE_LIMIT_RANGE)
        .map_or(process.active_limit, |value| value as u32);
    EffectiveQuota {
        active_limit,
        connection_rate: in_range(u64::from(policy.connection_rate), CONN_RATE_RANGE)
            .map_or(process.connection_rate, |value| value as u32),
        connection_burst: in_range(u64::from(policy.connection_burst), CONN_BURST_RANGE)
            .map_or(process.connection_burst, |value| value as u32),
        max_queued: in_range(u64::from(policy.max_queued), CONN_MAX_QUEUED_RANGE)
            .map_or(process.max_queued, |value| value as u32),
        queue_timeout_ms: in_range(policy.queue_timeout_ms, CONN_QUEUE_TIMEOUT_MS_RANGE)
            .unwrap_or(process.queue_timeout_ms),
        wake_rate: in_range(u64::from(policy.wake_rate), CONN_WAKE_RATE_RANGE)
            .map_or(process.wake_rate, |value| value as u32),
        wake_burst: in_range(u64::from(policy.wake_burst), CONN_WAKE_BURST_RANGE)
            .map_or(process.wake_burst, |value| value as u32),
    }
}

/// 本副本标识：优先 `POD_NAME`/`HOSTNAME`，再退主机名；同一进程内稳定。
fn pod_id() -> String {
    for key in ["POD_NAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(key)
            && !value.trim().is_empty()
        {
            return value;
        }
    }
    hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("pod-{}", std::process::id()))
}
