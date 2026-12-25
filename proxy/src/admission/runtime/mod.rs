//! 准入运行时：把三层准入限制的组件装配成一个可注入 `ProxyConfig` 的单元。
//!
//! 职责边界：
//! - 未认证并发上限与认证失败预算的**判定与埋点**在这里收口（`pglb::handle_connection` / `proxy::handle_client` 只调用这里）；
//! - 共享 Redis 可用时未认证并发上限与认证失败预算走共享计数，不可用/未配置时退回本地账本（fail-closed，
//!   不放通），对应设计中的 L2 行为；握手预算由 `handshake_budget` 提供。
//!
//! 文件划分：
//! - `redis`：共享 Redis 接线（未认证并发上限与认证失败预算的计数与 Redis 失败比观测）；
//! - `background`：后台任务（认证水位刷新、1s 观测循环）；
//! - `tests`：单测，驱动的是生产同一批函数。

mod background;
mod redis;

#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use self::background::StopKeyReader;
use super::console_counter::ConsoleFailureCounter;
use super::kill_switch::KillSwitch;
use super::runtime_snapshot::{RuntimeSnapshotReader, RuntimeTunables};
use super::shared_redis::SharedRedis;
use super::short_circuit::ShortCircuit;
use super::unauth_global::{UnauthGlobalGuard, UnauthGlobalLimiter};
use super::{AdmissionConfig, AuthGuardConfig, RejectReason, UnauthReject};
use crate::auth::failure_guard::{AuthBudget, AuthFailureGuard, BudgetHit, FailureWatermarks};
use crate::context::RequestContext;
use crate::control_plane::messages::AuthGuardPolicy;
use crate::metrics::{AdmissionRejectReason, AdmissionResult, Metrics};
use crate::proxy::handshake_guard::HandshakeBudget;
use crate::rate_limiter::unauth_limiter::{
    SharedIpCounter, UnauthConnectionLimiter, UnauthGuard, UnauthOutcome,
};

/// 准入运行时；`Arc<AdmissionRuntime>` 挂在 `ProxyConfig` 上被建连链路共享。
pub(crate) struct AdmissionRuntime {
    config: AdmissionConfig,
    unauth: UnauthConnectionLimiter,
    /// 进程级未认证并发上限：accept 之后、spawn 之前取额度，只在本进程内计数。
    unauth_global: UnauthGlobalLimiter,
    auth_guard: AuthFailureGuard,
    /// console-redirect 入口的认证失败计数（独立来源 IP 维，与口令失败维分开判定）。
    console_auth: ConsoleFailureCounter,
    /// 共享 Redis（第二个独立客户端）：None = 本地账本 fail-closed 模式。
    redis: Option<Arc<SharedRedis>>,
    /// 未认证并发上限与认证失败预算的停机开关（1s 循环从共享 Redis 刷新；本地账本模式恒为关闭）。
    kill_switch: Arc<KillSwitch>,
    /// 停机开关的读取端口：None = 未接共享 Redis，1s 循环不读键（开关恒为关闭）。
    stop_reader: Option<Arc<dyn StopKeyReader>>,
    /// 闸门 1/2 运行参数与 console 阈值的热调生效值（进程参数兜底，Redis 快照覆盖）。
    tunables: Arc<RuntimeTunables>,
    /// 分闸门短路开关（闸门 1 放行 / 闸门 2 预算放大；由同一份快照刷新）。
    short_circuit: Arc<ShortCircuit>,
    /// 运行参数快照的读取端口：None = 未接共享 Redis，参数恒为进程值。
    runtime_reader: Option<Arc<dyn RuntimeSnapshotReader>>,
    /// 拒绝记账次数（用例断言「同一拒绝只记一次」；生产看拒绝计数）。
    rejections_recorded: AtomicU64,
    /// 握手预算拒绝次数（Auth/Startup 阶段；用例断言映射到 handshake_budget）。
    handshake_budget_rejections: AtomicU64,
    /// 连接配额（认证后活跃会话配额）门面：租约、共享队列、唤醒令牌与 epoch 屏障。
    conn_quota: Arc<crate::admission::conn_quota::ConnQuota>,
}

impl AdmissionRuntime {
    /// 生产装配：`shared_counter` 非空时未认证并发上限走共享 Redis 计数。
    pub(crate) fn new(
        config: AdmissionConfig,
        shared_counter: Option<Arc<dyn SharedIpCounter>>,
    ) -> Self {
        let watermarks = FailureWatermarks::new(std::time::Duration::from_secs(60));
        // 运行参数热调：生效值以进程参数兜底，1s 循环从 Redis 快照覆盖。
        let tunables = RuntimeTunables::new(&config);
        // console 入口的独立来源 IP 维与口令失败维共用同一张水位表（同一 60s 固定窗口语义），
        // 只换键、换阈值。阈值接热调句柄，改快照即改判定阈值。
        let mut console_auth = ConsoleFailureCounter::new(
            watermarks.clone(),
            config.auth_console_per_ip_failures_per_min,
        );
        console_auth.set_limit_handle(tunables.console_limit_handle());
        let mut unauth = match shared_counter {
            Some(counter) => UnauthConnectionLimiter::new(&config.unauth, counter),
            None => UnauthConnectionLimiter::local_only(&config.unauth),
        };
        unauth.set_limit_handle(tunables.per_ip_limit_handle());
        let conn_quota = crate::admission::conn_quota::ConnQuota::new(config.conn_quota);
        Self {
            auth_guard: AuthFailureGuard::new(&config.auth_guard, watermarks),
            console_auth,
            unauth,
            unauth_global: UnauthGlobalLimiter::new(config.unauth_global_limit),
            config,
            redis: None,
            kill_switch: KillSwitch::new(),
            stop_reader: None,
            tunables,
            short_circuit: ShortCircuit::new(),
            runtime_reader: None,
            rejections_recorded: AtomicU64::new(0),
            handshake_budget_rejections: AtomicU64::new(0),
            conn_quota,
        }
    }

    /// 连接配额门面（建连链路在认证成功后调用）。
    pub(crate) fn conn_quota(&self) -> &Arc<crate::admission::conn_quota::ConnQuota> {
        &self.conn_quota
    }

    /// 装配一个接入内存配额状态的运行时（用例驱动生产同一套判定/排队/租约链路）。
    #[cfg(test)]
    pub(crate) fn with_conn_quota_store_for_test(
        &mut self,
        store: Arc<dyn crate::admission::conn_quota::QuotaStore>,
    ) {
        self.conn_quota.attach_store(store);
    }

    /// 停机开关句柄（用例据此注入放通状态；生产由 `background` 直接读字段刷新）。
    #[cfg(test)]
    pub(crate) fn kill_switch(&self) -> Arc<KillSwitch> {
        Arc::clone(&self.kill_switch)
    }

    /// 装配一个只带停机开关读取端口的运行时（用例注入内存句柄，驱动生产 1s 轮询链路）。
    #[cfg(test)]
    pub(crate) fn with_stop_reader_for_test(
        config: AdmissionConfig,
        reader: Arc<dyn StopKeyReader>,
    ) -> Self {
        let mut runtime = Self::new(config, None);
        runtime.stop_reader = Some(reader);
        runtime
    }

    /// 装配一个只带运行参数快照读取端口的运行时（用例注入内存句柄，驱动生产 1s 轮询链路）。
    #[cfg(test)]
    pub(crate) fn with_runtime_reader_for_test(
        config: AdmissionConfig,
        reader: Arc<dyn RuntimeSnapshotReader>,
    ) -> Self {
        let mut runtime = Self::new(config, None);
        runtime.runtime_reader = Some(reader);
        runtime
    }

    /// 直接落一次快照（用例驱动生产同一份解析/生效函数，不经 Redis 读取）。
    #[cfg(test)]
    pub(crate) fn apply_runtime_snapshot_for_test(&self, raw: Option<&str>) {
        super::runtime_snapshot::apply_snapshot(&self.tunables, &self.short_circuit, raw);
    }

    /// 直接落一次快照读取失败（用例驱动生产同一份滞回/回落函数，不经 Redis 读取）。
    #[cfg(test)]
    pub(crate) fn apply_runtime_read_failure_for_test(&self) {
        super::runtime_snapshot::apply_read_failure(&self.tunables, &self.short_circuit);
    }

    /// console 入口来源 IP 阈值的当前生效值（用例断言热调后的判定阈值）。
    #[cfg(test)]
    pub(crate) fn console_limit_for_test(&self) -> u32 {
        self.tunables.console_per_ip_failures_per_min()
    }

    /// 未认证并发上限与认证失败预算当前是否处于运维放通状态（热路径只读原子标志）。
    pub(crate) fn gates_bypassed(&self) -> bool {
        self.kill_switch.is_stopped()
    }

    /// 准入阶段 3 按 project_id 判定：全局键优先，缺失时才看该库的键。
    pub(crate) fn stages_bypassed_for(&self, scope: &str) -> bool {
        self.kill_switch.is_stopped_for(scope)
    }

    /// 进程配置（用例断言装配结果；生产读具体访问器，不整体暴露配置）。
    #[cfg(test)]
    pub(crate) fn config(&self) -> &AdmissionConfig {
        &self.config
    }

    /// 进程配置的 auth_guard 参数（策略段缺失/未做策略判定时的兜底真源）。
    pub(crate) fn auth_guard_config(&self) -> AuthGuardConfig {
        self.config.auth_guard
    }

    /// 未认证并发上限（进程参数 `--admission-unauth-per-ip-limit` 兜底，运行参数快照可热调）。
    ///
    /// 拒绝事件/日志取这里的真实值，不再让调用方直读 `config.unauth`。
    pub(crate) fn unauth_limit(&self) -> u32 {
        self.tunables.per_ip_limit()
    }

    /// 进程级未认证并发上限的生效阈值（用例断言装配结果与拒绝事件的 `limit`）。
    #[cfg(test)]
    pub(crate) fn unauth_global_limit_for_test(&self) -> u32 {
        self.unauth_global.limit()
    }

    /// 进程级未认证占用的当前水位（用例断言额度真的被占用与归还）。
    #[cfg(test)]
    pub(crate) fn unauth_global_in_use_for_test(&self) -> u32 {
        self.unauth_global.in_use()
    }

    /// 握手预算：阶段超时与报文上限取热调生效值（进程参数兜底）；
    /// 闸门 2 短路置位时三段超时放大 ×10、封顶 60s（S1：放大但不放通，报文上限不变）。
    pub(crate) fn handshake_budget(&self) -> HandshakeBudget {
        let budget = self.tunables.handshake_budget();
        if self.short_circuit.scope2_enabled() {
            super::short_circuit::amplify_budget(budget)
        } else {
            budget
        }
    }

    /// 外层握手总超时：闸门 2 短路置位时与阶段预算同口径放大（×10、封顶 60s）；
    /// 未放大时取 `max(base, 生效三段预算之和 + 1s 余量)` 并设 90s 硬上限，保证运行参数热调
    /// 放大的阶段预算不会被静态进程总超时提前截断。
    pub(crate) fn handshake_total_timeout(&self, base: Duration) -> Duration {
        if self.short_circuit.scope2_enabled() {
            return super::short_circuit::amplify_duration(base);
        }
        let budget = self.tunables.handshake_budget();
        let phases = budget
            .tls_timeout
            .saturating_add(budget.startup_timeout)
            .saturating_add(budget.auth_timeout);
        let derived = phases
            .saturating_add(Duration::from_secs(1))
            .min(Duration::from_secs(90));
        base.max(derived)
    }

    /// 未认证并发上限：未认证连接按来源 IP 计数。
    ///
    /// 达限直接拒绝且不再打 Redis（本地账本前置判定）；允许时返回 guard，随会话 Drop 归还本地槽位。
    ///
    /// 拒绝结果带判定时的真实并发水位（[`UnauthReject`]），调用方据此填结构化事件的
    /// `active`/`limit`；拒绝计数与准入结果计数的 `rejected` 在这里记一次，`granted` 不在这里记
    /// （一次准入只落一个最终结果，见 [`Self::record_admission_granted`]）。
    ///
    /// 运维停机开关（[`Self::gates_bypassed`]）或闸门 1 短路置位时直接放通：仍占本地槽位、仍归还，
    /// 但不判上限、不打 Redis、不记拒绝。
    pub(crate) async fn admit_unauth(&self, ip: IpAddr) -> Result<UnauthGuard, UnauthReject> {
        if self.gates_bypassed() || self.short_circuit.scope1_enabled() {
            return match self.unauth.acquire_unbounded(ip) {
                UnauthOutcome::Allowed(guard) => Ok(guard),
                UnauthOutcome::Rejected { active } => {
                    // 放通路径不判上限，理论上不会到这里；保守起见仍按拒绝处理。
                    Err(UnauthReject::new(
                        RejectReason::UnauthLimit,
                        active,
                        self.unauth_limit(),
                    ))
                }
            };
        }
        match self.unauth.acquire_async(ip).await {
            UnauthOutcome::Allowed(guard) => Ok(guard),
            UnauthOutcome::Rejected { active } => {
                let reason = RejectReason::UnauthLimit;
                self.record_rejection(reason, "-");
                Err(UnauthReject::new(reason, active, self.unauth_limit()))
            }
        }
    }

    /// 进程级未认证并发上限：accept 之后、分配任务与 TLS 计算之前的第一道判定。
    ///
    /// 只看进程内原子计数，不读 Redis：这道判定发生在连接进入任何异步任务之前，也不能因为共享
    /// Redis 抖动而失效。取不到额度返回 `None`，调用方直接关闭 socket——不分配任务、不读协议头、
    /// 不做 TLS，对端看到的是立即关闭而不是 PG 错误帧。
    ///
    /// 归还由返回的 guard 负责，生命周期与未认证占位一致（认证成功/失败或握手阶段结束即归还），
    /// 因此已认证会话不占额度。运维停机开关与闸门 1 短路都不作用于此：二者放通的是按来源与按库的
    /// 判定，而本上限保护的是进程自身，一并放通等于让洪泛直接把进程打崩。
    pub(crate) fn try_admit_unauth_global(&self) -> Option<UnauthGlobalGuard> {
        match self.unauth_global.try_acquire() {
            Ok(guard) => {
                tracing::trace!(
                    event = "unauth_global_admit",
                    limit = self.unauth_global.limit(),
                    in_use = self.unauth_global.in_use(),
                    "process-wide unauthenticated slot acquired"
                );
                Some(guard)
            }
            Err(reject) => {
                // 拒绝时打一条结构化 WARN 并计数：这条路径还没有请求上下文、库与角色，进不了
                // `admission_rejected_total`，运维据此区分「进程级拒绝」与「按来源/按库拒绝」。
                crate::metrics::record_unauth_global_rejection();
                tracing::warn!(
                    event = "unauth_global_reject",
                    limit = reject.limit(),
                    in_use = reject.in_use(),
                    "process-wide unauthenticated connection limit reached, closing the accepted socket"
                );
                None
            }
        }
    }

    /// 准入结果计数的 `granted`：三层准入限制全部通过后的唯一记账点。
    ///
    /// 调用方是「认证成功、进入后端建连之前」（TCP 代理与 console-redirect 两个入口）。
    /// 未认证并发上限通过不再单独计 `granted`，否则握手预算与认证失败预算拒绝的连接会同时落 `granted` 与
    /// `rejected` 两个互斥标签，按 `rejected/(granted+rejected)` 算出的拒绝率被系统性压低。
    pub(crate) fn record_admission_granted(&self) {
        Metrics::get()
            .admission
            .admission_requests_total
            .inc(AdmissionResult::Granted);
    }

    /// 认证失败预算的判定（只读水位表，零 Redis）：命中即按本次预算的退避拒绝。
    ///
    /// `policy` 为端点/库确定后控制面下发的 `auth_guard` 段：认证前拿不到（传 `None`，
    /// 按进程预算判定），端点/库确定后可用该段替换进程预算；段缺失时同样退回进程预算。
    /// 下发段先经 [`crate::admission::policy_guard::sanitize`] 收口：越界值（例如 `per_ip = 0`
    /// 会让判定恒为达限）回退进程默认值，倒置的成对字段整对回退。
    /// 维度判定与埋点（`proxy_auth_backoff_total` 与
    /// `admission_rejected_total{reason="auth_failed"}`）与预算数值来源无关。
    ///
    /// 本次生效参数随请求上下文带出（[`RequestContext::set_auth_guard_config`]），失败响应
    /// 退避读同一份，因此端点 A 的收紧参数不会被端点 B 的判定覆盖。
    ///
    /// `scope` 是库实例标识（控制面的 `project_id`）；库确定前传 `-`。**不再使用客户端
    /// StartupMessage 里的库名**：同一库有 `db` / `db--branch` / `ep-<id>` / `db-direct`
    /// 等等价写法，按客户端字符串分桶会让同一库的预算被拆成多份。
    ///
    /// 运维停机开关置位时只把生效参数写进上下文（供失败响应延迟用），不做判定、不记账。
    pub(crate) fn check_auth_budget_with_policy(
        &self,
        ctx: &RequestContext,
        policy: Option<&AuthGuardPolicy>,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        let effective = match policy {
            Some(policy) => crate::admission::policy_guard::sanitize(policy, self.config.auth_guard),
            // 无策略段（认证前，或控制面未下发）：按进程预算判定。
            None => self.config.auth_guard,
        };
        ctx.set_auth_guard_config(effective);
        if self.stages_bypassed_for(scope) {
            return Ok(());
        }
        if policy.is_none() {
            return self.book(self.auth_guard.check(ip, scope, role), scope);
        }
        let budget = AuthBudget::from_config(&effective);
        self.book(self.auth_guard.check_with(&budget, ip, scope, role), scope)
    }

    /// 两次判定的收敛点：命中即落拒绝计数，并只在真的注入退避时累加认证退避次数。
    ///
    /// `scope` 为库实例标识（库确定后由调用方传入），透传给拒绝计数的库级标签。
    ///
    /// 认证节流次数（`auth_guard_throttle_total`，认证失败预算节流次数）已由
    /// [`AuthFailureGuard::check_with`] 按命中维度累加；认证退避次数（`proxy_auth_backoff_total`，
    /// 认证退避次数）只统计「本次真的注入了退避」——失败次数低于 `backoff_threshold` 时
    /// `BudgetHit::backoff()` 为 0，这类命中只算节流、不算退避，两个指标各有独立含义。
    fn book(&self, verdict: Result<(), BudgetHit>, scope: &str) -> Result<(), BudgetHit> {
        match verdict {
            Ok(()) => Ok(()),
            Err(hit) => {
                self.book_backoff(hit);
                self.record_rejection(RejectReason::AuthFailed, scope);
                Err(hit)
            }
        }
    }

    /// 真的注入了退避才累加认证退避次数（零退避的命中只算节流）。
    fn book_backoff(&self, hit: BudgetHit) {
        if !hit.backoff().is_zero() {
            Metrics::get().admission.proxy_auth_backoff_total.inc(
                crate::metrics::AuthFailDimLabel::from_dimension(hit.dimension()),
            );
        }
    }

    /// 认证失败记账（本地水位表立即生效；跨副本共享计数由 1s 刷新回读）。
    ///
    /// 返回记账后的来源 IP 失败计数，供失败响应路径计算渐进退避。
    /// 运维停机开关置位时不记账（放通期不该积累水位，否则恢复瞬间会把预算打到上限）。
    pub(crate) fn record_auth_failure(&self, ip: &str, scope: &str, role: &str) -> u32 {
        if self.stages_bypassed_for(scope) {
            return 0;
        }
        self.auth_guard.record_failure(ip, scope, role)
    }

    /// console-redirect 入口的认证失败判定（认证之前的那次，命中即阻塞）。
    ///
    /// 与口令失败预算同一套编排，**只换来源 IP 维的输入**：IP 维读 console 独立水位与独立阈值
    /// （[`ConsoleFailureCounter`]），角色/库维度仍按本次生效的 `auth_guard` 判定。认证前的
    /// 口令失败 IP 维判定（[`Self::check_auth_budget_with_policy`]）只读口令失败计数，
    /// console 计数进不去。
    pub(crate) fn check_console_auth_budget_with_policy(
        &self,
        ctx: &RequestContext,
        policy: Option<&AuthGuardPolicy>,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        match self.console_auth_budget_hit(ctx, policy, ip, scope, role) {
            Some(hit) => {
                // console 入口的来源 IP 维落 `console_ip`，与口令失败维的 `ip` 分开；
                // 角色/库维沿用维度名。拒绝原因与 TCP 入口同为 `auth_failed`（不新增 reason）。
                if !hit.backoff().is_zero() {
                    Metrics::get().admission.proxy_auth_backoff_total.inc(
                        crate::metrics::AuthFailDimLabel::from_source_dimension(
                            crate::auth::failure_guard::IpFailureSource::Console,
                            hit.dimension(),
                        ),
                    );
                }
                self.record_rejection(RejectReason::AuthFailed, scope);
                Err(hit)
            }
            None => Ok(()),
        }
    }

    /// console 入口确认后的第二次判定：命中只记 deferred 计数，不落拒绝计数。
    ///
    /// 调用点在控制台回执之后（此时 `AuthenticationOk` 已发给客户端），命中不得终止连接：
    /// 用独立计数 `admission_auth_budget_deferred_total` 记账，拒绝效果留给下一条连接。
    /// 返回命中信息供调用方落结构化事件；`None` 表示未命中或停机放通。
    pub(crate) fn defer_console_auth_budget(
        &self,
        ctx: &RequestContext,
        policy: Option<&AuthGuardPolicy>,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Option<BudgetHit> {
        let hit = self.console_auth_budget_hit(ctx, policy, ip, scope, role)?;
        Metrics::get()
            .admission
            .admission_auth_budget_deferred_total
            .inc();
        Some(hit)
    }

    /// console 入口两次判定共用的命中判定：只读水位、不记账。
    ///
    /// 判定前先登记本次引用的 IP：1s 回读只遍历登记过的键，未在本副本记过失败的 IP
    /// 否则读不到其它副本写下的共享 console 计数，跨副本水位在判定路径上失效。
    fn console_auth_budget_hit(
        &self,
        ctx: &RequestContext,
        policy: Option<&AuthGuardPolicy>,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Option<BudgetHit> {
        let effective = match policy {
            Some(policy) => {
                crate::admission::policy_guard::sanitize(policy, self.config.auth_guard)
            }
            None => self.config.auth_guard,
        };
        ctx.set_auth_guard_config(effective);
        if self.stages_bypassed_for(scope) {
            return None;
        }
        let budget = AuthBudget::from_config(&effective);
        self.console_auth.register(ip);
        self.auth_guard
            .check_console_with(&budget, self.console_auth.limit(), ip, scope, role)
            .err()
    }

    /// console-redirect 入口的认证失败记账：只写 console 独立维（本地水位 + 共享键）。
    ///
    /// 返回记账后的 console 维计数，供失败响应路径计算渐进退避。停机开关置位时不记账。
    pub(crate) fn record_console_auth_failure(&self, ip: &str, scope: &str) -> u32 {
        if self.stages_bypassed_for(scope) {
            return 0;
        }
        self.console_auth.record(ip)
    }

    /// 握手预算拒绝（Auth 阶段超时/超长/阶段失败）：落一次拒绝计数。
    ///
    /// `db_id` 为库实例标识（控制面的 `project_id`；库未确定时调用方传 `-`），
    /// 透传给拒绝计数的库级标签。指标上「库未确定」与「库已确定但标识为空」同为 `-`，
    /// 二者的区分在结构化拒绝事件的 `db_scope_known`（见 [`super::reject_event`]）。
    pub(crate) fn record_handshake_budget_rejection(&self, db_id: &str) {
        self.handshake_budget_rejections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_rejection(RejectReason::HandshakeBudget, db_id);
    }

    fn record_rejection(&self, reason: RejectReason, db_id: &str) {
        self.rejections_recorded
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Metrics::get()
            .admission
            .admission_requests_total
            .inc(AdmissionResult::Rejected);
        crate::metrics::record_rejection(AdmissionRejectReason::from_reason(reason), db_id);
    }

    /// 拒绝记账次数（用例断言拒绝计数单次计数；生产看指标）。
    #[cfg(test)]
    pub(crate) fn rejections_recorded_for_test(&self) -> u64 {
        self.rejections_recorded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 握手预算拒绝次数（用例断言）。
    #[cfg(test)]
    pub(crate) fn handshake_budget_rejections_for_test(&self) -> u64 {
        self.handshake_budget_rejections
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// console 入口独立维在某来源 IP 上的当前计数（用例断言两个维度的记账互不污染）。
    #[cfg(test)]
    pub(crate) fn console_failures_for_test(&self, ip: &str) -> u32 {
        self.console_auth.count(ip)
    }

    /// 单测注入 console 共享计数来源：Redis 在单测里不可用，跨副本回读只能用替身驱动。
    #[cfg(test)]
    pub(crate) fn set_console_shared_reader_for_test(
        &mut self,
        reader: Arc<dyn super::console_counter::ConsoleSharedRead>,
    ) {
        self.console_auth.set_shared_reader(reader);
    }

    /// console 入口的 1s 回读（生产后台任务调用的同一函数；用例据此驱动跨副本水位合并）。
    #[cfg(test)]
    pub(crate) async fn refresh_console_from_shared_for_test(&self) {
        self.console_auth.refresh_from_shared().await;
    }

    /// 口令失败维在某来源 IP 上的当前计数（用例断言 console 记账不进口令失败维）。
    #[cfg(test)]
    pub(crate) fn password_ip_failures_for_test(&self, ip: &str) -> u32 {
        self.auth_guard.password_ip_failures_for_test(ip)
    }
}
