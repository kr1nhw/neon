//! 抗滥用准入：三层准入限制的编排与拒绝原因。
//!
//! 未认证并发上限在握手前、握手预算在握手与认证阶段、
//! 认证失败预算在认证前执行。前一道拒绝即返回，不进入下一道。
//!
//! 预算来源：握手预算的 TLS/Startup/Auth 三段预算以进程配置（[`PublicAccessConfig`]）为兜底，
//! 可由运行参数快照（`runtime_snapshot`）热调覆盖；
//! 认证失败预算的失败阈值与退避在端点/库确定后可由控制面下发的 `auth_guard` 段覆盖，
//! 进程配置始终是兜底真源（缺段时按进程配置判定）。
//!
//! 子模块：`shared_redis`（未认证并发上限与认证失败预算的共享计数）、`runtime`（判定与埋点收口）、
//! `console_counter`（console 入口认证失败的独立来源 IP 维）、
//! `console_budget`（console 入口确认后的第二次判定：只记账不终止）、
//! `db_label`（拒绝计数库级标签的取值域收敛）、`reject_event`（拒绝事件的库作用域与
//! 握手阶段颗粒度）、`policy_guard`（下发段取值守卫）、
//! `kill_switch`（未认证并发上限与认证失败预算的运维停机开关）、
//! `runtime_snapshot`（闸门 1/2 参数与 console 阈值的 Redis 快照热调）、
//! `snapshot_warn`（快照坏值的告警沿触发去重）、
//! `short_circuit`（分闸门短路：闸门 1 放行、闸门 2 预算放大）。

pub(crate) mod conn_quota;
pub(crate) mod console_budget;
pub(crate) mod console_counter;
pub(crate) mod db_label;
pub(crate) mod kill_switch;
mod kill_switch_scope;
pub(crate) mod policy_guard;
pub(crate) mod reject_event;
pub(crate) mod runtime;
pub(crate) mod runtime_snapshot;
pub(crate) mod shared_redis;
pub(crate) mod short_circuit;
mod snapshot_warn;
pub(crate) mod unauth_global;

use std::time::Duration;

use crate::config::PublicAccessConfig;
use crate::proxy::handshake_guard::HandshakeStage;

/// 拒绝原因：同时用于指标标签与结构化事件，取值与 `reason` 枚举一致。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RejectReason {
    UnauthLimit,
    HandshakeBudget,
    AuthFailed,
    /// 连接配额：活跃会话已达上限且队列不可用/队满。
    ConnQuotaExhausted,
    /// 连接配额：共享队列等待超过 `queue_timeout_ms`。
    ConnQuotaQueueTimeout,
    /// 连接配额：建连令牌桶不足。
    ConnQuotaRateLimited,
    /// 连接配额：唤醒令牌桶不足。
    ConnQuotaWakeLimited,
    /// 连接配额：epoch 恢复屏障或 Redis 不可用（fail-closed 拒新）。
    ConnQuotaBarrier,
}

impl RejectReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::UnauthLimit => "unauth_limit",
            Self::HandshakeBudget => "handshake_budget",
            Self::AuthFailed => "auth_failed",
            Self::ConnQuotaExhausted => "conn_quota_exhausted",
            Self::ConnQuotaQueueTimeout => "conn_quota_queue_timeout",
            Self::ConnQuotaRateLimited => "conn_quota_rate_limited",
            Self::ConnQuotaWakeLimited => "conn_quota_wake_limited",
            Self::ConnQuotaBarrier => "conn_quota_barrier",
        }
    }
}

/// 未认证并发上限的拒绝结果：原因 + 判定时的真实并发水位与阈值。
///
/// 未认证并发上限的拒绝恰好发生在该 IP 的并发占用已达 `limit` 时，`active` 与 `limit` 由 limiter
/// 回填，调用方据此填结构化事件的 `active`/`limit`（与认证失败预算的 `BudgetHit` 同口径），
/// 不再用常量 0 占位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnauthReject {
    reason: RejectReason,
    active: u32,
    limit: u32,
}

impl UnauthReject {
    pub(crate) fn new(reason: RejectReason, active: u32, limit: u32) -> Self {
        Self {
            reason,
            active,
            limit,
        }
    }

    pub(crate) fn reason(self) -> RejectReason {
        self.reason
    }

    /// 拒绝时的并发水位（结构化事件的 `active` 字段）。
    pub(crate) fn active(self) -> u32 {
        self.active
    }

    /// 该维度的阈值（结构化事件的 `limit` 字段）。
    pub(crate) fn limit(self) -> u32 {
        self.limit
    }
}

/// 模块级运行参数（由 [`PublicAccessConfig`] 派生）。
#[derive(Clone, Debug)]
pub(crate) struct AdmissionConfig {
    pub(crate) unauth: UnauthConfig,
    /// 进程级未认证并发上限：单进程「已 accept、未完成认证」的连接总数（见 [`unauth_global`]）。
    ///
    /// 与 [`UnauthConfig::per_ip_limit`] 是两个互不替代的维度，也不进运行参数快照热调：
    /// 它保护的是进程自身的任务与内存，取值随镜像与部署参数一起发布。
    pub(crate) unauth_global_limit: u32,
    pub(crate) handshake: HandshakeConfig,
    pub(crate) auth_guard: AuthGuardConfig,
    /// console-redirect 入口认证失败预算：来源 IP 维的阈值（独立维度，只作用于该入口）。
    pub(crate) auth_console_per_ip_failures_per_min: u32,
    /// 连接配额（认证后活跃会话配额）的进程默认参数。
    pub(crate) conn_quota: crate::admission::conn_quota::ConnQuotaConfig,
}

#[derive(Clone, Debug)]
pub(crate) struct UnauthConfig {
    pub(crate) per_ip_limit: u32,
    pub(crate) ip_counter_ttl: Duration,
}

#[derive(Clone, Debug)]
pub(crate) struct HandshakeConfig {
    pub(crate) tls_timeout: Duration,
    pub(crate) startup_timeout: Duration,
    pub(crate) auth_timeout: Duration,
    pub(crate) max_startup_bytes: usize,
    pub(crate) max_auth_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthGuardConfig {
    pub(crate) per_ip_failures_per_min: u32,
    pub(crate) per_db_user_failures_per_min: u32,
    pub(crate) per_db_failures_per_min: u32,
    pub(crate) backoff_base_ms: u64,
    pub(crate) backoff_max_ms: u64,
    pub(crate) fail_delay_base_ms: u64,
    pub(crate) backoff_threshold: u32,
}

impl From<&PublicAccessConfig> for AdmissionConfig {
    fn from(cfg: &PublicAccessConfig) -> Self {
        Self {
            unauth: UnauthConfig {
                per_ip_limit: cfg.per_ip_limit,
                ip_counter_ttl: cfg.ip_counter_ttl,
            },
            unauth_global_limit: cfg.unauth_global_limit,
            handshake: HandshakeConfig {
                tls_timeout: cfg.handshake_tls_timeout,
                startup_timeout: cfg.handshake_startup_timeout,
                auth_timeout: cfg.handshake_auth_timeout,
                max_startup_bytes: cfg.handshake_max_startup_bytes,
                max_auth_bytes: cfg.handshake_max_auth_bytes,
            },
            auth_guard: AuthGuardConfig {
                per_ip_failures_per_min: cfg.auth_per_ip_failures_per_min,
                per_db_user_failures_per_min: cfg.auth_per_db_user_failures_per_min,
                per_db_failures_per_min: cfg.auth_per_db_failures_per_min,
                backoff_base_ms: cfg.auth_backoff_base_ms,
                backoff_max_ms: cfg.auth_backoff_max_ms,
                fail_delay_base_ms: cfg.auth_fail_delay_base_ms,
                backoff_threshold: cfg.auth_backoff_threshold,
            },
            auth_console_per_ip_failures_per_min: cfg.auth_console_per_ip_failures_per_min,
            conn_quota: cfg.conn_quota,
        }
    }
}

/// 三层准入限制的执行顺序：前一道拒绝即返回，不进入下一道（安全要求第 4 条）。
///
/// 枚举名与结构化事件的 `admission_stage` 取值即阶段标识；连接配额在同一列用 `conn_quota`
/// 表示，不新增变体（见 `conn_quota::events`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionStage {
    /// 未认证并发上限：未认证按 IP 上限（握手前，无需 db_id）
    Unauth,
    /// 握手预算：握手预算（TLS/Startup/Auth）
    Handshake,
    /// 认证失败预算：认证失败预算与退避
    AuthFailBudget,
}

impl AdmissionStage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unauth => "unauth",
            Self::Handshake => "handshake",
            Self::AuthFailBudget => "auth_fail",
        }
    }
}

/// 准入入口：决定认证前 IP 维读哪一份失败计数，并决定结构化事件的 `entry`。
///
/// 两个入口的 IP 维互相独立：TCP 入口只读口令失败计数，console-redirect 入口只读确认失败计数。
/// 混读会让控制台侧的确认超时把口令正确的 TCP 连接拒在认证之前。入口同时用于指标分维：
/// console 入口的来源 IP 维在节流与退避指标落 `dimension="console_ip"`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionEntry {
    /// TCP 代理入口（`proxy::handle_client`）。
    Tcp,
    /// console-redirect 入口（`console_redirect_proxy::handle_client`）。
    Console,
}

impl AdmissionEntry {
    /// 结构化事件的 `entry` 字段取值。
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Console => "console",
        }
    }

    /// 本入口是否真的会触发一次计算唤醒（决定取唤醒令牌时是否扣桶）。
    ///
    /// 唤醒令牌与「真的会触发计算唤醒」一一对应：只有 TCP 入口在建连链路里发起
    /// `wake_compute`；console-redirect 入口由控制台侧唤醒，该入口的 `wake_compute`
    /// （`auth::backend::console_redirect::ConsoleRedirectNodeInfo`）只是把控制台已下发的
    /// 节点信息原样返回。两个变体逐一匹配（不用 `_` 通配），新增入口时编译期就会暴露漏判。
    pub(crate) fn wakes_compute(self) -> bool {
        match self {
            Self::Tcp => true,
            Self::Console => false,
        }
    }
}

/// 结构化准入事件：20 字段白名单，字段顺序稳定。
///
/// 末尾两个字段按需追加：`entry` 是准入入口（`tcp`/`console`），让两入口共用同一
/// `admission_stage`/`reason` 时仍能从事件区分；`startup_role` 只在 console 入口填启动报文里的
/// 自报用户名（确认角色在 `role` 字段），**不参与任何预算键**，仅作审计比对。
///
/// 最后两个字段是拒绝事件的颗粒度补充（见 [`reject_event`]），只进日志、不进指标标签：
/// `db_scope_known` 区分「库未确定」与「库已确定但标识取值为空」，`handshake_stage` 记录
/// 握手预算拒绝所在阶段（`tls`/`startup`/`auth`，非握手预算的拒绝落 `-`）。
///
/// 连接配额拒绝再追加三列：`conn_quota_reason`（内部原因，取值见
/// [`crate::admission::conn_quota::QuotaReject::as_str`]）、`queue_wait_ms`（排队等待毫秒，
/// 未排队落 `-`）、`active_limit`（该库生效的活跃上限）。非连接配额事件三列都落 `-`。
#[derive(Clone, Debug)]
pub(crate) struct AdmissionEvent {
    fields: [(&'static str, String); 20],
}

/// 事件类型（`event` 字段值域）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionEventKind {
    Reject,
    /// console 入口在 `AuthenticationOk` 之后命中认证失败预算：只记账、不终止连接。
    AuthBudgetDeferred,
}

impl AdmissionEventKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::AuthBudgetDeferred => "auth_budget_deferred",
        }
    }
}

impl AdmissionEvent {
    /// 拒绝事件；`role`/`src_ip`/`db_id`/`endpoint` 做长度截断，且不进指标标签。
    ///
    /// `db_id` 空串按 `-` 落（与指标标签同一占位语义），是否是「库未确定」由
    /// [`Self::with_db_scope_known`] 区分。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reject(
        request_id: &str,
        db_id: &str,
        endpoint: &str,
        role: &str,
        src_ip: &str,
        reason: &str,
        active: u32,
        limit: u32,
        flavor: &str,
        degraded: bool,
        entry: AdmissionEntry,
        startup_role: &str,
    ) -> Self {
        Self {
            fields: [
                ("ts", String::new()),
                ("request_id", sanitize(request_id, 64)),
                ("db_id", sanitize(reject_event::event_db_id(db_id), 64)),
                ("endpoint", sanitize(endpoint, 128)),
                ("role", sanitize(role, 63)),
                ("src_ip", sanitize(src_ip, 45)),
                ("admission_stage", String::new()),
                ("reason", sanitize(reason, 32)),
                ("active", active.to_string()),
                ("limit", limit.to_string()),
                ("flavor", sanitize(flavor, 16)),
                ("degraded", degraded.to_string()),
                ("event", AdmissionEventKind::Reject.as_str().to_owned()),
                ("entry", entry.as_str().to_owned()),
                ("startup_role", sanitize(startup_role, 63)),
                ("db_scope_known", reject_event::db_scope_known_field(false).to_owned()),
                ("handshake_stage", "-".to_owned()),
                ("conn_quota_reason", "-".to_owned()),
                ("queue_wait_ms", "-".to_owned()),
                ("active_limit", "-".to_owned()),
            ],
        }
    }

    /// 由请求上下文构造拒绝事件：已知字段填真值，未知字段留 `-`（未认证并发上限尚无 db_id/role）。
    pub(crate) fn from_context(
        ctx: &crate::context::RequestContext,
        reason: RejectReason,
        active: u32,
        limit: u32,
        entry: AdmissionEntry,
    ) -> Self {
        Self::from_context_with(ctx, reason, active, limit, "-", false, "-", entry)
    }

    /// 带库/角色真值的拒绝事件（认证失败预算与 Auth 阶段预算命中）。
    ///
    /// `request_id`/`src_ip` 取请求上下文；`active`/`limit` 取命中维度的真实水位与阈值；
    /// `role` 取本次准入解析出的角色（console 入口为控制台回执确认的角色）；
    /// `db_scope_known` 由调用方按库实例是否已确定传入（库已确定但标识为空时仍为 `true`）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_context_with(
        ctx: &crate::context::RequestContext,
        reason: RejectReason,
        active: u32,
        limit: u32,
        db_id: &str,
        db_scope_known: bool,
        role: &str,
        entry: AdmissionEntry,
    ) -> Self {
        Self::reject(
            &ctx.session_id().to_string(),
            db_id,
            "-",
            role,
            &ctx.peer_addr().to_string(),
            reason.as_str(),
            active,
            limit,
            "-",
            false,
            entry,
            "-",
        )
        .with_db_scope_known(db_scope_known)
    }

    /// console 入口确认后的预算命中事件（`event=auth_budget_deferred`）。
    ///
    /// 该连接已经向客户端发出 `AuthenticationOk`，命中只记账、不终止；`reason` 仍取
    /// `auth_failed`（与拒绝共用 reason 值域，不新增值避免指标双写），入口与事件类型由
    /// `entry`/`event` 区分。`role` 是确认角色，`startup_role` 是启动报文自报用户名。
    pub(crate) fn deferred(
        ctx: &crate::context::RequestContext,
        active: u32,
        limit: u32,
        db_id: &str,
        db_scope_known: bool,
        role: &str,
        startup_role: &str,
    ) -> Self {
        Self::reject(
            &ctx.session_id().to_string(),
            db_id,
            "-",
            role,
            &ctx.peer_addr().to_string(),
            RejectReason::AuthFailed.as_str(),
            active,
            limit,
            "-",
            false,
            AdmissionEntry::Console,
            startup_role,
        )
        .with_db_scope_known(db_scope_known)
        .with_event(AdmissionEventKind::AuthBudgetDeferred)
    }

    /// 改写 `event` 字段（构造拒绝事件后按用途覆盖）。
    fn with_event(mut self, kind: AdmissionEventKind) -> Self {
        self.fields[12].1 = kind.as_str().to_owned();
        self
    }

    /// 改写 `db_scope_known` 字段：库实例标识是否已确定（取值域 `true`/`false`）。
    pub(crate) fn with_db_scope_known(mut self, known: bool) -> Self {
        self.fields[15].1 = reject_event::db_scope_known_field(known).to_owned();
        self
    }

    /// 改写 `handshake_stage` 字段：握手预算拒绝所在阶段（取值域 `tls`/`startup`/`auth`）。
    pub(crate) fn with_handshake_stage(mut self, stage: HandshakeStage) -> Self {
        self.fields[16].1 = stage.as_str().to_owned();
        self
    }

    /// `active` 列落 `-`：本轮判定没有读到真实水位（连接配额的屏障/唤醒拒绝），
    /// 不用上限或 0 冒充读数值。
    pub(crate) fn with_active_unknown(mut self) -> Self {
        self.fields[8].1 = String::from("-");
        self
    }

    /// 追加连接配额三列：`conn_quota_reason`、`queue_wait_ms`、`active_limit`。
    ///
    /// `queue_wait_ms` 为 `None` 表示未进入共享队列（屏障/限速/队满）；`active_limit` 是该库
    /// 本次生效的活跃上限，便于把「拒绝时的水位」与「上限」分列读出。
    pub(crate) fn with_conn_quota(
        mut self,
        reason: &str,
        queue_wait_ms: Option<u64>,
        active_limit: u32,
    ) -> Self {
        self.fields[17].1 = sanitize(reason, 32);
        self.fields[18].1 = queue_wait_ms.map_or_else(|| "-".to_owned(), |ms| ms.to_string());
        self.fields[19].1 = active_limit.to_string();
        self
    }

    /// 20 字段只读视图（`logging.rs` 逐字段落 tracing）。
    pub(crate) fn fields(&self) -> &[(&'static str, String); 20] {
        &self.fields
    }

    /// 按字段名读取字段值（用例断言不依赖字段数组下标）。
    #[cfg(test)]
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.as_str())
    }

    /// 补齐 `admission_stage`/`ts` 并渲染成 `key=value` 单行（供 tracing 事件使用；用例按阶段断言）。
    #[cfg(test)]
    pub(crate) fn render(self, stage: AdmissionStage, ts: &str) -> String {
        self.render_with_layer(stage.as_str(), ts)
    }

    /// 同上，但 `admission_stage` 列取调用方给的取值（连接配额拒绝用 `conn_quota`，不新增阶段变体）。
    pub(crate) fn render_with_layer(mut self, layer_label: &str, ts: &str) -> String {
        self.fields[0].1 = sanitize(ts, 32);
        self.fields[6].1 = sanitize(layer_label, 32);
        self.fields
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// 字段值白名单截断：去控制字符、限制长度（角色名与来源 IP 不进指标标签）。
fn sanitize(value: &str, max_len: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect()
}

#[cfg(test)]
mod tests {

    use std::time::Duration;

    use super::{AdmissionConfig, RejectReason};
    use crate::config::PublicAccessConfig;

    #[test]
    fn reject_reason_maps_to_metric_label() {
        assert_eq!(RejectReason::UnauthLimit.as_str(), "unauth_limit");
        assert_eq!(RejectReason::HandshakeBudget.as_str(), "handshake_budget");
        assert_eq!(RejectReason::AuthFailed.as_str(), "auth_failed");
        assert_eq!(
            RejectReason::ConnQuotaExhausted.as_str(),
            "conn_quota_exhausted"
        );
        assert_eq!(
            RejectReason::ConnQuotaQueueTimeout.as_str(),
            "conn_quota_queue_timeout"
        );
        assert_eq!(
            RejectReason::ConnQuotaRateLimited.as_str(),
            "conn_quota_rate_limited"
        );
        assert_eq!(
            RejectReason::ConnQuotaWakeLimited.as_str(),
            "conn_quota_wake_limited"
        );
        assert_eq!(
            RejectReason::ConnQuotaBarrier.as_str(),
            "conn_quota_barrier"
        );
    }

    #[test]
    fn default_config_locks_contract_numbers() {
        let cfg = AdmissionConfig::from(&PublicAccessConfig::default());
        assert_eq!(cfg.unauth.per_ip_limit, 50);
        assert_eq!(cfg.unauth.ip_counter_ttl, Duration::from_secs(30));
        assert_eq!(cfg.handshake.tls_timeout, Duration::from_secs(10));
        assert_eq!(cfg.handshake.startup_timeout, Duration::from_secs(5));
        assert_eq!(cfg.handshake.auth_timeout, Duration::from_secs(10));
        assert_eq!(cfg.handshake.max_startup_bytes, 10240);
        assert_eq!(cfg.handshake.max_auth_bytes, 10240);
        assert_eq!(cfg.auth_guard.per_ip_failures_per_min, 10);
        assert_eq!(cfg.auth_guard.per_db_user_failures_per_min, 10);
        assert_eq!(cfg.auth_guard.per_db_failures_per_min, 100);
        assert_eq!(cfg.auth_guard.backoff_base_ms, 100);
        assert_eq!(cfg.auth_guard.backoff_max_ms, 5000);
        assert_eq!(
            cfg.auth_console_per_ip_failures_per_min, 30,
            "the console entry keeps its own, much higher source-IP budget"
        );
    }

    /// `admission_stage` 值域是结构化事件契约的一部分，改名或漏映射会让看板与告警失效。
    #[test]
    fn admission_stage_domain_matches_event_contract() {
        use super::AdmissionStage;
        assert_eq!(
            [AdmissionStage::Unauth, AdmissionStage::Handshake, AdmissionStage::AuthFailBudget].map(AdmissionStage::as_str),
            ["unauth", "handshake", "auth_fail"]
        );
    }

    #[test]
    fn admission_event_has_twenty_fields_and_no_secrets() {
        use super::{AdmissionEntry, AdmissionEvent, AdmissionStage};

        let line = AdmissionEvent::reject(
            "req-1",
            "db-42",
            "db-42.example",
            "app_rw",
            "10.0.0.7",
            "auth_failed",
            50,
            50,
            "-",
            false,
            AdmissionEntry::Tcp,
            "startup_user",
        )
        .render(AdmissionStage::AuthFailBudget, "2026-12-09T00:00:00Z");

        assert_eq!(line.split(' ').count(), 20);
        assert!(line.contains("event=reject"));
        assert!(line.contains("admission_stage=auth_fail"));
        assert!(line.contains("reason=auth_failed"));
        assert!(line.contains("entry=tcp"));
        assert!(line.contains("startup_role=startup_user"));
        assert!(line.contains("db_scope_known=false"));
        assert!(line.contains("handshake_stage=-"));
        assert!(line.contains("conn_quota_reason=-"));
        assert!(line.contains("queue_wait_ms=-"));
        assert!(line.contains("active_limit=-"));
        assert!(!line.contains("SCRAM"));
        assert!(!line.contains("SELECT"));
    }

    #[test]
    fn admission_event_truncates_long_fields() {
        use super::{AdmissionEntry, AdmissionEvent, AdmissionStage};

        let long = "x".repeat(300);
        let line = AdmissionEvent::reject(
            "r",
            &long,
            &long,
            &long,
            &long,
            "auth_failed",
            1,
            2,
            "1cu",
            true,
            AdmissionEntry::Console,
            &long,
        )
        .render(AdmissionStage::Unauth, "t");
        assert!(line.len() < 900, "line too long: {}", line.len());
        assert!(!line.contains(&"x".repeat(200)));
    }

    /// 结构化事件的 `event` 值域：拒绝与「只记账不终止」的延后判定各占一个值。
    #[test]
    fn admission_event_kinds_cover_contract_domain() {
        use super::AdmissionEventKind;

        assert_eq!(AdmissionEventKind::Reject.as_str(), "reject");
        assert_eq!(
            AdmissionEventKind::AuthBudgetDeferred.as_str(),
            "auth_budget_deferred",
            "the deferred budget hit is a distinct event so dashboards can tell it from a rejection"
        );
    }

    /// 入口取值域是结构化事件契约的一部分：`entry` 让两入口共用 admission_stage/reason 时仍可区分。
    #[test]
    fn entry_label_domain_matches_event_contract() {
        use super::AdmissionEntry;

        assert_eq!(
            [AdmissionEntry::Tcp, AdmissionEntry::Console].map(AdmissionEntry::as_str),
            ["tcp", "console"]
        );
    }

    /// 未认证并发上限的拒绝事件只有来源 IP 与请求号是真值，db_id/role/endpoint 用 `-` 占位。
    #[test]
    fn reject_event_from_context_fills_known_fields_only() {
        use super::{AdmissionEntry, AdmissionEvent, AdmissionStage};

        let ctx = crate::context::RequestContext::test();
        let event = AdmissionEvent::from_context(
            &ctx,
            RejectReason::UnauthLimit,
            50,
            50,
            AdmissionEntry::Tcp,
        );
        // 字段数（20 列白名单）由 `admission_event_has_twenty_fields_and_no_secrets` 单点锁定，
        // 这里只校验各列取值，避免两处各锁一份计数。
        let fields = event.fields();
        assert_eq!(fields[1].0, "request_id");
        assert_eq!(fields[1].1, ctx.session_id().to_string());
        assert_eq!(fields[2].0, "db_id");
        assert_eq!(fields[2].1, "-");
        assert_eq!(fields[4].0, "role");
        assert_eq!(fields[4].1, "-");
        assert_eq!(fields[5].0, "src_ip");
        assert_eq!(fields[5].1, ctx.peer_addr().to_string());
        assert_eq!(fields[7].1, "unauth_limit");
        assert_eq!(fields[8].1, "50");
        assert_eq!(fields[9].1, "50");
        assert_eq!(fields[13], ("entry", "tcp".to_owned()));
        assert_eq!(fields[14], ("startup_role", "-".to_owned()));
        assert_eq!(
            fields[15],
            ("db_scope_known", "false".to_owned()),
            "the ip dimension runs before the db is known"
        );
        assert_eq!(
            fields[16],
            ("handshake_stage", "-".to_owned()),
            "only handshake-budget rejections carry a stage"
        );

        let line = event.render(AdmissionStage::Unauth, "2026-12-09T00:00:00Z");
        assert!(line.contains("admission_stage=unauth"));
        assert!(line.contains("event=reject"));
    }

    /// 认证失败预算的拒绝事件必须带真实的 db_id/role/active/limit，而不是占位符。
    #[test]
    fn reject_event_from_context_with_real_identity() {
        use super::{AdmissionEntry, AdmissionEvent, AdmissionStage};

        let ctx = crate::context::RequestContext::test();
        let line = AdmissionEvent::from_context_with(
            &ctx,
            RejectReason::AuthFailed,
            21,
            20,
            "db-42",
            true,
            "app_rw",
            AdmissionEntry::Console,
        )
        .render(AdmissionStage::AuthFailBudget, "2026-12-09T00:00:00Z");

        assert!(line.contains("db_id=db-42"), "{line}");
        assert!(line.contains("role=app_rw"), "{line}");
        assert!(line.contains("active=21"), "{line}");
        assert!(line.contains("limit=20"), "{line}");
        assert!(line.contains("admission_stage=auth_fail"), "{line}");
        assert!(line.contains("entry=console"), "{line}");
        assert!(line.contains("event=reject"), "{line}");
        assert!(
            line.contains("db_scope_known=true"),
            "the endpoint-scoped role/db/global dims run after the db is known: {line}"
        );
    }

    /// 确认后的延后判定事件：`role` 是确认角色，`startup_role` 保留启动报文自报值，
    /// `reason` 与拒绝同值（不新增 reason），只由 `event`/`entry` 区分。
    #[test]
    fn deferred_event_keeps_confirmed_and_startup_roles_separate() {
        use super::{AdmissionEntry, AdmissionEvent, AdmissionStage};

        let ctx = crate::context::RequestContext::test();
        let line = AdmissionEvent::deferred(
            &ctx,
            11,
            10,
            "db-42",
            true,
            "confirmed_role",
            "startup_role",
        )
        .render(AdmissionStage::AuthFailBudget, "2026-12-09T00:00:00Z");

        assert!(line.contains("role=confirmed_role"), "{line}");
        assert!(line.contains("startup_role=startup_role"), "{line}");
        assert!(line.contains("reason=auth_failed"), "{line}");
        assert!(
            line.contains(&format!("entry={}", AdmissionEntry::Console.as_str())),
            "{line}"
        );
        assert!(line.contains("event=auth_budget_deferred"), "{line}");
        assert!(line.contains("admission_stage=auth_fail"), "{line}");
        assert!(line.contains("db_scope_known=true"), "{line}");
    }
}

