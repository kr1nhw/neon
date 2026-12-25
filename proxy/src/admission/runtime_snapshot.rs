//! 准入运行参数热调：1s 观测循环读共享 Redis 运行参数快照，覆盖进程启动参数。
//!
//! 快照键 [`ADMISSION_RUNTIME_KEY`]，值为 JSON 对象。进程启动参数是默认值/兜底，快照是覆盖值：
//! 每次刷新按「进程默认 + 快照合法字段」重算生效值；字段缺省取进程参数，越界/类型错回退该项
//! 进程参数并打 WARN（`event = "admission_runtime_snapshot_clamped"`，同一坏值只在状态变化时打
//! 一条）；整体不是 JSON 对象时全部回退进程参数，打 `admission_runtime_snapshot_malformed`。
//! 坏值告警的沿触发见 [`super::snapshot_warn`]。键被收回（`Ok(None)`）立即回到进程参数；读取失败
//! （`Err(())`，含 Redis 抖动与传输错误）按滞回处理：连续 [`READ_FAILURE_FALLBACK_THRESHOLD`]
//! 次失败才整体回落到进程参数并撤销两个短路开关，期间任一次成功读取即清零失败计数并采用快照值
//! ——抖动不会让准入上限与握手预算逐秒振荡。回落仍按 fail-closed 收口：放通状态不会在抖动期
//! 逐 tick 翻转，也不会在读失败持续期间停在放通；进入/退出回落两个沿各打一条
//! `admission_runtime_snapshot_read_failed` / `admission_runtime_snapshot_read_recovered`
//! （字段 `key`/`reason`/`consecutive_failures`）。
//!
//! 区间与准入参数校验（台账 C1）同源：闸门 1/2 的区间直接引用
//! [`crate::binary::admission_args`] 的进程入口常量（`per_ip_limit` 1—1000、TLS/Auth 超时
//! 1000—30000ms、Startup 超时 1000—15000ms、报文上限 1024—65536 字节），进程参数与快照写入
//! 共用一套边界，两处不会各自漂移；console 阈值 1—1000/min 是 C1 未覆盖的参数，区间就地定义。
//! 进程参数本身不在这里钳制：它是兜底真源，快照区间只约束快照写入值。
//!
//! 生效值存进程内原子量，热路径只读原子量、不触 Redis；值变化打一条结构化日志
//! （`event = "admission_runtime_tuning"`，`key` 是参数名，字段 `old`/`new`/`source`）。
//! `source` 逐字段判定：该字段本次由合法快照写入记 `redis_snapshot`（显式写入且等于默认值也算），
//! 来自缺省、越界/类型错、整体非法、键被收回或读失败回落记 `process_default`。
//! 分闸门短路字段（`unauth_limit_short_circuit`/`handshake_budget_short_circuit`）由 [`super::short_circuit`] 收口。
//! 这两个字段改名前是 `gate1_short_circuit`/`gate2_short_circuit`：写入方在仓库之外（配置中心/
//! 运维脚本），只改读取侧会让旧名静默失效，因此解析时先读新键、缺失再读旧键；旧键生效时打一条
//! WARN `admission_runtime_snapshot_deprecated_field`（`field`/`replacement`/`value`，按「旧键 +
//! 原值」去重，不逐 tick 刷屏）。两键同现以新键为准且不告警（只有「旧键在、新键缺」才告警）。
//! 旧键只保留一个版本的兼容窗口，下个版本删除；删除后仍下发旧名的写入方只剩字段缺省（开关保持
//! 默认关闭），因此窗口内这条告警是唯一的暴露手段。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;

use super::AdmissionConfig;
use super::short_circuit::ShortCircuit;
use super::snapshot_warn::SnapshotWarnings;
use crate::admission::shared_redis::SharedRedis;
use crate::binary::admission_args::{
    AUTH_TIMEOUT_MS_RANGE, HANDSHAKE_MAX_BYTES_RANGE, PER_IP_LIMIT_RANGE, STARTUP_TIMEOUT_MS_RANGE,
    TLS_TIMEOUT_MS_RANGE,
};
use crate::proxy::handshake_guard::HandshakeBudget;

/// 运行参数快照的共享 Redis 键（JSON 对象；与停机开关共用 1s 观测循环）。
pub(crate) const ADMISSION_RUNTIME_KEY: &str = "lb:proxy:admission:runtime";

/// 短路开关的旧版键名（兼容窗口内仍接受，下个版本删除）。
///
/// 只作为读取侧的别名：新键优先，旧键仅在「旧键在、新键缺」时兜底生效并告警。
const DEPRECATED_UNAUTH_LIMIT_SHORT_CIRCUIT_KEY: &str = "gate1_short_circuit";
const DEPRECATED_HANDSHAKE_BUDGET_SHORT_CIRCUIT_KEY: &str = "gate2_short_circuit";

/// console 入口来源 IP 阈值（每分钟）的区间：C1 的进程入口没有该参数，区间就地定义，
/// 不与闸门 1 的 `per_ip_limit` 区间耦合（两者是不同维度的阈值）。
const CONSOLE_PER_IP_RANGE: (u64, u64) = (1, 1000);

/// 读失败滞回阈值：连续这么多个刷新周期读失败才整体回落到进程参数。
///
/// Redis 抖动通常只影响一两个周期；逐次回落会让准入上限与握手预算逐秒振荡，因此只在连续失败
/// 达到阈值时回落，任一次成功读取即清零计数。放通状态（两个短路开关）走同一门槛，否则一次抖动
/// 就会撤销放通、下一次成功读取又恢复，等于按秒切换。
pub(crate) const READ_FAILURE_FALLBACK_THRESHOLD: u32 = 3;

/// 生效值的来源：合法快照覆盖，或进程参数兜底（键被收回、读失败回落、字段缺省/非法、整体非法）。
///
/// 来源由写入分支逐字段决定，不用「新值是否等于默认值」推断：合法快照显式写入的默认值同样来自
/// Redis，必须记成 `redis_snapshot`；字段缺省与越界/类型错拿到的是进程参数，必须记成
/// `process_default`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueSource {
    RedisSnapshot,
    ProcessDefault,
}

impl ValueSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::RedisSnapshot => "redis_snapshot",
            Self::ProcessDefault => "process_default",
        }
    }
}

/// 逐字段来源：与 [`SnapshotValues`] 的 7 个数值字段一一对应。
///
/// 两个短路开关的变化由 `admission_short_circuit` 事件单独记录，不带来源字段，因此不在此列。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotSources {
    per_ip_limit: ValueSource,
    tls_timeout_ms: ValueSource,
    startup_timeout_ms: ValueSource,
    auth_timeout_ms: ValueSource,
    max_startup_bytes: ValueSource,
    max_auth_bytes: ValueSource,
    console_per_ip_failures_per_min: ValueSource,
}

impl SnapshotSources {
    /// 全部字段同一来源：键被收回、读失败回落与整体非法这三条兜底分支用它。
    pub(crate) fn all(source: ValueSource) -> Self {
        Self {
            per_ip_limit: source,
            tls_timeout_ms: source,
            startup_timeout_ms: source,
            auth_timeout_ms: source,
            max_startup_bytes: source,
            max_auth_bytes: source,
            console_per_ip_failures_per_min: source,
        }
    }
}

/// 一次解析的结果：生效值 + 逐字段来源。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParsedSnapshot {
    pub(crate) values: SnapshotValues,
    pub(crate) sources: SnapshotSources,
}

impl ParsedSnapshot {
    /// 全部取进程参数：键被收回、读失败回落与整体非法三条分支的兜底结果。
    pub(crate) fn process_defaults(defaults: &SnapshotValues) -> Self {
        Self {
            values: *defaults,
            sources: SnapshotSources::all(ValueSource::ProcessDefault),
        }
    }
}

/// 一次刷新生效的全部运行参数（7 个数值 + 2 个短路开关）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotValues {
    pub(crate) per_ip_limit: u32,
    pub(crate) tls_timeout_ms: u64,
    pub(crate) startup_timeout_ms: u64,
    pub(crate) auth_timeout_ms: u64,
    pub(crate) max_startup_bytes: usize,
    pub(crate) max_auth_bytes: usize,
    pub(crate) console_per_ip_failures_per_min: u32,
    pub(crate) unauth_limit_short_circuit: bool,
    pub(crate) handshake_budget_short_circuit: bool,
}

impl SnapshotValues {
    /// 进程参数兜底值：短路开关默认关闭（快照缺省时不放通、不放大）。
    pub(crate) fn from_config(config: &AdmissionConfig) -> Self {
        Self {
            per_ip_limit: config.unauth.per_ip_limit,
            tls_timeout_ms: config.handshake.tls_timeout.as_millis() as u64,
            startup_timeout_ms: config.handshake.startup_timeout.as_millis() as u64,
            auth_timeout_ms: config.handshake.auth_timeout.as_millis() as u64,
            max_startup_bytes: config.handshake.max_startup_bytes,
            max_auth_bytes: config.handshake.max_auth_bytes,
            console_per_ip_failures_per_min: config.auth_console_per_ip_failures_per_min,
            unauth_limit_short_circuit: false,
            handshake_budget_short_circuit: false,
        }
    }
}

/// 解析快照 JSON：合法字段覆盖进程默认，缺省/越界/类型错回退该项进程默认。
///
/// 返回生效值与逐字段来源：只有「字段存在且合法」记 [`ValueSource::RedisSnapshot`]，缺省与
/// 越界/类型错记 [`ValueSource::ProcessDefault`]。整体不是 JSON 对象（空串、数组、坏 JSON）时
/// 全部回退进程默认并打一条 WARN；坏值的 WARN 由 [`SnapshotWarnings`] 沿触发去重（同一坏值只在
/// 状态变化时打一条）。
pub(crate) fn parse_snapshot(
    raw: &str,
    defaults: &SnapshotValues,
    warnings: &SnapshotWarnings,
) -> ParsedSnapshot {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw) else {
        warnings.malformed(raw);
        return ParsedSnapshot::process_defaults(defaults);
    };
    warnings.object_recovered();
    let (per_ip_limit, per_ip_limit_source) = field_u64(
        &obj,
        "per_ip_limit",
        PER_IP_LIMIT_RANGE,
        u64::from(defaults.per_ip_limit),
        warnings,
    );
    let (tls_timeout_ms, tls_timeout_ms_source) = field_u64(
        &obj,
        "tls_timeout_ms",
        TLS_TIMEOUT_MS_RANGE,
        defaults.tls_timeout_ms,
        warnings,
    );
    let (startup_timeout_ms, startup_timeout_ms_source) = field_u64(
        &obj,
        "startup_timeout_ms",
        STARTUP_TIMEOUT_MS_RANGE,
        defaults.startup_timeout_ms,
        warnings,
    );
    let (auth_timeout_ms, auth_timeout_ms_source) = field_u64(
        &obj,
        "auth_timeout_ms",
        AUTH_TIMEOUT_MS_RANGE,
        defaults.auth_timeout_ms,
        warnings,
    );
    let (max_startup_bytes, max_startup_bytes_source) = field_u64(
        &obj,
        "max_startup_bytes",
        HANDSHAKE_MAX_BYTES_RANGE,
        defaults.max_startup_bytes as u64,
        warnings,
    );
    let (max_auth_bytes, max_auth_bytes_source) = field_u64(
        &obj,
        "max_auth_bytes",
        HANDSHAKE_MAX_BYTES_RANGE,
        defaults.max_auth_bytes as u64,
        warnings,
    );
    let (console_per_ip_failures_per_min, console_per_ip_failures_per_min_source) = field_u64(
        &obj,
        "console_per_ip_failures_per_min",
        CONSOLE_PER_IP_RANGE,
        u64::from(defaults.console_per_ip_failures_per_min),
        warnings,
    );
    ParsedSnapshot {
        values: SnapshotValues {
            per_ip_limit: per_ip_limit as u32,
            tls_timeout_ms,
            startup_timeout_ms,
            auth_timeout_ms,
            max_startup_bytes: max_startup_bytes as usize,
            max_auth_bytes: max_auth_bytes as usize,
            console_per_ip_failures_per_min: console_per_ip_failures_per_min as u32,
            unauth_limit_short_circuit: field_bool_with_renamed_key(
                &obj,
                "unauth_limit_short_circuit",
                DEPRECATED_UNAUTH_LIMIT_SHORT_CIRCUIT_KEY,
                defaults.unauth_limit_short_circuit,
                warnings,
            ),
            handshake_budget_short_circuit: field_bool_with_renamed_key(
                &obj,
                "handshake_budget_short_circuit",
                DEPRECATED_HANDSHAKE_BUDGET_SHORT_CIRCUIT_KEY,
                defaults.handshake_budget_short_circuit,
                warnings,
            ),
        },
        sources: SnapshotSources {
            per_ip_limit: per_ip_limit_source,
            tls_timeout_ms: tls_timeout_ms_source,
            startup_timeout_ms: startup_timeout_ms_source,
            auth_timeout_ms: auth_timeout_ms_source,
            max_startup_bytes: max_startup_bytes_source,
            max_auth_bytes: max_auth_bytes_source,
            console_per_ip_failures_per_min: console_per_ip_failures_per_min_source,
        },
    }
}

/// 数值字段：缺省取默认（来源进程参数，不打日志）；非整数/越界回退默认（来源进程参数）并打 WARN。
fn field_u64(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    range: (u64, u64),
    default: u64,
    warnings: &SnapshotWarnings,
) -> (u64, ValueSource) {
    let Some(value) = obj.get(field) else {
        warnings.field_recovered(field);
        return (default, ValueSource::ProcessDefault);
    };
    match value.as_u64().filter(|v| *v >= range.0 && *v <= range.1) {
        Some(v) => {
            warnings.field_recovered(field);
            (v, ValueSource::RedisSnapshot)
        }
        None => {
            warnings.field_out_of_range(field, value, range, default);
            (default, ValueSource::ProcessDefault)
        }
    }
}

/// 布尔字段：缺省取默认；非布尔回退默认并打 WARN。
fn field_bool(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    default: bool,
    warnings: &SnapshotWarnings,
) -> bool {
    let Some(value) = obj.get(field) else {
        warnings.field_recovered(field);
        return default;
    };
    match value.as_bool() {
        Some(v) => {
            warnings.field_recovered(field);
            v
        }
        None => {
            warnings.field_not_bool(field, value, default);
            default
        }
    }
}

/// 布尔字段（带改名兼容窗口）：先读新键；新键缺失才读旧键，旧键生效时打一条 deprecated 告警。
///
/// 两个键同现时以新键为准且不告警（旧键此时不生效，谈不上「沿用旧名」）；新键存在但类型错同样
/// 走新键的越界/类型错分支，不会退到旧键——回退会让「新键写错」变成静默沿用旧值。旧键不再出现
/// 时清掉它的告警记忆，窗口内回退到旧名会重新告警一次（与字段坏值的沿触发同口径）。
fn field_bool_with_renamed_key(
    obj: &serde_json::Map<String, Value>,
    field: &'static str,
    deprecated: &'static str,
    default: bool,
    warnings: &SnapshotWarnings,
) -> bool {
    if obj.contains_key(field) {
        warnings.field_recovered(deprecated);
        return field_bool(obj, field, default, warnings);
    }
    let Some(value) = obj.get(deprecated) else {
        warnings.field_recovered(deprecated);
        warnings.field_recovered(field);
        return default;
    };
    match value.as_bool() {
        Some(v) => {
            warnings.field_recovered(field);
            warnings.deprecated_field(deprecated, field, value);
            v
        }
        None => {
            // 新键缺省：它的告警记忆一并清掉（下次新键写错同一值仍要告警）。
            warnings.field_recovered(field);
            warnings.field_not_bool(deprecated, value, default);
            default
        }
    }
}

/// 运行参数生效值（进程内原子量）：热路径只读这里，1s 循环经 [`Self::apply`] 刷新。
///
/// `per_ip_limit` 与 console 阈值以 `Arc<AtomicU32>` 共享给未认证并发上限与 console 计数器，
/// 判定处读到的永远是最新生效值（装配期经 `set_limit_handle` 接线）。
pub(crate) struct RuntimeTunables {
    defaults: SnapshotValues,
    /// 快照坏值的告警去重状态（沿触发：同一坏值只在状态变化时打一条 WARN）。
    warnings: SnapshotWarnings,
    /// 连续读失败周期数：任一次成功读取清零（读失败滞回的输入）。
    read_failures: AtomicU32,
    /// 当前是否处于「读失败整体回落」态：只在进入/退出两个沿打日志。
    fallback_active: AtomicBool,
    per_ip_limit: Arc<AtomicU32>,
    tls_timeout_ms: AtomicU64,
    startup_timeout_ms: AtomicU64,
    auth_timeout_ms: AtomicU64,
    max_startup_bytes: AtomicUsize,
    max_auth_bytes: AtomicUsize,
    console_per_ip_failures_per_min: Arc<AtomicU32>,
}

impl RuntimeTunables {
    pub(crate) fn new(config: &AdmissionConfig) -> Arc<Self> {
        let defaults = SnapshotValues::from_config(config);
        Arc::new(Self {
            defaults,
            warnings: SnapshotWarnings::default(),
            read_failures: AtomicU32::new(0),
            fallback_active: AtomicBool::new(false),
            per_ip_limit: Arc::new(AtomicU32::new(defaults.per_ip_limit)),
            tls_timeout_ms: AtomicU64::new(defaults.tls_timeout_ms),
            startup_timeout_ms: AtomicU64::new(defaults.startup_timeout_ms),
            auth_timeout_ms: AtomicU64::new(defaults.auth_timeout_ms),
            max_startup_bytes: AtomicUsize::new(defaults.max_startup_bytes),
            max_auth_bytes: AtomicUsize::new(defaults.max_auth_bytes),
            console_per_ip_failures_per_min: Arc::new(AtomicU32::new(
                defaults.console_per_ip_failures_per_min,
            )),
        })
    }

    pub(crate) fn defaults(&self) -> SnapshotValues {
        self.defaults
    }

    pub(crate) fn per_ip_limit(&self) -> u32 {
        self.per_ip_limit.load(Ordering::Acquire)
    }

    /// console 阈值当前生效值（生产经共享句柄在 console 计数器处读取；此处仅供用例断言）。
    #[cfg(test)]
    pub(crate) fn console_per_ip_failures_per_min(&self) -> u32 {
        self.console_per_ip_failures_per_min.load(Ordering::Acquire)
    }

    /// 未认证并发上限的阈值句柄（装配期接给 limiter，判定处读最新生效值）。
    pub(crate) fn per_ip_limit_handle(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.per_ip_limit)
    }

    /// console 入口来源 IP 阈值的句柄（装配期接给 console 计数器）。
    pub(crate) fn console_limit_handle(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.console_per_ip_failures_per_min)
    }

    /// 握手预算生效值（不含短路放大；放大由 [`super::short_circuit`] 在读取处叠加）。
    ///
    /// 各字段来自独立原子量，[`Self::apply`] 逐字段写入，因此热路径可能在一个刷新周期内
    /// 观察到刷新前后的混合值（如旧超时配新上限）。每个字段在解析时已校验到合法区间，
    /// 混合值仍各自合法且只持续到本次刷新完成；这里允许该短暂不一致，用写侧 `Release` /
    /// 读侧 `Acquire` 保证单字段发布可见性，不为五个字段引入热路径锁。
    pub(crate) fn handshake_budget(&self) -> HandshakeBudget {
        HandshakeBudget {
            tls_timeout: Duration::from_millis(self.tls_timeout_ms.load(Ordering::Acquire)),
            startup_timeout: Duration::from_millis(self.startup_timeout_ms.load(Ordering::Acquire)),
            auth_timeout: Duration::from_millis(self.auth_timeout_ms.load(Ordering::Acquire)),
            max_startup_bytes: self.max_startup_bytes.load(Ordering::Acquire),
            max_auth_bytes: self.max_auth_bytes.load(Ordering::Acquire),
        }
    }

    /// 用一次快照解析结果刷新生效值；只在实际变化时打日志。
    ///
    /// `sources` 逐字段标明本次值的来源（合法快照 / 进程兜底），不再对整次刷新用单一来源，
    /// 也不按「新值是否等于默认值」推断。
    pub(crate) fn apply(&self, values: &SnapshotValues, sources: SnapshotSources) {
        store_u32(
            "per_ip_limit",
            &self.per_ip_limit,
            values.per_ip_limit,
            sources.per_ip_limit,
        );
        store_u64(
            "tls_timeout_ms",
            &self.tls_timeout_ms,
            values.tls_timeout_ms,
            sources.tls_timeout_ms,
        );
        store_u64(
            "startup_timeout_ms",
            &self.startup_timeout_ms,
            values.startup_timeout_ms,
            sources.startup_timeout_ms,
        );
        store_u64(
            "auth_timeout_ms",
            &self.auth_timeout_ms,
            values.auth_timeout_ms,
            sources.auth_timeout_ms,
        );
        store_usize(
            "max_startup_bytes",
            &self.max_startup_bytes,
            values.max_startup_bytes,
            sources.max_startup_bytes,
        );
        store_usize(
            "max_auth_bytes",
            &self.max_auth_bytes,
            values.max_auth_bytes,
            sources.max_auth_bytes,
        );
        store_u32(
            "console_per_ip_failures_per_min",
            &self.console_per_ip_failures_per_min,
            values.console_per_ip_failures_per_min,
            sources.console_per_ip_failures_per_min,
        );
    }

    /// 记录一次成功读取：清零失败计数；此前处于回落态时打一条退出回落的日志。
    fn note_read_success(&self) {
        self.read_failures.store(0, Ordering::Release);
        if self.fallback_active.swap(false, Ordering::AcqRel) {
            tracing::info!(
                event = "admission_runtime_snapshot_read_recovered",
                key = ADMISSION_RUNTIME_KEY,
                reason = "read_recovered",
                consecutive_failures = 0,
                "runtime snapshot readable again, leaving the process-parameter fallback"
            );
        }
    }

    /// 记录一次读失败：连续失败达到阈值才回落（返回是否已达阈值），进入回落态时打一条日志。
    fn note_read_failure(&self) -> bool {
        let failures = self.read_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if failures < READ_FAILURE_FALLBACK_THRESHOLD {
            return false;
        }
        if !self.fallback_active.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                event = "admission_runtime_snapshot_read_failed",
                key = ADMISSION_RUNTIME_KEY,
                reason = "read_failed",
                consecutive_failures = failures,
                "runtime snapshot unreadable, falling back to the process parameters"
            );
        }
        true
    }
}

fn store_u32(field: &'static str, cell: &AtomicU32, new: u32, source: ValueSource) {
    let old = cell.swap(new, Ordering::AcqRel);
    if old != new {
        log_change(field, u64::from(old), u64::from(new), source);
    }
}

fn store_u64(field: &'static str, cell: &AtomicU64, new: u64, source: ValueSource) {
    let old = cell.swap(new, Ordering::AcqRel);
    if old != new {
        log_change(field, old, new, source);
    }
}

fn store_usize(field: &'static str, cell: &AtomicUsize, new: usize, source: ValueSource) {
    let old = cell.swap(new, Ordering::AcqRel);
    if old != new {
        log_change(field, old as u64, new as u64, source);
    }
}

/// 值变化的结构化日志：`source` 标明新值来自快照覆盖还是进程兜底。
fn log_change(key: &'static str, old: u64, new: u64, source: ValueSource) {
    tracing::info!(
        event = "admission_runtime_tuning",
        key,
        old,
        new,
        source = source.as_str(),
        "admission runtime parameter changed"
    );
}

/// 把一次成功读取的快照落到生效值：数值进 [`RuntimeTunables`]，短路开关进 [`ShortCircuit`]。
///
/// `None`（键不存在/被收回）立即回到进程参数与短路关闭，并清空字段级告警记忆；读取失败不走
/// 这里，走 [`apply_read_failure`] 的滞回路径。
pub(crate) fn apply_snapshot(
    tunables: &RuntimeTunables,
    short_circuit: &ShortCircuit,
    raw: Option<&str>,
) {
    tunables.note_read_success();
    let parsed = match raw {
        Some(raw) => parse_snapshot(raw, &tunables.defaults(), &tunables.warnings),
        None => {
            // 键被收回：字段级与整体原文记忆一并清空，同一坏值再次出现时仍会告警。
            tunables.warnings.reset();
            ParsedSnapshot::process_defaults(&tunables.defaults())
        }
    };
    tunables.apply(&parsed.values, parsed.sources);
    short_circuit.apply(
        parsed.values.unauth_limit_short_circuit,
        parsed.values.handshake_budget_short_circuit,
    );
}

/// 快照读取失败（Redis 抖动/超时/传输错误）时按滞回 fail-closed。
///
/// 连续失败不足 [`READ_FAILURE_FALLBACK_THRESHOLD`] 次时保持最后一次成功读取的生效值：抖动不会
/// 让准入上限、握手预算与放通状态逐 tick 翻转。达到阈值后才把覆盖值与两个短路开关一起回落到
/// 进程参数，并在进入/退出回落两个沿各打一条日志。放通与预算放大只由成功读取维持——读失败持续
/// 期间不会停在放通态，恢复一次成功读取即回到快照值。
pub(crate) fn apply_read_failure(tunables: &RuntimeTunables, short_circuit: &ShortCircuit) {
    if !tunables.note_read_failure() {
        return;
    }
    let parsed = ParsedSnapshot::process_defaults(&tunables.defaults());
    tunables.apply(&parsed.values, parsed.sources);
    short_circuit.apply(false, false);
}

/// 运行参数快照的读取端口：1s 循环只经这个端口读键。
///
/// 生产实现是共享 Redis；用例注入内存替身，驱动「1s 轮询 → 参数生效」整条链路。
#[async_trait::async_trait]
pub(crate) trait RuntimeSnapshotReader: Send + Sync {
    /// 读一次快照键：`Ok(None)` 是键不存在（回到进程参数），`Err(())` 是读取失败。
    async fn get_runtime(&self, key: &str) -> Result<Option<String>, ()>;
}

#[async_trait::async_trait]
impl RuntimeSnapshotReader for SharedRedis {
    async fn get_runtime(&self, key: &str) -> Result<Option<String>, ()> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(key);
        self.query::<Option<String>>(&cmd).await
    }
}
