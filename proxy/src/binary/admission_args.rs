//! 准入参数的进程入口区间校验。
//!
//! 闸门 1（未认证并发上限）与闸门 2（握手预算）的参数只来自进程配置，改一次要重发镜像或改
//! 部署参数并滚动重启；取 0 或取到会使判定恒成立的值，进程一启动就进入「全拒」或「立即断开」
//! 状态，现场很难与真实流量区分开。因此这些参数在 CLI 解析阶段就做区间校验：越界即启动失败，
//! 错误信息带参数名与允许区间。
//!
//! 区间常量集中在本模块，`clap` 属性只引用 [`per_ip_limit_parser`] 这类构造函数，不在属性里
//! 散写数字。认证失败预算与进程级 `auth_guard` 默认值这一组（预算三维、退避三项、失败延迟、
//! 来源 IP 阈值）直接复用 [`crate::admission::policy_guard`] 的钳制区间：控制面下发段与进程
//! 默认值共用一套边界，两处不会各自漂移。

use clap::builder::{RangedI64ValueParser, RangedU64ValueParser};

use crate::admission::policy_guard::{
    BACKOFF_BASE_RANGE, BACKOFF_MAX_RANGE, BACKOFF_THRESHOLD_RANGE, FAIL_DELAY_RANGE, PER_DB_RANGE,
    PER_DB_USER_RANGE, PER_IP_RANGE,
};

/// `--admission-per-ip-limit`：未认证连接按来源 IP 的上限。
///
/// 0 会让进入判定恒为达限（闸门 1 全拒）；上界防止把这个实例级上限放宽到失去抗洪泛意义。
pub(crate) const PER_IP_LIMIT_RANGE: (u64, u64) = (1, 1000);

/// `--admission-unauth-global-limit`：进程级未认证并发上限（单进程「已 accept、未完成认证」
/// 的连接总数）。
///
/// 下界 64：低于它连正常的连接抖动（发布重连、连接池整点重建）都会被当成洪泛拒掉；
/// 上界 65536：再高就等于放弃这道进程自我保护的阈值，且 FD 与任务数会先于它成为瓶颈。
/// 该上限与按来源 IP 的上限是两个互不替代的维度。
pub(crate) const UNAUTH_GLOBAL_LIMIT_RANGE: (u64, u64) = (64, 65_536);

/// `--admission-tls-timeout-ms`：TLS 阶段超时（毫秒）。
///
/// 下界 1s：低于它会把慢链路上的正常握手判成超时；上界 30s：再长就等于给 slowloris 留窗口。
pub(crate) const TLS_TIMEOUT_MS_RANGE: (u64, u64) = (1000, 30_000);

/// `--admission-startup-timeout-ms`：Startup 阶段超时（毫秒）。
///
/// Startup 报文只在握手开头到达，给 1—15s 足够覆盖弱网首包。
pub(crate) const STARTUP_TIMEOUT_MS_RANGE: (u64, u64) = (1000, 15_000);

/// `--admission-auth-timeout-ms`：认证阶段超时（毫秒）。
///
/// 认证阶段含控制面 wake_check 与一次 SCRAM 往返，与 TLS 阶段同量级。
pub(crate) const AUTH_TIMEOUT_MS_RANGE: (u64, u64) = (1000, 30_000);

/// `--admission-max-startup-bytes` 与 `--admission-max-auth-bytes`：握手报文长度上限（字节）。
///
/// 下界 1KiB 容得下最长的 Startup 报文，上界 64KiB 与协议层单包上限一致。
pub(crate) const HANDSHAKE_MAX_BYTES_RANGE: (u64, u64) = (1024, 65_536);

/// `--admission-redis-timeout-ms`：准入路径单次 Redis 脚本超时（毫秒）。
///
/// 低于 50ms 会把正常抖动记成 Redis 故障（触发 fail-closed 降级），高于 5s 会把准入延迟顶到
/// 连接建立路径不可接受的程度。
const REDIS_TIMEOUT_MS_RANGE: (u64, u64) = (50, 5000);

/// `u32` 参数的区间解析器：`clap` 的 u32 区间解析器按 `i64` 记界。
fn u32_in(range: (u64, u64)) -> RangedI64ValueParser<u32> {
    let lower = i64::try_from(range.0).expect("admission range lower bound fits in i64");
    let upper = i64::try_from(range.1).expect("admission range upper bound fits in i64");
    RangedI64ValueParser::<u32>::new().range(lower..=upper)
}

/// `u64` 参数（毫秒、次数）的区间解析器。
fn u64_in(range: (u64, u64)) -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(range.0..=range.1)
}

/// 字节数参数（`usize`）的区间解析器：按 u64 解析后转 usize。
fn usize_in(range: (u64, u64)) -> RangedU64ValueParser<usize> {
    RangedU64ValueParser::<usize>::new().range(range.0..=range.1)
}

/// `--admission-per-ip-limit` 的解析器。
pub(crate) fn per_ip_limit_parser() -> RangedI64ValueParser<u32> {
    u32_in(PER_IP_LIMIT_RANGE)
}

/// `--admission-unauth-global-limit` 的解析器。
pub(crate) fn unauth_global_limit_parser() -> RangedI64ValueParser<u32> {
    u32_in(UNAUTH_GLOBAL_LIMIT_RANGE)
}

/// `--admission-tls-timeout-ms` 的解析器。
pub(crate) fn tls_timeout_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(TLS_TIMEOUT_MS_RANGE)
}

/// `--admission-startup-timeout-ms` 的解析器。
pub(crate) fn startup_timeout_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(STARTUP_TIMEOUT_MS_RANGE)
}

/// `--admission-auth-timeout-ms` 的解析器。
pub(crate) fn auth_timeout_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(AUTH_TIMEOUT_MS_RANGE)
}

/// `--admission-max-startup-bytes` 的解析器。
pub(crate) fn max_startup_bytes_parser() -> RangedU64ValueParser<usize> {
    usize_in(HANDSHAKE_MAX_BYTES_RANGE)
}

/// `--admission-max-auth-bytes` 的解析器。
pub(crate) fn max_auth_bytes_parser() -> RangedU64ValueParser<usize> {
    usize_in(HANDSHAKE_MAX_BYTES_RANGE)
}

/// `--admission-backoff-base-ms` 的解析器（与控制面 `auth_guard.backoff_base_ms` 同一区间）。
pub(crate) fn backoff_base_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(BACKOFF_BASE_RANGE)
}

/// `--admission-backoff-max-ms` 的解析器（与控制面 `auth_guard.backoff_max_ms` 同一区间）。
pub(crate) fn backoff_max_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(BACKOFF_MAX_RANGE)
}

/// `--admission-backoff-threshold` 的解析器（与控制面 `auth_guard.backoff_threshold` 同一区间）。
pub(crate) fn backoff_threshold_parser() -> RangedI64ValueParser<u32> {
    u32_in(BACKOFF_THRESHOLD_RANGE)
}

/// `--admission-auth-per-ip-failures-per-min` 的解析器（控制面 `auth_guard.per_ip` 同一区间）。
pub(crate) fn auth_per_ip_failures_per_min_parser() -> RangedI64ValueParser<u32> {
    u32_in(PER_IP_RANGE)
}

/// `--admission-auth-per-db-user-failures-per-min` 的解析器（控制面 `auth_guard.per_db_user`）。
pub(crate) fn auth_per_db_user_failures_per_min_parser() -> RangedI64ValueParser<u32> {
    u32_in(PER_DB_USER_RANGE)
}

/// `--admission-auth-per-db-failures-per-min` 的解析器（控制面 `auth_guard.per_db`）。
pub(crate) fn auth_per_db_failures_per_min_parser() -> RangedI64ValueParser<u32> {
    u32_in(PER_DB_RANGE)
}

/// `--admission-auth-fail-delay-base-ms` 的解析器（控制面 `auth_guard.fail_delay_base_ms`）。
pub(crate) fn auth_fail_delay_base_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(FAIL_DELAY_RANGE)
}

/// `--admission-redis-timeout-ms` 的解析器。
pub(crate) fn redis_timeout_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(REDIS_TIMEOUT_MS_RANGE)
}
