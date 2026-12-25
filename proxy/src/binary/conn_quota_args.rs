//! 连接配额（认证后活跃会话配额）的进程参数。
//!
//! 7 个 `--admission-conn-*` 参数全部带区间校验：越界即启动失败，错误信息带参数名与允许区间。
//! 区间取自 [`crate::admission::conn_quota`] 的常量，与运行参数覆写共用一套边界。
//! `active_limit` 默认 0 表示进程未配置配额；控制面 `quota.enabled=true` 并下发合法参数时
//! 无需任何进程参数或 Redis 键即可正常启用，Redis 全局/库级键是更高优先级的应急覆盖。

use clap::builder::{RangedI64ValueParser, RangedU64ValueParser};

use crate::admission::conn_quota::config::{
    CONN_ACTIVE_LIMIT_RANGE, CONN_BURST_RANGE, CONN_MAX_QUEUED_RANGE, CONN_QUEUE_TIMEOUT_MS_RANGE,
    CONN_RATE_RANGE, CONN_WAKE_BURST_RANGE, CONN_WAKE_RATE_RANGE, ConnQuotaConfig,
};

/// `u32` 参数的区间解析器（clap 的 u32 区间解析器按 i64 记界）。
fn u32_in(range: (u64, u64)) -> RangedI64ValueParser<u32> {
    let lower = i64::try_from(range.0).expect("conn quota range lower bound fits in i64");
    let upper = i64::try_from(range.1).expect("conn quota range upper bound fits in i64");
    RangedI64ValueParser::<u32>::new().range(lower..=upper)
}

fn u64_in(range: (u64, u64)) -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(range.0..=range.1)
}

pub(crate) fn active_limit_parser() -> RangedI64ValueParser<u32> {
    u32_in(CONN_ACTIVE_LIMIT_RANGE)
}

pub(crate) fn connection_rate_parser() -> RangedI64ValueParser<u32> {
    u32_in(CONN_RATE_RANGE)
}

pub(crate) fn connection_burst_parser() -> RangedI64ValueParser<u32> {
    u32_in(CONN_BURST_RANGE)
}

pub(crate) fn max_queued_parser() -> RangedI64ValueParser<u32> {
    u32_in(CONN_MAX_QUEUED_RANGE)
}

pub(crate) fn queue_timeout_ms_parser() -> RangedU64ValueParser<u64> {
    u64_in(CONN_QUEUE_TIMEOUT_MS_RANGE)
}

pub(crate) fn wake_rate_parser() -> RangedI64ValueParser<u32> {
    u32_in(CONN_WAKE_RATE_RANGE)
}

pub(crate) fn wake_burst_parser() -> RangedI64ValueParser<u32> {
    u32_in(CONN_WAKE_BURST_RANGE)
}

/// 连接配额的进程参数组（`--admission-conn-*`）。
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct ConnQuotaCliArgs {
    /// 进程默认活跃会话上限（0 未配置；0—100000，控制面可下发启用）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_ACTIVE_LIMIT",
        default_value_t = 0,
        value_parser = active_limit_parser()
    )]
    admission_conn_active_limit: u32,
    /// 建连令牌桶速率（每秒，0—10000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_RATE",
        default_value_t = 0,
        value_parser = connection_rate_parser()
    )]
    admission_conn_rate: u32,
    /// 建连令牌桶容量（0—20000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_BURST",
        default_value_t = 0,
        value_parser = connection_burst_parser()
    )]
    admission_conn_burst: u32,
    /// 共享有界队列容量（0—10000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_MAX_QUEUED",
        default_value_t = 0,
        value_parser = max_queued_parser()
    )]
    admission_conn_max_queued: u32,
    /// 排队等待上限（毫秒，0—60000，默认 3000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_QUEUE_TIMEOUT_MS",
        default_value_t = 3_000,
        value_parser = queue_timeout_ms_parser()
    )]
    admission_conn_queue_timeout_ms: u64,
    /// 唤醒令牌桶速率（每秒，0—10000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_WAKE_RATE",
        default_value_t = 0,
        value_parser = wake_rate_parser()
    )]
    admission_conn_wake_rate: u32,
    /// 唤醒令牌桶容量（0—20000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_CONN_WAKE_BURST",
        default_value_t = 0,
        value_parser = wake_burst_parser()
    )]
    admission_conn_wake_burst: u32,
}

impl ConnQuotaCliArgs {
    pub(crate) fn to_config(&self) -> ConnQuotaConfig {
        ConnQuotaConfig {
            active_limit: self.admission_conn_active_limit,
            connection_rate: self.admission_conn_rate,
            connection_burst: self.admission_conn_burst,
            max_queued: self.admission_conn_max_queued,
            queue_timeout_ms: self.admission_conn_queue_timeout_ms,
            wake_rate: self.admission_conn_wake_rate,
            wake_burst: self.admission_conn_wake_burst,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_contract() {
        let args = ConnQuotaCliArgs {
            admission_conn_active_limit: 0,
            admission_conn_rate: 0,
            admission_conn_burst: 0,
            admission_conn_max_queued: 0,
            admission_conn_queue_timeout_ms: 3_000,
            admission_conn_wake_rate: 0,
            admission_conn_wake_burst: 0,
        };
        let cfg = args.to_config();
        assert_eq!(cfg, ConnQuotaConfig::default());
        assert!(!cfg.configured());
    }

    #[test]
    fn ranges_reject_out_of_bounds_values() {
        use clap::Parser;
        #[derive(Parser)]
        struct Args {
            #[clap(flatten)]
            quota: ConnQuotaCliArgs,
        }
        // 合法边界
        assert!(Args::try_parse_from(["x", "--admission-conn-active-limit", "100000"]).is_ok());
        assert!(Args::try_parse_from(["x", "--admission-conn-queue-timeout-ms", "60000"]).is_ok());
        // 越界
        assert!(Args::try_parse_from(["x", "--admission-conn-active-limit", "100001"]).is_err());
        assert!(Args::try_parse_from(["x", "--admission-conn-rate", "10001"]).is_err());
        assert!(Args::try_parse_from(["x", "--admission-conn-wake-burst", "20001"]).is_err());
        assert!(Args::try_parse_from(["x", "--admission-conn-queue-timeout-ms", "60001"]).is_err());
    }
}
