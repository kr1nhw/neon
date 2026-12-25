//! 连接配额的参数：进程默认值、区间校验、下发段与运行参数覆写后的生效值。
//!
//! 取值优先级（逐字段判定）：运行参数快照 > 控制面 `quota` 段 > 进程默认值。
//! 进程默认 `active_limit = 0` 表示未配置配额；控制面 `quota.enabled=true` 配合合并后
//! `active_limit > 0` 可在没有 Redis 键时正常启用，全局与库级启用键则作为更高优先级的
//! 应急覆盖（强制开/强制关），判定表见 [`super::enablement`]。所有区间常量只在本模块定义，
//! CLI 解析与运行参数覆写共用同一套边界。
//!
//! 两个令牌桶各自独立启停：`connection_rate`/`connection_burst` 与
//! `wake_rate`/`wake_burst` 在「两项都为 0」时表示不限（不做桶判定），只要有一项显式非 0
//! 才按给定值启用。这样只配 `active_limit` 的部署不会被容量为 0 的桶全量拒绝。
//!
//! 启用后的 `burst = 0` 表示「无突发、仅按速率匀速放行」：令牌封顶与初值都取
//! `max(rate, 1)`（[`token_cap`]），而不是零容量。只写 `rate`（或只写 `wake_rate`）的部署
//! 因此按速率匀速放行，不会被零容量桶拒新。

use crate::config::PublicAccessConfig;

/// 进程默认值的区间：`--admission-conn-*` 的 clap 解析与运行参数覆写共用。
pub(crate) const CONN_ACTIVE_LIMIT_RANGE: (u64, u64) = (0, 100_000);
pub(crate) const CONN_RATE_RANGE: (u64, u64) = (0, 10_000);
pub(crate) const CONN_BURST_RANGE: (u64, u64) = (0, 20_000);
pub(crate) const CONN_MAX_QUEUED_RANGE: (u64, u64) = (0, 10_000);
pub(crate) const CONN_QUEUE_TIMEOUT_MS_RANGE: (u64, u64) = (0, 60_000);
pub(crate) const CONN_WAKE_RATE_RANGE: (u64, u64) = (0, 10_000);
pub(crate) const CONN_WAKE_BURST_RANGE: (u64, u64) = (0, 20_000);

/// 下发段 `quota` 的区间：控制面按规格派生（200—1600 等），越界逐字段回退进程默认。
///
/// `active_limit` 下界取 1：下发段里的 0 不是「关闭」的合法表达，关闭走控制面 `enabled=false`
/// 或 Redis 应急覆盖键。
pub(crate) const POLICY_ACTIVE_LIMIT_RANGE: (u64, u64) = (1, 100_000);

/// 租约 TTL：本副本计数键的寿命，心跳每三分之一次续期。
pub(crate) const LEASE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
/// 租约心跳间隔。
pub(crate) const LEASE_HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// 共享队列轮询间隔。
pub(crate) const QUEUE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);
/// epoch 恢复屏障时长。
pub(crate) const EPOCH_BARRIER: std::time::Duration = std::time::Duration::from_secs(60);
/// 副本存活窗口（`lb:proxy:replicas` 成员与键 TTL）。
pub(crate) const REPLICA_ALIVE_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// 连接配额的进程默认值（`--admission-conn-*`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnQuotaConfig {
    pub(crate) active_limit: u32,
    pub(crate) connection_rate: u32,
    pub(crate) connection_burst: u32,
    pub(crate) max_queued: u32,
    pub(crate) queue_timeout_ms: u64,
    pub(crate) wake_rate: u32,
    pub(crate) wake_burst: u32,
}

impl Default for ConnQuotaConfig {
    fn default() -> Self {
        Self {
            // 进程默认 0 = 未配置配额；控制面 enabled=true 配合下发 active_limit 仍可启用。
            active_limit: 0,
            connection_rate: 0,
            connection_burst: 0,
            max_queued: 0,
            queue_timeout_ms: 3_000,
            wake_rate: 0,
            wake_burst: 0,
        }
    }
}

impl ConnQuotaConfig {
    /// 进程默认是否配置了连接配额（只看进程默认，不看控制面策略与应急覆盖键）。
    pub(crate) fn configured(&self) -> bool {
        self.active_limit > 0
    }
}

impl From<&PublicAccessConfig> for ConnQuotaConfig {
    fn from(cfg: &PublicAccessConfig) -> Self {
        cfg.conn_quota
    }
}

/// 一次判定真正生效的参数（下发段与运行参数覆写已合并）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EffectiveQuota {
    pub(crate) active_limit: u32,
    pub(crate) connection_rate: u32,
    pub(crate) connection_burst: u32,
    pub(crate) max_queued: u32,
    pub(crate) queue_timeout_ms: u64,
    pub(crate) wake_rate: u32,
    pub(crate) wake_burst: u32,
}

/// 令牌桶生效的封顶与初值：`burst > 0` 按给定值；`burst = 0`（无突发、仅按速率匀速放行）取
/// `max(rate, 1)`；两项都为 0（不限）返回 0，脚本与替身据此跳过桶判定。
///
/// 下发段、进程默认与运行参数覆写只负责合并参数，桶的容量口径统一由本函数给出：脚本
/// （[`super::scripts`]）、内存替身（[`super::memory_store`]）与 [`EffectiveQuota`] 的取值
/// 必须一致，否则「只配 rate」的库在真实 Redis 与用例里会得到两套容量。
pub(crate) fn token_cap(rate: u32, burst: u32) -> u32 {
    if burst > 0 {
        burst
    } else if rate > 0 {
        rate.max(1)
    } else {
        0
    }
}

impl EffectiveQuota {
    /// 连接速率桶生效的封顶与初值（口径见 [`token_cap`]）。
    pub(crate) fn connection_token_cap(&self) -> u32 {
        token_cap(self.connection_rate, self.connection_burst)
    }

    /// 唤醒令牌桶生效的封顶与初值（口径见 [`token_cap`]）。
    pub(crate) fn wake_token_cap(&self) -> u32 {
        token_cap(self.wake_rate, self.wake_burst)
    }

    /// 连接速率桶是否启用：两项都为 0 表示不限速（`active_limit` 单独配置时即此形态）。
    ///
    /// 生产判定在脚本/替身里按 `rate > 0 or burst > 0` 执行；本方法供用例把「只配 active_limit」
    /// 的组合固定在代码里。
    #[cfg(test)]
    pub(crate) fn connection_bucket_enabled(&self) -> bool {
        self.connection_rate > 0 || self.connection_burst > 0
    }

    /// 唤醒令牌桶是否启用：两项都为 0 表示不限唤醒。
    pub(crate) fn wake_bucket_enabled(&self) -> bool {
        self.wake_rate > 0 || self.wake_burst > 0
    }

    /// 进程默认值本身（无下发段、无运行参数覆写时）。
    pub(crate) fn from_process(cfg: ConnQuotaConfig) -> Self {
        Self {
            active_limit: cfg.active_limit,
            connection_rate: cfg.connection_rate,
            connection_burst: cfg.connection_burst,
            max_queued: cfg.max_queued,
            queue_timeout_ms: cfg.queue_timeout_ms,
            wake_rate: cfg.wake_rate,
            wake_burst: cfg.wake_burst,
        }
    }

    /// 该参数组是否真的启用判定（`active_limit = 0` 即关闭）。
    pub(crate) fn enabled(&self) -> bool {
        self.active_limit > 0
    }
}

/// 区间校验：越界返回 `None`，由调用方回退到下一优先级。
pub(crate) fn in_range(value: u64, range: (u64, u64)) -> Option<u64> {
    (value >= range.0 && value <= range.1).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_off_and_keeps_queue_timeout() {
        let cfg = ConnQuotaConfig::default();
        assert_eq!(cfg.active_limit, 0, "the default must not enable the quota");
        assert!(!cfg.configured());
        assert_eq!(cfg.queue_timeout_ms, 3_000);
        assert!(
            !EffectiveQuota::from_process(cfg).enabled(),
            "an all-zero process default keeps the current behaviour"
        );
    }

    #[test]
    fn ranges_match_the_contract() {
        assert_eq!(CONN_ACTIVE_LIMIT_RANGE, (0, 100_000));
        assert_eq!(CONN_RATE_RANGE, (0, 10_000));
        assert_eq!(CONN_BURST_RANGE, (0, 20_000));
        assert_eq!(CONN_MAX_QUEUED_RANGE, (0, 10_000));
        assert_eq!(CONN_QUEUE_TIMEOUT_MS_RANGE, (0, 60_000));
        assert_eq!(CONN_WAKE_RATE_RANGE, (0, 10_000));
        assert_eq!(CONN_WAKE_BURST_RANGE, (0, 20_000));
        assert_eq!(in_range(100_000, CONN_ACTIVE_LIMIT_RANGE), Some(100_000));
        assert_eq!(in_range(100_001, CONN_ACTIVE_LIMIT_RANGE), None);
    }

    /// 只配 `active_limit`：两个桶都不启用（不限速、不限唤醒），不会被零容量桶拒新。
    #[test]
    fn active_limit_alone_leaves_both_buckets_disabled() {
        let cfg = ConnQuotaConfig {
            active_limit: 8,
            ..ConnQuotaConfig::default()
        };
        let quota = EffectiveQuota::from_process(cfg);
        assert!(quota.enabled());
        assert!(
            !quota.connection_bucket_enabled(),
            "an all-zero connection bucket means unlimited, not zero capacity"
        );
        assert!(
            !quota.wake_bucket_enabled(),
            "an all-zero wake bucket means unlimited, not zero capacity"
        );
    }

    /// 显式非 0 才启用桶：任一项非 0 即按给定值判定。
    #[test]
    fn a_single_non_zero_field_enables_the_bucket() {
        let rate_only = EffectiveQuota::from_process(ConnQuotaConfig {
            active_limit: 8,
            connection_rate: 10,
            ..ConnQuotaConfig::default()
        });
        assert!(rate_only.connection_bucket_enabled());
        assert!(!rate_only.wake_bucket_enabled());

        let burst_only = EffectiveQuota::from_process(ConnQuotaConfig {
            active_limit: 8,
            wake_burst: 5,
            ..ConnQuotaConfig::default()
        });
        assert!(burst_only.wake_bucket_enabled());
        assert!(!burst_only.connection_bucket_enabled());
    }

    /// 启用后的 `burst = 0` 是「无突发、仅按速率匀速放行」：封顶与初值取 `max(rate, 1)`。
    ///
    /// 照旧把 `burst` 直接当容量时，`rate = 10`、`burst = 0` 的组合得到零容量桶，该库每条
    /// 新连接都会在 active 未满时被判 `rate_limited`：本用例把「按速率放行」钉在代码里。
    #[test]
    fn zero_burst_means_rate_only_not_zero_capacity() {
        let rate_only = EffectiveQuota::from_process(ConnQuotaConfig {
            active_limit: 8,
            connection_rate: 10,
            connection_burst: 0,
            wake_rate: 20,
            wake_burst: 0,
            ..ConnQuotaConfig::default()
        });
        assert!(rate_only.connection_bucket_enabled());
        assert_eq!(
            rate_only.connection_token_cap(),
            10,
            "a zero burst must cap the bucket at the configured rate, not at zero"
        );
        assert_eq!(
            rate_only.wake_token_cap(),
            20,
            "the wake bucket follows the same rate-only rule"
        );

        // `rate = 1` 时封顶仍是 1（`max(rate, 1)`），不会因为 0 突发退化成零容量。
        assert_eq!(token_cap(1, 0), 1);
        // 显式 burst 优先：桶容量按给定值，不按速率抬高。
        assert_eq!(token_cap(100, 5), 5);
        // 两项都为 0 = 不限：容量 0 表示「不启用桶」，调用方据此跳过桶判定。
        assert_eq!(token_cap(0, 0), 0);
    }
}
