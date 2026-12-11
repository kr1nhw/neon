//! 未认证并发上限的共享成员续期：续期周期与成员寿命的关系，以及成员被回收后的重新登记。
//!
//! guard 存活即占用：持有期间续期自己的成员；续期发现成员已不在时把它重新登记回共享集合，
//! 只有 guard Drop 中止本任务才停止。

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::rate_limiter::unauth_limiter::{IpCounterToken, SharedIpCounter};

/// `--admission-ip-counter-ttl-ms` 的下界（毫秒）。
///
/// 续期周期是成员寿命的一半，每条未认证连接的续期频率因此是 `2 / ip_counter_ttl`。未认证阶段
/// 最长约 25s（握手三段预算与控制面请求超时之和），成员寿命短于 1s 只会把每条连接的续期
/// 频率抬到 2 次/秒以上，不带来任何判定上的收益，因此进程入口拒绝更小的取值。
pub(crate) const MIN_IP_COUNTER_TTL_MS: u64 = 1000;

/// 进程入口对 `--admission-ip-counter-ttl-ms` 的解析器：低于 [`MIN_IP_COUNTER_TTL_MS`] 的取值
/// 在启动时报参数错误。
pub(crate) fn ip_counter_ttl_ms_parser() -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(MIN_IP_COUNTER_TTL_MS..)
}

/// 续期周期：成员寿命的一半，恒严格小于成员寿命。
///
/// 周期的最小粒度是 1ms，成员寿命因此不得小于 2ms；进程入口取的是更宽的下界
/// [`MIN_IP_COUNTER_TTL_MS`]。周期不带固定下限：带 1s 下限时，寿命不超过 2s 的成员会在自己的
/// 过期时刻之后才等到下一次续期，每周期都有一段时间对水位不可见。
pub(crate) fn renewal_interval(ttl: Duration) -> Duration {
    ttl / 2
}

/// 持有期间按 [`renewal_interval`] 续期共享成员，直到任务被 abort（guard Drop）。
pub(crate) async fn renew_held_member(
    counter: Arc<dyn SharedIpCounter>,
    ip: IpAddr,
    ttl: Duration,
    limit: u32,
    token: IpCounterToken,
) {
    let mut ticker = tokio::time::interval(renewal_interval(ttl));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 首个 tick 立即到期：进入时刚写过一次过期时刻，跳过它。
    ticker.tick().await;
    loop {
        ticker.tick().await;
        match counter.renew(ip, ttl, &token).await {
            // 成员已不在（键到期或被进入侧回收）：guard 仍持有这条连接的占用，重新登记。
            Ok(false) => reregister(&counter, ip, ttl, limit, &token).await,
            // 续期成功，或 Redis 抖动：下个周期再试。
            Ok(true) | Err(()) => {}
        }
    }
}

/// 把仍被持有的占用重新登记回共享集合。
///
/// 读改写顺序：先续期（脚本里带 `ZSCORE` 守卫，只刷新仍在集合里的成员），确认成员已不在之后
/// 才重新登记。重新登记走独立脚本，只写自己这一个成员（token 不变，不带 `XX`）并返回水位。
/// 这里不用进入脚本：进入脚本会先按过期时刻清掉同 IP 的其他成员，并把水位交给进入判定；
/// 而这条连接早已通过进入判定，重新登记只恢复共享水位里本就该有的那一份，不清理别人的成员，
/// 也不会撤销自己。
///
/// 重新登记后水位超过上限只记结构化事件：已建立的连接不受影响，超出的进入由后续进入判定拒绝。
async fn reregister(
    counter: &Arc<dyn SharedIpCounter>,
    ip: IpAddr,
    ttl: Duration,
    limit: u32,
    token: &IpCounterToken,
) {
    match counter.reregister(ip, ttl, token).await {
        Ok(active) if active > limit => tracing::warn!(
            gate = "unauth",
            reason = "shared_reregister_over_limit",
            ip = %ip,
            active,
            limit,
            "re-registered a held occupancy above the shared limit"
        ),
        Ok(_) => {}
        Err(()) => tracing::warn!(
            gate = "unauth",
            reason = "shared_reregister_failed",
            ip = %ip,
            "shared occupancy could not be re-registered, retrying next tick"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{MIN_IP_COUNTER_TTL_MS, ip_counter_ttl_ms_parser, renewal_interval};
    use std::time::Duration;

    /// 续期周期恒为成员寿命的一半：严格小于寿命，且不为零（寿命不小于 2ms）。
    #[test]
    fn renewal_interval_is_strictly_below_the_member_lifetime() {
        for ttl_ms in [2, 3, 1_000, 2_000, 30_000] {
            let ttl = Duration::from_millis(ttl_ms);
            let interval = renewal_interval(ttl);
            assert!(
                !interval.is_zero(),
                "the interval must not be zero for a {ttl:?} lifetime"
            );
            assert!(
                interval < ttl,
                "the interval {interval:?} must be strictly below the lifetime {ttl:?}"
            );
            assert_eq!(interval, ttl / 2);
        }
    }

    /// 进程入口拒绝低于下界的成员寿命；等于下界的取值照常接受。
    #[test]
    fn ip_counter_ttl_below_the_floor_is_rejected_by_the_cli() {
        let command = || {
            clap::Command::new("proxy").arg(
                clap::Arg::new("ttl")
                    .long("admission-ip-counter-ttl-ms")
                    .value_parser(ip_counter_ttl_ms_parser()),
            )
        };

        let floor = MIN_IP_COUNTER_TTL_MS.to_string();
        let accepted = command()
            .try_get_matches_from(["proxy", "--admission-ip-counter-ttl-ms", &floor])
            .expect("the lower bound itself is a valid lifetime");
        assert_eq!(
            accepted.get_one::<u64>("ttl"),
            Some(&MIN_IP_COUNTER_TTL_MS)
        );

        let err = command()
            .try_get_matches_from(["proxy", "--admission-ip-counter-ttl-ms", "999"])
            .expect_err("a lifetime below the lower bound must be rejected");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ValueValidation,
            "the rejection must be a value validation error: {err}"
        );
    }
}
