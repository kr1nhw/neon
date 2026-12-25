//! 控制面下发 `auth_guard` 段的取值守卫。
//!
//! admin 侧已经按区间与跨字段关系校验过一次（`EndpointAuthGuardPolicyProvider`），这里再守
//! 一道的原因：数据面只信任 wire 形状，不信任对端版本。控制面换版本、灰度期两端不一致、
//! 或者有人手工构造响应时，`per_ip_failures_per_min = 0` 会让 `count <= 0` 恒假、
//! **所有**认证请求被拒；`per_db = 0` 同理。这类值必须是「回退默认」而不是「按 0 执行」。
//!
//! 口径与 admin 侧一致：单项越界回退该项默认值；退避上下界倒置成对回退；单库内用户名预算
//! 大于单库预算时成对回退。差异只在一处：admin 侧写配置时告警，这里每次判定发现异常都告警
//! 一次（`event = "auth_guard_segment_clamped"`），因为数据面拿不到「配置写入」这个时点。

use crate::admission::AuthGuardConfig;
use crate::control_plane::messages::AuthGuardPolicy;

/// 七个字段的允许区间（与配置中心键的区间一致，单位见字段名）。
///
/// 进程入口的 `--admission-*` 参数复用同一组区间（见 `binary/admission_args.rs`）：进程默认值与
/// 控制面下发的值共用一个边界，运维从 CLI 调紧或放宽时不会碰上比下发更松的口子。
pub(crate) const PER_IP_RANGE: (u64, u64) = (1, 100);
pub(crate) const PER_DB_USER_RANGE: (u64, u64) = (1, 200);
pub(crate) const PER_DB_RANGE: (u64, u64) = (10, 5000);
pub(crate) const BACKOFF_BASE_RANGE: (u64, u64) = (10, 1000);
pub(crate) const BACKOFF_MAX_RANGE: (u64, u64) = (100, 10_000);
pub(crate) const BACKOFF_THRESHOLD_RANGE: (u64, u64) = (1, 100);
pub(crate) const FAIL_DELAY_RANGE: (u64, u64) = (0, 10_000);

/// 把一次下发段收口成生效配置：越界项回退默认值，倒置的成对字段整对回退。
///
/// `defaults` 是进程配置（也是 admin 侧铺底值的兜底真源）。
pub(crate) fn sanitize(policy: &AuthGuardPolicy, defaults: AuthGuardConfig) -> AuthGuardConfig {
    let per_ip = fallback_if_out_of_range(
        "per_ip_failures_per_min",
        u64::from(policy.per_ip_failures_per_min),
        PER_IP_RANGE,
        u64::from(defaults.per_ip_failures_per_min),
    );
    let per_db_user = fallback_if_out_of_range(
        "per_db_user_failures_per_min",
        u64::from(policy.per_db_user_failures_per_min),
        PER_DB_USER_RANGE,
        u64::from(defaults.per_db_user_failures_per_min),
    );
    let per_db = fallback_if_out_of_range(
        "per_db_failures_per_min",
        u64::from(policy.per_db_failures_per_min),
        PER_DB_RANGE,
        u64::from(defaults.per_db_failures_per_min),
    );
    let backoff_base = fallback_if_out_of_range(
        "backoff_base_ms",
        policy.backoff_base_ms,
        BACKOFF_BASE_RANGE,
        defaults.backoff_base_ms,
    );
    let backoff_max = fallback_if_out_of_range(
        "backoff_max_ms",
        policy.backoff_max_ms,
        BACKOFF_MAX_RANGE,
        defaults.backoff_max_ms,
    );
    let backoff_threshold = fallback_if_out_of_range(
        "backoff_threshold",
        u64::from(policy.backoff_threshold),
        BACKOFF_THRESHOLD_RANGE,
        u64::from(defaults.backoff_threshold),
    );
    let fail_delay = fallback_if_out_of_range(
        "fail_delay_base_ms",
        policy.fail_delay_base_ms,
        FAIL_DELAY_RANGE,
        defaults.fail_delay_base_ms,
    );

    // 退避上下界倒置：整对回退，避免出现「base 比 max 还大」的语义空洞。
    let (backoff_base, backoff_max) = if backoff_base > backoff_max {
        warn_pair(
            "backoff-inverted",
            "backoff_base_ms",
            backoff_base,
            "backoff_max_ms",
            backoff_max,
        );
        (defaults.backoff_base_ms, defaults.backoff_max_ms)
    } else {
        (backoff_base, backoff_max)
    };

    // 预算层级倒置：单库内用户名预算不得大于单库预算（内层嵌在外层里）。
    let (per_db_user, per_db) = if per_db_user > per_db {
        warn_pair(
            "budget-inconsistent",
            "per_db_user_failures_per_min",
            per_db_user,
            "per_db_failures_per_min",
            per_db,
        );
        (
            u64::from(defaults.per_db_user_failures_per_min),
            u64::from(defaults.per_db_failures_per_min),
        )
    } else {
        (per_db_user, per_db)
    };

    AuthGuardConfig {
        per_ip_failures_per_min: per_ip as u32,
        per_db_user_failures_per_min: per_db_user as u32,
        per_db_failures_per_min: per_db as u32,
        backoff_base_ms: backoff_base,
        backoff_max_ms: backoff_max,
        fail_delay_base_ms: fail_delay,
        backoff_threshold: backoff_threshold as u32,
    }
}

/// 单项区间校验：越界回退默认值并留一条可定位的 WARN（不是把值钳到边界）。
fn fallback_if_out_of_range(
    field: &'static str,
    value: u64,
    range: (u64, u64),
    default: u64,
) -> u64 {
    if value < range.0 || value > range.1 {
        tracing::warn!(
            event = "auth_guard_segment_clamped",
            field,
            value,
            min = range.0,
            max = range.1,
            fallback = default,
            "auth_guard segment value out of range; falling back to the process default"
        );
        return default;
    }
    value
}

/// 成对字段倒置：两条字段一起回退默认值。
fn warn_pair(
    reason: &'static str,
    first: &'static str,
    first_value: u64,
    second: &'static str,
    second_value: u64,
) {
    tracing::warn!(
        event = "auth_guard_segment_clamped",
        reason,
        first,
        first_value,
        second,
        second_value,
        "auth_guard segment fields are inconsistent; falling back to the process defaults"
    );
}

#[cfg(test)]
mod tests {
    use super::sanitize;
    use crate::admission::AuthGuardConfig;
    use crate::control_plane::messages::AuthGuardPolicy;

    fn defaults() -> AuthGuardConfig {
        AuthGuardConfig {
            per_ip_failures_per_min: 10,
            per_db_user_failures_per_min: 10,
            per_db_failures_per_min: 100,
            backoff_base_ms: 100,
            backoff_max_ms: 5000,
            fail_delay_base_ms: 100,
            backoff_threshold: 3,
        }
    }

    fn policy(
        per_ip: u32,
        per_db_user: u32,
        per_db: u32,
        base: u64,
        max: u64,
        threshold: u32,
        fail_delay: u64,
    ) -> AuthGuardPolicy {
        AuthGuardPolicy {
            per_ip_failures_per_min: per_ip,
            per_db_user_failures_per_min: per_db_user,
            per_db_failures_per_min: per_db,
            backoff_base_ms: base,
            backoff_max_ms: max,
            backoff_threshold: threshold,
            fail_delay_base_ms: fail_delay,
        }
    }

    /// 段内值都在区间内时原样生效（含区间端点）。
    #[test]
    fn in_range_values_pass_through() {
        let effective = sanitize(&policy(7, 9, 111, 50, 900, 5, 250), defaults());
        assert_eq!(effective.per_ip_failures_per_min, 7);
        assert_eq!(effective.per_db_user_failures_per_min, 9);
        assert_eq!(effective.per_db_failures_per_min, 111);
        assert_eq!(effective.backoff_base_ms, 50);
        assert_eq!(effective.backoff_max_ms, 900);
        assert_eq!(effective.backoff_threshold, 5);
        assert_eq!(effective.fail_delay_base_ms, 250);

        let boundary = sanitize(&policy(100, 200, 5000, 1000, 10_000, 100, 0), defaults());
        assert_eq!(boundary.per_ip_failures_per_min, 100);
        assert_eq!(boundary.per_db_user_failures_per_min, 200);
        assert_eq!(boundary.per_db_failures_per_min, 5000);
        assert_eq!(boundary.backoff_base_ms, 1000);
        assert_eq!(boundary.backoff_max_ms, 10_000);
        assert_eq!(boundary.backoff_threshold, 100);
        assert_eq!(boundary.fail_delay_base_ms, 0);
    }

    /// `per_ip = 0` 会让判定恒为「达限」，必须回退默认值而不是按 0 执行。
    #[test]
    fn zero_budget_is_clamped_to_default() {
        let effective = sanitize(&policy(0, 0, 10, 100, 5000, 3, 100), defaults());
        assert_eq!(effective.per_ip_failures_per_min, 10);
        assert_eq!(effective.per_db_user_failures_per_min, 10);
    }

    /// 每一项越界都只影响自己，其它字段保持段内值。
    #[test]
    fn single_field_out_of_range_only_resets_that_field() {
        let effective = sanitize(&policy(7, 9, 5001, 50, 900, 5, 250), defaults());
        assert_eq!(effective.per_db_failures_per_min, 100);
        assert_eq!(effective.per_ip_failures_per_min, 7);
        assert_eq!(effective.per_db_user_failures_per_min, 9);

        let too_small = sanitize(&policy(7, 9, 9, 5, 900, 5, 250), defaults());
        assert_eq!(too_small.per_db_failures_per_min, 100);
        assert_eq!(too_small.backoff_base_ms, 100);

        let too_large = sanitize(&policy(7, 9, 111, 50, 10_001, 5, 250), defaults());
        assert_eq!(too_large.backoff_max_ms, 5000);
        assert_eq!(too_large.per_db_failures_per_min, 111);
    }

    /// 退避上下界倒置：整对回退默认值，不用倒置的任一值。
    #[test]
    fn inverted_backoff_pair_falls_back_together() {
        let effective = sanitize(&policy(10, 10, 100, 900, 500, 3, 100), defaults());
        assert_eq!(effective.backoff_base_ms, 100);
        assert_eq!(effective.backoff_max_ms, 5000);
        assert_eq!(effective.per_ip_failures_per_min, 10);
    }

    /// 单库内用户名预算大于单库预算：成对回退，`per_ip` 不参与层级比较。
    #[test]
    fn inverted_budget_hierarchy_falls_back_together() {
        let effective = sanitize(&policy(7, 200, 10, 50, 900, 5, 250), defaults());
        assert_eq!(effective.per_db_user_failures_per_min, 10);
        assert_eq!(effective.per_db_failures_per_min, 100);
        assert_eq!(effective.per_ip_failures_per_min, 7);
        assert_eq!(effective.backoff_base_ms, 50);
    }

    /// 单项越界把一对字段推成倒置时，按倒置口径再收一次（不会把 base 留在 max 之上）。
    #[test]
    fn clamped_value_can_no_longer_invert_the_pair() {
        let effective = sanitize(&policy(10, 10, 100, 5000, 100, 3, 100), defaults());
        // base 5000 越界 → 回退 100；max 100 合法 → 100；两者不再倒置。
        assert_eq!(effective.backoff_base_ms, 100);
        assert_eq!(effective.backoff_max_ms, 100);
    }

    /// 段内值合法但触发另一处跨字段关系时，只回退该对字段。
    #[test]
    fn hierarchy_check_uses_clamped_values() {
        let effective = sanitize(&policy(10, 300, 100, 100, 5000, 3, 100), defaults());
        assert_eq!(effective.per_db_user_failures_per_min, 10);
        assert_eq!(effective.per_db_failures_per_min, 100);
    }
}
