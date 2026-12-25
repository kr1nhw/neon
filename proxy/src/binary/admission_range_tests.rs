//! 准入参数的 CLI 区间用例：每个参数的越界值在解析阶段即失败，边界值（下界/上界）通过。
//!
//! 表里同时钉住 `clap` 渲染的区间文本：区间常量改动后，用例会指出错误信息里的区间与部署文档
//! 的区间表（部署清单 §2.1）是否还一致。

use clap::Parser;
use clap::error::ErrorKind;

use super::ProxyCliArgs;

/// 一个准入参数的区间用例。
struct RangeCase {
    /// 长参数名：错误信息里必须出现它。
    flag: &'static str,
    /// `clap` 渲染的区间文本（`{下界}..={上界}`，无上界时止于 `..`）：错误信息里必须出现。
    bounds: &'static str,
    /// 边界值（下界、上界）：必须解析通过。
    accepted: &'static [&'static str],
    /// 越界值：必须在解析阶段被拒绝。
    rejected: &'static [&'static str],
}

/// 全部准入参数的区间表（与部署清单 §2.1「区间」列一致）。
const CASES: &[RangeCase] = &[
    // 闸门 1：未认证连接按来源 IP 的上限。
    RangeCase {
        flag: "--admission-per-ip-limit",
        bounds: "1..=1000",
        accepted: &["1", "1000"],
        rejected: &["0", "1001"],
    },
    // 进程级未认证并发上限：单进程「已 accept、未完成认证」的连接总数。
    RangeCase {
        flag: "--admission-unauth-global-limit",
        bounds: "64..=65536",
        accepted: &["64", "65536"],
        rejected: &["0", "63", "65537"],
    },
    // 未认证 IP 计数键 TTL：只有下界（既有解析器保留）。
    RangeCase {
        flag: "--admission-ip-counter-ttl-ms",
        bounds: "1000..",
        accepted: &["1000"],
        rejected: &["999"],
    },
    // 闸门 2：握手三段超时。
    RangeCase {
        flag: "--admission-tls-timeout-ms",
        bounds: "1000..=30000",
        accepted: &["1000", "30000"],
        rejected: &["999", "30001"],
    },
    RangeCase {
        flag: "--admission-startup-timeout-ms",
        bounds: "1000..=15000",
        accepted: &["1000", "15000"],
        rejected: &["999", "15001"],
    },
    RangeCase {
        flag: "--admission-auth-timeout-ms",
        bounds: "1000..=30000",
        accepted: &["1000", "30000"],
        rejected: &["999", "30001"],
    },
    // 闸门 2：握手报文长度上限。
    RangeCase {
        flag: "--admission-max-startup-bytes",
        bounds: "1024..=65536",
        accepted: &["1024", "65536"],
        rejected: &["1023", "65537"],
    },
    RangeCase {
        flag: "--admission-max-auth-bytes",
        bounds: "1024..=65536",
        accepted: &["1024", "65536"],
        rejected: &["1023", "65537"],
    },
    // 闸门 3 的进程级默认值：退避三项。
    RangeCase {
        flag: "--admission-backoff-base-ms",
        bounds: "10..=1000",
        accepted: &["10", "1000"],
        rejected: &["9", "1001"],
    },
    RangeCase {
        flag: "--admission-backoff-max-ms",
        bounds: "100..=10000",
        accepted: &["100", "10000"],
        rejected: &["99", "10001"],
    },
    RangeCase {
        flag: "--admission-backoff-threshold",
        bounds: "1..=100",
        accepted: &["1", "100"],
        rejected: &["0", "101"],
    },
    // 闸门 3 的进程级默认值：三维失败预算与统一失败延迟。
    RangeCase {
        flag: "--admission-auth-per-ip-failures-per-min",
        bounds: "1..=100",
        accepted: &["1", "100"],
        rejected: &["0", "101"],
    },
    RangeCase {
        flag: "--admission-auth-per-db-user-failures-per-min",
        bounds: "1..=200",
        accepted: &["1", "200"],
        rejected: &["0", "201"],
    },
    RangeCase {
        flag: "--admission-auth-per-db-failures-per-min",
        bounds: "10..=5000",
        accepted: &["10", "5000"],
        rejected: &["9", "5001"],
    },
    RangeCase {
        flag: "--admission-auth-fail-delay-base-ms",
        bounds: "0..=10000",
        accepted: &["0", "10000"],
        rejected: &["10001"],
    },
    // console 入口的来源 IP 阈值（既有解析器保留）。
    RangeCase {
        flag: "--admission-auth-console-per-ip-failures-per-min",
        bounds: "1..=1000",
        accepted: &["1", "1000"],
        rejected: &["0", "1001"],
    },
    // 准入路径的 Redis 单次脚本超时。
    RangeCase {
        flag: "--admission-redis-timeout-ms",
        bounds: "50..=5000",
        accepted: &["50", "5000"],
        rejected: &["49", "5001"],
    },
];

/// 越界值必须让进程在启动时失败（不是运行期才发现），错误信息带参数名与允许区间。
#[test]
fn out_of_bound_values_fail_the_startup_with_flag_and_range() {
    for case in CASES {
        for value in case.rejected {
            let err = ProxyCliArgs::try_parse_from(["proxy", case.flag, value])
                .err()
                .unwrap_or_else(|| panic!("{} = {value} must be rejected", case.flag));
            assert_eq!(
                err.kind(),
                ErrorKind::ValueValidation,
                "{} = {value} must be a value validation failure: {err}",
                case.flag
            );
            let message = err.to_string();
            assert!(
                message.contains(case.flag),
                "the error must name the parameter {}: {message}",
                case.flag
            );
            assert!(
                message.contains(case.bounds),
                "the error must carry the accepted range {} of {}: {message}",
                case.bounds,
                case.flag
            );
        }
    }
}

/// 边界值必须通过：下界与上界都是合法取值。
#[test]
fn boundary_values_pass_the_startup() {
    for case in CASES {
        for value in case.accepted {
            ProxyCliArgs::try_parse_from(["proxy", case.flag, value]).unwrap_or_else(|err| {
                panic!("{} = {value} must be accepted: {err}", case.flag);
            });
        }
    }
}
