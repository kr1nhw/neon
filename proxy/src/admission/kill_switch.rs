//! 准入停机开关：运维置位一个共享 Redis 键后，未认证并发上限与认证失败预算在下一个 1s 周期放通。
//!
//! 为什么要有：三层准入限制都是数据面热路径上的判定，误伤（NAT 共出口、客户端重连风暴、
//! 参数配错）时没有开关就只能整体回滚镜像。开关放在 Redis 而不是配置中心，是因为
//! 配置中心改值要经 admin 前缀缓存与 Proxy 的 access-control 缓存，最坏分钟级才生效；
//! 这里的键由已有的 1s 观测循环轮询，代价是一次 `GET`，秒级生效。
//!
//! 语义边界：
//! - 只短路未认证并发上限与认证失败预算，**不**放通握手预算的握手超时
//!   与报文上限——那三条是连接级的资源保护，误伤面小且放通会带来慢连接堆积；
//! - 放通期间仍做本地计数与观测（未认证并发上限继续占本地槽位），恢复后计数从当前状态继续，
//!   不会因为放通期没记账而出现「刚恢复就全量放通」；
//! - 未接共享 Redis（本地账本模式）时开关恒为关闭，行为与没有开关一致。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// 停机开关的共享 Redis 键；值为 `1`/`true`/`on`（大小写不敏感）视为放通。
pub(crate) const ADMISSION_STOP_KEY: &str = "lb:proxy:admission:stop";

/// 视为「放通」的键值；其它值或不存在的键都是正常判定。
const STOP_VALUES: [&str; 3] = ["1", "true", "on"];

/// 未认证并发上限与认证失败预算的停机开关（进程内原子标志，由 1s 循环从共享 Redis 刷新）。
#[derive(Debug)]
pub(crate) struct KillSwitch {
    stopped: AtomicBool,
}

impl KillSwitch {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            stopped: AtomicBool::new(false),
        })
    }

    /// 当前是否处于放通状态（热路径只读这个原子标志，不触 Redis）。
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    /// 用一次 `GET` 的原始值刷新开关状态；返回刷新后的状态。
    ///
    /// 键不存在、取值为空或无法识别的值都按「未放通」处理：开关失效时回到正常判定，
    /// 不会因为 Redis 抖动把闸门永久放开。
    pub(crate) fn apply(&self, raw: Option<&str>) -> bool {
        let next = raw.is_some_and(|value| {
            let value = value.trim().to_ascii_lowercase();
            STOP_VALUES.contains(&value.as_str())
        });
        self.store(next)
    }

    fn store(&self, next: bool) -> bool {
        let previous = self.stopped.swap(next, Ordering::Relaxed);
        if previous != next {
            tracing::warn!(
                event = "admission_kill_switch",
                key = ADMISSION_STOP_KEY,
                stopped = next,
                "admission kill switch state changed; gates 1/3 are bypassed while stopped"
            );
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::KillSwitch;

    #[test]
    fn switch_is_off_by_default() {
        assert!(!KillSwitch::new().is_stopped());
    }

    #[test]
    fn recognises_stop_values_case_insensitively() {
        let switch = KillSwitch::new();
        for value in ["1", "true", "TRUE", "on", " On "] {
            assert!(switch.apply(Some(value)), "value {value} must stop the gates");
        }
        for value in ["0", "false", "off", "", "  ", "enabled"] {
            assert!(!switch.apply(Some(value)), "value {value} must keep the gates");
        }
    }

    /// 键不存在（Redis 抖动、被误删）时回到正常判定，不能停在放通状态。
    #[test]
    fn missing_key_resumes_the_gates() {
        let switch = KillSwitch::new();
        assert!(switch.apply(Some("1")));
        assert!(!switch.apply(None));
        assert!(!switch.is_stopped());
    }
}
