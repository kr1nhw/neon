//! 分闸门短路：运行参数快照里的两个开关，只改变对应阶段的判定强度，不改变其余阶段。
//!
//! - `unauth_limit_short_circuit`（默认 false）：未认证并发上限命中即放行——仍占/还本地槽位，
//!   不判上限、不打 Redis、不记拒绝（与停机开关的放通路径同口径）；
//! - `handshake_budget_short_circuit`（默认 false）：只允许 S1 形态——把 TLS/Startup/Auth 阶段预算与
//!   外层握手总超时统一放大 ×10、封顶 60s，**不提供全放通**：超时的连接仍在放大后的预算处
//!   断开并记握手预算拒绝，slowloris 停留有界；报文上限不放大（资源保护不放宽）。
//! - 认证失败预算段已由停机开关 `lb:proxy:admission:stop` 全局短路覆盖，不在此列。
//!
//! 开关状态变化打 WARN（`event = "admission_short_circuit"`）并落 gauge
//! `admission_short_circuit_enabled{scopes="1"|"2"}`（0/1）。
//!
//! 运行参数快照的字段名 `unauth_limit_short_circuit` / `handshake_budget_short_circuit` 随本批次发布，
//! 与拒绝原因命名保持一致；本模块内部标识符统一用 `scope`。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::proxy::handshake_guard::HandshakeBudget;

/// 预算放大倍数与封顶（S1：放大但不放通）。
const AMPLIFY_FACTOR: u32 = 10;
const AMPLIFY_CAP: Duration = Duration::from_secs(60);

/// 短路开关的指标标签（`scopes` 值域："1" 未认证并发上限、"2" 握手预算放大）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, measured::FixedCardinalityLabel)]
#[label(singleton = "scopes")]
pub(crate) enum ShortCircuitScope {
    #[label(rename = "1")]
    Scope1,
    #[label(rename = "2")]
    Scope2,
}

impl ShortCircuitScope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Scope1 => "1",
            Self::Scope2 => "2",
        }
    }
}

/// 分阶段短路状态（进程内原子标志，由 1s 循环从运行参数快照刷新）。
#[derive(Debug)]
pub(crate) struct ShortCircuit {
    scope1: AtomicBool,
    scope2: AtomicBool,
}

impl ShortCircuit {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            scope1: AtomicBool::new(false),
            scope2: AtomicBool::new(false),
        })
    }

    /// 阶段 1 短路：未认证并发上限命中即放行（热路径只读原子标志）。
    pub(crate) fn scope1_enabled(&self) -> bool {
        self.scope1.load(Ordering::Relaxed)
    }

    /// 阶段 2 短路：握手预算放大（不是放通）。
    pub(crate) fn scope2_enabled(&self) -> bool {
        self.scope2.load(Ordering::Relaxed)
    }

    /// 用一次快照解析结果刷新两个开关；状态变化打 WARN 并落 gauge。
    pub(crate) fn apply(&self, scope1: bool, scope2: bool) {
        self.store(ShortCircuitScope::Scope1, &self.scope1, scope1);
        self.store(ShortCircuitScope::Scope2, &self.scope2, scope2);
    }

    fn store(&self, scope: ShortCircuitScope, cell: &AtomicBool, next: bool) {
        let previous = cell.swap(next, Ordering::Relaxed);
        if previous != next {
            tracing::warn!(
                event = "admission_short_circuit",
                scopes = scope.as_str(),
                enabled = next,
                "admission scope short-circuit state changed"
            );
            crate::metrics::set_short_circuit_enabled(scope, next);
        }
    }
}

/// 单个时长放大：×10、封顶 60s（饱和乘法，不回绕）。
pub(crate) fn amplify_duration(base: Duration) -> Duration {
    base.saturating_mul(AMPLIFY_FACTOR).min(AMPLIFY_CAP)
}

/// 握手预算放大：只放大三段超时；报文上限原样保留（资源保护不放宽）。
pub(crate) fn amplify_budget(budget: HandshakeBudget) -> HandshakeBudget {
    HandshakeBudget {
        tls_timeout: amplify_duration(budget.tls_timeout),
        startup_timeout: amplify_duration(budget.startup_timeout),
        auth_timeout: amplify_duration(budget.auth_timeout),
        ..budget
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{ShortCircuit, amplify_budget, amplify_duration};
    use crate::proxy::handshake_guard::HandshakeBudget;

    #[test]
    fn short_circuit_is_off_by_default() {
        let sc = ShortCircuit::new();
        assert!(!sc.scope1_enabled());
        assert!(!sc.scope2_enabled());
    }

    /// 放大 ×10、封顶 60s：小预算放大，大预算封顶，零预算仍为零。
    #[test]
    fn amplification_multiplies_and_caps() {
        assert_eq!(
            amplify_duration(Duration::from_secs(1)),
            Duration::from_secs(10)
        );
        assert_eq!(
            amplify_duration(Duration::from_secs(5)),
            Duration::from_secs(50)
        );
        assert_eq!(
            amplify_duration(Duration::from_secs(10)),
            Duration::from_secs(60)
        );
        assert_eq!(
            amplify_duration(Duration::from_secs(600)),
            Duration::from_secs(60)
        );
        assert_eq!(amplify_duration(Duration::ZERO), Duration::ZERO);
    }

    /// 预算放大只动三段超时，报文上限不变（S1 不放宽资源保护）。
    #[test]
    fn amplification_keeps_message_limits() {
        let budget = HandshakeBudget {
            tls_timeout: Duration::from_secs(10),
            startup_timeout: Duration::from_secs(5),
            auth_timeout: Duration::from_secs(10),
            max_startup_bytes: 10240,
            max_auth_bytes: 10240,
        };
        let amplified = amplify_budget(budget);
        assert_eq!(amplified.tls_timeout, Duration::from_secs(60));
        assert_eq!(amplified.startup_timeout, Duration::from_secs(50));
        assert_eq!(amplified.auth_timeout, Duration::from_secs(60));
        assert_eq!(amplified.max_startup_bytes, 10240);
        assert_eq!(amplified.max_auth_bytes, 10240);
    }
}

