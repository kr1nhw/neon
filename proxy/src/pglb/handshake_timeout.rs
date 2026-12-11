//! 外层握手总超时（`handshake_timeout`）的记账：同样是握手预算耗尽。

use crate::admission::runtime::AdmissionRuntime;
use crate::context::RequestContext;
use crate::pglb::record_handshake_rejection;
use crate::proxy::handshake_guard::HandshakeBudgetError;

/// 握手总超时命中：按 `reason=handshake_budget` 记拒绝，并落超时时刻所在阶段的耗时观测。
///
/// 各阶段的预算各自封顶，但它们之和可能超过 `handshake_timeout`（例如运维把它调到小于
/// `startup_timeout + tls_timeout`）；此时外层超时先到，被它取消的那次阶段读取不会落任何
/// 观测与拒绝记录。这里按握手当前所处的阶段补上，慢连接占住连接的时长才在指标里可见。
pub(crate) fn record_handshake_timeout(
    admission: &AdmissionRuntime,
    entry: crate::admission::AdmissionEntry,
    ctx: &RequestContext,
    handshake_started: tokio::time::Instant,
) {
    let stage = ctx.handshake_stage();
    crate::metrics::observe_handshake(stage, handshake_started.elapsed().as_secs_f64());
    record_handshake_rejection(
        admission,
        entry,
        ctx,
        &HandshakeBudgetError::Timeout { stage },
        None,
        None,
    );
}
