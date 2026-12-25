//! 拒绝事件的颗粒度补充：库作用域是否已确定、握手预算拒绝发生在哪个阶段。
//!
//! 指标口径保持不变：`admission_rejected_total{reason,db_id}` 的标签集合与取值域都不动
//! （库未确定时 `db_id` 仍是 `-`），`reason="handshake_budget"` 也不新增 `stage` 标签
//! （阶段观测量仍在握手耗时直方图里）。因此这里补的两个字段只进结构化拒绝事件，不让看板
//! 与基数跟着变。
//!
//! - `db_scope_known`：`false` 表示判定发生在库确定之前，此时 `db_id` 必然是 `-`；
//!   `true` 表示库已确定，此时 `db_id="-"` 只表示标识取值为空。两种情况不再混在一起。
//! - `handshake_stage`：握手预算拒绝发生在哪一个阶段（`tls`/`startup`/`auth`）；非握手预算
//!   的拒绝落 `-`（该字段对它们不适用）。
//!
//! 字段取值域见 [`crate::admission::AdmissionEvent`]；写入点只有
//! [`crate::pglb::record_handshake_rejection`] 与各准入拒绝路径。

use crate::admission::{AdmissionEntry, AdmissionEvent, RejectReason};
use crate::context::RequestContext;
use crate::proxy::handshake_guard::HandshakeBudgetError;

/// `db_scope_known` 字段取值。
pub(crate) fn db_scope_known_field(known: bool) -> &'static str {
    if known {
        "true"
    } else {
        "false"
    }
}

/// 事件 `db_id` 取值：空串按 `-` 落，与指标标签的占位语义一致。
///
/// 取值域仍是「库标识 / `-`」，`-` 是「未确定」还是「已确定但为空」由 `db_scope_known` 区分。
pub(crate) fn event_db_id(db_id: &str) -> &str {
    if db_id.is_empty() { "-" } else { db_id }
}

/// 握手预算耗尽的结构化拒绝事件（握手段与 Auth 段共用）。
///
/// `db_id`/`role` 为 `None` 表示该阶段还没解析出库实例与角色：`db_id` 落 `-`、
/// `db_scope_known=false`。`active` 固定 0（握手预算不按并发水位判定），`limit` 取报文上限
/// （超时为 0，见 [`HandshakeBudgetError::limit_hint`]）。
pub(crate) fn handshake_reject_event(
    ctx: &RequestContext,
    entry: AdmissionEntry,
    budget_err: &HandshakeBudgetError,
    db_id: Option<&str>,
    role: Option<&str>,
) -> AdmissionEvent {
    AdmissionEvent::from_context_with(
        ctx,
        RejectReason::HandshakeBudget,
        0,
        budget_err.limit_hint(),
        event_db_id(db_id.unwrap_or("")),
        db_id.is_some(),
        role.unwrap_or("-"),
        entry,
    )
    .with_handshake_stage(budget_err.stage())
}

#[cfg(test)]
mod tests {
    use super::{db_scope_known_field, event_db_id, handshake_reject_event};
    use crate::admission::AdmissionEntry;
    use crate::proxy::handshake_guard::{HandshakeBudgetError, HandshakeStage};

    /// 三种握手阶段的拒绝事件各带自己的 `handshake_stage`；库未确定时 `db_scope_known=false`。
    ///
    /// 这是「闸门 2 拒绝计数不分阶段」的读法收口：指标仍只有
    /// `reason="handshake_budget"`，阶段从事件的 `handshake_stage` 读。
    #[test]
    fn handshake_rejection_events_carry_the_exhausted_stage() {
        let ctx = crate::context::RequestContext::test();
        let cases = [
            HandshakeBudgetError::Timeout {
                stage: HandshakeStage::Tls,
            },
            HandshakeBudgetError::StartupTooLarge {
                actual: 20_480,
                limit: 10_240,
            },
            HandshakeBudgetError::AuthTooLarge {
                actual: 20_480,
                limit: 10_240,
            },
        ];
        let expected = ["tls", "startup", "auth"];

        for (budget_err, stage) in std::iter::zip(cases, expected) {
            let event = handshake_reject_event(&ctx, AdmissionEntry::Tcp, &budget_err, None, None);
            assert_eq!(
                event.field("handshake_stage"),
                Some(stage),
                "the exhausted stage must be readable from the event: {budget_err:?}"
            );
            assert_eq!(
                event.field("db_scope_known"),
                Some("false"),
                "label-less auth-stage rejects still happen before the db is known"
            );
            assert_eq!(event.field("db_id"), Some("-"));
        }
    }

    /// 库已确定时 `db_scope_known=true`；标识取值为空落 `-` 但仍算「已确定」。
    #[test]
    fn known_db_scope_is_marked_even_when_the_value_is_empty() {
        let ctx = crate::context::RequestContext::test();
        let budget_err = HandshakeBudgetError::Timeout {
            stage: HandshakeStage::Auth,
        };
        let known = handshake_reject_event(
            &ctx,
            AdmissionEntry::Tcp,
            &budget_err,
            Some("db-42"),
            Some("app_rw"),
        );
        assert_eq!(known.field("db_scope_known"), Some("true"));
        assert_eq!(known.field("db_id"), Some("db-42"));

        let empty = handshake_reject_event(
            &ctx,
            AdmissionEntry::Tcp,
            &budget_err,
            Some(""),
            Some("app_rw"),
        );
        assert_eq!(
            empty.field("db_scope_known"),
            Some("true"),
            "an empty scope is still a decided scope"
        );
        assert_eq!(empty.field("db_id"), Some("-"));
    }

    /// 字段取值域：`db_scope_known` 只有 true/false，`db_id` 空串归 `-`。
    #[test]
    fn field_value_domains_cover_the_contract() {
        assert_eq!(
            [db_scope_known_field(true), db_scope_known_field(false)],
            ["true", "false"]
        );
        assert_eq!(event_db_id(""), "-");
        assert_eq!(event_db_id("db-42"), "db-42");
    }
}
