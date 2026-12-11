//! 握手预算错误到 [`crate::error::ErrorKind`] 的唯一映射。
//!
//! 握手段、SASL 认证段与认证错误三处都要把 [`HandshakeBudgetError`] 归到对客错误类型：
//! 只要有第二处分叉，同一次「认证报文超长」就会在握手段记成 `ratelimit`、在认证段记成
//! `clientdisconnect`，结构化日志、请求级 parquet 的 `error_kind` 与告警判读三处取相反口径。
//!
//! 判据只有 [`HandshakeBudgetError::is_exhausted`]：预算真的耗尽（阶段超时、报文超长）是
//! 准入拒绝 → [`ErrorKind::RateLimit`]；`StageFailed`（阶段内断连/重置、TLS 协商失败、协议
//! 错误）是连接失败 → [`ErrorKind::ClientDisconnect`]，不计成限流。

use crate::error::ErrorKind;
use crate::proxy::handshake_guard::HandshakeBudgetError;

impl From<&HandshakeBudgetError> for ErrorKind {
    fn from(err: &HandshakeBudgetError) -> Self {
        if err.is_exhausted() {
            Self::RateLimit
        } else {
            Self::ClientDisconnect
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorKind;
    use crate::proxy::handshake_guard::{HandshakeBudgetError, HandshakeStage};

    /// 报文超长（Auth 段）也是预算耗尽：必须与 Startup 段同归 `ratelimit`。
    #[test]
    fn oversized_auth_message_is_a_rate_limit() {
        let err = HandshakeBudgetError::AuthTooLarge {
            actual: 20480,
            limit: 10240,
        };
        assert_eq!(ErrorKind::from(&err), ErrorKind::RateLimit);
    }

    /// 阶段内失败（断连 / TLS / 协议错误）不是准入拒绝。
    #[test]
    fn in_stage_failure_is_a_client_disconnect() {
        let err = HandshakeBudgetError::StageFailed {
            stage: HandshakeStage::Auth,
            reason: "connection reset by peer".to_owned(),
        };
        assert_eq!(ErrorKind::from(&err), ErrorKind::ClientDisconnect);
    }

    /// SASL 认证段与认证错误必须共用同一份映射：两处各自按 `is_timeout()` 分流会让
    /// `AuthTooLarge` 在认证段被记成 clientdisconnect。
    #[test]
    fn sasl_and_auth_stages_share_the_mapping() {
        use crate::auth::AuthError;
        use crate::error::ReportableError;
        use crate::sasl;

        let too_large = HandshakeBudgetError::AuthTooLarge {
            actual: 20480,
            limit: 10240,
        };
        let sasl_err = sasl::Error::HandshakeBudget(too_large);
        assert_eq!(sasl_err.get_error_kind(), ErrorKind::RateLimit);
        assert_eq!(
            AuthError::Sasl(sasl_err).get_error_kind(),
            ErrorKind::RateLimit,
            "the auth stage must classify an oversized auth message as a rate limit"
        );

        let stage_failed = HandshakeBudgetError::StageFailed {
            stage: HandshakeStage::Auth,
            reason: "early eof".to_owned(),
        };
        assert_eq!(
            AuthError::HandshakeBudget(stage_failed).get_error_kind(),
            ErrorKind::ClientDisconnect,
            "an in-stage failure must not be settled as a rate limit"
        );
    }
}
