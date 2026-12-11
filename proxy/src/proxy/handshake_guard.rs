//! 握手预算：握手预算（TLS / Startup / Auth 三阶段超时 + 报文长度上限）。

use std::fmt;
use std::time::Duration;

use thiserror::Error;

use crate::pqproto::ReadMessageError;

/// 握手阶段；取值即握手阶段耗时观测的 `stage` 标签值域。
#[derive(Clone, Copy, Debug, PartialEq, Eq, measured::FixedCardinalityLabel)]
#[label(singleton = "stage")]
pub(crate) enum HandshakeStage {
    Tls,
    Startup,
    Auth,
}

impl HandshakeStage {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Startup => "startup",
            Self::Auth => "auth",
        }
    }
}

impl fmt::Display for HandshakeStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 三阶段预算与报文上限（来自进程配置）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HandshakeBudget {
    pub(crate) tls_timeout: Duration,
    pub(crate) startup_timeout: Duration,
    pub(crate) auth_timeout: Duration,
    pub(crate) max_startup_bytes: usize,
    pub(crate) max_auth_bytes: usize,
}

impl Default for HandshakeBudget {
    /// 进程默认值 = 计划 §4.1。
    fn default() -> Self {
        Self {
            tls_timeout: Duration::from_secs(10),
            startup_timeout: Duration::from_secs(5),
            auth_timeout: Duration::from_secs(10),
            max_startup_bytes: 10 * 1024,
            max_auth_bytes: 10 * 1024,
        }
    }
}

/// 握手预算拒绝：阶段超时、阶段失败（断连/TLS/协议错误）或报文超长。
///
/// 对客一律按 `reason=handshake_budget` 拒绝；`StageFailed` 保留真实失败原因，
/// 供日志与错误分类使用（不把内部错误写进对客报文）。
#[derive(Debug, Error)]
pub(crate) enum HandshakeBudgetError {
    #[error("{stage} stage exceeded budget")]
    Timeout { stage: HandshakeStage },
    #[error("{stage} stage failed: {reason}")]
    StageFailed {
        stage: HandshakeStage,
        reason: String,
    },
    #[error("startup message too large: {actual} > {limit}")]
    StartupTooLarge { actual: usize, limit: usize },
    #[error("auth message too large: {actual} > {limit}")]
    AuthTooLarge { actual: usize, limit: usize },
}

impl HandshakeBudgetError {
    pub(crate) fn stage(&self) -> HandshakeStage {
        match self {
            Self::Timeout { stage } | Self::StageFailed { stage, .. } => *stage,
            Self::StartupTooLarge { .. } => HandshakeStage::Startup,
            Self::AuthTooLarge { .. } => HandshakeStage::Auth,
        }
    }

    /// 是否真的超时（`StageFailed` 是断连/TLS/协议错误，不能被结算成超时）。
    ///
    /// 生产判定已统一用 [`Self::is_exhausted`]（见 `pglb::handshake_kind` 的共享映射），
    /// 本方法只供用例区分「阶段超时」与「阶段失败」。
    #[cfg(test)]
    pub(crate) fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout { .. })
    }

    /// 是否为「预算真的被耗尽」（阶段超时或报文超长）。
    ///
    /// `StageFailed` 是客户端在阶段内断开/重置、TLS 协商失败、协议错误等，属连接失败而非
    /// 准入拒绝——ELB 探活、用户取消都会走到这里，若计成 `handshake_budget` 会污染拒绝计数与
    /// 告警判读，因此只有本方法为 `true` 时才落拒绝计数与结构化事件。
    pub(crate) fn is_exhausted(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::StartupTooLarge { .. } | Self::AuthTooLarge { .. } => true,
            Self::StageFailed { .. } => false,
        }
    }

    /// 结构化事件的 `limit` 字段取值：报文类拒绝取报文上限，其余（超时/阶段失败）为 0。
    pub(crate) fn limit_hint(&self) -> u32 {
        match self {
            Self::StartupTooLarge { limit, .. } | Self::AuthTooLarge { limit, .. } => {
                u32::try_from(*limit).unwrap_or(u32::MAX)
            }
            _ => 0,
        }
    }
}

/// 阶段内失败转预算错误：默认保留原始 Debug 原因；报文超长按阶段映射为长度类错误。
///
/// 这样 [`run_stage`] 既能区分「阶段超时」与「阶段失败」，也不用为每种错误类型
/// 单独写一份超时包装。
pub(crate) trait StageFailure: fmt::Debug + Sized {
    fn into_budget_error(self, stage: HandshakeStage) -> HandshakeBudgetError {
        HandshakeBudgetError::StageFailed {
            stage,
            reason: format!("{self:?}"),
        }
    }
}

impl StageFailure for std::io::Error {
    fn into_budget_error(self, stage: HandshakeStage) -> HandshakeBudgetError {
        // Startup 报文超限以 IO 错误承载（`read_startup_with_limit` 的签名是 `io::Result`），
        // 这里还原成长度类预算拒绝；否则超长会被结算成 `StageFailed`（`is_exhausted()`
        // 为 false），拒绝计数就漏记这次「报文超限」的准入拒绝。
        if let Some(too_large) = self
            .get_ref()
            .and_then(|err| err.downcast_ref::<crate::pqproto::StartupTooLarge>())
        {
            return HandshakeBudgetError::StartupTooLarge {
                actual: too_large.actual,
                limit: too_large.limit,
            };
        }
        HandshakeBudgetError::StageFailed {
            stage,
            reason: format!("{self:?}"),
        }
    }
}
impl StageFailure for () {}

impl StageFailure for ReadMessageError {
    fn into_budget_error(self, stage: HandshakeStage) -> HandshakeBudgetError {
        match self {
            Self::TooLarge { actual, limit } => match stage {
                HandshakeStage::Startup => HandshakeBudgetError::StartupTooLarge {
                    actual,
                    limit: limit as usize,
                },
                HandshakeStage::Auth => HandshakeBudgetError::AuthTooLarge {
                    actual,
                    limit: limit as usize,
                },
                HandshakeStage::Tls => HandshakeBudgetError::StageFailed {
                    stage,
                    reason: format!("message too large: {actual} > {limit}"),
                },
            },
            Self::Io(err) => HandshakeBudgetError::StageFailed {
                stage,
                reason: format!("{err:?}"),
            },
        }
    }
}

/// 认证报文长度判定（`max_auth_bytes`，默认 10240）。
pub(crate) fn check_auth_len(
    len: usize,
    budget: &HandshakeBudget,
) -> Result<(), HandshakeBudgetError> {
    if len > budget.max_auth_bytes {
        return Err(HandshakeBudgetError::AuthTooLarge {
            actual: len,
            limit: budget.max_auth_bytes,
        });
    }
    Ok(())
}

/// 按阶段包超时：超时映射为 [`HandshakeBudgetError::Timeout`]，阶段内失败映射为
/// [`HandshakeBudgetError::StageFailed`]（保留原始原因），报文超长映射为长度类错误。
///
/// 对客一律按 `reason=handshake_budget` 拒绝，不泄漏内部错误；失败原因只进日志。
pub(crate) async fn run_stage<T, E>(
    stage: HandshakeStage,
    budget: Duration,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, HandshakeBudgetError>
where
    E: StageFailure,
{
    let started = std::time::Instant::now();
    let outcome = match tokio::time::timeout(budget, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => {
            tracing::debug!(stage = stage.as_str(), error = ?err, "handshake stage failed");
            Err(err.into_budget_error(stage))
        }
        Err(_elapsed) => Err(HandshakeBudgetError::Timeout { stage }),
    };
    // 按 stage 观测（成功与失败都记，便于看分位与超时分布）。
    crate::metrics::observe_handshake(stage, started.elapsed().as_secs_f64());
    outcome
}

/// 同一阶段内的后续读取：共用首次调用剩余的预算，**不再单独记握手阶段耗时观测** 样本。
///
/// 用于 TLS 升级后重新读取 StartupMessage：逻辑上仍是一个 Startup 阶段，
/// 预算不得按两次计（否则实际预算翻倍、握手阶段耗时观测样本也翻倍）。
pub(crate) async fn run_stage_remaining<T, E>(
    stage: HandshakeStage,
    remaining: Duration,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, HandshakeBudgetError>
where
    E: StageFailure,
{
    match tokio::time::timeout(remaining, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => {
            tracing::debug!(stage = stage.as_str(), error = ?err, "handshake stage failed");
            Err(err.into_budget_error(stage))
        }
        Err(_elapsed) => Err(HandshakeBudgetError::Timeout { stage }),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{HandshakeBudget, HandshakeStage};

    fn budget() -> HandshakeBudget {
        HandshakeBudget {
            tls_timeout: Duration::from_millis(50),
            startup_timeout: Duration::from_millis(50),
            auth_timeout: Duration::from_millis(50),
            max_startup_bytes: 1024,
            max_auth_bytes: 512,
        }
    }

    #[test]
    fn auth_message_len_over_budget_is_rejected() {
        let err = super::check_auth_len(513, &budget()).unwrap_err();
        assert_eq!(err.stage(), HandshakeStage::Auth);
    }

    #[tokio::test(start_paused = true)]
    async fn tls_stage_times_out_at_budget() {
        let started = tokio::time::Instant::now();
        let err = super::run_stage(HandshakeStage::Tls, budget().tls_timeout, async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok::<(), std::io::Error>(())
        })
        .await
        .unwrap_err();
        assert_eq!(err.stage(), HandshakeStage::Tls);
        assert!(err.is_timeout());
        assert_eq!(started.elapsed(), budget().tls_timeout);
    }

    /// 阶段内失败（断连/TLS/协议错误）不能被结算成「超时」，也不算「预算耗尽」。
    #[tokio::test(start_paused = true)]
    async fn stage_failure_is_not_settled_as_timeout() {
        let err = super::run_stage(HandshakeStage::Tls, budget().tls_timeout, async {
            Err::<(), _>(std::io::Error::other("tls handshake failed"))
        })
        .await
        .unwrap_err();
        assert!(!err.is_timeout());
        assert!(
            !err.is_exhausted(),
            "an in-stage disconnect is not budget exhaustion and must not count as an admission rejection"
        );
        assert_eq!(err.stage(), HandshakeStage::Tls);
    }

    /// 真的预算耗尽（超时 / 报文超长）才计准入拒绝：ELB 探活与用户取消不计。
    #[test]
    fn only_budget_exhaustion_counts_as_rejection() {
        use super::HandshakeBudgetError;

        assert!(
            HandshakeBudgetError::Timeout {
                stage: HandshakeStage::Tls
            }
            .is_exhausted()
        );
        assert!(
            HandshakeBudgetError::StartupTooLarge {
                actual: 2048,
                limit: 1024
            }
            .is_exhausted()
        );
        assert!(
            HandshakeBudgetError::AuthTooLarge {
                actual: 2048,
                limit: 1024
            }
            .is_exhausted()
        );
        assert!(
            !HandshakeBudgetError::StageFailed {
                stage: HandshakeStage::Startup,
                reason: "early eof".to_owned()
            }
            .is_exhausted()
        );
    }

    /// 认证报文超长由读取层映射为 AuthTooLarge（不是阶段超时）。
    #[test]
    fn oversized_auth_message_maps_to_auth_too_large() {
        use super::StageFailure;

        let err = crate::pqproto::ReadMessageError::TooLarge {
            actual: 513,
            limit: 512,
        }
        .into_budget_error(HandshakeStage::Auth);
        assert_eq!(err.stage(), HandshakeStage::Auth);
        assert!(!err.is_timeout());
        assert!(err.to_string().contains("auth message too large"));
    }

    #[test]
    fn stage_labels_match_metric_enum() {
        assert_eq!(HandshakeStage::Tls.as_str(), "tls");
        assert_eq!(HandshakeStage::Startup.as_str(), "startup");
        assert_eq!(HandshakeStage::Auth.as_str(), "auth");
    }

    /// 握手某段执行后，`stage` 标签分桶有观测（值真的变了）。
    #[tokio::test]
    async fn handshake_stage_duration_is_observed() {
        super::run_stage(HandshakeStage::Tls, Duration::from_millis(50), async {
            Ok::<_, ()>(())
        })
        .await
        .expect("stage ok");
        let text = crate::metrics::snapshot_text();
        assert!(
            text.lines()
                .any(|line| line.contains("proxy_handshake_duration_seconds")
                    && line.contains("stage=\"tls\"")),
            "a stage=tls handshake-duration observation is required: {text}"
        );
    }
}
