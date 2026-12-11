//! 加密协商（SSLRequest / GSSEncRequest）被拒后的 Startup 读取：仍走握手预算的 Startup 段。

use tokio::io::{AsyncRead, AsyncWrite};

use crate::pglb::handshake::HandshakeError;
use crate::pqproto::FeStartupPacket;
use crate::proxy::handshake_guard::{HandshakeBudget, HandshakeBudgetError, HandshakeStage};
use crate::stream::{PqStream, Stream};

/// 回绝加密协商，并在 Startup 阶段的剩余预算内读取下一个报文。
///
/// 两个拒绝分支（未配 TLS 端点上的 SSLRequest、任何端点上的 GSSEncRequest）共用本函数。
/// 客户端被拒后紧接着发的 Startup 报文与首次读取同属一个阶段，因此：
/// - 超时按 `startup_timeout - 已用时间` 计，未认证停留不会从 `startup_timeout` 拉长到
///   `handshake_timeout`；
/// - 长度上限取 `max_startup_bytes`，超长还原成 `StartupTooLarge` 并计入握手预算拒绝。
pub(crate) async fn reject_and_read_startup<S>(
    stream: &mut PqStream<Stream<S>>,
    startup_started: tokio::time::Instant,
    budget: &HandshakeBudget,
) -> Result<FeStartupPacket, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_encryption_rejected().await?;
    let remaining = budget
        .startup_timeout
        .saturating_sub(startup_started.elapsed());
    if remaining.is_zero() {
        return Err(HandshakeError::Budget(HandshakeBudgetError::Timeout {
            stage: HandshakeStage::Startup,
        }));
    }
    Ok(stream
        .read_startup_within_budget(remaining, budget.max_startup_bytes)
        .await?)
}
