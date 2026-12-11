use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use std::{io, task};

use rustls::ServerConfig;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::server::TlsStream;

use crate::error::{ErrorKind, ReportableError, UserFacingError};
use crate::metrics::Metrics;
use crate::pqproto::{
    BeMessage, DEFAULT_MAX_STARTUP_BYTES, FE_PASSWORD_MESSAGE, FeStartupPacket, ReadMessageError,
    SQLSTATE_INTERNAL_ERROR, WriteBuf, read_message, read_startup_with_limit,
};
use crate::proxy::handshake_guard::{
    HandshakeBudget, HandshakeBudgetError, HandshakeStage, check_auth_len, run_stage_remaining,
};
use crate::tls::TlsServerEndPoint;

/// Stream wrapper which implements libpq's protocol.
///
/// NOTE: This object deliberately doesn't implement [`AsyncRead`]
/// or [`AsyncWrite`] to prevent subtle errors (e.g. trying
/// to pass random malformed bytes through the connection).
pub struct PqStream<S> {
    stream: S,
    read: Vec<u8>,
    write: WriteBuf,
    /// 握手预算的握手预算（握手完成时注入；认证阶段读取用其中的 Auth 段）。
    handshake_budget: HandshakeBudget,
    /// 认证阶段起点：本次认证的第一次报文读取时开表，后续读取共用剩余预算，
    /// 阶段耗时在 [`Self::finish_auth_stage`] 收口时按累计耗时只观测一次。
    auth_started: Option<tokio::time::Instant>,
}

impl<S> PqStream<S> {
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// 注入握手预算：认证报文读取统一走 `auth_timeout` + `max_auth_bytes`。
    pub fn set_handshake_budget(&mut self, budget: &HandshakeBudget) {
        self.handshake_budget = *budget;
    }

    /// 认证阶段的剩余预算：本次认证的第一次读取开表，后续读取返回同一阶段的剩余量。
    ///
    /// 与 `run_stage` 的超时同用 tokio 时钟，paused 用例才能复现预算口径。
    fn auth_remaining(&mut self, auth_timeout: Duration) -> Duration {
        let started = *self
            .auth_started
            .get_or_insert_with(tokio::time::Instant::now);
        auth_timeout.saturating_sub(started.elapsed())
    }

    /// 认证结束的收口：本次认证读过报文时按累计耗时观测一次 `stage="auth"`。
    ///
    /// 一次认证只落一个样本：SCRAM 要读两次报文，按读取次数观测会把同一次认证的耗时样本
    /// 翻倍。生产调用点是认证入口（`auth::Backend::authenticate`）的收口处；没有读过报文
    /// （例如 JWT 认证）就不留样本。
    pub(crate) fn finish_auth_stage(&mut self) {
        if let Some(started) = self.auth_started.take() {
            crate::metrics::observe_handshake(
                HandshakeStage::Auth,
                started.elapsed().as_secs_f64(),
            );
        }
    }

    /// Construct a new libpq protocol wrapper over a stream without the first startup message.
    #[cfg(test)]
    pub fn new_skip_handshake(stream: S) -> Self {
        Self {
            stream,
            read: Vec::new(),
            write: WriteBuf::new(),
            handshake_budget: HandshakeBudget::default(),
            auth_started: None,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> PqStream<S> {
    /// Construct a new libpq protocol wrapper and read the first startup message.
    ///
    /// This is not cancel safe.
    pub async fn parse_startup(stream: S) -> io::Result<(Self, FeStartupPacket)> {
        Self::parse_startup_with_limit(stream, DEFAULT_MAX_STARTUP_BYTES).await
    }

    /// 同 [Self::parse_startup]，但把 Startup 报文上限改为握手预算的 max_startup_bytes。
    ///
    /// 超限在长度校验处直接断开（不读剩余报文、不分配大缓冲）。
    pub async fn parse_startup_with_limit(
        mut stream: S,
        max_startup_bytes: usize,
    ) -> io::Result<(Self, FeStartupPacket)> {
        let startup = read_startup_with_limit(&mut stream, max_startup_bytes).await?;
        Ok((
            Self {
                stream,
                read: Vec::new(),
                write: WriteBuf::new(),
                handshake_budget: HandshakeBudget::default(),
                auth_started: None,
            },
            startup,
        ))
    }

    /// 加密协商被拒：写回 `N` 并 flush。随后的 Startup 报文由
    /// [`Self::read_startup_within_budget`] 按 Startup 阶段的剩余预算读取。
    ///
    /// This is not cancel safe
    pub async fn write_encryption_rejected(&mut self) -> io::Result<()> {
        // N for No.
        self.write.encryption(b'N');
        self.flush().await
    }

    /// 加密协商被拒后的下一个 Startup 报文：与首次读取同属 Startup 阶段，共用该阶段的剩余
    /// 预算与报文上限（`max_startup_bytes`）。超时与超长都按握手预算拒绝。
    pub async fn read_startup_within_budget(
        &mut self,
        remaining: Duration,
        max_startup_bytes: usize,
    ) -> Result<FeStartupPacket, HandshakeBudgetError> {
        run_stage_remaining(
            HandshakeStage::Startup,
            remaining,
            read_startup_with_limit(&mut self.stream, max_startup_bytes),
        )
        .await
    }
}

impl<S: AsyncRead + Unpin> PqStream<S> {
    /// 读取指定 tag 的报文，并把读取长度限制交给调用方（认证阶段传 `max_auth_bytes`）。
    ///
    /// 超长时返回 [`ReadMessageError::TooLarge`]（带实际长度与上限），供握手预算映射成
    /// startup/auth 超长拒绝；底层 IO 错误原样返回。这不是 cancel safe 的。
    pub async fn read_message_with_limit(
        &mut self,
        tag: u8,
        max: u32,
    ) -> Result<&mut [u8], ReadMessageError> {
        let (actual_tag, msg) = read_message(&mut self.stream, &mut self.read, max).await?;
        if actual_tag != tag {
            return Err(ReadMessageError::Io(io::Error::other(format!(
                "incorrect message tag, expected {:?}, got {:?}",
                tag as char, actual_tag as char,
            ))));
        }
        Ok(msg)
    }

    /// 认证阶段报文读取（握手预算的 Auth 段）：阶段超时或报文超长一律映射为
    /// [`HandshakeBudgetError`]，对客按 `reason=handshake_budget` 拒绝。
    ///
    /// 读取上限取 `max_auth_bytes`（默认 10240），不再使用固定的 512 字节。
    /// 超时取 Auth 段的**剩余**预算：SCRAM 一次认证要读两次报文（首个 SASL 报文与随后的
    /// 交换），两次各拿一份完整 `auth_timeout` 会把认证停留的真实上界翻倍。计时从本次认证的
    /// 第一次读取起算，阶段耗时观测由 [`Self::finish_auth_stage`] 按累计耗时只落一次。
    pub async fn read_password_message(&mut self) -> Result<&mut [u8], HandshakeBudgetError> {
        let budget = self.handshake_budget;
        let max = u32::try_from(budget.max_auth_bytes).unwrap_or(u32::MAX);
        let remaining = self.auth_remaining(budget.auth_timeout);
        run_stage_remaining(
            HandshakeStage::Auth,
            remaining,
            self.read_message_with_limit(FE_PASSWORD_MESSAGE, max),
        )
        .await
        .map_err(|err| match err {
            // 长度类错误统一由 Auth 段预算复算，保证 `limit` 口径与配置一致。
            HandshakeBudgetError::AuthTooLarge { actual, .. } => {
                check_auth_len(actual, &budget).unwrap_err()
            }
            other => other,
        })
    }
}

#[derive(Debug)]
pub struct ReportedError {
    source: anyhow::Error,
    error_kind: ErrorKind,
}

impl ReportedError {
    pub fn new(e: impl UserFacingError + Into<anyhow::Error>) -> Self {
        let error_kind = e.get_error_kind();
        Self {
            source: e.into(),
            error_kind,
        }
    }
}

impl std::fmt::Display for ReportedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for ReportedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

impl ReportableError for ReportedError {
    fn get_error_kind(&self) -> ErrorKind {
        self.error_kind
    }
}

impl<S: AsyncWrite + Unpin> PqStream<S> {
    /// Tell the client that we are willing to accept SSL.
    /// This is not cancel safe
    pub async fn accept_tls(mut self) -> io::Result<S> {
        // S for SSL.
        self.write.encryption(b'S');
        self.flush().await?;
        Ok(self.stream)
    }

    /// Assert that we are using direct TLS.
    pub fn accept_direct_tls(self) -> S {
        self.stream
    }

    /// Write a raw message to the internal buffer.
    pub fn write_raw(&mut self, size_hint: usize, tag: u8, f: impl FnOnce(&mut Vec<u8>)) {
        self.write.write_raw(size_hint, tag, f);
    }

    /// Write the message into an internal buffer
    pub fn write_message(&mut self, message: BeMessage<'_>) {
        message.write_message(&mut self.write);
    }

    /// Write the buffer to the socket until we have some more space again.
    pub async fn write_if_full(&mut self) -> io::Result<()> {
        while self.write.occupied_len() > 2048 {
            self.stream.write_buf(&mut self.write).await?;
        }

        Ok(())
    }

    /// Flush the output buffer into the underlying stream.
    ///
    /// This is cancel safe.
    pub async fn flush(&mut self) -> io::Result<()> {
        self.stream.write_all_buf(&mut self.write).await?;
        self.write.reset();

        self.stream.flush().await?;

        Ok(())
    }

    /// Flush the output buffer into the underlying stream.
    ///
    /// This is cancel safe.
    pub async fn flush_and_into_inner(mut self) -> io::Result<S> {
        self.flush().await?;
        Ok(self.stream)
    }

    /// Write the error message to the client, then re-throw it.
    ///
    /// Trait [`UserFacingError`] acts as an allowlist for error types.
    /// If `ctx` is provided and has testodrome_id set, error messages will be prefixed according to error kind.
    pub(crate) async fn throw_error<E>(
        &mut self,
        error: E,
        ctx: Option<&crate::context::RequestContext>,
    ) -> ReportedError
    where
        E: UserFacingError + Into<anyhow::Error>,
    {
        let error_kind = error.get_error_kind();
        let msg = error.to_string_client();

        if error_kind != ErrorKind::RateLimit && error_kind != ErrorKind::User {
            tracing::info!(
                kind = error_kind.to_metric_label(),
                msg,
                "forwarding error to user"
            );
        }

        let probe_msg;
        let mut msg = &*msg;
        if let Some(ctx) = ctx
            && ctx.get_testodrome_id().is_some()
        {
            let tag = match error_kind {
                ErrorKind::User => "client",
                ErrorKind::ClientDisconnect => "client",
                ErrorKind::RateLimit => "proxy",
                ErrorKind::ServiceRateLimit => "proxy",
                ErrorKind::Quota => "proxy",
                ErrorKind::Service => "proxy",
                ErrorKind::ControlPlane => "controlplane",
                ErrorKind::Postgres => "other",
                ErrorKind::Compute => "compute",
            };
            probe_msg = typed_json::json!({
                "tag": tag,
                "msg": msg,
                "cold_start_info": ctx.cold_start_info(),
            })
            .to_string();
            msg = &probe_msg;
        }

        // TODO: either preserve the error code from postgres, or assign error codes to proxy errors.
        self.write.write_error(msg, SQLSTATE_INTERNAL_ERROR);

        self.flush()
            .await
            .unwrap_or_else(|e| tracing::debug!("write_message failed: {e}"));

        ReportedError::new(error)
    }
}

/// Wrapper for upgrading raw streams into secure streams.
pub enum Stream<S> {
    /// We always begin with a raw stream,
    /// which may then be upgraded into a secure stream.
    Raw { raw: S },
    Tls {
        /// We box [`TlsStream`] since it can be quite large.
        tls: Box<TlsStream<S>>,
        /// Channel binding parameter
        tls_server_end_point: TlsServerEndPoint,
    },
}

impl<S: Unpin> Unpin for Stream<S> {}

impl<S> Stream<S> {
    /// Construct a new instance from a raw stream.
    pub fn from_raw(raw: S) -> Self {
        Self::Raw { raw }
    }

    /// Return SNI hostname when it's available.
    pub fn sni_hostname(&self) -> Option<&str> {
        match self {
            Stream::Raw { .. } => None,
            Stream::Tls { tls, .. } => tls.get_ref().1.server_name(),
        }
    }

    pub(crate) fn tls_server_end_point(&self) -> TlsServerEndPoint {
        match self {
            Stream::Raw { .. } => TlsServerEndPoint::Undefined,
            Stream::Tls {
                tls_server_end_point,
                ..
            } => *tls_server_end_point,
        }
    }
}

#[derive(Debug, Error)]
#[error("Can't upgrade TLS stream")]
pub enum StreamUpgradeError {
    #[error("Bad state reached: can't upgrade TLS stream")]
    AlreadyTls,

    #[error("Can't upgrade stream: IO error: {0}")]
    Io(#[from] io::Error),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream<S> {
    /// If possible, upgrade raw stream into a secure TLS-based stream.
    pub async fn upgrade(
        self,
        cfg: Arc<ServerConfig>,
        record_handshake_error: bool,
    ) -> Result<TlsStream<S>, StreamUpgradeError> {
        match self {
            Stream::Raw { raw } => Ok(tokio_rustls::TlsAcceptor::from(cfg)
                .accept(raw)
                .await
                .inspect_err(|_| {
                    if record_handshake_error {
                        Metrics::get().proxy.tls_handshake_failures.inc();
                    }
                })?),
            Stream::Tls { .. } => Err(StreamUpgradeError::AlreadyTls),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Raw { raw } => Pin::new(raw).poll_read(context, buf),
            Self::Tls { tls, .. } => Pin::new(tls).poll_read(context, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
        buf: &[u8],
    ) -> task::Poll<io::Result<usize>> {
        match &mut *self {
            Self::Raw { raw } => Pin::new(raw).poll_write(context, buf),
            Self::Tls { tls, .. } => Pin::new(tls).poll_write(context, buf),
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Raw { raw } => Pin::new(raw).poll_flush(context),
            Self::Tls { tls, .. } => Pin::new(tls).poll_flush(context),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut task::Context<'_>,
    ) -> task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Raw { raw } => Pin::new(raw).poll_shutdown(context),
            Self::Tls { tls, .. } => Pin::new(tls).poll_shutdown(context),
        }
    }
}
