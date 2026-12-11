use futures::{FutureExt, TryFutureExt};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use crate::auth::endpoint_sni;
use crate::config::TlsConfig;
use crate::context::RequestContext;
use crate::error::ReportableError;
use crate::metrics::Metrics;
use crate::pglb::TlsRequired;
use crate::pglb::handshake_reject::reject_and_read_startup;
use crate::pqproto::{
    BeMessage, CancelKeyData, FeStartupPacket, ProtocolVersion, StartupMessageParams,
};
use crate::proxy::handshake_guard::{
    HandshakeBudget, HandshakeBudgetError, HandshakeStage, run_stage, run_stage_remaining,
};
use crate::stream::{PqStream, Stream, StreamUpgradeError};
use crate::tls::PG_ALPN_PROTOCOL;

#[derive(Error, Debug)]
pub(crate) enum HandshakeError {
    #[error("data is sent before server replied with EncryptionResponse")]
    EarlyData,

    #[error("protocol violation")]
    ProtocolViolation,

    #[error("{0}")]
    StreamUpgradeError(#[from] StreamUpgradeError),

    #[error("{0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    ReportedError(#[from] crate::stream::ReportedError),

    /// 握手预算：阶段超时或报文超长。
    #[error(transparent)]
    Budget(#[from] HandshakeBudgetError),
}

impl ReportableError for HandshakeError {
    fn get_error_kind(&self) -> crate::error::ErrorKind {
        match self {
            HandshakeError::EarlyData => crate::error::ErrorKind::User,
            HandshakeError::ProtocolViolation => crate::error::ErrorKind::User,
            HandshakeError::StreamUpgradeError(upgrade) => match upgrade {
                StreamUpgradeError::AlreadyTls => crate::error::ErrorKind::Service,
                StreamUpgradeError::Io(_) => crate::error::ErrorKind::ClientDisconnect,
            },
            HandshakeError::Io(_) => crate::error::ErrorKind::ClientDisconnect,
            HandshakeError::ReportedError(e) => e.get_error_kind(),
            // 只有预算真的被耗尽（阶段超时 / 报文超长）才是准入拒绝。`StageFailed` 是握手段的
            // 断连、连接重置或 TLS 协商失败（ELB 探活、用户取消都会走到这里），归
            // `ClientDisconnect`。映射与 Auth 段共用 [`ErrorKind::from`]，三处不再各自分流。
            HandshakeError::Budget(err) => crate::error::ErrorKind::from(err),
        }
    }
}

pub(crate) enum HandshakeData<S> {
    Startup(PqStream<Stream<S>>, StartupMessageParams),
    Cancel(CancelKeyData),
}

/// Establish a (most probably, secure) connection with the client.
/// For better testing experience, `stream` can be any object satisfying the traits.
/// It's easier to work with owned `stream` here as we need to upgrade it to TLS;
/// we also take an extra care of propagating only the select handshake errors to client.
#[tracing::instrument(skip_all)]
pub(crate) async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
    ctx: &RequestContext,
    stream: S,
    mut tls: Option<&TlsConfig>,
    record_handshake_error: bool,
    budget: &HandshakeBudget,
) -> Result<HandshakeData<S>, HandshakeError> {
    // Client may try upgrading to each protocol only once
    let (mut tried_ssl, mut tried_gss) = (false, false);

    const PG_PROTOCOL_EARLIEST: ProtocolVersion = ProtocolVersion::new(3, 0);
    const PG_PROTOCOL_LATEST: ProtocolVersion = ProtocolVersion::new(3, 0);

    // Startup 阶段的预算跨“TLS 前/后”两次读取共用：TLS 路径不得把预算按两次计，
    // 握手阶段耗时观测的 `stage="startup"` 样本也只记一次（总耗时按首次观测统计）。
    // 计时与 `run_stage` 的超时同用 tokio 时钟，paused 用例才能复现预算口径。
    // TLS accept 自身的耗时由 `tls_timeout` 单独封顶，不占 Startup 预算：否则默认
    // `tls_timeout`（10s）大于 `startup_timeout`（5s）时，一次慢 TLS 握手会让随后的
    // Startup 读取直接判超时，并把它记成握手预算拒绝。
    let startup_started = tokio::time::Instant::now();
    let (mut stream, mut msg) = run_stage(
        HandshakeStage::Startup,
        budget.startup_timeout,
        PqStream::parse_startup_with_limit(Stream::from_raw(stream), budget.max_startup_bytes),
    )
    .await?;
    loop {
        match msg {
            FeStartupPacket::SslRequest { direct } => match stream.get_ref() {
                Stream::Raw { .. } if !tried_ssl => {
                    tried_ssl = true;

                    if let Some(tls) = tls.take() {
                        // Upgrade raw stream into a secure TLS-backed stream.
                        // NOTE: We've consumed `tls`; this fact will be used later.

                        let mut read_buf;
                        let raw = if let Some(direct) = &direct {
                            read_buf = &direct[..];
                            stream.accept_direct_tls()
                        } else {
                            read_buf = &[];
                            stream.accept_tls().await?
                        };

                        let Stream::Raw { raw } = raw else {
                            return Err(HandshakeError::StreamUpgradeError(
                                StreamUpgradeError::AlreadyTls,
                            ));
                        };

                        let mut res = Ok(());
                        let accept = tokio_rustls::TlsAcceptor::from(tls.pg_config.clone())
                            .accept_with(raw, |session| {
                                // push the early data to the tls session
                                while !read_buf.is_empty() {
                                    match session.read_tls(&mut read_buf) {
                                        Ok(_) => {}
                                        Err(e) => {
                                            res = Err(e);
                                            break;
                                        }
                                    }
                                }
                            })
                            .map_ok(Box::new)
                            .boxed();

                        res?;

                        if !read_buf.is_empty() {
                            return Err(HandshakeError::EarlyData);
                        }

                        // TLS accept 的耗时不计入 Startup 预算：进 TLS 之前先结算第一次
                        // Startup 读取的耗时，TLS 之后再结算随后的读取。
                        let before_tls_read = startup_started.elapsed();
                        ctx.set_handshake_stage(HandshakeStage::Tls);
                        let tls_stream = run_stage(
                            HandshakeStage::Tls,
                            budget.tls_timeout,
                            accept.inspect_err(|_| {
                                if record_handshake_error {
                                    Metrics::get().proxy.tls_handshake_failures.inc();
                                }
                            }),
                        )
                        .await?;
                        let post_tls_started = tokio::time::Instant::now();
                        ctx.set_handshake_stage(HandshakeStage::Startup);

                        let conn_info = tls_stream.get_ref().1;

                        // try parse endpoint
                        let ep = conn_info
                            .server_name()
                            .and_then(|sni| endpoint_sni(sni, &tls.common_names));
                        if let Some(ep) = ep {
                            ctx.set_endpoint_id(ep);
                        }

                        // check the ALPN, if exists, as required.
                        match conn_info.alpn_protocol() {
                            None | Some(PG_ALPN_PROTOCOL) => {}
                            Some(other) => {
                                let alpn = String::from_utf8_lossy(other);
                                warn!(%alpn, "unexpected ALPN");
                                return Err(HandshakeError::ProtocolViolation);
                            }
                        }

                        let (_, tls_server_end_point) =
                            tls.cert_resolver.resolve(conn_info.server_name());

                        let tls = Stream::Tls {
                            tls: tls_stream,
                            tls_server_end_point,
                        };
                        // 仍是同一个 Startup 阶段：只消耗两次 Startup 读取自身的耗时，
                        // TLS 阶段耗时由 `tls_timeout` 单独封顶、不占本预算；也不再记握手
                        // 阶段耗时观测样本。
                        let remaining = budget.startup_timeout.saturating_sub(
                            before_tls_read.saturating_add(post_tls_started.elapsed()),
                        );
                        if remaining.is_zero() {
                            return Err(HandshakeError::Budget(HandshakeBudgetError::Timeout {
                                stage: HandshakeStage::Startup,
                            }));
                        }
                        (stream, msg) = run_stage_remaining(
                            HandshakeStage::Startup,
                            remaining,
                            PqStream::parse_startup_with_limit(tls, budget.max_startup_bytes),
                        )
                        .await?;
                    } else {
                        if direct.is_some() {
                            // client sent us a ClientHello already, we can't do anything with it.
                            return Err(HandshakeError::ProtocolViolation);
                        }
                        msg = reject_and_read_startup(&mut stream, startup_started, budget).await?;
                    }
                }
                _ => return Err(HandshakeError::ProtocolViolation),
            },
            FeStartupPacket::GssEncRequest => match stream.get_ref() {
                Stream::Raw { .. } if !tried_gss => {
                    tried_gss = true;

                    // Currently, we don't support GSSAPI
                    msg = reject_and_read_startup(&mut stream, startup_started, budget).await?;
                }
                _ => return Err(HandshakeError::ProtocolViolation),
            },
            FeStartupPacket::StartupMessage { params, version }
                if PG_PROTOCOL_EARLIEST <= version && version <= PG_PROTOCOL_LATEST =>
            {
                // Check that the config has been consumed during upgrade
                // OR we didn't provide it at all (for dev purposes).
                if tls.is_some() {
                    Err(stream.throw_error(TlsRequired, None).await)?;
                }

                // This log highlights the start of the connection.
                // This contains useful information for debugging, not logged elsewhere, like role name and endpoint id.
                info!(
                    ?version,
                    ?params,
                    session_type = "normal",
                    "successful handshake"
                );
                stream.set_handshake_budget(budget);
                break Ok(HandshakeData::Startup(stream, params));
            }
            // downgrade protocol version
            FeStartupPacket::StartupMessage { params, version }
                if version.major() == 3 && version > PG_PROTOCOL_LATEST =>
            {
                debug!(?version, "unsupported minor version");

                // no protocol extensions are supported.
                // <https://github.com/postgres/postgres/blob/ca481d3c9ab7bf69ff0c8d71ad3951d407f6a33c/src/backend/tcop/backend_startup.c#L744-L753>
                let mut unsupported = vec![];
                let mut supported = StartupMessageParams::default();

                for (k, v) in params.iter() {
                    if k.starts_with("_pq_.") {
                        unsupported.push(k);
                    } else {
                        supported.insert(k, v);
                    }
                }

                stream.write_message(BeMessage::NegotiateProtocolVersion {
                    version: PG_PROTOCOL_LATEST,
                    options: &unsupported,
                });
                stream.flush().await?;

                info!(
                    ?version,
                    ?params,
                    session_type = "normal",
                    "successful handshake; unsupported minor version requested"
                );
                stream.set_handshake_budget(budget);
                break Ok(HandshakeData::Startup(stream, supported));
            }
            FeStartupPacket::StartupMessage { version, params } => {
                warn!(
                    ?version,
                    ?params,
                    session_type = "normal",
                    "unsuccessful handshake; unsupported version"
                );
                return Err(HandshakeError::ProtocolViolation);
            }
            FeStartupPacket::CancelRequest(cancel_key_data) => {
                info!(session_type = "cancellation", "successful handshake");
                break Ok(HandshakeData::Cancel(cancel_key_data));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::error::{ErrorKind, ReportableError};
    use crate::proxy::handshake_guard::{HandshakeBudgetError, HandshakeStage};

    use super::HandshakeError;

    /// 预算真的耗尽（阶段超时 / 报文超长）才是准入拒绝，对客错误类型仍是 `ratelimit`。
    #[test]
    fn exhausted_budget_stays_a_rate_limit_rejection() {
        let cases = [
            HandshakeBudgetError::Timeout {
                stage: HandshakeStage::Startup,
            },
            HandshakeBudgetError::StartupTooLarge {
                actual: 20480,
                limit: 10240,
            },
            HandshakeBudgetError::AuthTooLarge {
                actual: 20480,
                limit: 10240,
            },
        ];
        for err in cases {
            let message = err.to_string();
            assert_eq!(
                HandshakeError::Budget(err).get_error_kind(),
                ErrorKind::RateLimit,
                "budget exhaustion must stay a rate-limit rejection: {message}"
            );
        }
    }

    /// 握手段内的断连 / TLS 协商失败不是准入拒绝：归 `clientdisconnect`，不计成 ratelimit。
    #[test]
    fn stage_failure_is_a_client_disconnect() {
        for stage in [
            HandshakeStage::Tls,
            HandshakeStage::Startup,
            HandshakeStage::Auth,
        ] {
            let err = HandshakeError::Budget(HandshakeBudgetError::StageFailed {
                stage,
                reason: "connection reset by peer".to_owned(),
            });
            assert_eq!(
                err.get_error_kind(),
                ErrorKind::ClientDisconnect,
                "an in-stage failure must not be reported as a rate limit: {stage}"
            );
        }
    }
}
