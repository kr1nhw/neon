pub mod copy_bidirectional;
pub mod handshake;
mod handshake_kind;
mod handshake_reject;
mod handshake_timeout;
pub mod inprocess;
pub mod passthrough;

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use smol_str::ToSmolStr;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, warn};

use crate::admission::AdmissionEntry;
use crate::admission::runtime::AdmissionRuntime;
use crate::admission::unauth_global::UnauthGlobalGuard;
use crate::auth;
use crate::cancellation::{self, CancellationHandler};
use crate::config::{ProxyConfig, ProxyProtocolV2, TlsConfig};
use crate::context::RequestContext;
use crate::error::{ReportableError, UserFacingError};
use crate::metrics::{Metrics, NumClientConnectionsGuard};
pub use crate::pglb::copy_bidirectional::ErrorSource;
use crate::pglb::handshake::{HandshakeData, HandshakeError, handshake};
use crate::pglb::handshake_timeout::record_handshake_timeout;
use crate::pglb::passthrough::ProxyPassthrough;
use crate::pqproto::{CancelKeyData, StartupMessageParams};
use crate::protocol2::{ConnectHeader, ConnectionInfo, ConnectionInfoExtra, read_proxy_protocol};
use crate::proxy::handle_client;
use crate::proxy::handshake_guard::HandshakeBudgetError;
use crate::rate_limiter::EndpointRateLimiter;
use crate::rate_limiter::unauth_limiter::UnauthGuard;
use crate::stream::Stream;
use crate::util::run_until_cancelled;

pub const ERR_INSECURE_CONNECTION: &str = "connection is insecure (try using `sslmode=require`)";

#[derive(Error, Debug)]
#[error("{ERR_INSECURE_CONNECTION}")]
pub struct TlsRequired;

impl ReportableError for TlsRequired {
    fn get_error_kind(&self) -> crate::error::ErrorKind {
        crate::error::ErrorKind::User
    }
}

impl UserFacingError for TlsRequired {}

pub async fn task_main(
    config: &'static ProxyConfig,
    auth_backend: &'static auth::Backend<'static, ()>,
    listener: tokio::net::TcpListener,
    cancellation_token: CancellationToken,
    cancellation_handler: Arc<CancellationHandler>,
    endpoint_rate_limiter: Arc<EndpointRateLimiter>,
) -> anyhow::Result<()> {
    scopeguard::defer! {
        info!("proxy has shut down");
    }

    // When set for the server socket, the keepalive setting
    // will be inherited by all accepted client sockets.
    socket2::SockRef::from(&listener).set_keepalive(true)?;

    let connections = tokio_util::task::task_tracker::TaskTracker::new();
    let cancellations = tokio_util::task::task_tracker::TaskTracker::new();

    while let Some(accept_result) =
        run_until_cancelled(listener.accept(), &cancellation_token).await
    {
        let (socket, peer_addr) = accept_result?;

        // 进程级未认证并发上限：在 accept 之后、spawn 任务与 TLS 计算之前取额度。
        // 取不到就立即关闭 socket（`socket` 随本轮作用域 Drop），不分配任务、不读协议头，
        // 与 lakeon 的同名上限行为一致；判定、拒绝日志与计数收口在 `try_admit_unauth_global`。
        let Some(unauth_global) = config.admission.try_admit_unauth_global() else {
            continue;
        };

        let conn_gauge = Metrics::get()
            .proxy
            .client_connections
            .guard(crate::metrics::Protocol::Tcp);

        let session_id = uuid::Uuid::new_v4();
        let cancellation_handler = Arc::clone(&cancellation_handler);
        let cancellations = cancellations.clone();

        debug!(protocol = "tcp", %session_id, "accepted new TCP connection");
        let endpoint_rate_limiter2 = endpoint_rate_limiter.clone();

        connections.spawn(async move {
            let (socket, conn_info) = match config.proxy_protocol_v2 {
                ProxyProtocolV2::Required => {
                    match read_proxy_protocol(socket).await {
                        Err(e) => {
                            warn!("per-client task finished with an error: {e:#}");
                            return;
                        }
                        // our load balancers will not send any more data. let's just exit immediately
                        Ok((_socket, ConnectHeader::Local)) => {
                            debug!("healthcheck received");
                            return;
                        }
                        Ok((socket, ConnectHeader::Proxy(info))) => (socket, info),
                    }
                }
                // ignore the header - it cannot be confused for a postgres or http connection so will
                // error later.
                ProxyProtocolV2::Rejected => (
                    socket,
                    ConnectionInfo {
                        addr: peer_addr,
                        extra: None,
                    },
                ),
            };

            match socket.set_nodelay(true) {
                Ok(()) => {}
                Err(e) => {
                    error!(
                        "per-client task finished with an error: failed to set socket option: {e:#}"
                    );
                    return;
                }
            }

            let ctx = RequestContext::new(session_id, conn_info, crate::metrics::Protocol::Tcp);

            let res = handle_connection(
                config,
                auth_backend,
                &ctx,
                cancellation_handler,
                socket,
                ClientMode::Tcp,
                endpoint_rate_limiter2,
                conn_gauge,
                cancellations,
                Some(unauth_global),
            )
            .instrument(ctx.span())
            .boxed()
            .await;

            match res {
                Err(e) => {
                    ctx.set_error_kind(e.get_error_kind());
                    warn!(parent: &ctx.span(), "per-client task finished with an error: {e:#}");
                }
                Ok(None) => {
                    ctx.set_success();
                }
                Ok(Some(p)) => {
                    ctx.set_success();
                    let _disconnect = ctx.log_connect();
                    match p.proxy_pass().await {
                        Ok(()) => {}
                        Err(ErrorSource::Client(e)) => {
                            warn!(
                                ?session_id,
                                "per-client task finished with an IO error from the client: {e:#}"
                            );
                        }
                        Err(ErrorSource::Compute(e)) => {
                            error!(
                                ?session_id,
                                "per-client task finished with an IO error from the compute: {e:#}"
                            );
                        }
                    }
                }
            }
        });
    }

    connections.close();
    cancellations.close();
    drop(listener);

    // Drain connections
    connections.wait().await;
    cancellations.wait().await;

    Ok(())
}

pub(crate) enum ClientMode {
    Tcp,
    Websockets { hostname: Option<String> },
}

/// Abstracts the logic of handling TCP vs WS clients
impl ClientMode {
    pub fn allow_cleartext(&self) -> bool {
        match self {
            ClientMode::Tcp => false,
            ClientMode::Websockets { .. } => true,
        }
    }

    pub fn hostname<'a, S>(&'a self, s: &'a Stream<S>) -> Option<&'a str> {
        match self {
            ClientMode::Tcp => s.sni_hostname(),
            ClientMode::Websockets { hostname } => hostname.as_deref(),
        }
    }

    pub fn handshake_tls<'a>(&self, tls: Option<&'a TlsConfig>) -> Option<&'a TlsConfig> {
        match self {
            ClientMode::Tcp => tls,
            // TLS is None here if using websockets, because the connection is already encrypted.
            ClientMode::Websockets { .. } => None,
        }
    }
}

/// 入站连接状态两态连接 gauge 的 RAII 守护：进入状态即 +1，离开作用域统一归还。
///
/// 手工 inc/dec 在早返回路径（闸门拒绝、握手失败、认证失败、IO 错误）上没有配对的 -1，
/// 会把 `unauth` / `auth_done` 单调抬高；改成 Drop 归还后，所有 `?` 与 `return` 路径
/// 都自动平衡，不在业务分支里手工记账。
pub(crate) struct LinkStateGuard {
    state: Option<crate::metrics::LinkState>,
}

impl LinkStateGuard {
    pub(crate) fn enter(state: crate::metrics::LinkState) -> Self {
        crate::metrics::inbound_connections_add(state, 1);
        Self { state: Some(state) }
    }
}

impl Drop for LinkStateGuard {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            crate::metrics::inbound_connections_add(state, -1);
        }
    }
}

/// 未认证并发上限：握手之前判定，拒绝即断开且不写任何 PG 报文。
///
/// 判定与准入结果计数/拒绝计数记账由 [`AdmissionRuntime::admit_unauth`] 收口，本函数只补结构化事件
/// 并负责入站连接状态的 `unauth` 状态；返回的 guard 由调用方在认证结束时 Drop 归还并发槽位。
/// 生产链路（`handle_connection` 与 `console_redirect_proxy::handle_client`）和建连链路用例
/// 走的是同一份实现，避免测试侧重放一份副本。
pub(crate) async fn admit_unauth_gate(
    admission: &AdmissionRuntime,
    entry: AdmissionEntry,
    ctx: &RequestContext,
) -> Result<(UnauthGuard, LinkStateGuard), ClientRequestError> {
    match admission.admit_unauth(ctx.peer_addr()).await {
        Ok(guard) => Ok((
            guard,
            LinkStateGuard::enter(crate::metrics::LinkState::Unauth),
        )),
        Err(reject) => {
            // 拒绝计数与准入结果计数已由 `AdmissionRuntime::admit_unauth` 统一记账，这里只补结构化事件，
            // 避免同一拒绝被计两次；`active`/`limit` 取判定时的真实并发水位与阈值。
            crate::logging::log_admission_event(
                crate::admission::AdmissionStage::Unauth,
                crate::admission::AdmissionEvent::from_context(
                    ctx,
                    reject.reason(),
                    reject.active(),
                    reject.limit(),
                    entry,
                ),
            );
            Err(ClientRequestError::Admission(reject.reason()))
        }
    }
}

/// 握手预算的拒绝记账：`handle_connection` 的握手段（TLS/Startup）与
/// `proxy::handle_client` 的 Auth 段共用同一份判定。
///
/// 只有「预算真的耗尽」（阶段超时、报文超长）才计拒绝计数并落结构化事件；`StageFailed`
/// （客户端在阶段内断开/重置、TLS 协商失败、协议错误）不是准入拒绝，只留日志——否则
/// ELB 探活、用户取消、网络中断都会变成 `reason=handshake_budget` 的拒绝。
pub(crate) fn record_handshake_rejection(
    admission: &AdmissionRuntime,
    entry: AdmissionEntry,
    ctx: &RequestContext,
    budget_err: &HandshakeBudgetError,
    db_id: Option<&str>,
    role: Option<&str>,
) {
    if !budget_err.is_exhausted() {
        tracing::debug!(
            stage = %budget_err.stage(),
            error = %budget_err,
            "handshake stage failed before budget exhausted"
        );
        return;
    }
    tracing::debug!(
        stage = %budget_err.stage(),
        error = %budget_err,
        "handshake stage budget exceeded"
    );
    admission.record_handshake_budget_rejection(db_id.unwrap_or("-"));
    // 事件组装（含 `db_scope_known`/`handshake_stage`）收敛在 `reject_event`：阶段取自本次判定
    // 真正耗尽的阶段，库实例未解析出来时 `db_scope_known=false`。
    let event = crate::admission::reject_event::handshake_reject_event(
        ctx, entry, budget_err, db_id, role,
    );
    crate::logging::log_admission_event(crate::admission::AdmissionStage::Handshake, event);
}

/// 建连链路前半段的判定结果（未认证并发上限与握手预算已判定完毕）。
pub(crate) enum AdmittedConnection<S> {
    /// 握手成功：认证失败预算由认证入口在认证之前判定。
    Startup {
        stream: crate::stream::PqStream<Stream<S>>,
        params: StartupMessageParams,
        /// 未认证并发上限的并发槽位：认证一结束（成功或失败）就由调用方 Drop 归还。
        unauth_guard: UnauthGuard,
    },
    /// `CancelRequest`：调用方自行调度取消，连接不进入认证。
    Cancel(CancelKeyData),
}

/// 「未认证并发上限 → 握手（握手预算，含拒绝记账）」的生产编排。
///
/// `pglb::handle_connection`、`console_redirect_proxy::handle_client` 与建连链路用例走同一份
/// 实现：删掉这里的未认证并发上限判定、把它挪到握手之后，或删掉握手预算的 `record_handshake_rejection`
/// 调用，都会让 `proxy::tests::admission_gates_test` 变红；外层握手总超时的记账
/// （`record_handshake_timeout`）由 `proxy::tests::handshake_reject_budget_test` 覆盖。认证失败预算
/// 不在这里——它要等角色确定，由认证入口认证之前调用的 `proxy::pre_auth_budget_gate` 判定。
///
/// 建连链路用例的覆盖到本函数与 `proxy::pre_auth_budget_gate` 为止（未认证并发上限 + 握手 + 认证失败预算
/// 的生产调用点）；认证成功之后的准入结果计数 `granted` 记账点需要一条能认证成功的后端（SCRAM +
/// 控制面 mock），不在其覆盖范围内。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn admit_and_handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
    admission: &AdmissionRuntime,
    entry: AdmissionEntry,
    ctx: &RequestContext,
    client: S,
    tls: Option<&TlsConfig>,
    record_handshake_error: bool,
    handshake_timeout: Duration,
) -> Result<AdmittedConnection<S>, ClientRequestError> {
    // 未认证并发上限：握手之前执行，拒绝即断开且不分配后续资源。
    // 它是三层准入限制里的第一道：拒绝后不再进入握手与认证。
    let (unauth_guard, unauth_state) = admit_unauth_gate(admission, entry, ctx).await?;

    // 握手预算取进程配置（默认 10s/5s/10s/10240）。
    let handshake_budget = admission.handshake_budget();
    let handshake_started = tokio::time::Instant::now();
    let do_handshake = handshake(
        ctx,
        client,
        tls,
        record_handshake_error,
        &handshake_budget,
    );

    let handshake_result = match tokio::time::timeout(handshake_timeout, do_handshake).await {
        Ok(result) => result,
        Err(elapsed) => {
            // 外层握手总超时先于各阶段预算到点：同样按握手预算拒绝记账。
            record_handshake_timeout(admission, entry, ctx, handshake_started);
            return Err(elapsed.into());
        }
    };
    match handshake_result {
        Ok(HandshakeData::Startup(stream, params)) => {
            // 握手完成，退出 unauth 状态（auth_done 由认证入口接管）。
            drop(unauth_state);
            ctx.set_db_options(params.clone());
            Ok(AdmittedConnection::Startup {
                stream,
                params,
                unauth_guard,
            })
        }
        Ok(HandshakeData::Cancel(cancel_key_data)) => {
            Ok(AdmittedConnection::Cancel(cancel_key_data))
        }
        Err(err) => {
            // 握手预算拒绝：记账口径收敛到 `record_handshake_rejection`（与认证入口的 Auth 段
            // 同一份判定，只有「预算真的耗尽」才计拒绝计数）。
            if let HandshakeError::Budget(budget_err) = &err {
                record_handshake_rejection(admission, entry, ctx, budget_err, None, None);
            }
            Err(ClientRequestError::Handshake(err))
        }
    }
}

#[derive(Debug, Error)]
// almost all errors should be reported to the user, but there's a few cases where we cannot
// 1. Cancellation: we are not allowed to tell the client any cancellation statuses for security reasons
// 2. Handshake: handshake reports errors if it can, otherwise if the handshake fails due to protocol violation,
//    we cannot be sure the client even understands our error message
// 3. PrepareClient: The client disconnected, so we can't tell them anyway...
pub(crate) enum ClientRequestError {
    #[error("{0}")]
    Cancellation(#[from] cancellation::CancelError),
    #[error("{0}")]
    Handshake(#[from] HandshakeError),
    #[error("{0}")]
    HandshakeTimeout(#[from] tokio::time::error::Elapsed),
    #[error("{0}")]
    PrepareClient(#[from] std::io::Error),
    #[error("{0}")]
    ReportedError(#[from] crate::stream::ReportedError),

    /// 准入闸门拒绝（未认证并发上限与握手预算在握手前后短路，协议未完成时不写 PG 错误帧）。
    #[error("admission rejected: {0:?}")]
    Admission(crate::admission::RejectReason),
}

impl ReportableError for ClientRequestError {
    fn get_error_kind(&self) -> crate::error::ErrorKind {
        match self {
            ClientRequestError::Cancellation(e) => e.get_error_kind(),
            ClientRequestError::Handshake(e) => e.get_error_kind(),
            ClientRequestError::HandshakeTimeout(_) => crate::error::ErrorKind::RateLimit,
            ClientRequestError::ReportedError(e) => e.get_error_kind(),
            ClientRequestError::PrepareClient(_) => crate::error::ErrorKind::ClientDisconnect,
            ClientRequestError::Admission(_) => crate::error::ErrorKind::RateLimit,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send>(
    config: &'static ProxyConfig,
    auth_backend: &'static auth::Backend<'static, ()>,
    ctx: &RequestContext,
    cancellation_handler: Arc<CancellationHandler>,
    client: S,
    mode: ClientMode,
    endpoint_rate_limiter: Arc<EndpointRateLimiter>,
    conn_gauge: NumClientConnectionsGuard<'static>,
    cancellations: tokio_util::task::task_tracker::TaskTracker,
    // 进程级未认证并发额度：TCP accept 循环在 spawn 之前取到；websocket 入口不占进程级额度。
    unauth_global: Option<UnauthGlobalGuard>,
) -> Result<Option<ProxyPassthrough<S>>, ClientRequestError> {
    debug!(
        protocol = %ctx.protocol(),
        "handling interactive connection from client"
    );

    let metrics = &Metrics::get().proxy;
    let proto = ctx.protocol();
    let request_gauge = metrics.connection_requests.guard(proto);

    let tls = config.tls_config.load();
    let tls = tls.as_deref();

    let record_handshake_error = !ctx.has_private_peer_addr();
    let pause = ctx.latency_timer_pause(crate::metrics::Waiting::Client);

    // 未认证并发上限 → 握手的生产编排；认证失败预算在 `handle_client` 认证之前判定。
    let (mut client, params, unauth_guard) = match admit_and_handshake(
        &config.admission,
        AdmissionEntry::Tcp,
        ctx,
        client,
        mode.handshake_tls(tls),
        record_handshake_error,
        config.admission.handshake_total_timeout(config.handshake_timeout),
    )
    .await?
    {
        AdmittedConnection::Startup {
            stream,
            params,
            unauth_guard,
        } => (stream, params, unauth_guard),
        AdmittedConnection::Cancel(cancel_key_data) => {
            // spawn a task to cancel the session, but don't wait for it
            cancellations.spawn({
                let cancellation_handler_clone = Arc::clone(&cancellation_handler);
                let ctx = ctx.clone();
                let cancel_span = tracing::span!(parent: None, tracing::Level::INFO, "cancel_session", session_id = ?ctx.session_id());
                cancel_span.follows_from(tracing::Span::current());
                async move {
                    cancellation_handler_clone
                        .cancel_session(
                            cancel_key_data,
                            ctx,
                            config.authentication_config.ip_allowlist_check_enabled,
                            config.authentication_config.is_vpc_acccess_proxy,
                            auth_backend.get_api(),
                        )
                        .await
                        .inspect_err(|e | debug!(error = ?e, "cancel_session failed")).ok();
                }.instrument(cancel_span)
            });

            return Ok(None);
        }
    };
    drop(pause);

    let common_names = tls.map(|tls| &tls.common_names);

    let (node, cancel_on_shutdown, conn_quota_lease) = handle_client(
        config,
        auth_backend,
        ctx,
        cancellation_handler,
        &mut client,
        &mode,
        endpoint_rate_limiter,
        common_names,
        &params,
        unauth_guard,
        unauth_global,
    )
    .await?;

    let client = client.flush_and_into_inner().await?;

    let private_link_id = match ctx.extra() {
        Some(ConnectionInfoExtra::Aws { vpce_id }) => Some(vpce_id.clone()),
        Some(ConnectionInfoExtra::Azure { link_id }) => Some(link_id.to_smolstr()),
        None => None,
    };

    Ok(Some(ProxyPassthrough {
        client,
        compute: node.stream.into_framed().into_inner(),

        aux: node.aux,
        private_link_id,

        _cancel_on_shutdown: cancel_on_shutdown,

        _req: request_gauge,
        _conn: conn_gauge,
        _db_conn: node.guage,
        conn_quota: conn_quota_lease,
    }))
}

