use std::sync::Arc;

use futures::{FutureExt, TryFutureExt};
use postgres_client::RawCancelToken;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info};

use crate::admission::AdmissionEntry;
use crate::auth::backend::ConsoleRedirectBackend;
use crate::cancellation::{CancelClosure, CancellationHandler};
use crate::config::{ProxyConfig, ProxyProtocolV2};
use crate::context::RequestContext;
use crate::error::ReportableError;
use crate::metrics::{Metrics, NumClientConnectionsGuard};
use crate::pglb::passthrough::ProxyPassthrough;
use crate::pglb::{AdmittedConnection, ClientRequestError, LinkStateGuard, admit_and_handshake};
use crate::protocol2::{ConnectHeader, ConnectionInfo, read_proxy_protocol};
use crate::proxy::credential_failure::report_console_auth_failure;
use crate::proxy::{
    ErrorSource, auth_budget_gate, connect_compute, forward_compute_params_to_client,
    send_client_greeting,
};
use crate::util::run_until_cancelled;

pub async fn task_main(
    config: &'static ProxyConfig,
    backend: &'static ConsoleRedirectBackend,
    listener: tokio::net::TcpListener,
    cancellation_token: CancellationToken,
    cancellation_handler: Arc<CancellationHandler>,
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

        let conn_gauge = Metrics::get()
            .proxy
            .client_connections
            .guard(crate::metrics::Protocol::Tcp);

        let session_id = uuid::Uuid::new_v4();
        let cancellation_handler = Arc::clone(&cancellation_handler);
        let cancellations = cancellations.clone();

        debug!(protocol = "tcp", %session_id, "accepted new TCP connection");

        connections.spawn(async move {
            let (socket, conn_info) = match config.proxy_protocol_v2 {
                ProxyProtocolV2::Required => {
                    match read_proxy_protocol(socket).await {
                        Err(e) => {
                            error!("per-client task finished with an error: {e:#}");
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

            let res = handle_client(
                config,
                backend,
                &ctx,
                cancellation_handler,
                socket,
                conn_gauge,
                cancellations,
            )
            .instrument(ctx.span())
            .boxed()
            .await;

            match res {
                Err(e) => {
                    ctx.set_error_kind(e.get_error_kind());
                    error!(parent: &ctx.span(), "per-client task finished with an error: {e:#}");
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
                            error!(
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_client<S: AsyncRead + AsyncWrite + Unpin + Send>(
    config: &'static ProxyConfig,
    backend: &'static ConsoleRedirectBackend,
    ctx: &RequestContext,
    cancellation_handler: Arc<CancellationHandler>,
    stream: S,
    conn_gauge: NumClientConnectionsGuard<'static>,
    cancellations: tokio_util::task::task_tracker::TaskTracker,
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

    // 未认证并发上限 → 握手的生产编排：与 `pglb::handle_connection` 共用同一份实现，
    // console-redirect 是默认认证后端，公网端口同样必须受限；拒绝时不写任何 PG 报文。
    // guard 由本函数持有，认证一结束（成功或失败）立即归还。
    let (mut stream, params, unauth_guard) = match admit_and_handshake(
        &config.admission,
        AdmissionEntry::Console,
        ctx,
        stream,
        tls,
        record_handshake_error,
        config.handshake_timeout,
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
                let cancellation_handler_clone  = Arc::clone(&cancellation_handler);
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
                            backend.get_api(),
                        )
                        .await
                        .inspect_err(|e | debug!(error = ?e, "cancel_session failed")).ok();
                }.instrument(cancel_span)
            });

            return Ok(None);
        }
    };
    drop(pause);

    // 进入认证阶段（auth_done）；认证结束或任一提前返回都由 Drop 归还。
    let auth_state = LinkStateGuard::enter(crate::metrics::LinkState::AuthDone);

    // 认证失败预算：认证之前只读进程内水位表，命中即按统一文案 + 退避拒绝。
    // 本入口没有口令校验，IP 维读 console 独立水位与独立阈值（`AdmissionEntry::Console`），
    // 不读口令失败计数；角色/库维度与 TCP 入口同口径。端点确定后再按控制面下发的策略补判一次。
    let user = params.get("user").unwrap_or("-").to_owned();
    auth_budget_gate(
        &config.admission,
        AdmissionEntry::Console,
        ctx,
        &mut stream,
        &user,
        None,
    )
    .await?;

    let auth_result = backend
        .authenticate(ctx, &config.authentication_config, &mut stream)
        .await;
    // 未认证并发上限的槽位只在「未认证」期间占用：认证一结束（成功或失败）就归还，否则已认证的
    // 会话会把同 IP 的未认证并发额度一直占满。
    drop(unauth_guard);

    let (node_info, mut auth_info, user_info) = match auth_result {
        Ok(auth_result) => auth_result,
        Err(e) => {
            // 认证失败收尾与 TCP 入口同一份实现：确认超时与回执通道断开按认证失败记账并注入
            // 延迟（记本入口独立的 console 维），授权拒绝只补基线延迟，断连与内部错误不记账
            // （见 `console_auth_failed`）。
            return Err(report_console_auth_failure(&config.admission, ctx, &mut stream, e).await);
        }
    };

    // 认证失败预算的第二次判定：端点/库确定后按控制面下发的 `auth_guard` 段再判一次（与 TCP 路径
    // 的第二次判定同源）。控制面未下发该段时口径与第一次判定相同（进程预算），不再重复判定。
    //
    // 身份取控制台回执确认的角色（`user_info.user`），不取启动报文里的 `user`：后者是未认证
    // 客户端可任意填写的字符串，本入口也不校验它与确认角色相等，拿它做 role 维预算键会让
    // 攻击者换写法绕开同角色水位，事件的 `role` 也会记成客户端自报值（自报值只进
    // `startup_role` 审计字段）。
    //
    // 此刻控制台确认帧（含 `AuthenticationOk`）已经发给客户端：命中只记账、不 sleep、不发错误帧、
    // 不打断连接（`defer_console_auth_budget`），连接按认证成功收尾，拒绝效果留给下一条连接。
    if let Some(policy) = backend
        .auth_guard_policy(ctx, &user_info.endpoint, &user_info.user)
        .await
    {
        crate::admission::console_budget::defer_console_auth_budget(
            &config.admission,
            ctx,
            Some(&policy),
            &user_info.user,
            &user,
        );
    }
    // 认证结束，退出 auth_done 状态（随后进入后端建连与转发）。
    drop(auth_state);
    // 三层准入限制（未认证并发上限、握手预算、认证失败预算的两次判定）全部通过，一次准入的最终结果记
    // `granted`；被任一闸门拒绝的连接只记 `rejected`，互斥标签只落一个。
    config.admission.record_admission_granted();
    auth_info.set_startup_params(&params, true);

    let mut node = connect_compute::connect_to_compute(
        ctx,
        config,
        &node_info,
        connect_compute::TlsNegotiation::Postgres,
        None,
    )
    .or_else(|e| async { Err(stream.throw_error(e, Some(ctx)).await) })
    .await?;

    auth_info
        .authenticate(ctx, &mut node)
        .or_else(|e| async { Err(stream.throw_error(e, Some(ctx)).await) })
        .await?;
    send_client_greeting(ctx, &config.greetings, &mut stream);

    let session = cancellation_handler.get_key();

    let (process_id, secret_key) =
        forward_compute_params_to_client(ctx, *session.key(), &mut stream, &mut node.stream)
            .await?;
    let stream = stream.flush_and_into_inner().await?;
    let hostname = node.hostname.to_string();

    let session_id = ctx.session_id();
    let (cancel_on_shutdown, cancel) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        session
            .maintain_cancel_key(
                session_id,
                cancel,
                &CancelClosure {
                    socket_addr: node.socket_addr,
                    cancel_token: RawCancelToken {
                        ssl_mode: node.ssl_mode,
                        process_id,
                        secret_key,
                    },
                    hostname,
                    user_info,
                },
                &config.connect_to_compute,
            )
            .await;
    });

    Ok(Some(ProxyPassthrough {
        client: stream,
        compute: node.stream.into_framed().into_inner(),

        aux: node.aux,
        private_link_id: None,

        _cancel_on_shutdown: cancel_on_shutdown,

        _req: request_gauge,
        _conn: conn_gauge,
        _db_conn: node.guage,
    }))
}
