use std::sync::Arc;

use futures::{FutureExt, TryFutureExt};
use postgres_client::RawCancelToken;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info};

use crate::admission::AdmissionEntry;
use crate::admission::unauth_global::UnauthGlobalGuard;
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

        // 进程级未认证并发上限：与 TCP 代理入口同一份判定，在 accept 之后、spawn 与 TLS 之前取额度；
        // 取不到就立即关闭 socket（`socket` 随本轮作用域 Drop），不分配任务。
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
                Some(unauth_global),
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
    // 进程级未认证并发额度：由 accept 侧在 spawn 之前取得，与未认证占位同时归还。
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
    // 进程级额度与按 IP 的槽位同一时刻归还：已认证会话不占进程级未认证并发额度。
    drop(unauth_global);

    let (node_info, mut auth_info, user_info) = match auth_result {
        Ok(auth_result) => auth_result,
        Err(e) => {
            // 认证失败收尾与 TCP 入口同一份实现：确认超时与回执通道断开按认证失败记账并注入
            // 延迟（记本入口独立的 console 维），授权拒绝只补基线延迟，断连与内部错误不记账
            // （见 `console_auth_failed`）。
            return Err(report_console_auth_failure(&config.admission, ctx, &mut stream, e).await);
        }
    };

    // 认证失败预算的第二次判定 + 连接配额段：同一份访问控制响应里的两段策略一次取回。
    //
    // `quota` 段必须写进请求上下文（[`apply_access_control_policies`]）：连接配额判定在认证成功
    // 之后（库实例已解析），与 TCP 路径的 `set_conn_quota_policy` 同一结构；漏写会让本入口恒按
    // 进程默认值判定——调大时 console 连接被误拒、调小时超额放行，同一库经两条入口得到两套阈值。
    //
    // 身份取控制台回执确认的角色（`user_info.user`），不取启动报文里的 `user`：后者是未认证
    // 客户端可任意填写的字符串，本入口也不校验它与确认角色相等，拿它做 role 维预算键会让
    // 攻击者换写法绕开同角色水位，事件的 `role` 也会记成客户端自报值（自报值只进
    // `startup_role` 审计字段）。
    //
    // 此刻控制台确认帧（含 `AuthenticationOk`）已经发给客户端：命中只记账、不 sleep、不发错误帧、
    // 不打断连接（`defer_console_auth_budget`），连接按认证成功收尾，拒绝效果留给下一条连接。
    if let Some(control) = backend
        .endpoint_access_control(ctx, &user_info.endpoint, &user_info.user)
        .await
    {
        if let Some(policy) = apply_access_control_policies(ctx, &control) {
            crate::admission::console_budget::defer_console_auth_budget(
                &config.admission,
                ctx,
                Some(&policy),
                &user_info.user,
                &user,
            );
        }
    }
    // 认证结束，退出 auth_done 状态（随后进入后端建连与转发）。
    drop(auth_state);
    // 连接配额（认证后活跃会话配额）：与 TCP 入口共用 `proxy::apply_conn_quota`，判定条件、
    // 拒绝文案与事件字段一致；入口维沿调用链带下去（事件 `entry=console`）。
    //
    // 本入口的配额拒绝必然发生在客户端看到认证成功之后，这是控制台重定向协议决定的顺序，不是
    // 判定点放置不当：`auth/backend/console_redirect.rs` 先给客户端 URL 与 `AuthenticationOk`
    // （:178 `BeMessage::AuthenticationOk`，:184 flush），:188 才等控制台回执；角色与库实例只能
    // 从回执解析（:241 `ctx.set_project(db_info.aux)` 写入控制面 `project_id`）。因此本入口拿到
    // 认证结果（上方 `backend.authenticate(...)`）与访问控制策略（上方
    // `endpoint_access_control(...)`）时，客户端早已收到认证成功帧。配额判定无法前移到认证
    // 成功之前，「拒绝发生在认证成功前」这一性质只对 TCP 入口成立。
    //
    // 拒绝必须以显式错误帧告知客户端，而不是返回错误后直接断开：`apply_conn_quota` 在各拒绝分支
    // 都先 `client.throw_error(...)`（`PqStream::throw_error` 写 ErrorResponse 并 flush，
    // `stream.rs:323`-`327`），再把错误上抛；`?` 只结束本连接，客户端已经拿到拒绝原因。因此
    // 客户端观察到的帧序列是「先 `AuthenticationOk`、后 ErrorResponse」。
    //
    // 库实例（控制面 `project_id`）在认证成功时已解析，位置同样是「认证成功之后、建库连接与
    // 转发之前」；关闭/放通态零额外 Redis 往返。
    let confirmed_role = user_info.user.to_string();
    let conn_quota_lease = crate::proxy::apply_conn_quota(
        config,
        ctx,
        &mut stream,
        &confirmed_role,
        AdmissionEntry::Console,
    )
    .await?;
    // 四层准入限制（未认证并发上限、握手预算、认证失败预算的两次判定、连接配额）全部通过，
    // 一次准入的最终结果记 `granted`；被任一层拒绝的连接只记 `rejected`，互斥标签只落一个。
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
        // console-redirect 入口与 TCP 入口同一份配额判定，租约随会话存活到转发结束。
        conn_quota: conn_quota_lease,
    }))
}

/// 把控制面访问控制响应里的策略段落到本次请求上下文。
///
/// 两段策略来自同一份响应：`quota` 段写入请求上下文（与 TCP 认证路径的
/// [`crate::context::RequestContext::set_conn_quota_policy`] 同一结构，供认证成功后的
/// [`crate::proxy::apply_conn_quota`] 合并生效值），`auth_guard` 段返回给调用方做认证失败预算的
/// 第二次判定。`quota` 缺段时写入 `None`，连接配额维持「未启用」。
///
/// 同一份响应携带的租户（`project_id`）也一并写进请求上下文：连接配额的第一道判定是
/// [`crate::context::RequestContext::budget_scope_known`]，租户缺失时 `resolve` 直接返回
/// `Disabled`——不判定、不占租约，已启用的库会被无声放通。控制台回执里的租户由认证后端写入
/// （`auth/backend/console_redirect.rs` 的 `ctx.set_project`），这里补的是同一份响应携带的同一
/// 取值；控制面未下发时保持「库实例未确定」，配额按未启用处理，与 TCP 入口缺段同一口径。
pub(crate) fn apply_access_control_policies(
    ctx: &RequestContext,
    control: &crate::control_plane::EndpointAccessControl,
) -> Option<crate::control_plane::messages::AuthGuardPolicy> {
    ctx.set_conn_quota_policy(control.policies.conn_quota.clone());
    if let Some(project_id) = control.project_id {
        ctx.set_project_id(project_id);
    }
    control.policies.auth_guard
}
