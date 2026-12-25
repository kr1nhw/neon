#[cfg(test)]
mod tests;

pub(crate) mod connect_auth;
pub(crate) mod connect_compute;
pub(crate) mod credential_failure;
pub(crate) mod handshake_guard;
pub(crate) mod retry;
pub(crate) mod wake_compute;

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;

use futures::TryStreamExt;
use itertools::Itertools;
use once_cell::sync::OnceCell;
use postgres_client::RawCancelToken;
use postgres_client::connect_raw::StartupStream;
use postgres_protocol::message::backend::Message;
use regex::Regex;
use serde::{Deserialize, Serialize};
use smol_str::{SmolStr, format_smolstr};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tracing::Instrument;

use crate::admission::AdmissionEntry;
use crate::admission::conn_quota::{ConnQuotaLease, QuotaDecision, QuotaReject};
use crate::admission::runtime::AdmissionRuntime;
use crate::admission::unauth_global::UnauthGlobalGuard;
use crate::cancellation::{CancelClosure, CancellationHandler};
use crate::compute::{ComputeConnection, PostgresError, RustlsStream};
use crate::config::ProxyConfig;
use crate::context::RequestContext;
use crate::control_plane::client::ControlPlaneClient;
use crate::control_plane::messages::AuthGuardPolicy;
pub use crate::pglb::copy_bidirectional::{ErrorSource, copy_bidirectional_client_compute};
use crate::pglb::{ClientMode, ClientRequestError, LinkStateGuard, record_handshake_rejection};
use crate::pqproto::{BeMessage, CancelKeyData, StartupMessageParams};
use crate::proxy::credential_failure::{
    record_authorization_refusal_delay, record_credential_failure_and_delay,
};
use crate::proxy::wake_compute::WakeComputeBackend;
use crate::rate_limiter::EndpointRateLimiter;
use crate::rate_limiter::unauth_limiter::UnauthGuard;
use crate::stream::{PqStream, Stream};
use crate::types::EndpointCacheKey;
use crate::{auth, compute};

/// 认证失败预算的一次判定：命中即按统一文案 + 退避拒绝。
///
/// 判定与准入结果计数/拒绝计数/认证退避次数/认证节流次数记账由 [`AdmissionRuntime`] 收口，本函数只补结构化事件、退避
/// 等待与对客错误帧。生产链路（`handle_client`）与建连链路用例走同一份实现。
///
/// `entry` 决定 IP 维读哪一份失败计数：TCP 入口只读口令失败计数（`lb:authfail:ip:<ip>`），
/// console-redirect 入口只读 console 确认失败计数（`lb:authfail:console:ip:<ip>`，独立阈值）。
/// 两个维度互不读取：否则控制台变慢产生的确认超时会把同 NAT 出口上口令正确的 TCP 连接
/// 拒在认证之前。`entry` 同时进结构化事件的 `entry` 字段（`tcp`/`console`）。
///
/// 只用于「认证之前」的判定。console-redirect 入口在控制台回执（`AuthenticationOk` 已发出）
/// 之后的第二次判定不走本函数，改由 [`crate::admission::console_budget::defer_console_auth_budget`]
/// 只记账、不终止连接。
///
/// `policy` 为端点/库确定后控制面下发的 `auth_guard` 段：认证前拿不到（传 `None`，按进程
/// 预算判定），console-redirect 入口在控制台返回端点后补一次带策略的判定。生效参数随请求
/// 上下文带出，供失败响应的退避共用。
///
/// `scope` 取控制面的库实例标识（`project_id`），认证前拿不到时用 `-` 占位；`role` 取本次
/// 准入解析出的角色——console-redirect 入口在控制台回执后必须传确认角色
/// （`user_info.user`），不能传客户端自报的启动用户名。**不使用 StartupMessage 里的库名**
/// 做预算键：同一库有多种等价写法，按客户端字符串分桶会让同一库的预算被拆成多份
/// （见 `RequestContext::budget_scope`）。
pub(crate) async fn auth_budget_gate<S: AsyncRead + AsyncWrite + Unpin>(
    admission: &AdmissionRuntime,
    entry: AdmissionEntry,
    ctx: &RequestContext,
    client: &mut PqStream<Stream<S>>,
    role: &str,
    policy: Option<&AuthGuardPolicy>,
) -> Result<(), ClientRequestError> {
    let src_ip = ctx.peer_addr().to_string();
    let scope = ctx.budget_scope();
    let verdict = match entry {
        AdmissionEntry::Tcp => {
            admission.check_auth_budget_with_policy(ctx, policy, &src_ip, &scope, role)
        }
        AdmissionEntry::Console => {
            admission.check_console_auth_budget_with_policy(ctx, policy, &src_ip, &scope, role)
        }
    };
    let Err(hit) = verdict else {
        return Ok(());
    };
    crate::logging::log_admission_event(
        crate::admission::AdmissionStage::AuthFailBudget,
        crate::admission::AdmissionEvent::from_context_with(
            ctx,
            crate::admission::RejectReason::AuthFailed,
            hit.active(),
            hit.limit(),
            &scope,
            ctx.budget_scope_known(),
            role,
            entry,
        ),
    );
    tokio::time::sleep(hit.backoff()).await;
    Err(client
        .throw_error(auth::AuthError::password_failed(role), Some(ctx))
        .await)?
}

/// 是否属于真实凭证校验失败——只有它才回写认证失败水位。
///
/// 预算命中的拒绝走 [`auth::AuthError::AuthBudgetRejected`]：客户端持续重试不得把 ip /
/// `{<db_id>}:role:<role>` / `{<db_id>}` 三个水位顶到上限（口径上「拒绝」不等于「又错了一次」）。
/// 控制面故障（`GetAuthInfo`）、`TooManyConnections`、`VpcEndpointIdNotAllowed`、`Io` 等
/// 是控制面/内部故障，一次抖动即可把 global 预算（默认 100/分钟）打满，恢复后端点仍被拒绝。
pub(crate) fn counts_as_credential_failure(error: &auth::AuthError) -> bool {
    matches!(error, auth::AuthError::PasswordFailed(_))
}

/// 是否属于「授权拒绝」：控制面明确拒绝该角色（HTTP 401/403，单角色白名单）。
///
/// 这条路径按独立文案立即返回，既不记账也不注入延迟，会和「口令错」形成稳定的时延差；
/// 处理上只补基线延迟，不改文案。
pub(crate) fn is_authorization_refusal(error: &auth::AuthError) -> bool {
    matches!(
        error,
        auth::AuthError::GetAuthInfo(
            crate::control_plane::errors::GetAuthInfoError::RoleNotAllowed(_)
        )
    )
}

/// 认证前的第一段生产链路：解析启动报文确定角色，再做认证失败预算的第一次判定。
///
/// 生产调用点是 [`handle_client`]（TCP 入口，在认证之前），建连链路用例
/// （`proxy::tests::admission_gates_test`）驱动同一份实现：删掉本函数里的
/// [`auth_budget_gate`] 调用，认证失败预算的用例会因为没有拒绝而变红。
///
/// 解析失败按认证错误写对客错误帧。认证失败预算此刻拿不到端点访问控制与策略段，按进程预算判定；
/// 库实例标识也未知，水位键用 `-` 占位（库确定后的第二次判定会带真实库实例与策略段再判一次）。
/// 返回的用户信息供认证与 early-wake 预取共用。
pub(crate) async fn pre_auth_budget_gate<'a, S: AsyncRead + AsyncWrite + Unpin>(
    admission: &AdmissionRuntime,
    auth_backend: &'a auth::Backend<'a, ()>,
    ctx: &RequestContext,
    client: &mut PqStream<Stream<S>>,
    mode: &ClientMode,
    params: &StartupMessageParams,
    common_names: Option<&HashSet<String>>,
) -> Result<auth::Backend<'a, auth::ComputeUserInfoMaybeEndpoint>, ClientRequestError> {
    let user_info = auth_backend
        .as_ref()
        .map(|()| {
            auth::ComputeUserInfoMaybeEndpoint::parse(
                ctx,
                params,
                mode.hostname(client.get_ref()),
                common_names,
            )
        })
        .transpose();

    let user_info = match user_info {
        Ok(user_info) => user_info,
        Err(e) => Err(client.throw_error(e, Some(ctx)).await)?,
    };

    let user = user_info.get_user().to_owned();

    // 认证失败预算：认证之前只读进程内水位表，命中即按统一文案 + 退避拒绝。
    // 此时端点访问控制尚未拉取、策略段不可用，按进程预算判定；库实例标识也未知，水位键用
    // `-` 占位（库确定后的第二次判定会带真实库实例与策略段再判一次）。TCP 入口的 IP 维只读
    // 口令失败计数，console 入口的确认失败单独成维、互不读取。
    auth_budget_gate(admission, AdmissionEntry::Tcp, ctx, client, &user, None).await?;

    Ok(user_info)
}

/// 认证成功后的连接配额判定：关闭/放通保持现网行为；屏障与配额拒绝写回客户端；放行返回租约。
///
/// TCP 入口（[`handle_client`]）与 console-redirect 入口
/// （[`crate::console_redirect_proxy::handle_client`]）共用本函数：判定条件、拒绝文案与结构化
/// 事件的 `admission_stage` 取值因此一致。调用点必须在认证成功之后、建库连接/唤醒之前。
/// 运维放通开关置位时在入口直接放行，不进入预热/判定；其余请求先 `ConnQuota::prepare`
/// 同步预热（首个可能启用的请求登记库并读一次 epoch 与覆盖键），再 `ConnQuota::resolve`
/// 判定；未配置/库未解析时两条路径零额外 Redis 往返。
pub(crate) async fn apply_conn_quota<S: AsyncRead + AsyncWrite + Unpin>(
    config: &'static ProxyConfig,
    ctx: &RequestContext,
    client: &mut PqStream<Stream<S>>,
    role: &str,
    entry: AdmissionEntry,
) -> Result<Option<ConnQuotaLease>, ClientRequestError> {
    let quota = config.admission.conn_quota();
    if quota.short_circuit() {
        return Ok(None);
    }
    quota.prepare(ctx).await;
    match quota.resolve(ctx) {
        QuotaDecision::Disabled | QuotaDecision::Bypassed => Ok(None),
        QuotaDecision::Barrier(enforced) => {
            let err = quota.reject_barrier(ctx, &enforced, role, QuotaReject::Barrier, entry);
            Err(client.throw_error(err, Some(ctx)).await)?
        }
        QuotaDecision::Enforced(enforced) => match quota.admit(ctx, &enforced, role, entry).await {
            Ok(lease) => Ok(Some(lease)),
            Err(err) => Err(client.throw_error(err, Some(ctx)).await)?,
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_client<S: AsyncRead + AsyncWrite + Unpin + Send>(
    config: &'static ProxyConfig,
    auth_backend: &'static auth::Backend<'static, ()>,
    ctx: &RequestContext,
    cancellation_handler: Arc<CancellationHandler>,
    client: &mut PqStream<Stream<S>>,
    mode: &ClientMode,
    endpoint_rate_limiter: Arc<EndpointRateLimiter>,
    common_names: Option<&HashSet<String>>,
    params: &StartupMessageParams,
    unauth_guard: UnauthGuard,
    // 进程级未认证并发额度：由 accept 侧在 spawn 之前取得，与本函数的未认证占位同时归还。
    unauth_global: Option<UnauthGlobalGuard>,
) -> Result<
    (
        ComputeConnection,
        oneshot::Sender<Infallible>,
        Option<ConnQuotaLease>,
    ),
    ClientRequestError,
> {
    // 握手完成、进入认证阶段（auth_done）；认证结束或任一提前返回（认证失败预算拒绝、
    // 认证失败、建连出错）都由 Drop 归还，不再在成功分支手工 -1。
    let auth_state = LinkStateGuard::enter(crate::metrics::LinkState::AuthDone);

    // 认证前第一段：解析启动报文确定角色 → 认证失败预算的第一次判定。与建连链路用例驱动的是
    // 同一份生产实现（`pre_auth_budget_gate`），本函数不再单独调用认证失败预算。
    let user_info = pre_auth_budget_gate(
        &config.admission,
        auth_backend,
        ctx,
        client,
        mode,
        params,
        common_names,
    )
    .await?;

    let user = user_info.get_user().to_owned();

    // 方案L：在 SCRAM 认证之前提取 ComputeUserInfo，提前启动 wake_compute（与认证并行）
    // wake_compute 只需 endpoint+user（来自 startup message），不需等 SCRAM 结果。
    // 认证完成后 wake_compute 大概率已完成，省 ~7ms SCRAM 等待。
    // 不能在 get_endpoint_access_control 之前就 wake（有 DoS 风险），但这里在
    // authenticate() 之后才使用结果，且 authenticate() 会拒绝错误 endpoint。
    let early_wake_info = match &user_info {
        auth::Backend::ControlPlane(api, info) => {
            std::convert::TryInto::<auth::backend::ComputeUserInfo>::try_into(info.clone())
                .ok()
                .map(|ci| (auth::backend::MaybeOwned::Owned((**api).clone()), ci))
        }
        auth::Backend::Local(_) => None,
    };

    // 方案L：提前启动 wake_compute，与 SCRAM 认证并行执行（tokio::join! 并发轮询）
    //
    // 连接配额在进程级配置时接管唤醒：唤醒令牌桶按库计，而库实例（控制面 `project_id`）要等
    // 认证里的访问控制响应才解析出来。此时预取让位给配额判定——认证成功后再取唤醒令牌、过配额，
    // 由建连链路触发唤醒；否则排队期间就会触发唤醒、配额拒绝的连接也会白唤醒一次。
    // 用 `may_enforce` 而不是 `configured`：上限也可以只由控制面 `quota` 段派生（进程参数保持 0），
    // 那种部署下首个请求认证成功后由 `apply_conn_quota` 的 `prepare` 登记库，此后本进程的
    // `may_enforce` 为真、后续连接的预取让位给配额判定。这里位于认证之前，`ctx` 里还没有控制面
    // 策略段，无法按请求判断首个请求是否会被配额接管。
    let quota_owns_wake = config.admission.conn_quota().may_enforce();
    let early_wake_fut = async {
        if quota_owns_wake {
            return None;
        }
        match early_wake_info {
            Some((api, ci)) => {
                let backend = auth::Backend::ControlPlane(api, ci);
                let result = <auth::Backend<'_, auth::backend::ComputeUserInfo> as WakeComputeBackend>::wake_compute(&backend, ctx).await;
                // 预取就是一次真实的 wake_compute 调用，结果在这里收口：成功与失败各记一次，
                // 同一调用不会在消费处（`connect_to_compute_inner`）再记一次。认证被拒、建连
                // 前就断开的连接同样计入，wake_compute 结果的分子分母才覆盖全部真实调用。
                match &result {
                    Ok(_) => crate::metrics::record_wake_compute(
                        crate::metrics::WakeComputeResult::Success,
                    ),
                    Err(_) => {
                        crate::metrics::record_wake_compute(crate::metrics::WakeComputeResult::Fail)
                    }
                }
                result.ok()
            }
            None => None,
        }
    };

    // 方案L：使用 tokio::join! 并发执行认证和 wake_compute
    let (auth_result, pre_fetched_node_info) = tokio::join!(
        user_info.authenticate(
            ctx,
            client,
            mode.allow_cleartext(),
            &config.authentication_config,
            endpoint_rate_limiter,
            // 认证失败预算在端点/库确定后还要用控制面下发的策略再判一次预算。
            &config.admission,
        ),
        early_wake_fut,
    );

    // 未认证并发上限的槽位只在「未认证」期间占用：认证一结束（成功或失败）就归还，否则已认证的
    // 会话会把同 IP 的未认证并发额度一直占满，未认证并发上限退化成「同 IP 并发连接总数」。
    drop(unauth_guard);
    // 进程级额度与按 IP 的槽位同一时刻归还：已认证会话不占进程级未认证并发额度。
    drop(unauth_global);

    let user_info = match auth_result {
        Ok(auth_result) => auth_result,
        Err(e) => {
            let db = params.get("database");
            let app = params.get("application_name");
            let params_span = tracing::info_span!("", ?user, ?db, ?app);
            // 握手预算的 Auth 段预算命中（超时/超长/阶段失败）：记账口径与 pglb 的握手段共用
            // `record_handshake_rejection`（只有「预算真的耗尽」才计拒绝计数），不当作认证失败记账。
            if let Some(budget_err) = e.handshake_budget() {
                // 阶段超时与阶段失败对客都归 handshake_budget，但日志保留真实原因与阶段。
                // 库实例标识只有已确定时才当真值传（否则 `db_scope_known` 会把 `-` 当成
                // 「已确定但为空」）；指标标签仍按 `-` 落，取值域不变。
                let scope = ctx.budget_scope();
                let db_id = ctx.budget_scope_known().then_some(scope.as_str());
                record_handshake_rejection(
                    &config.admission,
                    AdmissionEntry::Tcp,
                    ctx,
                    budget_err,
                    db_id,
                    Some(&user),
                );
                return Err(client
                    .throw_error(e, Some(ctx))
                    .instrument(params_span)
                    .await)?;
            }
            // 认证失败：只有真实凭证校验失败才回写失败水位与注入响应延迟；预算命中后的
            // 重试、控制面/内部故障都不代表「凭证错了」。
            if counts_as_credential_failure(&e) {
                record_credential_failure_and_delay(&config.admission, ctx, &user).await;
            } else if is_authorization_refusal(&e) {
                // 授权拒绝也补基线延迟，避免用响应时延区分「被授权但口令错」与「未被授权」。
                record_authorization_refusal_delay(&config.admission, ctx).await;
            }

            return Err(client
                .throw_error(e, Some(ctx))
                .instrument(params_span)
                .await)?;
        }
    };

    // 连接配额（认证后活跃会话配额）：认证成功之后、建连/唤醒之前。
    //
    // 关闭（进程未配置/库级灰度未启用/库未解析）与运维放通都保持现网行为、零额外 Redis 往返；
    // epoch 恢复屏障或 Redis 不可用时拒新且不排队；正常判定含「唤醒令牌 → 占用/排队 → 租约」。
    let conn_quota_lease =
        apply_conn_quota(config, ctx, client, &user, AdmissionEntry::Tcp).await?;

    // 四层准入全部通过，一次准入的最终结果记 `granted`；被任一闸门拒绝的连接只记 `rejected`，
    // 互斥标签只落一个。
    config.admission.record_admission_granted();

    let (cplane, creds) = match user_info {
        auth::Backend::ControlPlane(cplane, creds) => (cplane, creds),
        auth::Backend::Local(_) => unreachable!("local proxy does not run tcp proxy service"),
    };
    let params_compat = creds.info.options.get(NeonOptions::PARAMS_COMPAT).is_some();
    let mut auth_info = compute::AuthInfo::with_auth_keys(creds.keys);
    auth_info.set_startup_params(params, params_compat);

    // 认证通过后直接进入转发：建连链路不申请实例级连接租约。
    let backend = auth::Backend::ControlPlane(cplane, creds.info);

    // 认证成功，退出 auth_done 状态（连接随后进入后端建连与转发）。
    drop(auth_state);

    // TODO: callback to pglb
    let res = connect_auth::connect_to_compute_and_auth(
        ctx,
        config,
        &backend,
        auth_info,
        connect_compute::TlsNegotiation::Postgres,
        pre_fetched_node_info,
    )
    .await;

    let mut node = match res {
        Ok(node) => node,
        Err(e) => Err(client.throw_error(e, Some(ctx)).await)?,
    };

    // LakeBase DB-encryption key refresh trigger (path B).
    //
    // When enabled, a direct pg client connection to a LakeBase database
    // fires a background `POST /internal/lakebase-keys/refresh` to the
    // jobserver so it can re-issue the DEK once the freshness window (≈1h)
    // has lapsed. The proxy only triggers the refresh; it never touches the
    // DEK plaintext, and idempotency (`ALREADY_FRESH`) is handled by the
    // jobserver. Best-effort only: a failed refresh must not affect the
    // connection.
    //
    // This runs after `connect_to_compute_and_auth` so that the tenant id
    // (`ctx.get_project_id()`) is guaranteed to be set regardless of whether
    // the auth control-plane lookup was served from the cache or not. The
    // tenant id is optional: the jobserver locates the database/keys by
    // `db_id`, so a missing tenant id must not block the refresh trigger.
    //
    // `cplane` was moved into `backend` above, so destructure the inner
    // `NeonControlPlaneClient` from `&backend` (which is still alive here).
    if config.lakebase_key_refresh {
        if let auth::Backend::ControlPlane(cp, _) = &backend {
            #[allow(irrefutable_let_patterns)]
            if let ControlPlaneClient::ProxyV1(api) = &**cp {
                if let Some(db_id) = params.get("database").map(ToString::to_string) {
                    let client = api.clone();
                    let tenant_id = ctx.get_project_id().map(|s| s.to_string());
                    let session_id = ctx.session_id();
                    let trigger_reason = "direct connection";
                    tokio::spawn(async move {
                        if let Err(e) = client
                            .refresh_lakebase_keys(db_id, tenant_id, trigger_reason, session_id)
                            .await
                        {
                            tracing::warn!(error = ?e, "lakebase keys refresh failed");
                        }
                    });
                }
            }
        }
    }

    send_client_greeting(ctx, &config.greetings, client);

    let auth::Backend::ControlPlane(_, user_info) = backend else {
        unreachable!("ensured above");
    };

    let session = cancellation_handler.get_key();

    let (process_id, secret_key) =
        forward_compute_params_to_client(ctx, *session.key(), client, &mut node.stream).await?;
    let hostname = node.hostname.to_string();

    let session_id = ctx.session_id();
    let (cancel_on_shutdown, cancel) = oneshot::channel();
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

    Ok((node, cancel_on_shutdown, conn_quota_lease))
}

/// Greet the client with any useful information.
pub(crate) fn send_client_greeting(
    ctx: &RequestContext,
    greetings: &String,
    client: &mut PqStream<impl AsyncRead + AsyncWrite + Unpin>,
) {
    // Expose session_id to clients if we have a greeting message.
    if !greetings.is_empty() {
        let session_msg = format!("{}, session_id: {}", greetings, ctx.session_id());
        client.write_message(BeMessage::NoticeResponse(session_msg.as_str()));
    }

    // Forward recorded latencies for probing requests
    if let Some(testodrome_id) = ctx.get_testodrome_id() {
        client.write_message(BeMessage::ParameterStatus {
            name: "neon.testodrome_id".as_bytes(),
            value: testodrome_id.as_bytes(),
        });

        let latency_measured = ctx.get_proxy_latency();

        client.write_message(BeMessage::ParameterStatus {
            name: "neon.cplane_latency".as_bytes(),
            value: latency_measured.cplane.as_micros().to_string().as_bytes(),
        });

        client.write_message(BeMessage::ParameterStatus {
            name: "neon.client_latency".as_bytes(),
            value: latency_measured.client.as_micros().to_string().as_bytes(),
        });

        client.write_message(BeMessage::ParameterStatus {
            name: "neon.compute_latency".as_bytes(),
            value: latency_measured.compute.as_micros().to_string().as_bytes(),
        });

        client.write_message(BeMessage::ParameterStatus {
            name: "neon.retry_latency".as_bytes(),
            value: latency_measured.retry.as_micros().to_string().as_bytes(),
        });
    }
}

pub(crate) async fn forward_compute_params_to_client(
    ctx: &RequestContext,
    cancel_key_data: CancelKeyData,
    client: &mut PqStream<impl AsyncRead + AsyncWrite + Unpin>,
    compute: &mut StartupStream<TcpStream, RustlsStream>,
) -> Result<(i32, i32), ClientRequestError> {
    let mut process_id = 0;
    let mut secret_key = 0;

    let err = loop {
        // if the client buffer is too large, let's write out some bytes now to save some space
        client.write_if_full().await?;

        let msg = match compute.try_next().await {
            Ok(msg) => msg,
            Err(e) => break postgres_client::Error::io(e),
        };

        match msg {
            // Send our cancellation key data instead.
            Some(Message::BackendKeyData(body)) => {
                client.write_message(BeMessage::BackendKeyData(cancel_key_data));
                process_id = body.process_id();
                secret_key = body.secret_key();
            }
            // Forward all postgres connection params to the client.
            Some(Message::ParameterStatus(body)) => {
                if let Ok(name) = body.name()
                    && let Ok(value) = body.value()
                {
                    client.write_message(BeMessage::ParameterStatus {
                        name: name.as_bytes(),
                        value: value.as_bytes(),
                    });
                }
            }
            // Forward all notices to the client.
            Some(Message::NoticeResponse(notice)) => {
                client.write_raw(notice.as_bytes().len(), b'N', |buf| {
                    buf.extend_from_slice(notice.as_bytes());
                });
            }
            Some(Message::ReadyForQuery(_)) => {
                client.write_message(BeMessage::ReadyForQuery);
                return Ok((process_id, secret_key));
            }
            Some(Message::ErrorResponse(body)) => break postgres_client::Error::db(body),
            Some(_) => break postgres_client::Error::unexpected_message(),
            None => break postgres_client::Error::closed(),
        }
    };

    Err(client
        .throw_error(PostgresError::Postgres(err), Some(ctx))
        .await)?
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct NeonOptions(Vec<(SmolStr, SmolStr)>);

impl NeonOptions {
    // proxy options:

    /// `PARAMS_COMPAT` allows opting in to forwarding all startup parameters from client to compute.
    pub const PARAMS_COMPAT: &'static str = "proxy_params_compat";

    // cplane options:

    /// `LSN` allows provisioning an ephemeral compute with time-travel to the provided LSN.
    const LSN: &'static str = "lsn";

    /// `TIMESTAMP` allows provisioning an ephemeral compute with time-travel to the provided timestamp.
    const TIMESTAMP: &'static str = "timestamp";

    /// `ENDPOINT_TYPE` allows configuring an ephemeral compute to be read_only or read_write.
    const ENDPOINT_TYPE: &'static str = "endpoint_type";

    /// `READ_ONLY` 是客户端可见的只读路由意图标记，形如 `options='read_only=true'`。
    ///
    /// 与 `neon_*` 选项不同，它不带 `neon_` 前缀（面向用户不暴露实现细节），
    /// 因此需要在解析时显式识别为 proxy 专有选项：既要在转发 PostgreSQL 前剥离，
    /// 又要以 `options[read_only]=true` 透传给控制面。
    ///
    /// 注意：`read_only` 不是 PostgreSQL 的 GUC（`pg_settings` 中不存在该名称），
    /// 若不剥离会直接导致 PG 报 `invalid command-line argument`。
    pub const READ_ONLY: &'static str = "read_only";

    pub(crate) fn parse_params(params: &StartupMessageParams) -> Self {
        params
            .options_raw()
            .map(Self::parse_from_iter)
            .unwrap_or_default()
    }

    pub(crate) fn parse_options_raw(options: &str) -> Self {
        Self::parse_from_iter(StartupMessageParams::parse_options_raw(options))
    }

    pub(crate) fn get(&self, key: &str) -> Option<SmolStr> {
        self.0
            .iter()
            .find_map(|(k, v)| (k == key).then_some(v))
            .cloned()
    }

    pub(crate) fn is_ephemeral(&self) -> bool {
        self.0.iter().any(|(k, _)| match &**k {
            // This is not a cplane option, we know it does not create ephemeral computes.
            Self::PARAMS_COMPAT => false,
            // 只读路由意图不创建 ephemeral compute：它只是让控制面在既有副本中选址。
            Self::READ_ONLY => false,
            Self::LSN => true,
            Self::TIMESTAMP => true,
            Self::ENDPOINT_TYPE => true,
            // err on the side of caution. any cplane options we don't know about
            // might lead to ephemeral computes.
            _ => true,
        })
    }

    fn parse_from_iter<'a>(options: impl Iterator<Item = &'a str>) -> Self {
        let mut options = options
            .filter_map(proxy_option)
            .map(|(k, v)| (k.into(), v.into()))
            .collect_vec();
        options.sort();
        Self(options)
    }

    pub(crate) fn get_cache_key(&self, prefix: &str) -> EndpointCacheKey {
        // prefix + format!(" {k}:{v}")
        // kinda jank because SmolStr is immutable
        std::iter::once(prefix)
            .chain(self.0.iter().flat_map(|(k, v)| [" ", &**k, ":", &**v]))
            .collect::<SmolStr>()
            .into()
    }

    /// <https://swagger.io/docs/specification/serialization/> DeepObject format
    /// `paramName[prop1]=value1&paramName[prop2]=value2&...`
    pub(crate) fn to_deep_object(&self) -> Vec<(SmolStr, SmolStr)> {
        self.0
            .iter()
            .map(|(k, v)| (format_smolstr!("options[{}]", k), v.clone()))
            .collect()
    }
}

pub(crate) fn neon_option(bytes: &str) -> Option<(&str, &str)> {
    static RE: OnceCell<Regex> = OnceCell::new();
    let re = RE.get_or_init(|| Regex::new(r"^neon_(\w+):(.+)").expect("regex should be correct"));

    let cap = re.captures(bytes)?;
    let (_, [k, v]) = cap.extract();
    Some((k, v))
}

/// 识别客户端可见的 `read_only=<bool>` 选项，返回 `("read_only", "<value>")`。
///
/// 与 `neon_*` 选项的差异：
/// - 使用 `=` 分隔（PostgreSQL startup `options` 的常规写法），不是 `:`
/// - 不带 `neon_` 前缀，因为它是面向用户的公开参数
///
/// 只接受 `true` / `false`（大小写不敏感）。其他取值返回 `None`，
/// 由调用方决定是拒绝还是当作普通参数透传——当前选择在鉴权阶段显式拒绝，
/// 避免非法值被静默忽略后按"非只读"路由到主库。
pub(crate) fn read_only_option(bytes: &str) -> Option<(&'static str, &str)> {
    let value = bytes.strip_prefix("read_only=").map(str::trim)?;
    Some((NeonOptions::READ_ONLY, value))
}

/// 所有 proxy 专有选项的统一识别入口（`neon_*` 与裸 `read_only`）。
///
/// 用于两处：
/// 1. `NeonOptions::parse_from_iter` —— 提取后透传控制面
/// 2. `filtered_options` —— 转发 PostgreSQL 前剥离，避免 PG 报
///    `invalid command-line argument`
pub(crate) fn proxy_option(bytes: &str) -> Option<(&str, &str)> {
    neon_option(bytes).or_else(|| read_only_option(bytes))
}
