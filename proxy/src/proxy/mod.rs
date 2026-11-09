#[cfg(test)]
mod tests;

pub(crate) mod connect_auth;
pub(crate) mod connect_compute;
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

use crate::cancellation::{CancelClosure, CancellationHandler};
use crate::compute::{ComputeConnection, PostgresError, RustlsStream};
use crate::config::ProxyConfig;
use crate::context::RequestContext;
use crate::control_plane::client::ControlPlaneClient;
use crate::proxy::wake_compute::WakeComputeBackend;
pub use crate::pglb::copy_bidirectional::{ErrorSource, copy_bidirectional_client_compute};
use crate::pglb::{ClientMode, ClientRequestError};
use crate::pqproto::{BeMessage, CancelKeyData, StartupMessageParams};
use crate::rate_limiter::EndpointRateLimiter;
use crate::stream::{PqStream, Stream};
use crate::types::EndpointCacheKey;
use crate::{auth, compute};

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
) -> Result<(ComputeConnection, oneshot::Sender<Infallible>), ClientRequestError> {
    let hostname = mode.hostname(client.get_ref());
    // Extract credentials which we're going to use for auth.
    let result = auth_backend
        .as_ref()
        .map(|()| auth::ComputeUserInfoMaybeEndpoint::parse(ctx, params, hostname, common_names))
        .transpose();

    let user_info = match result {
        Ok(user_info) => user_info,
        Err(e) => Err(client.throw_error(e, Some(ctx)).await)?,
    };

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
    let early_wake_fut = async {
        match early_wake_info {
            Some((api, ci)) => {
                let backend = auth::Backend::ControlPlane(api, ci);
                <auth::Backend<'_, auth::backend::ComputeUserInfo> as WakeComputeBackend>::wake_compute(&backend, ctx)
                    .await
                    .ok()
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
        ),
        early_wake_fut,
    );

    let user_info = match auth_result {
        Ok(auth_result) => auth_result,
        Err(e) => {
            let db = params.get("database");
            let app = params.get("application_name");
            let params_span = tracing::info_span!("", ?user, ?db, ?app);

            return Err(client
                .throw_error(e, Some(ctx))
                .instrument(params_span)
                .await)?;
        }
    };

    let (cplane, creds) = match user_info {
        auth::Backend::ControlPlane(cplane, creds) => (cplane, creds),
        auth::Backend::Local(_) => unreachable!("local proxy does not run tcp proxy service"),
    };
    let params_compat = creds.info.options.get(NeonOptions::PARAMS_COMPAT).is_some();
    let mut auth_info = compute::AuthInfo::with_auth_keys(creds.keys);
    auth_info.set_startup_params(params, params_compat);

    let backend = auth::Backend::ControlPlane(cplane, creds.info);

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

    Ok((node, cancel_on_shutdown))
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
    let value = bytes
        .strip_prefix("read_only=")
        .map(str::trim)?;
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
