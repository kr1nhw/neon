mod classic;
mod console_redirect;
mod hacks;
pub mod jwt;
pub mod local;

use std::sync::Arc;

pub use console_redirect::ConsoleRedirectBackend;
pub(crate) use console_redirect::ConsoleRedirectError;
use local::LocalBackend;
use postgres_client::config::AuthKeys;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info};

use crate::admission::runtime::AdmissionRuntime;
use crate::auth::{self, ComputeUserInfoMaybeEndpoint, validate_password_and_exchange};
use crate::cache::Cached;
use crate::cache::node_info::CachedNodeInfo;
use crate::config::AuthenticationConfig;
use crate::context::RequestContext;
use crate::control_plane::client::ControlPlaneClient;
use crate::control_plane::errors::GetAuthInfoError;
use crate::control_plane::messages::EndpointRateLimitConfig;
use crate::control_plane::{
    self, AccessBlockerFlags, AuthSecret, ControlPlaneApi, EndpointAccessControl, RoleAccessControl,
};
use crate::intern::{EndpointIdInt, RoleNameInt};
use crate::pqproto::BeMessage;
use crate::proxy::NeonOptions;
use crate::proxy::wake_compute::WakeComputeBackend;
use crate::rate_limiter::EndpointRateLimiter;
use crate::stream::Stream;
use crate::types::{EndpointCacheKey, EndpointId, RoleName};
use crate::{scram, stream};

/// Alternative to [`std::borrow::Cow`] but doesn't need `T: ToOwned` as we don't need that functionality
pub enum MaybeOwned<'a, T> {
    Owned(T),
    Borrowed(&'a T),
}

impl<T> std::ops::Deref for MaybeOwned<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match self {
            MaybeOwned::Owned(t) => t,
            MaybeOwned::Borrowed(t) => t,
        }
    }
}

/// This type serves two purposes:
///
/// * When `T` is `()`, it's just a regular auth backend selector
///   which we use in [`crate::config::ProxyConfig`].
///
/// * However, when we substitute `T` with [`ComputeUserInfoMaybeEndpoint`],
///   this helps us provide the credentials only to those auth
///   backends which require them for the authentication process.
pub enum Backend<'a, T> {
    /// Cloud API (V2).
    ControlPlane(MaybeOwned<'a, ControlPlaneClient>, T),
    /// Local proxy uses configured auth credentials and does not wake compute
    Local(MaybeOwned<'a, LocalBackend>),
}

impl std::fmt::Display for Backend<'_, ()> {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ControlPlane(api, ()) => match &**api {
                ControlPlaneClient::ProxyV1(endpoint) => fmt
                    .debug_tuple("ControlPlane::ProxyV1")
                    .field(&endpoint.url())
                    .finish(),
                #[cfg(any(test, feature = "testing"))]
                ControlPlaneClient::PostgresMock(endpoint) => {
                    let url = endpoint.url();
                    match url::Url::parse(url) {
                        Ok(mut url) => {
                            let _ = url.set_password(Some("_redacted_"));
                            let url = url.as_str();
                            fmt.debug_tuple("ControlPlane::PostgresMock")
                                .field(&url)
                                .finish()
                        }
                        Err(_) => fmt
                            .debug_tuple("ControlPlane::PostgresMock")
                            .field(&url)
                            .finish(),
                    }
                }
                #[cfg(test)]
                ControlPlaneClient::Test(_) => fmt.debug_tuple("ControlPlane::Test").finish(),
            },
            Self::Local(_) => fmt.debug_tuple("Local").finish(),
        }
    }
}

impl<T> Backend<'_, T> {
    /// Very similar to [`std::option::Option::as_ref`].
    /// This helps us pass structured config to async tasks.
    pub(crate) fn as_ref(&self) -> Backend<'_, &T> {
        match self {
            Self::ControlPlane(c, x) => Backend::ControlPlane(MaybeOwned::Borrowed(c), x),
            Self::Local(l) => Backend::Local(MaybeOwned::Borrowed(l)),
        }
    }

    pub(crate) fn get_api(&self) -> &ControlPlaneClient {
        match self {
            Self::ControlPlane(api, _) => api,
            Self::Local(_) => panic!("Local backend has no API"),
        }
    }

    pub(crate) fn is_local_proxy(&self) -> bool {
        matches!(self, Self::Local(_))
    }
}

impl<'a, T> Backend<'a, T> {
    /// Very similar to [`std::option::Option::map`].
    /// Maps [`Backend<T>`] to [`Backend<R>`] by applying
    /// a function to a contained value.
    pub(crate) fn map<R>(self, f: impl FnOnce(T) -> R) -> Backend<'a, R> {
        match self {
            Self::ControlPlane(c, x) => Backend::ControlPlane(c, f(x)),
            Self::Local(l) => Backend::Local(l),
        }
    }
}
impl<'a, T, E> Backend<'a, Result<T, E>> {
    /// Very similar to [`std::option::Option::transpose`].
    /// This is most useful for error handling.
    pub(crate) fn transpose(self) -> Result<Backend<'a, T>, E> {
        match self {
            Self::ControlPlane(c, x) => x.map(|x| Backend::ControlPlane(c, x)),
            Self::Local(l) => Ok(Backend::Local(l)),
        }
    }
}

pub(crate) struct ComputeCredentials {
    pub(crate) info: ComputeUserInfo,
    pub(crate) keys: ComputeCredentialKeys,
}

#[derive(Debug, Clone)]
pub(crate) struct ComputeUserInfoNoEndpoint {
    pub(crate) user: RoleName,
    pub(crate) options: NeonOptions,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ComputeUserInfo {
    pub(crate) endpoint: EndpointId,
    pub(crate) user: RoleName,
    pub(crate) options: NeonOptions,
}

impl ComputeUserInfo {
    /// Cache key for everything derived from this endpoint: node info
    /// (`wake_compute`), wake locks, serverless connection pools and the REST
    /// schema cache.
    ///
    /// The `endpoint` here is the user-supplied endpointish string from the
    /// startup packet (in LakeBase: the database name). Database names are only
    /// unique **per tenant**, so two tenants may connect to a same-named database
    /// through different proxy instances/connections using the same string. The
    /// startup-package db user (`db_user`, the PostgreSQL `user` parameter) is part
    /// of the pool key on the control-plane side (`endpointish` + `db_user`),
    /// therefore it MUST also be part of every proxy cache key - otherwise tenant
    /// A's cached compute address / pooled connection would be reused for tenant B's
    /// same-named database (cross-tenant leak). Note: `db_user` is the database user
    /// from the startup packet, not a proxy authorization role.
    ///
    /// Format: `<endpointish>#<user><options...>`; `#` cannot appear in a valid
    /// endpointish (restricted to alphanumerics and hyphens) nor in a role name, so
    /// the separator is unambiguous.
    pub(crate) fn endpoint_cache_key(&self) -> EndpointCacheKey {
        self.options
            .get_cache_key(&format!("{}#{}", self.endpoint, self.user))
    }
}

#[cfg_attr(test, derive(Debug))]
pub(crate) enum ComputeCredentialKeys {
    AuthKeys(AuthKeys),
    JwtPayload(Vec<u8>),
}

impl TryFrom<ComputeUserInfoMaybeEndpoint> for ComputeUserInfo {
    // user name
    type Error = ComputeUserInfoNoEndpoint;

    fn try_from(user_info: ComputeUserInfoMaybeEndpoint) -> Result<Self, Self::Error> {
        match user_info.endpoint_id {
            None => Err(ComputeUserInfoNoEndpoint {
                user: user_info.user,
                options: user_info.options,
            }),
            Some(endpoint) => Ok(ComputeUserInfo {
                endpoint,
                user: user_info.user,
                options: user_info.options,
            }),
        }
    }
}

/// True to its name, this function encapsulates our current auth trade-offs.
/// Here, we choose the appropriate auth flow based on circumstances.
///
/// All authentication flows will emit an AuthenticationOk message if successful.
#[allow(clippy::too_many_arguments)]
async fn auth_quirks(
    ctx: &RequestContext,
    api: &impl control_plane::ControlPlaneApi,
    user_info: ComputeUserInfoMaybeEndpoint,
    client: &mut stream::PqStream<Stream<impl AsyncRead + AsyncWrite + Unpin>>,
    allow_cleartext: bool,
    config: &'static AuthenticationConfig,
    endpoint_rate_limiter: Arc<EndpointRateLimiter>,
    admission: &AdmissionRuntime,
) -> auth::Result<ComputeCredentials> {
    // If there's no project so far, that entails that client doesn't
    // support SNI or other means of passing the endpoint (project) name.
    // We now expect to see a very specific payload in the place of password.
    let (info, unauthenticated_password) = match user_info.try_into() {
        Err(info) => {
            let (info, password) =
                hacks::password_hack_no_authentication(ctx, info, client).await?;
            ctx.set_endpoint_id(info.endpoint.clone());
            (info, Some(password))
        }
        Ok(info) => (info, None),
    };

    debug!("fetching authentication info and allowlists");

    let access_controls = api
        .get_endpoint_access_control(ctx, &info.endpoint, &info.user)
        .await?;

    access_controls.check(
        ctx,
        config.ip_allowlist_check_enabled,
        config.is_vpc_acccess_proxy,
    )?;

    access_controls.connection_attempt_rate_limit(ctx, &info.endpoint, &endpoint_rate_limiter)?;

    // 连接配额段（`quota`）随访问控制一起下发：配额判定发生在认证成功之后（库实例已解析），
    // 这里按请求暂存，供 `proxy::handle_client` 合并生效参数；缺段时保持「未启用」。
    ctx.set_conn_quota_policy(access_controls.policies.conn_quota.clone());

    // 库实例（控制面 `project_id`）随同一份响应落进上下文：连接配额按库分桶，判定在认证成功
    // 之后，缺这一笔就按「库实例未解析」静默关闭（不拒绝、不记事件）。真实客户端在
    // `get_endpoint_access_control` 内已写过同一值，这里对其它客户端（含测试替身）补齐，两处
    // 写入同值，重复写不影响判定。
    if let Some(project_id) = access_controls.project_id {
        ctx.set_project_id(project_id);
    }

    // 认证失败预算的第二次判定：端点/库此刻才确定，控制面下发的 `auth_guard` 段（认证失败预算
    // 与退避）只有到这里才可用；缺段时退回进程预算。命中即按该预算的退避拒绝，对客文案
    // 与既有认证失败一致，且不进入 SCRAM 校验。失败记账仍由 `proxy::handle_client` 的统一
    // 失败分支完成（同一尝试只记一次），该分支的退避参数取本次判定写进 `ctx` 的同一份配置。
    // 预算键用控制面的库实例标识（`ctx.budget_scope()`），不用客户端 StartupMessage 的库名。
    let scope = ctx.budget_scope();
    if let Err(hit) = admission.check_auth_budget_with_policy(
        ctx,
        access_controls.policies.auth_guard.as_ref(),
        &ctx.peer_addr().to_string(),
        &scope,
        &info.user,
    ) {
        crate::logging::log_admission_event(
            crate::admission::AdmissionStage::AuthFailBudget,
            crate::admission::AdmissionEvent::from_context_with(
                ctx,
                crate::admission::RejectReason::AuthFailed,
                hit.active(),
                hit.limit(),
                &scope,
                ctx.budget_scope_known(),
                &info.user,
                crate::admission::AdmissionEntry::Tcp,
            ),
        );
        tokio::time::sleep(hit.backoff()).await;
        // 预算命中用独立错误变体：对客文案不变，但失败记账能区分「预算拒绝」与真实
        // 凭证校验失败（预算命中的重试不得回写失败水位）。
        return Err(auth::AuthError::auth_budget_rejected(&*info.user));
    }

    let role_access = api
        .get_role_access_control(ctx, &info.endpoint, &info.user)
        .await?;

    let secret = if let Some(secret) = role_access.secret {
        secret
    } else {
        // If we don't have an authentication secret, we mock one to
        // prevent malicious probing (possible due to missing protocol steps).
        // This mocked secret will never lead to successful authentication.
        info!("authentication info not found, mocking it");
        AuthSecret::Scram(jdbc_compatible_mock_scram_secret())
    };

    match authenticate_with_secret(
        ctx,
        secret,
        info,
        client,
        unauthenticated_password,
        allow_cleartext,
        config,
    )
    .await
    {
        Ok(keys) => Ok(keys),
        Err(e) => Err(e),
    }
}

async fn authenticate_with_secret(
    ctx: &RequestContext,
    secret: AuthSecret,
    info: ComputeUserInfo,
    client: &mut stream::PqStream<Stream<impl AsyncRead + AsyncWrite + Unpin>>,
    unauthenticated_password: Option<Vec<u8>>,
    allow_cleartext: bool,
    config: &'static AuthenticationConfig,
) -> auth::Result<ComputeCredentials> {
    if let Some(password) = unauthenticated_password {
        let ep = EndpointIdInt::from(&info.endpoint);
        let role = RoleNameInt::from(&info.user);

        let auth_outcome =
            validate_password_and_exchange(&config.scram_thread_pool, ep, role, &password, secret)
                .await?;
        let keys = match auth_outcome {
            crate::sasl::Outcome::Success(key) => key,
            crate::sasl::Outcome::Failure(reason) => {
                info!("auth backend failed with an error: {reason}");
                return Err(auth::AuthError::password_failed(&*info.user));
            }
        };

        // we have authenticated the password
        client.write_message(BeMessage::AuthenticationOk);

        return Ok(ComputeCredentials { info, keys });
    }

    // -- the remaining flows are self-authenticating --

    // Perform cleartext auth if we're allowed to do that.
    // Currently, we use it for websocket connections (latency).
    if allow_cleartext {
        ctx.set_auth_method(crate::context::AuthMethod::Cleartext);
        return hacks::authenticate_cleartext(ctx, info, client, secret, config).await;
    }

    // Finally, proceed with the main auth flow (SCRAM-based).
    classic::authenticate(ctx, info, client, config, secret).await
}

impl<'a> Backend<'a, ComputeUserInfoMaybeEndpoint> {
    /// Get username from the credentials.
    pub(crate) fn get_user(&self) -> &str {
        match self {
            Self::ControlPlane(_, user_info) => &user_info.user,
            Self::Local(_) => "local",
        }
    }

    /// Authenticate the client via the requested backend, possibly using credentials.
    ///
    /// `admission` 供认证失败预算在端点/库确定后按控制面下发的策略再判一次预算（预算键用
    /// `ctx.budget_scope()`，不用启动报文里的库名）。
    #[tracing::instrument(fields(allow_cleartext = allow_cleartext), skip_all)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn authenticate(
        self,
        ctx: &RequestContext,
        client: &mut stream::PqStream<Stream<impl AsyncRead + AsyncWrite + Unpin>>,
        allow_cleartext: bool,
        config: &'static AuthenticationConfig,
        endpoint_rate_limiter: Arc<EndpointRateLimiter>,
        admission: &AdmissionRuntime,
    ) -> auth::Result<Backend<'a, ComputeCredentials>> {
        let res = match self {
            Self::ControlPlane(api, user_info) => {
                debug!(
                    user = &*user_info.user,
                    project = user_info.endpoint(),
                    "performing authentication using the console"
                );

                let auth_res = auth_quirks(
                    ctx,
                    &*api,
                    user_info.clone(),
                    client,
                    allow_cleartext,
                    config,
                    endpoint_rate_limiter,
                    admission,
                )
                .await;
                match auth_res {
                    Ok(credentials) => Ok(Backend::ControlPlane(api, credentials)),
                    Err(e) => {
                        // The password could have been changed, so we invalidate the cache.
                        // We should only invalidate the cache if the TTL might have expired.
                        if e.is_password_failed()
                            && let ControlPlaneClient::ProxyV1(api) = &*api
                            && let Some(ep) = &user_info.endpoint_id
                        {
                            api.caches
                                .project_info
                                .maybe_invalidate_role_secret(ep, &user_info.user);
                        }

                        Err(e)
                    }
                }
            }
            Self::Local(_) => Err(auth::AuthError::bad_auth_method("invalid for local proxy")),
        };

        // 一次认证结束（成功或失败）：`stage="auth"` 的握手阶段耗时在这里按累计耗时只观测一次，
        // 不随认证报文读取次数（SCRAM 读两次）重复落样本。
        client.finish_auth_stage();

        // TODO: replace with some metric
        info!("user authentication finished.");

        res
    }
}

impl Backend<'_, ComputeUserInfo> {
    pub(crate) async fn get_role_secret(
        &self,
        ctx: &RequestContext,
    ) -> Result<RoleAccessControl, GetAuthInfoError> {
        match self {
            Self::ControlPlane(api, user_info) => {
                api.get_role_access_control(ctx, &user_info.endpoint, &user_info.user)
                    .await
            }
            Self::Local(_) => Ok(RoleAccessControl { secret: None }),
        }
    }

    pub(crate) async fn get_endpoint_access_control(
        &self,
        ctx: &RequestContext,
    ) -> Result<EndpointAccessControl, GetAuthInfoError> {
        match self {
            Self::ControlPlane(api, user_info) => {
                api.get_endpoint_access_control(ctx, &user_info.endpoint, &user_info.user)
                    .await
            }
            Self::Local(_) => Ok(EndpointAccessControl {
                allowed_ips: Arc::new(vec![]),
                allowed_vpce: Arc::new(vec![]),
                flags: AccessBlockerFlags::default(),
                rate_limits: EndpointRateLimitConfig::default(),
                policies: Arc::new(control_plane::AdmissionPolicies::from_wire(None)),
                project_id: None,
            }),
        }
    }
}

#[async_trait::async_trait]
impl WakeComputeBackend for Backend<'_, ComputeUserInfo> {
    async fn wake_compute(
        &self,
        ctx: &RequestContext,
    ) -> Result<CachedNodeInfo, control_plane::errors::WakeComputeError> {
        match self {
            Self::ControlPlane(api, info) => api.wake_compute(ctx, info).await,
            Self::Local(local) => Ok(Cached::new_uncached(local.node_info.clone())),
        }
    }
}

fn jdbc_compatible_mock_scram_secret() -> scram::ServerSecret {
    let mut secret = scram::ServerSecret::mock(rand::random());
    // PostgreSQL JDBC's SCRAM implementation rejects server-first messages with
    // iterations < 4096; keep the mocked secret compatible with it (BUG2026121509181).
    secret.iterations = 4096;
    secret
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unimplemented, clippy::unwrap_used)]

    use std::sync::Arc;

    use bytes::BytesMut;
    use control_plane::AuthSecret;
    use fallible_iterator::FallibleIterator;
    use once_cell::sync::Lazy;
    use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
    use postgres_protocol::message::backend::Message as PgMessage;
    use postgres_protocol::message::frontend;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    use super::ComputeUserInfo;
    use super::auth_quirks;
    use super::jwt::JwkCache;
    use crate::admission::AdmissionConfig;
    use crate::admission::runtime::AdmissionRuntime;
    use crate::auth::{ComputeUserInfoMaybeEndpoint, IpPattern};
    use crate::cache::node_info::CachedNodeInfo;
    use crate::config::{AuthenticationConfig, PublicAccessConfig};
    use crate::context::RequestContext;
    use crate::control_plane::messages::{AuthGuardPolicy, EndpointRateLimitConfig};
    use crate::control_plane::{
        self, AccessBlockerFlags, AdmissionPolicies, EndpointAccessControl, RoleAccessControl,
    };
    use crate::proxy::NeonOptions;
    use crate::rate_limiter::EndpointRateLimiter;
    use crate::scram::ServerSecret;
    use crate::scram::threadpool::ThreadPool;
    use crate::stream::{PqStream, Stream};

    #[test]
    fn mock_scram_secret_uses_jdbc_compatible_iterations() {
        let secret = super::jdbc_compatible_mock_scram_secret();
        assert_eq!(secret.iterations, 4096);
        assert!(secret.doomed);
    }

    /// 认证失败预算的运行时：进程配置取默认值（认证失败预算 10/10/100，退避 100–5000ms）。
    fn admission() -> AdmissionRuntime {
        AdmissionRuntime::new(AdmissionConfig::from(&PublicAccessConfig::default()), None)
    }

    /// Tenant-name disambiguation: the endpoint cache key must differ whenever the
    /// startup user differs, because database names are only unique per tenant.
    #[test]
    fn endpoint_cache_key_is_scoped_by_user() {
        let make = |user: &str| ComputeUserInfo {
            endpoint: "db1".into(),
            user: user.into(),
            options: NeonOptions::default(),
        };

        let a = make("tenant_a_user");
        let b = make("tenant_b_user");
        let a_again = make("tenant_a_user");

        assert_ne!(
            a.endpoint_cache_key(),
            b.endpoint_cache_key(),
            "same endpointish from different tenants must not share a cache key"
        );
        assert_eq!(
            a.endpoint_cache_key(),
            a_again.endpoint_cache_key(),
            "same tenant/user must keep a stable cache key"
        );
        assert_eq!(a.endpoint_cache_key(), "db1#tenant_a_user");
    }

    struct Auth {
        ips: Vec<IpPattern>,
        vpc_endpoint_ids: Vec<String>,
        access_blocker_flags: AccessBlockerFlags,
        secret: AuthSecret,
        /// 控制面下发的 `auth_guard` 段；`None` = 不下发（Proxy 退回进程配置）。
        auth_guard: Option<AuthGuardPolicy>,
    }

    impl control_plane::ControlPlaneApi for Auth {
        async fn get_role_access_control(
            &self,
            _ctx: &RequestContext,
            _endpoint: &crate::types::EndpointId,
            _role: &crate::types::RoleName,
        ) -> Result<RoleAccessControl, control_plane::errors::GetAuthInfoError> {
            Ok(RoleAccessControl {
                secret: Some(self.secret.clone()),
            })
        }

        async fn get_endpoint_access_control(
            &self,
            _ctx: &RequestContext,
            _endpoint: &crate::types::EndpointId,
            _role: &crate::types::RoleName,
        ) -> Result<EndpointAccessControl, control_plane::errors::GetAuthInfoError> {
            Ok(EndpointAccessControl {
                allowed_ips: Arc::new(self.ips.clone()),
                allowed_vpce: Arc::new(self.vpc_endpoint_ids.clone()),
                flags: self.access_blocker_flags,
                rate_limits: EndpointRateLimitConfig::default(),
                policies: Arc::new(AdmissionPolicies::from_wire(self.auth_guard)),
                project_id: None,
            })
        }

        async fn get_endpoint_jwks(
            &self,
            _ctx: &RequestContext,
            _endpoint: &crate::types::EndpointId,
        ) -> Result<Vec<super::jwt::AuthRule>, control_plane::errors::GetEndpointJwksError>
        {
            unimplemented!()
        }

        async fn wake_compute(
            &self,
            _ctx: &RequestContext,
            _user_info: &super::ComputeUserInfo,
        ) -> Result<CachedNodeInfo, control_plane::errors::WakeComputeError> {
            unimplemented!()
        }
    }

    static CONFIG: Lazy<AuthenticationConfig> = Lazy::new(|| AuthenticationConfig {
        jwks_cache: JwkCache::default(),
        scram_thread_pool: ThreadPool::new(1),
        scram_protocol_timeout: std::time::Duration::from_secs(5),
        ip_allowlist_check_enabled: true,
        is_vpc_acccess_proxy: false,
        is_auth_broker: false,
        accept_jwts: false,
        console_redirect_confirmation_timeout: std::time::Duration::from_secs(5),
    });

    async fn read_message(r: &mut (impl AsyncRead + Unpin), b: &mut BytesMut) -> PgMessage {
        loop {
            r.read_buf(&mut *b).await.unwrap();
            if let Some(m) = PgMessage::parse(&mut *b).unwrap() {
                break m;
            }
        }
    }

    #[tokio::test]
    async fn auth_quirks_scram() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

        let ctx = RequestContext::test();
        let api = Auth {
            ips: vec![],
            vpc_endpoint_ids: vec![],
            access_blocker_flags: AccessBlockerFlags::default(),
            secret: AuthSecret::Scram(ServerSecret::build("my-secret-password").await.unwrap()),
            auth_guard: None,
        };

        let user_info = ComputeUserInfoMaybeEndpoint {
            user: "conrad".into(),
            endpoint_id: Some("endpoint".into()),
            options: NeonOptions::default(),
        };

        let handle = tokio::spawn(async move {
            let mut scram = ScramSha256::new(b"my-secret-password", ChannelBinding::unsupported());

            let mut read = BytesMut::new();

            // server should offer scram
            match read_message(&mut client, &mut read).await {
                PgMessage::AuthenticationSasl(a) => {
                    let options: Vec<&str> = a.mechanisms().collect().unwrap();
                    assert_eq!(options, ["SCRAM-SHA-256"]);
                }
                _ => panic!("wrong message"),
            }

            // client sends client-first-message
            let mut write = BytesMut::new();
            frontend::sasl_initial_response("SCRAM-SHA-256", scram.message(), &mut write).unwrap();
            client.write_all(&write).await.unwrap();

            // server response with server-first-message
            match read_message(&mut client, &mut read).await {
                PgMessage::AuthenticationSaslContinue(a) => {
                    scram.update(a.data()).await.unwrap();
                }
                _ => panic!("wrong message"),
            }

            // client response with client-final-message
            write.clear();
            frontend::sasl_response(scram.message(), &mut write).unwrap();
            client.write_all(&write).await.unwrap();

            // server response with server-final-message
            match read_message(&mut client, &mut read).await {
                PgMessage::AuthenticationSaslFinal(a) => {
                    scram.finish(a.data()).unwrap();
                }
                _ => panic!("wrong message"),
            }
        });
        let endpoint_rate_limiter = Arc::new(EndpointRateLimiter::new_with_shards(
            EndpointRateLimiter::DEFAULT,
            64,
        ));

        let admission = admission();
        let _creds = auth_quirks(
            &ctx,
            &api,
            user_info,
            &mut stream,
            false,
            &CONFIG,
            endpoint_rate_limiter,
            &admission,
        )
        .await
        .unwrap();

        // flush the final server message
        stream.flush().await.unwrap();

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn auth_quirks_cleartext() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

        let ctx = RequestContext::test();
        let api = Auth {
            ips: vec![],
            vpc_endpoint_ids: vec![],
            access_blocker_flags: AccessBlockerFlags::default(),
            secret: AuthSecret::Scram(ServerSecret::build("my-secret-password").await.unwrap()),
            auth_guard: None,
        };

        let user_info = ComputeUserInfoMaybeEndpoint {
            user: "conrad".into(),
            endpoint_id: Some("endpoint".into()),
            options: NeonOptions::default(),
        };

        let handle = tokio::spawn(async move {
            let mut read = BytesMut::new();
            let mut write = BytesMut::new();

            // server should offer cleartext
            match read_message(&mut client, &mut read).await {
                PgMessage::AuthenticationCleartextPassword => {}
                _ => panic!("wrong message"),
            }

            // client responds with password
            write.clear();
            frontend::password_message(b"my-secret-password", &mut write).unwrap();
            client.write_all(&write).await.unwrap();
        });
        let endpoint_rate_limiter = Arc::new(EndpointRateLimiter::new_with_shards(
            EndpointRateLimiter::DEFAULT,
            64,
        ));

        let admission = admission();
        let _creds = auth_quirks(
            &ctx,
            &api,
            user_info,
            &mut stream,
            true,
            &CONFIG,
            endpoint_rate_limiter,
            &admission,
        )
        .await
        .unwrap();

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn auth_quirks_password_hack() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

        let ctx = RequestContext::test();
        let api = Auth {
            ips: vec![],
            vpc_endpoint_ids: vec![],
            access_blocker_flags: AccessBlockerFlags::default(),
            secret: AuthSecret::Scram(ServerSecret::build("my-secret-password").await.unwrap()),
            auth_guard: None,
        };

        let user_info = ComputeUserInfoMaybeEndpoint {
            user: "conrad".into(),
            endpoint_id: None,
            options: NeonOptions::default(),
        };

        let handle = tokio::spawn(async move {
            let mut read = BytesMut::new();

            // server should offer cleartext
            match read_message(&mut client, &mut read).await {
                PgMessage::AuthenticationCleartextPassword => {}
                _ => panic!("wrong message"),
            }

            // client responds with password
            let mut write = BytesMut::new();
            frontend::password_message(b"endpoint=my-endpoint;my-secret-password", &mut write)
                .unwrap();
            client.write_all(&write).await.unwrap();
        });

        let endpoint_rate_limiter = Arc::new(EndpointRateLimiter::new_with_shards(
            EndpointRateLimiter::DEFAULT,
            64,
        ));

        let admission = admission();
        let creds = auth_quirks(
            &ctx,
            &api,
            user_info,
            &mut stream,
            true,
            &CONFIG,
            endpoint_rate_limiter,
            &admission,
        )
        .await
        .unwrap();

        assert_eq!(creds.info.endpoint, "my-endpoint");

        handle.await.unwrap();
    }

    /// 端点/库确定后、SCRAM 之前：控制面下发的 `auth_guard` 段比进程配置更严时，
    /// 闸门在认证报文之前拒绝，对客文案与口令错误一致。
    #[tokio::test(start_paused = true)]
    async fn auth_quirks_rejects_before_scram_when_policy_budget_exhausted() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

        let ctx = RequestContext::test();
        let api = Auth {
            ips: vec![],
            vpc_endpoint_ids: vec![],
            access_blocker_flags: AccessBlockerFlags::default(),
            secret: AuthSecret::Scram(ServerSecret::build("my-secret-password").await.unwrap()),
            // 单 IP 2 次/分钟：比进程默认（10 次/分钟）更严。
            auth_guard: Some(AuthGuardPolicy {
                per_ip_failures_per_min: 2,
                per_db_user_failures_per_min: 5,
                per_db_failures_per_min: 100,
                backoff_base_ms: 100,
                backoff_max_ms: 200,
                backoff_threshold: 3,
                fail_delay_base_ms: 100,
            }),
        };

        // 同一 IP 先失败 3 次：策略端的单 IP 阈值（2）已被突破，进程阈值（10）还没有。
        let admission = admission();
        let src_ip = ctx.peer_addr().to_string();
        for _ in 0..3 {
            admission.record_auth_failure(&src_ip, "db-42", "conrad");
        }
        assert!(
            admission
                .check_auth_budget_with_policy(&ctx, None, &src_ip, "db-42", "conrad")
                .is_ok(),
            "the process budget is below its threshold, so the rejection must come from the policy segment"
        );

        let user_info = ComputeUserInfoMaybeEndpoint {
            user: "conrad".into(),
            endpoint_id: Some("endpoint".into()),
            options: NeonOptions::default(),
        };
        let endpoint_rate_limiter = Arc::new(EndpointRateLimiter::new_with_shards(
            EndpointRateLimiter::DEFAULT,
            64,
        ));

        let err = match auth_quirks(
            &ctx,
            &api,
            user_info,
            &mut stream,
            false,
            &CONFIG,
            endpoint_rate_limiter,
            &admission,
        )
        .await
        {
            Ok(_) => panic!("policy budget must reject before SCRAM starts"),
            Err(err) => err,
        };

        assert_eq!(
            err.to_string(),
            "password authentication failed for user 'conrad'"
        );
        // SCRAM 未被启动：服务端没有写出任何 Postgres 认证报文（读超时即为「无字节」）。
        let mut buf = [0u8; 64];
        let read =
            tokio::time::timeout(std::time::Duration::from_millis(50), client.read(&mut buf)).await;
        assert!(read.is_err(), "no auth bytes expected before SCRAM");
    }
}
