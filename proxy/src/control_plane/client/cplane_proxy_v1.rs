//! Production console backend.

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use ::http::HeaderName;
use ::http::Method;
use ::http::header::AUTHORIZATION;
use bytes::Bytes;
use futures::TryFutureExt;
use hyper::StatusCode;
use postgres_client::config::SslMode;
use tokio::time::Instant;
use tracing::{Instrument, debug, info, info_span, warn};

use super::super::messages::{
    ControlPlaneErrorMessage, GetEndpointAccessControl, LakebaseKeysRefreshRequest,
    LakebaseKeysRefreshResponse, WakeCompute,
};
use crate::auth::backend::ComputeUserInfo;
use crate::auth::backend::jwt::AuthRule;
use crate::cache::Cached;
use crate::cache::auth_guard_cache::fresh_auth_guard;
use crate::cache::node_info::CachedNodeInfo;
use crate::context::RequestContext;
use crate::control_plane::caches::ApiCaches;
use crate::control_plane::errors::{
    ControlPlaneError, GetAuthInfoError, GetEndpointJwksError, LakebaseKeysRefreshError,
    WakeComputeError,
};
use crate::control_plane::locks::ApiLocks;
use crate::control_plane::messages::{
    ColdStartInfo, Details, EndpointJwksResponse, ErrorInfo, Reason, Status,
};
use crate::control_plane::{
    AccessBlockerFlags, AdmissionPolicies, AuthInfo, AuthSecret, EndpointAccessControl, NodeInfo,
    RoleAccessControl,
};
use crate::metrics::Metrics;
use crate::proxy::retry::CouldRetry;
use crate::rate_limiter::WakeComputeRateLimiter;
use crate::types::{EndpointCacheKey, EndpointId, RoleName};
use crate::{compute, http, scram};

pub(crate) const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// 控制面 `get_endpoint_access_control` 响应 → 运行期访问控制。
///
/// 单独抽成函数是为了让「wire 段 → 运行期生效点」这一跳有单测覆盖：`auth_guard` 段必须真的
/// 来自响应体（缺段才退化成 `from_wire(None)`，判定退回进程配置），`project_id` 必须随访问
/// 控制一起缓存，否则缓存命中时认证失败预算的水位键会丢掉租户维度。
pub(crate) fn endpoint_access_control_from(auth_info: AuthInfo) -> EndpointAccessControl {
    EndpointAccessControl {
        allowed_ips: Arc::new(auth_info.allowed_ips),
        allowed_vpce: Arc::new(auth_info.allowed_vpc_endpoint_ids),
        flags: auth_info.access_blocker_flags,
        rate_limits: auth_info.rate_limits,
        // 响应里没有 `auth_guard` 段时等价于 `from_wire(None)`：判定退回进程配置。
        // 连接配额段（`quota`）同样随响应体带出，缺段时保持未启用。
        policies: Arc::new(
            AdmissionPolicies::from_wire(auth_info.auth_guard)
                .with_conn_quota(auth_info.conn_quota),
        ),
        project_id: auth_info.project_id,
    }
}

/// 控制面响应体 → 运行期 `AuthInfo`（`get_endpoint_access_control` 的反序列化产物入口）。
///
/// 单独抽出来让「wire 段 → 运行期策略」这一跳可单测：`auth_guard` 段与 `project_id` 必须原样
/// 带出，否则控制面收紧的失败预算会静默回退到进程配置、认证失败预算的水位键丢掉租户维度。
pub(crate) fn auth_info_from_wire(
    body: GetEndpointAccessControl,
) -> Result<AuthInfo, GetAuthInfoError> {
    // 先消费策略段：段格式异常时无论 role_secret 是否有效都要留下 WARN。
    let auth_guard = body.auth_guard.into_policy();
    let conn_quota = body.quota.into_policy();
    let secret = if body.role_secret.is_empty() {
        None
    } else {
        let secret = scram::ServerSecret::parse(&body.role_secret)
            .map(AuthSecret::Scram)
            .ok_or(GetAuthInfoError::BadSecret)?;
        Some(secret)
    };
    let allowed_ips = body.allowed_ips.unwrap_or_default();
    Metrics::get()
        .proxy
        .allowed_ips_number
        .observe(allowed_ips.len() as f64);
    let allowed_vpc_endpoint_ids = body.allowed_vpc_endpoint_ids.unwrap_or_default();
    Metrics::get()
        .proxy
        .allowed_vpc_endpoint_ids
        .observe(allowed_vpc_endpoint_ids.len() as f64);
    let block_public_connections = body.block_public_connections.unwrap_or_default();
    let block_vpc_connections = body.block_vpc_connections.unwrap_or_default();
    Ok(AuthInfo {
        secret,
        allowed_ips,
        allowed_vpc_endpoint_ids,
        project_id: body.project_id,
        account_id: body.account_id,
        access_blocker_flags: AccessBlockerFlags {
            public_access_blocked: block_public_connections,
            vpc_access_blocked: block_vpc_connections,
        },
        rate_limits: body.rate_limits,
        auth_guard,
        conn_quota,
    })
}

#[derive(Clone)]
pub struct NeonControlPlaneClient {
    endpoint: http::Endpoint,
    /// Base URL for the LakeBase DEK key-refresh API
    /// (`POST /internal/lakebase-keys/refresh`). The key-refresh routes live
    /// at the jobserver root, not under the proxy-facing `/internal/proxy`
    /// prefix of `endpoint`, hence the separate URL.
    lakebase_keys_endpoint: http::Endpoint,
    pub caches: &'static ApiCaches,
    pub(crate) locks: &'static ApiLocks<EndpointCacheKey>,
    pub(crate) wake_compute_endpoint_rate_limiter: Arc<WakeComputeRateLimiter>,
    // put in a shared ref so we don't copy secrets all over in memory
    jwt: Arc<str>,
}

impl NeonControlPlaneClient {
    /// Construct an API object containing the auth parameters.
    pub fn new(
        endpoint: http::Endpoint,
        lakebase_keys_endpoint: http::Endpoint,
        jwt: Arc<str>,
        caches: &'static ApiCaches,
        locks: &'static ApiLocks<EndpointCacheKey>,
        wake_compute_endpoint_rate_limiter: Arc<WakeComputeRateLimiter>,
    ) -> Self {
        Self {
            endpoint,
            lakebase_keys_endpoint,
            caches,
            locks,
            wake_compute_endpoint_rate_limiter,
            jwt,
        }
    }

    pub(crate) fn url(&self) -> &str {
        self.endpoint.url().as_str()
    }

    async fn get_and_cache_auth_info<T>(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        role: &RoleName,
        cache_key: &EndpointId,
        extract: impl FnOnce(&EndpointAccessControl, &RoleAccessControl) -> T,
    ) -> Result<T, GetAuthInfoError> {
        match self.do_get_auth_req(ctx, endpoint, role).await {
            Ok(mut auth_info) => {
                let secret = auth_info.secret.take();
                let account_id = auth_info.account_id;
                let project_id = auth_info.project_id;
                let control = endpoint_access_control_from(auth_info);
                let role_control = RoleAccessControl { secret };
                let res = extract(&control, &role_control);

                self.caches.project_info.insert_endpoint_access(
                    account_id,
                    project_id,
                    cache_key.into(),
                    role.into(),
                    control,
                    role_control,
                );

                if let Some(project_id) = project_id {
                    ctx.set_project_id(project_id);
                }

                Ok(res)
            }
            Err(err) => match err {
                GetAuthInfoError::ApiError(ControlPlaneError::Message(ref msg)) => {
                    // BUG2026111910939: an auth 5xx must not be cached either, otherwise a single
                    // control-plane hiccup denies every connection for the whole TTL.
                    if msg.http_status_code.is_server_error() {
                        return Err(err);
                    }
                    let retry_info = msg.status.as_ref().and_then(|s| s.details.retry_info);

                    // If we can retry this error, do not cache it,
                    // unless we were given a retry delay.
                    if msg.could_retry() && retry_info.is_none() {
                        return Err(err);
                    }

                    self.caches.project_info.insert_endpoint_access_err(
                        cache_key.into(),
                        role.into(),
                        msg.clone(),
                    );

                    Err(err)
                }
                err => Err(err),
            },
        }
    }

    async fn do_get_auth_req(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        role: &RoleName,
    ) -> Result<AuthInfo, GetAuthInfoError> {
        async {
            let response = {
                let request = self
                    .endpoint
                    .get_path("get_endpoint_access_control")
                    .header(X_REQUEST_ID, ctx.session_id().to_string())
                    .header(AUTHORIZATION, format!("Bearer {}", &self.jwt))
                    .query(&[("session_id", ctx.session_id())])
                    .query(&[
                        ("application_name", ctx.console_application_name().as_str()),
                        ("endpointish", endpoint.as_str()),
                        ("role", role.as_str()),
                    ])
                    .build()?;

                debug!(url = request.url().as_str(), "sending http request");
                let start = Instant::now();
                let _pause = ctx.latency_timer_pause_at(start, crate::metrics::Waiting::Cplane);
                let response = self.endpoint.execute(request).await?;

                info!(duration = ?start.elapsed(), "received http response");

                response
            };

            let body = match parse_body::<GetEndpointAccessControl>(
                response.status(),
                response.bytes().await?,
            ) {
                Ok(body) => body,
                // Error 404 is special: it's ok not to have a secret.
                // TODO(anna): retry
                Err(e) => {
                    // 401/403: the control plane explicitly refused this role (CP-04
                    // single-role allowlist). Previously it was handled as a generic
                    // control-plane error and the 404 fallback turned it into
                    // "endpoint cannot be found", so users could not tell a wrong endpoint
                    // name from a disallowed role (incident 2026-11-19).
                    if is_role_rejected(&e) {
                        return Err(GetAuthInfoError::RoleNotAllowed(role.clone()));
                    }
                    return if e.get_reason().is_not_found() {
                        // TODO: refactor this because it's weird
                        // this is a failure to authenticate but we return Ok.
                        Ok(AuthInfo::default())
                    } else {
                        Err(e.into())
                    };
                }
            };

            auth_info_from_wire(body)
        }
        .inspect_err(|e| tracing::debug!(error = ?e))
        .instrument(info_span!("do_get_auth_info"))
        .await
    }

    async fn do_get_endpoint_jwks(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
    ) -> Result<Vec<AuthRule>, GetEndpointJwksError> {
        let request_id = ctx.session_id().to_string();
        async {
            let request = self
                .endpoint
                .get_with_url(|url| {
                    url.path_segments_mut()
                        .push("endpoints")
                        .push(endpoint.as_str())
                        .push("jwks");
                })
                .header(X_REQUEST_ID, &request_id)
                .header(AUTHORIZATION, format!("Bearer {}", &self.jwt))
                .query(&[("session_id", ctx.session_id())])
                .build()
                .map_err(GetEndpointJwksError::RequestBuild)?;

            debug!(url = request.url().as_str(), "sending http request");
            let start = Instant::now();
            let pause = ctx.latency_timer_pause(crate::metrics::Waiting::Cplane);
            let response = self
                .endpoint
                .execute(request)
                .await
                .map_err(GetEndpointJwksError::RequestExecute)?;
            drop(pause);
            info!(duration = ?start.elapsed(), "received http response");

            let body = parse_body::<EndpointJwksResponse>(
                response.status(),
                response.bytes().await.map_err(ControlPlaneError::from)?,
            )?;

            let rules = body
                .jwks
                .into_iter()
                .map(|jwks| AuthRule {
                    id: jwks.id,
                    jwks_url: jwks.jwks_url,
                    audience: jwks.jwt_audience,
                    role_names: jwks.role_names,
                })
                .collect();

            Ok(rules)
        }
        .inspect_err(|e| tracing::debug!(error = ?e))
        .instrument(info_span!("do_get_endpoint_jwks"))
        .await
    }

    async fn do_wake_compute(
        &self,
        ctx: &RequestContext,
        user_info: &ComputeUserInfo,
    ) -> Result<NodeInfo, WakeComputeError> {
        let request_id = ctx.session_id().to_string();
        let application_name = ctx.console_application_name();
        async {
            let mut request_builder = self
                .endpoint
                .get_path("wake_compute")
                .header("X-Request-ID", &request_id)
                .header("Authorization", format!("Bearer {}", &self.jwt))
                .query(&wake_compute_query_pairs(
                    &request_id,
                    application_name.as_str(),
                    user_info,
                ));

            let options = user_info.options.to_deep_object();
            if !options.is_empty() {
                request_builder = request_builder.query(&options);
            }

            let request = request_builder.build()?;

            debug!(url = request.url().as_str(), "sending http request");
            let start = Instant::now();
            let pause = ctx.latency_timer_pause(crate::metrics::Waiting::Cplane);
            let response = self.endpoint.execute(request).await?;
            drop(pause);
            info!(duration = ?start.elapsed(), "received http response");
            let body = parse_body::<WakeCompute>(response.status(), response.bytes().await?)?;

            let Some((host, port)) = parse_host_port(&body.address) else {
                return Err(WakeComputeError::BadComputeAddress(body.address));
            };

            let host_addr = IpAddr::from_str(host).ok();

            let ssl_mode = match &body.server_name {
                Some(_) => SslMode::Require,
                None => SslMode::Disable,
            };
            let host = match body.server_name {
                Some(host) => host.into(),
                None => host.into(),
            };

            let node = NodeInfo {
                conn_info: compute::ConnectInfo {
                    host_addr,
                    host,
                    port,
                    ssl_mode,
                },
                aux: body.aux,
            };

            Ok(node)
        }
        .inspect_err(|e| tracing::debug!(error = ?e))
        .instrument(info_span!("do_wake_compute"))
        .await
    }

    pub(crate) async fn refresh_lakebase_keys(
        &self,
        db_id: String,
        tenant_id: Option<String>,
        reason: &'static str,
        session_id: impl std::fmt::Display,
    ) -> Result<LakebaseKeysRefreshResponse, LakebaseKeysRefreshError> {
        let request_id = session_id.to_string();
        async {
            let request = self
                .lakebase_keys_endpoint
                .request_with_url(Method::POST, |url| {
                    url.path_segments_mut()
                        .push("internal")
                        .push("lakebase-keys")
                        .push("refresh");
                })
                .header(X_REQUEST_ID, &request_id)
                .header(AUTHORIZATION, format!("Bearer {}", &self.jwt))
                .json(&LakebaseKeysRefreshRequest {
                    db_id,
                    tenant_id,
                    trigger: "proxy",
                    reason: Some(reason),
                })
                .build()
                .map_err(LakebaseKeysRefreshError::RequestBuild)?;

            debug!(
                url = request.url().as_str(),
                "sending lakebase keys refresh"
            );
            let start = Instant::now();
            let response = self
                .lakebase_keys_endpoint
                .execute(request)
                .await
                .map_err(LakebaseKeysRefreshError::RequestExecute)?;
            info!(duration = ?start.elapsed(), "received lakebase keys refresh response");

            let status = response.status();
            let body = response.bytes().await.map_err(ControlPlaneError::from)?;
            parse_body::<LakebaseKeysRefreshResponse>(status, body)
                .map_err(LakebaseKeysRefreshError::ControlPlane)
        }
        .inspect_err(|e| debug!(error = ?e, "lakebase keys refresh failed"))
        .instrument(info_span!("refresh_lakebase_keys"))
        .await
    }
}

/// Query parameters for the control-plane `wake_compute` endpoint.
///
/// `db_user` is the value of the PostgreSQL **startup packet** `user` parameter
/// (i.e. the database user name the client asked to log in as) - it is NOT an
/// authorization role of the proxy control plane. It is required for cross-tenant
/// disambiguation: LakeBase database names are only unique per tenant, so
/// `endpointish` alone is ambiguous. The control plane resolves the actual database
/// with (`endpointish`, `db_user`) and answers 409 when the name is still ambiguous
/// (that policy lives in the control plane; the proxy only forwards the identity).
///
/// reqwest percent-encodes the values, so callers pass raw strings here.
fn wake_compute_query_pairs<'a>(
    session_id: &'a str,
    application_name: &'a str,
    user_info: &'a ComputeUserInfo,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("session_id", session_id),
        ("application_name", application_name),
        ("endpointish", user_info.endpoint.as_str()),
        // Startup-packet `user` (database user), not an auth role. See fn docs.
        ("db_user", user_info.user.as_str()),
    ]
}

impl super::ControlPlaneApi for NeonControlPlaneClient {
    #[tracing::instrument(skip_all)]
    async fn get_role_access_control(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        role: &RoleName,
    ) -> Result<RoleAccessControl, GetAuthInfoError> {
        let key = endpoint.normalize();

        if let Some(role_control) = self.caches.project_info.get_role_secret(&key, role) {
            return match role_control {
                Err(msg) => {
                    info!(key = &*key, "found cached get_role_access_control error");

                    Err(GetAuthInfoError::ApiError(ControlPlaneError::Message(msg)))
                }
                Ok(role_control) => {
                    debug!(key = &*key, "found cached role access control");
                    Ok(role_control)
                }
            };
        }

        self.get_and_cache_auth_info(ctx, endpoint, role, &key, |_, role_control| {
            role_control.clone()
        })
        .await
    }

    #[tracing::instrument(skip_all)]
    async fn get_endpoint_access_control(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        role: &RoleName,
    ) -> Result<EndpointAccessControl, GetAuthInfoError> {
        let key = endpoint.normalize();

        // `ep_controls` is keyed by (endpoint, role): the same endpointish may be
        // used by different tenants, so the cache lookup must be role-scoped too.
        let control = if let Some(control) =
            self.caches.project_info.get_endpoint_access(&key, role)
        {
            match control {
                Err(msg) => {
                    info!(
                        key = &*key,
                        "found cached get_endpoint_access_control error"
                    );

                    return Err(GetAuthInfoError::ApiError(ControlPlaneError::Message(msg)));
                }
                Ok(control) => {
                    debug!(key = &*key, "found cached endpoint access control");
                    // C4：`auth_guard` 段走独立短 TTL 快照（到期只重取该段，失败回落
                    // 端点缓存里的段）；端点其余字段保持端点缓存的 4m。快照关闭时原样返回。
                    match self.caches.project_info.auth_guard_snapshot() {
                        Some(snapshot) => {
                            fresh_auth_guard(
                                snapshot,
                                ((&key).into(), role.into()),
                                control,
                                || self.do_get_auth_req(ctx, endpoint, role),
                            )
                            .await
                        }
                        None => control,
                    }
                }
            }
        } else {
            self.get_and_cache_auth_info(ctx, endpoint, role, &key, |control, _| control.clone())
                .await?
        };

        // 命中缓存时也要把租户带回请求上下文：认证失败预算的第二判定与失败记账都按租户维度
        // 组织水位键，不能因为走了缓存就退化成 `-` 维度。
        if let Some(project_id) = control.project_id {
            ctx.set_project_id(project_id);
        }
        Ok(control)
    }

    #[tracing::instrument(skip_all)]
    async fn get_endpoint_jwks(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
    ) -> Result<Vec<AuthRule>, GetEndpointJwksError> {
        self.do_get_endpoint_jwks(ctx, endpoint).await
    }

    #[tracing::instrument(skip_all)]
    async fn wake_compute(
        &self,
        ctx: &RequestContext,
        user_info: &ComputeUserInfo,
    ) -> Result<CachedNodeInfo, WakeComputeError> {
        let key = user_info.endpoint_cache_key();

        macro_rules! check_cache {
            () => {
                if let Some(info) = self.caches.node_info.get_entry(&key) {
                    return match info {
                        Err(msg) => {
                            info!(key = &*key, "found cached wake_compute error");

                            Err(WakeComputeError::ControlPlane(ControlPlaneError::Message(
                                msg,
                            )))
                        }
                        Ok(info) => {
                            debug!(key = &*key, "found cached compute node info");
                            ctx.set_project(info.aux.clone());
                            Ok(info)
                        }
                    };
                }
            };
        }

        // Every time we do a wakeup http request, the compute node will stay up
        // for some time (highly depends on the console's scale-to-zero policy);
        // The connection info remains the same during that period of time,
        // which means that we might cache it to reduce the load and latency.
        check_cache!();

        let permit = self.locks.get_permit(&key).await?;

        // after getting back a permit - it's possible the cache was filled
        // double check
        if permit.should_check_cache() {
            // TODO: if there is something in the cache, mark the permit as success.
            check_cache!();
        }

        // check rate limit
        if !self
            .wake_compute_endpoint_rate_limiter
            .check(user_info.endpoint.normalize_intern(), 1)
        {
            return Err(WakeComputeError::TooManyConnections);
        }

        let node = permit.release_result(self.do_wake_compute(ctx, user_info).await);
        match node {
            Ok(node) => {
                ctx.set_project(node.aux.clone());
                debug!(key = &*key, "created a cache entry for woken compute node");

                let mut stored_node = node.clone();
                // store the cached node as 'warm_cached'
                stored_node.aux.cold_start_info = ColdStartInfo::WarmCached;
                self.caches.node_info.insert(key.clone(), Ok(stored_node));

                Ok(Cached {
                    token: Some((&self.caches.node_info, key)),
                    value: node,
                })
            }
            Err(err) => match err {
                WakeComputeError::ControlPlane(ControlPlaneError::Message(ref msg)) => {
                    // BUG2026111910939: never cache a 5xx (invariant independent of could_retry).
                    // With an unparsable body status was None => could_retry()=false => the 500
                    // was cached for the error TTL (30s) under the same key as the successful
                    // address, so a ready compute kept failing (beta: 155/200 connections).
                    if msg.http_status_code.is_server_error() {
                        debug!(
                            key = &*key,
                            status = %msg.http_status_code,
                            "not caching a server-side wake_compute failure"
                        );
                        return Err(err);
                    }
                    let retry_info = msg.status.as_ref().and_then(|s| s.details.retry_info);

                    // If we can retry this error, do not cache it,
                    // unless we were given a retry delay.
                    if msg.could_retry() && retry_info.is_none() {
                        return Err(err);
                    }

                    debug!(
                        key = &*key,
                        "created a cache entry for the wake compute error"
                    );

                    self.caches.node_info.insert(key, Err(msg.clone()));

                    Err(err)
                }
                err => Err(err),
            },
        }
    }
}

/// Whether the control plane **explicitly refused** this role (HTTP 401/403).
///
/// Only the status code can be used: the Wushan body
/// (`{error_code,error_msg,solution_msg}`) has no Neon `error` field, so `parse_body`
/// degrades to "reason unclear (malformed error message)" with an empty `status`, which
/// means reasons such as `Reason::RoleProtected` are not available here.
fn is_role_rejected(err: &ControlPlaneError) -> bool {
    matches!(
        err,
        ControlPlaneError::Message(msg)
            if matches!(
                msg.http_status_code,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            )
    )
}

/// Parse http response body, taking status code into account.
fn parse_body<T: for<'a> serde::Deserialize<'a>>(
    status: StatusCode,
    body: Bytes,
) -> Result<T, ControlPlaneError> {
    if status.is_success() {
        // We shouldn't log raw body because it may contain secrets.
        info!("request succeeded, processing the body");
        return Ok(serde_json::from_slice(&body).map_err(std::io::Error::other)?);
    }

    // Log plaintext to be able to detect, whether there are some cases not covered by the error struct.
    info!("response_error plaintext: {:?}", body);

    // Don't throw an error here because it's not as important
    // as the fact that the request itself has failed.
    let mut body = serde_json::from_slice(&body).unwrap_or_else(|e| {
        warn!("failed to parse error body: {e}");
        Box::new(ControlPlaneErrorMessage {
            error: "reason unclear (malformed error message)".into(),
            http_status_code: status,
            status: fallback_status_for(status),
        })
    });
    body.http_status_code = status;

    warn!("console responded with an error ({status}): {body:?}");
    Err(ControlPlaneError::Message(body))
}

/// Classify an unparsable error body by HTTP status (BUG2026111910939).
///
/// The jobserver answers with its own body (`{error_code,error_msg,solution_msg}`), which does not
/// deserialize into Neon's `{error,status:{...}}`. That used to leave `status: None`, so
/// `could_retry()` returned false even for 5xx/503 and the error was written to the 30s cache -
/// turning a millisecond-scale wake collision into a sticky outage.
///
/// Rules (review A-7 narrowed the retryable set):
/// * 502 / 503 / 504 / 429 - the control plane is momentarily unavailable: classify as
///   `ConcurrencyLimitReached` (control plane busy, retryable). No `retry_info` on purpose: the
///   proxy's own backoff decides the pace, and `could_retry() && retry_info.is_none()` keeps the
///   entry out of the cache.
/// * a bare 500 - deliberately NOT retryable: it also covers real failures (for example the
///   jobserver's wake-compute timeout `02000006`), which must not be amplified into retries.
///   "never cache a 5xx" stays guaranteed separately by the `is_server_error()` guard.
/// * any other 4xx - keep `None` so 404/401/400 never become a retry storm.
fn fallback_status_for(status: StatusCode) -> Option<Status> {
    let retryable = matches!(
        status,
        StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
    );
    if !retryable {
        return None;
    }
    Some(Status {
        code: format!("HTTP_{}", status.as_u16()).into_boxed_str(),
        message: status
            .canonical_reason()
            .unwrap_or("control plane temporarily unavailable")
            .into(),
        details: Details {
            error_info: Some(ErrorInfo {
                reason: Reason::ConcurrencyLimitReached,
            }),
            retry_info: None,
            user_facing_message: None,
        },
    })
}

fn parse_host_port(input: &str) -> Option<(&str, u16)> {
    let (host, port) = input.rsplit_once(':')?;
    let ipv6_brackets: &[_] = &['[', ']'];
    Some((host.trim_matches(ipv6_brackets), port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CacheOptions, ConcurrencyLockOptions, ProjectInfoCacheOptions};
    use crate::control_plane::ControlPlaneApi;
    use crate::proxy::NeonOptions;
    use crate::rate_limiter::RateBucketInfo;

    fn malformed_error_with_status(status: StatusCode) -> ControlPlaneError {
        ControlPlaneError::Message(Box::new(ControlPlaneErrorMessage {
            error: "reason unclear (malformed error message)".into(),
            http_status_code: status,
            status: None,
        }))
    }

    /// 控制面 `auth_guard` 段从 wire 到运行期策略的整跳：反序列化 → `AuthInfo` → `AdmissionPolicies`。
    ///
    /// 丢掉任一环（响应里的段不再带进 `AuthInfo`，或 `from_wire` 不落策略），端点上收紧的失败
    /// 预算就会静默回退进程配置，本用例即失败。
    #[test]
    fn auth_guard_segment_reaches_runtime_policies() {
        let body: GetEndpointAccessControl = serde_json::from_str(
            r#"{
                "role_secret": "",
                "project_id": "db-42",
                "allowed_ips": ["10.0.0.0/8"],
                "auth_guard": {
                    "per_ip_failures_per_min": 3,
                    "per_db_user_failures_per_min": 7,
                    "per_db_failures_per_min": 111,
                    "backoff_base_ms": 50,
                    "backoff_max_ms": 900,
                    "backoff_threshold": 5,
                    "fail_delay_base_ms": 250
                }
            }"#,
        )
        .expect("wire body must deserialize");

        let info = auth_info_from_wire(body).expect("wire body must map to AuthInfo");
        assert_eq!(
            info.project_id.as_deref(),
            Some("db-42"),
            "project_id must be carried with the access control result (the failure budget keys are tenant-scoped)"
        );

        let policies = crate::control_plane::AdmissionPolicies::from_wire(info.auth_guard);
        let policy = policies
            .auth_guard
            .expect("the auth_guard segment must reach the runtime policy");
        assert_eq!(policy.per_ip_failures_per_min, 3);
        assert_eq!(policy.per_db_user_failures_per_min, 7);
        assert_eq!(policy.per_db_failures_per_min, 111);
        assert_eq!(policy.backoff_base_ms, 50);
        assert_eq!(policy.backoff_max_ms, 900);
        assert_eq!(policy.backoff_threshold, 5);
        assert_eq!(policy.fail_delay_base_ms, 250);
    }

    /// 控制面 `quota` 段从 wire 到运行期策略的整跳：反序列化 → `AuthInfo` → `AdmissionPolicies`。
    #[test]
    fn quota_segment_reaches_the_runtime_policy() {
        let body = parse_body::<GetEndpointAccessControl>(
            StatusCode::OK,
            Bytes::from_static(
                br#"{"role_secret":"", "project_id":"db-42","allowed_ips":[],
                    "quota":{"active_limit":400,"connection_rate":40,"connection_burst":80,
                             "max_queued":40,"queue_timeout_ms":3000,"wake_rate":200,
                             "wake_burst":400,"flavor":"2cu"}}"#,
            ),
        )
        .expect("wire body must deserialize");

        let info = auth_info_from_wire(body).expect("wire body must map to AuthInfo");
        let control = endpoint_access_control_from(info);
        let quota = control
            .policies
            .conn_quota
            .clone()
            .expect("the quota segment must reach the runtime policy");
        assert_eq!(quota.active_limit, 400);
        assert_eq!(quota.connection_rate, 40);
        assert_eq!(quota.connection_burst, 80);
        assert_eq!(quota.max_queued, 40);
        assert_eq!(quota.queue_timeout_ms, 3_000);
        assert_eq!(quota.wake_rate, 200);
        assert_eq!(quota.wake_burst, 400);
        assert_eq!(quota.flavor, "2cu");
    }

    #[tracing_test::traced_test]
    #[test]
    fn malformed_policy_segments_are_logged_before_bad_secret_is_rejected() {
        let body: GetEndpointAccessControl = serde_json::from_str(
            r#"{"role_secret":"not-a-valid-scram-secret","allowed_ips":[],
                "auth_guard":{"per_ip_failures_per_min":"2"},
                "quota":{"enabled":"true"}}"#,
        )
        .expect("wire body must deserialize");
        let err = match auth_info_from_wire(body) {
            Ok(_) => panic!("bad role secret must still fail"),
            Err(err) => err,
        };
        assert!(matches!(err, GetAuthInfoError::BadSecret));
        assert!(logs_contain("auth_guard segment is malformed"));
        assert!(logs_contain("quota segment is malformed"));
    }

    /// BUG2026111910939: an unparsable 5xx/429 body must be classified as retryable, otherwise the
    /// proxy caches it and keeps failing long after the control plane recovered.
    #[test]
    fn unparsable_server_errors_are_retryable() {
        let body =
            Bytes::from_static(br#"{"error_code":"common.00000500","error_msg":"internal error"}"#);
        for status in [
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let err = match parse_body::<WakeCompute>(status, body.clone()) {
                Ok(_) => panic!("expected an error for {status}"),
                Err(err) => err,
            };
            let ControlPlaneError::Message(msg) = err else {
                panic!("expected a control-plane message for {status}")
            };
            assert!(msg.could_retry(), "must be retryable: {status}");
            assert_eq!(msg.http_status_code, status);
        }
    }

    /// BUG2026111910939: 4xx and a bare 500 stay non-retryable (no retry storm, no amplification).
    #[test]
    fn unparsable_client_errors_stay_non_retryable() {
        let body = Bytes::from_static(br#"{"error_code":"AIDataLake.02001005"}"#);
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::NOT_FOUND,
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_REQUEST,
        ] {
            let err = match parse_body::<WakeCompute>(status, body.clone()) {
                Ok(_) => panic!("expected an error for {status}"),
                Err(err) => err,
            };
            let ControlPlaneError::Message(msg) = err else {
                panic!("expected a control-plane message for {status}")
            };
            assert!(!msg.could_retry(), "must not be retryable: {status}");
        }
    }

    /// CP-04: 401/403 must be recognized as "role not allowed" and must not fall into the
    /// generic 404 message.
    #[test]
    fn cplane_401_403_recognized_as_role_rejection() {
        assert!(is_role_rejected(&malformed_error_with_status(
            StatusCode::FORBIDDEN
        )));
        assert!(is_role_rejected(&malformed_error_with_status(
            StatusCode::UNAUTHORIZED
        )));
        assert!(!is_role_rejected(&malformed_error_with_status(
            StatusCode::NOT_FOUND
        )));
        assert!(!is_role_rejected(&ControlPlaneError::Transport(
            std::io::Error::other("boom")
        )));
    }

    #[test]
    fn lakebase_keys_refresh_request_url_and_method() {
        let endpoint = http::Endpoint::new(
            "https://cplane.example.com".parse().expect("parse url"),
            http::new_client(),
        );
        let request = endpoint
            .request_with_url(Method::POST, |url| {
                url.path_segments_mut()
                    .push("internal")
                    .push("lakebase-keys")
                    .push("refresh");
            })
            .header(X_REQUEST_ID, "session-1")
            .header(AUTHORIZATION, "Bearer token")
            .json(&LakebaseKeysRefreshRequest {
                db_id: "db_1".into(),
                tenant_id: Some("tenant_1".into()),
                trigger: "proxy",
                reason: Some("direct connection"),
            })
            .build()
            .expect("build request");

        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.url().path(), "/internal/lakebase-keys/refresh");
        // Full URL: built on the jobserver-root endpoint, not under the
        // proxy-facing `/internal/proxy` prefix.
        assert_eq!(
            request.url().as_str(),
            "https://cplane.example.com/internal/lakebase-keys/refresh"
        );

        // Request headers: request id + bearer auth (the existing internal
        // control-plane channel).
        assert_eq!(
            request
                .headers()
                .get(X_REQUEST_ID)
                .and_then(|v| v.to_str().ok()),
            Some("session-1")
        );
        assert_eq!(
            request
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer token")
        );

        // The request body serializes to the expected contract JSON.
        let body: serde_json::Value = serde_json::from_slice(
            request
                .body()
                .and_then(|b| b.as_bytes())
                .expect("body bytes"),
        )
        .expect("parse body json");
        assert_eq!(body["db_id"], "db_1");
        assert_eq!(body["tenant_id"], "tenant_1");
        assert_eq!(body["trigger"], "proxy");
        assert_eq!(body["reason"], "direct connection");
    }

    #[test]
    fn wake_compute_query_carries_db_user_for_tenant_disambiguation() {
        let user_info = ComputeUserInfo {
            endpoint: "db1".into(),
            user: "tenant_a_user".into(),
            options: NeonOptions::default(),
        };
        let pairs = wake_compute_query_pairs("session-1", "console-app", &user_info);
        assert!(pairs.contains(&("session_id", "session-1")));
        assert!(pairs.contains(&("application_name", "console-app")));
        assert!(pairs.contains(&("endpointish", "db1")));
        // The new, security-relevant parameter (startup-packet `user`).
        assert!(pairs.contains(&("db_user", "tenant_a_user")));
        // No legacy `role` key: it would be confused with an auth role.
        assert!(!pairs.iter().any(|(k, _)| *k == "role"));
        assert_eq!(pairs.len(), 4);

        // Same endpointish from another tenant: same ambiguous name, other role.
        let other = ComputeUserInfo {
            endpoint: "db1".into(),
            user: "tenant_b_user".into(),
            options: NeonOptions::default(),
        };
        let other_pairs = wake_compute_query_pairs("session-2", "console-app", &other);
        assert!(other_pairs.contains(&("endpointish", "db1")));
        assert!(other_pairs.contains(&("db_user", "tenant_b_user")));
    }

    #[test]
    fn test_parse_host_port_v4() {
        let (host, port) = parse_host_port("127.0.0.1:5432").expect("failed to parse");
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 5432);
    }

    #[test]
    fn test_parse_host_port_v6() {
        let (host, port) = parse_host_port("[2001:db8::1]:5432").expect("failed to parse");
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 5432);
    }

    #[test]
    fn test_parse_host_port_url() {
        let (host, port) = parse_host_port("compute-foo-bar-1234.default.svc.cluster.local:5432")
            .expect("failed to parse");
        assert_eq!(host, "compute-foo-bar-1234.default.svc.cluster.local");
        assert_eq!(port, 5432);
    }

    /// Resolve the parsed node info of a `wake_compute` response body.
    const WAKE_COMPUTE_OK_BODY: &str = r#"{"address":"127.0.0.1:5432","server_name":"compute.example.com","aux":{"endpoint_id":"ep-1","project_id":"proj-1","branch_id":"br-1","compute_id":"compute-1"}}"#;

    /// Minimal control-plane error body: enough for `parse_body` to keep the
    /// real HTTP status and decide about retryability.
    const CONTROL_PLANE_ERROR_BODY: &str =
        r#"{"error_code":"common.00000500","error_msg":"internal error"}"#;

    /// Hermetic loopback HTTP server for the control-plane client.
    ///
    /// Accepts up to `expected_requests` connections on `127.0.0.1`, records the
    /// raw request bytes and answers each of them with the same canned
    /// status/body. This covers the request building and the response/error
    /// mapping of the client without any external network or TLS fixture.
    struct LoopbackCplane {
        addr: std::net::SocketAddr,
        expected_requests: usize,
        requests: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl LoopbackCplane {
        fn start(status: u16, body: &'static str, expected_requests: usize) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().expect("loopback address");
            listener.set_nonblocking(true).expect("non-blocking accept");
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorded = std::sync::Arc::clone(&requests);
            let reason = StatusCode::from_u16(status)
                .expect("valid status code")
                .canonical_reason()
                .unwrap_or("Status");
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\n\
                 content-type: application/json\r\n\
                 content-length: {}\r\n\
                 connection: close\r\n\r\n\
                 {body}",
                body.len()
            );
            let handle = std::thread::spawn(move || {
                use std::io::Write;

                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                for _ in 0..expected_requests {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                if std::time::Instant::now() > deadline {
                                    return;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            Err(_) => return,
                        }
                    };
                    let _blocking = stream.set_nonblocking(false);
                    let _timeout =
                        stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));

                    let request = read_http_request(&mut stream);
                    recorded.lock().expect("record request").push(request);
                    let _written = stream.write_all(response.as_bytes());
                    let _flushed = stream.flush();
                }
            });
            Self {
                addr,
                expected_requests,
                requests,
                handle: Some(handle),
            }
        }

        /// Base URL used for the proxy-facing control-plane API.
        fn proxy_url(&self) -> String {
            format!("http://{}/internal/proxy", self.addr)
        }

        /// Base URL used for the jobserver-root lakebase keys API.
        fn root_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        /// Wait until every expected request was served and return the recorded
        /// raw requests.
        fn finish(mut self) -> Vec<Vec<u8>> {
            if let Some(handle) = self.handle.take() {
                handle.join().expect("loopback server thread");
            }
            let requests = std::sync::Arc::try_unwrap(self.requests)
                .expect("no other request refs")
                .into_inner()
                .expect("recorded requests");
            assert_eq!(requests.len(), self.expected_requests);
            requests
        }
    }

    /// Read one complete HTTP/1.1 request (head + `Content-Length` body).
    fn read_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
        use std::io::Read;

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(head_len) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..head_len]).to_ascii_lowercase();
                let content_length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if raw.len() >= head_len + 4 + content_length {
                    return raw;
                }
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return raw,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// Split a raw request into its lower-cased head and its body.
    fn split_request(raw: &[u8]) -> (String, String) {
        let text = std::str::from_utf8(raw).expect("utf8 request");
        let (head, body) = text.split_once("\r\n\r\n").expect("request head");
        (head.to_ascii_lowercase(), body.to_owned())
    }

    /// Request line (`METHOD PATH?QUERY HTTP/1.1`) of a recorded request.
    fn request_line(head: &str) -> &str {
        head.lines().next().expect("request line")
    }

    /// Build a control-plane client aimed at the loopback fixture.
    ///
    /// The caches/locks are leaked because the production type keeps them as
    /// `&'static` references. The client is built without proxy detection so
    /// that `http_proxy`/`no_proxy` in the environment cannot interfere.
    fn loopback_client(server: &LoopbackCplane) -> NeonControlPlaneClient {
        let proxy_endpoint = http::Endpoint::new(
            server.proxy_url().parse().expect("parse proxy url"),
            loopback_http_client(),
        );
        let lakebase_keys_endpoint = http::Endpoint::new(
            server.root_url().parse().expect("parse root url"),
            loopback_http_client(),
        );
        let caches: &'static ApiCaches = Box::leak(Box::new(ApiCaches::new(
            CacheOptions::CACHE_DEFAULT_OPTIONS
                .parse()
                .expect("wake_compute cache options"),
            ProjectInfoCacheOptions::CACHE_DEFAULT_OPTIONS
                .parse()
                .expect("project_info cache options"),
        )));
        let lock_options: ConcurrencyLockOptions =
            ConcurrencyLockOptions::DEFAULT_OPTIONS_WAKE_COMPUTE_LOCK
                .parse()
                .expect("wake_compute lock options");
        let locks: &'static ApiLocks<EndpointCacheKey> = Box::leak(Box::new(ApiLocks::new(
            "wake_compute_lock",
            lock_options.limiter,
            lock_options.shards,
            lock_options.timeout,
            lock_options.epoch,
            &Metrics::get().wake_compute_lock,
        )));
        NeonControlPlaneClient::new(
            proxy_endpoint,
            lakebase_keys_endpoint,
            Arc::from("test-jwt"),
            caches,
            locks,
            Arc::new(WakeComputeRateLimiter::new(Vec::<RateBucketInfo>::new())),
        )
    }

    fn loopback_http_client() -> reqwest::Client {
        reqwest::ClientBuilder::new()
            .no_proxy()
            .build()
            .expect("build loopback http client")
    }

    /// A successful `/get_endpoint_access_control` response is parsed into the
    /// access control structs and cached for the endpoint/role pair.
    #[tokio::test]
    async fn endpoint_access_control_success_is_cached_and_parsed() {
        let server = LoopbackCplane::start(200, r#"{"role_secret":""}"#, 1);
        let api = loopback_client(&server);
        let ctx = RequestContext::test();
        let endpoint = EndpointId::from("ep-ok");
        let role = RoleName::from("user-ok");

        let control = api
            .get_endpoint_access_control(&ctx, &endpoint, &role)
            .await
            .expect("access control");

        // An empty `role_secret` means "no secret", not a broken secret.
        assert!(control.allowed_ips.is_empty());
        assert!(control.allowed_vpce.is_empty());
        assert!(!control.flags.public_access_blocked);
        assert!(!control.flags.vpc_access_blocked);

        // The successful answer is cached, so the cache is consulted for the
        // same (endpoint, role) without any further request.
        let cached = api
            .caches
            .project_info
            .get_endpoint_access(&endpoint, &role)
            .expect("cached endpoint access");
        let cached = cached.expect("cached endpoint access is ok");
        assert_eq!(cached.allowed_ips.len(), control.allowed_ips.len());

        let requests = server.finish();
        let (head, _body) = split_request(&requests[0]);
        let line = request_line(&head);
        assert!(
            line.starts_with("get /internal/proxy/get_endpoint_access_control?"),
            "{line}"
        );
        assert!(line.contains("endpointish=ep-ok"), "{line}");
        assert!(line.contains("role=user-ok"), "{line}");
        assert!(line.contains("application_name="), "{line}");
        assert!(
            head.contains(&format!("x-request-id: {}", ctx.session_id())),
            "{head}"
        );
        assert!(head.contains("authorization: bearer test-jwt"), "{head}");
    }

    /// A 401 from the control plane means "this role is not allowed on this
    /// endpoint" and must not be reported as a generic control-plane error.
    #[tokio::test]
    async fn endpoint_access_control_maps_401_to_role_not_allowed() {
        let server = LoopbackCplane::start(401, CONTROL_PLANE_ERROR_BODY, 1);
        let api = loopback_client(&server);
        let ctx = RequestContext::test();
        let endpoint = EndpointId::from("ep-denied");
        let role = RoleName::from("user-denied");

        let err = api
            .get_endpoint_access_control(&ctx, &endpoint, &role)
            .await
            .expect_err("a rejected role must not yield access control");

        match err {
            GetAuthInfoError::RoleNotAllowed(rejected) => assert_eq!(rejected, role),
            other => panic!("unexpected error: {other:?}"),
        }

        let requests = server.finish();
        let (head, _body) = split_request(&requests[0]);
        assert!(request_line(&head).contains("role=user-denied"), "{head}");
    }

    /// BUG2026111910939: an auth 5xx must neither be cached nor turned into a
    /// long-lived denial, so a retry really reaches the control plane again.
    #[tokio::test]
    async fn endpoint_access_control_server_errors_are_not_cached() {
        let server = LoopbackCplane::start(503, CONTROL_PLANE_ERROR_BODY, 2);
        let api = loopback_client(&server);
        let ctx = RequestContext::test();
        let endpoint = EndpointId::from("ep-5xx");
        let role = RoleName::from("user-5xx");

        for _attempt in 0..2 {
            let err = api
                .get_endpoint_access_control(&ctx, &endpoint, &role)
                .await
                .expect_err("503 must not yield access control");
            match err {
                GetAuthInfoError::ApiError(ControlPlaneError::Message(msg)) => {
                    assert_eq!(msg.http_status_code, StatusCode::SERVICE_UNAVAILABLE);
                    assert!(msg.could_retry(), "a 503 must stay retryable");
                }
                other => panic!("unexpected error: {other:?}"),
            }

            // Nothing was cached: neither a success nor an error entry exists.
            assert!(
                api.caches
                    .project_info
                    .get_endpoint_access(&endpoint, &role)
                    .is_none(),
                "server errors must not be cached"
            );
        }

        // Two calls, two requests: the second one was not served from a cache.
        let requests = server.finish();
        assert_eq!(requests.len(), 2);
    }

    /// `refresh_lakebase_keys` posts to the jobserver root and returns the
    /// parsed refresh response.
    #[tokio::test]
    async fn refresh_lakebase_keys_posts_request_and_parses_response() {
        let server = LoopbackCplane::start(200, r#"{"applied":true,"key_version":7}"#, 1);
        let api = loopback_client(&server);

        let response = api
            .refresh_lakebase_keys(
                "db_1".to_owned(),
                Some("tenant_1".to_owned()),
                "first access",
                "session-1",
            )
            .await
            .expect("lakebase keys refresh");

        assert_eq!(response.applied, Some(true));
        assert_eq!(response.key_version, Some(7));

        let requests = server.finish();
        let (head, body) = split_request(&requests[0]);
        let line = request_line(&head);
        assert!(
            line.starts_with("post /internal/lakebase-keys/refresh "),
            "{line}"
        );
        assert!(
            head.contains(&format!("x-request-id: {}", "session-1")),
            "{head}"
        );
        assert!(head.contains("authorization: bearer test-jwt"), "{head}");
        assert!(head.contains("content-type: application/json"), "{head}");

        let body: serde_json::Value = serde_json::from_str(&body).expect("json body");
        assert_eq!(body["db_id"], "db_1");
        assert_eq!(body["tenant_id"], "tenant_1");
        assert_eq!(body["trigger"], "proxy");
        assert_eq!(body["reason"], "first access");
    }

    /// A failing key refresh is reported as a control-plane error (status and
    /// retryability preserved), not as a transport/build failure.
    #[tokio::test]
    async fn refresh_lakebase_keys_maps_control_plane_errors() {
        let server = LoopbackCplane::start(503, CONTROL_PLANE_ERROR_BODY, 1);
        let api = loopback_client(&server);

        let err = api
            .refresh_lakebase_keys("db_2".to_owned(), None, "compute restarted", "session-2")
            .await
            .expect_err("503 must not yield a refresh response");

        match err {
            LakebaseKeysRefreshError::ControlPlane(ControlPlaneError::Message(msg)) => {
                assert_eq!(msg.http_status_code, StatusCode::SERVICE_UNAVAILABLE);
                assert!(msg.could_retry(), "a 503 must stay retryable");
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let requests = server.finish();
        let (_head, body) = split_request(&requests[0]);
        let body: serde_json::Value = serde_json::from_str(&body).expect("json body");
        assert_eq!(body["db_id"], "db_2");
        // A missing tenant is serialized explicitly as JSON null.
        assert!(body["tenant_id"].is_null(), "{body}");
    }

    /// `do_wake_compute` sends the session/application/user query parameters and
    /// parses the returned address, TLS server name and metrics aux info.
    #[tokio::test]
    async fn wake_compute_sends_query_params_and_parses_node_info() {
        let server = LoopbackCplane::start(200, WAKE_COMPUTE_OK_BODY, 1);
        let api = loopback_client(&server);
        let ctx = RequestContext::test();
        let user_info = ComputeUserInfo {
            endpoint: "db1".into(),
            user: "tenant_a_user".into(),
            options: NeonOptions::default(),
        };

        let node = api
            .do_wake_compute(&ctx, &user_info)
            .await
            .expect("wake compute");

        assert_eq!(node.conn_info.host_addr, Some(IpAddr::from([127, 0, 0, 1])));
        // A TLS server name replaces the address as the host to connect to.
        assert_eq!(node.conn_info.host.as_str(), "compute.example.com");
        assert_eq!(node.conn_info.port, 5432);
        assert!(matches!(node.conn_info.ssl_mode, SslMode::Require));
        assert_eq!(node.aux.compute_id.as_str(), "compute-1");

        let requests = server.finish();
        let (head, _body) = split_request(&requests[0]);
        let line = request_line(&head);
        assert!(
            line.starts_with("get /internal/proxy/wake_compute?"),
            "{line}"
        );
        assert!(line.contains("endpointish=db1"), "{line}");
        assert!(line.contains("db_user=tenant_a_user"), "{line}");
        assert!(
            line.contains(&format!("session_id={}", ctx.session_id())),
            "{line}"
        );
        // `application_name` is percent-encoded, so only the key is checked.
        assert!(line.contains("application_name="), "{line}");
        assert!(
            head.contains(&format!("x-request-id: {}", ctx.session_id())),
            "{head}"
        );
        assert!(head.contains("authorization: bearer test-jwt"), "{head}");
    }
}

