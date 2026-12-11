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
        policies: Arc::new(AdmissionPolicies::from_wire(auth_info.auth_guard)),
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
        auth_guard: body.auth_guard,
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
                    control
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
    use crate::proxy::NeonOptions;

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
}
