//! Various stuff for dealing with the Neon Console.
//! Later we might move some API wrappers here.

/// Payloads used in the console's APIs.
pub mod messages;

/// Wrappers for console APIs and their mocks.
pub mod client;

pub(crate) mod errors;

use std::sync::Arc;

use messages::AuthGuardPolicy;
use messages::EndpointRateLimitConfig;

use crate::auth::backend::ComputeUserInfo;
use crate::auth::backend::jwt::AuthRule;
use crate::auth::{AuthError, IpPattern, check_peer_addr_is_in_list};
use crate::cache::node_info::CachedNodeInfo;
use crate::context::RequestContext;
use crate::control_plane::messages::MetricsAuxInfo;
use crate::intern::{AccountIdInt, EndpointIdInt, ProjectIdInt};
use crate::protocol2::ConnectionInfoExtra;
use crate::rate_limiter::{EndpointRateLimiter, LeakyBucketConfig};
use crate::types::{EndpointId, RoleName};
use crate::{compute, scram};

/// Various cache-related types.
pub mod caches {
    pub use super::client::ApiCaches;
}

/// Various cache-related types.
pub mod locks {
    pub use super::client::ApiLocks;
}

/// Console's management API.
pub mod mgmt;

/// Auth secret which is managed by the cloud.
#[derive(Clone, Eq, PartialEq, Debug)]
pub(crate) enum AuthSecret {
    /// [SCRAM](crate::scram) authentication info.
    Scram(scram::ServerSecret),
}

#[derive(Default)]
pub(crate) struct AuthInfo {
    pub(crate) secret: Option<AuthSecret>,
    /// List of IP addresses allowed for the autorization.
    pub(crate) allowed_ips: Vec<IpPattern>,
    /// List of VPC endpoints allowed for the autorization.
    pub(crate) allowed_vpc_endpoint_ids: Vec<String>,
    /// Project ID. This is used for cache invalidation.
    pub(crate) project_id: Option<ProjectIdInt>,
    /// Account ID. This is used for cache invalidation.
    pub(crate) account_id: Option<AccountIdInt>,
    /// Are public connections or VPC connections blocked?
    pub(crate) access_blocker_flags: AccessBlockerFlags,
    /// The rate limits for this endpoint.
    pub(crate) rate_limits: EndpointRateLimitConfig,
    /// 端点/库确定后才知道的准入策略段（`auth_guard`），未下发时为 `None`。
    pub(crate) auth_guard: Option<AuthGuardPolicy>,
    /// 连接配额段（`quota`），未下发时为 `None`（连接配额按未启用处理）。
    pub(crate) conn_quota: Option<crate::control_plane::messages::ConnQuotaPolicy>,
}

/// Info for establishing a connection to a compute node.
#[derive(Clone)]
pub(crate) struct NodeInfo {
    pub(crate) conn_info: compute::ConnectInfo,

    /// Labels for proxy's metrics.
    pub(crate) aux: MetricsAuxInfo,
}

#[derive(Copy, Clone, Default, Debug)]
pub(crate) struct AccessBlockerFlags {
    pub public_access_blocked: bool,
    pub vpc_access_blocked: bool,
}

#[derive(Clone, Debug)]
pub struct RoleAccessControl {
    pub secret: Option<AuthSecret>,
}

/// 端点/库确定后才知道的准入策略：由访问控制响应里的可选段构造。
///
/// 各段缺失即 `None`，判定退回进程配置（进程配置始终是兜底真源）；握手预算的握手
/// 预算不随访问控制响应下发。
#[derive(Clone, Debug)]
pub(crate) struct AdmissionPolicies {
    /// 认证失败预算与退避；`None` = 控制面未下发该段。
    pub(crate) auth_guard: Option<AuthGuardPolicy>,
    /// 连接配额段；`None` = 控制面未下发该段（连接配额按未启用处理）。
    pub(crate) conn_quota: Option<crate::control_plane::messages::ConnQuotaPolicy>,
}

impl AdmissionPolicies {
    /// 唯一构造入口：`None` = 控制面未下发任何策略段（各段取进程配置）。
    pub(crate) fn from_wire(auth_guard: Option<AuthGuardPolicy>) -> Self {
        Self {
            auth_guard,
            conn_quota: None,
        }
    }

    /// 追加连接配额段（wire 路径专用；其它入口保持「未下发」）。
    pub(crate) fn with_conn_quota(
        mut self,
        conn_quota: Option<crate::control_plane::messages::ConnQuotaPolicy>,
    ) -> Self {
        self.conn_quota = conn_quota;
        self
    }
}

#[derive(Clone, Debug)]
pub struct EndpointAccessControl {
    pub allowed_ips: Arc<Vec<IpPattern>>,
    pub allowed_vpce: Arc<Vec<String>>,
    pub flags: AccessBlockerFlags,

    pub rate_limits: EndpointRateLimitConfig,

    /// 端点/库确定后才可用的准入策略（缺段时各字段为 `None`）。
    pub(crate) policies: Arc<AdmissionPolicies>,

    /// 租户（LakeBase 侧的 project/tenant 标识）；随访问控制结果一起缓存，
    /// 保证命中缓存时认证失败预算的水位键仍能带上租户维度。
    pub(crate) project_id: Option<ProjectIdInt>,
}

impl EndpointAccessControl {
    pub fn check(
        &self,
        ctx: &RequestContext,
        check_ip_allowed: bool,
        check_vpc_allowed: bool,
    ) -> Result<(), AuthError> {
        if check_ip_allowed && !check_peer_addr_is_in_list(&ctx.peer_addr(), &self.allowed_ips) {
            return Err(AuthError::IpAddressNotAllowed(ctx.peer_addr()));
        }

        // check if a VPC endpoint ID is coming in and if yes, if it's allowed
        if check_vpc_allowed {
            if self.flags.vpc_access_blocked {
                return Err(AuthError::NetworkNotAllowed);
            }

            let incoming_vpc_endpoint_id = match ctx.extra() {
                None => return Err(AuthError::MissingVPCEndpointId),
                Some(ConnectionInfoExtra::Aws { vpce_id }) => vpce_id.to_string(),
                Some(ConnectionInfoExtra::Azure { link_id }) => link_id.to_string(),
            };

            let vpce = &self.allowed_vpce;
            // TODO: For now an empty VPC endpoint ID list means all are allowed. We should replace that.
            if !vpce.is_empty() && !vpce.contains(&incoming_vpc_endpoint_id) {
                return Err(AuthError::vpc_endpoint_id_not_allowed(
                    incoming_vpc_endpoint_id,
                ));
            }
        } else if self.flags.public_access_blocked {
            return Err(AuthError::NetworkNotAllowed);
        }

        Ok(())
    }

    pub fn connection_attempt_rate_limit(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        rate_limiter: &EndpointRateLimiter,
    ) -> Result<(), AuthError> {
        let endpoint = EndpointIdInt::from(endpoint);

        let limits = &self.rate_limits.connection_attempts;
        let config = match ctx.protocol() {
            crate::metrics::Protocol::Http => limits.http,
            crate::metrics::Protocol::Ws => limits.ws,
            crate::metrics::Protocol::Tcp => limits.tcp,
            crate::metrics::Protocol::SniRouter => return Ok(()),
        };
        let config = config.and_then(|config| {
            if config.rps <= 0.0 || config.burst <= 0.0 {
                return None;
            }

            Some(LeakyBucketConfig::new(config.rps, config.burst))
        });

        if !rate_limiter.check(endpoint, config, 1) {
            return Err(AuthError::too_many_connections());
        }

        Ok(())
    }
}

/// This will allocate per each call, but the http requests alone
/// already require a few allocations, so it should be fine.
pub(crate) trait ControlPlaneApi {
    async fn get_role_access_control(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        role: &RoleName,
    ) -> Result<RoleAccessControl, errors::GetAuthInfoError>;

    async fn get_endpoint_access_control(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
        role: &RoleName,
    ) -> Result<EndpointAccessControl, errors::GetAuthInfoError>;

    async fn get_endpoint_jwks(
        &self,
        ctx: &RequestContext,
        endpoint: &EndpointId,
    ) -> Result<Vec<AuthRule>, errors::GetEndpointJwksError>;

    /// Wake up the compute node and return the corresponding connection info.
    async fn wake_compute(
        &self,
        ctx: &RequestContext,
        user_info: &ComputeUserInfo,
    ) -> Result<CachedNodeInfo, errors::WakeComputeError>;
}
