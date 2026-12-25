use std::fmt::{self, Display};
use std::time::Duration;

use measured::FixedCardinalityLabel;
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use tokio::time::Instant;

use crate::auth::IpPattern;
use crate::intern::{AccountIdInt, BranchIdInt, EndpointIdInt, ProjectIdInt, RoleNameInt};
use crate::proxy::retry::CouldRetry;

/// Generic error response with human-readable description.
/// Note that we can't always present it to user as is.
#[derive(Debug, Deserialize, Clone)]
pub(crate) struct ControlPlaneErrorMessage {
    pub(crate) error: Box<str>,
    #[serde(skip)]
    pub(crate) http_status_code: http::StatusCode,
    pub(crate) status: Option<Status>,
}

impl ControlPlaneErrorMessage {
    pub(crate) fn get_reason(&self) -> Reason {
        self.status
            .as_ref()
            .and_then(|s| s.details.error_info.as_ref())
            .map_or(Reason::Unknown, |e| e.reason)
    }

    pub(crate) fn get_user_facing_message(&self) -> String {
        use super::errors::REQUEST_FAILED;
        self.status
            .as_ref()
            .and_then(|s| s.details.user_facing_message.as_ref())
            .map_or_else(|| {
                // Ask @neondatabase/control-plane for review before adding more.
                match self.http_status_code {
                    http::StatusCode::NOT_FOUND => {
                        // Status 404: failed to get a project-related resource.
                        format!("{REQUEST_FAILED}: endpoint cannot be found")
                    }
                    http::StatusCode::NOT_ACCEPTABLE => {
                        // Status 406: endpoint is disabled (we don't allow connections).
                        format!("{REQUEST_FAILED}: endpoint is disabled")
                    }
                    http::StatusCode::LOCKED | http::StatusCode::UNPROCESSABLE_ENTITY => {
                        // Status 423: project might be in maintenance mode (or bad state), or quotas exceeded.
                        format!("{REQUEST_FAILED}: endpoint is temporarily unavailable. Check your quotas and/or contact our support.")
                    }
                    _ => REQUEST_FAILED.to_owned(),
                }
            }, |m| m.message.clone().into())
    }
}

impl Display for ControlPlaneErrorMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg: &str = self
            .status
            .as_ref()
            .and_then(|s| s.details.user_facing_message.as_ref())
            .map_or_else(|| self.error.as_ref(), |m| m.message.as_ref());
        write!(f, "{msg}")
    }
}

impl CouldRetry for ControlPlaneErrorMessage {
    fn could_retry(&self) -> bool {
        // If the error message does not have a status,
        // the error is unknown and probably should not retry automatically
        let Some(status) = &self.status else {
            return false;
        };

        // retry if the retry info is set.
        if status.details.retry_info.is_some() {
            return true;
        }

        // if no retry info set, attempt to use the error code to guess the retry state.
        let reason = status
            .details
            .error_info
            .map_or(Reason::Unknown, |e| e.reason);

        reason.can_retry()
    }
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub(crate) struct Status {
    pub(crate) code: Box<str>,
    pub(crate) message: Box<str>,
    pub(crate) details: Details,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Details {
    pub(crate) error_info: Option<ErrorInfo>,
    pub(crate) retry_info: Option<RetryInfo>,
    pub(crate) user_facing_message: Option<UserFacingMessage>,
}

#[derive(Copy, Clone, Debug, Deserialize)]
pub(crate) struct ErrorInfo {
    pub(crate) reason: Reason,
    // Schema could also have `metadata` field, but it's not structured. Skip it for now.
}

#[derive(Clone, Copy, Debug, Deserialize, Default, PartialEq, Eq)]
pub(crate) enum Reason {
    /// RoleProtected indicates that the role is protected and the attempted operation is not permitted on protected roles.
    #[serde(rename = "ROLE_PROTECTED")]
    RoleProtected,
    /// ResourceNotFound indicates that a resource (project, endpoint, branch, etc.) wasn't found,
    /// usually due to the provided ID not being correct or because the subject doesn't have enough permissions to
    /// access the requested resource.
    /// Prefer a more specific reason if possible, e.g., ProjectNotFound, EndpointNotFound, etc.
    #[serde(rename = "RESOURCE_NOT_FOUND")]
    ResourceNotFound,
    /// ProjectNotFound indicates that the project wasn't found, usually due to the provided ID not being correct,
    /// or that the subject doesn't have enough permissions to access the requested project.
    #[serde(rename = "PROJECT_NOT_FOUND")]
    ProjectNotFound,
    /// EndpointNotFound indicates that the endpoint wasn't found, usually due to the provided ID not being correct,
    /// or that the subject doesn't have enough permissions to access the requested endpoint.
    #[serde(rename = "ENDPOINT_NOT_FOUND")]
    EndpointNotFound,
    /// EndpointDisabled indicates that the endpoint has been disabled and does not accept connections.
    #[serde(rename = "ENDPOINT_DISABLED")]
    EndpointDisabled,
    /// BranchNotFound indicates that the branch wasn't found, usually due to the provided ID not being correct,
    /// or that the subject doesn't have enough permissions to access the requested branch.
    #[serde(rename = "BRANCH_NOT_FOUND")]
    BranchNotFound,
    /// WrongLsnOrTimestamp indicates that the specified LSN or timestamp are wrong.
    #[serde(rename = "WRONG_LSN_OR_TIMESTAMP")]
    WrongLsnOrTimestamp,
    /// RateLimitExceeded indicates that the rate limit for the operation has been exceeded.
    #[serde(rename = "RATE_LIMIT_EXCEEDED")]
    RateLimitExceeded,
    /// NonDefaultBranchComputeTimeExceeded indicates that the compute time quota of non-default branches has been
    /// exceeded.
    #[serde(rename = "NON_PRIMARY_BRANCH_COMPUTE_TIME_EXCEEDED")]
    NonDefaultBranchComputeTimeExceeded,
    /// ActiveTimeQuotaExceeded indicates that the active time quota was exceeded.
    #[serde(rename = "ACTIVE_TIME_QUOTA_EXCEEDED")]
    ActiveTimeQuotaExceeded,
    /// ComputeTimeQuotaExceeded indicates that the compute time quota was exceeded.
    #[serde(rename = "COMPUTE_TIME_QUOTA_EXCEEDED")]
    ComputeTimeQuotaExceeded,
    /// WrittenDataQuotaExceeded indicates that the written data quota was exceeded.
    #[serde(rename = "WRITTEN_DATA_QUOTA_EXCEEDED")]
    WrittenDataQuotaExceeded,
    /// DataTransferQuotaExceeded indicates that the data transfer quota was exceeded.
    #[serde(rename = "DATA_TRANSFER_QUOTA_EXCEEDED")]
    DataTransferQuotaExceeded,
    /// LogicalSizeQuotaExceeded indicates that the logical size quota was exceeded.
    #[serde(rename = "LOGICAL_SIZE_QUOTA_EXCEEDED")]
    LogicalSizeQuotaExceeded,
    /// ActiveEndpointsLimitExceeded indicates that the limit of concurrently active endpoints was exceeded.
    #[serde(rename = "ACTIVE_ENDPOINTS_LIMIT_EXCEEDED")]
    ActiveEndpointsLimitExceeded,
    /// RunningOperations indicates that the project already has some running operations
    /// and scheduling of new ones is prohibited.
    #[serde(rename = "RUNNING_OPERATIONS")]
    RunningOperations,
    /// ConcurrencyLimitReached indicates that the concurrency limit for an action was reached.
    #[serde(rename = "CONCURRENCY_LIMIT_REACHED")]
    ConcurrencyLimitReached,
    /// LockAlreadyTaken indicates that the we attempted to take a lock that was already taken.
    #[serde(rename = "LOCK_ALREADY_TAKEN")]
    LockAlreadyTaken,
    /// EndpointIdle indicates that the endpoint cannot become active, because it's idle.
    #[serde(rename = "ENDPOINT_IDLE")]
    EndpointIdle,
    /// ProjectUnderMaintenance indicates that the project is currently ongoing maintenance,
    /// and thus cannot accept connections.
    #[serde(rename = "PROJECT_UNDER_MAINTENANCE")]
    ProjectUnderMaintenance,
    #[default]
    #[serde(other)]
    Unknown,
}

impl Reason {
    pub(crate) fn is_not_found(self) -> bool {
        matches!(
            self,
            Reason::ResourceNotFound
                | Reason::ProjectNotFound
                | Reason::EndpointNotFound
                | Reason::BranchNotFound
        )
    }

    pub(crate) fn can_retry(self) -> bool {
        match self {
            // do not retry role protected errors
            // not a transient error
            Reason::RoleProtected => false,
            // on retry, it will still not be found or valid
            Reason::ResourceNotFound
            | Reason::ProjectNotFound
            | Reason::EndpointNotFound
            | Reason::EndpointDisabled
            | Reason::BranchNotFound
            | Reason::WrongLsnOrTimestamp => false,
            // we were asked to go away
            Reason::RateLimitExceeded
            | Reason::NonDefaultBranchComputeTimeExceeded
            | Reason::ActiveTimeQuotaExceeded
            | Reason::ComputeTimeQuotaExceeded
            | Reason::WrittenDataQuotaExceeded
            | Reason::DataTransferQuotaExceeded
            | Reason::LogicalSizeQuotaExceeded
            | Reason::ActiveEndpointsLimitExceeded => false,
            // transient error. control plane is currently busy
            // but might be ready soon
            Reason::RunningOperations
            | Reason::ConcurrencyLimitReached
            | Reason::LockAlreadyTaken
            | Reason::EndpointIdle
            | Reason::ProjectUnderMaintenance => true,
            // unknown error. better not retry it.
            Reason::Unknown => false,
        }
    }
}

#[derive(Copy, Clone, Debug, Deserialize)]
#[allow(dead_code)]
pub(crate) struct RetryInfo {
    #[serde(rename = "retry_delay_ms", deserialize_with = "milliseconds_from_now")]
    pub(crate) retry_at: Instant,
}

fn milliseconds_from_now<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Instant, D::Error> {
    let millis = u64::deserialize(d)?;
    Ok(Instant::now() + Duration::from_millis(millis))
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct UserFacingMessage {
    pub(crate) message: Box<str>,
}

/// Response which holds client's auth secret, e.g. [`crate::scram::ServerSecret`].
/// Returned by the `/get_endpoint_access_control` API method.
#[derive(Deserialize)]
pub(crate) struct GetEndpointAccessControl {
    pub(crate) role_secret: Box<str>,

    pub(crate) project_id: Option<ProjectIdInt>,
    pub(crate) account_id: Option<AccountIdInt>,

    pub(crate) allowed_ips: Option<Vec<IpPattern>>,
    pub(crate) allowed_vpc_endpoint_ids: Option<Vec<String>>,
    pub(crate) block_public_connections: Option<bool>,
    pub(crate) block_vpc_connections: Option<bool>,

    #[serde(default)]
    pub(crate) rate_limits: EndpointRateLimitConfig,

    /// 端点/库确定后才可用的准入策略段（认证失败预算与退避）。
    ///
    /// 缺该键、字段不完整或类型不符时为 `None`：视为控制面未下发，判定退回进程配置。
    #[serde(default, deserialize_with = "optional_auth_guard_policy")]
    pub(crate) auth_guard: OptionalPolicySegment<AuthGuardPolicy>,

    /// 连接配额段：按库实例规格派生的活跃上限、令牌桶参数与启用开关。
    ///
    /// 缺该键、字段不完整或类型不符时 `into_policy()` 返回 `None`：视为控制面未下发，
    /// 连接配额按「未启用」处理。
    #[serde(default, deserialize_with = "optional_conn_quota_policy")]
    pub(crate) quota: OptionalPolicySegment<ConnQuotaPolicy>,
}

/// 可选策略段的宽容解析结果：反序列化阶段只记录失败原因，不产生日志副作用；
/// 业务层调用 `into_policy()` 消费时统一记 WARN。
#[derive(Clone, Debug)]
pub(crate) struct OptionalPolicySegment<T> {
    policy: Option<T>,
    malformed_error: Option<String>,
}

impl<T> Default for OptionalPolicySegment<T> {
    fn default() -> Self {
        Self {
            policy: None,
            malformed_error: None,
        }
    }
}

impl<T> OptionalPolicySegment<T> {
    fn log_malformed_warning(&self, warning: &'static str) {
        if let Some(err) = &self.malformed_error {
            tracing::warn!(error = %err, "{warning}");
        }
    }
}

impl OptionalPolicySegment<ConnQuotaPolicy> {
    /// 取出连接配额策略；解析失败时先留 WARN，再按「未下发」返回 `None`。
    pub(crate) fn into_policy(self) -> Option<ConnQuotaPolicy> {
        self.log_malformed_warning(
            "quota segment is malformed; treating the connection quota as not enabled",
        );
        self.policy
    }
}

impl OptionalPolicySegment<AuthGuardPolicy> {
    /// 取出认证失败预算策略；解析失败时先留 WARN，再按「未下发」返回 `None`。
    pub(crate) fn into_policy(self) -> Option<AuthGuardPolicy> {
        self.log_malformed_warning(
            "auth_guard segment is malformed; falling back to process auth budget",
        );
        self.policy
    }
}

/// 连接配额段（`quota`，9 字段）：控制面按 compute 规格派生的活跃上限与令牌桶参数，
/// 以及按库启用开关 `enabled`。
///
/// 字段名与控制面 `EndpointAccessControlResult.ConnQuotaPolicy.toWireMap` 的 snake_case 键一致；
/// `flavor` 是派生所用规格标识，可缺省（缺省为空串，不参与判定）；`enabled` 追加在末尾，
/// 可缺省或为 `null`（视为 `None`：老控制面，回落到 Redis 应急覆盖键/默认关闭），
/// `true`/`false` 表示管理面明确开/关。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ConnQuotaPolicy {
    pub active_limit: u32,
    pub connection_rate: u32,
    pub connection_burst: u32,
    pub max_queued: u32,
    pub queue_timeout_ms: u64,
    pub wake_rate: u32,
    pub wake_burst: u32,
    #[serde(default)]
    pub flavor: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// `quota` 段的宽容解析：整段解析失败（缺字段、类型不符，含 `enabled` 非布尔）退化为「未下发」，
/// 即控制面启用策略 `P` 视为 `None`；判定仍可能按进程默认/运行快照参数与 Redis 覆盖键生效。
/// 解析器只记录失败原因，WARN 由 [`OptionalPolicySegment::into_policy`] 在上层消费时记录。
fn optional_conn_quota_policy<'de, D>(
    deserializer: D,
) -> Result<OptionalPolicySegment<ConnQuotaPolicy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    lenient_policy_segment(deserializer)
}

/// 认证失败预算与退避：控制面在 `get_endpoint_access_control` 响应里按需下发的
/// `auth_guard` 段。
///
/// 七个字段全部为整数、snake_case；段内缺任一字段即视为未下发（见
/// [`optional_auth_guard_policy`]）。
///
/// 三个失败阈值的作用域都是单个库实例（`{tenant}:{db}`）：`per_ip_failures_per_min`
/// 按来源 IP 计，`per_db_user_failures_per_min` 按库内数据库用户名（`{tenant}:{db}:{role}`，
/// `role` 是数据库用户名，不是平台 IAM 角色）计，`per_db_failures_per_min` 按（租户, 库）计；
/// 三者都不是进程级或跨库累计。`backoff_threshold` 与 `fail_delay_base_ms` 是失败响应退避的
/// 阈值与基础延迟，与预算同面下发。
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct AuthGuardPolicy {
    pub per_ip_failures_per_min: u32,
    pub per_db_user_failures_per_min: u32,
    pub per_db_failures_per_min: u32,
    pub backoff_base_ms: u64,
    pub backoff_max_ms: u64,
    pub backoff_threshold: u32,
    pub fail_delay_base_ms: u64,
}

/// `auth_guard` 段的宽容解析：整段解析失败（缺字段、类型不符）退化为「未下发」，
/// 不让一个可选段的形状问题打挂整条访问控制响应；丢弃原因由上层消费时留 WARN（含原因），
/// 否则控制面下发的收紧预算会被静默回退到更宽松的进程配置。
fn optional_auth_guard_policy<'de, D>(
    deserializer: D,
) -> Result<OptionalPolicySegment<AuthGuardPolicy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    lenient_policy_segment(deserializer)
}

/// 无副作用的宽容段解析：解析失败时保留错误文本，不在此处打日志。
fn lenient_policy_segment<'de, D, T>(deserializer: D) -> Result<OptionalPolicySegment<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match raw {
        Some(value) => match serde_json::from_value::<T>(value) {
            Ok(policy) => OptionalPolicySegment {
                policy: Some(policy),
                malformed_error: None,
            },
            Err(err) => OptionalPolicySegment {
                policy: None,
                malformed_error: Some(err.to_string()),
            },
        },
        None => OptionalPolicySegment::default(),
    })
}

#[derive(Copy, Clone, Deserialize, Default, Debug)]
pub struct EndpointRateLimitConfig {
    pub connection_attempts: ConnectionAttemptsLimit,
}

#[derive(Copy, Clone, Deserialize, Default, Debug)]
pub struct ConnectionAttemptsLimit {
    pub tcp: Option<LeakyBucketSetting>,
    pub ws: Option<LeakyBucketSetting>,
    pub http: Option<LeakyBucketSetting>,
}

#[derive(Copy, Clone, Deserialize, Debug)]
pub struct LeakyBucketSetting {
    pub rps: f64,
    pub burst: f64,
}

/// Response which holds compute node's `host:port` pair.
/// Returned by the `/proxy_wake_compute` API method.
#[derive(Debug, Deserialize)]
pub(crate) struct WakeCompute {
    pub(crate) address: Box<str>,
    pub(crate) server_name: Option<String>,
    pub(crate) aux: MetricsAuxInfo,
}

/// Async response which concludes the console redirect auth flow.
/// Also known as `kickResponse` in the console.
#[derive(Debug, Deserialize)]
pub(crate) struct KickSession<'a> {
    /// Session ID is assigned by the proxy.
    pub(crate) session_id: &'a str,

    /// Compute node connection params.
    #[serde(deserialize_with = "KickSession::parse_db_info")]
    pub(crate) result: DatabaseInfo,
}

impl KickSession<'_> {
    fn parse_db_info<'de, D>(des: D) -> Result<DatabaseInfo, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        enum Wrapper {
            // Currently, console only reports `Success`.
            // `Failure(String)` used to be here... RIP.
            Success(DatabaseInfo),
        }

        Wrapper::deserialize(des).map(|x| match x {
            Wrapper::Success(info) => info,
        })
    }
}

/// Compute node connection params.
#[derive(Deserialize)]
pub(crate) struct DatabaseInfo {
    pub(crate) host: Box<str>,
    pub(crate) port: u16,
    pub(crate) dbname: Box<str>,
    pub(crate) user: Box<str>,
    /// Console always provides a password, but it might
    /// be inconvenient for debug with local PG instance.
    pub(crate) password: Option<Box<str>>,
    pub(crate) aux: MetricsAuxInfo,
    #[serde(default)]
    pub(crate) allowed_ips: Option<Vec<IpPattern>>,
    #[serde(default)]
    pub(crate) allowed_vpc_endpoint_ids: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) public_access_allowed: Option<bool>,
}

// Manually implement debug to omit sensitive info.
impl fmt::Debug for DatabaseInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseInfo")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("dbname", &self.dbname)
            .field("user", &self.user)
            .field("allowed_ips", &self.allowed_ips)
            .field("allowed_vpc_endpoint_ids", &self.allowed_vpc_endpoint_ids)
            .finish_non_exhaustive()
    }
}

/// Various labels for prometheus metrics.
/// Also known as `ProxyMetricsAuxInfo` in the console.
#[derive(Debug, Deserialize, Clone)]
pub(crate) struct MetricsAuxInfo {
    pub(crate) endpoint_id: EndpointIdInt,
    pub(crate) project_id: ProjectIdInt,
    pub(crate) branch_id: BranchIdInt,
    // note: we don't use interned strings for compute IDs.
    // they churn too quickly and we have no way to clean up interned strings.
    pub(crate) compute_id: SmolStr,
    #[serde(default)]
    pub(crate) cold_start_info: ColdStartInfo,
    /// 该连接是否必须以只读事务运行。
    ///
    /// 由控制面根据资源类型下发（只读 Endpoint → true），Proxy 据此在建立到
    /// compute 的连接时强制注入 `default_transaction_read_only=on`。
    /// 客户端无需也无法通过连接串决定该行为。
    #[serde(default)]
    pub(crate) read_only: bool,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, Copy, FixedCardinalityLabel)]
#[serde(rename_all = "snake_case")]
pub enum ColdStartInfo {
    #[default]
    Unknown,
    /// Compute was already running
    Warm,
    #[serde(rename = "pool_hit")]
    #[label(rename = "pool_hit")]
    /// Compute was not running but there was an available VM
    VmPoolHit,
    #[serde(rename = "pool_miss")]
    #[label(rename = "pool_miss")]
    /// Compute was not running and there were no VMs available
    VmPoolMiss,

    // not provided by control plane
    /// Connection available from HTTP pool
    HttpPoolHit,
    /// Cached connection info
    WarmCached,
}

impl ColdStartInfo {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ColdStartInfo::Unknown => "unknown",
            ColdStartInfo::Warm => "warm",
            ColdStartInfo::VmPoolHit => "pool_hit",
            ColdStartInfo::VmPoolMiss => "pool_miss",
            ColdStartInfo::HttpPoolHit => "http_pool_hit",
            ColdStartInfo::WarmCached => "warm_cached",
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct EndpointJwksResponse {
    pub jwks: Vec<JwksSettings>,
}

/// Request for triggering a key-refresh at the LakeBase key service (jobserver).
///
/// This is the "path B" refresh trigger: when a pg client connects to the proxy
/// directly, the proxy asks the jobserver to re-issue the database encryption DEK
/// once its freshness window (≈1h) has lapsed. The proxy only triggers the refresh;
/// it never touches the DEK plaintext.
///
/// See `docs/zb/db-encryption-dose.md` §4.3 / §5.1 (interface row "R").
#[derive(Debug, Serialize)]
pub(crate) struct LakebaseKeysRefreshRequest {
    /// LakeBase Database identifier (== lakebase_tenant_id).
    pub(crate) db_id: String,
    /// neon tenant id (`project_id` from the proxy perspective).
    ///
    /// Optional: the jobserver locates the database/keys by `db_id`; this value
    /// is auxiliary (accounting / audit) and may be absent — the refresh must
    /// still be triggered when it cannot be determined.
    pub(crate) tenant_id: Option<String>,
    /// Refresh source: `proxy` (path B, triggered by this proxy) or `sc` (path A).
    pub(crate) trigger: &'static str,
    /// Human-readable reason, e.g. "first access", "compute restarted", "key rotated".
    pub(crate) reason: Option<&'static str>,
}

/// Response from the jobserver after processing a key-refresh trigger.
///
/// The jobserver may answer `ALREADY_FRESH` when the key version is still fresh
/// (idempotent / debounced), in which case it does not re-hit the KMS.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub(crate) struct LakebaseKeysRefreshResponse {
    /// Whether the refresh was applied by the jobserver.
    pub(crate) applied: Option<bool>,
    /// Current key version after the refresh.
    pub(crate) key_version: Option<i64>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct JwksSettings {
    pub id: String,
    pub jwks_url: url::Url,
    #[serde(rename = "provider_name")]
    pub _provider_name: String,
    pub jwt_audience: Option<String>,
    pub role_names: Vec<RoleNameInt>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn dummy_aux() -> serde_json::Value {
        json!({
            "endpoint_id": "endpoint",
            "project_id": "project",
            "branch_id": "branch",
            "compute_id": "compute",
            "cold_start_info": "unknown",
        })
    }

    #[test]
    fn parse_kick_session() -> anyhow::Result<()> {
        // This is what the console's kickResponse looks like.
        let json = json!({
            "session_id": "deadbeef",
            "result": {
                "Success": {
                    "host": "localhost",
                    "port": 5432,
                    "dbname": "postgres",
                    "user": "john_doe",
                    "password": "password",
                    "aux": dummy_aux(),
                }
            }
        });
        serde_json::from_str::<KickSession<'_>>(&json.to_string())?;

        Ok(())
    }

    #[test]
    fn parse_db_info() -> anyhow::Result<()> {
        // with password
        serde_json::from_value::<DatabaseInfo>(json!({
            "host": "localhost",
            "port": 5432,
            "dbname": "postgres",
            "user": "john_doe",
            "password": "password",
            "aux": dummy_aux(),
        }))?;

        // without password
        serde_json::from_value::<DatabaseInfo>(json!({
            "host": "localhost",
            "port": 5432,
            "dbname": "postgres",
            "user": "john_doe",
            "aux": dummy_aux(),
        }))?;

        // new field (forward compatibility)
        serde_json::from_value::<DatabaseInfo>(json!({
            "host": "localhost",
            "port": 5432,
            "dbname": "postgres",
            "user": "john_doe",
            "project": "hello_world",
            "N.E.W": "forward compatibility check",
            "aux": dummy_aux(),
        }))?;

        // with allowed_ips
        let dbinfo = serde_json::from_value::<DatabaseInfo>(json!({
            "host": "localhost",
            "port": 5432,
            "dbname": "postgres",
            "user": "john_doe",
            "password": "password",
            "aux": dummy_aux(),
            "allowed_ips": ["127.0.0.1"],
        }))?;

        assert_eq!(
            dbinfo.allowed_ips,
            Some(vec![IpPattern::Single("127.0.0.1".parse()?)])
        );

        Ok(())
    }

    #[test]
    fn parse_wake_compute() -> anyhow::Result<()> {
        let json = json!({
            "address": "0.0.0.0",
            "aux": dummy_aux(),
        });
        serde_json::from_str::<WakeCompute>(&json.to_string())?;
        Ok(())
    }

    #[test]
    fn parse_get_role_secret() -> anyhow::Result<()> {
        // Empty `allowed_ips` and `allowed_vpc_endpoint_ids` field.
        let json = json!({
            "role_secret": "secret",
        });
        serde_json::from_str::<GetEndpointAccessControl>(&json.to_string())?;
        let json = json!({
            "role_secret": "secret",
            "allowed_ips": ["8.8.8.8"],
        });
        serde_json::from_str::<GetEndpointAccessControl>(&json.to_string())?;
        let json = json!({
            "role_secret": "secret",
            "allowed_vpc_endpoint_ids": ["vpce-0abcd1234567890ef"],
        });
        serde_json::from_str::<GetEndpointAccessControl>(&json.to_string())?;
        let json = json!({
            "role_secret": "secret",
            "allowed_ips": ["8.8.8.8"],
            "allowed_vpc_endpoint_ids": ["vpce-0abcd1234567890ef"],
        });
        serde_json::from_str::<GetEndpointAccessControl>(&json.to_string())?;
        let json = json!({
            "role_secret": "secret",
            "allowed_ips": ["8.8.8.8"],
            "allowed_vpc_endpoint_ids": ["vpce-0abcd1234567890ef"],
            "project_id": "project",
        });
        serde_json::from_str::<GetEndpointAccessControl>(&json.to_string())?;

        Ok(())
    }

    #[test]
    fn serialize_lakebase_keys_refresh_request() {
        // Full request (with reason and tenant_id).
        let req = super::LakebaseKeysRefreshRequest {
            db_id: "db_1".into(),
            tenant_id: Some("tenant_1".into()),
            trigger: "proxy",
            reason: Some("first access"),
        };
        let json = serde_json::to_value(&req).expect("serialize");
        assert_eq!(json["db_id"], "db_1");
        assert_eq!(json["tenant_id"], "tenant_1");
        assert_eq!(json["trigger"], "proxy");
        assert_eq!(json["reason"], "first access");

        // Optional `tenant_id` / `reason` may be omitted.
        let req = super::LakebaseKeysRefreshRequest {
            db_id: "db_2".into(),
            tenant_id: None,
            trigger: "sc",
            reason: None,
        };
        let json = serde_json::to_value(&req).expect("serialize");
        assert_eq!(json["tenant_id"], serde_json::Value::Null);
        assert_eq!(json["reason"], serde_json::Value::Null);
    }

    #[test]
    fn parse_access_control_three_keys_and_ignore_unknown_fields() {
        // 控制面返回三键之外的段（未来新增的未知段）一律忽略。
        let body = r#"{
          "role_secret": "SCRAM-SHA-256$4096:salt$stored:server",
          "project_id": "0198c1d2-7b3e-7a41-9d2f-6c5b8e4a1f03",
          "allowed_ips": ["10.0.0.0/8"],
          "future_segment": {"whatever": true},
          "unknown_segment": {"whatever": true}
        }"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        assert_eq!(
            &*parsed.role_secret,
            "SCRAM-SHA-256$4096:salt$stored:server"
        );
        assert!(parsed.project_id.is_some());
        assert_eq!(
            parsed.allowed_ips.as_deref(),
            Some(&["10.0.0.0/8".parse().unwrap()][..])
        );
    }

    #[test]
    fn parse_access_control_with_only_required_keys() {
        let body = r#"{"role_secret":"s","project_id":"0198c1d2-7b3e-7a41-9d2f-6c5b8e4a1f03","allowed_ips":[]}"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        assert_eq!(&*parsed.role_secret, "s");
        assert!(parsed.project_id.is_some());
        assert!(parsed.allowed_ips.unwrap_or_default().is_empty());
        // 不带 `auth_guard` 键 → 未下发，Proxy 退回进程配置。
        assert!(parsed.auth_guard.into_policy().is_none());
    }

    #[test]
    fn parse_access_control_with_auth_guard_policy() {
        // 段内七个整数字段逐字落值，段外多余键不影响解析。
        let body = r#"{
          "role_secret": "s",
          "project_id": "0198c1d2-7b3e-7a41-9d2f-6c5b8e4a1f03",
          "allowed_ips": ["10.0.0.0/8"],
          "auth_guard": {
            "per_ip_failures_per_min": 2,
            "per_db_user_failures_per_min": 5,
            "per_db_failures_per_min": 100,
            "backoff_base_ms": 50,
            "backoff_max_ms": 400,
            "backoff_threshold": 3,
            "fail_delay_base_ms": 100,
            "future_field": 1
          }
        }"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        let policy = parsed
            .auth_guard
            .into_policy()
            .expect("auth_guard segment must be parsed");
        assert_eq!(policy.per_ip_failures_per_min, 2);
        assert_eq!(policy.per_db_user_failures_per_min, 5);
        assert_eq!(policy.per_db_failures_per_min, 100);
        assert_eq!(policy.backoff_base_ms, 50);
        assert_eq!(policy.backoff_max_ms, 400);
        assert_eq!(policy.backoff_threshold, 3);
        assert_eq!(policy.fail_delay_base_ms, 100);
    }

    #[test]
    fn incomplete_auth_guard_segment_is_treated_as_not_delivered() {
        // 段内缺字段（或字段类型不符）→ 整段视为未下发，响应其余部分照常解析。
        for segment in [
            r#"{"per_ip_failures_per_min": 2}"#,
            r#"{"per_ip_failures_per_min": 2, "per_db_user_failures_per_min": 5,
                "per_db_failures_per_min": 100, "backoff_base_ms": 50}"#,
            r#"{"per_ip_failures_per_min": "2", "per_db_user_failures_per_min": 5,
                "per_db_failures_per_min": 100, "backoff_base_ms": 50,
                "backoff_max_ms": 400}"#,
            "null",
        ] {
            let body = format!(r#"{{"role_secret":"s","allowed_ips":[],"auth_guard":{segment}}}"#);
            let parsed: super::GetEndpointAccessControl = serde_json::from_str(&body).unwrap();
            assert!(
                parsed.auth_guard.into_policy().is_none(),
                "incomplete segment must degrade to None: {segment}"
            );
        }
    }

    /// R18：段被丢弃时必须留 WARN（含原因），不能静默回退到更宽松的进程预算；
    /// 反序列化本身无日志副作用，WARN 在业务层消费策略段时产生。
    #[tracing_test::traced_test]
    #[test]
    fn malformed_auth_guard_segment_is_logged() {
        let body = r#"{"role_secret":"s","allowed_ips":[],
          "auth_guard":{"per_ip_failures_per_min":"2"}}"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        assert!(
            !logs_contain("auth_guard segment is malformed"),
            "deserialization must not emit warning logs"
        );
        assert!(parsed.auth_guard.into_policy().is_none());
        assert!(logs_contain("auth_guard segment is malformed"));
    }

    /// 连接配额段（`quota`，9 字段）逐字段反序列化；缺 `flavor` 仍可解析（空串），
    /// 缺 `enabled` 解析为 `None`。
    #[test]
    fn parse_access_control_with_quota_segment() {
        let body = r#"{"role_secret":"s","allowed_ips":[],
          "quota":{"active_limit":400,"connection_rate":40,"connection_burst":80,
                   "max_queued":40,"queue_timeout_ms":3000,"wake_rate":200,
                   "wake_burst":400,"flavor":"2cu"}}"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        let quota = parsed
            .quota
            .into_policy()
            .expect("the quota segment must be parsed");
        assert_eq!(quota.active_limit, 400);
        assert_eq!(quota.connection_rate, 40);
        assert_eq!(quota.connection_burst, 80);
        assert_eq!(quota.max_queued, 40);
        assert_eq!(quota.queue_timeout_ms, 3_000);
        assert_eq!(quota.wake_rate, 200);
        assert_eq!(quota.wake_burst, 400);
        assert_eq!(quota.flavor, "2cu");
        assert_eq!(quota.enabled, None, "missing enabled keeps the legacy path");

        let without_flavor: super::GetEndpointAccessControl = serde_json::from_str(
            r#"{"role_secret":"s","allowed_ips":[],
               "quota":{"active_limit":200,"connection_rate":20,"connection_burst":40,
                        "max_queued":20,"queue_timeout_ms":3000,"wake_rate":200,
                        "wake_burst":400}}"#,
        )
        .unwrap();
        assert_eq!(
            without_flavor
                .quota
                .into_policy()
                .expect("flavor may be omitted")
                .flavor,
            ""
        );
    }

    /// `enabled` 为第 9 字段：缺省/null → None，true/false → Some。
    #[test]
    fn quota_enabled_field_is_optional_tristate() {
        let base = r#""active_limit":400,"connection_rate":40,"connection_burst":80,
            "max_queued":40,"queue_timeout_ms":3000,"wake_rate":0,"wake_burst":0,"flavor":"2cu""#;
        for (suffix, expected) in [
            (String::new(), None),
            (",\"enabled\":null".to_owned(), None),
            (",\"enabled\":true".to_owned(), Some(true)),
            (",\"enabled\":false".to_owned(), Some(false)),
        ] {
            let body =
                format!(r#"{{"role_secret":"s","allowed_ips":[],"quota":{{{base}{suffix}}}}}"#);
            let parsed: super::GetEndpointAccessControl = serde_json::from_str(&body).unwrap();
            let quota = parsed
                .quota
                .into_policy()
                .expect("the quota segment must be parsed");
            assert_eq!(quota.enabled, expected, "suffix={suffix}");
        }
    }

    /// `enabled` 类型错误（字符串/数字）导致整段解析失败：`quota` 退化为 `None` 并留 WARN。
    #[tracing_test::traced_test]
    #[test]
    fn quota_enabled_wrong_type_drops_the_whole_segment() {
        for bad in [r#""true""#, "1", "{}"] {
            let body = format!(
                r#"{{"role_secret":"s","allowed_ips":[],
                  "quota":{{"active_limit":400,"connection_rate":40,"connection_burst":80,
                           "max_queued":40,"queue_timeout_ms":3000,"wake_rate":0,
                           "wake_burst":0,"flavor":"2cu","enabled":{bad}}}}}"#
            );
            let parsed: super::GetEndpointAccessControl = serde_json::from_str(&body).unwrap();
            assert!(
                parsed.quota.into_policy().is_none(),
                "a non-boolean enabled must drop the whole segment: {bad}"
            );
        }
        assert!(logs_contain("quota segment is malformed"));
    }

    /// 缺段（含整个 `quota` 键）时按「未启用」处理：`None`，不报错。
    #[test]
    fn missing_quota_segment_parses_as_none() {
        let body = r#"{"role_secret":"s","allowed_ips":[]}"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        assert!(parsed.quota.into_policy().is_none());
    }

    /// 段形状错误（缺字段/类型不符）退化为「未下发」并留 WARN；
    /// 反序列化本身无日志副作用，WARN 在业务层消费策略段时产生。
    #[tracing_test::traced_test]
    #[test]
    fn malformed_quota_segment_is_treated_as_not_delivered() {
        let body = r#"{"role_secret":"s","allowed_ips":[],
          "quota":{"active_limit":400,"connection_rate":40}}"#;
        let parsed: super::GetEndpointAccessControl = serde_json::from_str(body).unwrap();
        assert!(
            !logs_contain("quota segment is malformed"),
            "deserialization must not emit warning logs"
        );
        assert!(parsed.quota.into_policy().is_none());
        assert!(logs_contain("quota segment is malformed"));
    }

    #[test]
    fn parse_lakebase_keys_refresh_response() -> anyhow::Result<()> {
        // Standard applied response.
        let json = json!({
            "applied": true,
            "key_version": 1,
        });
        serde_json::from_str::<super::LakebaseKeysRefreshResponse>(&json.to_string())?;

        // Idempotent / already-fresh response (fields may be absent).
        serde_json::from_str::<super::LakebaseKeysRefreshResponse>("{}")?;
        serde_json::from_str::<super::LakebaseKeysRefreshResponse>(
            &json!({ "key_version": 2 }).to_string(),
        )?;

        Ok(())
    }
}
