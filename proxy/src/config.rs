use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Ok, bail, ensure};
use arc_swap::ArcSwapOption;
use camino::{Utf8Path, Utf8PathBuf};
use clap::ValueEnum;
use compute_api::spec::LocalProxySpec;
use remote_storage::RemoteStorageConfig;
use thiserror::Error;
use tokio::sync::Notify;
use tracing::{debug, error, info, warn};

use crate::auth::backend::jwt::JwkCache;
use crate::auth::backend::local::JWKS_ROLE_MAP;
use crate::control_plane::locks::ApiLocks;
use crate::control_plane::messages::{EndpointJwksResponse, JwksSettings};
use crate::ext::TaskExt;
use crate::intern::RoleNameInt;
use crate::rate_limiter::{RateLimitAlgorithm, RateLimiterConfig};
use crate::scram;
use crate::serverless::GlobalConnPoolOptions;
use crate::serverless::cancel_set::CancelSet;
#[cfg(feature = "rest_broker")]
use crate::serverless::rest::DbSchemaCache;
pub use crate::tls::server_config::{
    TlsConfig, TlsKeySource, configure_tls, configure_tls_with_key,
};
use crate::types::{Host, RoleName};

pub struct ProxyConfig {
    pub tls_config: ArcSwapOption<TlsConfig>,
    pub metric_collection: Option<MetricCollectionConfig>,
    pub http_config: HttpConfig,
    pub authentication_config: AuthenticationConfig,
    #[cfg(feature = "rest_broker")]
    pub rest_config: RestConfig,
    pub proxy_protocol_v2: ProxyProtocolV2,
    pub lakebase_key_refresh: bool,
    /// 抗滥用准入运行时（三层准入限制的组件、埋点与后台任务挂点）。
    pub admission: Arc<crate::admission::runtime::AdmissionRuntime>,
    pub handshake_timeout: Duration,
    pub wake_compute_retry_config: RetryConfig,
    pub connect_compute_locks: ApiLocks<Host>,
    pub connect_to_compute: ComputeConfig,
    pub greetings: String, // Greeting message sent to the client after connection establishment and contains session_id.
    #[cfg(feature = "testing")]
    pub disable_pg_session_jwt: bool,
}

pub struct ComputeConfig {
    pub retry: RetryConfig,
    pub tls: Arc<rustls::ClientConfig>,
    pub timeout: Duration,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq)]
pub enum ProxyProtocolV2 {
    /// Connection will error if PROXY protocol v2 header is missing
    Required,
    /// Connection will error if PROXY protocol v2 header is provided
    Rejected,
}

#[derive(Debug)]
pub struct MetricCollectionConfig {
    pub endpoint: reqwest::Url,
    pub interval: Duration,
    pub backup_metric_collection_config: MetricBackupCollectionConfig,
}

pub struct HttpConfig {
    pub accept_websockets: bool,
    pub pool_options: GlobalConnPoolOptions,
    pub cancel_set: CancelSet,
    pub client_conn_threshold: u64,
    pub max_request_size_bytes: usize,
    pub max_response_size_bytes: usize,
}

pub struct AuthenticationConfig {
    pub scram_thread_pool: Arc<scram::threadpool::ThreadPool>,
    pub scram_protocol_timeout: tokio::time::Duration,
    pub ip_allowlist_check_enabled: bool,
    pub is_vpc_acccess_proxy: bool,
    pub jwks_cache: JwkCache,
    pub is_auth_broker: bool,
    pub accept_jwts: bool,
    pub console_redirect_confirmation_timeout: tokio::time::Duration,
}

#[cfg(feature = "rest_broker")]
pub struct RestConfig {
    pub is_rest_broker: bool,
    pub db_schema_cache: Option<DbSchemaCache>,
    pub max_schema_size: usize,
    pub hostname_prefix: String,
}

#[derive(Debug)]
pub struct MetricBackupCollectionConfig {
    pub remote_storage_config: Option<RemoteStorageConfig>,
    pub chunk_size: usize,
}

pub fn remote_storage_from_toml(s: &str) -> anyhow::Result<RemoteStorageConfig> {
    RemoteStorageConfig::from_toml(&s.parse()?)
}

/// Helper for cmdline cache options parsing.
#[derive(Debug)]
pub struct CacheOptions {
    /// Max number of entries.
    pub size: Option<u64>,
    /// Entry's time-to-live.
    pub absolute_ttl: Option<Duration>,
    /// Entry's time-to-idle.
    pub idle_ttl: Option<Duration>,
}

impl CacheOptions {
    /// Default options for [`crate::cache::node_info::NodeInfoCache`].
    pub const CACHE_DEFAULT_OPTIONS: &'static str = "size=4000,idle_ttl=4m";

    /// Parse cache options passed via cmdline.
    /// Example: [`Self::CACHE_DEFAULT_OPTIONS`].
    fn parse(options: &str) -> anyhow::Result<Self> {
        let mut size = None;
        let mut absolute_ttl = None;
        let mut idle_ttl = None;

        for option in options.split(',') {
            let (key, value) = option
                .split_once('=')
                .with_context(|| format!("bad key-value pair: {option}"))?;

            match key {
                "size" => size = Some(value.parse()?),
                "absolute_ttl" | "ttl" => absolute_ttl = Some(humantime::parse_duration(value)?),
                "idle_ttl" | "tti" => idle_ttl = Some(humantime::parse_duration(value)?),
                unknown => bail!("unknown key: {unknown}"),
            }
        }

        Ok(Self {
            size,
            absolute_ttl,
            idle_ttl,
        })
    }

    pub fn moka<K, V, C>(
        &self,
        mut builder: moka::sync::CacheBuilder<K, V, C>,
    ) -> moka::sync::CacheBuilder<K, V, C> {
        if let Some(size) = self.size {
            builder = builder.max_capacity(size);
        }
        if let Some(ttl) = self.absolute_ttl {
            builder = builder.time_to_live(ttl);
        }
        if let Some(tti) = self.idle_ttl {
            builder = builder.time_to_idle(tti);
        }
        builder
    }
}

impl FromStr for CacheOptions {
    type Err = anyhow::Error;

    fn from_str(options: &str) -> Result<Self, Self::Err> {
        let error = || format!("failed to parse cache options '{options}'");
        Self::parse(options).with_context(error)
    }
}

/// Helper for cmdline cache options parsing.
#[derive(Debug)]
pub struct ProjectInfoCacheOptions {
    /// Max number of entries.
    pub size: u64,
    /// Entry's time-to-live.
    pub ttl: Duration,
    /// Max number of roles per endpoint.
    pub max_roles: u64,
    /// Gc interval.
    pub gc_interval: Duration,
    /// C4：`auth_guard` 段独立快照的 TTL。默认 60s，取值须在 10s..=300s；
    /// `None`（`auth_guard_ttl=off`）关闭快照，读取路径回到整条端点缓存的旧行为。
    pub auth_guard_ttl: Option<Duration>,
}

impl ProjectInfoCacheOptions {
    /// Default options for [`crate::cache::project_info::ProjectInfoCache`].
    pub const CACHE_DEFAULT_OPTIONS: &'static str =
        "size=10000,ttl=4m,max_roles=10,gc_interval=60m,auth_guard_ttl=60s";

    /// Parse cache options passed via cmdline.
    /// Example: [`Self::CACHE_DEFAULT_OPTIONS`].
    fn parse(options: &str) -> anyhow::Result<Self> {
        let mut size = None;
        let mut ttl = None;
        let mut max_roles = None;
        let mut gc_interval = None;
        let mut auth_guard_ttl = Some(Duration::from_secs(60));

        for option in options.split(',') {
            let (key, value) = option
                .split_once('=')
                .with_context(|| format!("bad key-value pair: {option}"))?;

            match key {
                "size" => size = Some(value.parse()?),
                "ttl" => ttl = Some(humantime::parse_duration(value)?),
                "max_roles" => max_roles = Some(value.parse()?),
                "gc_interval" => gc_interval = Some(humantime::parse_duration(value)?),
                "auth_guard_ttl" => auth_guard_ttl = parse_auth_guard_ttl(value)?,
                // 未知键只告警并保留默认值，不让整串解析失败：回滚是配置类变更最需要的一次
                // 操作，而部署侧显式传参或共用 values 常把新版本的选项串原样带到回滚目标上，
                // 旧镜像不认识其中新增的键——整串解析失败会把启动和回滚一起堵掉。已识别键照常
                // 解析，未知键的值被忽略、它对应的默认值保留。
                unknown => warn!(
                    event = "project_info_cache_options_unknown_key",
                    key = unknown,
                    "unknown cache option key ignored; keeping its default value"
                ),
            }
        }

        // TTL doesn't matter if cache is always empty.
        if let Some(0) = size {
            ttl.get_or_insert(Duration::default());
        }

        Ok(Self {
            size: size.context("missing `size`")?,
            ttl: ttl.context("missing `ttl`")?,
            max_roles: max_roles.context("missing `max_roles`")?,
            gc_interval: gc_interval.context("missing `gc_interval`")?,
            auth_guard_ttl,
        })
    }
}

/// 解析 `auth_guard_ttl`：`off` 关闭独立快照；其余取值必须落在 10s..=300s。
fn parse_auth_guard_ttl(value: &str) -> anyhow::Result<Option<Duration>> {
    if value == "off" {
        return Ok(None);
    }
    let ttl = humantime::parse_duration(value)?;
    anyhow::ensure!(
        (Duration::from_secs(10)..=Duration::from_secs(300)).contains(&ttl),
        "auth_guard_ttl must be within 10s..=300s, or `off`"
    );
    Ok(Some(ttl))
}

impl FromStr for ProjectInfoCacheOptions {
    type Err = anyhow::Error;

    fn from_str(options: &str) -> Result<Self, Self::Err> {
        let error = || format!("failed to parse cache options '{options}'");
        Self::parse(options).with_context(error)
    }
}

/// This is a config for connect to compute and wake compute.
#[derive(Clone, Copy, Debug)]
pub struct RetryConfig {
    /// Number of times we should retry.
    pub max_retries: u32,
    /// Retry duration is base_delay * backoff_factor ^ n, where n starts at 0
    pub base_delay: tokio::time::Duration,
    /// Exponential base for retry wait duration
    pub backoff_factor: f64,
}

impl RetryConfig {
    // Default options for RetryConfig.

    /// Total delay for 5 retries with 200ms base delay and 2 backoff factor is about 6s.
    pub const CONNECT_TO_COMPUTE_DEFAULT_VALUES: &'static str =
        "num_retries=5,base_retry_wait_duration=200ms,retry_wait_exponent_base=2";
    /// Total delay for 8 retries with 100ms base delay and 1.6 backoff factor is about 7s.
    /// Cplane has timeout of 60s on each request. 8m7s in total.
    pub const WAKE_COMPUTE_DEFAULT_VALUES: &'static str =
        "num_retries=8,base_retry_wait_duration=100ms,retry_wait_exponent_base=1.6";

    /// Parse retry options passed via cmdline.
    /// Example: [`Self::CONNECT_TO_COMPUTE_DEFAULT_VALUES`].
    pub fn parse(options: &str) -> anyhow::Result<Self> {
        let mut num_retries = None;
        let mut base_retry_wait_duration = None;
        let mut retry_wait_exponent_base = None;

        for option in options.split(',') {
            let (key, value) = option
                .split_once('=')
                .with_context(|| format!("bad key-value pair: {option}"))?;

            match key {
                "num_retries" => num_retries = Some(value.parse()?),
                "base_retry_wait_duration" => {
                    base_retry_wait_duration = Some(humantime::parse_duration(value)?);
                }
                "retry_wait_exponent_base" => retry_wait_exponent_base = Some(value.parse()?),
                unknown => bail!("unknown key: {unknown}"),
            }
        }

        Ok(Self {
            max_retries: num_retries.context("missing `num_retries`")?,
            base_delay: base_retry_wait_duration.context("missing `base_retry_wait_duration`")?,
            backoff_factor: retry_wait_exponent_base
                .context("missing `retry_wait_exponent_base`")?,
        })
    }
}

/// Helper for cmdline cache options parsing.
#[derive(serde::Deserialize)]
pub struct ConcurrencyLockOptions {
    /// The number of shards the lock map should have
    pub shards: usize,
    /// The number of allowed concurrent requests for each endpoitn
    #[serde(flatten)]
    pub limiter: RateLimiterConfig,
    /// Garbage collection epoch
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub epoch: Duration,
    /// Lock timeout
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub timeout: Duration,
}

impl ConcurrencyLockOptions {
    /// Default options for [`crate::control_plane::client::ApiLocks`].
    pub const DEFAULT_OPTIONS_WAKE_COMPUTE_LOCK: &'static str = "permits=0";
    /// Default options for [`crate::control_plane::client::ApiLocks`].
    pub const DEFAULT_OPTIONS_CONNECT_COMPUTE_LOCK: &'static str =
        "shards=64,permits=100,epoch=10m,timeout=10ms";

    // pub const DEFAULT_OPTIONS_WAKE_COMPUTE_LOCK: &'static str = "shards=32,permits=4,epoch=10m,timeout=1s";

    /// Parse lock options passed via cmdline.
    /// Example: [`Self::DEFAULT_OPTIONS_WAKE_COMPUTE_LOCK`].
    fn parse(options: &str) -> anyhow::Result<Self> {
        let options = options.trim();
        if options.starts_with('{') && options.ends_with('}') {
            return Ok(serde_json::from_str(options)?);
        }

        let mut shards = None;
        let mut permits = None;
        let mut epoch = None;
        let mut timeout = None;

        for option in options.split(',') {
            let (key, value) = option
                .split_once('=')
                .with_context(|| format!("bad key-value pair: {option}"))?;

            match key {
                "shards" => shards = Some(value.parse()?),
                "permits" => permits = Some(value.parse()?),
                "epoch" => epoch = Some(humantime::parse_duration(value)?),
                "timeout" => timeout = Some(humantime::parse_duration(value)?),
                unknown => bail!("unknown key: {unknown}"),
            }
        }

        // these dont matter if lock is disabled
        if let Some(0) = permits {
            timeout = Some(Duration::default());
            epoch = Some(Duration::default());
            shards = Some(2);
        }

        let permits = permits.context("missing `permits`")?;
        let out = Self {
            shards: shards.context("missing `shards`")?,
            limiter: RateLimiterConfig {
                algorithm: RateLimitAlgorithm::Fixed,
                initial_limit: permits,
            },
            epoch: epoch.context("missing `epoch`")?,
            timeout: timeout.context("missing `timeout`")?,
        };

        ensure!(out.shards > 1, "shard count must be > 1");
        ensure!(
            out.shards.is_power_of_two(),
            "shard count must be a power of two"
        );

        Ok(out)
    }
}

impl FromStr for ConcurrencyLockOptions {
    type Err = anyhow::Error;

    fn from_str(options: &str) -> Result<Self, Self::Err> {
        let error = || format!("failed to parse cache lock options '{options}'");
        Self::parse(options).with_context(error)
    }
}

#[derive(Error, Debug)]
pub(crate) enum RefreshConfigError {
    #[error(transparent)]
    Read(#[from] std::io::Error),
    #[error(transparent)]
    Parse(#[from] serde_json::Error),
    #[error(transparent)]
    Validate(anyhow::Error),
    #[error(transparent)]
    Tls(anyhow::Error),
}

pub(crate) async fn refresh_config_loop(config: &ProxyConfig, path: Utf8PathBuf, rx: Arc<Notify>) {
    let mut init = true;
    loop {
        rx.notified().await;

        match refresh_config_inner(config, &path).await {
            std::result::Result::Ok(()) => {}
            // don't log for file not found errors if this is the first time we are checking
            // for computes that don't use local_proxy, this is not an error.
            Err(RefreshConfigError::Read(e))
                if init && e.kind() == std::io::ErrorKind::NotFound =>
            {
                debug!(error=?e, ?path, "could not read config file");
            }
            Err(RefreshConfigError::Tls(e)) => {
                error!(error=?e, ?path, "could not read TLS certificates");
            }
            Err(e) => {
                error!(error=?e, ?path, "could not read config file");
            }
        }

        init = false;
    }
}

pub(crate) async fn refresh_config_inner(
    config: &ProxyConfig,
    path: &Utf8Path,
) -> Result<(), RefreshConfigError> {
    let bytes = tokio::fs::read(&path).await?;
    let data: LocalProxySpec = serde_json::from_slice(&bytes)?;

    let mut jwks_set = vec![];

    fn parse_jwks_settings(jwks: compute_api::spec::JwksSettings) -> anyhow::Result<JwksSettings> {
        let mut jwks_url = url::Url::from_str(&jwks.jwks_url).context("parsing JWKS url")?;

        ensure!(
            jwks_url.has_authority()
                && (jwks_url.scheme() == "http" || jwks_url.scheme() == "https"),
            "Invalid JWKS url. Must be HTTP",
        );

        ensure!(
            jwks_url.host().is_some_and(|h| h != url::Host::Domain("")),
            "Invalid JWKS url. No domain listed",
        );

        // clear username, password and ports
        jwks_url
            .set_username("")
            .expect("url can be a base and has a valid host and is not a file. should not error");
        jwks_url
            .set_password(None)
            .expect("url can be a base and has a valid host and is not a file. should not error");
        // local testing is hard if we need to have a specific restricted port
        if cfg!(not(feature = "testing")) {
            jwks_url.set_port(None).expect(
                "url can be a base and has a valid host and is not a file. should not error",
            );
        }

        // clear query params
        jwks_url.set_fragment(None);
        jwks_url.query_pairs_mut().clear().finish();

        if jwks_url.scheme() != "https" {
            // local testing is hard if we need to set up https support.
            if cfg!(not(feature = "testing")) {
                jwks_url
                    .set_scheme("https")
                    .expect("should not error to set the scheme to https if it was http");
            } else {
                warn!(scheme = jwks_url.scheme(), "JWKS url is not HTTPS");
            }
        }

        Ok(JwksSettings {
            id: jwks.id,
            jwks_url,
            _provider_name: jwks.provider_name,
            jwt_audience: jwks.jwt_audience,
            role_names: jwks
                .role_names
                .into_iter()
                .map(RoleName::from)
                .map(|s| RoleNameInt::from(&s))
                .collect(),
        })
    }

    for jwks in data.jwks.into_iter().flatten() {
        jwks_set.push(parse_jwks_settings(jwks).map_err(RefreshConfigError::Validate)?);
    }

    info!("successfully loaded new config");
    JWKS_ROLE_MAP.store(Some(Arc::new(EndpointJwksResponse { jwks: jwks_set })));

    if let Some(tls_config) = data.tls {
        let tls_config = tokio::task::spawn_blocking(move || {
            crate::tls::server_config::configure_tls(
                tls_config.key_path.as_ref(),
                tls_config.cert_path.as_ref(),
                None,
                false,
            )
        })
        .await
        .propagate_task_panic()
        .map_err(RefreshConfigError::Tls)?;
        config.tls_config.store(Some(Arc::new(tls_config)));
    }

    std::result::Result::Ok(())
}

/// 抗滥用准入的进程级参数。
///
/// 握手预算与认证失败预算只有这一个来源：阶段超时、报文上限与失败预算全部取自本结构。
#[derive(Clone, Debug)]
pub struct PublicAccessConfig {
    pub per_ip_limit: u32,
    /// 进程级未认证并发上限：单进程「已 accept、未完成认证」的连接总数。
    ///
    /// 与按来源 IP 的上限是两个维度：本上限只用进程内原子计数判定（不读共享 Redis），
    /// 挡住的是「大量来源 IP 各建少量连接」这类按 IP 分桶拦不住的洪泛。
    pub unauth_global_limit: u32,
    pub ip_counter_ttl: Duration,
    pub handshake_tls_timeout: Duration,
    pub handshake_startup_timeout: Duration,
    pub handshake_auth_timeout: Duration,
    pub handshake_max_startup_bytes: usize,
    pub handshake_max_auth_bytes: usize,
    pub auth_per_ip_failures_per_min: u32,
    /// console-redirect 入口的来源 IP 认证失败预算（独立维度，只作用于该入口）。
    ///
    /// console 入口没有口令校验，确认超时会被控制台变慢、用户放弃与连接池整点超时批量触发，
    /// 因此单独计数、单独给阈值，不进口令失败的 `auth_per_ip_failures_per_min`。
    pub auth_console_per_ip_failures_per_min: u32,
    pub auth_per_db_user_failures_per_min: u32,
    pub auth_per_db_failures_per_min: u32,
    pub auth_backoff_base_ms: u64,
    pub auth_backoff_max_ms: u64,
    pub auth_fail_delay_base_ms: u64,
    pub auth_backoff_threshold: u32,
    pub redis_command_timeout: Duration,
    /// 连接配额（认证后活跃会话配额）的进程默认参数；`active_limit = 0` 表示进程默认关闭，
    /// 控制面 `quota.enabled=true` 且下发有效上限或 Redis 应急覆盖键开启时仍可启用。
    pub conn_quota: crate::admission::conn_quota::ConnQuotaConfig,
}

impl Default for PublicAccessConfig {
    fn default() -> Self {
        Self {
            per_ip_limit: 50,
            unauth_global_limit: crate::admission::unauth_global::DEFAULT_UNAUTH_GLOBAL_LIMIT,
            ip_counter_ttl: Duration::from_secs(30),
            handshake_tls_timeout: Duration::from_secs(10),
            handshake_startup_timeout: Duration::from_secs(5),
            handshake_auth_timeout: Duration::from_secs(10),
            handshake_max_startup_bytes: 10 * 1024,
            handshake_max_auth_bytes: 10 * 1024,
            auth_per_ip_failures_per_min: 10,
            auth_console_per_ip_failures_per_min: 30,
            auth_per_db_user_failures_per_min: 10,
            auth_per_db_failures_per_min: 100,
            auth_backoff_base_ms: 100,
            auth_backoff_max_ms: 5000,
            auth_fail_delay_base_ms: 100,
            auth_backoff_threshold: 3,
            redis_command_timeout: Duration::from_millis(200),
            conn_quota: crate::admission::conn_quota::ConnQuotaConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rate_limiter::Aimd;

    #[test]
    fn test_parse_cache_options() -> anyhow::Result<()> {
        let CacheOptions {
            size,
            absolute_ttl,
            idle_ttl: _,
        } = "size=4096,ttl=5min".parse()?;
        assert_eq!(size, Some(4096));
        assert_eq!(absolute_ttl, Some(Duration::from_secs(5 * 60)));

        let CacheOptions {
            size,
            absolute_ttl,
            idle_ttl: _,
        } = "ttl=4m,size=2".parse()?;
        assert_eq!(size, Some(2));
        assert_eq!(absolute_ttl, Some(Duration::from_secs(4 * 60)));

        let CacheOptions {
            size,
            absolute_ttl,
            idle_ttl: _,
        } = "size=0,ttl=1s".parse()?;
        assert_eq!(size, Some(0));
        assert_eq!(absolute_ttl, Some(Duration::from_secs(1)));

        let CacheOptions {
            size,
            absolute_ttl,
            idle_ttl: _,
        } = "size=0".parse()?;
        assert_eq!(size, Some(0));
        assert_eq!(absolute_ttl, None);

        Ok(())
    }

    #[test]
    fn test_parse_lock_options() -> anyhow::Result<()> {
        let ConcurrencyLockOptions {
            epoch,
            limiter,
            shards,
            timeout,
        } = "shards=32,permits=4,epoch=10m,timeout=1s".parse()?;
        assert_eq!(epoch, Duration::from_secs(10 * 60));
        assert_eq!(timeout, Duration::from_secs(1));
        assert_eq!(shards, 32);
        assert_eq!(limiter.initial_limit, 4);
        assert_eq!(limiter.algorithm, RateLimitAlgorithm::Fixed);

        let ConcurrencyLockOptions {
            epoch,
            limiter,
            shards,
            timeout,
        } = "epoch=60s,shards=16,timeout=100ms,permits=8".parse()?;
        assert_eq!(epoch, Duration::from_secs(60));
        assert_eq!(timeout, Duration::from_millis(100));
        assert_eq!(shards, 16);
        assert_eq!(limiter.initial_limit, 8);
        assert_eq!(limiter.algorithm, RateLimitAlgorithm::Fixed);

        let ConcurrencyLockOptions {
            epoch,
            limiter,
            shards,
            timeout,
        } = "permits=0".parse()?;
        assert_eq!(epoch, Duration::ZERO);
        assert_eq!(timeout, Duration::ZERO);
        assert_eq!(shards, 2);
        assert_eq!(limiter.initial_limit, 0);
        assert_eq!(limiter.algorithm, RateLimitAlgorithm::Fixed);

        Ok(())
    }

    #[test]
    fn test_parse_json_lock_options() -> anyhow::Result<()> {
        let ConcurrencyLockOptions {
            epoch,
            limiter,
            shards,
            timeout,
        } = r#"{"shards":32,"initial_limit":44,"aimd":{"min":5,"max":500,"inc":10,"dec":0.9,"utilisation":0.8},"epoch":"10m","timeout":"1s"}"#
            .parse()?;
        assert_eq!(epoch, Duration::from_secs(10 * 60));
        assert_eq!(timeout, Duration::from_secs(1));
        assert_eq!(shards, 32);
        assert_eq!(limiter.initial_limit, 44);
        assert_eq!(
            limiter.algorithm,
            RateLimitAlgorithm::Aimd {
                conf: Aimd {
                    min: 5,
                    max: 500,
                    dec: 0.9,
                    inc: 10,
                    utilisation: 0.8
                }
            },
        );

        Ok(())
    }
}
