use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use arc_swap::ArcSwapOption;
#[cfg(any(test, feature = "testing"))]
use camino::Utf8PathBuf;
use futures::future::Either;
use itertools::{Itertools, Position};
use rand::Rng;
use remote_storage::RemoteStorageConfig;
use tokio::net::TcpListener;
#[cfg(any(test, feature = "testing"))]
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use utils::sentry_init::init_sentry;
use utils::{project_build_tag, project_git_version};
use zeroize::Zeroizing;

use crate::admission::AdmissionConfig;
use crate::admission::runtime::AdmissionRuntime;
use crate::auth::backend::jwt::JwkCache;
#[cfg(any(test, feature = "testing"))]
use crate::auth::backend::local::LocalBackend;
use crate::auth::backend::{ConsoleRedirectBackend, MaybeOwned};
use crate::batch::BatchQueue;
use crate::cancellation::{CancellationHandler, CancellationProcessor};
#[cfg(feature = "rest_broker")]
use crate::config::RestConfig;
#[cfg(any(test, feature = "testing"))]
use crate::config::refresh_config_loop;
use crate::config::{
    self, AuthenticationConfig, CacheOptions, ComputeConfig, HttpConfig, ProjectInfoCacheOptions,
    ProxyConfig, ProxyProtocolV2, PublicAccessConfig, remote_storage_from_toml,
};
use crate::context::parquet::ParquetUploadArgs;
use crate::http::health_server::AppMetrics;
use crate::metrics::{Metrics, ServiceInfo};
use crate::rate_limiter::{EndpointRateLimiter, RateBucketInfo, WakeComputeRateLimiter};
use crate::redis::connection_with_credentials_provider::ConnectionWithCredentialsProvider;
use crate::redis::kv_ops::RedisKVClient;
use crate::redis::{elasticache, notifications};
use crate::scram::threadpool::ThreadPool;
use crate::serverless::GlobalConnPoolOptions;
use crate::serverless::cancel_set::CancelSet;
#[cfg(feature = "rest_broker")]
use crate::serverless::rest::DbSchemaCache;
use crate::tls::client_config::compute_client_config_with_root_certs;
use crate::url::ApiUrl;
use crate::{auth, control_plane, http, serverless, usage_metrics};

project_git_version!(GIT_VERSION);
project_build_tag!(BUILD_TAG);

use clap::{Parser, ValueEnum};

#[derive(Clone, Debug, ValueEnum)]
#[clap(rename_all = "kebab-case")]
enum AuthBackendType {
    #[clap(alias("cplane-v1"))]
    ControlPlane,

    #[clap(alias("link"))]
    ConsoleRedirect,

    #[cfg(any(test, feature = "testing"))]
    Postgres,

    #[cfg(any(test, feature = "testing"))]
    Local,
}

/// Neon proxy/router
/// `--admission-*`：抗滥用准入的进程级参数（运行期以 I-1 下发段为准）。
#[derive(Debug, Clone, clap::Args)]
struct AdmissionCliArgs {
    /// 未认证连接按来源 IP 的上限（1—1000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_PER_IP_LIMIT",
        default_value_t = 50,
        value_parser = super::admission_args::per_ip_limit_parser()
    )]
    admission_per_ip_limit: u32,
    /// 进程级未认证并发上限：单进程「已 accept、未完成认证」的连接总数（64—65536）
    ///
    /// 与按来源 IP 的上限是两个互不替代的维度：它只用进程内原子计数判定（不读共享 Redis），
    /// 挡住的是大量来源 IP 各建少量连接、按 IP 分桶都未达限的洪泛。
    #[clap(
        long,
        env = "PROXY_ADMISSION_UNAUTH_GLOBAL_LIMIT",
        default_value_t = crate::admission::unauth_global::DEFAULT_UNAUTH_GLOBAL_LIMIT,
        value_parser = super::admission_args::unauth_global_limit_parser()
    )]
    admission_unauth_global_limit: u32,
    /// 未认证 IP 计数键 TTL（毫秒，不小于 1000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_IP_COUNTER_TTL_MS",
        default_value_t = 30_000,
        value_parser = crate::rate_limiter::unauth_renewal::ip_counter_ttl_ms_parser()
    )]
    admission_ip_counter_ttl_ms: u64,
    /// TLS 阶段超时（毫秒，1000—30000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_TLS_TIMEOUT_MS",
        default_value_t = 10_000,
        value_parser = super::admission_args::tls_timeout_ms_parser()
    )]
    admission_tls_timeout_ms: u64,
    /// Startup 阶段超时（毫秒，1000—15000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_STARTUP_TIMEOUT_MS",
        default_value_t = 5_000,
        value_parser = super::admission_args::startup_timeout_ms_parser()
    )]
    admission_startup_timeout_ms: u64,
    /// 认证阶段超时（毫秒，1000—30000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_AUTH_TIMEOUT_MS",
        default_value_t = 10_000,
        value_parser = super::admission_args::auth_timeout_ms_parser()
    )]
    admission_auth_timeout_ms: u64,
    /// Startup 报文长度上限（字节，1024—65536，默认 10240）
    #[clap(
        long,
        env = "PROXY_ADMISSION_MAX_STARTUP_BYTES",
        default_value_t = 10240,
        value_parser = super::admission_args::max_startup_bytes_parser()
    )]
    admission_max_startup_bytes: usize,
    /// 认证报文长度上限（字节，1024—65536，默认 10240）
    #[clap(
        long,
        env = "PROXY_ADMISSION_MAX_AUTH_BYTES",
        default_value_t = 10240,
        value_parser = super::admission_args::max_auth_bytes_parser()
    )]
    admission_max_auth_bytes: usize,
    /// 认证失败退避基线（毫秒，10—1000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_BACKOFF_BASE_MS",
        default_value_t = 100,
        value_parser = super::admission_args::backoff_base_ms_parser()
    )]
    admission_backoff_base_ms: u64,
    /// 认证失败退避上限（毫秒，100—10000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_BACKOFF_MAX_MS",
        default_value_t = 5000,
        value_parser = super::admission_args::backoff_max_ms_parser()
    )]
    admission_backoff_max_ms: u64,
    /// 触发退避的失败次数阈值（1—100）
    #[clap(
        long,
        env = "PROXY_ADMISSION_BACKOFF_THRESHOLD",
        default_value_t = 3,
        value_parser = super::admission_args::backoff_threshold_parser()
    )]
    admission_backoff_threshold: u32,
    /// 认证失败预算：按来源 IP 每分钟（1—100）
    #[clap(
        long,
        env = "PROXY_ADMISSION_AUTH_PER_IP_FAILURES_PER_MIN",
        default_value_t = 10,
        value_parser = super::admission_args::auth_per_ip_failures_per_min_parser()
    )]
    admission_auth_per_ip_failures_per_min: u32,
    /// console-redirect 入口的认证失败预算：按来源 IP 每分钟（独立维度，1—1000）
    ///
    /// 该入口没有口令校验，控制台变慢、用户放弃与连接池整点超时都会表现为确认超时；这些
    /// 失败记独立维度、用更高阈值，避免锁死同一 NAT 出口上口令正确的 TCP 连接。
    #[clap(
        long,
        env = "PROXY_ADMISSION_AUTH_CONSOLE_PER_IP_FAILURES_PER_MIN",
        default_value_t = 30,
        value_parser = clap::value_parser!(u32).range(1..=1000)
    )]
    admission_auth_console_per_ip_failures_per_min: u32,
    /// 认证失败预算：按「库:角色」每分钟（1—200）
    #[clap(
        long,
        env = "PROXY_ADMISSION_AUTH_PER_DB_USER_FAILURES_PER_MIN",
        default_value_t = 10,
        value_parser = super::admission_args::auth_per_db_user_failures_per_min_parser()
    )]
    admission_auth_per_db_user_failures_per_min: u32,
    /// 认证失败预算：按库每分钟（10—5000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_AUTH_PER_DB_FAILURES_PER_MIN",
        default_value_t = 100,
        value_parser = super::admission_args::auth_per_db_failures_per_min_parser()
    )]
    admission_auth_per_db_failures_per_min: u32,
    /// 认证失败的统一基础延迟（毫秒，与指数退避叠加时取较大值，0—10000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_AUTH_FAIL_DELAY_BASE_MS",
        default_value_t = 100,
        value_parser = super::admission_args::auth_fail_delay_base_ms_parser()
    )]
    admission_auth_fail_delay_base_ms: u64,
    /// Redis 单次脚本超时（毫秒，默认 200，50—5000）
    #[clap(
        long,
        env = "PROXY_ADMISSION_REDIS_TIMEOUT_MS",
        default_value_t = 200,
        value_parser = super::admission_args::redis_timeout_ms_parser()
    )]
    admission_redis_timeout_ms: u64,
    /// 共享 Redis URL（准入租约/IP 计数/失败计数；未配置 = 本地账本 fail-closed 模式）
    #[clap(long, env = "PROXY_ADMISSION_REDIS_URL")]
    admission_redis_url: Option<String>,
    /// 连接配额（认证后活跃会话配额）参数组
    #[clap(flatten)]
    conn_quota: super::conn_quota_args::ConnQuotaCliArgs,
}

impl AdmissionCliArgs {
    /// 逐字段映射成 `PublicAccessConfig`：每个准入参数都必须有对应的 CLI/env 入口，
    /// 不再用 `..PublicAccessConfig::default()` 兜住未接线的字段（否则部署侧无法按实例规模调整）。
    fn to_config(&self) -> PublicAccessConfig {
        PublicAccessConfig {
            per_ip_limit: self.admission_per_ip_limit,
            unauth_global_limit: self.admission_unauth_global_limit,
            ip_counter_ttl: std::time::Duration::from_millis(self.admission_ip_counter_ttl_ms),
            handshake_tls_timeout: std::time::Duration::from_millis(self.admission_tls_timeout_ms),
            handshake_startup_timeout: std::time::Duration::from_millis(
                self.admission_startup_timeout_ms,
            ),
            handshake_auth_timeout: std::time::Duration::from_millis(
                self.admission_auth_timeout_ms,
            ),
            handshake_max_startup_bytes: self.admission_max_startup_bytes,
            handshake_max_auth_bytes: self.admission_max_auth_bytes,
            auth_per_ip_failures_per_min: self.admission_auth_per_ip_failures_per_min,
            auth_console_per_ip_failures_per_min: self
                .admission_auth_console_per_ip_failures_per_min,
            auth_per_db_user_failures_per_min: self.admission_auth_per_db_user_failures_per_min,
            auth_per_db_failures_per_min: self.admission_auth_per_db_failures_per_min,
            auth_backoff_base_ms: self.admission_backoff_base_ms,
            auth_backoff_max_ms: self.admission_backoff_max_ms,
            auth_fail_delay_base_ms: self.admission_auth_fail_delay_base_ms,
            auth_backoff_threshold: self.admission_backoff_threshold,
            redis_command_timeout: std::time::Duration::from_millis(
                self.admission_redis_timeout_ms,
            ),
            conn_quota: self.conn_quota.to_config(),
        }
    }
}
#[derive(Parser)]
#[command(version = GIT_VERSION, about)]
struct ProxyCliArgs {
    /// Name of the region this proxy is deployed in
    #[clap(long, default_value_t = String::new())]
    region: String,
    /// listen for incoming client connections on ip:port
    #[clap(short, long, default_value = "127.0.0.1:4432")]
    proxy: SocketAddr,
    #[clap(value_enum, long, default_value_t = AuthBackendType::ConsoleRedirect)]
    auth_backend: AuthBackendType,
    /// Path of the local proxy config file (used for local-file auth backend)
    #[clap(long, default_value = "./local_proxy.json")]
    #[cfg(any(test, feature = "testing"))]
    config_path: Utf8PathBuf,
    /// listen for management callback connection on ip:port
    #[clap(short, long, default_value = "127.0.0.1:7000")]
    mgmt: SocketAddr,
    /// listen for incoming http connections (metrics, etc) on ip:port
    #[clap(long, default_value = "127.0.0.1:7001")]
    http: SocketAddr,
    /// listen for incoming wss connections on ip:port
    #[clap(long)]
    wss: Option<SocketAddr>,
    /// redirect unauthenticated users to the given uri in case of console redirect auth
    #[clap(short, long, default_value = "http://localhost:3000/psql_session/")]
    uri: String,
    /// cloud API endpoint for authenticating users
    #[clap(
        short,
        long,
        default_value = "http://localhost:3000/authenticate_proxy_request/"
    )]
    auth_endpoint: String,
    /// JWT used to connect to control plane.
    #[clap(
        long,
        value_name = "JWT",
        default_value = "",
        env = "NEON_PROXY_TO_CONTROLPLANE_TOKEN"
    )]
    control_plane_token: Arc<str>,
    /// if this is not local proxy, this toggles whether we accept jwt or passwords for http
    #[clap(long, default_value_t = false, value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
    is_auth_broker: bool,
    /// Enable the LakeBase DB-encryption key refresh trigger (path B).
    ///
    /// When enabled, the proxy sends a `POST /internal/lakebase-keys/refresh`
    /// request to the jobserver whenever a pg client connects directly to a
    /// LakeBase database, so the jobserver can re-issue the DEK once its
    /// freshness window (≈1h) has lapsed. The proxy only triggers the refresh;
    /// it never touches the DEK plaintext. Disabled by default.
    #[clap(long, default_value_t = false, value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
    lakebase_key_refresh: bool,
    /// Base URL of the jobserver API used for the LakeBase DEK key-refresh
    /// trigger (`POST /internal/lakebase-keys/refresh`). The key-refresh
    /// routes live at the jobserver root, not under the `/internal/proxy`
    /// prefix of `--auth-endpoint`, so this must point at the jobserver root.
    /// Defaults to `--auth-endpoint` with a trailing `/internal/proxy` suffix
    /// stripped.
    #[clap(long)]
    lakebase_keys_endpoint: Option<String>,
    /// path to TLS key for client postgres connections
    ///
    /// tls-key and tls-cert are for backwards compatibility, we can put all certs in one dir
    #[clap(short = 'k', long, alias = "ssl-key")]
    tls_key: Option<PathBuf>,
    /// path to TLS cert for client postgres connections
    ///
    /// tls-key and tls-cert are for backwards compatibility, we can put all certs in one dir
    #[clap(short = 'c', long, alias = "ssl-cert")]
    tls_cert: Option<PathBuf>,
    /// Allow writing TLS session keys to the given file pointed to by the environment variable `SSLKEYLOGFILE`.
    #[clap(long, alias = "allow-ssl-keylogfile")]
    allow_tls_keylogfile: bool,
    /// path to directory with TLS certificates for client postgres connections
    #[clap(long)]
    certs_dir: Option<PathBuf>,
    /// timeout for the TLS handshake
    #[clap(long, default_value = "15s", value_parser = humantime::parse_duration)]
    handshake_timeout: tokio::time::Duration,
    /// cache for `wake_compute` api method (use `size=0` to disable)
    #[clap(long, default_value = config::CacheOptions::CACHE_DEFAULT_OPTIONS)]
    wake_compute_cache: String,
    /// lock for `wake_compute` api method. example: "shards=32,permits=4,epoch=10m,timeout=1s". (use `permits=0` to disable).
    #[clap(long, default_value = config::ConcurrencyLockOptions::DEFAULT_OPTIONS_WAKE_COMPUTE_LOCK)]
    wake_compute_lock: String,
    /// lock for `connect_compute` api method. example: "shards=32,permits=4,epoch=10m,timeout=1s". (use `permits=0` to disable).
    #[clap(long, default_value = config::ConcurrencyLockOptions::DEFAULT_OPTIONS_CONNECT_COMPUTE_LOCK)]
    connect_compute_lock: String,
    #[clap(flatten)]
    sql_over_http: SqlOverHttpArgs,
    /// timeout for scram authentication protocol
    #[clap(long, default_value = "15s", value_parser = humantime::parse_duration)]
    scram_protocol_timeout: tokio::time::Duration,
    /// size of the threadpool for password hashing
    #[clap(long, default_value_t = 4)]
    scram_thread_pool_size: u8,
    /// Endpoint rate limiter max number of requests per second.
    ///
    /// Provided in the form `<Requests Per Second>@<Bucket Duration Size>`.
    /// Can be given multiple times for different bucket sizes.
    #[clap(long, default_values_t = RateBucketInfo::DEFAULT_ENDPOINT_SET)]
    endpoint_rps_limit: Vec<RateBucketInfo>,
    /// Wake compute rate limiter max number of requests per second.
    #[clap(long, default_values_t = RateBucketInfo::DEFAULT_SET)]
    wake_compute_limit: Vec<RateBucketInfo>,
    /// Cancellation channel size (max queue size for redis kv client)
    #[clap(long, default_value_t = 1024)]
    cancellation_ch_size: usize,
    /// Cancellation ops batch size for redis
    #[clap(long, default_value_t = 8)]
    cancellation_batch_size: usize,
    /// redis url for plain authentication
    #[clap(long, alias("redis-notifications"))]
    redis_plain: Option<String>,
    /// what from the available authentications type to use for redis. Supported are "irsa" and "plain".
    #[clap(long, default_value = "irsa")]
    redis_auth_type: String,
    /// Use the Redis Cluster client (handles MOVED redirects). Required for
    /// cluster-mode Redis such as the LakeBase Redis deployment.
    #[clap(long, default_value_t = false)]
    redis_cluster: bool,
    /// redis host for irsa authentication
    #[clap(long)]
    redis_host: Option<String>,
    /// redis port for irsa authentication
    #[clap(long)]
    redis_port: Option<u16>,
    /// redis cluster name for irsa authentication
    #[clap(long)]
    redis_cluster_name: Option<String>,
    /// redis user_id for irsa authentication
    #[clap(long)]
    redis_user_id: Option<String>,
    /// aws region for irsa authentication
    #[clap(long, default_value_t = String::new())]
    aws_region: String,
    /// cache for `project_info` (use `size=0` to disable)
    #[clap(long, default_value = config::ProjectInfoCacheOptions::CACHE_DEFAULT_OPTIONS)]
    project_info_cache: String,
    /// cache for all valid endpoints
    // TODO: remove after a couple of releases.
    #[clap(long, default_value_t = String::new())]
    #[deprecated]
    endpoint_cache_config: String,
    #[clap(flatten)]
    parquet_upload: ParquetUploadArgs,

    /// 抗滥用准入参数组（--admission-*）
    #[clap(flatten)]
    admission: AdmissionCliArgs,

    /// http endpoint to receive periodic metric updates
    #[clap(long)]
    metric_collection_endpoint: Option<String>,
    /// how often metrics should be sent to a collection endpoint
    #[clap(long)]
    metric_collection_interval: Option<String>,
    /// interval for backup metric collection
    #[clap(long, default_value = "10m", value_parser = humantime::parse_duration)]
    metric_backup_collection_interval: std::time::Duration,
    /// remote storage configuration for backup metric collection
    /// Encoded as toml (same format as pageservers), eg
    /// `{bucket_name='the-bucket',bucket_region='us-east-1',prefix_in_bucket='proxy',endpoint='http://minio:9000'}`
    #[clap(long, value_parser = remote_storage_from_toml)]
    metric_backup_collection_remote_storage: Option<RemoteStorageConfig>,
    /// chunk size for backup metric collection
    /// Size of each event is no more than 400 bytes, so 2**22 is about 200MB before the compression.
    #[clap(long, default_value = "4194304")]
    metric_backup_collection_chunk_size: usize,

    /// Whether to retry the connection to the compute node
    #[clap(long, default_value = config::RetryConfig::CONNECT_TO_COMPUTE_DEFAULT_VALUES)]
    connect_to_compute_retry: String,
    /// Whether to retry the wake_compute request
    #[clap(long, default_value = config::RetryConfig::WAKE_COMPUTE_DEFAULT_VALUES)]
    wake_compute_retry: String,

    /// Configure if this is a private access proxy for the POC: In that case the proxy will ignore the IP allowlist
    #[clap(long, default_value_t = false, value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
    is_private_access_proxy: bool,

    /// Configure whether all incoming requests have a Proxy Protocol V2 packet.
    #[clap(value_enum, long, default_value_t = ProxyProtocolV2::Rejected)]
    proxy_protocol_v2: ProxyProtocolV2,

    /// Time the proxy waits for the webauth session to be confirmed by the control plane.
    // TODO: rename to `console_redirect_confirmation_timeout`.
    #[clap(long, default_value = "2m", value_parser = humantime::parse_duration)]
    webauth_confirmation_timeout: std::time::Duration,

    #[clap(flatten)]
    pg_sni_router: PgSniRouterArgs,

    /// if this is not local proxy, this toggles whether we accept Postgres REST requests
    #[clap(long, default_value_t = false, value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
    #[cfg(feature = "rest_broker")]
    is_rest_broker: bool,

    /// cache for `db_schema_cache` introspection (use `size=0` to disable)
    #[clap(long, default_value = "size=1000,ttl=1h")]
    #[cfg(feature = "rest_broker")]
    db_schema_cache: String,

    /// Maximum size allowed for schema in bytes
    #[clap(long, default_value_t = 5 * 1024 * 1024)] // 5MB
    #[cfg(feature = "rest_broker")]
    max_schema_size: usize,

    /// Hostname prefix to strip from request hostname to get database hostname
    #[clap(long, default_value = "apirest.")]
    #[cfg(feature = "rest_broker")]
    hostname_prefix: String,
}

#[derive(clap::Args, Clone, Copy, Debug)]
struct SqlOverHttpArgs {
    /// timeout for http connection requests
    #[clap(long, default_value = "15s", value_parser = humantime::parse_duration)]
    sql_over_http_timeout: tokio::time::Duration,

    /// Whether the SQL over http pool is opt-in
    #[clap(long, default_value_t = true, value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
    sql_over_http_pool_opt_in: bool,

    /// How many connections to pool for each endpoint. Excess connections are discarded
    #[clap(long, default_value_t = 20)]
    sql_over_http_pool_max_conns_per_endpoint: usize,

    /// How many connections to pool for each endpoint. Excess connections are discarded
    #[clap(long, default_value_t = 20000)]
    sql_over_http_pool_max_total_conns: usize,

    /// How long pooled connections should remain idle for before closing
    #[clap(long, default_value = "5m", value_parser = humantime::parse_duration)]
    sql_over_http_idle_timeout: tokio::time::Duration,

    /// Duration each shard will wait on average before a GC sweep.
    /// A longer time will causes sweeps to take longer but will interfere less frequently.
    #[clap(long, default_value = "10m", value_parser = humantime::parse_duration)]
    sql_over_http_pool_gc_epoch: tokio::time::Duration,

    /// How many shards should the global pool have. Must be a power of two.
    /// More shards will introduce less contention for pool operations, but can
    /// increase memory used by the pool
    #[clap(long, default_value_t = 128)]
    sql_over_http_pool_shards: usize,

    #[clap(long, default_value_t = 10000)]
    sql_over_http_client_conn_threshold: u64,

    #[clap(long, default_value_t = 64)]
    sql_over_http_cancel_set_shards: usize,

    #[clap(long, default_value_t = 10 * 1024 * 1024)] // 10 MiB
    sql_over_http_max_request_size_bytes: usize,

    #[clap(long, default_value_t = 10 * 1024 * 1024)] // 10 MiB
    sql_over_http_max_response_size_bytes: usize,
}

#[derive(clap::Args, Clone, Debug)]
struct PgSniRouterArgs {
    /// listen for incoming client connections on ip:port
    #[clap(id = "sni-router-listen", long, default_value = "127.0.0.1:4432")]
    listen: SocketAddr,
    /// listen for incoming client connections on ip:port, requiring TLS to compute
    #[clap(id = "sni-router-listen-tls", long, default_value = "127.0.0.1:4433")]
    listen_tls: SocketAddr,
    /// path to TLS key for client postgres connections
    #[clap(id = "sni-router-tls-key", long)]
    tls_key: Option<PathBuf>,
    /// path to TLS cert for client postgres connections
    #[clap(id = "sni-router-tls-cert", long)]
    tls_cert: Option<PathBuf>,
    /// append this domain zone to the SNI hostname to get the destination address
    #[clap(id = "sni-router-destination", long)]
    dest: Option<String>,
}

pub async fn run() -> anyhow::Result<()> {
    let _logging_guard = crate::logging::init()?;
    let _panic_hook_guard = utils::logging::replace_panic_hook_with_tracing_panic_hook();
    let _sentry_guard = init_sentry(Some(GIT_VERSION.into()), &[]);

    // TODO: refactor these to use labels
    info!("Version: {GIT_VERSION}");
    info!("Build_tag: {BUILD_TAG}");
    let neon_metrics = ::metrics::NeonMetrics::new(::metrics::BuildInfo {
        revision: GIT_VERSION,
        build_tag: BUILD_TAG,
    });

    let jemalloc = match crate::jemalloc::MetricRecorder::new() {
        Ok(t) => Some(t),
        Err(e) => {
            error!(error = ?e, "could not start jemalloc metrics loop");
            None
        }
    };

    let args = ProxyCliArgs::parse();
    // 主链路 Redis 先解析：准入共享计数默认复用这个实例，`build_config` 需要它的句柄。
    let redis_client = configure_redis(&args).await?;
    let config = build_config(&args, redis_client.as_ref()).await?;
    let auth_backend = build_auth_backend(&args)?;

    match auth_backend {
        Either::Left(auth_backend) => info!("Authentication backend: {auth_backend}"),
        Either::Right(auth_backend) => info!("Authentication backend: {auth_backend:?}"),
    }
    info!("Using region: {}", args.aws_region);

    // Check that we can bind to address before further initialization
    info!("Starting http on {}", args.http);
    let http_listener = TcpListener::bind(args.http).await?.into_std()?;

    info!("Starting mgmt on {}", args.mgmt);
    let mgmt_listener = TcpListener::bind(args.mgmt).await?;

    let proxy_listener = if args.is_auth_broker {
        None
    } else {
        info!("Starting proxy on {}", args.proxy);
        Some(TcpListener::bind(args.proxy).await?)
    };

    let sni_router_listeners = {
        let args = &args.pg_sni_router;
        if args.dest.is_some() {
            ensure!(
                args.tls_key.is_some(),
                "sni-router-tls-key must be provided"
            );
            ensure!(
                args.tls_cert.is_some(),
                "sni-router-tls-cert must be provided"
            );

            info!(
                "Starting pg-sni-router on {} and {}",
                args.listen, args.listen_tls
            );

            Some((
                TcpListener::bind(args.listen).await?,
                TcpListener::bind(args.listen_tls).await?,
            ))
        } else {
            None
        }
    };

    // TODO: rename the argument to something like serverless.
    // It now covers more than just websockets, it also covers SQL over HTTP.
    let serverless_listener = if let Some(serverless_address) = args.wss {
        info!("Starting wss on {serverless_address}");
        Some(TcpListener::bind(serverless_address).await?)
    } else if args.is_auth_broker {
        bail!("wss arg must be present for auth-broker")
    } else {
        None
    };

    let cancellation_token = CancellationToken::new();

    let cancellation_handler = Arc::new(CancellationHandler::new(&config.connect_to_compute));

    let endpoint_rate_limiter = Arc::new(EndpointRateLimiter::new_with_shards(
        RateBucketInfo::to_leaky_bucket(&args.endpoint_rps_limit)
            .unwrap_or(EndpointRateLimiter::DEFAULT),
        64,
    ));

    #[cfg(any(test, feature = "testing"))]
    let refresh_config_notify = Arc::new(Notify::new());
    // client facing tasks. these will exit on error or on cancellation
    // cancellation returns Ok(())
    let mut client_tasks = JoinSet::new();
    match auth_backend {
        Either::Left(auth_backend) => {
            if let Some(proxy_listener) = proxy_listener {
                client_tasks.spawn(crate::pglb::task_main(
                    config,
                    auth_backend,
                    proxy_listener,
                    cancellation_token.clone(),
                    cancellation_handler.clone(),
                    endpoint_rate_limiter.clone(),
                ));
            }

            if let Some(serverless_listener) = serverless_listener {
                client_tasks.spawn(serverless::task_main(
                    config,
                    auth_backend,
                    serverless_listener,
                    cancellation_token.clone(),
                    cancellation_handler.clone(),
                    endpoint_rate_limiter.clone(),
                ));
            }

            // if auth backend is local, we need to load the config file
            #[cfg(any(test, feature = "testing"))]
            if let auth::Backend::Local(_) = &auth_backend {
                refresh_config_notify.notify_one();
                tokio::spawn(refresh_config_loop(
                    config,
                    args.config_path,
                    refresh_config_notify.clone(),
                ));
            }
        }
        Either::Right(auth_backend) => {
            if let Some(proxy_listener) = proxy_listener {
                client_tasks.spawn(crate::console_redirect_proxy::task_main(
                    config,
                    auth_backend,
                    proxy_listener,
                    cancellation_token.clone(),
                    cancellation_handler.clone(),
                ));
            }
        }
    }

    // spawn pg-sni-router mode.
    if let Some((listen, listen_tls)) = sni_router_listeners {
        let args = args.pg_sni_router;
        let dest = args.dest.expect("already asserted it is set");
        let key_path = args.tls_key.expect("already asserted it is set");
        let cert_path = args.tls_cert.expect("already asserted it is set");

        let tls_config = super::pg_sni_router::parse_tls(&key_path, &cert_path)?;

        let dest = Arc::new(dest);

        client_tasks.spawn(super::pg_sni_router::task_main(
            dest.clone(),
            tls_config.clone(),
            None,
            listen,
            cancellation_token.clone(),
        ));

        client_tasks.spawn(super::pg_sni_router::task_main(
            dest,
            tls_config,
            Some(config.connect_to_compute.tls.clone()),
            listen_tls,
            cancellation_token.clone(),
        ));
    }

    client_tasks.spawn(crate::context::parquet::worker(
        cancellation_token.clone(),
        args.parquet_upload,
        args.region,
    ));

    // maintenance tasks. these never return unless there's an error
    let mut maintenance_tasks = JoinSet::new();

    maintenance_tasks.spawn(crate::signals::handle(cancellation_token.clone(), {
        move || {
            #[cfg(any(test, feature = "testing"))]
            refresh_config_notify.notify_one();
        }
    }));
    maintenance_tasks.spawn(http::health_server::task_main(
        http_listener,
        AppMetrics {
            jemalloc,
            neon_metrics,
            proxy: crate::metrics::Metrics::get(),
        },
    ));
    maintenance_tasks.spawn(control_plane::mgmt::task_main(mgmt_listener));

    // add a task to flush the db_schema cache every 10 minutes
    #[cfg(feature = "rest_broker")]
    if let Some(db_schema_cache) = &config.rest_config.db_schema_cache {
        maintenance_tasks.spawn(db_schema_cache.maintain());
    }

    if let Some(metrics_config) = &config.metric_collection {
        // TODO: Add gc regardles of the metric collection being enabled.
        maintenance_tasks.spawn(usage_metrics::task_main(metrics_config));
    }

    if let Some(client) = redis_client {
        // Try to connect to Redis 3 times with 1 + (0..0.1) second interval.
        // This prevents immediate exit and pod restart,
        // which can cause hammering of the redis in case of connection issues.
        // cancellation key management
        let mut redis_kv_client = RedisKVClient::new(client.clone());
        for attempt in (0..3).with_position() {
            match redis_kv_client.try_connect().await {
                Ok(()) => {
                    info!("Connected to Redis KV client");
                    cancellation_handler.init_tx(BatchQueue::new(CancellationProcessor {
                        client: redis_kv_client,
                        batch_size: args.cancellation_batch_size,
                    }));

                    break;
                }
                Err(e) => {
                    error!("Failed to connect to Redis KV client: {e}");
                    if matches!(attempt, Position::Last(_)) {
                        bail!(
                            "Failed to connect to Redis KV client after {} attempts",
                            attempt.into_inner()
                        );
                    }
                    let jitter = rand::rng().random_range(0..100);
                    tokio::time::sleep(Duration::from_millis(1000 + jitter)).await;
                }
            }
        }

        #[allow(irrefutable_let_patterns)]
        if let Either::Left(auth::Backend::ControlPlane(api, ())) = &auth_backend
            && let crate::control_plane::client::ControlPlaneClient::ProxyV1(api) = &**api
        {
            // project info cache and invalidation of that cache.
            let cache = api.caches.project_info.clone();
            if client.supports_pubsub() {
                maintenance_tasks.spawn(notifications::task_main(client, cache.clone()));
            } else {
                warn!(
                    "Redis Cluster: PubSub notifications are disabled (MOVED-aware cancellation is still enabled)"
                );
            }
            maintenance_tasks.spawn(async move { cache.gc_worker().await });
        }
    }

    Metrics::get()
        .service
        .info
        .set_label(ServiceInfo::running());

    let maintenance = loop {
        // get one complete task
        match futures::future::select(
            pin!(maintenance_tasks.join_next()),
            pin!(client_tasks.join_next()),
        )
        .await
        {
            // exit immediately on maintenance task completion
            Either::Left((Some(res), _)) => break crate::error::flatten_err(res)?,
            // exit with error immediately if all maintenance tasks have ceased (should be caught by branch above)
            Either::Left((None, _)) => bail!("no maintenance tasks running. invalid state"),
            // exit immediately on client task error
            Either::Right((Some(res), _)) => crate::error::flatten_err(res)?,
            // exit if all our client tasks have shutdown gracefully
            Either::Right((None, _)) => return Ok(()),
        }
    };

    // maintenance tasks return Infallible success values, this is an impossible value
    // so this match statically ensures that there are no possibilities for that value
    match maintenance {}
}

/// Resolve the server TLS private key: `--tls-key` when given, otherwise (and
/// only when a server certificate is configured) the PEM fetched from DEW
/// CSMS (`LAKEBASE_PROXY_TLS_KEY_SECRET_NAME`, entry `LAKEBASE_PROXY_TLS_KEY_SECRET_KEY`,
/// default `key`), so the private key never needs to be mounted from a
/// Kubernetes Secret.
async fn resolve_tls_key_source(
    args: &ProxyCliArgs,
) -> anyhow::Result<Option<config::TlsKeySource>> {
    if let Some(path) = &args.tls_key {
        return Ok(Some(config::TlsKeySource::File(path.clone())));
    }
    if args.tls_cert.is_none() {
        // No server TLS configured at all.
        return Ok(None);
    }

    let pem = lakebase_csms::resolve_proxy_tls_private_key()
        .await
        .context("failed to resolve the TLS private key from DEW CSMS")?;
    Ok(Some(tls_key_source_from_resolved(pem)?))
}

/// Turn the CSMS-resolved PEM into a [`TlsKeySource`]. A missing secret is an
/// error when `--tls-cert` is set: the proxy never starts with an incomplete
/// TLS configuration.
fn tls_key_source_from_resolved(pem: Option<String>) -> anyhow::Result<config::TlsKeySource> {
    let pem = pem.context(
        "--tls-cert is set but no TLS private key is available: pass --tls-key, or set \
         LAKEBASE_PROXY_TLS_KEY_SECRET_NAME (and LAKEBASE_PROXY_TLS_KEY_SECRET_KEY) to fetch \
         it from DEW CSMS",
    )?;
    info!(
        "resolved TLS private key from DEW CSMS (length={})",
        pem.len()
    );
    Ok(config::TlsKeySource::Inline(Zeroizing::new(pem)))
}

/// Build the main endpoint TLS configuration, if TLS is configured at all.
async fn build_tls_config(args: &ProxyCliArgs) -> anyhow::Result<Option<config::TlsConfig>> {
    let tls_key = resolve_tls_key_source(args).await?;
    match (&tls_key, &args.tls_cert) {
        (Some(key), Some(cert_path)) => Ok(Some(config::configure_tls_with_key(
            key,
            cert_path,
            args.certs_dir.as_deref(),
            args.allow_tls_keylogfile,
        )?)),
        (None, None) => Ok(None),
        _ => bail!("either both or neither tls-key and tls-cert must be specified"),
    }
}

/// ProxyConfig is created at proxy startup, and lives forever.
async fn build_config(
    args: &ProxyCliArgs,
    main_redis: Option<&ConnectionWithCredentialsProvider>,
) -> anyhow::Result<&'static ProxyConfig> {
    let thread_pool = ThreadPool::new(args.scram_thread_pool_size);
    Metrics::get()
        .proxy
        .scram_pool
        .0
        .set(thread_pool.metrics.clone())
        .ok();

    let tls_config = build_tls_config(args).await?;
    let tls_config = ArcSwapOption::from(tls_config.map(Arc::new));

    let backup_metric_collection_config = config::MetricBackupCollectionConfig {
        remote_storage_config: args.metric_backup_collection_remote_storage.clone(),
        chunk_size: args.metric_backup_collection_chunk_size,
    };

    let metric_collection = match (
        &args.metric_collection_endpoint,
        &args.metric_collection_interval,
    ) {
        (Some(endpoint), Some(interval)) => Some(config::MetricCollectionConfig {
            endpoint: endpoint.parse()?,
            interval: humantime::parse_duration(interval)?,
            backup_metric_collection_config,
        }),
        (None, None) => None,
        _ => bail!(
            "either both or neither metric-collection-endpoint \
             and metric-collection-interval must be specified"
        ),
    };

    let config::ConcurrencyLockOptions {
        shards,
        limiter,
        epoch,
        timeout,
    } = args.connect_compute_lock.parse()?;
    info!(
        ?limiter,
        shards,
        ?epoch,
        "Using NodeLocks (connect_compute)"
    );
    let connect_compute_locks = control_plane::locks::ApiLocks::new(
        "connect_compute_lock",
        limiter,
        shards,
        timeout,
        epoch,
        &Metrics::get().proxy.connect_compute_lock,
    );

    let http_config = HttpConfig {
        accept_websockets: !args.is_auth_broker,
        pool_options: GlobalConnPoolOptions {
            max_conns_per_endpoint: args.sql_over_http.sql_over_http_pool_max_conns_per_endpoint,
            gc_epoch: args.sql_over_http.sql_over_http_pool_gc_epoch,
            pool_shards: args.sql_over_http.sql_over_http_pool_shards,
            idle_timeout: args.sql_over_http.sql_over_http_idle_timeout,
            opt_in: args.sql_over_http.sql_over_http_pool_opt_in,
            max_total_conns: args.sql_over_http.sql_over_http_pool_max_total_conns,
        },
        cancel_set: CancelSet::new(args.sql_over_http.sql_over_http_cancel_set_shards),
        client_conn_threshold: args.sql_over_http.sql_over_http_client_conn_threshold,
        max_request_size_bytes: args.sql_over_http.sql_over_http_max_request_size_bytes,
        max_response_size_bytes: args.sql_over_http.sql_over_http_max_response_size_bytes,
    };
    let authentication_config = AuthenticationConfig {
        jwks_cache: JwkCache::default(),
        scram_thread_pool: thread_pool,
        scram_protocol_timeout: args.scram_protocol_timeout,
        ip_allowlist_check_enabled: !args.is_private_access_proxy,
        is_vpc_acccess_proxy: args.is_private_access_proxy,
        is_auth_broker: args.is_auth_broker,
        #[cfg(not(feature = "rest_broker"))]
        accept_jwts: args.is_auth_broker,
        #[cfg(feature = "rest_broker")]
        accept_jwts: args.is_auth_broker || args.is_rest_broker,
        console_redirect_confirmation_timeout: args.webauth_confirmation_timeout,
    };

    let compute_config = ComputeConfig {
        retry: config::RetryConfig::parse(&args.connect_to_compute_retry)?,
        tls: Arc::new(compute_client_config_with_root_certs()?),
        timeout: Duration::from_secs(2),
    };

    #[cfg(feature = "rest_broker")]
    let rest_config = {
        let db_schema_cache_config: CacheOptions = args.db_schema_cache.parse()?;
        info!("Using DbSchemaCache with options={db_schema_cache_config:?}");

        let db_schema_cache = if args.is_rest_broker {
            Some(DbSchemaCache::new(db_schema_cache_config))
        } else {
            None
        };

        RestConfig {
            is_rest_broker: args.is_rest_broker,
            db_schema_cache,
            max_schema_size: args.max_schema_size,
            hostname_prefix: args.hostname_prefix.clone(),
        }
    };

    let mut greetings = env::var_os("NEON_MOTD").map_or(String::new(), |s| match s.into_string() {
        Ok(s) => s,
        Err(_) => {
            debug!("NEON_MOTD environment variable is not valid UTF-8");
            String::new()
        }
    });

    match &args.auth_backend {
        AuthBackendType::ControlPlane => {}
        #[cfg(any(test, feature = "testing"))]
        AuthBackendType::Postgres => {}
        #[cfg(any(test, feature = "testing"))]
        AuthBackendType::Local => {}
        AuthBackendType::ConsoleRedirect => {
            greetings = "Connected to database".to_string();
        }
    }

    // 抗滥用准入：进程默认值（可被 CLI 覆盖）→ 运行时（三层准入限制 + 埋点 + 后台任务）。
    let public_access = args.admission.to_config();
    let admission_config = AdmissionConfig::from(&public_access);
    // 共享 Redis：默认复用主链路实例（LakeBase 部署为 Cluster），未接入时准入全链路走本地账本。
    let admission_shared =
        build_admission_shared(args, main_redis, public_access.redis_command_timeout).await;
    let admission_runtime = std::sync::Arc::new(match admission_shared {
        Some(shared) => AdmissionRuntime::with_shared_redis(admission_config, shared),
        None => AdmissionRuntime::new(admission_config, None),
    });
    let _admission_tasks = admission_runtime.start_background();

    let config = ProxyConfig {
        tls_config,
        metric_collection,
        http_config,
        authentication_config,
        proxy_protocol_v2: args.proxy_protocol_v2,
        lakebase_key_refresh: args.lakebase_key_refresh,
        admission: admission_runtime,
        handshake_timeout: args.handshake_timeout,
        wake_compute_retry_config: config::RetryConfig::parse(&args.wake_compute_retry)?,
        connect_compute_locks,
        connect_to_compute: compute_config,
        greetings,
        #[cfg(feature = "testing")]
        disable_pg_session_jwt: false,
        #[cfg(feature = "rest_broker")]
        rest_config,
    };

    let config = Box::leak(Box::new(config));

    tokio::spawn(config.connect_compute_locks.garbage_collect_worker());

    Ok(config)
}

/// Resolve the LakeBase keys endpoint URL (see `--lakebase-keys-endpoint`).
///
/// When not set explicitly, derive it from the auth endpoint by stripping a
/// trailing `/internal/proxy` path suffix: the auth endpoint points at the
/// jobserver's proxy-facing API (`.../internal/proxy/...`), while the
/// key-refresh API (`POST /internal/lakebase-keys/refresh`) lives at the
/// jobserver root.
fn lakebase_keys_endpoint_url(
    explicit: Option<&str>,
    auth_endpoint: &str,
) -> anyhow::Result<ApiUrl> {
    let mut url: ApiUrl = match explicit {
        Some(endpoint) => endpoint.parse()?,
        None => auth_endpoint.parse()?,
    };
    let current_path = url.path().to_owned();
    let new_path = current_path
        .strip_suffix("/internal/proxy")
        .map(|s| s.to_owned());
    if let Some(path) = new_path {
        url.set_path(if path.is_empty() { "/" } else { &path });
    }
    Ok(url)
}

/// auth::Backend is created at proxy startup, and lives forever.
fn build_auth_backend(
    args: &ProxyCliArgs,
) -> anyhow::Result<Either<&'static auth::Backend<'static, ()>, &'static ConsoleRedirectBackend>> {
    let lakebase_keys_endpoint = http::Endpoint::new(
        lakebase_keys_endpoint_url(args.lakebase_keys_endpoint.as_deref(), &args.auth_endpoint)?,
        http::new_client(),
    );

    match &args.auth_backend {
        AuthBackendType::ControlPlane => {
            let wake_compute_cache_config: CacheOptions = args.wake_compute_cache.parse()?;
            let project_info_cache_config: ProjectInfoCacheOptions =
                args.project_info_cache.parse()?;

            info!("Using NodeInfoCache (wake_compute) with options={wake_compute_cache_config:?}");
            info!(
                "Using AllowedIpsCache (wake_compute) with options={project_info_cache_config:?}"
            );

            let caches = Box::leak(Box::new(control_plane::caches::ApiCaches::new(
                wake_compute_cache_config,
                project_info_cache_config,
            )));

            let config::ConcurrencyLockOptions {
                shards,
                limiter,
                epoch,
                timeout,
            } = args.wake_compute_lock.parse()?;
            info!(?limiter, shards, ?epoch, "Using NodeLocks (wake_compute)");
            let locks = Box::leak(Box::new(control_plane::locks::ApiLocks::new(
                "wake_compute_lock",
                limiter,
                shards,
                timeout,
                epoch,
                &Metrics::get().wake_compute_lock,
            )));
            tokio::spawn(locks.garbage_collect_worker());

            let url: crate::url::ApiUrl = args.auth_endpoint.parse()?;

            let endpoint = http::Endpoint::new(url, http::new_client());

            let mut wake_compute_rps_limit = args.wake_compute_limit.clone();
            RateBucketInfo::validate(&mut wake_compute_rps_limit)?;
            let wake_compute_endpoint_rate_limiter =
                Arc::new(WakeComputeRateLimiter::new(wake_compute_rps_limit));

            let api = control_plane::client::cplane_proxy_v1::NeonControlPlaneClient::new(
                endpoint,
                lakebase_keys_endpoint,
                args.control_plane_token.clone(),
                caches,
                locks,
                wake_compute_endpoint_rate_limiter,
            );

            let api = control_plane::client::ControlPlaneClient::ProxyV1(api);
            let auth_backend = auth::Backend::ControlPlane(MaybeOwned::Owned(api), ());
            let config = Box::leak(Box::new(auth_backend));

            Ok(Either::Left(config))
        }

        #[cfg(any(test, feature = "testing"))]
        AuthBackendType::Postgres => {
            let mut url: ApiUrl = args.auth_endpoint.parse()?;
            if url.password().is_none() {
                let password = env::var("PGPASSWORD")
                    .with_context(|| "auth-endpoint does not contain a password and environment variable `PGPASSWORD` is not set")?;
                url.set_password(Some(&password))
                    .expect("Failed to set password");
            }
            let api = control_plane::client::mock::MockControlPlane::new(
                url,
                !args.is_private_access_proxy,
            );
            let api = control_plane::client::ControlPlaneClient::PostgresMock(api);

            let auth_backend = auth::Backend::ControlPlane(MaybeOwned::Owned(api), ());

            let config = Box::leak(Box::new(auth_backend));

            Ok(Either::Left(config))
        }

        AuthBackendType::ConsoleRedirect => {
            let wake_compute_cache_config: CacheOptions = args.wake_compute_cache.parse()?;
            let project_info_cache_config: ProjectInfoCacheOptions =
                args.project_info_cache.parse()?;

            info!("Using NodeInfoCache (wake_compute) with options={wake_compute_cache_config:?}");
            info!(
                "Using AllowedIpsCache (wake_compute) with options={project_info_cache_config:?}"
            );

            let caches = Box::leak(Box::new(control_plane::caches::ApiCaches::new(
                wake_compute_cache_config,
                project_info_cache_config,
            )));

            let config::ConcurrencyLockOptions {
                shards,
                limiter,
                epoch,
                timeout,
            } = args.wake_compute_lock.parse()?;
            info!(?limiter, shards, ?epoch, "Using NodeLocks (wake_compute)");
            let locks = Box::leak(Box::new(control_plane::locks::ApiLocks::new(
                "wake_compute_lock",
                limiter,
                shards,
                timeout,
                epoch,
                &Metrics::get().wake_compute_lock,
            )));

            let url = args.uri.clone().parse()?;
            let ep_url: crate::url::ApiUrl = args.auth_endpoint.parse()?;
            let endpoint = http::Endpoint::new(ep_url, http::new_client());
            let mut wake_compute_rps_limit = args.wake_compute_limit.clone();
            RateBucketInfo::validate(&mut wake_compute_rps_limit)?;
            let wake_compute_endpoint_rate_limiter =
                Arc::new(WakeComputeRateLimiter::new(wake_compute_rps_limit));

            // Since we use only get_allowed_ips_and_secret() wake_compute_endpoint_rate_limiter
            // and locks are not used in ConsoleRedirectBackend,
            // but they are required by the NeonControlPlaneClient
            let api = control_plane::client::cplane_proxy_v1::NeonControlPlaneClient::new(
                endpoint,
                lakebase_keys_endpoint,
                args.control_plane_token.clone(),
                caches,
                locks,
                wake_compute_endpoint_rate_limiter,
            );

            let backend = ConsoleRedirectBackend::new(url, api);
            let config = Box::leak(Box::new(backend));

            Ok(Either::Right(config))
        }

        #[cfg(any(test, feature = "testing"))]
        AuthBackendType::Local => {
            let postgres: SocketAddr = "127.0.0.1:7432".parse()?;
            let compute_ctl: ApiUrl = "http://127.0.0.1:3081/".parse()?;
            let auth_backend = crate::auth::Backend::Local(
                crate::auth::backend::MaybeOwned::Owned(LocalBackend::new(postgres, compute_ctl)),
            );

            let config = Box::leak(Box::new(auth_backend));

            Ok(Either::Left(config))
        }
    }
}

async fn configure_redis(
    args: &ProxyCliArgs,
) -> anyhow::Result<Option<ConnectionWithCredentialsProvider>> {
    // TODO: untangle the config args
    let redis_client = match &*args.redis_auth_type {
        "plain" => {
            let url = match &args.redis_plain {
                Some(url) => url.clone(),
                None => {
                    let template = std::env::var("LAKEBASE_REDIS_URL_TEMPLATE").map_err(|_| {
                        anyhow::anyhow!(
                            "plain auth requires --redis-plain or LAKEBASE_REDIS_URL_TEMPLATE \
                             (CSMS-resolved Redis URL template)"
                        )
                    })?;
                    let resolved = lakebase_csms::resolve_url(&template).await.map_err(|e| {
                        anyhow::anyhow!("failed to resolve Redis URL from CSMS: {e:#}")
                    })?;
                    info!("resolved Redis URL from CSMS");
                    resolved
                }
            };
            Some(
                ConnectionWithCredentialsProvider::new_with_static_credentials(
                    url,
                    args.redis_cluster,
                ),
            )
        }
        "irsa" => match (&args.redis_host, args.redis_port) {
            (Some(host), Some(port)) => Some(
                ConnectionWithCredentialsProvider::new_with_credentials_provider(
                    host.clone(),
                    port,
                    elasticache::CredentialsProvider::new(
                        args.aws_region.clone(),
                        args.redis_cluster_name.clone(),
                        args.redis_user_id.clone(),
                    )
                    .await,
                ),
            ),
            (None, None) => {
                // todo: upgrade to error?
                warn!(
                    "irsa auth requires redis-host and redis-port to be set, continuing without regional_redis_client"
                );
                None
            }
            _ => {
                bail!("redis-host and redis-port must be specified together");
            }
        },
        auth_type => {
            bail!("unknown auth type {auth_type:?} given")
        }
    };

    Ok(redis_client)
}

/// 准入共享 Redis 的来源（决定启动日志与连接拓扑）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionSharedSource {
    /// `PROXY_ADMISSION_REDIS_URL` 覆盖项：按单机客户端连接该 URL（灰度、回归与回退用）。
    Override,
    /// 复用主链路 Redis：拓扑跟随 `--redis-cluster`。
    MainRedis,
    /// 两者都没有：准入走本地账本（跨副本预算不聚合）。
    LocalLedger,
}

/// 准入共享 Redis 的来源判定（纯函数，便于离线断言三种装配形态）。
fn admission_shared_source(
    override_url: Option<&str>,
    has_main_redis: bool,
) -> AdmissionSharedSource {
    if override_url.is_some_and(|url| !url.trim().is_empty()) {
        AdmissionSharedSource::Override
    } else if has_main_redis {
        AdmissionSharedSource::MainRedis
    } else {
        AdmissionSharedSource::LocalLedger
    }
}

/// 装配准入共享 Redis 客户端。
///
/// 默认复用主链路实例（同一 Redis、独立连接：不共享 socket 与重连状态，一条链路抖动不拖累
/// 另一条）；设置 `PROXY_ADMISSION_REDIS_URL` 时按单机客户端连接该 URL；两者都没有时返回
/// `None`，准入全部走本地账本。
async fn build_admission_shared(
    args: &ProxyCliArgs,
    main_redis: Option<&ConnectionWithCredentialsProvider>,
    command_timeout: std::time::Duration,
) -> Option<std::sync::Arc<crate::admission::shared_redis::SharedRedis>> {
    let source = admission_shared_source(
        args.admission.admission_redis_url.as_deref(),
        main_redis.is_some(),
    );
    let provider = match source {
        AdmissionSharedSource::LocalLedger => {
            info!("admission local ledger only");
            return None;
        }
        AdmissionSharedSource::Override => {
            // 覆盖项按单机客户端处理：回退到既有独立实例时不引入 Cluster 语义。
            let url = args
                .admission
                .admission_redis_url
                .as_deref()
                .unwrap_or_default();
            ConnectionWithCredentialsProvider::new_with_static_credentials(url, false)
        }
        AdmissionSharedSource::MainRedis => main_redis?.clone(),
    };
    let cluster = provider.is_cluster();
    let shared = crate::admission::shared_redis::SharedRedis::new(
        RedisKVClient::new(provider),
        command_timeout,
    );
    // 与主 Redis 路径一致：启动建连重试 3 次；失败记 WARN 并保持降级语义（后续命令会懒重连）。
    let shared_for_connect = std::sync::Arc::clone(&shared);
    match connect_admission_redis_with_retry(
        move || {
            let shared = std::sync::Arc::clone(&shared_for_connect);
            async move { shared.connect().await }
        },
        3,
    )
    .await
    {
        Ok(()) => match source {
            AdmissionSharedSource::Override => {
                info!("admission shared redis: standalone url (shared counters enabled)");
            }
            AdmissionSharedSource::MainRedis => info!(
                cluster,
                "admission shared redis: reuse main redis (shared counters enabled)"
            ),
            AdmissionSharedSource::LocalLedger => {}
        },
        Err(err) => warn!(
            error = %err,
            cluster,
            "admission shared redis connect failed after 3 attempts; degraded, will retry on demand"
        ),
    }
    Some(shared)
}

/// 准入共享 Redis 的启动建连：最多 `attempts` 次，间隔 100/200ms（与主 Redis 路径同语义）。
///
/// 抽成泛型函数便于用 mock 连接器断言「重试次数与最终失败」，不依赖真实 Redis。
async fn connect_admission_redis_with_retry<F, Fut>(
    mut connect: F,
    attempts: u32,
) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let mut last_error = String::from("no attempts");
    for attempt in 0..attempts {
        match connect().await {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_error = err;
                if attempt + 1 < attempts {
                    let backoff = std::time::Duration::from_millis(100 * u64::from(attempt + 1));
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
    Err(last_error)
}
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clap::Parser;

    use crate::rate_limiter::RateBucketInfo;

    #[test]
    fn parse_endpoint_rps_limit() {
        let config = super::ProxyCliArgs::parse_from([
            "proxy",
            "--endpoint-rps-limit",
            "100@1s",
            "--endpoint-rps-limit",
            "20@30s",
        ]);

        assert_eq!(
            config.endpoint_rps_limit,
            vec![
                RateBucketInfo::new(100, Duration::from_secs(1)),
                RateBucketInfo::new(20, Duration::from_secs(30)),
            ]
        );
    }

    /// 认证失败预算的三维失败预算与统一失败延迟必须有 CLI/env 入口，并逐字段落到进程配置。
    #[test]
    fn admission_auth_guard_budget_flags_map_to_process_config() {
        let args = super::ProxyCliArgs::parse_from([
            "proxy",
            "--admission-auth-per-ip-failures-per-min",
            "7",
            "--admission-auth-per-db-user-failures-per-min",
            "9",
            "--admission-auth-per-db-failures-per-min",
            "11",
            "--admission-auth-console-per-ip-failures-per-min",
            "41",
            "--admission-auth-fail-delay-base-ms",
            "13",
        ]);
        let cfg = args.admission.to_config();
        assert_eq!(cfg.auth_per_ip_failures_per_min, 7);
        assert_eq!(cfg.auth_per_db_user_failures_per_min, 9);
        assert_eq!(cfg.auth_per_db_failures_per_min, 11);
        assert_eq!(cfg.auth_console_per_ip_failures_per_min, 41);
        assert_eq!(cfg.auth_fail_delay_base_ms, 13);

        // 缺省时与 `PublicAccessConfig::default()` 完全一致（CLI 默认值不得与进程配置漂移）。
        let defaults = super::ProxyCliArgs::parse_from(["proxy"])
            .admission
            .to_config();
        let expected = crate::config::PublicAccessConfig::default();
        assert_eq!(format!("{defaults:?}"), format!("{expected:?}"));
    }

    /// console 入口的来源 IP 阈值限定在 1—1000：0 会让判定恒为达限（console 入口全拒），
    /// 上界防止把独立维放宽成事实上的不限制。
    #[test]
    fn admission_console_ip_budget_is_range_checked() {
        for value in ["0", "1001"] {
            let parsed = super::ProxyCliArgs::try_parse_from([
                "proxy",
                "--admission-auth-console-per-ip-failures-per-min",
                value,
            ]);
            assert!(
                parsed.is_err(),
                "an out-of-range console per-IP budget must be rejected at parse time: {value}"
            );
        }
        for value in ["1", "1000"] {
            let parsed = super::ProxyCliArgs::parse_from([
                "proxy",
                "--admission-auth-console-per-ip-failures-per-min",
                value,
            ]);
            assert_eq!(
                parsed
                    .admission
                    .admission_auth_console_per_ip_failures_per_min,
                value.parse::<u32>().expect("valid number")
            );
        }
    }

    #[test]
    fn lakebase_keys_endpoint_url_derives_from_auth_endpoint() {
        // Deployment-style auth endpoint: strip the `/internal/proxy` suffix
        // so the refresh API is hit at the jobserver root.
        let url = super::lakebase_keys_endpoint_url(
            None,
            "https://lakebase-jobserver-service.lakebase-admin.svc.cluster.local:32005/internal/proxy",
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://lakebase-jobserver-service.lakebase-admin.svc.cluster.local:32005/"
        );

        // Auth endpoint without the suffix: used as-is.
        let url =
            super::lakebase_keys_endpoint_url(None, "https://jobserver.example.com:32005").unwrap();
        assert_eq!(url.as_str(), "https://jobserver.example.com:32005/");

        // Auth endpoint with the suffix under a nested base path.
        let url = super::lakebase_keys_endpoint_url(None, "https://host:8080/base/internal/proxy")
            .unwrap();
        assert_eq!(url.as_str(), "https://host:8080/base");

        // Explicit `--lakebase-keys-endpoint` wins over the derivation.
        let url = super::lakebase_keys_endpoint_url(
            Some("https://other-jobserver:8080"),
            "https://ignored:32005/internal/proxy",
        )
        .unwrap();
        assert_eq!(url.as_str(), "https://other-jobserver:8080/");
    }

    /// Plain Redis auth either takes the URL from `--redis-plain` or fails with a
    /// hint pointing at the CSMS template; it must never silently disable Redis.
    #[tokio::test]
    async fn configure_redis_plain_auth_uses_the_url_or_fails_with_a_hint() {
        // An explicit URL is used as-is and produces a provider without dialing
        // out: static credentials are not fetched during construction.
        let args = super::ProxyCliArgs::parse_from([
            "proxy",
            "--redis-auth-type",
            "plain",
            "--redis-plain",
            "redis://127.0.0.1:6379/0",
            "--redis-cluster",
        ]);
        let provider = super::configure_redis(&args)
            .await
            .expect("an explicit plain URL must configure Redis");
        assert!(
            provider.is_some(),
            "plain auth must produce a Redis connection provider"
        );

        // No URL and no template is a configuration error that names both ways
        // out, so an operator can tell what to set.
        // SAFETY: only `configure_redis` reads this variable, and no other test
        // in this binary writes it.
        unsafe { std::env::remove_var("LAKEBASE_REDIS_URL_TEMPLATE") };
        let args = super::ProxyCliArgs::parse_from(["proxy", "--redis-auth-type", "plain"]);
        let error = super::configure_redis(&args)
            .await
            .err()
            .expect("plain auth without a URL and without a template must fail");
        let message = format!("{error:#}");
        assert!(message.contains("--redis-plain"), "{message}");
        assert!(message.contains("LAKEBASE_REDIS_URL_TEMPLATE"), "{message}");
    }

    /// `--tls-key` must win: the file source is returned without touching CSMS.
    #[tokio::test]
    async fn resolve_tls_key_source_prefers_tls_key_flag() {
        let args = super::ProxyCliArgs::parse_from([
            "proxy",
            "--tls-key",
            "/tmp/example.key",
            "--tls-cert",
            "/tmp/example.crt",
        ]);
        let src = super::resolve_tls_key_source(&args)
            .await
            .unwrap()
            .expect("file key source");
        match src {
            crate::config::TlsKeySource::File(path) => {
                assert_eq!(path, std::path::PathBuf::from("/tmp/example.key"));
            }
            _ => panic!("--tls-key must produce a file source"),
        }
    }

    /// No TLS flags at all: TLS stays disabled.
    #[tokio::test]
    async fn resolve_tls_key_source_is_none_without_tls_cert() {
        let args = super::ProxyCliArgs::parse_from(["proxy"]);
        assert!(
            super::resolve_tls_key_source(&args)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// `--tls-cert` without `--tls-key` requires the CSMS secret name; without
    /// it the proxy fails fast instead of starting with a broken TLS setup.
    #[tokio::test]
    async fn resolve_tls_key_source_errors_when_cert_without_key_and_no_csms_env() {
        // SAFETY: CI runs proxy tests with --test-threads=1.
        unsafe { std::env::remove_var(lakebase_csms::PROXY_TLS_KEY_SECRET_NAME_ENV) };
        let args = super::ProxyCliArgs::parse_from(["proxy", "--tls-cert", "/tmp/example.crt"]);
        let err = super::resolve_tls_key_source(&args)
            .await
            .err()
            .expect("missing TLS key must fail");
        assert!(format!("{err:#}").contains("no TLS private key is available"));
    }

    #[test]
    fn tls_key_source_from_resolved_builds_inline_source() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let src = super::tls_key_source_from_resolved(Some(pem.to_string())).unwrap();
        match src {
            crate::config::TlsKeySource::Inline(value) => assert_eq!(value.as_str(), pem),
            _ => panic!("expected an in-memory key source"),
        }
    }

    #[test]
    fn tls_key_source_from_resolved_errors_on_missing_pem() {
        let err = super::tls_key_source_from_resolved(None)
            .err()
            .expect("missing pem must fail");
        assert!(format!("{err:#}").contains("no TLS private key is available"));
    }

    /// A complete TLS configuration (`--tls-key` + `--tls-cert`) builds and
    /// exposes the certificate CN for SNI resolution.
    #[tokio::test]
    async fn build_tls_config_accepts_file_key_and_cert() {
        let dir = camino_tempfile::tempdir().unwrap();
        let key_path = dir.path().join("tls.key");
        let cert_path = dir.path().join("tls.crt");
        let key_pair = rcgen::KeyPair::generate().expect("generate key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        std::fs::write(key_path.as_std_path(), key_pair.serialize_pem()).unwrap();
        std::fs::write(cert_path.as_std_path(), cert.pem()).unwrap();

        let args = super::ProxyCliArgs::parse_from([
            "proxy",
            "--tls-key",
            key_path.as_str(),
            "--tls-cert",
            cert_path.as_str(),
        ]);
        let tls = super::build_tls_config(&args)
            .await
            .unwrap()
            .expect("TLS config");
        assert!(tls.common_names.contains("localhost"));
    }

    #[tokio::test]
    async fn build_tls_config_none_without_tls_args() {
        let args = super::ProxyCliArgs::parse_from(["proxy"]);
        assert!(super::build_tls_config(&args).await.unwrap().is_none());
    }

    /// `--tls-key` alone (no `--tls-cert`) keeps the original mutual-exclusion
    /// error intact.
    #[tokio::test]
    async fn build_tls_config_errors_when_only_tls_key_given() {
        let args = super::ProxyCliArgs::parse_from(["proxy", "--tls-key", "/tmp/example.key"]);
        let res = super::build_tls_config(&args).await;
        assert!(res.is_err());
        let err = res.err().expect("must fail");
        assert!(format!("{err:#}").contains("either both or neither tls-key and tls-cert"));
    }
}

#[cfg(test)]
mod admission_shared_redis_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::{
        AdmissionSharedSource, admission_shared_source, connect_admission_redis_with_retry,
    };

    /// 装配形态：覆盖项优先，其次复用主链路，两者都没有才走本地账本。
    #[test]
    fn shared_redis_source_prefers_override_then_main_redis() {
        assert_eq!(
            admission_shared_source(Some("redis://127.0.0.1:6382/0"), true),
            AdmissionSharedSource::Override
        );
        assert_eq!(
            admission_shared_source(Some("redis://127.0.0.1:6382/0"), false),
            AdmissionSharedSource::Override
        );
        assert_eq!(
            admission_shared_source(None, true),
            AdmissionSharedSource::MainRedis,
            "without an override the main redis is reused by default"
        );
        assert_eq!(
            admission_shared_source(None, false),
            AdmissionSharedSource::LocalLedger
        );
        // 空串/纯空白按未配置处理（部署模板里留空占位时不至于连到空 URL）。
        assert_eq!(
            admission_shared_source(Some(""), true),
            AdmissionSharedSource::MainRedis
        );
        assert_eq!(
            admission_shared_source(Some("   "), false),
            AdmissionSharedSource::LocalLedger
        );
    }

    /// 重试语义：前两次失败、第三次成功 → Ok，且恰好调用 3 次。
    #[tokio::test(start_paused = true)]
    async fn retry_stops_at_first_success() {
        let calls = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&calls);
        let result = connect_admission_redis_with_retry(
            || {
                let counter = Arc::clone(&counter);
                async move {
                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if n < 3 {
                        Err(format!("attempt {n} failed"))
                    } else {
                        Ok(())
                    }
                }
            },
            3,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// 全部失败 → 返回最后一次错误（装配路径据此打 WARN，不 panic）。
    #[tokio::test(start_paused = true)]
    async fn retry_returns_last_error_after_attempts() {
        let calls = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&calls);
        let result = connect_admission_redis_with_retry(
            || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Err::<(), String>("connection refused".to_string())
                }
            },
            3,
        )
        .await;
        assert_eq!(result, Err("connection refused".to_string()));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    /// 不可达 URL：`SharedRedis::connect()` 返回 Err 而不 panic（启动走 WARN + 降级）。
    #[tokio::test(start_paused = true)]
    async fn unreachable_url_connect_returns_error_without_panic() {
        let provider = crate::redis::connection_with_credentials_provider::ConnectionWithCredentialsProvider::new_with_static_credentials(
            "redis://127.0.0.1:1",
            false,
        );
        let client = crate::redis::kv_ops::RedisKVClient::new(provider);
        let shared = crate::admission::shared_redis::SharedRedis::new(
            client,
            std::time::Duration::from_millis(200),
        );
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(5), shared.connect()).await;
        match result {
            Ok(inner) => assert!(inner.is_err(), "unreachable redis must fail, got {inner:?}"),
            Err(_) => panic!("connect attempt must not hang"),
        }
    }
}

#[cfg(test)]
#[path = "admission_range_tests.rs"]
mod admission_range_tests;
