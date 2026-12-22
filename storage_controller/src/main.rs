use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use camino::Utf8PathBuf;

use clap::{ArgAction, Parser};
use futures::future::OptionFuture;
use http_utils::tls_certs::ReloadingCertificateResolver;
use hyper0::Uri;
use metrics::BuildInfo;
use metrics::launch_timestamp::LaunchTimestamp;
use pageserver_api::config::PostHogConfig;
use storage_controller::compute_hook::{ComputeHookMode, ComputeHookPayload};
use storage_controller::http::make_router;
use storage_controller::metrics::preinitialize_metrics;
use storage_controller::persistence::{DatabaseKind, Persistence};
use storage_controller::service::chaos_injector::ChaosInjector;
use storage_controller::service::feature_flag::FeatureFlagService;
use storage_controller::service::{
    Config, HEARTBEAT_INTERVAL_DEFAULT, LONG_RECONCILE_THRESHOLD_DEFAULT,
    MAX_OFFLINE_INTERVAL_DEFAULT, MAX_WARMING_UP_INTERVAL_DEFAULT,
    PRIORITY_RECONCILER_CONCURRENCY_DEFAULT, RECONCILER_CONCURRENCY_DEFAULT,
    SAFEKEEPER_RECONCILER_CONCURRENCY_DEFAULT, Service,
};
use tokio::signal::unix::SignalKind;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use utils::auth::{JwtAuth, SwappableJwtAuth};
use utils::logging::{self, LogFormat};
use utils::sentry_init::init_sentry;
use utils::{project_build_tag, project_git_version, tcp_listener};

project_git_version!(GIT_VERSION);
project_build_tag!(BUILD_TAG);

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Configure jemalloc to profile heap allocations by sampling stack traces every 2 MB (1 << 21).
/// This adds roughly 3% overhead for allocations on average, which is acceptable considering
/// performance-sensitive code will avoid allocations as far as possible anyway.
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "malloc_conf")]
pub static malloc_conf: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:21\0";

const DEFAULT_SSL_KEY_FILE: &str = "server.key";
const DEFAULT_SSL_CERT_FILE: &str = "server.crt";
const DEFAULT_SSL_CERT_RELOAD_PERIOD: &str = "60s";

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum DbKindArg {
    Postgres,
    Gaussdb,
}

impl From<DbKindArg> for DatabaseKind {
    fn from(value: DbKindArg) -> Self {
        match value {
            DbKindArg::Postgres => DatabaseKind::Postgres,
            DbKindArg::Gaussdb => DatabaseKind::GaussDb,
        }
    }
}

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
#[command(arg_required_else_help(true))]
#[clap(group(
    clap::ArgGroup::new("listen-addresses")
        .required(true)
        .multiple(true)
        .args(&["listen", "listen_https"]),
))]
struct Cli {
    /// Host and port to listen HTTP on, like `127.0.0.1:1234`.
    /// At least one of ["listen", "listen_https"] should be specified.
    // TODO: Make this option dev-only when https is out everywhere.
    #[arg(short, long)]
    listen: Option<std::net::SocketAddr>,
    /// Host and port to listen HTTPS on, like `127.0.0.1:1234`.
    /// At least one of ["listen", "listen_https"] should be specified.
    #[arg(long)]
    listen_https: Option<std::net::SocketAddr>,

    /// Public key for JWT authentication of clients
    #[arg(long)]
    public_key: Option<String>,

    /// Token for authenticating this service with the pageservers it controls
    #[arg(long)]
    jwt_token: Option<String>,

    /// Token for authenticating this service with the safekeepers it controls
    #[arg(long)]
    safekeeper_jwt_token: Option<String>,

    /// Token for authenticating this service with the control plane, when calling
    /// the compute notification endpoint
    #[arg(long)]
    control_plane_jwt_token: Option<String>,

    #[arg(long)]
    peer_jwt_token: Option<String>,

    /// URL prefix of lakebase-admin (management plane) decrypt endpoint.
    /// When set, SC may fetch plaintext DEKs on demand when its LRU misses.
    #[arg(long)]
    lakebase_admin_url: Option<String>,

    /// Token for authenticating with the lakebase-admin decrypt endpoint.
    #[arg(long)]
    lakebase_admin_token: Option<String>,

    /// Enable DEK key registration for this deployment (default: disabled).
    ///
    /// Encryption is a deployment-level decision: when this flag is absent (the
    /// default), the storage controller refuses to register keys pushed by the
    /// management plane, because no storage node is expected to encrypt data.
    /// Pass `--enable-encryption` on encrypted deployments.
    #[arg(long)]
    enable_encryption: bool,

    /// URL to ops (lakebase-ops) for notify-attach (PS attachment changes).  Used to advance
    /// the AR001 state machine (shard split / rebalance / failover).  If this is None, falls
    /// back to `control_plane_url` for backwards compatibility.
    #[arg(long)]
    ops_url: Option<String>,

    /// URL to jobserver (lakebase-admin) for notify-safekeepers (SK changes + compute hot-push).
    /// Used to satisfy other business needs (SK change notification + compute walproposer restart).
    /// If this is None, falls back to `control_plane_url` for backwards compatibility.
    ///
    /// In trigger mode, target of the unified reconfigure-trigger endpoint
    /// (all notification types); required in strict mode.
    #[arg(long)]
    jobserver_url: Option<String>,

    /// How compute hook notifications are delivered.  `legacy` (default):
    /// notify-attach to `--ops-url`, notify-safekeepers to `--jobserver-url`.
    /// `trigger`: all notifications go to the jobserver's reconfigure-trigger
    /// endpoint, which owns mirror writes and compute hot-push.
    #[arg(long, default_value = "legacy")]
    compute_hook_mode: ComputeHookMode,

    /// Inline the assignments payload in trigger requests (default `on`);
    /// `off` falls back to thin requests.
    #[arg(long, default_value = "on")]
    compute_hook_payload: ComputeHookPayload,

    /// Fast exponential-backoff attempts for trigger deliveries before the
    /// slow never-drop aging ladder.
    #[arg(long, default_value_t = 5)]
    compute_hook_trigger_fast_attempts: u32,

    /// URL to control plane storage API prefix.  Used as the fallback target when
    /// `ops_url` / `jobserver_url` are not configured (backwards compatibility).
    #[arg(long)]
    control_plane_url: Option<String>,

    /// URL to connect to postgres, like postgresql://localhost:1234/storage_controller
    #[arg(long)]
    database_url: Option<String>,

    /// Database backend kind
    #[arg(long, value_enum, default_value = "postgres", env = "STORCON_DB_KIND")]
    db_kind: DbKindArg,

    /// Maximum number of database connections (default: 99 for postgres, 25 for gaussdb).
    /// `0` is rejected; the value must also stay below 10% of the server's
    /// `max_connections` (checked at start-up once the server is reachable).
    #[arg(long, env = "STORCON_DB_MAX_CONNECTIONS")]
    db_max_connections: Option<u32>,

    /// Per-statement timeout applied to every database connection, e.g. `30s`.
    /// Unset means no statement timeout (historical behaviour).
    #[arg(long, env = "STORCON_DB_STATEMENT_TIMEOUT")]
    db_statement_timeout: Option<humantime::Duration>,

    /// Flag to enable dev mode, which permits running without auth
    #[arg(long, default_value = "false")]
    dev: bool,

    /// Grace period before marking unresponsive pageserver offline
    #[arg(long)]
    max_offline_interval: Option<humantime::Duration>,

    /// More tolerant grace period before marking unresponsive pagserver offline used
    /// around pageserver restarts
    #[arg(long)]
    max_warming_up_interval: Option<humantime::Duration>,

    /// Size threshold for automatically splitting shards (disabled by default)
    #[arg(long)]
    split_threshold: Option<u64>,

    /// Maximum number of shards during autosplits. 0 disables autosplits. Defaults
    /// to 16 as a safety to avoid too many shards by accident.
    #[arg(long, default_value = "16")]
    max_split_shards: u8,

    /// Size threshold for initial shard splits of unsharded tenants. 0 disables initial splits.
    #[arg(long)]
    initial_split_threshold: Option<u64>,

    /// Number of target shards for initial splits. 0 or 1 disables initial splits. Defaults to 2.
    #[arg(long, default_value = "2")]
    initial_split_shards: u8,

    /// Maximum number of normal-priority reconcilers that may run in parallel
    #[arg(long)]
    reconciler_concurrency: Option<usize>,

    /// Maximum number of high-priority reconcilers that may run in parallel
    #[arg(long)]
    priority_reconciler_concurrency: Option<usize>,

    /// Maximum number of safekeeper reconciliations that may run in parallel (per safekeeper)
    #[arg(long)]
    safekeeper_reconciler_concurrency: Option<usize>,

    /// Tenant API rate limit, as requests per second per tenant.
    #[arg(long, default_value = "10")]
    tenant_rate_limit: NonZeroU32,

    /// How long to wait for the initial database connection to be available.
    #[arg(long, default_value = "5s")]
    db_connect_timeout: humantime::Duration,

    #[arg(long, default_value = "false")]
    start_as_candidate: bool,

    // TODO: make this mandatory once the helm chart gets updated
    #[arg(long)]
    address_for_peers: Option<Uri>,

    /// `neon_local` sets this to the path of the neon_local repo dir.
    /// Only relevant for testing.
    // TODO: make `cfg(feature = "testing")`
    #[arg(long)]
    neon_local_repo_dir: Option<PathBuf>,

    /// Chaos testing: exercise tenant migrations
    #[arg(long)]
    chaos_interval: Option<humantime::Duration>,

    /// Chaos testing: exercise an immediate exit
    #[arg(long)]
    chaos_exit_crontab: Option<cron::Schedule>,

    /// Maximum acceptable lag for the secondary location while draining
    /// a pageserver
    #[arg(long)]
    max_secondary_lag_bytes: Option<u64>,

    /// Period with which to send heartbeats to registered nodes
    #[arg(long)]
    heartbeat_interval: Option<humantime::Duration>,

    #[arg(long)]
    long_reconcile_threshold: Option<humantime::Duration>,

    /// Flag to use https for requests to pageserver API.
    #[arg(long, default_value = "false")]
    use_https_pageserver_api: bool,

    // Whether to put timelines onto safekeepers
    #[arg(long, default_value = "false")]
    timelines_onto_safekeepers: bool,

    /// Flag to use https for requests to safekeeper API.
    #[arg(long, default_value = "false")]
    use_https_safekeeper_api: bool,

    /// Path to a file with certificate's private key for https API.
    #[arg(long, default_value = DEFAULT_SSL_KEY_FILE)]
    ssl_key_file: Utf8PathBuf,
    /// Path to a file with a X509 certificate for https API.
    #[arg(long, default_value = DEFAULT_SSL_CERT_FILE)]
    ssl_cert_file: Utf8PathBuf,
    /// Period to reload certificate and private key from files.
    #[arg(long, default_value = DEFAULT_SSL_CERT_RELOAD_PERIOD)]
    ssl_cert_reload_period: humantime::Duration,
    /// Trusted root CA certificates to use in https APIs.
    #[arg(long)]
    ssl_ca_file: Option<Utf8PathBuf>,

    /// Neon local specific flag. When set, ignore [`Cli::control_plane_url`] and deliver
    /// the compute notification directly (instead of via control plane).
    #[arg(long, default_value = "false")]
    use_local_compute_notifications: bool,

    /// Number of safekeepers to choose for a timeline when creating it.
    /// Safekeepers will be choosen from different availability zones.
    /// This option exists primarily for testing purposes.
    #[arg(long, default_value = "3", value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..))]
    timeline_safekeeper_count: usize,

    /// When set, actively checks and initiates heatmap downloads/uploads during reconciliation.
    /// This speed up migrations by avoiding the default wait for the heatmap download interval.
    /// Primarily useful for testing to reduce test execution time.
    #[arg(long, default_value = "false", action=ArgAction::Set)]
    kick_secondary_downloads: bool,

    #[arg(long)]
    shard_split_request_timeout: Option<humantime::Duration>,

    /// **Feature Flag** Whether the storage controller should act to rectify pageserver-reported local disk loss.
    #[arg(long, default_value = "false")]
    handle_ps_local_disk_loss: bool,
}

enum StrictMode {
    /// In strict mode, we will require that all secrets are loaded, i.e. security features
    /// may not be implicitly turned off by omitting secrets in the environment.
    Strict,
    /// In dev mode, secrets are optional, and omitting a particular secret will implicitly
    /// disable the auth related to it (e.g. no pageserver jwt key -> send unauthenticated
    /// requests, no public key -> don't authenticate incoming requests).
    Dev,
}

impl Default for StrictMode {
    fn default() -> Self {
        Self::Strict
    }
}

/// Secrets may either be provided on the command line (for testing), or loaded from AWS SecretManager: this
/// type encapsulates the logic to decide which and do the loading.
struct Secrets {
    database_url: String,
    public_key: Option<JwtAuth>,
    pageserver_jwt_token: Option<String>,
    safekeeper_jwt_token: Option<String>,
    control_plane_jwt_token: Option<String>,
    peer_jwt_token: Option<String>,
    lakebase_admin_url: String,
    lakebase_admin_token: Option<String>,
}

const POSTHOG_CONFIG_ENV: &str = "POSTHOG_CONFIG";

impl Secrets {
    const DATABASE_URL_ENV: &'static str = "DATABASE_URL";
    const PAGESERVER_JWT_TOKEN_ENV: &'static str = "PAGESERVER_JWT_TOKEN";
    const SAFEKEEPER_JWT_TOKEN_ENV: &'static str = "SAFEKEEPER_JWT_TOKEN";
    const CONTROL_PLANE_JWT_TOKEN_ENV: &'static str = "CONTROL_PLANE_JWT_TOKEN";
    const PEER_JWT_TOKEN_ENV: &'static str = "PEER_JWT_TOKEN";
    const LAKEBASE_ADMIN_URL_ENV: &'static str = "LAKEBASE_ADMIN_URL";
    const LAKEBASE_ADMIN_TOKEN_ENV: &'static str = "LAKEBASE_ADMIN_TOKEN";
    const PUBLIC_KEY_ENV: &'static str = "PUBLIC_KEY";

    /// Load secrets from, in order of preference:
    /// - CLI args if database URL is provided on the CLI
    /// - Environment variables if DATABASE_URL is set.
    /// - If neither is set, fetch the database URL from DEW CSMS using CCE Pod
    ///   Identity temporary credentials (LakeBase feature: no plaintext
    ///   password in the deployment).
    async fn load(args: &Cli) -> anyhow::Result<Self> {
        let database_url =
            if let Some(v) = Self::load_secret(&args.database_url, Self::DATABASE_URL_ENV) {
                v
            } else {
                tracing::info!(
                    "No --database-url / DATABASE_URL provided; fetching database URL from DEW CSMS"
                );
                storage_controller::lakebase_csms::resolve_database_url().await?
            };

        let public_key = match Self::load_secret(&args.public_key, Self::PUBLIC_KEY_ENV) {
            Some(v) => Some(JwtAuth::from_key(v).context("Loading public key")?),
            None => None,
        };

        let this = Self {
            database_url,
            public_key,
            pageserver_jwt_token: Self::load_secret(
                &args.jwt_token,
                Self::PAGESERVER_JWT_TOKEN_ENV,
            ),
            safekeeper_jwt_token: Self::load_secret(
                &args.safekeeper_jwt_token,
                Self::SAFEKEEPER_JWT_TOKEN_ENV,
            ),
            control_plane_jwt_token: Self::load_secret(
                &args.control_plane_jwt_token,
                Self::CONTROL_PLANE_JWT_TOKEN_ENV,
            ),
            peer_jwt_token: Self::load_secret(&args.peer_jwt_token, Self::PEER_JWT_TOKEN_ENV),
            lakebase_admin_url: Self::load_secret(
                &args.lakebase_admin_url,
                Self::LAKEBASE_ADMIN_URL_ENV,
            )
            .unwrap_or_else(|| "http://lakebase-admin:8080".to_string()),
            lakebase_admin_token: Self::load_secret(
                &args.lakebase_admin_token,
                Self::LAKEBASE_ADMIN_TOKEN_ENV,
            ),
        };

        Ok(this)
    }

    fn load_secret(cli: &Option<String>, env_name: &str) -> Option<String> {
        if let Some(v) = cli {
            Some(v.clone())
        } else {
            std::env::var(env_name).ok()
        }
    }
}

fn main() -> anyhow::Result<()> {
    logging::init(
        LogFormat::Plain,
        logging::TracingErrorLayerEnablement::Disabled,
        logging::Output::Stdout,
    )?;

    // log using tracing so we don't get confused output by default hook writing to stderr
    utils::logging::replace_panic_hook_with_tracing_panic_hook().forget();

    let _sentry_guard = init_sentry(Some(GIT_VERSION.into()), &[]);

    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // let sentry send a message (and flush)
        // and trace the error
        hook(info);

        std::process::exit(1);
    }));

    tokio::runtime::Builder::new_current_thread()
        // We use spawn_blocking for database operations, so require approximately
        // as many blocking threads as we will open database connections.
        .max_blocking_threads(Persistence::MAX_CONNECTIONS as usize)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let launch_ts = Box::leak(Box::new(LaunchTimestamp::generate()));

    preinitialize_metrics();

    let args = Cli::parse();
    tracing::info!(
        "version: {}, launch_timestamp: {}, build_tag {}",
        GIT_VERSION,
        launch_ts.to_string(),
        BUILD_TAG,
    );

    let build_info = BuildInfo {
        revision: GIT_VERSION,
        build_tag: BUILD_TAG,
    };

    let strict_mode = if args.dev {
        StrictMode::Dev
    } else {
        StrictMode::Strict
    };

    let secrets = Secrets::load(&args).await?;

    // Validate required secrets and arguments are provided in strict mode
    match strict_mode {
        StrictMode::Strict
            if (secrets.public_key.is_none()
                || secrets.pageserver_jwt_token.is_none()
                || secrets.control_plane_jwt_token.is_none()
                || secrets.safekeeper_jwt_token.is_none()) =>
        {
            // Production systems should always have secrets configured: if public_key was not set
            // then we would implicitly disable auth.
            anyhow::bail!(
                "Insecure config!  One or more secrets is not set.  This is only permitted in `--dev` mode"
            );
        }
        StrictMode::Strict if args.ops_url.is_none() && args.control_plane_url.is_none() => {
            // Production systems should always have an ops URL set (or a fallback control plane URL),
            // to ensure notify-attach can advance the AR001 state machine and to prevent falling
            // back to trying to use neon_local.
            anyhow::bail!(
                "`--ops-url` or `--control-plane-url` is required in strict mode (for notify-attach).  This is only permitted in `--dev` mode"
            );
        }
        StrictMode::Strict if args.use_local_compute_notifications => {
            anyhow::bail!("`--use-local-compute-notifications` is only permitted in `--dev` mode");
        }
        StrictMode::Strict if args.timeline_safekeeper_count < 3 => {
            anyhow::bail!(
                "Running with less than 3 safekeepers per timeline is only permitted in `--dev` mode"
            );
        }
        StrictMode::Strict if args.enable_encryption && args.lakebase_admin_url.is_none() => {
            anyhow::bail!(
                "`--enable-encryption=true` requires `--lakebase-admin-url` to be set, so the \
                 storage controller can fetch plaintext DEKs on demand from the management plane"
            );
        }
        StrictMode::Strict
            if matches!(args.compute_hook_mode, ComputeHookMode::Trigger)
                && args.jobserver_url.is_none() =>
        {
            // The trigger endpoint only lives on the jobserver; the
            // `control_plane_url` fallback doesn't carry it.
            anyhow::bail!(
                "`--jobserver-url` is required in strict mode when \
                 `--compute-hook-mode` is trigger.  This is only permitted in `--dev` mode"
            );
        }
        StrictMode::Strict => {
            tracing::info!("Starting in strict mode: configuration is OK.")
        }
        StrictMode::Dev => {
            tracing::warn!("Starting in dev mode: this may be an insecure configuration.")
        }
    }

    let ssl_ca_certs =
        storage_controller::load_root_cas(args.ssl_ca_file.as_deref().map(|p| p.as_std_path()))
            .await?;

    // In trigger mode, fail startup when the reconfigure-trigger endpoint
    // is unreachable.
    if matches!(args.compute_hook_mode, ComputeHookMode::Trigger) {
        let jobserver_base = args
            .jobserver_url
            .as_deref()
            .or(args.control_plane_url.as_deref())
            .expect(
                "strict mode validated jobserver_url; dev mode falls back to control_plane_url",
            );
        storage_controller::compute_hook::ping_reconfigure_trigger(jobserver_base).await?;
    }

    let posthog_config = if let Ok(json) = std::env::var(POSTHOG_CONFIG_ENV) {
        let res: Result<PostHogConfig, _> = serde_json::from_str(&json);
        if let Ok(config) = res {
            Some(config)
        } else {
            tracing::warn!("Invalid posthog config: {json}");
            None
        }
    } else {
        None
    };

    let config = Config {
        pageserver_jwt_token: secrets.pageserver_jwt_token,
        safekeeper_jwt_token: secrets.safekeeper_jwt_token,
        control_plane_jwt_token: secrets.control_plane_jwt_token,
        peer_jwt_token: secrets.peer_jwt_token,
        lakebase_admin_url: secrets.lakebase_admin_url,
        lakebase_admin_token: secrets.lakebase_admin_token,
        enable_encryption: args.enable_encryption,
        key_material_cache_capacity: 1024,
        ops_url: args.ops_url,
        jobserver_url: args.jobserver_url,
        control_plane_url: args.control_plane_url,
        compute_hook_mode: args.compute_hook_mode,
        compute_hook_payload: args.compute_hook_payload,
        compute_hook_trigger_fast_attempts: args.compute_hook_trigger_fast_attempts,
        max_offline_interval: args
            .max_offline_interval
            .map(humantime::Duration::into)
            .unwrap_or(MAX_OFFLINE_INTERVAL_DEFAULT),
        max_warming_up_interval: args
            .max_warming_up_interval
            .map(humantime::Duration::into)
            .unwrap_or(MAX_WARMING_UP_INTERVAL_DEFAULT),
        reconciler_concurrency: args
            .reconciler_concurrency
            .unwrap_or(RECONCILER_CONCURRENCY_DEFAULT),
        priority_reconciler_concurrency: args
            .priority_reconciler_concurrency
            .unwrap_or(PRIORITY_RECONCILER_CONCURRENCY_DEFAULT),
        safekeeper_reconciler_concurrency: args
            .safekeeper_reconciler_concurrency
            .unwrap_or(SAFEKEEPER_RECONCILER_CONCURRENCY_DEFAULT),
        tenant_rate_limit: args.tenant_rate_limit,
        split_threshold: args.split_threshold,
        max_split_shards: args.max_split_shards,
        initial_split_threshold: args.initial_split_threshold,
        initial_split_shards: args.initial_split_shards,
        neon_local_repo_dir: args.neon_local_repo_dir,
        max_secondary_lag_bytes: args.max_secondary_lag_bytes,
        heartbeat_interval: args
            .heartbeat_interval
            .map(humantime::Duration::into)
            .unwrap_or(HEARTBEAT_INTERVAL_DEFAULT),
        long_reconcile_threshold: args
            .long_reconcile_threshold
            .map(humantime::Duration::into)
            .unwrap_or(LONG_RECONCILE_THRESHOLD_DEFAULT),
        address_for_peers: args.address_for_peers,
        start_as_candidate: args.start_as_candidate,
        use_https_pageserver_api: args.use_https_pageserver_api,
        use_https_safekeeper_api: args.use_https_safekeeper_api,
        ssl_ca_certs,
        timelines_onto_safekeepers: args.timelines_onto_safekeepers,
        use_local_compute_notifications: args.use_local_compute_notifications,
        timeline_safekeeper_count: args.timeline_safekeeper_count,
        posthog_config: posthog_config.clone(),
        kick_secondary_downloads: args.kick_secondary_downloads,
        shard_split_request_timeout: args
            .shard_split_request_timeout
            .map(humantime::Duration::into)
            .unwrap_or(Duration::MAX),
        handle_ps_local_disk_loss: args.handle_ps_local_disk_loss,
    };

    // Validate that we can connect to the database.  The connection is kept rather
    // than dropped: the capability probe runs on it, and the pool size depends on
    // what the probe finds (`max_connections`), so the pool cannot be built yet.
    let mut conn =
        Persistence::await_connection(&secrets.database_url, args.db_connect_timeout.into())
            .await?;

    // Must run before the pool is created: the timeout is applied to each new
    // connection as it is established.
    storage_controller::persistence::set_statement_timeout(
        args.db_statement_timeout.map(|timeout| timeout.into()),
    );

    // `0` would make bb8 panic while building the pool; reject it with a proper
    // message instead (design doc 3.6.3.1 G-5).
    let db_kind: DatabaseKind = args.db_kind.into();
    if args.db_max_connections == Some(0) {
        anyhow::bail!(
            "--db-max-connections=0 is invalid: set it to at least 1, or leave it unset to use \
             the default ({} for --db-kind={})",
            db_kind.default_max_connections(),
            db_kind.as_str(),
        );
    }

    // Probe the backend once, on the connection we already have.  This has to happen
    // *before* the pool is built: the G-5 budget is derived from the server's
    // `max_connections`, and bb8 fixes `max_size` at construction time -- a pool can
    // never be shrunk afterwards.  Probing first also means a `--db-kind` mismatch
    // (G-2/G-4) or a wrong database compatibility mode (G-7) fails before any pool,
    // migration or reconcile exists.
    //
    // Note: this connection was established before `set_statement_timeout` above, so
    // it runs without a statement timeout.  That is intentional -- the probe is a
    // handful of read-only catalog queries with no lock waits -- and it is dropped
    // right after the probe.
    let capabilities = storage_controller::gaussdb::probe_backend(&mut conn, db_kind).await?;
    drop(conn);

    // G-5: the 10% connection budget applies to `--db-kind=gaussdb` only (P1: PostgreSQL
    // keeps its historical behaviour, including the 99-connection default). For GaussDB an
    // explicitly configured `--db-max-connections` above the budget is a configuration
    // error (fatal), while an over-budget *default* is clamped with a warning, so that
    // "no configuration" keeps working on small instances (G-1/P1).
    let pool_max_size =
        db_kind.resolve_pool_size(args.db_max_connections, capabilities.max_connections)?;

    let persistence =
        Arc::new(Persistence::new(secrets.database_url, db_kind, Some(pool_max_size)).await);

    // Cross-check the probe against --db-kind, validate the database compatibility
    // mode, warn about the pool budget, and publish the `storage_controller_db_*`
    // metrics.  Any mismatch is fatal here, before we touch any data
    // (design doc 3.6.3.1 G-2/G-4/G-5/G-7).
    persistence.finish_init(capabilities)?;

    let service = Service::spawn(config, persistence.clone()).await?;

    let auth = secrets
        .public_key
        .map(|jwt_auth| Arc::new(SwappableJwtAuth::new(jwt_auth)));
    let router = make_router(service.clone(), auth, build_info)
        .build()
        .map_err(|err| anyhow!(err))?;
    let http_service =
        Arc::new(http_utils::RequestServiceBuilder::new(router).map_err(|err| anyhow!(err))?);

    let api_shutdown = CancellationToken::new();

    // Start HTTP server
    let http_server_task: OptionFuture<_> = match args.listen {
        Some(http_addr) => {
            let http_listener = tcp_listener::bind(http_addr)?;
            let http_server =
                http_utils::server::Server::new(Arc::clone(&http_service), http_listener, None)?;

            tracing::info!("Serving HTTP on {}", http_addr);
            Some(tokio::task::spawn(http_server.serve(api_shutdown.clone())))
        }
        None => None,
    }
    .into();

    // Start HTTPS server
    let https_server_task: OptionFuture<_> = match args.listen_https {
        Some(https_addr) => {
            let https_listener = tcp_listener::bind(https_addr)?;

            let resolver = ReloadingCertificateResolver::new(
                "main",
                &args.ssl_key_file,
                &args.ssl_cert_file,
                *args.ssl_cert_reload_period,
            )
            .await?;

            let server_config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(resolver);

            let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let https_server =
                http_utils::server::Server::new(http_service, https_listener, Some(tls_acceptor))?;

            tracing::info!("Serving HTTPS on {}", https_addr);
            Some(tokio::task::spawn(https_server.serve(api_shutdown.clone())))
        }
        None => None,
    }
    .into();

    let chaos_task = args.chaos_interval.map(|interval| {
        let service = service.clone();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let chaos_exit_crontab = args.chaos_exit_crontab;
        (
            tokio::task::spawn(
                async move {
                    let mut chaos_injector =
                        ChaosInjector::new(service, interval.into(), chaos_exit_crontab);
                    chaos_injector.run(cancel_bg).await
                }
                .instrument(tracing::info_span!("chaos_injector")),
            ),
            cancel,
        )
    });

    let feature_flag_task = if let Some(posthog_config) = posthog_config {
        let service = service.clone();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let task = tokio::task::spawn(
            async move {
                match FeatureFlagService::new(service, posthog_config) {
                    Ok(feature_flag_service) => {
                        let feature_flag_service = Arc::new(feature_flag_service);
                        feature_flag_service.run(cancel_bg).await
                    }
                    Err(e) => {
                        tracing::warn!("Failed to create feature flag service: {}", e);
                    }
                };
            }
            .instrument(tracing::info_span!("feature_flag_service")),
        );
        Some((task, cancel))
    } else {
        None
    };

    // Wait until we receive a signal
    let mut sigint = tokio::signal::unix::signal(SignalKind::interrupt())?;
    let mut sigquit = tokio::signal::unix::signal(SignalKind::quit())?;
    let mut sigterm = tokio::signal::unix::signal(SignalKind::terminate())?;
    tokio::pin!(http_server_task, https_server_task);
    tokio::select! {
        _ = sigint.recv() => {},
        _ = sigterm.recv() => {},
        _ = sigquit.recv() => {},
        Some(err) = &mut http_server_task => {
            panic!("HTTP server task failed: {err:#?}");
        }
        Some(err) = &mut https_server_task => {
            panic!("HTTPS server task failed: {err:#?}");
        }
    }
    tracing::info!("Terminating on signal");

    // Stop HTTP and HTTPS servers first, so that we don't have to service requests
    // while shutting down Service.
    api_shutdown.cancel();

    // If the deadline is exceeded, we will fall through and shut down the service anyway,
    // any request handlers in flight will experience cancellation & their clients will
    // see a torn connection.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    match tokio::time::timeout_at(deadline, http_server_task).await {
        Ok(Some(Ok(_))) => tracing::info!("Joined HTTP server task"),
        Ok(Some(Err(e))) => tracing::error!("Error joining HTTP server task: {e}"),
        Ok(None) => {} // HTTP is disabled.
        Err(_) => tracing::warn!("Timed out joining HTTP server task"),
    }

    match tokio::time::timeout_at(deadline, https_server_task).await {
        Ok(Some(Ok(_))) => tracing::info!("Joined HTTPS server task"),
        Ok(Some(Err(e))) => tracing::error!("Error joining HTTPS server task: {e}"),
        Ok(None) => {} // HTTPS is disabled.
        Err(_) => tracing::warn!("Timed out joining HTTPS server task"),
    }

    // If we were injecting chaos, stop that so that we're not calling into Service while it shuts down
    if let Some((chaos_jh, chaos_cancel)) = chaos_task {
        chaos_cancel.cancel();
        chaos_jh.await.ok();
    }

    // If we were running the feature flag service, stop that so that we're not calling into Service while it shuts down
    if let Some((feature_flag_task, feature_flag_cancel)) = feature_flag_task {
        feature_flag_cancel.cancel();
        feature_flag_task.await.ok();
    }

    service.shutdown().await;
    tracing::info!("Service shutdown complete");

    std::process::exit(0);
}
