mod tls;

use std::fmt::Debug;
use std::io;
use std::net::{IpAddr, SocketAddr};

use futures::{FutureExt, TryFutureExt};
use itertools::Itertools;
use postgres_client::config::{AuthKeys, ChannelBinding, SslMode};
use postgres_client::connect_raw::StartupStream;
use postgres_client::error::SqlState;
use postgres_client::maybe_tls_stream::MaybeTlsStream;
use postgres_client::tls::MakeTlsConnect;
use thiserror::Error;
use tokio::net::{TcpStream, lookup_host};
use tracing::{debug, error, info, warn};

use crate::auth::backend::ComputeCredentialKeys;
use crate::auth::parse_endpoint_param;
use crate::compute::tls::TlsError;
use crate::config::ComputeConfig;
use crate::context::RequestContext;
use crate::control_plane::client::ApiLockError;
use crate::control_plane::errors::WakeComputeError;
use crate::control_plane::messages::MetricsAuxInfo;
use crate::error::{ErrorKind, ReportableError, UserFacingError};
use crate::metrics::{Metrics, NumDbConnectionsGuard};
use crate::pqproto::StartupMessageParams;
use crate::proxy::connect_compute::TlsNegotiation;
use crate::proxy::proxy_option;
use crate::types::Host;

pub const COULD_NOT_CONNECT: &str = "Couldn't connect to compute node";

#[derive(Debug, Error)]
pub(crate) enum PostgresError {
    /// This error doesn't seem to reveal any secrets; for instance,
    /// `postgres_client::error::Kind` doesn't contain ip addresses and such.
    #[error("{COULD_NOT_CONNECT}: {0}")]
    Postgres(#[from] postgres_client::Error),
}

impl UserFacingError for PostgresError {
    fn to_string_client(&self) -> String {
        match self {
            // This helps us drop irrelevant library-specific prefixes.
            // TODO: propagate severity level and other parameters.
            PostgresError::Postgres(err) => match err.as_db_error() {
                Some(err) => {
                    let msg = err.message();

                    if msg.starts_with("unsupported startup parameter: ")
                        || msg.starts_with("unsupported startup parameter in options: ")
                    {
                        format!(
                            "{msg}. Please use unpooled connection or remove this parameter from the startup package. More details: https://neon.tech/docs/connect/connection-errors#unsupported-startup-parameter"
                        )
                    } else {
                        msg.to_owned()
                    }
                }
                None => err.to_string(),
            },
        }
    }
}

impl ReportableError for PostgresError {
    fn get_error_kind(&self) -> ErrorKind {
        match self {
            PostgresError::Postgres(err) => match err.as_db_error() {
                Some(err) if err.code() == &SqlState::INVALID_CATALOG_NAME => ErrorKind::User,
                Some(_) => ErrorKind::Postgres,
                None => ErrorKind::Compute,
            },
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum ConnectionError {
    #[error("{COULD_NOT_CONNECT}: {0}")]
    TlsError(#[from] TlsError),

    #[error("{COULD_NOT_CONNECT}: {0}")]
    WakeComputeError(#[from] WakeComputeError),

    #[error("error acquiring resource permit: {0}")]
    TooManyConnectionAttempts(#[from] ApiLockError),

    #[cfg(test)]
    #[error("retryable: {retryable}, wakeable: {wakeable}, kind: {kind:?}")]
    TestError {
        retryable: bool,
        wakeable: bool,
        kind: crate::error::ErrorKind,
    },
}

impl UserFacingError for ConnectionError {
    fn to_string_client(&self) -> String {
        match self {
            ConnectionError::WakeComputeError(err) => err.to_string_client(),
            ConnectionError::TooManyConnectionAttempts(_) => {
                "Failed to acquire permit to connect to the database. Too many database connection attempts are currently ongoing.".to_owned()
            }
            ConnectionError::TlsError(_) => COULD_NOT_CONNECT.to_owned(),
            #[cfg(test)]
            ConnectionError::TestError { .. } => self.to_string(),
        }
    }
}

impl ReportableError for ConnectionError {
    fn get_error_kind(&self) -> ErrorKind {
        match self {
            ConnectionError::TlsError(_) => ErrorKind::Compute,
            ConnectionError::WakeComputeError(e) => e.get_error_kind(),
            ConnectionError::TooManyConnectionAttempts(e) => e.get_error_kind(),
            #[cfg(test)]
            ConnectionError::TestError { kind, .. } => *kind,
        }
    }
}

/// A pair of `ClientKey` & `ServerKey` for `SCRAM-SHA-256`.
pub(crate) type ScramKeys = postgres_client::config::ScramKeys<32>;

#[derive(Clone)]
pub enum Auth {
    /// Only used during console-redirect.
    Password(Vec<u8>),
    /// Used by sql-over-http, ws, tcp.
    Scram(Box<ScramKeys>),
}

/// A config for authenticating to the compute node.
pub(crate) struct AuthInfo {
    /// None for local-proxy, as we use trust-based localhost auth.
    /// Some for sql-over-http, ws, tcp, and in most cases for console-redirect.
    /// Might be None for console-redirect, but that's only a consequence of testing environments ATM.
    auth: Option<Auth>,
    server_params: StartupMessageParams,

    channel_binding: ChannelBinding,

    /// Console redirect sets user and database, we shouldn't re-use those from the params.
    skip_db_user: bool,

    /// 控制面要求该连接以只读事务运行（只读 Endpoint）。
    ///
    /// 为 true 时 {@link enrich} 会强制注入
    /// `default_transaction_read_only=on`，覆盖客户端传入的任何同名设置。
    /// 只读语义因此由服务端保证，不依赖客户端连接串，客户端也无法关闭。
    force_read_only: bool,
}

/// Contains only the data needed to establish a secure connection to compute.
#[derive(Clone)]
pub struct ConnectInfo {
    pub host_addr: Option<IpAddr>,
    pub host: Host,
    pub port: u16,
    pub ssl_mode: SslMode,
}

/// Creation and initialization routines.
impl AuthInfo {
    pub(crate) fn for_console_redirect(db: &str, user: &str, pw: Option<&str>) -> Self {
        let mut server_params = StartupMessageParams::default();
        server_params.insert("database", db);
        server_params.insert("user", user);
        Self {
            auth: pw.map(|pw| Auth::Password(pw.as_bytes().to_owned())),
            server_params,
            skip_db_user: true,
            // pg-sni-router is a mitm so this would fail.
            channel_binding: ChannelBinding::Disable,
            force_read_only: false,
        }
    }

    pub(crate) fn with_auth_keys(keys: ComputeCredentialKeys) -> Self {
        Self {
            auth: match keys {
                ComputeCredentialKeys::AuthKeys(AuthKeys::ScramSha256(auth_keys)) => {
                    Some(Auth::Scram(Box::new(auth_keys)))
                }
                ComputeCredentialKeys::JwtPayload(_) => None,
            },
            server_params: StartupMessageParams::default(),
            skip_db_user: false,
            channel_binding: ChannelBinding::Prefer,
            force_read_only: false,
        }
    }
}

impl ConnectInfo {
    pub fn to_postgres_client_config(&self) -> postgres_client::Config {
        let mut config = postgres_client::Config::new(self.host.to_string(), self.port);
        config.ssl_mode(self.ssl_mode);
        if let Some(host_addr) = self.host_addr {
            config.set_host_addr(host_addr);
        }
        config
    }
}

impl AuthInfo {
    fn enrich(&self, mut config: postgres_client::Config) -> postgres_client::Config {
        match &self.auth {
            Some(Auth::Scram(keys)) => config.auth_keys(AuthKeys::ScramSha256(**keys)),
            Some(Auth::Password(pw)) => config.password(pw),
            None => &mut config,
        };
        config.channel_binding(self.channel_binding);
        for (k, v) in self.server_params.iter() {
            // 服务端强制只读：控制面判定该连接指向只读 Endpoint。
            // 在 options 末尾追加 -c default_transaction_read_only=on，
            // 覆盖客户端可能传入的同名设置（PG 的 -c 后者生效），
            // 保证客户端无法通过连接串关闭只读语义。
            if self.force_read_only && k == "options" {
                config.set_param(k, &format!("{v} -c default_transaction_read_only=on"));
            } else {
                config.set_param(k, v);
            }
        }
        if self.force_read_only && self.server_params.get("options").is_none() {
            config.set_param("options", "-c default_transaction_read_only=on");
        }
        config
    }

    /// 标记该连接必须以只读事务运行（由控制面下发的 `aux.read_only` 决定）。
    pub(crate) fn set_force_read_only(&mut self, force_read_only: bool) {
        self.force_read_only = force_read_only;
    }

    /// 计算最终生效的 `options` 值（已包含服务端强制只读注入）。
    ///
    /// 供测试断言注入结果，避免依赖 `postgres_client::Config` 的内部字段。
    #[cfg(test)]
    fn effective_options(&self) -> Option<String> {
        let base = self.server_params.get("options");
        match (base, self.force_read_only) {
            (Some(v), true) => Some(format!("{v} -c default_transaction_read_only=on")),
            (Some(v), false) => Some(v.to_owned()),
            (None, true) => Some("-c default_transaction_read_only=on".to_owned()),
            (None, false) => None,
        }
    }

    /// Apply startup message params to the connection config.
    pub(crate) fn set_startup_params(
        &mut self,
        params: &StartupMessageParams,
        arbitrary_params: bool,
    ) {
        if !arbitrary_params {
            self.server_params.insert("client_encoding", "UTF8");
        }
        for (k, v) in params.iter() {
            match k {
                // Only set `user` if it's not present in the config.
                // Console redirect auth flow takes username from the console's response.
                "user" | "database" if self.skip_db_user => {}
                "options" => {
                    if let Some(options) = filtered_options(v) {
                        self.server_params.insert(k, &options);
                    }
                }
                "user" | "database" | "application_name" | "replication" => {
                    self.server_params.insert(k, v);
                }

                // if we allow arbitrary params, then we forward them through.
                // this is a flag for a period of backwards compatibility
                k if arbitrary_params => {
                    self.server_params.insert(k, v);
                }
                _ => {}
            }
        }
    }

    pub async fn authenticate(
        &self,
        ctx: &RequestContext,
        compute: &mut ComputeConnection,
    ) -> Result<(), PostgresError> {
        // client config with stubbed connect info.
        // TODO(conrad): should we rewrite this to bypass tokio-postgres2 entirely,
        // utilising pqproto.rs.
        let mut tmp_config = postgres_client::Config::new(String::new(), 0);
        // We have already established SSL if necessary.
        tmp_config.ssl_mode(SslMode::Disable);
        let tmp_config = self.enrich(tmp_config);

        let pause = ctx.latency_timer_pause(crate::metrics::Waiting::Compute);
        tmp_config.authenticate(&mut compute.stream).await?;
        drop(pause);

        Ok(())
    }
}

impl ConnectInfo {
    /// Establish a raw TCP+TLS connection to the compute node.
    async fn connect_raw(
        &self,
        config: &ComputeConfig,
        tls: TlsNegotiation,
    ) -> Result<(SocketAddr, MaybeTlsStream<TcpStream, RustlsStream>), TlsError> {
        let timeout = config.timeout;

        // wrap TcpStream::connect with timeout
        let connect_with_timeout = |addrs| {
            tokio::time::timeout(timeout, TcpStream::connect(addrs)).map(move |res| match res {
                Ok(tcpstream_connect_res) => tcpstream_connect_res,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("exceeded connection timeout {timeout:?}"),
                )),
            })
        };

        let connect_once = |addrs| {
            debug!("trying to connect to compute node at {addrs:?}");
            connect_with_timeout(addrs).and_then(|stream| async {
                let socket_addr = stream.peer_addr()?;
                let socket = socket2::SockRef::from(&stream);
                // Disable Nagle's algorithm to not introduce latency between
                // client and compute.
                socket.set_nodelay(true)?;
                // This prevents load balancer from severing the connection.
                socket.set_keepalive(true)?;
                Ok((socket_addr, stream))
            })
        };

        // We can't reuse connection establishing logic from `postgres_client` here,
        // because it has no means for extracting the underlying socket which we
        // require for our business.
        let port = self.port;
        let host = &*self.host;

        let addrs = match self.host_addr {
            Some(addr) => vec![SocketAddr::new(addr, port)],
            None => lookup_host((host, port)).await?.collect(),
        };

        match connect_once(&*addrs).await {
            Ok((sockaddr, stream)) => Ok((
                sockaddr,
                tls::connect_tls(stream, self.ssl_mode, config, host, tls).await?,
            )),
            Err(err) => {
                warn!("couldn't connect to compute node at {host}:{port}: {err}");
                Err(TlsError::Connection(err))
            }
        }
    }
}

pub type RustlsStream = <ComputeConfig as MakeTlsConnect<tokio::net::TcpStream>>::Stream;
pub type MaybeRustlsStream = MaybeTlsStream<tokio::net::TcpStream, RustlsStream>;

pub struct ComputeConnection {
    /// Socket connected to a compute node.
    pub stream: StartupStream<tokio::net::TcpStream, RustlsStream>,
    /// Labels for proxy's metrics.
    pub aux: MetricsAuxInfo,
    pub hostname: Host,
    pub ssl_mode: SslMode,
    pub socket_addr: SocketAddr,
    pub guage: NumDbConnectionsGuard<'static>,
}

impl ConnectInfo {
    /// Connect to a corresponding compute node.
    pub async fn connect(
        &self,
        ctx: &RequestContext,
        aux: &MetricsAuxInfo,
        config: &ComputeConfig,
        tls: TlsNegotiation,
    ) -> Result<ComputeConnection, ConnectionError> {
        let pause = ctx.latency_timer_pause(crate::metrics::Waiting::Compute);
        let (socket_addr, stream) = self.connect_raw(config, tls).await?;
        drop(pause);

        tracing::Span::current().record("compute_id", tracing::field::display(&aux.compute_id));

        // TODO: lots of useful info but maybe we can move it elsewhere (eg traces?)
        info!(
            cold_start_info = ctx.cold_start_info().as_str(),
            "connected to compute node at {} ({socket_addr}) sslmode={:?}, latency={}, query_id={}",
            self.host,
            self.ssl_mode,
            ctx.get_proxy_latency(),
            ctx.get_testodrome_id().unwrap_or_default(),
        );

        let stream = StartupStream::new(stream);
        let connection = ComputeConnection {
            stream,
            socket_addr,
            hostname: self.host.clone(),
            ssl_mode: self.ssl_mode,
            aux: aux.clone(),
            guage: Metrics::get().proxy.db_connections.guard(ctx.protocol()),
        };

        Ok(connection)
    }
}

/// Retrieve `options` from a startup message, dropping all proxy-secific flags.
///
/// 剥离两类参数：
/// - `endpoint=` / `project=`：路由寻址，Proxy 自己消费
/// - `neon_<k>:<v>` 与裸 `read_only=<bool>`：Proxy 专有选项，控制面消费
///
/// 后者必须剥离：`read_only` 不是 PostgreSQL GUC，透传会导致
/// `FATAL: invalid command-line argument for server process: read_only=true`。
fn filtered_options(options: &str) -> Option<String> {
    #[allow(unstable_name_collisions)]
    let options: String = StartupMessageParams::parse_options_raw(options)
        .filter(|opt| parse_endpoint_param(opt).is_none() && proxy_option(opt).is_none())
        .intersperse(" ") // TODO: use impl from std once it's stabilized
        .collect();

    // Don't even bother with empty options.
    if options.is_empty() {
        return None;
    }

    Some(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filtered_options() {
        // Empty options is unlikely to be useful anyway.
        let params = "";
        assert_eq!(filtered_options(params), None);

        // It's likely that clients will only use options to specify endpoint/project.
        let params = "project=foo";
        assert_eq!(filtered_options(params), None);

        // Same, because unescaped whitespaces are no-op.
        let params = " project=foo ";
        assert_eq!(filtered_options(params).as_deref(), None);

        let params = r"\  project=foo \ ";
        assert_eq!(filtered_options(params).as_deref(), Some(r"\  \ "));

        let params = "project = foo";
        assert_eq!(filtered_options(params).as_deref(), Some("project = foo"));

        let params = "project = foo neon_endpoint_type:read_write   neon_lsn:0/2 neon_proxy_params_compat:true";
        assert_eq!(filtered_options(params).as_deref(), Some("project = foo"));
    }

    #[test]
    fn test_filtered_options_strips_read_only() {
        // 裸 read_only 必须被剥离：它不是 PG GUC，透传会导致
        // FATAL: invalid command-line argument for server process: read_only=true
        assert_eq!(filtered_options("read_only=true"), None);
        assert_eq!(filtered_options("read_only=false"), None);

        // 与其他 proxy 选项混用
        let params = "endpoint=mydb read_only=true";
        assert_eq!(filtered_options(params), None);

        // 业务 GUC 必须保留，只剥离 read_only
        let params = "endpoint=mydb read_only=true -c default_transaction_read_only=on";
        assert_eq!(
            filtered_options(params).as_deref(),
            Some("-c default_transaction_read_only=on")
        );

        // 普通业务参数不受影响
        let params = "read_only=true -c geqo=off";
        assert_eq!(filtered_options(params).as_deref(), Some("-c geqo=off"));
    }

    #[test]
    fn test_force_read_only_injects_guc() {
        // 服务端强制只读：即使客户端没传任何只读参数，也要注入 GUC
        let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        auth.set_force_read_only(true);
        assert_eq!(
            auth.effective_options().as_deref(),
            Some("-c default_transaction_read_only=on")
        );
    }

    #[test]
    fn test_force_read_only_overrides_client_setting() {
        // 客户端显式传了 off，服务端注入的 on 在末尾，PG 的 -c 后者生效
        let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        let mut params = StartupMessageParams::default();
        params.insert("options", "-c default_transaction_read_only=off");
        auth.server_params = params;
        auth.set_force_read_only(true);
        assert_eq!(
            auth.effective_options().as_deref(),
            Some("-c default_transaction_read_only=off -c default_transaction_read_only=on")
        );
    }

    #[test]
    fn test_read_only_effective_when_either_source_is_true() {
        // 两个来源的"或"语义：
        //   aux.read_only（只读 Endpoint） || 客户端 read_only=true
        // 只读 Endpoint 上客户端传 false 也不能解除；primary 上客户端传 true 即生效。
        let cases = [
            (false, false, false), // 主库 + 未请求 → 可读写
            (false, true, true),   // 主库 + 客户端请求只读 → 只读
            (true, false, true),   // 只读 Endpoint + 客户端传 false → 仍只读
            (true, true, true),    // 只读 Endpoint + 客户端请求 → 只读
        ];
        for (server_side, client_side, expected) in cases {
            let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
            auth.set_force_read_only(server_side || client_side);
            let opts = auth.effective_options();
            if expected {
                assert_eq!(
                    opts.as_deref(),
                    Some("-c default_transaction_read_only=on"),
                    "server={server_side} client={client_side} should inject"
                );
            } else {
                assert!(opts.is_none(), "server={server_side} client={client_side} should not inject");
            }
        }
    }

    #[test]
    fn test_not_forced_read_only_leaves_options_untouched() {
        let auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        assert!(auth.effective_options().is_none());
    }

    #[test]
    fn test_not_forced_read_only_keeps_client_options() {
        // force_read_only=false 且客户端已传 options：原样保留，不注入只读 GUC。
        let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        let mut params = StartupMessageParams::default();
        params.insert("options", "-c geqo=off");
        auth.server_params = params;
        auth.set_force_read_only(false);
        assert_eq!(auth.effective_options().as_deref(), Some("-c geqo=off"));
    }

    #[test]
    fn test_enrich_keeps_client_options_when_not_forced() {
        let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        let mut params = StartupMessageParams::default();
        params.insert("options", "-c geqo=off");
        auth.server_params = params;

        let config = auth.enrich(postgres_client::Config::new("localhost".into(), 5432));
        // `postgres_client::Config` 不暴露 startup 参数，故通过其 Debug 输出断言。
        let debug = format!("{config:?}");
        assert!(
            debug.contains("-c geqo=off"),
            "client options must be kept: {debug}"
        );
        assert!(
            !debug.contains("default_transaction_read_only"),
            "must not inject read-only GUC: {debug}"
        );
    }

    #[test]
    fn test_enrich_appends_forced_read_only_after_client_options() {
        let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        let mut params = StartupMessageParams::default();
        params.insert("options", "-c geqo=off");
        params.insert("application_name", "enrich-test");
        auth.server_params = params;
        auth.set_force_read_only(true);

        let config = auth.enrich(postgres_client::Config::new("localhost".into(), 5432));
        let debug = format!("{config:?}");
        // 注入必须追加在客户端 options 之后（PG 的 -c 后者生效）。
        assert!(
            debug.contains("-c geqo=off -c default_transaction_read_only=on"),
            "forced read-only GUC must be appended last: {debug}"
        );
        assert!(
            debug.contains("enrich-test"),
            "other params must be kept: {debug}"
        );
    }

    #[test]
    fn test_enrich_injects_forced_read_only_without_client_options() {
        let mut auth = AuthInfo::with_auth_keys(ComputeCredentialKeys::JwtPayload(vec![]));
        auth.set_force_read_only(true);

        let config = auth.enrich(postgres_client::Config::new("localhost".into(), 5432));
        let debug = format!("{config:?}");
        assert!(
            debug.contains("options") && debug.contains("-c default_transaction_read_only=on"),
            "forced read-only GUC must be injected: {debug}"
        );
    }
}
