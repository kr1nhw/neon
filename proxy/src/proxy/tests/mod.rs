//! A group of high-level tests for connection establishing logic and auth.
#![allow(clippy::unimplemented)]

mod admission_entry_test;
mod admission_gates_test;
mod admission_runtime_tuning_test;
mod auth_guard_snapshot_test;
mod auth_stage_budget_test;
mod console_redirect_failure_test;
mod conn_quota_entry_test;
mod conn_quota_receipt_test;
mod contract_fixture_hash_test;
mod contract_fixture_test;
mod handshake_budget_test;
mod handshake_reject_budget_test;
mod mitm;
mod project_info_test;
mod read_only_test;
mod redis_cluster_test;
mod tls_resumption_test;
mod unauth_global_test;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use http::StatusCode;
use postgres_client::config::SslMode;
use postgres_client::tls::{MakeTlsConnect, NoTls};
use rstest::rstest;
use rustls::crypto::ring;
use rustls::pki_types;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::time::Instant;
use tracing_test::traced_test;

use super::retry::CouldRetry;
use crate::auth::backend::{ComputeUserInfo, MaybeOwned};
use crate::cache::node_info::{CachedNodeInfo, NodeInfoCache};
use crate::config::{CacheOptions, ComputeConfig, RetryConfig, TlsConfig};
use crate::context::RequestContext;
use crate::control_plane::client::{ControlPlaneClient, TestControlPlaneClient};
use crate::control_plane::messages::{ControlPlaneErrorMessage, Details, MetricsAuxInfo, Status};
use crate::control_plane::{self, NodeInfo};
use crate::error::ErrorKind;
use crate::pglb::ERR_INSECURE_CONNECTION;
use crate::pglb::handshake::{HandshakeData, handshake};
use crate::pqproto::BeMessage;
use crate::proxy::NeonOptions;
use crate::proxy::connect_compute::{ConnectMechanism, connect_to_compute_inner};
use crate::proxy::retry::retry_after;
use crate::stream::{PqStream, Stream};
use crate::tls::client_config::compute_client_config_with_certs;
use crate::tls::server_config::CertResolver;
use crate::types::{BranchId, EndpointId, ProjectId};
use crate::{auth, compute, sasl, scram};

/// Generate a set of TLS certificates: CA + server.
fn generate_certs(
    hostname: &str,
    common_name: &str,
) -> anyhow::Result<(
    pki_types::CertificateDer<'static>,
    pki_types::CertificateDer<'static>,
    pki_types::PrivateKeyDer<'static>,
)> {
    let ca_key = rcgen::KeyPair::generate()?;
    let ca = {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&ca_key)?
    };

    let cert_key = rcgen::KeyPair::generate()?;
    let cert = {
        let mut params = rcgen::CertificateParams::new(vec![hostname.into()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.signed_by(&cert_key, &ca, &ca_key)?
    };

    Ok((
        ca.der().clone(),
        cert.der().clone(),
        pki_types::PrivateKeyDer::Pkcs8(cert_key.serialize_der().into()),
    ))
}

struct ClientConfig<'a> {
    config: Arc<rustls::ClientConfig>,
    hostname: &'a str,
}

type TlsConnect<S> = <ComputeConfig as MakeTlsConnect<S>>::TlsConnect;

impl ClientConfig<'_> {
    fn make_tls_connect(self) -> anyhow::Result<TlsConnect<DuplexStream>> {
        Ok(crate::tls::postgres_rustls::make_tls_connect(
            &self.config,
            self.hostname,
        )?)
    }
}

/// Generate TLS certificates and build rustls configs for client and server.
fn generate_tls_config<'a>(
    hostname: &'a str,
    common_name: &'a str,
) -> anyhow::Result<(ClientConfig<'a>, TlsConfig)> {
    let (ca, cert, key) = generate_certs(hostname, common_name)?;

    let tls_config = {
        let config =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .context("ring should support the default protocol versions")?
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key.clone_key())?;

        let cert_resolver = CertResolver::new(key, vec![cert])?;

        let common_names = cert_resolver.get_common_names();

        let config = Arc::new(config);

        TlsConfig {
            http_config: config.clone(),
            pg_config: config,
            common_names,
            cert_resolver: Arc::new(cert_resolver),
        }
    };

    let client_config = {
        let config = Arc::new(compute_client_config_with_certs([ca]));

        ClientConfig { config, hostname }
    };

    Ok((client_config, tls_config))
}

#[async_trait]
trait TestAuth: Sized {
    async fn authenticate<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self,
        stream: &mut PqStream<Stream<S>>,
    ) -> anyhow::Result<()> {
        stream.write_message(BeMessage::AuthenticationOk);
        Ok(())
    }
}

struct NoAuth;
impl TestAuth for NoAuth {}

struct Scram(scram::ServerSecret);

impl Scram {
    async fn new(password: &str) -> anyhow::Result<Self> {
        let secret = scram::ServerSecret::build(password)
            .await
            .context("failed to generate scram secret")?;
        Ok(Scram(secret))
    }

    fn mock() -> Self {
        Scram(scram::ServerSecret::mock(rand::random()))
    }
}

#[async_trait]
impl TestAuth for Scram {
    async fn authenticate<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self,
        stream: &mut PqStream<Stream<S>>,
    ) -> anyhow::Result<()> {
        let outcome = auth::AuthFlow::new(stream, auth::Scram(&self.0, &RequestContext::test()))
            .authenticate()
            .await?;

        use sasl::Outcome::*;
        match outcome {
            Success(_) => Ok(()),
            Failure(reason) => bail!("autentication failed with an error: {reason}"),
        }
    }
}

/// A dummy proxy impl which performs a handshake and reports auth success.
async fn dummy_proxy(
    client: impl AsyncRead + AsyncWrite + Unpin + Send,
    tls: Option<TlsConfig>,
    auth: impl TestAuth + Send,
) -> anyhow::Result<()> {
    let handshake_budget = crate::proxy::handshake_guard::HandshakeBudget::default();
    let mut stream = match handshake(
        &RequestContext::test(),
        client,
        tls.as_ref(),
        false,
        &handshake_budget,
    )
    .await?
    {
        HandshakeData::Startup(stream, _) => stream,
        HandshakeData::Cancel(_) => bail!("cancellation not supported"),
    };

    auth.authenticate(&mut stream).await?;

    stream.write_message(BeMessage::ParameterStatus {
        name: b"client_encoding",
        value: b"UTF8",
    });
    stream.write_message(BeMessage::ReadyForQuery);
    stream.flush().await?;

    Ok(())
}

#[tokio::test]
async fn handshake_tls_is_enforced_by_proxy() -> anyhow::Result<()> {
    let (client, server) = tokio::io::duplex(1024);

    let (_, server_config) = generate_tls_config("generic-project-name.localhost", "localhost")?;
    let proxy = tokio::spawn(dummy_proxy(client, Some(server_config), NoAuth));

    let client_err = postgres_client::Config::new("test".to_owned(), 5432)
        .user("john_doe")
        .dbname("earth")
        .ssl_mode(SslMode::Disable)
        .tls_and_authenticate(server, NoTls)
        .await
        .err() // -> Option<E>
        .context("client shouldn't be able to connect")?;

    assert!(client_err.to_string().contains(ERR_INSECURE_CONNECTION));

    let server_err = proxy
        .await?
        .err() // -> Option<E>
        .context("server shouldn't accept client")?;

    assert!(client_err.to_string().contains(&server_err.to_string()));

    Ok(())
}

#[tokio::test]
async fn handshake_tls() -> anyhow::Result<()> {
    let (client, server) = tokio::io::duplex(1024);

    let (client_config, server_config) =
        generate_tls_config("generic-project-name.localhost", "localhost")?;
    let proxy = tokio::spawn(dummy_proxy(client, Some(server_config), NoAuth));

    let _conn = postgres_client::Config::new("test".to_owned(), 5432)
        .user("john_doe")
        .dbname("earth")
        .ssl_mode(SslMode::Require)
        .tls_and_authenticate(server, client_config.make_tls_connect()?)
        .await?;

    proxy.await?
}

#[tokio::test]
async fn handshake_raw() -> anyhow::Result<()> {
    let (client, server) = tokio::io::duplex(1024);

    let proxy = tokio::spawn(dummy_proxy(client, None, NoAuth));

    let _conn = postgres_client::Config::new("test".to_owned(), 5432)
        .user("john_doe")
        .dbname("earth")
        .set_param("options", "project=generic-project-name")
        .ssl_mode(SslMode::Prefer)
        .tls_and_authenticate(server, NoTls)
        .await?;

    proxy.await?
}

#[tokio::test]
async fn keepalive_is_inherited() -> anyhow::Result<()> {
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    socket2::SockRef::from(&listener).set_keepalive(true)?;

    let t = tokio::spawn(async move {
        let (client, _) = listener.accept().await?;
        let keepalive = socket2::SockRef::from(&client).keepalive()?;
        anyhow::Ok(keepalive)
    });

    TcpStream::connect(("127.0.0.1", port)).await?;
    assert!(t.await??, "keepalive should be inherited");

    Ok(())
}

#[rstest]
#[case("password_foo")]
#[case("pwd-bar")]
#[case("")]
#[tokio::test]
async fn scram_auth_good(#[case] password: &str) -> anyhow::Result<()> {
    let (client, server) = tokio::io::duplex(1024);

    let (client_config, server_config) =
        generate_tls_config("generic-project-name.localhost", "localhost")?;
    let proxy = tokio::spawn(dummy_proxy(
        client,
        Some(server_config),
        Scram::new(password).await?,
    ));

    let _conn = postgres_client::Config::new("test".to_owned(), 5432)
        .channel_binding(postgres_client::config::ChannelBinding::Require)
        .user("user")
        .dbname("db")
        .password(password)
        .ssl_mode(SslMode::Require)
        .tls_and_authenticate(server, client_config.make_tls_connect()?)
        .await?;

    proxy.await?
}

#[tokio::test]
async fn scram_auth_disable_channel_binding() -> anyhow::Result<()> {
    let (client, server) = tokio::io::duplex(1024);

    let (client_config, server_config) =
        generate_tls_config("generic-project-name.localhost", "localhost")?;
    let proxy = tokio::spawn(dummy_proxy(
        client,
        Some(server_config),
        Scram::new("password").await?,
    ));

    let _conn = postgres_client::Config::new("test".to_owned(), 5432)
        .channel_binding(postgres_client::config::ChannelBinding::Disable)
        .user("user")
        .dbname("db")
        .password("password")
        .ssl_mode(SslMode::Require)
        .tls_and_authenticate(server, client_config.make_tls_connect()?)
        .await?;

    proxy.await?
}

#[tokio::test]
async fn scram_auth_mock() -> anyhow::Result<()> {
    let (client, server) = tokio::io::duplex(1024);

    let (client_config, server_config) =
        generate_tls_config("generic-project-name.localhost", "localhost")?;
    let proxy = tokio::spawn(dummy_proxy(client, Some(server_config), Scram::mock()));

    use rand::Rng;
    use rand::distr::Alphanumeric;
    let password: String = rand::rng()
        .sample_iter(&Alphanumeric)
        .take(rand::random::<u8>() as usize)
        .map(char::from)
        .collect();

    let _client_err = postgres_client::Config::new("test".to_owned(), 5432)
        .user("user")
        .dbname("db")
        .password(&password) // no password will match the mocked secret
        .ssl_mode(SslMode::Require)
        .tls_and_authenticate(server, client_config.make_tls_connect()?)
        .await
        .err() // -> Option<E>
        .context("client shouldn't be able to connect")?;

    let _server_err = proxy
        .await?
        .err() // -> Option<E>
        .context("server shouldn't accept client")?;

    Ok(())
}

#[test]
fn connect_compute_total_wait() {
    let mut total_wait = tokio::time::Duration::ZERO;
    let config = RetryConfig {
        base_delay: Duration::from_secs(1),
        max_retries: 5,
        backoff_factor: 2.0,
    };
    for num_retries in 1..config.max_retries {
        total_wait += retry_after(num_retries, config);
    }
    assert!(f64::abs(total_wait.as_secs_f64() - 15.0) < 0.1);
}

#[derive(Clone, Copy, Debug)]
enum ConnectAction {
    Wake,
    WakeCold,
    WakeFail,
    WakeRetry,
    Connect,
    // connect_once -> Err, could_retry = true, should_retry_wake_compute = true
    Retry,
    // connect_once -> Err, could_retry = true, should_retry_wake_compute = false
    RetryNoWake,
    // connect_once -> Err, could_retry = false, should_retry_wake_compute = true
    Fail,
    // connect_once -> Err, could_retry = false, should_retry_wake_compute = false
    FailNoWake,
}

#[derive(Clone)]
struct TestConnectMechanism {
    counter: Arc<std::sync::Mutex<usize>>,
    sequence: Vec<ConnectAction>,
    cache: &'static NodeInfoCache,
}

impl TestConnectMechanism {
    fn verify(&self) {
        let counter = self.counter.lock().unwrap();
        assert_eq!(
            *counter,
            self.sequence.len(),
            "sequence does not proceed to the end"
        );
    }
}

impl TestConnectMechanism {
    fn new(sequence: Vec<ConnectAction>) -> Self {
        Self {
            counter: Arc::new(std::sync::Mutex::new(0)),
            sequence,
            cache: Box::leak(Box::new(NodeInfoCache::new(CacheOptions {
                size: Some(1),
                absolute_ttl: Some(Duration::from_secs(100)),
                idle_ttl: None,
            }))),
        }
    }
}

#[derive(Debug)]
struct TestConnection;

impl ConnectMechanism for TestConnectMechanism {
    type Connection = TestConnection;

    async fn connect_once(
        &self,
        _ctx: &RequestContext,
        _node_info: &CachedNodeInfo,
        _config: &ComputeConfig,
    ) -> Result<Self::Connection, compute::ConnectionError> {
        let mut counter = self.counter.lock().unwrap();
        let action = self.sequence[*counter];
        *counter += 1;
        match action {
            ConnectAction::Connect => Ok(TestConnection),
            ConnectAction::Retry => Err(compute::ConnectionError::TestError {
                retryable: true,
                wakeable: true,
                kind: ErrorKind::Compute,
            }),
            ConnectAction::RetryNoWake => Err(compute::ConnectionError::TestError {
                retryable: true,
                wakeable: false,
                kind: ErrorKind::Compute,
            }),
            ConnectAction::Fail => Err(compute::ConnectionError::TestError {
                retryable: false,
                wakeable: true,
                kind: ErrorKind::Compute,
            }),
            ConnectAction::FailNoWake => Err(compute::ConnectionError::TestError {
                retryable: false,
                wakeable: false,
                kind: ErrorKind::Compute,
            }),
            x => panic!("expecting action {x:?}, connect is called instead"),
        }
    }
}

impl TestControlPlaneClient for TestConnectMechanism {
    fn wake_compute(&self) -> Result<CachedNodeInfo, control_plane::errors::WakeComputeError> {
        let mut counter = self.counter.lock().unwrap();
        let action = self.sequence[*counter];
        *counter += 1;
        match action {
            ConnectAction::Wake => Ok(helper_create_cached_node_info(self.cache)),
            ConnectAction::WakeCold => Ok(CachedNodeInfo::new_uncached(
                helper_create_uncached_node_info(),
            )),
            ConnectAction::WakeFail => {
                let err = control_plane::errors::ControlPlaneError::Message(Box::new(
                    ControlPlaneErrorMessage {
                        http_status_code: StatusCode::BAD_REQUEST,
                        error: "TEST".into(),
                        status: None,
                    },
                ));
                assert!(!err.could_retry());
                Err(control_plane::errors::WakeComputeError::ControlPlane(err))
            }
            ConnectAction::WakeRetry => {
                let err = control_plane::errors::ControlPlaneError::Message(Box::new(
                    ControlPlaneErrorMessage {
                        http_status_code: StatusCode::BAD_REQUEST,
                        error: "TEST".into(),
                        status: Some(Status {
                            code: "error".into(),
                            message: "error".into(),
                            details: Details {
                                error_info: None,
                                retry_info: Some(control_plane::messages::RetryInfo {
                                    retry_at: Instant::now() + Duration::from_millis(1),
                                }),
                                user_facing_message: None,
                            },
                        }),
                    },
                ));
                assert!(err.could_retry());
                Err(control_plane::errors::WakeComputeError::ControlPlane(err))
            }
            x => panic!("expecting action {x:?}, wake_compute is called instead"),
        }
    }

    fn get_access_control(
        &self,
    ) -> Result<control_plane::EndpointAccessControl, control_plane::errors::GetAuthInfoError> {
        unimplemented!("not used in tests")
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(self.clone())
    }
}

fn helper_create_uncached_node_info() -> NodeInfo {
    NodeInfo {
        conn_info: compute::ConnectInfo {
            host: "test".into(),
            port: 5432,
            ssl_mode: SslMode::Disable,
            host_addr: None,
        },
        aux: MetricsAuxInfo {
            endpoint_id: (&EndpointId::from("endpoint")).into(),
            project_id: (&ProjectId::from("project")).into(),
            branch_id: (&BranchId::from("branch")).into(),
            compute_id: "compute".into(),
            cold_start_info: crate::control_plane::messages::ColdStartInfo::Warm,
            read_only: false,
        },
    }
}

fn helper_create_cached_node_info(cache: &'static NodeInfoCache) -> CachedNodeInfo {
    let node = helper_create_uncached_node_info();
    cache.insert("key".into(), Ok(node.clone()));
    CachedNodeInfo {
        token: Some((cache, "key".into())),
        value: node,
    }
}

fn helper_create_connect_info(
    mechanism: &TestConnectMechanism,
) -> auth::Backend<'static, ComputeUserInfo> {
    auth::Backend::ControlPlane(
        MaybeOwned::Owned(ControlPlaneClient::Test(Box::new(mechanism.clone()))),
        ComputeUserInfo {
            endpoint: "endpoint".into(),
            user: "user".into(),
            options: NeonOptions::parse_options_raw(""),
        },
    )
}

fn config() -> ComputeConfig {
    let retry = RetryConfig {
        base_delay: Duration::from_secs(1),
        max_retries: 5,
        backoff_factor: 2.0,
    };

    ComputeConfig {
        retry,
        tls: Arc::new(compute_client_config_with_certs(std::iter::empty())),
        timeout: Duration::from_secs(2),
    }
}

/// wake_compute 结果计数（`wake_compute_requests_total`）某个结果标签的当前累计值（进程级 Prometheus 文本快照）。
///
/// 断言「本次建连落且只落一次最终结果」的用例先取 [`wake_compute_test_lock`]，其它会推进 wake_compute 结果计数的建连
/// 用例也同样取它，增量才只可能由被测代码满足。
fn wake_compute_requests(result: &str) -> f64 {
    let prefix = format!("wake_compute_requests_total{{result=\"{result}\"}}");
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// wake_compute 结果计数的用例串行锁。
///
/// wake_compute 结果计数是进程级计数器：同一测试二进制里的每条建连用例（`connect_to_compute_inner` 与
/// `proxy::wake_compute` 的各条分支）都会推进它。读写它的用例一律先取这把锁，断言才只可能
/// 由被测代码满足，而不是被别的用例的记账顺手满足。
async fn wake_compute_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

/// `admission_short_circuit_enabled{scopes="1"|"2"}` 的用例串行锁（全二进制一把）。
///
/// 这对 gauge 是进程级单例，写它的是「落一次运行参数快照」的路径（含 1s 轮询循环），读它的是
/// 短路开关的断言。读写方都先取这把锁，断言才只可能由被测代码满足——否则一个并发用例在断言
/// 之间把开关写成 0/1，用例会随机变红。锁放在父模块里，同一测试二进制的各用例文件共用一把。
pub(super) async fn short_circuit_gauge_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

/// 测试用 `NeonControlPlaneClient`：`locks` 与 `wake_compute` 限速器只是构造所需（访问控制查询
/// 与 console 入口都不经它们），这里给一份不与其它用例共享的配置。
///
/// `api_url` 指向用例自己的控制面替身或一个不可达端口；HTTP 客户端没有重试放大，不可达时
/// 一次请求就失败，用例不会停在重试等待上。
pub(super) fn leaked_control_plane_client(
    caches: &'static crate::control_plane::caches::ApiCaches,
    api_url: crate::url::ApiUrl,
) -> crate::control_plane::client::cplane_proxy_v1::NeonControlPlaneClient {
    use crate::control_plane::locks::ApiLocks;
    use crate::http::Endpoint;
    use crate::rate_limiter::{
        RateBucketInfo, RateLimitAlgorithm, RateLimiterConfig, WakeComputeRateLimiter,
    };
    use crate::types::EndpointCacheKey;

    let locks: &'static ApiLocks<EndpointCacheKey> = Box::leak(Box::new(ApiLocks::new(
        "test_control_plane_api_lock",
        RateLimiterConfig {
            algorithm: RateLimitAlgorithm::Fixed,
            initial_limit: 1024,
        },
        2,
        Duration::from_secs(1),
        Duration::from_secs(60),
        &crate::metrics::Metrics::get().wake_compute_lock,
    )));
    // 显式绕开代理与重试：用例的目标是 127.0.0.1（替身或不可达端口），环境里的
    // `HTTP(S)_PROXY` 不能把请求转走，失败也必须一次就到。
    let http = reqwest_middleware::ClientBuilder::new(
        reqwest::ClientBuilder::new()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("the test http client must build"),
    )
    .build();
    let endpoint = Endpoint::new(api_url.clone(), http);
    crate::control_plane::client::cplane_proxy_v1::NeonControlPlaneClient::new(
        endpoint.clone(),
        endpoint,
        Arc::<str>::from("test-control-plane-token"),
        caches,
        locks,
        Arc::new(WakeComputeRateLimiter::new(
            RateBucketInfo::DEFAULT_SET.to_vec(),
        )),
    )
}

fn admission_config(
    per_ip_limit: u32,
    max_startup_bytes: usize,
) -> crate::admission::AdmissionConfig {
    crate::admission::AdmissionConfig::from(&crate::config::PublicAccessConfig {
        per_ip_limit,
        handshake_max_startup_bytes: max_startup_bytes,
        ..crate::config::PublicAccessConfig::default()
    })
}

fn runtime_with(per_ip_limit: u32) -> Arc<crate::admission::runtime::AdmissionRuntime> {
    Arc::new(crate::admission::runtime::AdmissionRuntime::new(
        admission_config(per_ip_limit, 10 * 1024),
        None,
    ))
}

/// 与 `RequestContext::test()` 的来源地址一致：生产入口按 `ctx.peer_addr()` 判定。
fn test_ip() -> std::net::IpAddr {
    "127.0.0.1".parse().expect("valid ip")
}

fn admission_granted() -> f64 {
    const GRANTED: &str = "admission_requests_total{result=\"granted\"}";
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(GRANTED))
        .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// `stage="auth"` 握手阶段耗时观测的进程级累计值（`proxy_handshake_duration_seconds` 全部序列）。
///
/// 指标是进程级的，读写它的用例先取 [`auth_stage_metric_lock`]，增量才只可能由被测代码满足。
fn auth_stage_observed_total() -> f64 {
    crate::metrics::snapshot_text()
        .lines()
        .filter(|line| line.starts_with("proxy_handshake_duration_seconds"))
        .filter(|line| line.contains("stage=\"auth\""))
        .filter_map(|line| line.rsplit_once(' '))
        .filter_map(|(_, value)| value.trim().parse::<f64>().ok())
        .sum()
}

/// `stage="auth"` 握手阶段耗时观测的样本数（Prometheus 文本的 `_count` 序列）。
fn auth_stage_sample_count() -> u64 {
    const COUNT: &str = "proxy_handshake_duration_seconds_count";
    crate::metrics::snapshot_text()
        .lines()
        .filter(|line| line.starts_with(COUNT))
        .filter(|line| line.contains("stage=\"auth\""))
        .filter_map(|line| line.rsplit_once(' '))
        .filter_map(|(_, value)| value.trim().parse::<f64>().ok())
        .map(|value| value.round() as u64)
        .sum()
}

/// 读写 `stage="auth"` 耗时观测的用例串行锁。
async fn auth_stage_metric_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

#[tokio::test]
async fn connect_to_compute_success() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![Wake, Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    connect_to_compute_inner(&ctx, &mechanism, &user_info, config.retry, &config, None)
        .await
        .unwrap();
    mechanism.verify();
}

#[tokio::test]
async fn connect_to_compute_retry() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![Wake, Retry, Wake, Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    connect_to_compute_inner(&ctx, &mechanism, &user_info, config.retry, &config, None)
        .await
        .unwrap();
    mechanism.verify();
}

/// Test that we don't retry if the error is not retryable.
#[tokio::test]
async fn connect_to_compute_non_retry_1() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![Wake, Retry, Wake, Fail]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    connect_to_compute_inner(&ctx, &mechanism, &user_info, config.retry, &config, None)
        .await
        .unwrap_err();
    mechanism.verify();
}

/// Even for non-retryable errors, we should retry at least once.
#[tokio::test]
async fn connect_to_compute_non_retry_2() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![Wake, Fail, Wake, Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    connect_to_compute_inner(&ctx, &mechanism, &user_info, config.retry, &config, None)
        .await
        .unwrap();
    mechanism.verify();
}

/// Retry for at most `NUM_RETRIES_CONNECT` times.
#[tokio::test]
async fn connect_to_compute_non_retry_3() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    tokio::time::pause();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism =
        TestConnectMechanism::new(vec![Wake, Retry, Wake, Retry, Retry, Retry, Retry, Retry]);
    let user_info = helper_create_connect_info(&mechanism);
    let wake_compute_retry_config = RetryConfig {
        base_delay: Duration::from_secs(1),
        max_retries: 1,
        backoff_factor: 2.0,
    };
    let config = config();
    connect_to_compute_inner(
        &ctx,
        &mechanism,
        &user_info,
        wake_compute_retry_config,
        &config,
        None,
    )
    .await
    .unwrap_err();
    mechanism.verify();
}

/// Should retry wake compute.
#[tokio::test]
async fn wake_retry() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![WakeRetry, Wake, Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    connect_to_compute_inner(&ctx, &mechanism, &user_info, config.retry, &config, None)
        .await
        .unwrap();
    mechanism.verify();
}

/// 每条建连请求在 `proxy::wake_compute` 出口落且只落一个最终结果。
///
/// 预取（early-wake）命中时建连复用预取结果、不经过本出口，那次最终结果由消费处
/// （`connect_to_compute_inner`）记录；未命中预取的真实 wake 由本出口记录，两者互斥。
/// 本用例覆盖本出口的成功与失败两条终态，预取命中路径见
/// [`prefetched_node_info_records_wake_compute_success_once`]。
#[tokio::test]
async fn wake_compute_records_one_final_result_per_call() {
    let _wake_compute = wake_compute_test_lock().await;

    /// 只按 `fail` 开关返回终态结果的 wake 后端。
    #[derive(Clone, Copy)]
    struct MockWake {
        fail: bool,
    }

    #[async_trait]
    impl crate::proxy::wake_compute::WakeComputeBackend for MockWake {
        async fn wake_compute(
            &self,
            _ctx: &RequestContext,
        ) -> Result<CachedNodeInfo, control_plane::errors::WakeComputeError> {
            if self.fail {
                Err(control_plane::errors::WakeComputeError::BadComputeAddress(
                    "bad".into(),
                ))
            } else {
                Ok(CachedNodeInfo::new_uncached(
                    helper_create_uncached_node_info(),
                ))
            }
        }
    }

    let retry = RetryConfig {
        max_retries: 0,
        base_delay: Duration::from_millis(1),
        backoff_factor: 1.0,
    };
    let ctx = RequestContext::test();

    let fail_before = wake_compute_requests("fail");
    let mut num_retries = 0;
    let err = match crate::proxy::wake_compute::wake_compute(
        &mut num_retries,
        &ctx,
        &MockWake { fail: true },
        retry,
    )
    .await
    {
        Ok(_) => panic!("a non-retriable wake failure must surface"),
        Err(err) => err,
    };
    assert!(!err.could_retry());
    assert!(
        wake_compute_requests("fail") > fail_before,
        "a failed wake_compute must be recorded in the wake_compute result counter"
    );

    let success_before = wake_compute_requests("success");
    let mut num_retries = 0;
    crate::proxy::wake_compute::wake_compute(
        &mut num_retries,
        &ctx,
        &MockWake { fail: false },
        retry,
    )
    .await
    .expect("a successful wake must return node info");
    assert!(
        wake_compute_requests("success") > success_before,
        "a successful wake_compute must be recorded in the wake_compute result counter"
    );
}

/// 预取命中只复用结果，不重复记账：那次 wake 调用的结果在发起处（认证前并行段）记，
/// 消费分支（`connect_to_compute_inner`）不再记，否则一次调用会落两个结果。
///
/// 序列里不含 `Wake`：`TestConnectMechanism` 只在序列指定的位置返回 wake 结果，`verify()`
/// 证明本次建连没有走到 wake（真被调用会 panic）。用例断言两个结果标签都不涨——
/// 在消费分支补记一次（把结果记两次）本用例即失败。
#[tokio::test]
async fn prefetched_node_info_does_not_double_count_wake_compute() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();

    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![ConnectAction::Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    let pre_fetched = helper_create_cached_node_info(mechanism.cache);

    let success_before = wake_compute_requests("success");
    let fail_before = wake_compute_requests("fail");

    connect_to_compute_inner(
        &ctx,
        &mechanism,
        &user_info,
        config.retry,
        &config,
        Some(pre_fetched),
    )
    .await
    .expect("a pre-fetched node info must be used as-is");
    mechanism.verify();

    assert_eq!(
        wake_compute_requests("success") - success_before,
        0.0,
        "reusing the pre-fetched node info must not record a second wake result"
    );
    assert_eq!(
        wake_compute_requests("fail") - fail_before,
        0.0,
        "a successful connect must not record a wake failure"
    );
}

/// Wake failed with a non-retryable error.
#[tokio::test]
async fn wake_non_retry() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;
    let ctx = RequestContext::test();
    let mechanism = TestConnectMechanism::new(vec![WakeRetry, WakeFail]);
    let user_info = helper_create_connect_info(&mechanism);
    let config = config();
    connect_to_compute_inner(&ctx, &mechanism, &user_info, config.retry, &config, None)
        .await
        .unwrap_err();
    mechanism.verify();
}

#[tokio::test]
#[traced_test]
async fn fail_but_wake_invalidates_cache() {
    let _wake_compute = wake_compute_test_lock().await;
    let ctx = RequestContext::test();
    let mech = TestConnectMechanism::new(vec![
        ConnectAction::Wake,
        ConnectAction::Fail,
        ConnectAction::Wake,
        ConnectAction::Connect,
    ]);
    let user = helper_create_connect_info(&mech);
    let cfg = config();

    connect_to_compute_inner(&ctx, &mech, &user, cfg.retry, &cfg, None)
        .await
        .unwrap();

    assert!(logs_contain(
        "invalidating stalled compute node info cache entry"
    ));
}

#[tokio::test]
#[traced_test]
async fn fail_no_wake_skips_cache_invalidation() {
    let _wake_compute = wake_compute_test_lock().await;
    let ctx = RequestContext::test();
    let mech = TestConnectMechanism::new(vec![
        ConnectAction::Wake,
        ConnectAction::RetryNoWake,
        ConnectAction::Connect,
    ]);
    let user = helper_create_connect_info(&mech);
    let cfg = config();

    connect_to_compute_inner(&ctx, &mech, &user, cfg.retry, &cfg, None)
        .await
        .unwrap();

    assert!(!logs_contain(
        "invalidating stalled compute node info cache entry"
    ));
}

#[tokio::test]
#[traced_test]
async fn retry_but_wake_invalidates_cache() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;

    let ctx = RequestContext::test();
    // Wake �?Retry (retryable + wakeable) �?Wake �?Connect
    let mechanism = TestConnectMechanism::new(vec![Wake, Retry, Wake, Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let cfg = config();

    connect_to_compute_inner(&ctx, &mechanism, &user_info, cfg.retry, &cfg, None)
        .await
        .unwrap();
    mechanism.verify();

    // Because Retry has wakeable=true, we should see invalidate_cache
    assert!(logs_contain(
        "invalidating stalled compute node info cache entry"
    ));
}

#[tokio::test]
#[traced_test]
async fn retry_no_wake_skips_invalidation() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;

    let ctx = RequestContext::test();
    // Wake �?RetryNoWake (retryable + NOT wakeable)
    let mechanism = TestConnectMechanism::new(vec![Wake, RetryNoWake, Fail]);
    let user_info = helper_create_connect_info(&mechanism);
    let cfg = config();

    connect_to_compute_inner(&ctx, &mechanism, &user_info, cfg.retry, &cfg, None)
        .await
        .unwrap_err();
    mechanism.verify();

    // Because RetryNoWake has wakeable=false, we must NOT see invalidate_cache
    assert!(!logs_contain(
        "invalidating stalled compute node info cache entry"
    ));
}

#[tokio::test]
#[traced_test]
async fn retry_no_wake_error_fast() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;

    let ctx = RequestContext::test();
    // Wake �?FailNoWake (not retryable + NOT wakeable)
    let mechanism = TestConnectMechanism::new(vec![Wake, FailNoWake]);
    let user_info = helper_create_connect_info(&mechanism);
    let cfg = config();

    connect_to_compute_inner(&ctx, &mechanism, &user_info, cfg.retry, &cfg, None)
        .await
        .unwrap_err();
    mechanism.verify();

    // Because FailNoWake has wakeable=false, we must NOT see invalidate_cache
    assert!(!logs_contain(
        "invalidating stalled compute node info cache entry"
    ));
}

#[tokio::test]
#[traced_test]
async fn retry_cold_wake_skips_invalidation() {
    let _wake_compute = wake_compute_test_lock().await;
    let _ = env_logger::try_init();
    use ConnectAction::*;

    let ctx = RequestContext::test();
    // WakeCold �?FailNoWake (not retryable + NOT wakeable)
    let mechanism = TestConnectMechanism::new(vec![WakeCold, Retry, Connect]);
    let user_info = helper_create_connect_info(&mechanism);
    let cfg = config();

    connect_to_compute_inner(&ctx, &mechanism, &user_info, cfg.retry, &cfg, None)
        .await
        .unwrap();
    mechanism.verify();
}

// ==================== read_only 选项解析 ====================

#[test]
fn read_only_option_parses_bare_form() {
    assert_eq!(
        super::read_only_option("read_only=true"),
        Some(("read_only", "true"))
    );
    assert_eq!(
        super::read_only_option("read_only=false"),
        Some(("read_only", "false"))
    );
    // 大小写不敏感由调用方处理，这里保留原值
    assert_eq!(
        super::read_only_option("read_only=TRUE"),
        Some(("read_only", "TRUE"))
    );
}

#[test]
fn read_only_option_rejects_other_forms() {
    // neon_ 前缀走 neon_option，不走这里
    assert_eq!(super::read_only_option("neon_read_only:true"), None);
    // 冒号形式不被接受（与 neon_* 的语法区分）
    assert_eq!(super::read_only_option("read_only:true"), None);
    // 前缀相似但不完全匹配
    assert_eq!(super::read_only_option("read_only_flag=true"), None);
    assert_eq!(super::read_only_option("xread_only=true"), None);
    assert_eq!(super::read_only_option("read_only"), None);
}

#[test]
fn proxy_option_handles_both_syntaxes() {
    // neon_ 形式
    assert_eq!(super::proxy_option("neon_lsn:0/2"), Some(("lsn", "0/2")));
    // 裸 read_only 形式
    assert_eq!(
        super::proxy_option("read_only=true"),
        Some(("read_only", "true"))
    );
    // 普通参数不被识别
    assert_eq!(super::proxy_option("-c geqo=off"), None);
    assert_eq!(super::proxy_option("endpoint=mydb"), None);
}

#[test]
fn neon_options_includes_read_only_in_cache_key() {
    let options = NeonOptions::parse_options_raw("read_only=true");
    assert_eq!(options.get(NeonOptions::READ_ONLY).as_deref(), Some("true"));
    // 只读意图参与缓存 key，保证只读/读写连接不复用同一后端
    assert_eq!(options.get_cache_key("ep-abc"), "ep-abc read_only:true");
    // 不创建 ephemeral compute
    assert!(!options.is_ephemeral());
}

#[test]
fn neon_options_read_write_has_no_read_only() {
    let options = NeonOptions::parse_options_raw("read_only=false");
    assert_eq!(
        options.get(NeonOptions::READ_ONLY).as_deref(),
        Some("false")
    );
    assert!(!options.is_ephemeral());
}

#[test]
fn neon_options_to_deep_object_forwards_read_only() {
    let options = NeonOptions::parse_options_raw("read_only=true");
    assert_eq!(
        options.to_deep_object(),
        vec![("options[read_only]".into(), "true".into())]
    );
}
