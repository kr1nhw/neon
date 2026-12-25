//! 进程级未认证并发上限的接线用例：从生产 accept 循环（`pglb::task_main`）驱动真实 socket，
//! 以及从生产 console 入口（`console_redirect_proxy::handle_client`）驱动整条认证链路。
//!
//! 这里断言的是接线本身，而不是计数器的算术（算术用例在 `admission::unauth_global` 的自测里）：
//! 额度在 accept 之后、spawn 任务与 TLS 计算之前取；取不到的对端读到 0 字节并立即关闭（不是等
//! 握手超时）；额度随「未认证占位」结束归还，已认证会话不占额度。console 入口的归还点由
//! `console_authentication_returns_the_process_wide_quota_before_connecting` 驱动到认证之后、
//! 建连之前的观测点。
//!
//! TCP accept 侧的用例里，连接不发启动报文，因此停在握手阶段（额度一直被占住），或用满额度后
//! 被 accept 侧直接关闭；两种都走不到认证与控制面 I/O，控制面替身被调用即 panic。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use super::admission_entry_test::leaked_proxy_config;
use crate::admission::runtime::AdmissionRuntime;
use crate::admission::unauth_global::unauth_global_test_lock;
use crate::admission::AdmissionConfig;
use crate::auth;
use crate::auth::backend::{ConsoleRedirectBackend, MaybeOwned};
use crate::cache::node_info::CachedNodeInfo;
use crate::config::PublicAccessConfig;
use crate::context::RequestContext;
use crate::control_plane::client::{ControlPlaneClient, TestControlPlaneClient};
use crate::control_plane::errors::{GetAuthInfoError, WakeComputeError};
use crate::control_plane::EndpointAccessControl;

/// 用例的按 IP 上限：远高于用例并发数，让判定只可能由进程级上限触发。
const PER_IP_LIMIT: u32 = 50;

/// 控制面替身：本文件的连接都停在握手阶段或被 accept 侧拒绝，永远走不到认证与控制面 I/O。
struct NeverCalledBackend;

impl TestControlPlaneClient for NeverCalledBackend {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        panic!("the accept-time admission test must not reach the control plane")
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        panic!("the accept-time admission test must not reach the control plane")
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(Self)
    }
}

fn leaked_auth_backend() -> &'static auth::Backend<'static, ()> {
    Box::leak(Box::new(auth::Backend::ControlPlane(
        MaybeOwned::Owned(ControlPlaneClient::Test(Box::new(NeverCalledBackend))),
        (),
    )))
}

/// 装配一个进程级上限为 `global_limit` 的准入运行时（共享 Redis 不参与：本判定只用进程内计数）。
fn runtime_with_global_limit(global_limit: u32) -> Arc<AdmissionRuntime> {
    let public_access = PublicAccessConfig {
        per_ip_limit: PER_IP_LIMIT,
        unauth_global_limit: global_limit,
        ..PublicAccessConfig::default()
    };
    Arc::new(AdmissionRuntime::new(
        AdmissionConfig::from(&public_access),
        None,
    ))
}

/// 起一个真实的 `pglb::task_main`（本机随机端口），返回监听地址、取消句柄与任务句柄。
async fn spawn_proxy(
    runtime: Arc<AdmissionRuntime>,
) -> (
    SocketAddr,
    CancellationToken,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let config = leaked_proxy_config(runtime);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the test listener must bind");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");
    let token = CancellationToken::new();
    let cancellation_handler = Arc::new(crate::cancellation::CancellationHandler::new(
        &config.connect_to_compute,
    ));
    let endpoint_rate_limiter =
        Arc::new(crate::rate_limiter::EndpointRateLimiter::new_with_shards(
            crate::rate_limiter::EndpointRateLimiter::DEFAULT,
            64,
        ));
    let task = tokio::spawn(crate::pglb::task_main(
        config,
        leaked_auth_backend(),
        listener,
        token.clone(),
        cancellation_handler,
        endpoint_rate_limiter,
    ));
    (addr, token, task)
}

/// 等进程级占用水位到达期望值：accept 与连接任务结束都是异步的，只能轮询到收敛。
async fn wait_until_in_use(runtime: &AdmissionRuntime, expected: u32) {
    let reached = tokio::time::timeout(Duration::from_secs(5), async {
        while runtime.unauth_global_in_use_for_test() != expected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        reached.is_ok(),
        "the process-wide unauthenticated water level must become {expected}, \
         currently {}",
        runtime.unauth_global_in_use_for_test()
    );
}

/// `admission_unauth_global_in_use` 的当前值（进程级 gauge，Prometheus 文本按整数编码）。
fn unauth_global_in_use_metric() -> i64 {
    metric_value("admission_unauth_global_in_use")
}

/// `admission_unauth_global_rejected_total` 的当前累计值（进程级 counter，整数编码）。
fn unauth_global_rejected_total() -> i64 {
    metric_value("admission_unauth_global_rejected_total")
}

fn metric_value(name: &str) -> i64 {
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(name))
        .and_then(|line| line.rsplit(' ').next()?.parse::<i64>().ok())
        .unwrap_or(0)
}

/// 上限内并发全部放行；超过上限的连接在 accept 之后被立即关闭，对端读到 0 字节。
#[tokio::test]
async fn connections_over_the_process_wide_limit_are_closed_without_bytes() {
    let _serial = unauth_global_test_lock().await;
    let runtime = runtime_with_global_limit(2);
    let (addr, token, task) = spawn_proxy(Arc::clone(&runtime)).await;

    // 两个不发启动报文的连接停在握手阶段：占满进程级额度。
    let first_held = TcpStream::connect(addr)
        .await
        .expect("the first connection must be accepted by the listener");
    let second_held = TcpStream::connect(addr)
        .await
        .expect("the second connection must be accepted by the listener");
    wait_until_in_use(&runtime, 2).await;
    assert_eq!(
        unauth_global_in_use_metric(),
        2,
        "the in-use gauge must follow the process-wide water level"
    );

    let rejected_before = unauth_global_rejected_total();
    let mut over = TcpStream::connect(addr)
        .await
        .expect("the listener still accepts the connection, then closes it");
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(1), over.read(&mut buf))
        .await
        .expect(
            "an over-limit connection must be closed immediately, not after the handshake budget",
        );
    assert_eq!(
        read.ok(),
        Some(0),
        "the over-limit connection must be closed without a single byte of PG traffic"
    );
    assert_eq!(
        unauth_global_rejected_total() - rejected_before,
        1,
        "every connection rejected by the process-wide limit must be counted"
    );

    // 结束留在握手阶段的两条连接：所有额度都归还，水位回落。
    drop((over, first_held, second_held));
    wait_until_in_use(&runtime, 0).await;
    token.cancel();
    task.abort();
}

/// 释放后额度回归：占满 → 结束一条 → 新连接重新通过。
#[tokio::test]
async fn released_quota_is_reusable_by_new_connections() {
    let _serial = unauth_global_test_lock().await;
    let runtime = runtime_with_global_limit(2);
    let (addr, token, task) = spawn_proxy(Arc::clone(&runtime)).await;

    let held = TcpStream::connect(addr).await.expect("first connection");
    let held_second = TcpStream::connect(addr).await.expect("second connection");
    wait_until_in_use(&runtime, 2).await;

    // 结束其中一条：未认证占位随之结束，额度归还。
    drop(held);
    wait_until_in_use(&runtime, 1).await;

    // 新连接重新通过：它同样停在握手阶段（服务端不会先写任何字节），说明额度真的回来了。
    let mut again = TcpStream::connect(addr)
        .await
        .expect("the released quota must admit a new connection");
    wait_until_in_use(&runtime, 2).await;
    let mut buf = [0u8; 8];
    let still_open = tokio::time::timeout(Duration::from_millis(200), again.read(&mut buf)).await;
    assert!(
        still_open.is_err(),
        "the admitted connection must stay open in the handshake stage, got {still_open:?}"
    );

    drop((again, held_second));
    wait_until_in_use(&runtime, 0).await;
    token.cancel();
    task.abort();
}

/// 已认证会话不占额度：认证一结束（额度 guard 归还）进程级水位回落，额度可被新连接复用。
#[tokio::test]
async fn authenticated_sessions_do_not_keep_the_process_wide_quota() {
    let _serial = unauth_global_test_lock().await;
    let runtime = runtime_with_global_limit(2);
    assert_eq!(
        runtime.unauth_global_limit_for_test(),
        2,
        "the configured process-wide limit must be the one the runtime enforces"
    );

    let authenticated = runtime
        .try_admit_unauth_global()
        .expect("the first unauthenticated slot must be free");
    let _still_authenticating = runtime
        .try_admit_unauth_global()
        .expect("the second unauthenticated slot must be free");
    assert_eq!(
        runtime.unauth_global_in_use_for_test(),
        2,
        "both connections must hold a process-wide slot while unauthenticated"
    );
    assert!(
        runtime.try_admit_unauth_global().is_none(),
        "the limit must hold before the session completes authentication"
    );

    // 认证完成：未认证占位结束，额度归还。
    drop(authenticated);
    assert_eq!(
        runtime.unauth_global_in_use_for_test(),
        1,
        "an authenticated session must not keep the process-wide quota"
    );
    assert!(
        runtime.try_admit_unauth_global().is_some(),
        "the quota of the authenticated session must be reusable"
    );
}

/// console 入口：驱动生产 `console_redirect_proxy::task_main` 的真实 accept 循环。
///
/// 先由外部会话占满进程级限额，再建立真实本地连接：超过限额的连接在 accept 之后立即关闭、
/// 不发送任何字节（未进入握手与认证），拒绝计数加 1。释放外部占位后再次连接应被接收并正常
/// 进入握手：运行时的占用水位升到 1，且发送启动报文后收到控制台重定向问候帧。
#[tokio::test]
async fn console_entry_accept_loop_rejects_over_the_process_wide_limit() {
    let _serial = unauth_global_test_lock().await;
    let runtime = runtime_with_global_limit(1);
    let config = console_proxy_config(Arc::clone(&runtime), Duration::from_secs(10));
    let backend = leaked_console_backend();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the console listener must bind");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");
    let token = CancellationToken::new();
    let cancellation_handler = Arc::new(crate::cancellation::CancellationHandler::new(
        &config.connect_to_compute,
    ));
    let task = tokio::spawn(crate::console_redirect_proxy::task_main(
        config,
        backend,
        listener,
        token.clone(),
        cancellation_handler,
    ));

    // 外部会话先占满进程级限额。
    let held = runtime
        .try_admit_unauth_global()
        .expect("the only process-wide slot must be free");
    assert_eq!(runtime.unauth_global_in_use_for_test(), 1);
    let rejected_before = unauth_global_rejected_total();

    // 超限连接：accept 循环直接关闭 socket，对端读到 0 字节。
    let mut over = TcpStream::connect(addr)
        .await
        .expect("the listener still accepts the connection, then closes it");
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(1), over.read(&mut buf))
        .await
        .expect("an over-limit console connection must be closed immediately");
    assert_eq!(
        read.ok(),
        Some(0),
        "the console accept loop must close an over-limit connection without sending any bytes"
    );
    assert_eq!(
        unauth_global_rejected_total() - rejected_before,
        1,
        "the console accept loop must count the process-wide rejection"
    );
    assert_eq!(
        runtime.unauth_global_in_use_for_test(),
        1,
        "a rejected connection must not take the process-wide slot"
    );
    assert_eq!(
        metric_value("admission_unauth_global_in_use"),
        1,
        "the gauge must stay at the external holder's level during rejection"
    );

    // 释放外部占位：新连接被接收并正常进入握手与 console 认证，水位升到 1。
    drop(held);
    wait_until_in_use(&runtime, 0).await;
    let mut accepted = TcpStream::connect(addr)
        .await
        .expect("the released slot must admit a new console connection");
    wait_until_in_use(&runtime, 1).await;

    let mut startup = bytes::BytesMut::new();
    postgres_protocol::message::frontend::startup_message(
        &postgres_protocol::message::frontend::StartupMessageParams {
            params: b"user\0app_console\0database\0db-42\0".as_slice().into(),
        },
        &mut startup,
    )
    .expect("the startup message must serialize");
    accepted
        .write_all(&startup)
        .await
        .expect("the startup message must reach the console handshake");
    accepted
        .flush()
        .await
        .expect("the startup message must be flushed");
    let session_id = read_psql_session_id(&mut accepted, b"http://console.test/psql/").await;

    // 认证结束归还进程级额度；随后连接因计算节点不可达收尾，accept 循环可正常停止。
    crate::control_plane::mgmt::notify(&session_id, console_database_info(1))
        .expect("the console reply must reach the waiter registered by the entry");
    wait_until_in_use(&runtime, 0).await;
    drop(accepted);
    token.cancel();
    let result = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the console accept loop must stop after cancellation")
        .expect("the console accept loop task must not panic");
    assert!(
        result.is_ok(),
        "the console accept loop must exit cleanly: {result:?}"
    );
}

/// 等 WS 建连被入口接住：`proxy_opened_client_connections_total{protocol="ws"}` 到达期望值。
async fn wait_until_ws_connection(expected: i64) {
    let reached = tokio::time::timeout(Duration::from_secs(5), async {
        while metric_value("proxy_opened_client_connections_total{protocol=\"ws\"}") != expected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        reached.is_ok(),
        "the websocket entry must hand the connection to the shared link, \
         opened_client_connections_total{{protocol=\"ws\"}} is {}\nconnecting lines: {:?}",
        metric_value("proxy_opened_client_connections_total{protocol=\"ws\"}"),
        crate::metrics::snapshot_text()
            .lines()
            .filter(|line| line.contains("connections"))
            .collect::<Vec<_>>()
    );
}

/// WS 入口不消费进程级未认证额度：真实驱动一次 WS 升级，会话存活期间额度仍是空闲的。
///
/// WS 连接在建连时已由 HTTP 侧完成鉴权，入口（`serverless/websocket.rs`）因此不取进程级额度
/// 实参（`None`）。本用例起一个最小的 hyper 升级服务（与 `serverless::request_handler` 的 WS
/// 分支同一份调用），用 `tokio_tungstenite` 完成握手；会话停在握手阶段时断言：
///
/// - 进程级水位仍是 0，`admission_unauth_global_in_use` 与 `admission_unauth_global_rejected_total`
///   相对建连前不变；
/// - 唯一一个进程级槽位取得到（入口在整条会话期间都没有占住它）。
///
/// 入口改成占用进程级额度时，槽位会在会话期间被占住，第三条断言先失败。
#[tokio::test]
async fn the_websocket_entry_does_not_consume_the_process_wide_quota() {
    let _serial = unauth_global_test_lock().await;
    let runtime = runtime_with_global_limit(1);
    let config = leaked_proxy_config(Arc::clone(&runtime));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the test listener must bind");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");

    let opened_before = metric_value("proxy_opened_client_connections_total{protocol=\"ws\"}");
    let in_use_before = unauth_global_in_use_metric();
    let rejected_before = unauth_global_rejected_total();

    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let io = hyper_util::rt::TokioIo::new(stream);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    move |mut request: hyper::Request<hyper::body::Incoming>| async move {
                        assert!(
                            framed_websockets::upgrade::is_upgrade_request(&request),
                            "the test client must send a websocket upgrade request"
                        );
                        let (response, websocket) =
                            framed_websockets::upgrade::upgrade(&mut request)
                                .map_err(|error| format!("websocket upgrade failed: {error}"))?;
                        let ctx = RequestContext::new(
                            uuid::Uuid::new_v4(),
                            crate::protocol2::ConnectionInfo {
                                addr: peer,
                                extra: None,
                            },
                            crate::metrics::Protocol::Ws,
                        );
                        let cancellation_handler =
                            Arc::new(crate::cancellation::CancellationHandler::new(
                                &config.connect_to_compute,
                            ));
                        let endpoint_rate_limiter =
                            Arc::new(crate::rate_limiter::EndpointRateLimiter::new_with_shards(
                                crate::rate_limiter::EndpointRateLimiter::DEFAULT,
                                64,
                            ));
                        let cancellations = tokio_util::task::TaskTracker::new();
                        tokio::spawn(async move {
                            if let Err(error) =
                                crate::serverless::websocket::serve_websocket(
                                    config,
                                    leaked_auth_backend(),
                                    ctx,
                                    websocket,
                                    cancellation_handler,
                                    endpoint_rate_limiter,
                                    None,
                                    cancellations,
                                )
                                .await
                            {
                                eprintln!("the websocket entry finished with an error: {error:#}");
                            }
                        });
                        Ok::<_, String>(response)
                    },
                );
                if let Err(error) = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
                    .await
                {
                    tracing::debug!(?error, "test websocket server finished");
                }
            });
        }
    });

    let (mut websocket, _response) = tokio_tungstenite::connect_async(format!("ws://{addr}/"))
        .await
        .expect("the websocket upgrade must succeed");
    wait_until_ws_connection(opened_before + 1).await;

    assert_eq!(
        runtime.unauth_global_in_use_for_test(),
        0,
        "the websocket entry must not hold a process-wide unauthenticated slot"
    );
    assert_eq!(
        unauth_global_in_use_metric(),
        in_use_before,
        "a websocket connection must not move the process-wide gauge"
    );
    assert_eq!(
        unauth_global_rejected_total(),
        rejected_before,
        "a websocket connection must not be counted as a process-wide rejection"
    );
    assert!(
        runtime.try_admit_unauth_global().is_some(),
        "the only process-wide slot must still be free while a websocket session is open"
    );

    drop(websocket.close(None).await);
    server.abort();
}

// ---------------------------------------------------------- console 入口的归还点

/// console 入口用例的 `&'static ProxyConfig`：确认超时由用例给出。
///
/// 不能复用 `admission_entry_test::leaked_proxy_config`：那里的确认超时固定为 0，问候帧一写出
/// 入口就判超时，认证永远不会成功；本用例要先读到问候帧、再按帧里的 session id 自己投递控制台
/// 回执。
pub(super) fn console_proxy_config(
    admission: Arc<AdmissionRuntime>,
    confirmation_timeout: Duration,
) -> &'static crate::config::ProxyConfig {
    use crate::config::{
        AuthenticationConfig, ComputeConfig, HttpConfig, ProxyConfig, RetryConfig,
    };
    use crate::control_plane::locks::ApiLocks;
    use crate::rate_limiter::{RateLimitAlgorithm, RateLimiterConfig};
    use crate::scram::threadpool::ThreadPool;
    use crate::serverless::cancel_set::CancelSet;
    use crate::serverless::GlobalConnPoolOptions;

    let retry = RetryConfig {
        base_delay: Duration::from_millis(1),
        max_retries: 0,
        backoff_factor: 2.0,
    };
    let config = ProxyConfig {
        tls_config: arc_swap::ArcSwapOption::from(None),
        metric_collection: None,
        http_config: HttpConfig {
            accept_websockets: false,
            pool_options: GlobalConnPoolOptions {
                max_conns_per_endpoint: 0,
                gc_epoch: Duration::from_secs(60),
                pool_shards: 1,
                idle_timeout: Duration::from_secs(60),
                opt_in: false,
                max_total_conns: 0,
            },
            cancel_set: CancelSet::new(1),
            client_conn_threshold: 1,
            max_request_size_bytes: 1024,
            max_response_size_bytes: 1024,
        },
        authentication_config: AuthenticationConfig {
            jwks_cache: crate::auth::backend::jwt::JwkCache::default(),
            scram_thread_pool: ThreadPool::new(0),
            scram_protocol_timeout: Duration::from_secs(10),
            ip_allowlist_check_enabled: true,
            is_vpc_acccess_proxy: false,
            is_auth_broker: false,
            accept_jwts: false,
            console_redirect_confirmation_timeout: confirmation_timeout,
        },
        proxy_protocol_v2: crate::config::ProxyProtocolV2::Rejected,
        lakebase_key_refresh: false,
        admission,
        handshake_timeout: Duration::from_secs(10),
        wake_compute_retry_config: retry,
        connect_compute_locks: ApiLocks::new(
            "console_entry_test_lock",
            RateLimiterConfig {
                algorithm: RateLimitAlgorithm::Fixed,
                initial_limit: 1024,
            },
            2,
            Duration::from_secs(1),
            Duration::from_secs(60),
            &crate::metrics::Metrics::get().proxy.connect_compute_lock,
        ),
        connect_to_compute: ComputeConfig {
            retry,
            tls: Arc::new(crate::tls::client_config::compute_client_config_with_certs(
                std::iter::empty(),
            )),
            timeout: Duration::from_secs(2),
        },
        greetings: String::new(),
    };
    Box::leak(Box::new(config))
}

/// console 认证后端：访问控制查询指向本机不可达端口（按「未下发」处理，入口随后照旧建连），
/// 断言因此只落在进程级额度的归还上。
pub(super) fn leaked_console_backend() -> &'static ConsoleRedirectBackend {
    leaked_console_backend_with_api("http://127.0.0.1:1")
}

/// console 认证后端：访问控制查询指向用例给定的控制面替身。
pub(super) fn leaked_console_backend_with_api(api_url: &str) -> &'static ConsoleRedirectBackend {
    use crate::control_plane::caches::ApiCaches;
    let caches: &'static ApiCaches = Box::leak(Box::new(ApiCaches::new(
        crate::config::CacheOptions::CACHE_DEFAULT_OPTIONS
            .parse()
            .expect("the wake compute cache options must parse"),
        crate::config::ProjectInfoCacheOptions::CACHE_DEFAULT_OPTIONS
            .parse()
            .expect("the project info cache options must parse"),
    )));
    let api_url: crate::url::ApiUrl = api_url
        .parse()
        .expect("the test control plane url must parse");
    let api = super::leaked_control_plane_client(caches, api_url);
    let console_uri: reqwest::Url = "http://console.test/psql/"
        .parse()
        .expect("the console redirect uri must parse");
    Box::leak(Box::new(ConsoleRedirectBackend::new(console_uri, api)))
}

/// 控制台回执：`host`/`port` 指向用例的建连探针，认证成功后的建连必然落到那里。
pub(super) fn console_database_info(port: u16) -> crate::control_plane::messages::DatabaseInfo {
    use crate::control_plane::messages::{ColdStartInfo, DatabaseInfo, MetricsAuxInfo};
    use crate::types::{BranchId, EndpointId, ProjectId};

    DatabaseInfo {
        host: "127.0.0.1".into(),
        port,
        dbname: "db-42".into(),
        user: "app_console".into(),
        password: None,
        aux: MetricsAuxInfo {
            endpoint_id: (&EndpointId::from("ep-console")).into(),
            project_id: (&ProjectId::from("db-console")).into(),
            branch_id: (&BranchId::from("br-console")).into(),
            compute_id: "compute".into(),
            cold_start_info: ColdStartInfo::Warm,
            read_only: false,
        },
        allowed_ips: None,
        allowed_vpc_endpoint_ids: None,
        public_access_allowed: None,
    }
}

/// 从问候帧里取出 `psql_session_id`：`hello_message` 把 `{console_uri}{session_id}` 写进
/// NoticeResponse 正文，用例按 URI 前缀定位，取紧随其后的 16 个十六进制字符。
pub(super) async fn read_psql_session_id(
    client: &mut (impl tokio::io::AsyncRead + Unpin),
    marker: &[u8],
) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("the console entry must send the authentication greeting")
            .expect("the greeting must be readable from the client side");
        assert_ne!(
            read, 0,
            "the console entry closed the connection before sending the greeting"
        );
        seen.extend_from_slice(&buf[..read]);
        if let Some(offset) = seen
            .windows(marker.len())
            .position(|window| window == marker)
        {
            let start = offset + marker.len();
            let end = start + 16;
            if seen.len() >= end {
                return String::from_utf8(seen[start..end].to_vec())
                    .expect("the psql session id must be ascii");
            }
        }
    }
}

/// console 入口的生产归还点：认证一结束就归还进程级未认证额度，已认证会话不占额度。
///
/// 驱动的是生产入口 `console_redirect_proxy::handle_client` 的整条认证链路：客户端发启动报文 →
/// 入口写出问候帧 → 用例按帧里的 session id 投递控制台回执 → 认证成功 → 入口随后建库连接到
/// 用例的探针。探针接受连接时进程级水位必须已经回到认证前：删掉入口认证后的
/// `drop(unauth_global)`，或把它挪到建连之后，探针处读到 1，本用例失败。
#[tokio::test]
async fn console_authentication_returns_the_process_wide_quota_before_connecting() {
    let _serial = unauth_global_test_lock().await;
    let rt = runtime_with_global_limit(1);
    let config = console_proxy_config(Arc::clone(&rt), Duration::from_secs(10));
    let backend = leaked_console_backend();

    // 建连探针：console 入口认证成功之后对外建库连接，这是「认证已结束」的观测点。
    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the compute probe listener must bind");
    let probe_addr = probe.local_addr().expect("a bound listener has an address");

    // accept 侧先取一个进程级额度（与生产 console accept 循环同一入口）。
    let in_use_before = unauth_global_in_use_metric();
    let unauth_global = rt
        .try_admit_unauth_global()
        .expect("the process-wide slot must be free");
    assert_eq!(
        rt.unauth_global_in_use_for_test(),
        1,
        "precondition: the accepted console connection holds one process-wide slot"
    );
    assert_eq!(
        unauth_global_in_use_metric(),
        in_use_before + 1,
        "precondition: the process-wide gauge follows the accepted console connection"
    );

    let (mut client, server) = tokio::io::duplex(8192);
    let ctx = RequestContext::test();
    let cancellations = tokio_util::task::TaskTracker::new();
    let cancellation_handler = Arc::new(crate::cancellation::CancellationHandler::new(
        &config.connect_to_compute,
    ));
    let conn_gauge = crate::metrics::Metrics::get()
        .proxy
        .client_connections
        .guard(crate::metrics::Protocol::Tcp);
    let handler = tokio::spawn(async move {
        crate::console_redirect_proxy::handle_client(
            config,
            backend,
            &ctx,
            cancellation_handler,
            server,
            conn_gauge,
            cancellations,
            Some(unauth_global),
        )
        .await
    });

    // 客户端的启动报文：console 入口只读 `user` 与 `database`。
    let mut startup = bytes::BytesMut::new();
    postgres_protocol::message::frontend::startup_message(
        &postgres_protocol::message::frontend::StartupMessageParams {
            params: b"user\0app_console\0database\0db-42\0".as_slice().into(),
        },
        &mut startup,
    )
    .expect("the startup message must serialize");
    client
        .write_all(&startup)
        .await
        .expect("the startup message must reach the console entry");
    client
        .flush()
        .await
        .expect("the startup message must be flushed");

    let session_id = read_psql_session_id(&mut client, b"http://console.test/psql/").await;
    crate::control_plane::mgmt::notify(&session_id, console_database_info(probe_addr.port()))
        .expect("the console reply must reach the waiter registered by the entry");

    let (compute_conn, _) = tokio::time::timeout(Duration::from_secs(10), probe.accept())
        .await
        .expect("the console entry must connect to the compute after authenticating")
        .expect("the probe listener must accept the compute connection");
    assert_eq!(
        rt.unauth_global_in_use_for_test(),
        0,
        "an authenticated console session must release the process-wide quota before connecting \
         to the compute"
    );
    assert_eq!(
        unauth_global_in_use_metric(),
        in_use_before,
        "the process-wide gauge must fall back to its pre-authentication level"
    );
    drop(compute_conn);

    let result = tokio::time::timeout(Duration::from_secs(10), handler)
        .await
        .expect("the console entry must finish once the compute connection is dropped")
        .expect("the console entry task must not panic");
    assert!(
        result.is_err(),
        "a compute probe that never completes the handshake must end the console connection with \
         an error"
    );
    assert_eq!(
        rt.unauth_global_in_use_for_test(),
        0,
        "no process-wide slot may leak after the console connection ends"
    );
}
