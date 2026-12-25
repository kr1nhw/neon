//! 入口级接线用例：从生产入口 `proxy::handle_client` 驱动一次连接。
//!
//! 这里断言的是入口本身：认证失败预算的拒绝必须从 `handle_client` 返回（而不是只在判定函数
//! 上成立），预取（认证前并行的 wake 调用）的结果必须在发起处记账。判定函数的细节用例在
//! `admission_gates_test`，本文件只覆盖「入口是否真的调用它们」。

use std::sync::Arc;
use std::time::Duration;

use super::{admission_granted, runtime_with, test_ip};

use crate::admission::runtime::AdmissionRuntime;
use crate::auth;
use crate::auth::backend::MaybeOwned;
use crate::cache::node_info::CachedNodeInfo;
use crate::context::RequestContext;
use crate::control_plane::EndpointAccessControl;
use crate::control_plane::client::{ControlPlaneClient, TestControlPlaneClient};
use crate::control_plane::errors::{GetAuthInfoError, WakeComputeError};
use crate::control_plane::{AccessBlockerFlags, AdmissionPolicies};
use crate::control_plane::messages::EndpointRateLimitConfig;
use crate::pglb::{ClientMode, ClientRequestError};
use crate::proxy::handshake_guard::HandshakeBudget;
use crate::stream::{PqStream, Stream};

// ------------------------------------------------------------------ 入口级接线

/// 入口用例用的 `&'static ProxyConfig`：只装配 `handle_client` 认证前段读取的字段，
/// 其余取进程默认值（用例不触达建连与转发，也不起后台任务）。
///
/// 同级的 `unauth_global_test` 也从生产 accept 循环（`pglb::task_main`）驱动入口，共用这份装配。
pub(super) fn leaked_proxy_config(
    admission: Arc<AdmissionRuntime>,
) -> &'static crate::config::ProxyConfig {
    use crate::config::{AuthenticationConfig, ComputeConfig, HttpConfig, ProxyConfig, RetryConfig};
    use crate::control_plane::locks::ApiLocks;
    use crate::rate_limiter::{RateLimitAlgorithm, RateLimiterConfig};
    use crate::scram::threadpool::ThreadPool;
    use crate::serverless::GlobalConnPoolOptions;
    use crate::serverless::cancel_set::CancelSet;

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
            console_redirect_confirmation_timeout: Duration::ZERO,
        },
        proxy_protocol_v2: crate::config::ProxyProtocolV2::Rejected,
        lakebase_key_refresh: false,
        admission,
        handshake_timeout: Duration::from_secs(10),
        wake_compute_retry_config: retry,
        connect_compute_locks: ApiLocks::new(
            "proxy_entry_test_lock",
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

/// 认证后端：与 `pglb::handle_connection` 同型的 `&'static Backend<'static, ()>`。
fn leaked_auth_backend(
    client: Box<dyn TestControlPlaneClient>,
) -> &'static auth::Backend<'static, ()> {
    Box::leak(Box::new(auth::Backend::ControlPlane(
        MaybeOwned::Owned(ControlPlaneClient::Test(client)),
        (),
    )))
}

/// 预取会用到、认证会失败的启动参数：带端点，认证前的并行预取才会真的发一次 wake 调用。
fn entry_params() -> crate::pqproto::StartupMessageParams {
    crate::pqproto::StartupMessageParams::new([
        ("user", "app_rw"),
        ("database", "db-42"),
        ("options", "project=ep-entry-test"),
    ])
}

/// 从生产入口 `proxy::handle_client` 驱动一次连接：未认证槽位先占，启动报文参数直接给，
/// 不经过 `admit_and_handshake`（入口用例只关心入口之后的接线）。`budget` 是握手完成后注入
/// 给 `PqStream` 的握手预算，认证报文读取用其中的 Auth 段。
async fn serve_via_entry(
    config: &'static crate::config::ProxyConfig,
    auth_backend: &'static auth::Backend<'static, ()>,
    rt: &Arc<AdmissionRuntime>,
    params: &crate::pqproto::StartupMessageParams,
    server: tokio::io::DuplexStream,
    budget: &HandshakeBudget,
) -> Result<(), ClientRequestError> {
    let ctx = RequestContext::test();
    let guard = rt
        .admit_unauth(test_ip())
        .await
        .expect("the unauthenticated slot must be free");
    let mut client = PqStream::new_skip_handshake(Stream::from_raw(server));
    client.set_handshake_budget(budget);
    let cancellation_handler = Arc::new(crate::cancellation::CancellationHandler::new(
        &config.connect_to_compute,
    ));
    let endpoint_rate_limiter = Arc::new(crate::rate_limiter::EndpointRateLimiter::new_with_shards(
        crate::rate_limiter::EndpointRateLimiter::DEFAULT,
        64,
    ));
    crate::proxy::handle_client(
        config,
        auth_backend,
        &ctx,
        cancellation_handler,
        &mut client,
        &ClientMode::Tcp,
        endpoint_rate_limiter,
        None,
        params,
        guard,
        None,
    )
    .await
    .map(|_| ())
}

/// 控制面替身：预取与认证前的判定都不应该触达控制面 I/O，被调用即 panic。
#[derive(Clone, Copy)]
struct NoIoEntryControlPlane;

impl TestControlPlaneClient for NoIoEntryControlPlane {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        panic!("the entry admission check must not start the prefetch")
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        panic!("the entry admission check must not fetch endpoint access control")
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(*self)
    }
}

/// 预取成功、认证失败的控制面替身（认证失败时连接不会进入建连链路）。
#[derive(Clone, Copy)]
struct WakeOkControlPlane;

impl TestControlPlaneClient for WakeOkControlPlane {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        Ok(CachedNodeInfo {
            token: None,
            value: super::helper_create_uncached_node_info(),
        })
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        Err(GetAuthInfoError::RoleNotAllowed("app_rw".into()))
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(*self)
    }
}

/// 预取失败、认证也失败的控制面替身。
#[derive(Clone, Copy)]
struct WakeFailControlPlane;

impl TestControlPlaneClient for WakeFailControlPlane {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        Err(WakeComputeError::TooManyConnections)
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        Err(GetAuthInfoError::RoleNotAllowed("app_rw".into()))
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(*self)
    }
}

/// 入口接线：认证失败预算的拒绝必须从 `proxy::handle_client` 返回，而不是只在判定函数上成立。
///
/// 删掉 `handle_client` 里那次 `pre_auth_budget_gate` 调用，连接会走到预取，控制面替身
/// （`NoIoEntryControlPlane`）随即 panic，本用例失败；拒绝计数与准入结果计数的断言也同时失效。
#[tokio::test(start_paused = true)]
async fn auth_fail_budget_rejects_through_the_production_entry() {
    let rt = runtime_with(50);
    for _ in 0..10 {
        rt.record_auth_failure("127.0.0.1", "-", "app_rw");
    }
    let config = leaked_proxy_config(Arc::clone(&rt));
    let auth_backend = leaked_auth_backend(Box::new(NoIoEntryControlPlane));
    let params = entry_params();

    let rejections_before = rt.rejections_recorded_for_test();
    let granted_before = admission_granted();
    let (_client, server) = tokio::io::duplex(8192);
    let err = serve_via_entry(
        config,
        auth_backend,
        &rt,
        &params,
        server,
        &HandshakeBudget::default(),
    )
    .await
    .expect_err("the production entry must reject at the auth-failure budget before authenticating");

    assert!(
        matches!(err, ClientRequestError::ReportedError(_)),
        "the entry must report the rejection to the client: {err:?}"
    );
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "the entry-level rejection must be recorded once"
    );
    assert_eq!(
        admission_granted(),
        granted_before,
        "a rejected connection must not add to the granted label"
    );
}

/// 访问控制放行、预取成功的控制面替身：认证因此一直走到 SCRAM 的第一个报文读取。
#[derive(Clone, Copy)]
struct AuthReadControlPlane;

impl TestControlPlaneClient for AuthReadControlPlane {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        Ok(CachedNodeInfo {
            token: None,
            value: super::helper_create_uncached_node_info(),
        })
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        Ok(EndpointAccessControl {
            allowed_ips: Arc::new(vec![]),
            allowed_vpce: Arc::new(vec![]),
            flags: AccessBlockerFlags::default(),
            rate_limits: EndpointRateLimitConfig::default(),
            policies: Arc::new(AdmissionPolicies::from_wire(None)),
            project_id: None,
        })
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(*self)
    }
}

/// 入口接线：Auth 段预算命中（客户端在 SCRAM 的第一个报文上停住）必须从 `proxy::handle_client`
/// 返回，并落握手预算的拒绝记账。
///
/// 删掉 `handle_client` 里 `e.handshake_budget()` 那段记账，错误仍会回报给客户端，但握手预算
/// 拒绝计数与准入拒绝计数都会少记一次，下面两条计数断言失败。
#[tokio::test(start_paused = true)]
async fn auth_stage_budget_rejection_is_recorded_through_the_production_entry() {
    let _wake_compute = super::wake_compute_test_lock().await;
    // 这条连接会经认证收口落一个 `stage="auth"` 耗时样本，与只观测一次的那批用例串行。
    let _auth_metric = super::auth_stage_metric_lock().await;

    let rt = runtime_with(50);
    let config = leaked_proxy_config(Arc::clone(&rt));
    let auth_backend = leaked_auth_backend(Box::new(AuthReadControlPlane));
    let params = entry_params();
    let budget = HandshakeBudget {
        auth_timeout: Duration::from_millis(50),
        ..HandshakeBudget::default()
    };

    let rejections_before = rt.rejections_recorded_for_test();
    let budget_rejections_before = rt.handshake_budget_rejections_for_test();
    let granted_before = admission_granted();
    let (_client, server) = tokio::io::duplex(8192);
    let started = tokio::time::Instant::now();
    let err = serve_via_entry(config, auth_backend, &rt, &params, server, &budget)
        .await
        .expect_err("the entry must reject when the auth stage budget is exhausted");

    assert!(
        matches!(err, ClientRequestError::ReportedError(_)),
        "the entry must report the rejection to the client: {err:?}"
    );
    assert_eq!(
        started.elapsed(),
        budget.auth_timeout,
        "the auth read must be bounded by auth_timeout"
    );
    assert_eq!(
        rt.handshake_budget_rejections_for_test() - budget_rejections_before,
        1,
        "an auth stage budget hit must be counted as a handshake-budget rejection"
    );
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "an auth stage budget hit must record exactly one rejection"
    );
    assert_eq!(
        admission_granted(),
        granted_before,
        "a rejected connection must not add to the granted label"
    );
}

/// 预取就是一次真实的 wake 调用：成功结果在认证之前就记一次，认证失败也不漏记。
#[tokio::test(start_paused = true)]
async fn prefetch_records_wake_success_before_authentication() {
    let _wake_compute = super::wake_compute_test_lock().await;

    let rt = runtime_with(50);
    let config = leaked_proxy_config(Arc::clone(&rt));
    let auth_backend = leaked_auth_backend(Box::new(WakeOkControlPlane));
    let params = entry_params();

    let success_before = super::wake_compute_requests("success");
    let fail_before = super::wake_compute_requests("fail");
    let (_client, server) = tokio::io::duplex(8192);
    let _err = serve_via_entry(
        config,
        auth_backend,
        &rt,
        &params,
        server,
        &HandshakeBudget::default(),
    )
    .await
    .expect_err("authentication must fail after the prefetch");

    assert_eq!(
        super::wake_compute_requests("success") - success_before,
        1.0,
        "a successful prefetch is one wake success even when authentication then fails"
    );
    assert_eq!(
        super::wake_compute_requests("fail") - fail_before,
        0.0,
        "a successful prefetch must not add a wake failure"
    );
}

/// 预取失败同样记账：失败的 wake 调用在认证之前就落一次 fail，不会因为连接未建成就漏记。
#[tokio::test(start_paused = true)]
async fn prefetch_records_wake_failure_before_authentication() {
    let _wake_compute = super::wake_compute_test_lock().await;

    let rt = runtime_with(50);
    let config = leaked_proxy_config(Arc::clone(&rt));
    let auth_backend = leaked_auth_backend(Box::new(WakeFailControlPlane));
    let params = entry_params();

    let success_before = super::wake_compute_requests("success");
    let fail_before = super::wake_compute_requests("fail");
    let (_client, server) = tokio::io::duplex(8192);
    let _err = serve_via_entry(
        config,
        auth_backend,
        &rt,
        &params,
        server,
        &HandshakeBudget::default(),
    )
    .await
    .expect_err("authentication must fail after a failed prefetch");

    assert_eq!(
        super::wake_compute_requests("fail") - fail_before,
        1.0,
        "a failed prefetch must record one wake failure"
    );
    assert_eq!(
        super::wake_compute_requests("success") - success_before,
        0.0,
        "a failed prefetch must not add a wake success"
    );
}