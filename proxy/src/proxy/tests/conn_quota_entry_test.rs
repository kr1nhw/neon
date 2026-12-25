//! 连接配额入口接线用例：唤醒限速拒绝不触发唤醒调用、关闭时零额外 Redis 往返。

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::BytesMut;

use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
use postgres_protocol::message::backend::Message as PgMessage;
use postgres_protocol::message::frontend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::unauth_global_test::{
    console_database_info, console_proxy_config, leaked_console_backend_with_api,
    read_psql_session_id,
};
use super::{admission_granted, runtime_with, test_ip};
use crate::admission::AdmissionEntry;
use crate::admission::conn_quota::{ConnQuotaConfig, MemoryQuotaStore, QuotaDecision};
use crate::admission::runtime::AdmissionRuntime;
use crate::auth;
use crate::auth::backend::MaybeOwned;
use crate::cache::node_info::CachedNodeInfo;
use crate::context::RequestContext;
use crate::control_plane::client::{ControlPlaneClient, TestControlPlaneClient};
use crate::control_plane::errors::{GetAuthInfoError, WakeComputeError};
use crate::control_plane::messages::{ConnQuotaPolicy, EndpointRateLimitConfig};
use crate::control_plane::{
    AccessBlockerFlags, AdmissionPolicies, EndpointAccessControl, RoleAccessControl,
};
use crate::intern::ProjectIdInt;
use crate::pglb::{ClientMode, ClientRequestError};
use crate::proxy::handshake_guard::HandshakeBudget;
use crate::scram::ServerSecret;
use crate::stream::{PqStream, Stream};
use crate::types::ProjectId;

pub(super) const SCRAM_PASSWORD: &str = "my-secret-password";

/// 连接配额配置：上限 2、唤醒桶为 0（必然 `wake_limited`）。
pub(super) fn quota_config(wake_burst: u32) -> ConnQuotaConfig {
    ConnQuotaConfig {
        active_limit: 2,
        connection_rate: 10,
        connection_burst: 10,
        max_queued: 0,
        queue_timeout_ms: 3_000,
        wake_rate: 0,
        wake_burst,
    }
}

/// 让运行时接入内存配额状态并启用灰度（库 `db-1`），epoch 固定为 1（不处于屏障）。
pub(super) fn runtime_with_quota(
    cfg: ConnQuotaConfig,
) -> (Arc<AdmissionRuntime>, Arc<MemoryQuotaStore>) {
    let admission = crate::admission::AdmissionConfig::from(&crate::config::PublicAccessConfig {
        per_ip_limit: 50,
        conn_quota: cfg,
        ..crate::config::PublicAccessConfig::default()
    });
    let mut rt = Arc::new(AdmissionRuntime::new(admission, None));
    let store = Arc::new(MemoryQuotaStore::default());
    store.set_key("lb:proxy:admission:conn_quota", "on");
    store.set_epoch(Some(1));
    let rt_mut = Arc::get_mut(&mut rt).expect("the runtime must be uniquely owned");
    rt_mut.with_conn_quota_store_for_test(store.clone());
    let quota = rt.conn_quota();
    quota.apply_enablement_for_test(Some("on"), &[]);
    quota.apply_epoch_for_test(1, false);
    (rt, store)
}

/// 控制面替身：`wake_compute` 计数（预取/唤醒是否真的发生），访问控制按 `access_ok` 返回。
///
/// 字段对同级用例开放：入口级配额用例（`conn_quota_receipt_test`）用同一份替身驱动真实入口，
/// 只改回执内容与租户句柄。
pub(super) struct CountingControlPlane {
    pub(super) wake_calls: Arc<AtomicU32>,
    pub(super) access_ok: bool,
    /// 唤醒按「计算节点地址不可用」失败：判定点落在配额阶段的用例借它停在配额之后。
    pub(super) wake_fails: bool,
    pub(super) secret: crate::control_plane::AuthSecret,
    /// 访问控制回执里的租户（库实例）：判定只能用它，不能靠用例预置。
    ///
    /// 写入上下文的那一步由生产代码 `auth::backend`（认证成功后）统一完成：本替身只负责把
    /// 库实例放进回执，不自己碰请求上下文——`RequestContext::clone` 是深拷贝，替身手里那份
    /// 句柄写不出用例侧的效果。
    pub(super) project_id: Option<ProjectIdInt>,
    /// 访问控制回执携带的连接配额段（`None` = 回执不带 `quota` 段）。
    pub(super) quota: Option<ConnQuotaPolicy>,
}

impl TestControlPlaneClient for CountingControlPlane {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        self.wake_calls.fetch_add(1, Ordering::SeqCst);
        if self.wake_fails {
            return Err(WakeComputeError::BadComputeAddress("probe".into()));
        }
        Ok(CachedNodeInfo {
            token: None,
            value: super::helper_create_uncached_node_info(),
        })
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        if !self.access_ok {
            return Err(GetAuthInfoError::RoleNotAllowed("app_rw".into()));
        }
        Ok(EndpointAccessControl {
            allowed_ips: Arc::new(vec![]),
            allowed_vpce: Arc::new(vec![]),
            flags: AccessBlockerFlags::default(),
            rate_limits: EndpointRateLimitConfig::default(),
            policies: Arc::new(
                AdmissionPolicies::from_wire(None).with_conn_quota(self.quota.clone()),
            ),
            project_id: self.project_id,
        })
    }

    fn get_role_access_control(&self) -> Result<RoleAccessControl, GetAuthInfoError> {
        Ok(RoleAccessControl {
            secret: Some(self.secret.clone()),
        })
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(Self {
            wake_calls: Arc::clone(&self.wake_calls),
            access_ok: self.access_ok,
            wake_fails: self.wake_fails,
            secret: self.secret.clone(),
            project_id: self.project_id,
            quota: self.quota.clone(),
        })
    }
}

pub(super) fn leaked_proxy_config(
    admission: Arc<AdmissionRuntime>,
) -> &'static crate::config::ProxyConfig {
    use crate::config::{
        AuthenticationConfig, ComputeConfig, HttpConfig, ProxyConfig, RetryConfig,
    };
    use crate::control_plane::locks::ApiLocks;
    use crate::rate_limiter::{RateLimitAlgorithm, RateLimiterConfig};
    use crate::scram::threadpool::ThreadPool;
    use crate::serverless::GlobalConnPoolOptions;
    use crate::serverless::cancel_set::CancelSet;
    use std::time::Duration;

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
            scram_thread_pool: ThreadPool::new(1),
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
            "conn_quota_entry_test_lock",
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

pub(super) fn leaked_auth_backend(
    client: Box<dyn TestControlPlaneClient>,
) -> &'static auth::Backend<'static, ()> {
    Box::leak(Box::new(auth::Backend::ControlPlane(
        MaybeOwned::Owned(ControlPlaneClient::Test(client)),
        (),
    )))
}

fn entry_params() -> crate::pqproto::StartupMessageParams {
    crate::pqproto::StartupMessageParams::new([
        ("user", "app_rw"),
        ("database", "db-42"),
        ("options", "project=ep-entry-test"),
    ])
}

/// 客户端侧完成 SCRAM 认证；服务端越过早响应就越会卡在认证读取。
pub(super) async fn scram_client(mut client: tokio::io::DuplexStream) {
    let mut scram = ScramSha256::new(SCRAM_PASSWORD.as_bytes(), ChannelBinding::unsupported());
    let mut read = BytesMut::new();
    match read_message(&mut client, &mut read).await {
        PgMessage::AuthenticationSasl(_) => {}
        _ => panic!("expected a SASL offer"),
    }
    let mut write = BytesMut::new();
    frontend::sasl_initial_response("SCRAM-SHA-256", scram.message(), &mut write).unwrap();
    client.write_all(&write).await.unwrap();
    match read_message(&mut client, &mut read).await {
        PgMessage::AuthenticationSaslContinue(a) => scram.update(a.data()).await.unwrap(),
        _ => panic!("expected a SASL continue"),
    }
    write.clear();
    frontend::sasl_response(scram.message(), &mut write).unwrap();
    client.write_all(&write).await.unwrap();
    match read_message(&mut client, &mut read).await {
        PgMessage::AuthenticationSaslFinal(a) => scram.finish(a.data()).unwrap(),
        _ => panic!("expected a SASL final"),
    }
}

async fn read_message(r: &mut (impl tokio::io::AsyncRead + Unpin), b: &mut BytesMut) -> PgMessage {
    use tokio::io::AsyncReadExt;
    loop {
        if let Some(m) = PgMessage::parse(&mut *b).unwrap() {
            break m;
        }
        let read = r
            .read_buf(&mut *b)
            .await
            .expect("reading a message from the peer must succeed");
        assert_ne!(
            read, 0,
            "the peer closed the connection before sending a complete message"
        );
    }
}

/// 进程级观测点的串行令牌：进程级未认证额度（`admission_unauth_global_*`）、唤醒结果计数与
/// 连接配额唤醒拒绝计数都是进程级单例，驱动 `serve` 的用例同时读写它们，必须先取本令牌。
///
/// 三把锁按「额度 → 唤醒 → 连接配额唤醒拒绝」的固定顺序获取，同一被测链路里不会互相等待；
/// `serve` 要求本类型作为参数，新增的 `serve` 用例无法绕过（漏掉串行化在编译期就失败，而不是
/// 靠注释约束）。
pub(super) struct ProcessWideLocks {
    _unauth_global: tokio::sync::MutexGuard<'static, ()>,
    _wake_compute: tokio::sync::MutexGuard<'static, ()>,
    _conn_quota_wake_rejected: tokio::sync::MutexGuard<'static, ()>,
}

pub(super) async fn process_wide_locks() -> ProcessWideLocks {
    let unauth_global = crate::admission::unauth_global::unauth_global_test_lock().await;
    let wake_compute = super::wake_compute_test_lock().await;
    let conn_quota_wake_rejected = crate::metrics::conn_quota_wake_rejected_test_lock().await;
    ProcessWideLocks {
        _unauth_global: unauth_global,
        _wake_compute: wake_compute,
        _conn_quota_wake_rejected: conn_quota_wake_rejected,
    }
}

/// 从入口驱动一次连接：`ctx` 由用例准备，只带连接信息——库实例（控制面 `project_id`）由
/// 假控制面在认证回执里提供，不在用例里预置（预置会让「认证后不再写租户」的回归在用例里隐形）。
pub(super) async fn serve(
    config: &'static crate::config::ProxyConfig,
    auth_backend: &'static auth::Backend<'static, ()>,
    rt: &Arc<AdmissionRuntime>,
    ctx: &RequestContext,
    server: tokio::io::DuplexStream,
    _serial: &ProcessWideLocks,
) -> Result<(), ClientRequestError> {
    let guard = rt
        .admit_unauth(test_ip())
        .await
        .expect("the unauthenticated slot must be free");
    // 进程级未认证额度由 accept 侧在 spawn 前取得：这里直接向运行时取，与生产 accept 同一入口。
    let unauth_global = rt
        .try_admit_unauth_global()
        .expect("the process-wide slot must be free");
    let mut client = PqStream::new_skip_handshake(Stream::from_raw(server));
    client.set_handshake_budget(&HandshakeBudget::default());
    let cancellation_handler = Arc::new(crate::cancellation::CancellationHandler::new(
        &config.connect_to_compute,
    ));
    let endpoint_rate_limiter =
        Arc::new(crate::rate_limiter::EndpointRateLimiter::new_with_shards(
            crate::rate_limiter::EndpointRateLimiter::DEFAULT,
            64,
        ));
    crate::proxy::handle_client(
        config,
        auth_backend,
        ctx,
        cancellation_handler,
        &mut client,
        &ClientMode::Tcp,
        endpoint_rate_limiter,
        None,
        &entry_params(),
        guard,
        Some(unauth_global),
    )
    .await
    .map(|_| ())
}

/// 唤醒桶被拒时连接按 `wake_limited` 拒绝，且整条链路上没有发起任何唤醒调用。
///
/// 连接配额在进程级配置时接管唤醒：预取让位给配额判定，拒绝发生在唤醒之前——删掉
/// `quota_owns_wake` 的让位（或把配额判定放到唤醒之后），`wake_calls` 会变成 1，用例失败。
#[tokio::test(start_paused = true)]
async fn wake_limit_rejects_before_any_wake_call() {
    let serial = process_wide_locks().await;
    // 显式启用唤醒桶（容量 1、不补令牌）并预置为空：0/0 是「不限唤醒」，不能用来造拒绝。
    let cfg = quota_config(1);
    let (rt, store) = runtime_with_quota(cfg);
    store.set_wake_tokens("db-1", 0.0);
    let wake_calls = Arc::new(AtomicU32::new(0));
    let secret = crate::control_plane::AuthSecret::Scram(
        ServerSecret::build(SCRAM_PASSWORD)
            .await
            .expect("build a SCRAM secret"),
    );
    // 请求上下文只带连接信息：库实例由访问控制回执在认证阶段写入（`db-1` 的唤醒桶才有意义）。
    let ctx = RequestContext::test();
    let auth_backend = leaked_auth_backend(Box::new(CountingControlPlane {
        wake_calls: Arc::clone(&wake_calls),
        access_ok: true,
        wake_fails: false,
        secret: secret.clone(),
        project_id: Some(ProjectIdInt::from(&ProjectId::from("db-1"))),
        quota: None,
    }));
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (client, server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(scram_client(client));

    let err = serve(config, auth_backend, &rt, &ctx, server, &serial)
        .await
        .expect_err("an empty wake bucket must reject after authentication");
    assert_eq!(
        err.to_string(),
        "connection wake rate limited",
        "the client-visible message must be stable English"
    );
    assert_eq!(
        wake_calls.load(Ordering::SeqCst),
        0,
        "a wake-limited connection must not trigger any wake_compute call"
    );
    assert_eq!(
        store.acquire_calls(),
        0,
        "a wake-limited connection must not reach the lease script"
    );
    client_task.await.unwrap();
}

/// `active_limit = 0` 时行为与现网一致：唤醒预取照旧发生，配额链路零额外往返。
#[tokio::test(start_paused = true)]
async fn disabled_quota_keeps_the_prefetch_and_adds_no_redis_round_trips() {
    let serial = process_wide_locks().await;
    let mut rt = runtime_with(50);
    let store = Arc::new(MemoryQuotaStore::default());
    {
        let rt_mut = Arc::get_mut(&mut rt).expect("the runtime must be uniquely owned");
        rt_mut.with_conn_quota_store_for_test(store.clone());
    }
    let wake_calls = Arc::new(AtomicU32::new(0));
    let secret = crate::control_plane::AuthSecret::Scram(
        ServerSecret::build(SCRAM_PASSWORD)
            .await
            .expect("build a SCRAM secret"),
    );
    let auth_backend = leaked_auth_backend(Box::new(CountingControlPlane {
        wake_calls: Arc::clone(&wake_calls),
        access_ok: false,
        wake_fails: false,
        secret,
        project_id: None,
        quota: None,
    }));
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (mut client, server) = tokio::io::duplex(8192);
    // 认证在 SCRAM 之前就失败（访问控制拒绝），客户端只需把错误帧读空。
    let client_task = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 1024];
        while let Ok(n) = client.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });
    let ctx = RequestContext::test();
    drop(serve(config, auth_backend, &rt, &ctx, server, &serial).await);
    assert_eq!(
        wake_calls.load(Ordering::SeqCst),
        1,
        "with the quota disabled the legacy prefetch must still run"
    );
    assert_eq!(
        store.acquire_calls(),
        0,
        "a disabled quota must not add a single lease round trip"
    );
    let _ = admission_granted();
    client_task.await.unwrap();
}

/// 已解析库实例（`db-1`）的请求上下文。
fn ctx_with_db() -> RequestContext {
    let ctx = RequestContext::test();
    let project: crate::types::ProjectId = "db-1".into();
    ctx.set_project_id(crate::intern::ProjectIdInt::from(&project));
    ctx
}

/// `apply_conn_quota` 是 TCP 与 console 两个入口共用的判定：放行时返回租约，租约释放后额度回归。
#[tokio::test(start_paused = true)]
async fn the_shared_quota_stage_grants_and_releases_a_lease() {
    let cfg = quota_config(10);
    let (rt, store) = runtime_with_quota(cfg);
    store.set_wake_tokens("db-1", 10.0);
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

    let lease = crate::proxy::apply_conn_quota(
        config,
        &ctx_with_db(),
        &mut stream,
        "app_rw",
        AdmissionEntry::Tcp,
    )
    .await
    .expect("an enforced quota inside the limit must grant")
    .expect("an enforced quota must return a lease");
    assert_eq!(store.active_total("db-1"), 1);
    lease.release();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-1"),
        0,
        "releasing the lease must return the shared slot"
    );
}

/// 控制面 `quota.enabled=true`、进程默认 0、Redis 无覆盖键：共享判定入口先 `prepare` 预热，
/// 首请求直接授予租约并安装 epoch，不出现 60s 屏障误拒。
#[tokio::test(start_paused = true)]
async fn first_request_with_delivered_enabled_true_grants_a_lease() {
    let admission = crate::admission::AdmissionConfig::from(&crate::config::PublicAccessConfig {
        per_ip_limit: 50,
        ..crate::config::PublicAccessConfig::default()
    });
    let mut rt = Arc::new(AdmissionRuntime::new(admission, None));
    let store = Arc::new(MemoryQuotaStore::default());
    Arc::get_mut(&mut rt)
        .expect("the runtime must be uniquely owned")
        .with_conn_quota_store_for_test(store.clone());
    let config = leaked_proxy_config(Arc::clone(&rt));
    let ctx = ctx_with_db();
    ctx.set_conn_quota_policy(Some(ConnQuotaPolicy {
        active_limit: 200,
        connection_rate: 40,
        connection_burst: 80,
        max_queued: 40,
        queue_timeout_ms: 3_000,
        wake_rate: 0,
        wake_burst: 0,
        flavor: "2cu".to_owned(),
        enabled: Some(true),
    }));
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

    let lease =
        crate::proxy::apply_conn_quota(config, &ctx, &mut stream, "app_rw", AdmissionEntry::Tcp)
            .await
            .expect("P=true with no overrides must not be rejected")
            .expect("the enforced quota must return a lease");
    assert_eq!(
        store.epoch(),
        Some(1),
        "the first request must install the epoch"
    );
    assert_eq!(store.active_total("db-1"), 1);
    lease.release();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(store.active_total("db-1"), 0);
}

/// 共享配额状态不可用时 fail-closed：对客错误帧与稳定英文文案。
#[tokio::test(start_paused = true)]
async fn the_shared_quota_stage_rejects_when_the_store_is_unavailable() {
    let cfg = quota_config(10);
    let (rt, store) = runtime_with_quota(cfg);
    store.set_unavailable(true);
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (mut client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

    let err = crate::proxy::apply_conn_quota(
        config,
        &ctx_with_db(),
        &mut stream,
        "app_rw",
        AdmissionEntry::Tcp,
    )
    .await
    .expect_err("an unavailable quota store must fail closed");
    assert_eq!(err.to_string(), "connection quota unavailable");

    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 64];
    let n = client
        .read(&mut buf)
        .await
        .expect("the error frame must be readable");
    assert_eq!(
        buf.first(),
        Some(&b'E'),
        "a quota rejection must be reported to the client as an ErrorResponse"
    );
    assert!(n > 0, "the error frame must not be empty");
}

/// 控制面替身：`get_endpoint_access_control` 返回固定租户 `db-console` 与指定 `active_limit`。
async fn spawn_access_control_stub(
    active_limit: u32,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the control plane stub must bind");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");
    let body = r#"{"role_secret":"","project_id":"db-console","account_id":null,"allowed_ips":null,"allowed_vpc_endpoint_ids":null,"block_public_connections":null,"block_vpc_connections":null,"quota":{"active_limit":__LIMIT__,"connection_rate":40,"connection_burst":80,"max_queued":0,"queue_timeout_ms":3000,"wake_rate":0,"wake_burst":0,"flavor":"1cu","enabled":true}}"#
        .replace("__LIMIT__", &active_limit.to_string());
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    );
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let response = response.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut scratch = [0u8; 1024];
                drop(stream.read(&mut scratch).await);
                drop(stream.write_all(response.as_bytes()).await);
                drop(stream.flush().await);
                drop(stream.shutdown().await);
            });
        }
    });
    (addr, task)
}

/// console 入口在认证回执后先应用下发的 `quota` 段，再判定配额，且在连接计算节点之前拒绝。
///
/// 进程默认上限 2、下发段上限 1，先占 1 个槽位：入口若漏掉 `apply_access_control_policies`，
/// 会按进程默认上限放行第二条连接并出现在建连探针上；若把配额判定挪到建连之后，探针同样会
/// 先收到连接。两种回归都会让本用例失败。
#[tokio::test]
async fn console_entry_applies_the_delivered_quota_before_connecting() {
    let (rt, store) = runtime_with_quota(quota_config(0));
    let config = console_proxy_config(Arc::clone(&rt), Duration::from_secs(10));
    let (stub_addr, stub) = spawn_access_control_stub(1).await;
    let backend = leaked_console_backend_with_api(&format!("http://{stub_addr}"));
    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the compute probe listener must bind");
    let probe_addr = probe.local_addr().expect("a bound listener has an address");

    let filler_ctx = RequestContext::test();
    let project: ProjectId = "db-console".into();
    filler_ctx.set_project_id(ProjectIdInt::from(&project));
    let (_filler_client, filler_server) = tokio::io::duplex(8192);
    let mut filler_stream = PqStream::new_skip_handshake(Stream::from_raw(filler_server));
    let filler_lease = crate::proxy::apply_conn_quota(
        config,
        &filler_ctx,
        &mut filler_stream,
        "app_console",
        AdmissionEntry::Console,
    )
    .await
    .expect("the filler connection must pass the quota stage")
    .expect("the filler connection must hold a lease");
    assert_eq!(store.active_total("db-console"), 1);

    let (mut client, server) = tokio::io::duplex(8192);
    let ctx = RequestContext::test();
    let entry_session_id = ctx.session_id();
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
            None,
        )
        .await
    });

    let mut startup = bytes::BytesMut::new();
    frontend::startup_message(
        &frontend::StartupMessageParams {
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

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            biased;
            accepted = probe.accept() => panic!(
                "the quota rejection must precede connect_to_compute; probe accepted {accepted:?}"
            ),
            result = handler => result.expect("the console entry task must not panic"),
        }
    })
    .await
    .expect("the console entry must reject without waiting for a compute connection");
    let err = match result {
        Ok(_) => panic!("the delivered active_limit=1 must reject while one slot is held"),
        Err(err) => err,
    };
    assert_eq!(err.to_string(), "too many connections (quota)");
    assert_eq!(store.active_total("db-console"), 1);

    let request_id = format!("request_id={entry_session_id}");
    let events = crate::logging::admission_events_for_test();
    let event = events
        .iter()
        .find(|line| line.contains(&request_id) && line.contains("admission_stage=conn_quota"))
        .unwrap_or_else(|| panic!("the console quota rejection must emit an event: {events:?}"));
    assert!(
        event.contains("entry=console"),
        "the rejection must carry the console entry: {event}"
    );
    assert!(
        event.contains("active_limit=1"),
        "the delivered policy must decide the limit: {event}"
    );
    assert!(
        event.contains("conn_quota_reason=queue_exhausted"),
        "the rejection must report an exhausted queue: {event}"
    );

    drop(filler_lease);
    stub.abort();
}

/// console 入口放行后把配额租约带进 `ProxyPassthrough`，随会话结束一起归还。
///
/// 探针完成认证握手并返回 `ReadyForQuery`，生产入口会交出 `ProxyPassthrough`；此时入口函数
/// 已返回，槽位仍为 1 只能来自透传对象持有的租约。若入口把 `conn_quota` 置空或提前丢弃租约，
/// 这里的活跃计数会变 0，用例失败。
#[tokio::test]
async fn console_entry_carries_the_quota_lease_into_the_passthrough() {
    let (rt, store) = runtime_with_quota(quota_config(0));
    let config = console_proxy_config(Arc::clone(&rt), Duration::from_secs(10));
    let (stub_addr, stub) = spawn_access_control_stub(1).await;
    let backend = leaked_console_backend_with_api(&format!("http://{stub_addr}"));
    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the compute probe listener must bind");
    let probe_addr = probe.local_addr().expect("a bound listener has an address");

    let probe_task = tokio::spawn(async move {
        let (mut compute, _) = probe
            .accept()
            .await
            .expect("the probe listener must accept the compute connection");
        // AuthenticationOk ('R', len 8, code 0) + ReadyForQuery ('Z', len 5, 'I')。
        compute
            .write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
            .await
            .expect("the probe must send AuthenticationOk and ReadyForQuery");
        compute
            .flush()
            .await
            .expect("the probe must flush the backend frames");
        let mut scratch = [0u8; 256];
        while matches!(compute.read(&mut scratch).await, Ok(n) if n > 0) {}
    });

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
            None,
        )
        .await
    });

    let mut startup = bytes::BytesMut::new();
    frontend::startup_message(
        &frontend::StartupMessageParams {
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

    let result = tokio::time::timeout(Duration::from_secs(10), handler)
        .await
        .expect("the console entry must finish the startup handshake")
        .expect("the console entry task must not panic");
    let passthrough = match result {
        Ok(Some(passthrough)) => passthrough,
        Ok(None) => panic!("an admitted console session must yield a ProxyPassthrough"),
        Err(err) => panic!("the console entry must admit within the delivered quota: {err}"),
    };
    assert!(
        passthrough.conn_quota.is_some(),
        "the console entry must carry the quota lease into ProxyPassthrough"
    );
    assert_eq!(
        store.active_total("db-console"),
        1,
        "the passthrough must hold the session's quota lease after the entry returns"
    );

    drop(passthrough);
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-console"),
        0,
        "dropping the passthrough must release the quota lease"
    );
    probe_task.abort();
    stub.abort();
}

/// 控制面访问控制响应：只带连接配额段（`quota`），供两条入口的透传用例共用。
pub(super) fn access_control_with_quota(active_limit: u32) -> EndpointAccessControl {
    EndpointAccessControl {
        allowed_ips: Arc::new(vec![]),
        allowed_vpce: Arc::new(vec![]),
        flags: AccessBlockerFlags::default(),
        rate_limits: EndpointRateLimitConfig::default(),
        policies: Arc::new(AdmissionPolicies::from_wire(None).with_conn_quota(Some(
            ConnQuotaPolicy {
                active_limit,
                connection_rate: 40,
                connection_burst: 80,
                max_queued: 0,
                queue_timeout_ms: 3_000,
                wake_rate: 200,
                wake_burst: 400,
                flavor: "2cu".to_owned(),
                enabled: None,
            },
        ))),
        project_id: None,
    }
}

/// 一次 `resolve` 的生效参数（断言「下发值真的生效」）。
fn enforced_quota(
    quota: &crate::admission::conn_quota::ConnQuota,
    ctx: &RequestContext,
) -> crate::admission::conn_quota::config::EffectiveQuota {
    match quota.resolve(ctx) {
        QuotaDecision::Enforced(enforced) => enforced.quota,
        other => panic!("the quota must be enforced, got {other:?}"),
    }
}

/// console 入口把访问控制响应里的 `quota` 段写进 ctx：同一份下发值在两条入口生效一致。
///
/// 两条入口都把访问控制回执里的下发配额段交给判定：进程默认 `active_limit = 2`，下发段 7。
///
/// console 路径经 [`crate::console_redirect_proxy::apply_access_control_policies`] 落地；TCP
/// 路径驱动真实 `handle_client` 认证入口，由控制面替身回执携带 `quota` 段，经生产代码写入
/// 请求上下文后再判定。断言同时覆盖授予与拒绝：进程默认 2 已占满时第三条 TCP 连接仍按 7
/// 放行；补满 7 条后的下一条 TCP 连接按 7 拒绝并上报 `active_limit=7`。
#[tokio::test(start_paused = true)]
async fn console_entry_applies_the_delivered_quota_policy() {
    let (rt, store) = runtime_with_quota(quota_config(10));
    let quota = rt.conn_quota();
    let control = access_control_with_quota(7);
    let config = leaked_proxy_config(Arc::clone(&rt));

    // console 路径：同一份访问控制响应经 console 入口的落地函数进 ctx。
    let console_ctx = ctx_with_db();
    let auth_guard =
        crate::console_redirect_proxy::apply_access_control_policies(&console_ctx, &control);
    assert!(
        auth_guard.is_none(),
        "the delivered response carries no auth_guard segment"
    );
    assert_eq!(
        console_ctx
            .conn_quota_policy()
            .map(|policy| policy.active_limit),
        Some(7),
        "the console entry must stash the delivered quota segment in the request context"
    );
    let console = enforced_quota(quota, &console_ctx);

    // TCP 路径：真实认证入口从控制面回执拿到同一份下发段，生产代码自行落地。
    let serial = process_wide_locks().await;
    let secret = crate::control_plane::AuthSecret::Scram(
        ServerSecret::build(SCRAM_PASSWORD)
            .await
            .expect("build a SCRAM secret"),
    );
    let wake_calls = Arc::new(AtomicU32::new(0));
    let mut delivered = control
        .policies
        .conn_quota
        .clone()
        .expect("the console control response carries the quota segment");
    delivered.enabled = Some(true);
    let auth_backend = leaked_auth_backend(Box::new(CountingControlPlane {
        wake_calls: Arc::clone(&wake_calls),
        access_ok: true,
        wake_fails: true,
        secret,
        project_id: Some(ProjectIdInt::from(&ProjectId::from("db-1"))),
        quota: Some(delivered.clone()),
    }));

    // 先按进程默认上限 2 占满两个槽位；下发段 7 必须让第三条 TCP 连接继续通过配额阶段。
    let mut fillers = Vec::new();
    for _ in 0..2 {
        let filler_ctx = ctx_with_db();
        let (_filler_client, filler_server) = tokio::io::duplex(8192);
        let mut filler = PqStream::new_skip_handshake(Stream::from_raw(filler_server));
        fillers.push(
            crate::proxy::apply_conn_quota(
                config,
                &filler_ctx,
                &mut filler,
                "app_rw",
                AdmissionEntry::Console,
            )
            .await
            .expect("a filler inside the process default must be admitted")
            .expect("a filler inside the process default must hold a lease"),
        );
    }
    assert_eq!(store.active_total("db-1"), 2);

    let tcp_ctx = RequestContext::test();
    let (client, server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(scram_client(client));
    let err = serve(config, auth_backend, &rt, &tcp_ctx, server, &serial)
        .await
        .expect_err("the probe control plane fails the wake call after the quota stage");
    assert_ne!(
        err.to_string(),
        "too many connections (quota)",
        "the delivered active_limit=7 must admit the third connection despite the process default 2"
    );
    assert_eq!(tcp_ctx.budget_scope(), "db-1");
    let tcp = enforced_quota(quota, &tcp_ctx);
    assert_eq!(
        tcp.active_limit, 7,
        "the TCP entry must judge with the delivered active_limit, not the process default"
    );
    assert_eq!(
        tcp.connection_rate, 40,
        "the whole delivered segment must land in the TCP request context"
    );
    assert_eq!(
        console, tcp,
        "both entries must resolve the same delivered policy"
    );
    assert_eq!(
        store.active_total("db-1"),
        3,
        "the third TCP connection must obtain a lease under the delivered limit"
    );
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        store.active_total("db-1"),
        2,
        "the probe connection's lease must be returned when the connection ends"
    );
    client_task.await.unwrap();

    // 用同一份下发段补满 7 个槽位：下一条 TCP 连接必须按 7 拒绝，而不是进程默认 2 或更大的值。
    for _ in 0..5 {
        let filler_ctx = ctx_with_db();
        filler_ctx.set_conn_quota_policy(Some(delivered.clone()));
        let (_filler_client, filler_server) = tokio::io::duplex(8192);
        let mut filler = PqStream::new_skip_handshake(Stream::from_raw(filler_server));
        fillers.push(
            crate::proxy::apply_conn_quota(
                config,
                &filler_ctx,
                &mut filler,
                "app_rw",
                AdmissionEntry::Console,
            )
            .await
            .expect("a filler below the delivered limit must be admitted")
            .expect("a filler below the delivered limit must hold a lease"),
        );
    }
    assert_eq!(store.active_total("db-1"), 7);
    let wake_calls_before_rejection = wake_calls.load(Ordering::SeqCst);
    let rejected_ctx = RequestContext::test();
    let (client, server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(scram_client(client));
    let err = serve(config, auth_backend, &rt, &rejected_ctx, server, &serial)
        .await
        .expect_err("a full delivered quota must reject the next TCP connection");
    client_task.await.unwrap();
    assert_eq!(
        err.to_string(),
        "too many connections (quota)",
        "the rejection boundary must be the delivered active_limit=7"
    );
    assert_eq!(
        wake_calls.load(Ordering::SeqCst),
        wake_calls_before_rejection,
        "a quota-rejected TCP connection must not reach wake_compute"
    );
    let request_id = format!("request_id={}", rejected_ctx.session_id());
    let events = crate::logging::admission_events_for_test();
    let event = events
        .iter()
        .find(|line| line.contains(&request_id) && line.contains("admission_stage=conn_quota"))
        .unwrap_or_else(|| panic!("the TCP quota rejection must emit an event: {events:?}"));
    assert!(
        event.contains("entry=tcp"),
        "the rejection must carry the TCP entry: {event}"
    );
    assert!(
        event.contains("conn_quota_reason=queue_exhausted"),
        "the rejection must report the exhausted queue: {event}"
    );
    assert!(
        event.contains("active_limit=7"),
        "the delivered policy must decide the rejection limit: {event}"
    );
    drop(fillers);
}

/// console 入口的配额拒绝事件带真实入口：`entry=console`，不是写死的 `tcp`。
///
/// 共用判定把入口维沿调用链带下来；写死 `Tcp` 时 console 侧的拒绝会被算到 TCP 入口，按入口
/// 分组的看板与告警随之失真。事件同时带 `conn_quota_reason=barrier`，且没有读数时 `active` 落 `-`。
#[tokio::test(start_paused = true)]
async fn console_quota_rejection_records_the_console_entry() {
    let (rt, store) = runtime_with_quota(quota_config(10));
    store.set_unavailable(true);
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

    let ctx = ctx_with_db();
    let err = crate::proxy::apply_conn_quota(
        config,
        &ctx,
        &mut stream,
        "confirmed_role",
        AdmissionEntry::Console,
    )
    .await
    .expect_err("an unavailable quota store must fail closed");
    assert_eq!(err.to_string(), "connection quota unavailable");

    let request_id = format!("request_id={}", ctx.session_id());
    let events = crate::logging::admission_events_for_test();
    let event = events
        .iter()
        .find(|line| line.contains(&request_id) && line.contains("admission_stage=conn_quota"))
        .unwrap_or_else(|| panic!("the quota rejection must emit a structured event: {events:?}"));
    assert!(
        event.contains("entry=console"),
        "the rejection must carry the console entry: {event}"
    );
    assert!(
        event.contains("conn_quota_reason=barrier"),
        "the rejection must carry the internal reason: {event}"
    );
    assert!(
        event.contains("active=-"),
        "a barrier rejection has no watermark: {event}"
    );
}

/// 认证成功路径的生产归还点：进程级未认证额度在认证结束、建库连接之前释放。
///
/// 探针控制面在 `wake_compute` 被调用时记录当时的进程级水位：认证前的预取看到 1（未认证），
/// 认证后的建连尝试必须看到 0。删掉 `handle_client` 认证后的 `drop(unauth_global)`，第二个
/// 观测值会变成 1，本用例失败。
#[tokio::test(start_paused = true)]
async fn authenticated_sessions_release_the_process_wide_quota_before_connecting() {
    use std::sync::atomic::AtomicU32;

    let serial = process_wide_locks().await;
    let rt = runtime_with(50);
    let secret = crate::control_plane::AuthSecret::Scram(
        ServerSecret::build(SCRAM_PASSWORD)
            .await
            .expect("build a SCRAM secret"),
    );
    let wake_calls = Arc::new(AtomicU32::new(0));
    let observed_in_use = Arc::new(AtomicU32::new(u32::MAX));

    struct ReleaseProbeControlPlane {
        secret: crate::control_plane::AuthSecret,
        runtime: Arc<AdmissionRuntime>,
        wake_calls: Arc<AtomicU32>,
        observed_in_use: Arc<AtomicU32>,
    }

    impl TestControlPlaneClient for ReleaseProbeControlPlane {
        fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
            self.wake_calls.fetch_add(1, Ordering::SeqCst);
            self.observed_in_use
                .store(self.runtime.unauth_global_in_use_for_test(), Ordering::SeqCst);
            // 认证结束后停在这里：建连必然失败，但观测点已经在生产归还点之后。
            Err(WakeComputeError::BadComputeAddress("probe".into()))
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

        fn get_role_access_control(&self) -> Result<RoleAccessControl, GetAuthInfoError> {
            Ok(RoleAccessControl {
                secret: Some(self.secret.clone()),
            })
        }

        fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
            Box::new(Self {
                secret: self.secret.clone(),
                runtime: Arc::clone(&self.runtime),
                wake_calls: Arc::clone(&self.wake_calls),
                observed_in_use: Arc::clone(&self.observed_in_use),
            })
        }
    }

    let auth_backend = leaked_auth_backend(Box::new(ReleaseProbeControlPlane {
        secret,
        runtime: Arc::clone(&rt),
        wake_calls: Arc::clone(&wake_calls),
        observed_in_use: Arc::clone(&observed_in_use),
    }));
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (client, server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(scram_client(client));
    let ctx = RequestContext::test();

    serve(config, auth_backend, &rt, &ctx, server, &serial)
        .await
        .expect_err("the probe control plane fails every wake call");
    client_task.await.unwrap();

    assert!(
        wake_calls.load(Ordering::SeqCst) >= 1,
        "the connect path must attempt a wake after authentication"
    );
    assert_eq!(
        observed_in_use.load(Ordering::SeqCst),
        0,
        "the process-wide unauthenticated slot must be released before the compute connection"
    );
    assert_eq!(
        rt.unauth_global_in_use_for_test(),
        0,
        "no process-wide slot may leak after the connection ends"
    );
}

/// 入口级旁路：已有未加载库且存储不可用时，`apply_conn_quota` 与后续刷新都不产生存储调用。
#[tokio::test(start_paused = true)]
async fn bypass_entry_skips_unregistered_db_and_unavailable_store() {
    let admission = crate::admission::AdmissionConfig::from(&crate::config::PublicAccessConfig {
        conn_quota: quota_config(10),
        ..crate::config::PublicAccessConfig::default()
    });
    let mut rt = Arc::new(AdmissionRuntime::new(admission, None));
    let store = Arc::new(MemoryQuotaStore::default());
    store.set_unavailable(true);
    Arc::get_mut(&mut rt)
        .expect("fresh runtime is uniquely owned")
        .with_conn_quota_store_for_test(store.clone());
    let quota = rt.conn_quota();
    let config = leaked_proxy_config(Arc::clone(&rt));
    let ctx = ctx_with_db();
    let quota_segment = access_control_with_quota(200)
        .policies
        .conn_quota
        .clone()
        .expect("the helper response carries a quota segment");
    ctx.set_conn_quota_policy(Some(quota_segment));

    // 旁路开启前的入口请求在不可用存储上探活并登记一个未加载库。
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    let baseline =
        crate::proxy::apply_conn_quota(config, &ctx, &mut stream, "app_rw", AdmissionEntry::Tcp)
            .await
            .expect(
                "a disabled quota must allow the connection even when the store is unavailable",
            );
    assert!(baseline.is_none());
    let epoch_calls = store.epoch_calls();
    let key_calls = store.get_key_calls();
    let replica_calls = store.replicas_calls();
    assert!(
        epoch_calls >= 1,
        "the baseline prepare must probe the unavailable store"
    );

    quota.apply_runtime_snapshot(Some(r#"{"conn_quota_short_circuit": true}"#));
    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    let bypassed =
        crate::proxy::apply_conn_quota(config, &ctx, &mut stream, "app_rw", AdmissionEntry::Tcp)
            .await
            .expect("a bypassed connection must return without touching the store");
    assert!(bypassed.is_none());
    quota.refresh().await;
    quota.refresh().await;
    assert_eq!(
        store.epoch_calls(),
        epoch_calls,
        "bypass entry/refresh must not read epoch"
    );
    assert_eq!(
        store.get_key_calls(),
        key_calls,
        "bypass entry/refresh must not read enablement keys"
    );
    assert_eq!(
        store.replicas_calls(),
        replica_calls,
        "bypass entry/refresh must not read the replica list"
    );
    assert_eq!(store.acquire_calls(), 0);
    assert_eq!(store.wake_calls(), 0);
}
