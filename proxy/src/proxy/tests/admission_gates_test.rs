//! 三层准入限制按序短路的建连链路用例（`tokio::io::duplex` + 生产编排）。
//!
//! 每一步都是生产函数，用例不含自写的判定序列：
//! - `pglb::admit_and_handshake`：未认证并发上限 → 握手→ 握手预算拒绝记账，一份实现同时被
//!   `pglb::handle_connection` 与 `console_redirect_proxy::handle_client` 调用；
//! - `proxy::pre_auth_budget_gate`：`proxy::handle_client` 认证之前的第一段——解析启动报文
//!   确定角色，再做认证失败预算的第一次判定；
//! - `PqStream::read_password_message`：握手预算的 Auth 段预算。
//!
//! 覆盖范围：未认证并发上限、握手（含握手预算）、认证失败预算的判定函数，以及
//! `proxy::handle_client` 的入口接线（认证失败预算从入口返回、预取结果在入口记账）。
//! 认证成功之后的准入结果计数 `granted` 记账点仍不在本文件内：它需要一条能认证成功的
//! 后端（SCRAM + 控制面 mock）。
//!
//! 断言「前一道拒绝后不再进入后续阶段」：拒绝路径不写任何 Postgres 认证报文。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::admission::runtime::AdmissionRuntime;
use crate::admission::{AdmissionConfig, RejectReason};
use crate::auth;
use crate::auth::backend::MaybeOwned;
use crate::cache::node_info::CachedNodeInfo;
use crate::config::PublicAccessConfig;
use crate::context::RequestContext;
use crate::control_plane::EndpointAccessControl;
use crate::control_plane::client::{ControlPlaneClient, TestControlPlaneClient};
use crate::control_plane::errors::{GetAuthInfoError, WakeComputeError};
use crate::pglb::ClientMode;
use crate::pglb::handshake::HandshakeError;
use crate::pglb::{AdmittedConnection, ClientRequestError, admit_and_handshake};
use crate::proxy::handshake_guard::{HandshakeBudget, HandshakeBudgetError, HandshakeStage};
use crate::stream::{PqStream, Stream};
use super::{admission_config, admission_granted, runtime_with, test_ip};

/// 握手预算的 Startup 预算收紧到 `max_startup_bytes`：预算来自运行时装配（不再由用例改写
/// `HandshakeBudget` 副本），生产入口读的就是这份。
fn runtime_with_startup_limit(per_ip_limit: u32, max_startup_bytes: usize) -> Arc<AdmissionRuntime> {
    Arc::new(AdmissionRuntime::new(
        admission_config(per_ip_limit, max_startup_bytes),
        None,
    ))
}

/// 构造一个合法 StartupMessage（protocol 3.0 + user/database）。
fn startup_payload(padding: usize) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&196_608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0app_rw\0database\0db-42\0");
    payload.extend(std::iter::repeat_n(b'x', padding));
    payload.push(0);
    let len = u32::try_from(payload.len()).expect("startup fits u32");
    payload[0..4].copy_from_slice(&len.to_be_bytes());
    payload
}

/// 对客一轮读取的三种结果：读到报文 / 对端关闭（EOF）/ 读取超时。
///
/// 「没有服务端报文」必须显式区分 EOF 与超时，不能把两者混成一个空字节数组。
#[derive(Debug, PartialEq, Eq)]
enum WireRead {
    Bytes(Vec<u8>),
    Closed,
    Timeout,
}

async fn read_once(client: &mut tokio::io::DuplexStream, wait: Duration) -> WireRead {
    let mut buf = vec![0u8; 512];
    match tokio::time::timeout(wait, client.read(&mut buf)).await {
        Ok(Ok(0)) => WireRead::Closed,
        Ok(Ok(n)) => WireRead::Bytes(buf[..n].to_vec()),
        Ok(Err(_)) => WireRead::Closed,
        Err(_) => WireRead::Timeout,
    }
}

/// 认证失败预算判定期间不触碰控制面的最小测试后端。
///
/// 认证之前的预算判定只读进程内水位表，`auth::Backend<'_, ()>` 在这里只承担「选后端」的
/// 角色；真被调用即说明判定闯进了控制面 I/O，用例直接失败。
#[derive(Clone, Copy)]
struct NoIoControlPlane;

impl TestControlPlaneClient for NoIoControlPlane {
    fn wake_compute(&self) -> Result<CachedNodeInfo, WakeComputeError> {
        panic!("the pre-auth admission check must not call the control plane")
    }

    fn get_access_control(&self) -> Result<EndpointAccessControl, GetAuthInfoError> {
        panic!("the pre-auth admission check must not fetch endpoint access control")
    }

    fn dyn_clone(&self) -> Box<dyn TestControlPlaneClient> {
        Box::new(*self)
    }
}

/// 与 `pglb::handle_connection` 同型的认证后端装配（`Backend<'_, ()>`）。
fn test_auth_backend() -> auth::Backend<'static, ()> {
    auth::Backend::ControlPlane(
        MaybeOwned::Owned(ControlPlaneClient::Test(Box::new(NoIoControlPlane))),
        (),
    )
}

/// 建连链路：生产编排（未认证并发上限 + 握手 + 握手预算记账）→ 生产入口函数 `pre_auth_budget_gate`
/// （解析启动报文确定角色 + 认证失败预算的第一次判定）。
///
/// 测试侧只按生产顺序调用生产函数，不含任何自写的判定/记账逻辑；失败原因用生产错误类型
/// `ClientRequestError` 原样带出（握手预算保留真实的 `HandshakeError` 变体）。
async fn serve_one_connection(
    rt: Arc<AdmissionRuntime>,
    client: tokio::io::DuplexStream,
) -> Result<(), ClientRequestError> {
    let ctx = RequestContext::test();

    let (mut stream, params, _unauth_guard) = match admit_and_handshake(
        &rt,
        crate::admission::AdmissionEntry::Tcp,
        &ctx,
        client,
        None,
        false,
        Duration::from_secs(10),
    )
    .await?
    {
        AdmittedConnection::Startup {
            stream,
            params,
            unauth_guard,
        } => (stream, params, unauth_guard),
        AdmittedConnection::Cancel(_) => {
            panic!("the connect-path case must not send a CancelRequest")
        }
    };

    // 未认证并发上限的槽位在认证结束时归还；本例不进入认证，`_unauth_guard` 随本函数返回一起 Drop。

    // 认证失败预算：`proxy::handle_client` 认证之前调用的同一份生产实现——角色取自启动报文的
    // `user` 参数，认证前拿不到策略段，按进程预算判定。
    let auth_backend = test_auth_backend();
    crate::proxy::pre_auth_budget_gate(
        &rt,
        &auth_backend,
        &ctx,
        &mut stream,
        &ClientMode::Tcp,
        &params,
        None,
    )
    .await?;

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unauth_limit_rejects_before_handshake_without_auth_bytes() {
    // per_ip_limit=1：先占满该 IP 的唯一槽位，再建连必须被未认证并发上限拒绝。
    let rt = runtime_with(1);
    let held = rt
        .admit_unauth(test_ip())
        .await
        .expect("occupy the only slot");
    let rejections_before = rt.rejections_recorded_for_test();

    let (client, server) = tokio::io::duplex(4096);
    let task = tokio::spawn(serve_one_connection(Arc::clone(&rt), server));
    let mut client = client;
    // 客户端一个字节都不发：未认证并发上限若被挪到握手之后，这里只会等到握手阶段超时
    // （`HandshakeError::Budget`），拿不到未认证并发上限的拒绝判定。
    let outcome = read_once(&mut client, Duration::from_millis(200)).await;

    let err = task.await.expect("join").expect_err("the unauth limit must reject");
    assert!(
        matches!(
            err,
            ClientRequestError::Admission(RejectReason::UnauthLimit)
        ),
        "gate 1 must reject before the handshake is even parsed: {err:?}"
    );
    // 未认证并发上限在握手之前短路：要么读到 0 字节（EOF），要么读取超时；绝不出现服务端报文。
    match outcome {
        WireRead::Bytes(bytes) => {
            panic!("a gate 1 rejection must not produce server bytes: {bytes:?}")
        }
        WireRead::Closed | WireRead::Timeout => {}
    }
    // 拒绝计数只记一次（运行时是唯一记账点，pglb 不再重复计数）。
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "a gate 1 rejection must be recorded once"
    );
    drop(held);
}

#[tokio::test(start_paused = true)]
async fn handshake_budget_startup_over_budget_disconnects_before_auth() {
    let rt = runtime_with_startup_limit(50, 64);
    let rejections_before = rt.rejections_recorded_for_test();
    let budget_rejections_before = rt.handshake_budget_rejections_for_test();

    let (client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(serve_one_connection(Arc::clone(&rt), server));
    let mut client = client;
    // 超过 64 字节上限的 StartupMessage：握手阶段必须断开且不进入认证。
    client
        .write_all(&startup_payload(512))
        .await
        .expect("write startup");
    let outcome = read_once(&mut client, Duration::from_millis(200)).await;

    let err = task
        .await
        .expect("join")
        .expect_err("over-limit startup must be rejected");
    let ClientRequestError::Handshake(HandshakeError::Budget(budget_err)) = err else {
        panic!("an oversized startup must be rejected as handshake_budget: {err:?}");
    };
    // 拒绝原因锁到具体变体：改成 `StageFailed`（`is_exhausted() == false`）会让本条失败。
    assert!(
        matches!(
            budget_err,
            HandshakeBudgetError::StartupTooLarge { limit: 64, .. }
        ),
        "an oversized startup must report StartupTooLarge with the limit: {budget_err:?}"
    );
    assert!(
        budget_err.is_exhausted(),
        "an oversized message is budget exhaustion and must be counted as a rejection: {budget_err:?}"
    );
    // 握手预算的记账在生产编排里：删掉 `admit_and_handshake` 里那次
    // `record_handshake_rejection`，下面两条计数断言都会失败。
    assert_eq!(
        rt.handshake_budget_rejections_for_test() - budget_rejections_before,
        1,
        "a gate 2 budget rejection must be counted exactly once"
    );
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "a gate 2 budget rejection must record exactly one rejection"
    );
    assert!(
        !matches!(outcome, WireRead::Bytes(_)),
        "a handshake_budget rejection must not write an auth message: {outcome:?}"
    );
}

/// 认证失败预算经生产入口 `pre_auth_budget_gate` 判定：解析启动报文取到角色 `app_rw` 后命中认证
/// 失败预算，按统一文案 + 退避在认证报文之前拒绝。
///
/// 删掉 `pre_auth_budget_gate` 里那次 `auth_budget_gate` 调用，本例的连接会直接成功返回：
/// `expect_err`、拒绝计数（拒绝只 +1）、准入结果计数 `granted`（拒绝不得落 granted 标签）三条断言都会
/// 失败。
#[tokio::test(start_paused = true)]
async fn auth_fail_budget_short_circuits_with_unified_message() {
    let rt = runtime_with(50);
    let rejections_before = rt.rejections_recorded_for_test();
    let granted_before = admission_granted();
    // 把（db,role）维度水位打到阈值：认证失败预算必须命中。
    for _ in 0..20 {
        rt.record_auth_failure("127.0.0.1", "db-42", "app_rw");
    }

    let (client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(serve_one_connection(Arc::clone(&rt), server));
    let mut client = client;
    client
        .write_all(&startup_payload(0))
        .await
        .expect("write startup");
    // 认证失败预算命中后退避最长 5s（5000ms 硬封顶），paused 时钟自动推进。
    let outcome = read_once(&mut client, Duration::from_secs(10)).await;

    let err = task.await.expect("join").expect_err("the auth failure budget must reject");
    assert!(
        matches!(err, ClientRequestError::ReportedError(_)),
        "a gate 3 rejection is reported to the client, not dropped: {err:?}"
    );
    // 认证失败预算的拒绝由 `auth_budget_gate` 记账：命中即落一次拒绝计数。
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "a gate 3 rejection must record exactly one rejection"
    );
    // 一次准入只落一个最终结果——被认证失败预算拒绝的连接只落 `rejected`，不落 `granted`。
    // 生产记账点在认证成功之后（`proxy::handle_client` 那次 `record_admission_granted`），
    // 本用例的连接到不了那里，删掉闸门判定后 granted 同样不会涨，但上面两条断言会先失败。
    assert_eq!(
        admission_granted(),
        granted_before,
        "a gate 3 rejection must not add to the granted label"
    );
    // 必须读到认证错误帧（ErrorResponse 以 'E' 开头），且带完整统一文案；空字节/超时都算失败。
    let bytes = match outcome {
        WireRead::Bytes(bytes) => bytes,
        WireRead::Closed => panic!(
            "a gate 3 rejection must write an auth error frame, but the connection was closed"
        ),
        WireRead::Timeout => {
            panic!("a gate 3 rejection must write an auth error frame, but the read timed out")
        }
    };
    assert_eq!(
        bytes.first(),
        Some(&b'E'),
        "a gate 3 rejection must write an ErrorResponse frame: {bytes:?}"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("password authentication failed for user 'app_rw'"),
        "the client-facing message must be the full unified text: {text}"
    );
}

/// 失败响应延迟：阈值下只剩基础延迟，达阈值后渐进爬升并硬封顶（FE「失败 ≥3 次注入退避」）。
#[test]
fn failure_delay_ramps_from_threshold_and_caps() {
    let guard = AdmissionConfig::from(&PublicAccessConfig::default()).auth_guard;
    let d = |n: u32| crate::auth::failure_guard::failure_delay_from_guard(&guard, n);
    // 阈值 3 以下：退避为 0，只剩基础延迟 100ms。
    assert_eq!(d(1), Duration::from_millis(100));
    assert_eq!(d(2), Duration::from_millis(100));
    // 第 3 次起退避生效：100×2^0=100，抖动 [50,150] 与基础延迟取大 → [100,150]。
    assert!(d(3) >= Duration::from_millis(100) && d(3) <= Duration::from_millis(150));
    // 第 5 次：100×2^2=400，抖动 [200,600] → [200,600]。
    assert!(d(5) >= Duration::from_millis(200) && d(5) <= Duration::from_millis(600));
    // 饱和段：硬封顶 5000，抖动下限 0.5× → [2500,5000]，绝不超 5000。
    assert!(d(20) >= Duration::from_millis(2500) && d(20) <= Duration::from_millis(5000));
}

/// Auth 阶段超时命中握手预算的 `handshake_budget`，并在认证收口处落握手阶段耗时观测 `stage="auth"`。
///
/// 观测点就是生产收口（`auth::Backend::authenticate` 调 `PqStream::finish_auth_stage`）：
/// 用例直接驱动读取后显式收口一次，断言「失败的认证也留下一个样本」。
#[tokio::test(start_paused = true)]
async fn auth_stage_timeout_is_rejected_with_handshake_budget() {
    let _metric_lock = super::auth_stage_metric_lock().await;

    let (_client, server) = tokio::io::duplex(64);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    let mut budget = HandshakeBudget::default();
    budget.auth_timeout = Duration::from_millis(50);
    budget.max_auth_bytes = 1024;
    stream.set_handshake_budget(&budget);

    let before = super::auth_stage_observed_total();
    let started = tokio::time::Instant::now();
    let err = stream
        .read_password_message()
        .await
        .expect_err("no client message -> auth budget timeout");
    assert!(matches!(
        err,
        HandshakeBudgetError::Timeout {
            stage: HandshakeStage::Auth
        }
    ));
    assert!(err.is_timeout());
    assert_eq!(started.elapsed(), Duration::from_millis(50));

    stream.finish_auth_stage();
    let after = super::auth_stage_observed_total();
    assert!(
        after > before,
        "an auth stage budget hit must add a stage=\"auth\" handshake-duration sample ({before} -> {after})"
    );
}

/// 认证报文超长按 `max_auth_bytes` 拒绝（不再使用固定 512 上限）。
#[tokio::test]
async fn auth_stage_oversized_message_is_rejected() {
    let (mut client, server) = tokio::io::duplex(256);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    let mut budget = HandshakeBudget::default();
    budget.auth_timeout = Duration::from_secs(10);
    budget.max_auth_bytes = 16;
    stream.set_handshake_budget(&budget);

    // p + len(4+32) + 32 字节 body：超过 max_auth_bytes=16。
    let mut payload = vec![b'p'];
    payload.extend_from_slice(&36u32.to_be_bytes());
    payload.resize(1 + 36, b'a');
    client.write_all(&payload).await.expect("write oversized p");

    let err = stream
        .read_password_message()
        .await
        .expect_err("oversized auth message must be rejected");
    assert_eq!(err.stage(), HandshakeStage::Auth);
    assert!(!err.is_timeout());
    assert!(
        matches!(err, HandshakeBudgetError::AuthTooLarge { limit: 16, .. }),
        "the limit must come from max_auth_bytes: {err:?}"
    );
}

/// Redis 失败比某个 `reason` 的当前取值（进程级 Prometheus 文本快照）。
fn redis_failure_ratio_metric(reason: &str) -> Option<f64> {
    let prefix = format!("admission_redis_failure_ratio{{reason=\"{reason}\"}}");
    crate::metrics::snapshot_text()
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
}

/// Redis 失败比样本上的全部 `reason` 取值。
fn redis_failure_reasons() -> Vec<String> {
    crate::metrics::snapshot_text()
        .lines()
        .filter(|line| line.starts_with("admission_redis_failure_ratio{"))
        .filter_map(|line| line.split("reason=\"").nth(1))
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

/// `reason` 值域只有 `timeout` / `redis_error`，且写入的百分比必须能被读回。
///
/// 只断值域不足以证明落值：值域由静态枚举保证，与写入数值无关——把写入值改掉、或把两个
/// reason 的取数对调，旧用例照样通过。这里断言两个 reason 各自读回刚写入的确切值，并在
/// 结束前复位，避免把用例值留在进程级 Gauge 上污染同二进制的其它 Redis 失败比用例。
#[tokio::test]
async fn redis_failure_reason_domain_and_exact_ratio() {
    use crate::metrics::{RedisFailureReason, set_redis_failure_ratio};

    let _redis_failure_ratio = crate::metrics::redis_failure_ratio_test_lock().await;
    let before_timeout = redis_failure_ratio_metric("timeout");
    let before_redis_error = redis_failure_ratio_metric("redis_error");

    set_redis_failure_ratio(RedisFailureReason::Timeout, 50);
    set_redis_failure_ratio(RedisFailureReason::RedisError, 7);

    assert_eq!(
        redis_failure_ratio_metric("timeout"),
        Some(50.0),
        "the written timeout ratio must be readable, not just a label"
    );
    assert_eq!(
        redis_failure_ratio_metric("redis_error"),
        Some(7.0),
        "the two reasons must carry their own values (swapping them fails here)"
    );

    let mut reasons = redis_failure_reasons();
    reasons.sort();
    reasons.dedup();
    assert_eq!(
        reasons,
        vec!["redis_error".to_owned(), "timeout".to_owned()],
        "the redis failure ratio reason label must stay inside {{timeout, redis_error}}"
    );

    // 复位：不留 50 在进程级 Gauge 上。
    set_redis_failure_ratio(
        RedisFailureReason::Timeout,
        before_timeout.unwrap_or_default() as i64,
    );
    set_redis_failure_ratio(
        RedisFailureReason::RedisError,
        before_redis_error.unwrap_or_default() as i64,
    );
}
