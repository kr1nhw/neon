//! 入口级连接配额判定用的库实例：只从认证回执来，不由用例预置。
//!
//! `ConnQuota::resolve`（`admission/conn_quota/controller.rs`）的第一道判断是
//! [`RequestContext::budget_scope_known`]：库实例未知时直接 `Disabled`——不判定、不占租约。
//! 入口级用例若预置 `project_id`，「判定点上移 / 认证成功后不再写租户」这类回归会让配额静默
//! 退回 `Disabled`，用例却仍然全绿。本文件的用例让请求上下文只带连接信息，租户随访问控制回执
//! 落地，判定因此只有真的进入 `Enforced` 才会调用占用脚本。
//!
//! console-redirect 入口的判定落在客户端收到 `AuthenticationOk` 之后（控制台重定向协议：先给
//! URL 与认证成功帧、再等控制台回执，见 `auth/backend/console_redirect.rs`），所以该入口的配额
//! 拒绝一定晚于认证成功帧；拒绝本身是显式错误帧，不是无声断开。

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use postgres_protocol::message::frontend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::conn_quota_entry_test::{
    CountingControlPlane, SCRAM_PASSWORD, access_control_with_quota, leaked_auth_backend,
    leaked_proxy_config, process_wide_locks, quota_config, runtime_with_quota, scram_client, serve,
};
use super::unauth_global_test::{
    console_database_info, console_proxy_config, leaked_console_backend,
};
use crate::admission::AdmissionEntry;
use crate::admission::conn_quota::QuotaDecision;
use crate::context::RequestContext;
use crate::intern::ProjectIdInt;
use crate::scram::ServerSecret;
use crate::stream::{PqStream, Stream};
use crate::types::ProjectId;

/// 回执里的库实例（租户）：与其它用例的库实例分开，指标与事件不互相串味。
const TENANT: &str = "db-receipt";

/// 连接配额「排队已满」拒绝的计数序列（`admission_conn_quota_rejected_total` 的该原因维）。
const EXHAUSTED_REJECTIONS: &str =
    "admission_conn_quota_rejected_total{reason=\"queue_exhausted\"}";

/// 把一份带租户的访问控制回执落到请求上下文。
///
/// 落地走生产函数 [`crate::console_redirect_proxy::apply_access_control_policies`]：断言因此落在
/// 「回执 → 上下文 → 判定」这条生产链路上，而不是用例自己写 `project_id`。
fn apply_receipt(ctx: &RequestContext, active_limit: u32) {
    let mut control = access_control_with_quota(active_limit);
    let project: ProjectId = TENANT.into();
    control.project_id = Some(ProjectIdInt::from(&project));
    crate::console_redirect_proxy::apply_access_control_policies(ctx, &control);
}

/// 读回 Prometheus 文本里某条序列的累计值（缺行按 0 计）。
fn metric_value(prefix: &str) -> f64 {
    crate::metrics::snapshot_text()
        .lines()
        .filter(|line| line.starts_with(prefix) && !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|value| value.parse::<f64>().ok())
        .sum()
}

/// 从客户端一侧读一次：读到报文 / 对端关闭 / 超时（无新字节）三态区分。
#[derive(Debug)]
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

/// console 入口的配额判定用回执里的库实例：用例不预置租户，回执落地后判定进入 `Enforced`。
///
/// 回归拦截面：把租户的写入点从回执消费处去掉，`resolve` 退回 `Disabled`，占用脚本一次都不会
/// 被调用（`acquire_calls() == 0`），本用例失败。
#[tokio::test(start_paused = true)]
async fn console_entry_judges_the_quota_with_the_receipt_tenant() {
    let (rt, store) = runtime_with_quota(quota_config(10));
    let config = leaked_proxy_config(Arc::clone(&rt));
    let ctx = RequestContext::test();
    assert!(
        !ctx.budget_scope_known(),
        "the fixture must not preset the database instance"
    );

    apply_receipt(&ctx, 7);
    assert_eq!(
        ctx.budget_scope(),
        TENANT,
        "the tenant must come from the delivered access-control receipt"
    );
    assert!(
        matches!(rt.conn_quota().resolve(&ctx), QuotaDecision::Enforced(_)),
        "a receipt tenant must put the quota into effect"
    );

    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    let lease = crate::proxy::apply_conn_quota(
        config,
        &ctx,
        &mut stream,
        "confirmed_role",
        AdmissionEntry::Console,
    )
    .await
    .expect("an enforced quota inside the limit must grant")
    .expect("an enforced quota must return a lease");
    assert_eq!(
        store.acquire_calls(),
        1,
        "an enforced quota must reach the lease script exactly once"
    );
    assert_eq!(
        store.active_total(TENANT),
        1,
        "the granted lease must hold the shared slot"
    );
    lease.release();
}

/// tcp 入口的同一判定：租户由访问控制回执在认证阶段写入，配额在认证成功之后才判定。
///
/// 假控制面拿不到 `ctx` 参数，替身在这里替真控制面客户端（`get_endpoint_access_control`）补上
/// 「把回执里的租户写进请求上下文」那一步；用例的 ctx 本身仍只带连接信息。回归拦截面与
/// console 用例相同：没有回执租户，`resolve` 退回 `Disabled`，占用脚本不会被调用。
#[tokio::test(start_paused = true)]
async fn tcp_entry_judges_the_quota_with_the_receipt_tenant() {
    let serial = process_wide_locks().await;
    let (rt, store) = runtime_with_quota(quota_config(10));
    let ctx = RequestContext::test();
    assert!(
        !ctx.budget_scope_known(),
        "the fixture must not preset the database instance"
    );
    let wake_calls = Arc::new(AtomicU32::new(0));
    let secret = crate::control_plane::AuthSecret::Scram(
        ServerSecret::build(SCRAM_PASSWORD)
            .await
            .expect("build a SCRAM secret"),
    );
    let project: ProjectId = TENANT.into();
    let auth_backend = leaked_auth_backend(Box::new(CountingControlPlane {
        wake_calls: Arc::clone(&wake_calls),
        access_ok: true,
        // 唤醒失败让连接停在配额之后：判定点已经过了，断言只关心配额阶段。
        wake_fails: true,
        secret,
        project_id: Some(ProjectIdInt::from(&project)),
        quota: None,
    }));
    let config = leaked_proxy_config(Arc::clone(&rt));
    let (client, server) = tokio::io::duplex(8192);
    let client_task = tokio::spawn(scram_client(client));

    let err = serve(config, auth_backend, &rt, &ctx, server, &serial)
        .await
        .expect_err("the probe control plane fails the wake call");
    client_task.await.unwrap();

    assert_ne!(
        err.to_string(),
        "too many connections (quota)",
        "the connection must pass the quota stage instead of being rejected by it"
    );
    assert_eq!(
        ctx.budget_scope(),
        TENANT,
        "the tenant must come from the delivered access-control receipt"
    );
    assert!(
        matches!(rt.conn_quota().resolve(&ctx), QuotaDecision::Enforced(_)),
        "a receipt tenant must put the quota into effect after authentication"
    );
    assert_eq!(
        store.acquire_calls(),
        1,
        "the tcp entry must reach the lease script exactly once"
    );
    assert!(
        wake_calls.load(Ordering::SeqCst) >= 1,
        "the wake call happens after the quota stage"
    );
}

/// 控制面回执缺库实例时配额按未启用处理：`Disabled`、无拒绝事件、不进占用脚本。
///
/// 这是入口级的契约：配额段本身照常下发（上限 7），但库实例未知，判定必须整段让开，不能拿
/// 客户端 StartupMessage 里的库名或上一次请求的租户顶上。
#[tokio::test(start_paused = true)]
async fn a_receipt_without_a_tenant_keeps_the_quota_disabled() {
    let (rt, store) = runtime_with_quota(quota_config(10));
    let config = leaked_proxy_config(Arc::clone(&rt));
    let ctx = RequestContext::test();
    // 回执只带配额段、不带租户。
    let control = access_control_with_quota(7);
    crate::console_redirect_proxy::apply_access_control_policies(&ctx, &control);
    assert!(
        !ctx.budget_scope_known(),
        "a receipt without a tenant leaves the database instance unknown"
    );
    assert!(
        matches!(rt.conn_quota().resolve(&ctx), QuotaDecision::Disabled),
        "the quota must stay disabled while the database instance is unknown"
    );

    let (_client, server) = tokio::io::duplex(8192);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    let lease = crate::proxy::apply_conn_quota(
        config,
        &ctx,
        &mut stream,
        "confirmed_role",
        AdmissionEntry::Console,
    )
    .await
    .expect("a disabled quota must not reject the connection");
    assert!(lease.is_none(), "a disabled quota must not hold a lease");
    assert_eq!(
        store.acquire_calls(),
        0,
        "a disabled quota must not reach the lease script"
    );
    let request_id = format!("request_id={}", ctx.session_id());
    assert!(
        !crate::logging::admission_events_for_test()
            .iter()
            .any(|line| line.contains(&request_id)),
        "a disabled quota must not emit a rejection event"
    );
}

/// 从客户端字节流按 PostgreSQL 后端报文格式切帧：返回 `(类型字节, 负载)`。
fn backend_frames(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while bytes.len() >= 5 {
        let tag = bytes[0];
        let len = u32::from_be_bytes(bytes[1..5].try_into().expect("length prefix")) as usize;
        assert!(
            len >= 4,
            "a backend frame length must include its own 4 bytes"
        );
        if bytes.len() < 1 + len {
            break;
        }
        frames.push((tag, bytes[5..=len].to_vec()));
        bytes = &bytes[1 + len..];
    }
    assert!(
        bytes.is_empty(),
        "the server stream must end on a frame boundary, trailing={bytes:?}"
    );
    frames
}

/// 读问候阶段直到出现控制台重定向 session id，同时保留服务端已发出的全部字节。
async fn read_console_greeting(client: &mut tokio::io::DuplexStream) -> (String, Vec<u8>) {
    const MARKER: &[u8] = b"http://console.test/psql/";
    let mut seen = Vec::new();
    loop {
        match read_once(client, Duration::from_secs(5)).await {
            WireRead::Bytes(bytes) => {
                seen.extend_from_slice(&bytes);
                if let Some(offset) = seen
                    .windows(MARKER.len())
                    .position(|window| window == MARKER)
                {
                    let start = offset + MARKER.len();
                    let end = start + 16;
                    if seen.len() >= end {
                        let session_id = String::from_utf8(seen[start..end].to_vec())
                            .expect("the psql session id must be ascii");
                        return (session_id, seen);
                    }
                }
            }
            WireRead::Closed => {
                panic!("the console entry closed before sending the authentication greeting")
            }
            WireRead::Timeout => {
                panic!("the console entry must send the authentication greeting")
            }
        }
    }
}

/// console 入口配额打满：驱动真实 `handle_client`，客户端观察到「生产认证发的
/// `AuthenticationOk` → 配额拒绝的 `ErrorResponse`」且连接随后结束。
///
/// 该入口的 `AuthenticationOk` 属于控制台重定向协议（先给客户端 URL、再等控制台回执），配额
/// 判定在回执解析之后，因此拒绝一定晚于认证成功帧；拒绝本身必须是显式错误帧而不是无声断开。
/// 连接配额拒绝计数随这条拒绝增加，结构化事件带 `entry=console`。
#[tokio::test]
async fn console_quota_exhaustion_reports_an_error_frame_after_authentication_ok() {
    let (rt, store) = runtime_with_quota(quota_config(10));
    let config = console_proxy_config(Arc::clone(&rt), Duration::from_secs(10));
    let backend = leaked_console_backend();

    // 进程默认上限 2、不排队（`max_queued = 0`）：两条会话先占满库 `db-console`（控制台回执
    // 里的租户），随后真实 console 会话撞满。
    let mut filler_leases = Vec::new();
    for _ in 0..2 {
        let filler_ctx = RequestContext::test();
        let project: ProjectId = "db-console".into();
        filler_ctx.set_project_id(ProjectIdInt::from(&project));
        let (_filler_client, filler_server) = tokio::io::duplex(8192);
        let mut filler = PqStream::new_skip_handshake(Stream::from_raw(filler_server));
        filler_leases.push(
            crate::proxy::apply_conn_quota(
                config,
                &filler_ctx,
                &mut filler,
                "confirmed_role",
                AdmissionEntry::Console,
            )
            .await
            .expect("a session inside the limit must be admitted")
            .expect("a session inside the limit must hold a lease"),
        );
    }
    assert_eq!(store.active_total("db-console"), 2);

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

    let (session_id, mut all_bytes) = read_console_greeting(&mut client).await;
    let rejected_before = metric_value(EXHAUSTED_REJECTIONS);
    crate::control_plane::mgmt::notify(&session_id, console_database_info(9))
        .expect("the console reply must reach the waiter registered by the entry");

    // 拒绝后连接必须按约定结束：读到对端关闭为止，期间收到的帧全部留在 all_bytes。
    loop {
        match read_once(&mut client, Duration::from_secs(2)).await {
            WireRead::Bytes(bytes) => all_bytes.extend_from_slice(&bytes),
            WireRead::Closed => break,
            WireRead::Timeout => {
                panic!("the console entry must end the connection after the quota rejection")
            }
        }
    }
    let result = tokio::time::timeout(Duration::from_secs(10), handler)
        .await
        .expect("the console entry must finish after the quota rejection")
        .expect("the console entry task must not panic");
    let err = match result {
        Ok(_) => panic!("a full quota must reject the real console handle_client"),
        Err(err) => err,
    };
    assert_eq!(
        err.to_string(),
        "too many connections (quota)",
        "the client-visible message must be stable English"
    );
    assert_eq!(
        store.active_total("db-console"),
        2,
        "a rejected console session must not add a lease"
    );

    let frames = backend_frames(&all_bytes);
    let auth_ok_at = frames
        .iter()
        .position(|(tag, payload)| *tag == b'R' && payload == &[0, 0, 0, 0])
        .unwrap_or_else(|| {
            panic!("production authentication must emit AuthenticationOk: {frames:?}")
        });
    let error_at = frames
        .iter()
        .position(|(tag, _)| *tag == b'E')
        .unwrap_or_else(|| panic!(
            "the quota rejection must emit an explicit ErrorResponse after AuthenticationOk: {frames:?}"
        ));
    assert!(
        auth_ok_at < error_at,
        "AuthenticationOk must precede the quota ErrorResponse: {frames:?}"
    );
    assert!(
        frames[auth_ok_at + 1..error_at]
            .iter()
            .all(|(tag, _)| *tag != b'R'),
        "no second authentication message may appear before the rejection: {frames:?}"
    );

    // 计数是进程级、只带 reason 维：并发用例可能同时累加同一序列，因此只断言它确实增加；
    // 入口维由下面按 request_id 取出的那条事件承担。
    assert!(
        metric_value(EXHAUSTED_REJECTIONS) > rejected_before,
        "the quota rejection must increment the connection-quota counter"
    );
    let request_id = format!("request_id={entry_session_id}");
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
        event.contains("conn_quota_reason=queue_exhausted"),
        "the rejection must carry the internal reason: {event}"
    );
    drop(filler_leases);
}

/// 两条入口的租户写入点必须在回执消费处。
///
/// 假控制面无法为 tcp 入口复现真控制面客户端里的那一步写入（`TestControlPlaneClient` 的
/// 访问控制接口不带请求上下文），因此这条链路用生产文本锁住：回执里的租户写在
/// `get_endpoint_access_control` 与 console 入口的落地函数里，控制台回执里的租户写在
/// `AuthenticationOk` 之后。
#[test]
fn both_entries_take_the_tenant_from_the_authentication_receipt() {
    let client = include_str!("../../control_plane/client/cplane_proxy_v1.rs");
    let endpoint_control = client
        .split("async fn get_endpoint_access_control(")
        .nth(1)
        .expect("the control-plane client must expose get_endpoint_access_control");
    assert!(
        endpoint_control.contains("ctx.set_project_id(project_id)"),
        "the tcp entry must write the tenant delivered with the access-control receipt"
    );

    let console_backend = include_str!("../../auth/backend/console_redirect.rs");
    let ok_at = console_backend
        .find("BeMessage::AuthenticationOk")
        .expect("the console backend must send AuthenticationOk");
    let tenant_at = console_backend
        .find("ctx.set_project(db_info.aux.clone())")
        .expect("the console backend must write the tenant parsed from the console reply");
    assert!(
        tenant_at > ok_at,
        "the console tenant is parsed from the console reply, i.e. after AuthenticationOk"
    );

    let console_entry = include_str!("../../console_redirect_proxy.rs");
    assert!(
        console_entry.contains("ctx.set_project_id(project_id)"),
        "the console entry must apply the tenant delivered with the access-control receipt"
    );
}
