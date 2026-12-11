//! 握手预算在握手中的覆盖：加密协商被拒后的 Startup 读取（GSSEncRequest，以及未配 TLS 端点上的
//! SSLRequest），以及外层握手总超时的记账。
//!
//! 两条拒绝分支与首次 Startup 读取共用同一阶段的剩余预算与报文上限：超长按 `StartupTooLarge`
//! 计入握手预算拒绝，客户端停住时按 `startup_timeout` 断开，而不是等到 `handshake_timeout`。
//! 外层握手总超时先于各阶段预算到点时，同样按握手预算拒绝记账。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::admission::runtime::AdmissionRuntime;
use crate::context::RequestContext;
use crate::pglb::ClientRequestError;
use crate::pglb::admit_and_handshake;
use crate::pglb::handshake::{HandshakeData, HandshakeError, handshake};
use crate::proxy::handshake_guard::{HandshakeBudget, HandshakeBudgetError, HandshakeStage};

/// <https://www.postgresql.org/docs/current/protocol-message-formats.html>
const SSL_REQUEST_CODE: u32 = 80877103;
const GSSENC_REQUEST_CODE: u32 = 80877104;
/// 外层握手总超时（`handshake_timeout` 的默认值），只用来给用例兜底。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// 8 字节的加密协商请求：报文长度 + 协商码。
fn negotiation_request(code: u32) -> [u8; 8] {
    let mut request = [0u8; 8];
    request[0..4].copy_from_slice(&8u32.to_be_bytes());
    request[4..8].copy_from_slice(&code.to_be_bytes());
    request
}

/// 协议 3.0 的 StartupMessage，正文用填充撑到超过 64 字节。
fn oversized_startup() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&196_608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0app_rw\0database\0db-42\0");
    payload.extend(std::iter::repeat_n(b'x', 512));
    payload.push(0);
    let len = u32::try_from(payload.len()).expect("startup fits u32");
    payload[0..4].copy_from_slice(&len.to_be_bytes());
    payload
}

/// 发协商请求并读回服务端的拒绝应答 `N`。
async fn send_rejected_negotiation(client: &mut DuplexStream, code: u32) {
    client
        .write_all(&negotiation_request(code))
        .await
        .expect("write the negotiation request");
    let mut answer = [0u8; 1];
    client.read_exact(&mut answer).await.expect("read the answer");
    assert_eq!(answer[0], b'N', "encryption negotiation must be rejected");
}

/// 被拒后的报文超过 `max_startup_bytes`：按 `StartupTooLarge` 计入握手预算拒绝。
async fn assert_oversized_startup_is_over_budget(code: u32) {
    let (mut client, server) = tokio::io::duplex(8192);
    let mut budget = HandshakeBudget::default();
    budget.max_startup_bytes = 64;
    let proxy = tokio::spawn(async move {
        handshake(&RequestContext::test(), server, None, false, &budget).await
    });

    send_rejected_negotiation(&mut client, code).await;
    client
        .write_all(&oversized_startup())
        .await
        .expect("write the oversized startup");

    let outcome = proxy
        .await
        .expect("join");
    let err = match outcome {
        Err(err) => err,
        Ok(_) => panic!("an oversized startup must be rejected"),
    };
    let HandshakeError::Budget(budget_err) = err else {
        panic!("an oversized startup must be rejected as handshake_budget: {err:?}");
    };
    assert!(
        matches!(
            budget_err,
            HandshakeBudgetError::StartupTooLarge { limit: 64, .. }
        ),
        "the limit must come from max_startup_bytes: {budget_err:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn gssenc_rejection_bounds_the_next_startup_read() {
    assert_oversized_startup_is_over_budget(GSSENC_REQUEST_CODE).await;
}

#[tokio::test(start_paused = true)]
async fn ssl_rejection_on_a_tls_less_endpoint_bounds_the_next_startup_read() {
    assert_oversized_startup_is_over_budget(SSL_REQUEST_CODE).await;
}

/// 被拒后客户端不再发数据：读取在 `startup_timeout` 处断开，未认证停留不会被拉长到
/// `handshake_timeout`。
#[tokio::test(start_paused = true)]
async fn rejected_negotiation_then_silence_times_out_at_the_startup_budget() {
    let startup_timeout = Duration::from_secs(2);
    let mut budget = HandshakeBudget::default();
    budget.startup_timeout = startup_timeout;

    for code in [GSSENC_REQUEST_CODE, SSL_REQUEST_CODE] {
        let (mut client, server) = tokio::io::duplex(8192);
        let started = tokio::time::Instant::now();
        let proxy = tokio::spawn(async move {
            handshake(&RequestContext::test(), server, None, false, &budget).await
        });

        send_rejected_negotiation(&mut client, code).await;

        let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, proxy)
            .await
            .expect("the read must end at the startup budget")
            .expect("join");
        let err = match outcome {
            Err(err) => err,
            Ok(_) => panic!("a silent client must be rejected"),
        };
        assert!(
            matches!(
                err,
                HandshakeError::Budget(HandshakeBudgetError::Timeout {
                    stage: HandshakeStage::Startup
                })
            ),
            "the read after a rejected negotiation must time out as the startup stage: {err:?}"
        );
        assert_eq!(
            started.elapsed(),
            startup_timeout,
            "the unauthenticated dwell must be bounded by startup_timeout"
        );
    }
}

/// `stage="startup"` 的握手阶段耗时观测累计值（进程级 Prometheus 文本快照）。
fn startup_stage_observed_total() -> f64 {
    crate::metrics::snapshot_text()
        .lines()
        .filter(|line| line.starts_with("proxy_handshake_duration_seconds"))
        .filter(|line| line.contains("stage=\"startup\""))
        .filter_map(|line| line.rsplit_once(' '))
        .filter_map(|(_, value)| value.trim().parse::<f64>().ok())
        .sum()
}

/// 外层握手总超时先于各阶段预算到点（`handshake_timeout` 小于 `startup_timeout`）：同样按握手
/// 预算拒绝记账，并落在超时时刻所在阶段（Startup）的耗时观测里。
///
/// 删掉 `admit_and_handshake` 超时分支里的 `record_handshake_timeout`，下面两条计数断言失败。
#[tokio::test(start_paused = true)]
async fn handshake_total_timeout_is_recorded_as_handshake_budget() {
    let handshake_timeout = Duration::from_secs(1);
    let rt = Arc::new(AdmissionRuntime::new(
        super::admission_config(50, 10 * 1024),
        None,
    ));
    let rejections_before = rt.rejections_recorded_for_test();
    let budget_rejections_before = rt.handshake_budget_rejections_for_test();
    let stage_before = startup_stage_observed_total();

    // 客户端一个字节都不发：`startup_timeout`（5s）还没到，外层 1s 的握手总超时先到。
    let (_client, server) = tokio::io::duplex(8192);
    let admission = Arc::clone(&rt);
    let started = tokio::time::Instant::now();
    let outcome = tokio::spawn(async move {
        admit_and_handshake(
            &admission,
            crate::admission::AdmissionEntry::Tcp,
            &RequestContext::test(),
            server,
            None,
            false,
            handshake_timeout,
        )
        .await
    })
    .await
    .expect("join");

    assert_eq!(
        started.elapsed(),
        handshake_timeout,
        "the handshake must end at handshake_timeout"
    );
    let err = match outcome {
        Err(err) => err,
        Ok(_) => panic!("a silent client must be rejected at the outer handshake timeout"),
    };
    assert!(
        matches!(err, ClientRequestError::HandshakeTimeout(_)),
        "the outer timeout keeps its own error variant: {err:?}"
    );
    assert_eq!(
        rt.handshake_budget_rejections_for_test() - budget_rejections_before,
        1,
        "the outer handshake timeout must be counted as a handshake-budget rejection"
    );
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "the outer handshake timeout must record exactly one rejection"
    );
    assert!(
        startup_stage_observed_total() > stage_before,
        "the outer handshake timeout must add a stage=\"startup\" handshake-duration sample"
    );
}
/// 合法的 StartupMessage 在被拒后照常完成握手：预算只约束超时与超长。
#[tokio::test(start_paused = true)]
async fn rejected_negotiation_is_followed_by_a_normal_startup() {
    let (mut client, server) = tokio::io::duplex(8192);
    let budget = HandshakeBudget::default();
    let proxy = tokio::spawn(async move {
        handshake(&RequestContext::test(), server, None, false, &budget).await
    });

    send_rejected_negotiation(&mut client, GSSENC_REQUEST_CODE).await;
    let mut startup = Vec::new();
    startup.extend_from_slice(&0u32.to_be_bytes());
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0app_rw\0database\0db-42\0\0");
    let len = u32::try_from(startup.len()).expect("startup fits u32");
    startup[0..4].copy_from_slice(&len.to_be_bytes());
    client.write_all(&startup).await.expect("write the startup");

    let result = proxy.await.expect("join").expect("the handshake must succeed");
    assert!(matches!(result, HandshakeData::Startup(_, _)));
}

/// 建连链路：被拒后超长的 Startup 报文按握手预算拒绝记账（拒绝计数与握手预算拒绝计数各 +1）。
#[tokio::test(start_paused = true)]
async fn oversized_startup_after_rejected_negotiation_is_recorded_as_handshake_budget() {
    let rt = Arc::new(AdmissionRuntime::new(super::admission_config(50, 64), None));
    let rejections_before = rt.rejections_recorded_for_test();
    let budget_rejections_before = rt.handshake_budget_rejections_for_test();

    let (mut client, server) = tokio::io::duplex(8192);
    let admission = Arc::clone(&rt);
    let task = tokio::spawn(async move {
        admit_and_handshake(
            &admission,
            crate::admission::AdmissionEntry::Tcp,
            &RequestContext::test(),
            server,
            None,
            false,
            HANDSHAKE_TIMEOUT,
        )
        .await
    });

    send_rejected_negotiation(&mut client, GSSENC_REQUEST_CODE).await;
    client
        .write_all(&oversized_startup())
        .await
        .expect("write the oversized startup");

    let outcome = task
        .await
        .expect("join");
    let err = match outcome {
        Err(err) => err,
        Ok(_) => panic!("the oversized startup must be rejected"),
    };
    assert!(
        matches!(
            err,
            ClientRequestError::Handshake(HandshakeError::Budget(
                HandshakeBudgetError::StartupTooLarge { limit: 64, .. }
            ))
        ),
        "the rejection must keep the handshake-budget variant: {err:?}"
    );
    assert_eq!(
        rt.handshake_budget_rejections_for_test() - budget_rejections_before,
        1,
        "an oversized startup after a rejected negotiation must be counted as a handshake-budget rejection"
    );
    assert_eq!(
        rt.rejections_recorded_for_test() - rejections_before,
        1,
        "the rejection must be recorded exactly once"
    );
}
