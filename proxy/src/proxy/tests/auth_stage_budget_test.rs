//! Auth 段预算：一次认证的多次报文读取共用一个 `auth_timeout`，阶段耗时只观测一次。
//!
//! SCRAM 一次认证要读两次报文（`sasl/stream.rs` 的首个 SASL 报文与随后的交换）。两次各拿
//! 一份完整 `auth_timeout` 会把认证停留的真实上界翻倍，也把 `stage="auth"` 的耗时样本翻倍：
//! 第二个报文每次留给客户端的时间必须是「Auth 段预算 − 已经花掉的时长」。

use std::time::Duration;

use tokio::io::AsyncWriteExt;

use super::{auth_stage_metric_lock, auth_stage_observed_total, auth_stage_sample_count};

use crate::proxy::handshake_guard::{HandshakeBudget, HandshakeBudgetError, HandshakeStage};
use crate::stream::{PqStream, Stream};

/// 一条密码报文：tag `p` + i32 长度（含长度字段自身 4 字节）+ body。
fn password_message(body_len: usize) -> Vec<u8> {
    let mut payload = vec![b'p'];
    payload.extend_from_slice(
        &u32::try_from(body_len + 4)
            .expect("length fits u32")
            .to_be_bytes(),
    );
    payload.resize(5 + body_len, b'a');
    payload
}

/// Auth 段预算收到 `auth_timeout`，报文上限取 `max_auth_bytes`。
fn auth_budget(auth_timeout: Duration) -> HandshakeBudget {
    HandshakeBudget {
        auth_timeout,
        max_auth_bytes: 1024,
        ..HandshakeBudget::default()
    }
}

/// 两次读取各停 9.9s：总耗时仍被 10s 的 Auth 段预算截断，而不是两次各 10s（约 20s）。
///
/// 把 `read_password_message` 改回「每次读都拿一份完整 `auth_timeout`」，第二次读取会等到
/// 19.8s 才超时，下面的 100ms 与 10s 两条断言都不成立。
#[tokio::test(start_paused = true)]
async fn both_auth_reads_share_one_auth_budget() {
    let (mut client, server) = tokio::io::duplex(1024);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    stream.set_handshake_budget(&auth_budget(Duration::from_secs(10)));

    let auth_started = tokio::time::Instant::now();

    // 第一个报文立刻到达；读完之后客户端停 9.9s 才发第二个报文。
    client
        .write_all(&password_message(8))
        .await
        .expect("write the first password message");
    stream
        .read_password_message()
        .await
        .expect("the first auth read must succeed");
    tokio::time::advance(Duration::from_millis(9_900)).await;

    let started = tokio::time::Instant::now();
    let err = stream
        .read_password_message()
        .await
        .expect_err("the second read must be bounded by what is left of the auth budget");
    assert!(
        matches!(
            err,
            HandshakeBudgetError::Timeout {
                stage: HandshakeStage::Auth
            }
        ),
        "the second read must hit the auth budget: {err:?}"
    );
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(100),
        "the second read may only use the remaining 100ms of the 10s auth budget"
    );
    assert_eq!(
        auth_started.elapsed(),
        Duration::from_secs(10),
        "one authentication stays bounded by a single auth_timeout budget"
    );
}

/// 一次认证只落一个 `stage="auth"` 样本：两次读取共用一个样本，且按累计耗时观测。
///
/// 把时序改回「每次读取在 `run_stage` 里各自观测」，样本数会变成 +2；去掉认证入口的收口调用，
/// 样本数不变（+0）。
#[tokio::test(start_paused = true)]
async fn auth_stage_duration_is_observed_once_per_authentication() {
    let _metric_lock = auth_stage_metric_lock().await;

    let (mut client, server) = tokio::io::duplex(1024);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));
    stream.set_handshake_budget(&auth_budget(Duration::from_secs(30)));
    for _ in 0..2 {
        client
            .write_all(&password_message(8))
            .await
            .expect("write a password message");
    }

    let samples_before = auth_stage_sample_count();
    let total_before = auth_stage_observed_total();

    stream
        .read_password_message()
        .await
        .expect("the first auth read must succeed");
    tokio::time::advance(Duration::from_millis(9_900)).await;
    stream
        .read_password_message()
        .await
        .expect("the second auth read must succeed");

    assert_eq!(
        auth_stage_sample_count(),
        samples_before,
        "auth reads alone must not record a handshake-duration sample"
    );

    stream.finish_auth_stage();
    assert_eq!(
        auth_stage_sample_count() - samples_before,
        1,
        "one authentication must add exactly one stage=auth sample"
    );
    assert!(
        auth_stage_observed_total() - total_before >= 9.9,
        "the recorded sample must carry the accumulated auth duration"
    );

    // 收口是幂等的：重复收口不会为同一次认证多落样本。
    stream.finish_auth_stage();
    assert_eq!(
        auth_stage_sample_count() - samples_before,
        1,
        "finishing an already finished auth stage must not add a sample"
    );
}

/// 没有读过认证报文的认证（例如 JWT）不留 `stage="auth"` 样本。
#[tokio::test(start_paused = true)]
async fn authentication_without_reads_records_no_sample() {
    let _metric_lock = auth_stage_metric_lock().await;

    let (_client, server) = tokio::io::duplex(64);
    let mut stream = PqStream::new_skip_handshake(Stream::from_raw(server));

    let samples_before = auth_stage_sample_count();
    stream.finish_auth_stage();
    assert_eq!(
        auth_stage_sample_count(),
        samples_before,
        "an auth stage that never read a message must not record a duration sample"
    );
}
