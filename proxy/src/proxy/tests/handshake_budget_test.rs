//! 握手预算用例：Startup 预算与 TLS 阶段耗时分开计。
//!
//! 这两个阶段各有自己的超时（`startup_timeout` 与 `tls_timeout`），共享同一份预算会让一次
//! 慢 TLS 握手把随后的 Startup 读取直接判成超时，并记成握手预算拒绝。

use std::time::Duration;

use super::generate_tls_config;

use crate::context::RequestContext;

/// 慢 TLS 不占 Startup 预算：TLS 握手耗时由 `tls_timeout` 单独封顶。
///
/// TLS 耗时超过 `startup_timeout`（但仍在 `tls_timeout` 内）时，随后的 Startup 读取必须
/// 拿到完整预算并成功；把 TLS 阶段算进 Startup 预算会在这里直接判超时（握手预算拒绝）。
#[tokio::test(start_paused = true)]
async fn slow_tls_handshake_does_not_consume_the_startup_budget() -> anyhow::Result<()> {
    use bytes::BytesMut;
    use postgres_client::tls::TlsConnect;
    use postgres_protocol::message::frontend;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client, server) = tokio::io::duplex(8192);
    let (client_config, server_config) = generate_tls_config("ep-test.localhost", "localhost")?;
    let mut budget = crate::proxy::handshake_guard::HandshakeBudget::default();
    budget.startup_timeout = Duration::from_secs(2);
    budget.tls_timeout = Duration::from_secs(10);

    let proxy = tokio::spawn(async move {
        crate::pglb::handshake::handshake(
            &RequestContext::test(),
            server,
            Some(&server_config),
            false,
            &budget,
        )
        .await
    });

    let mut client = client;
    let mut buf = BytesMut::new();
    frontend::ssl_request(&mut buf);
    client.write_all(&buf).await?;
    // 先读到服务端的 'S'（TLS 可协商），再模拟慢 TLS：本端迟迟不发 ClientHello。
    let mut answer = [0u8; 1];
    client.read_exact(&mut answer).await?;
    assert_eq!(answer[0], b'S');

    // 慢 TLS：比 startup_timeout（2s）长、比 tls_timeout（10s）短。
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut tls = client_config
        .make_tls_connect()?
        .connect(client)
        .await
        .expect("client TLS handshake");

    let mut startup = BytesMut::new();
    frontend::startup_message(
        &frontend::StartupMessageParams {
            params: b"user\0app_rw\0database\0db-42\0".as_slice().into(),
        },
        &mut startup,
    )?;
    tls.write_all(&startup).await?;

    let result = proxy.await?;
    assert!(
        result.is_ok(),
        "a TLS handshake longer than the startup budget must not consume it"
    );
    Ok(())
}
