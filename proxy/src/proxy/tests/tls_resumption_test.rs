//! TLS 会话复用的独立测试类。
//!
//! 覆盖「TLS 会话复用」在 proxy 侧的落地。
//!
//! rustls 的默认是「256 个 TLS 1.2 session id、完全不发 TLS 1.3 ticket」，
//! 而 TLS 1.3 只有 ticket 一种复用手段，于是默认配置下**每次重连都要完整握手**。
//! `configure_tls` 现在同时打开两种机制：
//!
//! 1. 有状态复用：`session_storage` = `ServerSessionMemoryCache`，
//!    容量 `TLS_SESSION_CACHE_ENTRIES`（每副本 10000，对应 FE 要求）；
//! 2. 无状态复用：`ticketer`，TLS 1.3 的 session ticket。
//!
//! ticket 由进程内随机密钥加密，所以 A 副本签发的 ticket 在 B 副本上无效——
//! 代价只是退化成完整握手，不会连接失败。交叉解密用例把这一行为钉住，
//! 免得以后有人改成"共享密钥"却以为只是优化。
//!
//! 本文件不跑真实 TLS 握手（那属于端到端范畴），只验证配置装配与 ticket 的行为。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::tls::PG_ALPN_PROTOCOL;
use crate::tls::server_config::{
    TLS_SESSION_CACHE_ENTRIES, TlsKeySource, configure_tls, configure_tls_with_key,
    new_session_ticketer,
};

/// 一个临时自签证书目录，析构时清理。
struct TempCerts {
    dir: PathBuf,
    key: PathBuf,
    cert: PathBuf,
}

impl TempCerts {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("neon-proxy-tls-resumption-{pid}-{stamp}"));
        std::fs::create_dir_all(&dir).expect("failed to create temp dir");

        let key_pair = rcgen::KeyPair::generate().expect("failed to generate key pair");
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("failed to build certificate params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        let cert = params
            .self_signed(&key_pair)
            .expect("failed to self-sign certificate");

        let key = dir.join("tls.key");
        let cert_path = dir.join("tls.crt");
        std::fs::write(&key, key_pair.serialize_pem()).expect("failed to write key");
        std::fs::write(&cert_path, cert.pem()).expect("failed to write cert");

        Self {
            dir,
            key,
            cert: cert_path,
        }
    }

    fn tls_config(&self) -> crate::tls::server_config::TlsConfig {
        configure_tls(&self.key, &self.cert, None, false)
            .expect("failed to configure TLS with a valid cert/key pair")
    }

    /// 私钥以内存 PEM 给出（DEW CSMS 路径）也必须能装配 TLS。
    fn tls_config_inline(&self) -> crate::tls::server_config::TlsConfig {
        let pem = std::fs::read_to_string(&self.key).expect("failed to read key");
        configure_tls_with_key(
            &TlsKeySource::Inline(zeroize::Zeroizing::new(pem)),
            &self.cert,
            None,
            false,
        )
        .expect("failed to configure TLS with an in-memory key")
    }
}

impl Drop for TempCerts {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("failed to clean up {}: {e}", self.dir.display());
        }
    }
}

// ------------------------------------------------------------ session ticket

#[test]
fn session_ticket_roundtrips_state() {
    let ticketer = new_session_ticketer().expect("failed to create ticketer");
    assert!(ticketer.enabled(), "session tickets must be produced");
    assert!(
        ticketer.lifetime() > 0,
        "tickets must have a non-zero lifetime"
    );

    // ticket 的内容对 server 是黑盒，但仍必须是可逆的
    let plain = b"session-state".to_vec();
    let ticket = ticketer.encrypt(&plain).expect("failed to encrypt ticket");
    assert_ne!(ticket, plain, "ticket must not be the plaintext state");
    assert_eq!(
        ticketer.decrypt(&ticket),
        Some(plain),
        "the same ticketer must decrypt its own ticket"
    );
}

#[test]
fn session_ticket_keys_are_per_process() {
    // 两个副本各自持有随机密钥：跨副本 ticket 解不开是**预期行为**，
    // 只退化成完整握手。这里防止有人误改成共享密钥。
    let a = new_session_ticketer().expect("failed to create ticketer a");
    let b = new_session_ticketer().expect("failed to create ticketer b");

    let ticket = a.encrypt(b"session-state").expect("failed to encrypt");
    assert_eq!(
        b.decrypt(&ticket),
        None,
        "tickets from another replica must not be honoured"
    );
}

#[test]
fn session_ticket_rejects_tampered_payload() {
    let ticketer = new_session_ticketer().expect("failed to create ticketer");
    let mut ticket = ticketer
        .encrypt(b"session-state")
        .expect("failed to encrypt");

    // 协议上 ticket 是 AEAD 密文；翻一个 bit 就必须被拒，否则等于可以伪造会话
    let last = ticket.len() - 1;
    ticket[last] ^= 0xff;
    assert_eq!(
        ticketer.decrypt(&ticket),
        None,
        "tampered ticket must be rejected"
    );

    assert_eq!(
        ticketer.decrypt(&[]),
        None,
        "empty ticket must be rejected instead of panicking"
    );
}

// ------------------------------------------------------------ configure_tls 装配

#[test]
fn configure_tls_enables_both_resumption_mechanisms() {
    let certs = TempCerts::new();
    let tls = certs.tls_config();

    // 有状态：TLS 1.2 session id 缓存
    // 注：锁定的 rustls 0.23.29 已把 `StoresServerSessions::enabled()` 更名为 `can_cache()`，
    // 基线提交里的本行调用旧方法导致 `cargo test -p proxy` 测试目标编译失败（与本 FE 无关的基线缺陷）。
    assert!(
        tls.pg_config.session_storage.can_cache(),
        "stateful resumption (session id cache) must be enabled"
    );
    // 无状态：TLS 1.3 session ticket
    assert!(
        tls.pg_config.ticketer.enabled(),
        "stateless resumption (session tickets) must be enabled"
    );
    assert!(
        tls.pg_config.ticketer.lifetime() > 0,
        "tickets must have a non-zero lifetime"
    );
}

#[test]
fn configure_tls_shares_one_ticketer_between_protocols() {
    let certs = TempCerts::new();
    let tls = certs.tls_config();

    // http_config / pg_config 只是 ALPN 不同，复用应当共享同一份实现
    assert!(
        Arc::ptr_eq(&tls.http_config.ticketer, &tls.pg_config.ticketer),
        "http and postgres configs must share the same ticketer"
    );
}

#[test]
fn session_cache_capacity_matches_requirement() {
    // 需求要求每副本 10000 条；rustls 默认只有 256 条
    assert_eq!(TLS_SESSION_CACHE_ENTRIES, 10_000);
}

#[test]
fn configure_tls_keeps_alpn_split_and_common_names() {
    let certs = TempCerts::new();
    let tls = certs.tls_config();

    // 复用配置不能破坏 ALPN 分流：pg 只走 postgresql，http 走 h2/http1.1
    assert_eq!(
        tls.pg_config.alpn_protocols,
        vec![PG_ALPN_PROTOCOL.to_vec()]
    );
    assert_eq!(
        tls.http_config.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    // 证书主题里的 CN 要能被解析出来，供 SNI 选择证书
    assert!(
        tls.common_names.contains("localhost"),
        "unexpected common names: {:?}",
        tls.common_names
    );
}

// ------------------------------------------------------ 私钥来源：内存 PEM（CSMS）

#[test]
fn configure_tls_accepts_in_memory_private_key() {
    // DEW CSMS 取回的 PEM 直接以内存形式交给 rustls，不落盘；
    // 与文件来源走同一条装配路径，CN / ALPN 必须一致。
    let certs = TempCerts::new();
    let tls = certs.tls_config_inline();

    assert_eq!(
        tls.pg_config.alpn_protocols,
        vec![PG_ALPN_PROTOCOL.to_vec()]
    );
    assert!(
        tls.common_names.contains("localhost"),
        "unexpected common names: {:?}",
        tls.common_names
    );
}

#[test]
fn configure_tls_rejects_garbage_in_memory_key() {
    let certs = TempCerts::new();
    let res = configure_tls_with_key(
        &TlsKeySource::Inline(zeroize::Zeroizing::new("not-a-pem".to_string())),
        &certs.cert,
        None,
        false,
    );
    assert!(res.is_err(), "a non-PEM in-memory key must be rejected");
}
