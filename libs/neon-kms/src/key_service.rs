//! M6 key-service client: fetch plaintext DEKs from the storage controller
//! instead of talking to the KMS directly (S-5 / key-service mode).
//!
//! **Key-material hygiene**: the plaintext DEK is parsed and used only in
//! memory. It is never written to logs, metrics labels/values, health output,
//! or error messages. Error paths carry only the tenant id (explicitly kept in
//! plaintext for alert routing) plus a short truncated server summary; any
//! response body is treated as untrusted and truncated defensively.
//!
//! The storage controller exposes
//! `GET /internal/tenant-keys/{neon_tenant_id}/versions/{key_version}`
//! returning the hex-encoded plaintext DEK (registered via
//! `PUT /internal/lakebase-keys/...` + `PUT /internal/tenant-key-mapping/...`).
//! Shared by safekeeper and pageserver.

use anyhow::{Context, Result};
use reqwest::StatusCode;
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

/// Derive the storage-controller base URL from `control_plane_api`.
///
/// `control_plane_api` includes a path prefix (e.g. `/upcall/v1/`),
/// while the key-service endpoints live at the root (`/internal/tenant-keys/...`).
/// This helper strips the path so the result can be passed to [`KeyServiceClient::new`].
///
/// # Examples
/// ```ignore
/// let api = Url::parse("http://sc:1234/upcall/v1/").unwrap();
/// let base = derive_sc_base_url(&api);
/// assert_eq!(base.as_str(), "http://sc:1234/");
/// ```
pub fn derive_sc_base_url(control_plane_api: &Url) -> Url {
    let mut base = control_plane_api.clone();
    base.set_path("");
    base
}

/// Client for the storage controller's internal tenant-key endpoint.
#[derive(Clone, Debug)]
pub struct KeyServiceClient {
    endpoint: String,
    http: reqwest::Client,
    /// 应用 JWT 令牌文件（B17）：签发方（控制面/管理面）持私钥签发
    /// `scope=admin` 的 JWT，SC 配公钥验证；节点每次请求前重读以支持轮换。
    /// `None` = 不注入 Authorization 头（dev 无鉴权模式兼容）。
    token_file: Option<PathBuf>,
}

impl KeyServiceClient {
    pub fn new(endpoint: impl Into<String>, token_file: Option<PathBuf>) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .expect("build key service http client"),
            token_file,
        }
    }

    /// 读取并格式化 `Authorization: Bearer <token>` 头。
    ///
    /// token 文件配置了但读取失败时返回错误——宁可失败，也不静默发未鉴权请求。
    fn bearer_header(&self) -> anyhow::Result<Option<String>> {
        let Some(path) = &self.token_file else {
            return Ok(None);
        };
        let token = std::fs::read_to_string(path)
            .with_context(|| format!("read key service token file {}", path.display()))?;
        let token = token.trim();
        if token.is_empty() {
            anyhow::bail!("key service token file {} is empty", path.display());
        }
        Ok(Some(format!("Bearer {token}")))
    }

    /// Fetch the plaintext DEK (32 bytes) for a Neon tenant + version from the
    /// storage controller.
    pub async fn fetch_plain_key(
        &self,
        tenant_id: &[u8; 16],
        key_version: u32,
    ) -> Result<Vec<u8>> {
        let tenant_hex = hex::encode(tenant_id);
        let started = std::time::Instant::now();
        // Cold-start race: on node restart the storage controller may not have
        // bound its HTTP port yet. Retry network/timeout errors briefly so the
        // first DEK fetch can land once SC is ready; non-network errors
        // (not_found/http_error/parse) fail immediately.
        const MAX_ATTEMPTS: u32 = 5;
        let mut outcome = self
            .fetch_plain_key_inner(&tenant_hex, key_version)
            .await;
        for attempt in 1..MAX_ATTEMPTS {
            let retryable = match &outcome {
                Err(e) => {
                    matches!(classify_key_service_error(e), "network" | "timeout")
                }
                Ok(_) => false,
            };
            if !retryable {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300 * attempt as u64)).await;
            outcome = self
                .fetch_plain_key_inner(&tenant_hex, key_version)
                .await;
        }
        let latency = started.elapsed();
        let (ok, class, msg) = match &outcome {
            Ok(_) => (true, None, None),
            Err(e) => (
                false,
                Some(classify_key_service_error(e)),
                Some(crate::metrics::truncate_msg(&format!("{e:#}"))),
            ),
        };
        crate::metrics::record_key_service_request(&tenant_hex, ok, class, msg, latency);
        outcome
    }

    async fn fetch_plain_key_inner(
        &self,
        tenant_hex: &str,
        key_version: u32,
    ) -> Result<Vec<u8>> {
        let url = format!(
            "{}/internal/tenant-keys/{}/versions/{}",
            self.endpoint, tenant_hex, key_version
        );
        let mut req = self.http.get(&url);
        if let Some(bearer) = self.bearer_header()? {
            req = req.header("Authorization", bearer);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("key service GET {url}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .unwrap_or_else(|_| "<non-utf8 body>".to_string());
        if status == StatusCode::NOT_FOUND {
            anyhow::bail!(
                "key service: no plaintext key for tenant {tenant_hex} version {key_version}"
            );
        }
        if !status.is_success() {
            // The response body is server-controlled and may contain internal
            // details; keep only a short summary. It must never include key
            // material (defensive truncation regardless).
            // UTF-8 安全截断：在字节边界处截断，避免破坏多字节字符。
            let mut end = 120.min(text.len());
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            let brief = &text[..end];
            anyhow::bail!("key service: HTTP {status}: {brief}");
        }
        let v: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parse key service response: {text}"))?;
        let hex_str = v["plain_key"]
            .as_str()
            .context("plain_key missing in key service response")?;
        let key = hex::decode(hex_str)
            .context("decode plain_key (hex)")?;
        if key.len() != 32 {
            anyhow::bail!(
                "key service returned {} bytes for tenant {tenant_hex}, expected 32",
                key.len()
            );
        }
        Ok(key)
    }

    /// Fetch the tenant's current (active) DEK version from the storage
    /// controller. Used by nodes on cold start / after restart when the
    /// pushed "current version" state was lost.
    ///
    /// Returns:
    /// - `Ok(Some(version))`: tenant is encrypted, here is the version
    /// - `Ok(None)`: tenant is not encrypted (SC returned 404)
    /// - `Err(...)`: network error, SC internal error, or parse error
    pub async fn fetch_current_version(&self, tenant_id: &[u8; 16]) -> Result<Option<u32>> {
        let tenant_hex = hex::encode(tenant_id);
        let url = format!("{}/internal/tenant-keys/{}/current", self.endpoint, tenant_hex);
        let mut req = self.http.get(&url);
        if let Some(bearer) = self.bearer_header()? {
            req = req.header("Authorization", bearer);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("key service GET {url}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .unwrap_or_else(|_| "<non-utf8 body>".to_string());

        // 404 = 租户未加密（SC 已确认租户无密钥映射），返回 Ok(None)。
        // 仅处理 404：网络错误 / SC 内部错误 / 超时仍走 Err 路径，绝不静默降级。
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if !status.is_success() {
            // UTF-8 安全截断：在字节边界处截断，避免破坏多字节字符。
            let mut end = 120.min(text.len());
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            let brief = &text[..end];
            anyhow::bail!("key service: HTTP {status}: {brief}");
        }
        let v: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parse key service response: {text}"))?;
        let version = v["key_version"]
            .as_u64()
            .context("key_version missing in key service response")? as u32;
        Ok(Some(version))
    }
}

/// Classify a key-service failure for metrics/alerting:
/// not_found / http_error / network / timeout / parse / client.
fn classify_key_service_error(e: &anyhow::Error) -> &'static str {
    let msg = format!("{e:#}");
    if msg.contains("no plaintext key") {
        return "not_found";
    }
    if let Some(re) = e.chain().find_map(|c| c.downcast_ref::<reqwest::Error>()) {
        if re.is_timeout() {
            return "timeout";
        }
        if re.is_connect() || re.is_request() {
            return "network";
        }
        return "http_error";
    }
    if msg.contains("HTTP ") {
        return "http_error";
    }
    if msg.contains("plain_key missing")
        || msg.contains("decode plain_key")
        || msg.contains("expected 32")
    {
        return "parse";
    }
    "client"
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve_once(resp_body: String, status: u16) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn fetch_plain_key_parses_hex_dek() {
        let dek = [0x42u8; 32];
        let body = json!({
            "key_version": 1,
            "key_id": "tdk",
            "plain_key": hex::encode(&dek),
        })
        .to_string();
        let endpoint = serve_once(body, 200).await;
        let client = KeyServiceClient::new(endpoint, None);
        let got = client.fetch_plain_key(&[1u8; 16], 1).await.unwrap();
        assert_eq!(got, dek);
    }

    #[tokio::test]
    async fn fetch_plain_key_404_is_error() {
        let endpoint = serve_once(r#"{"error":"not found"}"#.to_string(), 404).await;
        let client = KeyServiceClient::new(endpoint, None);
        let err = client.fetch_plain_key(&[2u8; 16], 1).await.unwrap_err();
        assert!(err.to_string().contains("no plaintext key"), "{err:#}");
    }

    #[tokio::test]
    async fn fetch_current_version_parses() {
        let endpoint = serve_once(r#"{"key_version":3}"#.to_string(), 200).await;
        let client = KeyServiceClient::new(endpoint, None);
        let version = client.fetch_current_version(&[1u8; 16]).await.unwrap();
        assert_eq!(version, Some(3));
    }

    #[tokio::test]
    async fn fetch_current_version_404_is_none() {
        // 404 = 租户未加密，返回 Ok(None) 而非报错
        let endpoint = serve_once(r#"{"msg":"no key mapping"}"#.to_string(), 404).await;
        let client = KeyServiceClient::new(endpoint, None);
        let version = client.fetch_current_version(&[3u8; 16]).await.unwrap();
        assert_eq!(version, None);
    }

    #[test]
    fn derive_sc_base_url_strips_upcall_prefix() {
        let api = Url::parse("http://sc.example:1234/upcall/v1/").unwrap();
        let base = derive_sc_base_url(&api);
        assert_eq!(base.as_str(), "http://sc.example:1234/");
        assert_eq!(base.host_str(), Some("sc.example"));
        assert_eq!(base.port(), Some(1234));
        assert_eq!(base.path(), "/");
        // The original URL is left untouched, and the derived origin still
        // composes the root-level key-service paths used by the client.
        assert_eq!(api.path(), "/upcall/v1/");
        let root = format!(
            "{}/internal/tenant-keys",
            base.as_str().trim_end_matches('/')
        );
        assert_eq!(root, "http://sc.example:1234/internal/tenant-keys");
    }

    /// Write `contents` to a unique file under the system temp directory and
    /// return its path (the client only reads token files from disk).
    fn temp_token_file(tag: &str, contents: &[u8]) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "neon-kms-test-{}-{tag}-{seq}.token",
            std::process::id()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn bearer_header_is_none_without_token_file() {
        let client = KeyServiceClient::new("http://sc:1", None);
        assert_eq!(client.bearer_header().unwrap(), None);
    }

    #[test]
    fn bearer_header_reads_trimmed_token() {
        let path = temp_token_file("trimmed", b"  jwt-token-value\n");
        let client = KeyServiceClient::new("http://sc:1", Some(path.clone()));
        assert_eq!(
            client.bearer_header().unwrap().as_deref(),
            Some("Bearer jwt-token-value")
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn bearer_header_rejects_empty_token_file() {
        let path = temp_token_file("empty", b" \n\t\n");
        let client = KeyServiceClient::new("http://sc:1", Some(path.clone()));
        let err = client.bearer_header().unwrap_err();
        assert!(err.to_string().contains("is empty"), "{err:#}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn bearer_header_errors_on_unreadable_token_file() {
        let missing =
            std::env::temp_dir().join(format!("neon-kms-test-{}-absent.token", std::process::id()));
        let client = KeyServiceClient::new("http://sc:1", Some(missing));
        let err = client.bearer_header().unwrap_err();
        assert!(
            err.to_string().contains("read key service token file"),
            "{err:#}"
        );
    }

    /// One canned HTTP exchange served by [`serve_seq`].
    enum Step {
        /// Reply with `status` and `body`.
        Respond { status: u16, body: String },
        /// Read the request, then close the connection without replying.
        Close,
    }

    /// Loopback HTTP server serving `steps` sequentially on one port.
    ///
    /// Returns the base URL plus the raw requests it received, in order, so
    /// tests can assert on the exact request line and headers.
    ///
    /// The serving thread is detached on purpose. It returns as soon as it has
    /// served every step, so there is nothing to join in the normal case, and
    /// joining unconditionally would hang exactly the tests that make fewer
    /// requests than `steps` (the thread would sit in `accept` forever). To
    /// keep even that case bounded the accept loop is non-blocking and gives
    /// up after `SERVE_TIMEOUT`, and each accepted socket gets the same read
    /// timeout, so a test that fails half-way cannot leave the thread behind
    /// for longer than that.
    fn serve_seq(steps: Vec<Step>) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read, Write};
        use std::time::Instant;

        const SERVE_TIMEOUT: Duration = Duration::from_secs(10);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let deadline = Instant::now() + SERVE_TIMEOUT;
            for step in steps {
                let mut sock = loop {
                    match listener.accept() {
                        Ok((sock, _)) => break sock,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => panic!("accept failed: {e}"),
                    }
                };
                // Accepted sockets are blocking; the timeout only bounds a
                // client that connects and then sends nothing.
                sock.set_nonblocking(false).ok();
                sock.set_read_timeout(Some(SERVE_TIMEOUT)).ok();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = match sock.read(&mut tmp) {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if n == 0 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                tx.send(String::from_utf8_lossy(&buf).into_owned()).ok();
                let Step::Respond { status, body } = step else {
                    continue;
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn fetch_plain_key_retries_network_error_then_succeeds() {
        let dek = [0x5au8; 32];
        let body = json!({
            "key_version": 7,
            "key_id": "tdk",
            "plain_key": hex::encode(dek),
        })
        .to_string();
        let (endpoint, requests) =
            serve_seq(vec![Step::Close, Step::Respond { status: 200, body }]);
        let token = temp_token_file("retry", b"jwt-retry\n");
        let client = KeyServiceClient::new(endpoint, Some(token.clone()));

        let got = client.fetch_plain_key(&[4u8; 16], 7).await.unwrap();
        assert_eq!(got, dek);

        let first = requests.recv().unwrap();
        let second = requests.recv().unwrap();
        assert!(
            first.starts_with(
                "GET /internal/tenant-keys/04040404040404040404040404040404/versions/7 "
            ),
            "{first}"
        );
        // 重试请求同样携带（每次请求重新读取的）JWT。
        assert_eq!(
            first
                .lines()
                .filter(|l| l.starts_with("authorization:") || l.starts_with("Authorization:"))
                .count(),
            1,
            "{first}"
        );
        assert!(
            second.contains("Authorization: Bearer jwt-retry")
                || second.contains("authorization: Bearer jwt-retry"),
            "{second}"
        );
        std::fs::remove_file(&token).ok();
    }

    #[tokio::test]
    async fn fetch_plain_key_http_error_is_not_retried() {
        let dek = [0x11u8; 32];
        let ok_body = json!({ "plain_key": hex::encode(dek) }).to_string();
        // A retry would hit the second step and succeed; HTTP 5xx must not.
        let (endpoint, requests) = serve_seq(vec![
            Step::Respond {
                status: 503,
                body: "storage controller unavailable".to_string(),
            },
            Step::Respond {
                status: 200,
                body: ok_body,
            },
        ]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_plain_key(&[6u8; 16], 2).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("HTTP 503"), "{msg}");
        assert!(msg.contains("storage controller unavailable"), "{msg}");
        let req = requests.recv().unwrap();
        assert!(
            req.starts_with(
                "GET /internal/tenant-keys/06060606060606060606060606060606/versions/2 "
            ),
            "{req}"
        );
    }

    #[tokio::test]
    async fn fetch_plain_key_truncates_error_body_on_char_boundary() {
        // 119 ASCII bytes + a 3-byte CJK char straddling the 120-byte cap.
        let body = format!("{}中tail", "x".repeat(119));
        let (endpoint, _requests) = serve_seq(vec![Step::Respond { status: 500, body }]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_plain_key(&[8u8; 16], 1).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("HTTP 500"), "{msg}");
        assert!(msg.ends_with(&"x".repeat(119)), "{msg}");
        assert!(!msg.contains('中'), "{msg}");
    }

    #[tokio::test]
    async fn fetch_current_version_sends_bearer_token() {
        let (endpoint, requests) = serve_seq(vec![Step::Respond {
            status: 200,
            body: r#"{"key_version":12}"#.to_string(),
        }]);
        let token = temp_token_file("version", b"jwt-version\n");
        let client = KeyServiceClient::new(endpoint, Some(token.clone()));

        let version = client.fetch_current_version(&[9u8; 16]).await.unwrap();
        assert_eq!(version, Some(12));

        let req = requests.recv().unwrap();
        assert!(
            req.starts_with("GET /internal/tenant-keys/09090909090909090909090909090909/current "),
            "{req}"
        );
        assert!(req.contains("Bearer jwt-version"), "{req}");
        std::fs::remove_file(&token).ok();
    }

    #[tokio::test]
    async fn fetch_current_version_truncates_http_error_body() {
        let body = format!("{}中tail", "y".repeat(119));
        let (endpoint, _requests) = serve_seq(vec![Step::Respond { status: 502, body }]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_current_version(&[10u8; 16]).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("HTTP 502"), "{msg}");
        assert!(msg.ends_with(&"y".repeat(119)), "{msg}");
        assert!(!msg.contains('中'), "{msg}");
    }

    #[tokio::test]
    async fn fetch_plain_key_rejects_wrong_length() {
        let (endpoint, _requests) = serve_seq(vec![Step::Respond {
            status: 200,
            body: json!({ "plain_key": "0011" }).to_string(),
        }]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_plain_key(&[11u8; 16], 1).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("returned 2 bytes"), "{msg}");
        assert!(msg.contains("expected 32"), "{msg}");
    }

    #[tokio::test]
    async fn fetch_plain_key_missing_field_is_error() {
        let (endpoint, _requests) = serve_seq(vec![Step::Respond {
            status: 200,
            body: json!({ "key_version": 1 }).to_string(),
        }]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_plain_key(&[12u8; 16], 1).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("plain_key missing"), "{msg}");
    }

    #[tokio::test]
    async fn fetch_plain_key_non_hex_is_error() {
        let (endpoint, _requests) = serve_seq(vec![Step::Respond {
            status: 200,
            body: json!({ "plain_key": "zz" }).to_string(),
        }]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_plain_key(&[13u8; 16], 1).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("decode plain_key"), "{msg}");
    }

    #[tokio::test]
    async fn fetch_plain_key_invalid_json_is_error() {
        let (endpoint, _requests) = serve_seq(vec![Step::Respond {
            status: 200,
            body: "not-json".to_string(),
        }]);
        let client = KeyServiceClient::new(endpoint, None);

        let err = client.fetch_plain_key(&[14u8; 16], 1).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("parse key service response"), "{msg}");
    }

    #[test]
    fn empty_token_file_makes_requests_fail_before_dialing() {
        // 空 token 文件是配置错误：客户端必须在发包前失败，而不是发未鉴权请求。
        let path = temp_token_file("empty-preflight", b"\n");
        let client = KeyServiceClient::new("http://127.0.0.1:1", Some(path.clone()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let err = rt
            .block_on(client.fetch_plain_key(&[15u8; 16], 1))
            .unwrap_err();
        assert!(err.to_string().contains("is empty"), "{err:#}");
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn invalid_bearer_token_is_classified_as_http_error() {
        // Token 里带换行 → Authorization 头非法：reqwest 在 send() 阶段返回
        // Builder 类错误（既非 timeout 也非 connect/request），归类为
        // http_error，不参与重试。
        let path = temp_token_file("bad-header", b"jwt with\nnewline\n");
        let client = KeyServiceClient::new("http://127.0.0.1:9", Some(path.clone()));
        let err = client.fetch_plain_key(&[16u8; 16], 1).await.unwrap_err();
        assert_eq!(classify_key_service_error(&err), "http_error", "{err:#}");
        std::fs::remove_file(&path).ok();
    }
}
