//! In-memory plaintext DEK management for storage_controller.
//!
//! Compliance requires that the SC database never stores DEK plaintext. SC
//! therefore keeps plaintext only in a bounded in-memory LRU:
//!
//! - seeded from lakebase-admin registration pushes (`RegisterKeyVersion`),
//! - served on node pull (`GET /internal/tenant-keys/...`),
//! - refilled on LRU miss by calling lakebase-admin's online decrypt endpoint
//!   (`GET /internal/lakebase-keys/{lb}/versions/{v}/decrypt`), which returns
//!   the plaintext DEK hex-encoded.
//!
//! Entries are zeroized on eviction/drop; the cache is lost on SC restart,
//! after which misses are satisfied on demand via the decrypt endpoint.

use anyhow::Context;
use reqwest::{Certificate, StatusCode};
use std::num::NonZeroUsize;
use std::sync::RwLock;
use std::time::Duration;
use zeroize::Zeroizing;

/// Cache key: the tenant the DEK belongs to, plus its key version.
type KeyMaterialKey = (String, i32);

/// Cached plaintext DEK, zeroized on eviction.
type PlainKey = Zeroizing<Vec<u8>>;

/// Bounded LRU of plaintext DEKs, keyed by `(lakebase_tenant_id, key_version)`.
pub(crate) struct KeyMaterialCache {
    inner: RwLock<lru::LruCache<KeyMaterialKey, PlainKey>>,
}

impl KeyMaterialCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: RwLock::new(lru::LruCache::new(
                NonZeroUsize::new(capacity.max(1)).expect("capacity > 0"),
            )),
        }
    }

    pub(crate) fn insert(&self, lakebase_tenant_id: &str, key_version: i32, plain_key: Vec<u8>) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.put(
            (lakebase_tenant_id.to_string(), key_version),
            Zeroizing::new(plain_key),
        );
    }

    pub(crate) fn get(&self, lakebase_tenant_id: &str, key_version: i32) -> Option<Vec<u8>> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&(lakebase_tenant_id.to_string(), key_version))
            .map(|k| k.to_vec())
    }

    #[cfg(test)]
    pub(crate) fn remove(&self, lakebase_tenant_id: &str, key_version: i32) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.pop(&(lakebase_tenant_id.to_string(), key_version));
    }
}

/// 租户级加密开关缓存，keyed by `lakebase_tenant_id`。
/// 避免每次 SK/PS 请求都对未加密租户触发 decrypt 调用。
pub(crate) struct EncryptionEnabledCache {
    inner: RwLock<lru::LruCache<String, bool>>,
}

impl EncryptionEnabledCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: RwLock::new(lru::LruCache::new(
                NonZeroUsize::new(capacity.max(1)).expect("capacity > 0"),
            )),
        }
    }

    pub(crate) fn get(&self, lakebase_tenant_id: &str) -> Option<bool> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.get(lakebase_tenant_id).copied()
    }

    pub(crate) fn insert(&self, lakebase_tenant_id: &str, enabled: bool) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.put(lakebase_tenant_id.to_string(), enabled);
    }
}

/// Client for lakebase-admin's online decrypt endpoint.
///
/// SC uses this to fetch a specific key version's plaintext DEK on LRU miss.
/// The response carries `key_id`, `key_version` and a hex-encoded `plain_key`.
pub(crate) struct LakebaseAdminClient {
    endpoint: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl LakebaseAdminClient {
    pub(crate) fn new(
        endpoint: String,
        token: Option<String>,
        ssl_ca_certs: &[Certificate],
    ) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(15));
        for cert in ssl_ca_certs {
            builder = builder.add_root_certificate(cert.clone());
        }
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            http: builder.build()?,
            token,
        })
    }

    /// Fetch the plaintext DEK (32 bytes) for a lakebase tenant + version.
    /// Returns `(key_id, key_version, plain_key)`.
    pub(crate) async fn fetch_plain_key(
        &self,
        lakebase_tenant_id: &str,
        key_version: i32,
    ) -> anyhow::Result<(String, i32, Vec<u8>)> {
        let url = format!(
            "{}/internal/lakebase-keys/{}/versions/{}/decrypt",
            self.endpoint, lakebase_tenant_id, key_version
        );
        let mut req = self.http.get(&url);
        if let Some(token) = &self.token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("lakebase-admin decrypt GET {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let brief: String = text.chars().take(200).collect();
            anyhow::bail!("lakebase-admin decrypt: HTTP {status}: {brief}");
        }
        let v: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parse lakebase-admin decrypt response: {text}"))?;
        let key_id = v["key_id"]
            .as_str()
            .context("key_id missing in decrypt response")?
            .to_string();
        let version = v["key_version"]
            .as_i64()
            .context("key_version missing in decrypt response")? as i32;
        let hex_key = v["plain_key"]
            .as_str()
            .context("plain_key missing in decrypt response")?;
        let plain_key = hex::decode(hex_key).context("plain_key is not valid hex")?;
        if plain_key.len() != 32 {
            anyhow::bail!(
                "lakebase-admin decrypt returned {} bytes for {lakebase_tenant_id} version {key_version}, expected 32",
                plain_key.len()
            );
        }
        Ok((key_id, version, plain_key))
    }

    /// Query tenant encryption info from lakebase-admin.
    ///
    /// 三态返回：
    /// - `Ok(Some(true))`: 租户存在且已启用加密（200 + `encryption_enabled: true`）
    /// - `Ok(Some(false))`: 租户存在但未启用加密（200 + `encryption_enabled: false`）
    /// - `Ok(None)`: admin 返回 404 —— 数据库实体不存在，加密状态**未知**，
    ///   不等于「未加密」，调用方应 fail-loud 而非静默降级
    /// - `Err(...)`: 网络错误 / admin 内部错误（500 等）
    pub(crate) async fn fetch_encryption_info(
        &self,
        lakebase_tenant_id: &str,
    ) -> anyhow::Result<Option<bool>> {
        let url = format!(
            "{}/internal/lakebase-keys/{}/encryption-info",
            self.endpoint, lakebase_tenant_id
        );
        let mut req = self.http.get(&url);
        if let Some(token) = &self.token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("lakebase-admin encryption-info GET {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();

        // 404 = 数据库实体不存在（旧租户未注册到 admin / 已删除）。
        // 不能静默当作「未加密」：若磁盘数据实际为密文，节点会按明文读取导致失败。
        // 打 WARN 暴露「admin 缺实体」状态，返回 Ok(None) 让调用方 fail-loud。
        if status == StatusCode::NOT_FOUND {
            let brief: String = text.chars().take(200).collect();
            tracing::warn!(
                %lakebase_tenant_id,
                body = %brief,
                "lakebase-admin encryption-info: database entity not found (encryption status unknown)"
            );
            return Ok(None);
        }
        if !status.is_success() {
            let brief: String = text.chars().take(200).collect();
            anyhow::bail!("lakebase-admin encryption-info: HTTP {status}: {brief}");
        }
        let v: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parse lakebase-admin encryption-info response: {text}"))?;
        // 缺省视为 true（兼容旧版管理面未返回该字段的情况）。
        let encryption_enabled = v["encryption_enabled"].as_bool().unwrap_or(true);
        Ok(Some(encryption_enabled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    #[test]
    fn lru_insert_get_remove() {
        let cache = KeyMaterialCache::new(2);
        assert!(cache.get("lb-1", 1).is_none());
        cache.insert("lb-1", 1, vec![0x42; 32]);
        cache.insert("lb-1", 2, vec![0x43; 32]);
        assert_eq!(cache.get("lb-1", 1).unwrap(), vec![0x42; 32]);
        assert_eq!(cache.get("lb-1", 2).unwrap(), vec![0x43; 32]);
        cache.remove("lb-1", 1);
        assert!(cache.get("lb-1", 1).is_none());
    }

    #[test]
    fn lru_evicts_least_recent() {
        let cache = KeyMaterialCache::new(1);
        cache.insert("lb-1", 1, vec![0x42; 32]);
        cache.insert("lb-1", 2, vec![0x43; 32]);
        assert!(cache.get("lb-1", 1).is_none());
        assert_eq!(cache.get("lb-1", 2).unwrap(), vec![0x43; 32]);
    }

    #[test]
    fn lru_new_clamps_zero_capacity_and_overwrites() {
        // A zero capacity is clamped to 1 rather than panicking at start-up.
        let cache = KeyMaterialCache::new(0);
        cache.insert("lb-1", 7, vec![0x11; 32]);
        assert_eq!(cache.get("lb-1", 7).unwrap(), vec![0x11; 32]);

        // Re-inserting the same (tenant, version) replaces the plaintext.
        cache.insert("lb-1", 7, vec![0x22; 32]);
        assert_eq!(cache.get("lb-1", 7).unwrap(), vec![0x22; 32]);

        // Removing an absent entry is a no-op.
        cache.remove("lb-absent", 1);
        assert!(cache.get("lb-absent", 1).is_none());
    }

    #[test]
    fn encryption_enabled_cache_round_trips_and_overwrites() {
        let cache = EncryptionEnabledCache::new(4);
        assert_eq!(cache.get("lb-1"), None);

        cache.insert("lb-1", true);
        assert_eq!(cache.get("lb-1"), Some(true));

        cache.insert("lb-1", false);
        assert_eq!(cache.get("lb-1"), Some(false));

        cache.insert("lb-2", true);
        assert_eq!(cache.get("lb-2"), Some(true));
        assert_eq!(cache.get("lb-3"), None);
    }

    #[test]
    fn encryption_enabled_cache_clamps_zero_capacity_and_evicts() {
        let cache = EncryptionEnabledCache::new(0);

        cache.insert("lb-1", true);
        assert_eq!(cache.get("lb-1"), Some(true));

        // Capacity was clamped to 1, so the older tenant is evicted.
        cache.insert("lb-2", false);
        assert_eq!(cache.get("lb-1"), None);
        assert_eq!(cache.get("lb-2"), Some(false));
    }

    /// A throwaway loopback HTTP/1.1 server: it answers every connection with the
    /// next canned response and records the request head it received.  Used so the
    /// lakebase-admin client is exercised end to end without any external socket.
    struct TestHttpServer {
        endpoint: String,
        requests: Arc<Mutex<Vec<String>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl TestHttpServer {
        fn spawn(responses: Vec<String>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let endpoint = format!("http://{}", listener.local_addr().expect("local addr"));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&requests);

            let handle = std::thread::spawn(move || {
                for response in responses {
                    let Ok((mut stream, _)) = listener.accept() else {
                        return;
                    };
                    let head = read_request_head(&mut stream);
                    recorded.lock().expect("requests lock").push(head);
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            });

            Self {
                endpoint,
                requests,
                handle: Some(handle),
            }
        }

        fn endpoint(&self) -> &str {
            &self.endpoint
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().expect("requests lock").clone()
        }

        fn shutdown(mut self) {
            if let Some(handle) = self.handle.take() {
                handle.join().expect("test server thread");
            }
        }
    }

    /// Read one HTTP request head (up to the blank line) and stop there: the
    /// requests under test carry no body.
    fn read_request_head(stream: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while let Ok(1) = stream.read(&mut byte) {
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&head).to_string()
    }

    /// Whether a recorded request head carries the named header.  Matching a whole
    /// header line (rather than a substring) keeps `Authorization` distinct from
    /// `Proxy-Authorization`, which an ambient proxy configuration adds.
    fn has_header(head: &str, name: &str) -> bool {
        head.lines().skip(1).any(|line| {
            line.split_once(':')
                .is_some_and(|(header, _)| header.trim().eq_ignore_ascii_case(name))
        })
    }

    fn http_response(status: u16, reason: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// Bind a loopback port and close it again, so connections are refused.
    fn unreachable_endpoint() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);
        format!("http://{addr}/")
    }

    fn decrypt_body(key_version: i32, plain_key: &str) -> String {
        format!(r#"{{"key_id":"kid-1","key_version":{key_version},"plain_key":"{plain_key}"}}"#)
    }

    #[tokio::test]
    async fn fetch_plain_key_decodes_the_dek() {
        let body = decrypt_body(7, &"5a".repeat(32));
        let server = TestHttpServer::spawn(vec![http_response(200, "OK", &body)]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        let (key_id, key_version, plain_key) = client
            .fetch_plain_key("lb-tenant", 7)
            .await
            .expect("decrypt succeeds");
        assert_eq!(key_id, "kid-1");
        assert_eq!(key_version, 7);
        assert_eq!(plain_key, vec![0x5a; 32]);

        let requests = server.requests();
        server.shutdown();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0]
                .starts_with("GET /internal/lakebase-keys/lb-tenant/versions/7/decrypt HTTP/1.1"),
            "{}",
            requests[0]
        );
        // No token configured: no Authorization header is sent.  Checked per
        // header line rather than by substring, so that an ambient proxy's
        // `Proxy-Authorization` header cannot make this assertion fail.
        assert!(
            !has_header(&requests[0], "authorization"),
            "{}",
            requests[0]
        );
    }

    #[tokio::test]
    async fn fetch_plain_key_sends_bearer_token_and_trims_trailing_slash() {
        let body = decrypt_body(3, &"01".repeat(32));
        let server = TestHttpServer::spawn(vec![http_response(200, "OK", &body)]);
        let endpoint = format!("{}/", server.endpoint());
        let client = LakebaseAdminClient::new(endpoint, Some("tok-123".to_string()), &[])
            .expect("client builds");

        let (_, key_version, plain_key) = client
            .fetch_plain_key("lb-tenant", 3)
            .await
            .expect("decrypt succeeds");
        assert_eq!(key_version, 3);
        assert_eq!(plain_key, vec![0x01; 32]);

        let requests = server.requests();
        server.shutdown();
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer tok-123"),
            "{}",
            requests[0]
        );
        // The trailing slash on the endpoint must not produce a doubled path.
        assert!(
            requests[0].starts_with("GET /internal/lakebase-keys/lb-tenant/versions/3/decrypt "),
            "{}",
            requests[0]
        );
    }

    #[tokio::test]
    async fn fetch_plain_key_reports_status_and_truncates_the_body() {
        let long_body = "x".repeat(250);
        let server = TestHttpServer::spawn(vec![http_response(
            500,
            "Internal Server Error",
            &long_body,
        )]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("a 500 is an error")
            .to_string();
        server.shutdown();

        assert!(err.contains("lakebase-admin decrypt: HTTP 500"), "{err}");
        // The body is echoed back, but only its first 200 characters.
        assert!(err.contains(&"x".repeat(200)), "{err}");
        assert!(!err.contains(&"x".repeat(201)), "{err}");
    }

    #[tokio::test]
    async fn fetch_plain_key_treats_404_as_an_error() {
        let server = TestHttpServer::spawn(vec![http_response(
            404,
            "Not Found",
            r#"{"error":"no such key"}"#,
        )]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("a 404 is an error for decrypt")
            .to_string();
        server.shutdown();

        assert!(err.contains("HTTP 404"), "{err}");
        assert!(err.contains("no such key"), "{err}");
    }

    #[tokio::test]
    async fn fetch_plain_key_reports_parse_and_field_errors() {
        let server = TestHttpServer::spawn(vec![
            http_response(200, "OK", "not json"),
            http_response(
                200,
                "OK",
                r#"{"key_version":1,"plain_key":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"}"#,
            ),
            http_response(
                200,
                "OK",
                r#"{"key_id":"kid-1","plain_key":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"}"#,
            ),
            http_response(200, "OK", r#"{"key_id":"kid-1","key_version":1}"#),
        ]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("malformed json is an error")
            .to_string();
        assert!(
            err.contains("parse lakebase-admin decrypt response: not json"),
            "{err}"
        );

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("missing key_id is an error")
            .to_string();
        assert!(err.contains("key_id missing in decrypt response"), "{err}");

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("missing key_version is an error")
            .to_string();
        assert!(
            err.contains("key_version missing in decrypt response"),
            "{err}"
        );

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("missing plain_key is an error")
            .to_string();
        assert!(
            err.contains("plain_key missing in decrypt response"),
            "{err}"
        );

        server.shutdown();
    }

    #[tokio::test]
    async fn fetch_plain_key_rejects_bad_hex_and_wrong_length() {
        let server = TestHttpServer::spawn(vec![
            http_response(200, "OK", &decrypt_body(1, "zz")),
            http_response(200, "OK", &decrypt_body(9, "5a5a")),
        ]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("non-hex plain_key is an error")
            .to_string();
        assert!(err.contains("plain_key is not valid hex"), "{err}");

        let err = client
            .fetch_plain_key("lb-tenant", 9)
            .await
            .expect_err("a short DEK is an error")
            .to_string();
        assert!(err.contains("returned 2 bytes"), "{err}");
        assert!(err.contains("version 9"), "{err}");
        assert!(err.contains("expected 32"), "{err}");

        server.shutdown();
    }

    #[tokio::test]
    async fn fetch_plain_key_errors_wrap_the_request_url() {
        let client =
            LakebaseAdminClient::new(unreachable_endpoint(), None, &[]).expect("client builds");

        let err = client
            .fetch_plain_key("lb-tenant", 1)
            .await
            .expect_err("a refused connection is an error")
            .to_string();

        assert!(
            err.contains("lakebase-admin decrypt GET http://127.0.0.1:"),
            "{err}"
        );
        assert!(err.contains("/versions/1/decrypt"), "{err}");
    }

    #[tokio::test]
    async fn fetch_encryption_info_reads_the_flag() {
        let server = TestHttpServer::spawn(vec![
            http_response(200, "OK", r#"{"encryption_enabled":false}"#),
            // A response without the field defaults to "encrypted".
            http_response(200, "OK", "{}"),
        ]);
        let client = LakebaseAdminClient::new(
            server.endpoint().to_string(),
            Some("tok-9".to_string()),
            &[],
        )
        .expect("client builds");

        assert_eq!(
            client
                .fetch_encryption_info("lb-a")
                .await
                .expect("info succeeds"),
            Some(false)
        );
        assert_eq!(
            client
                .fetch_encryption_info("lb-b")
                .await
                .expect("info succeeds"),
            Some(true)
        );

        let requests = server.requests();
        server.shutdown();
        assert!(
            requests[0].starts_with("GET /internal/lakebase-keys/lb-a/encryption-info HTTP/1.1"),
            "{}",
            requests[0]
        );
        assert!(
            requests[1].starts_with("GET /internal/lakebase-keys/lb-b/encryption-info HTTP/1.1"),
            "{}",
            requests[1]
        );
        assert!(
            requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer tok-9"),
            "{}",
            requests[0]
        );
    }

    #[tokio::test]
    async fn fetch_encryption_info_maps_404_to_unknown() {
        let server = TestHttpServer::spawn(vec![http_response(
            404,
            "Not Found",
            r#"{"error":"no such database"}"#,
        )]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        assert_eq!(
            client
                .fetch_encryption_info("lb-gone")
                .await
                .expect("404 is not an error here"),
            None
        );

        server.shutdown();
    }

    #[tokio::test]
    async fn fetch_encryption_info_reports_errors() {
        let server = TestHttpServer::spawn(vec![
            http_response(503, "Service Unavailable", "try later"),
            http_response(200, "OK", "}{"),
        ]);
        let client = LakebaseAdminClient::new(server.endpoint().to_string(), None, &[])
            .expect("client builds");

        let err = client
            .fetch_encryption_info("lb-a")
            .await
            .expect_err("a 503 is an error")
            .to_string();
        assert!(
            err.contains("lakebase-admin encryption-info: HTTP 503"),
            "{err}"
        );
        assert!(err.contains("try later"), "{err}");

        let err = client
            .fetch_encryption_info("lb-b")
            .await
            .expect_err("malformed json is an error")
            .to_string();
        assert!(
            err.contains("parse lakebase-admin encryption-info response: }{"),
            "{err}"
        );

        server.shutdown();
    }

    #[tokio::test]
    async fn fetch_encryption_info_errors_wrap_the_request_url() {
        let client =
            LakebaseAdminClient::new(unreachable_endpoint(), None, &[]).expect("client builds");

        let err = client
            .fetch_encryption_info("lb-a")
            .await
            .expect_err("a refused connection is an error")
            .to_string();

        assert!(
            err.contains("lakebase-admin encryption-info GET http://127.0.0.1:"),
            "{err}"
        );
        assert!(err.contains("/encryption-info"), "{err}");
    }
}
