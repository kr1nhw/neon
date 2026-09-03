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

use std::num::NonZeroUsize;
use std::sync::RwLock;
use std::time::Duration;
use anyhow::Context;
use reqwest::{Certificate, StatusCode};
use zeroize::Zeroizing;

/// Bounded LRU of plaintext DEKs, keyed by `(lakebase_tenant_id, key_version)`.
pub(crate) struct KeyMaterialCache {
    inner: RwLock<lru::LruCache<(String, i32), Zeroizing<Vec<u8>>>>,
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
}
