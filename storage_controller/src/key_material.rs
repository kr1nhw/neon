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

    pub(crate) fn remove(&self, lakebase_tenant_id: &str, key_version: i32) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.pop(&(lakebase_tenant_id.to_string(), key_version));
    }
}

/// Client for lakebase-admin's online decrypt endpoint.
///
/// SC uses this to fetch a specific key version's plaintext DEK on LRU miss.
/// The response carries `keyId`, `keyVersion` and a hex-encoded `plainKey`.
pub(crate) struct LakebaseAdminClient {
    endpoint: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl LakebaseAdminClient {
    pub(crate) fn new(endpoint: String, token: Option<String>) -> anyhow::Result<Self> {
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()?,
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
        let key_id = v["keyId"]
            .as_str()
            .context("keyId missing in decrypt response")?
            .to_string();
        let version = v["keyVersion"]
            .as_i64()
            .context("keyVersion missing in decrypt response")? as i32;
        let hex_key = v["plainKey"]
            .as_str()
            .context("plainKey missing in decrypt response")?;
        let plain_key = hex::decode(hex_key).context("plainKey is not valid hex")?;
        if plain_key.len() != 32 {
            anyhow::bail!(
                "lakebase-admin decrypt returned {} bytes for {lakebase_tenant_id} version {key_version}, expected 32",
                plain_key.len()
            );
        }
        Ok((key_id, version, plain_key))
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
