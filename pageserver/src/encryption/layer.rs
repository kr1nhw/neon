//! Layer blob boundary encryption (方案 B)。
//!
//! 每个 layer blob 落盘前整体加密：`[KeyDescriptor 4B][orig_len u32 BE 4B][GCM-SIV 密文][tag 16B]`，
//! nonce 由 `(key, lsn)` 确定性派生（12B），与文件位置/层类型无关；AAD 绑定
//! key + lsn 防上下文篡改。GCM-SIV 是 nonce 误用抗性 AEAD：确定性 nonce 下仍
//! 安全，且同一 blob 重加密产出字节一致密文（compaction 可 raw 透传），并补齐
//! 认证能力（16B tag，防篡改）。

use anyhow::Context;
use crate::encryption::constants::{GCM_SIV_NONCE_LEN, GCM_SIV_TAG_LEN};
use neon_encryption::key::DataKey;
use neon_encryption::gcm_siv::Aes256GcmSivCipher;
use pageserver_api::key::Key;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use utils::lsn::Lsn;

/// Per-tenant crypto instance for layer blob encryption（PS-DK）。
///
/// 只持有 GCM-SIV 引擎与密钥版本；DataKey 明文经 `Aes256GcmSivCipher` 持有并在 Drop 时清零。
/// `resolver`（可选）用于按 blob KeyDescriptor 的版本解析旧版本 DK（M4 轮换）。
#[derive(Clone)]
pub struct LayerCrypto {
    cipher: Aes256GcmSivCipher,
    key_version: u32,
    resolver: Option<Arc<LayerKeyResolver>>,
}

/// 按版本从 key service 解析旧 DEK 的解析器（轮换后读取旧 blob 用）。
#[derive(Clone)]
pub struct LayerKeyResolver {
    key_service: Option<neon_kms::KeyServiceClient>,
    key_cache: Arc<neon_kms::KeyCache>,
    tenant_id: [u8; 16],
}

impl std::fmt::Debug for LayerCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 绝不打印密钥材料
        f.debug_struct("LayerCrypto")
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

impl LayerCrypto {
    /// 从 per-tenant DataKey（32B）构造。
    pub fn new(dk: DataKey) -> Self {
        Self::with_resolver(dk, None)
    }

    /// 构造并挂载版本解析器（生产路径：轮换后读取旧版本 blob）。
    pub fn with_resolver(
        dk: DataKey,
        resolver: Option<Arc<LayerKeyResolver>>,
    ) -> Self {
        let cipher = Aes256GcmSivCipher::new(dk.key_bytes());
        let key_version = dk.version;
        Self {
            cipher,
            key_version,
            resolver,
        }
    }

    /// 当前密钥版本（写入 KeyDescriptor 用）。
    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    /// 确定性 nonce：与文件位置、LSN 上下文、层类型均无关。
    ///
    /// `nonce = SHA-256("neon-layer-nonce-v1" ‖ key ‖ lsn[8B BE])[0..12]`
    pub fn nonce_for(&self, key: &Key, lsn: Lsn) -> [u8; GCM_SIV_NONCE_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(b"neon-layer-nonce-v1");
        let mut keybuf = [0u8; pageserver_api::key::KEY_SIZE];
        key.write_to_byte_slice(&mut keybuf);
        hasher.update(keybuf);
        hasher.update(lsn.0.to_be_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0u8; GCM_SIV_NONCE_LEN];
        nonce.copy_from_slice(&digest[..GCM_SIV_NONCE_LEN]);
        nonce
    }

    /// 关联数据：绑定 blob 的 key 与 lsn（防密文跨上下文搬运/篡改）。
    fn aad_for(&self, key: &Key, lsn: Lsn) -> Vec<u8> {
        let mut keybuf = [0u8; pageserver_api::key::KEY_SIZE];
        key.write_to_byte_slice(&mut keybuf);
        let mut aad = Vec::with_capacity(keybuf.len() + 8);
        aad.extend_from_slice(&keybuf);
        aad.extend_from_slice(&lsn.0.to_be_bytes());
        aad
    }

    /// 加密：返回 `密文 ‖ tag(16B)`（GCM-SIV 认证 tag 附于密文尾部）。
    pub fn encrypt(&self, key: &Key, lsn: Lsn, data: &[u8]) -> Vec<u8> {
        let nonce = self.nonce_for(key, lsn);
        let aad = self.aad_for(key, lsn);
        self.cipher.encrypt_vec(&nonce, data, &aad)
    }

    /// 解密：输入 `密文 ‖ tag(16B)`，认证成功返回明文；失败返回 `Err`。
    pub fn decrypt(&self, key: &Key, lsn: Lsn, data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        if data.len() < GCM_SIV_TAG_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("GCM-SIV ciphertext too short: {}", data.len()),
            ));
        }
        let nonce = self.nonce_for(key, lsn);
        let aad = self.aad_for(key, lsn);
        self.cipher
            .decrypt_vec(&nonce, data, &aad)
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("GCM-SIV authentication failed: {e:?}"),
                )
            })
    }

    /// 按密钥版本解析对应的加密实例（当前版本直接返回自身副本；旧版本经 resolver 取 DK）。
    pub async fn cipher_for_version(&self, version: u32) -> anyhow::Result<LayerCrypto> {
        if version == self.key_version {
            return Ok(self.clone());
        }
        let resolver = self
            .resolver
            .as_ref()
            .with_context(|| format!("blob key version {version} requires a rotation resolver"))?;
        let dk = resolver
            .data_key_for(version)
            .await?;
        Ok(LayerCrypto::with_resolver(dk, Some(resolver.clone())))
    }
}

impl LayerKeyResolver {
    /// cache or the storage controller, never from the KMS.
    pub fn new(
        key_service: neon_kms::KeyServiceClient,
        key_cache: Arc<neon_kms::KeyCache>,
        tenant_id: [u8; 16],
    ) -> Arc<Self> {
        Arc::new(Self {
            key_service: Some(key_service),
            key_cache,
            tenant_id,
        })
    }

    /// Resolve the plaintext DEK for a version from the configured source
    /// (storage controller key service).
    async fn data_key_for(
        &self,
        version: u32,
    ) -> anyhow::Result<neon_encryption::key::DataKey> {
        use neon_encryption::key::DataKey;
        use neon_kms::KeyId;

        let id = KeyId {
            tenant_id: self.tenant_id,
            version,
        };
        if let Some(k) = self.key_cache.get(&id) {
            return Ok((*k).clone());
        }
        let ks = self
            .key_service
            .as_ref()
            .context("key service not configured")?;
        let key = ks.fetch_plain_key(&self.tenant_id, version).await?;
        let k1: [u8; 32] = key.try_into().map_err(|v: Vec<u8>| {
            anyhow::anyhow!("key service returned {} bytes, expected 32", v.len())
        })?;
        let dk = DataKey::new(k1, version);
        self.key_cache.insert(id, dk.clone());
        Ok(dk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_crypto() -> LayerCrypto {
        let mut k1 = [0u8; 32];
        for i in 0..32 {
            k1[i] = (i as u8).wrapping_add(0x11);
        }
        LayerCrypto::new(DataKey::new(k1, neon_encryption::key::DEK_VERSION))
    }

    #[test]
    fn nonce_is_deterministic_and_keyed() {
        let crypto = test_crypto();
        let key = Key::from_slice(&[7u8; pageserver_api::key::KEY_SIZE]);
        let n1 = crypto.nonce_for(&key, Lsn(0x1234));
        let n2 = crypto.nonce_for(&key, Lsn(0x1234));
        assert_eq!(n1, n2);
        let n3 = crypto.nonce_for(&key, Lsn(0x1235));
        assert_ne!(n1, n3);
        let other = Key::from_slice(&[8u8; pageserver_api::key::KEY_SIZE]);
        let n4 = crypto.nonce_for(&other, Lsn(0x1234));
        assert_ne!(n1, n4);
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let crypto = test_crypto();
        let key = Key::from_slice(&[3u8; pageserver_api::key::KEY_SIZE]);
        let mut data = [0u8; 64];
        for (i, b) in data.iter_mut().enumerate() {
            *b = i as u8;
        }
        let plain = data;
        let ct = crypto.encrypt(&key, Lsn(0xabcdef), &data);
        assert_eq!(ct.len(), plain.len() + GCM_SIV_TAG_LEN);
        assert_ne!(&ct[..plain.len()], &plain[..]);
        let pt = crypto.decrypt(&key, Lsn(0xabcdef), &ct).unwrap();
        assert_eq!(&pt[..], &plain[..]);
    }

    #[test]
    fn encrypt_is_deterministic() {
        let crypto = test_crypto();
        let key = Key::from_slice(&[3u8; pageserver_api::key::KEY_SIZE]);
        let data = [0xABu8; 32];
        let c1 = crypto.encrypt(&key, Lsn(0xabcdef), &data);
        let c2 = crypto.encrypt(&key, Lsn(0xabcdef), &data);
        assert_eq!(c1, c2, "确定性 nonce 下重加密字节一致（compaction raw 透传前提）");
    }

    #[test]
    fn decrypt_rejects_tamper() {
        let crypto = test_crypto();
        let key = Key::from_slice(&[3u8; pageserver_api::key::KEY_SIZE]);
        let data = [0xABu8; 32];
        let mut ct = crypto.encrypt(&key, Lsn(0xabcdef), &data);
        ct[0] ^= 1;
        assert!(crypto.decrypt(&key, Lsn(0xabcdef), &ct).is_err());
        // 换 LSN（上下文篡改）同样拒绝
        assert!(crypto.decrypt(&key, Lsn(0xabcde0), &ct).is_err());
    }

    #[tokio::test]
    async fn cipher_for_version_current_returns_same_key() {
        let crypto = test_crypto();
        let same = crypto.cipher_for_version(1).await.expect("current version");
        assert_eq!(same.key_version(), 1);
    }

    #[tokio::test]
    async fn cipher_for_version_old_requires_resolver() {
        let crypto = test_crypto();
        // 无 resolver：旧版本应明确报错（生产路径由 layer_crypto_for 挂载 resolver）
        let err = crypto.cipher_for_version(2).await.unwrap_err();
        assert!(
            err.to_string().contains("rotation resolver"),
            "unexpected error: {err:#}"
        );
    }
}
