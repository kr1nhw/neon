//! AES-256-GCM-SIV 确定性 AEAD 原语。
//!
//! 用于 pageserver Layer-at-rest：每个 layer blob 是"整块原子加解密"单元，
//! AEAD 天然匹配，且 GCM-SIV 是非ce 误用抗性（nonce-misuse-resistant）构造：
//! 确定性 nonce（由 (key, lsn) 派生）下仍安全，兼容方案 B 的"确定性 tweak"
//! 模型——同一 blob 重加密产出字节一致密文，compaction 可 raw 透传。
//!
//! 相比 AES-GCM：无需随机 nonce 唯一性运维（K8s 文档建议 GCM 密钥每 ~20 万
//! 次写轮换）；AEAD 自带认证（16B tag），防篡改。

use aes_gcm_siv::aead::generic_array::GenericArray;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::Aes256GcmSiv;
use zeroize::Zeroize;

/// GCM-SIV 认证 tag 长度（字节）。
pub const TAG_LEN: usize = 16;
/// GCM-SIV nonce 长度（字节）。
pub const NONCE_LEN: usize = 12;

/// AES-256-GCM-SIV 加密实例（持有预计算的 cipher 实例 + 原始密钥用于 drop 时擦除）。
///
/// cipher 缓存避免每次加解密重复执行密钥扩展；key 保留原始密钥材料，
/// 通过 ZeroizeOnDrop 确保结构体 drop 时密钥被显式清零。
/// （Aes256GcmSiv 内部未启用 aes 的 zeroize feature，不会自行擦除。）
#[derive(Clone)]
pub struct Aes256GcmSivCipher {
    /// 预计算的 cipher 实例。
    cipher: Aes256GcmSiv,
    /// 原始 32B 密钥材料，drop 时通过 ZeroizeOnDrop 自动清零。
    key: [u8; 32],
}

impl Zeroize for Aes256GcmSivCipher {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for Aes256GcmSivCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Aes256GcmSivCipher {
    /// 创建新的 GCM-SIV 密码实例。`key` 为 32 字节 AES-256 密钥。
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256GcmSiv::new_from_slice(key).expect("AES-256 key"),
            key: *key,
        }
    }

    /// 加密：返回 `密文 ‖ tag(16B)`（GCM-SIV 认证 tag 附于密文尾部）。
    ///
    /// `nonce`: 12 字节（本方案由 `(key, lsn)` 确定性派生）；
    /// `aad`: 关联数据（可为空；本方案建议绑定 key/context 防上下文篡改）。
    pub fn encrypt_vec(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        let nonce = GenericArray::from_slice(nonce);
        self.cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .expect("GCM-SIV encryption failed")
    }

    /// 解密：输入 `密文 ‖ tag(16B)`，返回明文；认证失败返回 `Err`。
    pub fn decrypt_vec(
        &self,
        nonce: &[u8; NONCE_LEN],
        ciphertext_and_tag: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, aes_gcm_siv::aead::Error> {
        let nonce = GenericArray::from_slice(nonce);
        self.cipher.decrypt(nonce, Payload { msg: ciphertext_and_tag, aad })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcm_siv_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0x13u8; NONCE_LEN];
        let plaintext = b"neon layer blob payload 0123456789";

        let cipher = Aes256GcmSivCipher::new(&key);
        let ct = cipher.encrypt_vec(&nonce, plaintext, b"aad");
        assert_eq!(ct.len(), plaintext.len() + TAG_LEN);
        assert_ne!(&ct[..plaintext.len()], &plaintext[..]);

        let dec = cipher
            .decrypt_vec(&nonce, &ct, b"aad")
            .expect("decrypt");
        assert_eq!(&dec[..], &plaintext[..]);
    }

    #[test]
    fn gcm_siv_deterministic() {
        let key = [0x42u8; 32];
        let nonce = [0x13u8; NONCE_LEN];
        let plaintext = [0xAAu8; 48];

        let cipher = Aes256GcmSivCipher::new(&key);
        let c1 = cipher.encrypt_vec(&nonce, &plaintext, b"aad");
        let c2 = cipher.encrypt_vec(&nonce, &plaintext, b"aad");
        assert_eq!(c1, c2);
    }

    #[test]
    fn gcm_siv_rejects_tamper() {
        let key = [0x42u8; 32];
        let nonce = [0x13u8; NONCE_LEN];
        let plaintext = [0xAAu8; 32];

        let cipher = Aes256GcmSivCipher::new(&key);
        let mut ct = cipher.encrypt_vec(&nonce, &plaintext, b"aad");
        let ct_len = ct.len();
        ct[0] ^= 1;
        assert!(cipher.decrypt_vec(&nonce, &ct, b"aad").is_err());

        // 错误 AAD（上下文篡改，如 key/LSN 被改）同样拒绝
        ct[0] ^= 1; // 还原密文
        assert!(cipher.decrypt_vec(&nonce, &ct, b"wrong-aad").is_err());
        assert_eq!(ct.len(), ct_len);
    }

    #[test]
    fn gcm_siv_different_nonce() {
        let key = [0x42u8; 32];
        let plaintext = [0xAAu8; 32];
        let cipher = Aes256GcmSivCipher::new(&key);

        let mut n1 = [0u8; NONCE_LEN];
        n1[11] = 1;
        let c1 = cipher.encrypt_vec(&n1, &plaintext, b"");
        let mut n2 = [0u8; NONCE_LEN];
        n2[11] = 2;
        let c2 = cipher.encrypt_vec(&n2, &plaintext, b"");
        assert_ne!(c1, c2);
    }
}
