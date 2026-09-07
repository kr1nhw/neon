//! Core encryption types and logic for Safekeeper WAL encryption
//!
//! This module provides AES-256-CTR encryption/decryption for WAL byte streams
//! (决策记录：U-1 / SK-0a 修订，2026-08-18；详见
//! `docs/unified-encryption/algorithm-review.md`)。Key design decisions:
//! - Per-tenant encryption (one SK-DK per tenant)
//! - Counter derivation: `(segment_id ⊕ base_iv)[12B] || block_index u32 BE[4B]`，
//!   块位置即 counter 值（CTR 可寻址流密码，任意块位置可独立加解密）
//! - Length-preserving (ciphertext length = plaintext length)
//! - 任意长度数据均可处理，无 16B 对齐/CTS 限制，经由共享
//!   `neon_encryption::ctr::Aes256CtrCipher`

use neon_encryption::ctr::Aes256CtrCipher;
use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SK-DK：per-tenant WAL 数据密钥。
///
/// AES-256-CTR 使用单个 256-bit 密钥（32B）；M6 起 DEK 固定 32B，
/// 不再保留 64B k1‖k2 兼容。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SkDk {
    k1: [u8; 32],
}

impl SkDk {
    /// Create a new SK-DK from a 32-byte key
    pub fn new(k1: [u8; 32]) -> Self {
        Self { k1 }
    }

    /// Create from a 32-byte array
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { k1: bytes }
    }

    /// Convert to a 32-byte array
    pub fn to_bytes(&self) -> [u8; 32] {
        self.k1
    }

    /// Get a reference to the key bytes.
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.k1
    }
}

/// Per-tenant isolation value (16 bytes)
///
/// Ensures different tenants have completely separate tweak spaces,
/// preventing cross-tenant ciphertext correlation analysis.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BaseIv(pub [u8; 16]);

impl BaseIv {
    pub fn new(iv: [u8; 16]) -> Self {
        Self(iv)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// WAL segment size (16 MB)
pub const WAL_SEGMENT_SIZE: u64 = 16 * 1024 * 1024;

/// M4：加密 WAL segment 的明文版本前缀长度（`[magic "NEK1" 4B][key_version u32 BE 4B]`）。
/// 前缀在 segment 文件创建时写入一次。
pub const WAL_SEGMENT_PREFIX_LEN: usize = 8;

/// 加密 segment 前缀魔数。
pub const WAL_SEGMENT_MAGIC: [u8; 4] = *b"NEK1";

/// 明文 segment 的 XLOG 页魔数高字节。
///
/// `XLOG_PAGE_MAGIC` 随 PG 主版本变化（小端磁盘存储 → 前两字节为 `{lo, 0xD1}`）：
/// - PG 14: `0xD10D` → `0D D1`
/// - PG 15: `0xD110` → `10 D1`
/// - PG 16: `0xD113` → `13 D1`
/// - PG 17: `0xD116` → `16 D1`
///
/// 高字节在所有受支持版本中恒为 `0xD1`。safekeeper 服务多版本 PG 时间线，
/// 因此不能写死单一 magic；`detect_segment_encryption` 需接受任一已知版本
/// 的低字节。
const XLOG_PAGE_MAGIC_HIGH_BYTE: u8 = 0xD1;

/// 各受支持 PG 主版本的 `XLOG_PAGE_MAGIC` 低字节（小端存储时位于段头首字节）。
const XLOG_PAGE_MAGIC_KNOWN_LOW_BYTES: [u8; 4] = [0x0D, 0x10, 0x13, 0x16];

/// segment 加密形态检测结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentEncryption {
    /// 明文 segment（未加密）。
    Plaintext,
    /// 加密 segment（`prefix_len` = 需跳过的明文前缀长度，`version` = 密钥版本）。
    Encrypted { version: u32, prefix_len: usize },
}

/// 编码 segment 明文版本前缀。
pub fn encode_segment_prefix(version: u32) -> [u8; WAL_SEGMENT_PREFIX_LEN] {
    let mut prefix = [0u8; WAL_SEGMENT_PREFIX_LEN];
    prefix[..4].copy_from_slice(&WAL_SEGMENT_MAGIC);
    prefix[4..].copy_from_slice(&version.to_be_bytes());
    prefix
}

/// 检测 segment 加密形态（传入文件头若干字节，≥ 8 字节最佳）。
///
/// - `"NEK1"` → 新格式加密 segment，版本取 `[4..8]`，数据从偏移 8 开始；
/// - XLOG 魔数 → 明文 segment；
/// - 其他 → 无法识别的 segment 头，返回错误（不再按旧格式 v1 猜测）。
pub fn detect_segment_encryption(head: &[u8]) -> Result<SegmentEncryption, EncryptionError> {
    // NEK1 self-describes a new-format encrypted segment, whose 8-byte
    // plaintext prefix (magic + key version) is part of the format contract.
    // A shorter head means the segment file is truncated/corrupt; surface an
    // error instead of silently defaulting to version 1.
    if head.len() >= 4 && head[..4] == WAL_SEGMENT_MAGIC {
        if head.len() < WAL_SEGMENT_PREFIX_LEN {
            return Err(EncryptionError::TruncatedSegmentHeader(head.len()));
        }
        let version = u32::from_be_bytes(head[4..8].try_into().unwrap());
        Ok(SegmentEncryption::Encrypted {
            version,
            prefix_len: WAL_SEGMENT_PREFIX_LEN,
        })
    } else if head.len() >= 2
        && head[1] == XLOG_PAGE_MAGIC_HIGH_BYTE
        && XLOG_PAGE_MAGIC_KNOWN_LOW_BYTES.contains(&head[0])
    {
        Ok(SegmentEncryption::Plaintext)
    } else {
        Err(EncryptionError::UnsupportedSegmentFormat)
    }
}

/// Derive segment_id from timeline_id and segment number
///
/// segment_id (8 bytes) = timeline_id (4 bytes) || segment_number (4 bytes)
pub fn derive_segment_id(timeline_id: [u8; 4], segment_number: u64) -> [u8; 8] {
    let mut segment_id = [0u8; 8];
    segment_id[0..4].copy_from_slice(&timeline_id);
    segment_id[4..8].copy_from_slice(&(segment_number as u32).to_be_bytes());
    segment_id
}

/// Derive the CTR counter value for a WAL block at `block_index`.
///
/// counter[16B] = (segment_id ⊕ base_iv)[12B] || block_index u32 BE[4B]
///
/// 前 12B 是 per-segment 固定 nonce（segment_id 区分 timeline/segment，base_iv
/// 提供 per-tenant 隔离）；后 4B 是真正的 32-bit counter——**块位置即 counter
/// 值**。CTR 引擎对后续每 16B 块将 counter 递增 1，因此任意块位置读写的
/// keystream 只取决于绝对字节位置（可寻址），任意切片可独立解密。
///
/// `block_index` 是 segment 内 16B 块号，按 `(lsn % WAL_SEGMENT_SIZE) / 16`
/// 计算；segment 上限远小于 u32 counter 空间（16MiB segment = 1Mi 块）。
pub fn derive_counter(segment_id: &[u8; 8], block_index: u64, base_iv: &BaseIv) -> [u8; 16] {
    let mut counter = [0u8; 16];
    counter[0..8].copy_from_slice(segment_id);
    for i in 0..8 {
        counter[i] ^= base_iv.0[i];
    }
    counter[8..12].copy_from_slice(&base_iv.0[8..12]);
    counter[12..16].copy_from_slice(&(block_index as u32).to_be_bytes());
    counter
}

/// Encryption/decryption trait for WAL data
pub trait WalCrypto: Send + Sync + std::fmt::Debug {
    fn encrypt(&self, lsn: u64, plaintext: &[u8]) -> Result<Vec<u8>, EncryptionError>;
    fn decrypt(&self, lsn: u64, ciphertext: &[u8]) -> Result<Vec<u8>, EncryptionError>;
    /// 本 crypto 实例对应的数据密钥版本（写入 segment 前缀用）。
    fn key_version(&self) -> u32;
}

/// Adapter that wraps a `WalCrypto` trait object as a `postgres_ffi::WalDecryptor`.
///
/// This is needed because Rust (stable) doesn't support trait object upcasting
/// from `&dyn WalCrypto` to `&dyn postgres_ffi::WalDecryptor`, even with a
/// blanket impl. The adapter bridges the two trait hierarchies.
pub struct WalCryptoDecryptorAdapter {
    crypto: Arc<dyn WalCrypto>,
}

impl WalCryptoDecryptorAdapter {
    pub fn new(crypto: Arc<dyn WalCrypto>) -> Self {
        Self { crypto }
    }
}

impl postgres_ffi::WalDecryptor for WalCryptoDecryptorAdapter {
    fn decrypt(&self, lsn: u64, ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.crypto
            .decrypt(lsn, ciphertext)
            .map_err(|e| anyhow::anyhow!("WAL decryption failed: {:?}", e))
    }
}

/// Encryption errors
#[derive(Debug, thiserror::Error)]
pub enum EncryptionError {
    #[error("Invalid key length: expected 32 bytes, got {0}")]
    InvalidKeyLength(usize),

    #[error("Invalid counter length: expected 16 bytes, got {0}")]
    InvalidCounterLength(usize),

    #[error("Data too short: minimum 16 bytes required, got {0}")]
    DataTooShort(usize),

    #[error("AES-CTR encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("AES-CTR decryption failed: {0}")]
    DecryptionFailed(String),

    #[error(
        "truncated encrypted segment header: NEK1 magic present but only {0} bytes read (need at least 8)"
    )]
    TruncatedSegmentHeader(usize),

    #[error(
        "unrecognized WAL segment header: neither NEK1 magic nor XLOG page magic; legacy M1 prefixless encrypted segments are no longer supported"
    )]
    UnsupportedSegmentFormat,
}

/// Core AES-256-CTR WAL crypto engine (production path).
///
/// 通用 CTR 引擎：以 SK-DK + per-tenant base_iv + timeline 派生 counter，
/// 生产经 [`KmsWalCrypto`] 使用 key-service 拉取的真实 DataKey；`test_default()`
/// 提供固定测试密钥构造（仅 `cfg(test)`，不得出现在默认/生产路径）。
pub struct CtrWalCrypto {
    sk_dk: SkDk,
    base_iv: BaseIv,
    timeline_id: [u8; 4],
}

impl std::fmt::Debug for CtrWalCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrWalCrypto")
            .finish_non_exhaustive()
    }
}

impl CtrWalCrypto {
    /// Create a new CTR crypto instance.
    pub fn new(sk_dk: SkDk, base_iv: BaseIv, timeline_id: [u8; 4]) -> Self {
        Self {
            sk_dk,
            base_iv,
            timeline_id,
        }
    }

    /// Create a test instance with hardcoded default values.
    ///
    /// 硬编码密钥仅用于单元测试（`cfg(test)`），不得出现在默认/生产路径。
    #[cfg(test)]
    pub fn test_default() -> Self {
        let sk_dk = SkDk::new([0x42; 32]);
        let base_iv = BaseIv::new([0x11; 16]);
        let timeline_id = [0x01, 0x02, 0x03, 0x04];
        Self::new(sk_dk, base_iv, timeline_id)
    }

    /// Calculate segment number from LSN
    fn segment_number(&self, lsn: u64) -> u64 {
        lsn / WAL_SEGMENT_SIZE
    }

    /// Calculate block index from LSN
    fn block_index(&self, lsn: u64) -> u64 {
        (lsn % WAL_SEGMENT_SIZE) / 16
    }
}

impl WalCrypto for CtrWalCrypto {
    fn key_version(&self) -> u32 {
        neon_encryption::key::DEK_VERSION
    }

    fn encrypt(&self, lsn: u64, plaintext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        if plaintext.is_empty() {
            return Err(EncryptionError::DataTooShort(0));
        }

        let segment_number = self.segment_number(lsn);
        let segment_id = derive_segment_id(self.timeline_id, segment_number);
        let cipher = Aes256CtrCipher::new(self.sk_dk.key_bytes());
        let mut ciphertext = plaintext.to_vec();

        let base_block = self.block_index(lsn);
        let counter = derive_counter(&segment_id, base_block, &self.base_iv);
        // keystream 按绝对字节位置取（16B 块内偏移 lsn%16）：保证全段
        // keystream 跨记录/跨写入 buffer 连续，任意位置的分块都可独立解密
        // （interpreted/vanilla WAL 流式读取缺陷的修复）。
        let byte_offset = (lsn % 16) as u64;
        cipher.apply_keystream_at(&counter, byte_offset, &mut ciphertext);

        Ok(ciphertext)
    }

    fn decrypt(&self, lsn: u64, ciphertext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        if ciphertext.is_empty() {
            return Err(EncryptionError::DataTooShort(0));
        }

        let segment_number = self.segment_number(lsn);
        let segment_id = derive_segment_id(self.timeline_id, segment_number);
        let cipher = Aes256CtrCipher::new(self.sk_dk.key_bytes());
        let mut plaintext = ciphertext.to_vec();

        let base_block = self.block_index(lsn);
        let counter = derive_counter(&segment_id, base_block, &self.base_iv);
        let byte_offset = (lsn % 16) as u64;
        cipher.apply_keystream_at(&counter, byte_offset, &mut plaintext);

        Ok(plaintext)
    }
}

/// Key-service-backed WAL crypto.
///
/// Wraps a per-tenant `DataKey` (fetched from the storage controller via the
/// M6 key service, `--key-service-url`) in the same AES-256-CTR engine used by
/// [`CtrWalCrypto`]. The `base_iv` is derived per tenant, so different
/// tenants get disjoint counter spaces.
pub struct KmsWalCrypto {
    inner: CtrWalCrypto,
    key_version: u32,
}

impl std::fmt::Debug for KmsWalCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KmsWalCrypto").finish_non_exhaustive()
    }
}

impl KmsWalCrypto {
    /// Create a key-service-backed WAL crypto for one timeline of a tenant.
    ///
    /// `data_key` is the tenant-scoped SK-DK; `base_iv` is the per-tenant
    /// 16-byte isolation value; `timeline_id` (first 4 bytes of the Neon
    /// timeline ID) participates in tweak derivation.
    pub fn new(
        data_key: &neon_encryption::key::DataKey,
        base_iv: [u8; 16],
        timeline_id: [u8; 4],
    ) -> Self {
        let sk_dk = SkDk::from_bytes(data_key.to_bytes());
        Self {
            inner: CtrWalCrypto::new(sk_dk, BaseIv::new(base_iv), timeline_id),
            key_version: data_key.version,
        }
    }
}

impl WalCrypto for KmsWalCrypto {
    fn encrypt(&self, lsn: u64, plaintext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        self.inner.encrypt(lsn, plaintext)
    }

    fn decrypt(&self, lsn: u64, ciphertext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        self.inner.decrypt(lsn, ciphertext)
    }

    fn key_version(&self) -> u32 {
        self.key_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_segment_id() {
        let timeline_id = [0x01, 0x02, 0x03, 0x04];
        let segment_number = 42u64;
        let segment_id = derive_segment_id(timeline_id, segment_number);

        assert_eq!(segment_id[0..4], timeline_id);
        assert_eq!(segment_id[4..8], 42u32.to_be_bytes());
    }

    #[test]
    fn test_derive_counter() {
        let segment_id = [0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x2A];
        let block_index = 100u64;
        let base_iv = BaseIv::new([0x11; 16]);

        let counter = derive_counter(&segment_id, block_index, &base_iv);

        assert_eq!(counter.len(), 16);
        for i in 0..8 {
            assert_eq!(counter[i], segment_id[i] ^ 0x11);
        }
        assert_eq!(&counter[8..12], &[0x11; 4]);
        assert_eq!(&counter[12..16], &100u32.to_be_bytes());
    }

    #[test]
    fn test_segment_prefix_roundtrip() {
        let prefix = encode_segment_prefix(2);
        assert_eq!(&prefix[..4], &WAL_SEGMENT_MAGIC);
        assert_eq!(u32::from_be_bytes(prefix[4..].try_into().unwrap()), 2);

        assert_eq!(
            detect_segment_encryption(&prefix).unwrap(),
            SegmentEncryption::Encrypted {
                version: 2,
                prefix_len: WAL_SEGMENT_PREFIX_LEN
            }
        );
    }

    #[test]
    fn test_detect_plaintext_xlog_magic() {
        // PG 17: XLOG_PAGE_MAGIC = 0xD116，小端存储 → 前两字节 16 D1。
        // 各受支持 PG 版本（14=0D, 15=10, 16=13, 17=16）的明文段头都应识别为 Plaintext。
        for low in XLOG_PAGE_MAGIC_KNOWN_LOW_BYTES {
            let head = [low, XLOG_PAGE_MAGIC_HIGH_BYTE, 0x00, 0x00];
            assert_eq!(
                detect_segment_encryption(&head).unwrap(),
                SegmentEncryption::Plaintext
            );
        }
    }

    #[test]
    fn test_detect_unknown_head_errors() {
        // 既非 NEK1 也非 XLOG 魔数的头部是未知/损坏格式，必须报错，
        // 不再按旧格式 M1 静默假设 version=1。
        let head = [0xA3, 0x7F, 0x11, 0x55];
        assert!(matches!(
            detect_segment_encryption(&head),
            Err(EncryptionError::UnsupportedSegmentFormat)
        ));
        // 空头部同样报错。
        assert!(matches!(
            detect_segment_encryption(&[]),
            Err(EncryptionError::UnsupportedSegmentFormat)
        ));
    }

    #[test]
    fn test_detect_truncated_nek1_errors() {
        // NEK1 magic without the full 8-byte prefix must be an error, not a
        // silent fallback to version 1 (truncated/corrupt segment).
        let mut head = [0u8; WAL_SEGMENT_PREFIX_LEN];
        head[..4].copy_from_slice(&WAL_SEGMENT_MAGIC);
        for len in 4..WAL_SEGMENT_PREFIX_LEN {
            assert!(matches!(
                detect_segment_encryption(&head[..len]),
                Err(EncryptionError::TruncatedSegmentHeader(_))
            ));
        }
    }

    #[test]
    fn test_sk_dk_roundtrip() {
        let k1 = [0x42; 32];
        let sk_dk = SkDk::new(k1);

        let bytes = sk_dk.to_bytes();
        let recovered = SkDk::from_bytes(bytes);

        assert_eq!(recovered.key_bytes(), &k1);
    }

    #[test]
    fn test_hardcoded_crypto_encrypt_decrypt() {
        let crypto = CtrWalCrypto::test_default();

        let lsn = 0x1000u64;
        let plaintext = b"Hello, WAL encryption!";

        let ciphertext = crypto.encrypt(lsn, plaintext).unwrap();
        assert_ne!(ciphertext.as_slice(), plaintext);

        let decrypted = crypto.decrypt(lsn, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hardcoded_crypto_different_lsn() {
        let crypto = CtrWalCrypto::test_default();

        let plaintext = b"Test data for different LSN";

        let ciphertext1 = crypto.encrypt(0x1000, plaintext).unwrap();
        let ciphertext2 = crypto.encrypt(0x2000, plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);
    }

    #[test]
    fn test_hardcoded_crypto_non_16byte_aligned() {
        let crypto = CtrWalCrypto::test_default();

        let lsn = 0x1000u64;
        let plaintext = b"This is 25 bytes long"; // Not 16-byte aligned

        let ciphertext = crypto.encrypt(lsn, plaintext).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len());

        let decrypted = crypto.decrypt(lsn, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hardcoded_crypto_large_data() {
        let crypto = CtrWalCrypto::test_default();

        let lsn = 0x1000u64;
        let plaintext = vec![0xAB; 1024]; // 1KB

        let ciphertext = crypto.encrypt(lsn, &plaintext).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len());

        let decrypted = crypto.decrypt(lsn, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hardcoded_crypto_empty_data_errors() {
        let crypto = CtrWalCrypto::test_default();

        let lsn = 0x1000u64;
        let result = crypto.encrypt(lsn, b"");
        assert!(matches!(result, Err(EncryptionError::DataTooShort(0))));
        let result = crypto.decrypt(lsn, b"");
        assert!(matches!(result, Err(EncryptionError::DataTooShort(0))));
    }

    #[test]
    fn test_hardcoded_crypto_short_unaligned_data() {
        // 8B（非 16 倍数）+ 非 16B 对齐 LSN：可寻址 CTR 下应正常往返。
        let crypto = CtrWalCrypto::test_default();

        let lsn = 0x1008u64; // 块内字节偏移 8
        let plaintext = b"12345678";

        let ciphertext = crypto.encrypt(lsn, plaintext).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len());
        let decrypted = crypto.decrypt(lsn, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_hardcoded_crypto_stream_continuity_across_buffers() {
        // 写入端按记录逐 buffer 加密，读取端按任意分块解密：keystream 必须
        // 按绝对位置连续（记录长度非 16 倍数、跨记录边界时也不例外）。
        let crypto = CtrWalCrypto::test_default();

        let start = 0x1000u64;
        let rec1 = b"record one payload 123"; // 22B，非 16 倍数
        let rec2 = b"second record starts mid-block";
        let lsn2 = start + rec1.len() as u64;

        let mut stream = crypto.encrypt(start, rec1).unwrap();
        stream.extend_from_slice(&crypto.encrypt(lsn2, rec2).unwrap());

        let mut expected = Vec::new();
        expected.extend_from_slice(rec1);
        expected.extend_from_slice(rec2);

        // 按 16B 分块（任意起点）逐步解密，应与原文拼接一致。
        let mut got = Vec::new();
        let mut pos = start;
        for chunk in stream.chunks(16) {
            let pt = crypto.decrypt(pos, chunk).unwrap();
            got.extend_from_slice(&pt);
            pos += chunk.len() as u64;
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn test_hardcoded_crypto_seekable_random_read() {
        // CTR 关键性质：任意 16B 块可独立加解密，与前后内容无关
        // （safekeeper 按 LSN 随机读 WAL 切片的语义保证）。
        let crypto = CtrWalCrypto::test_default();
        let lsn = 0x1000u64;
        let plaintext: Vec<u8> = (0..64u8).collect();

        // 整体加密
        let whole = crypto.encrypt(lsn, &plaintext).unwrap();

        // 只解密第二个 16B 块对应的 LSN 范围（lsn+16 起 16B）。
        // 关键：keystream 只取决于该位置的 block_index（= counter 值）。
        let block_ct = &whole[16..32];
        let block_pt = crypto.decrypt(lsn + 16, block_ct).unwrap();
        assert_eq!(&block_pt[..], &plaintext[16..32]);
    }

    #[test]
    fn test_kms_wal_crypto_roundtrip() {
        let data_key = neon_encryption::key::DataKey::new(
            [0x42; 32],
            neon_encryption::key::DEK_VERSION,
        );
        let crypto = KmsWalCrypto::new(&data_key, [0x11; 16], [0x01, 0x02, 0x03, 0x04]);

        let lsn = 0x1000u64;
        let plaintext = b"KMS-backed WAL encryption roundtrip!";
        let ciphertext = crypto.encrypt(lsn, plaintext).unwrap();
        assert_ne!(ciphertext.as_slice(), plaintext);
        assert_eq!(ciphertext.len(), plaintext.len());

        let decrypted = crypto.decrypt(lsn, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
