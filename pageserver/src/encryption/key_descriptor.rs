use crate::encryption::constants::{
    ALGORITHM_AES_256_GCM_SIV, ALGORITHM_UNENCRYPTED,
};

/// 4 字节 KeyDescriptor，前缀于每个加密 Value::bytes。
/// bits[31:24] = algorithm (8 bits): 0=未加密, 3=AES-256-GCM-SIV
/// bits[23:0]  = key_version (24 bits): DbDK 版本号 (0~16M)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyDescriptor(pub u32);

/// 反序列化 KeyDescriptor 失败的错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyDescriptorError {
    /// 输入字节数不足 4 字节。
    TooShort { len: usize },
}

impl std::fmt::Display for KeyDescriptorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(f, "KeyDescriptor requires 4 bytes, got {len}")
            }
        }
    }
}

impl std::error::Error for KeyDescriptorError {}

impl KeyDescriptor {
    /// 编码 algorithm 和 key_version 为 KeyDescriptor
    pub fn encode(algorithm: u8, key_version: u32) -> Self {
        let version_masked = key_version & 0x00FF_FFFF;
        KeyDescriptor(((algorithm as u32) << 24) | version_masked)
    }

    /// 序列化为 4 字节（大端序）
    pub fn to_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// 从 4 字节（大端序）反序列化；输入不足 4 字节时返回错误而不是 panic。
    pub fn from_bytes(b: &[u8]) -> Result<Self, KeyDescriptorError> {
        let src = b
            .get(..4)
            .ok_or_else(|| KeyDescriptorError::TooShort { len: b.len() })?;
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(src);
        Ok(KeyDescriptor(u32::from_be_bytes(bytes)))
    }

    /// 提取 algorithm 字段（bits 31..24）
    pub fn algorithm(self) -> u8 {
        ((self.0 >> 24) & 0xFF) as u8
    }

    /// 提取 key_version 字段（bits 23..0）
    pub fn key_version(self) -> u32 {
        self.0 & 0x00FF_FFFF
    }

    /// 是否为未加密标记
    pub fn is_unencrypted(self) -> bool {
        self.algorithm() == ALGORITHM_UNENCRYPTED
    }

    /// 是否为 AES-256-GCM-SIV 加密（当前 layer blob 默认算法）
    pub fn is_aes_256_gcm_siv(self) -> bool {
        self.algorithm() == ALGORITHM_AES_256_GCM_SIV
    }

    /// 创建未加密标记的 KeyDescriptor（algorithm=0, key_version=0）
    pub fn unencrypted() -> Self {
        KeyDescriptor::encode(ALGORITHM_UNENCRYPTED, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let kd = KeyDescriptor::encode(2, 42);
        assert_eq!(kd.algorithm(), 2);
        assert_eq!(kd.key_version(), 42);

        let bytes = kd.to_bytes();
        let kd2 = KeyDescriptor::from_bytes(&bytes).unwrap();
        assert_eq!(kd, kd2);
    }

    #[test]
    fn from_bytes_rejects_short_input() {
        for len in 0..4 {
            let short = vec![0u8; len];
            assert_eq!(
                KeyDescriptor::from_bytes(&short),
                Err(KeyDescriptorError::TooShort { len })
            );
        }
    }

    #[test]
    fn algorithm_isolation() {
        let kd = KeyDescriptor::encode(0xAB, 0x123456);
        assert_eq!(kd.algorithm(), 0xAB);
        assert_eq!(kd.key_version(), 0x123456);
    }

    #[test]
    fn key_version_max() {
        let kd = KeyDescriptor::encode(2, 0x00FF_FFFF);
        assert_eq!(kd.key_version(), 0x00FF_FFFF);

        // 超出 24 位的部分被截断
        let kd2 = KeyDescriptor::encode(2, 0x0100_0000);
        assert_eq!(kd2.key_version(), 0x0000_0000);
    }

    #[test]
    fn unencrypted_flag() {
        let kd = KeyDescriptor::encode(ALGORITHM_UNENCRYPTED, 0);
        assert!(kd.is_unencrypted());
        assert!(!kd.is_aes_256_gcm_siv());

        let kd2 = KeyDescriptor::encode(ALGORITHM_AES_256_GCM_SIV, 1);
        assert!(!kd2.is_unencrypted());
        assert!(kd2.is_aes_256_gcm_siv());
    }

    #[test]
    fn big_endian_encoding() {
        let kd = KeyDescriptor::encode(0x02, 0x000001);
        let bytes = kd.to_bytes();
        // algorithm=0x02 在最高字节
        assert_eq!(bytes[0], 0x02);
        // key_version=0x000001 在低 3 字节
        assert_eq!(bytes[1], 0x00);
        assert_eq!(bytes[2], 0x00);
        assert_eq!(bytes[3], 0x01);
    }
}
