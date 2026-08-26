//! AES-256-CTR 可寻址流密码原语。
//!
//! 用于 safekeeper WAL-at-rest：CTR 是"按绝对字节位置寻址的流密码"，
//! 任意 16B 块（乃至任意字节区间）都可独立加解密，天然适配追加式、
//! 可随机读的 WAL 字节流（与 MariaDB / pg_tde / CockroachDB / RocksDB 的
//! WAL 与 SST 加密选型一致）。
//!
//! 用法：调用方把 16B counter 初始值（WAL 侧由 segment_id/base_iv/块位置
//! 派生）交给本原语，后续每 16B 块 counter 递增 1，即：
//! `CT(p) = AES256_enc(counter + i) XOR p_i`。

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// AES-256-CTR 加密实例（持有 32B 密钥）。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Aes256CtrCipher {
    key: [u8; 32],
}

impl Aes256CtrCipher {
    /// 创建新的 CTR 密码实例。`key` 为 32 字节 AES-256 密钥。
    pub fn new(key: &[u8; 32]) -> Self {
        Self { key: *key }
    }

    /// 就地加/解密（CTR 是对称的，加解密同一函数）。
    ///
    /// `counter`: 16 字节 counter 初始值（WAL 侧由 segment_id/base_iv/块位置派生）；
    /// 每 16 字节 counter 递增 1。`data` 可为任意长度（无需 16B 对齐）。
    pub fn apply_keystream(&self, counter: &[u8; 16], data: &mut [u8]) {
        let mut cipher = ctr::Ctr128BE::<Aes256>::new_from_slices(&self.key, counter)
            .expect("AES-256-CTR key/counter sizes are fixed");
        cipher.apply_keystream(data);
    }

    /// 加密（等价于 [`Self::apply_keystream`]）。
    pub fn encrypt(&self, counter: &[u8; 16], data: &mut [u8]) {
        self.apply_keystream(counter, data);
    }

    /// 解密（等价于 [`Self::apply_keystream`]）。
    pub fn decrypt(&self, counter: &[u8; 16], data: &mut [u8]) {
        self.apply_keystream(counter, data);
    }

    /// 从 keystream 的绝对字节偏移 `byte_offset` 开始加/解密（可寻址）。
    ///
    /// `counter` 是位置 0 的 counter 初始值；`byte_offset` 为相对该 counter
    /// 的字节偏移（0-based）。这样任意 LSN/偏移的切片都可以独立加解密，
    /// 无需读整段数据（CockroachDB 依赖的同类 seekable 性质）。
    pub fn apply_keystream_at(
        &self,
        counter: &[u8; 16],
        byte_offset: u64,
        data: &mut [u8],
    ) {
        let mut cipher = ctr::Ctr128BE::<Aes256>::new_from_slices(&self.key, counter)
            .expect("AES-256-CTR key/counter sizes are fixed");
        cipher.seek(byte_offset);
        cipher.apply_keystream(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctr_roundtrip() {
        let key = [0x42u8; 32];
        let counter = [0x13u8; 16];
        let plaintext = b"hello neon wal encryption 0123456789abcdef";

        let cipher = Aes256CtrCipher::new(&key);
        let mut data = plaintext.to_vec();
        cipher.encrypt(&counter, &mut data);
        assert_ne!(&data[..], &plaintext[..]);

        cipher.decrypt(&counter, &mut data);
        assert_eq!(&data[..], &plaintext[..]);
    }

    #[test]
    fn ctr_roundtrip_unaligned() {
        let key = [0x5au8; 32];
        let counter = [0x00u8; 16];
        let plaintext = [0xAAu8; 37]; // 2 个完整块 + 5 字节尾部，无需 CTS

        let cipher = Aes256CtrCipher::new(&key);
        let mut data = plaintext.to_vec();
        cipher.encrypt(&counter, &mut data);
        assert_eq!(data.len(), plaintext.len());
        assert_ne!(&data[..], &plaintext[..]);

        cipher.decrypt(&counter, &mut data);
        assert_eq!(&data[..], &plaintext[..]);
    }

    #[test]
    fn ctr_is_seekable_per_block() {
        // 关键性质：同一 counter 位置加密/解密独立于前后字节，支持随机读切片。
        let key = [0x2du8; 32];
        let cipher = Aes256CtrCipher::new(&key);
        let plaintext: Vec<u8> = (0..64u8).collect();

        // 整体加密
        let mut whole = plaintext.clone();
        cipher.encrypt(&[0u8; 16], &mut whole);

        // 只加密第二个 16B 块，结果应与整体加密的对应切片一致
        let mut block = plaintext[16..32].to_vec();
        let mut counter = [0u8; 16];
        counter[15] = 1; // counter 初始值 +1
        cipher.encrypt(&counter, &mut block);
        assert_eq!(&block[..], &whole[16..32]);
    }

    #[test]
    fn ctr_block_boundary_identity() {
        // 整块 64B 加密的第 2 个块，应与"单块 + counter+1"加密一致。
        let key = [0x11u8; 32];
        let cipher = Aes256CtrCipher::new(&key);
        let plaintext: Vec<u8> = (0..64u8).collect();
        let mut whole = plaintext.clone();
        let mut init = [0u8; 16];
        init[12] = 0x11;
        init[15] = 0x10;
        cipher.encrypt(&init, &mut whole);

        let mut counter = [0u8; 16];
        counter.copy_from_slice(&init);
        counter[15] = 0x11;
        let mut block = plaintext[16..32].to_vec();
        cipher.encrypt(&counter, &mut block);
        eprintln!("whole[16..32]={:02x?}", &whole[16..32]);
        eprintln!("single block  ={:02x?}", block);
        assert_eq!(&block[..], &whole[16..32], "16B 块独立加密应逐字节一致");

        // 反向解密也应一致
        let mut dec_block = whole[16..32].to_vec();
        cipher.decrypt(&counter, &mut dec_block);
        assert_eq!(&dec_block[..], &plaintext[16..32]);
    }

    #[test]
    fn ctr_different_counter() {
        let key = [0x42u8; 32];
        let plaintext = [0xAAu8; 32];
        let cipher = Aes256CtrCipher::new(&key);

        let mut data1 = plaintext.to_vec();
        cipher.encrypt(&[0x13u8; 16], &mut data1);

        let mut data2 = plaintext.to_vec();
        cipher.encrypt(&[0x14u8; 16], &mut data2);

        assert_ne!(data1, data2);
    }

    #[test]
    fn ctr_seek_matches_continuous() {
        let key = [0x33u8; 32];
        let counter = [0x11u8; 16];
        let plaintext: Vec<u8> = (0..80u8).collect();
        let cipher = Aes256CtrCipher::new(&key);

        let mut whole = plaintext.clone();
        cipher.encrypt(&counter, &mut whole);

        // 从偏移 20 开始加解密 16 字节，应与整体加密的对应切片一致
        let mut slice = plaintext[20..36].to_vec();
        cipher.apply_keystream_at(&counter, 20, &mut slice);
        assert_eq!(&slice[..], &whole[20..36]);

        // seek 解密还原
        cipher.apply_keystream_at(&counter, 20, &mut slice);
        assert_eq!(&slice[..], &plaintext[20..36]);
    }
}
