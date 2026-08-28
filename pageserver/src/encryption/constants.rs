//! Layer blob 加密格式常量（方案 B）。
//!
//! 仅保留生产路径使用的格式常量；M0 / 方案 A 相关的页面布局、DbDK、XTS
//! 等常量已随遗留模块删除，XTS 算法标识也不再保留。

/// KeyDescriptor 长度（字节）
pub const KEY_DESCRIPTOR_LEN: usize = 4;

/// 算法标识：未加密
pub const ALGORITHM_UNENCRYPTED: u8 = 0;

/// 算法标识：AES-256-GCM-SIV（确定性 AEAD，layer blob 当前格式）
pub const ALGORITHM_AES_256_GCM_SIV: u8 = 3;

// 算法 ID 1、2 保留（历史 GCM 设计 / AES-256-XTS，均未部署），不占用。

/// GCM-SIV nonce 长度（字节），由 `(key, lsn)` 确定性派生
pub const GCM_SIV_NONCE_LEN: usize = 12;

/// GCM-SIV 认证 tag 长度（字节），附于密文尾部
pub const GCM_SIV_TAG_LEN: usize = 16;
