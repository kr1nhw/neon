//! M6 key-service mode key management: plaintext DEKs are cached locally in
//! `KeyCache` and fetched from the storage controller via `KeyServiceClient`
//! (`--key-service-url`); nodes never talk to the KMS directly.
//!
//! Serves both safekeeper (WAL-at-rest, per-tenant SK-DK) and pageserver
//! (layer-at-rest, per-tenant PS-DK).
//!
//! M6 起节点不直连 KMS：原直连线（dew / key_manager / key_store / signature /
//! warmup）与 `KmsConfig` 均无生产引用，已随迁移移除；KMS 可用性观测职责
//! 转移给管理面（lakebase-ops，外部组件）。
//!
//! 按文件/功能分批迁入（B2：key_cache / metrics；B6：key_service / health）。

pub mod health;
pub mod key_cache;
pub mod key_service;
mod metrics;

pub use key_cache::{CacheConfig, KeyCache, KeyId};
pub use key_service::{KeyServiceClient, derive_sc_base_url};

use sha2::{Digest, Sha256};

/// Derive the per-tenant `base_iv` (16 bytes) used for safekeeper WAL tweak
/// isolation. Deterministic per tenant; no extra storage required.
pub fn derive_base_iv(tenant_id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"neon-sk-baseiv-v1:");
    hasher.update(tenant_id);
    let digest = hasher.finalize();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&digest[..16]);
    iv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_iv_deterministic_and_isolated() {
        let a = derive_base_iv(&[1; 16]);
        let b = derive_base_iv(&[1; 16]);
        let c = derive_base_iv(&[2; 16]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
