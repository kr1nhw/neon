//! Neon DB-level encryption shared primitives.
//!
//! This crate provides the shared cipher primitives used by both the
//! pageserver (layer encryption) and safekeeper (WAL encryption):
//!
//! - `ctr`: AES-256-CTR（可寻址流密码，用于 safekeeper WAL-at-rest）
//! - `gcm_siv`: AES-256-GCM-SIV（确定性 AEAD，用于 pageserver layer blob）
//!
//! Each consumer derives its own counter/nonce and manages its own
//! keys; only the cipher primitives are shared.

pub mod ctr;
pub mod gcm_siv;
pub mod key;
