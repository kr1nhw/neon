//! 统一加密模块。
//!
//! - `layer` / `key_descriptor` / `constants`：方案 B（layer blob 读写边界
//!   GCM-SIV 加密）的生产路径，随 pageserver 编译；
//! - M0 / 方案 A（walingest/GetPage）历史实现与 XTS 原语已随方案移除删除
//!   （见 neon-encryption-doc design.md 附录 A），不再保留 testing 回归测试。

pub mod constants;
pub mod layer;
pub mod key_descriptor;
