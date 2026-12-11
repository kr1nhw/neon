//! 拒绝计数库级 `db_id` 标签的取值域收敛。
//!
//! 库名来自未认证客户端的 StartupMessage（单条报文上限 10240 字节），是无界基数：动态标签
//! 的每个新取值都会常驻进程标签表。因此进标签前先按白名单净化、限长
//! [`MAX_DB_LABEL_BYTES`]，再按 [`MAX_DB_LABEL_VALUES`] 给取值域封顶（超出归并到
//! [`OTHER_DB_LABEL`]），库未确定或取值不合法时落占位 [`UNKNOWN_DB_LABEL`]。
//!
//! 登记过的取值只泄漏一次（`&'static str`，树内最多 [`MAX_DB_LABEL_VALUES`] 条、单条
//! [`MAX_DB_LABEL_BYTES`] 字节），之后每次记账只做只读比较，不再分配。

use std::sync::OnceLock;

use parking_lot::Mutex;

/// 库未确定（未认证并发上限时还没有 StartupMessage）或取值不合法时的标签占位。
pub(crate) const UNKNOWN_DB_LABEL: &str = "-";

/// 取值域封顶后的归并桶。
pub(crate) const OTHER_DB_LABEL: &str = "other";

/// 单个标签取值的长度上限（字节，对齐 PostgreSQL 标识符上限）。
const MAX_DB_LABEL_BYTES: usize = 63;

/// 标签取值域上限（不同库名的条数）。
const MAX_DB_LABEL_VALUES: usize = 256;

/// 有界取值的库级标签解析器：已登记取值原样返回，超出取值域的新取值归 [`OTHER_DB_LABEL`]。
struct DbLabelBounds {
    known: Vec<&'static str>,
}

impl DbLabelBounds {
    const fn new() -> Self {
        Self { known: Vec::new() }
    }

    /// 解析一次标签取值（生产上每个拒绝事件一次，命中已登记取值时无分配）。
    fn resolve(&mut self, db_id: &str) -> &'static str {
        let Some(clean) = sanitize_db_label(db_id) else {
            return UNKNOWN_DB_LABEL;
        };
        if let Some(found) = self.known.iter().find(|value| **value == clean).copied() {
            return found;
        }
        if self.known.len() >= MAX_DB_LABEL_VALUES {
            return OTHER_DB_LABEL;
        }
        let leaked: &'static str = Box::leak(clean.to_owned().into_boxed_str());
        self.known.push(leaked);
        leaked
    }
}

fn registry() -> &'static Mutex<DbLabelBounds> {
    static REGISTRY: OnceLock<Mutex<DbLabelBounds>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(DbLabelBounds::new()))
}

/// 返回拒绝计数的 `db_id` 标签取值（进程内取值域见模块文档）。
pub(crate) fn bounded_db_label(db_id: &str) -> &'static str {
    registry().lock().resolve(db_id)
}

/// 库名白名单净化：只接受 `[A-Za-z0-9_.-]`、长度 1—[`MAX_DB_LABEL_BYTES`] 字节。
///
/// 含白名单外字符时整值判为不可用（不做逐字符删除，避免 `db;x` 与 `dbx` 撞成同一个标签）。
fn sanitize_db_label(db_id: &str) -> Option<&str> {
    let value = db_id.trim();
    if value.is_empty() || value == UNKNOWN_DB_LABEL || value.len() > MAX_DB_LABEL_BYTES {
        return None;
    }
    let allowed = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    allowed.then_some(value)
}

#[cfg(test)]
mod tests {
    use super::{
        DbLabelBounds, MAX_DB_LABEL_VALUES, OTHER_DB_LABEL, UNKNOWN_DB_LABEL, bounded_db_label,
    };

    /// 取值域封顶与白名单：用独立实例验证，避免与其它用例争用进程级单例的取值域。
    #[test]
    fn invalid_names_fall_back_to_the_placeholder() {
        let mut bounds = DbLabelBounds::new();
        assert_eq!(bounds.resolve("-"), UNKNOWN_DB_LABEL);
        assert_eq!(bounds.resolve(""), UNKNOWN_DB_LABEL);
        assert_eq!(bounds.resolve("   "), UNKNOWN_DB_LABEL);
        // 白名单外字符整值不可用：不能被净化成另一个库名。
        assert_eq!(bounds.resolve("db;drop"), UNKNOWN_DB_LABEL);
        assert_eq!(bounds.resolve("db\"} 1"), UNKNOWN_DB_LABEL);
        // 10KB 的客户端可控库名超长 → 落占位，不能原样进标签。
        assert_eq!(bounds.resolve(&"d".repeat(10240)), UNKNOWN_DB_LABEL);
        // 合法库名原样返回，且重复解析保持同一取值。
        assert_eq!(bounds.resolve("db-42"), "db-42");
        assert_eq!(bounds.resolve("db-42"), "db-42");
    }

    #[test]
    fn value_domain_is_capped_after_the_limit() {
        let mut bounds = DbLabelBounds::new();
        for index in 0..MAX_DB_LABEL_VALUES {
            let name = format!("db_{index}");
            // 前 MAX_DB_LABEL_VALUES 个库名全部登记成功。
            assert_eq!(bounds.resolve(&name), name.as_str());
        }
        // 封顶后新库名归并到 `other`，动态标签的取值个数不再增长。
        assert_eq!(bounds.resolve("still_new_db"), OTHER_DB_LABEL);
        // 已登记的取值不受封顶影响。
        assert_eq!(bounds.resolve("db_0"), "db_0");
    }

    /// 进程级入口只做净化与占位判定（取值域由上面的独立实例用例覆盖）。
    #[test]
    fn process_wide_entry_sanitizes_client_input() {
        assert_eq!(bounded_db_label("-"), UNKNOWN_DB_LABEL);
        assert_eq!(bounded_db_label(&"d".repeat(10240)), UNKNOWN_DB_LABEL);
        assert_eq!(bounded_db_label("db_label_entry"), "db_label_entry");
    }
}
