//! 连接配额启用判定：控制面 `quota.enabled` 为正常配置，Redis 两个键为应急覆盖。
//!
//! 键：`lb:proxy:admission:conn_quota`（全局，`G`）与 `lb:proxy:admission:conn_quota:<db_id>`
//! （库级，`D`）。两者都是三态：
//! - 键不存在 → `Missing`；
//! - 值为 `1`/`true`/`on` → `On`；
//! - 键存在且为其他值 → `Off`（库级也能显式应急关）。
//!
//! 判定表（[`Enablement::effective_enabled`]，在合并后 `active_limit > 0` 之后执行）：
//!
//! | 全局键 G | 库级键 D | 控制面 P | 结果 |
//! |---|---|---|---|
//! | On | 任意 | 任意 | 开 |
//! | Off | 任意 | 任意 | 关 |
//! | Missing | On | 任意 | 开 |
//! | Missing | Off | 任意 | 关 |
//! | Missing | Missing | `Some(true)` | 开 |
//! | Missing | Missing | `Some(false)` / `None` | 关 |
//!
//! 开关只由刷新循环读 Redis，热路径读内存；读取失败的键保持上一次成功值（不因为一次抖动把
//! 灰度库整体切回关闭）。登记表按库累积（不淘汰），是刷新的读取范围；`observe` 新登记库时写入
//! `Missing`（不是 `Off`），保证控制面 `enabled=true` 的首次请求不会被默认值掩盖。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};

use parking_lot::Mutex;

use super::keys::CONN_QUOTA_ENABLE_KEY;
use super::store::QuotaStore;

/// 全局键状态：`0` 未知/缺失，`1` 启用，`2` 关闭。
const GLOBAL_MISSING: u8 = 0;
const GLOBAL_ON: u8 = 1;
const GLOBAL_OFF: u8 = 2;

/// 库级覆盖键的三态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DbOverride {
    /// 键不存在：回落到控制面 `quota.enabled`。
    Missing,
    /// 键存在且为 truthy：单库应急强制开。
    On,
    /// 键存在且非 truthy：单库应急强制关。
    Off,
}

#[derive(Clone, Copy, Debug)]
struct DbState {
    state: DbOverride,
    /// 该库的定向/后台刷新是否完整读过全局键与库键；只有完整读完才允许 `prepare` 跳过。
    loaded: bool,
}

/// 开关的进程内状态。
#[derive(Default)]
pub(crate) struct Enablement {
    global: AtomicU8,
    db: Mutex<HashMap<String, DbState>>,
}

impl Enablement {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 生效判定：`policy_enabled` 是控制面 `quota.enabled`（`None` = 老控制面或段解析失败）。
    ///
    /// 全局键存在时优先于所有库级键与策略；全局键缺失时库级键优先；两者都缺失时按策略，
    /// 策略缺失即关闭（兼容旧行为：无键即关）。
    pub(crate) fn effective_enabled(&self, db_id: &str, policy_enabled: Option<bool>) -> bool {
        match self.global.load(Ordering::Relaxed) {
            GLOBAL_ON => true,
            GLOBAL_OFF => false,
            _ => match self.db_override(db_id) {
                DbOverride::On => true,
                DbOverride::Off => false,
                DbOverride::Missing => policy_enabled.unwrap_or(false),
            },
        }
    }

    fn db_override(&self, db_id: &str) -> DbOverride {
        self.db
            .lock()
            .get(db_id)
            .map_or(DbOverride::Missing, |state| state.state)
    }

    /// 该库是否已完成至少一次完整的开关键读取（全局键 + 库键都成功）。
    pub(crate) fn is_loaded(&self, db_id: &str) -> bool {
        self.db.lock().get(db_id).is_some_and(|state| state.loaded)
    }

    /// 标记该库的开关键读取完整完成；只由 `refresh` / `refresh_one` 在读取成功后调用。
    pub(crate) fn mark_loaded(&self, db_id: &str) {
        if let Some(state) = self.db.lock().get_mut(db_id) {
            state.loaded = true;
        }
    }

    /// 全局键的原始值（`None` = 键不存在）；用例与刷新共用。
    pub(crate) fn apply_global(&self, raw: Option<&str>) {
        let state = match raw {
            None => GLOBAL_MISSING,
            Some(value) if parse_enabled(value) => GLOBAL_ON,
            Some(_) => GLOBAL_OFF,
        };
        self.global.store(state, Ordering::Relaxed);
    }

    /// 库级键的原始值；`None` = 键不存在（回落到控制面配置）。
    pub(crate) fn apply_db(&self, db_id: &str, raw: Option<&str>) {
        if db_id.is_empty() || db_id == "-" {
            return;
        }
        let state = match raw {
            None => DbOverride::Missing,
            Some(value) if parse_enabled(value) => DbOverride::On,
            Some(_) => DbOverride::Off,
        };
        let mut db = self.db.lock();
        match db.get_mut(db_id) {
            Some(existing) => existing.state = state,
            None => {
                db.insert(
                    db_id.to_owned(),
                    DbState {
                        state,
                        loaded: false,
                    },
                );
            }
        }
    }

    /// 登记一个待轮询的库；返回是否为新登记。
    ///
    /// 新登记写入 [`DbOverride::Missing`]：控制面 `enabled=true` 的首次请求按策略生效，
    /// 不被旧的「默认关闭」登记值掩盖。
    pub(crate) fn observe(&self, db_id: &str) -> bool {
        if db_id.is_empty() || db_id == "-" {
            return false;
        }
        let mut db = self.db.lock();
        if db.contains_key(db_id) {
            return false;
        }
        db.insert(
            db_id.to_owned(),
            DbState {
                state: DbOverride::Missing,
                loaded: false,
            },
        );
        true
    }

    /// 已登记的库（按库累积，不淘汰）：刷新循环的读取范围，也是
    /// [`super::controller::ConnQuota::may_enforce`] 判断「已观测到控制面策略」的依据。
    pub(crate) fn registered(&self) -> Vec<String> {
        self.db.lock().keys().cloned().collect()
    }

    /// 刷新：全局键 + 已登记库级键；任一读取失败时保留旧值并返回 `false`。
    ///
    /// 读失败的键保持上一次成功值：覆盖键是运维手段，一次 Redis 抖动不该把已启用的库
    /// 集体切回关闭（连接配额关闭意味着零限制）。
    pub(crate) async fn refresh(&self, store: &dyn QuotaStore) -> bool {
        let mut reachable = true;
        let global_ok = match store.get_key(CONN_QUOTA_ENABLE_KEY).await {
            Ok(value) => {
                self.apply_global(value.as_deref());
                true
            }
            Err(()) => {
                reachable = false;
                false
            }
        };
        let dbs = self.registered();
        for db_id in dbs {
            let key = format!("{CONN_QUOTA_ENABLE_KEY}:{db_id}");
            let db_ok = match store.get_key(&key).await {
                Ok(value) => {
                    self.apply_db(&db_id, value.as_deref());
                    true
                }
                Err(()) => {
                    reachable = false;
                    false
                }
            };
            if global_ok && db_ok {
                self.mark_loaded(&db_id);
            }
        }
        reachable
    }

    /// 首次请求的定向刷新：只读全局键与当前库键，避免已登记库数量放大连接同步等待。
    ///
    /// 读失败时保留旧值并返回 `false`，由调用方按故障窗口退避。
    pub(crate) async fn refresh_one(&self, store: &dyn QuotaStore, db_id: &str) -> bool {
        let mut reachable = true;
        let global_ok = match store.get_key(CONN_QUOTA_ENABLE_KEY).await {
            Ok(value) => {
                self.apply_global(value.as_deref());
                true
            }
            Err(()) => {
                reachable = false;
                false
            }
        };
        let db_ok = if !db_id.is_empty() && db_id != "-" {
            let key = format!("{CONN_QUOTA_ENABLE_KEY}:{db_id}");
            match store.get_key(&key).await {
                Ok(value) => {
                    self.apply_db(db_id, value.as_deref());
                    true
                }
                Err(()) => {
                    reachable = false;
                    false
                }
            }
        } else {
            false
        };
        if global_ok && db_ok {
            self.mark_loaded(db_id);
        }
        reachable
    }
}

/// 开关取值：`1`/`true`/`on`（大小写不敏感，允许首尾空白）。
pub(crate) fn parse_enabled(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_table_covers_global_db_and_policy() {
        // 全局 On/Off 屏蔽库级键与控制面策略。
        let switch = Enablement::new();
        switch.apply_global(Some("on"));
        switch.apply_db("db-1", Some("0"));
        assert!(
            switch.effective_enabled("db-1", Some(false)),
            "global On enables every db regardless of db key or policy"
        );
        switch.apply_global(Some("0"));
        switch.apply_db("db-1", Some("1"));
        assert!(
            !switch.effective_enabled("db-1", Some(true)),
            "global Off disables every db regardless of db key or policy"
        );

        // 全局缺失：库级 On/Off 屏蔽控制面策略。
        switch.apply_global(None);
        switch.apply_db("db-1", Some("1"));
        assert!(switch.effective_enabled("db-1", Some(false)));
        assert!(switch.effective_enabled("db-1", None));
        switch.apply_db("db-1", Some("off"));
        assert!(!switch.effective_enabled("db-1", Some(true)));

        // 全局与库级都缺失：控制面策略决定，缺失即关闭。
        switch.apply_db("db-1", None);
        assert!(switch.effective_enabled("db-1", Some(true)));
        assert!(!switch.effective_enabled("db-1", Some(false)));
        assert!(!switch.effective_enabled("db-1", None));
        assert!(
            !switch.effective_enabled("db-unregistered", None),
            "an unregistered db without policy stays off"
        );
        assert!(
            switch.effective_enabled("db-unregistered", Some(true)),
            "an unregistered db follows the policy when no override is present"
        );
    }

    #[test]
    fn value_domain_matches_the_contract() {
        for value in ["1", "true", "on", " TRUE ", "On"] {
            assert!(parse_enabled(value), "{value} must enable");
        }
        for value in ["0", "false", "off", "", "yes"] {
            assert!(!parse_enabled(value), "{value} must not enable");
        }
    }

    #[test]
    fn observe_registers_as_missing_without_masking_policy() {
        let switch = Enablement::new();
        assert!(switch.observe("db-1"), "first observe registers the db");
        assert!(
            !switch.observe("db-1"),
            "repeat observe is not a new registration"
        );
        assert_eq!(switch.registered(), vec!["db-1".to_owned()]);
        assert_eq!(
            switch.db_override("db-1"),
            DbOverride::Missing,
            "registration must not be stored as an explicit Off"
        );
        assert!(
            switch.effective_enabled("db-1", Some(true)),
            "P=true must not be masked by registration"
        );
        assert!(!switch.observe(""), "empty db id is ignored");
        assert!(!switch.observe("-"), "placeholder db id is ignored");
    }

    #[test]
    fn apply_db_distinguishes_missing_on_and_off() {
        let switch = Enablement::new();
        switch.apply_db("db-1", None);
        assert_eq!(switch.db_override("db-1"), DbOverride::Missing);
        switch.apply_db("db-1", Some("1"));
        assert_eq!(switch.db_override("db-1"), DbOverride::On);
        switch.apply_db("db-1", Some("0"));
        assert_eq!(switch.db_override("db-1"), DbOverride::Off);
        switch.apply_db("db-1", Some("yes"));
        assert_eq!(switch.db_override("db-1"), DbOverride::Off);
        switch.apply_db("", Some("1"));
        assert_eq!(switch.db_override(""), DbOverride::Missing);
        switch.apply_db("-", Some("1"));
        assert_eq!(switch.db_override("-"), DbOverride::Missing);
    }

    #[tokio::test]
    async fn refresh_reads_global_and_registered_db_keys() {
        let store = crate::admission::conn_quota::MemoryQuotaStore::default();
        let switch = Enablement::new();
        assert!(switch.observe("db-1"));
        store.set_key(CONN_QUOTA_ENABLE_KEY, "on");
        switch.refresh(&store).await;
        assert!(switch.effective_enabled("db-1", None));

        // 全局键缺失时，库级显式 Off 覆盖控制面 P=true；删除后回到 P。
        store.remove_key(CONN_QUOTA_ENABLE_KEY);
        store.set_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"), "0");
        switch.refresh(&store).await;
        assert!(!switch.effective_enabled("db-1", Some(true)));
        store.remove_key(&format!("{CONN_QUOTA_ENABLE_KEY}:db-1"));
        store.remove_key(CONN_QUOTA_ENABLE_KEY);
        switch.refresh(&store).await;
        assert!(switch.effective_enabled("db-1", Some(true)));
        assert!(!switch.effective_enabled("db-1", Some(false)));
    }

    #[tokio::test]
    async fn refresh_keeps_the_last_value_when_redis_is_unavailable() {
        let store = crate::admission::conn_quota::MemoryQuotaStore::default();
        let switch = Enablement::new();
        switch.apply_db("db-1", Some("1"));
        store.set_key(CONN_QUOTA_ENABLE_KEY, "1");
        switch.refresh(&store).await;
        store.set_unavailable(true);
        switch.refresh(&store).await;
        assert!(
            switch.effective_enabled("db-1", None),
            "a failed refresh must keep the last successful override state"
        );
    }
}
