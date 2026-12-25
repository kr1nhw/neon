//! 停机开关的作用域状态机、TTL 提示、审计事件与后台刷新。
//!
//! 全局键存在时优先于所有库级键；全局键缺失时才看库级键。库级键只作用于控制面
//! `project_id` 已确定的认证失败预算，握手前的未认证并发上限无法按库判定。
//! Redis 读取只有 `GET` 与 `TTL`，不写键、不续期；TTL 到期或读取失败后回到正常判定。
//!
//! 库级键的登记表见 [`registry`]：只跟随最近活跃的库（空闲的 `MISSING` 条目在刷新末尾淘汰），
//! 热路径判定仍是 O(1) 内存读，`ENABLED` 聚合读增量计数。

mod registry;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use self::registry::{DbRegistry, MISSING, is_enabled, status_of};
use crate::metrics::{AdmissionKillSwitchScope, set_admission_kill_switch};

#[cfg(test)]
pub(crate) use self::registry::IDLE_REFRESH_TICKS;

/// 停机开关的共享 Redis 键前缀；库级键追加 `:<project_id>`。
pub(crate) const ADMISSION_STOP_KEY: &str = "lb:proxy:admission:stop";
/// 建议运维写入 30 分钟 TTL；超过这个剩余寿命或无 TTL 时提示。
const TTL_WARN_THRESHOLD_SECONDS: i64 = 30 * 60;

/// 一次 `GET` + `TTL` 的读取结果；`-1` 无 TTL，`-2` 键不存在。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StopKeyState {
    pub(crate) value: Option<String>,
    pub(crate) ttl_seconds: i64,
}

impl StopKeyState {
    pub(crate) fn missing() -> Self {
        Self {
            value: None,
            ttl_seconds: -2,
        }
    }
}

/// 停机开关读取端口；生产实现是共享 Redis，用例可注入内存替身。
#[async_trait::async_trait]
pub(crate) trait StopKeyReader: Send + Sync {
    async fn get_stop(&self, key: &str) -> Result<StopKeyState, ()>;
}

/// 进程内开关状态；热路径只读内存，后台每秒刷新。
#[derive(Debug)]
pub(crate) struct KillSwitch {
    global: AtomicU8,
    /// 全局键上一次读取是否失败：读失败 WARN 只在进入/退出失败态时各打一条。
    global_read_failed: AtomicBool,
    /// 键是控制面给出的 project_id，不直接接受客户端输入。
    db: DbRegistry,
}

impl KillSwitch {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            global: AtomicU8::new(MISSING),
            global_read_failed: AtomicBool::new(false),
            db: DbRegistry::new(),
        })
    }

    /// 闸门 1 只看全局键：执行时还没有 project_id。
    pub(crate) fn is_stopped(&self) -> bool {
        is_enabled(self.global.load(Ordering::Relaxed))
    }

    /// 闸门 3 的全局优先判定；同时登记待后台轮询的库级键。
    pub(crate) fn is_stopped_for(&self, project_id: &str) -> bool {
        let global = self.global.load(Ordering::Relaxed);
        if global != MISSING {
            return is_enabled(global);
        }
        if project_id.is_empty() || project_id == "-" {
            return false;
        }
        is_enabled(self.db.observe(project_id))
    }

    /// 兼容原有语义用例；生产刷新使用带 TTL 的 `apply_global`。
    #[cfg(test)]
    pub(crate) fn apply(&self, raw: Option<&str>) -> bool {
        self.apply_global(raw, if raw.is_some() { 1800 } else { -2 })
    }

    pub(crate) fn apply_global(&self, raw: Option<&str>, ttl_seconds: i64) -> bool {
        let next = status_of(raw);
        let previous = self.global.swap(next, Ordering::Relaxed);
        set_admission_kill_switch(AdmissionKillSwitchScope::Global, is_enabled(next));
        if is_enabled(previous) != is_enabled(next) {
            emit_change(
                AdmissionKillSwitchScope::Global,
                "-",
                is_enabled(previous),
                is_enabled(next),
                ttl_seconds,
            );
        }
        is_enabled(next)
    }

    pub(crate) fn apply_db(&self, project_id: &str, raw: Option<&str>, ttl_seconds: i64) -> bool {
        if project_id.is_empty() || project_id == "-" {
            return false;
        }
        let next = status_of(raw);
        let previous = self.db.apply(project_id, next);
        // 聚合 gauge 读增量计数，不再全表扫描。
        set_admission_kill_switch(AdmissionKillSwitchScope::Db, self.db.any_enabled());
        if is_enabled(previous) != is_enabled(next) {
            emit_change(
                AdmissionKillSwitchScope::Db,
                project_id,
                is_enabled(previous),
                is_enabled(next),
                ttl_seconds,
            );
        }
        is_enabled(next)
    }

    /// 全局与已登记库级键的 1s 刷新；任一读取失败只把该键回落到关闭态。
    ///
    /// 读失败的 WARN 按 key 沿触发：持续故障期间每个键只在进入失败态时打一条，恢复时再打一条，
    /// 不按刷新周期重复（N 个登记库持续故障不再每秒 N+1 条）。
    ///
    /// 本轮读过之后淘汰空闲的 `MISSING` 条目：登记表跟随活跃库，键被收回的库不会被永久轮询。
    pub(crate) async fn refresh_from(&self, reader: &dyn StopKeyReader) {
        let (global, global_failed) = read_key(reader, ADMISSION_STOP_KEY).await;
        let previous = self
            .global_read_failed
            .swap(global_failed, Ordering::Relaxed);
        if previous != global_failed {
            log_read_edge(
                AdmissionKillSwitchScope::Global,
                "-",
                ADMISSION_STOP_KEY,
                global_failed,
            );
        }
        self.apply_global(global.value.as_deref(), global.ttl_seconds);
        for project_id in self.db.keys() {
            let key = format!("{ADMISSION_STOP_KEY}:{project_id}");
            let (state, failed) = read_key(reader, &key).await;
            if let Some(failed) = self.db.note_read_result(&project_id, failed) {
                log_read_edge(AdmissionKillSwitchScope::Db, &project_id, &key, failed);
            }
            self.apply_db(&project_id, state.value.as_deref(), state.ttl_seconds);
        }
        self.db.evict_idle();
    }

    #[cfg(test)]
    pub(crate) fn registered_db_count_for_test(&self) -> usize {
        self.db.len_for_test()
    }
}

/// 读一次键：返回读取失败标记（失败时按缺失态回落，不保留上次放通）。
async fn read_key(reader: &dyn StopKeyReader, key: &str) -> (StopKeyState, bool) {
    match reader.get_stop(key).await {
        Ok(state) => (state, false),
        Err(()) => (StopKeyState::missing(), true),
    }
}

/// 读失败/恢复的沿日志：持续故障期间每个键只在状态变化时各打一条。
fn log_read_edge(scope: AdmissionKillSwitchScope, project_id: &str, key: &str, failed: bool) {
    if failed {
        tracing::warn!(
            event = "admission_kill_switch_read_failed",
            scope = scope.as_str(),
            project_id,
            key,
            "kill switch unreadable, resuming its admission stage"
        );
    } else {
        tracing::info!(
            event = "admission_kill_switch_read_recovered",
            scope = scope.as_str(),
            project_id,
            key,
            "kill switch readable again"
        );
    }
}

fn emit_change(
    scope: AdmissionKillSwitchScope,
    project_id: &str,
    previous: bool,
    value: bool,
    ttl_seconds: i64,
) {
    let ttl_warning = match (value, ttl_seconds) {
        (true, -1) => "no_ttl",
        (true, ttl) if ttl > TTL_WARN_THRESHOLD_SECONDS => "long_ttl",
        (true, _) => "bounded",
        (false, _) => "not_applicable",
    };
    tracing::warn!(
        event = "admission_kill_switch_changed",
        scope = scope.as_str(),
        project_id,
        value,
        previous,
        ttl_seconds,
        ttl_warning,
        "admission kill switch state changed"
    );
}

#[cfg(test)]
pub(crate) async fn test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

#[cfg(test)]
mod tests;
