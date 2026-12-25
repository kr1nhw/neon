//! 库级停机键的进程内登记表：热路径 O(1) 判定，后台每 tick 只读登记项。
//!
//! 登记表跟随「最近活跃的库」，不跟随进程启动以来见过的全部库：`MISSING`（键不存在或读取失败）
//! 且连续 [`IDLE_REFRESH_TICKS`] 个刷新周期都没被判定路径命中的条目，在刷新末尾淘汰；下次流量
//! 到来时由判定路径重新登记。这样每 tick 的库级 Redis 往返只与活跃库数量相关，表也不会只增不减。
//!
//! `ENABLED` 条目数增量维护，聚合 gauge（`admission_kill_switch_enabled{scope="db"}`）与淘汰都
//! 不再全表扫描；判定路径只做一次查表与一次「活跃度」写，仍是 O(1)。

use std::collections::HashMap;

use parking_lot::Mutex;

/// `MISSING` 条目的保留周期：1s 一个刷新周期，约 10 分钟既没有流量、Redis 里也没有键即淘汰。
pub(crate) const IDLE_REFRESH_TICKS: u32 = 600;

pub(crate) const MISSING: u8 = 0;
pub(crate) const DISABLED: u8 = 1;
pub(crate) const ENABLED: u8 = 2;

/// 把键值文本折算成三态：缺失、显式关闭、显式开启（`1`/`true`/`on`，大小写不敏感）。
pub(crate) fn status_of(raw: Option<&str>) -> u8 {
    match raw {
        None => MISSING,
        Some(value) => {
            let value = value.trim().to_ascii_lowercase();
            if ["1", "true", "on"].contains(&value.as_str()) {
                ENABLED
            } else {
                DISABLED
            }
        }
    }
}

pub(crate) fn is_enabled(status: u8) -> bool {
    status == ENABLED
}

#[derive(Debug)]
struct DbSwitch {
    status: u8,
    /// 连续「Redis 里该键不存在/读取失败」的刷新周期数；判定路径命中时清零。
    idle_ticks: u32,
    /// 上一次读取是否失败：读失败 WARN 按 key 沿触发，持续故障不按周期重复。
    read_failed: bool,
}

#[derive(Debug, Default)]
struct Inner {
    entries: HashMap<String, DbSwitch>,
    /// 已登记且处于 `ENABLED` 的条目数（增量维护，聚合 gauge 读它）。
    enabled: usize,
}

/// 库级登记表；一把锁保护全部条目，热路径只做一次查表与一次字段写。
#[derive(Debug, Default)]
pub(crate) struct DbRegistry {
    inner: Mutex<Inner>,
}

impl DbRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 判定路径：登记（或刷新活跃度）并返回该库当前状态；O(1)。
    pub(crate) fn observe(&self, project_id: &str) -> u8 {
        let mut inner = self.inner.lock();
        match inner.entries.get_mut(project_id) {
            Some(entry) => {
                entry.idle_ticks = 0;
                entry.status
            }
            None => {
                inner.entries.insert(
                    project_id.to_owned(),
                    DbSwitch {
                        status: MISSING,
                        idle_ticks: 0,
                        read_failed: false,
                    },
                );
                MISSING
            }
        }
    }

    /// 刷新结果落表：返回该库的上一次状态，并增量维护 `ENABLED` 计数。
    pub(crate) fn apply(&self, project_id: &str, next: u8) -> u8 {
        let mut inner = self.inner.lock();
        let entry = inner
            .entries
            .entry(project_id.to_owned())
            .or_insert(DbSwitch {
                status: MISSING,
                idle_ticks: 0,
                read_failed: false,
            });
        let previous = std::mem::replace(&mut entry.status, next);
        entry.idle_ticks = if next == MISSING {
            entry.idle_ticks.saturating_add(1)
        } else {
            0
        };
        match (is_enabled(previous), is_enabled(next)) {
            (false, true) => inner.enabled += 1,
            (true, false) => inner.enabled = inner.enabled.saturating_sub(1),
            _ => {}
        }
        previous
    }

    /// 本轮要读的库（登记表现存的键快照）。
    pub(crate) fn keys(&self) -> Vec<String> {
        self.inner.lock().entries.keys().cloned().collect()
    }

    /// 记录一次库级读取结果；返回沿变化（`Some(true)` 进入失败态、`Some(false)` 恢复）。
    ///
    /// 未登记的库没有可报的沿，返回 `None`；持续同一状态返回 `None`，日志因此按沿而不是按
    /// 刷新周期出现（N 个登记库持续故障不会每秒 N 条）。
    pub(crate) fn note_read_result(&self, project_id: &str, failed: bool) -> Option<bool> {
        let mut inner = self.inner.lock();
        let entry = inner.entries.get_mut(project_id)?;
        let previous = std::mem::replace(&mut entry.read_failed, failed);
        (previous != failed).then_some(failed)
    }

    /// 刷新末尾淘汰空闲的 `MISSING` 条目：登记表大小跟随活跃库。
    ///
    /// 只淘汰 `MISSING` 条目，`ENABLED`/`DISABLED` 条目不受影响，聚合计数无需回退。
    pub(crate) fn evict_idle(&self) {
        self.inner
            .lock()
            .entries
            .retain(|_, entry| entry.status != MISSING || entry.idle_ticks < IDLE_REFRESH_TICKS);
    }

    /// 当前是否有任一库级键处于 `ENABLED`（读增量计数，O(1)）。
    pub(crate) fn any_enabled(&self) -> bool {
        self.inner.lock().enabled > 0
    }

    #[cfg(test)]
    pub(crate) fn len_for_test(&self) -> usize {
        self.inner.lock().entries.len()
    }
}
