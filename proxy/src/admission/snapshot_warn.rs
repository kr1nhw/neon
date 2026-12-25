//! 运行参数快照坏值的告警去重：沿触发，同一问题只在状态变化时打一条 WARN。
//!
//! 快照每 1s 解析一次（见 `runtime/background.rs` 的观测循环）。运维把一份带越界/类型错字段
//! 的快照留在 Redis 里时，逐 tick 重复打同一条 WARN 会把真正的生效值变化日志淹没；这里按
//! 「(字段, 上次告警的原值)」与「整体非法快照原文」两种粒度记忆（旧键名告警复用前一种），让
//! 告警随问题状态而非刷新周期出现：
//!
//! - 同一个坏值重复出现只打第一条（与 `log_change`/短路/停机开关的「变化才打」同口径）；
//! - 坏值变化、或字段恢复合法后再次变坏，重新打一条；
//! - 整体不是 JSON 对象时按快照原文去重，原文变化再打一条；整体非法与键被收回都会清空字段级
//!   记忆——坏值 → 恢复 → 同一坏值，仍然各打一条。
//!
//! 三类事件分开命名，字段集互不混用：单字段越界/类型错是 `admission_runtime_snapshot_clamped`
//! （`field`/`value`/`min`/`max`/`fallback`，`min`/`max`/`fallback` 均为 `u64`，布尔值按
//! `0`/`1` 表达，只回退该字段），整体非法是
//! `admission_runtime_snapshot_malformed`（`key`/`reason`/`raw_len`，回退全部进程参数），旧键名
//! 仍在生效是 `admission_runtime_snapshot_deprecated_field`（`field`/`replacement`/`value`，
//! 开关按旧键生效，提醒写入方改名）。
//!
//! 坏值仍按原语义回退：单字段非法只回退该字段，整体非法回退全部进程参数。

use std::collections::HashMap;

use parking_lot::Mutex;
use serde_json::Value;

/// 告警去重状态；跟随一份 [`super::runtime_snapshot::RuntimeTunables`] 存活。
#[derive(Default)]
pub(crate) struct SnapshotWarnings {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// 字段 → 上次告警时该字段的原值（`serde_json::Value` 的文本形式）。
    fields: HashMap<&'static str, String>,
    /// 整体不是 JSON 对象时上次告警所用的快照原文。
    malformed: Option<String>,
}

impl SnapshotWarnings {
    /// 数值字段越界或类型错：同一字段同一原值只告警一次，原值变化再告警。
    pub(crate) fn field_out_of_range(
        &self,
        field: &'static str,
        value: &Value,
        range: (u64, u64),
        default: u64,
    ) {
        if !self.mark_field(field, value) {
            return;
        }
        tracing::warn!(
            event = "admission_runtime_snapshot_clamped",
            field,
            value = %value,
            min = range.0,
            max = range.1,
            fallback = default,
            "runtime snapshot field out of range or wrong type; falling back to the process default"
        );
    }

    /// 布尔字段类型错：去重口径与 [`Self::field_out_of_range`] 一致。
    ///
    /// 字段集与数值越界告警保持一致（`field`/`value`/`min`/`max`/`fallback`），`fallback` 与
    /// 数值分支同为 `u64`，布尔回退值按 `0/1` 表达，避免同一事件类型的落盘字段类型不一致。
    pub(crate) fn field_not_bool(&self, field: &'static str, value: &Value, default: bool) {
        if !self.mark_field(field, value) {
            return;
        }
        tracing::warn!(
            event = "admission_runtime_snapshot_clamped",
            field,
            value = %value,
            min = 0u64,
            max = 1u64,
            fallback = u64::from(default),
            "runtime snapshot field is not a boolean; falling back to the process default"
        );
    }

    /// 旧键名仍在生效：同一旧键同一原值只告警一次，原值变化再告警。
    ///
    /// 复用字段级记忆（键是旧字段名）：开关照常生效，这条告警只负责在兼容窗口内把「写入方还在
    /// 下发旧名」暴露出来——静默失效是改名最危险的失败形态。旧键不再出现时由
    /// [`Self::field_recovered`] 清记忆，窗口内回退到旧名会重新告警一次。
    pub(crate) fn deprecated_field(
        &self,
        field: &'static str,
        replacement: &'static str,
        value: &Value,
    ) {
        if !self.mark_field(field, value) {
            return;
        }
        tracing::warn!(
            event = "admission_runtime_snapshot_deprecated_field",
            field,
            replacement,
            value = %value,
            "runtime snapshot uses a deprecated field name; rename the producer before the next release"
        );
    }

    /// 整体不是 JSON 对象（空串/数组/坏 JSON）：同一份原文只告警一次。
    ///
    /// 整体非法时字段无从解析，同时清空字段级记忆：之后同一坏字段再次出现仍会告警。事件名与
    /// 单字段越界的 `admission_runtime_snapshot_clamped` 分开：这里的后果是全参数回退，字段集
    /// 也不同（`key`/`reason`/`raw_len`），混在一条事件里会让按 `key` 分组的看板生出伪参数行。
    pub(crate) fn malformed(&self, raw: &str) {
        {
            let mut state = self.state.lock();
            state.fields.clear();
            if state.malformed.as_deref() == Some(raw) {
                return;
            }
            state.malformed = Some(raw.to_owned());
        }
        tracing::warn!(
            event = "admission_runtime_snapshot_malformed",
            key = super::runtime_snapshot::ADMISSION_RUNTIME_KEY,
            reason = "malformed",
            raw_len = raw.len(),
            "runtime snapshot is not a JSON object; falling back to the process defaults"
        );
    }

    /// 快照整体退出（键被收回）：字段级与整体原文记忆一并清空，下次同坏值重新告警。
    pub(crate) fn reset(&self) {
        let mut state = self.state.lock();
        state.fields.clear();
        state.malformed = None;
    }

    /// 字段恢复合法（值合法或字段缺省）：清掉该字段的记忆，下次再坏重新告警。
    pub(crate) fn field_recovered(&self, field: &'static str) {
        self.state.lock().fields.remove(field);
    }

    /// 快照恢复为合法 JSON 对象：清掉整体非法的记忆。
    pub(crate) fn object_recovered(&self) {
        self.state.lock().malformed = None;
    }

    /// 记录本次坏值；与上次告警的原值相同则返回 `false`（不重复告警）。
    fn mark_field(&self, field: &'static str, value: &Value) -> bool {
        let raw = value.to_string();
        let mut state = self.state.lock();
        match state.fields.get(field) {
            Some(previous) if *previous == raw => false,
            _ => {
                state.fields.insert(field, raw);
                true
            }
        }
    }
}
