//! 准入停机开关的接线口；状态机与刷新逻辑见 `kill_switch_scope`。

pub(crate) use super::kill_switch_scope::{KillSwitch, StopKeyReader, StopKeyState};

#[cfg(test)]
pub(crate) use super::kill_switch_scope::{ADMISSION_STOP_KEY, test_lock};
