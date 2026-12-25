//! 后台任务：认证水位刷新、停机开关与运行参数快照轮询、1s 观测循环（认证失败预算的判定输入与 Redis 失败比观测）。

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;

use super::AdmissionRuntime;
pub(crate) use crate::admission::kill_switch::StopKeyReader;
use crate::admission::kill_switch::StopKeyState;
use crate::admission::runtime_snapshot::{
    ADMISSION_RUNTIME_KEY, apply_read_failure, apply_snapshot,
};
use crate::admission::shared_redis::SharedRedis;

#[async_trait::async_trait]
impl StopKeyReader for SharedRedis {
    async fn get_stop(&self, key: &str) -> Result<StopKeyState, ()> {
        let mut pipeline = redis::Pipeline::new();
        pipeline.cmd("GET").arg(key);
        pipeline.cmd("TTL").arg(key);
        let (value, ttl_seconds): (Option<String>, i64) = self.query(&pipeline).await?;
        let value = value.filter(|_| ttl_seconds != -2);
        Ok(StopKeyState { value, ttl_seconds })
    }
}

impl AdmissionRuntime {
    /// 启动后台任务：认证水位刷新、停机开关轮询与 1s 观测循环（决定认证失败预算的判定输入）。
    ///
    /// 认证水位由 `AuthFailureGuard::refresh_from_shared` 一步完成：先按窗口全表清扫过期
    /// 条目，再批量回读共享 Redis 的三维计数并合并进本地水位表（未接共享 Redis 时只清扫）。
    ///
    /// 停机开关与水位刷新共用同一个 1s 周期：开关是运维应急手段，秒级生效即可，不值得为它
    /// 单起一个任务或加订阅。
    pub(crate) fn start_background(self: &Arc<Self>) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();

        let this = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                this.auth_guard.refresh_from_shared().await;
                this.console_auth.refresh_from_shared().await;
                this.refresh_kill_switch().await;
                this.refresh_runtime_snapshot().await;
                this.conn_quota.refresh().await;
                this.update_redis_failure_ratio();
                crate::metrics::update_wake_reject_ratio();
            }
        }));

        handles
    }

    /// 用同一个读取端口刷新全局与已登记的库级键；状态机与审计在 `kill_switch_scope` 收口。
    async fn refresh_kill_switch(&self) {
        if let Some(reader) = self.stop_reader.as_ref() {
            self.kill_switch.refresh_from(reader.as_ref()).await;
        }
    }

    /// 读一次运行参数快照（`GET lb:proxy:admission:runtime`）并落生效值。
    ///
    /// 键不存在立即回到进程参数（成功读取）；读取失败按滞回处理：连续
    /// [`crate::admission::runtime_snapshot::READ_FAILURE_FALLBACK_THRESHOLD`] 次失败才整体回落
    /// 到进程参数并撤销两个短路开关，抖动期保持最后一次成功读取的生效值，进入/退出回落两个沿
    /// 各打一条日志。未接共享 Redis（本地账本模式）时没有读取端口，直接返回（参数恒为进程值）。
    async fn refresh_runtime_snapshot(&self) {
        let Some(reader) = self.runtime_reader.as_ref() else {
            return;
        };
        match reader.get_runtime(ADMISSION_RUNTIME_KEY).await {
            Ok(value) => {
                apply_snapshot(&self.tunables, &self.short_circuit, value.as_deref());
                // 同一份快照里的 `conn_*` 字段覆盖连接配额的生效参数（逐字段判定 + 同一套滞回）。
                self.conn_quota.apply_runtime_snapshot(value.as_deref());
            }
            Err(()) => {
                apply_read_failure(&self.tunables, &self.short_circuit);
                self.conn_quota.apply_runtime_read_failure();
            }
        }
    }
}
