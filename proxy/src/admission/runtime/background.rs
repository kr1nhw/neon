//! 后台任务：认证水位刷新、停机开关轮询与 1s 观测循环（认证失败预算的判定输入与 Redis 失败比观测）。

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;

use super::AdmissionRuntime;
use crate::admission::kill_switch::ADMISSION_STOP_KEY;
use crate::admission::shared_redis::SharedRedis;

/// 停机开关的读取端口：`refresh_kill_switch` 只经这个端口读键。
///
/// 生产实现是共享 Redis（下面直接给 [`SharedRedis`] 实现）；用例注入内存句柄，就能断言
/// 「1s 轮询 → 开关生效」整条链路，以及读失败时回到「未放通」。
#[async_trait::async_trait]
pub(crate) trait StopKeyReader: Send + Sync {
    /// 读一次开关键：`Ok(None)` 是键不存在（正常判定），`Err(())` 是读取失败。
    async fn get_stop(&self, key: &str) -> Result<Option<String>, ()>;
}

#[async_trait::async_trait]
impl StopKeyReader for SharedRedis {
    async fn get_stop(&self, key: &str) -> Result<Option<String>, ()> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(key);
        self.query::<Option<String>>(&cmd).await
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
                this.update_redis_failure_ratio();
                crate::metrics::update_wake_reject_ratio();
            }
        }));

        handles
    }

    /// 读一次停机开关（`GET lb:proxy:admission:stop`）。
    ///
    /// 键不存在按「未放通」处理；未接共享 Redis（本地账本模式）时没有读取端口，直接返回
    /// （开关恒为关闭）。读取失败显式回到「未放通」，不会因为 Redis 抖动把闸门永久放开。
    async fn refresh_kill_switch(&self) {
        let Some(reader) = self.stop_reader.as_ref() else {
            return;
        };
        match reader.get_stop(ADMISSION_STOP_KEY).await {
            Ok(value) => {
                self.kill_switch.apply(value.as_deref());
            }
            Err(()) => {
                // 读失败与键不存在同一归宿：回到正常判定，宁可不放通也不保持放通。
                tracing::warn!(
                    event = "admission_kill_switch",
                    key = ADMISSION_STOP_KEY,
                    reason = "read_failed",
                    "kill switch unreadable, resuming gates"
                );
                self.kill_switch.apply(None);
            }
        }
    }
}
