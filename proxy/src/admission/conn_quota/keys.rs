//! 连接配额的 Redis 键：同一库的键用 hash tag `{<db_id>}` 落在同一个 slot。
//!
//! 一次 `acquire` 要同时读写本副本计数、速率桶、共享队列与其余存活副本的计数键，Cluster 下
//! 只有带同一个 hash tag 的键才能进同一条 Lua；`lb:admission:epoch` 与 `lb:proxy:replicas`
//! 是跨库全局键，各自用单键脚本或单键命令读写，不进租约脚本。

/// 分副本活跃计数：ZSET `{session_id: expires_at_ms}`，TTL 30s，仅本副本心跳续期。
pub(crate) fn usage_key(db_id: &str, pod_id: &str) -> String {
    format!("lb:admission:{{{db_id}}}:usage:{pod_id}")
}

/// 建连速率桶的 epoch 镜像：Hash `{epoch}`，TTL 30s，最近一次授予或 epoch 采纳进入屏障时更新。
///
/// 镜像单独成键，保证旧 epoch 的值随租约 TTL 清理，不会因令牌桶的长 TTL 留过恢复屏障。
pub(crate) fn rate_key(db_id: &str) -> String {
    format!("lb:admission:{{{db_id}}}:rate")
}

/// 建连令牌桶状态：Hash `{tokens,ts,epoch}`。
///
/// `rate > 0` 时 TTL 取 `max(租约 TTL, ceil(cap / rate) + 1)`，覆盖自然补满窗口；`rate = 0`
/// 的纯突发桶持久化，不会在闲置一个租约周期后被清空回满。
pub(crate) fn rate_bucket_key(db_id: &str) -> String {
    format!("lb:admission:{{{db_id}}}:rate_bucket")
}

/// 共享有界队列：ZSET `{member=session_id, score=enqueue_ms}`。
pub(crate) fn queue_key(db_id: &str) -> String {
    format!("lb:admission:{{{db_id}}}:queue")
}

/// 唤醒令牌桶：Hash `{tokens,ts}`，保留小数余量。
///
/// `rate > 0` 时 TTL 同连接速率桶覆盖补满窗口；`rate = 0` 的纯突发桶持久化。
pub(crate) fn wake_key(db_id: &str) -> String {
    format!("lb:wake:{{{db_id}}}")
}

/// 全局 epoch：String（十进制整数，缺失时按 Redis TIME 微秒安装唯一新值），无 TTL。
pub(crate) const EPOCH_KEY: &str = "lb:admission:epoch";

/// 副本存活集：ZSET `{pod_id: heartbeat_ms}`，TTL 30s，10s 心跳。
pub(crate) const REPLICAS_KEY: &str = "lb:proxy:replicas";

/// 连接配额应急覆盖键前缀：`lb:proxy:admission:conn_quota` 是全局键，追加 `:<db_id>` 是库级键。
///
/// 两个键都是三态覆盖：不存在（`Missing`）回落到控制面 `quota.enabled`（缺省关闭）；值为
/// `1`/`true`/`on`（忽略大小写与首尾空白）为强制开（`On`）；键存在且为其他值为强制关（`Off`，
/// 库级也能显式应急关）。全局键存在时屏蔽所有库级键与控制面配置；库级键存在时屏蔽控制面配置。
/// 删除键即恢复控制面配置。开关由 1s 刷新循环读取，热路径读内存。
pub(crate) const CONN_QUOTA_ENABLE_KEY: &str = "lb:proxy:admission:conn_quota";

#[cfg(test)]
mod tests {
    use super::*;

    /// 租约脚本里的所有键必须在同一个 slot：hash tag 必须逐字相同。
    #[test]
    fn lease_keys_share_one_hash_tag() {
        let db = "db-42";
        let tag = "{db-42}";
        for key in [
            usage_key(db, "pod-a"),
            usage_key(db, "pod-b"),
            rate_key(db),
            rate_bucket_key(db),
            queue_key(db),
            wake_key(db),
        ] {
            assert!(
                key.contains(tag),
                "every conn-quota key must carry the db hash tag: {key}"
            );
        }
        assert_eq!(usage_key(db, "pod-a"), "lb:admission:{db-42}:usage:pod-a");
        assert_eq!(rate_key(db), "lb:admission:{db-42}:rate");
        assert_eq!(rate_bucket_key(db), "lb:admission:{db-42}:rate_bucket");
        assert_eq!(queue_key(db), "lb:admission:{db-42}:queue");
        assert_eq!(wake_key(db), "lb:wake:{db-42}");
        assert_eq!(EPOCH_KEY, "lb:admission:epoch");
        assert_eq!(REPLICAS_KEY, "lb:proxy:replicas");
        assert_eq!(CONN_QUOTA_ENABLE_KEY, "lb:proxy:admission:conn_quota");
    }
}
