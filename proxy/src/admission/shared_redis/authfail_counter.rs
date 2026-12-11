//! 认证失败预算的共享计数：库维度两键脚本 + 来源 IP 单键脚本。
//!
//! ip 键跨库共享、与库维度键不同 slot，因此写入是两条命令、回读也分两条路径：
//! 库维度按库实例的 hash tag 分组批量读，来源 IP 逐键轮转读。
//!
//! 回读同时带回每个键的剩余寿命（`PTTL`）：1s 刷新合并进本地水位时按「窗口总长 − 剩余」
//! 反推共享侧窗口起点，本地条目到期时刻不晚于共享键。库实例未确定（scope 为占位值）时
//! 只读写来源 IP 维：占位 scope 的库维度键是被所有租户共用的桶。

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::auth::failure_guard::has_known_scope;
use crate::redis::keys::admission::{
    authfail_console_ip_key, authfail_ip_key, authfail_keys, hash_tag,
};

use super::SharedRedis;

/// 认证失败预算的库维度失败计数写入（仅失败时调用）：role 与 global 两键同 slot，一条脚本原子写。
///
/// `KEYS` = [role, global]（hash tag `{<scope>}` 相同，Cluster 合法），`ARGV[1]` = ttl_ms。
pub(crate) const AUTHFAIL_ROLE_GLOBAL_LUA: &str = r"
local ttl = ARGV[1]
for i = 1, #KEYS do
  local n = redis.call('INCR', KEYS[i])
  if n == 1 then
    redis.call('PEXPIRE', KEYS[i], ttl)
  end
end
return 1
";

/// 认证失败预算的来源 IP 失败计数写入：单键（ip 键跨库共享，独占一个 slot）。
///
/// `KEYS[1]=lb:authfail:ip:{ip}`，`ARGV[1]=ttl_ms`。
pub(crate) const AUTHFAIL_IP_INCR_LUA: &str = r"
local n = redis.call('INCR', KEYS[1])
if n == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return n
";

/// 三维失败计数 TTL（契约 2.4：60 秒）。
pub(crate) const AUTHFAIL_TTL_MS: u64 = 60_000;

/// 单次 1s 刷新最多回读的来源 IP 键数。
///
/// Cluster 下 ip 键各自独占 slot，逐键命令无法批量（一条 Pipeline 里出现不同 slot 会被
/// redis-rs 直接判 `CROSSSLOT`），而回读与未认证并发上限的记账共用同一个连接与锁。这里按周期
/// 轮转限流：观测实体数超过上限时，每个键在 `ceil(观测数 ÷ 上限)` 个周期内被刷新一次；
/// 未刷新的维度保持本地水位（本地水位本身就计了本副本的失败），不会把计数读成 0。
pub(crate) const MAX_IP_READBACK_PER_CYCLE: usize = 32;

/// 认证失败预算的三维失败计数回读键。
///
/// `scope` 为 `None` 表示库实例未确定：只回读来源 IP 维，不构造/不读取库维度键
/// （占位 scope 的 `lb:authfail:{-}:role:<role>` / `lb:authfail:{-}` 是跨租户共享桶）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthFailReadKey {
    pub(crate) ip: String,
    pub(crate) scope: Option<String>,
    pub(crate) role: String,
}

/// 认证失败预算单个实体一次回读到的共享计数与各维剩余寿命。
///
/// 某一维度的计数为 `None` 表示**本周期没有回读**（Cluster 下 ip 键逐键命令、按周期轮转
/// 覆盖；库实例未确定时库维度不读），调用方保持本地水位，不用 0 冒充。
///
/// `*_ttl_ms` 是对应共享键的剩余寿命（`PTTL`，毫秒）：合并时按它反推共享窗口起点，
/// 本地条目不得比共享键活得更久。`None` 表示本周期不可得（未回读该维，或键无 TTL /
/// 已不存在），不是「剩余 0」。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthFailCounts {
    pub(crate) ip: Option<u32>,
    pub(crate) role: Option<u32>,
    pub(crate) global: Option<u32>,
    /// 来源 IP 键的剩余寿命（毫秒）。
    pub(crate) ip_ttl_ms: Option<u64>,
    /// 库内数据库用户名键的剩余寿命（毫秒）。
    pub(crate) role_ttl_ms: Option<u64>,
    /// 库实例键的剩余寿命（毫秒）。
    pub(crate) global_ttl_ms: Option<u64>,
}

impl AuthFailCounts {
    /// 单机模式：一条 `MGET ip role global` 的三值（库实例已知）。
    pub(super) fn from_flat_row(row: &[Option<u64>]) -> Option<Self> {
        if row.len() != 3 {
            return None;
        }
        Some(Self {
            ip: Some(count_of(row[0])),
            role: Some(count_of(row[1])),
            global: Some(count_of(row[2])),
            ..Self::default()
        })
    }

    /// 单机模式：只回读来源 IP 维时的一条 `MGET ip` 单值。
    pub(super) fn from_ip_row(row: &[Option<u64>]) -> Option<Self> {
        if row.len() != 1 {
            return None;
        }
        Some(Self {
            ip: Some(count_of(row[0])),
            ..Self::default()
        })
    }

    /// Cluster 模式：库维度的 `MGET role global` 两值。
    pub(super) fn from_group_row(row: &[Option<u64>]) -> Option<(u32, u32)> {
        if row.len() != 2 {
            return None;
        }
        Some((count_of(row[0]), count_of(row[1])))
    }
}

/// 计数键的 `GET`/`MGET` 取值：不存在（已过期）按 0，超出 `u32` 上界按 `u32::MAX`。
fn count_of(value: Option<u64>) -> u32 {
    value.map_or(0, |v| u32::try_from(v).unwrap_or(u32::MAX))
}

/// `PTTL` 取值转「剩余寿命（毫秒）」：`>= 0` 为剩余毫秒，`-1`（键存在但无 TTL）与
/// `-2`（键不存在）按不可得处理，不当成「剩余 0」——剩余 0 会让合并条目立刻过期，
/// 把共享侧仍在窗口内的计数丢掉。
pub(super) fn remaining_ttl_of(value: Option<i64>) -> Option<u64> {
    value.and_then(|ms| u64::try_from(ms).ok())
}

/// 认证失败预算失败记账的命令形状（形状断言用例与写入共用）。
///
/// `group_keys` = [role, global]（同 slot，一条两键脚本）；`ip_key` 单独一条单键脚本。
/// 库实例未确定（scope 为占位值）时 `group_keys` 为空：只写来源 IP 维。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthFailWriteShape {
    pub(crate) group_keys: Vec<String>,
    pub(crate) ip_key: String,
    pub(crate) ttl_ms: u64,
}

impl AuthFailWriteShape {
    /// 非法来源 IP 返回 `None`（不构造半成品命令）。
    ///
    /// 库实例未确定时只保留来源 IP 键，不构造占位 scope 的库维度键。
    pub(crate) fn new(ip: &str, scope: &str, role: &str) -> Option<Self> {
        let ip: IpAddr = ip.parse().ok()?;
        let keys = authfail_keys(ip, scope, role);
        let group_keys = if has_known_scope(scope) {
            vec![keys.role, keys.global]
        } else {
            Vec::new()
        };
        Some(Self {
            group_keys,
            ip_key: keys.ip,
            ttl_ms: AUTHFAIL_TTL_MS,
        })
    }

    /// 只含来源 IP 维的形状（`group_keys` 为空）：库实例未确定时写入用它。
    pub(crate) fn for_source_ip(ip: &str) -> Option<Self> {
        let ip: IpAddr = ip.parse().ok()?;
        Some(Self {
            group_keys: Vec::new(),
            ip_key: authfail_ip_key(ip),
            ttl_ms: AUTHFAIL_TTL_MS,
        })
    }

    /// 只含 console 入口独立维的形状（`group_keys` 为空）：
    /// `KEYS[1]=lb:authfail:console:ip:{ip}`，与口令失败的来源 IP 键分开。
    pub(crate) fn for_console_ip(ip: &str) -> Option<Self> {
        let ip: IpAddr = ip.parse().ok()?;
        Some(Self {
            group_keys: Vec::new(),
            ip_key: authfail_console_ip_key(ip),
            ttl_ms: AUTHFAIL_TTL_MS,
        })
    }
}

/// 认证失败预算的 Redis 版三维失败计数（仅失败时写入；1s 刷新按最近键批量回读取 max）。
pub(crate) struct RedisAuthFailWriter {
    shared: Arc<SharedRedis>,
    /// Cluster 下 ip 键轮转回读的起点（保证超过单周期上限的键都能被覆盖到）。
    ip_read_cursor: AtomicUsize,
}

impl RedisAuthFailWriter {
    pub(crate) fn new(shared: Arc<SharedRedis>) -> Arc<Self> {
        Arc::new(Self {
            shared,
            ip_read_cursor: AtomicUsize::new(0),
        })
    }

    /// 失败记账：fire-and-forget（写失败不阻断认证路径，只影响跨副本聚合精度）。
    ///
    /// 两条脚本顺序执行而非一条三键脚本：ip 键与库维度键不同 slot，Cluster 下三键脚本
    /// 会被 `CROSSSLOT` 拒绝。两条命令都在后台任务里，不占用认证路径的往返。
    ///
    /// 库实例未确定（scope 为占位值）时形状里没有库维度键，只写来源 IP 维：占位 scope 的
    /// 库维度键是跨租户共享桶。
    pub(crate) fn record(&self, ip: &str, scope: &str, role: &str) {
        let Some(shape) = AuthFailWriteShape::new(ip, scope, role) else {
            return;
        };
        self.spawn_write(shape);
    }

    /// 只记来源 IP 维的失败：库实例未确定时使用，只执行 `AUTHFAIL_IP_INCR_LUA`。
    pub(crate) fn record_ip(&self, ip: &str) {
        let Some(shape) = AuthFailWriteShape::for_source_ip(ip) else {
            return;
        };
        self.spawn_write(shape);
    }

    /// 只记 console 入口独立维的失败：写 `lb:authfail:console:ip:<ip>`，不碰口令失败维。
    pub(crate) fn record_console_ip(&self, ip: &str) {
        let Some(shape) = AuthFailWriteShape::for_console_ip(ip) else {
            return;
        };
        self.spawn_write(shape);
    }

    /// 后台执行一次记账（形状里的库维度键为空时只写来源 IP）。
    fn spawn_write(&self, shape: AuthFailWriteShape) {
        let args = vec![shape.ttl_ms.to_string()];
        let shared = Arc::clone(&self.shared);
        let group_keys = shape.group_keys;
        let ip_keys = vec![shape.ip_key];
        tokio::spawn(async move {
            if !group_keys.is_empty() {
                drop(
                    shared
                        .eval(AUTHFAIL_ROLE_GLOBAL_LUA, &group_keys, &args)
                        .await,
                );
            }
            drop(shared.eval(AUTHFAIL_IP_INCR_LUA, &ip_keys, &args).await);
        });
    }

    /// 批量回读计数与每维剩余寿命（1s 水位刷新）。
    ///
    /// 单机模式用两条 Pipeline（`MGET …` 与 `PTTL …`，每条内命令类型统一）；Cluster 模式见
    /// [`Self::read_counts_cluster`]。
    ///
    /// 库实例未确定（[`AuthFailReadKey::scope`] 为 `None`）的实体只读来源 IP 维，对应
    /// [`AuthFailCounts`] 的 role/global 保持 `None`。
    ///
    /// 任一批次读失败返回 `None`（保持上周期水位，不用 0 冒充）。
    pub(crate) async fn read_counts_batch(
        &self,
        observed: &[AuthFailReadKey],
    ) -> Option<Vec<AuthFailCounts>> {
        if observed.is_empty() {
            return Some(Vec::new());
        }
        if self.shared.is_cluster() {
            self.read_counts_cluster(observed).await
        } else {
            self.read_counts_single_node(observed).await
        }
    }

    /// 单机模式：两条 Pipeline 读完所有实体（单机没有 slot 限制）。
    ///
    /// 计数一条 `MGET`（库实例已知时三键、未确定时只发 ip 键），剩余寿命一条 `PTTL`；
    /// 两条内命令类型一致（数组 / 整数），逐实体按 `MGET` 的键数消费 `PTTL` 结果。
    async fn read_counts_single_node(
        &self,
        observed: &[AuthFailReadKey],
    ) -> Option<Vec<AuthFailCounts>> {
        let mut counts_pipeline = redis::Pipeline::new();
        let mut ttl_pipeline = redis::Pipeline::new();
        for key in observed {
            let ip: IpAddr = key.ip.parse().ok()?;
            match key.scope.as_deref() {
                Some(scope) => {
                    let keys = authfail_keys(ip, scope, &key.role);
                    counts_pipeline
                        .cmd("MGET")
                        .arg(keys.ip.clone())
                        .arg(keys.role.clone())
                        .arg(keys.global.clone());
                    ttl_pipeline.cmd("PTTL").arg(keys.ip);
                    ttl_pipeline.cmd("PTTL").arg(keys.role);
                    ttl_pipeline.cmd("PTTL").arg(keys.global);
                }
                None => {
                    // 库实例未确定：只读来源 IP 维。
                    counts_pipeline.cmd("MGET").arg(authfail_ip_key(ip));
                    ttl_pipeline.cmd("PTTL").arg(authfail_ip_key(ip));
                }
            }
        }
        let rows: Vec<Vec<Option<u64>>> = self.shared.query(&counts_pipeline).await.ok()?;
        let ttls: Vec<Option<i64>> = self.shared.query(&ttl_pipeline).await.ok()?;
        if rows.len() != observed.len() {
            return None;
        }
        let mut counts = Vec::with_capacity(observed.len());
        let mut ttl_cursor = 0usize;
        for (entity, row) in observed.iter().zip(rows) {
            let known_scope = entity.scope.is_some();
            let mut parsed = if known_scope {
                AuthFailCounts::from_flat_row(&row)?
            } else {
                AuthFailCounts::from_ip_row(&row)?
            };
            if known_scope {
                parsed.ip_ttl_ms = remaining_ttl_of(ttls.get(ttl_cursor).copied()?);
                parsed.role_ttl_ms = remaining_ttl_of(ttls.get(ttl_cursor + 1).copied()?);
                parsed.global_ttl_ms = remaining_ttl_of(ttls.get(ttl_cursor + 2).copied()?);
                ttl_cursor += 3;
            } else {
                parsed.ip_ttl_ms = remaining_ttl_of(ttls.get(ttl_cursor).copied()?);
                ttl_cursor += 1;
            }
            counts.push(parsed);
        }
        if ttl_cursor != ttls.len() {
            return None;
        }
        Some(counts)
    }

    /// Cluster 模式回读：库维度按 hash tag 分组批量读，来源 IP 逐键轮转读。
    ///
    /// - `role` / `global` 同 tag，同 slot，一条 Pipeline 里可以放多个 `MGET role global`；
    ///   一个库实例组通常就是一次 RTT。剩余寿命用同组的第二条 Pipeline（每条 `PTTL`）。
    /// - `ip` 键跨库共享，各自独占 slot：单键 `GET` + `PTTL`，每周期最多
    ///   [`MAX_IP_READBACK_PER_CYCLE`] 个，超出部分下个周期轮转读到。
    async fn read_counts_cluster(
        &self,
        observed: &[AuthFailReadKey],
    ) -> Option<Vec<AuthFailCounts>> {
        let mut counts = vec![AuthFailCounts::default(); observed.len()];

        for group in group_readback_by_tag(observed)? {
            // 组内所有键必须同 tag：跨 slot 的多键 Pipeline 会被 Cluster 拒绝（CROSSSLOT）。
            debug_assert!(
                group.roles.iter().all(|(_, role_key, global_key)| {
                    hash_tag(role_key) == Some(group.tag.as_str())
                        && hash_tag(global_key) == Some(group.tag.as_str())
                }),
                "readback pipeline must stay inside one cluster slot"
            );
            let mut counts_pipeline = redis::Pipeline::new();
            let mut ttl_pipeline = redis::Pipeline::new();
            let mut indexes = Vec::with_capacity(group.roles.len());
            for (index, role_key, global_key) in group.roles {
                counts_pipeline
                    .cmd("MGET")
                    .arg(role_key.clone())
                    .arg(global_key.clone());
                ttl_pipeline.cmd("PTTL").arg(role_key);
                ttl_pipeline.cmd("PTTL").arg(global_key);
                indexes.push(index);
            }
            let rows: Vec<Vec<Option<u64>>> = self.shared.query(&counts_pipeline).await.ok()?;
            let ttls: Vec<Option<i64>> = self.shared.query(&ttl_pipeline).await.ok()?;
            if rows.len() != indexes.len() || ttls.len() != indexes.len() * 2 {
                return None;
            }
            for (slot, (index, row)) in indexes.into_iter().zip(rows).enumerate() {
                let (role, global) = AuthFailCounts::from_group_row(&row)?;
                counts[index].role = Some(role);
                counts[index].global = Some(global);
                counts[index].role_ttl_ms = remaining_ttl_of(ttls[slot * 2]);
                counts[index].global_ttl_ms = remaining_ttl_of(ttls[slot * 2 + 1]);
            }
        }

        // 来源 IP：逐键 GET + PTTL（同一 slot，一条 Pipeline），按周期轮转，
        // 避免一次刷新占住共享连接太久。
        let total = observed.len();
        let take = total.min(MAX_IP_READBACK_PER_CYCLE);
        let start = self.ip_read_cursor.fetch_add(take, Ordering::Relaxed) % total;
        for offset in 0..take {
            let index = (start + offset) % total;
            let ip: IpAddr = observed[index].ip.parse().ok()?;
            let ip_key = authfail_ip_key(ip);
            let mut pipeline = redis::Pipeline::new();
            pipeline.cmd("GET").arg(ip_key.clone());
            pipeline.cmd("PTTL").arg(ip_key);
            let (value, ttl): (Option<u64>, Option<i64>) =
                self.shared.query(&pipeline).await.ok()?;
            counts[index].ip = Some(count_of(value));
            counts[index].ip_ttl_ms = remaining_ttl_of(ttl);
        }
        Some(counts)
    }

    /// console 入口独立维的批量回读：逐键 `GET` + `PTTL`（跨库共享，Cluster 下各自独占 slot）。
    ///
    /// 与口令失败的来源 IP 维同一份「计数 + 剩余寿命」口径：合并进本地水位时按剩余 TTL 反推
    /// 共享窗口起点。任一批次读失败返回 `None`（保持上周期水位，不用 0 冒充）。
    pub(crate) async fn read_console_counts(
        &self,
        ips: &[String],
    ) -> Option<Vec<(u32, Option<u64>)>> {
        let mut counts = Vec::with_capacity(ips.len());
        for ip in ips {
            let ip: IpAddr = ip.parse().ok()?;
            let key = authfail_console_ip_key(ip);
            let mut pipeline = redis::Pipeline::new();
            pipeline.cmd("GET").arg(key.clone());
            pipeline.cmd("PTTL").arg(key);
            let (value, ttl): (Option<u64>, Option<i64>) =
                self.shared.query(&pipeline).await.ok()?;
            counts.push((count_of(value), remaining_ttl_of(ttl)));
        }
        Some(counts)
    }
}

/// Cluster 回读的一个库维度分组：同 tag（同一 slot）的 role/global 键。
pub(super) struct ReadbackGroup {
    /// 分组的 hash tag（断言同 slot 用）。
    pub(super) tag: String,
    /// (实体下标, role 键, global 键)。
    pub(super) roles: Vec<(usize, String, String)>,
}

/// 按 hash tag 把回读键分组：组内所有键同 slot，可以放进一条 Pipeline。
///
/// 只对库实例已知（[`AuthFailReadKey::scope`] 为 `Some`）的实体建组：`None` 的实体只回读
/// 来源 IP 维，由逐键 `GET` 路径处理。任何实体的 IP 非法（不该发生，键构造时已校验）
/// 返回 `None`。
pub(super) fn group_readback_by_tag(observed: &[AuthFailReadKey]) -> Option<Vec<ReadbackGroup>> {
    let mut groups: std::collections::BTreeMap<String, Vec<(usize, String, String)>> =
        std::collections::BTreeMap::new();
    for (index, entity) in observed.iter().enumerate() {
        let ip: IpAddr = entity.ip.parse().ok()?;
        let Some(scope) = entity.scope.as_deref() else {
            continue;
        };
        let keys = authfail_keys(ip, scope, &entity.role);
        let tag = hash_tag(&keys.role)?.to_owned();
        groups
            .entry(tag)
            .or_default()
            .push((index, keys.role, keys.global));
    }
    Some(
        groups
            .into_iter()
            .map(|(tag, roles)| ReadbackGroup { tag, roles })
            .collect(),
    )
}
