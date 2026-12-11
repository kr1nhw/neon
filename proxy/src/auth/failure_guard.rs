//! 认证失败预算：三维认证失败预算、有界指数退避与统一失败文案。

use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::admission::AuthGuardConfig;
use crate::metrics::Metrics;

/// 失败维度；取值即失败维度标签/认证节流次数的 `dimension` 标签值域。
///
/// 标签值沿用既有埋点名：`role` 指库内数据库用户名（不是平台 IAM 角色），`global` 指
/// 单个库实例（键里是控制面的库实例 ID）；两者的计数键都带库实例标识，不跨库累计。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthFailDimension {
    Ip,
    Role,
    Global,
}

/// 水位表键：来源 IP /（库实例, 数据库用户名）/（库实例）三个维度。
///
/// 库实例维度取控制面下发的 `project_id`（LakeBase 侧就是 `db.id`，全局唯一），**不是**
/// 客户端 StartupMessage 里的库名：库名有多种等价写法（`db`、`db--branch`、`ep-<id>`、
/// `db-direct`），按客户端字符串分桶会让同一库的角色预算被拆成多份，攻击者换写法即重置计数。
/// 库实例未确定时（老控制面不下发 `project_id`）只有来源 IP 维参与判定与记账：占位 scope
/// 的库维度键是被所有租户共用的桶（见 [`has_known_scope`]）。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum WatermarkKey {
    Ip(String),
    Role(String, String),
    Global(String),
    /// console-redirect 入口的来源 IP 维（与口令失败的来源 IP 维分开记、分开判）。
    ConsoleIp(String),
}

/// 认证前 IP 维的计数来源。
///
/// 口令失败（[`IpFailureSource::Password`]）与 console 入口的确认失败（[`IpFailureSource::Console`]）
/// 各记一维、各用一份阈值：console 入口没有口令校验，控制台变慢或连接池整点超时会批量产生
/// 确认超时，混进口令失败维会把同一 NAT 出口上口令正确的连接在认证前一起拒掉。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpFailureSource {
    Password,
    Console,
}

impl IpFailureSource {
    /// 该来源在本地水位表里的键。
    pub(crate) fn watermark_key(self, ip: &str) -> WatermarkKey {
        match self {
            Self::Password => WatermarkKey::ip(ip),
            Self::Console => WatermarkKey::console_ip(ip),
        }
    }
}

/// 水位表键里标识（库实例 / 数据库用户名）的长度上限。
///
/// 角色名直接来自未认证客户端的 StartupMessage（单条报文上限 10240 字节），不截断就会让
/// 水位表键随连接数无界增长；63 字节对齐 PostgreSQL 标识符上限。库实例标识来自控制面
/// （UUID），同样按此上限兜底。
const MAX_IDENT_BYTES: usize = 63;

/// 库实例标识未知时的占位 scope（老控制面不下发 `project_id` 时
/// [`crate::context::RequestContext::budget_scope`] 返回它）。
pub(crate) const UNKNOWN_SCOPE: &str = "-";

/// `scope` 是否为控制面下发的真实库实例标识（不是占位值）。
///
/// 水位键的作用域必须与判定作用域同口径：占位 scope 落成的库维度键
/// （`lb:authfail:{-}:role:<role>` 与 `lb:authfail:{-}`）是被所有租户共用的桶，而
/// 认证前判定固定用 `-`，任一租户的失败达阈值就会拒掉全集群所有租户。因此占位 scope
/// 只保留来源 IP 维，库维度等库实例确定后再记。
pub(crate) fn has_known_scope(scope: &str) -> bool {
    scope != UNKNOWN_SCOPE
}

/// 按 UTF-8 字符边界把标识截断到 [`MAX_IDENT_BYTES`]。
fn truncate_ident(value: impl Into<String>) -> String {
    let mut value = value.into();
    if value.len() > MAX_IDENT_BYTES {
        let mut end = MAX_IDENT_BYTES;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
    value
}

impl WatermarkKey {
    pub(crate) fn ip(ip: impl Into<String>) -> Self {
        Self::Ip(ip.into())
    }

    /// `scope` 是控制面的库实例标识（`-` 表示库未确定）；`role` 来自客户端 StartupMessage。
    pub(crate) fn role(scope: impl Into<String>, role: impl Into<String>) -> Self {
        Self::Role(truncate_ident(scope), truncate_ident(role))
    }

    /// `scope` 是控制面的库实例标识（`-` 表示库未确定）。
    pub(crate) fn global(scope: impl Into<String>) -> Self {
        Self::Global(truncate_ident(scope))
    }

    /// console-redirect 入口的来源 IP 维。
    pub(crate) fn console_ip(ip: impl Into<String>) -> Self {
        Self::ConsoleIp(ip.into())
    }
}

/// 1s 刷新回读的键（IP / 库实例 / 角色）。
///
/// 各标识在构造时按 [`MAX_IDENT_BYTES`] 截断，与 [`WatermarkKey`] 同口径：
/// 观测集合是常驻结构，不能让单条记录随 StartupMessage 上限（10240 字节）膨胀。
/// 去重与查找走 `HashMap`（`Hash`/`Eq`），不在全局锁内做线性长串比较。
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ObservedKey {
    ip: String,
    scope: String,
    role: String,
}

impl ObservedKey {
    /// 截断后构造：`role` 来自未认证客户端的 StartupMessage，`scope` 来自控制面。
    fn new(ip: &str, scope: &str, role: &str) -> Self {
        Self {
            ip: ip.to_owned(),
            scope: truncate_ident(scope),
            role: truncate_ident(role),
        }
    }
}

/// 1s 回读观测集合的条目上限（超出按登记时间淘汰最旧的一条）。
const MAX_OBSERVED_KEYS: usize = 1024;

/// 进程内水位表：每 1 秒由后台任务从共享 Redis 读回三维计数刷新（判定零 Redis）。
#[derive(Debug, Clone)]
pub(crate) struct FailureWatermarks {
    inner: std::sync::Arc<WatermarksInner>,
}

#[derive(Debug)]
struct WatermarksInner {
    window: Duration,
    /// `(窗口内失败次数, 窗口起点)`；窗口起点是该窗口**第一次**失败的时刻，不是最近一次。
    /// 1s 回读合并的条目按共享键剩余 TTL 反推同一窗口起点（[`FailureWatermarks::set_from_shared`]），
    /// 本地寿命不超过共享键。
    ///
    /// 语义是「首次失败起算的 60s 固定窗口」，与共享 Redis 的 `INCR`+`PEXPIRE`（仅 `n == 1`
    /// 设过期）一致。早先的实现按「最近一次失败刷新时间戳」做静默衰减：只要失败间隔 <60s
    /// 计数就只增不减，攻击者或一个拿着旧口令的重连循环（每 30–59s 一次）就能把
    /// `{库}:{角色}` 的计数顶到预算并**永久钉住**，该角色的正常用户连正确口令也被拒——
    /// 这与「不锁定账号」直接冲突。固定窗口把单次锁定上界压到 60s。
    entries: RwLock<HashMap<WatermarkKey, (u32, Instant)>>,
    /// 仅测试用：推进窗口的相对偏移，避免 `Instant` 减法下溢。
    elapsed_offset: RwLock<Duration>,
}

/// 水位表条目数上限：键里带客户端可控标识，给内存表一个硬上界兜底。
///
/// 满表不放弃记账：先清窗口外条目，仍满则淘汰最旧（最久未更新）的一条再写入。
const MAX_WATERMARK_ENTRIES: usize = 8192;

impl FailureWatermarks {
    pub(crate) fn new(window: Duration) -> Self {
        Self {
            inner: std::sync::Arc::new(WatermarksInner {
                window,
                entries: RwLock::new(HashMap::new()),
                elapsed_offset: RwLock::new(Duration::ZERO),
            }),
        }
    }

    fn effective_elapsed(&self, at: Instant) -> Duration {
        at.elapsed() + *self.inner.elapsed_offset.read()
    }

    /// 窗口长度（判定与对账共用）。
    pub(crate) fn window_len(&self) -> Duration {
        self.inner.window
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::new(Duration::from_secs(60))
    }

    /// 写入一条水位（未带共享剩余寿命的写入，用例构造水位表状态时使用）；与 [`Self::bump`]
    /// 共用同一上限判定。
    ///
    /// 写入保留已有窗口的起点（同一次攻击/同一批失败仍在同一窗口内），没有有效窗口时
    /// 以当前时刻开窗。这样本地计数与共享 Redis 的窗口边界都锚在「第一次失败」上。
    #[cfg(test)]
    pub(crate) fn set(&self, key: WatermarkKey, count: u32) {
        let now = Instant::now();
        let mut entries = self.inner.entries.write();
        if !entries.contains_key(&key) && entries.len() >= MAX_WATERMARK_ENTRIES {
            self.make_room(&mut entries);
        }
        let start = match entries.get(&key) {
            Some((_, start)) if self.effective_elapsed(*start) < self.inner.window => *start,
            _ => now,
        };
        entries.insert(key, (count, start));
    }

    /// 合并共享计数：条目寿命继承共享键的剩余 TTL，不以合并时刻重锚窗口起点。
    ///
    /// 共享计数由 `INCR` + `PEXPIRE`（仅 `n == 1` 设过期）维护，窗口起点是共享键的
    /// **第一次**失败。`remaining = Some(r)` 时本条目起点取 `now - (window - r)`：
    /// 源窗口还剩 `r`，本地条目就只活 `r`，不会把共享侧「首次失败起算」的计数搬进一个
    /// 从合并时刻起算的新窗口（否则单次锁定最坏约 2×window）。`r >= window` 说明窗口
    /// 刚开始、起点取当前时刻；`remaining = None`（本周期没回读到剩余寿命）时沿用本地
    /// 已有窗口起点，没有有效窗口才按当前时刻开窗。
    pub(crate) fn set_from_shared(
        &self,
        key: WatermarkKey,
        count: u32,
        remaining: Option<Duration>,
    ) {
        let now = Instant::now();
        let mut entries = self.inner.entries.write();
        if !entries.contains_key(&key) && entries.len() >= MAX_WATERMARK_ENTRIES {
            self.make_room(&mut entries);
        }
        let start = match remaining {
            Some(remaining) => {
                // `window - r` 饱和到 0：r >= window 时窗口起点即当前时刻。
                let elapsed = self.inner.window.saturating_sub(remaining);
                now.checked_sub(elapsed).unwrap_or(now)
            }
            None => match entries.get(&key) {
                Some((_, start)) if self.effective_elapsed(*start) < self.inner.window => *start,
                _ => now,
            },
        };
        entries.insert(key, (count, start));
    }

    /// 读取当前窗口内的计数；窗口已过期则删除条目并返回 0。
    ///
    /// 过期删除在写锁内重新比较（窗口起点/计数）后再删，避免并发 `bump`
    /// 刚写入的新计数被旧判定清掉。
    pub(crate) fn get(&self, key: &WatermarkKey) -> u32 {
        {
            let entries = self.inner.entries.read();
            match entries.get(key) {
                Some((count, start)) if self.effective_elapsed(*start) < self.inner.window => {
                    return *count;
                }
                Some(_) => {}
                None => return 0,
            }
        }
        let mut entries = self.inner.entries.write();
        let stale = match entries.get(key) {
            // 重新检查：并发 bump 会写入新窗口，此时不能再删。
            Some((count, start)) if self.effective_elapsed(*start) < self.inner.window => {
                return *count;
            }
            Some(_) => true,
            None => return 0,
        };
        if stale {
            entries.remove(key);
        }
        0
    }

    /// 读-改-写在同一次写锁内完成；窗口已过则从 1 重新开窗。返回更新后的计数。
    ///
    /// 窗口起点只在「本次是本窗口第一次失败」时写入，后续失败只加计数、不动起点，因此
    /// 计数在首次失败后满 `window` 即整体清零（固定窗口），不会被慢速滴灌无限续命。
    ///
    /// 水位键里有客户端可控的用户名，唯一（IP, 库实例, 用户名）组合能让表单调增长；达到
    /// [`MAX_WATERMARK_ENTRIES`] 时先原地清过期条目，仍满则淘汰最旧的一条再记账。满表分支
    /// **不会跳过记账**（跳过等于对该来源 fail-open），也不改动任何阈值。
    pub(crate) fn bump(&self, key: &WatermarkKey) -> u32 {
        let now = Instant::now();
        let mut entries = self.inner.entries.write();
        if !entries.contains_key(key) && entries.len() >= MAX_WATERMARK_ENTRIES {
            self.make_room(&mut entries);
        }
        let (next, start) = match entries.get(key) {
            Some((count, start)) if self.effective_elapsed(*start) < self.inner.window => {
                (count.saturating_add(1), *start)
            }
            _ => (1, now),
        };
        entries.insert(key.clone(), (next, start));
        next
    }

    /// 满表时腾出一个位置：先清窗口外条目，仍满则淘汰窗口起点最早的一条。
    ///
    /// 淘汰只丢掉那一条键的剩余窗口计数（效果等于它提前一个窗口过期），本次记账照常写入；
    /// 阈值与维度判定都不变，因此不会放宽任何已有判定。
    fn make_room(&self, entries: &mut HashMap<WatermarkKey, (u32, Instant)>) {
        let window = self.inner.window;
        entries.retain(|_, (_, start)| self.effective_elapsed(*start) < window);
        if entries.len() < MAX_WATERMARK_ENTRIES {
            return;
        }
        let before = entries.len();
        let oldest = entries
            .iter()
            .min_by_key(|(_, (_, start))| *start)
            .map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            entries.remove(&oldest);
            note_eviction(before, 1);
        }
    }

    /// 按窗口全表清扫过期条目（1s 刷新调用）。
    ///
    /// [`Self::get`] 只能清掉「本次被读到」的那条键：只失败过一次的唯一 IP / 唯一用户名
    /// 留下的条目不会再被 get 到，也不会被清理。这里按窗口统一 `retain`，并在超过
    /// [`MAX_WATERMARK_ENTRIES`] 时从最早开窗的条目开始丢弃，给表一个硬上界。
    pub(crate) fn prune(&self) {
        let window = self.inner.window;
        let mut entries = self.inner.entries.write();
        entries.retain(|_, (_, start)| self.effective_elapsed(*start) < window);
        if entries.len() > MAX_WATERMARK_ENTRIES {
            let before = entries.len();
            let excess = before - MAX_WATERMARK_ENTRIES;
            let mut oldest: Vec<(Instant, WatermarkKey)> = entries
                .iter()
                .map(|(key, (_, start))| (*start, key.clone()))
                .collect();
            oldest.sort_by_key(|(start, _)| *start);
            let mut evicted: usize = 0;
            for (_, key) in oldest.into_iter().take(excess) {
                if entries.remove(&key).is_some() {
                    evicted += 1;
                }
            }
            if evicted > 0 {
                note_eviction(before, evicted);
            }
        }
    }

    /// 水位表条目数（用例断言清扫与容量上限）。
    #[cfg(test)]
    pub(crate) fn len_for_test(&self) -> usize {
        self.inner.entries.read().len()
    }

    /// 某个键是否有条目（用例断言占位 scope 不落库维度键）。
    #[cfg(test)]
    pub(crate) fn contains_for_test(&self, key: &WatermarkKey) -> bool {
        self.inner.entries.read().contains_key(key)
    }

    #[cfg(test)]
    pub(crate) fn advance_window_for_test(&self, by: Duration) {
        *self.inner.elapsed_offset.write() += by;
    }

    /// 仅测试用：把某条目的窗口起点回拨，模拟该窗口已过期。
    #[cfg(test)]
    pub(crate) fn backdate_for_test(&self, key: &WatermarkKey, by: Duration) {
        let mut entries = self.inner.entries.write();
        if let Some((_, start)) = entries.get_mut(key) {
            *start = start.checked_sub(by).unwrap_or(*start);
        }
    }
}

/// 水位表淘汰的可观测性：WARN（带上限与当前条数）+ 淘汰计数。
///
/// 事件名 `admission_watermark_evict`（结构化字段 `limit`/`entries`/`evicted`），
/// 指标 `admission_watermark_evicted_total`：两条都要能在「表满降级」时被看板/告警看到，
/// 否则满表淘汰会静默发生。
fn note_eviction(entries_before: usize, evicted: usize) {
    Metrics::get()
        .admission
        .admission_watermark_evicted_total
        .inc_by(evicted as u64);
    tracing::warn!(
        event = "admission_watermark_evict",
        limit = MAX_WATERMARK_ENTRIES,
        entries = entries_before,
        evicted,
        "auth failure watermark table is full; evicting the oldest entry to keep accounting"
    );
}

/// 带阈值的退避计算：`min(base × factor^(n−threshold), max) × (1 + 2×clamp(jitter, -1, 1))`，
/// 结果再硬封顶 `max`，保证 `max` 是真上界（抖动不会把延迟抬到 1.5×max）。
///
/// 生产侧 `jitter ∈ [-0.25, 0.25]`，对应基线 `0.5×—1.5×`（安全要求第 2 条）；封顶后
/// 抖动仍在 `[0.5×max, max]` 内展开，保留打散效果。指数 clamp 到 32：`2^32×base` 必超任何
/// `max`，既防 `as i32` 回绕成负指数让退避塌缩，也不改变封顶结果。
pub(crate) fn backoff_delay_with_threshold(
    failures: u32,
    base_ms: u64,
    max_ms: u64,
    factor: f64,
    jitter: f64,
    threshold: u32,
) -> Duration {
    if failures < threshold {
        return Duration::ZERO;
    }
    let exponent = (failures - threshold).min(32);
    let raw = (base_ms as f64) * factor.powi(exponent as i32);
    let capped = raw.min(max_ms as f64);
    // 抖动系数 = 1 + 2×jitter：生产侧取 jitter∈[-0.25, 0.25] → 0.5×—1.5× 基线（安全要求第 2 条）。
    let scaled = capped * (1.0 + 2.0 * jitter.clamp(-1.0, 1.0));
    Duration::from_millis(scaled.min(max_ms as f64) as u64)
}

/// 失败响应延迟：`max(统一基础延迟, 渐进退避)`（安全要求，FE「失败 ≥3 次注入退避」）。
///
/// `failures` 取记账后的来源 IP 失败计数；达 `backoff_threshold` 后逐次爬升、硬封顶 `max`，
/// 低于阈值时退避为 0、只剩基础延迟。只延迟响应，不改闸门判定，也不计认证退避次数/认证节流次数。
pub(crate) fn failure_delay_from_guard(guard: &AuthGuardConfig, failures: u32) -> Duration {
    let backoff = backoff_delay_with_threshold(
        failures,
        guard.backoff_base_ms,
        guard.backoff_max_ms,
        2.0,
        rand::random::<f64>() * 0.5 - 0.25,
        guard.backoff_threshold,
    );
    backoff.max(Duration::from_millis(guard.fail_delay_base_ms))
}

/// 预算命中：报告触发维度、当前水位、该维度阈值与本次应注入的退避时长。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BudgetHit {
    dimension: AuthFailDimension,
    backoff: Duration,
    active: u32,
    limit: u32,
}

impl BudgetHit {
    pub(crate) fn dimension(self) -> AuthFailDimension {
        self.dimension
    }

    pub(crate) fn backoff(self) -> Duration {
        self.backoff
    }

    /// 命中维度的当前水位（结构化事件的 `active` 字段）。
    pub(crate) fn active(self) -> u32 {
        self.active
    }

    /// 命中维度的阈值（结构化事件的 `limit` 字段）。
    pub(crate) fn limit(self) -> u32 {
        self.limit
    }
}

/// 一次判定所用的预算：三个维度的阈值、退避起止与退避阈值。
///
/// 三个维度都按单个库实例计：`per_ip_failures_per_min` 按来源 IP，
/// `per_db_user_failures_per_min` 按库内数据库用户名（`{<db_id>}:role:<role>`，这里的
/// `role` 是数据库用户名，不是平台 IAM 角色），`per_db_failures_per_min` 按库实例。
///
/// 来源：运行期生效的 [`AuthGuardConfig`]——控制面在端点/库确定后下发的 `auth_guard` 段
/// （[`crate::control_plane::messages::AuthGuardPolicy`]）合并进程兜底后的快照，由
/// [`crate::admission::runtime::AdmissionRuntime`] 维护。判定与退避公式只认这一份生效配置。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthBudget {
    per_ip_failures_per_min: u32,
    per_db_user_failures_per_min: u32,
    per_db_failures_per_min: u32,
    backoff_base_ms: u64,
    backoff_max_ms: u64,
    backoff_threshold: u32,
}

impl AuthBudget {
    /// 从生效配置构造预算。
    pub(crate) fn from_config(config: &AuthGuardConfig) -> Self {
        Self {
            per_ip_failures_per_min: config.per_ip_failures_per_min,
            per_db_user_failures_per_min: config.per_db_user_failures_per_min,
            per_db_failures_per_min: config.per_db_failures_per_min,
            backoff_base_ms: config.backoff_base_ms,
            backoff_max_ms: config.backoff_max_ms,
            backoff_threshold: config.backoff_threshold,
        }
    }
}

/// 认证失败预算闸门（判定读水位表，仅失败时写共享计数）。
pub(crate) struct AuthFailureGuard {
    watermarks: FailureWatermarks,
    /// 进程配置预算（缺策略段时的兜底）。
    budget: AuthBudget,
    /// 共享 Redis 三维计数写入器（None = 只读进程内水位）。
    writer: Option<std::sync::Arc<crate::admission::shared_redis::RedisAuthFailWriter>>,
    /// 1s 刷新回读的键（租户/ip/db/role + 登记时间；上限 1024，超出淘汰最旧）。
    ///
    /// 键里的客户端可控标识已按 [`MAX_IDENT_BYTES`] 截断，因此整表的常驻内存有上界
    /// （≤1024 条 × 单条约 250 字节），不再随连接数与 StartupMessage 长度放大。
    observed: parking_lot::Mutex<HashMap<ObservedKey, tokio::time::Instant>>,
    /// 节流事件计数（与认证节流次数同步 +1，供用例断言「值真的变了」）。
    throttle_events: std::sync::atomic::AtomicUsize,
}

impl AuthFailureGuard {
    pub(crate) fn new(config: &AuthGuardConfig, watermarks: FailureWatermarks) -> Self {
        Self {
            watermarks,
            budget: AuthBudget::from_config(config),
            writer: None,
            observed: parking_lot::Mutex::new(HashMap::new()),
            throttle_events: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// 认证前置判定：只读进程内水位表，按进程预算判定（0 次 Redis）。
    ///
    /// `scope` 为库实例标识（控制面的 `project_id`）；库确定前传 `-`，此时只判来源 IP 维
    /// （占位 scope 的库维度键是被所有租户共用的桶，读到的计数不属于本库）。
    pub(crate) fn check(
        &self,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        self.check_with(&self.budget, ip, scope, role)
    }

    /// 按**本次请求的预算**判定：端点/库确定后可用控制面下发的 `auth_guard` 段替换
    /// 进程预算，维度判定与退避公式不变。
    ///
    /// 库实例未确定（`scope` 为占位值，见 [`has_known_scope`]）时只判来源 IP 维：库维度键
    /// `lb:authfail:{-}:role:<role>` / `lb:authfail:{-}` 不可能有本库的计数，读到/判定到的
    /// 必是别的租户的失败，用它拒绝会跨租户扩散。库实例确定后三维判定不变。
    ///
    /// IP 维读口令失败计数（[`IpFailureSource::Password`]）；console 入口走
    /// [`Self::check_console_with`]，IP 维改读 console 独立维。
    pub(crate) fn check_with(
        &self,
        budget: &AuthBudget,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        self.check_with_ip_source(
            budget,
            IpFailureSource::Password,
            budget.per_ip_failures_per_min,
            ip,
            scope,
            role,
        )
    }

    /// console 入口的判定：IP 维读 console 独立水位与独立阈值，角色/库维度与口令失败同口径。
    ///
    /// `ip_limit` 是 console 入口的来源 IP 阈值（进程参数
    /// `--admission-auth-console-per-ip-failures-per-min`，默认 30）：独立维度用独立阈值，
    /// 不借用口令失败维的 10/min。
    pub(crate) fn check_console_with(
        &self,
        budget: &AuthBudget,
        ip_limit: u32,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        self.check_with_ip_source(budget, IpFailureSource::Console, ip_limit, ip, scope, role)
    }

    /// 三维判定的共同实现：IP 维按 `ip_source` 取计数、按 `ip_limit` 比阈值，
    /// 角色/库维度只在库实例确定后判定。
    fn check_with_ip_source(
        &self,
        budget: &AuthBudget,
        ip_source: IpFailureSource,
        ip_limit: u32,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        self.observe(ip, scope, role);
        let ip_count = self.watermarks.get(&ip_source.watermark_key(ip));

        let hit = if ip_count >= ip_limit {
            Some((AuthFailDimension::Ip, ip_count, ip_limit))
        } else if has_known_scope(scope) {
            let role_count = self.watermarks.get(&WatermarkKey::role(scope, role));
            let global_count = self.watermarks.get(&WatermarkKey::global(scope));
            if role_count >= budget.per_db_user_failures_per_min {
                Some((
                    AuthFailDimension::Role,
                    role_count,
                    budget.per_db_user_failures_per_min,
                ))
            } else if global_count >= budget.per_db_failures_per_min {
                Some((
                    AuthFailDimension::Global,
                    global_count,
                    budget.per_db_failures_per_min,
                ))
            } else {
                None
            }
        } else {
            None
        };

        match hit {
            Some((dimension, count, limit)) => {
                let backoff = backoff_delay_with_threshold(
                    count,
                    budget.backoff_base_ms,
                    budget.backoff_max_ms,
                    2.0,
                    rand::random::<f64>() * 0.5 - 0.25,
                    budget.backoff_threshold,
                );
                // 按命中维度累加节流次数（判据）。console 入口的来源 IP 维落独立标签，
                // 否则控制台确认超时与口令喷洒会共用一个序列。
                Metrics::get()
                    .admission
                    .auth_guard_throttle_total
                    .inc(crate::metrics::AuthFailDimLabel::from_source_dimension(
                        ip_source, dimension,
                    ));
                self.throttle_events
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(BudgetHit {
                    dimension,
                    backoff,
                    active: count,
                    limit,
                })
            }
            None => Ok(()),
        }
    }

    /// 认证失败记账：本地水位表立即 +1（首次失败起 60s 固定窗口），返回记账后的来源 IP 失败计数。
    ///
    /// 返回值供失败响应路径计算渐进退避（`AdmissionRuntime::failure_delay`）。共享 Redis 的计数写入
    /// （`lb:authfail:*`）由 [`crate::admission::shared_redis::RedisAuthFailWriter`] 完成；
    /// 1s 刷新循环负责回读共享计数并合并到水位表。
    ///
    /// 库实例未确定（`scope` 为占位值，见 [`has_known_scope`]）时只记来源 IP 维：占位 scope 的
    /// 库维度键是跨租户共享桶，任一租户的失败都会拒掉全集群所有租户。库实例确定后的第二次
    /// 判定/记账带真实 scope，再补记库维度。
    pub(crate) fn record_failure(&self, ip: &str, scope: &str, role: &str) -> u32 {
        let known_scope = has_known_scope(scope);
        if let Some(writer) = self.writer.as_ref() {
            if known_scope {
                writer.record(ip, scope, role);
            } else {
                writer.record_ip(ip);
            }
        }
        let ip_count = self.watermarks.bump(&WatermarkKey::ip(ip));
        if known_scope {
            self.watermarks.bump(&WatermarkKey::role(scope, role));
            self.watermarks.bump(&WatermarkKey::global(scope));
        }
        ip_count
    }

    /// 记录本次判定涉及的键（1s 刷新按此集合回读共享计数）。
    ///
    /// 键按 [`ObservedKey::new`] 截断后入 `HashMap` 去重：单条记录的字节数有上界，
    /// 去重与查找是哈希比较而不是锁内对整表的线性字符串比较。
    fn observe(&self, ip: &str, scope: &str, role: &str) {
        let now = tokio::time::Instant::now();
        let key = ObservedKey::new(ip, scope, role);
        let mut observed = self.observed.lock();
        if !observed.contains_key(&key) && observed.len() >= MAX_OBSERVED_KEYS {
            // 满集合先淘汰最旧的登记项，再插入本次的键（新键不会被自己挤掉）。
            if let Some(oldest) = observed
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(key, _)| key.clone())
            {
                observed.remove(&oldest);
            }
        }
        observed.insert(key, now);
    }

    /// 1s 刷新：先全表清扫过期水位，再一次批量回读共享计数（含每维剩余 TTL）并合并进本地
    /// 水位表（取 `max(local, shared)`，不相加；合并条目寿命继承共享键剩余 TTL）。
    ///
    /// 清扫必须无条件执行（未接共享 Redis 也要做），否则「只失败过一次」的唯一
    /// IP / 用户名条目永远不会再被 `get` 到、也永远不会被清理。
    ///
    /// 观测键的 scope 为占位值（见 [`has_known_scope`]）时只回读来源 IP 维，回读请求里
    /// `scope` 为 `None`，库维度保持 `None`；库维度键不属于本库，读回来的必是别的租户的计数。
    ///
    /// 超过 2×窗口未再被判定引用的键不再回读并从集合中清理，避免观测集合随
    /// 唯一（ip, 库, 角色）组合单调增长。未接入共享 Redis 时只做清理、不回读。
    pub(crate) async fn refresh_from_shared(&self) {
        // 窗口自然衰减：`get` 只清本次读到的键，这里按窗口清扫整张表。
        self.watermarks.prune();
        let now = tokio::time::Instant::now();
        let max_age = self.watermarks.window_len().saturating_mul(2);
        let keys: Vec<ObservedKey> = {
            let mut observed = self.observed.lock();
            observed.retain(|_, at| now.saturating_duration_since(*at) < max_age);
            observed.keys().cloned().collect()
        };
        let Some(writer) = self.writer.as_ref() else {
            return;
        };
        if keys.is_empty() {
            return;
        }
        let request: Vec<crate::admission::shared_redis::AuthFailReadKey> = keys
            .iter()
            .map(|key| crate::admission::shared_redis::AuthFailReadKey {
                ip: key.ip.clone(),
                // 库实例未确定：只回读来源 IP 维（`None` = 不读库维度键）。
                scope: has_known_scope(&key.scope).then(|| key.scope.clone()),
                role: key.role.clone(),
            })
            .collect();
        let Some(counts) = writer.read_counts_batch(&request).await else {
            return;
        };
        let remaining = |ttl_ms: Option<u64>| ttl_ms.map(Duration::from_millis);
        for (key, counts) in keys.iter().zip(counts) {
            // 单维度 `None` 表示本周期没回读到该维度（Cluster 下 ip 键逐键轮转、
            // 占位 scope 的库维度不读），保持本地水位。
            if let Some(count) = counts.ip {
                self.merge(
                    WatermarkKey::ip(&key.ip),
                    count,
                    remaining(counts.ip_ttl_ms),
                );
            }
            if has_known_scope(&key.scope) {
                if let Some(count) = counts.role {
                    self.merge(
                        WatermarkKey::role(&key.scope, &key.role),
                        count,
                        remaining(counts.role_ttl_ms),
                    );
                }
                if let Some(count) = counts.global {
                    self.merge(
                        WatermarkKey::global(&key.scope),
                        count,
                        remaining(counts.global_ttl_ms),
                    );
                }
            }
        }
    }

    /// 合并一条共享计数：只在 `shared > local` 时覆盖，窗口起点继承共享键剩余 TTL。
    ///
    /// `remaining` 为共享键的剩余寿命（毫秒转 [`Duration`]）；`None` 表示本周期不可得，
    /// 此时退回本地已有窗口或按当前时刻开窗。
    fn merge(&self, key: WatermarkKey, shared: u32, remaining: Option<Duration>) {
        let local = self.watermarks.get(&key);
        if shared > local {
            self.watermarks.set_from_shared(key, shared, remaining);
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        watermarks: FailureWatermarks,
        per_ip: u32,
        per_db_user: u32,
        per_db: u32,
    ) -> Self {
        Self {
            watermarks,
            budget: AuthBudget {
                per_ip_failures_per_min: per_ip,
                per_db_user_failures_per_min: per_db_user,
                per_db_failures_per_min: per_db,
                backoff_base_ms: 100,
                backoff_max_ms: 2000,
                backoff_threshold: 3,
            },
            writer: None,
            observed: parking_lot::Mutex::new(HashMap::new()),
            throttle_events: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// 追加/替换共享写入器（装配期调用，避免重建整个 guard）。
    pub(crate) fn set_writer(
        &mut self,
        writer: std::sync::Arc<crate::admission::shared_redis::RedisAuthFailWriter>,
    ) {
        self.writer = Some(writer);
    }

    /// 节流事件计数（用例断言用；生产读认证节流次数）。
    #[cfg(test)]
    pub(crate) fn throttle_events(&self) -> usize {
        self.throttle_events
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 1s 回读观测集合长度（用例断言过期清理）。
    #[cfg(test)]
    pub(crate) fn observed_len_for_test(&self) -> usize {
        self.observed.lock().len()
    }

    /// 观测集合里客户端可控标识（库实例/用户名）的最大字节数。
    ///
    /// 用例断言「观测集合与水位键同一截断口径」：单条记录不会随 StartupMessage 上限放大。
    #[cfg(test)]
    pub(crate) fn observed_max_ident_bytes_for_test(&self) -> usize {
        self.observed
            .lock()
            .keys()
            .map(|key| key.scope.len().max(key.role.len()))
            .max()
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn check_for_test(
        &self,
        ip: &str,
        scope: &str,
        role: &str,
    ) -> Result<(), BudgetHit> {
        self.check(ip, scope, role)
    }

    /// 某个来源 IP 在口令失败维的当前计数（用例断言 console 记账不进口令失败维）。
    #[cfg(test)]
    pub(crate) fn password_ip_failures_for_test(&self, ip: &str) -> u32 {
        self.watermarks.get(&WatermarkKey::ip(ip))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{AuthFailDimension, FailureWatermarks, WatermarkKey, backoff_delay_with_threshold};

    /// 进程默认阈值（失败 ≥3 次才注入退避，安全要求第 2 条）下的退避时长。
    fn backoff(failures: u32, jitter: f64) -> Duration {
        backoff_delay_with_threshold(failures, 100, 2000, 2.0, jitter, 3)
    }

    #[test]
    fn no_backoff_below_threshold() {
        assert_eq!(backoff(2, 0.0), Duration::ZERO);
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        let f = |n: u32| backoff(n, 0.0).as_millis() as u64;
        assert_eq!(f(3), 100); // 100 * 2^0
        assert_eq!(f(4), 200); // 100 * 2^1
        assert_eq!(f(5), 400);
        assert_eq!(f(6), 800);
        assert_eq!(f(7), 1600);
        assert_eq!(f(8), 2000); // 上限封顶
        assert_eq!(f(20), 2000);
    }

    #[test]
    fn jitter_stays_inside_half_to_one_and_a_half() {
        assert_eq!(backoff(5, 0.0).as_millis(), 400);
        assert_eq!(backoff(5, 1.0).as_millis(), 1200);
    }

    /// 抖动后硬封顶：饱和段即使取最大抖动也不超过 max（max 是真上界，不是 1.5×max）。
    #[test]
    fn jittered_backoff_never_exceeds_max() {
        // n=20 远超封顶；jitter=+1（系数 3）旧实现会给 3×max，新实现硬封顶到 max。
        assert_eq!(backoff(20, 1.0).as_millis(), 2000);
        assert_eq!(backoff(20, -0.25).as_millis(), 1000); // 生产下限 jitter=-0.25 → 0.5×max
        assert!(backoff(20, 0.25).as_millis() <= 2000);
    }

    /// 指数 clamp：失败计数饱和到 u32::MAX 时指数不回绕成负数，退避仍封顶而非塌缩。
    #[test]
    fn saturated_failure_count_clamps_exponent() {
        assert_eq!(backoff(u32::MAX, 0.0).as_millis(), 2000);
        assert_eq!(
            backoff_delay_with_threshold(u32::MAX, 100, 5000, 2.0, 0.0, 3).as_millis(),
            5000
        );
    }

    #[test]
    fn any_dimension_reaching_budget_blocks_and_reports_dimension() {
        let wm = FailureWatermarks::for_test();
        wm.set(WatermarkKey::role("db-1", "app_rw"), 20);
        wm.set(WatermarkKey::global("db-1"), 499);
        let guard = super::AuthFailureGuard::for_test(wm, 10, 20, 500);
        let hit = guard
            .check_for_test("10.0.0.7", "db-1", "app_rw")
            .unwrap_err();
        assert_eq!(hit.dimension(), AuthFailDimension::Role);
        // 结构化事件的 active/limit 取命中维度的真实水位与阈值。
        assert_eq!(hit.active(), 20);
        assert_eq!(hit.limit(), 20);
    }

    #[test]
    fn global_dimension_triggers_when_role_dimension_is_clean() {
        let wm = FailureWatermarks::for_test();
        wm.set(WatermarkKey::global("db-1"), 500);
        let guard = super::AuthFailureGuard::for_test(wm, 10, 20, 500);
        let hit = guard
            .check_for_test("10.0.0.7", "db-1", "app_rw")
            .unwrap_err();
        assert_eq!(hit.dimension(), AuthFailDimension::Global);
    }

    /// 不同库实例不共享 role/global 水位（同名库跨租户在 LakeBase 侧是两个不同的 db_id）。
    #[test]
    fn watermarks_are_scoped_by_database() {
        let wm = FailureWatermarks::for_test();
        wm.set(WatermarkKey::role("db-tenant-a", "app_rw"), 20);
        wm.set(WatermarkKey::global("db-tenant-a"), 500);
        let guard = super::AuthFailureGuard::for_test(wm, 10, 20, 500);
        assert!(
            guard
                .check_for_test("10.0.0.9", "db-tenant-b", "app_rw")
                .is_ok(),
            "another database must not be blocked by the watermarks of a different one"
        );
        assert!(
            guard
                .check_for_test("10.0.0.9", "db-tenant-a", "app_rw")
                .is_err()
        );
    }

    /// 过期条目的删除必须比较当前值：并发 bump 已刷新时间戳时不得清掉新计数。
    #[test]
    fn expired_entry_is_reset_by_bump_and_readable_again() {
        let wm = FailureWatermarks::for_test();
        let key = WatermarkKey::role("db-1", "app_rw");
        wm.set(key.clone(), 5);
        wm.backdate_for_test(&key, Duration::from_secs(61));
        assert_eq!(
            wm.get(&key),
            0,
            "an expired entry reads 0 and is cleaned up"
        );

        // 过期后新的失败从 1 重新计数；随后读取不能把这条新计数当过期删掉。
        assert_eq!(wm.bump(&key), 1);
        assert_eq!(wm.get(&key), 1);
    }

    /// 固定窗口：窗口起点是**第一次**失败，后续失败只加计数、不续命。
    ///
    /// 回归用例（覆盖「慢速滴灌钉死预算」）：每 59s 失败一次，早先的「静默 60s 才清零」实现
    /// 会让计数一路涨到阈值并永久保持，该库角色的正常用户连正确口令也被拒。
    #[test]
    fn slow_drip_cannot_pin_the_budget_window() {
        let wm = FailureWatermarks::for_test();
        let key = WatermarkKey::role("db-1", "app_rw");

        // t=0 第一次失败，窗口从此刻起算。
        assert_eq!(wm.bump(&key), 1);
        // t=59s 仍在同一窗口内：计数 +1，但起点不变。
        wm.advance_window_for_test(Duration::from_secs(59));
        assert_eq!(wm.bump(&key), 2);
        // t=120s（距首次失败 120s）：窗口早已到期，计数从 1 重新起算，而不是 3。
        wm.advance_window_for_test(Duration::from_secs(61));
        assert_eq!(wm.bump(&key), 1);
        // t=240s 同样重置，计数不会随时间单调累加。
        wm.advance_window_for_test(Duration::from_secs(120));
        assert_eq!(wm.bump(&key), 1);
    }

    /// 到期判定与写入同一口径：`set`（未带剩余寿命的写入）也按窗口起点续用/重置。
    #[test]
    fn merge_keeps_the_window_start_of_the_current_window() {
        let wm = FailureWatermarks::for_test();
        let key = WatermarkKey::global("db-1");
        assert_eq!(wm.bump(&key), 1);
        wm.advance_window_for_test(Duration::from_secs(30));
        // 合并写不重开窗口：本次窗口仍从 T0 起算，再推进 31s 即过期。
        wm.set(key.clone(), 40);
        assert_eq!(wm.get(&key), 40);
        wm.advance_window_for_test(Duration::from_secs(31));
        assert_eq!(wm.get(&key), 0, "the merged entry keeps the original window start");
    }

    /// 合并共享计数时继承共享窗口起点：源窗口还剩 5s，本条目就只活 5s，而不是再给 60s。
    #[test]
    fn merged_entry_inherits_the_shared_window_start() {
        let wm = FailureWatermarks::for_test();
        let key = WatermarkKey::global("db-1");
        wm.set_from_shared(key.clone(), 40, Some(Duration::from_secs(5)));
        assert_eq!(wm.get(&key), 40);
        // 起点取 now − (window − remaining) = 55s 前，再过 6s 即源窗口结束。
        wm.advance_window_for_test(Duration::from_secs(6));
        assert_eq!(
            wm.get(&key),
            0,
            "a merged entry must expire with the shared window instead of opening a new one"
        );
    }

    /// 剩余寿命不可得（本周期没回读到）时保持完整窗口：不从合并时刻以外的地方开窗。
    #[test]
    fn merged_entry_without_remaining_ttl_keeps_a_full_window() {
        let wm = FailureWatermarks::for_test();
        let key = WatermarkKey::global("db-1");
        wm.set_from_shared(key.clone(), 7, None);
        assert_eq!(wm.get(&key), 7);
        wm.advance_window_for_test(Duration::from_secs(59));
        assert_eq!(wm.get(&key), 7, "a missing remaining TTL keeps a full window");
        wm.advance_window_for_test(Duration::from_secs(2));
        assert_eq!(wm.get(&key), 0);
    }

    /// 合并链路口径：`merge` 把共享剩余寿命透传给水位表，条目到期时刻跟着源窗口走。
    ///
    /// 回读链路（`refresh_from_shared` → `merge`）与水位表写入是两层：只测
    /// [`super::FailureWatermarks::set_from_shared`] 证明不了调用点把剩余寿命传了下来，
    /// 这里经 `AuthFailureGuard::merge` 断言同一件事。
    #[test]
    fn merge_passes_the_shared_remaining_ttl_to_the_watermarks() {
        let wm = FailureWatermarks::for_test();
        let guard = super::AuthFailureGuard::for_test(wm.clone(), 10, 1, 1);
        let key = WatermarkKey::global("db-1");
        guard.merge(key.clone(), 40, Some(Duration::from_secs(5)));
        assert_eq!(wm.get(&key), 40);
        wm.advance_window_for_test(Duration::from_secs(6));
        assert_eq!(
            wm.get(&key),
            0,
            "a merged entry must expire with the shared window instead of opening a new one"
        );
    }

    /// 占位 scope（库实例未确定）只记来源 IP 维：`-` 作用域的 role/global 键是跨租户
    /// 共享桶，落进去后任一租户的失败都会拒掉全集群所有租户。
    #[test]
    fn placeholder_scope_keeps_role_and_global_dimensions_local() {
        let wm = FailureWatermarks::for_test();
        let guard = super::AuthFailureGuard::for_test(wm.clone(), 10, 1, 1);
        guard.record_failure("10.0.0.7", "-", "app_rw");
        assert!(
            guard.check_for_test("10.0.0.8", "-", "app_rw").is_ok(),
            "a failure under the placeholder scope must not fill the database dimensions"
        );
        assert_eq!(
            wm.len_for_test(),
            1,
            "the placeholder scope only records the source-IP watermark"
        );
        assert!(!wm.contains_for_test(&WatermarkKey::role("-", "app_rw")));
        assert!(!wm.contains_for_test(&WatermarkKey::global("-")));

        // 同一来源 IP 连续失败到 per_ip 才命中 IP 维。
        for _ in 1..10 {
            guard.record_failure("10.0.0.8", "-", "app_rw");
        }
        assert!(
            guard.check_for_test("10.0.0.8", "-", "app_rw").is_ok(),
            "nine failures stay below the per-IP budget"
        );
        guard.record_failure("10.0.0.8", "-", "app_rw");
        let hit = guard
            .check_for_test("10.0.0.8", "-", "app_rw")
            .unwrap_err();
        assert_eq!(hit.dimension(), AuthFailDimension::Ip);
    }

    /// console 维与口令失败维各判各的：两个方向的计数都不越界读取。
    ///
    /// 把 console 判定改回读口令失败维（`WatermarkKey::ip`），或让 console 记账写进口令失败维，
    /// 下面的两条独立断言至少一条不成立。
    #[test]
    fn console_and_password_ip_dimensions_do_not_read_each_other() {
        let wm = FailureWatermarks::for_test();
        let guard = super::AuthFailureGuard::for_test(wm.clone(), 10, 20, 500);
        let console_limit = 30;

        // 口令失败到阈值（10）：口令失败维拒绝，console 维仍放行。
        for _ in 0..10 {
            guard.record_failure("10.0.0.7", "-", "app_rw");
        }
        assert!(guard.check_for_test("10.0.0.7", "-", "app_rw").is_err());
        assert!(
            guard
                .check_console_with(&guard.budget, console_limit, "10.0.0.7", "-", "app_rw")
                .is_ok(),
            "password failures must not fill the console dimension"
        );

        // console 维到 30：console 判定拒绝，口令失败维仍是 0、判定放行。
        assert_eq!(guard.password_ip_failures_for_test("10.0.0.8"), 0);
        for _ in 0..console_limit {
            wm.bump(&WatermarkKey::console_ip("10.0.0.8"));
        }
        assert!(
            guard
                .check_console_with(&guard.budget, console_limit, "10.0.0.8", "-", "app_rw")
                .is_err()
        );
        assert!(
            guard.check_for_test("10.0.0.8", "-", "app_rw").is_ok(),
            "console confirmations must not fill the password-failure dimension"
        );
    }

    #[test]
    fn account_is_not_locked_after_budget_failure() {
        let wm = FailureWatermarks::for_test();
        wm.set(WatermarkKey::ip("10.0.0.7"), 10);
        let guard = super::AuthFailureGuard::for_test(wm.clone(), 10, 20, 500);
        assert!(
            guard
                .check_for_test("10.0.0.7", "-", "app_rw")
                .is_err()
        );
        // 退避只延迟响应：预算命中不写入任何锁定状态，窗口外仍可登录
        wm.advance_window_for_test(Duration::from_secs(61));
        assert!(
            guard
                .check_for_test("10.0.0.7", "-", "app_rw")
                .is_ok()
        );
    }

    #[test]
    fn client_message_is_identical_for_missing_role_and_bad_password() {
        // 账号不存在与口令错误共用同一对客文案（安全要求第 1 条）
        let msg = crate::auth::AuthError::password_failed("app_rw").to_string();
        assert_eq!(msg, "password authentication failed for user 'app_rw'");
    }

    #[test]
    fn check_reads_watermarks_only() {
        // 认证前置判定只读进程内水位表，成功路径不触 Redis
        let wm = FailureWatermarks::for_test();
        let guard = super::AuthFailureGuard::for_test(wm.clone(), 10, 20, 500);
        assert!(
            guard
                .check_for_test("10.0.0.7", "-", "app_rw")
                .is_ok()
        );
        // 前置判定不新增任何水位条目；只有 record_failure 才写
        assert_eq!(wm.len_for_test(), 0);
    }

    /// 1s 回读集合按 2×窗口清理，唯一（ip, 库, 角色）组合不会单调增长。
    #[tokio::test(start_paused = true)]
    async fn observed_keys_are_pruned_after_two_windows() {
        let guard = super::AuthFailureGuard::for_test(
            FailureWatermarks::new(Duration::from_secs(60)),
            10,
            20,
            500,
        );
        assert!(
            guard
                .check("10.0.0.7", "db-1", "app_rw")
                .is_ok()
        );
        assert_eq!(guard.observed_len_for_test(), 1);

        tokio::time::advance(Duration::from_secs(121)).await;
        // 未接共享 Redis 时也做清理（只不再回读）。
        guard.refresh_from_shared().await;
        assert_eq!(
            guard.observed_len_for_test(),
            0,
            "observed keys older than 2 windows must be pruned"
        );
    }

    /// 命中节流时计数 +1（与指标同一路径，用例断言「值真的变了」）。
    #[test]
    fn throttle_events_increment_on_hit() {
        let watermarks = FailureWatermarks::new(Duration::from_secs(60));
        let guard = super::AuthFailureGuard::for_test(watermarks, 1, 100, 100);
        guard.record_failure("10.0.0.7", "db-42", "app_rw");
        assert!(guard.check("10.0.0.7", "db-42", "app_rw").is_err());
        assert_eq!(guard.throttle_events(), 1);
        assert!(guard.check("10.0.0.7", "db-42", "app_rw").is_err());
        assert_eq!(guard.throttle_events(), 2);
    }

    /// 只失败过一次的唯一 IP / 用户名留下的条目，必须由 1s 刷新按窗口清扫掉。
    #[tokio::test(start_paused = true)]
    async fn stale_watermark_entries_are_pruned_by_refresh() {
        let watermarks = FailureWatermarks::new(Duration::from_secs(60));
        let guard = super::AuthFailureGuard::for_test(watermarks.clone(), 10, 20, 500);
        for i in 0..3u8 {
            // 每次换一个唯一用户名：这些条目不会被再次 `get` 到，只能靠全表清扫回收。
            guard.record_failure("10.0.0.7", "db-1", &format!("user_{i}"));
        }
        assert_eq!(
            watermarks.len_for_test(),
            5,
            "3 failures write 1 ip, 1 global and 3 role watermark entries"
        );

        // 水位表用 `std::time::Instant`（不受 tokio paused 时钟影响），按测试偏移推进窗口。
        watermarks.advance_window_for_test(Duration::from_secs(61));
        guard.refresh_from_shared().await;
        assert_eq!(
            watermarks.len_for_test(),
            0,
            "watermark entries outside the window must be swept by the full-table scan"
        );
    }

    /// 观测集合与水位键同一截断口径：10KB 的库名/用户名只留 63 字节，同一键只登记一次。
    #[test]
    fn observed_keys_are_truncated_and_deduplicated() {
        let guard = super::AuthFailureGuard::for_test(
            FailureWatermarks::new(Duration::from_secs(60)),
            10,
            20,
            500,
        );
        let long_db = "d".repeat(10240);
        let long_role = "r".repeat(10240);
        assert!(
            guard
                .check("10.0.0.7", &long_db, &long_role)
                .is_ok()
        );
        assert_eq!(guard.observed_len_for_test(), 1);
        assert_eq!(
            guard.observed_max_ident_bytes_for_test(),
            super::MAX_IDENT_BYTES,
            "client-controlled idents must be truncated before they enter the observed set"
        );
        // 同一组（ip, 租户, 库, 用户名）再次判定：哈希去重后仍只有一条。
        assert!(
            guard
                .check("10.0.0.7", &long_db, &long_role)
                .is_ok()
        );
        assert_eq!(
            guard.observed_len_for_test(),
            1,
            "the same observed key must be recorded once"
        );
    }

    /// 客户端可控的库名 / 用户名进水位键前按标识符上限截断，避免键无界增长。
    #[test]
    fn watermark_keys_truncate_client_controlled_idents() {
        let long_role = "r".repeat(10240);
        let long_db = "d".repeat(10240);
        let key = WatermarkKey::role(long_db.as_str(), long_role.as_str());

        let WatermarkKey::Role(scope, role) = &key else {
            panic!("the role dimension must use a Role key");
        };
        assert_eq!(scope.len(), super::MAX_IDENT_BYTES);
        assert_eq!(role.len(), super::MAX_IDENT_BYTES);
        // 截断后的键仍在内存表里表现得像一条普通条目。
        let wm = FailureWatermarks::for_test();
        assert_eq!(wm.bump(&key), 1);
        assert_eq!(wm.get(&key), 1);
    }

    /// 水位淘汰计数（M 系列指标）的当前值。
    fn watermark_evictions() -> f64 {
        crate::metrics::snapshot_text()
            .lines()
            .find(|line| line.starts_with("admission_watermark_evicted_total"))
            .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
            .unwrap_or(0.0)
    }

    /// 满表不得放弃记账：淘汰最旧条目后照常建键，并让淘汰可观测（WARN + 计数）。
    ///
    /// 旧实现在满表时 `return 0`，新键永不建立：来源 IP 维度读不到水位，客户端换库名把表
    /// 填满后即可无限制猜口令（fail-open）。这里断言新键一定被记上、表仍封顶、最旧条目被淘汰。
    #[test]
    fn full_watermark_table_evicts_oldest_instead_of_dropping_accounting() {
        let wm = FailureWatermarks::for_test();
        let oldest = WatermarkKey::role("db-old", "app_rw");
        wm.set(oldest.clone(), 1);
        // 回拨成表内唯一最旧条目（同一循环里的 `Instant::now()` 可能相同，靠时间戳无法区分）。
        wm.backdate_for_test(&oldest, Duration::from_secs(30));
        for index in 0..super::MAX_WATERMARK_ENTRIES - 1 {
            wm.set(
                WatermarkKey::ip(format!("10.0.{}.{}", index / 256, index % 256)),
                1,
            );
        }
        assert_eq!(wm.len_for_test(), super::MAX_WATERMARK_ENTRIES);

        let evicted_before = watermark_evictions();
        let fresh = WatermarkKey::role("db-new", "app_rw");
        assert_eq!(
            wm.bump(&fresh),
            1,
            "a full table must still record the failure instead of dropping it"
        );
        assert_eq!(
            wm.len_for_test(),
            super::MAX_WATERMARK_ENTRIES,
            "the table must stay capped instead of growing"
        );
        assert_eq!(wm.get(&oldest), 0, "the oldest entry is the one evicted");
        assert_eq!(wm.get(&fresh), 1, "the new failure is recorded");

        // `set`（1s 回读合并的写入）与 `bump` 共用同一上限判定：满表写入同样不涨表。
        wm.set(WatermarkKey::role("db-set", "app_rw"), 7);
        assert_eq!(wm.len_for_test(), super::MAX_WATERMARK_ENTRIES);
        assert!(
            watermark_evictions() > evicted_before,
            "evictions must be observable through admission_watermark_evicted_total"
        );
    }
}
