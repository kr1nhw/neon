//! LRU cache for plaintext data keys.
//!
//! Entries are `Arc<DataKey>`; key material is zeroized on drop
//! (via `ZeroizeOnDrop`), including on LRU eviction and TTL expiry.
//!
//! TTL 语义（绝对有效期）：
//! - 每个条目在写入时计算 `expires_at = now + ttl + uniform(0, jitter)`；
//! - 到期后下一次 `get` 视为 miss（移除并返回 None），由调用方重新走
//!   库 + KMS 解包路径；
//! - 抖动（jitter）用于打散批量密钥的失效时刻，避免"惊群"同时过期；
//! - `ttl = None` 表示永不过期（向后兼容旧行为）。

use lru::LruCache;
use neon_encryption::key::DataKey;
use rand::Rng;
use std::num::NonZeroUsize;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::metrics::{
    KEY_CACHE_ENTRIES, KEY_CACHE_EVICTIONS_TOTAL, KEY_CACHE_EXPIRIES_TOTAL,
    KEY_CACHE_HITS_TOTAL, KEY_CACHE_LOOKUP_DURATION_SECONDS, KEY_CACHE_MISSES_TOTAL,
    KEY_CACHE_SWEEPS_TOTAL,
};

/// Cache key identifying a data key instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyId {
    pub tenant_id: [u8; 16],
    /// DEK 版本（key_version）。当前恒为 [`neon_encryption::key::DEK_VERSION`]（=1）。
    pub version: u32,
}

/// 密钥缓存的容量/TTL 配置。
#[derive(Debug, Clone, Copy)]
pub struct CacheConfig {
    /// LRU 容量。
    pub capacity: usize,
    /// 基础 TTL；`None` = 永不过期。
    pub ttl: Option<Duration>,
    /// TTL 抖动上限（实际有效期为 `ttl + uniform(0, jitter)`）。
    pub jitter: Duration,
    /// 后台清理间隔；`None` = 不启动后台清理（惰性过期仍生效）。
    pub sweep_interval: Option<Duration>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: 1024,
            ttl: Some(Duration::from_secs(3600)),
            jitter: Duration::from_secs(300),
            sweep_interval: Some(Duration::from_secs(60)),
        }
    }
}

impl CacheConfig {
    /// 从启动参数构造缓存配置。
    ///
    /// `ttl_seconds == 0` 表示永不过期；`sweep_interval_seconds == 0` 表示
    /// 不启动后台 sweeper（惰性过期仍生效）。
    pub fn from_seconds(
        capacity: usize,
        ttl_seconds: u64,
        jitter_seconds: u64,
        sweep_interval_seconds: u64,
    ) -> Self {
        Self {
            capacity,
            ttl: (ttl_seconds > 0).then(|| Duration::from_secs(ttl_seconds)),
            jitter: Duration::from_secs(jitter_seconds),
            sweep_interval: (sweep_interval_seconds > 0)
                .then(|| Duration::from_secs(sweep_interval_seconds)),
        }
    }
}

/// 缓存条目：明文密钥 + 过期时刻。
struct CacheEntry {
    key: Arc<DataKey>,
    expires_at: Option<Instant>,
    /// 最近一次访问（get/insert）时刻，用于热启动清单排序。
    last_access: Instant,
}

/// Thread-safe LRU cache of plaintext data keys.
pub struct KeyCache {
    inner: RwLock<LruCache<KeyId, CacheEntry>>,
    ttl: Option<Duration>,
    jitter: Duration,
}

impl KeyCache {
    pub fn new(capacity: usize, ttl: Option<Duration>, jitter: Duration) -> Self {
        Self {
            inner: RwLock::new(LruCache::new(
                NonZeroUsize::new(capacity.max(1)).expect("capacity > 0"),
            )),
            ttl,
            jitter,
        }
    }

    pub fn get(&self, id: &KeyId) -> Option<Arc<DataKey>> {
        // LruCache::get needs &mut for recency tracking.
        let t = Instant::now();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // 拷贝出需要的数据后立刻结束借用，便于下面 pop；同时更新最近访问时刻。
        let found = guard.get_mut(id).map(|e| {
            e.last_access = Instant::now();
            (e.expires_at, e.key.clone())
        });
        match found {
            Some((Some(expires_at), _)) if now >= expires_at => {
                // 过期：移除并视为 miss，由调用方重新加载。
                guard.pop(id);
                KEY_CACHE_EXPIRIES_TOTAL.inc();
                KEY_CACHE_MISSES_TOTAL.inc();
                KEY_CACHE_ENTRIES.set(guard.len() as i64);
                KEY_CACHE_LOOKUP_DURATION_SECONDS
                    .with_label_values(&["miss"])
                    .observe(t.elapsed().as_secs_f64());
                tracing::debug!(
                    event = "key_cache.expire",
                    component = "key_cache",
                    tenant_id = %hex_tenant(id),
                    version = id.version,
                    "cache entry expired on access"
                );
                tracing::debug!(
                    event = "key_cache.miss",
                    component = "key_cache",
                    tenant_id = %hex_tenant(id),
                    version = id.version,
                    "cache miss"
                );
                None
            }
            Some((_, key)) => {
                KEY_CACHE_HITS_TOTAL.inc();
                KEY_CACHE_LOOKUP_DURATION_SECONDS
                    .with_label_values(&["hit"])
                    .observe(t.elapsed().as_secs_f64());
                tracing::debug!(
                    event = "key_cache.hit",
                    component = "key_cache",
                    tenant_id = %hex_tenant(id),
                    version = id.version,
                    "cache hit"
                );
                Some(key)
            }
            None => {
                KEY_CACHE_MISSES_TOTAL.inc();
                KEY_CACHE_LOOKUP_DURATION_SECONDS
                    .with_label_values(&["miss"])
                    .observe(t.elapsed().as_secs_f64());
                tracing::debug!(
                    event = "key_cache.miss",
                    component = "key_cache",
                    tenant_id = %hex_tenant(id),
                    version = id.version,
                    "cache miss"
                );
                None
            }
        }
    }

    pub fn insert(&self, id: KeyId, key: DataKey) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let expires_at = self.expiry(Instant::now());
        let id_tenant = hex_tenant(&id);
        let id_version = id.version;
        let len_before = guard.len();
        // `put` 只有替换已有 key 时返回 Some；容量满时逐出 LRU 项并返回
        // None。用"插入新 key 后条目数未增长"判定发生了逐出。
        let replaced = guard.put(
            id,
            CacheEntry {
                key: Arc::new(key),
                expires_at,
                last_access: Instant::now(),
            },
        );
        if replaced.is_none() && guard.len() == len_before {
            KEY_CACHE_EVICTIONS_TOTAL.inc();
            tracing::debug!(
                event = "key_cache.evict",
                component = "key_cache",
                tenant_id = %id_tenant,
                version = id_version,
                "cache entry evicted by LRU capacity"
            );
        }
        self.purge_expired_locked(&mut guard, Instant::now());
        KEY_CACHE_ENTRIES.set(guard.len() as i64);
    }

    /// 移除所有已过期条目（供后台 sweeper 调用）。
    pub fn purge_expired(&self) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let purged = self.purge_expired_locked(&mut guard, Instant::now());
        KEY_CACHE_SWEEPS_TOTAL.inc();
        if purged > 0 {
            KEY_CACHE_EXPIRIES_TOTAL.inc_by(purged as u64);
            KEY_CACHE_ENTRIES.set(guard.len() as i64);
            tracing::debug!(
                event = "key_cache.sweep",
                component = "key_cache",
                purged,
                entries = guard.len() as u64,
                "swept expired cache entries"
            );
        }
    }

    /// 当前条目数（测试/监控用）。
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// LRU 容量（热启动清单条数上限的参考）。
    pub fn capacity(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cap()
            .get()
    }

    /// 取最近使用的（最多 `max` 条）未过期 key 标识，按最近访问时间降序。
    /// 供热启动清单快照使用：清单只含标识，绝不包含明文密钥材料。
    pub fn hot_ids(&self, max: usize) -> Vec<KeyId> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let mut ids: Vec<(KeyId, Instant)> = guard
            .iter()
            .filter(|(_, entry)| match entry.expires_at {
                Some(expires_at) => now < expires_at,
                None => true,
            })
            .map(|(id, entry)| (id.clone(), entry.last_access))
            .collect();
        ids.sort_by(|a, b| b.1.cmp(&a.1));
        ids.truncate(max);
        ids.into_iter().map(|(id, _)| id).collect()
    }

    /// 基础 TTL（`None` = 永不过期）；健康检查判定用。
    pub fn ttl(&self) -> Option<Duration> {
        self.ttl
    }

    fn expiry(&self, now: Instant) -> Option<Instant> {
        let ttl = self.ttl?;
        let jitter_secs = if self.jitter.is_zero() {
            0
        } else {
            rand::rng().random_range(0..=self.jitter.as_secs())
        };
        Some(now + ttl + Duration::from_secs(jitter_secs))
    }

    fn purge_expired_locked(
        &self,
        guard: &mut lru::LruCache<KeyId, CacheEntry>,
        now: Instant,
    ) -> usize {
        if self.ttl.is_none() {
            return 0;
        }
        let expired: Vec<KeyId> = guard
            .iter()
            .filter(|(_, entry)| match entry.expires_at {
                Some(expires_at) => now >= expires_at,
                None => false,
            })
            .map(|(id, _)| id.clone())
            .collect();
        let purged = expired.len();
        for id in expired {
            guard.pop(&id);
        }
        purged
    }
}

impl std::fmt::Debug for KeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never expose key material or cache contents.
        f.debug_struct("KeyCache").finish_non_exhaustive()
    }
}

fn hex_tenant(id: &KeyId) -> String {
    id.tenant_id.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use neon_encryption::key::DEK_VERSION;

    fn dk(n: u8) -> DataKey {
        DataKey::new([n; 32], DEK_VERSION)
    }

    fn id(n: u8) -> KeyId {
        KeyId {
            tenant_id: [n; 16],
            version: DEK_VERSION,
        }
    }

    #[test]
    fn insert_and_get() {
        crate::test_support::install_tracing();
        let cache = KeyCache::new(4, None, Duration::ZERO);
        let id = id(1);
        cache.insert(id.clone(), dk(1));
        let k = cache.get(&id).expect("cached");
        assert_eq!(k.key_bytes(), &[1; 32]);
    }

    #[test]
    fn evicts_least_recently_used() {
        crate::test_support::install_tracing();
        let cache = KeyCache::new(2, None, Duration::ZERO);
        cache.insert(id(1), dk(1));
        cache.insert(id(2), dk(2));
        // Touch 1, then insert 3 -> 2 must be evicted.
        cache.get(&id(1));
        cache.insert(id(3), dk(3));
        assert!(cache.get(&id(2)).is_none());
        assert!(cache.get(&id(1)).is_some());
        assert!(cache.get(&id(3)).is_some());
    }

    #[test]
    fn ttl_none_never_expires() {
        let cache = KeyCache::new(4, None, Duration::ZERO);
        cache.insert(id(1), dk(1));
        std::thread::sleep(Duration::from_millis(20));
        assert!(cache.get(&id(1)).is_some());
    }

    #[test]
    fn ttl_expires_and_misses() {
        crate::test_support::install_tracing();
        let cache = KeyCache::new(4, Some(Duration::from_millis(10)), Duration::ZERO);
        cache.insert(id(1), dk(1));
        assert!(cache.get(&id(1)).is_some());
        std::thread::sleep(Duration::from_millis(30));
        assert!(cache.get(&id(1)).is_none(), "entry must expire after TTL");
    }

    #[test]
    fn reinsert_refreshes_ttl() {
        let cache = KeyCache::new(4, Some(Duration::from_millis(10)), Duration::ZERO);
        cache.insert(id(1), dk(1));
        std::thread::sleep(Duration::from_millis(6));
        cache.insert(id(1), dk(2)); // 重新加载刷新时钟
        std::thread::sleep(Duration::from_millis(6));
        assert!(cache.get(&id(1)).is_some(), "re-insert must refresh expiry");
        std::thread::sleep(Duration::from_millis(10));
        assert!(cache.get(&id(1)).is_none());
    }

    #[test]
    fn purge_expired_removes_entries() {
        crate::test_support::install_tracing();
        let cache = KeyCache::new(4, Some(Duration::from_millis(10)), Duration::ZERO);
        cache.insert(id(1), dk(1));
        cache.insert(id(2), dk(2));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(cache.len(), 2);
        cache.purge_expired();
        assert_eq!(cache.len(), 0, "purge must drop expired entries");
        assert!(cache.get(&id(1)).is_none());
    }

    #[test]
    fn ttl_with_jitter_still_expires() {
        // jitter 只打散失效时刻，不改变"最终会过期"的语义。
        let cache = KeyCache::new(4, Some(Duration::from_millis(10)), Duration::from_millis(5));
        cache.insert(id(1), dk(1));
        assert!(cache.get(&id(1)).is_some());
        std::thread::sleep(Duration::from_millis(50));
        assert!(cache.get(&id(1)).is_none());
    }

    #[test]
    fn hot_ids_orders_by_recency_and_caps() {
        let cache = KeyCache::new(4, None, Duration::ZERO);
        cache.insert(id(1), dk(1));
        cache.insert(id(2), dk(2));
        cache.insert(id(3), dk(3));
        // 触碰 1 使其成为最近使用；2 最旧。
        cache.get(&id(1));
        let hot = cache.hot_ids(10);
        assert_eq!(hot, vec![id(1), id(3), id(2)], "must be ordered by recency");
        let capped = cache.hot_ids(2);
        assert_eq!(capped, vec![id(1), id(3)], "must cap at max");
    }

    #[test]
    fn hot_ids_excludes_expired_entries() {
        let cache = KeyCache::new(4, Some(Duration::from_millis(10)), Duration::ZERO);
        cache.insert(id(1), dk(1));
        cache.insert(id(2), dk(2));
        cache.get(&id(1)); // 触碰后仍会过期
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(
            cache.hot_ids(10),
            Vec::<KeyId>::new(),
            "expired entries must be excluded"
        );
        // 永不过期条目不受影响
        let cache2 = KeyCache::new(4, None, Duration::ZERO);
        cache2.insert(id(9), dk(9));
        assert_eq!(cache2.hot_ids(10), vec![id(9)]);
    }

    #[test]
    fn capacity_reports_configured_limit() {
        let cache = KeyCache::new(7, None, Duration::ZERO);
        assert_eq!(cache.capacity(), 7);
        let cache = KeyCache::new(0, None, Duration::ZERO);
        assert_eq!(cache.capacity(), 1, "capacity is clamped to at least 1");
    }

    #[test]
    fn cache_config_default_matches_documented_values() {
        let cfg = CacheConfig::default();
        assert_eq!(cfg.capacity, 1024);
        assert_eq!(cfg.ttl, Some(Duration::from_secs(3600)));
        assert_eq!(cfg.jitter, Duration::from_secs(300));
        assert_eq!(cfg.sweep_interval, Some(Duration::from_secs(60)));
    }

    #[test]
    fn cache_config_from_seconds_maps_zero_to_none() {
        let cfg = CacheConfig::from_seconds(64, 0, 15, 0);
        assert_eq!(cfg.capacity, 64);
        assert_eq!(cfg.ttl, None, "ttl_seconds == 0 means never expire");
        assert_eq!(cfg.jitter, Duration::from_secs(15));
        assert_eq!(
            cfg.sweep_interval, None,
            "0 disables the background sweeper"
        );

        let cfg = CacheConfig::from_seconds(8, 90, 0, 30);
        assert_eq!(cfg.capacity, 8);
        assert_eq!(cfg.ttl, Some(Duration::from_secs(90)));
        assert_eq!(cfg.jitter, Duration::ZERO);
        assert_eq!(cfg.sweep_interval, Some(Duration::from_secs(30)));
    }

    #[test]
    fn ttl_accessor_reports_configured_ttl() {
        let cache = KeyCache::new(2, Some(Duration::from_secs(45)), Duration::ZERO);
        assert_eq!(cache.ttl(), Some(Duration::from_secs(45)));
        let forever = KeyCache::new(2, None, Duration::ZERO);
        assert_eq!(forever.ttl(), None);
    }

    #[test]
    fn debug_output_hides_cache_contents() {
        let cache = KeyCache::new(2, None, Duration::ZERO);
        cache.insert(id(9), dk(9));
        let text = format!("{cache:?}");
        assert_eq!(text, "KeyCache { .. }");
        assert!(!text.contains("KeyId"), "{text}");
        assert!(!text.contains('9'), "{text}");
    }
}
