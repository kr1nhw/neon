//! C4（J1）：准入策略段的独立短 TTL 快照。
//!
//! 端点访问控制缓存（`ep_controls`）整条 TTL 4m，运维调紧认证失败预算或连接配额时端到端最坏
//! ≈420s（proxy 240s + admin 配置前缀缓存 180s）。本模块给控制面下发的两个准入策略段
//! （`auth_guard` 与 `conn_quota`）单独留一份短 TTL（默认 60s）快照，键与 `ep_controls` 一致
//! 按 `(endpoint, role)` 组织：
//!
//! - 写入：`ProjectInfoCache::insert_endpoint_access` 落端点条目时把两个段同步落快照；
//! - 读取：[`fresh_auth_guard`] 优先用快照；快照到期只向控制面重取这两个段（端点条目
//!   及其 4m TTL 不动），重取失败回落到端点缓存里的段（旧行为，兼容冷启动与控制面
//!   不可用）；
//! - `auth_guard_ttl=off` 关闭快照，读取路径完全回到整条 4m 的旧行为（连接配额一并回到 4m）。
//!
//! 两段的生效上界因此都从 4m 降到快照 TTL（默认 60s）；回落路径仍是端点缓存里的旧值。
//! 快照不参与既有缓存指标（不新增 CacheKind、不计数），指标面保持不变。
//!
//! 类型名 [`AuthGuardCache`] 与读取入口 [`fresh_auth_guard`] 沿用快照只覆盖 `auth_guard` 时的叫法
//! （配置项 `auth_guard_ttl` 与调用点都在别处接线），内容已扩成「两个准入策略段」。

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use clashmap::{ClashMap, Entry as ClashMapEntry};
use tokio::sync::Mutex as AsyncMutex;
use tracing::debug;

use crate::control_plane::errors::GetAuthInfoError;
use crate::control_plane::{AdmissionPolicies, AuthInfo, EndpointAccessControl};
use crate::intern::{EndpointIdInt, RoleNameInt};

/// 快照键：与 `ep_controls` 一致（endpointish 只在租户内唯一，必须带 role 维度）。
pub(crate) type Key = (EndpointIdInt, RoleNameInt);

/// 可注入时钟：生产用系统时钟，测试用手动推进的时钟。
pub(crate) trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// 手动推进的测试时钟；克隆共享同一时间点。
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ManualClock(Arc<std::sync::Mutex<Instant>>);

#[cfg(test)]
impl ManualClock {
    pub(crate) fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(Instant::now())))
    }

    pub(crate) fn advance(&self, delta: Duration) {
        *self.0.lock().expect("clock lock") += delta;
    }
}

#[cfg(test)]
impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.0.lock().expect("clock lock")
    }
}

struct Entry {
    /// 两个准入策略段（可各自为 `None` = 控制面未下发）；「未下发」同样缓存，避免每次读都重取。
    policies: Arc<AdmissionPolicies>,
    expires_at: Instant,
    /// 条目版本：过期删除与失败回落只在版本仍匹配/条目仍过期时才写，避免覆盖并发写入的新值。
    generation: u64,
}

/// 两个准入策略段（`auth_guard` 与 `conn_quota`）的独立短 TTL 快照。
pub(crate) struct AuthGuardCache {
    entries: ClashMap<Key, Entry>,
    /// 每键单飞锁：同一键的到期重取串行执行，后到者在前一趟完成后直接命中新快照。
    locks: ClashMap<Key, Arc<AsyncMutex<()>>>,
    next_generation: AtomicU64,
    ttl: Duration,
    clock: Box<dyn Clock>,
}

impl AuthGuardCache {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self::with_clock(ttl, Box::new(SystemClock))
    }

    pub(crate) fn with_clock(ttl: Duration, clock: Box<dyn Clock>) -> Self {
        Self {
            entries: ClashMap::new(),
            locks: ClashMap::new(),
            next_generation: AtomicU64::new(0),
            ttl,
            clock,
        }
    }

    fn next_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn key_lock(&self, key: Key) -> Arc<AsyncMutex<()>> {
        self.locks
            .entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    fn expire_if_matches(&self, key: Key, generation: u64, now: Instant) -> bool {
        self.entries
            .remove_if(&key, |_, entry| {
                entry.generation == generation && entry.expires_at <= now
            })
            .is_some()
    }

    /// 命中返回两个准入策略段（段本身可为 `None` = 未下发）；过期或未写入返回 `None`。
    ///
    /// 过期删除带版本与过期时间双重校验：若读到期条目后有并发 `insert` 写入新值，
    /// `remove_if` 不会误删新条目。
    pub(crate) fn get(&self, key: Key) -> Option<Arc<AdmissionPolicies>> {
        let now = self.clock.now();
        let entry = self.entries.get(&key)?;
        let generation = entry.generation;
        let expired = now >= entry.expires_at;
        let policies = Arc::clone(&entry.policies);
        drop(entry);
        if expired {
            self.expire_if_matches(key, generation, now);
            return None;
        }
        Some(policies)
    }

    pub(crate) fn insert(&self, key: Key, policies: Arc<AdmissionPolicies>) {
        let expires_at = self.clock.now() + self.ttl;
        self.entries.insert(
            key,
            Entry {
                policies,
                expires_at,
                generation: self.next_generation(),
            },
        );
    }

    /// 失败回落写入：仅当键不存在或现有条目已过期时写入，绝不覆盖并发刷新成功写入的新值。
    fn insert_if_absent_or_expired(&self, key: Key, policies: Arc<AdmissionPolicies>) {
        let now = self.clock.now();
        let expires_at = now + self.ttl;
        let generation = self.next_generation();
        match self.entries.entry(key) {
            ClashMapEntry::Occupied(mut occupied) => {
                if occupied.get().expires_at <= now {
                    occupied.insert(Entry {
                        policies,
                        expires_at,
                        generation,
                    });
                }
            }
            ClashMapEntry::Vacant(vacant) => {
                vacant.insert(Entry {
                    policies,
                    expires_at,
                    generation,
                });
            }
        }
    }

    pub(crate) fn invalidate(&self, key: Key) {
        self.entries.remove(&key);
    }

    /// GC：清掉过期条目与端点缓存里已不存在的键（快照键始终是端点键的子集）。
    pub(crate) fn retain_live(&self, endpoint_alive: impl Fn(Key) -> bool) {
        let now = self.clock.now();
        self.entries
            .retain(|key, entry| entry.expires_at > now && endpoint_alive(*key));
        self.locks.retain(|key, _| endpoint_alive(*key));
    }
}

/// 用快照里的两个准入策略段替换端点条目里的段（端点其余字段不动）。
///
/// 两段整体替换，不做「某段缺失就沿用端点缓存里的旧段」：控制面收回配额（或 `auth_guard`）时，
/// 保留旧值的代价是该段最坏再等端点条目的 4m TTL 到期，与「≤60s 生效」的目标直接矛盾。刷新成功
/// 即以本次下发为准，缺段按「未下发」生效（判定退回进程配置）。
fn replace_admission_policies(
    control: &mut EndpointAccessControl,
    policies: Arc<AdmissionPolicies>,
) {
    control.policies = policies;
}

/// 两个准入策略段的读时取段：优先快照，到期只重取这两段，失败回落端点缓存里的段。
///
/// `fetch` 是控制面 `get_endpoint_access_control` 请求；成功时取其中的两个准入策略段，
/// 端点条目（allowed_ips / 访问标志 / 限流及其 4m TTL）不受影响。
pub(crate) async fn fresh_auth_guard<F, Fut>(
    snapshot: &AuthGuardCache,
    key: Key,
    mut control: EndpointAccessControl,
    fetch: F,
) -> EndpointAccessControl
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<AuthInfo, GetAuthInfoError>>,
{
    if let Some(policies) = snapshot.get(key) {
        replace_admission_policies(&mut control, policies);
        return control;
    }
    // 同一键的到期重取串行执行；拿到锁后重查快照，前一请求已成功写入时直接复用其结果。
    let lock = snapshot.key_lock(key);
    let _guard = lock.lock().await;
    if let Some(policies) = snapshot.get(key) {
        replace_admission_policies(&mut control, policies);
        return control;
    }
    match fetch().await {
        Ok(info) => {
            let policies = Arc::new(
                AdmissionPolicies::from_wire(info.auth_guard).with_conn_quota(info.conn_quota),
            );
            snapshot.insert(key, Arc::clone(&policies));
            replace_admission_policies(&mut control, policies);
            control
        }
        Err(err) => {
            // 控制面不可用：回落端点缓存里的两个段（旧行为），不把刷新失败变成拒连；
            // 同时仅在快照缺失/已过期时用旧段重布，刷新重试至多每 TTL 一次，且不覆盖并发
            // 成功写入的新快照。
            debug!(
                error = ?err,
                "admission policy snapshot refresh failed; serving the endpoint-cache segments"
            );
            snapshot.insert_if_absent_or_expired(key, Arc::clone(&control.policies));
            control
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::AccessBlockerFlags;
    use crate::control_plane::messages::{
        AuthGuardPolicy, ConnQuotaPolicy, EndpointRateLimitConfig,
    };
    use crate::types::{EndpointId, RoleName};

    fn policy(per_ip: u32) -> AuthGuardPolicy {
        AuthGuardPolicy {
            per_ip_failures_per_min: per_ip,
            per_db_user_failures_per_min: 10,
            per_db_failures_per_min: 100,
            backoff_base_ms: 100,
            backoff_max_ms: 5000,
            backoff_threshold: 3,
            fail_delay_base_ms: 100,
        }
    }

    fn quota(active_limit: u32) -> ConnQuotaPolicy {
        ConnQuotaPolicy {
            active_limit,
            connection_rate: 10,
            connection_burst: 10,
            max_queued: 10,
            queue_timeout_ms: 1000,
            wake_rate: 10,
            wake_burst: 10,
            flavor: String::new(),
            enabled: None,
        }
    }

    fn segments(
        auth_guard: Option<AuthGuardPolicy>,
        conn_quota: Option<ConnQuotaPolicy>,
    ) -> Arc<AdmissionPolicies> {
        Arc::new(AdmissionPolicies::from_wire(auth_guard).with_conn_quota(conn_quota))
    }

    fn key() -> Key {
        let endpoint: EndpointId = "db1".into();
        let role: RoleName = "user1".into();
        ((&endpoint).into(), (&role).into())
    }

    fn control_with_segments(
        auth_guard: Option<AuthGuardPolicy>,
        conn_quota: Option<ConnQuotaPolicy>,
    ) -> EndpointAccessControl {
        EndpointAccessControl {
            allowed_ips: Arc::new(vec!["10.0.0.1".parse().unwrap()]),
            allowed_vpce: Arc::new(vec![]),
            flags: AccessBlockerFlags::default(),
            rate_limits: EndpointRateLimitConfig::default(),
            policies: segments(auth_guard, conn_quota),
            project_id: None,
        }
    }

    fn control_with(segment: Option<AuthGuardPolicy>) -> EndpointAccessControl {
        control_with_segments(segment, None)
    }

    fn snapshot_with_clock(ttl_secs: u64) -> (AuthGuardCache, ManualClock) {
        let clock = ManualClock::new();
        let cache =
            AuthGuardCache::with_clock(Duration::from_secs(ttl_secs), Box::new(clock.clone()));
        (cache, clock)
    }

    /// TTL 到期后读到新值：到期前读旧值，到期即失效，重新写入后读新值。
    ///
    /// 两段都在一次写入里进快照、一起到期：连接配额也挂在同一个 TTL 上。
    #[test]
    fn ttl_expiry_reads_new_value() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(10)), Some(quota(5))));
        let hit = cache.get(k).expect("snapshot hit before the ttl");
        assert_eq!(hit.auth_guard, Some(policy(10)));
        assert_eq!(hit.conn_quota, Some(quota(5)));

        clock.advance(Duration::from_secs(59));
        let hit = cache.get(k).expect("snapshot still valid at 59s");
        assert_eq!(hit.auth_guard, Some(policy(10)));

        clock.advance(Duration::from_secs(2));
        assert!(cache.get(k).is_none(), "the snapshot must expire at 61s");

        cache.insert(k, segments(Some(policy(3)), Some(quota(9))));
        let hit = cache.get(k).expect("refreshed snapshot hit");
        assert_eq!(hit.auth_guard, Some(policy(3)));
        assert_eq!(hit.conn_quota, Some(quota(9)));
    }

    /// 「未下发」（段为 None）同样按 TTL 缓存，与「快照未命中」可区分。
    #[test]
    fn absent_segment_is_cached_until_ttl() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(None, None));
        let hit = cache.get(k).expect("an absent segment is still a hit");
        assert_eq!(hit.auth_guard, None);
        assert_eq!(hit.conn_quota, None);
        clock.advance(Duration::from_secs(61));
        assert!(cache.get(k).is_none());
    }

    #[test]
    fn invalidate_drops_entry_immediately() {
        let (cache, _clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(10)), None));
        cache.invalidate(k);
        assert!(cache.get(k).is_none());
    }

    /// GC 只保留「未过期且端点条目仍在」的键。
    #[test]
    fn retain_live_prunes_expired_and_dead_keys() {
        let (cache, clock) = snapshot_with_clock(60);
        let live = key();
        let endpoint: EndpointId = "db2".into();
        let role: RoleName = "user2".into();
        let dead = ((&endpoint).into(), (&role).into());
        cache.insert(live, segments(Some(policy(10)), None));
        cache.insert(dead, segments(Some(policy(20)), None));

        cache.retain_live(|k| k != dead);
        let hit = cache.get(live).expect("the live key must survive the gc");
        assert_eq!(hit.auth_guard, Some(policy(10)));
        assert!(cache.get(dead).is_none());

        clock.advance(Duration::from_secs(61));
        cache.retain_live(|_| true);
        assert!(cache.get(live).is_none());
    }

    /// 快照命中：用快照段覆盖端点条目里的段，不发起控制面请求；`quota` 段一起覆盖。
    #[tokio::test]
    async fn fresh_auth_guard_prefers_snapshot_without_fetch() {
        let (cache, _clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(3)), Some(quota(7))));
        let control = control_with(Some(policy(10)));

        let result = fresh_auth_guard(&cache, k, control, || async {
            panic!("a snapshot hit must not fetch from the control plane")
        })
        .await;

        assert_eq!(result.policies.auth_guard, Some(policy(3)));
        assert_eq!(
            result.policies.conn_quota,
            Some(quota(7)),
            "the quota segment must come from the same snapshot as auth_guard"
        );
        // 端点其余字段原样保留。
        assert_eq!(result.allowed_ips.len(), 1);
    }

    /// 快照到期：只重取两个准入策略段，成功后快照与返回结果都是新值。
    #[tokio::test]
    async fn fresh_auth_guard_refreshes_expired_snapshot() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(10)), Some(quota(4))));
        clock.advance(Duration::from_secs(61));

        let result = fresh_auth_guard(&cache, k, control_with(Some(policy(10))), || async {
            Ok(AuthInfo {
                auth_guard: Some(policy(3)),
                conn_quota: Some(quota(9)),
                ..AuthInfo::default()
            })
        })
        .await;

        assert_eq!(result.policies.auth_guard, Some(policy(3)));
        assert_eq!(
            result.policies.conn_quota,
            Some(quota(9)),
            "a refreshed quota segment must replace the endpoint-cache one"
        );
        let hit = cache
            .get(k)
            .expect("the refreshed snapshot must be readable");
        assert_eq!(hit.auth_guard, Some(policy(3)));
        assert_eq!(hit.conn_quota, Some(quota(9)));
    }

    /// 过期删除带版本校验：读到旧条目后并发写入的新条目不能被过期清理误删。
    #[test]
    fn expired_get_does_not_remove_a_concurrent_newer_insert() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(10)), None));
        let stale_generation = cache.entries.get(&k).expect("inserted").generation;
        clock.advance(Duration::from_secs(61));
        let newer = segments(Some(policy(99)), None);
        cache.insert(k, Arc::clone(&newer));
        assert!(
            !cache.expire_if_matches(k, stale_generation, clock.now()),
            "an old generation must not delete the freshly inserted entry"
        );
        let hit = cache.get(k).expect("the newer entry must survive");
        assert_eq!(hit.auth_guard, Some(policy(99)));
    }

    /// 失败回落不能覆盖并发刷新成功写入的新快照。
    #[tokio::test]
    async fn failure_fallback_does_not_overwrite_a_newer_success() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(10)), None));
        clock.advance(Duration::from_secs(61));
        let newer = segments(Some(policy(99)), None);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let failure = fresh_auth_guard(
            &cache,
            k,
            control_with_segments(Some(policy(3)), Some(quota(6))),
            || async move {
                let _ = started_tx.send(());
                let _ = release_rx.await;
                Err(GetAuthInfoError::BadSecret)
            },
        );
        let insert_newer = async {
            let _ = started_rx.await;
            cache.insert(k, newer.clone());
            let _ = release_tx.send(());
        };
        let (result, ()) = tokio::join!(failure, insert_newer);
        assert_eq!(
            result.policies.auth_guard,
            Some(policy(3)),
            "the failing request still serves the endpoint-cache segments"
        );
        let hit = cache.get(k).expect("newer snapshot must remain");
        assert_eq!(
            hit.auth_guard,
            Some(policy(99)),
            "the failed refresh must not overwrite a newer successful insert"
        );
        assert_eq!(hit.conn_quota, None);
    }

    /// 同一键并发未命中只执行一次 fetch：后到者等待单飞锁后复用前一请求写入的快照。
    #[tokio::test]
    async fn concurrent_misses_coalesce_on_the_per_key_lock() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(1)), None));
        clock.advance(Duration::from_secs(61));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_first = Arc::clone(&calls);
        let started_first = Arc::clone(&started);
        let release_first = Arc::clone(&release);
        let first = fresh_auth_guard(
            &cache,
            k,
            control_with_segments(Some(policy(3)), None),
            || async move {
                calls_first.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                started_first.notify_one();
                release_first.notified().await;
                Ok(AuthInfo {
                    auth_guard: Some(policy(17)),
                    conn_quota: Some(quota(8)),
                    ..AuthInfo::default()
                })
            },
        );
        let calls_second = Arc::clone(&calls);
        let second = fresh_auth_guard(
            &cache,
            k,
            control_with_segments(Some(policy(4)), None),
            || async move {
                calls_second.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(AuthInfo {
                    auth_guard: Some(policy(23)),
                    conn_quota: Some(quota(9)),
                    ..AuthInfo::default()
                })
            },
        );
        let driver = async {
            started.notified().await;
            tokio::task::yield_now().await;
            release.notify_one();
        };
        let (r1, r2, ()) = tokio::join!(first, second, driver);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "two concurrent misses for the same key must issue one control-plane fetch"
        );
        assert_eq!(r1.policies.auth_guard, r2.policies.auth_guard);
        assert_eq!(r1.policies.conn_quota, r2.policies.conn_quota);
        let hit = cache.get(k).expect("the winner snapshot must be readable");
        assert_eq!(hit.auth_guard, r1.policies.auth_guard);
    }

    /// 重取失败：两个段一起回落端点缓存里的段（旧行为），并按 TTL 重布旧段限制重试频率。
    #[tokio::test]
    async fn fresh_auth_guard_falls_back_on_fetch_error() {
        let (cache, clock) = snapshot_with_clock(60);
        let k = key();
        cache.insert(k, segments(Some(policy(10)), Some(quota(4))));
        clock.advance(Duration::from_secs(61));

        let control = control_with_segments(Some(policy(3)), Some(quota(6)));
        let result = fresh_auth_guard(&cache, k, control, || async {
            Err(GetAuthInfoError::BadSecret)
        })
        .await;

        assert_eq!(result.policies.auth_guard, Some(policy(3)));
        assert_eq!(
            result.policies.conn_quota,
            Some(quota(6)),
            "a failed refresh must keep both endpoint-cache segments"
        );
        let hit = cache.get(k).expect("the old segments must be re-seeded");
        assert_eq!(hit.auth_guard, Some(policy(3)));
        assert_eq!(hit.conn_quota, Some(quota(6)));
    }
}
