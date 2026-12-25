//! C4（J1）：两个准入策略段（`auth_guard` 与 `conn_quota`）独立 ≤60s 快照的缓存级行为。
//!
//! 覆盖：
//! 1. TTL 到期后读到新值（手动时钟推进，不依赖真实等待）；
//! 2. 快照未命中/重取失败时回落到端点缓存里的段（兼容旧数据/冷启动）；
//! 3. 两组缓存互不影响：快照到期与刷新都不触碰端点条目，端点字段仍按整条 4m TTL；
//! 4. `quota` 段与 `auth_guard` 段共用同一份快照：配额变化在快照到期后即生效（不再等 4m），
//!    刷新成功但配额段缺失时按「未下发」处理，不保留端点缓存里的旧配额。
//!
//! `auth_guard_ttl` 的解析（默认 60s、区间 10s..=300s、`off` 关闭）也在这里覆盖。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::auth::IpPattern;
use crate::cache::auth_guard_cache::{fresh_auth_guard, AuthGuardCache, ManualClock};
use crate::cache::project_info::ProjectInfoCache;
use crate::config::{CacheOptions, ProjectInfoCacheOptions};
use crate::context::RequestContext;
use crate::control_plane::caches::ApiCaches;
use crate::control_plane::errors::GetAuthInfoError;
use crate::control_plane::messages::{AuthGuardPolicy, ConnQuotaPolicy, EndpointRateLimitConfig};
use crate::control_plane::ControlPlaneApi;
use crate::control_plane::{
    AccessBlockerFlags, AdmissionPolicies, AuthInfo, AuthSecret, EndpointAccessControl,
    RoleAccessControl,
};
use crate::intern::{EndpointIdInt, RoleNameInt};
use crate::scram::ServerSecret;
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
        connection_rate: 20,
        connection_burst: 20,
        max_queued: 50,
        queue_timeout_ms: 5000,
        wake_rate: 10,
        wake_burst: 10,
        flavor: "test-flavor".to_owned(),
        enabled: None,
    }
}

fn control_with_segments(
    segment: Option<AuthGuardPolicy>,
    conn_quota: Option<ConnQuotaPolicy>,
    ip: &str,
) -> EndpointAccessControl {
    EndpointAccessControl {
        allowed_ips: Arc::new(vec![ip.parse::<IpPattern>().expect("valid ip pattern")]),
        allowed_vpce: Arc::new(vec![]),
        flags: AccessBlockerFlags::default(),
        rate_limits: EndpointRateLimitConfig::default(),
        policies: Arc::new(AdmissionPolicies::from_wire(segment).with_conn_quota(conn_quota)),
        project_id: None,
    }
}

fn options(ttl_secs: u64, auth_guard_ttl: Option<Duration>) -> ProjectInfoCacheOptions {
    ProjectInfoCacheOptions {
        size: 10,
        max_roles: 10,
        ttl: Duration::from_secs(ttl_secs),
        gc_interval: Duration::from_secs(600),
        auth_guard_ttl,
    }
}

/// 端点缓存走真实时钟（TTL 240s，用例毫秒级跑完不会到期），快照注入手动时钟。
fn cache_with_clock(ttl_secs: u64, snapshot_ttl_secs: u64) -> (ProjectInfoCache, ManualClock) {
    let mut cache = ProjectInfoCache::new(options(
        ttl_secs,
        Some(Duration::from_secs(snapshot_ttl_secs)),
    ));
    let clock = ManualClock::new();
    cache.replace_auth_guard_for_test(AuthGuardCache::with_clock(
        Duration::from_secs(snapshot_ttl_secs),
        Box::new(clock.clone()),
    ));
    (cache, clock)
}

fn ids() -> (EndpointId, RoleName) {
    ("db1".into(), "user1".into())
}

fn key(endpoint: &EndpointId, role: &RoleName) -> (EndpointIdInt, RoleNameInt) {
    (endpoint.into(), role.into())
}

fn seed(
    cache: &ProjectInfoCache,
    endpoint: &EndpointId,
    role: &RoleName,
    segment: Option<AuthGuardPolicy>,
) {
    seed_with_quota(cache, endpoint, role, segment, None);
}

fn seed_with_quota(
    cache: &ProjectInfoCache,
    endpoint: &EndpointId,
    role: &RoleName,
    segment: Option<AuthGuardPolicy>,
    conn_quota: Option<ConnQuotaPolicy>,
) {
    cache.insert_endpoint_access(
        None,
        None,
        endpoint.into(),
        role.into(),
        control_with_segments(segment, conn_quota, "10.0.0.1"),
        RoleAccessControl {
            secret: Some(AuthSecret::Scram(ServerSecret::mock([1; 32]))),
        },
    );
}

fn cached_control(
    cache: &ProjectInfoCache,
    endpoint: &EndpointId,
    role: &RoleName,
) -> EndpointAccessControl {
    cache
        .get_endpoint_access(endpoint, role)
        .expect("endpoint entry must be cached")
        .expect("endpoint entry must not be an error")
}

/// `auth_guard_ttl`：默认 60s；区间 10s..=300s；`off` 关闭；缺省键不影响其余选项。
#[test]
fn auth_guard_ttl_option_parses_default_range_and_off() {
    let opts: ProjectInfoCacheOptions = ProjectInfoCacheOptions::CACHE_DEFAULT_OPTIONS
        .parse()
        .expect("default options must parse");
    assert_eq!(opts.auth_guard_ttl, Some(Duration::from_secs(60)));
    assert_eq!(opts.ttl, Duration::from_secs(240));

    let base = "size=10,ttl=4m,max_roles=10,gc_interval=60m";
    let opts: ProjectInfoCacheOptions = base.parse().expect("omitted key must parse");
    assert_eq!(opts.auth_guard_ttl, Some(Duration::from_secs(60)));

    for (value, secs) in [("10s", 10), ("30s", 30), ("300s", 300)] {
        let opts: ProjectInfoCacheOptions = format!("{base},auth_guard_ttl={value}")
            .parse()
            .expect("in-range ttl must parse");
        assert_eq!(opts.auth_guard_ttl, Some(Duration::from_secs(secs)));
    }

    let opts: ProjectInfoCacheOptions = format!("{base},auth_guard_ttl=off")
        .parse()
        .expect("`off` must parse");
    assert_eq!(opts.auth_guard_ttl, None);

    for bad in ["9s", "301s", "0s", "6m"] {
        assert!(
            format!("{base},auth_guard_ttl={bad}")
                .parse::<ProjectInfoCacheOptions>()
                .is_err(),
            "out-of-range ttl must be rejected: {bad}"
        );
    }
}

/// 写入端点条目时两个准入策略段同步落独立快照，键按 (endpoint, role) 隔离。
#[test]
fn insert_writes_snapshot_alongside_endpoint_entry() {
    let (cache, _clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    seed_with_quota(&cache, &endpoint, &role, Some(policy(10)), Some(quota(5)));

    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    let hit = snapshot.get(key(&endpoint, &role)).expect("snapshot hit");
    assert_eq!(hit.auth_guard, Some(policy(10)));
    assert_eq!(
        hit.conn_quota,
        Some(quota(5)),
        "the quota segment must land in the same snapshot entry"
    );
    assert_eq!(
        cached_control(&cache, &endpoint, &role).policies.auth_guard,
        Some(policy(10))
    );

    // 同 endpointish 的另一个租户互不串段。
    let other_role: RoleName = "user2".into();
    seed(&cache, &endpoint, &other_role, Some(policy(3)));
    let first = snapshot.get(key(&endpoint, &role)).expect("snapshot hit");
    assert_eq!(first.auth_guard, Some(policy(10)));
    let other = snapshot
        .get(key(&endpoint, &other_role))
        .expect("snapshot hit");
    assert_eq!(other.auth_guard, Some(policy(3)));
    assert_eq!(other.conn_quota, None);
}

/// 核心：快照到期只影响两个准入策略段——端点条目存活（仍 4m），读时重取读到新值，
/// 且重取不重写端点条目（段与 TTL 都不动）。
///
/// 端点缓存走真实时钟，毫秒级用例里走不到 4m 到期，因此「TTL 未被续期」用端点条目的写入时刻
/// 来钉：条目的 4m TTL 从写入时刻起算，刷新若用旧段重写条目（续期回归），写入时刻就会前移、
/// 剩余寿命回涨，下面两条断言即失败。
#[tokio::test]
async fn snapshot_expiry_keeps_endpoint_cache_and_reads_new_value() {
    let (cache, clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    let k = key(&endpoint, &role);
    seed_with_quota(&cache, &endpoint, &role, Some(policy(10)), Some(quota(5)));
    let endpoint_ttl = Duration::from_secs(240);
    let written_at = cache
        .endpoint_entry_written_at(k.0, k.1)
        .expect("the seeded endpoint entry must be tracked");
    let remaining_before = endpoint_ttl.saturating_sub(written_at.elapsed());

    clock.advance(Duration::from_secs(61));

    // 快照到期；端点条目不受影响（端点字段仍按整条 4m）。
    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    assert!(snapshot.get(k).is_none(), "the snapshot must expire at 61s");
    let ep = cached_control(&cache, &endpoint, &role);
    assert_eq!(ep.policies.auth_guard, Some(policy(10)));
    assert_eq!(ep.policies.conn_quota, Some(quota(5)));

    // 读时取段：只重取两个准入策略段，返回新值。
    let result = fresh_auth_guard(snapshot, k, ep, || async {
        Ok(AuthInfo {
            auth_guard: Some(policy(3)),
            conn_quota: Some(quota(9)),
            ..AuthInfo::default()
        })
    })
    .await;
    assert_eq!(result.policies.auth_guard, Some(policy(3)));
    assert_eq!(result.policies.conn_quota, Some(quota(9)));
    let expected_ips: Vec<IpPattern> = vec!["10.0.0.1".parse().unwrap()];
    assert_eq!(*result.allowed_ips, expected_ips);

    // 快照已更新；端点条目未被重写（段仍是旧值）。
    let hit = snapshot
        .get(k)
        .expect("the refreshed snapshot must be readable");
    assert_eq!(hit.auth_guard, Some(policy(3)));
    assert_eq!(hit.conn_quota, Some(quota(9)));
    let cached = cached_control(&cache, &endpoint, &role);
    assert_eq!(cached.policies.auth_guard, Some(policy(10)));
    assert_eq!(
        cached.policies.conn_quota,
        Some(quota(5)),
        "the refresh must not rewrite the endpoint entry's quota segment"
    );

    // 端点条目的写入时刻没变、剩余寿命只减不增：重取没有重置 4m TTL。
    let written_after = cache
        .endpoint_entry_written_at(k.0, k.1)
        .expect("the endpoint entry must still be cached");
    let remaining_after = endpoint_ttl.saturating_sub(written_after.elapsed());
    assert_eq!(
        written_after, written_at,
        "the admission policy refresh must not rewrite the endpoint entry (its 4m TTL would restart)"
    );
    assert!(
        remaining_after < remaining_before,
        "the endpoint entry's remaining lifetime must keep decreasing: \
         before={remaining_before:?} after={remaining_after:?}"
    );

    // 再过一个快照 TTL：快照再次到期，端点条目依然存活（122s < 240s）。
    clock.advance(Duration::from_secs(61));
    assert!(snapshot.get(k).is_none());
    assert!(cache.get_endpoint_access(&endpoint, &role).is_some());
}

/// #40：`quota` 段跟 `auth_guard` 走同一个 60s 快照——控制面第二次响应把
/// `quota.active_limit` 改大/改小，快照到期后新连接即读到新配额，而不是等端点条目的 4m TTL。
#[tokio::test]
async fn quota_change_is_effective_after_the_snapshot_expires() {
    let (cache, clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    let k = key(&endpoint, &role);
    seed_with_quota(&cache, &endpoint, &role, Some(policy(10)), Some(quota(5)));

    // 到期前：读快照里的配额，控制面不再被请求。
    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    let result = fresh_auth_guard(
        snapshot,
        k,
        cached_control(&cache, &endpoint, &role),
        || async { panic!("a snapshot hit must not fetch from the control plane") },
    )
    .await;
    assert_eq!(
        result.policies.conn_quota,
        Some(quota(5)),
        "the snapshotted quota must be served before the ttl"
    );

    clock.advance(Duration::from_secs(61));
    assert!(snapshot.get(k).is_none(), "the snapshot must have expired");

    // 控制面第二次下发：auth_guard 不变，quota.active_limit 5 → 9。
    let result = fresh_auth_guard(
        snapshot,
        k,
        cached_control(&cache, &endpoint, &role),
        || async {
            Ok(AuthInfo {
                auth_guard: Some(policy(10)),
                conn_quota: Some(quota(9)),
                ..AuthInfo::default()
            })
        },
    )
    .await;
    let effective = result
        .policies
        .conn_quota
        .as_ref()
        .expect("the refreshed quota segment must be effective");
    assert_eq!(
        effective.active_limit, 9,
        "a quota change must reach the next connection after the snapshot ttl, not after 4m"
    );
    // 端点条目仍保留旧配额：快照是覆盖层，不重写端点条目。
    assert_eq!(
        cached_control(&cache, &endpoint, &role).policies.conn_quota,
        Some(quota(5))
    );
    let hit = snapshot
        .get(k)
        .expect("the refreshed snapshot must be readable");
    assert_eq!(hit.conn_quota, Some(quota(9)));
}

/// #40：刷新成功但 `quota` 段缺失 → 该段按「未下发」生效（`None`），不保留端点缓存里的旧配额。
///
/// 保留旧值会让「控制面收回配额」在端点条目的 4m TTL 内继续按旧上限限流，与 60s 目标矛盾；
/// 因此缺段即清空，判定退回进程配置（未启用）。
#[tokio::test]
async fn refresh_without_quota_segment_treats_it_as_not_delivered() {
    let (cache, clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    let k = key(&endpoint, &role);
    seed_with_quota(&cache, &endpoint, &role, Some(policy(10)), Some(quota(5)));
    clock.advance(Duration::from_secs(61));

    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    let result = fresh_auth_guard(
        snapshot,
        k,
        cached_control(&cache, &endpoint, &role),
        || async {
            Ok(AuthInfo {
                auth_guard: Some(policy(10)),
                conn_quota: None,
                ..AuthInfo::default()
            })
        },
    )
    .await;
    assert_eq!(
        result.policies.conn_quota, None,
        "a quota segment missing from a successful refresh means `not delivered`, not `keep the old one`"
    );
    let hit = snapshot
        .get(k)
        .expect("the refreshed snapshot must be readable");
    assert_eq!(hit.conn_quota, None);
    assert_eq!(
        hit.auth_guard,
        Some(policy(10)),
        "the other admission segment must still be refreshed"
    );
}

/// 快照未命中且重取失败：回落端点缓存里的段（旧行为），并按 TTL 重布旧段。
#[tokio::test]
async fn refresh_failure_falls_back_to_endpoint_segment() {
    let (cache, clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    let k = key(&endpoint, &role);
    seed_with_quota(&cache, &endpoint, &role, Some(policy(10)), Some(quota(5)));
    clock.advance(Duration::from_secs(61));

    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    let result = fresh_auth_guard(
        snapshot,
        k,
        cached_control(&cache, &endpoint, &role),
        || async { Err(GetAuthInfoError::BadSecret) },
    )
    .await;

    assert_eq!(result.policies.auth_guard, Some(policy(10)));
    assert_eq!(
        result.policies.conn_quota,
        Some(quota(5)),
        "a failed refresh must keep both endpoint-cache segments"
    );
    let hit = snapshot.get(k).expect("the old segments must be re-seeded");
    assert_eq!(hit.auth_guard, Some(policy(10)));
    assert_eq!(hit.conn_quota, Some(quota(5)));
}

/// 冷启动/旧数据：端点条目未下发段（None）时快照同样缓存「未下发」，
/// 到期后控制面开始下发则读到新段。
#[tokio::test]
async fn absent_segment_is_refreshed_once_delivered() {
    let (cache, clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    let k = key(&endpoint, &role);
    seed(&cache, &endpoint, &role, None);

    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    let hit = snapshot.get(k).expect("an absent segment is still a hit");
    assert_eq!(hit.auth_guard, None);
    assert_eq!(hit.conn_quota, None);

    clock.advance(Duration::from_secs(61));
    let result = fresh_auth_guard(
        snapshot,
        k,
        cached_control(&cache, &endpoint, &role),
        || async {
            Ok(AuthInfo {
                auth_guard: Some(policy(3)),
                conn_quota: Some(quota(9)),
                ..AuthInfo::default()
            })
        },
    )
    .await;
    assert_eq!(result.policies.auth_guard, Some(policy(3)));
    assert_eq!(result.policies.conn_quota, Some(quota(9)));
}

/// 控制台通知失效端点时，快照与端点条目一起被清掉。
#[test]
fn invalidate_endpoint_access_drops_snapshot() {
    let (cache, _clock) = cache_with_clock(240, 60);
    let (endpoint, role) = ids();
    seed(&cache, &endpoint, &role, Some(policy(10)));

    cache.invalidate_endpoint_access(EndpointIdInt::from(&endpoint));

    let snapshot = cache.auth_guard_snapshot().expect("snapshot enabled");
    assert!(snapshot.get(key(&endpoint, &role)).is_none());
    assert!(cache.get_endpoint_access(&endpoint, &role).is_none());
}

/// `auth_guard_ttl=off`：快照关闭，读取路径回到整条端点缓存的旧行为（配额也回到 4m）。
#[test]
fn off_disables_snapshot_and_keeps_endpoint_cache() {
    let cache = ProjectInfoCache::new(options(240, None));
    assert!(cache.auth_guard_snapshot().is_none());

    let (endpoint, role) = ids();
    seed_with_quota(&cache, &endpoint, &role, Some(policy(10)), Some(quota(5)));
    let cached = cached_control(&cache, &endpoint, &role);
    assert_eq!(cached.policies.auth_guard, Some(policy(10)));
    assert_eq!(cached.policies.conn_quota, Some(quota(5)));
}

/// 控制面替身回包：`role_secret` 为空（本入口不校验口令），只带一段刷新后的 `auth_guard`。
///
/// 可缺省的可选项全部显式写 `null`：响应体的字段集不依赖 serde 对缺省字段的容忍度。
const CONTROL_PLANE_REPLY: &str = concat!(
    r#"{"role_secret":"","project_id":null,"account_id":null,"allowed_ips":null,"#,
    r#""allowed_vpc_endpoint_ids":null,"block_public_connections":null,"#,
    r#""block_vpc_connections":null,"auth_guard":{"per_ip_failures_per_min":3,"#,
    r#""per_db_user_failures_per_min":10,"per_db_failures_per_min":100,"#,
    r#""backoff_base_ms":100,"backoff_max_ms":5000,"backoff_threshold":3,"fail_delay_base_ms":100}}"#
);

/// 控制面替身：对每个连接回一份固定 JSON 的最小 HTTP/1.1 服务。
///
/// 访问控制查询是一次请求 + 一个 JSON 对象响应，这里不引入 HTTP 框架：读一次请求、回包、关闭。
async fn spawn_control_plane_stub(body: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the control plane stub must bind");
    let addr = listener
        .local_addr()
        .expect("a bound listener has an address");
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            tokio::spawn(async move {
                let mut scratch = [0u8; 1024];
                drop(stream.read(&mut scratch).await);
                drop(stream.write_all(response.as_bytes()).await);
                drop(stream.flush().await);
                drop(stream.shutdown().await);
            });
        }
    });
    (addr, task)
}

/// 生产包装 `get_endpoint_access_control` 的刷新路径：命中端点缓存但快照过期时，只重取两个准入
/// 策略段，不重写端点条目。
///
/// 这是「刷新把端点条目重写并续期 4m」这条回归在真实调用链上的钉子：`fresh_auth_guard` 的缓存级
/// 用例只能证明它自己不动端点条目；包装层若在刷新后顺手把新段写回端点缓存
/// （`insert_endpoint_access`），条目的写入时刻会前移、4m TTL 重新起算，下面两条断言失败。
#[tokio::test]
async fn the_production_refresh_does_not_rewrite_the_endpoint_entry() {
    let (endpoint, role) = ids();
    let k = key(&endpoint, &role);

    // 端点条目走真实时钟（4m），只有快照注入手动时钟：用例推进 61s 只让快照到期。
    let mut caches = ApiCaches::new(
        CacheOptions::CACHE_DEFAULT_OPTIONS
            .parse()
            .expect("the wake compute cache options must parse"),
        options(240, Some(Duration::from_secs(60))),
    );
    let clock = ManualClock::new();
    Arc::get_mut(&mut caches.project_info)
        .expect("the project info cache must be uniquely owned before being leaked")
        .replace_auth_guard_for_test(AuthGuardCache::with_clock(
            Duration::from_secs(60),
            Box::new(clock.clone()),
        ));
    let caches: &'static ApiCaches = Box::leak(Box::new(caches));

    seed_with_quota(
        &caches.project_info,
        &endpoint,
        &role,
        Some(policy(10)),
        None,
    );
    let written_before = caches
        .project_info
        .endpoint_entry_written_at(k.0, k.1)
        .expect("the seeded endpoint entry must be tracked");
    clock.advance(Duration::from_secs(61));
    assert!(
        caches
            .project_info
            .auth_guard_snapshot()
            .expect("snapshot enabled")
            .get(k)
            .is_none(),
        "precondition: the snapshot must have expired"
    );

    let (addr, stub) = spawn_control_plane_stub(CONTROL_PLANE_REPLY).await;
    let api_url: crate::url::ApiUrl = format!("http://{addr}")
        .parse()
        .expect("the stub url must parse");
    let client = super::leaked_control_plane_client(caches, api_url);

    let control = client
        .get_endpoint_access_control(&RequestContext::test(), &endpoint, &role)
        .await
        .expect("the production wrapper must serve the expired snapshot by re-fetching it");
    assert_eq!(
        control.policies.auth_guard,
        Some(policy(3)),
        "the wrapper must return the segment delivered by the control plane"
    );

    let written_after = caches
        .project_info
        .endpoint_entry_written_at(k.0, k.1)
        .expect("the endpoint entry must still be cached");
    assert_eq!(
        written_after, written_before,
        "the admission policy refresh must not rewrite the endpoint entry (its 4m TTL would restart)"
    );
    assert_eq!(
        cached_control(&caches.project_info, &endpoint, &role)
            .policies
            .auth_guard,
        Some(policy(10)),
        "the refresh must not store the new segment back into the endpoint entry"
    );
    let hit = caches
        .project_info
        .auth_guard_snapshot()
        .expect("snapshot enabled")
        .get(k)
        .expect("the refreshed snapshot must be readable");
    assert_eq!(
        hit.auth_guard,
        Some(policy(3)),
        "the refreshed segment must land in the snapshot"
    );
    stub.abort();
}
