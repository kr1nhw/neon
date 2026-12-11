//! 共享 Redis 接线的离线用例：命令形状、未认证并发上限的成员级回收语义、slot 一致性、回读映射与降级。
//!
//! 除指向本机已关闭端口的连接失败用例外，其余用例都不发起真实网络连接。

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::authfail_counter::{
    AUTHFAIL_IP_INCR_LUA, AUTHFAIL_ROLE_GLOBAL_LUA, AUTHFAIL_TTL_MS, AuthFailCounts,
    AuthFailReadKey, AuthFailWriteShape, MAX_IP_READBACK_PER_CYCLE, group_readback_by_tag,
    remaining_ttl_of,
};
use super::unauth_counter::{UNAUTH_ENTER_LUA, UNAUTH_RELEASE_LUA, enter_args};
use super::unauth_ledger::UnauthLedger;
use super::{SharedRedis, connect_backoff};
use crate::admission::UnauthConfig;
use crate::rate_limiter::unauth_limiter::{
    IpCounterToken, SharedIpCounter, UnauthConnectionLimiter, UnauthGuard, UnauthOutcome,
};
use crate::redis::keys::admission::hash_tag;

/// 库实例已知的回读键：三维计数一起回读。
fn read_key(ip: &str, scope: &str, role: &str) -> AuthFailReadKey {
    AuthFailReadKey {
        ip: ip.to_owned(),
        scope: Some(scope.to_owned()),
        role: role.to_owned(),
    }
}

/// 库实例未确定（占位 scope）的回读键：只回读来源 IP 维。
fn read_key_ip_only(ip: &str) -> AuthFailReadKey {
    AuthFailReadKey {
        ip: ip.to_owned(),
        scope: None,
        role: "-".to_owned(),
    }
}

pub(super) fn unauth_config(limit: u32) -> UnauthConfig {
    UnauthConfig {
        per_ip_limit: limit,
        ip_counter_ttl: Duration::from_secs(30),
    }
}

pub(super) fn allowed(outcome: UnauthOutcome) -> UnauthGuard {
    match outcome {
        UnauthOutcome::Allowed(guard) => guard,
        UnauthOutcome::Rejected { .. } => panic!("acquire under the limit must be allowed"),
    }
}

/// guard Drop 的共享侧释放是 spawn 出来的：让出若干次确保它跑完。
pub(super) async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// 形状断言①：`lb:unauth:ip:{ip}` 单键；成员自带过期时刻，进入先清过期成员再登记自己，
/// 释放只删自己的成员。
///
/// 这里只锁「命令形状与键名」这一层（脚本里出现哪些调用、ARGV 顺序），语义由
/// `unauth_ledger` 的内存账本按真实 enter/release 序列断言，本文件的
/// `stale_members_are_reclaimed_after_their_window` 与 `held_members_survive_reclaim`
/// 再从「无主成员是否被回收」这一侧断言同一套语义。
#[test]
fn unauth_command_shape_matches_contract() {
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    assert_eq!(
        crate::redis::keys::admission::unauth_ip_key(ip),
        "lb:unauth:ip:10.0.0.7"
    );
    // 进入：按成员自身 score 清过期成员 → 登记本次成员（score = now + ttl）→ 读水位；
    // 键 TTL 只在小于 ttl 时续到全长，保证键不早于任何成员到期，但不改变成员自己的寿命。
    assert!(UNAUTH_ENTER_LUA.contains("redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[3])"));
    assert!(UNAUTH_ENTER_LUA.contains("redis.call('ZADD', KEYS[1], ARGV[3] + ARGV[1], ARGV[2])"));
    assert!(UNAUTH_ENTER_LUA.contains("if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[1]) then"));
    assert!(UNAUTH_ENTER_LUA.contains("redis.call('PEXPIRE', KEYS[1], ARGV[1])"));
    assert!(UNAUTH_ENTER_LUA.contains("return redis.call('ZCARD', KEYS[1])"));
    // 成员名是持有者 token，不是集合基数式的计数。
    assert!(!UNAUTH_ENTER_LUA.contains("SADD"));
    assert!(!UNAUTH_ENTER_LUA.contains("SCARD"));
    assert!(!UNAUTH_ENTER_LUA.contains("INCR"));
    // 时刻由调用方随 ARGV[3] 传进来：脚本不读 Redis 服务端时钟。
    assert!(!UNAUTH_ENTER_LUA.contains("TIME"));
    // 释放：只删自己的成员并读集合大小；不做 DECR/DEL，所以不可能出现负计数或误删他人占用。
    assert!(UNAUTH_RELEASE_LUA.contains("redis.call('ZREM', KEYS[1], ARGV[1])"));
    assert!(UNAUTH_RELEASE_LUA.contains("return redis.call('ZCARD', KEYS[1])"));
    assert!(!UNAUTH_RELEASE_LUA.contains("SREM"));
    assert!(!UNAUTH_RELEASE_LUA.contains("DECR"));
    assert!(!UNAUTH_RELEASE_LUA.contains("DEL"));
}

/// 进入脚本的 ARGV 顺序是脚本契约的一部分：`[ttl_ms, 持有者 token, now_ms]`。
///
/// 三个值互换位置不会让脚本报错，只会让 score 算错、把成员立刻清掉或永不回收，
/// 因此这里逐位断言。
#[test]
fn unauth_enter_args_carry_ttl_token_and_now() {
    let token = IpCounterToken::new();
    assert_eq!(
        enter_args(30_000, &token, 1_765_000_000_123),
        vec![
            "30000".to_string(),
            token.as_member(),
            "1765000000123".to_string(),
        ]
    );
    // 成员名是 32 位定长十六进制串（128 位随机 token），可直接作为 ZSET member。
    assert_eq!(token.as_member().len(), 32);
    assert!(token.as_member().chars().all(|c| c.is_ascii_hexdigit()));
}

/// 崩溃留下的无主成员占满上限后会在 ≤ `ip_counter_ttl` 内被回收：下一次进入的水位是 1，
/// 不会因为残留成员达到 `per_ip_limit` 而 fail-closed。
#[tokio::test(start_paused = true)]
async fn stale_members_are_reclaimed_after_their_window() {
    let ttl_ms = 30_000u64;
    let ttl = Duration::from_millis(ttl_ms);
    let limit = 3u32;
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.9".parse().expect("ip literal");
    let now_ms = ledger.now_ms();

    // 其他副本崩溃/滚动发布留下的成员：只登记，没有任何释放。
    for expected in 1..=limit {
        assert_eq!(
            ledger.enter_at(ip, ttl, &IpCounterToken::new(), now_ms),
            expected
        );
    }
    // 窗口内残留成员照常计入（水位等于成员数）。
    assert_eq!(ledger.count_at(ip, now_ms), limit);
    assert_eq!(ledger.count_at(ip, now_ms + ttl_ms - 1), limit);

    // 推进到窗口之外：键按自己的到期时刻回收，残留成员随之不再计入。
    tokio::time::advance(ttl + Duration::from_millis(1)).await;

    // 进入脚本先清掉无主成员再登记本次占用，返回的水位是 1（不是 limit + 1）。
    let reclaiming = IpCounterToken::new();
    assert_eq!(
        ledger.enter_at(ip, ttl, &reclaiming, ledger.now_ms()),
        1,
        "stale members must be reclaimed before the new holder is counted"
    );
    ledger.release_at(ip, &reclaiming, ledger.now_ms());

    // 上限判定按回收后的水位走：这次进入必须被放行，不会因为残留成员达限而 fail-closed。
    let limiter = UnauthConnectionLimiter::new(&unauth_config(limit), Arc::new(ledger.clone()));
    let _guard = allowed(limiter.acquire_async(ip).await);
    assert_eq!(
        ledger.count(ip),
        1,
        "the reclaiming enter must be the only counted member"
    );
}

/// 仍在占用的成员不被回收，且键不会早于它到期：进入侧清理只按成员自己的过期时刻删人，
/// 键 TTL 续到键内最新成员，所以后进场的占用不会随键一起被丢掉。
#[tokio::test(start_paused = true)]
async fn held_members_survive_reclaim() {
    let ttl = Duration::from_secs(30);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.9".parse().expect("ip literal");
    let first = IpCounterToken::new();
    let second = IpCounterToken::new();

    assert_eq!(ledger.enter_at(ip, ttl, &first, ledger.now_ms()), 1);
    // 推进到窗口内再进入一次：前一个成员还没到自己的过期时刻，必须继续计入。
    tokio::time::advance(Duration::from_secs(29)).await;
    assert_eq!(
        ledger.enter_at(ip, ttl, &second, ledger.now_ms()),
        2,
        "a still-held member keeps its slot, so the watermark grows"
    );
    assert_eq!(ledger.count(ip), 2, "a still-held member must stay counted");
    // 键 TTL 续到后进场成员的到期时刻，键不会在 first 到期的那一刻把 second 一起丢掉。
    assert_eq!(ledger.ttl_left(ip), Some(ttl));

    // 再推进 2s（首个成员已过期、第二个仍在占用）：本次进入先清掉过期成员，
    // 水位是 2（second + 本次），而不是键被整体丢弃后重建的 1。
    tokio::time::advance(Duration::from_secs(2)).await;
    let third = IpCounterToken::new();
    assert_eq!(
        ledger.enter_at(ip, ttl, &third, ledger.now_ms()),
        2,
        "an expired member is reclaimed on its own; held members keep their slots"
    );
    // 过期成员（first）的释放是 no-op，不会扣掉仍在占用的成员。
    assert_eq!(ledger.release_at(ip, &first, ledger.now_ms()), 2);
    // 释放自己那一个成员后水位回到 1。
    assert_eq!(ledger.release_at(ip, &third, ledger.now_ms()), 1);
    assert_eq!(ledger.count(ip), 1);
}

/// 达限由共享水位判定：本地账本为空的另一个副本也会被拒，超限撤销只删自己的成员，
/// guard 释放后名额立刻回来（不必等成员过期）。
#[tokio::test]
async fn shared_watermark_rejects_over_limit_and_frees_after_release() {
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.9".parse().expect("ip literal");
    // 两个副本各自持有本地账本，共享同一份 Redis 计数。
    let replica_a = UnauthConnectionLimiter::new(&unauth_config(1), Arc::new(ledger.clone()));
    let replica_b = UnauthConnectionLimiter::new(&unauth_config(1), Arc::new(ledger.clone()));

    let held = allowed(replica_a.acquire_async(ip).await);
    assert_eq!(ledger.count(ip), 1);
    // `active` 是撤销本次占用后的存活水位（limit=1 时恰为 1），与本地账本的前置判定同口径。
    assert!(
        matches!(
            replica_b.acquire_async(ip).await,
            UnauthOutcome::Rejected { active: 1 }
        ),
        "the shared watermark rejects at limit + 1 even though the local ledger is empty"
    );
    assert_eq!(
        ledger.count(ip),
        1,
        "the rejected enter must withdraw only its own member"
    );

    drop(held);
    settle().await;
    assert_eq!(ledger.count(ip), 0, "the release must free the slot right away");
    let _reacquired = allowed(replica_b.acquire_async(ip).await);
    assert_eq!(ledger.count(ip), 1);
}

/// 形状断言②：认证失败预算记账拆成「库维度两键脚本 + 来源 IP 单键脚本」，60s TTL。
#[test]
fn authfail_write_shape_matches_contract() {
    let shape = AuthFailWriteShape::new("10.0.0.7", "db-42", "app_rw").expect("shape");
    assert_eq!(
        shape.group_keys,
        vec![
            "lb:authfail:{db-42}:role:app_rw".to_string(),
            "lb:authfail:{db-42}:global".to_string(),
        ]
    );
    assert_eq!(shape.ip_key, "lb:authfail:ip:10.0.0.7");
    assert_eq!(shape.ttl_ms, AUTHFAIL_TTL_MS);
    assert_eq!(AUTHFAIL_TTL_MS, 60_000);

    // 库维度脚本收到的两键必须同 tag（Cluster 下同 slot 才能一条脚本写完）。
    let role_tag = hash_tag(&shape.group_keys[0]).expect("role tag");
    let global_tag = hash_tag(&shape.group_keys[1]).expect("global tag");
    assert_eq!(role_tag, global_tag);
    assert!(AUTHFAIL_ROLE_GLOBAL_LUA.contains("for i = 1, #KEYS do"));
    assert!(AUTHFAIL_ROLE_GLOBAL_LUA.contains("redis.call('INCR', KEYS[i])"));
    // 来源 IP 键不带 tag：它跨库共享，独占 slot，用单键脚本。
    assert_eq!(hash_tag(&shape.ip_key), None);
    assert!(AUTHFAIL_IP_INCR_LUA.contains("redis.call('INCR', KEYS[1])"));
    assert!(AUTHFAIL_IP_INCR_LUA.contains("PEXPIRE', KEYS[1], ARGV[1]"));
}

/// 非法来源 IP 直接放弃写入，不构造半成品命令。
#[test]
fn authfail_write_shape_rejects_invalid_ip() {
    assert!(AuthFailWriteShape::new("not-an-ip", "db-42", "app_rw").is_none());
    assert!(AuthFailWriteShape::for_source_ip("not-an-ip").is_none());
    assert!(AuthFailWriteShape::for_console_ip("not-an-ip").is_none());
}

/// console 入口的确认失败写独立键 `lb:authfail:console:ip:<ip>`：不写库维度，也不写口令失败维。
#[test]
fn console_failure_shape_uses_the_console_key_only() {
    let shape = AuthFailWriteShape::for_console_ip("10.0.0.7").expect("console shape");
    assert!(
        shape.group_keys.is_empty(),
        "the console dimension has no database-dimension keys"
    );
    assert_eq!(shape.ip_key, "lb:authfail:console:ip:10.0.0.7");
    assert_eq!(shape.ttl_ms, AUTHFAIL_TTL_MS);
    assert_eq!(
        shape.ip_key,
        crate::redis::keys::admission::authfail_console_ip_key(
            "10.0.0.7".parse().expect("valid ip")
        )
    );
    assert_ne!(
        AuthFailWriteShape::for_source_ip("10.0.0.7")
            .expect("password shape")
            .ip_key,
        shape.ip_key,
        "console confirmations and password failures must use different keys"
    );
}

/// 占位 scope（库实例未确定）只写来源 IP 维：`lb:authfail:{-}:role:<role>` 与
/// `lb:authfail:{-}` 是被所有租户共用的桶，落进去任一租户的失败都会拒掉全集群所有租户。
///
/// 真实 scope 仍给两个库维度键（同 tag，一条两键脚本原子写）。
#[test]
fn placeholder_scope_writes_only_the_ip_dimension() {
    let unknown = AuthFailWriteShape::new("10.0.0.7", "-", "app_rw").expect("shape");
    assert!(
        unknown.group_keys.is_empty(),
        "the placeholder scope must not build the database-dimension keys"
    );
    assert_eq!(unknown.ip_key, "lb:authfail:ip:10.0.0.7");
    assert_eq!(unknown.ttl_ms, AUTHFAIL_TTL_MS);
    // 与只构造来源 IP 维的形状完全一致：写入只执行来源 IP 单键脚本。
    assert_eq!(
        AuthFailWriteShape::for_source_ip("10.0.0.7").expect("ip-only shape"),
        unknown
    );

    let known = AuthFailWriteShape::new("10.0.0.7", "db-42", "app_rw").expect("shape");
    assert_eq!(
        known.group_keys,
        vec![
            "lb:authfail:{db-42}:role:app_rw".to_string(),
            "lb:authfail:{db-42}:global".to_string(),
        ],
        "a known database scope still writes both database-dimension keys"
    );
    assert_eq!(known.ip_key, unknown.ip_key);
}

/// `PTTL` 取值转剩余寿命：无 TTL（-1）与键不存在（-2）按不可得处理，不是「剩余 0」。
#[test]
fn pttl_values_map_to_remaining_lifetime() {
    assert_eq!(remaining_ttl_of(Some(1_500)), Some(1_500));
    assert_eq!(remaining_ttl_of(Some(0)), Some(0));
    assert_eq!(remaining_ttl_of(Some(-1)), None, "a key without TTL is unavailable");
    assert_eq!(remaining_ttl_of(Some(-2)), None, "a missing key is unavailable");
    assert_eq!(remaining_ttl_of(None), None, "a nil reply is unavailable");
}

/// Cluster 回读分组：同一 (租户, 库) 的角色归一组（同 slot 才能批量），
/// 不同库分组互不混合；组内所有键的 tag 与组 tag 一致。
///
/// 库实例未确定的实体不建组：它只回读来源 IP 维，库维度键不属于本库。
#[test]
fn cluster_readback_groups_keys_of_the_same_database_together() {
    let observed = vec![
        read_key("10.0.0.7", "db-42", "role_a"),
        read_key("10.0.0.8", "db-42", "role_b"),
        read_key("10.0.0.7", "db-43", "role_a"),
        read_key_ip_only("10.0.0.9"),
    ];
    let groups = group_readback_by_tag(&observed).expect("valid keys");
    assert_eq!(groups.len(), 2, "two known databases; the ip-only key has no group");
    assert_eq!(
        groups.iter().map(|group| group.roles.len()).sum::<usize>(),
        observed.len() - 1,
        "every entity with a known database is read back exactly once"
    );
    let db42 = groups
        .iter()
        .find(|group| group.tag == "db-42")
        .expect("db-42 group");
    assert_eq!(db42.roles.len(), 2);
    assert_eq!(db42.roles[0].0, 0);
    assert_eq!(db42.roles[1].0, 1);
    for group in &groups {
        for (_, role_key, global_key) in &group.roles {
            assert_eq!(hash_tag(role_key), Some(group.tag.as_str()));
            assert_eq!(hash_tag(global_key), Some(group.tag.as_str()));
        }
    }
}

/// 非法 IP 的回读请求整批失败（调用方保持上一周期水位），不发出半成品命令。
#[test]
fn cluster_readback_rejects_invalid_ip() {
    assert!(group_readback_by_tag(&[read_key("not-an-ip", "db-42", "app_rw")]).is_none());
    assert!(group_readback_by_tag(&[read_key_ip_only("not-an-ip")]).is_none());
    assert!(group_readback_by_tag(&[]).expect("empty batch").is_empty());
}

/// 单机回读的行映射：`MGET ip role global` 的三值按序落到三维。
#[test]
fn flat_row_maps_to_three_dimensions() {
    let counts = AuthFailCounts::from_flat_row(&[Some(3), Some(5), Some(500)]).expect("row");
    assert_eq!(
        counts,
        AuthFailCounts {
            ip: Some(3),
            role: Some(5),
            global: Some(500),
            ..Default::default()
        }
    );
    // 键不存在（已过期）按 0 计，不是"未读到"。
    let expired = AuthFailCounts::from_flat_row(&[None, None, None]).expect("row");
    assert_eq!(
        expired,
        AuthFailCounts {
            ip: Some(0),
            role: Some(0),
            global: Some(0),
            ..Default::default()
        }
    );
    // 行长度不符说明命令形状与服务端返回不匹配，整批按失败处理。
    assert!(AuthFailCounts::from_flat_row(&[Some(1), Some(2)]).is_none());
    // 只回读来源 IP 维时行里只有 ip 一键，role/global 保持未读。
    assert_eq!(
        AuthFailCounts::from_ip_row(&[Some(4)]),
        Some(AuthFailCounts {
            ip: Some(4),
            ..Default::default()
        })
    );
    assert!(AuthFailCounts::from_ip_row(&[Some(4), Some(5)]).is_none());
}

/// Cluster 回读的组行映射：`MGET role global` 的两值落到 role/global，ip 保持未读。
#[test]
fn group_row_maps_to_role_and_global_only() {
    assert_eq!(
        AuthFailCounts::from_group_row(&[Some(2), Some(500)]),
        Some((2, 500))
    );
    assert_eq!(
        AuthFailCounts::from_group_row(&[None, Some(7)]),
        Some((0, 7))
    );
    assert!(AuthFailCounts::from_group_row(&[Some(1)]).is_none());
    // 未回读到的维度是 `None`，调用方据此保持本地水位而不是当作 0；
    // 剩余寿命同样未回读，合并时按「不可得」处理。
    let unread = AuthFailCounts::default();
    assert_eq!(unread.ip, None);
    assert_eq!(unread.role, None);
    assert_eq!(unread.global, None);
    assert_eq!(unread.ip_ttl_ms, None);
    assert_eq!(unread.role_ttl_ms, None);
    assert_eq!(unread.global_ttl_ms, None);
}

/// 超过单周期上限时轮转覆盖：上限本身有界，保证一次刷新不会占住连接太久。
#[test]
fn ip_readback_budget_is_bounded() {
    assert!(MAX_IP_READBACK_PER_CYCLE > 0);
    assert!(
        MAX_IP_READBACK_PER_CYCLE <= 64,
        "a single refresh cycle must stay short enough to not block gate 1"
    );
}

/// 重连退避：指数增长且封顶 5s。
#[test]
fn connect_backoff_is_exponential_and_capped() {
    let timeout = Duration::from_millis(200);
    assert_eq!(connect_backoff(timeout, 1), Duration::from_millis(200));
    assert_eq!(connect_backoff(timeout, 2), Duration::from_millis(400));
    assert_eq!(connect_backoff(timeout, 3), Duration::from_millis(800));
    assert_eq!(connect_backoff(timeout, 10), Duration::from_secs(5));
    // 小于 100ms 的超时按 100ms 起跳。
    assert_eq!(
        connect_backoff(Duration::from_millis(10), 1),
        Duration::from_millis(100)
    );
}

/// 离线句柄：静态凭据指向本机无人监听的端口，命令在未建连处即失败（无真实往返）。
fn offline_shared(cluster: bool) -> std::sync::Arc<SharedRedis> {
    use crate::redis::connection_with_credentials_provider::ConnectionWithCredentialsProvider;
    use crate::redis::kv_ops::RedisKVClient;

    let provider = ConnectionWithCredentialsProvider::new_with_static_credentials(
        "redis://127.0.0.1:1",
        cluster,
    );
    SharedRedis::new(RedisKVClient::new(provider), Duration::from_millis(200))
}

/// 共享句柄把连接的拓扑语义透出来（回读路径按它分叉）。
#[test]
fn shared_redis_reports_topology() {
    assert!(!offline_shared(false).is_cluster());
    assert!(offline_shared(true).is_cluster());
}

/// Redis 不可用时一律返回 `Err`/`None`（调用方据此降级），不 panic。
#[tokio::test(start_paused = true)]
async fn unavailable_redis_reports_error_instead_of_panicking() {
    let shared = offline_shared(false);

    // 装配期建连失败：返回错误文本供启动日志，不 panic；失败后进入退避。
    assert!(shared.connect().await.is_err());
    assert!(
        shared.connect().await.is_err(),
        "a reconnect inside the backoff window fails fast"
    );

    // 脚本调用失败 → 调用方按不可用降级（不放通）
    assert!(shared.eval("return 1", &[], &[]).await.is_err());
    // 只读查询失败 → 水位回读保持上周期值
    assert!(shared.query::<u32>(&redis::cmd("PING")).await.is_err());

    // 调用/失败计数真的落了值（失败按 RedisError 分类）。
    let stats = shared.call_stats();
    assert_eq!(stats.calls, 2, "eval and query each count one call");
    assert_eq!(stats.timeouts, 0);
    assert_eq!(stats.errors, 2);
}

/// 未认证并发上限与认证失败预算的 Redis 实现在不可用时同样 fail-closed：计数返回 Err、回读返回 None。
#[tokio::test(start_paused = true)]
async fn ip_counter_and_authfail_reader_fail_closed_without_redis() {
    let ip: std::net::IpAddr = "10.0.0.7".parse().expect("ip literal");
    let token = crate::rate_limiter::unauth_limiter::IpCounterToken::new();
    let shared = offline_shared(false);
    let counter = crate::admission::shared_redis::RedisIpCounter::new(
        std::sync::Arc::clone(&shared),
        Duration::from_secs(30),
    );
    assert!(
        counter
            .increment(ip, Duration::from_secs(30), &token)
            .await
            .is_err()
    );
    assert!(counter.decrement(ip, &token).await.is_err());

    let writer = crate::admission::shared_redis::RedisAuthFailWriter::new(shared);
    assert!(
        writer
            .read_counts_batch(&[read_key("10.0.0.7", "db-42", "app_rw")])
            .await
            .is_none(),
        "a failed watermark read keeps the previous cycle value (None) and never passes 0 off as a reading"
    );
}

/// Cluster 拓扑下不可用时同样 fail-closed（回读走分组 + 逐键路径）。
#[tokio::test(start_paused = true)]
async fn cluster_reader_fails_closed_without_redis() {
    let shared = offline_shared(true);
    let writer = crate::admission::shared_redis::RedisAuthFailWriter::new(shared);
    assert!(
        writer
            .read_counts_batch(&[
                read_key("10.0.0.7", "db-42", "app_rw"),
                read_key("10.0.0.8", "db-42", "app_rw"),
            ])
            .await
            .is_none()
    );
}
