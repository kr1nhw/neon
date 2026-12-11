//! 未认证并发上限的成员续期用例：持有中的占用不会被成员 TTL 回收。
//!
//! 成员只在进入时写一次过期时刻；未认证阶段可能长于 `ip_counter_ttl`，因此 guard 存活期间
//! 需要按 `ip_counter_ttl / 2` 续期，否则同 IP 的下一次进入会把这名仍在持有中的成员当成
//! 无主残留清掉，跨副本上限退化成「上限 × 副本数」。
//!
//! 续期只刷新仍在集合里的成员：已释放、已过期的成员不会被救活。guard 仍持有而成员已被回收
//! 时，由续期任务把这份占用重新登记回共享集合。

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::tests::{allowed, settle, unauth_config};
use super::unauth_counter::{UNAUTH_REREGISTER_LUA, UNAUTH_RENEW_LUA};
use super::unauth_ledger::UnauthLedger;

use crate::admission::UnauthConfig;
use crate::rate_limiter::unauth_limiter::{
    IpCounterToken, SharedIpCounter, UnauthConnectionLimiter,
};

/// 持有中的占用会被续期：未认证阶段超过 `ip_counter_ttl` 时，成员不会被同 IP 的下一次进入
/// 当成无主残留清掉，跨副本上限仍是「所有副本共享同一个上限」。
#[tokio::test(start_paused = true)]
async fn held_occupancy_is_renewed_past_the_member_ttl() {
    let ttl = Duration::from_secs(30);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.9".parse().expect("ip literal");
    let limiter = UnauthConnectionLimiter::new(&unauth_config(2), Arc::new(ledger.clone()));

    let held = allowed(limiter.acquire_async(ip).await);
    // 先让续期任务完成首次轮询（锚定 ttl/2 周期），再按周期推进时间。
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    // 持有期间每 ttl/2 续期一次：分两步推进，第二步跨过首个成员的原始过期时刻。
    tokio::time::advance(ttl / 2 + Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(ttl / 2 + Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // 已经超过成员进入时的原始过期时刻，但成员仍在（续期过），水位保持 1。
    assert_eq!(
        ledger.count(ip),
        1,
        "a held member must survive past the ttl that was set on entry"
    );
    // 另一个副本此刻进入：看到的是 2（自己 + 仍在持有的），不是 1 —— 上限没有被退化成按副本计。
    let replica_b = UnauthConnectionLimiter::new(&unauth_config(2), Arc::new(ledger.clone()));
    let _second = allowed(replica_b.acquire_async(ip).await);
    assert_eq!(
        ledger.count(ip),
        2,
        "the renewed occupancy must still be visible to other replicas"
    );

    drop(held);
    settle().await;
    assert_eq!(ledger.count(ip), 1, "the released member is gone");
}

/// guard 仍持有、成员却已不在共享集合里（一次续期晚于成员的过期时刻，被同 IP 的进入回收）：
/// 下一次续期把这份占用重新登记回去，共享水位不会永久少 1。
#[tokio::test(start_paused = true)]
async fn a_held_occupancy_lost_from_the_shared_set_is_registered_again() {
    let ttl = Duration::from_secs(30);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.10".parse().expect("ip literal");
    let limiter = UnauthConnectionLimiter::new(&unauth_config(2), Arc::new(ledger.clone()));

    let held = allowed(limiter.acquire_async(ip).await);
    settle().await;
    // 成员已被回收：paused 时钟下续期总是准点，由账本直接回收这份成员。
    ledger.evict(ip);
    assert_eq!(ledger.count(ip), 0, "the reclaimed member is gone");

    // 推进一个续期周期：续期发现成员已不在，把仍被持有的这一份重新登记回去。
    tokio::time::advance(ttl / 2 + Duration::from_secs(1)).await;
    settle().await;
    assert!(
        ledger.renew_calls() >= 1,
        "the renewal task must have run at least one cycle"
    );
    assert_eq!(
        ledger.reregister_calls(),
        1,
        "a still-held occupancy lost from the shared set must be registered again"
    );
    assert_eq!(ledger.count(ip), 1);
    // 另一个副本此刻进入：看到的是 2（自己 + 重新登记的那一份）。
    let replica_b = UnauthConnectionLimiter::new(&unauth_config(2), Arc::new(ledger.clone()));
    let _second = allowed(replica_b.acquire_async(ip).await);
    assert_eq!(
        ledger.count(ip),
        2,
        "the registered-again occupancy must be visible to other replicas"
    );

    // 重新登记的那一份仍随 guard 释放而删除。
    drop(held);
    settle().await;
    assert_eq!(ledger.count(ip), 1, "the released member is gone");
}

/// 已释放的成员不会被续期救活：续期只刷新仍在集合里的成员（同 IP 还有其他持有者时，键仍在）。
#[tokio::test(start_paused = true)]
async fn renewal_does_not_revive_a_released_member() {
    let ttl = Duration::from_secs(30);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.11".parse().expect("ip literal");
    let released = IpCounterToken::new();
    let still_held = IpCounterToken::new();

    ledger
        .increment(ip, ttl, &released)
        .await
        .expect("enter must succeed");
    ledger
        .increment(ip, ttl, &still_held)
        .await
        .expect("enter must succeed");
    ledger
        .decrement(ip, &released)
        .await
        .expect("release must succeed");

    assert!(
        !ledger
            .renew(ip, ttl, &released)
            .await
            .expect("renew must succeed"),
        "renewing a released member must report it as gone"
    );
    assert_eq!(
        ledger.count(ip),
        1,
        "renewal must not recreate a released member; only the other holder stays counted"
    );
}

/// 已过期的成员同样不会被续期救活。
#[tokio::test(start_paused = true)]
async fn renewal_does_not_revive_an_expired_member() {
    let ttl = Duration::from_secs(30);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.12".parse().expect("ip literal");
    let token = IpCounterToken::new();

    ledger
        .increment(ip, ttl, &token)
        .await
        .expect("enter must succeed");
    tokio::time::advance(ttl + Duration::from_secs(1)).await;

    assert!(
        !ledger.renew(ip, ttl, &token).await.expect("renew must succeed"),
        "renewing an expired member must report it as gone"
    );
    assert_eq!(
        ledger.count(ip),
        0,
        "renewal must not recreate an expired member"
    );
}

/// guard Drop 之后续期任务必须停止：只靠 Drop 的 abort（不手工 abort），推进一个续期周期后
/// 已释放的占用不会被续期任务写回共享集合。
#[tokio::test(start_paused = true)]
async fn dropping_the_guard_stops_the_renewal_task() {
    let ttl = Duration::from_secs(30);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.13".parse().expect("ip literal");
    let limiter = UnauthConnectionLimiter::new(&unauth_config(2), Arc::new(ledger.clone()));

    let held = allowed(limiter.acquire_async(ip).await);
    settle().await;
    let renews_before_drop = ledger.renew_calls();
    drop(held);
    settle().await;
    assert_eq!(ledger.count(ip), 0, "the released member is gone");

    tokio::time::advance(ttl / 2 + Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(
        ledger.renew_calls(),
        renews_before_drop,
        "the renewal task must be stopped by the guard drop"
    );
    assert_eq!(
        ledger.reregister_calls(),
        0,
        "a released occupancy must not be registered again by a leftover renewal task"
    );
    assert_eq!(ledger.count(ip), 0);
}

/// 成员寿命 1s 时续期周期是 0.5s：周期严格短于寿命，每次续期都赶在成员过期之前，持有期间
/// 不需要重新登记。
#[tokio::test(start_paused = true)]
async fn short_lived_members_stay_visible_between_renewals() {
    let ttl = Duration::from_secs(1);
    let ledger = UnauthLedger::default();
    let ip: IpAddr = "10.0.0.14".parse().expect("ip literal");
    let config = UnauthConfig {
        per_ip_limit: 2,
        ip_counter_ttl: ttl,
    };
    let limiter = UnauthConnectionLimiter::new(&config, Arc::new(ledger.clone()));

    let held = allowed(limiter.acquire_async(ip).await);
    settle().await;
    for _ in 0..3 {
        tokio::time::advance(ttl / 2 + Duration::from_millis(1)).await;
        settle().await;
        assert_eq!(
            ledger.count(ip),
            1,
            "a held member must stay visible to the shared watermark at every renewal"
        );
    }
    assert!(
        ledger.renew_calls() >= 2,
        "the renewal task must have run several cycles: {}",
        ledger.renew_calls()
    );
    assert_eq!(
        ledger.reregister_calls(),
        0,
        "a renewal cycle shorter than the lifetime keeps the member from expiring"
    );

    drop(held);
    settle().await;
    assert_eq!(ledger.count(ip), 0, "the released member is gone");
}

/// 续期脚本带成员守卫（`ZSCORE` 之后才 `ZADD XX`），已释放/过期的成员不会被救活；重新登记
/// 脚本是普通 `ZADD`，且不清同 IP 的其他成员。
#[test]
fn renewal_keeps_its_member_guard_and_reregistration_is_a_plain_add() {
    assert!(UNAUTH_RENEW_LUA.contains("if not redis.call('ZSCORE', KEYS[1], ARGV[1]) then"));
    assert!(UNAUTH_RENEW_LUA
        .contains("redis.call('ZADD', KEYS[1], 'XX', ARGV[2] + ARGV[3], ARGV[1])"));

    assert!(UNAUTH_REREGISTER_LUA
        .contains("redis.call('ZADD', KEYS[1], ARGV[2] + ARGV[3], ARGV[1])"));
    assert!(
        !UNAUTH_REREGISTER_LUA.contains("'XX'"),
        "re-registration must not require the member to be present"
    );
    assert!(
        !UNAUTH_REREGISTER_LUA.contains("ZREMRANGEBYSCORE"),
        "re-registration must not reclaim other holders' members"
    );
}
