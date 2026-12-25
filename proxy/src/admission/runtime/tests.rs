//! 运行时单测：未认证并发上限与认证失败预算的判定、装配与后台任务。
//!
//! 用例驱动的是生产同一批函数（不是为测试另写的通道）；共享 Redis 一律用
//! 「本机无人监听的静态凭据」构造，命令在未建连处即失败，不产生真实网络往返。

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::AdmissionRuntime;
use super::background::StopKeyReader;
use crate::admission::kill_switch::{ADMISSION_STOP_KEY, StopKeyState};
use crate::admission::runtime_snapshot::{SnapshotValues, parse_snapshot};
use crate::admission::shared_redis::SharedRedis;
use crate::admission::snapshot_warn::SnapshotWarnings;
use crate::admission::{AdmissionConfig, RejectReason};
use crate::config::PublicAccessConfig;
use crate::control_plane::messages::AuthGuardPolicy;

fn runtime() -> AdmissionRuntime {
    AdmissionRuntime::new(AdmissionConfig::from(&PublicAccessConfig::default()), None)
}

fn runtime_with_limit(per_ip_limit: u32) -> AdmissionRuntime {
    let cfg = PublicAccessConfig {
        per_ip_limit,
        ..PublicAccessConfig::default()
    };
    AdmissionRuntime::new(AdmissionConfig::from(&cfg), None)
}

/// 共享 Redis 句柄：静态凭据指向本机无人监听的端口，命令在「未建连」处即失败。
fn shared_redis() -> Arc<SharedRedis> {
    use crate::redis::connection_with_credentials_provider::ConnectionWithCredentialsProvider;
    use crate::redis::kv_ops::RedisKVClient;

    let provider = ConnectionWithCredentialsProvider::new_with_static_credentials(
        "redis://127.0.0.1:1",
        false,
    );
    SharedRedis::new(RedisKVClient::new(provider), Duration::from_millis(200))
}

fn runtime_with_shared() -> Arc<AdmissionRuntime> {
    Arc::new(AdmissionRuntime::with_shared_redis(
        AdmissionConfig::from(&PublicAccessConfig::default()),
        shared_redis(),
    ))
}

fn runtime_with_shared_limit(per_ip_limit: u32) -> Arc<AdmissionRuntime> {
    let cfg = PublicAccessConfig {
        per_ip_limit,
        ..PublicAccessConfig::default()
    };
    Arc::new(AdmissionRuntime::with_shared_redis(
        AdmissionConfig::from(&cfg),
        shared_redis(),
    ))
}

/// 内存版共享并发计数器：与 Redis 实现同语义（进入登记成员 / 释放删自己的成员）。
struct ConcurrencyCounter {
    count: std::sync::atomic::AtomicU32,
}

#[async_trait::async_trait]
impl crate::rate_limiter::unauth_limiter::SharedIpCounter for ConcurrencyCounter {
    async fn increment(
        &self,
        _ip: IpAddr,
        _ttl: Duration,
        _token: &crate::rate_limiter::unauth_limiter::IpCounterToken,
    ) -> Result<u32, crate::rate_limiter::unauth_limiter::CounterEnterError> {
        Ok(self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
    }

    async fn renew(
        &self,
        _ip: IpAddr,
        _ttl: Duration,
        _token: &crate::rate_limiter::unauth_limiter::IpCounterToken,
    ) -> Result<bool, ()> {
        Ok(true)
    }

    async fn reregister(
        &self,
        _ip: IpAddr,
        _ttl: Duration,
        _token: &crate::rate_limiter::unauth_limiter::IpCounterToken,
    ) -> Result<u32, ()> {
        Ok(self.count.load(std::sync::atomic::Ordering::SeqCst))
    }

    async fn decrement(
        &self,
        _ip: IpAddr,
        _token: &crate::rate_limiter::unauth_limiter::IpCounterToken,
    ) -> Result<(), ()> {
        let current = self.count.load(std::sync::atomic::Ordering::SeqCst);
        if current > 0 {
            self.count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
}

fn runtime_with_counter(per_ip_limit: u32) -> AdmissionRuntime {
    let cfg = PublicAccessConfig {
        per_ip_limit,
        ..PublicAccessConfig::default()
    };
    let counter: Arc<dyn crate::rate_limiter::unauth_limiter::SharedIpCounter> =
        Arc::new(ConcurrencyCounter {
            count: std::sync::atomic::AtomicU32::new(0),
        });
    AdmissionRuntime::new(AdmissionConfig::from(&cfg), Some(counter))
}

/// 从 Prometheus 文本快照里取一行指标的值（按 `名字{标签...}` 前缀匹配，取行尾数值）。
fn metric_value(text: &str, prefix: &str) -> Option<f64> {
    text.lines()
        .find(|line| line.starts_with(prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
}

/// 把快照里满足条件的行数值求和（多标签序列按行聚合）。
fn metric_sum(text: &str, matches: impl Fn(&str) -> bool) -> f64 {
    text.lines()
        .filter(|line| matches(line))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// 已捕获日志里包含 `needle` 的行数（`tracing_test` 的 `logs_assert` 只给到日志行）。
fn event_count(lines: &[&str], needle: &str) -> usize {
    lines.iter().filter(|line| line.contains(needle)).count()
}

/// 快照解析的进程默认值与独立告警记忆（只覆盖解析分支，不触进程级 gauge）。
fn snapshot_fixture() -> (SnapshotValues, SnapshotWarnings) {
    let config = AdmissionConfig::from(&PublicAccessConfig::default());
    (
        SnapshotValues::from_config(&config),
        SnapshotWarnings::default(),
    )
}

// ------------------------------------------------------------------ 未认证并发上限

#[tokio::test(start_paused = true)]
async fn unauth_limit_rejects_over_local_limit() {
    let rt = runtime();
    let ip: IpAddr = "10.0.0.7".parse().unwrap();
    let mut guards = Vec::new();
    for _ in 0..50 {
        guards.push(rt.admit_unauth(ip).await.expect("under limit"));
    }
    assert!(matches!(
        rt.admit_unauth(ip).await,
        Err(reject) if reject.reason() == RejectReason::UnauthLimit
    ));
    drop(guards);
    // guard 全部归还后同一 IP 恢复放行
    assert!(rt.admit_unauth(ip).await.is_ok());
}

/// 共享 Redis 不可用时未认证并发上限退回本地账本判定（fail-closed，不放通）；
/// 降级后仍按同一上限拒绝：limit=2 时第 3 个必须被拒。
#[tokio::test(start_paused = true)]
async fn unauth_limit_falls_back_to_local_ledger_and_still_enforces_limit() {
    let rt = runtime_with_shared_limit(2);
    assert!(
        rt.redis_call_stats_for_test().is_some(),
        "the fixture must carry a shared redis handle, otherwise the fallback path is never exercised"
    );
    let ip: IpAddr = "10.0.0.7".parse().expect("ip literal");
    let mut guards = Vec::new();
    for _ in 0..2 {
        guards.push(
            rt.admit_unauth(ip)
                .await
                .expect("local ledger still grants"),
        );
    }
    assert!(
        matches!(rt.admit_unauth(ip).await, Err(reject) if reject.reason() == RejectReason::UnauthLimit),
        "local ledger fallback after redis failure must still reject at the limit"
    );
    drop(guards);
    assert!(rt.admit_unauth(ip).await.is_ok());
}

/// 共享 Redis 与本地账本同一上限、同一并发语义：limit=3 时并发 3 放行、第 4 个拒绝。
#[tokio::test(start_paused = true)]
async fn local_and_shared_reject_fourth_concurrent_connection() {
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    let local = runtime_with_limit(3);
    let shared = runtime_with_counter(3);

    let mut local_guards = Vec::new();
    let mut shared_guards = Vec::new();
    for _ in 0..3 {
        local_guards.push(local.admit_unauth(ip).await.expect("local under limit"));
        shared_guards.push(shared.admit_unauth(ip).await.expect("shared under limit"));
    }
    assert!(matches!(
        local.admit_unauth(ip).await,
        Err(reject) if reject.reason() == RejectReason::UnauthLimit
    ));
    assert!(
        matches!(
            shared.admit_unauth(ip).await,
            Err(reject) if reject.reason() == RejectReason::UnauthLimit
        ),
        "the same limit must behave identically with shared redis on and off"
    );
}

/// 未认证并发上限的并发占用必须真并发验证：顺序 `await` 证明不了互斥正确。
///
/// limit=3、8 个任务用 `Barrier` 对齐起跑后各自 `admit_unauth`，持有 guard 直到全部
/// 判定完再统一释放：共享侧 `Ok(count) > limit`、`Err(())` 降级与本地账本三条路径都
/// 必须恰好放行 3 个。`take_local_slot` 一旦被改成「先判后加」两段式，这里会超发。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_connections_admit_exactly_limit_slots() {
    const TASKS: usize = 8;
    const LIMIT: usize = 3;
    let limit = u32::try_from(LIMIT).unwrap_or(u32::MAX);
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");

    let modes: [(&str, Arc<AdmissionRuntime>); 3] = [
        ("local", Arc::new(runtime_with_limit(limit))),
        ("shared_unavailable", runtime_with_shared_limit(limit)),
        ("shared_counter", Arc::new(runtime_with_counter(limit))),
    ];

    for (mode, rt) in modes {
        let start = Arc::new(tokio::sync::Barrier::new(TASKS));
        let release = Arc::new(tokio::sync::Barrier::new(TASKS + 1));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut tasks = Vec::with_capacity(TASKS);
        for _ in 0..TASKS {
            let rt = Arc::clone(&rt);
            let start = Arc::clone(&start);
            let release = Arc::clone(&release);
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                let guard = rt.admit_unauth(ip).await.ok();
                let admitted = guard.is_some();
                // 持有 guard 直到全部任务都判定完，并发占用才会在判定期间累计生效。
                tx.send(admitted).expect("verdict channel");
                release.wait().await;
                drop(guard);
            }));
        }
        drop(tx);

        let mut allowed = 0;
        for _ in 0..TASKS {
            if rx.recv().await.expect("verdict") {
                allowed += 1;
            }
        }
        release.wait().await;
        for task in tasks {
            task.await.expect("join");
        }
        assert_eq!(
            allowed, LIMIT,
            "{mode}: exactly LIMIT concurrent starts must be admitted"
        );
    }
}

/// 共享侧超限（其他副本已占满）时本地空闲也要拒绝，并撤销本次共享自增。
#[tokio::test(start_paused = true)]
async fn shared_counter_over_limit_is_rejected_and_rolled_back() {
    let cfg = PublicAccessConfig {
        per_ip_limit: 3,
        ..PublicAccessConfig::default()
    };
    let counter = Arc::new(ConcurrencyCounter {
        count: std::sync::atomic::AtomicU32::new(3),
    });
    let dynamic: Arc<dyn crate::rate_limiter::unauth_limiter::SharedIpCounter> = counter.clone();
    let rt = AdmissionRuntime::new(AdmissionConfig::from(&cfg), Some(dynamic));
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");

    assert!(matches!(
        rt.admit_unauth(ip).await,
        Err(reject) if reject.reason() == RejectReason::UnauthLimit
    ));
    assert_eq!(
        counter.count.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "an over-limit rejection must undo its shared increment instead of ratcheting the counter"
    );
}

/// 串行建连（每次释放后再建）不计入并发占用：limit=3 时 10 次全部放行。
#[tokio::test(start_paused = true)]
async fn serial_connections_are_allowed_on_both_modes() {
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    let local = runtime_with_limit(3);
    let shared = runtime_with_counter(3);

    for attempt in 0..10 {
        let local_guard = local
            .admit_unauth(ip)
            .await
            .unwrap_or_else(|_| panic!("local serial connection #{attempt} must pass"));
        drop(local_guard);
        let shared_guard = shared
            .admit_unauth(ip)
            .await
            .unwrap_or_else(|_| panic!("shared serial connection #{attempt} must pass"));
        drop(shared_guard);
        // 共享侧的 DECR 是 fire-and-forget：让后台任务跑完再建下一连。
        tokio::task::yield_now().await;
    }
}

/// 拒绝计数/一次未认证并发上限拒绝只记一次（运行时是唯一记账点）。
#[tokio::test(start_paused = true)]
async fn unauth_rejection_is_counted_once() {
    let rt = runtime_with_limit(1);
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    let held = rt.admit_unauth(ip).await.expect("first acquire");
    assert_eq!(rt.rejections_recorded_for_test(), 0);
    assert!(matches!(
        rt.admit_unauth(ip).await,
        Err(reject) if reject.reason() == RejectReason::UnauthLimit
    ));
    assert_eq!(
        rt.rejections_recorded_for_test(),
        1,
        "a rejection must be counted only once"
    );
    drop(held);
}

/// 未认证并发上限的拒绝必须带判定时的真实并发水位与阈值（`active`/`limit`），不能用常量占位。
#[tokio::test(start_paused = true)]
async fn unauth_rejection_carries_the_real_concurrency_watermark() {
    let rt = runtime_with_limit(3);
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    let mut guards = Vec::new();
    for _ in 0..3 {
        guards.push(rt.admit_unauth(ip).await.expect("under limit"));
    }
    let reject = rt
        .admit_unauth(ip)
        .await
        .err()
        .expect("the fourth concurrent connection must be rejected");
    assert_eq!(
        reject.active(),
        3,
        "the rejection must carry the real concurrency level, not a constant"
    );
    assert_eq!(reject.limit(), 3, "the rejection must carry the process limit");
    drop(guards);
}

/// 一次准入只落一个最终结果。
///
/// 本用例断言三层准入限制自己都不记 `granted`：未认证并发上限放行不是结果（连接还要过握手预算与认证失败预算），
/// 未认证并发上限拒绝与认证失败预算命中都只落 `rejected`。`granted` 的生产记账点是
/// `proxy::handle_client` 认证成功之后（`record_admission_granted`），需要一条可成功的
/// 认证后端才能从入口驱动：入口侧覆盖由 `proxy/src/proxy/tests/admission_gates_test.rs`
/// 负责拒绝分支，成功分支暂不覆盖。
#[tokio::test(start_paused = true)]
async fn admission_requests_count_one_final_result_per_connection() {
    const GRANTED: &str = "admission_requests_total{result=\"granted\"}";

    let rt = runtime_with_limit(1);
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    let granted_before = metric_value(&crate::metrics::snapshot_text(), GRANTED).unwrap_or(0.0);

    // 未认证并发上限放行：还没有最终结果。
    let guard = rt.admit_unauth(ip).await.expect("first acquire");
    assert_eq!(
        metric_value(&crate::metrics::snapshot_text(), GRANTED).unwrap_or(0.0) - granted_before,
        0.0,
        "passing gate 1 alone must not count as a granted admission"
    );

    // 被未认证并发上限拒绝的下一个连接同样不记 granted。
    assert!(rt.admit_unauth(ip).await.is_err());
    assert_eq!(
        metric_value(&crate::metrics::snapshot_text(), GRANTED).unwrap_or(0.0) - granted_before,
        0.0,
        "a rejected connection must not add to granted"
    );

    // 认证失败预算命中同样不记 granted：拒绝路径只落 rejected。
    let ctx = crate::context::RequestContext::test();
    for _ in 0..10 {
        rt.record_auth_failure("10.0.0.7", "-", "app_rw");
    }
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "-", "app_rw")
            .is_err(),
        "the per-ip budget must be reached before this assertion"
    );
    assert_eq!(
        metric_value(&crate::metrics::snapshot_text(), GRANTED).unwrap_or(0.0) - granted_before,
        0.0,
        "a gate 3 rejection must not add to granted"
    );

    drop(guard);
}

/// 拒绝计数的库级 `db_id`：库确定后的拒绝带库实例标识（未认证并发上限尚无库实例时仍落 `-`）。
#[test]
fn rejection_carries_the_real_db_id_once_the_database_is_known() {
    let rt = runtime();
    let ctx = crate::context::RequestContext::test();
    for _ in 0..10 {
        rt.record_auth_failure("10.0.0.7", "db-real-id", "app_rw");
    }
    let hit = rt
        .check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "db-real-id", "app_rw")
        .expect_err("the per-ip budget is reached");
    assert_eq!(
        hit.dimension(),
        crate::auth::failure_guard::AuthFailDimension::Ip
    );

    let text = crate::metrics::snapshot_text();
    assert!(
        text.lines().any(|line| line.starts_with("admission_rejected_total{")
            && line.contains("db_id=\"db-real-id\"")
            && line.contains("reason=\"auth_failed\"")),
        "a gate 3 rejection must carry the resolved database scope in the rejection metric: {text}"
    );
}

/// 未认证并发上限的 Redis 调用点落 calls/failures 计数（失败按 `timeout` / `redis_error` 分类），
/// 1s 观测据此把失败比写进 Redis 失败比——断言落到的**取值**，不是「序列名出现」。
#[tokio::test(start_paused = true)]
async fn redis_call_stats_are_recorded_for_unauth_limit() {
    // Redis 失败比是进程级单例：与同二进制内其它读写它的用例串行化，断言才只可能由本用例满足。
    let _redis_failure_ratio = crate::metrics::redis_failure_ratio_test_lock().await;

    let rt = runtime_with_shared();
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");
    let guard = rt
        .admit_unauth(ip)
        .await
        .expect("fall back to local ledger");
    drop(guard);

    let stats = rt
        .redis_call_stats_for_test()
        .expect("shared redis handle must expose stats");
    assert!(
        stats.calls >= 1,
        "redis call count must increase: {stats:?}"
    );
    assert_eq!(
        stats.timeouts + stats.errors,
        stats.calls,
        "every failed call must be classified as timeout or redis_error: {stats:?}"
    );

    // Redis 失败比落值：失败比 = 失败数 ÷ 调用数（离线端点全部失败，即 100）。
    rt.update_redis_failure_ratio();
    let text = crate::metrics::snapshot_text();
    let (reason, expected) = if stats.timeouts > 0 {
        (
            "admission_redis_failure_ratio{reason=\"timeout\"}",
            stats.failure_percent(true),
        )
    } else {
        (
            "admission_redis_failure_ratio{reason=\"redis_error\"}",
            stats.failure_percent(false),
        )
    };
    let expected = expected.expect("a failure ratio requires at least one call") as f64;
    let actual = metric_value(&text, reason)
        .unwrap_or_else(|| panic!("the redis failure ratio needs a sample for {reason}: {text}"));
    assert_eq!(
        actual, expected,
        "the redis failure ratio must be the failure ratio (100 in this case): {text}"
    );
}

/// 拒绝计数/握手预算拒绝只落一次，且必须由生产编排的拒绝路径触发。
///
/// 拒绝由 `pglb::admit_and_handshake` 打出——它是 `pglb::handle_connection` 与
/// `console_redirect_proxy::handle_client` 调用的同一份「未认证并发上限 → 握手 → 握手预算记账」编排：
/// 静默客户端让 Startup 阶段预算耗尽，编排内部按 `is_exhausted()` 决定是否记账。删掉编排里
/// 那次 `record_handshake_rejection`，或把超时结算成 `StageFailed`，下面两条计数断言都会失败。
#[tokio::test(start_paused = true)]
async fn handshake_budget_rejection_is_counted_once() {
    use crate::pglb::handshake::HandshakeError;
    use crate::pglb::{ClientRequestError, admit_and_handshake};

    let rt = Arc::new(AdmissionRuntime::new(
        AdmissionConfig::from(&PublicAccessConfig {
            handshake_startup_timeout: Duration::from_millis(50),
            ..PublicAccessConfig::default()
        }),
        None,
    ));
    let ctx = crate::context::RequestContext::test();

    // 客户端保持连接但不发任何字节：Startup 阶段预算耗尽（不是断连）。
    let (_client, server) = tokio::io::duplex(64);
    let err = match admit_and_handshake(
        &rt,
        crate::admission::AdmissionEntry::Tcp,
        &ctx,
        server,
        None,
        false,
        Duration::from_secs(10),
    )
    .await
    {
        Ok(_) => panic!("idle client must exhaust the startup budget"),
        Err(err) => err,
    };
    let budget_err = match err {
        ClientRequestError::Handshake(HandshakeError::Budget(budget_err)) => budget_err,
        other => panic!("a startup timeout must surface a gate 2 budget error: {other:?}"),
    };
    assert!(
        budget_err.is_exhausted(),
        "a stage timeout is budget exhaustion, so the caller records it: {budget_err:?}"
    );
    assert_eq!(
        rt.handshake_budget_rejections_for_test(),
        1,
        "the production orchestration must count a gate 2 rejection exactly once"
    );
    assert_eq!(
        rt.rejections_recorded_for_test(),
        1,
        "one budget rejection must record exactly one rejection"
    );

    // 阶段内断连（`StageFailed`）不是预算耗尽：同一编排必须一次都不记。
    let (client, server) = tokio::io::duplex(64);
    drop(client);
    let err = match admit_and_handshake(
        &rt,
        crate::admission::AdmissionEntry::Tcp,
        &ctx,
        server,
        None,
        false,
        Duration::from_secs(10),
    )
    .await
    {
        Ok(_) => panic!("an in-stage disconnect must fail the handshake"),
        Err(err) => err,
    };
    let ClientRequestError::Handshake(HandshakeError::Budget(stage_failed)) = err else {
        panic!("an in-stage disconnect must surface as a gate 2 stage failure: {err:?}");
    };
    assert!(
        !stage_failed.is_exhausted(),
        "an in-stage disconnect is not budget exhaustion: {stage_failed:?}"
    );
    assert_eq!(
        rt.handshake_budget_rejections_for_test(),
        1,
        "an in-stage disconnect must not count as a gate 2 rejection: {stage_failed:?}"
    );
    assert_eq!(
        rt.rejections_recorded_for_test(),
        1,
        "an in-stage disconnect must not be counted as a rejection: {stage_failed:?}"
    );
}

// ------------------------------------------------------------------ 认证失败预算

/// 认证失败预算：同一 IP 失败 10 次后命中预算，退避有界。
#[test]
fn auth_budget_hits_after_ten_failures_with_bounded_backoff() {
    let rt = runtime();
    let ctx = crate::context::RequestContext::test();
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "-", "app_rw")
            .is_ok()
    );
    for _ in 0..10 {
        rt.record_auth_failure("10.0.0.7", "-", "app_rw");
    }
    let hit = rt
        .check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "-", "app_rw")
        .expect_err("per-ip budget reached");
    assert_eq!(
        hit.dimension(),
        crate::auth::failure_guard::AuthFailDimension::Ip
    );
    assert_eq!(hit.active(), 10);
    assert_eq!(hit.limit(), 10);
    // 退避 = min(100ms × 2^(10−3), 5000ms) × 抖动 [0.5, 1.5]，再硬封顶 5000ms → [2500, 5000]
    assert!(
        hit.backoff() >= Duration::from_millis(2500)
            && hit.backoff() <= Duration::from_millis(5000),
        "backoff out of range: {:?}",
        hit.backoff()
    );
}

/// 认证退避次数（认证退避次数）与认证节流次数（失败预算节流次数）分工：只有真的注入退避才累加认证退避次数。
///
/// 用角色维度：进程 `backoff_threshold` 默认 3，策略段把「每库每角色」阈值压到 1，
/// 第 2 次尝试即命中但失败次数（1）低于退避阈值 → 退避为 0，这次命中只算节流；
/// 累计到 3 次失败后才真的注入退避。拒绝计数两次都要记（与认证退避次数的取值无关）。
#[test]
fn backoff_metric_counts_only_real_backoff_not_every_throttle() {
    const BACKOFF_ROLE: &str = "proxy_auth_backoff_total{dimension=\"role\"}";
    const THROTTLE_ROLE: &str = "auth_guard_throttle_total{dimension=\"role\"}";

    let rt = runtime();
    let ctx = crate::context::RequestContext::test();
    let policy = AuthGuardPolicy {
        per_ip_failures_per_min: 10,
        per_db_user_failures_per_min: 1,
        per_db_failures_per_min: 500,
        backoff_base_ms: 100,
        backoff_max_ms: 2000,
        backoff_threshold: 3,
        fail_delay_base_ms: 100,
    };
    let text = crate::metrics::snapshot_text();
    let backoff_before = metric_value(&text, BACKOFF_ROLE).unwrap_or(0.0);
    let throttle_before = metric_value(&text, THROTTLE_ROLE).unwrap_or(0.0);

    // 第 1 次失败后命中角色维度阈值，但失败次数 1 < backoff_threshold 3 → 零退避。
    rt.record_auth_failure("10.0.0.7", "db-tenant-1", "app_rw");
    let hit = rt
        .check_auth_budget_with_policy(
            &ctx,
            Some(&policy),
            "10.0.0.7",
            "db-tenant-1",
            "app_rw",
        )
        .expect_err("role dimension threshold reached");
    assert_eq!(
        hit.dimension(),
        crate::auth::failure_guard::AuthFailDimension::Role
    );
    assert!(
        hit.backoff().is_zero(),
        "no backoff below the backoff threshold: {:?}",
        hit.backoff()
    );
    let text = crate::metrics::snapshot_text();
    assert_eq!(
        metric_value(&text, BACKOFF_ROLE).unwrap_or(0.0) - backoff_before,
        0.0,
        "a zero-backoff hit must not add to the backoff count"
    );
    assert!(
        metric_value(&text, THROTTLE_ROLE).unwrap_or(0.0) > throttle_before,
        "a hit must add to the throttle count"
    );

    // 再失败两次（累计 3 次）：同一维度命中且退避非零，认证退避次数才 +1。
    for _ in 0..2 {
        rt.record_auth_failure("10.0.0.7", "db-tenant-1", "app_rw");
    }
    let hit = rt
        .check_auth_budget_with_policy(
            &ctx,
            Some(&policy),
            "10.0.0.7",
            "db-tenant-1",
            "app_rw",
        )
        .expect_err("role dimension threshold reached");
    assert!(
        !hit.backoff().is_zero(),
        "backoff must kick in at the backoff threshold"
    );
    let text = crate::metrics::snapshot_text();
    assert_eq!(
        metric_value(&text, BACKOFF_ROLE).unwrap_or(0.0) - backoff_before,
        1.0,
        "the backoff count increments only when backoff is really applied"
    );
    assert_eq!(
        rt.rejections_recorded_for_test(),
        2,
        "the backoff count change must not affect the rejection count: each hit records one rejection"
    );
}

/// 策略段的单 IP 阈值（2 次/分钟）比进程配置（10 次/分钟）更严时：
/// 第 3 次尝试被拒，退避取策略段给出的起止值。
#[test]
fn policy_budget_tighter_than_process_rejects_third_attempt() {
    let cfg = PublicAccessConfig {
        // 进程阈值放宽，确保拒绝来自策略段；退避阈值由策略段携带（此处 2）。
        auth_per_ip_failures_per_min: 10,
        auth_backoff_threshold: 2,
        ..PublicAccessConfig::default()
    };
    let rt = AdmissionRuntime::new(AdmissionConfig::from(&cfg), None);
    let ctx = crate::context::RequestContext::test();
    let policy = AuthGuardPolicy {
        per_ip_failures_per_min: 2,
        per_db_user_failures_per_min: 50,
        per_db_failures_per_min: 500,
        backoff_base_ms: 50,
        backoff_max_ms: 500,
        backoff_threshold: 2,
        fail_delay_base_ms: 100,
    };

    rt.record_auth_failure("10.0.0.7", "db-tenant-1", "app_rw");
    assert!(
        rt.check_auth_budget_with_policy(
            &ctx,
            Some(&policy),
            "10.0.0.7",
            "db-tenant-1",
            "app_rw"
        )
        .is_ok(),
        "the first failure stays under the policy threshold"
    );

    rt.record_auth_failure("10.0.0.7", "db-tenant-1", "app_rw");
    // 同一水位在进程预算下仍然放行：拒绝只能来自策略段。
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "db-tenant-1", "app_rw")
            .is_ok()
    );
    let hit = rt
        .check_auth_budget_with_policy(
            &ctx,
            Some(&policy),
            "10.0.0.7",
            "db-tenant-1",
            "app_rw",
        )
        .expect_err("the third attempt must be rejected by the policy segment");
    assert_eq!(
        hit.dimension(),
        crate::auth::failure_guard::AuthFailDimension::Ip
    );
    // 退避 = min(50ms × 2^(2−2), 500ms) × 抖动系数 [0.5, 1.5]。
    assert!(
        hit.backoff() >= Duration::from_millis(25) && hit.backoff() <= Duration::from_millis(75),
        "backoff must use the policy segment base and cap: {:?}",
        hit.backoff()
    );
}

/// 缺策略段时退回进程配置：进程默认单 IP 10 次/分钟，2 次失败不构成拒绝。
#[test]
fn missing_policy_falls_back_to_process_budget() {
    let rt = runtime();
    let ctx = crate::context::RequestContext::test();
    for _ in 0..2 {
        rt.record_auth_failure("10.0.0.7", "-", "app_rw");
    }
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "-", "app_rw")
            .is_ok(),
        "a missing segment falls back to the process default (10 per minute)"
    );

    for _ in 2..10 {
        rt.record_auth_failure("10.0.0.7", "-", "app_rw");
    }
    let hit = rt
        .check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "-", "app_rw")
        .expect_err("process threshold reached");
    assert_eq!(
        hit.dimension(),
        crate::auth::failure_guard::AuthFailDimension::Ip
    );
}

// ------------------------------------------------------------------ 装配与契约数

#[test]
fn handshake_budget_locks_contract_numbers() {
    let rt = runtime();
    let b = rt.handshake_budget();
    assert_eq!(b.tls_timeout, Duration::from_secs(10));
    assert_eq!(b.startup_timeout, Duration::from_secs(5));
    assert_eq!(b.auth_timeout, Duration::from_secs(10));
    assert_eq!(b.max_startup_bytes, 10 * 1024);
    assert_eq!(b.max_auth_bytes, 10 * 1024);
    assert_eq!(rt.config().unauth.per_ip_limit, 50);
    assert_eq!(rt.unauth_limit(), 50);
    assert_eq!(rt.config().handshake.max_startup_bytes, 10 * 1024);
}

/// Redis 失败比落值口径：失败数 ÷ 调用数四舍五入；无调用时不下结论。
#[test]
fn redis_failure_percent_rounds_failed_call_ratio() {
    use crate::admission::shared_redis::RedisCallStats;

    let empty = RedisCallStats::default();
    assert_eq!(empty.failure_percent(true), None);
    assert_eq!(empty.failure_percent(false), None);
    let stats = RedisCallStats {
        calls: 4,
        timeouts: 1,
        errors: 1,
    };
    assert_eq!(stats.failure_percent(true), Some(25));
    assert_eq!(stats.failure_percent(false), Some(25));
    let stats = RedisCallStats {
        calls: 3,
        timeouts: 2,
        errors: 0,
    };
    assert_eq!(stats.failure_percent(true), Some(67));
    assert_eq!(stats.failure_percent(false), Some(0));
}

// ------------------------------------------------------------------ 后台任务

/// 1s 观测循环必须产生可观测副作用：真的回读共享水位、落 Redis 失败比，并且不静默退出。
///
/// 两条判据都不依赖「进程级 Gauge 恰好等于 100」这种其它用例也能满足的绝对值：
/// - 回读：断言 `SharedRedis` 的 calls 真的增加；
/// - 先把两个 reason 置成不可能出现的哨兵（-1），再让 1s 循环自己落值，轮询到与
///   本次 `RedisCallStats::failure_percent` 相等的取值才算通过（用例不补写 Redis 失败比）。
#[tokio::test(start_paused = true)]
async fn background_observation_loop_runs() {
    use crate::metrics::RedisFailureReason;

    /// 失败比是 0—100 的百分比，-1 只可能来自本用例自己写入的哨兵。
    const SENTINEL: i64 = -1;
    const TIMEOUT: &str = "admission_redis_failure_ratio{reason=\"timeout\"}";
    const REDIS_ERROR: &str = "admission_redis_failure_ratio{reason=\"redis_error\"}";

    // Redis 失败比是进程级单例：与同二进制内其它读写它的用例串行化。
    let _redis_failure_ratio = crate::metrics::redis_failure_ratio_test_lock().await;
    // 1s 循环每 tick 同时刷新停机开关（写进程级 gauge）：与读写该 gauge 的用例串行化，否则本循环
    // 可能在别的用例断言 gauge 的瞬间把它写成 0。
    let _kill_switch = crate::admission::kill_switch::test_lock().await;

    let rt = runtime_with_shared();
    let ctx = crate::context::RequestContext::test();
    // 先制造可观测状态：认证失败预算判定把 (ip, 库, 角色) 登记进 1s 回读集合。
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "-", "app_rw")
            .is_ok()
    );
    let calls_before = rt
        .redis_call_stats_for_test()
        .expect("shared redis stats")
        .calls;

    // 轮询前先把两个 reason 置成哨兵：取值只可能由 1s 循环的落值改掉。
    crate::metrics::set_redis_failure_ratio(RedisFailureReason::Timeout, SENTINEL);
    crate::metrics::set_redis_failure_ratio(RedisFailureReason::RedisError, SENTINEL);

    let handles = rt.start_background();
    assert_eq!(handles.len(), 1, "one task for the 1s observation loop");

    // 循环每个 tick 都会重新读统计再落值，因此每次轮询重新取统计算期望值，
    // 不拿进入循环前的陈旧快照断言。
    let mut last_text = String::new();
    let mut matched = false;
    for _ in 0..64 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let stats = rt.redis_call_stats_for_test().expect("shared redis stats");
        // 循环还没产生调用时没有失败比可言，继续推进等它先读一次。
        let Some(expected_timeout) = stats.failure_percent(true) else {
            continue;
        };
        let Some(expected_redis_error) = stats.failure_percent(false) else {
            continue;
        };
        let expected_timeout = expected_timeout as f64;
        let expected_redis_error = expected_redis_error as f64;
        last_text = crate::metrics::snapshot_text();
        // 缺失样本按 NaN 记：NaN 与任何期望值都不相等，本次轮询自然跳过。
        let actual_timeout = metric_value(&last_text, TIMEOUT).unwrap_or(f64::NAN);
        let actual_redis_error = metric_value(&last_text, REDIS_ERROR).unwrap_or(f64::NAN);
        if actual_timeout == expected_timeout && actual_redis_error == expected_redis_error {
            matched = true;
            break;
        }
    }

    // 循环必须还活着（没有静默 panic 退出）——在 abort 之前断言。
    assert!(
        !handles[0].is_finished(),
        "the 1s observation loop must not exit silently (panic)"
    );
    assert!(
        matched,
        "the 1s loop must write this runtime's failure ratios into the redis failure ratio within the poll \
         budget; last text: {last_text}"
    );

    // 期望值取匹配时刻的统计：循环已停在下一个 tick 的等待上，不会再产生新的 Redis 调用。
    let stats = rt.redis_call_stats_for_test().expect("shared redis stats");
    let expected_timeout = stats
        .failure_percent(true)
        .expect("a matched sample means the loop recorded redis calls") as f64;
    let expected_redis_error = stats
        .failure_percent(false)
        .expect("a matched sample means the loop recorded redis calls") as f64;
    let actual_timeout = metric_value(&last_text, TIMEOUT).unwrap_or(f64::NAN);
    let actual_redis_error = metric_value(&last_text, REDIS_ERROR).unwrap_or(f64::NAN);

    // Redis 失败比的取值由循环自己写入：等于本 runtime 的失败比，且已不是哨兵。
    assert_ne!(
        actual_timeout, SENTINEL as f64,
        "the 1s loop must overwrite the timeout sentinel: {last_text}"
    );
    assert_ne!(
        actual_redis_error, SENTINEL as f64,
        "the 1s loop must overwrite the redis_error sentinel: {last_text}"
    );
    assert_eq!(
        actual_timeout, expected_timeout,
        "the 1s loop must write this runtime's timeout ratio into the redis failure ratio: {last_text}"
    );
    assert_eq!(
        actual_redis_error, expected_redis_error,
        "the 1s loop must write this runtime's redis_error ratio into the redis failure ratio: {last_text}"
    );
    assert!(
        expected_timeout + expected_redis_error > 0.0,
        "the fixture endpoint is unreachable, so at least one reason must be non-zero"
    );
    assert!(
        stats.calls > calls_before,
        "the 1s loop must really re-read the shared failure count: {stats:?}"
    );

    for handle in handles {
        handle.abort();
    }
}

/// 生效策略按请求保存：端点 A 判定后再做一次端点 B 的判定，A 的失败分支仍用 A 的参数。
///
/// 旧实现把本次生效配置写进进程级单值，B（无策略段）的判定会把它刷回进程默认值，A 的
/// 失败响应于是只注入进程默认延迟。这里断言 A 的上下文保留 A 的退避阈值与基础延迟。
#[test]
fn effective_policy_is_scoped_to_the_request() {
    use crate::auth::failure_guard::failure_delay_from_guard;
    use crate::context::RequestContext;

    let rt = runtime();
    let ctx_a = RequestContext::test();
    let ctx_b = RequestContext::test();
    // A：收紧退避（基础延迟 800ms、阈值 1）；B 不下发策略段（退回进程默认 100ms/阈值 3）。
    let policy_a = AuthGuardPolicy {
        per_ip_failures_per_min: 10,
        per_db_user_failures_per_min: 10,
        per_db_failures_per_min: 100,
        backoff_base_ms: 900,
        backoff_max_ms: 900,
        backoff_threshold: 1,
        fail_delay_base_ms: 800,
    };

    assert!(
        rt.check_auth_budget_with_policy(
            &ctx_a,
            Some(&policy_a),
            "10.0.0.7",
            "db-tenant-a",
            "app_rw",
        )
        .is_ok()
    );
    assert!(
        rt.check_auth_budget_with_policy(&ctx_b, None, "10.0.0.8", "db-tenant-b", "app_rw")
            .is_ok()
    );

    // 进程配置没有被任何一次判定改写。
    assert_eq!(rt.auth_guard_config(), rt.config().auth_guard);
    // A 的失败分支用 A 的参数：失败 1 次即达 A 的退避阈值，退避 900ms（抖动后 ≥450ms）
    // 与 A 的基础延迟 800ms 取大 → 必然 ≥800ms。
    let guard_a = ctx_a
        .auth_guard_config()
        .expect("policy segment of request A must be kept on its own context");
    assert_eq!(guard_a.fail_delay_base_ms, 800);
    assert_eq!(guard_a.backoff_threshold, 1);
    assert!(
        failure_delay_from_guard(&guard_a, 1) >= Duration::from_millis(800),
        "request A must keep the tightened backoff parameters it was judged with"
    );
    // B 用的是进程默认参数（基础延迟 100ms、阈值 3）：失败 1 次时只剩基础延迟。
    let guard_b = ctx_b.auth_guard_config().expect("process budget snapshot");
    assert_eq!(guard_b, rt.config().auth_guard);
    assert_eq!(
        failure_delay_from_guard(&guard_b, 1),
        Duration::from_millis(100)
    );
}

/// 停机开关读取端口的内存替身：记录每次收到的键，并按当前设定返回结果。
///
/// 读发生在生产的 1s 循环里、写在用例里，因此状态用 `Mutex` 共享而不是 `&mut self`。
struct FakeStopReader {
    keys: std::sync::Mutex<Vec<String>>,
    response: std::sync::Mutex<Result<Option<String>, ()>>,
}

impl FakeStopReader {
    fn new(response: Result<Option<String>, ()>) -> Self {
        Self {
            keys: std::sync::Mutex::new(Vec::new()),
            response: std::sync::Mutex::new(response),
        }
    }

    /// 切换之后的读取结果：`Ok(Some("1"))` 放通、`Ok(None)` 收回、`Err(())` 读失败。
    fn set(&self, response: Result<Option<String>, ()>) {
        *self.response.lock().expect("fake stop reader state") = response;
    }

    /// 到目前为止收到的键（按轮询顺序）。
    fn recorded_keys(&self) -> Vec<String> {
        let keys = self.keys.lock().expect("fake stop reader key log");
        keys.clone()
    }
}

#[async_trait::async_trait]
impl StopKeyReader for FakeStopReader {
    async fn get_stop(&self, key: &str) -> Result<StopKeyState, ()> {
        self.keys
            .lock()
            .expect("fake stop reader key log")
            .push(key.to_owned());
        let response = self.response.lock().expect("fake stop reader state");
        response.clone().map(|value| StopKeyState {
            ttl_seconds: if value.is_some() { 1800 } else { -2 },
            value,
        })
    }
}

/// 在生产 1s 轮询上做有界推进：每次推进一个周期并让出执行权，直到 `done` 成立。
///
/// 返回是否在预算内成立，断言与失败信息留给调用方。
async fn advance_ticks_until(mut done: impl FnMut() -> bool) -> bool {
    for _ in 0..32 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        if done() {
            return true;
        }
    }
    false
}

/// `KillSwitch` 的语义单测：开关置位时未认证并发上限与认证失败预算放通，撤销后立刻回到正常判定。
///
/// 这里直接置位进程内开关句柄，只覆盖「开关状态 → 闸门判定」的语义；开关如何由共享 Redis
/// 的生产轮询生效，由 `kill_switch_is_refreshed_by_the_production_polling_loop` 与
/// `kill_switch_read_failure_resumes_the_gates` 走生产的 1s 循环覆盖。
///
/// 握手预算不在开关覆盖范围内，由 `handshake_budget` 的用例单独覆盖。
#[tokio::test]
async fn kill_switch_bypasses_unauth_limit_and_auth_fail_budget() {
    let _switch_guard = crate::admission::kill_switch::test_lock().await;
    let rt = runtime_with_limit(1);
    let ip: IpAddr = "10.0.0.7".parse().expect("ip");

    // 未认证并发上限：占满唯一槽位后第 2 条连接被拒。
    let held = rt.admit_unauth(ip).await.expect("first slot is free");
    assert!(rt.admit_unauth(ip).await.is_err(), "gate 1 must reject at the limit");

    // 认证失败预算：把单 IP 水位打到进程预算（默认 10）。
    let ctx = crate::context::RequestContext::test();
    for _ in 0..10 {
        rt.record_auth_failure("10.0.0.7", "db-42", "app_rw");
    }
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "db-42", "app_rw")
            .is_err()
    );

    // 置位开关：两道闸门都放通，且放通期不记账（水位不再增长）。
    rt.kill_switch().apply(Some("1"));
    assert!(rt.gates_bypassed());
    assert!(rt.admit_unauth(ip).await.is_ok(), "gate 1 is bypassed while stopped");
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "db-42", "app_rw")
            .is_ok(),
        "gate 3 is bypassed while stopped"
    );
    assert_eq!(rt.record_auth_failure("10.0.0.7", "db-42", "app_rw"), 0);

    // 撤销开关：水位仍在窗口内，判定立即回到拒绝。
    rt.kill_switch().apply(None);
    assert!(!rt.gates_bypassed());
    assert!(
        rt.check_auth_budget_with_policy(&ctx, None, "10.0.0.7", "db-42", "app_rw")
            .is_err(),
        "the budget survives the bypass window and applies again after resuming"
    );
    drop(held);
}

/// 停机开关的生产链路：1s 轮询从共享 Redis 读到 `1` → 闸门放通；读不到 → 恢复判定。
///
/// 这里注入的是读取端口的内存替身，驱动的是 `start_background` 起的同一个循环：删掉
/// `refresh_kill_switch` 的调用、改错键名或让它只认测试句柄，本用例都会失败。
#[tokio::test(start_paused = true)]
async fn kill_switch_is_refreshed_by_the_production_polling_loop() {
    let _switch_guard = crate::admission::kill_switch::test_lock().await;
    let reader = Arc::new(FakeStopReader::new(Ok(Some("1".to_owned()))));
    let stop_reader: Arc<dyn StopKeyReader> = Arc::clone(&reader) as Arc<dyn StopKeyReader>;
    let rt = Arc::new(AdmissionRuntime::with_stop_reader_for_test(
        AdmissionConfig::from(&PublicAccessConfig::default()),
        stop_reader,
    ));

    let handles = rt.start_background();
    assert_eq!(handles.len(), 1, "one task for the 1s observation loop");
    assert!(
        advance_ticks_until(|| rt.gates_bypassed()).await,
        "the production 1s loop must apply the stop key to the gates"
    );

    // 键名是链路的一部分：轮询必须读文档里那个键，写错键名本断言就会失败。
    let keys = reader.recorded_keys();
    assert!(!keys.is_empty(), "the loop must have polled the stop key");
    assert!(
        keys.iter().all(|key| key == ADMISSION_STOP_KEY),
        "every poll must read the documented stop key: {keys:?}"
    );

    // 键被收回：下一个周期恢复判定。
    reader.set(Ok(None));
    assert!(
        advance_ticks_until(|| !rt.gates_bypassed()).await,
        "a missing stop key must resume the gates on the next poll"
    );

    for handle in &handles {
        handle.abort();
    }
}

/// 停机开关读失败必须回到「未放通」：Redis 抖动不得让闸门停在放通状态。
///
/// 先让轮询读到 `1` 打开开关，再把读取端口切成 `Err(())`：下一个周期闸门必须恢复判定。
#[tokio::test(start_paused = true)]
async fn kill_switch_read_failure_resumes_the_gates() {
    let _switch_guard = crate::admission::kill_switch::test_lock().await;
    let reader = Arc::new(FakeStopReader::new(Ok(Some("1".to_owned()))));
    let stop_reader: Arc<dyn StopKeyReader> = Arc::clone(&reader) as Arc<dyn StopKeyReader>;
    let rt = Arc::new(AdmissionRuntime::with_stop_reader_for_test(
        AdmissionConfig::from(&PublicAccessConfig::default()),
        stop_reader,
    ));

    let handles = rt.start_background();
    assert!(
        advance_ticks_until(|| rt.gates_bypassed()).await,
        "the switch must be on before the read failure is injected"
    );

    reader.set(Err(()));
    assert!(
        advance_ticks_until(|| !rt.gates_bypassed()).await,
        "a failed stop-key read must resume the gates instead of keeping the previous bypass"
    );

    for handle in &handles {
        handle.abort();
    }
}

// ------------------------------------------------------------------ console 入口独立维与跨副本水位

/// console 判定必须读跨副本共享计数：本副本没有本地失败时，判定路径先登记观测键，
/// 1s 回读把共享 console 水位合并进来后必须命中。
///
/// 删掉判定路径上的 `register`，本副本从未记过失败的 IP 不在回读集合里，第二次判定仍放行。
/// 命中落在 console 入口独立的 `console_ip` 标签上（节流与退避两个指标），拒绝原因仍为
/// `auth_failed`（不新增 reason）。
#[tokio::test(start_paused = true)]
async fn console_budget_reads_shared_counts_registered_by_the_judgement_path() {
    use std::future::Future;
    use std::pin::Pin;

    use crate::admission::console_counter::ConsoleSharedRead;

    /// 内存版共享计数：所有被回读的 IP 都返回同一个值（真实 Redis 在单测里不可用）。
    struct FixedShared(u32);

    impl ConsoleSharedRead for FixedShared {
        fn read_console_counts<'a>(
            &'a self,
            ips: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Option<Vec<(u32, Option<u64>)>>> + Send + 'a>> {
            Box::pin(async move {
                Some(
                    ips.iter()
                        .map(|_| (self.0, Some(60_000u64)))
                        .collect::<Vec<_>>(),
                )
            })
        }
    }

    let mut rt = AdmissionRuntime::new(AdmissionConfig::from(&PublicAccessConfig::default()), None);
    rt.set_console_shared_reader_for_test(Arc::new(FixedShared(30)));
    let ctx = crate::context::RequestContext::test();
    let ip = "10.0.0.7";

    let text = crate::metrics::snapshot_text();
    let throttle_console_before =
        metric_value(&text, "auth_guard_throttle_total{dimension=\"console_ip\"}").unwrap_or(0.0);
    let backoff_console_before =
        metric_value(&text, "proxy_auth_backoff_total{dimension=\"console_ip\"}").unwrap_or(0.0);

    // 本副本没有任何本地 console 失败；第一次判定只登记观测键。
    assert!(
        rt.check_console_auth_budget_with_policy(&ctx, None, ip, "-", "app_rw")
            .is_ok(),
        "the local replica has no console failure yet"
    );
    rt.refresh_console_from_shared_for_test().await;

    let hit = rt
        .check_console_auth_budget_with_policy(&ctx, None, ip, "-", "app_rw")
        .expect_err("the shared console watermark must reject once it is merged");
    assert_eq!(
        hit.dimension(),
        crate::auth::failure_guard::AuthFailDimension::Ip
    );

    let text = crate::metrics::snapshot_text();
    assert!(
        metric_value(&text, "auth_guard_throttle_total{dimension=\"console_ip\"}").unwrap_or(0.0)
            > throttle_console_before,
        "a console IP-dimension hit must land on dimension=\"console_ip\", not dimension=\"ip\": {text}"
    );
    assert!(
        metric_value(&text, "proxy_auth_backoff_total{dimension=\"console_ip\"}").unwrap_or(0.0)
            > backoff_console_before,
        "the injected backoff must also carry dimension=\"console_ip\": {text}"
    );
    assert!(
        metric_sum(&text, |line| line.starts_with("admission_rejected_total{")
            && line.contains("reason=\"auth_failed\""))
            > 0.0,
        "the console entry rejection must still count under reason=auth_failed: {text}"
    );
    assert!(
        !text.contains("auth_failed_console"),
        "no extra reason value may be introduced for the console entry: {text}"
    );
}

// ------------------------------------------------------------------ 短路开关改名的兼容窗口

/// 只写旧键（`gate1_short_circuit`/`gate2_short_circuit`）：两个开关照常生效，每个旧键各打
/// 一条 deprecated 告警，告警里带旧键名、新键名与生效值。
///
/// 写入方在仓库之外（配置中心/运维脚本），只改读取侧时旧名会静默失效；这条告警是窗口内唯一的
/// 暴露手段，值也照常生效（不能因为是旧名就忽略）。
#[test]
#[tracing_test::traced_test]
fn deprecated_short_circuit_keys_still_apply_and_warn() {
    let (defaults, warnings) = snapshot_fixture();
    let parsed = parse_snapshot(
        r#"{"gate1_short_circuit": true, "gate2_short_circuit": true}"#,
        &defaults,
        &warnings,
    );
    assert!(
        parsed.values.unauth_limit_short_circuit,
        "the deprecated gate1 name must still enable scope 1"
    );
    assert!(
        parsed.values.handshake_budget_short_circuit,
        "the deprecated gate2 name must still enable scope 2"
    );

    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_deprecated_field"),
            2,
            "one warning per deprecated key: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("field=\"gate1_short_circuit\"")
                && line.contains("replacement=\"unauth_limit_short_circuit\"")
                && line.contains("value=true")),
            "the gate1 warning must name the old key, the new key and the effective value: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("field=\"gate2_short_circuit\"")
                && line.contains("replacement=\"handshake_budget_short_circuit\"")
                && line.contains("value=true")),
            "the gate2 warning must name the old key, the new key and the effective value: {lines:?}"
        );
        Ok(())
    });
}

/// 新旧键同现：以新键为准且不告警（旧键此时不生效，谈不上「沿用旧名」）。
#[test]
#[tracing_test::traced_test]
fn renamed_short_circuit_key_wins_over_the_deprecated_one_without_warning() {
    let (defaults, warnings) = snapshot_fixture();
    let parsed = parse_snapshot(
        r#"{"unauth_limit_short_circuit": false, "gate1_short_circuit": true,
            "handshake_budget_short_circuit": true, "gate2_short_circuit": false}"#,
        &defaults,
        &warnings,
    );
    assert!(
        !parsed.values.unauth_limit_short_circuit,
        "the new gate1 name must win over the deprecated one"
    );
    assert!(
        parsed.values.handshake_budget_short_circuit,
        "the old gate2 name must not override the new one"
    );

    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_deprecated_field"),
            0,
            "both keys present is not a deprecation, so nothing may be logged: {lines:?}"
        );
        Ok(())
    });
}

/// 连续解析同一份带旧键的快照只告警一次；新键出现后旧键记忆被清掉，窗口内再回退到旧名时重新告警。
#[test]
#[tracing_test::traced_test]
fn deprecated_field_warning_is_deduplicated_across_refreshes() {
    let (defaults, warnings) = snapshot_fixture();
    let deprecated_snapshot = r#"{"gate1_short_circuit": true}"#;

    for _ in 0..3 {
        let parsed = parse_snapshot(deprecated_snapshot, &defaults, &warnings);
        assert!(parsed.values.unauth_limit_short_circuit);
    }
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_deprecated_field"),
            1,
            "the 1s loop must not repeat the same deprecation warning: {lines:?}"
        );
        Ok(())
    });

    // 写入方改用新键：不再告警，且旧键的记忆被清掉。
    let parsed = parse_snapshot(
        r#"{"unauth_limit_short_circuit": true}"#,
        &defaults,
        &warnings,
    );
    assert!(parsed.values.unauth_limit_short_circuit);

    // 窗口内回退到旧名（同一旧值）：重新告警一次，提醒改名还没落地。
    let parsed = parse_snapshot(deprecated_snapshot, &defaults, &warnings);
    assert!(parsed.values.unauth_limit_short_circuit);
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_deprecated_field"),
            2,
            "a rollback to the old name must warn again after the memory was cleared: {lines:?}"
        );
        Ok(())
    });
}

/// 布尔类型错告警与数值越界告警共用同一组字段（field/value/min/max/fallback）且 fallback 数值化。
///
/// 通过 `parse_snapshot` 驱动真实布尔字段与新键缺省时的旧键路径，断言 value、消息文本与事件条数，
/// 并经 `fallback=0/1` 锁定与数值分支一致的 `u64` 落盘类型（不是 `false`/`true`）。
#[test]
#[tracing_test::traced_test]
fn boolean_type_error_warning_carries_the_unified_field_contract() {
    let (mut defaults, warnings) = snapshot_fixture();
    let parsed = parse_snapshot(
        r#"{"unauth_limit_short_circuit": "not-a-bool"}"#,
        &defaults,
        &warnings,
    );
    assert!(!parsed.values.unauth_limit_short_circuit);
    defaults.unauth_limit_short_circuit = true;
    let parsed = parse_snapshot(r#"{"gate1_short_circuit": 1}"#, &defaults, &warnings);
    assert!(
        parsed.values.unauth_limit_short_circuit,
        "a bad deprecated key must fall back to the process default"
    );
    logs_assert(|lines: &[&str]| {
        assert_eq!(
            event_count(lines, "admission_runtime_snapshot_clamped"),
            2,
            "one warning per bad boolean field: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| {
                line.contains("admission_runtime_snapshot_clamped")
                    && line.contains("field=\"unauth_limit_short_circuit\"")
                    && line.contains("value=\"not-a-bool\"")
                    && line.contains("min=0")
                    && line.contains("max=1")
                    && line.contains("fallback=0")
                    && line.contains("field is not a boolean")
                    && line.contains("falling back to the process default")
            }),
            "the new boolean field warning must carry value/min/max/numeric fallback and message: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| {
                line.contains("admission_runtime_snapshot_clamped")
                    && line.contains("field=\"gate1_short_circuit\"")
                    && line.contains("value=1")
                    && line.contains("min=0")
                    && line.contains("max=1")
                    && line.contains("fallback=1")
                    && line.contains("field is not a boolean")
                    && line.contains("falling back to the process default")
            }),
            "the deprecated boolean key warning must carry value/min/max/numeric fallback and message: {lines:?}"
        );
        Ok(())
    });
}
