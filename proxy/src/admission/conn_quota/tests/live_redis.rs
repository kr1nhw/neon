//! 连接配额的生产 Lua 在真实 Redis 上跑一遍（默认跳过）。
//!
//! 为什么必须有这一层：`scripts.rs` 的单测只能断言脚本文本的子串，`memory_store.rs` 是另写一份
//! 的语义替身——两者都可能与真正下发的 Lua 分叉，而分叉只在服务端执行时才暴露：键布局
//! （`#KEYS - 4` 与第 10 个参数）、`TIME` 口径、`ZADD`/`ZRANGE` 的成员与位次语义、队列非空时
//! 后到者必须入队、桶容量 `max(rate, 1)`、epoch 状态文本的位置。本文件把 `scripts.rs` 的常量
//! 原样交给生产 `SharedRedis::eval`（`EVALSHA` 优先、`NOSCRIPT` 回退 `EVAL`），断言读的是真实
//! RESP 返回，所以替身与 Lua 的口径差、返回位置差在这里才会红。
//!
//! 怎么跑（需要一个可写的 Redis，单机即可；键按用例随机前缀隔离，用完删除）：
//!
//! ```powershell
//! $env:NEON_TEST_REDIS_URL = 'redis://127.0.0.1:6379'
//! cargo test -p proxy --offline live_redis
//! ```
//!
//! `NEON_TEST_REDIS_URL` 未设置时每条用例打印一行跳过并返回：默认跑保持离线，不建连、不 panic。
//!
//! 全局键 `lb:admission:epoch` 与 `lb:proxy:replicas` 不在用例里写：对它们 `INCR`/`ZADD` 会污染
//! 同一实例上的其它进程（epoch 一变动，所有副本立即进入 60s 恢复屏障）。`EPOCH_CHECK_LUA` 与
//! `REPLICAS_LUA` 因此按同一份 `KEYS`/`ARGV` 契约下发到测试前缀键；其余脚本走生产
//! [`RedisQuotaStore`]，键由随机的 `db_id` 决定，天然隔离。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use redis::Value;

use super::super::redis_store::RedisQuotaStore;
use super::super::store::{
    now_epoch_ms, AcquireOutcome, AcquireRequest, EpochOutcome, PollOutcome, QuotaReject,
    QuotaStore, WakeOutcome,
};
use super::super::{keys, scripts};
use crate::admission::shared_redis::SharedRedis;
use crate::redis::connection_with_credentials_provider::ConnectionWithCredentialsProvider;
use crate::redis::kv_ops::RedisKVClient;

/// 门控变量：测试 Redis 的 `redis://` URL。
const REDIS_URL_ENV: &str = "NEON_TEST_REDIS_URL";

/// 生产的 `redis.command_timeout` 是 200ms；用例放宽到 2s，避免构建机抖动被记成超时。
const TEST_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

/// 本文件所有用例共用的副本 id。
const POD: &str = "pod-live";

/// 用例期间的排队超时：足够长，保证队列成员不会在用例中途被按龄回收。
const QUEUE_TIMEOUT_MS: u64 = 60_000;

/// 进程内序号：并发用例（`cargo test` 默认多线程）各自拿到不同的键前缀。
static CASE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 一条真实 Redis 会话：生产 [`RedisQuotaStore`] + 本用例专用的库名。
struct LiveRedis {
    shared: Arc<SharedRedis>,
    store: Arc<RedisQuotaStore>,
    db_id: String,
}

impl LiveRedis {
    /// 打开会话。门控变量未设置时打印一行跳过并返回 `None`（调用方直接 `return`）。
    async fn open(case_name: &str) -> Option<Self> {
        let url = match std::env::var(REDIS_URL_ENV) {
            Ok(url) if !url.trim().is_empty() => url,
            _ => {
                println!(
                    "skipped {case_name}: {REDIS_URL_ENV} is not set (redis:// URL of a writable \
                     redis instance)"
                );
                return None;
            }
        };

        let provider = ConnectionWithCredentialsProvider::new_with_static_credentials(url, false);
        let shared = SharedRedis::new(RedisKVClient::new(provider), TEST_COMMAND_TIMEOUT);
        shared
            .connect()
            .await
            .unwrap_or_else(|error| panic!("failed to connect to {REDIS_URL_ENV}: {error}"));
        let store = RedisQuotaStore::new(Arc::clone(&shared));
        Some(Self {
            shared,
            store,
            db_id: format!("t:{}", unique_suffix()),
        })
    }

    /// 删掉本用例写过的键。逐个 `DEL`：Cluster 下多键命令要求同 slot，逐键删则不挑拓扑。
    async fn cleanup(&self, keys_to_delete: &[String]) {
        for key in keys_to_delete {
            let mut cmd = redis::cmd("DEL");
            cmd.arg(key.as_str());
            // 清理失败不影响断言结论：每个用例自带随机前缀，残留不会串到别的用例。
            if self.shared.query::<i64>(&cmd).await.is_err() {
                eprintln!("failed to delete the test key {key}");
            }
        }
    }

    /// 租约脚本的库维度键：本副本 usage、epoch 镜像、共享队列、速率令牌桶。
    fn lease_keys(&self) -> Vec<String> {
        vec![
            keys::usage_key(&self.db_id, POD),
            keys::rate_key(&self.db_id),
            keys::queue_key(&self.db_id),
            keys::rate_bucket_key(&self.db_id),
        ]
    }
}

/// 本用例的随机后缀：纳秒时间戳 + 进程号 + 进程内序号，并发跑也不会撞键。
fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let seq = CASE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:x}-{:x}-{seq}", std::process::id())
}

/// 一次占用请求：额度与队列由用例给出，令牌桶保持「两项都为 0 = 不限」，判定不会被限速干扰。
fn request(live: &LiveRedis, session: &str, active_limit: u32, max_queued: u32) -> AcquireRequest {
    AcquireRequest {
        session_id: session.to_owned(),
        db_id: live.db_id.clone(),
        pod_id: POD.to_owned(),
        now_ms: now_epoch_ms(),
        epoch: 1,
        active_limit,
        connection_rate: 0,
        connection_burst: 0,
        max_queued,
        queue_timeout_ms: QUEUE_TIMEOUT_MS,
        replicas: vec![POD.to_owned()],
    }
}

/// 读 RESP 整数：`Int` 或十进制字符串（脚本返回混合类型时两种都可能出现）。
fn value_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Int(number) => Some(*number),
        Value::BulkString(bytes) => std::str::from_utf8(bytes).ok()?.parse::<i64>().ok(),
        Value::SimpleString(text) => text.parse::<i64>().ok(),
        _ => None,
    }
}

/// 读 RESP 文本。
fn value_str(value: &Value) -> Option<&str> {
    match value {
        Value::BulkString(bytes) => std::str::from_utf8(bytes).ok(),
        Value::SimpleString(text) => Some(text),
        _ => None,
    }
}

/// 下发一条生产脚本常量，返回原始 RESP 值（与 [`SharedRedis::eval`] 同一路径）。
async fn eval_script(
    shared: &SharedRedis,
    script_name: &str,
    code: &'static str,
    keys_to_send: &[String],
    args: &[String],
) -> Value {
    shared
        .eval(code, keys_to_send, args)
        .await
        .unwrap_or_else(|error| panic!("{script_name} must run on the test redis: {error}"))
}

/// 下发 `REPLICAS_LUA`：`ARGV = [now_ms, pod_id, alive_window_seconds]`，返回存活副本清单。
async fn replicas_at(
    shared: &SharedRedis,
    key: &str,
    now_ms: i64,
    pod_id: &str,
    alive_window: Duration,
) -> Vec<String> {
    let keys_to_send = vec![key.to_owned()];
    let args = vec![
        now_ms.to_string(),
        pod_id.to_owned(),
        alive_window.as_secs().to_string(),
    ];
    let value = eval_script(
        shared,
        "REPLICAS_LUA",
        scripts::REPLICAS_LUA,
        &keys_to_send,
        &args,
    )
    .await;
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(|item| value_str(item).map(str::to_owned))
            .collect(),
        other => panic!("REPLICAS_LUA must return the alive pod list as an array, got {other:?}"),
    }
}

/// `EPOCH_CHECK_LUA` 的原始返回：`{code, epoch, status}`，状态文本在**第 3 个元素**（下标 2）。
#[derive(Debug, PartialEq, Eq)]
struct EpochReply {
    code: i64,
    epoch: u64,
    status: String,
}

impl EpochReply {
    /// 按生产解析口径落成 [`EpochOutcome`]：`ok` 一致、`barrier_started`/`stale` 采纳新值并进入
    /// 屏障，未知状态文本按不可用处理（不改变状态）。读取位置见 `redis_store::epoch_outcome`
    /// （`items[1]` 是 epoch、`items[2]` 是状态文本），位置一改这里的三条断言立刻变红。
    fn outcome(&self) -> EpochOutcome {
        match self.status.as_str() {
            "ok" => EpochOutcome::Ok { epoch: self.epoch },
            "barrier_started" => EpochOutcome::Installed { epoch: self.epoch },
            "stale" => EpochOutcome::Stale { epoch: self.epoch },
            _ => EpochOutcome::Unavailable,
        }
    }
}

/// 下发 `EPOCH_CHECK_LUA`：`ARGV = [expected]`（未安装过时传 `0`）。
async fn epoch_check_at(shared: &SharedRedis, key: &str, expected: u64) -> EpochReply {
    let keys_to_send = vec![key.to_owned()];
    let args = vec![expected.to_string()];
    let value = eval_script(
        shared,
        "EPOCH_CHECK_LUA",
        scripts::EPOCH_CHECK_LUA,
        &keys_to_send,
        &args,
    )
    .await;
    match value {
        Value::Array(items) if items.len() >= 3 => EpochReply {
            code: value_i64(&items[0])
                .expect("EPOCH_CHECK_LUA must return the status code at index 0"),
            epoch: u64::try_from(
                value_i64(&items[1]).expect("EPOCH_CHECK_LUA must return the epoch at index 1"),
            )
            .expect("the epoch must be a non-negative integer"),
            status: value_str(&items[2])
                .expect("EPOCH_CHECK_LUA must return the status text at index 2")
                .to_owned(),
        },
        other => panic!("EPOCH_CHECK_LUA must return {{code, epoch, status}}, got {other:?}"),
    }
}

/// `REPLICAS_LUA`：登记两个副本后返回存活清单，把入参 `now_ms` 推到存活窗口之外后旧副本被清掉。
///
/// 时间只由入参控制（脚本不读 `TIME`），所以不需要 sleep：窗口外的成员在 `ZREMRANGEBYSCORE`
/// 里一次清完，不会留下「等 30s 再看」的用例。
#[tokio::test]
async fn replicas_lua_registers_live_pods_and_drops_expired_ones() {
    let case_name = "replicas_lua_registers_live_pods_and_drops_expired_ones";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let key = format!("lb:test:{}:replicas", live.db_id);
    let alive_window = Duration::from_secs(10);
    let base_ms = 1_700_000_000_000_i64;

    assert_eq!(
        replicas_at(&live.shared, &key, base_ms, "pod-a", alive_window).await,
        vec!["pod-a".to_owned()],
        "the first heartbeat must register only the reporting pod"
    );

    assert_eq!(
        replicas_at(&live.shared, &key, base_ms + 1_000, "pod-b", alive_window).await,
        vec!["pod-a".to_owned(), "pod-b".to_owned()],
        "both pods must stay alive while their heartbeats are inside the alive window"
    );

    assert_eq!(
        replicas_at(&live.shared, &key, base_ms + 11_000, "pod-b", alive_window).await,
        vec!["pod-b".to_owned()],
        "a heartbeat older than now_ms - alive_window must be dropped from the alive list"
    );

    live.cleanup(&[key]).await;
}

/// `EPOCH_CHECK_LUA`：键缺失时装新 epoch 并返回 `barrier_started`；同值 `ok`；不同值 `stale`。
///
/// 三种返回都按 `redis_store::epoch_outcome` 的位置读：返回码在 `items[0]`、epoch 在
/// `items[1]`、状态文本在 `items[2]`。文本挪到别的元素时 `ok`/`barrier_started` 会落成
/// `Stale`，生产上表现为「灰度的库每秒进一次恢复屏障」，本用例把这层映射钉在真实 RESP 返回上。
#[tokio::test]
async fn epoch_check_lua_installs_then_matches_then_reports_stale() {
    let case_name = "epoch_check_lua_installs_then_matches_then_reports_stale";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let key = format!("lb:test:{}:epoch", live.db_id);

    let installed = epoch_check_at(&live.shared, &key, 0).await;
    let installed_epoch = installed.epoch;
    assert_eq!(installed.code, 0);
    assert_eq!(
        installed.status, "barrier_started",
        "a missing epoch key must be installed and reported as barrier_started"
    );
    assert!(
        installed_epoch > 1,
        "the installed epoch must be a fresh TIME-based value, got {installed_epoch}"
    );
    assert_eq!(
        installed.outcome(),
        EpochOutcome::Installed {
            epoch: installed_epoch
        },
        "an installed epoch must enter the recovery barrier"
    );

    let matched = epoch_check_at(&live.shared, &key, installed_epoch).await;
    assert_eq!(
        matched,
        EpochReply {
            code: 1,
            epoch: installed_epoch,
            status: "ok".to_owned(),
        },
        "the same epoch must be reported as ok"
    );
    assert_eq!(
        matched.outcome(),
        EpochOutcome::Ok {
            epoch: installed_epoch
        }
    );

    let stale = epoch_check_at(&live.shared, &key, installed_epoch + 1).await;
    assert_eq!(
        stale,
        EpochReply {
            code: 0,
            epoch: installed_epoch,
            status: "stale".to_owned(),
        },
        "a different expected epoch must be reported as stale with the current value"
    );
    assert_eq!(
        stale.outcome(),
        EpochOutcome::Stale {
            epoch: installed_epoch
        }
    );

    live.cleanup(&[key.clone()]).await;
    let reinstalled = epoch_check_at(&live.shared, &key, 0).await;
    assert_eq!(reinstalled.code, 0);
    assert_eq!(reinstalled.status, "barrier_started");
    assert_ne!(
        reinstalled.epoch, installed_epoch,
        "wiping and reinstalling the epoch key must publish a distinct epoch"
    );
    live.cleanup(&[key]).await;
}

/// `ACQUIRE_LUA`：`active_limit = 2` 时第 3 个会话按 `max_queued = 1` 入队、第 4 个被拒；
/// 释放一个之后队首被轮询授予，再一次轮询报「成员已不在」。
#[tokio::test]
async fn acquire_lua_grants_two_sessions_then_queues_and_rejects_the_overflow() {
    let case_name = "acquire_lua_grants_two_sessions_then_queues_and_rejects_the_overflow";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let limit = 2;
    let max_queued = 1;

    let first = request(&live, "s1", limit, max_queued);
    assert_eq!(
        live.store.acquire(&first).await,
        AcquireOutcome::Granted { active: 1 },
        "the first session must take the first slot"
    );

    let second = request(&live, "s2", limit, max_queued);
    assert_eq!(
        live.store.acquire(&second).await,
        AcquireOutcome::Granted { active: 2 },
        "the second session must take the last slot"
    );

    let third = request(&live, "s3", limit, max_queued);
    assert_eq!(
        live.store.acquire(&third).await,
        AcquireOutcome::Queued {
            active: 2,
            position: 1,
        },
        "a third session at the limit must queue at position 1"
    );

    let fourth = request(&live, "s4", limit, max_queued);
    assert_eq!(
        live.store.acquire(&fourth).await,
        AcquireOutcome::Rejected {
            reason: QuotaReject::Exhausted,
            active: 2,
        },
        "with max_queued = 1 the second waiter must be rejected as queue_exhausted"
    );

    live.store.release(&live.db_id, POD, "s1").await;

    let granted = request(&live, "s3", limit, max_queued);
    assert_eq!(
        live.store.queue_poll(&granted).await,
        PollOutcome::Granted { active: 2 },
        "releasing one session must let the head of the queue take the slot"
    );

    let left_the_queue = request(&live, "s3", limit, max_queued);
    assert_eq!(
        live.store.queue_poll(&left_the_queue).await,
        PollOutcome::Gone,
        "a granted session must no longer be a queue member"
    );

    live.cleanup(&live.lease_keys()).await;
}

/// 队列先到先得：两个会话入队后空位出现时先到者获授；队列非空期间新会话即使有空位也必须排到
/// 队尾——这正是 `ACQUIRE_LUA` 里 `active >= limit or (queue_len > 0 and rank ~= 0)` 那条语义。
#[tokio::test]
async fn acquire_lua_defers_a_latecomer_and_polls_the_queue_in_fifo_order() {
    let case_name = "acquire_lua_defers_a_latecomer_and_polls_the_queue_in_fifo_order";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let limit = 2;
    let max_queued = 3;

    let first = request(&live, "s1", limit, max_queued);
    assert_eq!(
        live.store.acquire(&first).await,
        AcquireOutcome::Granted { active: 1 },
        "the first session must take the first slot"
    );
    let second = request(&live, "s2", limit, max_queued);
    assert_eq!(
        live.store.acquire(&second).await,
        AcquireOutcome::Granted { active: 2 },
        "the second session must take the last slot"
    );

    let head = request(&live, "s3", limit, max_queued);
    assert_eq!(
        live.store.acquire(&head).await,
        AcquireOutcome::Queued {
            active: 2,
            position: 1,
        },
        "the first waiter must queue at position 1"
    );
    let tail = request(&live, "s4", limit, max_queued);
    assert_eq!(
        live.store.acquire(&tail).await,
        AcquireOutcome::Queued {
            active: 2,
            position: 2,
        },
        "the second waiter must queue behind the first one"
    );

    live.store.release(&live.db_id, POD, "s1").await;

    let latecomer = request(&live, "s5", limit, max_queued);
    assert_eq!(
        live.store.acquire(&latecomer).await,
        AcquireOutcome::Queued {
            active: 1,
            position: 3,
        },
        "a latecomer must queue behind the waiting sessions instead of taking the free slot"
    );

    let not_head = request(&live, "s4", limit, max_queued);
    assert_eq!(
        live.store.queue_poll(&not_head).await,
        PollOutcome::NotHead {
            active: 1,
            position: 2,
        },
        "a non-head waiter must not take the free slot"
    );

    let head_poll = request(&live, "s3", limit, max_queued);
    assert_eq!(
        live.store.queue_poll(&head_poll).await,
        PollOutcome::Granted { active: 2 },
        "the first waiter must be granted once a slot frees up"
    );

    live.cleanup(&live.lease_keys()).await;
}

/// `WAKE_TAKE_LUA`：`rate = 1` 时同一秒内第二次取令牌受限，回补一个后可再取。
///
/// `burst = 0` 走「无突发、仅按速率匀速放行」：容量取 `max(rate, 1) = 1`，与连接桶同一口径。
/// 回补按 Redis `TIME`，速率 1/s 意味着同一秒内回补不足一个令牌，所以两次取令牌之间不 sleep。
#[tokio::test]
async fn wake_take_lua_limits_the_second_take_and_grants_after_a_refund() {
    let case_name = "wake_take_lua_limits_the_second_take_and_grants_after_a_refund";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let ttl = Duration::from_secs(30);

    assert_eq!(
        live.store.wake_take(&live.db_id, 1, 0, ttl).await,
        WakeOutcome::Granted,
        "the first take must consume the initial token"
    );
    assert_eq!(
        live.store.wake_take(&live.db_id, 1, 0, ttl).await,
        WakeOutcome::Limited,
        "a second take within the same second must be rate limited"
    );

    live.store.wake_refund(&live.db_id, 1, 1).await;
    assert_eq!(
        live.store.wake_take(&live.db_id, 1, 0, ttl).await,
        WakeOutcome::Granted,
        "a refunded token must be taken by the next attempt"
    );

    live.cleanup(&[keys::wake_key(&live.db_id)]).await;
}

/// `WAKE_REFUND_LUA`：缺桶时从 0 起算、按 `ARGV[2]` 封顶、写入 `ts` 锚点并续 TTL；
/// 已有桶只改令牌数，不重置已有的 `ts` 锚点。
#[tokio::test]
async fn wake_refund_lua_caps_tokens_and_initialises_or_keeps_the_refill_anchor() {
    let case_name = "wake_refund_lua_caps_tokens_and_initialises_or_keeps_the_refill_anchor";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let key = keys::wake_key(&live.db_id);
    let ttl = Duration::from_secs(30);
    for _ in 0..10 {
        live.store.wake_refund(&live.db_id, 3, 3).await;
    }

    let mut hget_tokens = redis::cmd("HGET");
    hget_tokens.arg(&key).arg("tokens");
    let tokens: String = live
        .shared
        .query(&hget_tokens)
        .await
        .expect("reading the refunded wake tokens must succeed");
    assert_eq!(
        tokens, "3",
        "a missing bucket must start at 0 and cap at ARGV[2]"
    );

    let mut hget_ts = redis::cmd("HGET");
    hget_ts.arg(&key).arg("ts");
    let ts: String = live
        .shared
        .query(&hget_ts)
        .await
        .expect("refunding a missing bucket must stamp the ts anchor");
    let ts = ts.parse::<i64>().expect("ts must be an integer");
    assert!(
        (now_epoch_ms() - ts).abs() < 5_000,
        "a missing bucket must be anchored at the Redis clock: ts={ts}"
    );
    let mut pttl = redis::cmd("PTTL");
    pttl.arg(&key);
    let pttl_ms: i64 = live
        .shared
        .query(&pttl)
        .await
        .expect("reading the wake bucket TTL must succeed");
    assert!(
        pttl_ms > 5_000 && pttl_ms <= i64::try_from(ttl.as_millis()).unwrap(),
        "a refund must refresh the wake bucket TTL: pttl={pttl_ms}"
    );
    live.cleanup(&[key]).await;

    let keep_db = format!("{}-keep", live.db_id);
    let keep_key = keys::wake_key(&keep_db);
    let keys_to_send = vec![keep_key.clone()];
    let args = vec!["250".to_owned(), "30".to_owned()];
    let seeded = eval_script(
        &live.shared,
        "SEED_WAKE_BUCKET_LUA",
        SEED_WAKE_BUCKET_LUA,
        &keys_to_send,
        &args,
    )
    .await;
    let seeded_ts = match seeded {
        Value::Int(ts) => ts,
        other => panic!("the seed script must return the seeded ts, got {other:?}"),
    };
    live.store.wake_refund(&keep_db, 1, 5).await;

    let mut keep_tokens = redis::cmd("HGET");
    keep_tokens.arg(&keep_key).arg("tokens");
    let tokens: String = live
        .shared
        .query(&keep_tokens)
        .await
        .expect("reading the existing bucket tokens must succeed");
    assert_eq!(tokens, "1");
    let mut keep_ts = redis::cmd("HGET");
    keep_ts.arg(&keep_key).arg("ts");
    let ts: String = live
        .shared
        .query(&keep_ts)
        .await
        .expect("reading the existing bucket ts must succeed");
    assert_eq!(
        ts,
        seeded_ts.to_string(),
        "refunding an existing bucket must keep its refill anchor"
    );
    live.cleanup(&[keep_key]).await;
}

/// 用例预置唤醒桶：以 Redis `TIME` 为基准把 `ts` 放到 `elapsed_ms` 之前，避免客户端时钟偏差。
const SEED_WAKE_BUCKET_LUA: &str = r"
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local ts = now - tonumber(ARGV[1])
redis.call('HSET', KEYS[1], 'tokens', 0, 'ts', ts)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
return ts
";

/// `WAKE_TAKE_LUA`：令牌不足 1 个的连续调用保留补充锚点，小数余量必须持续累积。
///
/// 预置桶为空、锚点在 250ms 前：`rate = 2/s` 时首次只补 0.5 个，按限速返回；旧实现会把 `ts`
/// 覆盖为当前时刻（本用例先断言 `HGET ts` 仍等于预置值），再等 500ms 后累计超过 1 个令牌必须放行。
#[tokio::test]
async fn wake_take_lua_keeps_partial_refills_across_rapid_calls() {
    let case_name = "wake_take_lua_keeps_partial_refills_across_rapid_calls";
    let Some(live) = LiveRedis::open(case_name).await else {
        return;
    };

    let key = keys::wake_key(&live.db_id);
    let ttl = Duration::from_secs(30);
    let keys_to_send = vec![key.clone()];
    let args = vec!["250".to_owned(), "30".to_owned()];
    let seeded = eval_script(
        &live.shared,
        "SEED_WAKE_BUCKET_LUA",
        SEED_WAKE_BUCKET_LUA,
        &keys_to_send,
        &args,
    )
    .await;
    let seeded_ts = match seeded {
        Value::Int(ts) => ts,
        other => panic!("the seed script must return the seeded ts, got {other:?}"),
    };

    assert_eq!(
        live.store.wake_take(&live.db_id, 2, 20, ttl).await,
        WakeOutcome::Limited,
        "0.5 tokens must stay below the grant threshold"
    );
    let mut hget = redis::cmd("HGET");
    hget.arg(&key).arg("ts");
    let stored_ts: String = live
        .shared
        .query(&hget)
        .await
        .expect("reading the wake bucket ts must succeed");
    assert_eq!(
        stored_ts.parse::<i64>().expect("ts must be an integer"),
        seeded_ts,
        "a limited take must keep the refill anchor instead of resetting it to now"
    );

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        live.store.wake_take(&live.db_id, 2, 20, ttl).await,
        WakeOutcome::Granted,
        "the partial refill must accumulate across calls and grant at the configured rate"
    );

    live.cleanup(&[key]).await;
}
