//! 连接配额的原子脚本（Lua）：租约占用/释放/心跳、共享队列、唤醒令牌桶、epoch 检查。
//!
//! 全部经 [`crate::admission::shared_redis::SharedRedis::eval`] 执行：`EVALSHA` 优先、`NOSCRIPT`
//! 回退 `EVAL`，超时与错误映射与既有准入脚本一致。同一库的键带同一个 hash tag `{<db_id>}`，
//! Cluster 下一条脚本可以原子读写；`lb:admission:epoch`、`lb:proxy:replicas` 是跨库全局键，
//! 各自单键执行。
//!
//! 返回约定（`acquire` / `queue_poll`）：`{code, active, text, position}`。
//! `code`：1 = granted，2 = queued / not_head，0 = rejected，3 = gone（队列成员已不在）。
//! `text` 是内部原因（`queue_exhausted` / `rate_limited` / `epoch_mismatch` / `granted` ...），
//! 由 Rust 侧映射成对客拒绝原因；`position` 是队首位置（1 起）；`active` 是全部存活副本求和后的
//! 真实水位（`queued` / `not_head` 也带回它，调用方据此填事件，不拿上限冒充水位）。
//!
//! 令牌桶容量口径：[`super::config::token_cap`]。`rate > 0` 而 `burst = 0` 是「无突发、仅按速率
//! 匀速放行」，封顶与初值取 `max(rate, 1)`，不是零容量；三项脚本（占用、轮询、唤醒）都用同一
//! 条规则，否则只配速率的库会被零容量桶全量拒新。
//!
//! 计数口径：每个副本的 usage 键是「会话 -> 到期时刻」的 ZSET，而不是单一计数器。过期成员在
//! 每次判定前按 `TIME` 惰性清理，因此「脚本执行了但响应没回来」的占用只活到自己的租约到期，
//! 不会被其它会话的心跳无限续期（心跳只续自己登记的会话）。

/// 租约脚本里 `ARGV` 的副本数下标（0 起）：租约/队列脚本的第 10 个参数是「其余副本数」。
///
/// 与脚本里的 `#KEYS - 4` 同义：`KEYS[1]` 本副本 usage、`KEYS[2]` 速率桶的 epoch 镜像、
/// `KEYS[3]` 共享队列、`KEYS[4]` 速率令牌桶，`KEYS[5..]` 是其余存活副本的 usage。调用方必须
/// 传不含本副本的副本数。
pub(crate) const LEASE_ARGV_OTHER_REPLICAS: usize = 9;

/// 租约脚本的前缀键数（本副本 usage、epoch 镜像、共享队列、速率令牌桶）。
pub(crate) const LEASE_KEY_PREFIX: usize = 4;

/// 租约占用脚本。
///
/// `KEYS[1]` 本副本 usage（ZSET），`KEYS[2]` epoch 镜像，`KEYS[3]` 共享队列，`KEYS[4]` 速率
/// 令牌桶（Hash `{tokens,ts,epoch}`），`KEYS[5..]` 其余存活副本 usage（ZSET）。`ARGV`：
/// `[session_id, pod_id, now_ms, active_limit, connection_rate, connection_burst, max_queued,
/// queue_timeout_ms, epoch, other_replicas, ttl_seconds]`。
///
/// 顺序即设计口径：副本数校验 → epoch 校验 → 队列按龄回收 → 求和存活副本 → **共享队列非空时
/// 先排队** → 补速率令牌（两项都为 0 表示不限速；`burst = 0` 表示仅按速率匀速放行）→ 登记本
/// 副本会话并清自己的队列成员。时钟取 Redis `TIME`，不采信副本本地时钟。
///
/// 「先排队」按设计第 4 节伪码 `if queue_len() > 0 or sum_active() >= active_limit:
/// return queue_required`：只要有先到者在队列里，后到的连接不得越过它直接授予（否则持续新建连
/// 会让先到者一直排到 `queue_timeout`）。唯一的例外是**自己已经是队首**：队首在有空位时照常
/// 走令牌判定并授予，避免「队列非空」把自己饿死（`queue_poll` 只授予队首，两者位次口径一致）。
/// `max_queued <= 0`（不排队）保持「直接拒绝」，不因队列非空把拒绝改成排队。
///
/// 令牌桶保留小数余量：拒绝时保留原 `tokens` 与 `ts`（不足 1 的余量在下次调用按 `now - ts`
/// 继续累积），授予时写 `refilled - 1` 且 `ts = now`；与 1 比较留 1e-9 容差，避免浮点舍入把
/// 刚刚补满的 1 个令牌判成不足。
/// 桶键 TTL 与租约 TTL 解耦：`rate > 0` 取 `max(lease_ttl, ceil(cap / rate) + 1)`，保证补满
/// 窗口内不会提前过期重置；`rate = 0`（仅突发）用 `PERSIST`，不会在闲置一个租约周期后回满。
/// epoch 镜像单独放在 `KEYS[2]` 并继续按租约 TTL 清理，避免长寿命桶键把旧 epoch 镜像留到
/// 恢复屏障之后。
pub(crate) const ACQUIRE_LUA: &str = r"
local session = ARGV[1]
local epoch = ARGV[9]
local ttl = tonumber(ARGV[11])
local limit = tonumber(ARGV[4])
local queue_timeout_ms = tonumber(ARGV[8])
local function apply_bucket_expiry(key, rate, cap, ttl)
  if rate > 0 then
    local window = math.ceil(cap / rate)
    if window < 1 then window = 1 end
    redis.call('EXPIRE', key, math.max(ttl, window + 1))
  else
    redis.call('PERSIST', key)
  end
end
if tostring(#KEYS - 4) ~= ARGV[10] then
  return {0, 0, 'replicas_mismatch', 0}
end
local mirror = redis.call('HGET', KEYS[2], 'epoch')
if mirror and mirror ~= epoch then
  return {0, 0, 'epoch_mismatch', 0}
end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now - queue_timeout_ms)
local active = 0
for i = 1, #KEYS do
  if i ~= 2 and i ~= 3 and i ~= 4 then
    redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', now)
    active = active + redis.call('ZCARD', KEYS[i])
  end
end
local rank = redis.call('ZRANK', KEYS[3], session)
local queue_len = redis.call('ZCARD', KEYS[3])
-- 取得口径：队列非空或额度已满都要先排队（rank 为 false 表示自己还没入队）。
-- 队列为空、或自己已是队首（rank == 0）时才允许走下面的令牌判定直接授予。
if active >= limit or (queue_len > 0 and rank ~= 0) then
  local maxq = tonumber(ARGV[7])
  if maxq <= 0 then
    return {0, active, 'queue_exhausted', active}
  end
  if (not rank) and queue_len >= maxq then
    return {0, active, 'queue_exhausted', active}
  end
  if not rank then
    redis.call('ZADD', KEYS[3], now, session)
  end
  redis.call('EXPIRE', KEYS[3], ttl)
  local position = redis.call('ZRANK', KEYS[3], session)
  return {2, active, 'queued', (position or 0) + 1}
end
local rate = tonumber(ARGV[5])
local burst = tonumber(ARGV[6])
if rate > 0 or burst > 0 then
  local cap = burst
  if cap < 1 then
    cap = math.max(rate, 1)
  end
  local bucket_epoch = redis.call('HGET', KEYS[4], 'epoch')
  local tokens = nil
  local ts = now
  if bucket_epoch and bucket_epoch ~= epoch then
    tokens = cap
  else
    tokens = tonumber(redis.call('HGET', KEYS[4], 'tokens') or '-1')
    ts = tonumber(redis.call('HGET', KEYS[4], 'ts') or now)
    if tokens < 0 then tokens = cap end
  end
  local refilled = math.min(cap, tokens + math.max(0, now - ts) / 1000 * rate)
  if refilled + 1e-9 < 1 then
    redis.call('HSET', KEYS[4], 'tokens', tokens, 'ts', ts, 'epoch', epoch)
    apply_bucket_expiry(KEYS[4], rate, cap, ttl)
    return {0, active, 'rate_limited', active}
  end
  redis.call('HSET', KEYS[4], 'tokens', math.max(0, refilled - 1), 'ts', now, 'epoch', epoch)
  apply_bucket_expiry(KEYS[4], rate, cap, ttl)
else
  redis.call('DEL', KEYS[4])
end
redis.call('HSET', KEYS[2], 'epoch', epoch)
redis.call('EXPIRE', KEYS[2], ttl)
redis.call('ZADD', KEYS[1], now + ttl * 1000, session)
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('ZREM', KEYS[3], session)
redis.call('EXPIRE', KEYS[3], ttl)
return {1, active + 1, 'granted', active + 1}
";

/// 队列轮询脚本：队首且额度/令牌可用时出队并占用，同一次脚本完成「回收过期成员 → 求和上限 →
/// 补令牌 → 登记会话」。
///
/// KEYS / ARGV 与 [`ACQUIRE_LUA`] 一致。队首成员超过 `queue_timeout_ms` 即被回收，后面的等待者
/// 补位，不会因为某个 pod 崩溃或会话被取消而整条队列饿死。
///
/// 位次口径与 [`ACQUIRE_LUA`] 相同（`ZRANK + 1`，1 起）：首次入队与轮询报出的排队位次不会分叉。
/// 本脚本只授予队首，[`ACQUIRE_LUA`] 的「队首有空位可直授」正是为了让同一名等待者在这里出队
/// 之前也能拿到额度，两者对同一个成员给出同一个位次。令牌桶的小数余量、容差与 TTL 口径同
/// [`ACQUIRE_LUA`]。
pub(crate) const QUEUE_POLL_LUA: &str = r"
local session = ARGV[1]
local epoch = ARGV[9]
local ttl = tonumber(ARGV[11])
local limit = tonumber(ARGV[4])
local queue_timeout_ms = tonumber(ARGV[8])
local function apply_bucket_expiry(key, rate, cap, ttl)
  if rate > 0 then
    local window = math.ceil(cap / rate)
    if window < 1 then window = 1 end
    redis.call('EXPIRE', key, math.max(ttl, window + 1))
  else
    redis.call('PERSIST', key)
  end
end
if tostring(#KEYS - 4) ~= ARGV[10] then
  return {0, 0, 'replicas_mismatch', 0}
end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now - queue_timeout_ms)
if redis.call('ZSCORE', KEYS[3], session) == false then
  return {3, 0, 'gone', 0}
end
local active = 0
for i = 1, #KEYS do
  if i ~= 2 and i ~= 3 and i ~= 4 then
    redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', now)
    active = active + redis.call('ZCARD', KEYS[i])
  end
end
local rank = redis.call('ZRANK', KEYS[3], session)
if rank ~= 0 then
  redis.call('EXPIRE', KEYS[3], ttl)
  return {2, active, 'not_head', rank + 1}
end
local mirror = redis.call('HGET', KEYS[2], 'epoch')
if mirror ~= epoch then
  redis.call('ZREM', KEYS[3], session)
  return {0, 0, 'epoch_mismatch', 0}
end
if active >= limit then
  redis.call('EXPIRE', KEYS[3], ttl)
  return {2, active, 'not_head', 1}
end
local rate = tonumber(ARGV[5])
local burst = tonumber(ARGV[6])
if rate > 0 or burst > 0 then
  local cap = burst
  if cap < 1 then
    cap = math.max(rate, 1)
  end
  local bucket_epoch = redis.call('HGET', KEYS[4], 'epoch')
  local tokens = nil
  local ts = now
  if bucket_epoch and bucket_epoch ~= epoch then
    tokens = cap
  else
    tokens = tonumber(redis.call('HGET', KEYS[4], 'tokens') or '-1')
    ts = tonumber(redis.call('HGET', KEYS[4], 'ts') or now)
    if tokens < 0 then tokens = cap end
  end
  local refilled = math.min(cap, tokens + math.max(0, now - ts) / 1000 * rate)
  if refilled + 1e-9 < 1 then
    redis.call('HSET', KEYS[4], 'tokens', tokens, 'ts', ts, 'epoch', epoch)
    apply_bucket_expiry(KEYS[4], rate, cap, ttl)
    redis.call('EXPIRE', KEYS[3], ttl)
    return {0, active, 'rate_limited', active}
  end
  redis.call('HSET', KEYS[4], 'tokens', math.max(0, refilled - 1), 'ts', now, 'epoch', epoch)
  apply_bucket_expiry(KEYS[4], rate, cap, ttl)
else
  redis.call('DEL', KEYS[4])
end
redis.call('HSET', KEYS[2], 'epoch', epoch)
redis.call('EXPIRE', KEYS[2], ttl)
redis.call('ZADD', KEYS[1], now + ttl * 1000, session)
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('ZREM', KEYS[3], session)
redis.call('EXPIRE', KEYS[3], ttl)
return {1, active + 1, 'granted', active + 1}
";

/// 释放脚本：按会话出队 + 从本副本 ZSET 移除自己；键不存在/已到期是 no-op（幂等）。
///
/// `KEYS[1]` 本副本 usage；`ARGV[1]` session_id。返回清理过期成员后本副本的活跃数。
/// 只有确实移除到本会话才回收，重复释放不会多扣别的会话。
pub(crate) const RELEASE_LUA: &str = r"
local session = ARGV[1]
local removed = redis.call('ZREM', KEYS[1], session)
if removed == 0 then
  return 0
end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
return redis.call('ZCARD', KEYS[1])
";

/// 心跳脚本：只续「本会话仍登记在本副本 usage」的租约；epoch 镜像不一致返回 `epoch_mismatch`。
///
/// `KEYS[1]` 本副本 usage（ZSET），`KEYS[2]` 速率桶（epoch 镜像所在）；`ARGV`：`[session_id,
/// pod_id, epoch, ttl_seconds]`。未登记（或已过期）的会话返回 `gone`，且不续 usage 键 TTL——
/// 「脚本执行了但响应没回来」的占用因此不会被其它会话的心跳无限抬高。
pub(crate) const HEARTBEAT_LUA: &str = r"
local session = ARGV[1]
local epoch = ARGV[3]
local ttl = tonumber(ARGV[4])
local mirror = redis.call('HGET', KEYS[2], 'epoch')
if mirror and mirror ~= epoch then
  return {0, 'epoch_mismatch'}
end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local score = redis.call('ZSCORE', KEYS[1], session)
if (not score) or tonumber(score) <= now then
  return {0, 'gone'}
end
redis.call('ZADD', KEYS[1], now + ttl * 1000, session)
redis.call('EXPIRE', KEYS[1], ttl)
if mirror then
  redis.call('EXPIRE', KEYS[2], ttl)
end
return {1, 'ok'}
";

/// 出队脚本：排队超时/连接断开时清掉自己的成员（幂等）。
///
/// `KEYS[1]` 共享队列，`ARGV[1]` session_id。
pub(crate) const QUEUE_LEAVE_LUA: &str = r"
redis.call('ZREM', KEYS[1], ARGV[1])
return redis.call('ZCARD', KEYS[1])
";

/// 唤醒令牌桶：取一个令牌，令牌不足返回 0；`rate`/`burst` 都为 0 表示不限唤醒，直接放行。
///
/// `KEYS[1]` 唤醒桶；`ARGV`：`[rate, burst, ttl_seconds]`。令牌按 Redis `TIME` 补充并保留小数
/// 余量：不足 1 个时保留原 `tokens` 与 `ts`（下次调用按 `now - ts` 继续累积），授予时写
/// `refilled - 1` 且 `ts = now`；与 1 比较留 1e-9 容差。`burst = 0`（无突发、仅按速率匀速放行）时封顶与初值取 `max(rate, 1)`，
/// 与连接速率桶同一口径。桶 TTL 与租约 TTL 解耦（`rate > 0` 至少覆盖补满窗口，`rate = 0`
/// 持久化），避免闲置一个租约周期后桶被清空回满。
pub(crate) const WAKE_TAKE_LUA: &str = r"
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local function apply_bucket_expiry(key, rate, cap, ttl)
  if rate > 0 then
    local window = math.ceil(cap / rate)
    if window < 1 then window = 1 end
    redis.call('EXPIRE', key, math.max(ttl, window + 1))
  else
    redis.call('PERSIST', key)
  end
end
if rate == 0 and burst == 0 then
  return 1
end
local cap = burst
if cap < 1 then
  cap = math.max(rate, 1)
end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens') or '-1')
local ts = tonumber(redis.call('HGET', KEYS[1], 'ts') or now)
if tokens < 0 then tokens = cap end
local refilled = math.min(cap, tokens + math.max(0, now - ts) / 1000 * rate)
if refilled + 1e-9 < 1 then
  redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', ts)
  apply_bucket_expiry(KEYS[1], rate, cap, ttl)
  return 0
end
redis.call('HSET', KEYS[1], 'tokens', math.max(0, refilled - 1), 'ts', now)
apply_bucket_expiry(KEYS[1], rate, cap, ttl)
return 1
";

/// 回补一个唤醒令牌（认证失败或配额拒绝时），回补后的令牌数按桶容量 `cap` 封顶。
///
/// `KEYS[1]` 唤醒桶；`ARGV`：`[rate, cap, ttl_seconds]`。令牌数保留小数，缺少桶键时从 0 起算；
/// 补桶 TTL 与 [`WAKE_TAKE_LUA`] 同一口径。
pub(crate) const WAKE_REFUND_LUA: &str = r"
local rate = tonumber(ARGV[1])
local cap = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local function apply_bucket_expiry(key, rate, cap, ttl)
  if rate > 0 then
    local window = math.ceil(cap / rate)
    if window < 1 then window = 1 end
    redis.call('EXPIRE', key, math.max(ttl, window + 1))
  else
    redis.call('PERSIST', key)
  end
end
local tokens = tonumber(redis.call('HGET', KEYS[1], 'tokens') or '0')
tokens = math.min(cap, tokens + 1)
local ts = redis.call('HGET', KEYS[1], 'ts')
if ts then
  redis.call('HSET', KEYS[1], 'tokens', tokens)
else
  local t = redis.call('TIME')
  local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
  redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', now)
end
apply_bucket_expiry(KEYS[1], rate, cap, ttl)
return 1
";

/// 推进分库 epoch 镜像：epoch 变更进入恢复屏障时把已登记库的镜像写到新 epoch，让旧 epoch
/// 的排队轮询在脚本内立即看到不一致而不必等各副本自己的 1s 刷新。`KEYS[1]` 分库 rate 镜像，
/// `ARGV[1]` 新 epoch、`ARGV[2]` TTL（整秒）。
pub(crate) const SET_EPOCH_MIRROR_LUA: &str = r"
redis.call('HSET', KEYS[1], 'epoch', ARGV[1])
redis.call('EXPIRE', KEYS[1], ARGV[2])
return 1
";

/// epoch 检查/安装：缺失时用 Redis `TIME` 微秒安装全局唯一的新 epoch 并返回
/// `barrier_started`（`SET NX` 原子占位，竞争失败者按当前值走 `ok`/`stale`）；命中返回 `ok`；
/// 其它值返回 `stale`（调用方采纳新值并进入恢复屏障）。
///
/// `KEYS[1]` 全局 epoch；`ARGV[1]` 调用方预期（未安装过时传 `0`）。返回值第 2 项为十进制字符串，
/// 与原有整数/字符串解析兼容。
pub(crate) const EPOCH_CHECK_LUA: &str = r"
local current = redis.call('GET', KEYS[1])
if not current then
  local t = redis.call('TIME')
  local candidate = string.format('%.0f', tonumber(t[1]) * 1000000 + tonumber(t[2]))
  if candidate == ARGV[1] then
    candidate = string.format('%.0f', tonumber(candidate) + 1)
  end
  if redis.call('SET', KEYS[1], candidate, 'NX') then
    return {0, candidate, 'barrier_started'}
  end
  current = redis.call('GET', KEYS[1])
  if not current then
    return {0, 0, 'unavailable'}
  end
end
if current == ARGV[1] then
  return {1, current, 'ok'}
end
return {0, current, 'stale'}
";

/// 副本心跳：清掉存活窗口外的成员、登记本副本、续键 TTL，返回存活副本清单。
///
/// `KEYS[1]` 副本集合；`ARGV`：`[now_ms, pod_id, alive_window_seconds]`。
pub(crate) const REPLICAS_LUA: &str = r"
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[3]) * 1000
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window_ms)
redis.call('ZADD', KEYS[1], now, ARGV[2])
redis.call('PEXPIRE', KEYS[1], window_ms)
return redis.call('ZRANGE', KEYS[1], 0, -1)
";

#[cfg(test)]
mod tests {
    use super::{
        ACQUIRE_LUA, EPOCH_CHECK_LUA, HEARTBEAT_LUA, LEASE_ARGV_OTHER_REPLICAS, LEASE_KEY_PREFIX,
        QUEUE_POLL_LUA, RELEASE_LUA, SET_EPOCH_MIRROR_LUA, WAKE_REFUND_LUA, WAKE_TAKE_LUA,
    };

    /// 副本数校验必须与「其余副本数」同义：`#KEYS - 4` 是本副本之外的 usage 键数。
    #[test]
    fn replica_check_counts_the_other_replicas_only() {
        assert_eq!(LEASE_KEY_PREFIX, 4);
        assert_eq!(
            LEASE_ARGV_OTHER_REPLICAS, 9,
            "the tenth argument carries the other-replica count"
        );
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA] {
            assert!(
                script.contains("tostring(#KEYS - 4) ~= ARGV[10]"),
                "the replica guard must compare #KEYS - 4 with ARGV[10]"
            );
            assert!(
                script.contains("if i ~= 2 and i ~= 3 and i ~= 4 then"),
                "the watermark sum must skip epoch mirror, queue and rate bucket keys"
            );
        }
    }

    /// 队列成员按龄回收：租约脚本读 `queue_timeout_ms`（ARGV[8]）并清理过期成员。
    #[test]
    fn queue_members_are_reclaimed_by_age() {
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA] {
            assert!(
                script.contains("local queue_timeout_ms = tonumber(ARGV[8])"),
                "queue_timeout_ms must be read from ARGV[8]"
            );
            assert!(
                script.contains("ZREMRANGEBYSCORE', KEYS[3], '-inf', now - queue_timeout_ms"),
                "stale queue members must be removed before ranking"
            );
        }
    }

    /// 计数是会话集合而不是单一计数器：占用登记会话，释放按会话移除，心跳只续已登记会话。
    #[test]
    fn usage_is_a_per_session_lease_set() {
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA] {
            assert!(script.contains("redis.call('ZCARD', KEYS[i])"));
            assert!(script.contains("redis.call('ZADD', KEYS[1], now + ttl * 1000, session)"));
            assert!(!script.contains("HINCRBY', KEYS[1]"));
        }
        assert!(RELEASE_LUA.contains("ZREM', KEYS[1], session"));
        assert!(HEARTBEAT_LUA.contains("ZSCORE', KEYS[1], session"));
        assert!(
            HEARTBEAT_LUA.contains("return {0, 'gone'}"),
            "a heartbeat for an unregistered session must report gone without renewing the key"
        );
    }

    /// 唤醒令牌回补：缺桶从 0 起算并按 `ARGV[2]` 的容量封顶；缺 `ts` 时用 Redis 时间锚定，
    /// 已有 `ts` 时保持补充锚点不变。
    #[test]
    fn wake_refund_starts_missing_buckets_at_zero_and_stamps_the_anchor() {
        assert!(WAKE_REFUND_LUA.contains("HGET', KEYS[1], 'tokens') or '0'"));
        assert!(WAKE_REFUND_LUA.contains("math.min(cap, tokens + 1)"));
        assert!(WAKE_REFUND_LUA.contains("HGET', KEYS[1], 'ts'"));
        assert!(WAKE_REFUND_LUA.contains("'tokens', tokens, 'ts', now"));
        assert!(WAKE_REFUND_LUA.contains("apply_bucket_expiry(KEYS[1], rate, cap, ttl)"));
    }

    /// 两个桶在两项都为 0 时放通（不限），不会把只配 active_limit 的部署全量拒新。
    #[test]
    fn zero_buckets_mean_unlimited() {
        assert!(ACQUIRE_LUA.contains("if rate > 0 or burst > 0 then"));
        assert!(QUEUE_POLL_LUA.contains("if rate > 0 or burst > 0 then"));
        assert!(WAKE_TAKE_LUA.contains("if rate == 0 and burst == 0 then"));
        assert!(WAKE_TAKE_LUA.contains("return 1"));
    }

    /// 启用后的 `burst = 0` 按 `max(rate, 1)` 取容量：三条脚本同一口径，不是零容量桶。
    ///
    /// 把容量改回 `burst`（旧写法）时，`rate > 0`、`burst = 0` 的库会拿到容量 0 的桶：本用例在
    /// 脚本层直接变红；行为层的回归点见 `tests::semantics_tests` 与 `tests::wake_tests`。
    #[test]
    fn a_zero_burst_caps_the_bucket_at_the_rate() {
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA, WAKE_TAKE_LUA] {
            assert!(
                script.contains("cap = math.max(rate, 1)"),
                "every bucket script must normalise a zero burst to max(rate, 1)"
            );
            assert!(
                script.contains("if tokens < 0 then tokens = cap end"),
                "the initial token count must use the normalised capacity"
            );
            assert!(
                script.contains("math.min(cap, tokens +"),
                "the refill must be capped at the normalised capacity"
            );
        }
    }

    /// `not_head` 也带回真实求和值：队列期间的轮询必须把水位算出来再返回，事件不拿上限冒充水位。
    #[test]
    fn not_head_returns_the_summed_watermark() {
        assert!(
            QUEUE_POLL_LUA.contains("return {2, active, 'not_head', rank + 1}"),
            "a non-head waiter must report the summed watermark"
        );
        assert!(
            QUEUE_POLL_LUA.contains("return {2, active, 'not_head', 1}"),
            "a head waiter blocked by the limit must report the summed watermark"
        );
        let active_at = QUEUE_POLL_LUA
            .find("local active = 0")
            .expect("the poll script must sum the watermark");
        let rank_at = QUEUE_POLL_LUA
            .find("local rank = redis.call('ZRANK'")
            .expect("the poll script must rank the waiter");
        assert!(
            active_at < rank_at,
            "the watermark must be summed before the position is reported"
        );
    }

    /// 共享队列非空时先排队：队列判定必须早于令牌判定，队首仍可直接授予。
    ///
    /// 去掉 `queue_len > 0` 这项后，新连接会在有空位时越过先到者直接 `ZADD` 活跃集合，
    /// 先到者只能等满 `queue_timeout`——本用例把判定顺序固定在脚本里。
    #[test]
    fn acquire_defers_to_a_non_empty_queue_before_taking_a_token() {
        let queue_at = ACQUIRE_LUA
            .find("local queue_len = redis.call('ZCARD', KEYS[3])")
            .expect("the acquire script must read the shared queue length");
        let token_at = ACQUIRE_LUA
            .find("local rate = tonumber(ARGV[5])")
            .expect("the acquire script must keep the token branch");
        assert!(
            queue_at < token_at,
            "a non-empty queue must be judged before the token bucket is taken"
        );
        assert!(
            ACQUIRE_LUA.contains("if active >= limit or (queue_len > 0 and rank ~= 0) then"),
            "a latecomer must queue while the queue is non-empty; the head is exempt"
        );
        assert!(
            ACQUIRE_LUA.contains("return {2, active, 'queued', (position or 0) + 1}"),
            "the acquire script must report the same 1-based position as queue_poll"
        );
        assert!(
            QUEUE_POLL_LUA.contains("rank + 1"),
            "the poll script must report the same 1-based position"
        );
        // `max_queued <= 0` 保持直接拒绝：该判定必须早于首次入队。
        let rejected_at = ACQUIRE_LUA
            .find("if maxq <= 0 then")
            .expect("a disabled queue must reject instead of queueing");
        let enqueue_at = ACQUIRE_LUA
            .find("redis.call('ZADD', KEYS[3], now, session)")
            .expect("the acquire script must enqueue a waiter");
        assert!(
            rejected_at < enqueue_at,
            "a disabled queue must reject before any queue member is written"
        );
    }

    /// 令牌不足 1 个时保留补充锚点 `ts`：小数余量继续累积，不能被每次调用清零。
    #[test]
    fn a_partial_wake_refill_keeps_the_refill_anchor() {
        assert!(
            WAKE_TAKE_LUA.contains("redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', ts)"),
            "the below-one branch must keep the fractional token count and the origin ts"
        );
        assert!(
            !WAKE_TAKE_LUA.contains("'tokens', tokens, 'ts', now"),
            "the below-one branch must not reset the refill anchor to now"
        );
    }

    /// 令牌桶保留小数余量：不再对补充后的令牌取整，三个桶脚本都留 1e-9 容差比较。
    #[test]
    fn token_buckets_preserve_fractional_remainders() {
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA, WAKE_TAKE_LUA] {
            assert!(
                !script.contains("math.floor(math.min(cap"),
                "bucket refill must not floor before subtracting the granted token"
            );
            assert!(
                script.contains("refilled + 1e-9 < 1"),
                "the below-one comparison must tolerate floating-point rounding"
            );
        }
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA] {
            assert!(
                script.contains("math.max(0, refilled - 1)"),
                "connection bucket grants must keep the fractional remainder"
            );
        }
        assert!(
            WAKE_TAKE_LUA.contains("math.max(0, refilled - 1)"),
            "wake bucket grants must keep the fractional remainder"
        );
    }

    /// 桶键 TTL 与租约 TTL 解耦：rate > 0 覆盖补满窗口，rate = 0 持久化；epoch 镜像仍单独短 TTL。
    #[test]
    fn bucket_ttl_is_decoupled_from_the_lease_ttl() {
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA, WAKE_TAKE_LUA, WAKE_REFUND_LUA] {
            assert!(
                script.contains("math.ceil(cap / rate)"),
                "the bucket TTL must cover the full refill window"
            );
            assert!(
                script.contains("redis.call('PERSIST', key)"),
                "a rate=0 burst-only bucket must not expire after an idle lease window"
            );
        }
        for script in [ACQUIRE_LUA, QUEUE_POLL_LUA] {
            assert!(script.contains("redis.call('EXPIRE', KEYS[2], ttl)"));
            assert!(script.contains("redis.call('HGET', KEYS[4], 'epoch')"));
        }
        assert!(HEARTBEAT_LUA.contains("redis.call('EXPIRE', KEYS[2], ttl)"));
    }

    /// 队列轮询在 epoch 镜像缺失时不得授予：旧 epoch 排队者在屏障期不能绕过镜像校验。
    #[test]
    fn queue_poll_requires_a_matching_epoch_mirror() {
        assert!(
            QUEUE_POLL_LUA.contains("if mirror ~= epoch then"),
            "queue_poll must reject a missing or mismatched epoch mirror"
        );
        assert!(
            !QUEUE_POLL_LUA.contains("if mirror and mirror ~= epoch then"),
            "a missing mirror must not be treated as a valid epoch"
        );
        assert!(
            QUEUE_POLL_LUA.contains(
                "redis.call('ZREM', KEYS[3], session)\n  return {0, 0, 'epoch_mismatch', 0}"
            ),
            "an epoch mismatch during polling must dequeue the waiter and reject"
        );
        assert!(SET_EPOCH_MIRROR_LUA.contains("redis.call('HSET', KEYS[1], 'epoch', ARGV[1])"));
        assert!(SET_EPOCH_MIRROR_LUA.contains("redis.call('EXPIRE', KEYS[1], ARGV[2])"));
    }

    /// epoch 缺失安装全局唯一的新值（Redis TIME 微秒 + SET NX），不再用会重置到 1 的 INCR。
    #[test]
    fn epoch_install_is_unique_and_atomic() {
        assert!(!EPOCH_CHECK_LUA.contains("'INCR'"));
        assert!(EPOCH_CHECK_LUA.contains("redis.call('TIME')"));
        assert!(EPOCH_CHECK_LUA.contains("1000000"));
        assert!(EPOCH_CHECK_LUA.contains("redis.call('SET', KEYS[1], candidate, 'NX')"));
    }
}
