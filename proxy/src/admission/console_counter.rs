//! console-redirect 入口的认证失败计数：独立的来源 IP 维。
//!
//! console 入口没有口令校验，控制台回执也只有成功结果：用户放弃、控制台变慢、连接池整点
//! 超时都表现为「确认超时」。这类失败不是口令错误，因此：
//!
//! - 计数写独立共享键 `lb:authfail:console:ip:<ip>`，**不写**口令失败维 `lb:authfail:ip:<ip>`；
//! - 判定用独立阈值（进程参数 `--admission-auth-console-per-ip-failures-per-min`，默认 30），
//!   不借用口令失败维的 10/min——一轮连接池整点超时会同时产生十几条确认超时，混进口令失败维
//!   会把同一 NAT 出口上口令正确的 TCP 连接在认证前一起拒掉；
//! - 窗口语义与口令失败维一致：60s 固定窗口（首次失败起算），跨副本经共享 Redis 聚合。
//!
//! 本地水位与口令失败维共用同一张水位表（[`FailureWatermarks`]），只是键不同
//! （[`WatermarkKey::ConsoleIp`]），因此表容量、窗口清扫与共享剩余寿命合并都是同一套实现。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::admission::shared_redis::RedisAuthFailWriter;
use crate::auth::failure_guard::{FailureWatermarks, WatermarkKey};

/// 1s 回读观测集合的条目上限（超出按登记时间淘汰最旧的一条）。
const MAX_OBSERVED_IPS: usize = 1024;

/// 共享 console 计数的回读端口：生产实现是 [`RedisAuthFailWriter`]，单测注入内存替身。
///
/// 异步方法用 boxed future 是为了可作 trait object（生产只持有 `Arc<dyn ConsoleSharedRead>`）。
pub(crate) trait ConsoleSharedRead: Send + Sync {
    fn read_console_counts<'a>(
        &'a self,
        ips: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Option<Vec<(u32, Option<u64>)>>> + Send + 'a>>;
}

impl ConsoleSharedRead for RedisAuthFailWriter {
    fn read_console_counts<'a>(
        &'a self,
        ips: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Option<Vec<(u32, Option<u64>)>>> + Send + 'a>> {
        Box::pin(RedisAuthFailWriter::read_console_counts(self, ips))
    }
}

/// console 入口认证失败预算：记账（本地水位 + 共享键）与判定输入。
pub(crate) struct ConsoleFailureCounter {
    /// 与口令失败维共用同一张水位表，只用 `ConsoleIp` 键。
    watermarks: FailureWatermarks,
    /// console 入口来源 IP 维的阈值（原子量承载，运行参数快照热调时换入共享句柄）。
    limit: Arc<AtomicU32>,
    /// 共享 Redis 写入器（None = 本地账本，只在本副本内累计）。
    writer: Option<Arc<RedisAuthFailWriter>>,
    /// 1s 回读的共享计数来源（生产与 `writer` 是同一个 Redis 写入器）。
    reader: Option<Arc<dyn ConsoleSharedRead>>,
    /// 1s 回读的键（值 = 最近一次判定/记账引用的时刻；超过 2×窗口未引用即清理）。
    observed: parking_lot::Mutex<HashMap<String, tokio::time::Instant>>,
}

impl ConsoleFailureCounter {
    pub(crate) fn new(watermarks: FailureWatermarks, limit: u32) -> Self {
        Self {
            watermarks,
            limit: Arc::new(AtomicU32::new(limit)),
            writer: None,
            reader: None,
            observed: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    /// console 入口的来源 IP 阈值（当前生效值，热调后即时变化）。
    pub(crate) fn limit(&self) -> u32 {
        self.limit.load(Ordering::Acquire)
    }

    /// 装配期接上运行参数热调的阈值句柄：此后判定读共享原子量，改快照即改阈值。
    pub(crate) fn set_limit_handle(&mut self, limit: Arc<AtomicU32>) {
        self.limit = limit;
    }

    /// 装配期注入共享写入器（与口令失败维共用同一个写入器实例）。
    pub(crate) fn set_writer(&mut self, writer: Arc<RedisAuthFailWriter>) {
        let reader: Arc<dyn ConsoleSharedRead> = writer.clone();
        self.reader = Some(reader);
        self.writer = Some(writer);
    }

    /// 单测注入共享计数来源（Redis 不可用时构造不了真实共享计数）。
    #[cfg(test)]
    pub(crate) fn set_shared_reader(&mut self, reader: Arc<dyn ConsoleSharedRead>) {
        self.reader = Some(reader);
    }

    /// 记一次 console 入口的认证失败：本地水位 +1 并写独立共享键，返回记账后的计数。
    ///
    /// 返回值供失败响应路径计算渐进退避（与口令失败同一套退避公式，只是计数来源不同）。
    pub(crate) fn record(&self, ip: &str) -> u32 {
        if let Some(writer) = self.writer.as_ref() {
            writer.record_console_ip(ip);
        }
        self.observe(ip);
        self.watermarks.bump(&WatermarkKey::console_ip(ip))
    }

    /// 当前窗口内的 console 失败计数（判定输入，零 Redis）。
    pub(crate) fn count(&self, ip: &str) -> u32 {
        self.watermarks.get(&WatermarkKey::console_ip(ip))
    }

    /// 登记本次判定引用的来源 IP（1s 刷新按此集合回读共享计数）。
    ///
    /// 判定路径必须登记：只在本副本失败记账时登记，会让「本副本没记过失败的 IP」读不到
    /// 其它副本写下的共享 console 水位，重启或扩缩容后的新副本据此放行已超限的来源。
    pub(crate) fn register(&self, ip: &str) {
        self.observe(ip);
    }

    /// 登记本次引用的来源 IP（1s 刷新按此集合回读共享计数）。
    fn observe(&self, ip: &str) {
        let now = tokio::time::Instant::now();
        let mut observed = self.observed.lock();
        if !observed.contains_key(ip) && observed.len() >= MAX_OBSERVED_IPS {
            if let Some(oldest) = observed
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(ip, _)| ip.clone())
            {
                observed.remove(&oldest);
            }
        }
        observed.insert(ip.to_owned(), now);
    }

    /// 1s 刷新：回读共享 console 计数并合并进本地水位（取 `max(local, shared)`，不相加）。
    ///
    /// 合并条目按共享键剩余 TTL 继承窗口起点，本地条目不会比共享键活得更久。未接共享 Redis
    /// 时只清理观测集合。
    pub(crate) async fn refresh_from_shared(&self) {
        let now = tokio::time::Instant::now();
        let max_age = self.watermarks.window_len().saturating_mul(2);
        let ips: Vec<String> = {
            let mut observed = self.observed.lock();
            observed.retain(|_, at| now.saturating_duration_since(*at) < max_age);
            observed.keys().cloned().collect()
        };
        let Some(reader) = self.reader.as_ref() else {
            return;
        };
        if ips.is_empty() {
            return;
        }
        let Some(counts) = reader.read_console_counts(&ips).await else {
            return;
        };
        for (ip, (count, ttl_ms)) in ips.iter().zip(counts) {
            let key = WatermarkKey::console_ip(ip);
            if count > self.count(ip) {
                self.watermarks
                    .set_from_shared(key, count, ttl_ms.map(Duration::from_millis));
            }
        }
    }

    /// 回读观测集合长度（用例断言过期清理）。
    #[cfg(test)]
    pub(crate) fn observed_len_for_test(&self) -> usize {
        self.observed.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{ConsoleFailureCounter, ConsoleSharedRead};
    use crate::auth::failure_guard::{FailureWatermarks, WatermarkKey};

    fn counter(limit: u32) -> ConsoleFailureCounter {
        ConsoleFailureCounter::new(FailureWatermarks::new(Duration::from_secs(60)), limit)
    }

    /// 内存版共享计数：所有 IP 都返回同一个值（真实 Redis 在单测里不可用）。
    struct FixedSharedCounts(u32);

    impl ConsoleSharedRead for FixedSharedCounts {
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

    /// 记账进 console 独立维：同一 IP 的口令失败维计数不受影响。
    #[test]
    fn recording_keeps_the_password_dimension_untouched() {
        let counter = counter(30);
        assert_eq!(counter.record("10.0.0.7"), 1);
        assert_eq!(counter.count("10.0.0.7"), 1);
        assert_eq!(
            counter.watermarks.get(&WatermarkKey::ip("10.0.0.7")),
            0,
            "console confirmations must not write the password-failure IP dimension"
        );
    }

    /// 观测集合按 2×窗口清理：唯一来源 IP 的登记项不会单调增长。
    #[tokio::test(start_paused = true)]
    async fn observed_ips_are_pruned_after_two_windows() {
        let counter = counter(30);
        counter.record("10.0.0.7");
        assert_eq!(counter.observed_len_for_test(), 1);
        tokio::time::advance(Duration::from_secs(121)).await;
        counter.refresh_from_shared().await;
        assert_eq!(counter.observed_len_for_test(), 0);
    }

    /// 判定路径调用 `register` 后，1s 回读会把共享 console 计数合并进本地水位。
    ///
    /// 只在本副本失败记账时登记观测键，本副本从未记过失败的 IP 就不在回读集合里，
    /// 共享键已超阈值的来源仍被放行。
    #[tokio::test(start_paused = true)]
    async fn register_makes_the_shared_count_visible_on_the_judgement_path() {
        let mut counter = counter(30);
        counter.set_shared_reader(Arc::new(FixedSharedCounts(30)));

        // 本副本没有任何本地失败。
        assert_eq!(counter.count("10.0.0.7"), 0);
        counter.register("10.0.0.7");
        counter.refresh_from_shared().await;
        assert_eq!(
            counter.count("10.0.0.7"),
            30,
            "the 1s readback must merge the shared console count for a registered IP"
        );
    }
}
