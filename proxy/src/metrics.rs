use std::sync::{Arc, OnceLock};

use lasso::ThreadedRodeo;
use measured::label::{
    FixedCardinalitySet, LabelGroupSet, LabelGroupVisitor, LabelName, LabelSet, LabelValue,
    StaticLabelSet,
};
use measured::metric::group::Encoding;
use measured::metric::histogram::Thresholds;
use measured::metric::name::MetricName;
use measured::{
    Counter, CounterVec, FixedCardinalityLabel, Gauge, GaugeVec, Histogram, HistogramVec,
    LabelGroup, MetricGroup,
};
use metrics::{CounterPairAssoc, CounterPairVec, HyperLogLogVec, InfoMetric};
use tokio::time::{self, Instant};

use crate::control_plane::messages::ColdStartInfo;
use crate::error::ErrorKind;

#[derive(MetricGroup)]
#[metric(new())]
pub struct Metrics {
    #[metric(namespace = "proxy")]
    #[metric(init = ProxyMetrics::new())]
    pub proxy: ProxyMetrics,

    #[metric(namespace = "wake_compute_lock")]
    pub wake_compute_lock: ApiLockMetrics,

    #[metric(namespace = "service")]
    pub service: ServiceMetrics,

    #[metric(namespace = "cache")]
    pub cache: CacheMetrics,

    /// 抗滥用准入：未认证并发、握手预算、认证失败预算与 Redis 观测的指标组。除拒绝计数的
    /// 库级 `db_id` 外标签全部固定枚举，角色名与来源 IP 不进标签。
    #[metric(flatten)]
    pub admission: AdmissionMetrics,
}

impl Metrics {
    #[track_caller]
    pub fn get() -> &'static Self {
        static SELF: OnceLock<Metrics> = OnceLock::new();

        SELF.get_or_init(|| {
            let mut metrics = Metrics::new();

            metrics.proxy.errors_total.init_all_dense();
            metrics.proxy.redis_errors_total.init_all_dense();
            metrics.proxy.redis_events_count.init_all_dense();
            metrics.proxy.retries_metric.init_all_dense();
            metrics.proxy.connection_failures_total.init_all_dense();
            metrics.admission.init_dense();

            metrics
        })
    }
}

#[derive(MetricGroup)]
#[metric(new())]
pub struct ProxyMetrics {
    #[metric(flatten)]
    pub db_connections: CounterPairVec<NumDbConnectionsGauge>,
    #[metric(flatten)]
    pub client_connections: CounterPairVec<NumClientConnectionsGauge>,
    #[metric(flatten)]
    pub connection_requests: CounterPairVec<NumConnectionRequestsGauge>,
    #[metric(flatten)]
    pub http_endpoint_pools: HttpEndpointPools,
    #[metric(flatten)]
    pub cancel_channel_size: CounterPairVec<CancelChannelSizeGauge>,

    /// Time it took for proxy to establish a connection to the compute endpoint.
    // largest bucket = 2^16 * 0.5ms = 32s
    #[metric(metadata = Thresholds::exponential_buckets(0.0005, 2.0))]
    pub compute_connection_latency_seconds: HistogramVec<ComputeConnectionLatencySet, 16>,

    /// Time it took for proxy to receive a response from control plane.
    #[metric(
        // largest bucket = 2^16 * 0.2ms = 13s
        metadata = Thresholds::exponential_buckets(0.0002, 2.0),
    )]
    pub console_request_latency: HistogramVec<ConsoleRequestSet, 16>,

    /// Size of the HTTP request body lengths.
    // smallest bucket = 16 bytes
    // largest bucket = 4^12 * 16 bytes = 256MB
    #[metric(metadata = Thresholds::exponential_buckets(16.0, 4.0))]
    pub http_conn_content_length_bytes: HistogramVec<StaticLabelSet<HttpDirection>, 12>,

    /// Time it takes to reclaim unused connection pools.
    #[metric(metadata = Thresholds::exponential_buckets(1e-6, 2.0))]
    pub http_pool_reclaimation_lag_seconds: Histogram<16>,

    /// Number of opened connections to a database.
    pub http_pool_opened_connections: Gauge,

    /// Number of allowed ips
    #[metric(metadata = Thresholds::with_buckets([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 10.0, 20.0, 50.0, 100.0]))]
    pub allowed_ips_number: Histogram<10>,

    /// Number of allowed VPC endpoints IDs
    #[metric(metadata = Thresholds::with_buckets([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 10.0, 20.0, 50.0, 100.0]))]
    pub allowed_vpc_endpoint_ids: Histogram<10>,

    /// Number of connections, by the method we used to determine the endpoint.
    pub accepted_connections_by_sni: CounterVec<SniSet>,

    /// Number of connection failures (per kind).
    pub connection_failures_total: CounterVec<StaticLabelSet<ConnectionFailureKind>>,

    /// Number of wake-up failures (per kind).
    pub connection_failures_breakdown: CounterVec<ConnectionFailuresBreakdownSet>,

    /// Number of bytes sent/received between all clients and backends.
    pub io_bytes: CounterVec<StaticLabelSet<Direction>>,

    /// Number of IO errors while logging.
    pub logging_errors_count: Counter,

    /// Number of errors by a given classification.
    pub errors_total: CounterVec<StaticLabelSet<crate::error::ErrorKind>>,

    /// Number of cancellation requests (per found/not_found).
    pub cancellation_requests_total: CounterVec<CancellationRequestSet>,

    /// Number of errors by a given classification
    pub redis_errors_total: CounterVec<RedisErrorsSet>,

    /// Number of TLS handshake failures
    pub tls_handshake_failures: Counter,

    /// Number of SHA 256 rounds executed.
    pub sha_rounds: Counter,

    /// HLL approximate cardinality of endpoints that are connecting
    pub connecting_endpoints: HyperLogLogVec<StaticLabelSet<Protocol>, 32>,

    /// Number of endpoints affected by errors of a given classification
    pub endpoints_affected_by_errors: HyperLogLogVec<StaticLabelSet<crate::error::ErrorKind>, 32>,

    /// Number of retries (per outcome, per retry_type).
    #[metric(metadata = Thresholds::with_buckets([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]))]
    pub retries_metric: HistogramVec<RetriesMetricSet, 9>,

    /// Number of events consumed from redis (per event type).
    pub redis_events_count: CounterVec<StaticLabelSet<RedisEventsCount>>,

    #[metric(namespace = "connect_compute_lock")]
    pub connect_compute_lock: ApiLockMetrics,

    #[metric(namespace = "scram_pool")]
    pub scram_pool: OnceLockWrapper<Arc<ThreadPoolMetrics>>,
}

/// A Wrapper over [`OnceLock`] to implement [`MetricGroup`].
pub struct OnceLockWrapper<T>(pub OnceLock<T>);

impl<T> Default for OnceLockWrapper<T> {
    fn default() -> Self {
        Self(OnceLock::new())
    }
}

impl<Enc: Encoding, T: MetricGroup<Enc>> MetricGroup<Enc> for OnceLockWrapper<T> {
    fn collect_group_into(&self, enc: &mut Enc) -> Result<(), Enc::Err> {
        if let Some(inner) = self.0.get() {
            inner.collect_group_into(enc)?;
        }
        Ok(())
    }
}

#[derive(MetricGroup)]
#[metric(new())]
pub struct ApiLockMetrics {
    /// Number of semaphores registered in this api lock
    pub semaphores_registered: Counter,
    /// Number of semaphores unregistered in this api lock
    pub semaphores_unregistered: Counter,
    /// Time it takes to reclaim unused semaphores in the api lock
    #[metric(metadata = Thresholds::exponential_buckets(1e-6, 2.0))]
    pub reclamation_lag_seconds: Histogram<16>,
    /// Time it takes to acquire a semaphore lock
    #[metric(metadata = Thresholds::exponential_buckets(1e-4, 2.0))]
    pub semaphore_acquire_seconds: Histogram<16>,
}

impl Default for ApiLockMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
#[label(singleton = "direction")]
pub enum HttpDirection {
    Request,
    Response,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
#[label(singleton = "direction")]
pub enum Direction {
    Tx,
    Rx,
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "protocol")]
pub enum Protocol {
    Http,
    Ws,
    Tcp,
    SniRouter,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Http => "http",
            Protocol::Ws => "ws",
            Protocol::Tcp => "tcp",
            Protocol::SniRouter => "sni_router",
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
pub enum Bool {
    True,
    False,
}

#[derive(LabelGroup)]
#[label(set = ConsoleRequestSet)]
pub struct ConsoleRequest<'a> {
    #[label(dynamic_with = ThreadedRodeo, default)]
    pub request: &'a str,
}

#[derive(MetricGroup, Default)]
pub struct HttpEndpointPools {
    /// Number of endpoints we have registered pools for
    pub http_pool_endpoints_registered_total: Counter,
    /// Number of endpoints we have unregistered pools for
    pub http_pool_endpoints_unregistered_total: Counter,
}

pub struct HttpEndpointPoolsGuard<'a> {
    dec: &'a Counter,
}

impl Drop for HttpEndpointPoolsGuard<'_> {
    fn drop(&mut self) {
        self.dec.inc();
    }
}

impl HttpEndpointPools {
    pub fn guard(&self) -> HttpEndpointPoolsGuard<'_> {
        self.http_pool_endpoints_registered_total.inc();
        HttpEndpointPoolsGuard {
            dec: &self.http_pool_endpoints_unregistered_total,
        }
    }
}
pub struct NumDbConnectionsGauge;
impl CounterPairAssoc for NumDbConnectionsGauge {
    const INC_NAME: &'static MetricName = MetricName::from_str("opened_db_connections_total");
    const DEC_NAME: &'static MetricName = MetricName::from_str("closed_db_connections_total");
    const INC_HELP: &'static str = "Number of opened connections to a database.";
    const DEC_HELP: &'static str = "Number of closed connections to a database.";
    type LabelGroupSet = StaticLabelSet<Protocol>;
}
pub type NumDbConnectionsGuard<'a> = metrics::MeasuredCounterPairGuard<'a, NumDbConnectionsGauge>;

pub struct NumClientConnectionsGauge;
impl CounterPairAssoc for NumClientConnectionsGauge {
    const INC_NAME: &'static MetricName = MetricName::from_str("opened_client_connections_total");
    const DEC_NAME: &'static MetricName = MetricName::from_str("closed_client_connections_total");
    const INC_HELP: &'static str = "Number of opened connections from a client.";
    const DEC_HELP: &'static str = "Number of closed connections from a client.";
    type LabelGroupSet = StaticLabelSet<Protocol>;
}
pub type NumClientConnectionsGuard<'a> =
    metrics::MeasuredCounterPairGuard<'a, NumClientConnectionsGauge>;

pub struct NumConnectionRequestsGauge;
impl CounterPairAssoc for NumConnectionRequestsGauge {
    const INC_NAME: &'static MetricName = MetricName::from_str("accepted_connections_total");
    const DEC_NAME: &'static MetricName = MetricName::from_str("closed_connections_total");
    const INC_HELP: &'static str = "Number of client connections accepted.";
    const DEC_HELP: &'static str = "Number of client connections closed.";
    type LabelGroupSet = StaticLabelSet<Protocol>;
}
pub type NumConnectionRequestsGuard<'a> =
    metrics::MeasuredCounterPairGuard<'a, NumConnectionRequestsGauge>;

pub struct CancelChannelSizeGauge;
impl CounterPairAssoc for CancelChannelSizeGauge {
    const INC_NAME: &'static MetricName = MetricName::from_str("opened_msgs_cancel_channel_total");
    const DEC_NAME: &'static MetricName = MetricName::from_str("closed_msgs_cancel_channel_total");
    const INC_HELP: &'static str = "Number of processing messages in the cancellation channel.";
    const DEC_HELP: &'static str = "Number of closed messages in the cancellation channel.";
    type LabelGroupSet = StaticLabelSet<RedisMsgKind>;
}
pub type CancelChannelSizeGuard<'a> = metrics::MeasuredCounterPairGuard<'a, CancelChannelSizeGauge>;

#[derive(LabelGroup)]
#[label(set = ComputeConnectionLatencySet)]
pub struct ComputeConnectionLatencyGroup {
    protocol: Protocol,
    cold_start_info: ColdStartInfo,
    outcome: ConnectOutcome,
    excluded: LatencyExclusions,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
pub enum LatencyExclusions {
    Client,
    ClientAndCplane,
    ClientCplaneCompute,
    ClientCplaneComputeRetry,
}

#[derive(LabelGroup)]
#[label(set = SniSet)]
pub struct SniGroup {
    pub protocol: Protocol,
    pub kind: SniKind,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
pub enum SniKind {
    /// Domain name based routing. SNI for libpq/websockets. Host for HTTP
    Sni,
    /// Metadata based routing. `options` for libpq/websockets. Header for HTTP
    NoSni,
    /// Metadata based routing, using the password field.
    PasswordHack,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
#[label(singleton = "kind")]
pub enum ConnectionFailureKind {
    ComputeCached,
    ComputeUncached,
}

#[derive(LabelGroup)]
#[label(set = ConnectionFailuresBreakdownSet)]
pub struct ConnectionFailuresBreakdownGroup {
    pub kind: ErrorKind,
    pub retry: Bool,
}

#[derive(LabelGroup, Copy, Clone)]
#[label(set = RedisErrorsSet)]
pub struct RedisErrors<'a> {
    #[label(dynamic_with = ThreadedRodeo, default)]
    pub channel: &'a str,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
pub enum CancellationOutcome {
    NotFound,
    Found,
    RateLimitExceeded,
}

#[derive(LabelGroup)]
#[label(set = CancellationRequestSet)]
pub struct CancellationRequest {
    pub kind: CancellationOutcome,
}

#[derive(Clone, Copy)]
pub enum Waiting {
    Cplane,
    Client,
    Compute,
    RetryTimeout,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
#[label(singleton = "kind")]
#[allow(clippy::enum_variant_names)]
pub enum RedisMsgKind {
    Set,
    Get,
    Expire,
    HGet,
}

#[derive(Default, Clone)]
pub struct LatencyAccumulated {
    pub cplane: time::Duration,
    pub client: time::Duration,
    pub compute: time::Duration,
    pub retry: time::Duration,
}

impl std::fmt::Display for LatencyAccumulated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "client: {}, cplane: {}, compute: {}, retry: {}",
            self.client.as_micros(),
            self.cplane.as_micros(),
            self.compute.as_micros(),
            self.retry.as_micros()
        )
    }
}

pub struct LatencyTimer {
    // time since the stopwatch was started
    start: time::Instant,
    // time since the stopwatch was stopped
    stop: Option<time::Instant>,
    // accumulated time on the stopwatch
    accumulated: LatencyAccumulated,
    // label data
    protocol: Protocol,
    cold_start_info: ColdStartInfo,
    outcome: ConnectOutcome,

    skip_reporting: bool,
}

impl LatencyTimer {
    pub fn new(protocol: Protocol) -> Self {
        Self {
            start: time::Instant::now(),
            stop: None,
            accumulated: LatencyAccumulated::default(),
            protocol,
            cold_start_info: ColdStartInfo::Unknown,
            // assume failed unless otherwise specified
            outcome: ConnectOutcome::Failed,
            skip_reporting: false,
        }
    }

    pub(crate) fn noop(protocol: Protocol) -> Self {
        Self {
            start: time::Instant::now(),
            stop: None,
            accumulated: LatencyAccumulated::default(),
            protocol,
            cold_start_info: ColdStartInfo::Unknown,
            // assume failed unless otherwise specified
            outcome: ConnectOutcome::Failed,
            skip_reporting: true,
        }
    }

    pub fn unpause(&mut self, start: Instant, waiting_for: Waiting) {
        let dur = start.elapsed();
        match waiting_for {
            Waiting::Cplane => self.accumulated.cplane += dur,
            Waiting::Client => self.accumulated.client += dur,
            Waiting::Compute => self.accumulated.compute += dur,
            Waiting::RetryTimeout => self.accumulated.retry += dur,
        }
    }

    pub fn cold_start_info(&mut self, cold_start_info: ColdStartInfo) {
        self.cold_start_info = cold_start_info;
    }

    pub fn success(&mut self) {
        // stop the stopwatch and record the time that we have accumulated
        self.stop = Some(time::Instant::now());

        // success
        self.outcome = ConnectOutcome::Success;
    }

    pub fn accumulated(&self) -> LatencyAccumulated {
        self.accumulated.clone()
    }
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
pub enum ConnectOutcome {
    Success,
    Failed,
}

impl Drop for LatencyTimer {
    fn drop(&mut self) {
        if self.skip_reporting {
            return;
        }

        let duration = self
            .stop
            .unwrap_or_else(time::Instant::now)
            .duration_since(self.start);

        let metric = &Metrics::get().proxy.compute_connection_latency_seconds;

        // Excluding client communication from the accumulated time.
        metric.observe(
            ComputeConnectionLatencyGroup {
                protocol: self.protocol,
                cold_start_info: self.cold_start_info,
                outcome: self.outcome,
                excluded: LatencyExclusions::Client,
            },
            duration
                .saturating_sub(self.accumulated.client)
                .as_secs_f64(),
        );

        // Exclude client and cplane communication from the accumulated time.
        let accumulated_total = self.accumulated.client + self.accumulated.cplane;
        metric.observe(
            ComputeConnectionLatencyGroup {
                protocol: self.protocol,
                cold_start_info: self.cold_start_info,
                outcome: self.outcome,
                excluded: LatencyExclusions::ClientAndCplane,
            },
            duration.saturating_sub(accumulated_total).as_secs_f64(),
        );

        // Exclude client, cplane, compute communication from the accumulated time.
        let accumulated_total =
            self.accumulated.client + self.accumulated.cplane + self.accumulated.compute;
        metric.observe(
            ComputeConnectionLatencyGroup {
                protocol: self.protocol,
                cold_start_info: self.cold_start_info,
                outcome: self.outcome,
                excluded: LatencyExclusions::ClientCplaneCompute,
            },
            duration.saturating_sub(accumulated_total).as_secs_f64(),
        );

        // Exclude client, cplane, compute, retry communication from the accumulated time.
        let accumulated_total = self.accumulated.client
            + self.accumulated.cplane
            + self.accumulated.compute
            + self.accumulated.retry;
        metric.observe(
            ComputeConnectionLatencyGroup {
                protocol: self.protocol,
                cold_start_info: self.cold_start_info,
                outcome: self.outcome,
                excluded: LatencyExclusions::ClientCplaneComputeRetry,
            },
            duration.saturating_sub(accumulated_total).as_secs_f64(),
        );
    }
}

impl From<bool> for Bool {
    fn from(value: bool) -> Self {
        if value { Bool::True } else { Bool::False }
    }
}

#[derive(LabelGroup)]
#[label(set = RetriesMetricSet)]
pub struct RetriesMetricGroup {
    pub outcome: ConnectOutcome,
    pub retry_type: RetryType,
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
pub enum RetryType {
    WakeCompute,
    ConnectToCompute,
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "event")]
pub enum RedisEventsCount {
    EndpointCreated,
    BranchCreated,
    ProjectCreated,
    CancelSession,
    InvalidateRole,
    InvalidateEndpoint,
    InvalidateProject,
    InvalidateProjects,
    InvalidateOrg,
}

pub struct ThreadPoolWorkers(usize);
#[derive(Copy, Clone)]
pub struct ThreadPoolWorkerId(pub usize);

impl LabelValue for ThreadPoolWorkerId {
    fn visit<V: measured::label::LabelVisitor>(&self, v: V) -> V::Output {
        v.write_int(self.0 as i64)
    }
}

impl LabelGroup for ThreadPoolWorkerId {
    fn visit_values(&self, v: &mut impl measured::label::LabelGroupVisitor) {
        v.write_value(LabelName::from_str("worker"), self);
    }
}

impl LabelGroupSet for ThreadPoolWorkers {
    type Group<'a> = ThreadPoolWorkerId;

    fn cardinality(&self) -> Option<usize> {
        Some(self.0)
    }

    fn encode_dense(&self, value: Self::Unique) -> Option<usize> {
        Some(value)
    }

    fn decode_dense(&self, value: usize) -> Self::Group<'_> {
        ThreadPoolWorkerId(value)
    }

    type Unique = usize;

    fn encode(&self, value: Self::Group<'_>) -> Option<Self::Unique> {
        Some(value.0)
    }

    fn decode(&self, value: &Self::Unique) -> Self::Group<'_> {
        ThreadPoolWorkerId(*value)
    }
}

impl LabelSet for ThreadPoolWorkers {
    type Value<'a> = ThreadPoolWorkerId;

    fn dynamic_cardinality(&self) -> Option<usize> {
        Some(self.0)
    }

    fn encode(&self, value: Self::Value<'_>) -> Option<usize> {
        (value.0 < self.0).then_some(value.0)
    }

    fn decode(&self, value: usize) -> Self::Value<'_> {
        ThreadPoolWorkerId(value)
    }
}

impl FixedCardinalitySet for ThreadPoolWorkers {
    fn cardinality(&self) -> usize {
        self.0
    }
}

#[derive(MetricGroup)]
#[metric(new(workers: usize))]
pub struct ThreadPoolMetrics {
    #[metric(init = CounterVec::with_label_set(ThreadPoolWorkers(workers)))]
    pub worker_task_turns_total: CounterVec<ThreadPoolWorkers>,
    #[metric(init = CounterVec::with_label_set(ThreadPoolWorkers(workers)))]
    pub worker_task_skips_total: CounterVec<ThreadPoolWorkers>,
}

#[derive(MetricGroup, Default)]
pub struct ServiceMetrics {
    pub info: InfoMetric<ServiceInfo>,
}

#[derive(Default)]
pub struct ServiceInfo {
    pub state: ServiceState,
}

impl ServiceInfo {
    pub const fn running() -> Self {
        ServiceInfo {
            state: ServiceState::Running,
        }
    }

    pub const fn terminating() -> Self {
        ServiceInfo {
            state: ServiceState::Terminating,
        }
    }
}

impl LabelGroup for ServiceInfo {
    fn visit_values(&self, v: &mut impl LabelGroupVisitor) {
        const STATE: &LabelName = LabelName::from_str("state");
        v.write_value(STATE, &self.state);
    }
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug, Default)]
#[label(singleton = "state")]
pub enum ServiceState {
    #[default]
    Init,
    Running,
    Terminating,
}

#[derive(MetricGroup)]
#[metric(new())]
pub struct CacheMetrics {
    /// The capacity of the cache
    pub capacity: GaugeVec<StaticLabelSet<CacheKind>>,
    /// The total number of entries inserted into the cache
    pub inserted_total: CounterVec<StaticLabelSet<CacheKind>>,
    /// The total number of entries removed from the cache
    pub evicted_total: CounterVec<CacheEvictionSet>,
    /// The total number of cache requests
    pub request_total: CounterVec<CacheOutcomeSet>,
}

impl Default for CacheMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "cache")]
pub enum CacheKind {
    NodeInfo,
    ProjectInfoEndpoints,
    ProjectInfoRoles,
    Schema,
    Pbkdf2,
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
pub enum CacheRemovalCause {
    Expired,
    Explicit,
    Replaced,
    Size,
}

#[derive(LabelGroup)]
#[label(set = CacheEvictionSet)]
pub struct CacheEviction {
    pub cache: CacheKind,
    pub cause: CacheRemovalCause,
}

#[derive(FixedCardinalityLabel, Copy, Clone)]
pub enum CacheOutcome {
    Hit,
    Miss,
}

#[derive(LabelGroup)]
#[label(set = CacheOutcomeSet)]
pub struct CacheOutcomeGroup {
    pub cache: CacheKind,
    pub outcome: CacheOutcome,
}

// ------------------------------------------- 抗滥用准入（并发与预算限制、拒绝与退避、Redis 观测）

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "scope")]
pub enum AdmissionKillSwitchScope {
    Global,
    Db,
}

impl AdmissionKillSwitchScope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Db => "db",
        }
    }
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "result")]
pub enum AdmissionResult {
    Granted,
    Rejected,
}

/// 入站连接状态的连接状态标签（`link_state`）。
#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "link_state")]
pub enum LinkState {
    Unauth,
    AuthDone,
}

/// Redis 失败比的 Redis 失败原因（目录 `reason` 维度：域内值只有 `timeout` 与 `redis_error`）。
/// 当前实现把脚本超时归 `timeout`，其余命令/连接错误归 `redis_error`。
#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "reason")]
pub enum RedisFailureReason {
    Timeout,
    RedisError,
}

/// wake_compute 请求结果（`success`/`error`/`fail`，与目录 `result` 值域并集）。
#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "result")]
pub enum WakeComputeResult {
    Success,
    Error,
    Fail,
}

/// 拒绝计数拒绝计数标签组：`reason` + 库级 `db_id`（动态标签；取值经
/// `admission::db_label` 净化并封顶——库未确定或不合法时落 `-`，超出取值域归 `other`；
/// 角色名与来源 IP 不进标签）。
#[derive(LabelGroup, Copy, Clone)]
#[label(set = AdmissionRejectedSet)]
pub struct AdmissionRejected<'a> {
    pub reason: AdmissionRejectReason,
    #[label(dynamic_with = ThreadedRodeo, default)]
    pub db_id: &'a str,
}

/// 拒绝计数/准入结果计数的拒绝原因标签。
#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "reason")]
pub enum AdmissionRejectReason {
    UnauthLimit,
    HandshakeBudget,
    AuthFailed,
    ConnQuotaExhausted,
    ConnQuotaQueueTimeout,
    ConnQuotaRateLimited,
    ConnQuotaWakeLimited,
    ConnQuotaBarrier,
}

impl AdmissionRejectReason {
    pub(crate) fn from_reason(reason: crate::admission::RejectReason) -> Self {
        use crate::admission::RejectReason;
        match reason {
            RejectReason::UnauthLimit => Self::UnauthLimit,
            RejectReason::HandshakeBudget => Self::HandshakeBudget,
            RejectReason::AuthFailed => Self::AuthFailed,
            RejectReason::ConnQuotaExhausted => Self::ConnQuotaExhausted,
            RejectReason::ConnQuotaQueueTimeout => Self::ConnQuotaQueueTimeout,
            RejectReason::ConnQuotaRateLimited => Self::ConnQuotaRateLimited,
            RejectReason::ConnQuotaWakeLimited => Self::ConnQuotaWakeLimited,
            RejectReason::ConnQuotaBarrier => Self::ConnQuotaBarrier,
        }
    }
}

/// 连接配额拒绝原因标签（`admission_conn_quota_rejected_total{reason}`）。
///
/// 取值与结构化事件字段 `conn_quota_reason` 同源（见 `conn_quota::QuotaReject::as_str`），
/// 是 `AdmissionRejectReason` 的 `conn_quota_*` 子集去掉前缀后的短名。
#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "reason")]
pub enum ConnQuotaRejectReason {
    #[label(rename = "queue_exhausted")]
    Exhausted,
    #[label(rename = "queue_timeout")]
    QueueTimeout,
    #[label(rename = "rate_limited")]
    RateLimited,
    #[label(rename = "wake_limited")]
    WakeLimited,
    Barrier,
}

impl ConnQuotaRejectReason {
    pub(crate) fn from_reason(reason: crate::admission::RejectReason) -> Self {
        use crate::admission::RejectReason;
        match reason {
            RejectReason::ConnQuotaExhausted => Self::Exhausted,
            RejectReason::ConnQuotaQueueTimeout => Self::QueueTimeout,
            RejectReason::ConnQuotaRateLimited => Self::RateLimited,
            RejectReason::ConnQuotaWakeLimited => Self::WakeLimited,
            _ => Self::Barrier,
        }
    }
}

/// 连接配额租约异常种类标签（`admission_conn_quota_lease_abnormal_total{kind}`）。
#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "kind")]
pub enum ConnQuotaLeaseAbnormal {
    #[label(rename = "epoch_mismatch")]
    EpochMismatch,
    #[label(rename = "heartbeat_failed")]
    HeartbeatFailed,
}

/// 连接配额活跃租约标签组：`pod_id` 是动态标签（本副本标识，来自 Pod 环境变量或主机名）。
#[derive(LabelGroup, Copy, Clone)]
#[label(set = ConnQuotaActiveSet)]
pub struct ConnQuotaActive<'a> {
    #[label(dynamic_with = ThreadedRodeo, default)]
    pub pod_id: &'a str,
}

#[derive(FixedCardinalityLabel, Clone, Copy, Debug)]
#[label(singleton = "dimension")]
pub enum AuthFailDimLabel {
    Ip,
    Role,
    Global,
    /// console-redirect 入口的来源 IP 维：与口令失败的 `ip` 维分开计数，
    /// 否则控制台确认超时会顶起 `auth_guard_throttle_total{dimension="ip"}`，
    /// 告警上看起来与口令喷洒完全一样。
    ConsoleIp,
}

impl AuthFailDimLabel {
    pub(crate) fn from_dimension(d: crate::auth::failure_guard::AuthFailDimension) -> Self {
        use crate::auth::failure_guard::AuthFailDimension;
        match d {
            AuthFailDimension::Ip => Self::Ip,
            AuthFailDimension::Role => Self::Role,
            AuthFailDimension::Global => Self::Global,
        }
    }

    /// 判定来源 + 命中维度的标签映射：console 入口的来源 IP 维落 `console_ip`，
    /// 其余（console 的角色/库维与 TCP 的三维）沿用维度名。
    pub(crate) fn from_source_dimension(
        source: crate::auth::failure_guard::IpFailureSource,
        d: crate::auth::failure_guard::AuthFailDimension,
    ) -> Self {
        use crate::auth::failure_guard::{AuthFailDimension, IpFailureSource};
        match (source, d) {
            (IpFailureSource::Console, AuthFailDimension::Ip) => Self::ConsoleIp,
            _ => Self::from_dimension(d),
        }
    }
}

/// 抗滥用准入指标组（并发与预算限制、拒绝与退避、Redis 与 wake_compute 观测）；租约与排队相关
/// 指标已下线）。
///
/// 除拒绝计数的库级 `db_id` 外，标签全部取固定枚举；`db_id` 由拒绝路径传库名（未认证并发上限尚无
/// StartupMessage 时传 `-`，握手预算与认证失败预算传 StartupMessage 的库名），取值在
/// [`record_rejection`] 里按白名单限长与取值域上限收敛。角色名与来源 IP 不进任何标签。
#[derive(MetricGroup)]
#[metric(new())]
pub struct AdmissionMetrics {
    /// 准入请求总数（granted/rejected）。
    pub admission_requests_total: CounterVec<StaticLabelSet<AdmissionResult>>,
    /// 准入拒绝总数（按 reason）。
    pub admission_rejected_total: CounterVec<AdmissionRejectedSet>,
    /// 握手分阶段耗时（tls/startup/auth）。
    #[metric(metadata = Thresholds::exponential_buckets(0.001, 2.0))]
    pub proxy_handshake_duration_seconds:
        HistogramVec<StaticLabelSet<crate::proxy::handshake_guard::HandshakeStage>, 16>,
    /// 按链路状态的入站连接数。
    ///
    /// `link_state` 两态口径（与 B 的值域一致）：
    /// - `unauth`：TCP 已接入、通过未认证并发上限，握手/认证尚未完成；
    /// - `auth_done`：握手完成、正在认证（认证结束即退出该状态）。
    pub proxy_inbound_connections: GaugeVec<StaticLabelSet<LinkState>>,
    /// wake_compute 请求数（按结果）。
    pub wake_compute_requests_total: CounterVec<StaticLabelSet<WakeComputeResult>>,
    /// wake_compute 拒绝比（0—100 整数百分比）。
    pub wake_compute_reject_ratio: Gauge,
    /// 认证退避次数（按维度）。
    pub proxy_auth_backoff_total: CounterVec<StaticLabelSet<AuthFailDimLabel>>,
    /// 认证失败预算节流次数（按维度；告警判据）。
    pub auth_guard_throttle_total: CounterVec<StaticLabelSet<AuthFailDimLabel>>,
    /// 停机开关状态：global 为全局键，db 为任一已登记库级键处于放通值。
    pub admission_kill_switch_enabled: GaugeVec<StaticLabelSet<AdmissionKillSwitchScope>>,
    /// 共享 Redis 命令失败率。
    pub admission_redis_failure_ratio: GaugeVec<StaticLabelSet<RedisFailureReason>>,
    /// 认证失败预算的水位表淘汰次数（满表降级：淘汰最旧条目以继续记账，见
    /// `auth::failure_guard` 的 `note_eviction`）。
    pub admission_watermark_evicted_total: Counter,
    /// console 入口确认后命中认证失败预算的次数（只记账、不终止当前连接）。
    ///
    /// 这些命中不落 [`Self::admission_rejected_total`]：连接在客户端看来已认证成功，
    /// 拒绝只对下一条连接生效。该序列即「因预算被延后拒绝的连接数」，与拒绝曲线分开看。
    pub admission_auth_budget_deferred_total: Counter,
    /// 分阶段短路开关状态（0/1；`scopes="1"` 未认证并发上限放行、`scopes="2"` 握手预算放大）。
    pub admission_short_circuit_enabled:
        GaugeVec<StaticLabelSet<crate::admission::short_circuit::ShortCircuitScope>>,
    /// 进程级未认证并发占用：已 accept、尚未完成认证的连接总数。
    ///
    /// 无标签：这是进程自身的保护水位，按来源/库分维会失去「总数」的含义，也会放大基数。
    /// 与 `proxy_inbound_connections{link_state="unauth"}` 的口径差一：后者在握手完成时退出，
    /// 本指标在认证结束时退出（额度跟着未认证占位的 guard 走）。
    pub admission_unauth_global_in_use: Gauge,
    /// 进程级未认证并发上限的拒绝次数（达限后立即关闭 socket 的连接数）。
    ///
    /// 这些连接在 accept 之后、分配任务之前就被关闭，进不了 `admission_rejected_total`
    /// （后者的 `reason`/`db_id` 维度在这里都还不存在）；两者分开看才能区分「按来源拒绝」与
    /// 「进程级拒绝」。
    pub admission_unauth_global_rejected_total: Counter,
    /// 连接配额拒绝总数（按原因；与 `admission_rejected_total` 的 `conn_quota_*` 子集同事件）。
    pub admission_conn_quota_rejected_total: CounterVec<StaticLabelSet<ConnQuotaRejectReason>>,
    /// 本副本当前活跃租约数（`pod_id` 动态标签；只是本副本视角的可观测值）。
    pub admission_conn_quota_active: GaugeVec<ConnQuotaActiveSet>,
    /// 本副本当前在共享队列里等待的会话数。
    pub admission_conn_quota_queued: Gauge,
    /// 共享队列排队等待时长（秒）。
    #[metric(metadata = Thresholds::exponential_buckets(0.001, 2.0))]
    pub admission_conn_quota_queue_wait_seconds: Histogram<16>,
    /// 租约异常次数（`epoch_mismatch` 撤销 / `heartbeat_failed` 心跳失败）。
    pub admission_conn_quota_lease_abnormal_total:
        CounterVec<StaticLabelSet<ConnQuotaLeaseAbnormal>>,
    /// 唤醒令牌桶拒绝次数。
    pub admission_conn_quota_wake_rejected_total: Counter,
}

impl Default for AdmissionMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AdmissionMetrics {
    /// 稠密标签组合一次性初始化，避免首建连热路径做标签注册。
    pub(crate) fn init_dense(&mut self) {
        self.admission_requests_total.init_all_dense();
        self.admission_rejected_total.init_all_dense();
        self.proxy_auth_backoff_total.init_all_dense();
        self.auth_guard_throttle_total.init_all_dense();
        self.proxy_handshake_duration_seconds.init_all_dense();
        self.proxy_inbound_connections.init_all_dense();
        self.wake_compute_requests_total.init_all_dense();
        self.admission_kill_switch_enabled.init_all_dense();
        self.admission_redis_failure_ratio.init_all_dense();
        self.admission_short_circuit_enabled.init_all_dense();
        self.admission_conn_quota_rejected_total.init_all_dense();
        self.admission_conn_quota_lease_abnormal_total
            .init_all_dense();
    }
}

// ---------------------------------------------------------------- P0-2 指标统一入口
//
// 所有埋点都经这些函数，保证标签维度与 B 目录一致；测试用 [`snapshot_text`] 读回 Prometheus 文本断言「值真的变了」。

/// 拒绝计数（`reason` + 库级 `db_id`）。
///
/// `db_id` 是库确定后由调用方传入的库名；库名来自未认证客户端的 StartupMessage，因此取值
/// 在这里按 [`crate::admission::db_label`] 净化并封顶（未确定/不合法落 `-`，超出取值域归
/// `other`），动态标签的取值个数不会随客户端输入无界增长。
///
/// 标签取值域不变：「库未确定」与「库已确定但标识为空」在指标上都落 `-`，二者的区分只在
/// 结构化拒绝事件的 `db_scope_known`（见 [`crate::admission::reject_event`]）。
pub(crate) fn record_rejection(reason: AdmissionRejectReason, db_id: &str) {
    let db_id = crate::admission::db_label::bounded_db_label(db_id);
    Metrics::get()
        .admission
        .admission_rejected_total
        .inc(AdmissionRejected { reason, db_id });
}

/// 连接配额拒绝：连接配额维（`reason` 短名）+ 准入拒绝维（`reason` 全名 + `db_id`）+ 准入结果维。
///
/// 三个口径各有一处消费方：连接配额看板读 `admission_conn_quota_rejected_total`，既有准入拒绝率
/// 读 `admission_rejected_total{reason}`，准入请求总数按 granted/rejected 记账。
pub(crate) fn record_conn_quota_rejection(
    reason: crate::admission::RejectReason,
    db_id: &str,
) {
    Metrics::get()
        .admission
        .admission_conn_quota_rejected_total
        .inc(ConnQuotaRejectReason::from_reason(reason));
    record_rejection(AdmissionRejectReason::from_reason(reason), db_id);
    Metrics::get()
        .admission
        .admission_requests_total
        .inc(AdmissionResult::Rejected);
}

/// 本副本活跃租约 gauge 增减（`pod_id` 动态标签）。
///
/// 并发 grant/release 时按事件做原子 `inc`/`dec`，不用 `set(绝对水位)`：先读原子计数再写入的
/// 顺序会被另一线程覆盖，最终 gauge 与真实计数不一致。
pub(crate) fn conn_quota_active_add(pod_id: &str, delta: i64) {
    let gauge = &Metrics::get().admission.admission_conn_quota_active;
    let label = ConnQuotaActive { pod_id };
    if delta >= 0 {
        gauge.inc(label);
    } else {
        gauge.dec(label);
    }
}

/// 本副本排队会话数 gauge 增减（按入队/出队事件配对，避免并发覆盖）。
pub(crate) fn conn_quota_queued_add(delta: i64) {
    let gauge = &Metrics::get().admission.admission_conn_quota_queued;
    if delta >= 0 {
        gauge.inc();
    } else {
        gauge.dec();
    }
}

/// 排队等待时长观测（秒）。
pub(crate) fn observe_conn_quota_queue_wait(seconds: f64) {
    Metrics::get()
        .admission
        .admission_conn_quota_queue_wait_seconds
        .observe(seconds);
}

/// 租约异常计数。
pub(crate) fn record_conn_quota_lease_abnormal(kind: ConnQuotaLeaseAbnormal) {
    Metrics::get()
        .admission
        .admission_conn_quota_lease_abnormal_total
        .inc(kind);
}

/// 唤醒令牌桶拒绝计数。
pub(crate) fn record_conn_quota_wake_rejected() {
    Metrics::get()
        .admission
        .admission_conn_quota_wake_rejected_total
        .inc();
}

/// 握手分阶段耗时观测。
pub(crate) fn observe_handshake(
    stage: crate::proxy::handshake_guard::HandshakeStage,
    seconds: f64,
) {
    Metrics::get()
        .admission
        .proxy_handshake_duration_seconds
        .observe(stage, seconds);
}

/// 入站连接状态 gauge 增减。
pub(crate) fn inbound_connections_add(state: LinkState, delta: i64) {
    // measured 0.0.22 的 GaugeVec 支持 inc/dec（见 `GaugeVec::inc/dec`）。
    let gauge = &Metrics::get().admission.proxy_inbound_connections;
    if delta >= 0 {
        gauge.inc(state);
    } else {
        gauge.dec(state);
    }
}

/// 停机开关状态（0/1）；db 是已登记库级键的聚合，不引入 project_id 标签。
pub(crate) fn set_admission_kill_switch(scope: AdmissionKillSwitchScope, enabled: bool) {
    Metrics::get()
        .admission
        .admission_kill_switch_enabled
        .set(scope, i64::from(enabled));
}

/// Redis 失败比（按 reason，0—100 整数百分比）。
pub(crate) fn set_redis_failure_ratio(reason: RedisFailureReason, percent: i64) {
    Metrics::get()
        .admission
        .admission_redis_failure_ratio
        .set(reason, percent);
}

/// 分阶段短路开关状态（0/1；短路状态变化时由 `admission::short_circuit` 落值）。
pub(crate) fn set_short_circuit_enabled(
    scope: crate::admission::short_circuit::ShortCircuitScope,
    enabled: bool,
) {
    Metrics::get()
        .admission
        .admission_short_circuit_enabled
        .set(scope, i64::from(enabled));
}

/// 进程级未认证并发占用 +1（取到额度时，见 `admission::unauth_global`）。
///
/// 用 gauge 的原子增减而不是 `set(水位)`：并发取还时 `set` 会被后到的旧值覆盖，
/// 增减则与额度 guard 的取还逐一对应，水位不会出现假象。
pub(crate) fn unauth_global_in_use_inc() {
    Metrics::get()
        .admission
        .admission_unauth_global_in_use
        .inc();
}

/// 进程级未认证并发占用 -1（guard Drop 归还额度时，与 [`unauth_global_in_use_inc`] 配对）。
pub(crate) fn unauth_global_in_use_dec() {
    Metrics::get()
        .admission
        .admission_unauth_global_in_use
        .dec();
}

/// 进程级未认证并发上限的拒绝计数（达限后直接关闭 socket 的连接数）。
pub(crate) fn record_unauth_global_rejection() {
    Metrics::get()
        .admission
        .admission_unauth_global_rejected_total
        .inc();
}

/// wake_compute 请求结果。
pub(crate) fn record_wake_compute(result: WakeComputeResult) {
    Metrics::get()
        .admission
        .wake_compute_requests_total
        .inc(result);
    WAKE_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if !matches!(result, WakeComputeResult::Success) {
        WAKE_FAIL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// wake_compute 结果计数/wake_compute 拒绝比的进程内计数（wake_compute 拒绝比拒绝比在 1s 任务里换算落 Gauge）。
pub(crate) static WAKE_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) static WAKE_FAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 由 wake_compute 结果计数换算拒绝比（0—100 整数百分比；无请求时保持 0）。
pub(crate) fn update_wake_reject_ratio() {
    let total = WAKE_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
    if total == 0 {
        return;
    }
    let fail = WAKE_FAIL.load(std::sync::atomic::Ordering::Relaxed);
    let percent = (fail as f64 * 100.0 / total as f64).round() as i64;
    Metrics::get()
        .admission
        .wake_compute_reject_ratio
        .set(percent);
}

/// 读回当前 Prometheus 文本（仅测试；用于断言标签与取值）。
#[cfg(test)]
pub(crate) fn snapshot_text() -> String {
    use measured::MetricGroup;
    use measured::text::BufferedTextEncoder;

    let mut encoder = BufferedTextEncoder::new();
    Metrics::get()
        .collect_group_into(&mut encoder)
        .unwrap_or_else(|infallible| match infallible {});
    String::from_utf8(encoder.finish().to_vec()).expect("metrics text is utf8")
}

/// Redis 失败比（`admission_redis_failure_ratio`）的用例串行锁。
///
/// Redis 失败比是进程级单例 Gauge，同一测试二进制里的用例会互相看到对方写入的值。读写它的用例
/// 一律先取这把锁，断言才只可能由被测代码满足（而不是被别的用例的落值顺手满足）。
#[cfg(test)]
pub(crate) async fn redis_failure_ratio_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}

/// 连接配额唤醒限速拒绝计数（`admission_conn_quota_wake_rejected_total`）的用例串行锁。
///
/// 计数是进程级单例：配额模块的精确增量断言与入口层触发拒绝的用例共用这把锁，避免并发累加
/// 让断言看到别的用例写入的增量。
#[cfg(test)]
pub(crate) async fn conn_quota_wake_rejected_test_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: once_cell::sync::Lazy<tokio::sync::Mutex<()>> =
        once_cell::sync::Lazy::new(|| tokio::sync::Mutex::new(()));
    LOCK.lock().await
}
