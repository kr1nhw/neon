//! SDD-20261207001 module D: the unified reconfigure-trigger request types
//! and delivery helpers, split out of the compute hook module for review.
//! See `super::ComputeHook` for the delivery pipeline.
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use pageserver_api::controller_api::ScTenantAssignments;
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use utils::id::{TenantId, TimelineId};

use super::NotifyError;

/// SDD-20261207001 module D: path of the jobserver's unified recompute trigger
/// endpoint.  In [`ComputeHookMode::Trigger`], both notify-attach and
/// notify-safekeepers notifications are converted into a single request to
/// this endpoint on the jobserver, which owns mirror writes (rollback mode)
/// and compute hot-push.
const TRIGGER_API_PATH: &str = "internal/compute/reconfigure-trigger";

/// SDD-20261207001 module D: how compute hook notifications are delivered.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ComputeHookMode {
    /// Legacy behaviour: notify-attach goes to `ops_url`, notify-safekeepers (and
    /// future notification types) go to `jobserver_url`.  This is the default and
    /// must remain byte-for-byte identical to the pre-module-D behaviour.
    #[default]
    Legacy,
    /// All notification types (attach and safekeeper) are converted to
    /// [`TriggerRequest`] and sent to `{jobserver_url}/{TRIGGER_API_PATH}`.
    /// The jobserver is then responsible for mirror writes (rollback mode)
    /// and compute hot-push.
    Trigger,
}

/// SDD-20261207001 module D: whether trigger requests inline the full
/// assignments payload (same shape as `GET /control/v1/tenant/{id}/assignments`)
/// or stay thin and let the jobserver refetch it.  Default is `on` (T-胖:
/// trigger requests carry the aggregate inline); `off` is the escape hatch
/// back to thin requests (01-design §10).
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ComputeHookPayload {
    Off,
    #[default]
    On,
}

impl ComputeHookPayload {
    pub fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// SDD-20261207001 module D: request body for the jobserver's unified
/// reconfigure-trigger endpoint.  Field names match the Java `TriggerRequest`
/// record (snake_case JSON): the jobserver treats 2xx (including
/// `skipped_stale`) as success and 5xx/timeout as
/// "keep pending, retry with backoff".
#[derive(Serialize, Debug)]
pub(super) struct TriggerRequest {
    pub(super) tenant_id: TenantId,
    pub(super) timeline_id: Option<TimelineId>,
    pub(super) generation: Option<u64>,
    pub(super) reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) payload: Option<ScTenantAssignments>,
}

/// Sources the payload for trigger requests when [`Config::compute_hook_payload`]
/// is on: the same aggregate that serves `GET /control/v1/tenant/{id}/assignments`
/// (module A's `Service::tenant_assignments`), installed post-construction by
/// `Service` to avoid a circular Arc.
///
/// SDD-20261207001 决策⑥: the aggregate reads the storcon database (safekeeper
/// timeline membership is durable there, complete from the moment of timeline
/// creation), so the source is async and returns a boxed future.
pub(crate) type PayloadSource = Arc<
    dyn Fn(
            TenantId,
            Option<TimelineId>,
        ) -> futures::future::BoxFuture<'static, Option<ScTenantAssignments>>
        + Send
        + Sync,
>;

/// Compute the full URL of the reconfigure-trigger endpoint from a base URL.
pub(super) fn trigger_endpoint_url(base_url: &str) -> String {
    format!("{}/{}", base_url.trim_end_matches('/'), TRIGGER_API_PATH)
}

/// SDD-20261207001 module D: startup reachability check for the jobserver's
/// reconfigure-trigger endpoint, used when `compute_hook_mode=trigger`
/// (strict-mode style: an unreachable jobserver fails startup instead of
/// silently queueing notifications that can never be delivered).
///
/// Any HTTP response (including 4xx/5xx from an unexpected body) proves the
/// endpoint is deployed and reachable: we send an intentionally bodyless-ish
/// `{}` JSON, so the jobserver's own validation response is fine.  Only
/// transport-level failures (connect refused/timeout/DNS) fail the check.
pub async fn ping_reconfigure_trigger(base_url: &str) -> anyhow::Result<()> {
    let url = trigger_endpoint_url(base_url);
    let client = reqwest::ClientBuilder::new()
        .timeout(Duration::from_secs(5))
        .build()
        .context("Failed to build http client for trigger endpoint ping")?;
    let result = client
        .request(reqwest::Method::PUT, &url)
        .json(&serde_json::json!({}))
        .send()
        .await;
    match result {
        Ok(response) => {
            let status = response.status();
            if status.is_success() {
                tracing::info!("Trigger endpoint {url} reachable (status {status})");
            } else {
                // 4xx/5xx still proves reachability: our ping body is not a valid
                // trigger request, so validation failures are expected.
                tracing::warn!(
                    "Trigger endpoint {url} responded with {status} to the startup ping \
                     (expected for a synthetic request, treated as reachable)"
                );
            }
            Ok(())
        }
        Err(e) => {
            anyhow::bail!("Trigger endpoint {url} is unreachable in compute_hook_mode trigger: {e}")
        }
    }
}

// ---------------------------------------------------------------------------
// SDD-20261207001 §6.11 + 决策⑤: trigger delivery retry policy.
//

/// Age at which a still-undelivered trigger notification escalates its retry
/// log to WARN (决策⑤: 把静默心跳变成可运维可见).
const TRIGGER_AGE_WARN: Duration = Duration::from_secs(30 * 60);

/// Age at which a still-undelivered trigger notification escalates its retry
/// log to ERROR.
const TRIGGER_AGE_ERROR: Duration = Duration::from_secs(60 * 60);

/// SDD-20261207001 决策⑤: delay before the next trigger delivery attempt.
///
/// Fast phase (attempts `1..=fast_attempts`): exponential backoff, 100ms
/// doubling, capped at 30s.  Slow phase (every attempt after that): aging
/// ladder 5min -> 15min -> 60min, capped there for as long as it takes --
/// a retryable failure is never dropped.
pub(super) fn trigger_retry_delay(attempt: u32, fast_attempts: u32) -> Duration {
    const FAST_BASE: Duration = Duration::from_millis(100);
    const FAST_MAX: Duration = Duration::from_secs(30);
    const SLOW_LADDER: [Duration; 3] = [
        Duration::from_secs(5 * 60),
        Duration::from_secs(15 * 60),
        Duration::from_secs(60 * 60),
    ];

    if attempt <= fast_attempts {
        // Legacy-style exponential backoff for the fast attempts.
        FAST_BASE
            .saturating_mul(2u32.saturating_pow(attempt))
            .min(FAST_MAX)
    } else {
        // attempt = fast_attempts + 1 is the first slow attempt: wait 5min,
        // then 15min, then 60min forever.
        let slow_index = (attempt - fast_attempts - 1) as usize;
        SLOW_LADDER[slow_index.min(SLOW_LADDER.len() - 1)]
    }
}

impl super::ComputeHook {
    /// SDD-20261207001 §6.11 定稿 + 决策⑤: delivery loop for trigger requests.
    /// Unlike the legacy bounded backoff loop (`do_notify`: ~10 attempts, then
    /// surfaces the error), this loop never drops a retryable failure: after
    /// `Config::compute_hook_trigger_fast_attempts` fast exponential attempts
    /// it degrades to the [`trigger_retry_delay`] aging ladder and keeps
    /// retrying until the request is delivered (any 2xx), the failure turns
    /// permanent (same classification as legacy: `Fatal`/`Unexpected`/`Busy`),
    /// or the storage controller shuts down.  The notification stays pending
    /// the whole time; only a 2xx clears it (see `notify_execute`).
    ///
    /// Age visibility (决策⑤): elapsed time since the first attempt is
    /// exported as the `storage_controller_trigger_pending_age_seconds` gauge
    /// and logged with escalating severity (WARN after 30min, ERROR after
    /// 1h), so a long-failing jobserver surfaces in monitoring instead of an
    /// infinite quiet heartbeat.  After a jobserver recovery, the next ladder
    /// step (60min at worst) delivers.
    pub(super) async fn do_notify_trigger<Req: serde::Serialize + std::fmt::Debug>(
        &self,
        url: &String,
        request: &Req,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        // Hold these semaphore units across all retries, like `do_notify`:
        // preserve fairness so a retry never times out waiting for units.
        let _units = self
            .api_concurrency
            .acquire()
            .await
            // Interpret closed semaphore as shutdown
            .map_err(|_| NotifyError::ShuttingDown)?;

        let mut attempt: u32 = 0;
        let started = std::time::Instant::now();

        loop {
            attempt += 1;
            match self.do_notify_iteration(url, request, cancel).await {
                Ok(()) => {
                    // Reset the age gauge: no known stuck notification.
                    // (Concurrent stuck notifications update it on their next
                    // attempt; the gauge is deliberately best-effort.)
                    crate::metrics::METRICS_REGISTRY
                        .metrics_group
                        .storage_controller_trigger_pending_age_seconds
                        .set(0);
                    return Ok(());
                }
                // Same permanent classification as the legacy backoff loop:
                // surface the error, keep pending, and let the next state
                // change or warm-start re-notify drive a retry.
                Err(
                    e @ (NotifyError::Fatal(_) | NotifyError::Unexpected(_) | NotifyError::Busy),
                ) => {
                    tracing::warn!(
                        "Trigger notification to {url} gave up after {attempt} attempt(s): {e} \
                         (notification stays pending)"
                    );
                    return Err(e);
                }
                Err(NotifyError::ShuttingDown) => return Err(NotifyError::ShuttingDown),
                Err(e) => {
                    // Retryable (Request/SlowDown/Unavailable): never drop.
                    let delay = trigger_retry_delay(
                        attempt,
                        self.config.compute_hook_trigger_fast_attempts,
                    );
                    let age = started.elapsed();
                    crate::metrics::METRICS_REGISTRY
                        .metrics_group
                        .storage_controller_trigger_pending_age_seconds
                        .set(age.as_secs() as i64);
                    if age >= TRIGGER_AGE_ERROR {
                        tracing::error!(
                            "Trigger notification to {url} undelivered for {age:?} after \
                             {attempt} attempt(s): {e}; retrying in {delay:?} (never dropped)"
                        );
                    } else if age >= TRIGGER_AGE_WARN {
                        tracing::warn!(
                            "Trigger notification to {url} undelivered for {age:?} after \
                             {attempt} attempt(s): {e}; retrying in {delay:?} (never dropped)"
                        );
                    } else {
                        tracing::info!(
                            "Trigger notification to {url} failed (attempt {attempt}): {e}; \
                             retrying in {delay:?}"
                        );
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = cancel.cancelled() => {
                            return Err(NotifyError::ShuttingDown)
                        }
                    }
                }
            }
        }
    }
}
