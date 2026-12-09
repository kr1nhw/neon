//! Unified reconfigure-trigger request types and delivery helpers; see
//! `super::ComputeHook` for the delivery pipeline.
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use pageserver_api::controller_api::ScTenantAssignments;
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use utils::id::{TenantId, TimelineId};

use super::NotifyError;

/// Path of the jobserver's unified reconfigure-trigger endpoint, targeted
/// by every notification type in trigger mode.
const TRIGGER_API_PATH: &str = "internal/compute/reconfigure-trigger";

/// How compute hook notifications are delivered.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ComputeHookMode {
    /// notify-attach goes to `ops_url`, everything else to `jobserver_url`
    /// (the default, unchanged legacy behaviour).
    #[default]
    Legacy,
    /// Every notification type becomes a [`TriggerRequest`] to the
    /// jobserver, which owns mirror writes and compute hot-push.
    Trigger,
}

/// Whether trigger requests inline the assignments payload (default `on`)
/// or stay thin and let the jobserver refetch.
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

/// Request body for the reconfigure-trigger endpoint; field names match
/// the Java `TriggerRequest` record (snake_case JSON).
#[derive(Serialize, Debug)]
pub(super) struct TriggerRequest {
    pub(super) tenant_id: TenantId,
    pub(super) timeline_id: Option<TimelineId>,
    pub(super) generation: Option<u64>,
    pub(super) reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) payload: Option<ScTenantAssignments>,
}

/// Payload source used when `compute_hook_payload=on`: the assignments
/// aggregate (`Service::tenant_assignments`), installed post-construction
/// by `Service` to avoid a circular Arc.  Async because the aggregate
/// reads the storcon database.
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

/// Startup reachability check for the reconfigure-trigger endpoint
/// (trigger mode): any HTTP response counts as reachable (the synthetic
/// `{}` body makes 4xx expected); only transport-level failures reject.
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
// Trigger delivery retry policy.
//

/// Age at which a still-undelivered trigger escalates its retry log to WARN.
const TRIGGER_AGE_WARN: Duration = Duration::from_secs(30 * 60);

/// Age at which a still-undelivered trigger escalates its retry log to ERROR.
const TRIGGER_AGE_ERROR: Duration = Duration::from_secs(60 * 60);

/// Delay before the next delivery attempt: exponential backoff (100ms
/// doubling, capped at 30s) for the first `fast_attempts`, then the aging
/// ladder 5min -> 15min -> 60min, capped there forever -- a retryable
/// failure is never dropped.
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
    /// Delivery loop for trigger requests.  Unlike the legacy bounded
    /// backoff, a retryable failure is never dropped: after the fast
    /// attempts it retries on the [`trigger_retry_delay`] ladder until
    /// delivery, a permanent failure, or shutdown; only a 2xx clears
    /// pending.  Age since the first attempt is exported as the
    /// `trigger_pending_age_seconds` gauge (WARN at 30min, ERROR at 1h).
    pub(super) async fn do_notify_trigger<Req: serde::Serialize + std::fmt::Debug>(
        &self,
        url: &String,
        request: &Req,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        // Hold semaphore units across all retries (fairness, like `do_notify`).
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
                    // Reset the age gauge (best-effort under concurrency).
                    crate::metrics::METRICS_REGISTRY
                        .metrics_group
                        .storage_controller_trigger_pending_age_seconds
                        .set(0);
                    return Ok(());
                }
                // Permanent (same classification as legacy): surface the
                // error and keep pending.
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
