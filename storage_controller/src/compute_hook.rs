use std::collections::HashMap;
use std::error::Error as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use control_plane::endpoint::ComputeControlPlane;
use control_plane::local_env::LocalEnv;
use futures::StreamExt;
use hyper::StatusCode;
use pageserver_api::controller_api::ScTimelineMembers;
use pageserver_api::shard::{ShardStripeSize, TenantShardId};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, info_span};
use utils::backoff::{self};
use utils::id::{TenantId, TenantTimelineId};

use crate::service::Config;

mod request;
mod state;
mod trigger;

pub(crate) use request::SafekeeperInfo;
use state::{
    ApiMethod, ComputeHookTenant, ComputeHookTimeline, ComputeRemoteState,
    MaybeSendNotifyAttachResult, MaybeSendNotifySafekeepersResult, MaybeSendResult,
};
pub(crate) use state::{SafekeepersUpdate, ShardUpdate};
pub use trigger::{ComputeHookMode, ComputeHookPayload, ping_reconfigure_trigger};
use trigger::{PayloadSource, TriggerRequest, trigger_endpoint_url};

const SLOWDOWN_DELAY: Duration = Duration::from_secs(5);

const NOTIFY_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const API_CONCURRENCY: usize = 32;

/// PG protocol port appended to safekeeper connstrings in
/// [`ComputeHook::snapshot_timelines`].  `SafekeeperInfo` only carries the
/// hostname (no port), so SC and the lakebase admin side (SK_PG_PORT, 5454)
/// must agree on this constant.  SDD-20261207001 module A.
pub(crate) const SAFEKEEPER_PG_PORT: u16 = 5454;

/// Error type for attempts to call into the control plane compute notification hook
#[derive(thiserror::Error, Debug)]
pub(crate) enum NotifyError {
    // Request was not send successfully, e.g. transport error
    #[error("Sending request: {0}{}", .0.source().map(|e| format!(": {e}")).unwrap_or_default())]
    Request(#[from] reqwest::Error),
    // Request could not be serviced right now due to ongoing Operation in control plane, but should be possible soon.
    #[error("Control plane tenant busy")]
    Busy,
    // Explicit 429 response asking us to retry less frequently
    #[error("Control plane overloaded")]
    SlowDown,
    // A 503 response indicates the control plane can't handle the request right now
    #[error("Control plane unavailable (status {0})")]
    Unavailable(StatusCode),
    // API returned unexpected non-success status.  We will retry, but log a warning.
    #[error("Control plane returned unexpected status {0}")]
    Unexpected(StatusCode),
    // We shutdown while sending
    #[error("Shutting down")]
    ShuttingDown,
    // A response indicates we will never succeed, such as 400 or 403
    #[error("Non-retryable error {0}")]
    Fatal(StatusCode),

    #[error("neon_local error: {0}")]
    NeonLocal(anyhow::Error),
}

/// The compute hook is a destination for notifications about changes to tenant:pageserver
/// mapping.  It aggregates updates for the shards in a tenant, and when appropriate reconfigures
/// the compute connection string.
pub(super) struct ComputeHook {
    config: Config,
    tenants: std::sync::Mutex<HashMap<TenantId, ComputeHookTenant>>,
    timelines: std::sync::Mutex<HashMap<TenantTimelineId, ComputeHookTimeline>>,
    authorization_header: Option<String>,

    // Concurrency limiter, so that we do not overload the cloud control plane when updating
    // large numbers of tenants (e.g. when failing over after a node failure)
    api_concurrency: tokio::sync::Semaphore,

    // This lock is only used in testing enviroments, to serialize calls into neon_local
    neon_local_lock: tokio::sync::Mutex<()>,

    // We share a client across all notifications to enable connection re-use etc when
    // sending large numbers of notifications
    client: reqwest::Client,

    // SDD-20261207001 module D: installed by `Service` after construction (weak
    // back-reference) when trigger payload mode is on; used to inline the
    // assignments aggregate in trigger requests.  Read-only afterwards.
    payload_source: std::sync::OnceLock<PayloadSource>,
}

impl ComputeHook {
    pub(super) fn new(config: Config) -> anyhow::Result<Self> {
        let authorization_header = config
            .control_plane_jwt_token
            .clone()
            .map(|jwt| format!("Bearer {jwt}"));

        let mut client = reqwest::ClientBuilder::new().timeout(NOTIFY_REQUEST_TIMEOUT);
        for cert in &config.ssl_ca_certs {
            client = client.add_root_certificate(cert.clone());
        }
        let client = client
            .build()
            .context("Failed to build http client for compute hook")?;

        Ok(Self {
            tenants: Default::default(),
            timelines: Default::default(),
            config,
            authorization_header,
            neon_local_lock: Default::default(),
            api_concurrency: tokio::sync::Semaphore::new(API_CONCURRENCY),
            client,
            payload_source: Default::default(),
        })
    }

    /// SDD-20261207001 module D: install the payload source used by trigger
    /// requests when `compute_hook_payload=on`.  Called once by `Service` right
    /// after construction; later calls are ignored (first writer wins).
    pub(super) fn set_payload_source(&self, source: PayloadSource) {
        if self.payload_source.set(source).is_err() {
            tracing::warn!("Compute hook payload source already installed, ignoring");
        }
    }

    /// SDD-20261207001 module A: snapshot the safekeeper membership state of a
    /// tenant, for serving `GET /control/v1/tenant/{tenant_id}/assignments`.
    /// This reads the same in-memory state that the notify-safekeepers
    /// callbacks send from, so the aggregate endpoint and the callbacks cannot
    /// disagree.
    ///
    /// Lock ordering: the `timelines` mutex is a leaf lock -- callers must not
    /// hold any other lock (in particular the Service state lock) while
    /// calling this.
    pub(crate) fn snapshot_timelines(&self, tenant: TenantId) -> Vec<ScTimelineMembers> {
        timeline_members_snapshot(&self.timelines.lock().unwrap(), tenant)
    }

    /// For test environments: use neon_local's LocalEnv to update compute
    async fn do_notify_local<M: ApiMethod>(&self, req: &M::Request) -> Result<(), NotifyError> {
        // neon_local updates are not safe to call concurrently, use a lock to serialize
        // all calls to this function
        let _locked = self.neon_local_lock.lock().await;

        let Some(repo_dir) = self.config.neon_local_repo_dir.as_deref() else {
            tracing::warn!(
                "neon_local_repo_dir not set, likely a bug in neon_local; skipping compute update"
            );
            return Ok(());
        };
        let env = match LocalEnv::load_config(repo_dir) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("Couldn't load neon_local config, skipping compute update ({e})");
                return Ok(());
            }
        };
        let cplane =
            ComputeControlPlane::load(env.clone()).expect("Error loading compute control plane");

        M::notify_local(&env, &cplane, req).await
    }

    async fn do_notify_iteration<Req: serde::Serialize + std::fmt::Debug>(
        &self,
        url: &String,
        reconfigure_request: &Req,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        let req = self.client.request(reqwest::Method::PUT, url);
        let req = if let Some(value) = &self.authorization_header {
            req.header(reqwest::header::AUTHORIZATION, value)
        } else {
            req
        };

        tracing::info!(
            "Sending notify request to {} ({:?})",
            url,
            reconfigure_request
        );
        let send_result = req.json(&reconfigure_request).send().await;
        let response = match send_result {
            Ok(r) => r,
            Err(e) => return Err(e.into()),
        };

        // Treat all 2xx responses as success
        if response.status().is_success() {
            if response.status() != reqwest::StatusCode::OK {
                // Non-200 2xx response: it doesn't make sense to retry, but this is unexpected, so
                // log a warning.
                tracing::warn!(
                    "Unexpected 2xx response code {} from control plane",
                    response.status()
                );
            }

            return Ok(());
        }

        // Error response codes
        match response.status() {
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                // TODO: 429 handling should be global: set some state visible to other requests
                // so that they will delay before starting, rather than all notifications trying
                // once before backing off.
                tokio::time::timeout(SLOWDOWN_DELAY, cancel.cancelled())
                    .await
                    .ok();
                Err(NotifyError::SlowDown)
            }
            reqwest::StatusCode::LOCKED => {
                // We consider this fatal, because it's possible that the operation blocking the control one is
                // also the one that is waiting for this reconcile.  We should let the reconciler calling
                // this hook fail, to give control plane a chance to un-lock.
                tracing::info!("Control plane reports tenant is locked, dropping out of notify");
                Err(NotifyError::Busy)
            }
            reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                Err(NotifyError::Unavailable(StatusCode::SERVICE_UNAVAILABLE))
            }
            reqwest::StatusCode::GATEWAY_TIMEOUT => {
                Err(NotifyError::Unavailable(StatusCode::GATEWAY_TIMEOUT))
            }
            reqwest::StatusCode::BAD_GATEWAY => {
                Err(NotifyError::Unavailable(StatusCode::BAD_GATEWAY))
            }

            reqwest::StatusCode::BAD_REQUEST => Err(NotifyError::Fatal(StatusCode::BAD_REQUEST)),
            reqwest::StatusCode::UNAUTHORIZED => Err(NotifyError::Fatal(StatusCode::UNAUTHORIZED)),
            reqwest::StatusCode::FORBIDDEN => Err(NotifyError::Fatal(StatusCode::FORBIDDEN)),
            status => Err(NotifyError::Unexpected(
                hyper::StatusCode::from_u16(status.as_u16())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            )),
        }
    }

    async fn do_notify<R: serde::Serialize + std::fmt::Debug>(
        &self,
        url: &String,
        reconfigure_request: &R,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        // We hold these semaphore units across all retries, rather than only across each
        // HTTP request: this is to preserve fairness and avoid a situation where a retry might
        // time out waiting for a semaphore.
        let _units = self
            .api_concurrency
            .acquire()
            .await
            // Interpret closed semaphore as shutdown
            .map_err(|_| NotifyError::ShuttingDown)?;

        backoff::retry(
            || self.do_notify_iteration(url, reconfigure_request, cancel),
            |e| {
                matches!(
                    e,
                    NotifyError::Fatal(_) | NotifyError::Unexpected(_) | NotifyError::Busy
                )
            },
            3,
            10,
            "Send compute notification",
            cancel,
        )
        .await
        .ok_or_else(|| NotifyError::ShuttingDown)
        .and_then(|x| x)
    }

    /// SDD-20261207001 module D: convert a legacy notification request into the
    /// unified trigger request and PUT it to the jobserver's reconfigure-trigger
    /// endpoint.  2xx (including `skipped_stale`) is success and clears pending;
    /// 5xx/timeout keeps pending and retries through the trigger-specific
    /// never-drop loop (§6.11 定稿 + 决策⑤), not the legacy bounded backoff.
    async fn do_trigger_notify<M: ApiMethod>(
        &self,
        request: &M::Request,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        let (tenant_id, timeline_id, generation) = M::trigger_fields(request);
        let trigger_url = self
            .config
            .jobserver_url
            .as_ref()
            .or(self.config.control_plane_url.as_ref())
            .map(|base| trigger_endpoint_url(base))
            // Startup validation (strict mode) requires jobserver_url for
            // trigger/dual mode; this branch is only reachable in dev mode.
            .ok_or_else(|| NotifyError::Fatal(StatusCode::SERVICE_UNAVAILABLE))?;

        let payload = if self.config.compute_hook_payload.is_on() {
            self.payload_source
                .get()
                .and_then(|source| source(tenant_id, timeline_id))
        } else {
            None
        };
        if self.config.compute_hook_payload.is_on() && payload.is_none() {
            tracing::debug!(
                "Trigger request for tenant {tenant_id} carries no payload \
                 (source unavailable or tenant unknown); jobserver will refetch"
            );
        }

        let trigger_request = TriggerRequest {
            tenant_id,
            timeline_id,
            generation,
            reason: M::trigger_reason(),
            payload,
        };
        self.do_notify_trigger(&trigger_url, &trigger_request, cancel)
            .await
    }

    /// Synchronous phase: update the per-tenant state for the next intended notification
    fn notify_attach_prepare(&self, shard_update: ShardUpdate) -> MaybeSendNotifyAttachResult {
        let mut tenants_locked = self.tenants.lock().unwrap();

        use std::collections::hash_map::Entry;
        let tenant_shard_id = shard_update.tenant_shard_id;

        let tenant = match tenants_locked.entry(tenant_shard_id.tenant_id) {
            Entry::Vacant(e) => {
                let ShardUpdate {
                    tenant_shard_id,
                    node_id,
                    stripe_size,
                    preferred_az,
                } = shard_update;
                e.insert(ComputeHookTenant::new(
                    tenant_shard_id,
                    stripe_size,
                    preferred_az.map(|az| az.into_owned()),
                    node_id,
                ))
            }
            Entry::Occupied(e) => {
                let tenant = e.into_mut();
                tenant.update(shard_update);
                tenant
            }
        };
        tenant.maybe_send(tenant_shard_id.tenant_id, None)
    }

    fn notify_safekeepers_prepare(
        &self,
        safekeepers_update: SafekeepersUpdate,
    ) -> MaybeSendNotifySafekeepersResult {
        let mut timelines_locked = self.timelines.lock().unwrap();

        let ttid = TenantTimelineId {
            tenant_id: safekeepers_update.tenant_id,
            timeline_id: safekeepers_update.timeline_id,
        };

        use std::collections::hash_map::Entry;
        let timeline = match timelines_locked.entry(ttid) {
            Entry::Vacant(e) => e.insert(ComputeHookTimeline::new(
                safekeepers_update.generation,
                safekeepers_update.safekeepers,
            )),
            Entry::Occupied(e) => {
                let timeline = e.into_mut();
                timeline.update(safekeepers_update);
                timeline
            }
        };

        timeline.maybe_send(ttid, None)
    }

    /// SDD-20261207001 test fixture support: seed safekeeper membership for a
    /// timeline through the same insertion path [`Self::notify_safekeepers`]
    /// uses, without triggering a delivery.
    #[cfg(test)]
    pub(crate) fn insert_timeline_for_test(&self, safekeepers_update: SafekeepersUpdate) {
        // The prepare result carries whether a notification is pending:
        // fixtures only want the state installed, so drop it.
        drop(self.notify_safekeepers_prepare(safekeepers_update));
    }

    async fn notify_execute<M: ApiMethod>(
        &self,
        state: &std::sync::Mutex<HashMap<M::Key, M>>,
        maybe_send_result: MaybeSendResult<M::Request, M::Key>,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        // Process result: we may get an update to send, or we may have to wait for a lock
        // before trying again.
        let (request, mut send_lock_guard) = match maybe_send_result {
            MaybeSendResult::Noop => {
                return Ok(());
            }
            MaybeSendResult::AwaitLock((key, send_lock)) => {
                let send_locked = tokio::select! {
                    guard = send_lock.lock_owned() => {guard},
                    _ = cancel.cancelled() => {
                        tracing::info!("Notification cancelled while waiting for lock");
                        return Err(NotifyError::ShuttingDown)
                    }
                };

                // Lock order: maybe_send is called within the `[Self::state]` lock, and takes the send lock, but here
                // we have acquired the send lock and take `[Self::state]` lock.  This is safe because maybe_send only uses
                // try_lock.
                let state_locked = state.lock().unwrap();
                let Some(resource_state) = state_locked.get(&key) else {
                    return Ok(());
                };
                match resource_state.maybe_send(key, Some(send_locked)) {
                    MaybeSendResult::AwaitLock(_) => {
                        unreachable!("We supplied lock guard")
                    }
                    MaybeSendResult::Noop => {
                        return Ok(());
                    }
                    MaybeSendResult::Transmit((request, lock)) => (request, lock),
                }
            }
            MaybeSendResult::Transmit((request, lock)) => (request, lock),
        };

        let result = if !self.config.use_local_compute_notifications {
            // A3 routing (scheme C): attach is the AR001 critical path and must go to ops;
            // everything else (notify-safekeepers + future notification types) defaults to jobserver.
            // - notify-attach writes the PS assignment table (advance AR001 state machine) -> ops (hardcoded)
            // - notify-safekeepers writes the SK assignment table + hot-push compute    -> jobserver (default)
            // - any future notification type                                     -> jobserver (default)
            // Because attach and other notifications write different tables, there is no double-write race.
            // `control_plane_url` is the unified fallback for backwards compatibility.
            //
            // SDD-20261207001 module D: `compute_hook_mode=trigger` bypasses the
            // A3 split entirely (every notification type becomes a unified
            // trigger request to the jobserver, which owns mirror writes and
            // compute hot-push).
            if self.config.compute_hook_mode == ComputeHookMode::Trigger {
                self.do_trigger_notify::<M>(&request, cancel).await
            } else {
                let target_url = match M::API_PATH {
                    "notify-attach" => self
                        .config
                        .ops_url
                        .as_ref()
                        .or(self.config.control_plane_url.as_ref()),
                    _ => self
                        .config
                        .jobserver_url
                        .as_ref()
                        .or(self.config.control_plane_url.as_ref()),
                };

                let notify_url = target_url
                    .map(|url| format!("{}/{}", url.trim_end_matches('/'), M::API_PATH))
                    // We validate at startup that ops_url or control_plane_url is set in strict mode,
                    // so this branch is unreachable in production. In dev mode without any URL configured,
                    // surface a fatal NotifyError rather than panicking.
                    .ok_or_else(|| NotifyError::Fatal(StatusCode::SERVICE_UNAVAILABLE))?;

                self.do_notify(&notify_url, &request, cancel).await
            }
        } else {
            match self.do_notify_local::<M>(&request).await.map_err(|e| {
                // This path is for testing only, so munge the error into our prod-style error type.
                if e.to_string().contains("refresh-configuration-pending") {
                    // If the error message mentions "refresh-configuration-pending", it means the compute node
                    // rejected our notification request because it already trying to reconfigure itself. We
                    // can proceed with the rest of the reconcliation process as the compute node already
                    // discovers the need to reconfigure and will eventually update its configuration once
                    // we update the pageserver mappings. In fact, it is important that we continue with
                    // reconcliation to make sure we update the pageserver mappings to unblock the compute node.
                    tracing::info!("neon_local notification hook failed: {e}");
                    tracing::info!("Notification failed likely due to compute node self-reconfiguration, will retry.");
                    Ok(())
                } else {
                    tracing::error!("neon_local notification hook failed: {e}");
                    Err(NotifyError::Fatal(StatusCode::INTERNAL_SERVER_ERROR))
                }
            }) {
                // Compute node accepted the notification request. Ok to proceed.
                Ok(_) => Ok(()),
                // Compute node rejected our request but it is already self-reconfiguring. Ok to proceed.
                Err(Ok(_)) => Ok(()),
                // Fail the reconciliation attempt in all other cases. Recall that this whole code path involving
                // neon_local is for testing only. In production we always retry failed reconcliations so we
                // don't have any deadends here.
                Err(Err(e)) => Err(e),
            }
        };

        match result {
            Ok(_) => {
                // Before dropping the send lock, stash the request we just sent so that
                // subsequent callers can avoid redundantly re-sending the same thing.
                *send_lock_guard = Some(ComputeRemoteState {
                    request,
                    applied: true,
                });
            }
            Err(NotifyError::Busy) => {
                // Busy result means that the server responded and has stored the new configuration,
                // but was not able to fully apply it to the compute
                *send_lock_guard = Some(ComputeRemoteState {
                    request,
                    applied: false,
                });
            }
            Err(_) => {
                // General error case: we can no longer know the remote state, so clear it.  This will result in
                // the logic in maybe_send recognizing that we should call the hook again.
                *send_lock_guard = None;
            }
        }
        result
    }

    /// Infallible synchronous fire-and-forget version of notify(), that sends its results to
    /// a channel.  Something should consume the channel and arrange to try notifying again
    /// if something failed.
    pub(super) fn notify_attach_background(
        self: &Arc<Self>,
        notifications: Vec<ShardUpdate>,
        result_tx: tokio::sync::mpsc::Sender<Result<(), (TenantShardId, NotifyError)>>,
        cancel: &CancellationToken,
    ) {
        let mut maybe_sends = Vec::new();
        for shard_update in notifications {
            let tenant_shard_id = shard_update.tenant_shard_id;
            let maybe_send_result = self.notify_attach_prepare(shard_update);
            maybe_sends.push((tenant_shard_id, maybe_send_result))
        }

        let this = self.clone();
        let cancel = cancel.clone();

        tokio::task::spawn(async move {
            // Construct an async stream of futures to invoke the compute notify function: we do this
            // in order to subsequently use .buffered() on the stream to execute with bounded parallelism.  The
            // ComputeHook semaphore already limits concurrency, but this way we avoid constructing+polling lots of futures which
            // would mostly just be waiting on that semaphore.
            let mut stream = futures::stream::iter(maybe_sends)
                .map(|(tenant_shard_id, maybe_send_result)| {
                    let this = this.clone();
                    let cancel = cancel.clone();

                    async move {
                        this
                            .notify_execute(&this.tenants, maybe_send_result, &cancel)
                            .await.map_err(|e| (tenant_shard_id, e))
                    }.instrument(info_span!(
                        "notify_attach_background", tenant_id=%tenant_shard_id.tenant_id, shard_id=%tenant_shard_id.shard_slug()
                    ))
                })
                .buffered(API_CONCURRENCY);

            loop {
                tokio::select! {
                    next = stream.next() => {
                        match next {
                            Some(r) => {
                                result_tx.send(r).await.ok();
                            },
                            None => {
                                tracing::info!("Finished sending background compute notifications");
                                break;
                            }
                        }
                    },
                    _ = cancel.cancelled() => {
                        tracing::info!("Shutdown while running background compute notifications");
                        break;
                    }
                };
            }
        });
    }

    /// Call this to notify the compute (postgres) tier of new pageservers to use
    /// for a tenant.  notify() is called by each shard individually, and this function
    /// will decide whether an update to the tenant is sent.  An update is sent on the
    /// condition that:
    /// - We know a pageserver for every shard.
    /// - All the shards have the same shard_count (i.e. we are not mid-split)
    ///
    /// Cancellation token enables callers to drop out, e.g. if calling from a Reconciler
    /// that is cancelled.
    ///
    /// This function is fallible, including in the case that the control plane is transiently
    /// unavailable.  A limited number of retries are done internally to efficiently hide short unavailability
    /// periods, but we don't retry forever.  The **caller** is responsible for handling failures and
    /// ensuring that they eventually call again to ensure that the compute is eventually notified of
    /// the proper pageserver nodes for a tenant.
    #[tracing::instrument(skip_all, fields(tenant_id=%shard_update.tenant_shard_id.tenant_id, shard_id=%shard_update.tenant_shard_id.shard_slug(), node_id))]
    pub(super) async fn notify_attach<'a>(
        &self,
        shard_update: ShardUpdate<'a>,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        let maybe_send_result = self.notify_attach_prepare(shard_update);
        self.notify_execute(&self.tenants, maybe_send_result, cancel)
            .await
    }

    pub(super) async fn notify_safekeepers(
        &self,
        safekeepers_update: SafekeepersUpdate,
        cancel: &CancellationToken,
    ) -> Result<(), NotifyError> {
        let maybe_send_result = self.notify_safekeepers_prepare(safekeepers_update);
        self.notify_execute(&self.timelines, maybe_send_result, cancel)
            .await
    }

    /// Reflect a detach for a particular shard in the compute hook state.
    ///
    /// The goal is to avoid sending compute notifications with stale information (i.e.
    /// including detach pageservers).
    #[tracing::instrument(skip_all, fields(tenant_id=%tenant_shard_id.tenant_id, shard_id=%tenant_shard_id.shard_slug()))]
    pub(super) fn handle_detach(
        &self,
        tenant_shard_id: TenantShardId,
        stripe_size: ShardStripeSize,
    ) {
        use std::collections::hash_map::Entry;

        let mut tenants_locked = self.tenants.lock().unwrap();
        match tenants_locked.entry(tenant_shard_id.tenant_id) {
            Entry::Vacant(_) => {
                // This is a valid but niche case, where the tenant was previously attached
                // as a Secondary location and then detached, so has no previously notified
                // state.
                tracing::info!("Compute hook tenant not found for detach");
            }
            Entry::Occupied(mut e) => {
                let sharded = e.get().is_sharded();
                if !sharded {
                    e.remove();
                } else {
                    e.get_mut().remove_shard(tenant_shard_id, stripe_size);
                }

                tracing::debug!("Compute hook handled shard detach");
            }
        }
    }
}

/// Build the safekeeper membership snapshot for one tenant.  Kept as a free
/// function so tests can exercise it without constructing a full
/// [`ComputeHook`] (which requires a [`crate::service::Config`]).
fn timeline_members_snapshot(
    timelines: &HashMap<TenantTimelineId, ComputeHookTimeline>,
    tenant: TenantId,
) -> Vec<ScTimelineMembers> {
    timelines
        .iter()
        .filter(|(ttid, _)| ttid.tenant_id == tenant)
        .map(|(ttid, tl)| ScTimelineMembers {
            timeline_id: ttid.timeline_id,
            generation: u64::from(tl.generation.into_inner()),
            // The compute hook only carries the last applied membership:
            // two-phase changes become visible here when they take effect.
            status: "active".to_string(),
            members: tl.safekeepers.iter().map(|sk| sk.id.to_string()).collect(),
            connstrings: tl
                .safekeepers
                .iter()
                .map(|sk| {
                    // Mirror the admin-side convention: a missing hostname
                    // becomes "unknown" rather than failing the response.
                    format!(
                        "{}:{}",
                        sk.hostname.as_deref().unwrap_or("unknown"),
                        SAFEKEEPER_PG_PORT
                    )
                })
                .collect(),
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
