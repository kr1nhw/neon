//! Per-tenant / per-timeline notification state machines: aggregate shard and
//! safekeeper updates, coalesce them into one request per resource, and track
//! the last successfully delivered state.  Split out of the compute hook module.
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use compute_api::spec::{PageserverProtocol, PageserverShardInfo};
use control_plane::endpoint::{
    ComputeControlPlane, EndpointStatus, PageserverConnectionInfo, PageserverShardConnectionInfo,
};
use control_plane::local_env::LocalEnv;
use pageserver_api::config::DEFAULT_GRPC_LISTEN_PORT;
use pageserver_api::controller_api::AvailabilityZone;
use pageserver_api::shard::{ShardCount, ShardIndex, ShardNumber, ShardStripeSize, TenantShardId};
use postgres_connection::parse_host_port;
use safekeeper_api::membership::SafekeeperGeneration;
use utils::id::{NodeId, TenantId, TenantTimelineId, TimelineId};

use super::NotifyError;
use super::request::{
    NotifyAttachRequest, NotifyAttachRequestShard, NotifySafekeepersRequest, SafekeeperInfo,
};

pub(super) struct UnshardedComputeHookTenant {
    // Which node is this tenant attached to
    node_id: NodeId,

    // The tenant's preferred AZ, so that we may pass this on to the control plane
    preferred_az: Option<AvailabilityZone>,

    // Must hold this lock to send a notification.
    send_lock: Arc<tokio::sync::Mutex<Option<ComputeRemoteTenantState>>>,
}
pub(super) struct ShardedComputeHookTenant {
    stripe_size: ShardStripeSize,
    shard_count: ShardCount,
    shards: Vec<(ShardNumber, NodeId)>,

    // The tenant's preferred AZ, so that we may pass this on to the control plane
    preferred_az: Option<AvailabilityZone>,

    // Must hold this lock to send a notification.  The contents represent
    // the last successfully sent notification, and are used to coalesce multiple
    // updates by only sending when there is a chance since our last successful send.
    send_lock: Arc<tokio::sync::Mutex<Option<ComputeRemoteTenantState>>>,
}

/// Represents our knowledge of the compute's state: we can update this when we get a
/// response from a notify API call, which tells us what has been applied.
///
/// Should be wrapped in an Option<>, as we cannot always know the remote state.
#[derive(PartialEq, Eq, Debug)]
pub(super) struct ComputeRemoteState<R> {
    // The request body which was acked by the compute
    pub(super) request: R,

    // Whether the cplane indicated that the state was applied to running computes, or just
    // persisted.  In the Neon control plane, this is the difference between a 423 response (meaning
    // persisted but not applied), and a 2xx response (both persisted and applied)
    pub(super) applied: bool,
}

type ComputeRemoteTenantState = ComputeRemoteState<NotifyAttachRequest>;
type ComputeRemoteTimelineState = ComputeRemoteState<NotifySafekeepersRequest>;

/// The trait which define the handler-specific types and methods.
/// We have two implementations of this trait so far:
/// - [`ComputeHookTenant`] for tenant attach notifications ("/notify-attach")
/// - [`ComputeHookTimeline`] for safekeeper change notifications ("/notify-safekeepers")
pub(super) trait ApiMethod {
    /// Type of the key which identifies the resource.
    /// It's either TenantId for tenant attach notifications,
    /// or TenantTimelineId for safekeeper change notifications.
    type Key: std::cmp::Eq + std::hash::Hash + Clone;

    type Request: serde::Serialize + std::fmt::Debug;

    const API_PATH: &'static str;

    /// SDD-20261207001 module D: reason tag for the unified trigger request.
    fn trigger_reason() -> &'static str;

    /// SDD-20261207001 module D: extract the trigger request identity fields
    /// (tenant, timeline, generation) from a legacy request body.
    fn trigger_fields(req: &Self::Request) -> (TenantId, Option<TimelineId>, Option<u64>);

    fn maybe_send(
        &self,
        key: Self::Key,
        lock: Option<tokio::sync::OwnedMutexGuard<Option<ComputeRemoteState<Self::Request>>>>,
    ) -> MaybeSendResult<Self::Request, Self::Key>;

    async fn notify_local(
        env: &LocalEnv,
        cplane: &ComputeControlPlane,
        req: &Self::Request,
    ) -> Result<(), NotifyError>;
}

pub(super) enum ComputeHookTenant {
    Unsharded(UnshardedComputeHookTenant),
    Sharded(ShardedComputeHookTenant),
}

impl ComputeHookTenant {
    /// Construct with at least one shard's information
    pub(super) fn new(
        tenant_shard_id: TenantShardId,
        stripe_size: ShardStripeSize,
        preferred_az: Option<AvailabilityZone>,
        node_id: NodeId,
    ) -> Self {
        if tenant_shard_id.shard_count.count() > 1 {
            Self::Sharded(ShardedComputeHookTenant {
                shards: vec![(tenant_shard_id.shard_number, node_id)],
                stripe_size,
                shard_count: tenant_shard_id.shard_count,
                preferred_az,
                send_lock: Arc::default(),
            })
        } else {
            Self::Unsharded(UnshardedComputeHookTenant {
                node_id,
                preferred_az,
                send_lock: Arc::default(),
            })
        }
    }

    pub(super) fn get_send_lock(
        &self,
    ) -> &Arc<tokio::sync::Mutex<Option<ComputeRemoteTenantState>>> {
        match self {
            Self::Unsharded(unsharded_tenant) => &unsharded_tenant.send_lock,
            Self::Sharded(sharded_tenant) => &sharded_tenant.send_lock,
        }
    }

    pub(super) fn is_sharded(&self) -> bool {
        matches!(self, ComputeHookTenant::Sharded(_))
    }

    /// Clear compute hook state for the specified shard.
    /// Only valid for [`ComputeHookTenant::Sharded`] instances.
    pub(super) fn remove_shard(
        &mut self,
        tenant_shard_id: TenantShardId,
        stripe_size: ShardStripeSize,
    ) {
        match self {
            ComputeHookTenant::Sharded(sharded) => {
                if sharded.stripe_size != stripe_size
                    || sharded.shard_count != tenant_shard_id.shard_count
                {
                    tracing::warn!("Shard split detected while handling detach")
                }

                let shard_idx = sharded.shards.iter().position(|(shard_number, _node_id)| {
                    *shard_number == tenant_shard_id.shard_number
                });

                if let Some(shard_idx) = shard_idx {
                    sharded.shards.remove(shard_idx);
                } else {
                    // This is a valid but niche case, where the tenant was previously attached
                    // as a Secondary location and then detached, so has no previously notified
                    // state.
                    tracing::info!("Shard not found while handling detach")
                }
            }
            ComputeHookTenant::Unsharded(_) => {
                unreachable!("Detach of unsharded tenants is handled externally");
            }
        }
    }

    /// Set one shard's location.  If stripe size or shard count have changed, Self is reset
    /// and drops existing content.
    pub(super) fn update(&mut self, shard_update: ShardUpdate) {
        let tenant_shard_id = shard_update.tenant_shard_id;
        let node_id = shard_update.node_id;
        let stripe_size = shard_update.stripe_size;
        let preferred_az = shard_update.preferred_az;

        match self {
            Self::Unsharded(unsharded_tenant) if tenant_shard_id.shard_count.count() == 1 => {
                unsharded_tenant.node_id = node_id;
                if unsharded_tenant.preferred_az.as_ref()
                    != preferred_az.as_ref().map(|az| az.as_ref())
                {
                    unsharded_tenant.preferred_az = preferred_az.map(|az| az.as_ref().clone());
                }
            }
            Self::Sharded(sharded_tenant)
                if sharded_tenant.stripe_size == stripe_size
                    && sharded_tenant.shard_count == tenant_shard_id.shard_count =>
            {
                if let Some(existing) = sharded_tenant
                    .shards
                    .iter()
                    .position(|s| s.0 == tenant_shard_id.shard_number)
                {
                    sharded_tenant.shards.get_mut(existing).unwrap().1 = node_id;
                } else {
                    sharded_tenant
                        .shards
                        .push((tenant_shard_id.shard_number, node_id));
                    sharded_tenant.shards.sort_by_key(|s| s.0)
                }

                if sharded_tenant.preferred_az.as_ref()
                    != preferred_az.as_ref().map(|az| az.as_ref())
                {
                    sharded_tenant.preferred_az = preferred_az.map(|az| az.as_ref().clone());
                }
            }
            _ => {
                // Shard count changed: reset struct.
                *self = Self::new(
                    tenant_shard_id,
                    stripe_size,
                    preferred_az.map(|az| az.into_owned()),
                    node_id,
                );
            }
        }
    }
}

/// The state of a timeline we need to notify the compute about.
pub(super) struct ComputeHookTimeline {
    pub(super) generation: SafekeeperGeneration,
    pub(super) safekeepers: Vec<SafekeeperInfo>,

    send_lock: Arc<tokio::sync::Mutex<Option<ComputeRemoteTimelineState>>>,
}

impl ComputeHookTimeline {
    /// Construct a new ComputeHookTimeline with the given safekeepers and generation.
    pub(super) fn new(generation: SafekeeperGeneration, safekeepers: Vec<SafekeeperInfo>) -> Self {
        Self {
            generation,
            safekeepers,
            send_lock: Arc::default(),
        }
    }

    /// Update the state with a new SafekeepersUpdate.
    /// Noop if the update generation is not greater than the current generation.
    pub(super) fn update(&mut self, sk_update: SafekeepersUpdate) {
        if sk_update.generation > self.generation {
            self.generation = sk_update.generation;
            self.safekeepers = sk_update.safekeepers;
        }
    }
}

impl ApiMethod for ComputeHookTimeline {
    type Key = TenantTimelineId;
    type Request = NotifySafekeepersRequest;

    const API_PATH: &'static str = "notify-safekeepers";

    fn trigger_reason() -> &'static str {
        "sk_generation"
    }

    fn trigger_fields(
        req: &NotifySafekeepersRequest,
    ) -> (TenantId, Option<TimelineId>, Option<u64>) {
        (
            req.tenant_id,
            Some(req.timeline_id),
            Some(u64::from(req.generation.into_inner())),
        )
    }

    fn maybe_send(
        &self,
        ttid: TenantTimelineId,
        lock: Option<tokio::sync::OwnedMutexGuard<Option<ComputeRemoteTimelineState>>>,
    ) -> MaybeSendNotifySafekeepersResult {
        let locked = match lock {
            Some(already_locked) => already_locked,
            None => {
                // Lock order: this _must_ be only a try_lock, because we are called inside of the [`ComputeHook::timelines`] lock.
                let Ok(locked) = self.send_lock.clone().try_lock_owned() else {
                    return MaybeSendResult::AwaitLock((ttid, self.send_lock.clone()));
                };
                locked
            }
        };

        if locked
            .as_ref()
            .is_some_and(|s| s.request.generation >= self.generation)
        {
            return MaybeSendResult::Noop;
        }

        MaybeSendResult::Transmit((
            NotifySafekeepersRequest {
                tenant_id: ttid.tenant_id,
                timeline_id: ttid.timeline_id,
                generation: self.generation,
                safekeepers: self.safekeepers.clone(),
            },
            locked,
        ))
    }

    async fn notify_local(
        _env: &LocalEnv,
        cplane: &ComputeControlPlane,
        req: &NotifySafekeepersRequest,
    ) -> Result<(), NotifyError> {
        let NotifySafekeepersRequest {
            tenant_id,
            timeline_id,
            generation,
            safekeepers,
        } = req;

        for (endpoint_name, endpoint) in &cplane.endpoints {
            if endpoint.tenant_id == *tenant_id
                && endpoint.timeline_id == *timeline_id
                && endpoint.status() == EndpointStatus::Running
            {
                tracing::info!("Reconfiguring safekeepers for endpoint {endpoint_name}");

                let safekeepers = safekeepers.iter().map(|sk| sk.id).collect::<Vec<_>>();

                endpoint
                    .reconfigure_safekeepers(safekeepers, *generation)
                    .await
                    .map_err(NotifyError::NeonLocal)?;
            }
        }

        Ok(())
    }
}

pub(super) enum MaybeSendResult<R, K> {
    // Please send this request while holding the lock, and if you succeed then write
    // the request into the lock.
    Transmit(
        (
            R,
            tokio::sync::OwnedMutexGuard<Option<ComputeRemoteState<R>>>,
        ),
    ),
    // Something requires sending, but you must wait for a current sender then call again
    AwaitLock((K, Arc<tokio::sync::Mutex<Option<ComputeRemoteState<R>>>>)),
    // Nothing requires sending
    Noop,
}

pub(super) type MaybeSendNotifyAttachResult = MaybeSendResult<NotifyAttachRequest, TenantId>;
pub(super) type MaybeSendNotifySafekeepersResult =
    MaybeSendResult<NotifySafekeepersRequest, TenantTimelineId>;

impl ApiMethod for ComputeHookTenant {
    type Key = TenantId;
    type Request = NotifyAttachRequest;

    const API_PATH: &'static str = "notify-attach";

    fn trigger_reason() -> &'static str {
        "ps_attach"
    }

    fn trigger_fields(req: &NotifyAttachRequest) -> (TenantId, Option<TimelineId>, Option<u64>) {
        // Attach notifications are tenant-scoped: no timeline, no generation.
        (req.tenant_id, None, None)
    }

    fn maybe_send(
        &self,
        tenant_id: TenantId,
        lock: Option<tokio::sync::OwnedMutexGuard<Option<ComputeRemoteTenantState>>>,
    ) -> MaybeSendNotifyAttachResult {
        let locked = match lock {
            Some(already_locked) => already_locked,
            None => {
                // Lock order: this _must_ be only a try_lock, because we are called inside of the [`ComputeHook::tenants`] lock.
                let Ok(locked) = self.get_send_lock().clone().try_lock_owned() else {
                    return MaybeSendResult::AwaitLock((tenant_id, self.get_send_lock().clone()));
                };
                locked
            }
        };

        let request = match self {
            Self::Unsharded(unsharded_tenant) => Some(NotifyAttachRequest {
                tenant_id,
                shards: vec![NotifyAttachRequestShard {
                    shard_number: ShardNumber(0),
                    node_id: unsharded_tenant.node_id,
                }],
                stripe_size: None,
                preferred_az: unsharded_tenant
                    .preferred_az
                    .as_ref()
                    .map(|az| az.0.clone()),
            }),
            Self::Sharded(sharded_tenant)
                if sharded_tenant.shards.len() == sharded_tenant.shard_count.count() as usize =>
            {
                Some(NotifyAttachRequest {
                    tenant_id,
                    shards: sharded_tenant
                        .shards
                        .iter()
                        .map(|(shard_number, node_id)| NotifyAttachRequestShard {
                            shard_number: *shard_number,
                            node_id: *node_id,
                        })
                        .collect(),
                    stripe_size: Some(sharded_tenant.stripe_size),
                    preferred_az: sharded_tenant.preferred_az.as_ref().map(|az| az.0.clone()),
                })
            }
            Self::Sharded(sharded_tenant) => {
                // Sharded tenant doesn't yet have information for all its shards

                tracing::info!(
                    "ComputeHookTenant::maybe_send: not enough shards ({}/{})",
                    sharded_tenant.shards.len(),
                    sharded_tenant.shard_count.count()
                );
                None
            }
        };

        match request {
            None => {
                // Not yet ready to emit a notification
                tracing::info!("Tenant isn't yet ready to emit a notification");
                MaybeSendResult::Noop
            }
            Some(request)
                if Some(&request) == locked.as_ref().map(|s| &s.request)
                    && locked.as_ref().map(|s| s.applied).unwrap_or(false) =>
            {
                tracing::info!(
                    "Skipping notification because remote state already matches ({:?})",
                    &request
                );
                // No change from the last value successfully sent, and our state indicates that the last
                // value sent was fully applied on the control plane side.
                MaybeSendResult::Noop
            }
            Some(request) => {
                // Our request differs from the last one sent, or the last one sent was not fully applied on the compute side
                MaybeSendResult::Transmit((request, locked))
            }
        }
    }

    async fn notify_local(
        env: &LocalEnv,
        cplane: &ComputeControlPlane,
        req: &NotifyAttachRequest,
    ) -> Result<(), NotifyError> {
        let NotifyAttachRequest {
            tenant_id,
            shards,
            stripe_size,
            preferred_az: _preferred_az,
        } = req;

        for (endpoint_name, endpoint) in &cplane.endpoints {
            if endpoint.tenant_id == *tenant_id && endpoint.status() == EndpointStatus::Running {
                tracing::info!("Reconfiguring pageservers for endpoint {endpoint_name}");

                let shard_count = match shards.len() {
                    1 => ShardCount::unsharded(),
                    n => ShardCount(n.try_into().expect("too many shards")),
                };

                let mut shard_infos: HashMap<ShardIndex, PageserverShardInfo> = HashMap::new();

                let prefer_protocol = if endpoint.grpc {
                    PageserverProtocol::Grpc
                } else {
                    PageserverProtocol::Libpq
                };

                for shard in shards.iter() {
                    let ps_conf = env
                        .get_pageserver_conf(shard.node_id)
                        .expect("Unknown pageserver");

                    let libpq_url = Some({
                        let (host, port) = parse_host_port(&ps_conf.listen_pg_addr)
                            .expect("Unable to parse listen_pg_addr");
                        let port = port.unwrap_or(5432);
                        format!("postgres://no_user@{host}:{port}")
                    });
                    let grpc_url = if let Some(grpc_addr) = &ps_conf.listen_grpc_addr {
                        let (host, port) =
                            parse_host_port(grpc_addr).expect("invalid gRPC address");
                        let port = port.unwrap_or(DEFAULT_GRPC_LISTEN_PORT);
                        Some(format!("grpc://no_user@{host}:{port}"))
                    } else {
                        None
                    };
                    let pageserver = PageserverShardConnectionInfo {
                        id: Some(shard.node_id),
                        libpq_url,
                        grpc_url,
                    };
                    let shard_info = PageserverShardInfo {
                        pageservers: vec![pageserver],
                    };
                    shard_infos.insert(
                        ShardIndex {
                            shard_number: shard.shard_number,
                            shard_count,
                        },
                        shard_info,
                    );
                }

                let pageserver_conninfo = PageserverConnectionInfo {
                    shard_count,
                    stripe_size: stripe_size.map(|val| ShardStripeSize(val.0)),
                    shards: shard_infos,
                    prefer_protocol,
                };

                endpoint
                    .reconfigure_pageservers(&pageserver_conninfo)
                    .await
                    .map_err(NotifyError::NeonLocal)?;
            }
        }

        Ok(())
    }
}

/// Callers may give us a list of these when asking us to send a bulk batch
/// of notifications in the background.  This is a 'notification' in the sense of
/// other code notifying us of a shard's status, rather than being the final notification
/// that we send upwards to the control plane for the whole tenant.
pub(crate) struct ShardUpdate<'a> {
    pub(crate) tenant_shard_id: TenantShardId,
    pub(crate) node_id: NodeId,
    pub(crate) stripe_size: ShardStripeSize,
    pub(crate) preferred_az: Option<Cow<'a, AvailabilityZone>>,
}

pub(crate) struct SafekeepersUpdate {
    pub(crate) tenant_id: TenantId,
    pub(crate) timeline_id: TimelineId,
    pub(crate) generation: SafekeeperGeneration,
    pub(crate) safekeepers: Vec<SafekeeperInfo>,
}
