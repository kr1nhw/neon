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

#[cfg(test)]
mod tests {
    use super::*;

    const STRIPE_SIZE: ShardStripeSize = ShardStripeSize(16 * 1024);

    fn unsharded_id(tenant_id: TenantId) -> TenantShardId {
        TenantShardId {
            tenant_id,
            shard_number: ShardNumber(0),
            shard_count: ShardCount::unsharded(),
        }
    }

    fn sharded_id(tenant_id: TenantId, shard_number: u8, shard_count: u8) -> TenantShardId {
        TenantShardId {
            tenant_id,
            shard_number: ShardNumber(shard_number),
            shard_count: ShardCount::new(shard_count),
        }
    }

    #[test]
    fn update_resets_state_when_shard_count_changes() {
        let tenant_id = TenantId::generate();

        // Unsharded -> sharded: the aggregated shard list is reset, so only the
        // shard from the update remains.
        let mut tenant = ComputeHookTenant::new(
            unsharded_id(tenant_id),
            STRIPE_SIZE,
            Some(AvailabilityZone("az-1".to_string())),
            NodeId(1),
        );
        assert!(!tenant.is_sharded());

        tenant.update(ShardUpdate {
            tenant_shard_id: sharded_id(tenant_id, 1, 2),
            node_id: NodeId(2),
            stripe_size: STRIPE_SIZE,
            preferred_az: None,
        });
        assert!(tenant.is_sharded());
        {
            // Only one of the two shards is known after the reset, so nothing goes out.
            assert!(matches!(
                tenant.maybe_send(tenant_id, None),
                MaybeSendResult::Noop
            ));

            tenant.update(ShardUpdate {
                tenant_shard_id: sharded_id(tenant_id, 0, 2),
                node_id: NodeId(4),
                stripe_size: STRIPE_SIZE,
                preferred_az: None,
            });
            let MaybeSendResult::Transmit((request, _)) = tenant.maybe_send(tenant_id, None) else {
                panic!("a complete sharded tenant must be transmitted");
            };
            assert_eq!(
                request.shards,
                vec![
                    NotifyAttachRequestShard {
                        shard_number: ShardNumber(0),
                        node_id: NodeId(4),
                    },
                    NotifyAttachRequestShard {
                        shard_number: ShardNumber(1),
                        node_id: NodeId(2),
                    },
                ]
            );
            assert_eq!(request.stripe_size, Some(STRIPE_SIZE));
            // The reset took the AZ from the first update (`None`), not the old state.
            assert_eq!(request.preferred_az, None);
        }

        // Sharded -> unsharded: same reset path, in the other direction.
        tenant.update(ShardUpdate {
            tenant_shard_id: unsharded_id(tenant_id),
            node_id: NodeId(3),
            stripe_size: STRIPE_SIZE,
            preferred_az: Some(Cow::Owned(AvailabilityZone("az-2".to_string()))),
        });
        assert!(!tenant.is_sharded());
        {
            let MaybeSendResult::Transmit((request, _)) = tenant.maybe_send(tenant_id, None) else {
                panic!("an unsharded tenant must be transmitted");
            };
            assert_eq!(
                request.shards,
                vec![NotifyAttachRequestShard {
                    shard_number: ShardNumber(0),
                    node_id: NodeId(3),
                }]
            );
            assert_eq!(request.stripe_size, None);
            assert_eq!(request.preferred_az.as_deref(), Some("az-2"));
        }
    }

    #[test]
    fn update_keeps_state_for_same_layout_and_resets_on_stripe_size_change() {
        let tenant_id = TenantId::generate();
        let mut tenant =
            ComputeHookTenant::new(sharded_id(tenant_id, 0, 2), STRIPE_SIZE, None, NodeId(1));

        // Same shard count and stripe size: only the shard's node changes.
        tenant.update(ShardUpdate {
            tenant_shard_id: sharded_id(tenant_id, 0, 2),
            node_id: NodeId(7),
            stripe_size: STRIPE_SIZE,
            preferred_az: None,
        });
        tenant.update(ShardUpdate {
            tenant_shard_id: sharded_id(tenant_id, 1, 2),
            node_id: NodeId(8),
            stripe_size: STRIPE_SIZE,
            preferred_az: Some(Cow::Owned(AvailabilityZone("az-3".to_string()))),
        });
        {
            let MaybeSendResult::Transmit((request, _)) = tenant.maybe_send(tenant_id, None) else {
                panic!("two shards are complete and must be transmitted");
            };
            assert_eq!(request.shards.len(), 2);
            assert_eq!(
                request.shards,
                vec![
                    NotifyAttachRequestShard {
                        shard_number: ShardNumber(0),
                        node_id: NodeId(7),
                    },
                    NotifyAttachRequestShard {
                        shard_number: ShardNumber(1),
                        node_id: NodeId(8),
                    },
                ]
            );
            assert_eq!(request.stripe_size, Some(STRIPE_SIZE));
            assert_eq!(request.preferred_az.as_deref(), Some("az-3"));
        }

        // A different stripe size resets the state, dropping the aggregated shards.
        let new_stripe_size = ShardStripeSize(STRIPE_SIZE.0 * 2);
        tenant.update(ShardUpdate {
            tenant_shard_id: sharded_id(tenant_id, 1, 2),
            node_id: NodeId(9),
            stripe_size: new_stripe_size,
            preferred_az: None,
        });
        // Only the shard from the update survived the reset, so the tenant is not
        // complete any more and nothing is emitted.
        assert!(matches!(
            tenant.maybe_send(tenant_id, None),
            MaybeSendResult::Noop
        ));

        tenant.update(ShardUpdate {
            tenant_shard_id: sharded_id(tenant_id, 0, 2),
            node_id: NodeId(10),
            stripe_size: new_stripe_size,
            preferred_az: None,
        });
        let MaybeSendResult::Transmit((request, _)) = tenant.maybe_send(tenant_id, None) else {
            panic!("both shards are known again, so the request goes out");
        };
        assert_eq!(
            request.shards,
            vec![
                NotifyAttachRequestShard {
                    shard_number: ShardNumber(0),
                    node_id: NodeId(10),
                },
                NotifyAttachRequestShard {
                    shard_number: ShardNumber(1),
                    node_id: NodeId(9),
                },
            ]
        );
        assert_eq!(request.stripe_size, Some(new_stripe_size));
        assert_eq!(request.preferred_az, None);
    }

    #[test]
    fn maybe_send_coalesces_only_fully_applied_requests() {
        let tenant_id = TenantId::generate();
        let mut tenant =
            ComputeHookTenant::new(unsharded_id(tenant_id), STRIPE_SIZE, None, NodeId(1));

        let MaybeSendResult::Transmit((request, mut guard)) = tenant.maybe_send(tenant_id, None)
        else {
            panic!("the first notification must be transmitted");
        };
        // Persisted by the control plane but not applied to running computes: retry.
        *guard = Some(ComputeRemoteState {
            request,
            applied: false,
        });
        drop(guard);
        assert!(!matches!(
            tenant.maybe_send(tenant_id, None),
            MaybeSendResult::Noop
        ));

        let MaybeSendResult::Transmit((request, mut guard)) = tenant.maybe_send(tenant_id, None)
        else {
            panic!("an unapplied request must be retried");
        };
        *guard = Some(ComputeRemoteState {
            request,
            applied: true,
        });
        drop(guard);
        assert!(matches!(
            tenant.maybe_send(tenant_id, None),
            MaybeSendResult::Noop
        ));

        // Moving the shard invalidates the cached request.
        tenant.update(ShardUpdate {
            tenant_shard_id: unsharded_id(tenant_id),
            node_id: NodeId(2),
            stripe_size: STRIPE_SIZE,
            preferred_az: None,
        });
        let MaybeSendResult::Transmit((request, _)) = tenant.maybe_send(tenant_id, None) else {
            panic!("a moved shard must be transmitted");
        };
        assert_eq!(request.shards[0].node_id, NodeId(2));
    }

    #[test]
    fn maybe_send_defers_while_the_send_lock_is_held() {
        let tenant_id = TenantId::generate();
        let tenant = ComputeHookTenant::new(unsharded_id(tenant_id), STRIPE_SIZE, None, NodeId(1));

        let send_lock = tenant.get_send_lock().clone();
        assert!(Arc::ptr_eq(&send_lock, tenant.get_send_lock()));
        let guard = Arc::clone(&send_lock)
            .try_lock_owned()
            .expect("the lock is free");

        let MaybeSendResult::AwaitLock((key, lock)) = tenant.maybe_send(tenant_id, None) else {
            panic!("a held lock must defer the notification");
        };
        assert_eq!(key, tenant_id);
        assert!(Arc::ptr_eq(&lock, &send_lock));

        drop(guard);
        drop(lock);
        let MaybeSendResult::Transmit((request, _)) = tenant.maybe_send(tenant_id, None) else {
            panic!("the notification goes out once the lock is released");
        };
        assert_eq!(request.shards.len(), 1);
    }

    #[test]
    #[should_panic(expected = "Detach of unsharded tenants is handled externally")]
    fn remove_shard_on_unsharded_tenant_is_a_bug() {
        let tenant_id = TenantId::generate();
        let mut tenant =
            ComputeHookTenant::new(unsharded_id(tenant_id), STRIPE_SIZE, None, NodeId(1));
        tenant.remove_shard(unsharded_id(tenant_id), STRIPE_SIZE);
    }

    #[test]
    fn api_method_metadata_and_trigger_fields() {
        assert_eq!(<ComputeHookTenant as ApiMethod>::API_PATH, "notify-attach");
        assert_eq!(ComputeHookTenant::trigger_reason(), "ps_attach");
        assert_eq!(
            <ComputeHookTimeline as ApiMethod>::API_PATH,
            "notify-safekeepers"
        );
        assert_eq!(ComputeHookTimeline::trigger_reason(), "sk_generation");

        let tenant_id = TenantId::generate();
        let attach_request = NotifyAttachRequest {
            tenant_id,
            preferred_az: Some("az-1".to_string()),
            stripe_size: Some(STRIPE_SIZE),
            shards: vec![NotifyAttachRequestShard {
                shard_number: ShardNumber(0),
                node_id: NodeId(1),
            }],
        };
        // Attach notifications are tenant-scoped: no timeline, no generation.
        assert_eq!(
            ComputeHookTenant::trigger_fields(&attach_request),
            (tenant_id, None, None)
        );

        let timeline_id = TimelineId::generate();
        let safekeepers_request = NotifySafekeepersRequest {
            tenant_id,
            timeline_id,
            generation: SafekeeperGeneration::new(42),
            safekeepers: vec![SafekeeperInfo {
                id: NodeId(1),
                hostname: Some("sk-1".to_string()),
            }],
        };
        assert_eq!(
            ComputeHookTimeline::trigger_fields(&safekeepers_request),
            (tenant_id, Some(timeline_id), Some(42))
        );
    }

    #[test]
    fn timeline_update_ignores_non_advancing_generations() {
        let tenant_id = TenantId::generate();
        let timeline_id = TimelineId::generate();
        let mut timeline = ComputeHookTimeline::new(
            SafekeeperGeneration::new(4),
            vec![SafekeeperInfo {
                id: NodeId(1),
                hostname: None,
            }],
        );

        // An equal generation is stale information: keep the current state.
        timeline.update(SafekeepersUpdate {
            tenant_id,
            timeline_id,
            generation: SafekeeperGeneration::new(4),
            safekeepers: vec![],
        });
        assert_eq!(timeline.safekeepers.len(), 1);
        assert_eq!(u64::from(timeline.generation.into_inner()), 4);

        // A greater generation replaces both the generation and the safekeepers.
        timeline.update(SafekeepersUpdate {
            tenant_id,
            timeline_id,
            generation: SafekeeperGeneration::new(5),
            safekeepers: vec![SafekeeperInfo {
                id: NodeId(2),
                hostname: Some("sk-2".to_string()),
            }],
        });
        assert_eq!(u64::from(timeline.generation.into_inner()), 5);
        assert_eq!(timeline.safekeepers.len(), 1);
        assert_eq!(timeline.safekeepers[0].id, NodeId(2));
    }

    #[test]
    fn timeline_maybe_send_defers_while_the_send_lock_is_held() {
        let tenant_id = TenantId::generate();
        let timeline_id = TimelineId::generate();
        let ttid = TenantTimelineId::new(tenant_id, timeline_id);
        let timeline = ComputeHookTimeline::new(
            SafekeeperGeneration::new(3),
            vec![SafekeeperInfo {
                id: NodeId(1),
                hostname: None,
            }],
        );

        let send_lock = timeline.send_lock.clone();
        let guard = Arc::clone(&send_lock)
            .try_lock_owned()
            .expect("the lock is free");

        let MaybeSendResult::AwaitLock((key, lock)) = timeline.maybe_send(ttid, None) else {
            panic!("a held lock must defer the notification");
        };
        assert_eq!(key, ttid);
        assert!(Arc::ptr_eq(&lock, &send_lock));

        drop(guard);
        drop(lock);
        let MaybeSendResult::Transmit((request, _)) = timeline.maybe_send(ttid, None) else {
            panic!("the notification goes out once the lock is released");
        };
        assert_eq!(request.tenant_id, tenant_id);
        assert_eq!(request.timeline_id, timeline_id);
        assert_eq!(u64::from(request.generation.into_inner()), 3);
        assert_eq!(request.safekeepers.len(), 1);
    }

    #[test]
    fn compute_remote_state_equality_includes_the_applied_flag() {
        let applied = ComputeRemoteState {
            request: 7_u32,
            applied: true,
        };

        assert_eq!(
            applied,
            ComputeRemoteState {
                request: 7_u32,
                applied: true,
            }
        );
        assert_ne!(
            applied,
            ComputeRemoteState {
                request: 7_u32,
                applied: false,
            }
        );
        assert_ne!(
            applied,
            ComputeRemoteState {
                request: 8_u32,
                applied: true,
            }
        );
        assert!(format!("{applied:?}").contains("applied: true"));
    }
}
