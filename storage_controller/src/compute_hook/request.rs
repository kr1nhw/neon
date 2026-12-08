//! Request body types sent to the control-plane notification endpoints.
//! Split out of the compute hook module for review.
use pageserver_api::shard::{ShardNumber, ShardStripeSize};
use safekeeper_api::membership::SafekeeperGeneration;
use serde::{Deserialize, Serialize};
use utils::id::{NodeId, TenantId, TimelineId};

#[derive(Serialize, Deserialize, Debug, Eq, PartialEq)]
pub(super) struct NotifyAttachRequestShard {
    pub(super) node_id: NodeId,
    pub(super) shard_number: ShardNumber,
}

/// Request body that we send to the control plane to notify it of where a tenant is attached
#[derive(Serialize, Deserialize, Debug, Eq, PartialEq)]
pub(super) struct NotifyAttachRequest {
    pub(super) tenant_id: TenantId,
    pub(super) preferred_az: Option<String>,
    pub(super) stripe_size: Option<ShardStripeSize>,
    pub(super) shards: Vec<NotifyAttachRequestShard>,
}

#[derive(Serialize, Deserialize, Debug, Eq, PartialEq, Clone)]
pub(crate) struct SafekeeperInfo {
    pub id: NodeId,
    /// Hostname of the safekeeper.
    /// It exists for better debuggability. Might be missing.
    /// Should not be used for anything else.
    pub hostname: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Eq, PartialEq)]
pub(super) struct NotifySafekeepersRequest {
    pub(super) tenant_id: TenantId,
    pub(super) timeline_id: TimelineId,
    pub(super) generation: SafekeeperGeneration,
    pub(super) safekeepers: Vec<SafekeeperInfo>,
}
