use pageserver_api::shard::{DEFAULT_STRIPE_SIZE, ShardCount, ShardNumber};
use safekeeper_api::membership::SafekeeperGeneration;
use utils::id::{NodeId, TenantId, TimelineId};

use super::request::NotifyAttachRequestShard;
use super::tests::{
    install_tracing_subscriber, ready_tenant_state, request_body, spawn_mock_server,
    trigger_hook_config,
};
use super::*;

// ---------------------------------------------------------------------------
// State-machine arm coverage (update/remove_shard, timeline maybe_send) and
// legacy safekeepers routing, which the delivery tests above don't reach.
// ---------------------------------------------------------------------------

#[test]
fn tenant_update_and_remove_shard_paths() -> anyhow::Result<()> {
    use pageserver_api::controller_api::AvailabilityZone;
    use std::borrow::Cow;

    let tenant = TenantId::generate();
    let tsid = |n: u8| TenantShardId {
        tenant_id: tenant,
        shard_number: ShardNumber(n),
        shard_count: ShardCount::new(2),
    };

    // Unsharded update: node and preferred-AZ changes propagate into the
    // emitted request.
    let unsharded_id = TenantShardId {
        tenant_id: tenant,
        shard_number: ShardNumber(0),
        shard_count: ShardCount::new(0),
    };
    let mut unsharded =
        ComputeHookTenant::new(unsharded_id, ShardStripeSize(12345), None, NodeId(1));
    assert!(!unsharded.is_sharded());
    unsharded.update(ShardUpdate {
        tenant_shard_id: unsharded_id,
        node_id: NodeId(2),
        stripe_size: ShardStripeSize(12345),
        preferred_az: Some(Cow::Owned(AvailabilityZone("az-1".to_string()))),
    });
    let MaybeSendResult::Transmit((request, guard)) = unsharded.maybe_send(tenant, None) else {
        anyhow::bail!("expected Transmit after unsharded update");
    };
    assert_eq!(request.shards[0].node_id, NodeId(2));
    assert_eq!(request.preferred_az.as_deref(), Some("az-1"));
    drop(guard);

    // Sharded: updating an existing shard rewrites its node, updating a new
    // shard pushes and re-sorts; the full set transmits with stripe_size.
    let mut sharded = ComputeHookTenant::new(tsid(1), ShardStripeSize(12345), None, NodeId(1));
    assert!(sharded.is_sharded());
    sharded.update(ShardUpdate {
        tenant_shard_id: tsid(1),
        node_id: NodeId(5),
        stripe_size: ShardStripeSize(12345),
        preferred_az: Some(Cow::Owned(AvailabilityZone("az-1".to_string()))),
    });
    sharded.update(ShardUpdate {
        tenant_shard_id: tsid(0),
        node_id: NodeId(4),
        stripe_size: ShardStripeSize(12345),
        preferred_az: Some(Cow::Owned(AvailabilityZone("az-1".to_string()))),
    });
    let MaybeSendResult::Transmit((request, guard)) = sharded.maybe_send(tenant, None) else {
        anyhow::bail!("sharded tenant with all shards present should transmit");
    };
    assert_eq!(
        request.shards,
        vec![
            NotifyAttachRequestShard {
                shard_number: ShardNumber(0),
                node_id: NodeId(4)
            },
            NotifyAttachRequestShard {
                shard_number: ShardNumber(1),
                node_id: NodeId(5)
            },
        ]
    );
    assert_eq!(request.stripe_size, Some(ShardStripeSize(12345)));
    assert_eq!(request.preferred_az.as_deref(), Some("az-1"));
    drop(guard);

    // remove_shard with a mismatched stripe (split raced with detach) warns
    // but still removes the shard; removing a shard that is no longer present
    // is a no-op.
    sharded.remove_shard(tsid(0), ShardStripeSize(999));
    sharded.remove_shard(tsid(0), ShardStripeSize(12345));

    // One of two shards left: not ready to emit a notification.
    assert!(matches!(
        sharded.maybe_send(tenant, None),
        MaybeSendResult::Noop
    ));

    Ok(())
}

#[test]
fn timeline_update_and_maybe_send_paths() -> anyhow::Result<()> {
    let tenant = TenantId::generate();
    let timeline = TimelineId::generate();
    let ttid = TenantTimelineId::new(tenant, timeline);
    let two_sks = vec![
        SafekeeperInfo {
            id: NodeId(1),
            hostname: Some("sk-1.example.com".to_string()),
        },
        SafekeeperInfo {
            id: NodeId(2),
            hostname: None,
        },
    ];

    let mut timeline_state = ComputeHookTimeline::new(SafekeeperGeneration::new(3), two_sks);

    // Stale (lower) generation updates are ignored.
    timeline_state.update(SafekeepersUpdate {
        tenant_id: tenant,
        timeline_id: timeline,
        generation: SafekeeperGeneration::new(2),
        safekeepers: vec![],
    });

    let MaybeSendResult::Transmit((request, guard)) = timeline_state.maybe_send(ttid, None) else {
        anyhow::bail!("expected Transmit for timeline");
    };
    assert_eq!(request.tenant_id, tenant);
    assert_eq!(request.timeline_id, timeline);
    assert_eq!(u64::from(request.generation.into_inner()), 3);
    assert_eq!(request.safekeepers.len(), 2);

    // While the guard is held externally, maybe_send must report AwaitLock:
    // maybe_send only ever try_locks (it runs under the timelines lock).
    assert!(matches!(
        timeline_state.maybe_send(ttid, None),
        MaybeSendResult::AwaitLock(_)
    ));

    // Handing the held guard back in covers the pre-locked path.
    let MaybeSendResult::Transmit((request, mut guard)) =
        timeline_state.maybe_send(ttid, Some(guard))
    else {
        anyhow::bail!("expected Transmit on pre-locked path");
    };
    assert_eq!(u64::from(request.generation.into_inner()), 3);

    // Mark the request as applied: an unchanged membership is a Noop.
    *guard = Some(ComputeRemoteState {
        request,
        applied: true,
    });
    drop(guard);
    assert!(matches!(
        timeline_state.maybe_send(ttid, None),
        MaybeSendResult::Noop
    ));

    // A higher generation replaces the membership and transmits again.
    timeline_state.update(SafekeepersUpdate {
        tenant_id: tenant,
        timeline_id: timeline,
        generation: SafekeeperGeneration::new(9),
        safekeepers: vec![SafekeeperInfo {
            id: NodeId(3),
            hostname: Some("sk-3.example.com".to_string()),
        }],
    });
    let MaybeSendResult::Transmit((request, _guard)) = timeline_state.maybe_send(ttid, None) else {
        anyhow::bail!("expected Transmit after generation bump");
    };
    assert_eq!(u64::from(request.generation.into_inner()), 9);
    assert_eq!(request.safekeepers.len(), 1);

    Ok(())
}

#[tokio::test]
async fn notify_safekeepers_legacy_routes_to_jobserver_url() {
    let (addr, received, server) = spawn_mock_server("200 OK").await;
    let tenant = TenantId::generate();
    let timeline = TimelineId::generate();
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Legacy,
        ComputeHookPayload::Off,
        Some(format!("http://{addr}")),
        None,
    ))
    .unwrap();

    // The SK-class legacy callback targets jobserver_url, not ops_url which
    // is used by notify-attach.
    let result = hook
        .notify_safekeepers(
            SafekeepersUpdate {
                tenant_id: tenant,
                timeline_id: timeline,
                generation: SafekeeperGeneration::new(5),
                safekeepers: vec![SafekeeperInfo {
                    id: NodeId(1),
                    hostname: Some("sk-1.example.com".to_string()),
                }],
            },
            &CancellationToken::new(),
        )
        .await;
    assert!(result.is_ok());

    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("PUT /notify-safekeepers"),
        "legacy safekeepers path expected, got: {}",
        requests[0].lines().next().unwrap_or_default()
    );
    let body = request_body(&requests[0]);
    assert_eq!(body["tenant_id"], tenant.to_string());
    assert_eq!(body["timeline_id"], timeline.to_string());
    assert_eq!(body["generation"], serde_json::json!(5));
    assert_eq!(
        body["safekeepers"][0]["hostname"],
        serde_json::json!("sk-1.example.com")
    );
    server.abort();
}

#[tokio::test]
async fn trigger_mode_payload_on_without_source_sends_thin_request() {
    let (addr, received, server) = spawn_mock_server("200 OK").await;
    let tenant = TenantId::generate();
    let (tenants, send_result) = ready_tenant_state(tenant);
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::On,
        Some(format!("http://{addr}")),
        None,
    ))
    .unwrap();
    // payload=on but no source installed (e.g. torn-down tenant): the trigger
    // request must still go out thin; the jobserver refetches.

    let result = hook
        .notify_execute(&tenants, send_result, &CancellationToken::new())
        .await;
    assert!(result.is_ok());

    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let body = request_body(&requests[0]);
    assert!(body.get("payload").is_none());
    server.abort();
}

#[tokio::test]
async fn set_payload_source_first_writer_wins() {
    use pageserver_api::controller_api::{
        ScPlacements, ScSafekeeperSet, ScShard, ScShardStatus, ScTenantAssignments,
    };
    use pageserver_api::models::ShardParameters;

    fn payload(tenant: TenantId) -> ScTenantAssignments {
        ScTenantAssignments {
            tenant_id: tenant,
            placements: ScPlacements {
                shard_params: ShardParameters {
                    count: ShardCount::new(0),
                    stripe_size: DEFAULT_STRIPE_SIZE,
                },
                shards: vec![ScShard {
                    shard_id: TenantShardId {
                        tenant_id: tenant,
                        shard_number: ShardNumber(0),
                        shard_count: ShardCount::new(0),
                    },
                    node_id: NodeId(1),
                    generation: 42,
                    status: ScShardStatus::Attached,
                    http_addr: "10.0.0.1:12345".to_string(),
                    pg_addr: "10.0.0.1:6400".to_string(),
                }],
            },
            safekeepers: ScSafekeeperSet { timelines: vec![] },
        }
    }

    let (addr, received, server) = spawn_mock_server("200 OK").await;
    let tenant = TenantId::from([0xab; 16]);
    let (tenants, send_result) = ready_tenant_state(tenant);
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::On,
        Some(format!("http://{addr}")),
        None,
    ))
    .unwrap();

    // First install wins; the second is ignored with a warning.
    let expected = serde_json::to_value(payload(tenant)).unwrap();
    hook.set_payload_source(Arc::new(move |t, _tl| {
        Box::pin(futures::future::ready(Some(payload(t))))
    }));
    hook.set_payload_source(Arc::new(|_t, _tl| Box::pin(futures::future::ready(None))));

    let result = hook
        .notify_execute(&tenants, send_result, &CancellationToken::new())
        .await;
    assert!(result.is_ok());

    let body = request_body(&received.lock().unwrap()[0]);
    assert_eq!(body["payload"], expected);
    server.abort();
}

/// A sharded tenant which has not yet reported all of its shards must not emit
/// a notification: the request would be missing shards.
#[test]
fn tenant_maybe_send_waits_for_all_shards() -> anyhow::Result<()> {
    // The "not enough shards" path logs with structured fields.
    install_tracing_subscriber();
    let tenant = TenantId::generate();
    let partially_known = TenantShardId {
        tenant_id: tenant,
        shard_number: ShardNumber(0),
        shard_count: ShardCount::new(2),
    };
    let state = ComputeHookTenant::new(partially_known, ShardStripeSize(12345), None, NodeId(1));
    assert!(state.is_sharded());

    // Only shard 0 is known out of 2: no request can be built yet.
    let result = state.maybe_send(tenant, None);
    assert!(
        matches!(result, MaybeSendResult::Noop),
        "incomplete shard set must not be notified"
    );

    // Once the second shard arrives the request is transmitted.
    let mut state = state;
    state.update(ShardUpdate {
        tenant_shard_id: TenantShardId {
            tenant_id: tenant,
            shard_number: ShardNumber(1),
            shard_count: ShardCount::new(2),
        },
        node_id: NodeId(2),
        stripe_size: ShardStripeSize(12345),
        preferred_az: None,
    });
    let MaybeSendResult::Transmit((request, guard)) = state.maybe_send(tenant, None) else {
        anyhow::bail!("complete shard set should transmit");
    };
    assert_eq!(request.shards.len(), 2);
    drop(guard);
    Ok(())
}

/// `maybe_send` accepts a send lock which the caller already holds
/// (`notify_execute` passes it through from the deliver path).
#[tokio::test]
async fn tenant_maybe_send_uses_pregranted_send_lock() -> anyhow::Result<()> {
    let tenant = TenantId::generate();
    let tenant_shard_id = TenantShardId {
        tenant_id: tenant,
        shard_number: ShardNumber(0),
        shard_count: ShardCount::new(0),
    };
    let state = ComputeHookTenant::new(tenant_shard_id, ShardStripeSize(12345), None, NodeId(1));

    let guard = state.get_send_lock().clone().lock_owned().await;
    let MaybeSendResult::Transmit((request, guard)) = state.maybe_send(tenant, Some(guard)) else {
        anyhow::bail!("unsharded tenant should transmit");
    };
    assert_eq!(request.tenant_id, tenant);
    assert_eq!(request.shards[0].node_id, NodeId(1));
    drop(guard);
    Ok(())
}

/// A pending notification identical to the one already applied on the compute
/// side is coalesced away.
#[test]
fn tenant_maybe_send_skips_already_applied_state() -> anyhow::Result<()> {
    // The "already matches" skip logs the request it is coalescing away.
    install_tracing_subscriber();
    let tenant = TenantId::generate();
    let tenant_shard_id = TenantShardId {
        tenant_id: tenant,
        shard_number: ShardNumber(0),
        shard_count: ShardCount::new(0),
    };
    let state = ComputeHookTenant::new(tenant_shard_id, ShardStripeSize(12345), None, NodeId(1));

    let MaybeSendResult::Transmit((request, guard)) = state.maybe_send(tenant, None) else {
        anyhow::bail!("first send should transmit");
    };

    // Mark the transmitted request as applied, the way the delivery path does
    // after a 2xx response.
    let mut guard = guard;
    *guard = Some(ComputeRemoteState {
        request,
        applied: true,
    });
    drop(guard);

    // Same state again: nothing to do.
    let result = state.maybe_send(tenant, None);
    assert!(
        matches!(result, MaybeSendResult::Noop),
        "identical applied state should not be re-sent"
    );
    Ok(())
}
