use std::time::Duration;

use pageserver_api::shard::{DEFAULT_STRIPE_SIZE, ShardCount, ShardNumber};
use utils::id::{NodeId, TenantId};

use super::tests::{
    install_tracing_subscriber, ready_tenant_state, request_body, spawn_mock_server,
    trigger_hook_config,
};
use super::*;

// ---------------------------------------------------------------------------
// Delivery-path coverage: drives `notify_execute` / `do_trigger_notify`
// against a mock HTTP server (Trigger/Legacy routing, payload on/off).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn notify_execute_trigger_mode_sends_unified_request() {
    let (addr, received, server) = spawn_mock_server("200 OK").await;
    let tenant = TenantId::from([0xab; 16]);
    let (tenants, send_result) = ready_tenant_state(tenant);
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::Off,
        Some(format!("http://{addr}")),
        None,
    ))
    .unwrap();

    let result = hook
        .notify_execute(&tenants, send_result, &CancellationToken::new())
        .await;
    assert!(result.is_ok());

    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("PUT /internal/compute/reconfigure-trigger"),
        "unexpected request line: {}",
        requests[0].lines().next().unwrap_or_default()
    );
    let body = request_body(&requests[0]);
    assert_eq!(body["tenant_id"], tenant.to_string());
    assert_eq!(body["reason"], "ps_attach");
    assert!(body["timeline_id"].is_null());
    assert!(body["generation"].is_null());
    // Thin trigger requests never carry a payload field.
    assert!(body.get("payload").is_none());
    server.abort();
}

#[tokio::test]
async fn notify_execute_trigger_mode_inlines_payload_when_on() {
    use pageserver_api::controller_api::{
        ScPlacements, ScSafekeeperSet, ScShard, ScShardStatus, ScTenantAssignments,
    };
    use pageserver_api::models::ShardParameters;

    fn sample_payload(tenant: TenantId) -> ScTenantAssignments {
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

    let expected = serde_json::to_value(sample_payload(tenant)).unwrap();
    hook.set_payload_source(Arc::new(move |_t, _tl| {
        Box::pin(futures::future::ready(Some(sample_payload(tenant))))
    }));

    let result = hook
        .notify_execute(&tenants, send_result, &CancellationToken::new())
        .await;
    assert!(result.is_ok());

    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let body = request_body(&requests[0]);
    assert_eq!(body["payload"], expected);
    server.abort();
}

#[tokio::test]
async fn notify_execute_trigger_mode_without_urls_is_fatal() {
    let (tenants, send_result) = ready_tenant_state(TenantId::generate());
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::Off,
        None,
        None,
    ))
    .unwrap();

    // Dev-mode misconfiguration: no jobserver or control-plane URL to target.
    let result = hook
        .notify_execute(&tenants, send_result, &CancellationToken::new())
        .await;
    assert!(matches!(
        result,
        Err(NotifyError::Fatal(StatusCode::SERVICE_UNAVAILABLE))
    ));
}

#[tokio::test]
async fn notify_execute_noop_returns_ok() {
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::Off,
        None,
        None,
    ))
    .unwrap();
    let tenants: std::sync::Mutex<HashMap<TenantId, ComputeHookTenant>> =
        std::sync::Mutex::new(HashMap::new());

    let result = hook
        .notify_execute(&tenants, MaybeSendResult::Noop, &CancellationToken::new())
        .await;
    assert!(result.is_ok());
}

// ---------------------------------------------------------------------------
// Trigger retry policy.
//

/// Fast exponential phase, then the aging ladder 5min/15min/60min cap.
#[test]
fn trigger_retry_delay_fast_then_aging_ladder() {
    use super::trigger::trigger_retry_delay;

    let fast = 5;
    // Fast phase: exponential growth from 100ms, well under the ladder.
    assert_eq!(trigger_retry_delay(1, fast), Duration::from_millis(200));
    assert_eq!(trigger_retry_delay(2, fast), Duration::from_millis(400));
    assert!(trigger_retry_delay(3, fast) < trigger_retry_delay(4, fast));
    // Ladder: 5min, 15min, then the 60min cap forever.
    assert_eq!(
        trigger_retry_delay(fast + 1, fast),
        Duration::from_secs(300)
    );
    assert_eq!(
        trigger_retry_delay(fast + 2, fast),
        Duration::from_secs(900)
    );
    assert_eq!(
        trigger_retry_delay(fast + 3, fast),
        Duration::from_secs(3600)
    );
    assert_eq!(
        trigger_retry_delay(fast + 100, fast),
        Duration::from_secs(3600)
    );
    // Edge: zero fast attempts goes straight to the ladder.
    assert_eq!(trigger_retry_delay(1, 0), Duration::from_secs(300));
}

/// A retryable failure (503) is never dropped: the delivery keeps retrying
/// through the ladder; shutdown is the only exit besides delivery.
#[tokio::test]
async fn notify_execute_trigger_mode_never_drops_retryable_failures() {
    // The retry ladder logs on every attempt; a subscriber makes those
    // arguments evaluate.
    install_tracing_subscriber();

    let (addr, received, server) = spawn_mock_server("503 Service Unavailable").await;
    let tenant = TenantId::from([0xab; 16]);
    let (tenants, send_result) = ready_tenant_state(tenant);
    let mut config = trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::Off,
        Some(format!("http://{addr}")),
        None,
    );
    // One fast attempt, then the minutes-long ladder: keeps the test fast.
    config.compute_hook_trigger_fast_attempts = 1;
    let hook = Arc::new(ComputeHook::new(config).unwrap());
    let cancel = CancellationToken::new();

    let task = {
        let hook = hook.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { hook.notify_execute(&tenants, send_result, &cancel).await })
    };

    // Two failed attempts land the loop in the 5min ladder: still retrying.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!task.is_finished(), "trigger delivery must keep retrying");
    assert!(received.lock().unwrap().len() >= 2);

    // SC shutdown is the only other exit for a retryable failure.
    cancel.cancel();
    let result = task.await.unwrap();
    assert!(matches!(result, Err(NotifyError::ShuttingDown)));
    server.abort();
}
