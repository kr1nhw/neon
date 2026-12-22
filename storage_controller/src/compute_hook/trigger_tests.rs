use std::time::Duration;

use pageserver_api::shard::{DEFAULT_STRIPE_SIZE, ShardCount, ShardNumber};
use utils::id::{NodeId, TenantId, TimelineId};

use super::tests::{
    attach_request, install_tracing_subscriber, safekeepers_request, spawn_mock_server,
    trigger_hook_config,
};
use super::*;

/// Trigger mapping for attach notifications: tenant-scoped, no timeline,
/// no generation, reason `ps_attach`, payload omitted when off.
#[test]
fn trigger_request_attach_class_contract() {
    let tenant = TenantId::from([0xab; 16]);
    let (t, timeline, generation) = ComputeHookTenant::trigger_fields(&attach_request(tenant));
    assert_eq!(ComputeHookTenant::trigger_reason(), "ps_attach");
    assert_eq!(t, tenant);
    assert!(timeline.is_none());
    assert!(generation.is_none());

    let request = TriggerRequest {
        tenant_id: t,
        timeline_id: timeline,
        generation,
        reason: ComputeHookTenant::trigger_reason(),
        payload: None,
    };
    let json = serde_json::to_value(&request).unwrap();
    // Field names match the Java TriggerRequest record (snake_case)
    assert_eq!(json["tenant_id"], serde_json::json!(tenant.to_string()));
    assert!(json["timeline_id"].is_null());
    assert!(json["generation"].is_null());
    assert_eq!(json["reason"], serde_json::json!("ps_attach"));
    // Thin mode (payload off): no payload key at all
    assert!(json.get("payload").is_none());
}

/// Trigger mapping for SK generation notifications: timeline and
/// generation carried, reason `sk_generation`.
#[test]
fn trigger_request_sk_class_contract() {
    let tenant = TenantId::from([0xab; 16]);
    let timeline = TimelineId::from([0xcd; 16]);
    let (t, tl, generation) =
        ComputeHookTimeline::trigger_fields(&safekeepers_request(tenant, timeline));
    assert_eq!(ComputeHookTimeline::trigger_reason(), "sk_generation");
    assert_eq!(t, tenant);
    assert_eq!(tl, Some(timeline));
    assert_eq!(generation, Some(9));

    let request = TriggerRequest {
        tenant_id: t,
        timeline_id: tl,
        generation,
        reason: ComputeHookTimeline::trigger_reason(),
        payload: None,
    };
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(json["timeline_id"], serde_json::json!(timeline.to_string()));
    assert_eq!(json["generation"], serde_json::json!(9));
    assert_eq!(json["reason"], serde_json::json!("sk_generation"));
}

/// Payload on: the inline payload is the same aggregate as the GET
/// endpoint, embedded under the `payload` key.
#[test]
fn trigger_request_payload_inline_contract() {
    use pageserver_api::controller_api::{
        ScPlacements, ScSafekeeperSet, ScShard, ScShardStatus, ScTenantAssignments,
    };
    use pageserver_api::models::ShardParameters;

    let tenant = TenantId::from([0xab; 16]);
    let payload = ScTenantAssignments {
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
    };

    let request = TriggerRequest {
        tenant_id: tenant,
        timeline_id: None,
        generation: None,
        reason: ComputeHookTenant::trigger_reason(),
        payload: Some(payload),
    };
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(
        json["payload"]["tenant_id"],
        serde_json::json!(tenant.to_string())
    );
    assert_eq!(
        json["payload"]["placements"]["shards"][0]["node_id"],
        serde_json::json!(1)
    );
    assert_eq!(
        json["payload"]["placements"]["shards"][0]["generation"],
        serde_json::json!(42)
    );
    assert_eq!(
        json["payload"]["placements"]["shards"][0]["status"],
        serde_json::json!("Attached")
    );
    assert_eq!(
        json["payload"]["safekeepers"]["timelines"],
        serde_json::json!([])
    );
}

#[test]
fn trigger_endpoint_url_composition() {
    assert_eq!(
        trigger_endpoint_url("http://jobserver:8080"),
        "http://jobserver:8080/internal/compute/reconfigure-trigger"
    );
    assert_eq!(
        trigger_endpoint_url("http://jobserver:8080/"),
        "http://jobserver:8080/internal/compute/reconfigure-trigger"
    );
}

/// Startup ping: any HTTP response counts as reachable; transport-level
/// failure rejects.
#[tokio::test]
async fn ping_reconfigure_trigger_success_on_http_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The 4xx branch logs; a subscriber makes it evaluate its arguments.
    install_tracing_subscriber();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Serve two requests: a 200 for the happy path, plus anything the
        // client might retry with.  Each: read request, answer, close.
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let _ = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await;
            let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            let _ = sock.write_all(response.as_bytes()).await;
        }
    });

    // Happy path: a 200 response proves reachability
    ping_reconfigure_trigger(&format!("http://{addr}"))
        .await
        .unwrap();

    // A 4xx response from the synthetic body is also reachability
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener2.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let _ = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await;
            let response =
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(response.as_bytes()).await;
        }
    });
    ping_reconfigure_trigger(&format!("http://{addr2}"))
        .await
        .unwrap();

    server.abort();
    server2.abort();
}

#[tokio::test]
async fn ping_reconfigure_trigger_failure_on_unreachable() {
    // Bind then drop the listener to guarantee the port is closed.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let result = ping_reconfigure_trigger(&format!("http://{addr}")).await;
    assert!(result.is_err(), "unreachable endpoint must fail the ping");
}

/// Defaults: mode legacy, payload on.
#[test]
fn compute_hook_mode_defaults_to_legacy() {
    assert_eq!(ComputeHookMode::default(), ComputeHookMode::Legacy);
    assert!(ComputeHookPayload::default().is_on());
}

fn trigger_request(tenant: TenantId) -> TriggerRequest {
    TriggerRequest {
        tenant_id: tenant,
        timeline_id: None,
        generation: None,
        reason: "ps_attach",
        payload: None,
    }
}

fn trigger_hook(addr: std::net::SocketAddr) -> (ComputeHook, String) {
    let config = trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::Off,
        Some(format!("http://{addr}")),
        None,
    );
    let hook = ComputeHook::new(config).unwrap();
    (
        hook,
        format!("http://{addr}/internal/compute/reconfigure-trigger"),
    )
}

/// A permanently failing trigger (400) is surfaced immediately, without
/// burning the retry ladder: the notification stays pending in the caller.
#[tokio::test]
async fn do_notify_trigger_gives_up_on_permanent_error() {
    install_tracing_subscriber();

    let (addr, received, server) = spawn_mock_server("400 Bad Request").await;
    let (hook, url) = trigger_hook(addr);
    let request = trigger_request(TenantId::from([0x11; 16]));
    let cancel = CancellationToken::new();

    let err = tokio::time::timeout(
        Duration::from_secs(10),
        hook.do_notify_trigger(&url, &request, &cancel),
    )
    .await
    .expect("permanent failure must not be retried")
    .unwrap_err();

    assert!(
        matches!(&err, NotifyError::Fatal(status) if *status == StatusCode::BAD_REQUEST),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        received.lock().unwrap().len(),
        1,
        "a fatal response must not be retried"
    );
    server.abort();
}
