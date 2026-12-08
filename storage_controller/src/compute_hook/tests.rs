use std::time::Duration;

use pageserver_api::shard::{DEFAULT_STRIPE_SIZE, ShardCount, ShardNumber};
use safekeeper_api::membership::SafekeeperGeneration;
use utils::id::{NodeId, TenantId, TimelineId};

use super::request::{NotifyAttachRequest, NotifyAttachRequestShard, NotifySafekeepersRequest};
use super::*;

#[test]
fn snapshot_timelines_membership_and_tenant_filter() {
    let tenant_a = TenantId::generate();
    let tenant_b = TenantId::generate();
    let timeline_1 = TimelineId::generate();

    let mut timelines = HashMap::new();
    timelines.insert(
        TenantTimelineId::new(tenant_a, timeline_1),
        ComputeHookTimeline::new(
            SafekeeperGeneration::new(7),
            vec![
                SafekeeperInfo {
                    id: NodeId(1),
                    hostname: Some("sk-1.example.com".to_string()),
                },
                // A safekeeper registered without a hostname: the admin-side
                // convention substitutes "unknown" in connstrings.
                SafekeeperInfo {
                    id: NodeId(2),
                    hostname: None,
                },
            ],
        ),
    );
    timelines.insert(
        TenantTimelineId::new(tenant_b, TimelineId::generate()),
        ComputeHookTimeline::new(
            SafekeeperGeneration::new(3),
            vec![SafekeeperInfo {
                id: NodeId(3),
                hostname: Some("sk-3.example.com".to_string()),
            }],
        ),
    );

    let snap = timeline_members_snapshot(&timelines, tenant_a);
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].timeline_id, timeline_1);
    assert_eq!(snap[0].generation, 7);
    assert_eq!(snap[0].status, "active");
    assert_eq!(snap[0].members, vec!["1".to_string(), "2".to_string()]);
    assert_eq!(
        snap[0].connstrings,
        vec![
            "sk-1.example.com:5454".to_string(),
            "unknown:5454".to_string(),
        ]
    );

    // A tenant with no timelines snapshots to empty
    assert!(timeline_members_snapshot(&timelines, TenantId::generate()).is_empty());
}

/// Wire contract for the admin-domain client (`ScAssignmentsResponse`):
/// snake_case field names, `node_id`/`generation` as numbers, `shard_id` in
/// the `<tenant-hex>-<NNCC>` string form the Java side parses, and flat
/// zeroed placeholder fields for Detached shards (no JSON nulls).
#[test]
fn sc_assignments_json_contract() {
    use pageserver_api::controller_api::{
        ScPlacements, ScSafekeeperSet, ScShard, ScShardStatus, ScTenantAssignments,
    };
    use pageserver_api::models::ShardParameters;

    let tenant = TenantId::from([0xab; 16]);
    let timeline = TimelineId::from([0xcd; 16]);

    let mut timelines = HashMap::new();
    timelines.insert(
        TenantTimelineId::new(tenant, timeline),
        ComputeHookTimeline::new(
            SafekeeperGeneration::new(7),
            vec![
                SafekeeperInfo {
                    id: NodeId(1),
                    hostname: Some("sk-1.example.com".to_string()),
                },
                SafekeeperInfo {
                    id: NodeId(2),
                    hostname: None,
                },
            ],
        ),
    );

    let payload = ScTenantAssignments {
        tenant_id: tenant,
        placements: ScPlacements {
            shard_params: ShardParameters {
                count: ShardCount::new(0),
                stripe_size: DEFAULT_STRIPE_SIZE,
            },
            shards: vec![
                ScShard {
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
                },
                ScShard {
                    shard_id: TenantShardId {
                        tenant_id: tenant,
                        shard_number: ShardNumber(1),
                        shard_count: ShardCount::new(2),
                    },
                    node_id: NodeId(0),
                    generation: 0,
                    status: ScShardStatus::Detached,
                    http_addr: String::new(),
                    pg_addr: String::new(),
                },
            ],
        },
        safekeepers: ScSafekeeperSet {
            timelines: timeline_members_snapshot(&timelines, tenant),
        },
    };

    let json = serde_json::to_value(&payload).unwrap();

    // snake_case top-level fields; tenant_id is the TenantId hex string.
    assert!(json["tenant_id"].is_string());
    assert!(json.get("safekeepers").is_some());

    // placements
    assert_eq!(
        json["placements"]["shard_params"]["stripe_size"],
        serde_json::json!(DEFAULT_STRIPE_SIZE.0)
    );
    // Unsharded TenantShardId serializes without a shard suffix
    assert_eq!(
        json["placements"]["shards"][0]["shard_id"],
        serde_json::json!(tenant.to_string())
    );
    // Sharded TenantShardId: `<tenant-hex>-<NNCC>`
    assert_eq!(
        json["placements"]["shards"][1]["shard_id"],
        serde_json::json!(format!("{tenant}-0102"))
    );
    assert_eq!(
        json["placements"]["shards"][0]["node_id"],
        serde_json::json!(1)
    );
    assert_eq!(
        json["placements"]["shards"][0]["generation"],
        serde_json::json!(42)
    );
    assert_eq!(
        json["placements"]["shards"][0]["status"],
        serde_json::json!("Attached")
    );
    assert_eq!(
        json["placements"]["shards"][0]["http_addr"],
        serde_json::json!("10.0.0.1:12345")
    );
    assert_eq!(
        json["placements"]["shards"][0]["pg_addr"],
        serde_json::json!("10.0.0.1:6400")
    );
    // Detached placeholder: zeroed flat fields, no nulls
    assert_eq!(
        json["placements"]["shards"][1]["status"],
        serde_json::json!("Detached")
    );
    assert_eq!(
        json["placements"]["shards"][1]["node_id"],
        serde_json::json!(0)
    );
    assert_eq!(
        json["placements"]["shards"][1]["generation"],
        serde_json::json!(0)
    );
    assert_eq!(
        json["placements"]["shards"][1]["http_addr"],
        serde_json::json!("")
    );
    assert_eq!(
        json["placements"]["shards"][1]["pg_addr"],
        serde_json::json!("")
    );

    // safekeepers: same membership the notify-safekeepers callback sends
    assert!(json["safekeepers"]["timelines"][0]["timeline_id"].is_string());
    assert_eq!(
        json["safekeepers"]["timelines"][0]["generation"],
        serde_json::json!(7)
    );
    assert_eq!(
        json["safekeepers"]["timelines"][0]["status"],
        serde_json::json!("active")
    );
    assert_eq!(
        json["safekeepers"]["timelines"][0]["members"],
        serde_json::json!(["1", "2"])
    );
    assert_eq!(
        json["safekeepers"]["timelines"][0]["connstrings"],
        serde_json::json!(["sk-1.example.com:5454", "unknown:5454"])
    );
}

#[test]
fn tenant_updates() -> anyhow::Result<()> {
    let tenant_id = TenantId::generate();
    let stripe_size = DEFAULT_STRIPE_SIZE;
    let mut tenant_state = ComputeHookTenant::new(
        TenantShardId {
            tenant_id,
            shard_count: ShardCount::new(0),
            shard_number: ShardNumber(0),
        },
        ShardStripeSize(12345),
        None,
        NodeId(1),
    );

    // An unsharded tenant is always ready to emit a notification, but won't
    // send the same one twice
    let send_result = tenant_state.maybe_send(tenant_id, None);
    let MaybeSendResult::Transmit((request, mut guard)) = send_result else {
        anyhow::bail!("Wrong send result");
    };
    assert_eq!(request.shards.len(), 1);
    assert!(request.stripe_size.is_none());

    // Simulate successful send
    *guard = Some(ComputeRemoteState {
        request,
        applied: true,
    });
    drop(guard);

    // Try asking again: this should be a no-op
    let send_result = tenant_state.maybe_send(tenant_id, None);
    assert!(matches!(send_result, MaybeSendResult::Noop));

    // Writing the first shard of a multi-sharded situation (i.e. in a split)
    // resets the tenant state and puts it in an non-notifying state (need to
    // see all shards)
    tenant_state.update(ShardUpdate {
        tenant_shard_id: TenantShardId {
            tenant_id,
            shard_count: ShardCount::new(2),
            shard_number: ShardNumber(1),
        },
        stripe_size,
        preferred_az: None,
        node_id: NodeId(1),
    });
    assert!(matches!(
        tenant_state.maybe_send(tenant_id, None),
        MaybeSendResult::Noop
    ));

    // Writing the second shard makes it ready to notify
    tenant_state.update(ShardUpdate {
        tenant_shard_id: TenantShardId {
            tenant_id,
            shard_count: ShardCount::new(2),
            shard_number: ShardNumber(0),
        },
        stripe_size,
        preferred_az: None,
        node_id: NodeId(1),
    });

    let send_result = tenant_state.maybe_send(tenant_id, None);
    let MaybeSendResult::Transmit((request, mut guard)) = send_result else {
        anyhow::bail!("Wrong send result");
    };
    assert_eq!(request.shards.len(), 2);
    assert_eq!(request.stripe_size, Some(stripe_size));

    // Simulate successful send
    *guard = Some(ComputeRemoteState {
        request,
        applied: true,
    });
    drop(guard);

    Ok(())
}

// ---- SDD-20261207001 module D: unified trigger request ----

fn attach_request(tenant: TenantId) -> NotifyAttachRequest {
    NotifyAttachRequest {
        tenant_id: tenant,
        preferred_az: None,
        stripe_size: Some(DEFAULT_STRIPE_SIZE),
        shards: vec![NotifyAttachRequestShard {
            node_id: NodeId(1),
            shard_number: ShardNumber(0),
        }],
    }
}

fn safekeepers_request(tenant: TenantId, timeline: TimelineId) -> NotifySafekeepersRequest {
    NotifySafekeepersRequest {
        tenant_id: tenant,
        timeline_id: timeline,
        generation: SafekeeperGeneration::new(9),
        safekeepers: vec![SafekeeperInfo {
            id: NodeId(1),
            hostname: Some("sk-1.example.com".to_string()),
        }],
    }
}

/// Trigger mapping for attach notifications (01-design §6.7 SC 项: 三类
/// 通知映射 + timeline 空): tenant-scoped, no timeline, no generation,
/// reason `ps_attach`, payload omitted when off.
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

/// Payload on (01-design §6.7 SC 项: payload 开/关): the inline payload is
/// the same aggregate as the GET endpoint (module A contract), embedded
/// under the `payload` key.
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

/// Startup ping (T-5.1 AC: ping 失败用例): any HTTP response counts as
/// reachable (we send a synthetic body, 4xx is expected); transport-level
/// failure rejects.
#[tokio::test]
async fn ping_reconfigure_trigger_success_on_http_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// Defaults: mode stays legacy (byte-identical baseline until rollout step 3
/// flips it); payload defaults ON (T-胖, 01-design §6.2 -- `off` is the escape
/// hatch).
#[test]
fn compute_hook_mode_defaults_to_legacy() {
    assert_eq!(ComputeHookMode::default(), ComputeHookMode::Legacy);
    assert!(ComputeHookPayload::default().is_on());
}

// ---------------------------------------------------------------------------
// SDD-20261207001 module D: delivery-path coverage for the notify pipeline
// (CI gate: diff coverage >= 80%).  These tests drive `notify_execute` /
// `do_trigger_notify` against a local mock HTTP server, exercising the
// Trigger/Legacy mode routing and the payload on/off branches that the
// contract tests above cannot reach.
// ---------------------------------------------------------------------------

/// Minimal one-shot-per-connection HTTP/1.1 mock server: captures the raw
/// request bytes and answers every request with the given fixed status line.
async fn spawn_mock_server(
    status_line: &'static str,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let received_clone = received.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let received_clone = received_clone.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 8192];
                // Read headers plus the Content-Length body, then stop.
                loop {
                    let chunk =
                        tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await;
                    let n = match chunk {
                        Ok(Ok(n)) if n > 0 => n,
                        _ => break,
                    };
                    data.extend_from_slice(&buf[..n]);
                    let s = String::from_utf8_lossy(&data);
                    if let Some(header_end) = s.find("\r\n\r\n") {
                        let content_length = s[..header_end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if data.len() >= header_end + 4 + content_length {
                            break;
                        }
                    }
                }
                received_clone
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&data).to_string());
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
    (addr, received, handle)
}

/// Config for a [`ComputeHook`] wired to the given mode/urls, with everything
/// else at test defaults (in particular no neon-local dev mode).
fn trigger_hook_config(
    mode: ComputeHookMode,
    payload: ComputeHookPayload,
    jobserver_url: Option<String>,
    ops_url: Option<String>,
) -> Config {
    Config {
        compute_hook_mode: mode,
        compute_hook_payload: payload,
        jobserver_url,
        ops_url,
        use_local_compute_notifications: false,
        ..Default::default()
    }
}

/// A tenant state map whose single unsharded tenant is ready to send, plus the
/// corresponding `MaybeSendResult` from `maybe_send`.
fn ready_tenant_state(
    tenant: TenantId,
) -> (
    std::sync::Mutex<HashMap<TenantId, ComputeHookTenant>>,
    MaybeSendResult<NotifyAttachRequest, TenantId>,
) {
    let state = ComputeHookTenant::new(
        TenantShardId {
            tenant_id: tenant,
            shard_number: ShardNumber(0),
            shard_count: ShardCount::new(0),
        },
        ShardStripeSize(12345),
        None,
        NodeId(1),
    );
    let send_result = state.maybe_send(tenant, None);
    let mut tenants = HashMap::new();
    tenants.insert(tenant, state);
    (std::sync::Mutex::new(tenants), send_result)
}

/// Parse the JSON body out of a captured raw HTTP request.
fn request_body(raw: &str) -> serde_json::Value {
    let idx = raw.find("\r\n\r\n").expect("no header/body split");
    serde_json::from_str(&raw[idx + 4..]).expect("valid JSON body")
}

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
    hook.set_payload_source(Arc::new(move |_t, _tl| Some(sample_payload(tenant))));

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
// SDD-20261207001: state-machine arm coverage (update/remove_shard, timeline
// maybe_send) and legacy safekeepers routing, which the delivery tests above
// don't reach.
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

#[test]
fn snapshot_timelines_method_reads_hook_state() -> anyhow::Result<()> {
    let hook = ComputeHook::new(trigger_hook_config(
        ComputeHookMode::Legacy,
        ComputeHookPayload::Off,
        None,
        None,
    ))?;
    let tenant = TenantId::generate();
    let timeline = TimelineId::generate();

    // Seed membership the same way notify_safekeepers does, without delivery.
    hook.notify_safekeepers_prepare(SafekeepersUpdate {
        tenant_id: tenant,
        timeline_id: timeline,
        generation: SafekeeperGeneration::new(4),
        safekeepers: vec![SafekeeperInfo {
            id: NodeId(3),
            hostname: Some("sk-3.example.com".to_string()),
        }],
    });

    let snap = hook.snapshot_timelines(tenant);
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].timeline_id, timeline);
    assert_eq!(snap[0].generation, 4);
    assert_eq!(snap[0].members, vec!["3".to_string()]);
    assert_eq!(
        snap[0].connstrings,
        vec!["sk-3.example.com:5454".to_string()]
    );

    // Tenants without timeline state snapshot to empty.
    assert!(hook.snapshot_timelines(TenantId::generate()).is_empty());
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

    // The SK-class legacy callback targets jobserver_url (module D routing),
    // not ops_url which is used by notify-attach.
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
    hook.set_payload_source(Arc::new(move |t, _tl| Some(payload(t))));
    hook.set_payload_source(Arc::new(|_t, _tl| None));

    let result = hook
        .notify_execute(&tenants, send_result, &CancellationToken::new())
        .await;
    assert!(result.is_ok());

    let body = request_body(&received.lock().unwrap()[0]);
    assert_eq!(body["payload"], expected);
    server.abort();
}

// ---------------------------------------------------------------------------
// SDD-20261207001 §6.11 定稿 + 决策⑤: trigger retry policy.
//

/// 决策⑤: fast exponential phase, then the aging ladder 5min -> 15min ->
/// 60min cap (V-17 阶梯间隔断言, pure-function form).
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

/// §6.11 定稿: a retryable failure (503) is never dropped -- the trigger
/// delivery keeps retrying through the ladder; SC shutdown (cancellation) is
/// the only exit besides delivery.  V-17 "pending 永不清除（5xx 持续）".
#[tokio::test]
async fn notify_execute_trigger_mode_never_drops_retryable_failures() {
    let (addr, received, server) = spawn_mock_server("503 Service Unavailable").await;
    let tenant = TenantId::from([0xab; 16]);
    let (tenants, send_result) = ready_tenant_state(tenant);
    let mut config = trigger_hook_config(
        ComputeHookMode::Trigger,
        ComputeHookPayload::Off,
        Some(format!("http://{addr}")),
        None,
    );
    // One fast attempt, then the (minutes-long) ladder: keeps the test fast
    // while proving the loop does not give up on retryable errors.
    config.compute_hook_trigger_fast_attempts = 1;
    let hook = Arc::new(ComputeHook::new(config).unwrap());
    let cancel = CancellationToken::new();

    let task = {
        let hook = hook.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { hook.notify_execute(&tenants, send_result, &cancel).await })
    };

    // Attempt 1 fires immediately and fails retryably (503); attempt 2 fires
    // after the 200ms fast-phase delay and fails again, putting the loop into
    // the 5min ladder.  The task must still be retrying, not done.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!task.is_finished(), "trigger delivery must keep retrying");
    assert!(received.lock().unwrap().len() >= 2);

    // SC shutdown is the only other exit for a retryable failure.
    cancel.cancel();
    let result = task.await.unwrap();
    assert!(matches!(result, Err(NotifyError::ShuttingDown)));
    server.abort();
}
