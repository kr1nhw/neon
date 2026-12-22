use std::time::Duration;

use pageserver_api::shard::{DEFAULT_STRIPE_SIZE, ShardCount, ShardNumber};
use safekeeper_api::membership::SafekeeperGeneration;
use utils::id::{NodeId, TenantId, TimelineId};

use super::request::{NotifyAttachRequest, NotifyAttachRequestShard, NotifySafekeepersRequest};
use super::*;

/// Wire contract for the admin-domain client (`ScAssignmentsResponse`):
/// snake_case field names, `node_id`/`generation` as numbers, `shard_id` in
/// the `<tenant-hex>-<NNCC>` string form the Java side parses, and flat
/// zeroed placeholder fields for Detached shards (no JSON nulls).
#[test]
fn sc_assignments_json_contract() {
    use pageserver_api::controller_api::{
        ScPlacements, ScSafekeeperSet, ScShard, ScShardStatus, ScTenantAssignments,
        ScTimelineMembers,
    };
    use pageserver_api::models::ShardParameters;

    let tenant = TenantId::from([0xab; 16]);
    let timeline = TimelineId::from([0xcd; 16]);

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
            // Literal member list (the aggregate's persistence mapping lives
            // behind TimelineMembershipSource): one registered sk and one
            // with the "unknown" hostname convention.
            timelines: vec![ScTimelineMembers {
                timeline_id: timeline,
                generation: 7,
                status: "active".to_string(),
                members: vec!["1".to_string(), "2".to_string()],
                connstrings: vec![
                    "sk-1.example.com:5454".to_string(),
                    "unknown:5454".to_string(),
                ],
            }],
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

pub(super) fn attach_request(tenant: TenantId) -> NotifyAttachRequest {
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

pub(super) fn safekeepers_request(
    tenant: TenantId,
    timeline: TimelineId,
) -> NotifySafekeepersRequest {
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

/// Minimal one-shot-per-connection HTTP/1.1 mock server: captures the raw
/// request bytes and answers every request with the given fixed status line.
pub(super) async fn spawn_mock_server(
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
pub(super) fn trigger_hook_config(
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
pub(super) fn ready_tenant_state(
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

/// Install a process-wide minimal `tracing` subscriber once per test binary.
///
/// Without any subscriber installed, `tracing` caches every callsite as
/// "never interested", so `event!`/`warn!` return before evaluating their
/// arguments: the lines that build the log fields never execute.  The
/// subscriber below enables events/spans targeting this crate (and keeps no
/// output) so the surrounding code runs; tests never assert on log text.
pub(crate) fn install_tracing_subscriber() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(NoopSubscriber);
        // Callsites hit before installation were cached as uninterested.
        tracing::callsite::rebuild_interest_cache();
    });
}

/// Subscriber that enables everything this crate emits and discards it.
struct NoopSubscriber;

impl tracing::Subscriber for NoopSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("storage_controller")
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {}

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Parse the JSON body out of a captured raw HTTP request.
pub(super) fn request_body(raw: &str) -> serde_json::Value {
    let idx = raw.find("\r\n\r\n").expect("no header/body split");
    serde_json::from_str(&raw[idx + 4..]).expect("valid JSON body")
}
