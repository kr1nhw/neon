//! I-1 跨包契约 fixture 对拍：Java 控制面的**真实序列化产物** → Rust Proxy 反序列化。
//!
//! fixture 由 Java 侧只读测试生成（`lakebase-admin-main` 的
//! `ContractAccessControlFixtureTest`），本文件只消费同一份 JSON，断言三键形状、
//! snake_case、无版本号字段，以及控制面多下发未知字段时按未知字段忽略。
//!
//! 契约：`.ai/subsystems/control-plane--proxy/interface-contract.md` §2.1（C-1）。

use serde_json::Value;

use crate::control_plane::messages::GetEndpointAccessControl;

const ACCESS_CONTROL_FIXTURE: &str = include_str!("fixtures/contract/access-control.json");

/// 契约 §2.1 的三键形状。
const THREE_KEYS: [&str; 3] = ["role_secret", "project_id", "allowed_ips"];

fn fixture() -> Value {
    serde_json::from_str(ACCESS_CONTROL_FIXTURE).expect("access-control fixture must be valid JSON")
}

fn cases(fixture: &Value) -> impl Iterator<Item = (&str, &Value)> {
    fixture["cases"]
        .as_array()
        .expect("fixture.cases must be an array")
        .iter()
        .map(|case| (case["name"].as_str().expect("case.name"), &case["response"]))
}

fn parse_case(fixture: &Value, name: &str) -> GetEndpointAccessControl {
    let (_, response) = cases(fixture)
        .find(|(candidate, _)| *candidate == name)
        .unwrap_or_else(|| panic!("fixture must contain case={name}"));
    serde_json::from_value(response.clone())
        .unwrap_or_else(|error| panic!("case={name} must deserialize: {error}"))
}

/// I-1：每个用例都带三键（`role_secret`/`project_id`/`allowed_ips`）。
#[test]
fn every_case_carries_the_three_keys() {
    let fixture = fixture();
    for (name, response) in cases(&fixture) {
        for key in THREE_KEYS {
            assert!(
                response.get(key).is_some(),
                "case={name} must carry `{key}`"
            );
        }
    }
}

/// I-1：响应顶层不带版本号字段（契约 §2.1「响应不带版本号字段」）。
#[test]
fn access_control_has_no_version_field() {
    let fixture = fixture();
    for (name, response) in cases(&fixture) {
        assert!(
            response.get("version").is_none(),
            "top-level version in case={name}"
        );
        assert!(
            response.get("schema_version").is_none(),
            "top-level schema_version in case={name}"
        );
    }
}

/// I-1：同一份 JSON 能被 Proxy 的 `GetEndpointAccessControl` 结构逐字段反序列化。
#[test]
fn rust_deserializes_java_fixture_and_values_match() {
    let fixture = fixture();
    let parsed = parse_case(&fixture, "legacy_three_keys");

    assert_eq!(&*parsed.role_secret, "SCRAM-SHA-256$4096:fixture");
    assert!(parsed.project_id.is_some());
    assert_eq!(
        parsed.allowed_ips.as_deref(),
        Some(&["10.0.0.0/8".parse().unwrap()][..])
    );
    // `legacy_three_keys` 不下发 `auth_guard` 段。
    assert!(parsed.auth_guard.into_policy().is_none());
}

/// I-1：`empty_allowed_ips` 的空白名单按空列表解析（不误判为未下发）。
#[test]
fn empty_allowed_ips_parses_as_empty_list() {
    let fixture = fixture();
    let parsed = parse_case(&fixture, "empty_allowed_ips");

    assert_eq!(&*parsed.role_secret, "SCRAM-SHA-256$4096:fixture");
    assert!(parsed.project_id.is_some());
    assert_eq!(parsed.allowed_ips.as_deref(), Some(&[][..]));
}

/// I-1：控制面多下发未知字段（未来新增的段）时按未知字段忽略。
///
/// 未知字段在用例里就地注入，fixture 本身与 admin 侧真源逐字一致、不含该段。
#[test]
fn unknown_fields_are_ignored() {
    let fixture = fixture();
    let (_, response) = cases(&fixture)
        .find(|(candidate, _)| *candidate == "legacy_three_keys")
        .expect("fixture must contain case=legacy_three_keys");

    let mut with_unknown = response.clone();
    with_unknown["future_segment"] = serde_json::json!({ "whatever": true });

    let parsed: GetEndpointAccessControl =
        serde_json::from_value(with_unknown).expect("a future top-level segment must be ignored");

    assert_eq!(&*parsed.role_secret, "SCRAM-SHA-256$4096:fixture");
    assert!(parsed.project_id.is_some());
    assert_eq!(
        parsed.allowed_ips.as_deref(),
        Some(&["10.0.0.0/8".parse().unwrap()][..])
    );
}

/// I-1：`auth_guard` 段（端点/库确定后才可用的认证失败预算与退避）逐字段落值。
#[test]
fn auth_guard_case_parses_into_policy() {
    let fixture = fixture();
    let parsed = parse_case(&fixture, "four_keys_with_auth_guard");

    let policy = parsed
        .auth_guard
        .into_policy()
        .expect("case=four_keys_with_auth_guard must carry the auth_guard segment");
    assert_eq!(policy.per_ip_failures_per_min, 10);
    assert_eq!(policy.per_db_user_failures_per_min, 20);
    assert_eq!(policy.per_db_failures_per_min, 500);
    assert_eq!(policy.backoff_base_ms, 100);
    assert_eq!(policy.backoff_max_ms, 2000);
    assert_eq!(policy.backoff_threshold, 3);
    assert_eq!(policy.fail_delay_base_ms, 100);
    // 三键本身不受影响。
    assert_eq!(&*parsed.role_secret, "SCRAM-SHA-256$4096:fixture");
    assert_eq!(
        parsed.allowed_ips.as_deref(),
        Some(&["10.0.0.0/8".parse().unwrap()][..])
    );
}

/// I-1：不带 `auth_guard` 键的样例解析为 `None`（Proxy 侧退回进程配置，
/// 见 `admission::runtime` 的缺段用例）。
#[test]
fn missing_auth_guard_parses_as_none() {
    let fixture = fixture();
    let parsed = parse_case(&fixture, "legacy_three_keys");

    assert!(parsed.auth_guard.into_policy().is_none());
}
