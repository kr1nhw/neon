//! 契约 fixture 的单一真源与哈希锁。
//!
//! 真源是 LakeBase-admin 仓的
//! `lakebase-admin-main/src/test/resources/contract/access-control.json`：由该仓的
//! `ContractAccessControlFixtureTest` 生成并逐字段校验。本仓的
//! `fixtures/contract/access-control.json` 是它的逐字副本，不做任何本地编辑。
//!
//! 本文件把四件事钉住：fixture 的 SHA-256（与 admin 侧同一常量）、JSON 结构与用例集合、
//! `auth_guard` 的 7 个键及其顺序、`quota` 的 9 个键及其顺序。契约：
//! `.ai/subsystems/control-plane--proxy/interface-contract.md` §2.1（C-1）。

use sha2::{Digest, Sha256};

const ACCESS_CONTROL_FIXTURE: &str = include_str!("fixtures/contract/access-control.json");

/// fixture 的 LF 规范化字节的 SHA-256，与 admin 侧 `ContractAccessControlFixtureTest` 使用同一常量。
///
/// 更新来源时同步改常量：先改 admin 侧 fixture → 再改本仓副本 → 最后改这里。
const ACCESS_CONTROL_FIXTURE_SHA256: &str =
    "9b73afa9d1b6df9245b4936e3e732b495d39bc97785c05ccc32a3b75d3596035";

/// `auth_guard` 的 7 个字段，顺序即契约顺序（admin 侧 Jackson 默认 pretty printer 的写出顺序）。
const AUTH_GUARD_KEYS: [&str; 7] = [
    "per_ip_failures_per_min",
    "per_db_user_failures_per_min",
    "per_db_failures_per_min",
    "backoff_base_ms",
    "backoff_max_ms",
    "backoff_threshold",
    "fail_delay_base_ms",
];

/// `quota` 的 9 个字段，顺序即契约顺序（admin 侧 ConnQuotaPolicy#toWireMap 的下发顺序）。
const QUOTA_KEYS: [&str; 9] = [
    "active_limit",
    "connection_rate",
    "connection_burst",
    "max_queued",
    "queue_timeout_ms",
    "wake_rate",
    "wake_burst",
    "flavor",
    "enabled",
];

/// 用例集合与顺序（与 admin 侧 fixture 一致）。
const CASE_NAMES: [&str; 4] = [
    "four_keys_with_auth_guard",
    "legacy_three_keys",
    "empty_allowed_ips",
    "five_keys_with_quota",
];

/// fixture 的规范化文本：仓库按 LF 入库，Windows 检出会把换行转成 CRLF，
/// 因此哈希与键序都统一在 LF 文本上判定。
fn canonical_text() -> String {
    ACCESS_CONTROL_FIXTURE.replace("\r\n", "\n")
}

fn fixture() -> serde_json::Value {
    serde_json::from_str::<serde_json::Value>(&canonical_text())
        .expect("fixture must be valid JSON")
}

fn case_named<'a>(fixture: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    fixture["cases"]
        .as_array()
        .expect("fixture.cases must be an array")
        .iter()
        .find(|case| case["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("fixture must contain case={name}"))
        .get("response")
        .expect("case.response must be present")
}

/// 按出现顺序收集 fixture 原文里指定段（`auth_guard` / `quota`）每个对象的第一层键名。
///
/// `serde_json` 默认把对象读成 `BTreeMap`（键序丢失），所以键序只能回到原文上读：
/// fixture 由 admin 侧 Jackson 默认 pretty printer 生成，对象每行一个 `"key" : value`。
fn segment_key_blocks(raw: &str, segment: &str) -> Vec<Vec<String>> {
    let mut blocks: Vec<Vec<String>> = Vec::new();
    let mut block: Option<Vec<String>> = None;
    let mut depth = 0_i32;
    let opening_prefix = format!("\"{segment}\"");

    for line in raw.lines() {
        let trimmed = line.trim();
        let opening = block.is_none() && trimmed.starts_with(&opening_prefix);

        if opening {
            block = Some(Vec::new());
            depth = 0;
        }

        if let Some(keys) = block.as_mut() {
            if !opening && depth >= 1 {
                if let Some(key) = leading_key(trimmed) {
                    keys.push(key.to_string());
                }
            }
            depth += line.matches('{').count() as i32;
            depth -= line.matches('}').count() as i32;
            if depth <= 0 {
                if let Some(keys) = block.take() {
                    blocks.push(keys);
                }
            }
        }
    }

    blocks
}

/// 取 `"key" : value` 行首的 `key`；非键行返回 `None`。
fn leading_key(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// 单一真源：fixture 逐字节等于 admin 侧的基线（哈希常量由 admin 侧同一测试锁定）。
#[test]
fn fixture_sha256_matches_pinned_constant() {
    let actual = hex::encode(Sha256::digest(canonical_text().as_bytes()));

    assert_eq!(
        ACCESS_CONTROL_FIXTURE_SHA256, actual,
        "access-control fixture drifted from the admin-side source of truth: update the admin \
         fixture first, copy it here verbatim, then update ACCESS_CONTROL_FIXTURE_SHA256"
    );
}

/// 两仓对拍用的门控变量：admin 侧 fixture 的绝对路径。
///
/// 不给默认值：本仓检出里没有 admin 仓，路径只能由调用方给出（见
/// `fixtures/contract/README.md` 的更新流程第 5 步）。
const ADMIN_FIXTURE_PATH_ENV: &str = "LKB_ADMIN_CONTRACT_FIXTURE";

/// 两仓对拍：本仓副本与 admin 真源逐字节一致（两侧都先做 CRLF→LF 归一化）。
///
/// 未设置 [`ADMIN_FIXTURE_PATH_ENV`] 时打印一行跳过并返回：默认跑（CI 与离线开发）没有 admin
/// 检出，本用例与只校验本仓常量的那条一样不联网、不 panic。设置后即为合入门禁——不一致时断言
/// 消息给出两侧 SHA-256 与第一处差异的字节偏移，不必再手工 diff。
#[test]
fn fixture_matches_the_admin_repository_copy() {
    let admin_path = match std::env::var(ADMIN_FIXTURE_PATH_ENV) {
        Ok(path) if !path.trim().is_empty() => path,
        _ => {
            println!(
                "skipped fixture_matches_the_admin_repository_copy: {ADMIN_FIXTURE_PATH_ENV} is \
                 not set (absolute path of the admin-side contract fixture)"
            );
            return;
        }
    };

    let admin_bytes = std::fs::read(&admin_path)
        .unwrap_or_else(|error| panic!("reading {ADMIN_FIXTURE_PATH_ENV}={admin_path}: {error}"));
    let admin_text = String::from_utf8(admin_bytes).unwrap_or_else(|error| {
        panic!("the admin-side fixture {admin_path} must be UTF-8 text: {error}")
    });
    let admin = admin_text.replace("\r\n", "\n");
    let local = canonical_text();

    if admin == local {
        return;
    }

    let admin_sha = hex::encode(Sha256::digest(admin.as_bytes()));
    let local_sha = hex::encode(Sha256::digest(local.as_bytes()));
    let first_difference = admin
        .as_bytes()
        .iter()
        .zip(local.as_bytes())
        .position(|(from_admin, from_local)| from_admin != from_local)
        // 一侧是另一侧的前缀时没有「不同字节」，差异从较短者的末尾开始。
        .unwrap_or_else(|| admin.len().min(local.len()));

    panic!(
        "the proxy copy of the access-control fixture diverges from the admin-side source of \
         truth at byte offset {first_difference}: {admin_path} (sha256={admin_sha}, {} bytes) vs \
         fixtures/contract/access-control.json (sha256={local_sha}, {} bytes); copy the admin \
         fixture here verbatim, then update ACCESS_CONTROL_FIXTURE_SHA256",
        admin.len(),
        local.len()
    );
}

/// fixture 可解析，且顶层元数据与用例集合来自 admin 侧真源。
#[test]
fn fixture_parses_with_contract_metadata_and_cases() {
    let fixture = fixture();

    assert_eq!(
        fixture["generated_by"].as_str(),
        Some("lakebase-admin-main ContractAccessControlFixtureTest"),
        "fixture must be generated by the admin-side test"
    );
    assert_eq!(
        fixture["contract"].as_str(),
        Some("control-plane--proxy §2.1 C-1"),
        "fixture must declare the interface contract"
    );

    let names: Vec<&str> = fixture["cases"]
        .as_array()
        .expect("fixture.cases must be an array")
        .iter()
        .map(|case| case["name"].as_str().expect("case.name must be a string"))
        .collect();
    assert_eq!(
        names, CASE_NAMES,
        "fixture case set must match the admin-side source of truth"
    );
}

/// `auth_guard` 恰好 7 个字段，且顺序与契约一致；三个带预算的用例各有一份。
#[test]
fn auth_guard_has_seven_keys_in_contract_order() {
    let blocks = segment_key_blocks(&canonical_text(), "auth_guard");

    assert_eq!(
        blocks.len(),
        3,
        "exactly three cases carry auth_guard (four_keys_with_auth_guard, empty_allowed_ips, \
         five_keys_with_quota)"
    );

    for (index, keys) in blocks.iter().enumerate() {
        assert_eq!(
            keys.len(),
            AUTH_GUARD_KEYS.len(),
            "auth_guard block #{index} must carry exactly {} fields, got {keys:?}",
            AUTH_GUARD_KEYS.len()
        );
        let names: Vec<&str> = keys.iter().map(String::as_str).collect();
        assert_eq!(
            names, AUTH_GUARD_KEYS,
            "auth_guard block #{index} field names/order mismatch"
        );
    }
}

/// `quota` 恰好 9 个字段，且顺序与契约一致；只有 `five_keys_with_quota` 一份。
#[test]
fn quota_has_nine_keys_in_contract_order() {
    let blocks = segment_key_blocks(&canonical_text(), "quota");

    assert_eq!(
        blocks.len(),
        1,
        "exactly one case carries quota (five_keys_with_quota)"
    );

    let keys = &blocks[0];
    assert_eq!(
        keys.len(),
        QUOTA_KEYS.len(),
        "quota must carry exactly {} fields, got {keys:?}",
        QUOTA_KEYS.len()
    );
    let names: Vec<&str> = keys.iter().map(String::as_str).collect();
    assert_eq!(names, QUOTA_KEYS, "quota field names/order mismatch");

    let fixture = fixture();
    let quota = case_named(&fixture, "five_keys_with_quota")["quota"]
        .as_object()
        .expect("five_keys_with_quota must carry quota");
    assert_eq!(quota.len(), QUOTA_KEYS.len());
    assert_eq!(quota["active_limit"], 400);
    assert_eq!(quota["connection_rate"], 40);
    assert_eq!(quota["connection_burst"], 80);
    assert_eq!(quota["max_queued"], 40);
    assert_eq!(quota["queue_timeout_ms"], 3000);
    assert_eq!(quota["wake_rate"], 0);
    assert_eq!(quota["wake_burst"], 0);
    assert_eq!(quota["flavor"], "2cu");
    assert_eq!(quota["enabled"], true);
}

/// 边界形状：`empty_allowed_ips` 是空数组（不是缺字段），`legacy_three_keys` 不带
/// `auth_guard` 与 `quota`。
#[test]
fn boundary_case_shapes_are_present() {
    let fixture = fixture();

    let empty = case_named(&fixture, "empty_allowed_ips");
    let allowed_ips = empty["allowed_ips"]
        .as_array()
        .expect("empty_allowed_ips.allowed_ips must be an array");
    assert!(
        allowed_ips.is_empty(),
        "empty_allowed_ips must carry an empty array, not a missing field"
    );
    let guard = empty["auth_guard"]
        .as_object()
        .expect("empty_allowed_ips must carry auth_guard");
    assert_eq!(guard.len(), AUTH_GUARD_KEYS.len());

    let legacy = case_named(&fixture, "legacy_three_keys");
    assert!(
        legacy.get("auth_guard").is_none(),
        "legacy_three_keys must not carry auth_guard"
    );
    assert!(
        legacy.get("quota").is_none(),
        "legacy_three_keys must not carry quota"
    );
}