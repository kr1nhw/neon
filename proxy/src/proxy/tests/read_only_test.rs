//! `read_only` 客户端选项的独立测试类。
//!
//! 覆盖 US2026110600899（cc47566e2）「支持客户端 read_only 覆盖 primary 连接」
//! 中 proxy 侧的选项处理链路：
//!
//! 1. **识别**：`options='read_only=true'` 既不是 PostgreSQL GUC，也不带 `neon_` 前缀，
//!    必须在 startup options 里被显式认出来；
//! 2. **提取**：认出来后收进 [`NeonOptions`]，以 `options[read_only]=true` 透传控制面
//!    用于副本选址；
//! 3. **剥离**：转发 PostgreSQL 前必须去掉，否则 compute 会
//!    `FATAL: invalid command-line argument for server process: read_only=true`；
//! 4. **语义**：只读意图不创建 ephemeral compute，且与读写连接的 node_info 不共用缓存。
//!
//! 只读语义的另外两段在别处已覆盖，这里不重复：
//! - `read_only` 取值校验（非 true/false、重复出现）：`auth::credentials` 的内联用例；
//! - 强制注入 `default_transaction_read_only=on`：`compute` 的内联用例；
//! - `aux.read_only` 与客户端取值的"或"合并：`connect_to_compute_and_auth`
//!   （需要真实 compute 连接，只能端到端验证）。

use super::*;
use crate::pqproto::StartupMessageParams;
use crate::proxy::{neon_option, proxy_option, read_only_option};

// ------------------------------------------------------------ 识别（单项解析）

#[test]
fn read_only_option_parses_bool_literals() {
    // 面向用户的写法沿用 PostgreSQL startup options 的 `k=v` 风格
    assert_eq!(
        read_only_option("read_only=true"),
        Some((NeonOptions::READ_ONLY, "true"))
    );
    assert_eq!(
        read_only_option("read_only=false"),
        Some((NeonOptions::READ_ONLY, "false"))
    );
    // 解析层保留原始大小写，大小写等价性由消费侧负责
    assert_eq!(
        read_only_option("read_only=TRUE"),
        Some((NeonOptions::READ_ONLY, "TRUE"))
    );
    // `=` 之后允许空白，空白会被剥掉（消费侧拿到的是干净的 "true"）
    assert_eq!(
        read_only_option("read_only= true"),
        Some((NeonOptions::READ_ONLY, "true"))
    );
    assert_eq!(
        read_only_option("read_only=\ttrue "),
        Some((NeonOptions::READ_ONLY, "true"))
    );
}

#[test]
fn read_only_option_ignores_lookalikes() {
    // 必须是精确的 `read_only=` 前缀，避免误伤业务 GUC 与 neon_* 选项
    assert_eq!(read_only_option("readonly=true"), None);
    assert_eq!(read_only_option("neon_read_only:true"), None);
    assert_eq!(read_only_option("default_transaction_read_only=true"), None);
    assert_eq!(read_only_option("-c read_only=true"), None);
    // 前缀大小写敏感：只有小写形式才是公开参数
    assert_eq!(read_only_option("READ_ONLY=true"), None);
    // 缺少数值：不是本选项
    assert_eq!(read_only_option("read_only"), None);
    // 空取值仍会被识别，交给 auth 层校验拒绝，
    // 避免非法值被静默当作"非只读"而路由到主库
    assert_eq!(
        read_only_option("read_only="),
        Some((NeonOptions::READ_ONLY, ""))
    );
    // 多写一个等号也只是"取值不合法"，识别结果仍交给校验层处理
    assert_eq!(
        read_only_option("read_only==true"),
        Some((NeonOptions::READ_ONLY, "=true"))
    );
}

#[test]
fn proxy_option_separates_proxy_options_from_server_params() {
    // neon_* 走冒号分隔，read_only 走等号分隔，两者都由 proxy/控制面消费
    assert_eq!(proxy_option("neon_lsn:0/2"), Some(("lsn", "0/2")));
    assert_eq!(
        proxy_option("read_only=true"),
        Some((NeonOptions::READ_ONLY, "true"))
    );
    assert_eq!(
        proxy_option("neon_endpoint_type:read_only"),
        Some(("endpoint_type", "read_only"))
    );
    // 业务 GUC 与路由参数不是 proxy 选项，必须原样留给下游
    assert_eq!(proxy_option("-c geqo=off"), None);
    assert_eq!(proxy_option("endpoint=mydb"), None);
    assert_eq!(proxy_option(""), None);
    // 两个识别入口不能互相串味
    assert_eq!(neon_option("read_only=true"), None);
    assert_eq!(read_only_option("neon_lsn:0/2"), None);
}

// ------------------------------------------------------------ 提取 / 透传

#[test]
fn read_only_is_extracted_into_neon_options() {
    // 提取成 NeonOptions 后才能透传控制面，并参与缓存键/幂等判断
    let options = NeonOptions::parse_options_raw("endpoint=mydb read_only=true");
    assert_eq!(options.get(NeonOptions::READ_ONLY).as_deref(), Some("true"));

    // 取值必须原样保留：消费侧用 `eq_ignore_ascii_case("true")` 判断，
    // 因此这里不能做 trim 之外的大小写归一（否则与消费侧约定不一致）
    let options = NeonOptions::parse_options_raw("read_only=TRUE");
    assert_eq!(options.get(NeonOptions::READ_ONLY).as_deref(), Some("TRUE"));

    let options = NeonOptions::parse_options_raw("read_only=false");
    assert_eq!(
        options.get(NeonOptions::READ_ONLY).as_deref(),
        Some("false")
    );

    // 未传则没有该 key（区别于传了 false）
    let options = NeonOptions::parse_options_raw("endpoint=mydb");
    assert_eq!(options.get(NeonOptions::READ_ONLY), None);
}

#[test]
fn read_only_survives_startup_params_roundtrip() {
    // 真实入口是 startup packet 里的 `options` 参数，走 parse_params 而不是字符串直传
    let params = StartupMessageParams::new([("options", "endpoint=mydb read_only=true")]);
    let options = NeonOptions::parse_params(&params);
    assert_eq!(options.get(NeonOptions::READ_ONLY).as_deref(), Some("true"));

    // 没有 options 参数时解析出空集合，不应 panic 也不应产生条目
    let params = StartupMessageParams::new([("user", "alice")]);
    assert!(
        NeonOptions::parse_params(&params)
            .get(NeonOptions::READ_ONLY)
            .is_none()
    );
}

#[test]
fn read_only_is_forwarded_to_control_plane() {
    // 控制面靠 `options[read_only]=true` 决定副本选址，必须完整透传。
    // endpoint 不是 proxy 选项，不会出现在透传结果里。
    let deep = NeonOptions::parse_options_raw("endpoint=mydb read_only=true").to_deep_object();
    assert_eq!(deep.len(), 1);
    assert_eq!(deep[0].0.as_str(), "options[read_only]");
    assert_eq!(deep[0].1.as_str(), "true");
}

#[test]
fn deep_object_lists_every_proxy_option_sorted() {
    // proxy 选项内部按 (k, v) 排序，输出顺序与客户端书写顺序无关
    let options =
        NeonOptions::parse_options_raw("read_only=true neon_lsn:0/2 neon_endpoint_type:read_only");
    let deep = options.to_deep_object();
    let rendered = deep
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>();

    assert_eq!(
        rendered,
        vec![
            "options[endpoint_type]=read_only",
            "options[lsn]=0/2",
            "options[read_only]=true",
        ]
    );
}

// ------------------------------------------------------------ 语义 / 缓存

#[test]
fn read_only_does_not_create_ephemeral_compute() {
    // read_only 只是路由意图：在既有副本中选址，不能像 lsn/timestamp 那样拉起节点
    assert!(!NeonOptions::parse_options_raw("read_only=true").is_ephemeral());
    assert!(!NeonOptions::parse_options_raw("read_only=false").is_ephemeral());
    assert!(!NeonOptions::parse_options_raw("endpoint=mydb read_only=true").is_ephemeral());

    // 对照：时间旅行 / 指定节点类型会创建 ephemeral compute
    assert!(NeonOptions::parse_options_raw("neon_lsn:0/2").is_ephemeral());
    assert!(NeonOptions::parse_options_raw("neon_timestamp:2026-01-01T00:00:00Z").is_ephemeral());
    assert!(NeonOptions::parse_options_raw("neon_endpoint_type:read_only").is_ephemeral());

    // params_compat 同样不下发 ephemeral（compat 只是参数透传开关）
    assert!(!NeonOptions::parse_options_raw("neon_proxy_params_compat:true").is_ephemeral());
}

#[test]
fn unknown_neon_options_are_treated_as_ephemeral() {
    // 保守策略：不认识的控制面选项可能创建 ephemeral compute，宁可当它是
    assert!(NeonOptions::parse_options_raw("neon_future_flag:1").is_ephemeral());
}

#[test]
fn read_only_separates_endpoint_cache_keys() {
    // 只读与非只读连接的 node_info 不能共用缓存，
    // 否则只读请求可能命中主库的缓存条目而失去只读语义
    let read_only = NeonOptions::parse_options_raw("read_only=true").get_cache_key("endpoint");
    let read_write = NeonOptions::parse_options_raw("read_only=false").get_cache_key("endpoint");

    assert_eq!(read_only.as_str(), "endpoint read_only:true");
    assert_eq!(read_write.as_str(), "endpoint read_only:false");
    assert_ne!(read_only, read_write);
}

#[test]
fn cache_key_is_order_independent_and_prefix_scoped() {
    // 客户端写法不同但语义相同，必须得到同一个缓存键，否则缓存会碎片化
    let a = NeonOptions::parse_options_raw("read_only=true neon_lsn:0/2").get_cache_key("ep");
    let b = NeonOptions::parse_options_raw("neon_lsn:0/2 read_only=true").get_cache_key("ep");
    assert_eq!(a, b);
    assert_eq!(a.as_str(), "ep lsn:0/2 read_only:true");

    // 同一组选项挂在不同 endpoint 上不能命中彼此的缓存
    let other = NeonOptions::parse_options_raw("read_only=true neon_lsn:0/2").get_cache_key("ep2");
    assert_ne!(a, other);
}

// ------------------------------------------------------------ 边界

#[test]
fn empty_options_are_inert() {
    let options = NeonOptions::default();
    assert_eq!(options.get(NeonOptions::READ_ONLY), None);
    assert!(!options.is_ephemeral());
    assert!(options.to_deep_object().is_empty());
    // 无选项时缓存键退化成前缀本身
    assert_eq!(options.get_cache_key("endpoint").as_str(), "endpoint");

    let parsed = NeonOptions::parse_options_raw("");
    assert_eq!(parsed.get(NeonOptions::READ_ONLY), None);
    assert!(!parsed.is_ephemeral());
}

#[test]
fn repeated_read_only_is_not_silently_deduplicated() {
    // 重复传参由 auth 层的 validate_read_only 显式拒绝（见 auth::credentials 的内联用例）；
    // 提取层不做去重，避免"校验看到一份、路由看到另一份"的不一致。
    for input in [
        "read_only=true read_only=false",
        "read_only=false read_only=true",
    ] {
        let options = NeonOptions::parse_options_raw(input);
        assert_eq!(
            options.to_deep_object().len(),
            2,
            "重复参数必须原样保留，交给校验层拒绝: {input}"
        );
    }
}

#[test]
fn read_only_does_not_leak_into_other_proxy_options() {
    // 混在一堆选项里时，read_only 只能落在自己的 key 上，不能污染其它选项
    let options = NeonOptions::parse_options_raw("read_only=true neon_lsn:0/2 endpoint=mydb");
    assert_eq!(options.get(NeonOptions::READ_ONLY).as_deref(), Some("true"));
    assert_eq!(options.get("lsn").as_deref(), Some("0/2"));
    assert_eq!(options.get("endpoint"), None);
    assert_eq!(options.get("proxy_params_compat"), None);
}
