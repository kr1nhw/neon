use crate::pqproto::CancelKeyData;

pub mod keyspace {
    pub const CANCEL_PREFIX: &str = "cancel";
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum KeyPrefix {
    Cancel(CancelKeyData),
}

impl KeyPrefix {
    pub(crate) fn build_redis_key(&self) -> String {
        match self {
            KeyPrefix::Cancel(key) => {
                let id = key.0.get();
                let keyspace = keyspace::CANCEL_PREFIX;
                format!("{keyspace}:{id:x}")
            }
        }
    }
}

/// 未认证与失败计数使用的共享 Redis 键。
///
/// 键名遵循 `.ai/subsystems/control-plane--proxy/interface-contract.md` 2.4（认证失败预算的键在
/// 库实例确定后带库实例标识）。键内变量（库实例/角色）全部经过净化：
/// 长度上限 + 白名单 `[A-Za-z0-9._-]`，非法字符连续段归并为 `-`。`:` 是键的分段分隔符，
/// 不在白名单内——否则 `(scope="a:b", role="c")` 与 `(scope="a", role="b:c")` 会拼出同一个键。
pub(crate) mod admission {
    use std::net::IpAddr;

    /// 库实例标识进键前的长度上限（控制面的 `project_id` 是 UUID，留足余量）。
    pub(crate) const KEY_COMPONENT_SCOPE_MAX_LEN: usize = 64;
    /// 角色名进键前的长度上限（与结构化事件的 role 截断一致）。
    pub(crate) const KEY_COMPONENT_ROLE_MAX_LEN: usize = 63;

    /// 键内变量净化：只保留 `[A-Za-z0-9._-]`，其余字符（空格/控制字符/中文/`:` 等）
    /// 连续段整体归并为单个 `-`，最后按 `max_len` 截断；空值用 `-` 占位。
    ///
    /// `:` 归并掉的原因是它也是键的分段分隔符：保留会让不同 (库, 角色) 组合拼出同一键，
    /// 共用一个失败预算（攻击者可借此把编造的失败算到别人的维度上）。
    ///
    /// 合入后单键长度有上界：role 键 ≤ 17 + 64 + 1 + 64 + 1 + 63 = 210 字节。
    pub(crate) fn sanitize_key_component(value: &str, max_len: usize) -> String {
        let mut out = String::with_capacity(value.len().min(max_len));
        let mut out_len: usize = 0;
        let mut pending_separator = false;
        for ch in value.chars() {
            if out_len >= max_len {
                break;
            }
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                if pending_separator {
                    out.push('-');
                    out_len += 1;
                    pending_separator = false;
                    if out_len >= max_len {
                        break;
                    }
                }
                out.push(ch);
                out_len += 1;
            } else {
                pending_separator = true;
            }
        }
        if out.is_empty() { "-".to_owned() } else { out }
    }

    /// `lb:unauth:ip:{ip}`
    pub(crate) fn unauth_ip_key(ip: IpAddr) -> String {
        format!("lb:unauth:ip:{ip}")
    }

    /// `lb:authfail:ip:<ip>`：来源 IP 的失败计数键（跨库共享，Cluster 下独占一个 slot）。
    pub(crate) fn authfail_ip_key(ip: IpAddr) -> String {
        format!("lb:authfail:ip:{ip}")
    }

    /// `lb:authfail:console:ip:<ip>`：console-redirect 入口确认失败的来源 IP 计数键。
    ///
    /// 与 `lb:authfail:ip:<ip>`（口令失败）分开：console 入口没有口令校验，控制台变慢、用户
    /// 关页面、连接池整点超时都表现为确认超时，写进口令失败维会让同一 NAT 出口的口令正确的
    /// 连接在认证前被拒。独立前缀 + 独立阈值（`console_per_ip_failures_per_min`）。
    pub(crate) fn authfail_console_ip_key(ip: IpAddr) -> String {
        format!("lb:authfail:console:ip:{ip}")
    }

    /// 三维失败计数键。
    pub(crate) struct AuthFailKeys {
        pub(crate) ip: String,
        pub(crate) role: String,
        pub(crate) global: String,
    }

    /// 三维失败计数键：`ip` / `{scope}:{role}` / `{scope}`，`scope` 是库实例标识。
    ///
    /// 库实例未确定（认证前的第一次判定）时调用方传 `-`，与进程内水位键口径一致。
    ///
    /// **库维度键带 hash tag `{<scope>}`**：共享 Redis 为 Cluster 模式时，
    /// role 与 global 必须落在同一 slot，才能用一条两键脚本原子写、用一条 Pipeline 批量读
    /// （Cluster 不收跨 slot 的多键命令）。tag 内只含净化后的 `[A-Za-z0-9._-]`，不含 `{`/`}`，
    /// 因此 tag 边界无歧义。ip 键跨库共享，无法与库维度同 tag，它的写入与回读都是单键命令。
    ///
    /// `scope` 取控制面 `project_id`（= 库 ID，全局唯一）而不是客户端 StartupMessage 里的
    /// 库名：后者有 `db` / `db--branch` / `ep-<id>` / `db-direct` 等等价写法，按字符串分桶会
    /// 让同一库的预算被拆成多份。
    pub(crate) fn authfail_keys(ip: IpAddr, scope: &str, role: &str) -> AuthFailKeys {
        let scope = sanitize_key_component(scope, KEY_COMPONENT_SCOPE_MAX_LEN);
        let role = sanitize_key_component(role, KEY_COMPONENT_ROLE_MAX_LEN);
        AuthFailKeys {
            ip: authfail_ip_key(ip),
            role: format!("lb:authfail:{{{scope}}}:role:{role}"),
            global: format!("lb:authfail:{{{scope}}}:global"),
        }
    }

    /// 键的 hash tag（`{...}` 之间的内容）；无 tag 返回 `None`。
    ///
    /// 与 Redis Cluster 的判定一致：只取**第一个** `{` 与其后**第一个** `}` 之间的内容，
    /// 空 tag 视为无 tag。
    pub(crate) fn hash_tag(key: &str) -> Option<&str> {
        let start = key.find('{')? + 1;
        let end = key[start..].find('}')? + start;
        (end > start).then(|| &key[start..end])
    }
}

#[cfg(test)]
mod admission_key_tests {
    use std::net::{IpAddr, Ipv6Addr};

    use super::admission::{
        authfail_console_ip_key, authfail_keys, hash_tag, sanitize_key_component, unauth_ip_key,
    };

    #[test]
    fn unauth_key_normalizes_ip_literal() {
        assert_eq!(
            unauth_ip_key(IpAddr::from([10, 0, 0, 7])),
            "lb:unauth:ip:10.0.0.7"
        );
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert_eq!(unauth_ip_key(v6), "lb:unauth:ip:2001:db8::1");
    }

    /// console 入口的确认失败用独立前缀：与口令失败的来源 IP 键不同名，判定不会互相污染。
    #[test]
    fn console_failure_key_uses_its_own_prefix() {
        let ip = IpAddr::from([10, 0, 0, 7]);
        assert_eq!(
            authfail_console_ip_key(ip),
            "lb:authfail:console:ip:10.0.0.7"
        );
        assert_ne!(
            authfail_console_ip_key(ip),
            super::admission::authfail_ip_key(ip)
        );
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert_eq!(
            authfail_console_ip_key(v6),
            "lb:authfail:console:ip:2001:db8::1"
        );
    }

    #[test]
    fn authfail_keys_cover_three_dimensions() {
        let keys = authfail_keys(IpAddr::from([10, 0, 0, 7]), "db-uuid-42", "app_rw");
        assert_eq!(keys.ip, "lb:authfail:ip:10.0.0.7");
        assert_eq!(keys.role, "lb:authfail:{db-uuid-42}:role:app_rw");
        assert_eq!(keys.global, "lb:authfail:{db-uuid-42}:global");
    }

    /// Cluster 下 role 与 global 必须同 slot：两者的 hash tag 必须相同且非空，
    /// 否则一条两键脚本 / 一条 Pipeline 会被 `CROSSSLOT` 拒绝。
    #[test]
    fn authfail_role_and_global_share_one_hash_tag() {
        let keys = authfail_keys(IpAddr::from([10, 0, 0, 7]), "db-uuid-42", "app_rw");
        let role_tag = hash_tag(&keys.role).expect("role key carries a hash tag");
        let global_tag = hash_tag(&keys.global).expect("global key carries a hash tag");
        assert_eq!(role_tag, global_tag);
        assert!(!role_tag.is_empty());
        // tag 内不得再出现分隔符以外的大括号，否则 tag 边界会提前结束。
        assert!(!role_tag.contains('{') && !role_tag.contains('}'));
        assert_eq!(role_tag, "db-uuid-42");
    }

    /// 不同库实例得到不同 tag（不同库不会被绑到同一 slot 上互相争用），
    /// 同一库实例的不同角色得到同一 tag（才能批量回读）。
    #[test]
    fn hash_tag_tracks_the_database_scope_only() {
        let a = authfail_keys(IpAddr::from([10, 0, 0, 7]), "db-uuid-42", "role_a");
        let b = authfail_keys(IpAddr::from([10, 0, 0, 7]), "db-uuid-42", "role_b");
        let c = authfail_keys(IpAddr::from([10, 0, 0, 7]), "db-uuid-43", "role_a");
        assert_eq!(hash_tag(&a.role), hash_tag(&b.role));
        assert_eq!(hash_tag(&a.global), hash_tag(&b.global));
        assert_ne!(hash_tag(&a.role), hash_tag(&c.role));
        assert_ne!(hash_tag(&a.global), hash_tag(&c.global));
    }

    /// 库实例未确定时用 `-` 占位，键形状与 tag 仍合法。
    #[test]
    fn authfail_keys_use_placeholder_for_unknown_scope() {
        let keys = authfail_keys(IpAddr::from([10, 0, 0, 7]), "-", "app_rw");
        assert_eq!(keys.role, "lb:authfail:{-}:role:app_rw");
        assert_eq!(keys.global, "lb:authfail:{-}:global");
        assert_eq!(hash_tag(&keys.role), Some("-"));
    }

    /// `hash_tag` 与 Cluster 口径一致：取第一个 `{` 与随后第一个 `}`。
    #[test]
    fn hash_tag_follows_cluster_semantics() {
        assert_eq!(hash_tag("lb:a:{tag}:b"), Some("tag"));
        assert_eq!(hash_tag("lb:a:{}:b"), None);
        assert_eq!(hash_tag("lb:a:{one}{two}"), Some("one"));
        assert_eq!(hash_tag("lb:a:b"), None);
        assert_eq!(hash_tag("{lead"), None);
    }

    /// 长串按上限截断，键总长有上界。
    #[test]
    fn long_components_are_truncated_and_key_length_is_bounded() {
        let long = "x".repeat(4096);
        let keys = authfail_keys(IpAddr::from([10, 0, 0, 7]), &long, &long);
        assert!(
            keys.role.len() <= 160,
            "role key too long: {}",
            keys.role.len()
        );
        assert!(
            keys.global.len() <= 100,
            "global key too long: {}",
            keys.global.len()
        );
        assert!(!keys.role.contains(&"x".repeat(100)));
        assert_eq!(keys.ip, "lb:authfail:ip:10.0.0.7");
    }

    /// 空格/控制字符/中文/`:` 等非法字符归并为 `-`，白名单字符保留。
    #[test]
    fn illegal_characters_are_collapsed_to_separator() {
        assert_eq!(sanitize_key_component("db with space", 64), "db-with-space");
        assert_eq!(sanitize_key_component("a\x00\x01\x02b", 64), "a-b");
        // 中文样例用 `\u{...}` 转义写出（源码保持纯 ASCII），断言值仍是「全部非法 → 单个 -」。
        assert_eq!(sanitize_key_component("\u{4e2d}\u{6587}", 64), "-");
        assert_eq!(sanitize_key_component("", 64), "-");
        // 连续非法字符只归并一次，不产生空段。
        assert_eq!(sanitize_key_component("a \t\n b", 64), "a-b");
    }

    /// `:` 是键的分段分隔符，必须被净化：否则不同 (库实例, 角色) 切分会拼出同一个键。
    #[test]
    fn separator_colon_is_collapsed_so_field_boundaries_stay_unambiguous() {
        assert_eq!(sanitize_key_component("db:with:colon", 64), "db-with-colon");
        let left = authfail_keys(IpAddr::from([10, 0, 0, 7]), "a:b", "c");
        let right = authfail_keys(IpAddr::from([10, 0, 0, 7]), "a", "b:c");
        assert_ne!(
            left.role, right.role,
            "different (database, role) splits must not build the same key"
        );
        assert_ne!(left.global, right.global);
    }

    #[test]
    fn sanitized_components_are_used_in_keys() {
        let keys = authfail_keys(IpAddr::from([10, 0, 0, 7]), "db 42\n", "app rw");
        assert_eq!(keys.role, "lb:authfail:{db-42}:role:app-rw");
        assert_eq!(keys.global, "lb:authfail:{db-42}:global");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqproto::id_to_cancel_key;

    #[test]
    fn test_build_redis_key() {
        let cancel_key: KeyPrefix = KeyPrefix::Cancel(id_to_cancel_key(12345 << 32 | 54321));

        let redis_key = cancel_key.build_redis_key();
        assert_eq!(redis_key, "cancel:30390000d431");
    }
}
