//! project_info 缓存的独立测试类。
//!
//! 覆盖 US2026110700039（lakebase-proxy DFX 加固）对认证策略缓存的改动：
//!
//! LakeBase 的数据库名只在**租户内**唯一，两个租户可以用同一个 endpointish、
//! 配不同的启动用户。因此 `ep_controls`（允许的 IP、访问阻断位、限流配置）
//! 的键从 `endpoint` 改成了 `(endpoint, role)`，并且：
//!
//! 1. 控制台通知只带 endpoint，`invalidate_endpoint_access` 必须清掉该 endpoint
//!    下**所有** role 的条目（靠 `endpoint2roles` 反查索引），否则另一租户的
//!    IP 白名单/访问标志会存活到 TTL 到期；
//! 2. `invalidate_endpoint_access_for_project` / `_for_org` 沿
//!    project→endpoint、account→endpoint 关系扇出，同样走上面的逻辑；
//! 3. 缓存容量按 `size * max_roles` 计（一个 endpoint 最多被 `max_roles` 个
//!    启动用户使用）；
//! 4. 缓存下来的 endpoint 级错误同样登记了反查索引，也会被失效清掉。
//!
//! 跨租户隔离本身（同 endpointish、不同 role 不共享策略）已由
//! `cache::project_info` 的内联用例覆盖，这里关注失效扇出与容量。

use std::sync::Arc;
use std::time::Duration;

use crate::auth::IpPattern;
use crate::cache::project_info::ProjectInfoCache;
use crate::config::ProjectInfoCacheOptions;
use crate::control_plane::client::cplane_proxy_v1::endpoint_access_control_from;
use crate::control_plane::messages::{
    AuthGuardPolicy, ControlPlaneErrorMessage, EndpointRateLimitConfig,
};
use crate::control_plane::{
    AccessBlockerFlags, AdmissionPolicies, AuthInfo, AuthSecret, EndpointAccessControl,
    RoleAccessControl,
};
use crate::intern::{AccountIdInt, EndpointIdInt, ProjectIdInt, RoleNameInt};
use crate::scram::ServerSecret;
use crate::types::{AccountId, EndpointId, ProjectId, RoleName};

fn cache_options(size: u64, max_roles: u64) -> ProjectInfoCacheOptions {
    ProjectInfoCacheOptions {
        size,
        max_roles,
        ttl: Duration::from_secs(60),
        gc_interval: Duration::from_secs(600),
        auth_guard_ttl: None,
    }
}

/// 夹具用的准入策略段（与契约 fixture 的 `four_keys_with_auth_guard` 同形状）。
fn test_auth_guard_policy() -> AuthGuardPolicy {
    AuthGuardPolicy {
        per_ip_failures_per_min: 10,
        per_db_user_failures_per_min: 20,
        per_db_failures_per_min: 500,
        backoff_base_ms: 100,
        backoff_max_ms: 2000,
        backoff_threshold: 3,
        fail_delay_base_ms: 100,
    }
}

fn access_control_with_ips(ips: &[&str]) -> EndpointAccessControl {
    EndpointAccessControl {
        allowed_ips: Arc::new(
            ips.iter()
                .map(|ip| ip.parse::<IpPattern>().expect("valid ip pattern"))
                .collect(),
        ),
        allowed_vpce: Arc::new(vec![]),
        flags: AccessBlockerFlags::default(),
        rate_limits: EndpointRateLimitConfig::default(),
        // 缓存下来的访问控制带真实策略段与租户标识（控制面下发时的形状）。
        policies: Arc::new(AdmissionPolicies::from_wire(Some(test_auth_guard_policy()))),
        project_id: Some(ProjectIdInt::from(&ProjectId::from("project-a"))),
    }
}

fn role_control(seed: u8) -> RoleAccessControl {
    RoleAccessControl {
        secret: Some(AuthSecret::Scram(ServerSecret::mock([seed; 32]))),
    }
}

fn generic_cp_error() -> Box<ControlPlaneErrorMessage> {
    Box::new(ControlPlaneErrorMessage {
        error: "control plane is having a bad day"
            .to_owned()
            .into_boxed_str(),
        http_status_code: http::StatusCode::INTERNAL_SERVER_ERROR,
        status: None,
    })
}

/// 在 `endpoint` 上为每个 `(role, seed)` 写入一条访问策略。
fn seed_endpoint(
    cache: &ProjectInfoCache,
    endpoint: &EndpointId,
    roles: &[(&RoleName, u8)],
    project: Option<&ProjectId>,
    account: Option<&AccountId>,
) {
    for (role, seed) in roles {
        cache.insert_endpoint_access(
            account.map(AccountIdInt::from),
            project.map(ProjectIdInt::from),
            EndpointIdInt::from(endpoint),
            RoleNameInt::from(*role),
            access_control_with_ips(&["10.0.0.1"]),
            role_control(*seed),
        );
    }
}

fn endpoint_access_cached(
    cache: &ProjectInfoCache,
    endpoint: &EndpointId,
    role: &RoleName,
) -> bool {
    cache.get_endpoint_access(endpoint, role).is_some()
}

#[test]
fn invalidate_endpoint_access_for_project_drops_every_endpoint_and_role() {
    let cache = ProjectInfoCache::new(cache_options(10, 10));
    let project_a: ProjectId = "project-a".into();
    let project_b: ProjectId = "project-b".into();

    let db1: EndpointId = "db-a1".into();
    let db2: EndpointId = "db-a2".into();
    let db3: EndpointId = "db-b1".into();

    let user1: RoleName = "tenant1_user".into();
    let user2: RoleName = "tenant2_user".into();

    seed_endpoint(
        &cache,
        &db1,
        &[(&user1, 1), (&user2, 2)],
        Some(&project_a),
        None,
    );
    seed_endpoint(&cache, &db2, &[(&user1, 3)], Some(&project_a), None);
    seed_endpoint(
        &cache,
        &db3,
        &[(&user1, 4), (&user2, 5)],
        Some(&project_b),
        None,
    );

    cache.invalidate_endpoint_access_for_project(ProjectIdInt::from(&project_a));

    // project-a 的两个 endpoint、每个角色都被清掉
    assert!(!endpoint_access_cached(&cache, &db1, &user1));
    assert!(!endpoint_access_cached(&cache, &db1, &user2));
    assert!(!endpoint_access_cached(&cache, &db2, &user1));
    // 另一个 project 不受影响
    assert!(endpoint_access_cached(&cache, &db3, &user1));
    assert!(endpoint_access_cached(&cache, &db3, &user2));
    // role secret 走自己的失效通道，endpoint 级失效不动它
    assert!(cache.get_role_secret(&db1, &user1).is_some());
}

#[test]
fn invalidate_endpoint_access_for_org_drops_every_endpoint_and_role() {
    let cache = ProjectInfoCache::new(cache_options(10, 10));
    let account_a: AccountId = "account-a".into();
    let account_b: AccountId = "account-b".into();

    let db1: EndpointId = "db-a1".into();
    let db2: EndpointId = "db-a2".into();
    let db3: EndpointId = "db-b1".into();

    let user1: RoleName = "tenant1_user".into();
    let user2: RoleName = "tenant2_user".into();

    seed_endpoint(
        &cache,
        &db1,
        &[(&user1, 1), (&user2, 2)],
        None,
        Some(&account_a),
    );
    seed_endpoint(&cache, &db2, &[(&user2, 3)], None, Some(&account_a));
    seed_endpoint(
        &cache,
        &db3,
        &[(&user1, 4), (&user2, 5)],
        None,
        Some(&account_b),
    );

    cache.invalidate_endpoint_access_for_org(AccountIdInt::from(&account_a));

    assert!(!endpoint_access_cached(&cache, &db1, &user1));
    assert!(!endpoint_access_cached(&cache, &db1, &user2));
    assert!(!endpoint_access_cached(&cache, &db2, &user2));
    // 另一个组织不受影响
    assert!(endpoint_access_cached(&cache, &db3, &user1));
    assert!(endpoint_access_cached(&cache, &db3, &user2));
}

#[test]
fn endpoint_access_entries_scale_with_max_roles() {
    // 容量按 size * max_roles 计：size=1、max_roles=3 时必须能同时容纳
    // 同一个 endpointish 上的 3 个租户，而不是互相挤掉（修复前的行为）。
    let cache = ProjectInfoCache::new(cache_options(1, 3));
    let endpoint: EndpointId = "shared-db-name".into();
    let roles: Vec<RoleName> = (0..3).map(|i| format!("tenant{i}_user").into()).collect();

    for (i, role) in roles.iter().enumerate() {
        let ip = format!("10.0.0.{i}");
        cache.insert_endpoint_access(
            None,
            None,
            EndpointIdInt::from(&endpoint),
            RoleNameInt::from(role),
            access_control_with_ips(&[ip.as_str()]),
            role_control(u8::try_from(i).expect("small index") + 1),
        );
    }

    for role in &roles {
        assert!(
            endpoint_access_cached(&cache, &endpoint, role),
            "multiple tenants on the same endpoint must stay in the cache together: {role}"
        );
    }
}

#[test]
fn invalidation_also_drops_cached_endpoint_errors() {
    // 控制面错误被缓存后同样登记了反查索引，控制台通知到来时也要清掉，
    // 否则一次控制面故障会把某个租户的失败结果留到 TTL 到期。
    let cache = ProjectInfoCache::new(cache_options(10, 10));
    let endpoint: EndpointId = "db1".into();
    let user: RoleName = "tenant1_user".into();

    cache.insert_endpoint_access_err(
        EndpointIdInt::from(&endpoint),
        RoleNameInt::from(&user),
        generic_cp_error(),
    );

    // 非 RoleProtected 的错误会同时缓存到 endpoint 级
    assert!(
        cache.get_endpoint_access(&endpoint, &user).is_some(),
        "an endpoint-level error must be cached"
    );
    assert!(
        cache.get_role_secret(&endpoint, &user).is_some(),
        "a role-level error must be cached"
    );

    cache.invalidate_endpoint_access(EndpointIdInt::from(&endpoint));

    assert!(
        cache.get_endpoint_access(&endpoint, &user).is_none(),
        "invalidation must also drop the cached error results"
    );
    // endpoint 级失效只动 ep_controls，role secret 由 (project, role) 通知清理
    assert!(cache.get_role_secret(&endpoint, &user).is_some());
}

/// 契约 C-1：控制面响应里的 `auth_guard` 段与 `project_id` 必须真正落到运行期的
/// `EndpointAccessControl` 上（缓存命中路径据此带真实预算与租户水位键）。
///
/// 只覆盖反序列化不够：把映射改成 `from_wire(None)` / `project_id: None`（控制面收紧的预算
/// 静默回退到更宽松的进程配置、水位键退化成 `-` 占位）时，本条必须失败。
#[test]
fn wire_auth_guard_and_project_id_reach_runtime_access_control() {
    let policy = test_auth_guard_policy();
    let project: ProjectId = "project-a".into();
    let auth_info = AuthInfo {
        auth_guard: Some(policy),
        project_id: Some(ProjectIdInt::from(&project)),
        ..AuthInfo::default()
    };

    let control = endpoint_access_control_from(auth_info);
    assert_eq!(
        control.policies.auth_guard,
        Some(policy),
        "the auth_guard segment from the control plane must reach the runtime policy"
    );
    assert_eq!(
        control.project_id,
        Some(ProjectIdInt::from(&project)),
        "project_id must reach the runtime together with the access control"
    );

    // 缓存命中路径同样带真实策略与租户标识。
    let cache = ProjectInfoCache::new(cache_options(10, 10));
    let endpoint: EndpointId = "db-a1".into();
    let user: RoleName = "tenant1_user".into();
    cache.insert_endpoint_access(
        None,
        control.project_id,
        EndpointIdInt::from(&endpoint),
        RoleNameInt::from(&user),
        control,
        role_control(1),
    );
    let cached = cache
        .get_endpoint_access(&endpoint, &user)
        .expect("cached access control must be readable");
    let cached = match cached {
        Ok(control) => control,
        Err(_) => panic!("the cached entry must not be an error"),
    };
    assert_eq!(cached.policies.auth_guard, Some(policy));
    assert_eq!(cached.project_id, Some(ProjectIdInt::from(&project)));
}

/// #47：`ProjectInfoCacheOptions::parse` 遇到未知键只告警并保留默认值，不让整串解析失败。
///
/// 回滚是配置类变更最需要的一次操作：部署侧显式传参或共用 values 会把新版本的选项串原样带到
/// 回滚目标上，回滚目标的镜像不认识其中新增的键——整串解析失败会把启动和回滚一起挡掉。
#[test]
#[tracing_test::traced_test]
fn unknown_cache_option_key_is_warned_and_keeps_defaults() {
    let opts: ProjectInfoCacheOptions = "size=10,ttl=4m,max_roles=3,gc_interval=60m,future_knob=on"
        .parse()
        .expect("an unknown key must not fail the whole option string");

    // 已识别的键照常生效。
    assert_eq!(opts.size, 10);
    assert_eq!(opts.ttl, Duration::from_secs(240));
    assert_eq!(opts.max_roles, 3);
    assert_eq!(opts.gc_interval, Duration::from_secs(3600));
    // 未知键不影响其余键的默认值。
    assert_eq!(opts.auth_guard_ttl, Some(Duration::from_secs(60)));

    logs_assert(|lines: &[&str]| {
        assert!(
            lines.iter().any(
                |line| line.contains("project_info_cache_options_unknown_key")
                    && line.contains("key=\"future_knob\"")
            ),
            "the unknown key must be warned with its name: {lines:?}"
        );
        Ok(())
    });
}
