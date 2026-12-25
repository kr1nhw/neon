use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;

use clashmap::ClashMap;
use moka::sync::Cache;
use tracing::{debug, info};

use crate::cache::auth_guard_cache::AuthGuardCache;
use crate::cache::common::{
    ControlPlaneResult, CplaneExpiry, count_cache_insert, count_cache_outcome, eviction_listener,
};
use crate::config::ProjectInfoCacheOptions;
use crate::control_plane::messages::{ControlPlaneErrorMessage, Reason};
use crate::control_plane::{EndpointAccessControl, RoleAccessControl};
use crate::intern::{AccountIdInt, EndpointIdInt, ProjectIdInt, RoleNameInt};
use crate::metrics::{CacheKind, Metrics};
use crate::types::{EndpointId, RoleName};

/// Cache for project info.
/// This is used to cache auth data for endpoints.
/// Invalidation is done by console notifications or by TTL (if console notifications are disabled).
///
/// We also store endpoint-to-project mapping in the cache, to be able to access per-endpoint data.
/// One may ask, why the data is stored per project, when on the user request there is only data about the endpoint available?
/// On the cplane side updates are done per project (or per branch), so it's easier to invalidate the whole project cache.
pub struct ProjectInfoCache {
    role_controls: Cache<(EndpointIdInt, RoleNameInt), ControlPlaneResult<RoleAccessControl>>,
    /// Endpoint-level auth controls (`allowed_ips`, access blocker flags, rate limits).
    ///
    /// Keyed by `(endpoint, role)`: a LakeBase database name is only unique **per
    /// tenant**, so two tenants can use the same endpointish string with different
    /// startup users. Sharing one entry per endpoint would serve tenant A's allow
    /// list / access flags to tenant B for up to `ttl` (wrongly accepting or
    /// rejecting connections).
    ep_controls: Cache<(EndpointIdInt, RoleNameInt), ControlPlaneResult<EndpointAccessControl>>,

    /// C4：两个准入策略段（`auth_guard` 与 `conn_quota`）的独立短 TTL 快照
    /// （`None` = `auth_guard_ttl=off` 关闭）。键与 `ep_controls` 一致；端点其余字段的
    /// 4m 缓存不受影响，两段的生效上界由 4m 降到快照 TTL（默认 60s）。
    auth_guard: Option<AuthGuardCache>,

    project2ep: ClashMap<ProjectIdInt, HashSet<EndpointIdInt>>,
    // FIXME(stefan): we need a way to GC the account2ep map.
    account2ep: ClashMap<AccountIdInt, HashSet<EndpointIdInt>>,
    /// `endpoint -> roles currently present in `ep_controls``, used to invalidate
    /// every role of an endpoint (console notifications only carry the endpoint).
    ///
    /// moka's `invalidate_entries_if` runs asynchronously (a `get` may still observe
    /// the old value until the invalidation task completes), which is not acceptable
    /// for auth-policy invalidation, so we keep this index and invalidate each
    /// `(endpoint, role)` key explicitly (single-key invalidation is immediate).
    /// Stale roles are pruned in `gc_worker`.
    endpoint2roles: ClashMap<EndpointIdInt, HashSet<RoleNameInt>>,

    /// 测试用：端点条目最近一次写入的时刻，供用例断言「刷新不重写端点条目」——
    /// 重写会把条目的 4m TTL 重新起算，剩余寿命因此不再单调递减。
    #[cfg(test)]
    ep_controls_written_at: ClashMap<(EndpointIdInt, RoleNameInt), std::time::Instant>,

    config: ProjectInfoCacheOptions,
}

impl ProjectInfoCache {
    pub fn invalidate_endpoint_access(&self, endpoint_id: EndpointIdInt) {
        info!("invalidating endpoint access for `{endpoint_id}`");
        // `ep_controls` is keyed by (endpoint, role): every role of this endpoint
        // has to be dropped, otherwise another tenant's policy would survive the
        // invalidation for up to `ttl`.
        let roles = self
            .endpoint2roles
            .remove(&endpoint_id)
            .map(|kv| kv.1)
            .unwrap_or_default();
        for role_name in roles {
            self.ep_controls.invalidate(&(endpoint_id, role_name));
            if let Some(snapshot) = &self.auth_guard {
                snapshot.invalidate((endpoint_id, role_name));
            }
        }
    }

    pub fn invalidate_endpoint_access_for_project(&self, project_id: ProjectIdInt) {
        info!("invalidating endpoint access for project `{project_id}`");
        let endpoints = self
            .project2ep
            .get(&project_id)
            .map(|kv| kv.value().clone())
            .unwrap_or_default();
        for endpoint_id in endpoints {
            self.invalidate_endpoint_access(endpoint_id);
        }
    }

    pub fn invalidate_endpoint_access_for_org(&self, account_id: AccountIdInt) {
        info!("invalidating endpoint access for org `{account_id}`");
        let endpoints = self
            .account2ep
            .get(&account_id)
            .map(|kv| kv.value().clone())
            .unwrap_or_default();
        for endpoint_id in endpoints {
            self.invalidate_endpoint_access(endpoint_id);
        }
    }

    pub fn invalidate_role_secret_for_project(
        &self,
        project_id: ProjectIdInt,
        role_name: RoleNameInt,
    ) {
        info!(
            "invalidating role secret for project_id `{}` and role_name `{}`",
            project_id, role_name,
        );
        let endpoints = self
            .project2ep
            .get(&project_id)
            .map(|kv| kv.value().clone())
            .unwrap_or_default();
        for endpoint_id in endpoints {
            self.role_controls.invalidate(&(endpoint_id, role_name));
        }
    }
}

impl ProjectInfoCache {
    pub(crate) fn new(config: ProjectInfoCacheOptions) -> Self {
        Metrics::get().cache.capacity.set(
            CacheKind::ProjectInfoRoles,
            (config.size * config.max_roles) as i64,
        );
        // `ep_controls` is keyed by (endpoint, role), same cardinality as the role
        // cache: one endpoint can be used by up to `max_roles` startup users
        // (different tenants may share the same endpointish).
        Metrics::get().cache.capacity.set(
            CacheKind::ProjectInfoEndpoints,
            (config.size * config.max_roles) as i64,
        );

        // we cache errors for 30 seconds, unless retry_at is set.
        let expiry = CplaneExpiry::default();
        Self {
            role_controls: Cache::builder()
                .name("project_info_roles")
                .eviction_listener(|_k, _v, cause| {
                    eviction_listener(CacheKind::ProjectInfoRoles, cause);
                })
                .max_capacity(config.size * config.max_roles)
                .time_to_live(config.ttl)
                .expire_after(expiry)
                .build(),
            ep_controls: Cache::builder()
                .name("project_info_endpoints")
                .eviction_listener(|_k, _v, cause| {
                    eviction_listener(CacheKind::ProjectInfoEndpoints, cause);
                })
                .max_capacity(config.size * config.max_roles)
                .time_to_live(config.ttl)
                .expire_after(expiry)
                .build(),
            project2ep: ClashMap::new(),
            account2ep: ClashMap::new(),
            endpoint2roles: ClashMap::new(),
            #[cfg(test)]
            ep_controls_written_at: ClashMap::new(),
            auth_guard: config.auth_guard_ttl.map(AuthGuardCache::new),
            config,
        }
    }

    pub(crate) fn get_role_secret(
        &self,
        endpoint_id: &EndpointId,
        role_name: &RoleName,
    ) -> Option<ControlPlaneResult<RoleAccessControl>> {
        let endpoint_id = EndpointIdInt::get(endpoint_id)?;
        let role_name = RoleNameInt::get(role_name)?;

        count_cache_outcome(
            CacheKind::ProjectInfoRoles,
            self.role_controls.get(&(endpoint_id, role_name)),
        )
    }

    pub(crate) fn get_endpoint_access(
        &self,
        endpoint_id: &EndpointId,
        role_name: &RoleName,
    ) -> Option<ControlPlaneResult<EndpointAccessControl>> {
        let endpoint_id = EndpointIdInt::get(endpoint_id)?;
        let role_name = RoleNameInt::get(role_name)?;

        count_cache_outcome(
            CacheKind::ProjectInfoEndpoints,
            self.ep_controls.get(&(endpoint_id, role_name)),
        )
    }

    /// C4：两个准入策略段的独立快照；`None` = 快照关闭（读取路径保持旧行为）。
    pub(crate) fn auth_guard_snapshot(&self) -> Option<&AuthGuardCache> {
        self.auth_guard.as_ref()
    }

    /// 测试用：替换快照存储以注入手动时钟。
    #[cfg(test)]
    pub(crate) fn replace_auth_guard_for_test(&mut self, snapshot: AuthGuardCache) {
        self.auth_guard = Some(snapshot);
    }

    /// 测试用：端点条目最近一次写入的时刻（剩余寿命按它起算）；未写入过返回 `None`。
    #[cfg(test)]
    pub(crate) fn endpoint_entry_written_at(
        &self,
        endpoint_id: EndpointIdInt,
        role_name: RoleNameInt,
    ) -> Option<std::time::Instant> {
        self.ep_controls_written_at
            .get(&(endpoint_id, role_name))
            .map(|kv| *kv.value())
    }

    pub(crate) fn insert_endpoint_access(
        &self,
        account_id: Option<AccountIdInt>,
        project_id: Option<ProjectIdInt>,
        endpoint_id: EndpointIdInt,
        role_name: RoleNameInt,
        controls: EndpointAccessControl,
        role_controls: RoleAccessControl,
    ) {
        if let Some(account_id) = account_id {
            self.insert_account2endpoint(account_id, endpoint_id);
        }
        if let Some(project_id) = project_id {
            self.insert_project2endpoint(project_id, endpoint_id);
        }

        debug!(
            key = &*endpoint_id,
            role = &*role_name,
            "created a cache entry for endpoint access"
        );

        count_cache_insert(CacheKind::ProjectInfoEndpoints);
        count_cache_insert(CacheKind::ProjectInfoRoles);

        self.remember_endpoint_role(endpoint_id, role_name);
        #[cfg(test)]
        self.ep_controls_written_at
            .insert((endpoint_id, role_name), std::time::Instant::now());
        if let Some(snapshot) = &self.auth_guard {
            // 两个准入策略段共用同一份快照与同一个 TTL：连接配额不再等端点条目的 4m 到期。
            snapshot.insert((endpoint_id, role_name), Arc::clone(&controls.policies));
        }
        self.ep_controls
            .insert((endpoint_id, role_name), Ok(controls));
        self.role_controls
            .insert((endpoint_id, role_name), Ok(role_controls));
    }

    pub(crate) fn insert_endpoint_access_err(
        &self,
        endpoint_id: EndpointIdInt,
        role_name: RoleNameInt,
        msg: Box<ControlPlaneErrorMessage>,
    ) {
        debug!(
            key = &*endpoint_id,
            role = &*role_name,
            "created a cache entry for an endpoint access error"
        );

        // RoleProtected is the only role-specific error that control plane can give us.
        // If a given role name does not exist, it still returns a successful response,
        // just with an empty secret.
        if msg.get_reason() != Reason::RoleProtected {
            // Any other error also applies to the endpoint-level policy, but the entry
            // is still scoped by role: endpointish is only unique per tenant.
            self.remember_endpoint_role(endpoint_id, role_name);
            self.ep_controls
                .entry((endpoint_id, role_name))
                .and_compute_with(|entry| match entry {
                    // leave the entry alone if it's already Ok
                    Some(entry) if entry.value().is_ok() => moka::ops::compute::Op::Nop,
                    // replace the entry
                    _ => {
                        count_cache_insert(CacheKind::ProjectInfoEndpoints);
                        moka::ops::compute::Op::Put(Err(msg.clone()))
                    }
                });
        }

        count_cache_insert(CacheKind::ProjectInfoRoles);
        self.role_controls
            .insert((endpoint_id, role_name), Err(msg));
    }

    /// Record that `endpoint_id` has an `ep_controls` entry for `role_name`, so that
    /// `invalidate_endpoint_access` can drop every role of that endpoint.
    fn remember_endpoint_role(&self, endpoint_id: EndpointIdInt, role_name: RoleNameInt) {
        if let Some(mut roles) = self.endpoint2roles.get_mut(&endpoint_id) {
            roles.insert(role_name);
        } else {
            self.endpoint2roles
                .insert(endpoint_id, HashSet::from([role_name]));
        }
    }

    fn insert_project2endpoint(&self, project_id: ProjectIdInt, endpoint_id: EndpointIdInt) {
        if let Some(mut endpoints) = self.project2ep.get_mut(&project_id) {
            endpoints.insert(endpoint_id);
        } else {
            self.project2ep
                .insert(project_id, HashSet::from([endpoint_id]));
        }
    }

    fn insert_account2endpoint(&self, account_id: AccountIdInt, endpoint_id: EndpointIdInt) {
        if let Some(mut endpoints) = self.account2ep.get_mut(&account_id) {
            endpoints.insert(endpoint_id);
        } else {
            self.account2ep
                .insert(account_id, HashSet::from([endpoint_id]));
        }
    }

    pub fn maybe_invalidate_role_secret(&self, _endpoint_id: &EndpointId, _role_name: &RoleName) {
        // TODO: Expire the value early if the key is idle.
        // Currently not an issue as we would just use the TTL to decide, which is what already happens.
    }

    pub async fn gc_worker(&self) -> anyhow::Result<Infallible> {
        let mut interval = tokio::time::interval(self.config.gc_interval);
        loop {
            interval.tick().await;
            self.ep_controls.run_pending_tasks();
            self.role_controls.run_pending_tasks();
            if let Some(snapshot) = &self.auth_guard {
                snapshot.retain_live(|key| self.ep_controls.contains_key(&key));
            }

            // Drop roles whose `ep_controls` entry has expired/evicted, otherwise the
            // invalidation index would grow for long-lived endpoints with role churn.
            self.endpoint2roles.retain(|endpoint_id, roles| {
                roles
                    .retain(|role_name| self.ep_controls.contains_key(&(*endpoint_id, *role_name)));
                !roles.is_empty()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::control_plane::messages::{Details, EndpointRateLimitConfig, ErrorInfo, Status};
    use crate::control_plane::{AccessBlockerFlags, AdmissionPolicies, AuthSecret};
    use crate::scram::ServerSecret;

    #[tokio::test]
    async fn test_project_info_cache_settings() {
        let cache = ProjectInfoCache::new(ProjectInfoCacheOptions {
            size: 1,
            max_roles: 2,
            ttl: Duration::from_secs(1),
            gc_interval: Duration::from_secs(600),
            auth_guard_ttl: None,
        });
        let project_id: Option<ProjectIdInt> = Some(ProjectIdInt::from(&"project".into()));
        let endpoint_id: EndpointId = "endpoint".into();
        let account_id = None;

        let user1: RoleName = "user1".into();
        let user2: RoleName = "user2".into();
        let secret1 = Some(AuthSecret::Scram(ServerSecret::mock([1; 32])));
        let secret2 = None;
        let allowed_ips = Arc::new(vec![
            "127.0.0.1".parse().unwrap(),
            "127.0.0.2".parse().unwrap(),
        ]);

        cache.insert_endpoint_access(
            account_id,
            project_id,
            (&endpoint_id).into(),
            (&user1).into(),
            EndpointAccessControl {
                allowed_ips: allowed_ips.clone(),
                allowed_vpce: Arc::new(vec![]),
                flags: AccessBlockerFlags::default(),
                rate_limits: EndpointRateLimitConfig::default(),
                policies: Arc::new(AdmissionPolicies::from_wire(None)),
                project_id: None,
            },
            RoleAccessControl {
                secret: secret1.clone(),
            },
        );

        cache.insert_endpoint_access(
            account_id,
            project_id,
            (&endpoint_id).into(),
            (&user2).into(),
            EndpointAccessControl {
                allowed_ips: allowed_ips.clone(),
                allowed_vpce: Arc::new(vec![]),
                flags: AccessBlockerFlags::default(),
                rate_limits: EndpointRateLimitConfig::default(),
                policies: Arc::new(AdmissionPolicies::from_wire(None)),
                project_id: None,
            },
            RoleAccessControl {
                secret: secret2.clone(),
            },
        );

        let cached = cache.get_role_secret(&endpoint_id, &user1).unwrap();
        assert_eq!(cached.unwrap().secret, secret1);

        let cached = cache.get_role_secret(&endpoint_id, &user2).unwrap();
        assert_eq!(cached.unwrap().secret, secret2);

        // Shouldn't add more than 2 roles.
        let user3: RoleName = "user3".into();
        let secret3 = Some(AuthSecret::Scram(ServerSecret::mock([3; 32])));

        cache.role_controls.run_pending_tasks();
        cache.insert_endpoint_access(
            account_id,
            project_id,
            (&endpoint_id).into(),
            (&user3).into(),
            EndpointAccessControl {
                allowed_ips: allowed_ips.clone(),
                allowed_vpce: Arc::new(vec![]),
                flags: AccessBlockerFlags::default(),
                rate_limits: EndpointRateLimitConfig::default(),
                policies: Arc::new(AdmissionPolicies::from_wire(None)),
                project_id: None,
            },
            RoleAccessControl {
                secret: secret3.clone(),
            },
        );

        cache.role_controls.run_pending_tasks();
        assert_eq!(cache.role_controls.entry_count(), 2);

        tokio::time::sleep(Duration::from_secs(2)).await;

        cache.role_controls.run_pending_tasks();
        assert_eq!(cache.role_controls.entry_count(), 0);
    }

    #[tokio::test]
    async fn test_caching_project_info_errors() {
        let cache = ProjectInfoCache::new(ProjectInfoCacheOptions {
            size: 10,
            max_roles: 10,
            ttl: Duration::from_secs(1),
            gc_interval: Duration::from_secs(600),
            auth_guard_ttl: None,
        });
        let project_id = Some(ProjectIdInt::from(&"project".into()));
        let endpoint_id: EndpointId = "endpoint".into();
        let account_id = None;

        let user1: RoleName = "user1".into();
        let user2: RoleName = "user2".into();
        let secret = Some(AuthSecret::Scram(ServerSecret::mock([1; 32])));

        let role_msg = Box::new(ControlPlaneErrorMessage {
            error: "role is protected and cannot be used for password-based authentication"
                .to_owned()
                .into_boxed_str(),
            http_status_code: http::StatusCode::NOT_FOUND,
            status: Some(Status {
                code: "PERMISSION_DENIED".to_owned().into_boxed_str(),
                message: "role is protected and cannot be used for password-based authentication"
                    .to_owned()
                    .into_boxed_str(),
                details: Details {
                    error_info: Some(ErrorInfo {
                        reason: Reason::RoleProtected,
                    }),
                    retry_info: None,
                    user_facing_message: None,
                },
            }),
        });

        let generic_msg = Box::new(ControlPlaneErrorMessage {
            error: "oh noes".to_owned().into_boxed_str(),
            http_status_code: http::StatusCode::NOT_FOUND,
            status: None,
        });

        let get_role_secret =
            |endpoint_id, role_name| cache.get_role_secret(endpoint_id, role_name).unwrap();
        // `ep_controls` is keyed by (endpoint, role): callers pass both.

        // stores role-specific errors only for get_role_secret
        cache.insert_endpoint_access_err((&endpoint_id).into(), (&user1).into(), role_msg.clone());
        assert_eq!(
            get_role_secret(&endpoint_id, &user1).unwrap_err().error,
            role_msg.error
        );
        // RoleProtected errors stay role-specific: no endpoint-level entry is created.
        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_none());

        // stores non-role specific errors for both get_role_secret and get_endpoint_access
        cache.insert_endpoint_access_err(
            (&endpoint_id).into(),
            (&user1).into(),
            generic_msg.clone(),
        );
        assert_eq!(
            get_role_secret(&endpoint_id, &user1).unwrap_err().error,
            generic_msg.error
        );
        assert_eq!(
            cache
                .get_endpoint_access(&endpoint_id, &user1)
                .unwrap()
                .unwrap_err()
                .error,
            generic_msg.error
        );

        // error isn't returned for other roles in the same endpoint, neither for the
        // role secret nor for the endpoint-level controls (per-role key).
        assert!(cache.get_role_secret(&endpoint_id, &user2).is_none());
        assert!(cache.get_endpoint_access(&endpoint_id, &user2).is_none());

        // success for a role does not overwrite errors for other roles
        cache.insert_endpoint_access(
            account_id,
            project_id,
            (&endpoint_id).into(),
            (&user2).into(),
            EndpointAccessControl {
                allowed_ips: Arc::new(vec![]),
                allowed_vpce: Arc::new(vec![]),
                flags: AccessBlockerFlags::default(),
                rate_limits: EndpointRateLimitConfig::default(),
                policies: Arc::new(AdmissionPolicies::from_wire(None)),
                project_id: None,
            },
            RoleAccessControl {
                secret: secret.clone(),
            },
        );
        assert!(get_role_secret(&endpoint_id, &user1).is_err());
        assert!(get_role_secret(&endpoint_id, &user2).is_ok());
        // ...but does clear the access control error for that role only
        assert!(
            cache
                .get_endpoint_access(&endpoint_id, &user2)
                .unwrap()
                .is_ok()
        );
        assert!(
            cache
                .get_endpoint_access(&endpoint_id, &user1)
                .unwrap()
                .is_err()
        );

        // storing an error does not overwrite successful access control response
        cache.insert_endpoint_access_err(
            (&endpoint_id).into(),
            (&user2).into(),
            generic_msg.clone(),
        );
        assert!(get_role_secret(&endpoint_id, &user2).is_err());
        assert!(
            cache
                .get_endpoint_access(&endpoint_id, &user2)
                .unwrap()
                .is_ok()
        );
    }

    fn cache_options() -> ProjectInfoCacheOptions {
        ProjectInfoCacheOptions {
            size: 10,
            max_roles: 10,
            ttl: Duration::from_secs(60),
            gc_interval: Duration::from_secs(600),
            auth_guard_ttl: None,
        }
    }

    fn access_control_with_ips(ips: &[&str]) -> EndpointAccessControl {
        EndpointAccessControl {
            allowed_ips: Arc::new(ips.iter().map(|ip| ip.parse().unwrap()).collect()),
            allowed_vpce: Arc::new(vec![]),
            flags: AccessBlockerFlags::default(),
            rate_limits: EndpointRateLimitConfig::default(),
            policies: Arc::new(AdmissionPolicies::from_wire(None)),
            project_id: None,
        }
    }

    fn role_secret(seed: u8) -> RoleAccessControl {
        RoleAccessControl {
            secret: Some(AuthSecret::Scram(ServerSecret::mock([seed; 32]))),
        }
    }

    /// Cross-tenant same-named database: the same endpointish used by two tenants
    /// (different startup users) must not share `EndpointAccessControl`.
    #[tokio::test]
    async fn endpoint_access_control_is_scoped_by_role() {
        let cache = ProjectInfoCache::new(cache_options());
        let endpoint_id: EndpointId = "db1".into();
        let user1: RoleName = "tenant_a_user".into();
        let user2: RoleName = "tenant_b_user".into();
        let project_id = Some(ProjectIdInt::from(&"project".into()));

        cache.insert_endpoint_access(
            None,
            project_id,
            (&endpoint_id).into(),
            (&user1).into(),
            access_control_with_ips(&["10.0.0.1"]),
            role_secret(1),
        );
        cache.insert_endpoint_access(
            None,
            project_id,
            (&endpoint_id).into(),
            (&user2).into(),
            access_control_with_ips(&["10.0.0.2"]),
            role_secret(2),
        );

        let a = cache
            .get_endpoint_access(&endpoint_id, &user1)
            .unwrap()
            .unwrap();
        let b = cache
            .get_endpoint_access(&endpoint_id, &user2)
            .unwrap()
            .unwrap();
        let expected_a: Vec<crate::auth::IpPattern> = vec!["10.0.0.1".parse().unwrap()];
        let expected_b: Vec<crate::auth::IpPattern> = vec!["10.0.0.2".parse().unwrap()];
        assert_eq!(*a.allowed_ips, expected_a);
        assert_eq!(*b.allowed_ips, expected_b);

        // A third tenant using the same endpointish gets neither entry.
        let user3: RoleName = "tenant_c_user".into();
        assert!(cache.get_endpoint_access(&endpoint_id, &user3).is_none());
    }

    /// Console notifications only carry the endpoint id, so invalidating an endpoint
    /// must drop every role of it (otherwise a tenant policy would survive the event).
    #[tokio::test]
    async fn invalidate_endpoint_access_clears_every_role() {
        let cache = ProjectInfoCache::new(cache_options());
        let endpoint_id: EndpointId = "db1".into();
        let user1: RoleName = "tenant_a_user".into();
        let user2: RoleName = "tenant_b_user".into();

        for (user, ips, seed) in [
            (&user1, &["10.0.0.1"][..], 1u8),
            (&user2, &["10.0.0.2"][..], 2u8),
        ] {
            cache.insert_endpoint_access(
                None,
                None,
                (&endpoint_id).into(),
                user.into(),
                access_control_with_ips(ips),
                role_secret(seed),
            );
        }
        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_some());
        assert!(cache.get_endpoint_access(&endpoint_id, &user2).is_some());

        cache.invalidate_endpoint_access((&endpoint_id).into());

        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_none());
        assert!(cache.get_endpoint_access(&endpoint_id, &user2).is_none());
        // Role secrets are invalidated by their own (project, role) notification.
        assert!(cache.get_role_secret(&endpoint_id, &user1).is_some());
        assert!(cache.get_role_secret(&endpoint_id, &user2).is_some());
        // The invalidation index is drained as well.
        let endpoint_int = EndpointIdInt::from(&endpoint_id);
        assert!(cache.endpoint2roles.get(&endpoint_int).is_none());
    }

    /// Unchanged pre-existing behaviour: role-secret invalidation stays precise.
    #[tokio::test]
    async fn invalidate_role_secret_for_project_only_drops_that_role() {
        let cache = ProjectInfoCache::new(cache_options());
        let endpoint_id: EndpointId = "db1".into();
        let user1: RoleName = "tenant_a_user".into();
        let user2: RoleName = "tenant_b_user".into();
        let project_id = ProjectIdInt::from(&"project".into());

        for (user, seed) in [(&user1, 1u8), (&user2, 2u8)] {
            cache.insert_endpoint_access(
                None,
                Some(project_id),
                (&endpoint_id).into(),
                user.into(),
                access_control_with_ips(&["10.0.0.1"]),
                role_secret(seed),
            );
        }

        cache.invalidate_role_secret_for_project(project_id, (&user2).into());

        assert!(cache.get_role_secret(&endpoint_id, &user2).is_none());
        assert!(cache.get_role_secret(&endpoint_id, &user1).is_some());
        // Endpoint-level entries are only dropped by endpoint-level invalidation.
        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_some());
        assert!(cache.get_endpoint_access(&endpoint_id, &user2).is_some());
    }

    /// Console notifications are addressed to a project (`project2ep`): only the
    /// endpoints of that project may lose their cached endpoint access.
    #[tokio::test]
    async fn invalidate_endpoint_access_for_project_scopes_to_project() {
        let cache = ProjectInfoCache::new(cache_options());
        let user1: RoleName = "user1".into();
        let project_a = ProjectIdInt::from(&"project_a".into());
        let project_b = ProjectIdInt::from(&"project_b".into());

        for (endpointish, project) in [("ep-a", project_a), ("ep-b", project_b)] {
            let endpoint_id: EndpointId = endpointish.into();
            cache.insert_endpoint_access(
                None,
                Some(project),
                (&endpoint_id).into(),
                (&user1).into(),
                access_control_with_ips(&["10.0.0.1"]),
                role_secret(1),
            );
        }

        let ep_a: EndpointId = "ep-a".into();
        let ep_b: EndpointId = "ep-b".into();
        assert!(cache.get_endpoint_access(&ep_a, &user1).is_some());
        assert!(cache.get_endpoint_access(&ep_b, &user1).is_some());

        cache.invalidate_endpoint_access_for_project(project_a);

        assert!(cache.get_endpoint_access(&ep_a, &user1).is_none());
        assert!(cache.get_endpoint_access(&ep_b, &user1).is_some());
        // Role secrets are only dropped by role-secret notifications, not by
        // endpoint-level invalidation.
        assert!(cache.get_role_secret(&ep_a, &user1).is_some());
        // The project index itself is not drained by an invalidation.
        assert!(cache.project2ep.get(&project_a).is_some());
        assert!(cache.project2ep.get(&project_b).is_some());
    }

    /// Org-wide notifications (`account2ep`) are scoped to the account's endpoints.
    #[tokio::test]
    async fn invalidate_endpoint_access_for_org_scopes_to_account() {
        let cache = ProjectInfoCache::new(cache_options());
        let user1: RoleName = "user1".into();
        let account_a = AccountIdInt::from(&"account_a".into());
        let account_b = AccountIdInt::from(&"account_b".into());

        for (endpointish, account) in [("ep-a", account_a), ("ep-b", account_b)] {
            let endpoint_id: EndpointId = endpointish.into();
            cache.insert_endpoint_access(
                Some(account),
                None,
                (&endpoint_id).into(),
                (&user1).into(),
                access_control_with_ips(&["10.0.0.1"]),
                role_secret(1),
            );
        }

        let ep_a: EndpointId = "ep-a".into();
        let ep_b: EndpointId = "ep-b".into();
        assert!(cache.get_endpoint_access(&ep_a, &user1).is_some());
        assert!(cache.get_endpoint_access(&ep_b, &user1).is_some());

        cache.invalidate_endpoint_access_for_org(account_a);

        assert!(cache.get_endpoint_access(&ep_a, &user1).is_none());
        assert!(cache.get_endpoint_access(&ep_b, &user1).is_some());
        assert!(cache.get_role_secret(&ep_a, &user1).is_some());
        assert!(cache.account2ep.get(&account_a).is_some());
    }

    /// Invalidation for ids that were never inserted (or an unknown endpoint) is a
    /// no-op: the `unwrap_or_default()` fallbacks must not panic or clear anything.
    #[tokio::test]
    async fn invalidate_endpoint_access_for_unknown_ids_is_noop() {
        let cache = ProjectInfoCache::new(cache_options());
        let endpoint_id: EndpointId = "ep".into();
        let user1: RoleName = "user1".into();
        cache.insert_endpoint_access(
            None,
            None,
            (&endpoint_id).into(),
            (&user1).into(),
            access_control_with_ips(&["10.0.0.1"]),
            role_secret(1),
        );

        let unknown_project = ProjectIdInt::from(&"unknown_project".into());
        let unknown_account = AccountIdInt::from(&"unknown_account".into());
        let unknown_endpoint: EndpointId = "unknown-endpoint".into();

        cache.invalidate_endpoint_access_for_project(unknown_project);
        cache.invalidate_endpoint_access_for_org(unknown_account);
        cache.invalidate_role_secret_for_project(unknown_project, (&user1).into());
        cache.invalidate_endpoint_access((&unknown_endpoint).into());

        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_some());
        assert!(cache.get_role_secret(&endpoint_id, &user1).is_some());
    }

    /// The getters return `None` (not an error) both for ids that were never
    /// interned and for an ordinary miss on an interned (endpoint, role) pair.
    #[tokio::test]
    async fn cache_getters_miss_for_unknown_or_absent_entries() {
        let cache = ProjectInfoCache::new(cache_options());
        let endpoint_id: EndpointId = "ep".into();
        let other_endpoint: EndpointId = "ep-other".into();
        let user1: RoleName = "user1".into();
        let user2: RoleName = "user2".into();

        cache.insert_endpoint_access(
            None,
            None,
            (&endpoint_id).into(),
            (&user1).into(),
            access_control_with_ips(&["10.0.0.1"]),
            role_secret(1),
        );
        // Intern `user2` on a different endpoint: the pair below is interned but absent.
        cache.insert_endpoint_access(
            None,
            None,
            (&other_endpoint).into(),
            (&user2).into(),
            access_control_with_ips(&["10.0.0.2"]),
            role_secret(2),
        );

        assert!(cache.get_endpoint_access(&endpoint_id, &user2).is_none());
        assert!(cache.get_role_secret(&endpoint_id, &user2).is_none());

        // Never-interned ids short-circuit before touching the cache.
        let unknown_endpoint: EndpointId = "never-interned-endpoint".into();
        assert!(cache
            .get_endpoint_access(&unknown_endpoint, &user1)
            .is_none());
        assert!(cache.get_role_secret(&unknown_endpoint, &user1).is_none());

        // Sanity check: the entries that were inserted are still readable.
        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_some());
        assert!(cache.get_role_secret(&other_endpoint, &user2).is_some());
    }

    /// `gc_worker` prunes roles that are no longer present in `ep_controls` and drops
    /// the endpoint entry once no role of it is left. Uses the paused clock, so the
    /// gc interval (600s) elapses without any real sleeping.
    #[tokio::test(start_paused = true)]
    async fn gc_worker_prunes_stale_endpoint_roles() {
        let cache = Arc::new(ProjectInfoCache::new(cache_options()));
        let endpoint_id: EndpointId = "ep".into();
        let user1: RoleName = "user1".into();
        let user2: RoleName = "user2".into();
        for (user, seed) in [(&user1, 1u8), (&user2, 2u8)] {
            cache.insert_endpoint_access(
                None,
                None,
                (&endpoint_id).into(),
                user.into(),
                access_control_with_ips(&["10.0.0.1"]),
                role_secret(seed),
            );
        }
        let endpoint_int = (&endpoint_id).into();
        let user1_int = (&user1).into();
        let user2_int = (&user2).into();

        let gc_task = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                let _result = cache.gc_worker().await;
            })
        };

        // The first `interval.tick()` resolves immediately, so the first pass runs as
        // soon as the worker is polled.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            cache
                .endpoint2roles
                .get(&endpoint_int)
                .map(|kv| kv.value().clone()),
            Some(HashSet::from([user1_int, user2_int]))
        );

        // Drop one role from `ep_controls`: the worker must prune it from the index.
        cache.ep_controls.invalidate(&(endpoint_int, user1_int));
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(
            cache
                .endpoint2roles
                .get(&endpoint_int)
                .map(|kv| kv.value().clone()),
            Some(HashSet::from([user2_int]))
        );

        // No live role left: the whole endpoint entry has to go away.
        cache.ep_controls.invalidate(&(endpoint_int, user2_int));
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert!(cache.endpoint2roles.get(&endpoint_int).is_none());

        gc_task.abort();
    }

    /// `maybe_invalidate_role_secret` is intentionally a no-op today (the notification
    /// path is still a TODO), so nothing may be evicted by calling it.
    #[tokio::test]
    async fn maybe_invalidate_role_secret_keeps_entries() {
        let cache = ProjectInfoCache::new(cache_options());
        let endpoint_id: EndpointId = "ep".into();
        let user1: RoleName = "user1".into();
        cache.insert_endpoint_access(
            None,
            None,
            (&endpoint_id).into(),
            (&user1).into(),
            access_control_with_ips(&["10.0.0.1"]),
            role_secret(1),
        );

        cache.maybe_invalidate_role_secret(&endpoint_id, &user1);

        assert!(cache.get_role_secret(&endpoint_id, &user1).is_some());
        assert!(cache.get_endpoint_access(&endpoint_id, &user1).is_some());
    }
}
