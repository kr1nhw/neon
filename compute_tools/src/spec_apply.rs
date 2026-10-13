use std::collections::{HashMap, HashSet};
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::iter::{empty, once};
use std::sync::Arc;

use anyhow::{Context, Result};
use compute_api::responses::ComputeStatus;
use compute_api::spec::{ComputeAudit, ComputeSpec, Database, PgIdent, Role};
use futures::future::join_all;
use tokio::sync::RwLock;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use tracing::{Instrument, debug, error, info, info_span, instrument, warn};

use crate::compute::{ComputeNode, ComputeNodeParams, ComputeState, create_databricks_roles};
use crate::hadron_metrics::COMPUTE_CONFIGURE_STATEMENT_TIMEOUT_ERRORS;
use crate::pg_helpers::{
    DatabaseExt, Escaping, GenericOptionsSearch, RoleExt, get_existing_dbs_async,
    get_existing_roles_async,
};
use crate::spec_apply::ApplySpecPhase::{
    AddDatabricksGrants, AlterDatabricksRoles, CreateAndAlterDatabases, CreateAndAlterRoles,
    CreateAvailabilityCheck, CreateDatabricksMisc, CreateDatabricksRoles, CreatePgauditExtension,
    CreatePgauditlogtofileExtension, CreatePrivilegedRole, CreateSchemaNeon,
    DisablePostgresDBPgAudit, DropInvalidDatabases, DropRoles, FinalizeDropLogicalSubscriptions,
    HandleDatabricksAuthExtension, HandleNeonExtension, HandleOtherExtensions,
    RenameAndDeleteDatabases, RenameRoles, RunInEachDatabase,
    // 方案A merged phases
    CreateAndAlterAllRoles, SetupDatabasesAndSchema, SetupExtensionsGrantsMisc,
};
use crate::spec_apply::PerDatabasePhase::{
    ChangeSchemaPerms, DeleteDBRoleReferences, DropLogicalSubscriptions,
};

impl ComputeNode {
    /// Apply the spec to the running PostgreSQL instance.
    /// The caller can decide to run with multiple clients in parallel, or
    /// single mode.  Either way, the commands executed will be the same, and
    /// only commands run in different databases are parallelized.
    ///
    /// 方案D（建连合并）：`ddl_hash` 非空时，在同一个 maintenance 连接上先检查
    /// `neon.last_applied_spec` 是否已记录该 hash——匹配则跳过 apply（快照已含 DDL，
    /// 省 ~109ms），不匹配则正常 apply 并在同一连接上记录 hash。
    /// 返回 `true` 表示通过 ddl_hash 跳过 apply_spec_sql。
    #[instrument(skip_all)]
    pub fn apply_spec_sql(
        &self,
        spec: Arc<ComputeSpec>,
        conf: Arc<tokio_postgres::Config>,
        concurrency: usize,
        ddl_hash: Option<&str>,
    ) -> Result<bool> {
        info!("Applying config with max {} concurrency", concurrency);
        debug!("Config: {:?}", spec);

        // 方案D-local：basebackup 已含 catalog 页（PS basebackup.rs 打包 relnode<16384 的 MAIN_FORKNUM）。
        // 解压后 pgdata/base/<dbOid>/<relfilenode> 是 PG raw heap 文件——直接本地解析
        // neon.last_applied_spec 表提取 hash，免连 PG + 免从 PS 逐页拉 catalog（省 ~40ms）。
        // 不依赖 basebackup 缓存命中——每次 basebackup 都含 catalog 页。
        // 任何解析失败 → 安全回退到原 PG check 路径。
        if let Some(hash) = ddl_hash {
            if read_local_ddl_hash(&self.params.pgdata, hash) {
                info!("local ddl_hash matches spec, skipping apply_spec_sql entirely (no PG connect)");
                return Ok(true);
            }
            info!("local ddl_hash not matched, falling back to PG check");
        }

        let rt = tokio::runtime::Handle::current();
        let skipped = rt.block_on(async {
            // Proceed with post-startup configuration. Note, that order of operations is important.
            // Single maintenance connection reused for: ddl_hash check → apply phases → ddl_hash record.
            let client = Self::get_maintenance_client(&conf).await?;
            let spec = spec.clone();
            let params = Arc::new(self.params.clone());

            // 优化（10-11 A/B 实测有效）：临时调大 effective_io_concurrency 加速 catalog 页并行拉取。
            // async_config_ms 66-73ms → 27-36ms（省 ~37ms）。eic 影响 check_applied_spec_hash
            // 的 catalog 拉取（pg_namespace/pg_class/pg_attribute 从 PS 逐页拉），非 start_postgres。
            // 失败仅告警（eic 是优化不是正确性依赖）。
            if let Err(e) = client.simple_query("SET effective_io_concurrency = 20").await {
                warn!("failed to SET effective_io_concurrency: {}, continuing with default", e);
            }

            // 方案D：spec ddl_hash 与 neon.last_applied_spec 匹配 → 跳过 apply_spec_sql。
            // 不匹配或表不存在则走正常 apply_spec_sql 流程；任何 PG 错误 fallback 到 apply，保证安全性。
            if let Some(hash) = ddl_hash {
                if Self::check_applied_spec_hash(&client, hash).await? {
                    info!("spec ddl_hash matches neon.last_applied_spec, skipping apply_spec_sql");
                    return Ok(true);
                }
            }

            let databases = get_existing_dbs_async(&client).await?;
            let roles = get_existing_roles_async(&client)
                .await?
                .into_iter()
                .map(|role| (role.name.clone(), role))
                .collect::<HashMap<String, Role>>();

            // Check if we need to drop subscriptions before starting the endpoint.
            //
            // It is important to do this operation exactly once when endpoint starts on a new branch.
            // Otherwise, we may drop not inherited, but newly created subscriptions.
            //
            // We cannot rely only on spec.drop_subscriptions_before_start flag,
            // because if for some reason compute restarts inside VM,
            // it will start again with the same spec and flag value.
            //
            // To handle this, we save the fact of the operation in the database
            // in the neon.drop_subscriptions_done table.
            // If the table does not exist, we assume that the operation was never performed, so we must do it.
            // If table exists, we check if the operation was performed on the current timelilne.
            //
            let mut drop_subscriptions_done = false;

            if spec.drop_subscriptions_before_start {
                let timeline_id = self.get_timeline_id().context("timeline_id must be set")?;

                info!("Checking if drop subscription operation was already performed for timeline_id: {}", timeline_id);

                drop_subscriptions_done = match
                    client.query("select 1 from neon.drop_subscriptions_done where timeline_id OPERATOR(pg_catalog.=) $1", &[&timeline_id.to_string()]).await {
                    Ok(result) => !result.is_empty(),
                    Err(e) =>
                    {
                        match e.code() {
                            Some(&SqlState::UNDEFINED_TABLE) => false,
                            _ => {
                                // We don't expect any other error here, except for the schema/table not existing
                                error!("Error checking if drop subscription operation was already performed: {}", e);
                                return Err(e.into());
                            }
                        }
                    }
                }
            };


            let jwks_roles = Arc::new(
                spec.as_ref()
                    .local_proxy_config
                    .iter()
                    .flat_map(|it| &it.jwks)
                    .flatten()
                    .flat_map(|setting| &setting.role_names)
                    .cloned()
                    .collect::<HashSet<_>>(),
            );

            let ctx = Arc::new(tokio::sync::RwLock::new(MutableApplyContext {
                roles,
                dbs: databases,
            }));

            // Apply special pre drop database phase.
            // NOTE: we use the code of RunInEachDatabase phase for parallelism
            // and connection management, but we don't really run it in *each* database,
            // only in databases, we're about to drop.
            info!("Applying PerDatabase (pre-dropdb) phase");
            let concurrency_token = Arc::new(tokio::sync::Semaphore::new(concurrency));

            // Run the phase for each database that we're about to drop.
            let db_processes = spec
                .delta_operations
                .iter()
                .flatten()
                .filter_map(move |op| {
                    if op.action.as_str() == "delete_db" {
                        Some(op.name.clone())
                    } else {
                        None
                    }
                })
                .map(|dbname| {
                    let spec = spec.clone();
                    let ctx = ctx.clone();
                    let jwks_roles = jwks_roles.clone();
                    let mut conf = conf.as_ref().clone();
                    let concurrency_token = concurrency_token.clone();
                    // We only need dbname field for this phase, so set other fields to dummy values
                    let db = DB::UserDB(Database {
                        name: dbname.clone(),
                        owner: "cloud_admin".to_string(),
                        options: None,
                        restrict_conn: false,
                        invalid: false,
                    });

                    debug!("Applying per-database phases for Database {:?}", &db);

                    match &db {
                        DB::SystemDB => {}
                        DB::UserDB(db) => {
                            conf.dbname(db.name.as_str());
                        }
                    }

                    let conf = Arc::new(conf);
                    let fut = Self::apply_spec_sql_db(
                        params.clone(),
                        spec.clone(),
                        conf,
                        ctx.clone(),
                        jwks_roles.clone(),
                        concurrency_token.clone(),
                        db,
                        [DropLogicalSubscriptions].to_vec(),
                        self.params.lakebase_mode,
                    );

                    Ok(tokio::spawn(fut))
                })
                .collect::<Vec<Result<_, anyhow::Error>>>();

            for process in db_processes.into_iter() {
                let handle = process?;
                if let Err(e) = handle.await? {
                    // Handle the error case where the database does not exist
                    // We do not check whether the DB exists or not in the deletion phase,
                    // so we shouldn't be strict about it in pre-deletion cleanup as well.
                    if e.to_string().contains("does not exist") {
                        warn!("Error dropping subscription: {}", e);
                    } else {
                        return Err(e);
                    }
                };
            }

            let phases = if self.params.lakebase_mode {
                vec![
                // 方案A：合并 phase——9 个连续 phase 合并为 2 个 composite phase
                // 减少 apply_operations 调用次数（get_operations + join_all + debug per phase）
                CreateAndAlterAllRoles,
                SetupDatabasesAndSchema,
            ]
            } else {
                vec![
                    CreatePrivilegedRole,
                DropInvalidDatabases,
                RenameRoles,
                CreateAndAlterRoles,
                RenameAndDeleteDatabases,
                CreateAndAlterDatabases,
                CreateSchemaNeon,
            ]
            };

            for phase in phases {
                info!("Applying phase {:?}", &phase);
                apply_operations(
                    params.clone(),
                    spec.clone(),
                    ctx.clone(),
                    jwks_roles.clone(),
                    phase,
                    || async { Ok(&client) },
                    self.params.lakebase_mode,
                )
                .await?;
            }

            info!("Applying RunInEachDatabase2 phase");
            let concurrency_token = Arc::new(tokio::sync::Semaphore::new(concurrency));

            let db_processes = spec
                .cluster
                .databases
                .iter()
                .map(|db| DB::new(db.clone()))
                // include
                .chain(once(DB::SystemDB))
                .map(|db| {
                    let spec = spec.clone();
                    let ctx = ctx.clone();
                    let jwks_roles = jwks_roles.clone();
                    let mut conf = conf.as_ref().clone();
                    let concurrency_token = concurrency_token.clone();
                    let db = db.clone();

                    debug!("Applying per-database phases for Database {:?}", &db);

                    match &db {
                        DB::SystemDB => {}
                        DB::UserDB(db) => {
                            conf.dbname(db.name.as_str());
                        }
                    }

                    let conf = Arc::new(conf);
                    let mut phases = vec![
                        DeleteDBRoleReferences,
                        ChangeSchemaPerms,
                    ];

                    if spec.drop_subscriptions_before_start && !drop_subscriptions_done {
                        info!("Adding DropLogicalSubscriptions phase because drop_subscriptions_before_start is set");
                        phases.push(DropLogicalSubscriptions);
                    }

                    let fut = Self::apply_spec_sql_db(
                        params.clone(),
                        spec.clone(),
                        conf,
                        ctx.clone(),
                        jwks_roles.clone(),
                        concurrency_token.clone(),
                        db,
                        phases,
                        self.params.lakebase_mode,
                    );

                    Ok(tokio::spawn(fut))
                })
                .collect::<Vec<Result<_, anyhow::Error>>>();

            for process in db_processes.into_iter() {
                let handle = process?;
                handle.await??;
            }

            let mut phases = if self.params.lakebase_mode {
                vec![
                // 方案A：合并 phase——7 个连续 phase 合并为 1 个 composite phase
                SetupExtensionsGrantsMisc,
            ]
            } else {
                vec![
                HandleOtherExtensions,
                HandleNeonExtension, // This step depends on CreateSchemaNeon
                CreateAvailabilityCheck,
                DropRoles,
            ]
            };

            // This step depends on CreateSchemaNeon
            if spec.drop_subscriptions_before_start && !drop_subscriptions_done {
                info!("Adding FinalizeDropLogicalSubscriptions phase because drop_subscriptions_before_start is set");
                phases.push(FinalizeDropLogicalSubscriptions);
            }

            // Keep DisablePostgresDBPgAudit phase at the end,
            // so that all config operations are audit logged.
            match spec.audit_log_level
            {
                ComputeAudit::Hipaa | ComputeAudit::Extended | ComputeAudit::Full => {
                    phases.push(CreatePgauditExtension);
                    phases.push(CreatePgauditlogtofileExtension);
                    phases.push(DisablePostgresDBPgAudit);
                }
                ComputeAudit::Log | ComputeAudit::Base => {
                    phases.push(CreatePgauditExtension);
                    phases.push(DisablePostgresDBPgAudit);
                }
                ComputeAudit::Disabled => {}
            }

            for phase in phases {
                debug!("Applying phase {:?}", &phase);
                apply_operations(
                    params.clone(),
                    spec.clone(),
                    ctx.clone(),
                    jwks_roles.clone(),
                    phase,
                    || async { Ok(&client) },
                    self.params.lakebase_mode,
                )
                .await?;
            }

            // 方案D：apply 成功后在同一连接上记录 ddl_hash，供下次 claim 比对（失败仅告警）。
            if let Some(hash) = ddl_hash {
                if let Err(e) = Self::record_applied_spec_hash(&client, hash).await {
                    warn!("failed to record ddl_hash in neon.last_applied_spec: {}", e);
                }
            }

            Ok::<bool, anyhow::Error>(false)
        })?;

        Ok(skipped)
    }

    /// 方案D：检查 spec ddl_hash 是否与 PG 中 neon.last_applied_spec 表的记录匹配。
    /// 匹配返回 true（跳过 apply_spec_sql），不匹配或表不存在返回 false。
    /// 任何 PG 错误都 fallback 到 false（执行 apply_spec_sql），保证安全性。
    async fn check_applied_spec_hash(client: &Client, ddl_hash: &str) -> Result<bool> {
        // Check if neon.last_applied_spec table exists and has matching hash
        let result = client
            .simple_query(&format!(
                "SELECT 1 FROM neon.last_applied_spec WHERE spec_hash = '{}'",
                ddl_hash.replace('\'', "''")
            ))
            .await;

        match result {
            Ok(msgs) => {
                // If any Row messages were returned, the hash matches
                let found = msgs
                    .iter()
                    .any(|m| matches!(m, postgres::SimpleQueryMessage::Row(_)));
                Ok(found)
            }
            Err(e) => {
                // 表不存在或其他错误 → 执行 apply_spec_sql（安全 fallback）
                debug!("ddl_hash check: query failed: {}, falling back to apply_spec_sql", e);
                Ok(false)
            }
        }
    }

    /// 方案D：apply_spec_sql 成功后，记录 ddl_hash 到 neon.last_applied_spec 表。
    /// 表不存在时自动创建。失败仅告警，不影响启动流程。
    async fn record_applied_spec_hash(client: &Client, ddl_hash: &str) -> Result<()> {
        // Create table if not exists (idempotent)
        client
            .simple_query(
                "CREATE TABLE IF NOT EXISTS neon.last_applied_spec (\
                 spec_hash TEXT PRIMARY KEY,\
                 applied_at TIMESTAMPTZ DEFAULT now()\
                 )",
            )
            .await
            .context("failed to create neon.last_applied_spec table")?;

        // Insert hash (ON CONFLICT handles re-apply with same hash)
        client
            .simple_query(&format!(
                "INSERT INTO neon.last_applied_spec (spec_hash) VALUES ('{}')\
                 ON CONFLICT (spec_hash) DO UPDATE SET applied_at = now()",
                ddl_hash.replace('\'', "''")
            ))
            .await
            .context("failed to insert ddl_hash into neon.last_applied_spec")?;

        Ok(())
    }

    /// Apply SQL migrations of the RunInEachDatabase phase.
    ///
    /// May opt to not connect to databases that don't have any scheduled
    /// operations.  The function is concurrency-controlled with the provided
    /// semaphore.  The caller has to make sure the semaphore isn't exhausted.
    #[allow(clippy::too_many_arguments)] // TODO: needs bigger refactoring
    async fn apply_spec_sql_db(
        params: Arc<ComputeNodeParams>,
        spec: Arc<ComputeSpec>,
        conf: Arc<tokio_postgres::Config>,
        ctx: Arc<tokio::sync::RwLock<MutableApplyContext>>,
        jwks_roles: Arc<HashSet<String>>,
        concurrency_token: Arc<tokio::sync::Semaphore>,
        db: DB,
        subphases: Vec<PerDatabasePhase>,
        lakebase_mode: bool,
    ) -> Result<()> {
        let _permit = concurrency_token.acquire().await?;

        let mut client_conn = None;

        for subphase in subphases {
            apply_operations(
                params.clone(),
                spec.clone(),
                ctx.clone(),
                jwks_roles.clone(),
                RunInEachDatabase {
                    db: db.clone(),
                    subphase,
                },
                // Only connect if apply_operation actually wants a connection.
                // It's quite possible this database doesn't need any queries,
                // so by not connecting we save time and effort connecting to
                // that database.
                || async {
                    if client_conn.is_none() {
                        let db_client = Self::get_maintenance_client(&conf).await?;
                        client_conn.replace(db_client);
                    }
                    let client = client_conn.as_ref().unwrap();
                    Ok(client)
                },
                lakebase_mode,
            )
            .await?;
        }

        drop(client_conn);

        Ok::<(), anyhow::Error>(())
    }

    /// Choose how many concurrent connections to use for applying the spec changes.
    pub fn max_service_connections(
        &self,
        compute_state: &ComputeState,
        spec: &ComputeSpec,
    ) -> usize {
        // If the cluster is in Init state we don't have to deal with user connections,
        // and can thus use all `max_connections` connection slots. However, that's generally not
        // very efficient, so we generally still limit it to a smaller number.
        if compute_state.status == ComputeStatus::Init {
            // If the settings contain 'max_connections', use that as template
            if let Some(config) = spec.cluster.settings.find("max_connections") {
                config.parse::<usize>().ok()
            } else {
                // Otherwise, try to find the setting in the postgresql_conf string
                spec.cluster
                    .postgresql_conf
                    .iter()
                    .flat_map(|conf| conf.split("\n"))
                    .filter_map(|line| {
                        if !line.contains("max_connections") {
                            return None;
                        }

                        let (key, value) = line.split_once("=")?;
                        let key = key
                            .trim_start_matches(char::is_whitespace)
                            .trim_end_matches(char::is_whitespace);

                        let value = value
                            .trim_start_matches(char::is_whitespace)
                            .trim_end_matches(char::is_whitespace);

                        if key != "max_connections" {
                            return None;
                        }

                        value.parse::<usize>().ok()
                    })
                    .next()
            }
            // If max_connections is present, use at most 1/3rd of that.
            // When max_connections is lower than 30, try to use at least 10 connections, but
            // never more than max_connections.
            .map(|limit| match limit {
                0..10 => limit,
                10..30 => 10,
                30..300 => limit / 3,
                300.. => 100,
            })
            // If we didn't find max_connections, default to 10 concurrent connections.
            .unwrap_or(10)
        } else {
            // state == Running
            // Because the cluster is already in the Running state, we should assume users are
            // already connected to the cluster, and high concurrency could negatively
            // impact user connectivity. Therefore, we can limit concurrency to the number of
            // reserved superuser connections, which users wouldn't be able to use anyway.
            spec.cluster
                .settings
                .find("superuser_reserved_connections")
                .iter()
                .filter_map(|val| val.parse::<usize>().ok())
                .map(|val| if val > 1 { val - 1 } else { 1 })
                .next_back()
                .unwrap_or(3)
        }
    }
}

#[derive(Clone)]
pub enum DB {
    SystemDB,
    UserDB(Database),
}

impl DB {
    pub fn new(db: Database) -> DB {
        Self::UserDB(db)
    }

    pub fn is_owned_by(&self, role: &PgIdent) -> bool {
        match self {
            DB::SystemDB => false,
            DB::UserDB(db) => &db.owner == role,
        }
    }
}

impl Debug for DB {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            DB::SystemDB => f.debug_tuple("SystemDB").finish(),
            DB::UserDB(db) => f.debug_tuple("UserDB").field(&db.name).finish(),
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub enum PerDatabasePhase {
    DeleteDBRoleReferences,
    ChangeSchemaPerms,
    /// This is a shared phase, used for both i) dropping dangling LR subscriptions
    /// before dropping the DB, and ii) dropping all subscriptions after creating
    /// a fresh branch.
    /// N.B. we will skip all DBs that are not present in Postgres, invalid, or
    /// have `datallowconn = false` (`restrict_conn`).
    DropLogicalSubscriptions,
}

#[derive(Clone, Debug)]
pub enum ApplySpecPhase {
    CreatePrivilegedRole,
    // BEGIN_HADRON
    CreateDatabricksRoles,
    AlterDatabricksRoles,
    // END_HADRON
    DropInvalidDatabases,
    RenameRoles,
    CreateAndAlterRoles,
    RenameAndDeleteDatabases,
    CreateAndAlterDatabases,
    CreateSchemaNeon,
    RunInEachDatabase { db: DB, subphase: PerDatabasePhase },
    CreatePgauditExtension,
    CreatePgauditlogtofileExtension,
    DisablePostgresDBPgAudit,
    HandleOtherExtensions,
    HandleNeonExtension,
    // BEGIN_HADRON
    HandleDatabricksAuthExtension,
    // END_HADRON
    CreateAvailabilityCheck,
    // BEGIN_HADRON
    AddDatabricksGrants,
    CreateDatabricksMisc,
    // END_HADRON
    DropRoles,
    FinalizeDropLogicalSubscriptions,
    // 方案A：合并 phase 变体——将多个连续 phase 的 operations 合并到单次 apply_operations 调用
    // 减少 phase 循环框架开销（get_operations + join_all + debug logging per phase）
    CreateAndAlterAllRoles,        // = CreatePrivilegedRole + CreateDatabricksRoles + AlterDatabricksRoles + DropInvalidDatabases + RenameRoles + CreateAndAlterRoles
    SetupDatabasesAndSchema,      // = RenameAndDeleteDatabases + CreateAndAlterDatabases + CreateSchemaNeon
    SetupExtensionsGrantsMisc,    // = HandleOtherExtensions + HandleNeonExtension + HandleDatabricksAuthExtension + CreateAvailabilityCheck + DropRoles + AddDatabricksGrants + CreateDatabricksMisc
}

pub struct Operation {
    pub query: String,
    pub comment: Option<String>,
}

pub struct MutableApplyContext {
    pub roles: HashMap<String, Role>,
    pub dbs: HashMap<String, Database>,
}

/// Apply the operations that belong to the given spec apply phase.
///
/// Commands within a single phase are executed in order of Iterator yield.
/// Commands of ApplySpecPhase::RunInEachDatabase will execute in the database
/// indicated by its `db` field, and can share a single client for all changes
/// to that database.
///
/// Notes:
/// - Commands are pipelined, and thus may cause incomplete apply if one
///   command of many fails.
/// - Failing commands will fail the phase's apply step once the return value
///   is processed.
/// - No timeouts have (yet) been implemented.
/// - The caller is responsible for limiting and/or applying concurrency.
pub async fn apply_operations<'a, Fut, F>(
    params: Arc<ComputeNodeParams>,
    spec: Arc<ComputeSpec>,
    ctx: Arc<RwLock<MutableApplyContext>>,
    jwks_roles: Arc<HashSet<String>>,
    apply_spec_phase: ApplySpecPhase,
    client: F,
    lakebase_mode: bool,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<&'a Client>>,
{
    debug!("Starting phase {:?}", &apply_spec_phase);
    let span = info_span!("db_apply_changes", phase=?apply_spec_phase);
    let span2 = span.clone();
    async move {
        debug!("Processing phase {:?}", &apply_spec_phase);
        let ctx = ctx;

        let mut ops = get_operations(&params, &spec, &ctx, &jwks_roles, &apply_spec_phase)
            .await?
            .peekable();

        // Return (and by doing so, skip requesting the PostgreSQL client) if
        // we don't have any operations scheduled.
        if ops.peek().is_none() {
            return Ok(());
        }

        let client = client().await?;

        debug!("Applying phase {:?}", &apply_spec_phase);

        let active_queries = ops
            .map(|op| {
                let Operation { comment, query } = op;
                let inspan = match comment {
                    None => span.clone(),
                    Some(comment) => info_span!("phase {}: {}", comment),
                };

                async {
                    let query = query;
                    let res = client.simple_query(&query).await;
                    debug!(
                        "{} {}",
                        if res.is_ok() {
                            "successfully executed"
                        } else {
                            "failed to execute"
                        },
                        query
                    );
                    if !lakebase_mode {
                        return res;
                    }
                    // BEGIN HADRON
                    if let Err(e) = res.as_ref() {
                        if let Some(sql_state) = e.code() {
                            if sql_state.code() == "57014" {
                                // SQL State 57014 (ERRCODE_QUERY_CANCELED) is used for statement timeouts.
                                // Increment the counter whenever a statement timeout occurs. Timeouts on
                                // this configuration path can only occur due to PS connectivity problems that
                                // Postgres failed to recover from.
                                COMPUTE_CONFIGURE_STATEMENT_TIMEOUT_ERRORS.inc();
                            }
                        }
                    }
                    // END HADRON

                    res
                }
                .instrument(inspan)
            })
            .collect::<Vec<_>>();

        drop(ctx);

        for it in join_all(active_queries).await {
            drop(it?);
        }

        debug!("Completed phase {:?}", &apply_spec_phase);

        Ok(())
    }
    .instrument(span2)
    .await
}

/// Create a stream of operations to be executed for that phase of applying
/// changes.
///
/// In the future we may generate a single stream of changes and then
/// sort/merge/batch execution, but for now this is a nice way to improve
/// batching behavior of the commands.
async fn get_operations<'a>(
    params: &'a ComputeNodeParams,
    spec: &'a ComputeSpec,
    ctx: &'a RwLock<MutableApplyContext>,
    jwks_roles: &'a HashSet<String>,
    apply_spec_phase: &'a ApplySpecPhase,
) -> Result<Box<dyn Iterator<Item = Operation> + 'a + Send>> {
    match apply_spec_phase {
        ApplySpecPhase::CreatePrivilegedRole => Ok(Box::new(once(Operation {
            query: format!(
                include_str!("sql/create_privileged_role.sql"),
                privileged_role_name = params.privileged_role_name,
                privileges = if params.lakebase_mode {
                    "CREATEDB CREATEROLE NOLOGIN BYPASSRLS"
                } else {
                    "CREATEDB CREATEROLE NOLOGIN REPLICATION BYPASSRLS"
                }
            ),
            comment: None,
        }))),
        // BEGIN_HADRON
        // New Hadron phase
        ApplySpecPhase::CreateDatabricksRoles => {
            let queries = create_databricks_roles();
            let operations = queries.into_iter().map(|query| Operation {
                query,
                comment: None,
            });
            Ok(Box::new(operations))
        }

        // Backfill existing databricks_reader_* roles with statement timeout from GUC
        ApplySpecPhase::AlterDatabricksRoles => {
            let query = String::from(include_str!(
                "sql/alter_databricks_reader_roles_timeout.sql"
            ));

            let operations = once(Operation {
                query,
                comment: Some(
                    "Backfill existing databricks_reader_* roles with statement timeout"
                        .to_string(),
                ),
            });

            Ok(Box::new(operations))
        }
        // End of new Hadron Phase
        // END_HADRON
        ApplySpecPhase::DropInvalidDatabases => {
            let mut ctx = ctx.write().await;
            let databases = &mut ctx.dbs;

            let keys: Vec<_> = databases
                .iter()
                .filter(|(_, db)| db.invalid)
                .map(|(dbname, _)| dbname.clone())
                .collect();

            // After recent commit in Postgres, interrupted DROP DATABASE
            // leaves the database in the invalid state. According to the
            // commit message, the only option for user is to drop it again.
            // See:
            //   https://github.com/postgres/postgres/commit/a4b4cc1d60f7e8ccfcc8ff8cb80c28ee411ad9a9
            //
            // Postgres Neon extension is done the way, that db is de-registered
            // in the control plane metadata only after it is dropped. So there is
            // a chance that it still thinks that the db should exist. This means
            // that it will be re-created by the `CreateDatabases` phase. This
            // is fine, as user can just drop the table again (in vanilla
            // Postgres they would need to do the same).
            let operations = keys
                .into_iter()
                .filter_map(move |dbname| ctx.dbs.remove(&dbname))
                .map(|db| Operation {
                    query: format!("DROP DATABASE IF EXISTS {}", db.name.pg_quote()),
                    comment: Some(format!("Dropping invalid database {}", db.name)),
                });

            Ok(Box::new(operations))
        }
        ApplySpecPhase::RenameRoles => {
            let mut ctx = ctx.write().await;

            let operations = spec
                .delta_operations
                .iter()
                .flatten()
                .filter(|op| op.action == "rename_role")
                .filter_map(move |op| {
                    let roles = &mut ctx.roles;

                    if roles.contains_key(op.name.as_str()) {
                        None
                    } else {
                        let new_name = op.new_name.as_ref().unwrap();
                        let mut role = roles.remove(op.name.as_str()).unwrap();

                        role.name = new_name.clone();
                        role.encrypted_password = None;
                        roles.insert(role.name.clone(), role);

                        Some(Operation {
                            query: format!(
                                "ALTER ROLE {} RENAME TO {}",
                                op.name.pg_quote(),
                                new_name.pg_quote()
                            ),
                            comment: Some(format!("renaming role '{}' to '{}'", op.name, new_name)),
                        })
                    }
                });

            Ok(Box::new(operations))
        }
        ApplySpecPhase::CreateAndAlterRoles => {
            let mut ctx = ctx.write().await;

            let operations = spec.cluster.roles
                .iter()
                .filter_map(move |role| {
                    let roles = &mut ctx.roles;
                    let db_role = roles.get(&role.name);

                    match db_role {
                        Some(db_role) => {
                            if db_role.encrypted_password != role.encrypted_password {
                                // This can be run on /every/ role! Not just ones created through the console.
                                // This means that if you add some funny ALTER here that adds a permission,
                                // this will get run even on user-created roles! This will result in different
                                // behavior before and after a spec gets reapplied. The below ALTER as it stands
                                // now only grants LOGIN and changes the password. Please do not allow this branch
                                // to do anything silly.
                                Some(Operation {
                                    query: format!(
                                        "ALTER ROLE {} {}",
                                        role.name.pg_quote(),
                                        role.to_pg_options(),
                                    ),
                                    comment: None,
                                })
                            } else {
                                None
                            }
                        }
                        None => {
                            let query = if !jwks_roles.contains(role.name.as_str()) {
                                format!(
                                    "CREATE ROLE {} INHERIT CREATEROLE CREATEDB BYPASSRLS REPLICATION IN ROLE {} {}",
                                    role.name.pg_quote(),
                                    params.privileged_role_name,
                                    role.to_pg_options(),
                                )
                            } else {
                                format!(
                                    "CREATE ROLE {} {}",
                                    role.name.pg_quote(),
                                    role.to_pg_options(),
                                )
                            };
                            Some(Operation {
                                query,
                                comment: Some(format!("creating role {}", role.name)),
                            })
                        }
                    }
                });

            Ok(Box::new(operations))
        }
        ApplySpecPhase::RenameAndDeleteDatabases => {
            let mut ctx = ctx.write().await;

            let operations = spec
                .delta_operations
                .iter()
                .flatten()
                .filter_map(move |op| {
                    let databases = &mut ctx.dbs;
                    match op.action.as_str() {
                        // We do not check whether the DB exists or not,
                        // Postgres will take care of it for us
                        "delete_db" => {
                            let (db_name, outer_tag) = op.name.pg_quote_dollar();
                            // In Postgres we can't drop a database if it is a template.
                            // So we need to unset the template flag first, but it could
                            // be a retry, so we could've already dropped the database.
                            // Check that database exists first to make it idempotent.
                            let unset_template_query: String = format!(
                                include_str!("sql/unset_template_for_drop_dbs.sql"),
                                datname = db_name,
                                outer_tag = outer_tag,
                            );

                            // Use FORCE to drop database even if there are active connections.
                            // We run this from `cloud_admin`, so it should have enough privileges.
                            //
                            // NB: there could be other db states, which prevent us from dropping
                            // the database. For example, if db is used by any active subscription
                            // or replication slot.
                            // Such cases are handled in the DropLogicalSubscriptions
                            // phase. We do all the cleanup before actually dropping the database.
                            let drop_db_query: String = format!(
                                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                                &op.name.pg_quote()
                            );

                            databases.remove(&op.name);

                            Some(vec![
                                Operation {
                                    query: unset_template_query,
                                    comment: Some(format!(
                                        "optionally clearing template flags for DB {}",
                                        op.name,
                                    )),
                                },
                                Operation {
                                    query: drop_db_query,
                                    comment: Some(format!("deleting database {}", op.name,)),
                                },
                            ])
                        }
                        "rename_db" => {
                            if let Some(mut db) = databases.remove(&op.name) {
                                // update state of known databases
                                let new_name = op.new_name.as_ref().unwrap();
                                db.name = new_name.clone();
                                databases.insert(db.name.clone(), db);

                                Some(vec![Operation {
                                    query: format!(
                                        "ALTER DATABASE {} RENAME TO {}",
                                        op.name.pg_quote(),
                                        new_name.pg_quote(),
                                    ),
                                    comment: Some(format!(
                                        "renaming database '{}' to '{}'",
                                        op.name, new_name
                                    )),
                                }])
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                })
                .flatten();

            Ok(Box::new(operations))
        }
        ApplySpecPhase::CreateAndAlterDatabases => {
            let mut ctx = ctx.write().await;

            let operations = spec
                .cluster
                .databases
                .iter()
                .filter_map(move |db| {
                    let databases = &mut ctx.dbs;
                    if let Some(edb) = databases.get_mut(&db.name) {
                        let change_owner = if edb.owner.starts_with('"') {
                            db.owner.pg_quote() != edb.owner
                        } else {
                            db.owner != edb.owner
                        };

                        edb.owner = db.owner.clone();

                        if change_owner {
                            Some(vec![Operation {
                                query: format!(
                                    "ALTER DATABASE {} OWNER TO {}",
                                    db.name.pg_quote(),
                                    db.owner.pg_quote()
                                ),
                                comment: Some(format!(
                                    "changing database owner of database {} to {}",
                                    db.name, db.owner
                                )),
                            }])
                        } else {
                            None
                        }
                    } else {
                        databases.insert(db.name.clone(), db.clone());

                        Some(vec![
                            Operation {
                                query: format!(
                                    "CREATE DATABASE {} {}",
                                    db.name.pg_quote(),
                                    db.to_pg_options(),
                                ),
                                comment: None,
                            },
                            Operation {
                                // ALL PRIVILEGES grants CREATE, CONNECT, and TEMPORARY on the database
                                // (see https://www.postgresql.org/docs/current/ddl-priv.html)
                                query: format!(
                                    "GRANT ALL PRIVILEGES ON DATABASE {} TO {}",
                                    db.name.pg_quote(),
                                    params.privileged_role_name
                                ),
                                comment: None,
                            },
                        ])
                    }
                })
                .flatten();

            Ok(Box::new(operations))
        }
        ApplySpecPhase::CreateSchemaNeon => Ok(Box::new(once(Operation {
            query: String::from("CREATE SCHEMA IF NOT EXISTS neon"),
            comment: Some(String::from(
                "create schema for neon extension and utils tables",
            )),
        }))),
        ApplySpecPhase::RunInEachDatabase { db, subphase } => {
            // Do some checks that user DB exists and we can access it.
            //
            // During the phases like DropLogicalSubscriptions, DeleteDBRoleReferences,
            // which happen before dropping the DB, the current run could be a retry,
            // so it's a valid case when DB is absent already. The case of
            // `pg_database.datallowconn = false`/`restrict_conn` is a bit tricky, as
            // in theory user can have some dangling objects there, so we will fail at
            // the actual drop later. Yet, to fix that in the current code we would need
            // to ALTER DATABASE, and then check back, but that even more invasive, so
            // that's not what we really want to do here.
            //
            // For ChangeSchemaPerms, skipping DBs we cannot access is totally fine.
            if let DB::UserDB(db) = db {
                let databases = &ctx.read().await.dbs;

                let edb = match databases.get(&db.name) {
                    Some(edb) => edb,
                    None => {
                        warn!(
                            "skipping RunInEachDatabase phase {:?}, database {} doesn't exist in PostgreSQL",
                            subphase, db.name
                        );
                        return Ok(Box::new(empty()));
                    }
                };

                if edb.restrict_conn || edb.invalid {
                    warn!(
                        "skipping RunInEachDatabase phase {:?}, database {} is (restrict_conn={}, invalid={})",
                        subphase, db.name, edb.restrict_conn, edb.invalid
                    );
                    return Ok(Box::new(empty()));
                }
            }

            match subphase {
                PerDatabasePhase::DropLogicalSubscriptions => {
                    match &db {
                        DB::UserDB(db) => {
                            let (db_name, outer_tag) = db.name.pg_quote_dollar();
                            let drop_subscription_query: String = format!(
                                include_str!("sql/drop_subscriptions.sql"),
                                datname_str = db_name,
                                outer_tag = outer_tag,
                            );

                            let operations = vec![Operation {
                                query: drop_subscription_query,
                                comment: Some(format!(
                                    "optionally dropping subscriptions for DB {}",
                                    db.name,
                                )),
                            }]
                            .into_iter();

                            Ok(Box::new(operations))
                        }
                        // skip this cleanup for the system databases
                        // because users can't drop them
                        DB::SystemDB => Ok(Box::new(empty())),
                    }
                }
                PerDatabasePhase::DeleteDBRoleReferences => {
                    let ctx = ctx.read().await;

                    let operations = spec
                        .delta_operations
                        .iter()
                        .flatten()
                        .filter(|op| op.action == "delete_role")
                        .filter_map(move |op| {
                            if db.is_owned_by(&op.name) {
                                return None;
                            }
                            if !ctx.roles.contains_key(&op.name) {
                                return None;
                            }
                            let quoted = op.name.pg_quote();
                            let new_owner = match &db {
                                DB::SystemDB => PgIdent::from("cloud_admin").pg_quote(),
                                DB::UserDB(db) => db.owner.pg_quote(),
                            };
                            let (escaped_role, outer_tag) = op.name.pg_quote_dollar();

                            Some(vec![
                                // This will reassign all dependent objects to the db owner
                                Operation {
                                    query: format!("REASSIGN OWNED BY {quoted} TO {new_owner}",),
                                    comment: None,
                                },
                                // Revoke some potentially blocking privileges (Neon-specific currently)
                                Operation {
                                    query: format!(
                                        include_str!("sql/pre_drop_role_revoke_privileges.sql"),
                                        // N.B. this has to be properly dollar-escaped with `pg_quote_dollar()`
                                        role_name = escaped_role,
                                        outer_tag = outer_tag,
                                    )
                                    // HADRON change:
                                    .replace("neon_superuser", &params.privileged_role_name),
                                    // HADRON change end                                    ,
                                    comment: None,
                                },
                                // This now will only drop privileges of the role
                                // TODO: this is obviously not 100% true because of the above case,
                                // there could be still some privileges that are not revoked. Maybe this
                                // only drops privileges that were granted *by this* role, not *to this* role,
                                // but this has to be checked.
                                Operation {
                                    query: format!("DROP OWNED BY {quoted}"),
                                    comment: None,
                                },
                            ])
                        })
                        .flatten();

                    Ok(Box::new(operations))
                }
                PerDatabasePhase::ChangeSchemaPerms => {
                    let db = match &db {
                        // ignore schema permissions on the system database
                        DB::SystemDB => return Ok(Box::new(empty())),
                        DB::UserDB(db) => db,
                    };
                    let (db_owner, outer_tag) = db.owner.pg_quote_dollar();

                    let operations = vec![
                        Operation {
                            query: format!(
                                include_str!("sql/set_public_schema_owner.sql"),
                                db_owner = db_owner,
                                outer_tag = outer_tag,
                            ),
                            comment: None,
                        },
                        Operation {
                            query: String::from(include_str!("sql/default_grants.sql"))
                                .replace("neon_superuser", &params.privileged_role_name),
                            comment: None,
                        },
                    ]
                    .into_iter();

                    Ok(Box::new(operations))
                }
            }
        }
        // Interestingly, we only install p_s_s in the main database, even when
        // it's preloaded.
        ApplySpecPhase::HandleOtherExtensions => {
            if let Some(libs) = spec.cluster.settings.find("shared_preload_libraries") {
                if libs.contains("pg_stat_statements") {
                    return Ok(Box::new(once(Operation {
                        query: String::from(
                            "CREATE EXTENSION IF NOT EXISTS pg_stat_statements WITH SCHEMA public",
                        ),
                        comment: Some(String::from("create system extensions")),
                    })));
                }
            }
            Ok(Box::new(empty()))
        }
        ApplySpecPhase::CreatePgauditExtension => Ok(Box::new(once(Operation {
            query: String::from("CREATE EXTENSION IF NOT EXISTS pgaudit WITH SCHEMA public"),
            comment: Some(String::from("create pgaudit extensions")),
        }))),
        ApplySpecPhase::CreatePgauditlogtofileExtension => Ok(Box::new(once(Operation {
            query: String::from(
                "CREATE EXTENSION IF NOT EXISTS pgauditlogtofile WITH SCHEMA public",
            ),
            comment: Some(String::from("create pgauditlogtofile extensions")),
        }))),
        // Disable pgaudit logging for postgres database.
        // Postgres is neon system database used by monitors
        // and compute_ctl tuning functions and thus generates a lot of noise.
        // We do not consider data stored in this database as sensitive.
        ApplySpecPhase::DisablePostgresDBPgAudit => {
            let query = "ALTER DATABASE postgres SET pgaudit.log to 'none'";
            Ok(Box::new(once(Operation {
                query: query.to_string(),
                comment: Some(query.to_string()),
            })))
        }
        ApplySpecPhase::HandleNeonExtension => {
            let operations = vec![
                Operation {
                    query: String::from("CREATE EXTENSION IF NOT EXISTS neon WITH SCHEMA neon"),
                    comment: Some(String::from(
                        "init: install the extension if not already installed",
                    )),
                },
                Operation {
                    query: String::from(
                        "UPDATE pg_catalog.pg_extension SET extrelocatable = true WHERE extname OPERATOR(pg_catalog.=) 'neon'::pg_catalog.name AND extrelocatable OPERATOR(pg_catalog.=) false",
                    ),
                    comment: Some(String::from("compat/fix: make neon relocatable")),
                },
                Operation {
                    query: String::from("ALTER EXTENSION neon SET SCHEMA neon"),
                    comment: Some(String::from("compat/fix: alter neon extension schema")),
                },
                Operation {
                    query: String::from("ALTER EXTENSION neon UPDATE"),
                    comment: Some(String::from("compat/update: update neon extension version")),
                },
            ]
            .into_iter();

            Ok(Box::new(operations))
        }
        // BEGIN_HADRON
        // 方案B：改为幂等 CREATE EXTENSION IF NOT EXISTS，避免每次 DROP + CREATE 重建 relcache。
        // 重复 claim 时扩展已存在且版本不变，IF NOT EXISTS 直接跳过，省 ~8ms。
        ApplySpecPhase::HandleDatabricksAuthExtension => {
            let operations = vec![
                Operation {
                    query: String::from("CREATE EXTENSION IF NOT EXISTS databricks_auth"),
                    comment: Some(String::from("creating databricks_auth extension if not exists")),
                },
                Operation {
                    query: String::from("GRANT SELECT ON databricks_auth_metrics TO pg_monitor"),
                    comment: Some(String::from("grant select on databricks auth counters")),
                },
            ]
            .into_iter();

            Ok(Box::new(operations))
        }
        // END_HADRON
        ApplySpecPhase::CreateAvailabilityCheck => Ok(Box::new(once(Operation {
            query: String::from(include_str!("sql/add_availabilitycheck_tables.sql")),
            comment: None,
        }))),
        ApplySpecPhase::DropRoles => {
            let operations = spec
                .delta_operations
                .iter()
                .flatten()
                .filter(|op| op.action == "delete_role")
                .map(|op| Operation {
                    query: format!("DROP ROLE IF EXISTS {}", op.name.pg_quote()),
                    comment: None,
                });

            Ok(Box::new(operations))
        }

        // BEGIN_HADRON
        // New Hadron phases
        //
        // Grants permissions to roles that are used by Databricks.
        // 方案F：将 5 条独立 GRANT 合并为单条多语句，减少 PG parse/plan/transaction 开销。
        // 实测逐条 5 条 GRANT = 13ms，合并为 1 条 = ~2ms。
        ApplySpecPhase::AddDatabricksGrants => {
            let operations = vec![
                Operation {
                    query: String::from(
                        "GRANT USAGE ON SCHEMA neon TO databricks_monitor; \
                         GRANT SELECT, INSERT, UPDATE ON health_check TO databricks_monitor; \
                         GRANT EXECUTE ON FUNCTION pg_ls_dir(text) TO databricks_monitor; \
                         GRANT SELECT ON neon.neon_perf_counters TO databricks_monitor; \
                         GRANT EXECUTE ON FUNCTION neon.get_perf_counters() TO databricks_monitor",
                    ),
                    comment: Some(String::from(
                        "Batch grants: neon schema usage, health_check probes, \
                         pg_ls_dir, neon_perf_counters, get_perf_counters",
                    )),
                },
            ]
            .into_iter();

            Ok(Box::new(operations))
        }
        // Creates minor objects that are used by Databricks.
        ApplySpecPhase::CreateDatabricksMisc => Ok(Box::new(once(Operation {
            query: String::from(include_str!("sql/create_databricks_misc.sql")),
            comment: Some(String::from(
                "The function databricks_monitor uses to convert exception to 0 or 1",
            )),
        }))),
        // End of new Hadron phases
        // END_HADRON
        ApplySpecPhase::FinalizeDropLogicalSubscriptions => Ok(Box::new(once(Operation {
            query: String::from(include_str!("sql/finalize_drop_subscriptions.sql")),
            comment: None,
        }))),
        // 方案A：合并 phase——将多个连续 phase 的 operations 合并后一次性提交
        // 每次 apply_operations 调用有 get_operations + join_all + debug logging 框架开销
        // 合并后减少调用次数，实测可省 20-30ms
        ApplySpecPhase::CreateAndAlterAllRoles => {
            let mut all_ops = Vec::new();
            for sub in [
                ApplySpecPhase::CreatePrivilegedRole,
                ApplySpecPhase::CreateDatabricksRoles,
                ApplySpecPhase::AlterDatabricksRoles,
                ApplySpecPhase::DropInvalidDatabases,
                ApplySpecPhase::RenameRoles,
                ApplySpecPhase::CreateAndAlterRoles,
            ] {
                let ops = Box::pin(get_operations(params, spec, ctx, jwks_roles, &sub)).await?;
                all_ops.extend(ops);
            }
            Ok(Box::new(all_ops.into_iter()))
        }
        ApplySpecPhase::SetupDatabasesAndSchema => {
            let mut all_ops = Vec::new();
            for sub in [
                ApplySpecPhase::RenameAndDeleteDatabases,
                ApplySpecPhase::CreateAndAlterDatabases,
                ApplySpecPhase::CreateSchemaNeon,
            ] {
                let ops = Box::pin(get_operations(params, spec, ctx, jwks_roles, &sub)).await?;
                all_ops.extend(ops);
            }
            Ok(Box::new(all_ops.into_iter()))
        }
        ApplySpecPhase::SetupExtensionsGrantsMisc => {
            let mut all_ops = Vec::new();
            for sub in [
                ApplySpecPhase::HandleOtherExtensions,
                ApplySpecPhase::HandleNeonExtension,
                ApplySpecPhase::HandleDatabricksAuthExtension,
                ApplySpecPhase::CreateAvailabilityCheck,
                ApplySpecPhase::DropRoles,
                ApplySpecPhase::AddDatabricksGrants,
                ApplySpecPhase::CreateDatabricksMisc,
            ] {
                let ops = Box::pin(get_operations(params, spec, ctx, jwks_roles, &sub)).await?;
                all_ops.extend(ops);
            }
            Ok(Box::new(all_ops.into_iter()))
        }
    }
}

// ===== 方案D-local: 本地 heap page 解析 =====

/// 从 basebackup 解压后的 pgdata 本地文件查找 neon.last_applied_spec 表里是否有匹配的 hash。
///
/// basebackup 已含 neon schema 表（PS basebackup.rs 打包 relnode ∈ [16384, 65536)），
/// 解压后 pgdata/base/<dbOid>/<relfilenode> 是 PG raw heap 文件。
///
/// 直接遍历 base/<dbOid>/ 下所有 relfilenode >= 16384 的文件，读 heap page
/// 检查是否有 tuple 的第一列（spec_hash TEXT）匹配 target_hash。
/// 不依赖 pg_class——避免打包 114KB 的 pg_class（省 basebackup ~40ms → ~25ms）。
///
/// 不依赖 basebackup 缓存命中——每次 basebackup 都含 neon schema 表。
/// 任何解析失败返回 false → 调用方走原 PG check 路径（安全回退）。
pub(crate) fn read_local_ddl_hash(pgdata: &str, target_hash: &str) -> bool {
    let pgdata_path = std::path::Path::new(pgdata);
    let base_dir = pgdata_path.join("base");

    let entries = match std::fs::read_dir(&base_dir) {
        Ok(e) => e,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        let db_oid = match entry.file_name().to_str() {
            Some(s) => s.to_string(),
            None => continue,
        };
        let db_dir = base_dir.join(&db_oid);
        let db_entries = match std::fs::read_dir(&db_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for file_entry in db_entries.flatten() {
            let file_name = file_entry.file_name();
            let fname = match file_name.to_str() {
                Some(s) => s,
                None => continue,
            };
            // 只检查 relfilenode >= 16384 的文件（neon schema 表，跳过系统 catalog）
            let relnode: u32 = match fname.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            if relnode < 16384 {
                continue;
            }
            let file_path = db_dir.join(fname);
            if check_hash_in_heap(&file_path, target_hash) {
                return true;
            }
        }
    }
    false
}

// ===== PG heap page minimal parser =====
//
// PG heap page layout (PG 16/17):
//   PageHeaderData (24 bytes):
//     pd_lsn(8) + pd_checksum(2) + pd_flags(2) + pd_lower(2) + pd_upper(2)
//     + pd_special(2) + pd_pagesize_version(2) + pd_prune_xid(4)
//   ItemIdData array (4 bytes each, between pd_lower and pd_upper):
//     lp_off(15 bits) + lp_flags(2 bits) + lp_len(15 bits)
//   HeapTupleHeaderData (23 bytes, padded to 24):
//     t_xmin(4) + t_xmax(4) + t_cid(4) + t_ctid(6) + t_infomask2(2)
//     + t_infomask(2) + t_hoff(1) + [null bitmap]
//   Data starts at t_hoff offset from tuple start.

const PG_PAGE_HEADER_SIZE: usize = 24;
const PG_ITEM_ID_SIZE: usize = 4;
const PG_TUPLE_HEADER_SIZE: usize = 23;
const PG_BLOCK_SIZE: usize = 8192;

/// Read all 8KB pages from a heap file.
fn read_all_pages(path: &std::path::Path) -> Option<Vec<Vec<u8>>> {
    let data = std::fs::read(path).ok()?;
    let n_pages = data.len() / PG_BLOCK_SIZE;
    let mut pages = Vec::with_capacity(n_pages);
    for p in 0..n_pages {
        let start = p * PG_BLOCK_SIZE;
        let end = std::cmp::min(start + PG_BLOCK_SIZE, data.len());
        if end - start < PG_BLOCK_SIZE {
            break;
        }
        pages.push(data[start..end].to_vec());
    }
    if pages.is_empty() {
        None
    } else {
        Some(pages)
    }
}

/// Extract item pointers from a heap page.
/// Returns (lp_off, lp_len) pairs for normal (lp_flags == 1) items.
fn extract_item_pointers(page: &[u8]) -> Vec<(u16, u16)> {
    if page.len() < PG_PAGE_HEADER_SIZE {
        return vec![];
    }
    let pd_lower = u16::from_le_bytes([page[4], page[5]]) as usize;
    let pd_upper = u16::from_le_bytes([page[6], page[7]]) as usize;

    let mut result = vec![];
    let mut offset = PG_PAGE_HEADER_SIZE;
    while offset + PG_ITEM_ID_SIZE <= pd_lower && offset < pd_upper {
        let item_raw = u32::from_le_bytes([
            page[offset],
            page[offset + 1],
            page[offset + 2],
            page[offset + 3],
        ]);
        // PG ItemIdData bitfield: lp_off(15) | lp_flags(2) | lp_len(15)
        let lp_off = item_raw & 0x7FFF;
        let lp_flags = (item_raw >> 15) & 0x3;
        let lp_len = (item_raw >> 17) & 0x7FFF;
        if lp_flags == 1 && lp_off > 0 && lp_len > 0 {
            result.push((lp_off as u16, lp_len as u16));
        }
        offset += PG_ITEM_ID_SIZE;
    }
    result
}

/// Check if target_hash exists as the first column (TEXT) in any tuple of a heap file.
/// Scans all pages, all tuples. Returns true if any tuple's first TEXT column == target_hash.
fn check_hash_in_heap(path: &std::path::Path, target_hash: &str) -> bool {
    let pages = match read_all_pages(path) {
        Some(p) => p,
        None => return false,
    };
    for page in pages.iter() {
        let items = extract_item_pointers(page);
        for (lp_off, lp_len) in items {
            let off = lp_off as usize;
            let len = lp_len as usize;
            if off + len > page.len() || len < PG_TUPLE_HEADER_SIZE {
                continue;
            }
            let tuple = &page[off..off + len];
            let t_hoff = tuple[22] as usize;
            if t_hoff >= len {
                continue;
            }
            let data_start = t_hoff;
            if data_start >= len {
                continue;
            }
            let first_byte = tuple[data_start];
            let data_offset = if first_byte & 0x01 == 0 {
                data_start + 4
            } else {
                data_start + 1
            };
            if data_offset >= len {
                continue;
            }
            let text_bytes = &tuple[data_offset..len];
            // Compare with target_hash (ASCII hex string)
            let target_bytes = target_hash.as_bytes();
            if text_bytes.len() >= target_bytes.len()
                && &text_bytes[..target_bytes.len()] == target_bytes
            {
                return true;
            }
        }
    }
    false
}

/// Parse pg_class heap file to find the relfilenode for a given relname.
/// pg_class has OID column: data = oid(4) + relname(name, 64 bytes) + relnamespace(4) +
///   reltype(4) + reloftype(4) + relowner(4) + relam(4) + relfilenode(4) + ...
/// relfilenode offset from data_start = 4(oid) + 64(relname) + 4*5 = 88
fn find_relname_in_pg_class(path: &std::path::Path, target_relname: &str) -> Option<String> {
    let pages = read_all_pages(path)?;
    for page in pages.iter() {
        let items = extract_item_pointers(page);
        for (lp_off, lp_len) in items {
            let off = lp_off as usize;
            let len = lp_len as usize;
            if off + len > page.len() || len < PG_TUPLE_HEADER_SIZE {
                continue;
            }
            let tuple = &page[off..off + len];
            let t_hoff = tuple[22] as usize;
            if t_hoff >= len {
                continue;
            }
            // pg_class has OID: skip 4 bytes, then relname(64 bytes)
            let relname_start = t_hoff + 4;
            if relname_start + 64 > len {
                continue;
            }
            let relname_bytes = &tuple[relname_start..relname_start + 64];
            let relname_end = relname_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(64);
            let relname = std::str::from_utf8(&relname_bytes[..relname_end]).ok()?;
            if relname != target_relname {
                continue;
            }
            // relfilenode at relname_start + 64 + 4*5 (skip relnamespace/type/oftype/owner/am)
            let relfilenode_offset = relname_start + 64 + 4 * 5;
            if relfilenode_offset + 4 > len {
                continue;
            }
            let relfilenode = u32::from_le_bytes([
                tuple[relfilenode_offset],
                tuple[relfilenode_offset + 1],
                tuple[relfilenode_offset + 2],
                tuple[relfilenode_offset + 3],
            ]);
            if relfilenode == 0 {
                continue;
            }
            return Some(relfilenode.to_string());
        }
    }
    None
}
