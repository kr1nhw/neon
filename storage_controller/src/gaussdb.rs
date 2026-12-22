//! GaussDB (集中式 / 分布式) 适配：启动期能力探测 + 配置自检。
//!
//! # 本模块能做什么
//!
//! 只做两件事：
//!
//! 1. 一次性探测服务端形态（`version()`、`pgxc_class` 是否存在、`max_connections`、
//!    `pg_database.datcompatibility`），写日志与指标，并缓存到
//!    [`Persistence::capabilities`]。
//! 2. 用探测结果**校验**配置（`--db-kind` / `--db-max-connections`），不匹配就
//!    以非 0 退出码启动失败，绝不进入迁移与 reconcile。
//!
//! # 本模块不做什么
//!
//! * **不做方言自动探测后再选路**（设计文档 3.6.3.1 G-3）：`--db-kind` 是显式开关，
//!   探测只用于校验。原因是对端 `version()` 与 `pg_catalog` 视图高度相似，自动
//!   探测可能误判，而误判的代价是"以 PG 假设运行在 Gauss 上"的静默降级。
//! * **不发任何 DDL**：分布键完全依赖 GaussDB 的隐式 `HASH(首个主键列)` 约定，
//!   迁移集在原生 PG、GaussDB 集中式、GaussDB 分布式三处共用同一份，不含
//!   `DISTRIBUTE BY`（集中式会直接拒绝该子句，见设计文档 3.7.5）。
//!
//! # 零配置等价性
//!
//! `--db-kind` 未设置时等价于 `postgres`：本模块只多执行一次只读探测，其余行为
//! （池大小、隔离级别、迁移、日志、指标）与改造前逐项一致（G-1）。

use diesel::OptionalExtension;
use diesel::sql_types::{Bool, Integer, Nullable, Text};
// `get_result` / `optional` on an `AsyncPgConnection` come from diesel-async's
// `RunQueryDsl`, not diesel's: the sync trait only covers `PgConnection`.
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use crate::metrics::update_db_backend_metrics;
use crate::persistence::{DatabaseKind, DatabaseResult, MAX_POOL_CONNECTIONS_PERCENT, Persistence};

/// 一次性启动探测的结果，缓存在 [`Persistence`] 中。
#[derive(Debug, Clone)]
pub struct DatabaseCapabilities {
    /// 运维显式配置的方言（`--db-kind`）。
    pub configured: DatabaseKind,
    /// 按 `version()` / `pgxc_class` 推断出的方言。**仅用于校验与指标**，不参与
    /// 选路（G-3）：`configured` 才是唯一决定行为的值。
    pub detected: DatabaseKind,
    /// `version()` 输出，供日志与人工核对。
    pub version_string: String,
    /// `server_version_num`，服务端未暴露时为 `None`。
    pub server_version_num: Option<i32>,
    /// 服务端是否暴露 GaussDB 的分布目录 `pgxc_class`。集中式 GaussDB 也有该目录
    /// （只有一个节点），因此它只说明"这是 GaussDB"，不说明"这是分布式"。
    pub has_distribution_catalog: bool,
    /// 服务端 `max_connections`。分布式 GaussDB 上是**单个 CN** 的上限。
    pub max_connections: Option<i32>,
    /// `pg_database.datcompatibility`。只有主键列都有值，用于 G-7 校验（必须 `PG`）。
    pub db_compatibility: Option<String>,
}

impl DatabaseCapabilities {
    /// 服务端看起来是 GaussDB/openGauss。
    pub fn looks_like_gaussdb(&self) -> bool {
        self.has_distribution_catalog || self.version_string.to_ascii_lowercase().contains("gauss")
    }

    /// 配置与对端不一致时返回原因（G-2 / G-4）。
    pub fn kind_mismatch(&self) -> Option<String> {
        match (self.configured, self.looks_like_gaussdb()) {
            (DatabaseKind::Postgres, true) => Some(format!(
                "未配置 STORCON_DB_KIND/--db-kind，但对端是 GaussDB/openGauss \
                 (version={:?}, pgxc_class={})；请显式设置 STORCON_DB_KIND=gaussdb \
                 （或 --db-kind=gaussdb）后重启。以 postgres 假设运行会导致池大小、\
                 隔离级别与迁移守卫全部错配",
                self.version_string, self.has_distribution_catalog
            )),
            (DatabaseKind::GaussDb, false) => Some(format!(
                "配置了 STORCON_DB_KIND/--db-kind=gaussdb，但对端不是 GaussDB/openGauss \
                 (version={:?}, pgxc_class={})；请去掉该配置或指向 GaussDB 端点",
                self.version_string, self.has_distribution_catalog
            )),
            _ => None,
        }
    }

    /// G-7：GaussDB 形态下库必须是 `PG` 格式，否则 `ON CONFLICT` 直接报
    /// `0A000 ... only in PG-format database`。
    pub fn compatibility_problem(&self) -> Option<String> {
        if self.configured != DatabaseKind::GaussDb {
            return None;
        }
        match self.db_compatibility.as_deref() {
            Some("PG") => None,
            other => Some(format!(
                "数据库兼容模式为 {:?}（GaussDB 建库默认值是 A），不是 'PG'；该模式下 \
                 ON CONFLICT 等语法会报 0A000 \"... only in PG-format database\"。\
                 请用 `CREATE DATABASE <db> WITH DBCOMPATIBILITY = 'PG'` 重建数据库",
                other.unwrap_or("<unknown>")
            )),
        }
    }

    /// 一行摘要，用于启动日志。
    pub fn summary(&self) -> String {
        format!(
            "db backend: configured={} detected={} distributed_catalog={} dbcompatibility={:?} \
             max_connections={:?} version={:?}",
            self.configured.as_str(),
            self.detected.as_str(),
            self.has_distribution_catalog,
            self.db_compatibility,
            self.max_connections,
            self.version_string
        )
    }
}

/// 校验探测结果与配置是否自洽（G-2 / G-4 / G-7），并提示无 SSI 的隔离级别差异。
///
/// 在**迁移与 reconcile 之前**调用，保证配置错误不会触达任何数据。不连接数据库，
/// 因此可以在建池之前用**已探测**的能力调用。
pub fn validate_capabilities(capabilities: &DatabaseCapabilities) -> anyhow::Result<()> {
    // G-2 / G-4：双向错配都失败。
    if let Some(reason) = capabilities.kind_mismatch() {
        return Err(anyhow::anyhow!("database backend kind mismatch: {reason}"));
    }

    // G-7：库格式校验。
    if let Some(reason) = capabilities.compatibility_problem() {
        return Err(anyhow::anyhow!(
            "database compatibility check failed: {reason}"
        ));
    }

    // 隔离级别：GaussDB 把 SERIALIZABLE 降级为 REPEATABLE READ（无 SSI），
    // 因此"靠数据库串行化消除写偏斜"的论证不再成立，正确性必须落在唯一约束 /
    // CAS / 进程内锁上。这里只提示，不改变行为。
    if !capabilities.configured.supports_serializable() {
        tracing::warn!(
            kind = capabilities.configured.as_str(),
            "the backend has no SERIALIZABLE (no SSI): transactions run at REPEATABLE READ, so \
             correctness rests on unique constraints, compare-and-set and the in-process id \
             locks rather than on the database aborting write-skew"
        );
    }

    Ok(())
}

/// 在一条**已建立的**连接上做启动探测（只读：不开事务、不发 DDL）。
///
/// 单独暴露是因为池大小由探测到的 `max_connections` 决定（G-5），而 bb8 的
/// `max_size` 在构造时固定、事后无法收缩，所以必须先用一条一次性连接探测、再建池
/// （见 `main.rs` 的启动顺序）。
pub async fn probe_backend(
    conn: &mut AsyncPgConnection,
    configured: DatabaseKind,
) -> anyhow::Result<DatabaseCapabilities> {
    Ok(DatabaseCapabilities::probe(conn, configured).await?)
}

impl Persistence {
    /// 启动期探测一次，校验配置，发布指标，并缓存结果。
    ///
    /// 便捷入口：**不调整池大小**——池在 [`Persistence::new`] 里已经建好。正常启动路径
    /// 请按 `main.rs` 的顺序：先用 [`Persistence::await_connection`] 拿到的连接调用
    /// [`probe_backend`]，再用 [`DatabaseKind::resolve_pool_size`] 决定池大小、建池，最后
    /// 调 [`Persistence::finish_init`]。否则默认池大小可能超出 G-5 预算（这里只会告警）。
    pub async fn init_backend(&self) -> anyhow::Result<DatabaseCapabilities> {
        let capabilities = self.probe_capabilities().await?;
        self.finish_init(capabilities.clone())?;
        Ok(capabilities)
    }

    /// 用**已探测**的能力做校验、告警、指标发布与缓存，不再连接数据库。
    ///
    /// 与 [`Self::init_backend`] 的差别只是探测来源：这里的池大小已经是调用方裁决过的
    /// 最终值（[`DatabaseKind::resolve_pool_size`]），所以 G-5 只剩兜底告警——设计文档
    /// 3.6.3.1 要求"超配只告警，不退出"。
    pub fn finish_init(&self, capabilities: DatabaseCapabilities) -> anyhow::Result<()> {
        validate_capabilities(&capabilities)?;

        // G-5 兜底：只有绕过 `resolve_pool_size` 的调用方才会看到这条告警。
        // 预算本身只约束 GaussDB（P1：原生 PostgreSQL 保持历史行为，不裁剪池大小）。
        let pool_max_size = self.pool_max_size();
        if let (DatabaseKind::GaussDb, Some(max_connections)) =
            (self.kind(), capabilities.max_connections)
        {
            let budget = (max_connections / MAX_POOL_CONNECTIONS_PERCENT).max(1);
            if i64::from(pool_max_size) > i64::from(budget) {
                tracing::warn!(
                    "the connection pool ({pool_max_size}) is larger than {}% of the server's \
                     max_connections ({max_connections}); the budget for this client is {budget}, \
                     the rest is needed by other clients and operators. Lower \
                     --db-max-connections to at most {budget}",
                    MAX_POOL_CONNECTIONS_PERCENT,
                );
            }
        }
        if pool_max_size <= 1 {
            tracing::warn!(
                "--db-max-connections={pool_max_size}: the storage controller will serialise all \
                 database access on a single connection, which degrades P99 latency"
            );
        }

        tracing::info!("db backend: {}", capabilities.summary());
        tracing::info!(
            kind = capabilities.configured.as_str(),
            pool_max_size,
            "database backend validated"
        );

        // 只用于仪表盘区分 PG / Gauss，不参与行为选路。
        update_db_backend_metrics(
            capabilities.configured,
            capabilities.detected,
            capabilities.has_distribution_catalog,
        );

        // 首次探测结果生效，后续调用（如测试）为 no-op。
        self.set_capabilities(capabilities);

        Ok(())
    }

    /// 实际探测语句。刻意用 `with_raw_conn`（不开事务）：此时迁移还没跑，任何悬空
    /// 事务都会阻塞后续 DDL。
    pub(crate) async fn probe_capabilities(&self) -> DatabaseResult<DatabaseCapabilities> {
        let configured = self.kind();
        self.with_raw_conn(|conn| {
            Box::pin(async move { DatabaseCapabilities::probe(conn, configured).await })
        })
        .await
    }
}

impl DatabaseCapabilities {
    /// 在一条已建立的连接上逐项做只读查询（不开事务）。调用方负责保证连接上没有
    /// 悬空事务。
    async fn probe(
        conn: &mut AsyncPgConnection,
        configured: DatabaseKind,
    ) -> DatabaseResult<DatabaseCapabilities> {
        #[derive(diesel::QueryableByName)]
        struct VersionRow {
            #[diesel(sql_type = Text)]
            version: String,
            #[diesel(sql_type = Bool)]
            has_pgxc_class: bool,
        }

        let row: VersionRow = diesel::sql_query(
            "SELECT version() AS version,
                    EXISTS (
                        SELECT 1
                        FROM pg_catalog.pg_class c
                        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = 'pg_catalog' AND c.relname = 'pgxc_class'
                    ) AS has_pgxc_class",
        )
        .get_result(conn)
        .await?;

        let has_distribution_catalog = row.has_pgxc_class;
        let looks_like_gaussdb =
            has_distribution_catalog || row.version.to_ascii_lowercase().contains("gauss");
        let detected = if looks_like_gaussdb {
            DatabaseKind::GaussDb
        } else {
            DatabaseKind::Postgres
        };

        // `server_version_num` 是 PostgreSQL 的 GUC，openGauss 派生自 9.2 也通常存在，
        // 但绝不让一个缺失的 setting 阻断启动（设计文档 3.4：探测失败降级 + WARN）。
        #[derive(diesel::QueryableByName)]
        struct VersionNumRow {
            #[diesel(sql_type = Integer)]
            version_num: i32,
        }
        let version_num_probe: Result<Option<VersionNumRow>, _> =
            diesel::sql_query("SELECT current_setting('server_version_num')::int AS version_num")
                .get_result(conn)
                .await
                .optional();
        let server_version_num: Option<i32> = match version_num_probe {
            Ok(row) => row.map(|r| r.version_num),
            Err(e) => {
                tracing::warn!("could not probe server_version_num, continuing without it: {e}");
                None
            }
        };

        // 分布式形态下这是**单个 CN** 的上限，仅用于 G-5 的配比校验。读不到就当作
        // "未知"（不施加连接预算），同样不阻塞启动。
        #[derive(diesel::QueryableByName)]
        struct MaxConnectionsRow {
            #[diesel(sql_type = Integer)]
            max_connections: i32,
        }
        let max_connections_probe: Result<Option<MaxConnectionsRow>, _> = diesel::sql_query(
            "SELECT setting::int AS max_connections
             FROM pg_catalog.pg_settings
             WHERE name = 'max_connections'",
        )
        .get_result(conn)
        .await
        .optional();
        let max_connections: Option<i32> = match max_connections_probe {
            Ok(row) => row.map(|r| r.max_connections),
            Err(e) => {
                tracing::warn!(
                    "could not probe max_connections, continuing without a connection budget: {e}"
                );
                None
            }
        };

        // `pg_database.datcompatibility` 是 GaussDB 专有列，原生 PG 上不存在该列，
        // 因此只在 GaussDB 形态下查询（错误折叠为 `None`，由 G-7 报"未知"）。
        #[derive(diesel::QueryableByName)]
        struct CompatibilityRow {
            #[diesel(sql_type = Nullable<Text>)]
            db_compatibility: Option<String>,
        }
        let db_compatibility: Option<String> = if configured == DatabaseKind::GaussDb {
            // `datcompatibility` 是 `char(1)`，Diesel 解不出 `char`，故显式转 text。
            let compatibility_probe: Result<Option<CompatibilityRow>, _> = diesel::sql_query(
                "SELECT datcompatibility::text AS db_compatibility
                 FROM pg_catalog.pg_database
                 WHERE datname = current_database()",
            )
            .get_result(conn)
            .await
            .optional();
            match compatibility_probe {
                Ok(row) => row.and_then(|r| r.db_compatibility),
                Err(e) => {
                    tracing::warn!("could not probe DBCOMPATIBILITY, continuing without it: {e}");
                    None
                }
            }
        } else {
            None
        };

        Ok(DatabaseCapabilities {
            configured,
            detected,
            version_string: row.version,
            server_version_num,
            has_distribution_catalog,
            max_connections,
            db_compatibility,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(
        configured: DatabaseKind,
        version: &str,
        has_pgxc: bool,
        compat: Option<&str>,
    ) -> DatabaseCapabilities {
        DatabaseCapabilities {
            configured,
            detected: DatabaseKind::Postgres,
            version_string: version.to_string(),
            server_version_num: Some(170005),
            has_distribution_catalog: has_pgxc,
            max_connections: Some(100),
            db_compatibility: compat.map(|s| s.to_string()),
        }
    }

    #[test]
    fn postgres_on_gauss_is_rejected() {
        // G-2：零配置却连到 GaussDB ⇒ 启动失败。
        let mismatch = caps(DatabaseKind::Postgres, "openGauss 5.0.0", true, None)
            .kind_mismatch()
            .expect("mismatch");
        assert!(mismatch.contains("STORCON_DB_KIND=gaussdb"));

        // 没有 pgxc_class，但 version() 里带 gauss，也应识别出来。
        assert!(
            caps(DatabaseKind::Postgres, "GaussDB 5.0.7", false, None)
                .kind_mismatch()
                .is_some()
        );
    }

    #[test]
    fn gauss_on_postgres_is_rejected() {
        // G-4：配置 gaussdb 却连到原生 PG ⇒ 启动失败。
        assert!(
            caps(DatabaseKind::GaussDb, "PostgreSQL 17.5", false, None)
                .kind_mismatch()
                .is_some()
        );
    }

    #[test]
    fn matching_kinds_have_no_mismatch() {
        assert!(
            caps(DatabaseKind::Postgres, "PostgreSQL 17.5", false, None)
                .kind_mismatch()
                .is_none()
        );
        assert!(
            caps(DatabaseKind::GaussDb, "openGauss 5.0.0", true, Some("PG"))
                .kind_mismatch()
                .is_none()
        );
    }

    #[test]
    fn gauss_requires_pg_compatibility() {
        // G-7：默认的 A 格式库必须被拦住。
        assert!(
            caps(DatabaseKind::GaussDb, "openGauss 5.0.0", true, Some("PG"))
                .compatibility_problem()
                .is_none()
        );
        let problem = caps(DatabaseKind::GaussDb, "openGauss 5.0.0", true, Some("A"))
            .compatibility_problem()
            .expect("problem");
        assert!(problem.contains("DBCOMPATIBILITY = 'PG'"));
        assert!(
            caps(DatabaseKind::GaussDb, "openGauss 5.0.0", true, None)
                .compatibility_problem()
                .is_some()
        );

        // 原生 PG 没有该列，不校验。
        assert!(
            caps(DatabaseKind::Postgres, "PostgreSQL 17.5", false, None)
                .compatibility_problem()
                .is_none()
        );
    }

    #[test]
    fn pool_size_respects_server_budget() {
        // P1：预算只约束 GaussDB。原生 PG 未显式配置时保持历史默认 99，即使服务端上限是
        // 100（G-1/P1，D1）——不会为了"好看"把存量 PG 部署悄悄降到 10 个连接。
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(None, Some(100))
                .expect("PostgreSQL keeps the historical default"),
            99
        );

        // 默认值在预算内 ⇒ 原样使用。
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(None, Some(300))
                .expect("fits"),
            25
        );

        // 探测不到上限 ⇒ 不做限制。
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(None, None)
                .expect("unknown server limit"),
            99
        );

        // 显式配置在预算边界上 ⇒ 原样使用。
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(Some(30), Some(300))
                .expect("fits"),
            30
        );

        // 极小的 max_connections 也不能把池夹成 0（bb8 会 panic）；GaussDB 的默认值会被
        // 夹到预算下限 1，PG 则原样返回并只在日志里提示。
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(None, Some(5))
                .expect("clamped"),
            1
        );
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(None, Some(5))
                .expect("unchanged"),
            99
        );
    }

    #[test]
    fn explicit_pool_size_over_budget_is_fatal() {
        // 显式超配是运维笔误，必须报错；错误信息要给出可操作的上限，且不能再说
        // "不设置就用默认值"——默认值可能同样超预算。
        let err = DatabaseKind::GaussDb
            .resolve_pool_size(Some(31), Some(300))
            .expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("--db-max-connections=31"), "{msg}");
        assert!(msg.contains("max_connections=300"), "{msg}");
        assert!(msg.contains("use at most 30"), "{msg}");
    }

    /// A record that is self-consistent for `configured`, as the probe would produce it.
    fn consistent_caps(configured: DatabaseKind) -> DatabaseCapabilities {
        match configured {
            DatabaseKind::Postgres => caps(DatabaseKind::Postgres, "PostgreSQL 17.5", false, None),
            DatabaseKind::GaussDb => gauss_caps(Some("PG")),
        }
    }

    /// A GaussDB-shaped record (both configured and detected are GaussDB).
    fn gauss_caps(compat: Option<&str>) -> DatabaseCapabilities {
        DatabaseCapabilities {
            detected: DatabaseKind::GaussDb,
            ..caps(DatabaseKind::GaussDb, "openGauss 5.0.0", true, compat)
        }
    }

    #[test]
    fn looks_like_gaussdb_needs_catalog_or_banner() {
        // 分布目录存在即可判定。
        assert!(caps(DatabaseKind::Postgres, "PostgreSQL 17.5", true, None).looks_like_gaussdb());
        // 没有目录时退回 version() 文本匹配（大小写不敏感）。
        assert!(caps(DatabaseKind::Postgres, "openGauss 5.0.0", false, None).looks_like_gaussdb());
        assert!(caps(DatabaseKind::Postgres, "GaussDB 5.0.7", false, None).looks_like_gaussdb());
        // 原生 PG：两者都没有。
        assert!(!caps(DatabaseKind::Postgres, "PostgreSQL 17.5", false, None).looks_like_gaussdb());
    }

    #[test]
    fn summary_reports_every_field() {
        let summary = caps(DatabaseKind::GaussDb, "openGauss 5.0.0", true, Some("PG")).summary();

        assert!(summary.starts_with("db backend: "), "{summary}");
        assert!(summary.contains("configured=gaussdb"), "{summary}");
        assert!(summary.contains("detected=postgres"), "{summary}");
        assert!(summary.contains("distributed_catalog=true"), "{summary}");
        assert!(
            summary.contains(r#"dbcompatibility=Some("PG")"#),
            "{summary}"
        );
        assert!(summary.contains("max_connections=Some(100)"), "{summary}");
        assert!(summary.contains("openGauss 5.0.0"), "{summary}");

        // 未探测到的字段保持可读的 None，而不是伪装成默认值。
        let unknown = DatabaseCapabilities {
            max_connections: None,
            db_compatibility: None,
            ..caps(DatabaseKind::Postgres, "PostgreSQL 17.5", false, None)
        }
        .summary();
        assert!(unknown.contains("dbcompatibility=None"), "{unknown}");
        assert!(unknown.contains("max_connections=None"), "{unknown}");
        assert!(unknown.contains("distributed_catalog=false"), "{unknown}");
    }

    #[test]
    fn validate_capabilities_accepts_consistent_backends() {
        // P1：原生 PostgreSQL 零配置自洽。
        validate_capabilities(&consistent_caps(DatabaseKind::Postgres))
            .expect("postgres is consistent");

        // GaussDB 必须有 PG 格式库；它没有 SERIALIZABLE，但这只告警不失败。
        validate_capabilities(&consistent_caps(DatabaseKind::GaussDb))
            .expect("gaussdb with a PG-format database is consistent");
    }

    #[test]
    fn validate_capabilities_rejects_kind_mismatch() {
        // G-2：以 postgres 假设连到 GaussDB。
        let err = validate_capabilities(&caps(
            DatabaseKind::Postgres,
            "openGauss 5.0.0",
            false,
            None,
        ))
        .expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("database backend kind mismatch"), "{msg}");
        assert!(msg.contains("STORCON_DB_KIND=gaussdb"), "{msg}");

        // G-4：配置 gaussdb 却连到原生 PG。
        let err =
            validate_capabilities(&caps(DatabaseKind::GaussDb, "PostgreSQL 17.5", false, None))
                .expect_err("must fail");
        assert!(
            err.to_string().contains("database backend kind mismatch"),
            "{err}"
        );
    }

    #[test]
    fn validate_capabilities_rejects_non_pg_compatibility() {
        // G-7：GaussDB 默认建库是 A 格式，必须在迁移前拦住。
        let err = validate_capabilities(&gauss_caps(Some("A"))).expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("database compatibility check failed"), "{msg}");
        assert!(msg.contains("DBCOMPATIBILITY = 'PG'"), "{msg}");

        // 探测不到的兼容模式按未知处理，同样失败。
        let err = validate_capabilities(&gauss_caps(None)).expect_err("must fail");
        assert!(
            err.to_string().contains("compatibility check failed"),
            "{err}"
        );
    }

    /// A `Persistence` with no connection: `finish_init` never touches the database.
    async fn unconnected_persistence() -> Persistence {
        Persistence::new_unconnected("postgres://invalid:invalid@127.0.0.1:1/db".to_string()).await
    }

    #[tokio::test]
    async fn finish_init_validates_and_caches_the_first_probe() {
        let persistence = unconnected_persistence().await;
        assert!(persistence.capabilities().is_none());

        // A single-connection pool also covers the "tiny pool" warning path.
        assert_eq!(persistence.pool_max_size(), 1);

        persistence
            .finish_init(consistent_caps(DatabaseKind::Postgres))
            .expect("a consistent probe is accepted");

        let cached = persistence.capabilities().expect("capabilities are cached");
        assert_eq!(cached.configured, DatabaseKind::Postgres);
        assert_eq!(cached.detected, DatabaseKind::Postgres);
        assert_eq!(cached.server_version_num, Some(170005));

        // First probe wins: a later, differently-shaped probe is validated but does
        // not overwrite what the process started with.
        persistence
            .finish_init(gauss_caps(Some("PG")))
            .expect("a consistent probe is accepted");
        assert_eq!(
            persistence.capabilities().expect("cached").configured,
            DatabaseKind::Postgres
        );
    }

    #[tokio::test]
    async fn finish_init_leaves_capabilities_unset_on_validation_error() {
        let persistence = unconnected_persistence().await;

        let err = persistence
            .finish_init(caps(DatabaseKind::Postgres, "openGauss 5.0.0", false, None))
            .expect_err("a kind mismatch is fatal");
        assert!(
            err.to_string().contains("database backend kind mismatch"),
            "{err}"
        );
        assert!(
            persistence.capabilities().is_none(),
            "a rejected probe must not be published"
        );

        let err = persistence
            .finish_init(gauss_caps(Some("A")))
            .expect_err("a non-PG database format is fatal");
        assert!(
            err.to_string()
                .contains("database compatibility check failed"),
            "{err}"
        );
        assert!(persistence.capabilities().is_none());
    }
}
