//! Coverage tests for `apply_spec_sql_inner` phase selection and the
//! operation-generation helpers in `spec_apply.rs`.
//!
//! Split into its own file to keep per-file changes small; the module is a
//! child of `spec_apply::tests`, so it can reuse the helpers defined there.

use super::*;

    /// A multi-threaded runtime, entered so that `apply_spec_sql_inner` can use
    /// `Handle::current()` and `block_on`, spawn per-database tasks, and still do
    /// I/O against the loopback stand-in.
    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("failed to build the test runtime")
    }

    fn conn_conf(port: u16) -> Arc<tokio_postgres::Config> {
        let conf: tokio_postgres::Config =
            format!("host=127.0.0.1 port={port} user=cloud_admin dbname=postgres")
                .parse()
                .expect("failed to parse the test connstr");
        Arc::new(conf)
    }

    #[test]
    fn apply_spec_sql_dynamic_only_selects_dynamic_phases() {
        // dynamic_only=true: maintenance phases are
        // [CreatePrivilegedRole, CreateAndAlterDynamicRoles, SetupDatabasesOnly]
        // and the extension phase is [HandleOtherExtensions]; the static schema
        // and audit phases are skipped.
        let server = crate::compute::tests::fake_pg::FakePostgres::start(
            crate::compute::tests::fake_pg::QueryReply::NoRows,
        );
        let node = test_node(false);
        let runtime = test_runtime();
        let _entered = runtime.enter();

        node.apply_spec_sql_dynamic(
            Arc::new(ComputeSpec::default()),
            conn_conf(server.port()),
            1,
        )
        .expect("the dynamic-only apply must succeed against the stand-in");

        let queries = server.captured();
        assert!(
            queries
                .iter()
                .any(|q| q.contains("CREATE ROLE cloud_admin")),
            "CreatePrivilegedRole must still run: {queries:?}"
        );
        assert!(
            !queries
                .iter()
                .any(|q| q.contains("CREATE SCHEMA IF NOT EXISTS neon")),
            "SetupDatabasesOnly must not create the neon schema: {queries:?}"
        );
    }

    #[test]
    fn apply_spec_sql_full_apply_lakebase_mode_uses_merged_phases() {
        // dynamic_only=false + lakebase_mode=true selects the merged composite
        // phases (CreateAndAlterAllRoles + SetupDatabasesAndSchema), so the neon
        // schema is created.
        let server = crate::compute::tests::fake_pg::FakePostgres::start(
            crate::compute::tests::fake_pg::QueryReply::NoRows,
        );
        let node = test_node(true);
        let runtime = test_runtime();
        let _entered = runtime.enter();

        node.apply_spec_sql(
            Arc::new(ComputeSpec::default()),
            conn_conf(server.port()),
            1,
        )
        .expect("the merged-phase apply must succeed against the stand-in");

        let queries = server.captured();
        assert!(
            queries
                .iter()
                .any(|q| q.contains("CREATE SCHEMA IF NOT EXISTS neon")),
            "SetupDatabasesAndSchema must create the neon schema: {queries:?}"
        );
    }

    #[test]
    fn apply_spec_sql_full_apply_vm_mode_hipaa_audit_adds_pgauditlogtofile() {
        let server = crate::compute::tests::fake_pg::FakePostgres::start(
            crate::compute::tests::fake_pg::QueryReply::NoRows,
        );
        let node = test_node(false);
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let mut spec = ComputeSpec::default();
        spec.audit_log_level = ComputeAudit::Hipaa;
        node.apply_spec_sql(Arc::new(spec), conn_conf(server.port()), 1)
            .expect("the full VM-mode apply must succeed against the stand-in");

        let queries = server.captured();
        assert!(
            queries.iter().any(|q| q.contains("pgauditlogtofile")),
            "Hipaa/Extended/Full audit must install pgauditlogtofile: {queries:?}"
        );
    }

    #[test]
    fn apply_spec_sql_full_apply_vm_mode_log_audit_skips_pgauditlogtofile() {
        let server = crate::compute::tests::fake_pg::FakePostgres::start(
            crate::compute::tests::fake_pg::QueryReply::NoRows,
        );
        let node = test_node(false);
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let mut spec = ComputeSpec::default();
        spec.audit_log_level = ComputeAudit::Log;
        node.apply_spec_sql(Arc::new(spec), conn_conf(server.port()), 1)
            .expect("the full VM-mode apply must succeed against the stand-in");

        let queries = server.captured();
        assert!(
            queries.iter().any(|q| q.contains("pgaudit")),
            "Log/Base audit must still install pgaudit: {queries:?}"
        );
        assert!(
            !queries.iter().any(|q| q.contains("pgauditlogtofile")),
            "Log/Base audit must not install pgauditlogtofile: {queries:?}"
        );
    }

    #[test]
    fn apply_spec_sql_full_apply_vm_mode_disabled_audit_adds_no_pgaudit() {
        let server = crate::compute::tests::fake_pg::FakePostgres::start(
            crate::compute::tests::fake_pg::QueryReply::NoRows,
        );
        let node = test_node(false);
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let mut spec = ComputeSpec::default();
        spec.audit_log_level = ComputeAudit::Disabled;
        node.apply_spec_sql(Arc::new(spec), conn_conf(server.port()), 1)
            .expect("the full VM-mode apply must succeed against the stand-in");

        let queries = server.captured();
        assert!(
            !queries.iter().any(|q| q.contains("pgaudit")),
            "Disabled audit must not install pgaudit: {queries:?}"
        );
    }

    #[tokio::test]
    async fn create_and_alter_databases_renames_the_bootstrap_db() {
        // When the split initdb template ships an empty bootstrap database, a
        // newly requested database must rename it (instead of copying
        // template1) and then take the owner and the privileged grant.
        let node = test_node(true);
        let mut spec = ComputeSpec::default();
        spec.cluster.databases = vec![database("appdb", "app")];
        let ctx = ctx_with(
            vec![],
            vec![database(utils::LAKEBASE_BOOTSTRAP_DB, "cloud_admin")],
        );

        let ops = collect_ops(
            &node.params,
            &spec,
            &ctx,
            &HashSet::new(),
            &CreateAndAlterDatabases,
        )
        .await;

        assert_eq!(
            ops.len(),
            3,
            "unexpected operations: {:?}",
            ops.iter().map(|op| &op.query).collect::<Vec<_>>()
        );
        assert_eq!(
            ops[0].query,
            format!(
                "ALTER DATABASE \"{}\" RENAME TO \"appdb\"",
                utils::LAKEBASE_BOOTSTRAP_DB
            )
        );
        assert_eq!(ops[1].query, "ALTER DATABASE \"appdb\" OWNER TO \"app\"");
        assert_eq!(
            ops[2].query,
            "GRANT ALL PRIVILEGES ON DATABASE \"appdb\" TO cloud_admin"
        );
        // The renamed database replaces the bootstrap slot's identity.
        let guard = ctx.read().await;
        assert!(guard.dbs.contains_key("appdb"));
        assert!(!guard.dbs.contains_key(utils::LAKEBASE_BOOTSTRAP_DB));
    }

    #[tokio::test]
    async fn create_and_alter_dynamic_roles_matches_create_and_alter_roles() {
        // CreateAndAlterDynamicRoles must behave exactly like CreateAndAlterRoles:
        // it only touches user roles/passwords, not the static (template) roles.
        let node = test_node(false);
        let mut spec = ComputeSpec::default();
        spec.cluster.roles = vec![role("app", Some("SCRAM-SHA-256$new"))];

        let dynamic_ctx = ctx_with(vec![role("app", Some("SCRAM-SHA-256$old"))], vec![]);
        let dynamic_ops = collect_ops(
            &node.params,
            &spec,
            &dynamic_ctx,
            &HashSet::new(),
            &CreateAndAlterDynamicRoles,
        )
        .await;

        let plain_ctx = ctx_with(vec![role("app", Some("SCRAM-SHA-256$old"))], vec![]);
        let plain_ops = collect_ops(
            &node.params,
            &spec,
            &plain_ctx,
            &HashSet::new(),
            &CreateAndAlterRoles,
        )
        .await;

        let to_queries = |ops: &[Operation]| {
            ops.iter()
                .map(|op| op.query.clone())
                .collect::<Vec<String>>()
        };
        assert_eq!(to_queries(&dynamic_ops), to_queries(&plain_ops));
        assert_eq!(dynamic_ops.len(), 1);
        assert!(dynamic_ops[0].query.starts_with("ALTER ROLE \"app\""));
        assert!(
            dynamic_ops[0]
                .query
                .contains("PASSWORD 'SCRAM-SHA-256$new'")
        );
    }

    #[tokio::test]
    async fn setup_databases_only_omits_create_schema_neon() {
        // SetupDatabasesOnly runs RenameAndDeleteDatabases + CreateAndAlterDatabases
        // but deliberately skips CreateSchemaNeon (that schema is static).
        let node = test_node(true);
        let mut spec = ComputeSpec::default();
        spec.cluster.databases = vec![database("appdb", "app")];
        spec.delta_operations = Some(vec![delete_op("delete_db", "olddb", None)]);
        let ctx = ctx_with(
            vec![],
            vec![database(utils::LAKEBASE_BOOTSTRAP_DB, "cloud_admin")],
        );

        let ops = collect_ops(
            &node.params,
            &spec,
            &ctx,
            &HashSet::new(),
            &SetupDatabasesOnly,
        )
        .await;

        let queries: Vec<&str> = ops.iter().map(|op| op.query.as_str()).collect();
        assert!(
            queries
                .iter()
                .any(|q| q.contains("DROP DATABASE IF EXISTS \"olddb\"")),
            "the delta delete must run: {queries:?}"
        );
        assert!(
            queries
                .iter()
                .any(|q| q.contains("ALTER DATABASE") && q.contains("RENAME TO \"appdb\"")),
            "the bootstrap rename must run: {queries:?}"
        );
        assert!(
            queries
                .iter()
                .any(|q| q.contains("GRANT ALL PRIVILEGES ON DATABASE \"appdb\"")),
            "the privileged grant must run: {queries:?}"
        );
        assert!(
            !queries
                .iter()
                .any(|q| q.contains("CREATE SCHEMA IF NOT EXISTS neon")),
            "SetupDatabasesOnly must not create the neon schema: {queries:?}"
        );
    }
