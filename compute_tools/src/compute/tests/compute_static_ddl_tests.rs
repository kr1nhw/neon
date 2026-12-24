//! Unit tests for the static-DDL skip/verify helpers in `compute.rs`.
//!
//! Split into its own file to keep per-file changes small; the module is a
//! child of `compute::tests`, so it can reuse the helpers defined there.

use super::*;

    #[test]
    fn check_and_skip_static_spec_sql_without_static_hash_returns_false() {
        // No static hash means the template path is not in use: report "do not
        // skip" without ever touching Postgres.
        let node = test_node(test_params());
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let spec = ComputeSpec::default();
        assert!(spec.ddl_hash_static.is_none());
        let skipped = node
            .check_and_skip_static_spec_sql(&spec, &node.tokio_conn_conf)
            .expect("a check without a static hash must succeed");
        assert!(!skipped);
    }

    #[test]
    fn check_and_skip_static_spec_sql_returns_false_when_the_static_hash_is_absent() {
        // The static hash lookup misses, so we must fall back to a full apply
        // even before probing the static objects.
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::NoRows);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let skipped = node
            .check_and_skip_static_spec_sql(
                &spec_with_ddl_hash_static("abc"),
                &tokio_conn_conf(server.port()),
            )
            .expect("checking an absent static hash must succeed");
        assert!(!skipped);
    }

    #[test]
    fn check_and_skip_static_spec_sql_returns_true_when_hash_and_objects_match() {
        // First connection answers the hash lookup with a row, the second
        // answers the static-object probe with `true`.
        let server = fake_pg::FakePostgres::start_sequence(vec![
            fake_pg::QueryReply::OneRow,
            fake_pg::QueryReply::BoolRow(true),
        ]);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let skipped = node
            .check_and_skip_static_spec_sql(
                &spec_with_ddl_hash_static("abc"),
                &tokio_conn_conf(server.port()),
            )
            .expect("a matching static hash and objects must succeed");
        assert!(skipped, "a recorded hash plus present objects must skip");
    }

    #[test]
    fn check_and_skip_static_spec_sql_returns_false_when_objects_are_missing() {
        // Hash matches but a core static object is missing: fall back to a full
        // apply instead of only running the dynamic delta.
        let server = fake_pg::FakePostgres::start_sequence(vec![
            fake_pg::QueryReply::OneRow,
            fake_pg::QueryReply::BoolRow(false),
        ]);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let skipped = node
            .check_and_skip_static_spec_sql(
                &spec_with_ddl_hash_static("abc"),
                &tokio_conn_conf(server.port()),
            )
            .expect("a matching hash with missing objects must succeed");
        assert!(
            !skipped,
            "missing static objects must not skip apply_spec_sql"
        );
    }

    #[test]
    fn static_objects_present_reports_true_when_the_probe_matches() {
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::BoolRow(true));
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let present = node
            .static_objects_present(&tokio_conn_conf(server.port()))
            .expect("probing the static objects must succeed");
        assert!(present, "a `t` answer must report the objects present");
    }

    #[test]
    fn static_objects_present_reports_false_when_the_probe_misses() {
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::BoolRow(false));
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let present = node
            .static_objects_present(&tokio_conn_conf(server.port()))
            .expect("probing the static objects must succeed");
        assert!(!present, "an `f` answer must report the objects missing");
    }

    #[test]
    fn static_objects_present_reports_false_when_the_query_fails() {
        // A zero-row answer makes `query_one` fail, which must fall back to
        // `false` rather than propagating the error.
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::NoRows);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let present = node
            .static_objects_present(&tokio_conn_conf(server.port()))
            .expect("a failing probe must fall back instead of erroring out");
        assert!(!present, "a failing query must report the objects missing");
    }

    #[test]
    fn static_objects_present_reports_false_when_postgres_is_unreachable() {
        let node = test_node(test_params());
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let present = node
            .static_objects_present(&tokio_conn_conf(1))
            .expect("an unreachable Postgres must fall back instead of erroring out");
        assert!(
            !present,
            "an unreachable Postgres must report the objects missing"
        );
    }

    #[test]
    fn static_objects_present_reports_false_when_the_connection_drops() {
        // The greeting succeeds (so `connect` returns), but the server then hangs
        // up, which errors the client's connection future; the probe must fall
        // back to `false` and the connection task must log its error.
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::CloseImmediately);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let present = node
            .static_objects_present(&tokio_conn_conf(server.port()))
            .expect("a dropped connection must fall back instead of erroring out");
        assert!(!present, "a dropped connection must report the objects missing");

        // Let the spawned connection task observe the hang-up and run its error
        // branch before the runtime is dropped.
        wait_for_spawned_connection_tasks(&runtime);
    }

    #[test]
    fn record_applied_spec_hash_writes_the_hash() {
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::NoRows);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        node.record_applied_spec_hash(&tokio_conn_conf(server.port()), "abc'123")
            .expect("recording the hash must succeed");
    }

    #[test]
    fn record_applied_spec_hash_fails_when_the_insert_fails() {
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::ErrorOnLaterQueries);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let err = node
            .record_applied_spec_hash(&tokio_conn_conf(server.port()), "abc")
            .expect_err("a failing insert must be reported");

        assert!(
            format!("{err:#}").contains("failed to insert ddl_hash"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn record_applied_spec_hash_fails_when_postgres_is_unreachable() {
        let node = test_node(test_params());
        let runtime = test_runtime();
        let _entered = runtime.enter();

        node.record_applied_spec_hash(&tokio_conn_conf(1), "abc")
            .expect_err("an unreachable Postgres must be reported");
    }

    /// Lets the runtime poll the connection task that the ddl_hash helpers spawn,
    /// so that it observes the dropped connection before the runtime is dropped.
    fn wait_for_spawned_connection_tasks(runtime: &tokio::runtime::Runtime) {
        runtime.block_on(async {
            for _ in 0..10 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }

    #[test]
    fn check_and_skip_apply_spec_sql_survives_a_hung_up_connection() {
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::CloseAfterFirstQuery);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        // The query is answered before the server hangs up, so the check still
        // reports "not recorded" instead of failing.
        let skipped = node
            .check_and_skip_apply_spec_sql(
                &spec_with_ddl_hash("abc"),
                &tokio_conn_conf(server.port()),
            )
            .expect("a check must not fail when the connection is dropped afterwards");

        assert!(!skipped, "an unanswered check must not skip apply_spec_sql");

        wait_for_spawned_connection_tasks(&runtime);
    }

    #[test]
    fn record_applied_spec_hash_reports_a_hung_up_connection() {
        let server = fake_pg::FakePostgres::start(fake_pg::QueryReply::CloseAfterFirstQuery);
        let node = test_node(test_params_with_port(server.port()));
        let runtime = test_runtime();
        let _entered = runtime.enter();

        // The server answers the first statement and then hangs up, so the second
        // one fails instead of recording the hash.
        let err = node
            .record_applied_spec_hash(&tokio_conn_conf(server.port()), "abc")
            .expect_err("recording the hash must fail once the connection is gone");

        assert!(
            format!("{err:#}").contains("failed to insert ddl_hash"),
            "unexpected error: {err:#}"
        );

        wait_for_spawned_connection_tasks(&runtime);
    }

    #[test]
    fn reconfigure_reports_an_error_when_pgdata_is_missing() {
        // A non-existent `pgdata` makes writing `postgresql.conf` fail, so
        // `reconfigure()` returns an error before it would need `pg_ctl` or a
        // running Postgres. The runtime polls the pooler reconcile task that
        // `reconfigure()` spawns before it fails, so the whole unit is exercised.
        let runtime = test_runtime();
        let _entered = runtime.enter();

        let pgdata = format!(
            "/tmp/compute-tools-test-{}/missing-pgdata",
            std::process::id()
        );
        let mut params = test_params();
        params.pgdata = pgdata.clone();
        let node = test_node(params);
        node.state.lock().unwrap().pspec = Some(parsed_spec(ComputeSpec::default()));

        let err = node
            .reconfigure()
            .expect_err("reconfigure must fail when pgdata does not exist");

        assert!(!Path::new(&pgdata).exists());
        assert!(
            format!("{err:#}").contains("No such file or directory"),
            "unexpected error: {err:#}"
        );

        // Give the worker thread time to run the spawned reconcile task before
        // the runtime is dropped (dropping it would cancel the task unpolled).
        runtime.block_on(async {
            for _ in 0..10 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }
