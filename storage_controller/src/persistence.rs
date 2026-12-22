pub(crate) mod split_state;
use std::collections::HashMap;
use std::io::Write;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use diesel::deserialize::{FromSql, FromSqlRow};
use diesel::expression::AsExpression;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::serialize::{IsNull, ToSql};
use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::pooled_connection::{AsyncDieselConnectionManager, ManagerConfig};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use diesel_migrations::{embed_migrations, EmbeddedMigrations};
use futures::future::BoxFuture;
use futures::FutureExt;
use itertools::Itertools;
use pageserver_api::controller_api::{
    AvailabilityZone, MetadataHealthRecord, NodeLifecycle, NodeSchedulingPolicy, PlacementPolicy,
    SafekeeperDescribeResponse, ShardSchedulingPolicy, SkSchedulingPolicy,
};
use pageserver_api::models::{ShardImportStatus, TenantConfig};
use pageserver_api::shard::{
    ShardConfigError, ShardCount, ShardIdentity, ShardNumber, ShardStripeSize, TenantShardId,
};
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring;
use safekeeper_api::membership::SafekeeperGeneration;
use scoped_futures::ScopedBoxFuture;
use serde::{Deserialize, Serialize};
use utils::generation::Generation;
use utils::id::{NodeId, TenantId, TimelineId};
use utils::lsn::Lsn;
use uuid::Uuid;

use self::split_state::SplitState;
use crate::metrics::{
    DatabaseQueryErrorLabelGroup, DatabaseQueryLatencyLabelGroup, METRICS_REGISTRY,
};
use crate::node::Node;
use crate::portable_sql::NeonTenantId;
use crate::timeline_import::{
    TimelineImport, TimelineImportUpdateError, TimelineImportUpdateFollowUp,
};
const MIGRATIONS: EmbeddedMigrations = embed_migrations!("./migrations");

/// Migration versions that are applied on GaussDB only, in
/// `__diesel_schema_migrations.version` form (the directory name without the `-`
/// separators, see `migrations_internals::version_from_string`).
///
/// * `2026-11-25-000001_lsn_to_bigint` — `pg_lsn` does not exist on GaussDB (42704).
/// * `2026-11-25-000002_drop_metadata_health_fk` — GaussDB has no foreign keys (0A000).
/// * `2026-11-25-000003_lakebase_keys_active_unique` — GaussDB cannot express the
///   "unique among active rows" invariant without a partial index.
/// * `2026-12-10-000001_tenant_key_uuid` — `BYTEA` cannot be a distribution key (42809).
///
/// They are **skipped on PostgreSQL**, deliberately and in full: every one of them is
/// an `ALTER TABLE` / `DROP CONSTRAINT` / `CREATE UNIQUE INDEX` that would take an
/// `ACCESS EXCLUSIVE` lock, rewrite the table and rebuild its indexes while the
/// storage controller is starting up.  The code does not depend on them, so nothing
/// else has to change:
///
/// * reading and writing `timelines.start_lsn` and the two `neon_tenant_id` columns goes
///   through the OID-less types in [`crate::portable_sql`], whose wire format is shared
///   by both candidate physical types;
/// * the "only one active key per tenant" invariant is enforced by PostgreSQL's real
///   `SERIALIZABLE` isolation (SSI, `40001`) instead of by the partial unique index;
/// * the `metadata_health` foreign key and the original column types stay in place.
///
/// A filtered migration leaves no row in `__diesel_schema_migrations`, so a PostgreSQL
/// deployment ends up at 28 versions where GaussDB reaches 32.  Existing GaussDB
/// deployments already ran all four, so filtering changes nothing for them.
const GAUSSDB_ONLY_VERSIONS: &[&str] = &[
    "20261125000001", // 2026-11-25-000001_lsn_to_bigint
    "20261125000002", // 2026-11-25-000002_drop_metadata_health_fk
    "20261125000003", // 2026-11-25-000003_lakebase_keys_active_unique
    "20261210000001", // 2026-12-10-000001_tenant_key_uuid
];

/// The embedded migrations, minus [`DatabaseKind::skipped_migrations`].
///
/// This is a [`diesel::migration::MigrationSource`] wrapper so that `migration_run` can
/// keep using the plain `run_pending_migrations(...)` call with a source chosen by
/// backend.  It only filters the *pending* set: rows already present in
/// `__diesel_schema_migrations` are left alone, so a database that ran a migration with
/// an older binary is not touched.
#[derive(Clone, Copy)]
struct MigrationsForBackend {
    skipped: &'static [&'static str],
}

impl<DB: diesel::backend::Backend> diesel::migration::MigrationSource<DB> for MigrationsForBackend {
    fn migrations(
        &self,
    ) -> diesel::migration::Result<Vec<Box<dyn diesel::migration::Migration<DB>>>> {
        let all = <EmbeddedMigrations as diesel::migration::MigrationSource<DB>>::migrations(
            &MIGRATIONS,
        )?;
        Ok(all
            .into_iter()
            .filter(|m| {
                let version = m.name().version().to_string();
                !self.skipped.contains(&version.as_str())
            })
            .collect())
    }
}

#[cfg(test)]
mod migration_set_tests {
    use super::*;
    use diesel::migration::MigrationSource;
    use diesel::pg::Pg;

    fn versions(kind: DatabaseKind) -> Vec<String> {
        let source = MigrationsForBackend {
            skipped: kind.skipped_migrations(),
        };
        let migrations = <MigrationsForBackend as MigrationSource<Pg>>::migrations(&source)
            .expect("embedded migrations must be readable");
        migrations
            .iter()
            .map(|m| m.name().version().to_string())
            .collect()
    }

    /// 31 business migrations plus `diesel_initial_setup`; PostgreSQL deliberately runs
    /// four fewer, so the classic upgrade never touches the table layout.
    #[test]
    fn postgres_runs_four_migrations_fewer_than_gaussdb() {
        let postgres = versions(DatabaseKind::Postgres);
        let gaussdb = versions(DatabaseKind::GaussDb);

        assert_eq!(gaussdb.len(), 32, "embedded migrations: {gaussdb:?}");
        assert_eq!(postgres.len(), 28, "postgres migrations: {postgres:?}");
        assert_eq!(
            gaussdb.len() - postgres.len(),
            GAUSSDB_ONLY_VERSIONS.len(),
            "the difference must be exactly the GaussDB-only migrations"
        );
    }

    #[test]
    fn gaussdb_only_versions_are_exactly_the_filtered_ones() {
        let postgres = versions(DatabaseKind::Postgres);
        let gaussdb = versions(DatabaseKind::GaussDb);

        for version in GAUSSDB_ONLY_VERSIONS {
            assert!(
                gaussdb.contains(&version.to_string()),
                "{version} is listed as GaussDB-only but is not an embedded migration"
            );
            assert!(
                !postgres.contains(&version.to_string()),
                "{version} must not run on PostgreSQL"
            );
        }

        // Everything else is shared, in the same order (diesel sorts by version).
        let kept: Vec<_> = gaussdb
            .iter()
            .filter(|v| !GAUSSDB_ONLY_VERSIONS.contains(&v.as_str()))
            .collect();
        let postgres_refs: Vec<_> = postgres.iter().collect();
        assert_eq!(kept, postgres_refs);
    }

    #[test]
    fn unconfigured_backend_defaults_to_postgres() {
        assert_eq!(
            DatabaseKind::Postgres.skipped_migrations(),
            GAUSSDB_ONLY_VERSIONS
        );
        assert!(DatabaseKind::GaussDb.skipped_migrations().is_empty());
    }
}

/// ## What do we store?
///
/// The storage controller service does not store most of its state durably.
///
/// The essential things to store durably are:
/// - generation numbers, as these must always advance monotonically to ensure data safety.
/// - Tenant's PlacementPolicy and TenantConfig, as the source of truth for these is something external.
/// - Node's scheduling policies, as the source of truth for these is something external.
///
/// Other things we store durably as an implementation detail:
/// - Node's host/port: this could be avoided it we made nodes emit a self-registering heartbeat,
///   but it is operationally simpler to make this service the authority for which nodes
///   it talks to.
///
/// ## Performance/efficiency
///
/// The storage controller service does not go via the database for most things: there are
/// a couple of places where we must, and where efficiency matters:
/// - Incrementing generation numbers: the Reconciler has to wait for this to complete
///   before it can attach a tenant, so this acts as a bound on how fast things like
///   failover can happen.
/// - Pageserver re-attach: we will increment many shards' generations when this happens,
///   so it is important to avoid e.g. issuing O(N) queries.
///
/// Database calls relating to nodes have low performance requirements, as they are very rarely
/// updated, and reads of nodes are always from memory, not the database.  We only require that
/// we can UPDATE a node's scheduling mode reasonably quickly to mark a bad node offline.
/// Which database backend the storage controller is connected to.
///
/// Both variants speak the PostgreSQL wire protocol and run the same SQL: the schema is
/// deliberately platform-agnostic, so nothing here selects a dialect at statement level.
/// The distinction exists only for backend-specific configuration, for the few capability
/// differences that cannot be expressed in portable SQL — the connection-pool budget, and
/// whether `SERIALIZABLE` actually gives SSI (it does not on GaussDB) — and for the four
/// migrations that only GaussDB needs (see [`GAUSSDB_ONLY_VERSIONS`]).
///
/// The physical-type differences (`pg_lsn` vs `BIGINT`, `bytea`/`uuid` vs `UUID`) are
/// bridged in Rust by the OID-less portable SQL types rather than by a per-kind branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseKind {
    Postgres,
    GaussDb,
}

/// The pool must not exceed this percentage of the server's `max_connections`
/// (design doc 3.6.3.1 G-5).
///
/// GaussDB clusters are usually shared with lakebase-admin, DAS and an operator
/// terminal, so leaving most of the connection budget to other clients is safer
/// than letting the storage controller claim it.
pub(crate) const MAX_POOL_CONNECTIONS_PERCENT: i32 = 10;

impl DatabaseKind {
    /// Migration versions that must **not** run on this backend (see
    /// [`GAUSSDB_ONLY_VERSIONS`]).
    ///
    /// These migrations change physical column types and constraints that PostgreSQL
    /// must keep exactly as they are: on an existing deployment they would take
    /// `ACCESS EXCLUSIVE` locks, rewrite tables and rebuild indexes during start-up,
    /// and on a fresh PostgreSQL they would change the schema that upstream tools and
    /// the previous release already know.
    fn skipped_migrations(&self) -> &'static [&'static str] {
        match self {
            DatabaseKind::Postgres => GAUSSDB_ONLY_VERSIONS,
            DatabaseKind::GaussDb => &[],
        }
    }

    /// Default connection pool size.
    ///
    /// PostgreSQL defaults to the historical value.  GaussDB gets a much smaller
    /// default because `max_connections` on GaussDB is a *per-CN* limit and the
    /// deployment usually runs several storage-controller replicas plus other
    /// clients against the same cluster; see the `--db-max-connections` validation
    /// in `main.rs`.
    pub fn default_max_connections(self) -> u32 {
        match self {
            DatabaseKind::Postgres => Persistence::MAX_CONNECTIONS,
            DatabaseKind::GaussDb => Persistence::GAUSS_MAX_CONNECTIONS,
        }
    }

    /// Decide the pool size to actually use, given the server's `max_connections`
    /// (G-5).  This is the *only* place that rules on the connection budget.
    ///
    /// The 10% budget applies to **GaussDB only** (P1: a native PostgreSQL deployment
    /// must behave exactly as it did before this feature existed):
    ///
    /// * `--db-kind=postgres`: the requested/default size is returned unchanged. Only an
    ///   explicitly typed `--db-max-connections` is validated, and against the whole
    ///   server budget -- that flag is new, so no existing deployment can hit the check.
    /// * `--db-kind=gaussdb`, `--db-max-connections` set explicitly and above the 10%
    ///   budget: `Err`. An operator-typed number that oversubscribes the server is a
    ///   configuration error and must be seen, not silently rewritten.
    /// * `--db-kind=gaussdb`, not set, and the kind's default is above the budget: clamp
    ///   to the budget and warn. The default is not an operator statement of intent, so
    ///   letting it abort start-up would break "no configuration means the previous
    ///   behaviour" (G-1/P1).
    /// * Server maximum unknown: no limit, use the requested/default size.
    ///
    /// Must be called *before* the pool is built: bb8 fixes `max_size` at
    /// construction time and a pool can never be shrunk afterwards.
    pub fn resolve_pool_size(
        self,
        requested: Option<u32>,
        server_max_connections: Option<i32>,
    ) -> anyhow::Result<u32> {
        // `main.rs` rejects a typed 0 before this point (bb8 panics on a zero-sized pool); treating
        // it as "unset" here keeps the resolver from ever handing 0 to the pool, and keeps the
        // error branch from blaming the default for a value the operator did not really give.
        let explicit = requested.filter(|size| *size > 0);
        let wanted = explicit.unwrap_or_else(|| self.default_max_connections());

        let Some(server_max) = server_max_connections else {
            return Ok(wanted);
        };
        // `max(1)`: a tiny `max_connections` (e.g. 5) must not clamp the pool to 0.
        let ceiling = server_max.max(1) as u32;

        // P1: PostgreSQL is out of scope for the budget. The historical 99-connection
        // default has always been used as given, and the 10% rule exists only because a
        // GaussDB cluster is shared (per-CN `max_connections`, plus lakebase-admin, DAS
        // and operator terminals). Clamping here would silently degrade every existing
        // PostgreSQL deployment to 10 connections for no reason.
        if self == DatabaseKind::Postgres {
            if wanted > ceiling {
                if explicit.is_some() {
                    anyhow::bail!(
                        "--db-max-connections={wanted} exceeds the server's \
                         max_connections={server_max} on --db-kind=postgres; use at most \
                         {ceiling} (or leave --db-max-connections unset to use the default \
                         {})",
                        self.default_max_connections(),
                    );
                }
                tracing::warn!(
                    "the default connection pool size for --db-kind=postgres ({wanted}) is above \
                     the server's max_connections ({server_max}); it is used as given (unchanged \
                     PostgreSQL behaviour), but connections beyond {server_max} will be rejected by \
                     the server. Pass --db-max-connections to lower it"
                );
            }
            return Ok(wanted);
        }

        let budget = (server_max / MAX_POOL_CONNECTIONS_PERCENT).max(1) as u32;
        if wanted <= budget {
            return Ok(wanted);
        }

        if explicit.is_some() {
            anyhow::bail!(
                "--db-max-connections={wanted} exceeds {}% of the server's \
                 max_connections={server_max}; use at most {budget} (or leave \
                 --db-max-connections unset: the default then gets capped to {budget})",
                MAX_POOL_CONNECTIONS_PERCENT,
            );
        }

        tracing::warn!(
            "the default connection pool size for --db-kind={} ({wanted}) is above {}% of the \
             server's max_connections ({server_max}); capping the pool to {budget} so that other \
             clients and operators keep their share. Pass --db-max-connections to choose the size \
             explicitly (at most {budget})",
            self.as_str(),
            MAX_POOL_CONNECTIONS_PERCENT,
        );
        Ok(budget)
    }

    /// Stable name for logs, metrics and error messages (`--db-kind` value).
    pub fn as_str(self) -> &'static str {
        match self {
            DatabaseKind::Postgres => "postgres",
            DatabaseKind::GaussDb => "gaussdb",
        }
    }

    /// Whether `SET TRANSACTION ISOLATION LEVEL SERIALIZABLE` gives SSI.
    ///
    /// On PostgreSQL it does, and [`Self::with_conn_retry`] relies on it to abort
    /// write-skew.  GaussDB (both centralized 507.1.0 and distributed 507.0.0)
    /// reports `transaction_isolation = repeatable read` after requesting
    /// `SERIALIZABLE`: there is no SSI and no abort of write-skew.  We still ask for
    /// `SERIALIZABLE` there (it is at least as strong as the default `READ
    /// COMMITTED`, and keeps snapshot stability inside a transaction), but all
    /// correctness arguments that need "one of these transactions aborts" must
    /// instead rest on unique constraints / compare-and-set / the in-process
    /// `IdLockMap`.  Startup logs a warning when running on GaussDB.
    pub fn supports_serializable(self) -> bool {
        matches!(self, DatabaseKind::Postgres)
    }
}

pub struct Persistence {
    connection_pool: Pool<AsyncPgConnection>,
    kind: DatabaseKind,
    /// Effective pool size (`--db-max-connections`, or the kind's default).  Kept so
    /// that the start-up check can compare it with the server's `max_connections`.
    pool_max_size: u32,
    /// Filled in exactly once at start-up by [`crate::gaussdb`], which probes the
    /// server and cross-checks it against `--db-kind`.  `None` means "not probed
    /// yet" (e.g. in unit tests, or before `init_backend()` has run).
    capabilities: std::sync::OnceLock<crate::gaussdb::DatabaseCapabilities>,
}

/// Legacy format, for use in JSON compat objects in test environment
#[derive(Serialize, Deserialize)]
struct JsonPersistence {
    tenants: HashMap<TenantShardId, TenantShardPersistence>,
}

#[derive(thiserror::Error, Debug)]
pub(crate) enum DatabaseError {
    #[error(transparent)]
    Query(#[from] diesel::result::Error),
    #[error(transparent)]
    Connection(#[from] diesel::result::ConnectionError),
    #[error(transparent)]
    ConnectionPool(#[from] diesel_async::pooled_connection::bb8::RunError),
    #[error("Logical error: {0}")]
    Logical(String),
    #[error("Migration error: {0}")]
    Migration(String),
    #[error("CAS error: {0}")]
    Cas(String),
}

#[derive(measured::FixedCardinalityLabel, Copy, Clone, Debug)]
pub(crate) enum DatabaseOperation {
    InsertNode,
    UpdateNode,
    DeleteNode,
    ListNodes,
    ListTombstones,
    BeginShardSplit,
    CompleteShardSplit,
    AbortShardSplit,
    Detach,
    ReAttach,
    IncrementGeneration,
    TenantGenerations,
    ShardGenerations,
    ListTenantShards,
    LoadTenant,
    InsertTenantShards,
    UpdateTenantShard,
    DeleteTenant,
    UpdateTenantConfig,
    UpdateMetadataHealth,
    ListMetadataHealth,
    ListMetadataHealthUnhealthy,
    ListMetadataHealthOutdated,
    ListSafekeepers,
    GetLeader,
    UpdateLeader,
    SetPreferredAzs,
    InsertTimeline,
    UpdateTimeline,
    UpdateTimelineMembership,
    UpdateCplaneNotifiedGeneration,
    UpdateSkSetNotifiedGeneration,
    RegisterLakebaseKey,
    RegisterTenantKeyMapping,
    GetActiveKeyVersion,
    ListNeonTenantsForLakebase,
    GetTenantPlainKey,
    InsertKeyAccessAudit,
    UpdateEncryptionStatus,
    GetTimeline,
    InsertTimelineReconcile,
    RemoveTimelineReconcile,
    ListTimelineReconcile,
    ListTimelineReconcileStartup,
    InsertTimelineImport,
    UpdateTimelineImport,
    DeleteTimelineImport,
    ListTimelineImports,
    IsTenantImportingTimeline,
    TableExists,
    UpsertSafekeeper,
    SetSafekeeperSchedulingPolicy,
    ActivateSafekeeper,
}

impl DatabaseOperation {
    /// Whether this operation only reads.
    ///
    /// Read-only operations get a smaller retry budget than writes (they are cheap and
    /// idempotent, and a read that keeps conflicting is a symptom rather than something
    /// worth hammering the coordinator about).  Be conservative: anything not listed
    /// here is treated as a write.
    pub(crate) fn is_read(self) -> bool {
        matches!(
            self,
            DatabaseOperation::ListNodes
                | DatabaseOperation::ListTombstones
                | DatabaseOperation::TenantGenerations
                | DatabaseOperation::ShardGenerations
                | DatabaseOperation::ListTenantShards
                | DatabaseOperation::LoadTenant
                | DatabaseOperation::ListMetadataHealth
                | DatabaseOperation::ListMetadataHealthUnhealthy
                | DatabaseOperation::ListMetadataHealthOutdated
                | DatabaseOperation::ListSafekeepers
                | DatabaseOperation::GetLeader
                | DatabaseOperation::GetActiveKeyVersion
                | DatabaseOperation::ListNeonTenantsForLakebase
                | DatabaseOperation::GetTenantPlainKey
                | DatabaseOperation::GetTimeline
                | DatabaseOperation::ListTimelineReconcile
                | DatabaseOperation::ListTimelineReconcileStartup
                | DatabaseOperation::ListTimelineImports
                | DatabaseOperation::IsTenantImportingTimeline
                | DatabaseOperation::TableExists
        )
    }
}

#[must_use]
pub(crate) enum AbortShardSplitStatus {
    /// We aborted the split in the database by reverting to the parent shards
    Aborted,
    /// The split had already been persisted.
    Complete,
}

pub(crate) type DatabaseResult<T> = Result<T, DatabaseError>;

/// Some methods can operate on either a whole tenant or a single shard
#[derive(Clone)]
pub(crate) enum TenantFilter {
    Tenant(TenantId),
    Shard(TenantShardId),
}

/// Represents the results of looking up generation+pageserver for the shards of a tenant
pub(crate) struct ShardGenerationState {
    pub(crate) tenant_shard_id: TenantShardId,
    pub(crate) generation: Option<Generation>,
    pub(crate) generation_pageserver: Option<NodeId>,
}

// A generous allowance for how many times we may retry serializable transactions
// before giving up.  This is not expected to be hit: it is a defensive measure in case we
// somehow engineer a situation where duelling transactions might otherwise live-lock.
//
// Only used by `migration_run`, which loops on the *whole* migration set and therefore
// needs the old, very generous bound.
const MAX_RETRIES: usize = 128;

// Retry budgets for ordinary transactions, measured in attempts.
//
// Historically every statement got the same budget of 128 unbounded-speed retries.  That
// is unsafe on GaussDB, where a transaction that fails serialization is retried on the
// coordinator with no backoff at all: a hundred-odd retries of a wide transaction turn a
// transient conflict into a stampede on the CN.  Reads are cheap and idempotent (retry
// them a few times), writes are expensive and potentially conflicting (retry them more,
// but with backoff).  Both are additionally bounded by a wall-clock deadline so that a
// doomed statement cannot pin a connection for minutes.
const READ_MAX_ATTEMPTS: usize = 3;
const WRITE_MAX_ATTEMPTS: usize = 8;
const RETRY_DEADLINE: Duration = Duration::from_secs(30);
const RETRY_BACKOFF_BASE: Duration = Duration::from_millis(5);
const RETRY_BACKOFF_MAX: Duration = Duration::from_millis(250);

/// Substring that PostgreSQL and GaussDB put into the primary error message when a
/// statement is aborted because of a deadlock (SQLSTATE `40P01`).
///
/// The SQLSTATE itself is not reachable from here: `diesel::result::Error::DatabaseError`
/// keeps only a coarse [`diesel::result::DatabaseErrorKind`] plus the server message, and
/// `diesel-async` maps every SQLSTATE it does not know by name to `Unknown`.
///
/// Measured on GaussDB Kernel 507.0.0: the centralized form reports `deadlock detected`,
/// the distributed form prefixes the data node name (`dn_6004_6005_6006: deadlock
/// detected`), hence a substring match rather than an equality check.
const DEADLOCK_DETECTED_MESSAGE: &str = "deadlock detected";

/// Is this error worth retrying in a fresh `SERIALIZABLE` transaction?
///
/// Two shapes qualify:
/// * [`diesel::result::DatabaseErrorKind::SerializationFailure`]: SQLSTATE `40001`, what
///   PostgreSQL's SSI reports when it aborts a transaction at commit time.
/// * `Unknown` whose message announces a deadlock: SQLSTATE `40P01`.  GaussDB has no SSI
///   (`SERIALIZABLE` behaves like `REPEATABLE READ`), so conflicting transactions are
///   broken up by deadlock detection while they run instead of being aborted at commit.
///   Without this arm a GaussDB conflict would be returned to the caller and the operation
///   would fail instead of being retried.
///
/// Unique violations (`23505`) are deliberately *not* retried: they are logical conflicts
/// that the callers resolve explicitly (e.g. by re-reading and re-applying a delta).
fn is_retryable_txn_error(err: &diesel::result::Error) -> bool {
    use diesel::result::DatabaseErrorKind;

    match err {
        diesel::result::Error::DatabaseError(DatabaseErrorKind::SerializationFailure, _) => true,
        diesel::result::Error::DatabaseError(DatabaseErrorKind::Unknown, info) => {
            info.message().contains(DEADLOCK_DETECTED_MESSAGE)
        }
        _ => false,
    }
}

/// [`is_retryable_txn_error`] lifted to [`DatabaseError`].
///
/// Only a query error can be retried: a connection-level failure means the transaction
/// never ran, so retrying it in place would just burn the budget.
fn is_retryable_serialization_error(err: &DatabaseError) -> bool {
    match err {
        DatabaseError::Query(inner) => is_retryable_txn_error(inner),
        _ => false,
    }
}

/// Re-keys the single `controllers` row without ever assigning the hash distribution key
/// (`address`) in an `UPDATE`: GaussDB (distributed) rejects that with `42P10 Distributed key
/// cannot be updated in the current version`, even when the assigned value equals the stored
/// one. Delete + insert inside one data-modifying CTE keeps the compare-exchange atomic, and
/// the reported row count still matches the `UPDATE` it replaces (`1` only when the delete
/// matched).
const MOVE_CONTROLLER_SQL: &str = "\
WITH removed AS (
     DELETE FROM controllers
     WHERE address = $1 AND started_at = $2
     RETURNING 1
 )
 INSERT INTO controllers (address, started_at)
 SELECT $3, $4
 WHERE EXISTS (SELECT 1 FROM removed)";

impl Persistence {
    // The default postgres connection limit is 100.  We use up to 99, to leave one free for a human admin under
    // normal circumstances.  This assumes we have exclusive use of the database cluster to which we connect.
    pub const MAX_CONNECTIONS: u32 = 99;

    // GaussDB's `max_connections` is per CN and the cluster is usually shared with other
    // clients (lakebase-admin, DAS, human admins), so the default budget is much smaller
    // than on PostgreSQL.  `--db-max-connections` overrides it, subject to the
    // `max_connections / 10` ceiling enforced at start-up.
    pub const GAUSS_MAX_CONNECTIONS: u32 = 25;

    // We don't want to keep a lot of connections alive: close them down promptly if they aren't being used.
    const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(60);

    pub async fn new(
        database_url: String,
        kind: DatabaseKind,
        max_connections: Option<u32>,
    ) -> Self {
        let mut mgr_config = ManagerConfig::default();
        mgr_config.custom_setup = Box::new(establish_connection_rustls);

        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config(
            database_url,
            mgr_config,
        );

        // We will use a connection pool: this is primarily to _limit_ our connection count, rather than to optimize time
        // to execute queries (database queries are not generally on latency-sensitive paths).
        //
        // `0` is rejected by bb8 with a panic, and it is a plausible operator typo on
        // GaussDB (where the ceiling is small): fall back to the default here so that a
        // programmatic caller cannot crash the process.  The CLI path validates the
        // value up front and reports a proper error instead.
        let max_size = match max_connections {
            Some(0) => {
                let default = kind.default_max_connections();
                tracing::warn!(
                    "--db-max-connections=0 is not usable, falling back to the default of {default}"
                );
                default
            }
            Some(value) => value,
            None => kind.default_max_connections(),
        };
        tracing::info!(
            kind = kind.as_str(),
            max_size,
            "configuring database connection pool"
        );
        let connection_pool = Pool::builder()
            .max_size(max_size)
            .max_lifetime(Some(Self::MAX_CONNECTION_LIFETIME))
            .idle_timeout(Some(Self::IDLE_CONNECTION_TIMEOUT))
            // Always keep at least one connection ready to go
            .min_idle(Some(1))
            .test_on_check_out(true)
            .build(manager)
            .await
            .expect("Could not build connection pool");

        Self {
            connection_pool,
            kind,
            pool_max_size: max_size,
            capabilities: std::sync::OnceLock::new(),
        }
    }

    pub fn kind(&self) -> DatabaseKind {
        self.kind
    }

    /// The effective size of the connection pool.
    pub fn pool_max_size(&self) -> u32 {
        self.pool_max_size
    }

    /// Record the result of the start-up capability probe.  Returns `false` if the
    /// capabilities were already set (the first probe wins, we never re-probe).
    pub(crate) fn set_capabilities(
        &self,
        capabilities: crate::gaussdb::DatabaseCapabilities,
    ) -> bool {
        self.capabilities.set(capabilities).is_ok()
    }

    /// The start-up capability probe result, if the probe has run.
    pub fn capabilities(&self) -> Option<&crate::gaussdb::DatabaseCapabilities> {
        self.capabilities.get()
    }

    /// Test-only: same pool as [`Self::new`] without eager connections, so
    /// tests can hold a handle with no database (read paths must not need
    /// one).
    #[cfg(test)]
    pub(crate) async fn new_unconnected(database_url: String) -> Self {
        let mut mgr_config = ManagerConfig::default();
        mgr_config.custom_setup = Box::new(establish_connection_rustls);

        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new_with_config(
            database_url,
            mgr_config,
        );

        let connection_pool = Pool::builder()
            .max_size(1)
            .build(manager)
            .await
            .expect("Could not build connection pool");

        Self {
            connection_pool,
            // Tests run against PostgreSQL semantics unless they say otherwise; the probe
            // never runs on an unconnected handle, so `capabilities` stays empty.
            kind: DatabaseKind::Postgres,
            pool_max_size: 1,
            capabilities: std::sync::OnceLock::new(),
        }
    }

    /// A helper for use during startup, where we would like to tolerate concurrent restarts of the
    /// database and the storage controller, therefore the database might not be available right away.
    ///
    /// Returns the established connection rather than dropping it: the caller needs one to probe
    /// the backend *before* the connection pool is built, because the pool size depends on the
    /// server's `max_connections` and bb8 cannot resize a pool afterwards
    /// (see [`DatabaseKind::resolve_pool_size`]).
    pub async fn await_connection(
        database_url: &str,
        timeout: Duration,
    ) -> Result<AsyncPgConnection, diesel::ConnectionError> {
        let started_at = Instant::now();
        log_postgres_connstr_info(database_url)
            .map_err(|e| diesel::ConnectionError::InvalidConnectionUrl(e.to_string()))?;
        loop {
            match establish_connection_rustls(database_url).await {
                Ok(conn) => {
                    tracing::info!("Connected to database.");
                    return Ok(conn);
                }
                Err(e) => {
                    if started_at.elapsed() > timeout {
                        return Err(e);
                    } else {
                        tracing::info!("Database not yet available, waiting... ({e})");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    /// Execute the diesel migrations that are built into this binary
    pub(crate) async fn migration_run(&self) -> DatabaseResult<()> {
        use diesel_migrations::{HarnessWithOutput, MigrationHarness};

        // Can't use self.with_conn here as we do spawn_blocking which requires static.
        let conn = self
            .connection_pool
            .dedicated_connection()
            .await
            .map_err(|e| DatabaseError::Migration(e.to_string()))?;
        let mut async_wrapper: AsyncConnectionWrapper<AsyncPgConnection> =
            AsyncConnectionWrapper::from(conn);
        // Resolved before the `'static` closure: the set is backend-dependent.
        let migrations = MigrationsForBackend {
            skipped: self.kind.skipped_migrations(),
        };
        tokio::task::spawn_blocking(move || {
            let mut retry_count = 0;
            loop {
                let result = HarnessWithOutput::write_to_stdout(&mut async_wrapper)
                    .run_pending_migrations(migrations)
                    .map(|_| ())
                    .map_err(|e| DatabaseError::Migration(e.to_string()));
                match result {
                    Ok(r) => break Ok(r),
                    Err(
                        err @ DatabaseError::Query(diesel::result::Error::DatabaseError(
                            diesel::result::DatabaseErrorKind::SerializationFailure,
                            _,
                        )),
                    ) => {
                        retry_count += 1;
                        if retry_count > MAX_RETRIES {
                            tracing::error!(
                                "Exceeded max retries on SerializationFailure errors: {err:?}"
                            );
                            break Err(err);
                        } else {
                            // Retry on serialization errors: these are expected, because even though our
                            // transactions don't fight for the same rows, they will occasionally collide
                            // on index pages (e.g. increment_generation for unrelated shards can collide)
                            tracing::debug!(
                                "Retrying transaction on serialization failure {err:?}"
                            );
                            continue;
                        }
                    }
                    Err(e) => break Err(e),
                }
            }
        })
        .await
        .map_err(|e| DatabaseError::Migration(e.to_string()))??;
        Ok(())
    }

    /// Check whether a relation exists and is visible on the connection's `search_path`.
    ///
    /// Used during start-up and on every leader-election tick, i.e. before/independently
    /// of migrations, so it must not depend on the relation existing and must not rely on
    /// backend-specific error messages.  `to_regclass()`/`regnamespace` are not available
    /// on GaussDB, hence the explicit `pg_catalog` join plus `pg_table_is_visible()`
    /// (which implements exactly "unqualified DML would find this relation", including
    /// the `{user,public}` search_path case where unqualified DDL lands in the user's
    /// schema rather than in `public`).
    ///
    /// Runs on a raw connection: this is a read-only probe that must not open a
    /// serializable transaction on every election tick.  Errors are propagated (the
    /// caller retries on its own schedule): reporting "table missing" for a transient
    /// failure would make a healthy leader believe it is the first controller ever.
    pub(crate) async fn table_exists(&self, name: &str) -> DatabaseResult<bool> {
        #[derive(diesel::QueryableByName)]
        struct TableExistsRow {
            #[diesel(sql_type = diesel::sql_types::Bool)]
            exists: bool,
        }

        let name = name.to_string();
        let row: TableExistsRow = self
            .with_measured_raw_conn(DatabaseOperation::TableExists, move |conn| {
                let name = name.clone();
                Box::pin(async move {
                    let row: TableExistsRow = diesel::sql_query(
                        "SELECT EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_class c
                            WHERE c.relname = $1
                              AND c.relkind IN ('r', 'p')
                              AND pg_catalog.pg_table_is_visible(c.oid)
                         ) AS exists",
                    )
                    .bind::<diesel::sql_types::Text, _>(name)
                    .get_result(conn)
                    .await?;
                    Ok(row)
                })
            })
            .await?;

        Ok(row.exists)
    }

    /// Wraps `with_conn_retry` in order to collect latency and error metrics
    async fn with_measured_conn<'a, 'b, F, R>(
        &self,
        op: DatabaseOperation,
        func: F,
    ) -> DatabaseResult<R>
    where
        F: for<'r> Fn(&'r mut AsyncPgConnection) -> ScopedBoxFuture<'b, 'r, DatabaseResult<R>>
            + Send
            + std::marker::Sync
            + 'a,
        R: Send + 'b,
    {
        let latency = &METRICS_REGISTRY
            .metrics_group
            .storage_controller_database_query_latency;
        let _timer = latency.start_timer(DatabaseQueryLatencyLabelGroup { operation: op });

        let res = self.with_conn_retry(op, func).await;

        if let Err(err) = &res {
            let error_counter = &METRICS_REGISTRY
                .metrics_group
                .storage_controller_database_query_error;
            error_counter.inc(DatabaseQueryErrorLabelGroup {
                error_type: err.error_label(),
                operation: op,
            })
        }

        res
    }

    /// Same metrics as [`Self::with_measured_conn`], but on a raw pooled connection
    /// (no transaction block).
    async fn with_measured_raw_conn<'a, 'b, F, R>(
        &self,
        op: DatabaseOperation,
        func: F,
    ) -> DatabaseResult<R>
    where
        F: for<'r> Fn(&'r mut AsyncPgConnection) -> ScopedBoxFuture<'b, 'r, DatabaseResult<R>>
            + Send
            + std::marker::Sync
            + 'a,
        R: Send + 'b,
    {
        let latency = &METRICS_REGISTRY
            .metrics_group
            .storage_controller_database_query_latency;
        let _timer = latency.start_timer(DatabaseQueryLatencyLabelGroup { operation: op });

        let res = self.with_raw_conn(func).await;

        if let Err(err) = &res {
            let error_counter = &METRICS_REGISTRY
                .metrics_group
                .storage_controller_database_query_error;
            error_counter.inc(DatabaseQueryErrorLabelGroup {
                error_type: err.error_label(),
                operation: op,
            })
        }

        res
    }

    /// Call the provided function with a Diesel database connection in a retry loop.
    ///
    /// The retry budget depends on whether `op` reads or writes (see
    /// [`READ_MAX_ATTEMPTS`] / [`WRITE_MAX_ATTEMPTS`]) and every retry sleeps with
    /// exponential backoff plus jitter, bounded by [`RETRY_DEADLINE`].  Which errors are
    /// retried is decided by [`is_retryable_serialization_error`]: SSI's `40001` on
    /// PostgreSQL, plus the deadlock abort (`40P01`) that GaussDB raises instead, because
    /// its `SERIALIZABLE` is really `REPEATABLE READ` and therefore reports conflicting
    /// transactions as deadlocks rather than as commit-time serialization failures.
    /// Unique constraint violations (`23505`) are *not* retried here: they are logical
    /// conflicts, so callers handle them explicitly.
    async fn with_conn_retry<'a, 'b, F, R>(
        &self,
        op: DatabaseOperation,
        func: F,
    ) -> DatabaseResult<R>
    where
        F: for<'r> Fn(&'r mut AsyncPgConnection) -> ScopedBoxFuture<'b, 'r, DatabaseResult<R>>
            + Send
            + std::marker::Sync
            + 'a,
        R: Send + 'b,
    {
        let max_attempts = if op.is_read() {
            READ_MAX_ATTEMPTS
        } else {
            WRITE_MAX_ATTEMPTS
        } as u32;
        let deadline = tokio::time::Instant::now() + RETRY_DEADLINE;

        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            let mut conn = self.connection_pool.get().await?;
            match conn
                .build_transaction()
                .serializable()
                .run(|c| func(c))
                .await
            {
                Ok(r) => break Ok(r),
                Err(err) if is_retryable_serialization_error(&err) => {
                    if attempt >= max_attempts {
                        tracing::error!(
                            attempt,
                            op = ?op,
                            "Exceeded max retries on retryable transaction errors: {err:?}"
                        );
                        break Err(err);
                    }

                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        tracing::error!(
                            attempt,
                            op = ?op,
                            "Exceeded retry deadline on retryable transaction errors: {err:?}"
                        );
                        break Err(err);
                    }

                    // Exponential backoff capped at RETRY_BACKOFF_MAX, plus up to 100%
                    // jitter: without the jitter, two conflicts from the same instant
                    // stay in lockstep and can collide again indefinitely.
                    let backoff = RETRY_BACKOFF_BASE
                        .saturating_mul(1 << (attempt - 1).min(16))
                        .min(RETRY_BACKOFF_MAX);
                    let jitter = {
                        use rand::Rng;
                        let upper = backoff.as_millis().max(1) as u64;
                        Duration::from_millis(rand::rng().random_range(0..=upper))
                    };
                    let sleep_for = (backoff + jitter).min(deadline - now);

                    // Retry on serialization errors and deadlocks: both are expected,
                    // because even though our transactions don't fight for the same rows,
                    // they will occasionally collide on index pages (e.g. increment_generation
                    // for unrelated shards can collide)
                    tracing::debug!(
                        attempt,
                        op = ?op,
                        sleep_ms = sleep_for.as_millis(),
                        "Retrying transaction after a serialization failure or deadlock {err:?}"
                    );
                    tokio::time::sleep(sleep_for).await;
                }
                Err(e) => break Err(e),
            }
        }
    }

    /// Like [`Self::with_conn_retry`], but hands out a bare pooled connection with **no
    /// surrounding transaction**.
    ///
    /// This exists for statements that must not run inside a transaction block: notably
    /// the start-up probe queries and the (read-only, single-statement) leader-table
    /// existence check, where paying for a `BEGIN`/`COMMIT` round trip would be pure
    /// noise.  Because there is no transaction, callers must not rely on atomicity: use
    /// it only for read-only probes and idempotent statements.
    ///
    /// Note that no distribution/locality DDL is ever issued from here: the schema is
    /// deliberately platform-agnostic, so GaussDB distributed tables get their implicit
    /// `HASH(<first PK column>)` distribution from the plain `CREATE TABLE` in the
    /// migrations.  There is consequently nothing to "reconcile" at start-up.
    pub(crate) async fn with_raw_conn<'a, 'b, F, R>(&self, func: F) -> DatabaseResult<R>
    where
        F: for<'r> Fn(&'r mut AsyncPgConnection) -> ScopedBoxFuture<'b, 'r, DatabaseResult<R>>
            + Send
            + std::marker::Sync
            + 'a,
        R: Send + 'b,
    {
        let mut conn = self.connection_pool.get().await?;
        func(&mut conn).await
    }

    /// When a node is first registered, persist it before using it for anything
    /// If the provided node_id already exists, it will be error.
    /// The common case is when a node marked for deletion wants to register.
    pub(crate) async fn insert_node(&self, node: &Node) -> DatabaseResult<()> {
        let np = &node.to_persistent();
        self.with_measured_conn(DatabaseOperation::InsertNode, move |conn| {
            Box::pin(async move {
                diesel::insert_into(crate::schema::nodes::table)
                    .values(np)
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// M6：注册/更新 DEK 版本（幂等 upsert：已存在则更新 key_id / enc_key / is_active）。
    /// plaintext DEK 不落库（合规），仅经内存 LRU（KeyMaterialCache）转发/兜底。
    ///
    /// 方案 A：状态写入（先取消其它 active 版本，再 upsert 当前版本）与审计写入放在
    /// 同一个 serializable 事务中原子提交，任何一步失败整体回滚，避免"key 已提交但
    /// 审计缺失"的不一致。
    ///
    /// "每租户至多一个 active 版本"由唯一部分索引
    /// `idx_lakebase_keys_active_unique (lakebase_tenant_id) WHERE is_active` 保证。
    /// GaussDB 的 SERIALIZABLE 实际等价于 REPEATABLE READ（没有 SSI），并发激活
    /// 不同版本时不会互相中止，必须靠唯一约束兜底；冲突（23505）时重试——重试会
    /// 看到对方已提交的 active 行，并在第一步把它失活。
    /// 重试必须退避（指数退避 + 抖动，上限 [`RETRY_BACKOFF_MAX`]），否则两个并发
    /// 激活会在同一时刻反复提交、互相撞停，在分布式形态下还会被 DN 放大成
    /// "Lock wait timeout"；总时长由 [`RETRY_DEADLINE`] 兜底，超时后把最后一次
    /// 的 23505 原样上抛（调用方据此返回冲突，而不是无限重试）。
    pub(crate) async fn register_lakebase_key_with_audit(
        &self,
        lakebase_tenant_id: &str,
        key_version: i32,
        key_id: &str,
        enc_key: &[u8],
        is_active: bool,
        requester: &str,
    ) -> DatabaseResult<()> {
        const MAX_CONFLICT_RETRIES: u32 = 8;
        let deadline = tokio::time::Instant::now() + RETRY_DEADLINE;
        let mut attempt: u32 = 0;
        loop {
            match self
                .register_lakebase_key_once(
                    lakebase_tenant_id,
                    key_version,
                    key_id,
                    enc_key,
                    is_active,
                    requester,
                )
                .await
            {
                Err(
                    err @ DatabaseError::Query(diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::UniqueViolation,
                        _,
                    )),
                ) if attempt < MAX_CONFLICT_RETRIES => {
                    attempt += 1;
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        tracing::warn!(
                            attempt,
                            lakebase_tenant_id,
                            key_version,
                            "active key version conflict, retry deadline exceeded"
                        );
                        return Err(err);
                    }
                    let backoff = RETRY_BACKOFF_BASE
                        .saturating_mul(1 << (attempt - 1).min(16))
                        .min(RETRY_BACKOFF_MAX);
                    let jitter = {
                        use rand::Rng;
                        let upper = backoff.as_millis().max(1) as u64;
                        Duration::from_millis(rand::rng().random_range(0..=upper))
                    };
                    let sleep_for = (backoff + jitter).min(deadline - now);
                    tracing::debug!(
                        attempt,
                        lakebase_tenant_id,
                        key_version,
                        sleep_ms = sleep_for.as_millis(),
                        "active key version conflict, retrying"
                    );
                    tokio::time::sleep(sleep_for).await;
                }
                other => return other,
            }
        }
    }

    async fn register_lakebase_key_once(
        &self,
        lakebase_tenant_id: &str,
        key_version: i32,
        key_id: &str,
        enc_key: &[u8],
        is_active: bool,
        requester: &str,
    ) -> DatabaseResult<()> {
        use crate::schema::{key_access_audit::dsl as audit, lakebase_keys::dsl as lk};

        let (tenant, ver, kid, enc, req) = (
            lakebase_tenant_id.to_string(),
            key_version,
            key_id.to_string(),
            enc_key.to_vec(),
            requester.to_string(),
        );
        self.with_measured_conn(DatabaseOperation::RegisterLakebaseKey, move |conn| {
            let tenant = tenant.clone();
            let kid = kid.clone();
            let enc = enc.clone();
            let req = req.clone();
            Box::pin(async move {
                if is_active {
                    // 必须先失活其它版本，再激活当前版本：否则顺序轮换时，新版本
                    // 插入就会与旧的 active 行在唯一索引上冲突。
                    diesel::update(crate::schema::lakebase_keys::table)
                        .filter(lk::lakebase_tenant_id.eq(&tenant))
                        .filter(lk::is_active.eq(true))
                        .filter(lk::key_version.ne(&ver))
                        .set(lk::is_active.eq(false))
                        .execute(conn)
                        .await?;
                }
                diesel::insert_into(crate::schema::lakebase_keys::table)
                    .values((
                        lk::lakebase_tenant_id.eq(&tenant),
                        lk::key_version.eq(&ver),
                        lk::key_id.eq(&kid),
                        lk::enc_key.eq(&enc),
                        lk::is_active.eq(is_active),
                    ))
                    .on_conflict((lk::lakebase_tenant_id, lk::key_version))
                    .do_update()
                    .set((
                        lk::key_id.eq(&kid),
                        lk::enc_key.eq(&enc),
                        lk::is_active.eq(is_active),
                        lk::updated_at.eq(diesel::dsl::now),
                    ))
                    .execute(conn)
                    .await?;
                // 与状态写入同一事务：注册成功必须伴随审计记录。
                diesel::insert_into(crate::schema::key_access_audit::table)
                    .values((
                        audit::lakebase_tenant_id.eq(&tenant),
                        audit::neon_tenant_id.eq(None::<NeonTenantId>),
                        audit::requester.eq(&req),
                        audit::action.eq("register"),
                        audit::key_version.eq(Some(ver)),
                    ))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// 返回租户当前 active 的 DEK 版本（无则 None）。
    pub(crate) async fn get_active_key_version(
        &self,
        lakebase_tenant_id: &str,
    ) -> DatabaseResult<Option<i32>> {
        use crate::schema::lakebase_keys::dsl as lk;

        let tenant = lakebase_tenant_id.to_string();
        self.with_measured_conn(DatabaseOperation::GetActiveKeyVersion, move |conn| {
            let tenant = tenant.clone();
            Box::pin(async move {
                let ver: Option<i32> = lk::lakebase_keys
                    .select(lk::key_version)
                    .filter(lk::lakebase_tenant_id.eq(&tenant))
                    .filter(lk::is_active.eq(true))
                    .first(conn)
                    .await
                    .optional()?;
                Ok(ver)
            })
        })
        .await
    }

    /// M6：注册/更新 Neon tenant -> LakeBase tenant 映射（幂等 upsert）。
    ///
    /// 方案 A：映射写入与审计写入放在同一个 serializable 事务中原子提交。
    pub(crate) async fn upsert_tenant_key_mapping_with_audit(
        &self,
        neon_tenant_id: Uuid,
        lakebase_tenant_id: &str,
        requester: &str,
    ) -> DatabaseResult<()> {
        use crate::schema::{key_access_audit::dsl as audit, tenant_key_mapping::dsl as tkm};

        let (neon, lakebase, req) = (
            NeonTenantId::from(neon_tenant_id),
            lakebase_tenant_id.to_string(),
            requester.to_string(),
        );
        self.with_measured_conn(DatabaseOperation::RegisterTenantKeyMapping, move |conn| {
            let lakebase = lakebase.clone();
            let req = req.clone();
            Box::pin(async move {
                diesel::insert_into(crate::schema::tenant_key_mapping::table)
                    .values((
                        tkm::neon_tenant_id.eq(neon),
                        tkm::lakebase_tenant_id.eq(&lakebase),
                    ))
                    .on_conflict(tkm::neon_tenant_id)
                    .do_update()
                    .set(tkm::lakebase_tenant_id.eq(&lakebase))
                    .execute(conn)
                    .await?;
                // 与映射写入同一事务：映射变更必须伴随审计记录。
                diesel::insert_into(crate::schema::key_access_audit::table)
                    .values((
                        audit::lakebase_tenant_id.eq(&lakebase),
                        audit::neon_tenant_id.eq(Some(neon)),
                        audit::requester.eq(&req),
                        audit::action.eq("mapping"),
                        audit::key_version.eq(None::<i32>),
                    ))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// 反查：一个 lakebase 租户下所有 neon tenant id（用于 SC 向节点下发 DEK）。
    pub(crate) async fn list_neon_tenants_for_lakebase(
        &self,
        lakebase_tenant_id: &str,
    ) -> DatabaseResult<Vec<Uuid>> {
        use crate::schema::tenant_key_mapping::dsl as tkm;

        let lakebase = lakebase_tenant_id.to_string();
        self.with_measured_conn(DatabaseOperation::ListNeonTenantsForLakebase, move |conn| {
            let lakebase = lakebase.clone();
            Box::pin(async move {
                let rows: Vec<NeonTenantId> = tkm::tenant_key_mapping
                    .select(tkm::neon_tenant_id)
                    .filter(tkm::lakebase_tenant_id.eq(&lakebase))
                    .load(conn)
                    .await?;
                Ok(rows.into_iter().map(Uuid::from).collect())
            })
        })
        .await
    }

    /// 解析 neon tenant 对应的 lakebase tenant + 加密状态（映射表反查）。
    /// 返回 `(lakebase_tenant_id, encryption_enabled)`，其中 encryption_enabled 为 None 表示未知。
    pub(crate) async fn get_tenant_encryption_status(
        &self,
        neon_tenant_id: Uuid,
    ) -> DatabaseResult<Option<(String, Option<bool>)>> {
        use crate::schema::tenant_key_mapping::dsl as tkm;

        let neon = NeonTenantId::from(neon_tenant_id);
        self.with_measured_conn(DatabaseOperation::GetActiveKeyVersion, move |conn| {
            Box::pin(async move {
                let row: Option<(String, Option<bool>)> = tkm::tenant_key_mapping
                    .select((tkm::lakebase_tenant_id, tkm::encryption_enabled))
                    .filter(tkm::neon_tenant_id.eq(neon))
                    .first(conn)
                    .await
                    .optional()?;
                Ok(row)
            })
        })
        .await
    }

    /// 更新租户的加密状态（首次查询 encryption-info 后回填）。
    pub(crate) async fn update_encryption_enabled(
        &self,
        neon_tenant_id: Uuid,
        encryption_enabled: bool,
    ) -> DatabaseResult<()> {
        use crate::schema::tenant_key_mapping::dsl as tkm;

        let neon = NeonTenantId::from(neon_tenant_id);
        self.with_measured_conn(DatabaseOperation::UpdateEncryptionStatus, move |conn| {
            Box::pin(async move {
                diesel::update(tkm::tenant_key_mapping)
                    .filter(tkm::neon_tenant_id.eq(neon))
                    .set(tkm::encryption_enabled.eq(Some(encryption_enabled)))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// M6 (key service): resolve a Neon tenant to its LakeBase tenant via
    /// `tenant_key_mapping`, then return the key metadata (`key_id`) for a
    /// version. Plaintext DEK is served from the in-memory `KeyMaterialCache`
    /// (SC never persists plaintext keys); returns `(lakebase, key_id)`.
    pub(crate) async fn get_tenant_key_metadata(
        &self,
        neon_tenant_id: Uuid,
        key_version: i32,
    ) -> DatabaseResult<Option<(String, String)>> {
        use crate::schema::{lakebase_keys::dsl as lk, tenant_key_mapping::dsl as tkm};

        let neon = NeonTenantId::from(neon_tenant_id);
        self.with_measured_conn(DatabaseOperation::GetTenantPlainKey, move |conn| {
            Box::pin(async move {
                let lakebase: Option<String> = tkm::tenant_key_mapping
                    .select(tkm::lakebase_tenant_id)
                    .filter(tkm::neon_tenant_id.eq(neon))
                    .first(conn)
                    .await
                    .optional()?;
                let Some(lakebase) = lakebase else {
                    return Ok(None);
                };
                let row: Option<String> = lk::lakebase_keys
                    .select(lk::key_id)
                    .filter(lk::lakebase_tenant_id.eq(&lakebase))
                    .filter(lk::key_version.eq(&key_version))
                    .first(conn)
                    .await
                    .optional()?;
                Ok(row.map(|kid| (lakebase, kid)))
            })
        })
        .await
    }

    /// Write a key access audit entry (metadata only, never key material).
    pub(crate) async fn insert_key_access_audit(
        &self,
        lakebase_tenant_id: &str,
        neon_tenant_id: Option<Uuid>,
        requester: &str,
        action: &str,
        key_version: Option<i32>,
    ) -> DatabaseResult<()> {
        use crate::schema::key_access_audit::dsl as audit;

        let (tenant, requester_str, action_str, kv, neon) = (
            lakebase_tenant_id.to_string(),
            requester.to_string(),
            action.to_string(),
            key_version,
            neon_tenant_id.map(NeonTenantId::from),
        );
        self.with_measured_conn(DatabaseOperation::InsertKeyAccessAudit, move |conn| {
            let tenant = tenant.clone();
            let requester_str = requester_str.clone();
            let action_str = action_str.clone();
            Box::pin(async move {
                diesel::insert_into(crate::schema::key_access_audit::table)
                    .values((
                        audit::lakebase_tenant_id.eq(&tenant),
                        audit::neon_tenant_id.eq(neon),
                        audit::requester.eq(&requester_str),
                        audit::action.eq(&action_str),
                        audit::key_version.eq(&kv),
                    ))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// At startup, populate the list of nodes which our shards may be placed on
    pub(crate) async fn list_nodes(&self) -> DatabaseResult<Vec<NodePersistence>> {
        use crate::schema::nodes::dsl::*;

        let result: Vec<NodePersistence> = self
            .with_measured_conn(DatabaseOperation::ListNodes, move |conn| {
                Box::pin(async move {
                    Ok(crate::schema::nodes::table
                        .filter(lifecycle.ne(String::from(NodeLifecycle::Deleted)))
                        .load::<NodePersistence>(conn)
                        .await?)
                })
            })
            .await?;

        tracing::info!("list_nodes: loaded {} nodes", result.len());

        Ok(result)
    }

    pub(crate) async fn list_tombstones(&self) -> DatabaseResult<Vec<NodePersistence>> {
        use crate::schema::nodes::dsl::*;

        let result: Vec<NodePersistence> = self
            .with_measured_conn(DatabaseOperation::ListTombstones, move |conn| {
                Box::pin(async move {
                    Ok(crate::schema::nodes::table
                        .filter(lifecycle.eq(String::from(NodeLifecycle::Deleted)))
                        .load::<NodePersistence>(conn)
                        .await?)
                })
            })
            .await?;

        tracing::info!("list_tombstones: loaded {} nodes", result.len());

        Ok(result)
    }

    pub(crate) async fn update_node<V>(
        &self,
        input_node_id: NodeId,
        values: V,
    ) -> DatabaseResult<()>
    where
        V: diesel::AsChangeset<Target = crate::schema::nodes::table> + Clone + Send + Sync,
        V::Changeset: diesel::query_builder::QueryFragment<diesel::pg::Pg> + Send, // valid Postgres SQL
    {
        use crate::schema::nodes::dsl::*;
        let updated = self
            .with_measured_conn(DatabaseOperation::UpdateNode, move |conn| {
                let values = values.clone();
                Box::pin(async move {
                    let updated = diesel::update(nodes)
                        .filter(node_id.eq(input_node_id.0 as i64))
                        .filter(lifecycle.ne(String::from(NodeLifecycle::Deleted)))
                        .set(values)
                        .execute(conn)
                        .await?;
                    Ok(updated)
                })
            })
            .await?;

        if updated != 1 {
            Err(DatabaseError::Logical(format!(
                "Node {node_id:?} not found for update",
            )))
        } else {
            Ok(())
        }
    }

    pub(crate) async fn update_node_scheduling_policy(
        &self,
        input_node_id: NodeId,
        input_scheduling: NodeSchedulingPolicy,
    ) -> DatabaseResult<()> {
        use crate::schema::nodes::dsl::*;
        self.update_node(
            input_node_id,
            scheduling_policy.eq(String::from(input_scheduling)),
        )
        .await
    }

    pub(crate) async fn update_node_on_registration(
        &self,
        input_node_id: NodeId,
        input_https_port: Option<u16>,
        input_grpc_addr: Option<String>,
        input_grpc_port: Option<u16>,
    ) -> DatabaseResult<()> {
        use crate::schema::nodes::dsl::*;
        self.update_node(
            input_node_id,
            (
                listen_https_port.eq(input_https_port.map(|x| x as i32)),
                listen_grpc_addr.eq(input_grpc_addr),
                listen_grpc_port.eq(input_grpc_port.map(|x| x as i32)),
            ),
        )
        .await
    }

    /// Tombstone is a special state where the node is not deleted from the database,
    /// but it is not available for usage.
    /// The main reason for it is to prevent the flaky node to register.
    pub(crate) async fn set_tombstone(&self, del_node_id: NodeId) -> DatabaseResult<()> {
        use crate::schema::nodes::dsl::*;
        self.update_node(
            del_node_id,
            lifecycle.eq(String::from(NodeLifecycle::Deleted)),
        )
        .await
    }

    pub(crate) async fn delete_node(&self, del_node_id: NodeId) -> DatabaseResult<()> {
        use crate::schema::nodes::dsl::*;
        self.with_measured_conn(DatabaseOperation::DeleteNode, move |conn| {
            Box::pin(async move {
                // You can hard delete a node only if it has a tombstone.
                // So we need to check if the node has lifecycle set to deleted.
                let node_to_delete = nodes
                    .filter(node_id.eq(del_node_id.0 as i64))
                    .first::<NodePersistence>(conn)
                    .await
                    .optional()?;

                if let Some(np) = node_to_delete {
                    let lc = NodeLifecycle::from_str(&np.lifecycle).map_err(|e| {
                        DatabaseError::Logical(format!(
                            "Node {del_node_id} has invalid lifecycle: {e}"
                        ))
                    })?;

                    if lc != NodeLifecycle::Deleted {
                        return Err(DatabaseError::Logical(format!(
                            "Node {del_node_id} was not soft deleted before, cannot hard delete it"
                        )));
                    }

                    diesel::delete(nodes)
                        .filter(node_id.eq(del_node_id.0 as i64))
                        .execute(conn)
                        .await?;
                }

                Ok(())
            })
        })
        .await
    }

    /// At startup, load the high level state for shards, such as their config + policy.  This will
    /// be enriched at runtime with state discovered on pageservers.
    ///
    /// We exclude shards configured to be detached.  During startup, if we see any attached locations
    /// for such shards, they will automatically be detached as 'orphans'.
    pub(crate) async fn load_active_tenant_shards(
        &self,
    ) -> DatabaseResult<Vec<TenantShardPersistence>> {
        use crate::schema::tenant_shards::dsl::*;
        self.with_measured_conn(DatabaseOperation::ListTenantShards, move |conn| {
            Box::pin(async move {
                let query = tenant_shards.filter(
                    placement_policy.ne(serde_json::to_string(&PlacementPolicy::Detached).unwrap()),
                );
                let result = query.load::<TenantShardPersistence>(conn).await?;

                Ok(result)
            })
        })
        .await
    }

    /// When restoring a previously detached tenant into memory, load it from the database
    pub(crate) async fn load_tenant(
        &self,
        filter_tenant_id: TenantId,
    ) -> DatabaseResult<Vec<TenantShardPersistence>> {
        use crate::schema::tenant_shards::dsl::*;
        self.with_measured_conn(DatabaseOperation::LoadTenant, move |conn| {
            Box::pin(async move {
                let query = tenant_shards.filter(tenant_id.eq(filter_tenant_id.to_string()));
                let result = query.load::<TenantShardPersistence>(conn).await?;

                Ok(result)
            })
        })
        .await
    }

    /// Tenants must be persisted before we schedule them for the first time.  This enables us
    /// to correctly retain generation monotonicity, and the externally provided placement policy & config.
    pub(crate) async fn insert_tenant_shards(
        &self,
        shards: Vec<TenantShardPersistence>,
    ) -> DatabaseResult<()> {
        use crate::schema::{metadata_health, tenant_shards};

        let now = chrono::Utc::now();

        let metadata_health_records = shards
            .iter()
            .map(|t| MetadataHealthPersistence {
                tenant_id: t.tenant_id.clone(),
                shard_number: t.shard_number,
                shard_count: t.shard_count,
                healthy: true,
                last_scrubbed_at: now,
            })
            .collect::<Vec<_>>();

        let shards = &shards;
        let metadata_health_records = &metadata_health_records;
        self.with_measured_conn(DatabaseOperation::InsertTenantShards, move |conn| {
            Box::pin(async move {
                diesel::insert_into(tenant_shards::table)
                    .values(shards)
                    .execute(conn)
                    .await?;

                diesel::insert_into(metadata_health::table)
                    .values(metadata_health_records)
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// Ordering: call this _after_ deleting the tenant on pageservers, but _before_ dropping state for
    /// the tenant from memory on this server.
    pub(crate) async fn delete_tenant(&self, del_tenant_id: TenantId) -> DatabaseResult<()> {
        use crate::schema::tenant_shards::dsl::*;
        self.with_measured_conn(DatabaseOperation::DeleteTenant, move |conn| {
            Box::pin(async move {
                // We no longer rely on a foreign-key cascade (GaussDB distributed
                // does not support FKs), so delete the health rows explicitly.
                diesel::delete(crate::schema::metadata_health::table)
                    .filter(crate::schema::metadata_health::tenant_id.eq(del_tenant_id.to_string()))
                    .execute(conn)
                    .await?;
                diesel::delete(tenant_shards)
                    .filter(tenant_id.eq(del_tenant_id.to_string()))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// When a tenant invokes the /re-attach API, this function is responsible for doing an efficient
    /// batched increment of the generations of all tenants whose generation_pageserver is equal to
    /// the node that called /re-attach.
    #[tracing::instrument(skip_all, fields(node_id))]
    pub(crate) async fn re_attach(
        &self,
        input_node_id: NodeId,
    ) -> DatabaseResult<HashMap<TenantShardId, Generation>> {
        use crate::schema::nodes::dsl::{scheduling_policy, *};
        use crate::schema::tenant_shards::dsl::*;
        let updated = self
            .with_measured_conn(DatabaseOperation::ReAttach, move |conn| {
                Box::pin(async move {
                    let node: Option<NodePersistence> = nodes
                        .filter(node_id.eq(input_node_id.0 as i64))
                        .first::<NodePersistence>(conn)
                        .await
                        .optional()?;

                    // Check if the node is not marked as deleted
                    match node {
                        Some(node) if matches!(NodeLifecycle::from_str(&node.lifecycle), Ok(NodeLifecycle::Deleted)) => {
                            return Err(DatabaseError::Logical(format!(
                                "Node {input_node_id} is marked as deleted, re-attach is not allowed"
                            )));
                        }
                        _ => {
                            // go through
                        }
                    };

                    let rows_updated = diesel::update(tenant_shards)
                        .filter(generation_pageserver.eq(input_node_id.0 as i64))
                        .set(generation.eq(generation + 1))
                        .execute(conn)
                        .await?;

                    tracing::info!("Incremented {} tenants' generations", rows_updated);

                    // TODO: UPDATE+SELECT in one query

                    let updated = tenant_shards
                        .filter(generation_pageserver.eq(input_node_id.0 as i64))
                        .select(TenantShardPersistence::as_select())
                        .load(conn)
                        .await?;

                    if let Some(node) = node {
                        let old_scheduling_policy =
                            NodeSchedulingPolicy::from_str(&node.scheduling_policy).unwrap();
                        let new_scheduling_policy = match old_scheduling_policy {
                            NodeSchedulingPolicy::Active => NodeSchedulingPolicy::Active,
                            NodeSchedulingPolicy::PauseForRestart => NodeSchedulingPolicy::Active,
                            NodeSchedulingPolicy::Draining => NodeSchedulingPolicy::Active,
                            NodeSchedulingPolicy::Filling => NodeSchedulingPolicy::Active,
                            NodeSchedulingPolicy::Pause => NodeSchedulingPolicy::Pause,
                            NodeSchedulingPolicy::Deleting => NodeSchedulingPolicy::Pause,
                        };
                        diesel::update(nodes)
                            .filter(node_id.eq(input_node_id.0 as i64))
                            .set(scheduling_policy.eq(String::from(new_scheduling_policy)))
                            .execute(conn)
                            .await?;
                    }

                    Ok(updated)
                })
            })
            .await?;

        let mut result = HashMap::new();
        for tsp in updated {
            let tenant_shard_id = TenantShardId {
                tenant_id: TenantId::from_str(tsp.tenant_id.as_str())
                    .map_err(|e| DatabaseError::Logical(format!("Malformed tenant id: {e}")))?,
                shard_number: ShardNumber(tsp.shard_number as u8),
                shard_count: ShardCount::new(tsp.shard_count as u8),
            };

            let Some(g) = tsp.generation else {
                // If the generation_pageserver column was non-NULL, then the generation column should also be non-NULL:
                // we only set generation_pageserver when setting generation.
                return Err(DatabaseError::Logical(
                    "Generation should always be set after incrementing".to_string(),
                ));
            };
            result.insert(tenant_shard_id, Generation::new(g as u32));
        }

        Ok(result)
    }

    /// Reconciler calls this immediately before attaching to a new pageserver, to acquire a unique, monotonically
    /// advancing generation number.  We also store the NodeId for which the generation was issued, so that in
    /// [`Self::re_attach`] we can do a bulk UPDATE on the generations for that node.
    pub(crate) async fn increment_generation(
        &self,
        tenant_shard_id: TenantShardId,
        node_id: NodeId,
    ) -> anyhow::Result<Generation> {
        use crate::schema::tenant_shards::dsl::*;
        let updated = self
            .with_measured_conn(DatabaseOperation::IncrementGeneration, move |conn| {
                Box::pin(async move {
                    let updated = diesel::update(tenant_shards)
                        .filter(tenant_id.eq(tenant_shard_id.tenant_id.to_string()))
                        .filter(shard_number.eq(tenant_shard_id.shard_number.0 as i32))
                        .filter(shard_count.eq(tenant_shard_id.shard_count.literal() as i32))
                        .set((
                            generation.eq(generation + 1),
                            generation_pageserver.eq(node_id.0 as i64),
                        ))
                        // TODO: only returning() the generation column
                        .returning(TenantShardPersistence::as_returning())
                        .get_result(conn)
                        .await?;

                    Ok(updated)
                })
            })
            .await?;

        // Generation is always non-null in the rseult: if the generation column had been NULL, then we
        // should have experienced an SQL Confilict error while executing a query that tries to increment it.
        debug_assert!(updated.generation.is_some());
        let Some(g) = updated.generation else {
            return Err(DatabaseError::Logical(
                "Generation should always be set after incrementing".to_string(),
            )
            .into());
        };

        Ok(Generation::new(g as u32))
    }

    /// When we want to call out to the running shards for a tenant, e.g. during timeline CRUD operations,
    /// we need to know where the shard is attached, _and_ the generation, so that we can re-check the generation
    /// afterwards to confirm that our timeline CRUD operation is truly persistent (it must have happened in the
    /// latest generation)
    ///
    /// If the tenant doesn't exist, an empty vector is returned.
    ///
    /// Output is sorted by shard number
    pub(crate) async fn tenant_generations(
        &self,
        filter_tenant_id: TenantId,
    ) -> Result<Vec<ShardGenerationState>, DatabaseError> {
        use crate::schema::tenant_shards::dsl::*;
        let rows = self
            .with_measured_conn(DatabaseOperation::TenantGenerations, move |conn| {
                Box::pin(async move {
                    let result = tenant_shards
                        .filter(tenant_id.eq(filter_tenant_id.to_string()))
                        .select(TenantShardPersistence::as_select())
                        .order(shard_number)
                        .load(conn)
                        .await?;
                    Ok(result)
                })
            })
            .await?;

        Ok(rows
            .into_iter()
            .map(|p| ShardGenerationState {
                tenant_shard_id: p
                    .get_tenant_shard_id()
                    .expect("Corrupt tenant shard id in database"),
                generation: p.generation.map(|g| Generation::new(g as u32)),
                generation_pageserver: p.generation_pageserver.map(|n| NodeId(n as u64)),
            })
            .collect())
    }

    /// Read the generation number of specific tenant shards
    ///
    /// Output is unsorted.  Output may not include values for all inputs, if they are missing in the database.
    pub(crate) async fn shard_generations(
        &self,
        mut tenant_shard_ids: impl Iterator<Item = &TenantShardId>,
    ) -> Result<Vec<(TenantShardId, Option<Generation>)>, DatabaseError> {
        let mut rows = Vec::with_capacity(tenant_shard_ids.size_hint().0);

        // We will chunk our input to avoid composing arbitrarily long `IN` clauses.  Typically we are
        // called with a single digit number of IDs, but in principle we could be called with tens
        // of thousands (all the shards on one pageserver) from the generation validation API.
        loop {
            // A modest hardcoded chunk size to handle typical cases in a single query but never generate particularly
            // large query strings.
            let chunk_ids = tenant_shard_ids.by_ref().take(32);

            // Compose a comma separated list of tuples for matching on (tenant_id, shard_number, shard_count)
            let in_clause = chunk_ids
                .map(|tsid| {
                    format!(
                        "('{}', {}, {})",
                        tsid.tenant_id, tsid.shard_number.0, tsid.shard_count.0
                    )
                })
                .join(",");

            // We are done when our iterator gives us nothing to filter on
            if in_clause.is_empty() {
                break;
            }

            let in_clause = &in_clause;
            let chunk_rows = self
                .with_measured_conn(DatabaseOperation::ShardGenerations, move |conn| {
                    Box::pin(async move {
                        // diesel doesn't support multi-column IN queries, so we compose raw SQL.  No escaping is required because
                        // the inputs are strongly typed and cannot carry any user-supplied raw string content.
                        let result : Vec<TenantShardPersistence> = diesel::sql_query(
                            format!("SELECT * from tenant_shards where (tenant_id, shard_number, shard_count) in ({in_clause});").as_str()
                        ).load(conn).await?;

                        Ok(result)
                    })
                })
                .await?;
            rows.extend(chunk_rows.into_iter())
        }

        Ok(rows
            .into_iter()
            .map(|tsp| {
                (
                    tsp.get_tenant_shard_id()
                        .expect("Bad tenant ID in database"),
                    tsp.generation.map(|g| Generation::new(g as u32)),
                )
            })
            .collect())
    }

    #[allow(non_local_definitions)]
    /// For use when updating a persistent property of a tenant, such as its config or placement_policy.
    ///
    /// Do not use this for settting generation, unless in the special onboarding code path (/location_config)
    /// API: use [`Self::increment_generation`] instead.  Setting the generation via this route is a one-time thing
    /// that we only do the first time a tenant is set to an attached policy via /location_config.
    pub(crate) async fn update_tenant_shard(
        &self,
        tenant: TenantFilter,
        input_placement_policy: Option<PlacementPolicy>,
        input_config: Option<TenantConfig>,
        input_generation: Option<Generation>,
        input_scheduling_policy: Option<ShardSchedulingPolicy>,
    ) -> DatabaseResult<()> {
        use crate::schema::tenant_shards::dsl::*;

        let tenant = &tenant;
        let input_placement_policy = &input_placement_policy;
        let input_config = &input_config;
        let input_generation = &input_generation;
        let input_scheduling_policy = &input_scheduling_policy;
        self.with_measured_conn(DatabaseOperation::UpdateTenantShard, move |conn| {
            Box::pin(async move {
                let query = match tenant {
                    TenantFilter::Shard(tenant_shard_id) => diesel::update(tenant_shards)
                        .filter(tenant_id.eq(tenant_shard_id.tenant_id.to_string()))
                        .filter(shard_number.eq(tenant_shard_id.shard_number.0 as i32))
                        .filter(shard_count.eq(tenant_shard_id.shard_count.literal() as i32))
                        .into_boxed(),
                    TenantFilter::Tenant(input_tenant_id) => diesel::update(tenant_shards)
                        .filter(tenant_id.eq(input_tenant_id.to_string()))
                        .into_boxed(),
                };

                // Clear generation_pageserver if we are moving into a state where we won't have
                // any attached pageservers.
                let input_generation_pageserver = match input_placement_policy {
                    None | Some(PlacementPolicy::Attached(_)) => None,
                    Some(PlacementPolicy::Detached | PlacementPolicy::Secondary) => Some(None),
                };

                #[derive(AsChangeset)]
                #[diesel(table_name = crate::schema::tenant_shards)]
                struct ShardUpdate {
                    generation: Option<i32>,
                    placement_policy: Option<String>,
                    config: Option<String>,
                    scheduling_policy: Option<String>,
                    generation_pageserver: Option<Option<i64>>,
                }

                let update = ShardUpdate {
                    generation: input_generation.map(|g| g.into().unwrap() as i32),
                    placement_policy: input_placement_policy
                        .as_ref()
                        .map(|p| serde_json::to_string(&p).unwrap()),
                    config: input_config
                        .as_ref()
                        .map(|c| serde_json::to_string(&c).unwrap()),
                    scheduling_policy: input_scheduling_policy
                        .map(|p| serde_json::to_string(&p).unwrap()),
                    generation_pageserver: input_generation_pageserver,
                };

                query.set(update).execute(conn).await?;

                Ok(())
            })
        })
        .await?;

        Ok(())
    }

    /// Note that passing None for a shard clears the preferred AZ (rather than leaving it unmodified)
    pub(crate) async fn set_tenant_shard_preferred_azs(
        &self,
        preferred_azs: Vec<(TenantShardId, Option<AvailabilityZone>)>,
    ) -> DatabaseResult<Vec<(TenantShardId, Option<AvailabilityZone>)>> {
        use crate::schema::tenant_shards::dsl::*;

        let preferred_azs = preferred_azs.as_slice();
        self.with_measured_conn(DatabaseOperation::SetPreferredAzs, move |conn| {
            Box::pin(async move {
                let mut shards_updated = Vec::default();

                for (tenant_shard_id, preferred_az) in preferred_azs.iter() {
                    let updated = diesel::update(tenant_shards)
                        .filter(tenant_id.eq(tenant_shard_id.tenant_id.to_string()))
                        .filter(shard_number.eq(tenant_shard_id.shard_number.0 as i32))
                        .filter(shard_count.eq(tenant_shard_id.shard_count.literal() as i32))
                        .set(preferred_az_id.eq(preferred_az.as_ref().map(|az| az.0.clone())))
                        .execute(conn)
                        .await?;

                    if updated == 1 {
                        shards_updated.push((*tenant_shard_id, preferred_az.clone()));
                    }
                }

                Ok(shards_updated)
            })
        })
        .await
    }

    pub(crate) async fn detach(&self, tenant_shard_id: TenantShardId) -> anyhow::Result<()> {
        use crate::schema::tenant_shards::dsl::*;
        self.with_measured_conn(DatabaseOperation::Detach, move |conn| {
            Box::pin(async move {
                let updated = diesel::update(tenant_shards)
                    .filter(tenant_id.eq(tenant_shard_id.tenant_id.to_string()))
                    .filter(shard_number.eq(tenant_shard_id.shard_number.0 as i32))
                    .filter(shard_count.eq(tenant_shard_id.shard_count.literal() as i32))
                    .set((
                        generation_pageserver.eq(Option::<i64>::None),
                        placement_policy
                            .eq(serde_json::to_string(&PlacementPolicy::Detached).unwrap()),
                    ))
                    .execute(conn)
                    .await?;

                Ok(updated)
            })
        })
        .await?;

        Ok(())
    }

    // When we start shard splitting, we must durably mark the tenant so that
    // on restart, we know that we must go through recovery.
    //
    // We create the child shards here, so that they will be available for increment_generation calls
    // if some pageserver holding a child shard needs to restart before the overall tenant split is complete.
    pub(crate) async fn begin_shard_split(
        &self,
        old_shard_count: ShardCount,
        split_tenant_id: TenantId,
        parent_to_children: Vec<(TenantShardId, Vec<TenantShardPersistence>)>,
    ) -> DatabaseResult<()> {
        use crate::schema::tenant_shards::dsl::*;
        let parent_to_children = parent_to_children.as_slice();
        self.with_measured_conn(DatabaseOperation::BeginShardSplit, move |conn| {
            Box::pin(async move {
            // Mark parent shards as splitting

            let updated = diesel::update(tenant_shards)
                .filter(tenant_id.eq(split_tenant_id.to_string()))
                .filter(shard_count.eq(old_shard_count.literal() as i32))
                .set((splitting.eq(1),))
                .execute(conn).await?;
            if u8::try_from(updated)
                .map_err(|_| DatabaseError::Logical(
                    format!("Overflow existing shard count {updated} while splitting"))
                )? != old_shard_count.count() {
                // Perhaps a deletion or another split raced with this attempt to split, mutating
                // the parent shards that we intend to split. In this case the split request should fail.
                return Err(DatabaseError::Logical(
                    format!("Unexpected existing shard count {updated} when preparing tenant for split (expected {})", old_shard_count.count())
                ));
            }

            // FIXME: spurious clone to sidestep closure move rules
            let parent_to_children = parent_to_children.to_vec();

            // Insert child shards
            for (parent_shard_id, children) in parent_to_children {
                let mut parent = crate::schema::tenant_shards::table
                    .filter(tenant_id.eq(parent_shard_id.tenant_id.to_string()))
                    .filter(shard_number.eq(parent_shard_id.shard_number.0 as i32))
                    .filter(shard_count.eq(parent_shard_id.shard_count.literal() as i32))
                    .load::<TenantShardPersistence>(conn).await?;
                let parent = if parent.len() != 1 {
                    return Err(DatabaseError::Logical(format!(
                        "Parent shard {parent_shard_id} not found"
                    )));
                } else {
                    parent.pop().unwrap()
                };
                for mut shard in children {
                    // Carry the parent's generation into the child
                    shard.generation = parent.generation;

                    debug_assert!(shard.splitting == SplitState::Splitting);
                    diesel::insert_into(tenant_shards)
                        .values(shard)
                        .execute(conn).await?;
                }
            }

            Ok(())
        })
        })
        .await
    }

    // When we finish shard splitting, we must atomically clean up the old shards
    // and insert the new shards, and clear the splitting marker.
    pub(crate) async fn complete_shard_split(
        &self,
        split_tenant_id: TenantId,
        old_shard_count: ShardCount,
        new_shard_count: ShardCount,
    ) -> DatabaseResult<()> {
        use crate::schema::tenant_shards::dsl::*;
        self.with_measured_conn(DatabaseOperation::CompleteShardSplit, move |conn| {
            Box::pin(async move {
                // Sanity: child shards must still exist, as we're deleting parent shards
                let child_shards_query = tenant_shards
                    .filter(tenant_id.eq(split_tenant_id.to_string()))
                    .filter(shard_count.eq(new_shard_count.literal() as i32));
                let child_shards = child_shards_query
                    .load::<TenantShardPersistence>(conn)
                    .await?;
                if child_shards.len() != new_shard_count.count() as usize {
                    return Err(DatabaseError::Logical(format!(
                        "Unexpected child shard count {} while completing split to \
                            count {new_shard_count:?} on tenant {split_tenant_id}",
                        child_shards.len()
                    )));
                }

                // Drop the parent shards' health rows explicitly (no FK cascade).
                diesel::delete(crate::schema::metadata_health::table)
                    .filter(
                        crate::schema::metadata_health::tenant_id.eq(split_tenant_id.to_string()),
                    )
                    .filter(
                        crate::schema::metadata_health::shard_count
                            .eq(old_shard_count.literal() as i32),
                    )
                    .execute(conn)
                    .await?;

                // Drop parent shards
                diesel::delete(tenant_shards)
                    .filter(tenant_id.eq(split_tenant_id.to_string()))
                    .filter(shard_count.eq(old_shard_count.literal() as i32))
                    .execute(conn)
                    .await?;

                // Clear sharding flag
                let updated = diesel::update(tenant_shards)
                    .filter(tenant_id.eq(split_tenant_id.to_string()))
                    .filter(shard_count.eq(new_shard_count.literal() as i32))
                    .set((splitting.eq(0),))
                    .execute(conn)
                    .await?;
                assert!(updated == new_shard_count.count() as usize);

                Ok(())
            })
        })
        .await
    }

    /// Used when the remote part of a shard split failed: we will revert the database state to have only
    /// the parent shards, with SplitState::Idle.
    pub(crate) async fn abort_shard_split(
        &self,
        split_tenant_id: TenantId,
        new_shard_count: ShardCount,
    ) -> DatabaseResult<AbortShardSplitStatus> {
        use crate::schema::tenant_shards::dsl::*;
        self.with_measured_conn(DatabaseOperation::AbortShardSplit, move |conn| {
            Box::pin(async move {
                // Clear the splitting state on parent shards
                let updated = diesel::update(tenant_shards)
                    .filter(tenant_id.eq(split_tenant_id.to_string()))
                    .filter(shard_count.ne(new_shard_count.literal() as i32))
                    .set((splitting.eq(0),))
                    .execute(conn)
                    .await?;

                // Parent shards are already gone: we cannot abort.
                if updated == 0 {
                    return Ok(AbortShardSplitStatus::Complete);
                }

                // Sanity check: if parent shards were present, their cardinality should
                // be less than the number of child shards.
                if updated >= new_shard_count.count() as usize {
                    return Err(DatabaseError::Logical(format!(
                        "Unexpected parent shard count {updated} while aborting split to \
                            count {new_shard_count:?} on tenant {split_tenant_id}"
                    )));
                }

                // Erase the child shards' health rows explicitly (no FK cascade).
                diesel::delete(crate::schema::metadata_health::table)
                    .filter(
                        crate::schema::metadata_health::tenant_id.eq(split_tenant_id.to_string()),
                    )
                    .filter(
                        crate::schema::metadata_health::shard_count
                            .eq(new_shard_count.literal() as i32),
                    )
                    .execute(conn)
                    .await?;

                // Erase child shards
                diesel::delete(tenant_shards)
                    .filter(tenant_id.eq(split_tenant_id.to_string()))
                    .filter(shard_count.eq(new_shard_count.literal() as i32))
                    .execute(conn)
                    .await?;

                Ok(AbortShardSplitStatus::Aborted)
            })
        })
        .await
    }

    /// Stores all the latest metadata health updates durably. Updates existing entry on conflict.
    ///
    /// **Correctness:** `metadata_health_updates` should all belong the tenant shards managed by the storage controller.
    #[allow(dead_code)]
    pub(crate) async fn update_metadata_health_records(
        &self,
        healthy_records: Vec<MetadataHealthPersistence>,
        unhealthy_records: Vec<MetadataHealthPersistence>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> DatabaseResult<()> {
        use crate::schema::metadata_health::dsl::*;

        let healthy_records = healthy_records.as_slice();
        let unhealthy_records = unhealthy_records.as_slice();
        self.with_measured_conn(DatabaseOperation::UpdateMetadataHealth, move |conn| {
            Box::pin(async move {
                diesel::insert_into(metadata_health)
                    .values(healthy_records)
                    .on_conflict((tenant_id, shard_number, shard_count))
                    .do_update()
                    .set((healthy.eq(true), last_scrubbed_at.eq(now)))
                    .execute(conn)
                    .await?;

                diesel::insert_into(metadata_health)
                    .values(unhealthy_records)
                    .on_conflict((tenant_id, shard_number, shard_count))
                    .do_update()
                    .set((healthy.eq(false), last_scrubbed_at.eq(now)))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// Lists all the metadata health records.
    #[allow(dead_code)]
    pub(crate) async fn list_metadata_health_records(
        &self,
    ) -> DatabaseResult<Vec<MetadataHealthPersistence>> {
        self.with_measured_conn(DatabaseOperation::ListMetadataHealth, move |conn| {
            Box::pin(async {
                Ok(crate::schema::metadata_health::table
                    .load::<MetadataHealthPersistence>(conn)
                    .await?)
            })
        })
        .await
    }

    /// Lists all the metadata health records that is unhealthy.
    #[allow(dead_code)]
    pub(crate) async fn list_unhealthy_metadata_health_records(
        &self,
    ) -> DatabaseResult<Vec<MetadataHealthPersistence>> {
        use crate::schema::metadata_health::dsl::*;
        self.with_measured_conn(
            DatabaseOperation::ListMetadataHealthUnhealthy,
            move |conn| {
                Box::pin(async {
                    DatabaseResult::Ok(
                        crate::schema::metadata_health::table
                            .filter(healthy.eq(false))
                            .load::<MetadataHealthPersistence>(conn)
                            .await?,
                    )
                })
            },
        )
        .await
    }

    /// Lists all the metadata health records that have not been updated since an `earlier` time.
    #[allow(dead_code)]
    pub(crate) async fn list_outdated_metadata_health_records(
        &self,
        earlier: chrono::DateTime<chrono::Utc>,
    ) -> DatabaseResult<Vec<MetadataHealthPersistence>> {
        use crate::schema::metadata_health::dsl::*;

        self.with_measured_conn(DatabaseOperation::ListMetadataHealthOutdated, move |conn| {
            Box::pin(async move {
                let query = metadata_health.filter(last_scrubbed_at.lt(earlier));
                let res = query.load::<MetadataHealthPersistence>(conn).await?;

                Ok(res)
            })
        })
        .await
    }

    /// Get the current entry from the `leader` table if one exists.
    ///
    /// The table is meant to hold at most one row, but its primary key is
    /// `(address, started_at)`, so nothing at the schema level prevents a transient
    /// double insert (two controllers cold-starting at the same moment on a
    /// multi-replica deployment, which is the normal case on GaussDB distributed).
    /// That used to be a hard `Err`, which turns a momentary race into a controller
    /// that never elects a leader; instead we log loudly and deterministically pick the
    /// most recent registration, which is also what the losing controller will observe
    /// when it goes back to reading after a failed [`Self::update_leader`].
    pub(crate) async fn get_leader(&self) -> DatabaseResult<Option<ControllerPersistence>> {
        let mut leader: Vec<ControllerPersistence> = self
            .with_measured_conn(DatabaseOperation::GetLeader, move |conn| {
                Box::pin(async move {
                    Ok(crate::schema::controllers::table
                        .load::<ControllerPersistence>(conn)
                        .await?)
                })
            })
            .await?;

        if leader.len() > 1 {
            // Deterministic order: newest `started_at` first, `address` as tie-break.
            leader.sort_by(|a, b| {
                b.started_at
                    .cmp(&a.started_at)
                    .then_with(|| a.address.cmp(&b.address))
            });
            tracing::warn!(
                rows = leader.len(),
                "More than one entry present in the leader table, using the most recent one"
            );
            // Keep only the winner so the caller observes a single leader.
            leader.truncate(1);
        }

        Ok(leader.pop())
    }

    /// Update the new leader with compare-exchange semantics. If `prev` does not
    /// match the current leader entry, then the update is treated as a failure.
    /// When `prev` is not specified, the update is forced.
    pub(crate) async fn update_leader(
        &self,
        prev: Option<ControllerPersistence>,
        new: ControllerPersistence,
    ) -> DatabaseResult<()> {
        use crate::schema::controllers::dsl::*;

        let had_prev = prev.is_some();
        let updated = self
            .with_measured_conn(DatabaseOperation::UpdateLeader, move |conn| {
                let prev = prev.clone();
                let new = new.clone();
                Box::pin(async move {
                    let updated = match &prev {
                        Some(prev) => {
                            if prev.address == new.address {
                                // Same leader, only the timestamp moves: a plain update of a
                                // non-key column, which every backend accepts.
                                diesel::update(controllers)
                                    .filter(address.eq(prev.address.clone()))
                                    .filter(started_at.eq(prev.started_at))
                                    .set(started_at.eq(new.started_at))
                                    .execute(conn)
                                    .await?
                            } else {
                                // `address` is the hash distribution key of `controllers`, and
                                // GaussDB rejects every update that assigns a key column with
                                // `42P10 Distributed key cannot be updated in the current
                                // version`, even when the assigned value equals the stored one.
                                // Re-keying therefore has to be expressed as delete + insert.
                                // Both halves live in one data-modifying CTE so that the
                                // compare-exchange stays atomic, and the affected-row count is
                                // still reported by the top-level statement (`1` when the
                                // delete matched, `0` when `prev` was stale).
                                diesel::sql_query(MOVE_CONTROLLER_SQL)
                                    .bind::<diesel::sql_types::Text, _>(prev.address.clone())
                                    .bind::<diesel::sql_types::Timestamptz, _>(prev.started_at)
                                    .bind::<diesel::sql_types::Text, _>(new.address.clone())
                                    .bind::<diesel::sql_types::Timestamptz, _>(new.started_at)
                                    .execute(conn)
                                    .await?
                            }
                        }
                        None => {
                            // Cold start: claim leadership only if nobody has claimed it
                            // yet.
                            //
                            // A plain `INSERT` is wrong twice over: it raises a unique
                            // violation when the very same `(address, started_at)` was
                            // already inserted (noisy, and on GaussDB a `23505` inside a
                            // distributed transaction aborts the whole statement), and
                            // because the primary key is `(address, started_at)` it does
                            // *not* conflict at all when a peer registered a different
                            // timestamp.  The explicit emptiness guard makes "first
                            // writer wins" the CAS: zero affected rows means a peer got
                            // there first, and the caller re-reads `get_leader()`.
                            diesel::sql_query(
                                "INSERT INTO controllers (address, started_at)
                                 SELECT $1, $2
                                 WHERE NOT EXISTS (SELECT 1 FROM controllers)",
                            )
                            .bind::<diesel::sql_types::Text, _>(new.address.clone())
                            .bind::<diesel::sql_types::Timestamptz, _>(new.started_at)
                            .execute(conn)
                            .await?
                        }
                    };

                    Ok(updated)
                })
            })
            .await?;

        if updated == 0 {
            // Compare-exchange lost: either the observed leader row changed underneath us
            // (`prev` was stale) or, on cold start, a peer registered first.  Both are
            // normal races, not errors of this process: the caller re-reads
            // `get_leader()` and retries from the new state.
            return Err(DatabaseError::Logical(format!(
                "Leader table update failed (compare-exchange lost, observed_leader={had_prev})"
            )));
        }

        Ok(())
    }

    /// At startup, populate the list of nodes which our shards may be placed on
    pub(crate) async fn list_safekeepers(&self) -> DatabaseResult<Vec<SafekeeperPersistence>> {
        let safekeepers: Vec<SafekeeperPersistence> = self
            .with_measured_conn(DatabaseOperation::ListNodes, move |conn| {
                Box::pin(async move {
                    Ok(crate::schema::safekeepers::table
                        .load::<SafekeeperPersistence>(conn)
                        .await?)
                })
            })
            .await?;

        tracing::info!("list_safekeepers: loaded {} nodes", safekeepers.len());

        Ok(safekeepers)
    }

    pub(crate) async fn safekeeper_upsert(
        &self,
        record: SafekeeperUpsert,
    ) -> Result<(), DatabaseError> {
        use crate::schema::safekeepers::dsl::*;

        self.with_measured_conn(DatabaseOperation::UpsertSafekeeper, move |conn| {
            let record = record.clone();
            Box::pin(async move {
                let bind = record
                    .as_insert_or_update()
                    .map_err(|e| DatabaseError::Logical(format!("{e}")))?;
                // `id` is the hash distribution key of `safekeepers`, and GaussDB rejects any
                // upsert whose SET list assigns a key column with `42P10 Distributed key cannot
                // be updated in the current version`. `ON CONFLICT (id)` already keeps the key
                // at its stored value, so the column is dropped from the update payload instead
                // of being assigned to itself.
                let update = InsertUpdateSafekeeperUpdate::from(&bind);

                let inserted_updated = diesel::insert_into(safekeepers)
                    .values(&bind)
                    .on_conflict(id)
                    .do_update()
                    .set(&update)
                    .execute(conn)
                    .await?;

                if inserted_updated != 1 {
                    return Err(DatabaseError::Logical(format!(
                        "unexpected number of rows ({inserted_updated})"
                    )));
                }

                Ok(())
            })
        })
        .await
    }

    pub(crate) async fn set_safekeeper_scheduling_policy(
        &self,
        id_: i64,
        scheduling_policy_: SkSchedulingPolicy,
    ) -> Result<(), DatabaseError> {
        use crate::schema::safekeepers::dsl::*;

        self.with_measured_conn(
            DatabaseOperation::SetSafekeeperSchedulingPolicy,
            move |conn| {
                Box::pin(async move {
                    #[derive(Insertable, AsChangeset)]
                    #[diesel(table_name = crate::schema::safekeepers)]
                    struct UpdateSkSchedulingPolicy<'a> {
                        id: i64,
                        scheduling_policy: &'a str,
                    }
                    let scheduling_policy_ = String::from(scheduling_policy_);

                    let rows_affected = diesel::update(safekeepers.filter(id.eq(id_)))
                        .set(scheduling_policy.eq(scheduling_policy_))
                        .execute(conn)
                        .await?;

                    if rows_affected != 1 {
                        return Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({rows_affected})",
                        )));
                    }

                    Ok(())
                })
            },
        )
        .await
    }

    /// Activate the given safekeeper, ensuring that there is no TOCTOU.
    /// Returns `Some` if the safekeeper has indeed been activating (or already active). Other states return `None`.
    pub(crate) async fn activate_safekeeper(&self, id_: i64) -> Result<Option<()>, DatabaseError> {
        use crate::schema::safekeepers::dsl::*;

        self.with_measured_conn(DatabaseOperation::ActivateSafekeeper, move |conn| {
            Box::pin(async move {
                #[derive(Insertable, AsChangeset)]
                #[diesel(table_name = crate::schema::safekeepers)]
                struct UpdateSkSchedulingPolicy<'a> {
                    id: i64,
                    scheduling_policy: &'a str,
                }
                let scheduling_policy_active = String::from(SkSchedulingPolicy::Active);
                let scheduling_policy_activating = String::from(SkSchedulingPolicy::Activating);

                let rows_affected = diesel::update(
                    safekeepers.filter(id.eq(id_)).filter(
                        scheduling_policy
                            .eq(scheduling_policy_activating)
                            .or(scheduling_policy.eq(&scheduling_policy_active)),
                    ),
                )
                .set(scheduling_policy.eq(&scheduling_policy_active))
                .execute(conn)
                .await?;

                if rows_affected == 0 {
                    return Ok(Some(()));
                }
                if rows_affected != 1 {
                    return Err(DatabaseError::Logical(format!(
                        "unexpected number of rows ({rows_affected})",
                    )));
                }

                Ok(Some(()))
            })
        })
        .await
    }

    /// Persist timeline. Returns if the timeline was newly inserted. If it wasn't, we haven't done any writes.
    pub(crate) async fn insert_timeline(&self, entry: TimelinePersistence) -> DatabaseResult<bool> {
        use crate::schema::timelines;

        let entry = &entry;
        self.with_measured_conn(DatabaseOperation::InsertTimeline, move |conn| {
            Box::pin(async move {
                let inserted_updated = diesel::insert_into(timelines::table)
                    .values(entry)
                    .on_conflict((timelines::tenant_id, timelines::timeline_id))
                    .do_nothing()
                    .execute(conn)
                    .await?;

                match inserted_updated {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(DatabaseError::Logical(format!(
                        "unexpected number of rows ({inserted_updated})"
                    ))),
                }
            })
        })
        .await
    }

    /// Update an already present timeline.
    /// VERY UNSAFE FUNCTION: this overrides in-progress migrations. Don't use this unless neccessary.
    pub(crate) async fn update_timeline_unsafe(
        &self,
        entry: TimelineUpdate,
    ) -> DatabaseResult<bool> {
        use crate::schema::timelines;

        let entry = &entry;
        self.with_measured_conn(DatabaseOperation::UpdateTimeline, move |conn| {
            Box::pin(async move {
                // Only the mutable columns are assigned: `tenant_id` and `timeline_id` are
                // equality filters here (and the hash distribution keys of `timelines`), and
                // GaussDB rejects any statement that assigns a distribution key with `42P10
                // Distributed key cannot be updated in the current version`.
                let inserted_updated = diesel::update(timelines::table)
                    .filter(timelines::tenant_id.eq(&entry.tenant_id))
                    .filter(timelines::timeline_id.eq(&entry.timeline_id))
                    .set((
                        timelines::start_lsn.eq(entry.start_lsn),
                        timelines::sk_set.eq(entry.sk_set.clone()),
                        timelines::new_sk_set.eq(entry.new_sk_set.clone()),
                    ))
                    .execute(conn)
                    .await?;

                match inserted_updated {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(DatabaseError::Logical(format!(
                        "unexpected number of rows ({inserted_updated})"
                    ))),
                }
            })
        })
        .await
    }

    /// Update timeline membership configuration in the database.
    /// Perform a compare-and-swap (CAS) operation on the timeline's generation.
    /// The `new_generation` must be the next (+1) generation after the one in the database.
    /// Also inserts reconcile_requests to safekeeper_timeline_pending_ops table in the same
    /// transaction.
    pub(crate) async fn update_timeline_membership(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
        new_generation: SafekeeperGeneration,
        sk_set: &[NodeId],
        new_sk_set: Option<&[NodeId]>,
        reconcile_requests: &[TimelinePendingOpPersistence],
    ) -> DatabaseResult<()> {
        use crate::schema::safekeeper_timeline_pending_ops as stpo;
        use crate::schema::timelines;
        use diesel::query_dsl::methods::FilterDsl;

        let prev_generation = new_generation.previous().unwrap();

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        self.with_measured_conn(DatabaseOperation::UpdateTimelineMembership, move |conn| {
            Box::pin(async move {
                let updated = diesel::update(timelines::table)
                    .filter(timelines::tenant_id.eq(&tenant_id.to_string()))
                    .filter(timelines::timeline_id.eq(&timeline_id.to_string()))
                    .filter(timelines::generation.eq(prev_generation.into_inner() as i32))
                    .set((
                        timelines::generation.eq(new_generation.into_inner() as i32),
                        timelines::sk_set
                            .eq(sk_set.iter().map(|id| id.0 as i64).collect::<Vec<_>>()),
                        timelines::new_sk_set.eq(new_sk_set
                            .map(|set| set.iter().map(|id| id.0 as i64).collect::<Vec<_>>())),
                    ))
                    .execute(conn)
                    .await?;

                match updated {
                    0 => {
                        // TODO(diko): It makes sense to select the current generation
                        // and include it in the error message for better debuggability.
                        return Err(DatabaseError::Cas(
                            "Failed to update membership configuration".to_string(),
                        ));
                    }
                    1 => {}
                    _ => {
                        return Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({updated})"
                        )));
                    }
                };

                for req in reconcile_requests {
                    // The conflict target covers the distribution key columns, so they are left
                    // out of the SET list: GaussDB rejects assigning distribution keys in
                    // `DO UPDATE` with `42P10 Distributed key cannot be updated in the current
                    // version`, and on PostgreSQL assigning them to `excluded.*` was a no-op.
                    let inserted_updated = diesel::insert_into(stpo::table)
                        .values(req)
                        .on_conflict((stpo::tenant_id, stpo::timeline_id, stpo::sk_id))
                        .do_update()
                        .set((
                            stpo::generation.eq(req.generation),
                            stpo::op_kind.eq(req.op_kind),
                        ))
                        .filter(stpo::generation.lt(req.generation))
                        .execute(conn)
                        .await?;

                    if inserted_updated > 1 {
                        return Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({inserted_updated})"
                        )));
                    }
                }

                Ok(())
            })
        })
        .await
    }

    /// Update the cplane notified generation for a timeline.
    /// Perform a compare-and-swap (CAS) operation on the timeline's cplane notified generation.
    /// The update will fail if the specified generation is less than the cplane notified generation
    /// in the database.
    pub(crate) async fn update_cplane_notified_generation(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
        generation: SafekeeperGeneration,
    ) -> DatabaseResult<()> {
        use crate::schema::timelines::dsl;

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        self.with_measured_conn(
            DatabaseOperation::UpdateCplaneNotifiedGeneration,
            move |conn| {
                Box::pin(async move {
                    let updated = diesel::update(dsl::timelines)
                        .filter(dsl::tenant_id.eq(&tenant_id.to_string()))
                        .filter(dsl::timeline_id.eq(&timeline_id.to_string()))
                        .filter(dsl::cplane_notified_generation.le(generation.into_inner() as i32))
                        .set(dsl::cplane_notified_generation.eq(generation.into_inner() as i32))
                        .execute(conn)
                        .await?;

                    match updated {
                        0 => Err(DatabaseError::Cas(
                            "Failed to update cplane notified generation".to_string(),
                        )),
                        1 => Ok(()),
                        _ => Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({updated})"
                        ))),
                    }
                })
            },
        )
        .await
    }

    /// Update the sk set notified generation for a timeline.
    /// Perform a compare-and-swap (CAS) operation on the timeline's sk set notified generation.
    /// The update will fail if the specified generation is less than the sk set notified generation
    /// in the database.
    pub(crate) async fn update_sk_set_notified_generation(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
        generation: SafekeeperGeneration,
    ) -> DatabaseResult<()> {
        use crate::schema::timelines::dsl;

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        self.with_measured_conn(
            DatabaseOperation::UpdateSkSetNotifiedGeneration,
            move |conn| {
                Box::pin(async move {
                    let updated = diesel::update(dsl::timelines)
                        .filter(dsl::tenant_id.eq(&tenant_id.to_string()))
                        .filter(dsl::timeline_id.eq(&timeline_id.to_string()))
                        .filter(dsl::sk_set_notified_generation.le(generation.into_inner() as i32))
                        .set(dsl::sk_set_notified_generation.eq(generation.into_inner() as i32))
                        .execute(conn)
                        .await?;

                    match updated {
                        0 => Err(DatabaseError::Cas(
                            "Failed to update sk set notified generation".to_string(),
                        )),
                        1 => Ok(()),
                        _ => Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({updated})"
                        ))),
                    }
                })
            },
        )
        .await
    }

    /// Load timeline from db. Returns `None` if not present.
    pub(crate) async fn get_timeline(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
    ) -> DatabaseResult<Option<TimelinePersistence>> {
        use crate::schema::timelines::dsl;

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        let timeline_from_db = self
            .with_measured_conn(DatabaseOperation::GetTimeline, move |conn| {
                Box::pin(async move {
                    let mut from_db: Vec<TimelineFromDb> = dsl::timelines
                        .filter(
                            dsl::tenant_id
                                .eq(&tenant_id.to_string())
                                .and(dsl::timeline_id.eq(&timeline_id.to_string())),
                        )
                        .load(conn)
                        .await?;
                    if from_db.is_empty() {
                        return Ok(None);
                    }
                    if from_db.len() != 1 {
                        return Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({})",
                            from_db.len()
                        )));
                    }

                    Ok(Some(from_db.pop().unwrap().into_persistence()))
                })
            })
            .await?;

        Ok(timeline_from_db)
    }

    /// Set `delete_at` for the given timeline
    pub(crate) async fn timeline_set_deleted_at(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
    ) -> DatabaseResult<()> {
        use crate::schema::timelines;

        let deletion_time = chrono::Local::now().to_utc();
        self.with_measured_conn(DatabaseOperation::InsertTimeline, move |conn| {
            Box::pin(async move {
                let updated = diesel::update(timelines::table)
                    .filter(timelines::tenant_id.eq(tenant_id.to_string()))
                    .filter(timelines::timeline_id.eq(timeline_id.to_string()))
                    .set(timelines::deleted_at.eq(Some(deletion_time)))
                    .execute(conn)
                    .await?;

                match updated {
                    0 => Ok(()),
                    1 => Ok(()),
                    _ => Err(DatabaseError::Logical(format!(
                        "unexpected number of rows ({updated})"
                    ))),
                }
            })
        })
        .await
    }

    /// Load timeline from db. Returns `None` if not present.
    ///
    /// Only works if `deleted_at` is set, so you should call [`Self::timeline_set_deleted_at`] before.
    pub(crate) async fn delete_timeline(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
    ) -> DatabaseResult<()> {
        use crate::schema::timelines::dsl;

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        self.with_measured_conn(DatabaseOperation::GetTimeline, move |conn| {
            Box::pin(async move {
                diesel::delete(dsl::timelines)
                    .filter(dsl::tenant_id.eq(&tenant_id.to_string()))
                    .filter(dsl::timeline_id.eq(&timeline_id.to_string()))
                    .filter(dsl::deleted_at.is_not_null())
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await?;

        Ok(())
    }

    /// Loads a list of all timelines from database.
    pub(crate) async fn list_timelines_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> DatabaseResult<Vec<TimelinePersistence>> {
        use crate::schema::timelines::dsl;

        let tenant_id = &tenant_id;
        let timelines = self
            .with_measured_conn(DatabaseOperation::GetTimeline, move |conn| {
                Box::pin(async move {
                    let timelines: Vec<TimelineFromDb> = dsl::timelines
                        .filter(dsl::tenant_id.eq(&tenant_id.to_string()))
                        .load(conn)
                        .await?;
                    Ok(timelines)
                })
            })
            .await?;

        let timelines = timelines
            .into_iter()
            .map(TimelineFromDb::into_persistence)
            .collect();
        Ok(timelines)
    }

    /// Persist pending op. Returns if it was newly inserted. If it wasn't, we haven't done any writes.
    pub(crate) async fn insert_pending_op(
        &self,
        entry: TimelinePendingOpPersistence,
    ) -> DatabaseResult<bool> {
        use crate::schema::safekeeper_timeline_pending_ops as skpo;
        // This overrides the `filter` fn used in other functions, so contain the mayhem via a function-local use
        use diesel::query_dsl::methods::FilterDsl;

        let entry = &entry;
        self.with_measured_conn(DatabaseOperation::InsertTimelineReconcile, move |conn| {
            Box::pin(async move {
                // For simplicity it makes sense to keep only the last operation
                // per (tenant, timeline, sk) tuple: if we migrated a timeline
                // from node and adding it back it is not necessary to remove
                // data on it. Hence, generation is not part of primary key and
                // we override any rows with lower generations here.
                // See `update_timeline_membership`: the conflict target already pins the
                // distribution key columns, so they must stay out of the SET list.
                let inserted_updated = diesel::insert_into(skpo::table)
                    .values(entry)
                    .on_conflict((skpo::tenant_id, skpo::timeline_id, skpo::sk_id))
                    .do_update()
                    .set((
                        skpo::generation.eq(entry.generation),
                        skpo::op_kind.eq(entry.op_kind),
                    ))
                    .filter(skpo::generation.lt(entry.generation))
                    .execute(conn)
                    .await?;

                match inserted_updated {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(DatabaseError::Logical(format!(
                        "unexpected number of rows ({inserted_updated})"
                    ))),
                }
            })
        })
        .await
    }
    /// Remove persisted pending op.
    pub(crate) async fn remove_pending_op(
        &self,
        tenant_id: TenantId,
        timeline_id: Option<TimelineId>,
        sk_id: NodeId,
        generation: u32,
    ) -> DatabaseResult<()> {
        use crate::schema::safekeeper_timeline_pending_ops::dsl;

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        self.with_measured_conn(DatabaseOperation::RemoveTimelineReconcile, move |conn| {
            let timeline_id_str = timeline_id.map(|tid| tid.to_string()).unwrap_or_default();
            Box::pin(async move {
                diesel::delete(dsl::safekeeper_timeline_pending_ops)
                    .filter(dsl::tenant_id.eq(tenant_id.to_string()))
                    .filter(dsl::timeline_id.eq(timeline_id_str))
                    .filter(dsl::sk_id.eq(sk_id.0 as i64))
                    .filter(dsl::generation.eq(generation as i32))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// Load pending operations from db, joined together with timeline data.
    pub(crate) async fn list_pending_ops_with_timelines(
        &self,
    ) -> DatabaseResult<Vec<(TimelinePendingOpPersistence, Option<TimelinePersistence>)>> {
        use crate::schema::safekeeper_timeline_pending_ops::dsl;
        use crate::schema::timelines;

        let timeline_from_db = self
            .with_measured_conn(
                DatabaseOperation::ListTimelineReconcileStartup,
                move |conn| {
                    Box::pin(async move {
                        let from_db: Vec<(TimelinePendingOpPersistence, Option<TimelineFromDb>)> =
                            dsl::safekeeper_timeline_pending_ops
                                .left_join(
                                    timelines::table.on(timelines::tenant_id
                                        .eq(dsl::tenant_id)
                                        .and(timelines::timeline_id.eq(dsl::timeline_id))),
                                )
                                .select((
                                    TimelinePendingOpPersistence::as_select(),
                                    Option::<TimelineFromDb>::as_select(),
                                ))
                                .load(conn)
                                .await?;
                        Ok(from_db)
                    })
                },
            )
            .await?;

        Ok(timeline_from_db
            .into_iter()
            .map(|(op, tl_opt)| (op, tl_opt.map(|tl_opt| tl_opt.into_persistence())))
            .collect())
    }
    /// List pending operations for a given timeline (including tenant-global ones)
    pub(crate) async fn list_pending_ops_for_timeline(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
    ) -> DatabaseResult<Vec<TimelinePendingOpPersistence>> {
        use crate::schema::safekeeper_timeline_pending_ops::dsl;

        let timelines_from_db = self
            .with_measured_conn(DatabaseOperation::ListTimelineReconcile, move |conn| {
                Box::pin(async move {
                    let from_db: Vec<TimelinePendingOpPersistence> =
                        dsl::safekeeper_timeline_pending_ops
                            .filter(dsl::tenant_id.eq(tenant_id.to_string()))
                            .filter(
                                dsl::timeline_id
                                    .eq(timeline_id.to_string())
                                    .or(dsl::timeline_id.eq("")),
                            )
                            .load(conn)
                            .await?;
                    Ok(from_db)
                })
            })
            .await?;

        Ok(timelines_from_db)
    }

    /// Delete all pending ops for the given timeline.
    ///
    /// Use this only at timeline deletion, otherwise use generation based APIs
    pub(crate) async fn remove_pending_ops_for_timeline(
        &self,
        tenant_id: TenantId,
        timeline_id: Option<TimelineId>,
    ) -> DatabaseResult<()> {
        use crate::schema::safekeeper_timeline_pending_ops::dsl;

        let tenant_id = &tenant_id;
        let timeline_id = &timeline_id;
        self.with_measured_conn(DatabaseOperation::RemoveTimelineReconcile, move |conn| {
            let timeline_id_str = timeline_id.map(|tid| tid.to_string()).unwrap_or_default();
            Box::pin(async move {
                diesel::delete(dsl::safekeeper_timeline_pending_ops)
                    .filter(dsl::tenant_id.eq(tenant_id.to_string()))
                    .filter(dsl::timeline_id.eq(timeline_id_str))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .await?;

        Ok(())
    }

    pub(crate) async fn insert_timeline_import(
        &self,
        import: TimelineImportPersistence,
    ) -> DatabaseResult<bool> {
        self.with_measured_conn(DatabaseOperation::InsertTimelineImport, move |conn| {
            Box::pin({
                let import = import.clone();
                async move {
                    let inserted = diesel::insert_into(crate::schema::timeline_imports::table)
                        .values(import)
                        .execute(conn)
                        .await?;
                    Ok(inserted == 1)
                }
            })
        })
        .await
    }

    pub(crate) async fn list_timeline_imports(&self) -> DatabaseResult<Vec<TimelineImport>> {
        use crate::schema::timeline_imports::dsl;
        let persistent = self
            .with_measured_conn(DatabaseOperation::ListTimelineImports, move |conn| {
                Box::pin(async move {
                    let from_db: Vec<TimelineImportPersistence> =
                        dsl::timeline_imports.load(conn).await?;
                    Ok(from_db)
                })
            })
            .await?;

        let imports: Result<Vec<TimelineImport>, _> = persistent
            .into_iter()
            .map(TimelineImport::from_persistent)
            .collect();
        match imports {
            Ok(ok) => Ok(ok.into_iter().collect()),
            Err(err) => Err(DatabaseError::Logical(format!(
                "failed to deserialize import: {err}"
            ))),
        }
    }

    pub(crate) async fn get_timeline_import(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
    ) -> DatabaseResult<Option<TimelineImport>> {
        use crate::schema::timeline_imports::dsl;
        let persistent_import = self
            .with_measured_conn(DatabaseOperation::ListTimelineImports, move |conn| {
                Box::pin(async move {
                    let mut from_db: Vec<TimelineImportPersistence> = dsl::timeline_imports
                        .filter(dsl::tenant_id.eq(tenant_id.to_string()))
                        .filter(dsl::timeline_id.eq(timeline_id.to_string()))
                        .load(conn)
                        .await?;

                    if from_db.len() > 1 {
                        return Err(DatabaseError::Logical(format!(
                            "unexpected number of rows ({})",
                            from_db.len()
                        )));
                    }

                    Ok(from_db.pop())
                })
            })
            .await?;

        persistent_import
            .map(TimelineImport::from_persistent)
            .transpose()
            .map_err(|err| DatabaseError::Logical(format!("failed to deserialize import: {err}")))
    }

    pub(crate) async fn delete_timeline_import(
        &self,
        tenant_id: TenantId,
        timeline_id: TimelineId,
    ) -> DatabaseResult<()> {
        use crate::schema::timeline_imports::dsl;

        self.with_measured_conn(DatabaseOperation::DeleteTimelineImport, move |conn| {
            Box::pin(async move {
                diesel::delete(crate::schema::timeline_imports::table)
                    .filter(
                        dsl::tenant_id
                            .eq(tenant_id.to_string())
                            .and(dsl::timeline_id.eq(timeline_id.to_string())),
                    )
                    .execute(conn)
                    .await?;

                Ok(())
            })
        })
        .await
    }

    /// Idempotently update the status of one shard for an ongoing timeline import
    ///
    /// If the update was persisted to the database, then the current state of the
    /// import is returned to the caller. In case of logical errors a bespoke
    /// [`TimelineImportUpdateError`] instance is returned. Other database errors
    /// are covered by the outer [`DatabaseError`].
    pub(crate) async fn update_timeline_import(
        &self,
        tenant_shard_id: TenantShardId,
        timeline_id: TimelineId,
        shard_status: ShardImportStatus,
    ) -> DatabaseResult<Result<Option<TimelineImport>, TimelineImportUpdateError>> {
        use crate::schema::timeline_imports::dsl;

        self.with_measured_conn(DatabaseOperation::UpdateTimelineImport, move |conn| {
            Box::pin({
                let shard_status = shard_status.clone();
                async move {
                    // Load the current state from the database
                    let mut from_db: Vec<TimelineImportPersistence> = dsl::timeline_imports
                        .filter(
                            dsl::tenant_id
                                .eq(tenant_shard_id.tenant_id.to_string())
                                .and(dsl::timeline_id.eq(timeline_id.to_string())),
                        )
                        .load(conn)
                        .await?;

                    assert!(from_db.len() <= 1);

                    let mut status = match from_db.pop() {
                        Some(some) => TimelineImport::from_persistent(some).unwrap(),
                        None => {
                            return Ok(Err(TimelineImportUpdateError::ImportNotFound {
                                tenant_id: tenant_shard_id.tenant_id,
                                timeline_id,
                            }));
                        }
                    };

                    // Perform the update in-memory
                    let follow_up = match status.update(tenant_shard_id.to_index(), shard_status) {
                        Ok(ok) => ok,
                        Err(err) => {
                            return Ok(Err(err));
                        }
                    };

                    let new_persistent = status.to_persistent();

                    // Write back if required (in the same transaction)
                    match follow_up {
                        TimelineImportUpdateFollowUp::Persist => {
                            let updated = diesel::update(dsl::timeline_imports)
                                .filter(
                                    dsl::tenant_id
                                        .eq(tenant_shard_id.tenant_id.to_string())
                                        .and(dsl::timeline_id.eq(timeline_id.to_string())),
                                )
                                .set(dsl::shard_statuses.eq(new_persistent.shard_statuses))
                                .execute(conn)
                                .await?;

                            if updated != 1 {
                                return Ok(Err(TimelineImportUpdateError::ImportNotFound {
                                    tenant_id: tenant_shard_id.tenant_id,
                                    timeline_id,
                                }));
                            }

                            Ok(Ok(Some(status)))
                        }
                        TimelineImportUpdateFollowUp::None => Ok(Ok(None)),
                    }
                }
            })
        })
        .await
    }

    pub(crate) async fn is_tenant_importing_timeline(
        &self,
        tenant_id: TenantId,
    ) -> DatabaseResult<bool> {
        use crate::schema::timeline_imports::dsl;
        self.with_measured_conn(DatabaseOperation::IsTenantImportingTimeline, move |conn| {
            Box::pin(async move {
                let imports: i64 = dsl::timeline_imports
                    .filter(dsl::tenant_id.eq(tenant_id.to_string()))
                    .count()
                    .get_result(conn)
                    .await?;

                Ok(imports > 0)
            })
        })
        .await
    }
}

pub(crate) fn load_certs() -> anyhow::Result<Arc<rustls::RootCertStore>> {
    let der_certs = rustls_native_certs::load_native_certs();

    if !der_certs.errors.is_empty() {
        anyhow::bail!("could not parse certificates: {:?}", der_certs.errors);
    }

    let mut store = rustls::RootCertStore::empty();
    store.add_parsable_certificates(der_certs.certs);
    Ok(Arc::new(store))
}

#[derive(Debug)]
/// A verifier that accepts all certificates (but logs an error still)
struct AcceptAll(Arc<WebPkiServerVerifier>);
impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let r =
            self.0
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
        if let Err(err) = r {
            tracing::info!(
                ?server_name,
                "ignoring db connection TLS validation error: {err:?}"
            );
            return Ok(ServerCertVerified::assertion());
        }
        r
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// Loads the root certificates and constructs a client config suitable for connecting.
/// This function is blocking.
fn client_config_with_root_certs() -> anyhow::Result<rustls::ClientConfig> {
    let client_config =
        rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring should support the default protocol versions");
    static DO_CERT_CHECKS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let do_cert_checks =
        DO_CERT_CHECKS.get_or_init(|| std::env::var("STORCON_DB_CERT_CHECKS").is_ok());
    Ok(if *do_cert_checks {
        client_config
            .with_root_certificates(load_certs()?)
            .with_no_client_auth()
    } else {
        let verifier = AcceptAll(
            WebPkiServerVerifier::builder_with_provider(
                load_certs()?,
                Arc::new(ring::default_provider()),
            )
            .build()?,
        );
        client_config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    })
}

/// Per-session `statement_timeout` applied to every pooled connection, in
/// milliseconds.  `0` means "not configured", which preserves the historical
/// behaviour (no statement timeout, i.e. a hung query blocks a pool slot forever).
static STATEMENT_TIMEOUT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Configure the per-session `statement_timeout` that is applied to every pooled
/// connection when it is established.  Must be called before the pool is created;
/// connections opened before the call keep the old setting.
///
/// This is applied on top of whatever the server/role default is, and is
/// intentionally session-scoped (`SET`, not `SET LOCAL`) so that every statement the
/// storage controller runs on that connection is bounded.
pub fn set_statement_timeout(timeout: Option<Duration>) {
    let ms = timeout
        .map(|t| t.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    STATEMENT_TIMEOUT_MS.store(ms, std::sync::atomic::Ordering::Relaxed);
    if ms > 0 {
        tracing::info!(
            statement_timeout_ms = ms,
            "configured database statement_timeout"
        );
    }
}

/// Apply the configured per-session settings to a freshly established connection.
async fn apply_session_settings(conn: &mut AsyncPgConnection) -> ConnectionResult<()> {
    // Fully qualified on purpose: `diesel_async::RunQueryDsl` is imported in this
    // module and its `load` takes `self` **by value**, so plain method syntax
    // `STATEMENT_TIMEOUT_MS.load(order)` resolves to the trait method (taking the
    // `Ordering` as the *connection*) instead of the inherent `AtomicU64::load`.
    let ms = std::sync::atomic::AtomicU64::load(
        &STATEMENT_TIMEOUT_MS,
        std::sync::atomic::Ordering::Relaxed,
    );
    if ms == 0 {
        return Ok(());
    }
    diesel::sql_query(format!("SET statement_timeout = {ms}"))
        .execute(conn)
        .await
        .map_err(|e| {
            ConnectionError::BadConnection(format!("failed to apply statement_timeout: {e}"))
        })?;
    Ok(())
}

fn establish_connection_rustls(config: &str) -> BoxFuture<ConnectionResult<AsyncPgConnection>> {
    let config = config.to_string();
    let fut = async move {
        // If CSMS-based password resolution is enabled, fetch the latest
        // password from DEW CSMS (cached for ~5 minutes) and substitute it
        // into the URL template. This enables automatic RDS password rotation
        // without restarting the storage-controller: each new connection
        // opened by the pool (every ~60s max lifetime) uses the freshest
        // password. If CSMS is not enabled, fall through to the original
        // config string, preserving backward compatibility.
        let connstr = if crate::lakebase_csms::csms_enabled() {
            match crate::lakebase_csms::resolve_database_url().await {
                Ok(url) => {
                    tracing::debug!("Using CSMS-resolved database URL");
                    url
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to resolve database URL from CSMS ({e:#}); falling back to the configured database URL"
                    );
                    config.clone()
                }
            }
        } else {
            config.clone()
        };

        // We first set up the way we want rustls to work.
        let rustls_config = client_config_with_root_certs()
            .map_err(|err| ConnectionError::BadConnection(format!("{err:?}")))?;
        let tls = tokio_postgres_rustls::MakeRustlsConnect::new(rustls_config);
        let connect_result = tokio_postgres::connect(&connstr, tls).await;

        // If the connection failed with the (possibly cached) password, and
        // CSMS is enabled, invalidate the cache and retry once with a freshly
        // fetched password. This handles the RDS password-rotation window
        // where DEW rotated the password but our cache still holds the old
        // one — mirroring the OBS "fail fast, re-fetch" behaviour.
        if let Err(e) = &connect_result {
            if crate::lakebase_csms::csms_enabled() {
                tracing::warn!(
                    "Connection failed ({e}); invalidating CSMS cache and retrying with fresh password"
                );
                crate::lakebase_csms::invalidate_cache();
                match crate::lakebase_csms::resolve_database_url().await {
                    Ok(fresh_url) => {
                        let rustls_config = client_config_with_root_certs()
                            .map_err(|err| ConnectionError::BadConnection(format!("{err:?}")))?;
                        let tls = tokio_postgres_rustls::MakeRustlsConnect::new(rustls_config);
                        let (client, conn) = tokio_postgres::connect(&fresh_url, tls)
                            .await
                            .map_err(|e| ConnectionError::BadConnection(e.to_string()))?;
                        let mut pg_conn =
                            AsyncPgConnection::try_from_client_and_connection(client, conn).await?;
                        apply_session_settings(&mut pg_conn).await?;
                        return Ok(pg_conn);
                    }
                    Err(refresh_err) => {
                        tracing::error!(
                            "Failed to resolve fresh database URL from CSMS after connection failure ({refresh_err:#})"
                        );
                    }
                }
            }
        }

        match connect_result {
            Ok((client, conn)) => {
                let mut pg_conn =
                    AsyncPgConnection::try_from_client_and_connection(client, conn).await?;
                apply_session_settings(&mut pg_conn).await?;
                Ok(pg_conn)
            }
            Err(e) => Err(ConnectionError::BadConnection(e.to_string())),
        }
    };
    fut.boxed()
}

#[cfg_attr(test, test)]
fn test_config_debug_censors_password() {
    let has_pw =
        "host=/var/lib/postgresql,localhost port=1234 user=specialuser password='NOT ALLOWED TAG'";
    let has_pw_cfg = has_pw.parse::<tokio_postgres::Config>().unwrap();
    assert!(format!("{has_pw_cfg:?}").contains("specialuser"));
    // Ensure that the password is not leaked by the debug impl
    assert!(!format!("{has_pw_cfg:?}").contains("NOT ALLOWED TAG"));
}

fn log_postgres_connstr_info(config_str: &str) -> anyhow::Result<()> {
    let config = config_str
        .parse::<tokio_postgres::Config>()
        .map_err(|_e| anyhow::anyhow!("Couldn't parse config str"))?;
    // We use debug formatting here, and use a unit test to ensure that we don't leak the password.
    // To make extra sure the test gets ran, run it every time the function is called
    // (this is rather cold code, we can afford it).
    #[cfg(not(test))]
    test_config_debug_censors_password();
    tracing::info!("database connection config: {config:?}");
    Ok(())
}

/// Parts of [`crate::tenant_shard::TenantShard`] that are stored durably
#[derive(
    QueryableByName, Queryable, Selectable, Insertable, Serialize, Deserialize, Clone, Eq, PartialEq,
)]
#[diesel(table_name = crate::schema::tenant_shards)]
pub(crate) struct TenantShardPersistence {
    #[serde(default)]
    pub(crate) tenant_id: String,
    #[serde(default)]
    pub(crate) shard_number: i32,
    #[serde(default)]
    pub(crate) shard_count: i32,
    #[serde(default)]
    pub(crate) shard_stripe_size: i32,

    // Latest generation number: next time we attach, increment this
    // and use the incremented number when attaching.
    //
    // Generation is only None when first onboarding a tenant, where it may
    // be in PlacementPolicy::Secondary and therefore have no valid generation state.
    pub(crate) generation: Option<i32>,

    // Currently attached pageserver
    #[serde(rename = "pageserver")]
    pub(crate) generation_pageserver: Option<i64>,

    #[serde(default)]
    pub(crate) placement_policy: String,
    #[serde(default)]
    pub(crate) splitting: SplitState,
    #[serde(default)]
    pub(crate) config: String,
    #[serde(default)]
    pub(crate) scheduling_policy: String,

    // Hint that we should attempt to schedule this tenant shard the given
    // availability zone in order to minimise the chances of cross-AZ communication
    // with compute.
    pub(crate) preferred_az_id: Option<String>,
}

impl TenantShardPersistence {
    fn get_shard_count(&self) -> Result<ShardCount, ShardConfigError> {
        self.shard_count
            .try_into()
            .map(ShardCount)
            .map_err(|_| ShardConfigError::InvalidCount)
    }

    fn get_shard_number(&self) -> Result<ShardNumber, ShardConfigError> {
        self.shard_number
            .try_into()
            .map(ShardNumber)
            .map_err(|_| ShardConfigError::InvalidNumber)
    }

    fn get_stripe_size(&self) -> Result<ShardStripeSize, ShardConfigError> {
        self.shard_stripe_size
            .try_into()
            .map(ShardStripeSize)
            .map_err(|_| ShardConfigError::InvalidStripeSize)
    }

    pub(crate) fn get_shard_identity(&self) -> Result<ShardIdentity, ShardConfigError> {
        if self.shard_count == 0 {
            // NB: carry over the stripe size from the persisted record, to avoid consistency check
            // failures if the persisted value differs from the default stripe size. The stripe size
            // doesn't really matter for unsharded tenants anyway.
            Ok(ShardIdentity::unsharded_with_stripe_size(
                self.get_stripe_size()?,
            ))
        } else {
            Ok(ShardIdentity::new(
                self.get_shard_number()?,
                self.get_shard_count()?,
                self.get_stripe_size()?,
            )?)
        }
    }

    pub(crate) fn get_tenant_shard_id(&self) -> anyhow::Result<TenantShardId> {
        Ok(TenantShardId {
            tenant_id: TenantId::from_str(self.tenant_id.as_str())?,
            shard_number: self.get_shard_number()?,
            shard_count: self.get_shard_count()?,
        })
    }
}

/// Parts of [`crate::node::Node`] that are stored durably
#[derive(Serialize, Deserialize, Queryable, Selectable, Insertable, Eq, PartialEq)]
#[diesel(table_name = crate::schema::nodes)]
pub(crate) struct NodePersistence {
    pub(crate) node_id: i64,
    pub(crate) scheduling_policy: String,
    pub(crate) listen_http_addr: String,
    pub(crate) listen_http_port: i32,
    pub(crate) listen_pg_addr: String,
    pub(crate) listen_pg_port: i32,
    pub(crate) availability_zone_id: String,
    pub(crate) listen_https_port: Option<i32>,
    pub(crate) lifecycle: String,
    pub(crate) listen_grpc_addr: Option<String>,
    pub(crate) listen_grpc_port: Option<i32>,
}

/// Tenant metadata health status that are stored durably.
#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, Clone, Eq, PartialEq)]
#[diesel(table_name = crate::schema::metadata_health)]
pub(crate) struct MetadataHealthPersistence {
    #[serde(default)]
    pub(crate) tenant_id: String,
    #[serde(default)]
    pub(crate) shard_number: i32,
    #[serde(default)]
    pub(crate) shard_count: i32,

    pub(crate) healthy: bool,
    pub(crate) last_scrubbed_at: chrono::DateTime<chrono::Utc>,
}

impl MetadataHealthPersistence {
    pub fn new(
        tenant_shard_id: TenantShardId,
        healthy: bool,
        last_scrubbed_at: chrono::DateTime<chrono::Utc>,
    ) -> Self {
        let tenant_id = tenant_shard_id.tenant_id.to_string();
        let shard_number = tenant_shard_id.shard_number.0 as i32;
        let shard_count = tenant_shard_id.shard_count.literal() as i32;

        MetadataHealthPersistence {
            tenant_id,
            shard_number,
            shard_count,
            healthy,
            last_scrubbed_at,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn get_tenant_shard_id(&self) -> Result<TenantShardId, hex::FromHexError> {
        Ok(TenantShardId {
            tenant_id: TenantId::from_str(self.tenant_id.as_str())?,
            shard_number: ShardNumber(self.shard_number as u8),
            shard_count: ShardCount::new(self.shard_count as u8),
        })
    }
}

impl From<MetadataHealthPersistence> for MetadataHealthRecord {
    fn from(value: MetadataHealthPersistence) -> Self {
        MetadataHealthRecord {
            tenant_shard_id: value
                .get_tenant_shard_id()
                .expect("stored tenant id should be valid"),
            healthy: value.healthy,
            last_scrubbed_at: value.last_scrubbed_at,
        }
    }
}

#[derive(
    Serialize, Deserialize, Queryable, Selectable, Insertable, Eq, PartialEq, Debug, Clone,
)]
#[diesel(table_name = crate::schema::controllers)]
pub(crate) struct ControllerPersistence {
    pub(crate) address: String,
    pub(crate) started_at: chrono::DateTime<chrono::Utc>,
}

// What we store in the database
#[derive(Serialize, Deserialize, Queryable, Selectable, Eq, PartialEq, Debug, Clone)]
#[diesel(table_name = crate::schema::safekeepers)]
pub(crate) struct SafekeeperPersistence {
    pub(crate) id: i64,
    pub(crate) region_id: String,
    /// 1 is special, it means just created (not currently posted to storcon).
    /// Zero or negative is not really expected.
    /// Otherwise the number from `release-$(number_of_commits_on_branch)` tag.
    pub(crate) version: i64,
    pub(crate) host: String,
    pub(crate) port: i32,
    pub(crate) http_port: i32,
    pub(crate) availability_zone_id: String,
    pub(crate) scheduling_policy: SkSchedulingPolicyFromSql,
    pub(crate) https_port: Option<i32>,
}

/// Wrapper struct around [`SkSchedulingPolicy`] because both it and [`FromSql`] are from foreign crates,
/// and we don't want to make [`safekeeper_api`] depend on [`diesel`].
#[derive(Serialize, Deserialize, FromSqlRow, Eq, PartialEq, Debug, Copy, Clone)]
pub(crate) struct SkSchedulingPolicyFromSql(pub(crate) SkSchedulingPolicy);

impl From<SkSchedulingPolicy> for SkSchedulingPolicyFromSql {
    fn from(value: SkSchedulingPolicy) -> Self {
        SkSchedulingPolicyFromSql(value)
    }
}

impl FromSql<diesel::sql_types::VarChar, Pg> for SkSchedulingPolicyFromSql {
    fn from_sql(
        bytes: <Pg as diesel::backend::Backend>::RawValue<'_>,
    ) -> diesel::deserialize::Result<Self> {
        let bytes = bytes.as_bytes();
        match core::str::from_utf8(bytes) {
            Ok(s) => match SkSchedulingPolicy::from_str(s) {
                Ok(policy) => Ok(SkSchedulingPolicyFromSql(policy)),
                Err(e) => Err(format!("can't parse: {e}").into()),
            },
            Err(e) => Err(format!("invalid UTF-8 for scheduling policy: {e}").into()),
        }
    }
}

impl SafekeeperPersistence {
    pub(crate) fn from_upsert(
        upsert: SafekeeperUpsert,
        scheduling_policy: SkSchedulingPolicy,
    ) -> Self {
        crate::persistence::SafekeeperPersistence {
            id: upsert.id,
            region_id: upsert.region_id,
            version: upsert.version,
            host: upsert.host,
            port: upsert.port,
            http_port: upsert.http_port,
            https_port: upsert.https_port,
            availability_zone_id: upsert.availability_zone_id,
            scheduling_policy: SkSchedulingPolicyFromSql(scheduling_policy),
        }
    }
    pub(crate) fn as_describe_response(&self) -> Result<SafekeeperDescribeResponse, DatabaseError> {
        Ok(SafekeeperDescribeResponse {
            id: NodeId(self.id as u64),
            region_id: self.region_id.clone(),
            version: self.version,
            host: self.host.clone(),
            port: self.port,
            http_port: self.http_port,
            https_port: self.https_port,
            availability_zone_id: self.availability_zone_id.clone(),
            scheduling_policy: self.scheduling_policy.0,
        })
    }
}

/// What we expect from the upsert http api
#[derive(Serialize, Deserialize, Eq, PartialEq, Debug, Clone)]
pub(crate) struct SafekeeperUpsert {
    pub(crate) id: i64,
    pub(crate) region_id: String,
    /// 1 is special, it means just created (not currently posted to storcon).
    /// Zero or negative is not really expected.
    /// Otherwise the number from `release-$(number_of_commits_on_branch)` tag.
    pub(crate) version: i64,
    pub(crate) host: String,
    pub(crate) port: i32,
    /// The active flag will not be stored in the database and will be ignored.
    pub(crate) active: Option<bool>,
    pub(crate) http_port: i32,
    pub(crate) https_port: Option<i32>,
    pub(crate) availability_zone_id: String,
}

impl SafekeeperUpsert {
    fn as_insert_or_update(&self) -> anyhow::Result<InsertUpdateSafekeeper<'_>> {
        if self.version < 0 {
            anyhow::bail!("negative version: {}", self.version);
        }
        Ok(InsertUpdateSafekeeper {
            id: self.id,
            region_id: &self.region_id,
            version: self.version,
            host: &self.host,
            port: self.port,
            http_port: self.http_port,
            https_port: self.https_port,
            availability_zone_id: &self.availability_zone_id,
            // None means a wish to not update this column. We expose abilities to update it via other means.
            scheduling_policy: None,
        })
    }
}

#[derive(Insertable, AsChangeset)]
#[diesel(table_name = crate::schema::safekeepers)]
struct InsertUpdateSafekeeper<'a> {
    id: i64,
    region_id: &'a str,
    version: i64,
    host: &'a str,
    port: i32,
    http_port: i32,
    https_port: Option<i32>,
    availability_zone_id: &'a str,
    scheduling_policy: Option<&'a str>,
}

/// `InsertUpdateSafekeeper` without the distribution key, for the `DO UPDATE` half of the
/// upsert. GaussDB refuses to assign distribution key columns in a SET list, and on
/// PostgreSQL assigning the key to itself was a no-op anyway, so both backends share this
/// payload.
#[derive(AsChangeset)]
#[diesel(table_name = crate::schema::safekeepers)]
struct InsertUpdateSafekeeperUpdate<'a> {
    region_id: &'a str,
    version: i64,
    host: &'a str,
    port: i32,
    http_port: i32,
    https_port: Option<i32>,
    availability_zone_id: &'a str,
    scheduling_policy: Option<&'a str>,
}

impl<'a, 'b> From<&'b InsertUpdateSafekeeper<'a>> for InsertUpdateSafekeeperUpdate<'a> {
    fn from(v: &'b InsertUpdateSafekeeper<'a>) -> Self {
        Self {
            region_id: v.region_id,
            version: v.version,
            host: v.host,
            port: v.port,
            http_port: v.http_port,
            https_port: v.https_port,
            availability_zone_id: v.availability_zone_id,
            scheduling_policy: v.scheduling_policy,
        }
    }
}

/// `timelines.start_lsn` is `pg_lsn` on PostgreSQL and `BIGINT` on GaussDB; see
/// [`crate::portable_sql`] for why the SQL type declares no OID and for the
/// `FromSql`/`ToSql` impls.
#[derive(Serialize, Deserialize, FromSqlRow, AsExpression, Eq, PartialEq, Debug, Copy, Clone)]
#[diesel(sql_type = crate::portable_sql::PortableLsn)]
pub(crate) struct LsnWrapper(pub(crate) Lsn);

impl From<Lsn> for LsnWrapper {
    fn from(value: Lsn) -> Self {
        LsnWrapper(value)
    }
}

#[derive(Insertable, AsChangeset, Clone)]
#[diesel(table_name = crate::schema::timelines)]
pub(crate) struct TimelinePersistence {
    pub(crate) tenant_id: String,
    pub(crate) timeline_id: String,
    pub(crate) start_lsn: LsnWrapper,
    pub(crate) generation: i32,
    pub(crate) sk_set: Vec<i64>,
    pub(crate) new_sk_set: Option<Vec<i64>>,
    pub(crate) cplane_notified_generation: i32,
    pub(crate) deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    pub(crate) sk_set_notified_generation: i32,
}

/// This is separate from [TimelinePersistence] only because postgres allows NULLs
/// in arrays and there is no way to forbid that at schema level. Hence diesel
/// wants `sk_set` to be `Vec<Option<i64>>` instead of `Vec<i64>` for
/// Queryable/Selectable. It does however allow insertions without redundant
/// Option(s), so [TimelinePersistence] doesn't have them.
#[derive(Queryable, Selectable)]
#[diesel(table_name = crate::schema::timelines)]
pub(crate) struct TimelineFromDb {
    pub(crate) tenant_id: String,
    pub(crate) timeline_id: String,
    pub(crate) start_lsn: LsnWrapper,
    pub(crate) generation: i32,
    pub(crate) sk_set: Vec<Option<i64>>,
    pub(crate) new_sk_set: Option<Vec<Option<i64>>>,
    pub(crate) cplane_notified_generation: i32,
    pub(crate) deleted_at: Option<chrono::DateTime<chrono::Utc>>,
    pub(crate) sk_set_notified_generation: i32,
}

impl TimelineFromDb {
    fn into_persistence(self) -> TimelinePersistence {
        // We should never encounter null entries in the sets, but we need to filter them out.
        // There is no way to forbid this in the schema that diesel recognizes (to our knowledge).
        let sk_set = self.sk_set.into_iter().flatten().collect::<Vec<_>>();
        let new_sk_set = self
            .new_sk_set
            .map(|s| s.into_iter().flatten().collect::<Vec<_>>());
        TimelinePersistence {
            tenant_id: self.tenant_id,
            timeline_id: self.timeline_id,
            start_lsn: self.start_lsn,
            generation: self.generation,
            sk_set,
            new_sk_set,
            cplane_notified_generation: self.cplane_notified_generation,
            deleted_at: self.deleted_at,
            sk_set_notified_generation: self.sk_set_notified_generation,
        }
    }
}

// This is separate from TimelinePersistence because we don't want to touch generation and deleted_at values for the update.
//
// Deliberately *not* `AsChangeset`: the struct carries the tenant/timeline identity, which are
// the hash distribution keys of `timelines`. Turning it into a SET list would assign them and
// make GaussDB abort the statement with `42P10 Distributed key cannot be updated in the
// current version`. `update_timeline_unsafe` therefore assigns the mutable columns explicitly.
pub(crate) struct TimelineUpdate {
    pub(crate) tenant_id: String,
    pub(crate) timeline_id: String,
    pub(crate) start_lsn: LsnWrapper,
    pub(crate) sk_set: Vec<i64>,
    pub(crate) new_sk_set: Option<Vec<i64>>,
}

#[derive(Insertable, AsChangeset, Queryable, Selectable, Clone)]
#[diesel(table_name = crate::schema::safekeeper_timeline_pending_ops)]
pub(crate) struct TimelinePendingOpPersistence {
    pub(crate) sk_id: i64,
    pub(crate) tenant_id: String,
    pub(crate) timeline_id: String,
    pub(crate) generation: i32,
    pub(crate) op_kind: SafekeeperTimelineOpKind,
}

#[derive(Serialize, Deserialize, FromSqlRow, AsExpression, Eq, PartialEq, Debug, Copy, Clone)]
#[diesel(sql_type = diesel::sql_types::VarChar)]
pub(crate) enum SafekeeperTimelineOpKind {
    Pull,
    Exclude,
    Delete,
}

impl FromSql<diesel::sql_types::VarChar, Pg> for SafekeeperTimelineOpKind {
    fn from_sql(
        bytes: <Pg as diesel::backend::Backend>::RawValue<'_>,
    ) -> diesel::deserialize::Result<Self> {
        let bytes = bytes.as_bytes();
        match core::str::from_utf8(bytes) {
            Ok(s) => match s {
                "pull" => Ok(SafekeeperTimelineOpKind::Pull),
                "exclude" => Ok(SafekeeperTimelineOpKind::Exclude),
                "delete" => Ok(SafekeeperTimelineOpKind::Delete),
                _ => Err(format!("can't parse: {s}").into()),
            },
            Err(e) => Err(format!("invalid UTF-8 for op_kind: {e}").into()),
        }
    }
}

impl ToSql<diesel::sql_types::VarChar, Pg> for SafekeeperTimelineOpKind {
    fn to_sql<'b>(
        &'b self,
        out: &mut diesel::serialize::Output<'b, '_, Pg>,
    ) -> diesel::serialize::Result {
        let kind_str = match self {
            SafekeeperTimelineOpKind::Pull => "pull",
            SafekeeperTimelineOpKind::Exclude => "exclude",
            SafekeeperTimelineOpKind::Delete => "delete",
        };
        out.write_all(kind_str.as_bytes())
            .map(|_| IsNull::No)
            .map_err(Into::into)
    }
}

#[derive(Serialize, Deserialize, Queryable, Selectable, Insertable, Eq, PartialEq, Clone)]
#[diesel(table_name = crate::schema::timeline_imports)]
pub(crate) struct TimelineImportPersistence {
    pub(crate) tenant_id: String,
    pub(crate) timeline_id: String,
    pub(crate) shard_statuses: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 环境变量指定测试数据库 URL（本地/测试机的 postgres），未设置时跳过。
    const TEST_DB_ENV: &str = "TEST_DATABASE_URL";

    /// 同一测试库上并发跑迁移会竞态（pg_type 唯一键冲突），用进程内锁串行化。
    static MIGRATION_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

    async fn test_persistence() -> Option<Persistence> {
        let url = match std::env::var(TEST_DB_ENV) {
            Ok(u) if !u.is_empty() => u,
            _ => {
                eprintln!("skipping M6 persistence tests: {TEST_DB_ENV} not set");
                return None;
            }
        };
        let _guard = MIGRATION_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;
        let p = Persistence::new(url, DatabaseKind::Postgres, None).await;
        p.migration_run().await.expect("migrations must apply");
        Some(p)
    }

    /// M6：lakebase_keys 幂等 upsert（同版本覆盖 key_id/enc；新版本新增行），
    /// 且每次注册在同一事务内写入审计（register）。
    #[tokio::test]
    async fn test_lakebase_key_upsert_idempotent() -> anyhow::Result<()> {
        let Some(p) = test_persistence().await else {
            return Ok(());
        };
        use crate::schema::{key_access_audit::dsl as audit, lakebase_keys::dsl as lk};

        let tenant = format!("lakebase-test-{}", std::process::id());
        p.register_lakebase_key_with_audit(&tenant, 1, "key-v1", b"enc-1", true, "test-requester")
            .await?;
        // 同版本再次 upsert：应覆盖 enc_key/plain_key，不新增行。
        p.register_lakebase_key_with_audit(&tenant, 1, "key-v1", b"enc-1b", true, "test-requester")
            .await?;
        // 新版本：新增一行。
        p.register_lakebase_key_with_audit(&tenant, 2, "key-v2", b"enc-2", true, "test-requester")
            .await?;

        let mut conn = p.connection_pool.dedicated_connection().await?;
        let rows = lk::lakebase_keys
            .filter(lk::lakebase_tenant_id.eq(&tenant))
            .select((lk::key_version, lk::key_id, lk::enc_key, lk::is_active))
            .order_by(lk::key_version.asc())
            .load::<(i32, String, Vec<u8>, bool)>(&mut conn)
            .await?;

        assert_eq!(rows.len(), 2, "one tenant must have exactly two versions");
        assert_eq!(rows[0].1, "key-v1");
        assert_eq!(
            rows[0].2, b"enc-1b",
            "same-version upsert must overwrite enc_key"
        );
        assert!(!rows[0].3, "v1 must be deactivated when v2 is activated");
        assert_eq!(rows[1].1, "key-v2");
        assert!(rows[1].3, "v2 must be active");
        assert_eq!(
            p.get_active_key_version(&tenant).await?,
            Some(2),
            "active version must be the latest activated version"
        );

        // 方案 A：每次注册都必须有对应审计记录（与 key 行同一事务）。
        let audit_rows: Vec<(String, Option<i32>)> = audit::key_access_audit
            .filter(audit::lakebase_tenant_id.eq(&tenant))
            .select((audit::action, audit::key_version))
            .load::<(String, Option<i32>)>(&mut conn)
            .await?;
        assert_eq!(
            audit_rows.len(),
            3,
            "three register calls must produce three audit rows"
        );
        assert!(
            audit_rows.iter().all(|(a, _)| a == "register"),
            "all audit rows from register must have action=register"
        );
        Ok(())
    }

    /// 并发激活不同版本：唯一部分索引 + 23505 重试必须保证每租户只有一个 active。
    #[tokio::test]
    async fn test_lakebase_key_single_active_concurrent() -> anyhow::Result<()> {
        let Some(p) = test_persistence().await else {
            return Ok(());
        };
        use crate::schema::{key_access_audit::dsl as audit, lakebase_keys::dsl as lk};

        let tenant = format!(
            "lakebase-concurrent-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        let p = Arc::new(p);
        let t1 = {
            let p = p.clone();
            let tenant = tenant.clone();
            tokio::spawn(async move {
                p.register_lakebase_key_with_audit(&tenant, 1, "k1", b"e1", true, "test")
                    .await
            })
        };
        let t2 = {
            let p = p.clone();
            let tenant = tenant.clone();
            tokio::spawn(async move {
                p.register_lakebase_key_with_audit(&tenant, 2, "k2", b"e2", true, "test")
                    .await
            })
        };
        t1.await??;
        t2.await??;

        let mut conn = p.connection_pool.dedicated_connection().await?;
        let active: Vec<i32> = lk::lakebase_keys
            .filter(lk::lakebase_tenant_id.eq(&tenant))
            .filter(lk::is_active.eq(true))
            .select(lk::key_version)
            .load(&mut conn)
            .await?;
        assert_eq!(
            active.len(),
            1,
            "exactly one active version per tenant, got {active:?}"
        );

        diesel::delete(lk::lakebase_keys.filter(lk::lakebase_tenant_id.eq(&tenant)))
            .execute(&mut conn)
            .await?;
        diesel::delete(audit::key_access_audit.filter(audit::lakebase_tenant_id.eq(&tenant)))
            .execute(&mut conn)
            .await?;
        Ok(())
    }

    /// 40P01（死锁）必须被识别为可重试错误，否则 with_conn 的重试逻辑覆盖不到死锁。
    /// GaussDB 的 SERIALIZABLE 等价于 REPEATABLE READ，死锁是主要的可重试并发错误。
    ///
    /// 注意：diesel 的 `Error::DatabaseError` 不携带 SQLSTATE，`diesel-async` 也不认识
    /// 40P01（映射为 `Unknown`），所以这里断言的是 storcon 自己的判定函数
    /// [`is_retryable_txn_error`]，而不是某个具体的 `DatabaseErrorKind`。
    #[tokio::test]
    async fn test_deadlock_is_retryable() -> anyhow::Result<()> {
        let Some(p) = test_persistence().await else {
            return Ok(());
        };

        let mut setup = p.connection_pool.dedicated_connection().await?;
        diesel::sql_query("DELETE FROM controllers WHERE address IN ('deadlock-a','deadlock-b')")
            .execute(&mut setup)
            .await?;
        diesel::sql_query(
            "INSERT INTO controllers (address, started_at) VALUES ('deadlock-a', now()), ('deadlock-b', now())",
        )
        .execute(&mut setup)
        .await?;

        let mut c1 = p.connection_pool.dedicated_connection().await?;
        let mut c2 = p.connection_pool.dedicated_connection().await?;
        for c in [&mut c1, &mut c2] {
            diesel::sql_query("SET statement_timeout='15s'")
                .execute(c)
                .await?;
            diesel::sql_query("BEGIN").execute(c).await?;
        }

        diesel::sql_query("UPDATE controllers SET started_at=now() WHERE address='deadlock-a'")
            .execute(&mut c1)
            .await?;
        diesel::sql_query("UPDATE controllers SET started_at=now() WHERE address='deadlock-b'")
            .execute(&mut c2)
            .await?;

        // c1 takes b while c2 takes a -> deadlock, one side gets 40P01.
        let f1 = async {
            diesel::sql_query("UPDATE controllers SET started_at=now() WHERE address='deadlock-b'")
                .execute(&mut c1)
                .await
        };
        let f2 = async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            diesel::sql_query("UPDATE controllers SET started_at=now() WHERE address='deadlock-a'")
                .execute(&mut c2)
                .await
        };
        let (r1, r2) = tokio::join!(f1, f2);

        let deadlocks = [&r1, &r2]
            .iter()
            .filter(|r| r.as_ref().err().is_some_and(is_retryable_txn_error))
            .count();
        assert_eq!(
            deadlocks, 1,
            "exactly one transaction must observe a deadlock classified as retryable: r1={r1:?} r2={r2:?}"
        );

        let _ = diesel::sql_query("ROLLBACK").execute(&mut c1).await;
        let _ = diesel::sql_query("ROLLBACK").execute(&mut c2).await;
        diesel::sql_query("DELETE FROM controllers WHERE address IN ('deadlock-a','deadlock-b')")
            .execute(&mut setup)
            .await?;
        Ok(())
    }

    /// 不需要数据库的判定函数单测：覆盖 40001、40P01（集中式/分布式两种措辞）
    /// 以及不应重试的 23505 和无消息的普通错误。
    #[test]
    fn test_retryable_error_classification() {
        use diesel::result::DatabaseErrorInformation;
        use diesel::result::DatabaseErrorKind;
        use diesel::result::Error as DieselError;

        #[derive(Debug)]
        struct FakePgError {
            message: String,
        }
        impl DatabaseErrorInformation for FakePgError {
            fn message(&self) -> &str {
                &self.message
            }
            fn details(&self) -> Option<&str> {
                None
            }
            fn hint(&self) -> Option<&str> {
                None
            }
            fn table_name(&self) -> Option<&str> {
                None
            }
            fn column_name(&self) -> Option<&str> {
                None
            }
            fn constraint_name(&self) -> Option<&str> {
                None
            }
            fn statement_position(&self) -> Option<i32> {
                None
            }
        }

        let db_error = |kind: DatabaseErrorKind, message: &str| {
            DieselError::DatabaseError(
                kind,
                Box::new(FakePgError {
                    message: message.to_string(),
                }),
            )
        };

        // 40001：PostgreSQL SSI 的中止信号。
        assert!(is_retryable_txn_error(&db_error(
            DatabaseErrorKind::SerializationFailure,
            "could not serialize access due to read/write dependencies among transactions",
        )));

        // 40P01 集中式：diesel-async 映射为 Unknown，只能靠消息识别。
        assert!(is_retryable_txn_error(&db_error(
            DatabaseErrorKind::Unknown,
            "deadlock detected",
        )));
        // 40P01 分布式：GaussDB 会在消息前加上数据节点名。
        assert!(is_retryable_txn_error(&db_error(
            DatabaseErrorKind::Unknown,
            "dn_6004_6005_6006: deadlock detected",
        )));

        // 23505 是逻辑冲突，由调用方处理，不能在这里吞掉重试。
        assert!(!is_retryable_txn_error(&db_error(
            DatabaseErrorKind::UniqueViolation,
            "duplicate key value violates unique constraint \"one_active_key_version\"",
        )));
        // 其它 Unknown 错误（例如语法错误、权限不足）不应被重试。
        assert!(!is_retryable_txn_error(&db_error(
            DatabaseErrorKind::Unknown,
            "syntax error at or near \"FROM\"",
        )));
        // 非数据库错误（连接断开、超时）没有消息可判定。
        assert!(!is_retryable_txn_error(&DieselError::RollbackTransaction));

        // DatabaseError 层的包装：只有 Query 变体才有资格重试。
        assert!(is_retryable_serialization_error(&DatabaseError::Query(
            db_error(DatabaseErrorKind::Unknown, "deadlock detected")
        )));
        assert!(!is_retryable_serialization_error(&DatabaseError::Logical(
            "not a database error".to_string()
        )));
    }

    /// M6：tenant_key_mapping 幂等 upsert（重复推入不新增行，更新映射生效），
    /// 且每次注册在同一事务内写入审计（mapping）。
    #[tokio::test]
    async fn test_tenant_key_mapping_idempotent() -> anyhow::Result<()> {
        let Some(p) = test_persistence().await else {
            return Ok(());
        };
        use crate::schema::{key_access_audit::dsl as audit, tenant_key_mapping::dsl as tkm};

        let neon = Uuid::from_bytes([0xabu8; 16]);
        let neon_key = NeonTenantId::from(neon);
        // 清掉历史运行残留的审计行（neon id 固定），保证下面的计数断言精确。
        let mut conn = p.connection_pool.dedicated_connection().await?;
        diesel::delete(audit::key_access_audit.filter(audit::neon_tenant_id.eq(Some(neon_key))))
            .execute(&mut conn)
            .await?;
        p.upsert_tenant_key_mapping_with_audit(neon, "lakebase-a", "test-requester")
            .await?;
        p.upsert_tenant_key_mapping_with_audit(neon, "lakebase-a", "test-requester")
            .await?;
        p.upsert_tenant_key_mapping_with_audit(neon, "lakebase-b", "test-requester")
            .await?;

        let rows = tkm::tenant_key_mapping
            .filter(tkm::neon_tenant_id.eq(neon_key))
            .select(tkm::lakebase_tenant_id)
            .load::<String>(&mut conn)
            .await?;

        assert_eq!(rows.len(), 1, "mapping upsert must keep exactly one row");
        assert_eq!(rows[0], "lakebase-b", "mapping update must take effect");

        // 方案 A：每次映射变更都必须有对应审计记录（与 mapping 行同一事务）。
        let audit_rows: Vec<(String, Option<NeonTenantId>)> = audit::key_access_audit
            .filter(
                audit::lakebase_tenant_id
                    .eq("lakebase-a")
                    .or(audit::lakebase_tenant_id.eq("lakebase-b")),
            )
            .filter(audit::neon_tenant_id.eq(Some(neon_key)))
            .select((audit::action, audit::neon_tenant_id))
            .load::<(String, Option<NeonTenantId>)>(&mut conn)
            .await?;
        assert_eq!(
            audit_rows.len(),
            3,
            "three mapping calls must produce three audit rows"
        );
        assert!(
            audit_rows.iter().all(|(a, _)| a == "mapping"),
            "all audit rows from mapping must have action=mapping"
        );
        Ok(())
    }

    /// M6：key_access_audit 只落元数据（requester/action/版本），不存 key 内容。
    #[tokio::test]
    async fn test_key_access_audit_metadata_only() -> anyhow::Result<()> {
        let Some(p) = test_persistence().await else {
            return Ok(());
        };
        use crate::schema::key_access_audit::dsl as audit;

        let tenant = format!("lakebase-audit-{}", std::process::id());
        let neon = Uuid::from_bytes([0x42u8; 16]);
        p.insert_key_access_audit(&tenant, Some(neon), "lakebase-ops", "register", Some(1))
            .await?;
        p.insert_key_access_audit(&tenant, None, "lakebase-ops", "rotate", None)
            .await?;

        let mut conn = p.connection_pool.dedicated_connection().await?;
        let rows = audit::key_access_audit
            .filter(audit::lakebase_tenant_id.eq(&tenant))
            .select((
                audit::requester,
                audit::action,
                audit::neon_tenant_id,
                audit::key_version,
            ))
            .order_by(audit::id.asc())
            .load::<(String, String, Option<NeonTenantId>, Option<i32>)>(&mut conn)
            .await?;

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "lakebase-ops");
        assert_eq!(rows[0].1, "register");
        assert_eq!(rows[0].3, Some(1));
        assert_eq!(rows[1].1, "rotate");
        assert_eq!(rows[1].2, None);
        assert_eq!(rows[1].3, None);
        Ok(())
    }
}

/// Guards for the backend-neutral SQL shapes used by this module.
///
/// One statement shape serves both backends (constraint P1: a deployment that does not opt into
/// GaussDB keeps plain PostgreSQL behaviour), so these tests assert the shapes that PostgreSQL
/// accepts and distributed GaussDB requires. The rule they protect: no hash distribution key may
/// appear in an `UPDATE … SET` list, because GaussDB aborts such statements with
/// `42P10 Distributed key cannot be updated in the current version` before even looking at the
/// rows — assigning the stored value itself included. These tests need no database.
#[cfg(test)]
mod dist_key_guards {
    use super::*;
    use diesel::debug_query;
    use diesel::pg::Pg;

    /// Re-keying `controllers` must be a delete + insert, never an `UPDATE` of `address`.
    #[test]
    fn controllers_rekey_does_not_update_the_distribution_key() {
        let sql = MOVE_CONTROLLER_SQL.to_ascii_lowercase();
        assert!(sql.starts_with("with removed as"), "{MOVE_CONTROLLER_SQL}");
        assert!(
            sql.contains("delete from controllers"),
            "{MOVE_CONTROLLER_SQL}"
        );
        assert!(
            sql.contains("insert into controllers"),
            "{MOVE_CONTROLLER_SQL}"
        );
        assert!(
            !sql.contains("update "),
            "a re-key must not assign the distribution key via UPDATE: {MOVE_CONTROLLER_SQL}"
        );
    }

    /// The `DO UPDATE` payload of the `safekeepers` upsert must not carry `id`.
    #[test]
    fn safekeeper_upsert_set_list_excludes_the_distribution_key() {
        let bind = InsertUpdateSafekeeper {
            id: 1,
            region_id: "region",
            version: 2,
            host: "host",
            port: 3,
            http_port: 4,
            https_port: None,
            availability_zone_id: "az",
            scheduling_policy: Some("policy"),
        };
        let update = InsertUpdateSafekeeperUpdate::from(&bind);
        let query = diesel::update(crate::schema::safekeepers::table).set(&update);
        let sql = debug_query::<Pg, _>(&query).to_string();

        assert!(sql.contains("\"region_id\" = "), "unexpected SQL: {sql}");
        // diesel quotes identifiers, so `"id" = ` does not match `"region_id" = `.
        assert!(
            !sql.contains("\"id\" = "),
            "`id` is the distribution key and must not be assigned: {sql}"
        );
    }
}

/// The 10% connection budget (design doc 3.6.3.1 G-5) must behave differently for an operator's
/// explicit number and for the backend default: an explicit oversubscription is a configuration
/// error, while an over-budget *default* is silently capped so that an unconfigured controller
/// still starts (requirement P1: no configuration means the previous behaviour). No database is
/// needed for these tests.
#[cfg(test)]
mod pool_budget {
    use super::*;

    #[test]
    fn unconfigured_gaussdb_is_capped_to_the_budget() {
        // 25 (default) > 200/10, so a fresh deployment on the distributed instance starts at 20.
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(None, Some(200))
                .unwrap(),
            20
        );
    }

    #[test]
    fn unconfigured_postgres_keeps_the_historical_default() {
        // P1: the 10% budget is a GaussDB rule. A native PostgreSQL deployment keeps the
        // historical 99-connection default even when the server reports max_connections=100.
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(None, Some(100))
                .unwrap(),
            99
        );
    }

    #[test]
    fn postgres_explicit_size_is_validated_against_the_server_maximum() {
        // The flag is new, so validation cannot affect an existing deployment; the ceiling
        // is the server maximum itself, not 10% of it.
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(Some(50), Some(100))
                .unwrap(),
            50
        );
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(Some(100), Some(100))
                .unwrap(),
            100
        );
        let err = DatabaseKind::Postgres
            .resolve_pool_size(Some(101), Some(100))
            .expect_err("above max_connections must fail");
        let msg = err.to_string();
        assert!(msg.contains("--db-max-connections=101"), "{msg}");
        assert!(msg.contains("max_connections=100"), "{msg}");
        assert!(msg.contains("use at most 100"), "{msg}");
    }

    #[test]
    fn tiny_servers_never_get_a_zero_connection_pool() {
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(None, Some(5))
                .unwrap(),
            1
        );
    }

    #[test]
    fn explicit_size_within_budget_is_used_as_given() {
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(Some(20), Some(200))
                .unwrap(),
            20
        );
    }

    #[test]
    fn explicit_size_above_budget_is_a_start_up_error() {
        // An operator-typed number that oversubscribes the server must be seen, not rewritten.
        let err = DatabaseKind::GaussDb
            .resolve_pool_size(Some(25), Some(200))
            .expect_err("25 > 10% of 200 must fail");
        let msg = err.to_string();
        assert!(msg.contains("exceeds 10%"), "{msg}");
        assert!(msg.contains("max_connections=200"), "{msg}");
        assert!(msg.contains("use at most 20"), "{msg}");
    }

    #[test]
    fn unknown_server_maximum_leaves_the_size_alone() {
        assert_eq!(
            DatabaseKind::GaussDb.resolve_pool_size(None, None).unwrap(),
            25
        );
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(Some(40), None)
                .unwrap(),
            40
        );
    }

    #[test]
    fn zero_is_treated_as_unset_by_the_resolver() {
        // `main.rs` rejects 0 up front (bb8 panics on a zero-sized pool); the resolver's job is
        // only to never hand 0 to the pool.
        assert_eq!(
            DatabaseKind::Postgres
                .resolve_pool_size(Some(0), Some(100))
                .unwrap(),
            99
        );
        assert_eq!(
            DatabaseKind::GaussDb
                .resolve_pool_size(Some(0), Some(200))
                .unwrap(),
            20
        );
    }
}
