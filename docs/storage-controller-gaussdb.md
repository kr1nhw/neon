# Storage controller on GaussDB

The storage controller can run its metadata database on PostgreSQL (the default and the
historical behaviour) or on GaussDB V5 (openGauss lineage). Both the centralized and the
distributed form of GaussDB V5 are supported; only the distributed form is tested as the
acceptance target, and everything that works on it works on the centralized form as well.

The design rationale is recorded in the design note for `FE2026112600297`; for
secrets/credentials see [configuration.md](configuration.md).

## Design rules

1. **Not configuring anything keeps the status quo.** `--db-kind` defaults to
   `postgres`, and every GaussDB-specific code path is gated on
   `--db-kind=gaussdb`. With the default the storage controller behaves exactly as
   before — same migrations, same SQL, same lock behaviour.
2. **One binary, one migration set.** There is no second DDL set and no
   post-migration "fix-up" step: the embedded migrations are portable by construction
   (see "Migration portability gate"), so the same artefact boots against either
   backend. A migration only ever mentions a backend-specific construct behind a
   type-guard that makes it a no-op on the other backend.
3. **Swapping the database does not change upper-layer behaviour**, including the
   locking/CAS behaviour the layers above the persistence layer rely on (see
   "Concurrency").
4. **No dialect auto-detection.** The backend is a deployment decision, not a guess. A
   wrong value is a start-up error, not a silent downgrade (see "Start-up sequence").

## Configuration

| Flag | Env var | Default | Meaning |
| --- | --- | --- | --- |
| `--db-kind` | `STORCON_DB_KIND` | `postgres` | Backend the controller tailors SQL for: `postgres` \| `gaussdb`. |
| `--db-max-connections` | `STORCON_DB_MAX_CONNECTIONS` | 99 (`postgres`) / 25 (`gaussdb`) | Size of the connection pool. `0` is a start-up error. Under `--db-kind=gaussdb` the pool is additionally held to a 10% budget of the server's `max_connections`: an **explicit** value above that budget is a start-up error, and an over-budget **default** is clamped to the budget with a warning, so an unconfigured controller still starts on a small instance. `--db-kind=postgres` is **not** subject to that budget — it keeps the historical 99-connection default as given (P1); only an explicit value above the server's `max_connections` is rejected. `1` is accepted with a warning (it serialises every query, including the leader-election loop). |
| `--db-statement-timeout` | `STORCON_DB_STATEMENT_TIMEOUT` | unset (no timeout) | Per-statement timeout, applied as `SET statement_timeout` on every pooled connection. Accepts humantime values (`30s`, `5min`). |
| `--db-connect-timeout` | — (flag only) | `5s` | Pre-existing; how long to wait for the first connection. |

`--db-kind=gaussdb` also lowers the default pool size, because on GaussDB
`max_connections` is a *per-CN* limit: the budget that matters is
`CN count × max_connections`, and several storage-controller replicas share it. The
value actually reported by the server is logged at start-up and exported as a metric
(see below), so the default can be validated rather than guessed.

A statement timeout is recommended on GaussDB: a distributed query plan can block on a
single slow CN, and without a timeout that connection stays checked out of the pool
forever. Size it above the slowest legitimate statement (bulk `tenant_shards` reads
during a large shard split), e.g. `--db-statement-timeout=60s`.

## Start-up sequence

1. `Persistence::await_connection` — connectivity check, but it now **returns** the
   connection instead of dropping it: the probe needs one, and the pool cannot exist yet.
2. `set_statement_timeout(..)` — before the pool exists, so the first connection is
   already covered. The connection from step 1 predates it and is dropped after step 4;
   that is harmless because the probe only issues read-only catalog queries.
3. `--db-max-connections == 0` is rejected here (bb8 would panic in `Persistence::new`).
4. `gaussdb::probe_backend(&mut conn, db_kind)` — **one** probe of the server, on the
   connection from step 1, before any pool, migration or reconciliation:
   * `version()` and `current_setting('server_version_num')`,
   * whether `pg_catalog.pgxc_class` exists (GaussDB's distribution catalog),
   * `setting` of `max_connections`,
   * `datcompatibility` of the current database (only when configured for GaussDB).

   Only the first query is required: the three optional ones degrade to "unknown" with
   a warning if the server refuses them (e.g. a locked-down `pg_settings`), because a
   missing fact must not stop the controller from starting.
5. `DatabaseKind::resolve_pool_size(--db-max-connections, max_connections)` — decides
   the pool size *before* the pool is built, because bb8 fixes `max_size` at
   construction time and a pool can never be shrunk afterwards:
   * `--db-kind=gaussdb` — the 10% budget applies: explicit value within budget → used
     as given; explicit value above budget → start-up error naming the maximum; unset →
     the backend default, clamped to the budget with a warning,
   * `--db-kind=postgres` — no budget: the value (default 99, or the explicit one) is
     used as given; only an explicit value above the server's `max_connections` is a
     start-up error, and an oversized default merely warns (unchanged behaviour, P1).
6. `Persistence::new(database_url, db_kind, Some(pool_max_size))` — creates the pool.
7. `Persistence::finish_init(capabilities)` — validates the probe, warns, caches and
   exports metrics. The result is summarised in one log line, cached on the
   `Persistence` handle (as `DatabaseCapabilities`) and published as metrics. It fails
   start-up in these cases, with a message that names the fix:
   * `--db-kind` does not match what the server looks like (in **both** directions),
   * the database is not `DBCOMPATIBILITY = 'PG'` (the default `'A'` rejects
     `ON CONFLICT` with `0A000`).

   These checks now run before the pool exists, so a misconfigured backend fails
   without ever opening a pooled connection.
8. `Service::spawn` → migrations (`self.migration_run()`).

Note what is *not* fatal: a GaussDB server that does not implement serializable
isolation only produces a warning at start-up (see "Concurrency"), because the
persistence layer does not depend on it for correctness — and so does an over-budget
pool in `finish_init`, which only warns: steps 5–6 already resolved the size, so that
warning only fires for callers (e.g. tests) that bypass `resolve_pool_size`.

### Detection heuristic

A server is treated as GaussDB when it exposes `pgxc_class` **or** its `version()`
contains `gauss` (case-insensitive). The heuristic only feeds the log line, the metric
and the mismatch check — it never selects SQL. Consequences for operators:

* pointing at GaussDB without `STORCON_DB_KIND=gaussdb` fails start-up with a message
  that names `STORCON_DB_KIND=gaussdb`;
* pointing `--db-kind=gaussdb` at PostgreSQL fails start-up as well;
* a cluster whose `version()` is masked and whose catalog is restricted must be
  declared with `--db-kind`, which is always possible and always sufficient.

## Portability: what the migrations may use

The two backends share the wire protocol and (with `DBCOMPATIBILITY = 'PG'`) most of
the SQL surface, but GaussDB is missing a number of PostgreSQL constructs. The
migration set therefore stays inside this subset:

* no `DISTRIBUTE BY` (see "Distribution"), no `REPLICATION` tables;
* no foreign keys, exclusion constraints, `CREATE INDEX CONCURRENTLY`,
  `GENERATED ... AS IDENTITY`, advisory locks, `LISTEN`/`NOTIFY`;
* no `regnamespace`, `to_regclass()`, `to_reg*()` helpers — join `pg_catalog` instead;
* no `pg_lsn` columns (see below), no by-name sequence references, no `COPY`;
* no `ON CONFLICT ... ON CONSTRAINT` — name the conflicting columns;
* no prepared transactions and no two-phase commit.

`BIGSERIAL`, `JSONB`, array columns and `ON CONFLICT ... DO UPDATE` are used where the
existing schema already needed them; they work but are re-verified per GaussDB build
(see the gate below).

### Two schema changes were required (on GaussDB only)

The controller now supports **two physical schemas**: the GaussDB one below, and the
untouched PostgreSQL one. `MIGRATIONS` is filtered by `MigrationsForBackend`
(`storage_controller/src/persistence.rs`) before `run_pending_migrations`: on
`--db-kind=postgres` the four GaussDB-only migrations are removed from the pending set
and **no DDL runs at all**, so an existing PostgreSQL database keeps its `pg_lsn` /
`BYTEA` columns and its `metadata_health` foreign key. GaussDB runs all four. The two
sets therefore differ: a PostgreSQL database stops at 28 rows in
`__diesel_schema_migrations`, a GaussDB one has 32.

Rust handles both physical types with the portable SQL types in
`storage_controller/src/portable_sql.rs`: `PortableLsn` / `PortableUuid` are declared
with `#[diesel(postgres_type(oid = 0, array_oid = 0))]`, so Diesel binds the parameter
with OID 0 and the server infers the type from the target column. This is required, not
cosmetic: `Int8` bound against a `pg_lsn` column, or `Uuid` against a `BYTEA` column,
fails with `42804 column "v" is of type pg_lsn but expression is of type bigint`. Values
travel as 8 big-endian bytes (LSN) and 16 raw bytes (tenant id) in both directions, which
is exactly what PostgreSQL's `pg_lsn` and `bytea` wire format is.

* `tenant_key_mapping.neon_tenant_id` and `key_access_audit.neon_tenant_id` are `UUID`
  on GaussDB, not `BYTEA`. GaussDB refuses to hash-distribute `BYTEA`
  (`42809 Column neon_tenant_id is not a hash distributable data type`), and the
  implicit distribution key of a table is its first primary-key column, so a `BYTEA`
  primary key makes the table uncreatable on the distributed form.
  `2026-08-21-000001_lakebase_keys` creates the table with `UUID` from the start;
  `2026-12-10-000001_tenant_key_uuid` rewrites an existing `BYTEA` column
  (`ALTER COLUMN ... TYPE UUID USING encode(neon_tenant_id, 'hex')::uuid`) behind an
  `information_schema.columns` type-guard, so it is a no-op on a fresh database. Its
  `down.sql` restores `BYTEA`; that direction cannot run on the distributed form (same
  `42809`), it is a PostgreSQL-only rollback target. On PostgreSQL the migration is
  filtered out, so the column keeps its type and the migration's `down.sql` is never
  needed (rolling back means redeploying the previous image).
* `timelines.start_lsn` is `BIGINT`, not `pg_lsn`. `2025-02-14-160526_safekeeper_timelines`
  creates it as `BIGINT`; `2026-11-25-000001_lsn_to_bigint` rewrites an existing
  `pg_lsn` column behind a `pg_type`/`pg_attribute` type-guard (GaussDB only).

  The *value* is unchanged: `pg_lsn` is a raw 8-byte integer on the wire, and
  `(start_lsn - '0/0'::pg_lsn)::bigint` extracts exactly that integer without rounding.
  What does change is the **text form in the database**, and it is backend-dependent:
  GaussDB prints `24128200`, PostgreSQL still prints `0/1A2B3C4`. Consequences for
  operators:

  * the controller **never parses the textual form** of `start_lsn` — every read and
    write goes through `PortableLsn`, so both forms are transparent to the code; do not
    add SQL that interprets `start_lsn` as text;
  * the public API and the logs are unaffected — LSNs there are rendered by Rust's
    `Lsn`, so they still look like `0/1A2B3C4`;
  * hand-written SQL, dashboards and `pg_lsn` functions (`pg_walfile_name`, ...) work on
    PostgreSQL as before, and on GaussDB need the integer form or
    `'0/0'::pg_lsn + start_lsn::numeric` to render it back (PostgreSQL only);
  * a logical dump taken *before* a GaussDB migration contains `0/1A2B3C4` literals and
    must be converted before it is restored into the new GaussDB schema. A PostgreSQL
    database is not migrated at all, so its dumps keep the old form.

`2026-11-25-000002_drop_metadata_health_fk` removes the last foreign key
(`metadata_health` → `tenant_shards`); the two deletes that relied on `ON DELETE
CASCADE` are now explicit `DELETE`s in the same transaction (`complete_shard_split`,
`abort_shard_split`). On PostgreSQL the key stays and those explicit deletes are
harmless duplicates of the cascade.

`2026-11-25-000003_lakebase_keys_active_unique` adds the partial unique index that
enforces "one active key version". On PostgreSQL it is filtered out, so concurrent
activation is resolved by SSI (`40001`) plus the deactivate-then-activate order plus
bounded retries (`is_retryable_txn_error` retries `40001`/`40P01`, never `23505`); code
must not assume the index exists on PostgreSQL.

## Distribution

The controller never issues a distribution clause. GaussDB gives every table without one
an implicit `HASH(first primary-key column)` layout, which is exactly the locality the
schema already wants: the first primary-key column of every table in this schema is the
column the hot queries filter on (`tenant_shards`, `metadata_health`, `timelines`,
`safekeeper_timeline_pending_ops`, `timeline_imports`, `lakebase_keys`,
`tenant_key_mapping`) or the row identity itself (`nodes`, `safekeepers`,
`hadron_safekeepers`, `hadron_timeline_safekeepers`, `key_access_audit`, `controllers`).

Verified by replaying the whole migration set on the distributed form and reading
`pgxc_class`: all 13 tables report `pclocatortype = 'H'`, and no table is replicated.
That is a deliberate choice, not an oversight — `REPLICATION` is rejected by the
centralized form (`0A000`), so a clause that only helps the distributed form would break
the other one and force a dialect branch into the migration set.

The two consequences to keep in mind when adding a table or an index:

* a hash distribution column must be part of every **unique** constraint or index,
  otherwise GaussDB rejects the DDL (`0A000`). Primary keys are fine (the distribution
  key is derived from them); a unique index must include the same column. The existing
  `idx_lakebase_keys_active_unique` is on `(lakebase_tenant_id)`, which is the
  distribution key of `lakebase_keys`, so it is accepted.
* a cross-tenant aggregate or a full-table scan now costs a CN fan-out. The hot paths
  are all single-tenant, except the leader-election loop and the periodic
  `tenant_shards`/`metadata_health` reconciliation scans, which are small.

## Concurrency

The storage controller has no advisory locks, no `SELECT ... FOR UPDATE` and no
`SKIP LOCKED`; mutual exclusion is expressed as conditional `UPDATE`s
(compare-and-set) and unique constraints. That already matches GaussDB's capabilities:

* `controllers.update_leader` — a compare-and-set `UPDATE ... WHERE address = $1 AND
  started_at = $2`, and, when the table was believed empty, an
  `INSERT ... SELECT ... WHERE NOT EXISTS (SELECT 1 FROM controllers)`. Both are
  checked by affected-row count: zero rows means the CAS was lost and the caller retries
  instead of assuming it is the leader.
* `tenant_shards` generation bumps and reconfiguration — conditional writes keyed by the
  shard's own row, which is also the distribution key, so the check and the write happen
  on the same DN.
* `lakebase_keys` / `tenant_key_mapping` upserts — `ON CONFLICT` on the natural key,
  plus the audit row written in the *same* transaction. A `23505` that escapes is a
  logical conflict and is retried by the caller with exponential backoff and jitter.
* Long-running `migration_run` keeps its own large retry budget; ordinary reads retry at
  most 3 times and writes at most 8 times, all inside a 30 s deadline with exponential
  backoff (5 ms → 250 ms) plus jitter, so a distributed deadlock does not turn into a
  multi-minute stall.

The one place where the two backends genuinely differ is isolation. GaussDB does not
implement PostgreSQL's serializable snapshot isolation: `SERIALIZABLE` degrades to
`REPEATABLE READ`, with no `40001` to retry. `DatabaseKind::supports_serializable()`
reports this, `validate_capabilities()` logs a warning, and the capability is cached — but the
persistence layer does not *rely* on serializability for correctness: every
read-modify-write path is self-guarding via a unique constraint, a CAS or an in-process
lock (`IdLockMap`), in that order of preference. When adding a new read-modify-write
path, audit it against that rule rather than assuming the transaction will abort.

Consequence for leader election on the distributed form: `controllers` is hashed by
`address`, so the `WHERE NOT EXISTS` test of the first-ever leader is not globally
serialisable. Two replicas that start against a completely empty database at the same
instant can both insert a row. This is tolerated, not ignored: `get_leader()` orders by
`started_at` descending and keeps the newest row, logging a warning when more than one
row is present, so the cluster converges on one leader; the loser re-reads and steps
down. A single existing leader is never displaced, because that path is a genuine CAS on
the leader's own row.

## Metrics

| Metric | Type | Meaning |
| --- | --- | --- |
| `storage_controller_db_backend{configured,detected}` | gauge | `1` for the observed combination, `0` for the other three. |
| `storage_controller_db_distributed` | gauge | `1` when the server exposes a distribution catalog. |
| `storage_controller_db_query_latency_seconds{...}` | histogram | Pre-existing; keep an eye on it when switching backends. |

Alert on `storage_controller_db_backend{detected="gaussdb"} == 1` only if you did not
intend to run on GaussDB — that is the misconfiguration this metric exists to catch.

## Verification status

Measured, not assumed:

| Check | Centralized (`507.1.0`) | Distributed (`507.0.0`, 3 CN / 3 DN) |
| --- | --- | --- |
| Full migration replay | 32/32 | 32/32 — but only after the `2026-12-10-000001_tenant_key_uuid` fix described below |
| Migration count on PostgreSQL (`--db-kind` unset) | 28 (the 4 GaussDB-only directories are filtered out, no DDL) | n/a |
| Table layout | n/a | all 13 tables `pclocatortype = 'H'` |
| `UUID` round-trip, `ON CONFLICT` on `(lakebase_tenant_id, key_version)`, `23505` still enforced | ✅ | ✅ |
| Serializable isolation | degrades to `REPEATABLE READ` | degrades to `REPEATABLE READ` |
| `max_connections` (measured) | 300 | 200 |
| `sha256` password authentication | needs the patched `postgres-protocol` | needs the same patch |
| Backend detection on a live cluster | `configured=gaussdb detected=gaussdb distributed_catalog=true dbcompatibility=PG` | same |

### The one migration that needed a portability fix

`2026-12-10-000001_tenant_key_uuid` was the only directory that failed on a real
GaussDB. Two defects, both measured on the centralized `507.1.0` build:

1. **The type guard was not schema-scoped.** It matched
   `information_schema.columns` on `table_name`/`column_name`/`data_type` only. On a
   database that holds a second schema with an older copy of `tenant_key_mapping` (the
   test database had `public` and a leftover `sc_user`; `public.neon_tenant_id` was
   already `UUID`, `sc_user.neon_tenant_id` still `BYTEA`), the `EXISTS` came back true
   from the *other* schema while the unqualified `ALTER TABLE` resolved to the current
   one — and died on
   `Migration error: Failed to run … with: Function encode(uuid, unknown) does not exist`.
2. **The `ALTER` was static inside the `DO` block.** GaussDB parses a PL/pgSQL body when
   it prepares the statement, not lazily at execution, so the conversion expression is
   planned even when the guard is false. Wrapping it in `EXECUTE` (as the two sibling
   directories from the same change already did) defers parsing to the branch that
   actually runs.

Both are fixed in `up.sql`/`down.sql`: `AND table_schema = current_schema()` on every
guard, `EXECUTE '…'` around every `ALTER`. Validated against the same GaussDB in a
scratch schema, both directions: with the column already `UUID` and a foreign schema
still holding `BYTEA`, the migration is a no-op and raises nothing; with the column
`BYTEA` and a row present, it converts and preserves the value
(`00112233-4455-6677-8899-aabbccddeeff`). The lesson generalises: any `DO` block that
inspects `information_schema` and then issues DDL has to be scoped to
`current_schema()` and executed dynamically, or it is a cross-schema landmine.

The Rust tree compiles and links on the toolchain the repository pins
(`rust-toolchain.toml`, `1.88.0`): `cargo check -p storage_controller --all-targets`,
`cargo test --no-run -p storage_controller`, `cargo clippy -p storage_controller
--all-targets` and `cargo build --release --bin storage_controller` all succeed, and the
crate is clippy-clean. `--all-targets` is the check that matters, not the image build: the
storage image runs `cargo auditable build --release --bin storage_controller`, which never
compiles `#[cfg(test)]` code, so a broken test-only constructor stays invisible until
`cargo test` or the coverage pipeline runs.

The `sha256` patch matters operationally: GaussDB's default `password_encryption_type`
makes the server offer only SCRAM-SHA-256 with a GaussDB-specific iteration count, which
stock libpq/`psycopg2` reject with `none of the server's SASL authentication mechanisms
are supported`. The patch lives in `postgres-protocol`/`tokio-postgres`, so it has to
reach the build as dependency code. It cannot be vendored into the repository (`开源引入`),
the approved repository is read-only for us, so no modified fork branch can be pushed, and
the committed manifest cannot point at a local tree either: every checkout has to resolve
on its own, including the CodeCheck gate, which runs `cargo` on the bare repository. With
the `[patch]` tables committed, that gate failed before linting anything with
`failed to read .../.deps/rust-postgres/tokio-postgres/Cargo.toml (os error 2)`.

The change is therefore split into pieces that only meet at build time:

| Piece | Location | Committed |
| --- | --- | --- |
| dependency lines | root `Cargo.toml`: `postgres`, `postgres-protocol`, `postgres-types`, `tokio-postgres` on `opensourcecenter/neondatabase/rust-postgres`, branch `neon`, base commit `f3cf448f` | yes |
| crates.io edge | `[patch.crates-io] tokio-postgres` on the same git source, because `tokio-postgres-rustls` depends on the registry release | yes |
| driver change | `third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch` (about 17 KB) | yes, patch only |
| `[patch."<that git URL>"]` | `third_party/rust-postgres-gaussdb/Cargo.patch.toml`, appended by every build site | no |
| patched tree | `.deps/rust-postgres` (git-ignored) | no |

`Cargo.lock` follows the committed shape, so the four crates stay git packages and nothing
refers to a local path. Every build site materializes the tree and wires it in with the
same two commands:

```sh
mkdir -p .deps && rm -rf .deps/rust-postgres \
  && cp -R /opt/neon-git-deps/rust-postgres .deps/rust-postgres \
  && patch -p1 -d .deps/rust-postgres < third_party/rust-postgres-gaussdb/0001-gaussdb-sha256-auth.patch \
  && cat third_party/rust-postgres-gaussdb/Cargo.patch.toml >> Cargo.toml \
  && sed -i '/^\[patch.crates-io\]$/,/^\[/ s|^tokio-postgres = { git = [^}]*}$|tokio-postgres = { path = ".deps/rust-postgres/tokio-postgres" }|' Cargo.toml
```

The `sed` is not cosmetic. While `[patch.crates-io]` names the git source, the appended
`[patch."<git URL>"]` table cannot satisfy the crates.io requirement that
`tokio-postgres-rustls 0.12.0` puts on `tokio-postgres`, and resolution fails with
`all possible versions conflict with previously selected packages`. Rewriting that one
entry to a path moves the whole graph onto `.deps/rust-postgres`. The address range stops
at the next `[` header, so exactly one line changes.

* The copy is not an implementation detail: cargo resolves a git dependency from the
  committed objects named in `Cargo.lock`, so patching the mirror's working tree in place
  would have no effect on the build at all.
* `cp -R`, not `cp -a`: the copy has to be owned by the build user, otherwise `patch`
  cannot write into a tree that still belongs to the mirror's owner.
* Nothing third-party is vendored: only the patch and the fragment are tracked, `.deps/` is
  git-ignored and materialized on demand.
* The build rewrites `Cargo.lock`: the four crates become path packages (their `source =`
  lines drop) and `postgres-protocol` gains the `sha1` edge that the patch adds to its
  `Cargo.toml`. So **a site that wires the patch in must not pass `--locked`** - the image
  builds and `build_codecov.sh` do not. The legacy `compute/compute-node.Dockerfile` does
  pass `--locked` on its `compute-tools` stage and is deliberately left untouched: it
  builds the unpatched driver and is not part of the lakebase pipeline. Wiring it in would
  need a `cargo update` first.
* **Every build path has to materialize and wire the tree before cargo resolves the
  workspace**: local development (run the commands once), the three
  `.cloudbuild/lakebase-neon-*.yml` pipelines (`build_codecov.sh`), and both Dockerfiles
  (`neon-storage.Dockerfile` plan and build stages, `compute-node.Dockerfile`
  `neon-ext-build` and `compute-tools` stages), in each case before `cargo chef prepare`,
  `cargo chef cook` or the first `cargo build`. `cargo chef cook` reconstructs the manifests
  of path dependencies, so the tree has to exist by then; a missing `.deps/rust-postgres`
  is a hard cargo error, not a silent fallback to an unpatched crate.
  `neon-storage.Dockerfile` therefore does it twice in its `build` stage: once before
  `cargo chef cook`, with only `third_party/rust-postgres-gaussdb/` copied in (the rest of
  the context is not there yet), and once after `COPY . .`, because `cargo chef cook`
  replaces local path packages with dummies and `COPY . .` restores the committed manifest -
  without that second run the dummies could be linked in place of the patched driver. The
  append has to happen exactly once per context: a second `cat` without an intervening
  `COPY` would duplicate the `[patch."<git URL>"]` header and break the manifest.
* **The HCS pipeline has to fetch the same base commit.** The build never talks to the
  public network: `.cloudbuild/lakebase-neon-x86.yml`, `lakebase-neon-arm.yml` and
  `lakebase-neon-codecov.yml` download the Rust git dependencies in a pre-build step into
  `./code/rust-postgres`, and that directory becomes `/opt/neon-git-deps/rust-postgres`,
  which the Dockerfiles map back onto the cargo git URL with `insteadOf`
  (`neon-storage.Dockerfile`, `compute-node.Dockerfile`, `build_codecov.sh`). The clone
  must contain the pinned base commit - full history (`depth: 0`, which the pipelines use),
  not a shallow tip. If the base moves, `patch` rejects the hunks and the build stops
  there, which is the intended behaviour: silently compiling an unpatched driver would
  only resurface as an authentication failure at runtime. `build_codecov.sh` uses
  `git apply -p1` rather than `patch`, because that script runs directly on the UT build
  node, which is not guaranteed to ship GNU `patch`.
* **Restore once the change lands in branch `neon`.** When the branch carries the code:
  delete `third_party/rust-postgres-gaussdb/` and drop the `cat`+`sed` pair from the five
  invocations (two Dockerfiles - the `build` stage of `neon-storage.Dockerfile` has two -
  plus `build_codecov.sh`). The committed `Cargo.toml` is already in its final shape, so
  nothing there has to be reverted; if the base commit moved,
  `cargo update -p postgres -p postgres-protocol -p postgres-types -p tokio-postgres`
  refreshes the lock.

Two earlier shapes were tried and dropped. Copying the crates under `libs/rust-postgres` as
path dependencies is an open-source-introduction (`开源引入`) problem. Depending on a
personal fork branch works, but a production dependency cannot live in a personal
repository, and the approved one rejects our pushes (`CH.00905403`); the patch above keeps
the dependency graph exactly where the approved repository puts it.

Deadlock handling needs no patched crate: `diesel-async` stays on crates.io. It reports
SQLSTATE `40P01` as `DatabaseErrorKind::Unknown`, because diesel keeps only a coarse error
kind plus the server message and never exposes the SQLSTATE. `storage_controller`
therefore classifies retryable transaction errors itself in `is_retryable_txn_error`
(`storage_controller/src/persistence.rs`): `SerializationFailure` (`40001`) is retried as
before, and so is an `Unknown` error whose message contains `deadlock detected` — the
wording GaussDB 507.1.0 uses centrally, with the data node name prefixed in the
distributed form (`dn_6004_6005_6006: deadlock detected`, measured on 507.0.0).

Still open, in rough order of risk:

| Item | Risk | Mitigation |
| --- | --- | --- |
| Deadlock detection is message-based | If a GaussDB version rewords the message, deadlocks stop matching and reach the caller instead of being retried: a failed request, not data corruption. | `is_retryable_txn_error` documents the wording measured on 507.0.0/507.1.0; extend the fragment list when a version changes it. |
| No CI coverage for the `sha256` patch | A dependency bump that moves the base commit breaks the patch: `patch` rejects the hunks instead of building an unpatched crate, but the pipeline stops. | Pinned base commit (`f3cf448f`) plus the patch file itself; the patch adds parsing/known-vector unit tests, and a smoke test connecting with `SCRAM-SHA-256` remains the acceptance gate. |
| `SERIALIZABLE` is not serializable on GaussDB | Any *new* read-modify-write path that assumes `40001` will not abort there. | The unique-constraint/CAS rule above; review new write paths against it. |
| `statement_timeout` on a CN | May not cancel work already dispatched to DNs. | Client-side timeouts and the latency histogram stay authoritative. |
| Data migration PostgreSQL → GaussDB | Out of scope for this change (logical dump, `UUID`/`BIGINT` types already compatible). | Plan it as a separate migration project. |
| Trigger-based `updated_at` (`diesel_manage_updated_at`) | PL/pgSQL trigger support is restricted on GaussDB builds. | Write `updated_at` explicitly if the trigger turns out to be unavailable. |

## Rolling back to PostgreSQL

`--db-kind` selects code paths, pool sizing, log/metric labelling and the migration set;
`UUID`/`BIGINT` are the same values `BYTEA`/`pg_lsn` hold, so rolling back is a
configuration change:

1. Stop all storage-controller replicas.
2. Dump with a logical dump (`pg_dump` against the CN — the wire protocol is
   compatible) and restore into PostgreSQL. `UUID` and `BIGINT` columns restore as-is
   into `UUID`/`BIGINT` columns; no GaussDB-specific metadata is carried in the logical
   output.
3. Start with `--db-kind=postgres` and the original PostgreSQL `DATABASE_URL`.

A PostgreSQL instance that already ran this code was never migrated at all (the four
GaussDB-only directories are filtered out), so rolling back a PostgreSQL deployment is
just redeploying the previous image: no `down.sql`, and no `__diesel_schema_migrations`
rows to delete. Fixing up a *GaussDB* database that must go back to the old schema is a
different, manual job (the four `down.sql` files, reverse order) and is not part of a
PostgreSQL rollback.
