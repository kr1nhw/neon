//! PgBouncer lifecycle management for K8s compute pods.
//!
//! Upstream Neon starts PgBouncer through sysvinit's `respawn` action inside the
//! neonvm VM image (see `compute/vm-image-spec-*.yaml`). LakeBase computes run as
//! K8s Pods without sysvinit, so `compute_ctl` owns the process lifecycle:
//!
//!   1. prepare the runtime `pgbouncer.ini` + `userlist.txt` (backend pointing at
//!      the local Postgres port, listen on `0.0.0.0:6432`, admin/stats users);
//!   2. spawn `/usr/local/bin/pgbouncer <ini>` and wait until `127.0.0.1:6432`
//!      accepts TCP connections (the control plane only routes pooled traffic
//!      here once it is up);
//!   3. supervise it: on unexpected exit restart with capped exponential backoff,
//!      emitting logs + the `compute_ctl_pgbouncer_*` metrics;
//!   4. start `/bin/pgbouncer_exporter` (`--web.listen-address=:9127`) so AOM can
//!      scrape pooler metrics (CD-7 in the FE spec);
//!   5. terminate both gracefully on SIGTERM (SIGINT -> wait -> SIGTERM -> SIGKILL).
//!
//! `tune_pgbouncer()` (in `pg_helpers.rs`) talks to the PgBouncer admin console, so
//! it MUST run only after step 2 completed; [`reconcile`] enforces that ordering.
//!
//! On VM computes (`AUTOSCALING` is set) the process is owned by sysvinit, so this
//! module only preserves the upstream behaviour of tuning the running instance.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use compute_api::responses::TlsConfig;
use indexmap::IndexMap;
use ini::Ini;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tracing::{error, info, warn};

use crate::metrics::{PGBOUNCER_RESTARTS, PGBOUNCER_UP};

/// PID file written by PgBouncer itself (see `pidfile=` in the image ini).
pub const PGBOUNCER_PIDFILE: &str = "/tmp/pgbouncer.pid";
/// PgBouncer binary deployed by the compute-node image.
const PGBOUNCER_BIN: &str = "/usr/local/bin/pgbouncer";
/// Config file deployed by the compute-node image (mode 0666, shared by pgbouncer
/// and compute_ctl; the runtime values are rewritten on every start).
pub const PGBOUNCER_INI_PATH: &str = "/etc/pgbouncer.ini";
/// Upstream (VM + sidecar) location of the ini on the shared volume. Kept in sync
/// on a best-effort basis for compatibility with the sidecar layout.
pub const PGBOUNCER_SHARED_INI_PATH: &str = "/var/db/postgres/pgbouncer/pgbouncer.ini";
/// Directory the image already creates and chowns to `postgres`
/// (`compute-node.Dockerfile`), so it is the only writable place for state files
/// when compute_ctl runs as the non-root `postgres` user. `/etc` is root-owned and
/// `/etc/pgbouncer/` does not exist in the image.
pub const PGBOUNCER_STATE_DIR: &str = "/var/db/postgres/pgbouncer";
/// `userlist.txt` holding the credentials PgBouncer needs to run `auth_query`
/// (and to log into its own admin console). Must live in [`PGBOUNCER_STATE_DIR`]:
/// writing it under `/etc` fails with EACCES and would prevent PgBouncer from
/// starting at all (FE2026110200188 code review M-1).
pub const PGBOUNCER_USERLIST_PATH: &str = "/var/db/postgres/pgbouncer/userlist.txt";

const PGBOUNCER_EXPORTER_BIN: &str = "/bin/pgbouncer_exporter";
const PGBOUNCER_EXPORTER_LISTEN_ADDR: &str = ":9127";

/// Port the control plane routes pooled traffic to (JS-02/JS-03 in FE2026110200188).
pub const PGBOUNCER_PORT: u16 = 6432;
/// How long we wait for PgBouncer to accept connections before giving up.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Graceful shutdown budget: SIGINT (safe shutdown) -> SIGTERM -> SIGKILL.
const SHUTDOWN_SAFE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TERM_TIMEOUT: Duration = Duration::from_secs(5);
/// Restart backoff bounds for the supervisor loop.
const RESTART_BACKOFF_BASE: Duration = Duration::from_secs(1);
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(30);

static PGBOUNCER_PID: AtomicU32 = AtomicU32::new(0);
static EXPORTER_PID: AtomicU32 = AtomicU32::new(0);
/// A supervisor task only lives while its child process is supervised; the flag is
/// cleared when the loop exits so that a later `reconcile` (e.g. pooler re-enabled
/// after a rollback) can start a fresh supervisor.
static SUPERVISOR_ALIVE: AtomicBool = AtomicBool::new(false);
static EXPORTER_SUPERVISOR_ALIVE: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static RESTART_COUNT: AtomicU64 = AtomicU64::new(0);

/// Credentials used to reach the PgBouncer admin console and to seed `userlist.txt`.
///
/// IMPORTANT (FE2026110200188 code review M-1): in LakeBase K8s the compute
/// `-C` connection string carries **no password** and the Pod spec injects **no
/// `PGBOUNCER_*` env**, so credentials cannot be assumed to exist. This type is
/// therefore *self-contained*:
///
/// * admin console identity = `PGBOUNCER_ADMIN_USER`/`PGBOUNCER_PASSWORD` when the
///   deployment sets them, else the compute superuser name, else the dedicated
///   pooler-local user [`PGBOUNCER_LOCAL_ADMIN_USER`];
/// * the admin password is **generated** when nothing is provided, so
///   `userlist.txt` is never empty and `auth_file` always points at a real file
///   (an empty/missing userlist makes PgBouncer refuse to start, which would turn
///   "pooling enabled" into "all new Pods NotReady");
/// * the admin console (database `pgbouncer`) authenticates against this userlist
///   entry only - it does not need a PostgreSQL role - so `tune_pgbouncer()` and
///   `pgbouncer_exporter` work with exactly the same generated password;
/// * `auth_user` (for `auth_query`, i.e. `cloud_admin` on LakeBase) is seeded **only
///   with a real password** (from the compute connection string or from
///   `PGBOUNCER_PASSWORD`). When no real password is available we deliberately do
///   **not** write a placeholder: a placeholder entry would make PgBouncer verify
///   superuser clients against a synthetic password and every such login would fail.
///   Instead the `auth_query` connection relies on the loopback `trust` rule that
///   the Neon/LakeBase base image already has in `pg_hba.conf`
///   (`host all all 127.0.0.1/32 trust`, which is matched before the appended
///   `host all all all md5` — first match wins). If a deployment tightens loopback
///   to md5, the operator MUST inject `PGBOUNCER_ADMIN_USER=cloud_admin` plus the
///   real `PGBOUNCER_PASSWORD`; we only log a WARN, we never fabricate a password.
#[derive(Clone, Debug)]
pub struct AdminCreds {
    /// Admin console user (must appear in `admin_users`).
    pub user: String,
    /// Always present: generated when neither env nor connstring provides one.
    pub password: String,
    /// Where the password came from (`env`, `connstr`, `generated`); log/audit only.
    pub source: &'static str,
    /// `(user, password)` pairs seeded into `userlist.txt` in addition to the admin
    /// user, notably the `auth_user` used by `auth_query`.
    pub extra_userlist: Vec<(String, String)>,
}

/// Dedicated, pooler-local admin user used when the deployment provides no
/// `PGBOUNCER_ADMIN_USER`. It only ever exists in `userlist.txt` (admin console
/// auth), so it can never shadow a real PostgreSQL role.
pub const PGBOUNCER_LOCAL_ADMIN_USER: &str = "pgbouncer_admin";

impl AdminCreds {
    /// Resolve credentials from the environment + the compute connection config.
    pub fn resolve(conn_user: &str, conn_password: Option<&str>) -> Self {
        Self::resolve_with(
            std::env::var("PGBOUNCER_ADMIN_USER").ok(),
            std::env::var("PGBOUNCER_PASSWORD").ok(),
            conn_user,
            conn_password,
        )
    }

    /// Pure variant (unit-testable, no process-global env access).
    pub fn resolve_with(
        env_admin_user: Option<String>,
        env_password: Option<String>,
        conn_user: &str,
        conn_password: Option<&str>,
    ) -> Self {
        let mut extra_userlist: Vec<(String, String)> = Vec::new();

        // (a) admin console identity for `tune_pgbouncer` + exporter.
        let (user, password, source): (String, String, &'static str) =
            match (env_admin_user.clone(), env_password.clone()) {
                (Some(user), Some(password)) => (user, password, "env"),
                (None, Some(password)) => {
                    // Upstream convention: PGBOUNCER_PASSWORD belongs to `postgres`.
                    ("postgres".to_string(), password, "env (PGBOUNCER_PASSWORD)")
                }
                (Some(user), None) => {
                    warn!(
                        "PGBOUNCER_ADMIN_USER={user} is set without PGBOUNCER_PASSWORD; \
                         generating a PgBouncer-local admin password for it"
                    );
                    (user, generate_password(), "generated (env user, no password)")
                }
                (None, None) => (
                    PGBOUNCER_LOCAL_ADMIN_USER.to_string(),
                    generate_password(),
                    "generated",
                ),
            };

        if source.starts_with("generated") {
            info!(
                "no PGBOUNCER_ADMIN_USER/PGBOUNCER_PASSWORD in the Pod; \
                 using pooler-local admin user '{user}' with a generated password \
                 (stored in {PGBOUNCER_USERLIST_PATH}, never logged)"
            );
        }

        // (b) `auth_user` credentials for `auth_query` (cloud_admin on LakeBase).
        //
        // Only a REAL password is ever written here. Fabricating one is worse than
        // omitting it: PgBouncer verifies clients of that user against the
        // `userlist.txt` entry, so a synthetic password would make every superuser
        // login fail ("password authentication failed") instead of falling back to
        // `auth_query`. Without an entry PgBouncer falls back to `auth_query` over
        // loopback, which the base image's `pg_hba.conf` allows without a password
        // (`host all all 127.0.0.1/32 trust` precedes the appended
        // `host all all all md5`; first match wins).
        match conn_password {
            Some(password) if !password.is_empty() => {
                if conn_user != user {
                    extra_userlist.push((conn_user.to_string(), password.to_string()));
                }
            }
            _ => {
                warn!(
                    "no real password for '{conn_user}' (compute -C connstr has none and \
                     PGBOUNCER_PASSWORD is unset). NOT seeding a userlist entry for it: \
                     auth_query will connect over loopback 127.0.0.1, which the base image \
                     pg_hba.conf allows with `trust`. If this deployment tightens loopback \
                     to md5, client authentication through PgBouncer will fail - inject \
                     PGBOUNCER_ADMIN_USER={conn_user} and PGBOUNCER_PASSWORD=<real password> \
                     in that case (we never fabricate credentials)."
                );
            }
        }

        Self {
            user,
            password,
            source,
            extra_userlist,
        }
    }

    /// `user=... password=... sslmode=disable` fragment for libpq-style connstrings.
    pub(crate) fn connstr_fragment(&self) -> String {
        format!(
            "user={} sslmode=disable password={}",
            self.user,
            quote_connstr_value(&self.password)
        )
    }

    /// Log-safe rendering (password redacted).
    pub(crate) fn masked(&self) -> String {
        format!(
            "user={} password=<redacted> source={}",
            self.user, self.source
        )
    }
}

/// Generate the random password for the pooler-local admin entry.

/// (Never used for `auth_query`/superuser entries: see `resolve_with` - we do not
/// fabricate credentials for users that exist in PostgreSQL.)
///
/// `ring::rand` is already a compute_tools dependency (`ring = "0.17"`), so no new
/// crate is pulled in for this.
fn generate_password() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 24];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("ring SystemRandom must be available");
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Quote a libpq connstring value if it contains characters that need quoting.
pub(crate) fn quote_connstr_value(value: &str) -> String {
    if value
        .chars()
        .any(|c| c.is_whitespace() || c == '\'' || c == '\\')
    {
        format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
    } else {
        value.to_string()
    }
}

/// Render one `userlist.txt` line: `"user" "password"` with quoting/escaping.
fn userlist_line(user: &str, password: &str) -> String {
    format!(
        "\"{}\" \"{}\"\n",
        user.replace('\\', "\\\\").replace('"', "\\\""),
        password.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// Everything needed to (re)start PgBouncer inside this Pod.
#[derive(Clone, Debug)]
struct PgBouncerRuntimeConfig {
    ini_path: String,
    userlist_path: String,
    port: u16,
    backend_host: String,
    backend_port: u16,
    /// `auth_user` for the `[databases]` wildcard entry (`auth_query` executor).
    auth_user: String,
    admin: AdminCreds,
    /// Settings pushed by the control plane (`pgbouncer_settings` in the spec).
    settings: IndexMap<String, String>,
    tls_config: Option<TlsConfig>,
}

impl PgBouncerRuntimeConfig {
    fn build(
        backend_port: u16,
        auth_user: &str,
        admin: AdminCreds,
        settings: IndexMap<String, String>,
        tls_config: Option<TlsConfig>,
    ) -> Self {
        Self {
            ini_path: PGBOUNCER_INI_PATH.to_string(),
            userlist_path: PGBOUNCER_USERLIST_PATH.to_string(),
            port: PGBOUNCER_PORT,
            backend_host: "127.0.0.1".to_string(),
            backend_port,
            auth_user: auth_user.to_string(),
            admin,
            settings,
            tls_config,
        }
    }

    fn database_entry(&self) -> String {
        format!(
            "host={} port={} auth_user={} application_name=pgbouncer",
            self.backend_host, self.backend_port, self.auth_user
        )
    }

    /// Write `userlist.txt` with every credential PgBouncer may need.
    ///
    /// The file is *always* written (the admin password is generated when nothing
    /// else is available), because `auth_file` pointing at a missing/empty file
    /// makes PgBouncer exit at startup (M-1).
    fn write_userlist(&self) -> Result<()> {
        let mut entries: Vec<(String, String)> = Vec::new();
        entries.push((self.admin.user.clone(), self.admin.password.clone()));
        for (user, password) in &self.admin.extra_userlist {
            if !entries.iter().any(|(u, _)| u == user) {
                entries.push((user.clone(), password.clone()));
            }
        }
        debug_assert!(!entries.is_empty());

        let mut content = String::new();
        for (user, password) in &entries {
            content.push_str(&userlist_line(user, password));
        }

        // The state dir exists in the image, but create it defensively: compute_ctl
        // may run against a modified image and `create_dir_all` is cheap.
        if let Some(parent) = Path::new(&self.userlist_path).parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create PgBouncer state dir {} (running as user 'postgres';                      the dir must be writable by it)",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&self.userlist_path, content).with_context(|| {
            format!(
                "failed to write PgBouncer userlist {}; PgBouncer cannot start without it                  (auth_file)",
                self.userlist_path
            )
        })?;
        // Credentials file: owner read/write only.
        std::fs::set_permissions(&self.userlist_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| {
                format!("failed to chmod PgBouncer userlist {}", self.userlist_path)
            })?;
        info!(
            path = %self.userlist_path,
            users = %entries.iter().map(|(u, _)| u.as_str()).collect::<Vec<_>>().join(","),
            admin = %self.admin.masked(),
            "pgbouncer: userlist written"
        );
        Ok(())
    }

    /// Rewrite the ini so the very first client connection already lands on the
    /// right backend port and the right admin users (a RELOAD would be too late).
    fn write_ini(&self) -> Result<()> {
        let mut conf = Ini::load_from_file(&self.ini_path)
            .with_context(|| format!("failed to load PgBouncer ini {}", self.ini_path))?;

        // [databases]: single wildcard entry, one database per compute Pod.
        conf.with_section(Some("databases"))
            .set("*", self.database_entry());

        // Admin/stats users must be exactly the users present in `userlist.txt`
        // (otherwise PgBouncer rejects the admin console login, or advertises users
        // that cannot authenticate).
        let admin_users = {
            let mut users = vec![self.admin.user.clone()];
            for (user, _) in &self.admin.extra_userlist {
                if !users.iter().any(|u| u == user) {
                    users.push(user.clone());
                }
            }
            users.join(",")
        };

        let section = conf.section_mut(Some("pgbouncer")).ok_or_else(|| {
            anyhow!(
                "PgBouncer ini {} has no [pgbouncer] section",
                self.ini_path
            )
        })?;
        section.insert("listen_addr", "0.0.0.0");
        section.insert("listen_port", self.port.to_string());
        section.insert("auth_file", self.userlist_path.clone());
        section.insert("admin_users", admin_users.clone());
        section.insert("stats_users", admin_users);
        section.insert("pidfile", PGBOUNCER_PIDFILE);
        section.insert("unix_socket_dir", "/tmp/");
        // Session state must never leak across clients in transaction pooling.
        section.insert("server_reset_query", "DISCARD ALL");
        section.insert("server_reset_query_always", "1");
        // pgjdbc named prepared statements require a non-zero cache.
        section.insert("max_prepared_statements", "200");

        // Control-plane settings win over the image defaults, so that the first
        // client already sees the correct pool budget.
        for (key, value) in &self.settings {
            section.insert(key, value);
        }
        if let Some(tls) = &self.tls_config {
            section.insert("client_tls_cert_file", tls.cert_path.clone());
            section.insert("client_tls_key_file", tls.key_path.clone());
            section.insert("client_tls_sslmode", "allow");
        }

        conf.write_to_file(&self.ini_path)
            .with_context(|| format!("failed to write PgBouncer ini {}", self.ini_path))?;

        // Best-effort mirror for the upstream sidecar layout (shared volume).
        if Path::new(PGBOUNCER_SHARED_INI_PATH)
            .parent()
            .is_some_and(Path::exists)
        {
            if let Err(err) = std::fs::copy(&self.ini_path, PGBOUNCER_SHARED_INI_PATH) {
                warn!(
                    "failed to mirror PgBouncer ini to {}: {err}",
                    PGBOUNCER_SHARED_INI_PATH
                );
            }
        }
        Ok(())
    }
}

/// Whether PgBouncer should be managed by `compute_ctl` in this environment.
///
/// * VMs (`AUTOSCALING` set): no, sysvinit's respawn owns the process.
/// * K8s Pods: yes, unless explicitly disabled via `NEON_PGBOUNCER_DISABLED=1`
///   (escape hatch for troubleshooting / rollback).
pub fn is_k8s() -> bool {
    std::env::var_os("AUTOSCALING").is_none()
}

pub fn is_enabled() -> bool {
    if !is_k8s() {
        return false;
    }
    match std::env::var("NEON_PGBOUNCER_DISABLED") {
        Ok(v) if !matches!(v.trim(), "" | "0" | "false" | "False") => {
            info!("pgbouncer is disabled by NEON_PGBOUNCER_DISABLED={v}");
            false
        }
        _ => true,
    }
}

pub fn is_running() -> bool {
    let pid = PGBOUNCER_PID.load(Ordering::SeqCst);
    pid != 0 && process_alive(pid)
}

fn exporter_running() -> bool {
    let pid = EXPORTER_PID.load(Ordering::SeqCst);
    pid != 0 && process_alive(pid)
}

fn process_alive(pid: u32) -> bool {
    kill(Pid::from_raw(pid as i32), None::<Signal>).is_ok()
}

fn next_backoff(attempt: u32) -> Duration {
    let factor = 1u32 << attempt.min(5);
    let delay = RESTART_BACKOFF_BASE.saturating_mul(factor);
    delay.min(RESTART_BACKOFF_MAX)
}

/// Forward log lines from a child process into `tracing`.
fn spawn_log_forwarder<R: std::io::Read + Send + 'static>(name: &'static str, stream: R) {
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            match line {
                Ok(line) => info!(target: "pgbouncer", "{}: {}", name, line),
                Err(err) => {
                    warn!(target: "pgbouncer", "{}: log stream ended: {err}", name);
                    return;
                }
            }
        }
    });
}

fn spawn_pgbouncer_process(cfg: &PgBouncerRuntimeConfig) -> Result<Child> {
    let mut child = Command::new(PGBOUNCER_BIN)
        .arg(&cfg.ini_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {PGBOUNCER_BIN} {}", cfg.ini_path))?;

    if let Some(stderr) = child.stderr.take() {
        spawn_log_forwarder("pgbouncer", stderr);
    }
    info!(
        pid = child.id(),
        ini = %cfg.ini_path,
        port = cfg.port,
        backend = %format!("{}:{}", cfg.backend_host, cfg.backend_port),
        "pgbouncer: process started"
    );
    Ok(child)
}

fn spawn_exporter_process(cfg: &PgBouncerRuntimeConfig) -> Result<Child> {
    let connstr = format!(
        "postgres://{}@{}:{}/pgbouncer?sslmode=disable",
        url_encode_userinfo(&cfg.admin.user, Some(cfg.admin.password.as_str())),
        cfg.backend_host,
        cfg.port
    );

    let mut child = Command::new(PGBOUNCER_EXPORTER_BIN)
        .arg(format!("--web.listen-address={PGBOUNCER_EXPORTER_LISTEN_ADDR}"))
        .arg(format!("--pgBouncer.connectionString={connstr}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {PGBOUNCER_EXPORTER_BIN}"))?;

    if let Some(stderr) = child.stderr.take() {
        spawn_log_forwarder("pgbouncer_exporter", stderr);
    }
    info!(
        pid = child.id(),
        addr = PGBOUNCER_EXPORTER_LISTEN_ADDR,
        admin = %cfg.admin.masked(),
        "pgbouncer_exporter: process started"
    );
    Ok(child)
}

/// Percent-encode userinfo for the exporter connection string.
fn url_encode_userinfo(user: &str, password: Option<&str>) -> String {
    fn encode(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }
    match password {
        Some(password) => format!("{}:{}", encode(user), encode(password)),
        None => encode(user),
    }
}

fn port_connectable(port: u16) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

/// Start the supervising task for PgBouncer (idempotent, one per process).
fn ensure_supervisor_started(cfg: PgBouncerRuntimeConfig) {
    if SUPERVISOR_ALIVE.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async move {
        let mut attempt: u32 = 0;
        loop {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                info!("pgbouncer: supervisor observed shutdown request, exiting");
                break;
            }

            let mut child = match spawn_pgbouncer_process(&cfg) {
                Ok(child) => child,
                Err(err) => {
                    error!("pgbouncer: failed to spawn process: {err:#}");
                    PGBOUNCER_UP.set(0);
                    tokio::time::sleep(next_backoff(attempt)).await;
                    attempt += 1;
                    continue;
                }
            };

            let pid = child.id();
            PGBOUNCER_PID.store(pid, Ordering::SeqCst);

            // Wait for the port; a process that dies here is reaped below and retried.
            let deadline = Instant::now() + STARTUP_TIMEOUT;
            let ready = loop {
                if port_connectable(cfg.port) {
                    break true;
                }
                if !process_alive(pid) || Instant::now() >= deadline {
                    break false;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            };
            PGBOUNCER_UP.set(if ready { 1 } else { 0 });
            if ready {
                info!(pid, port = cfg.port, "pgbouncer: accepting connections");
                attempt = 0;
            } else {
                error!(
                    pid,
                    port = cfg.port,
                    "pgbouncer: did not become ready within {STARTUP_TIMEOUT:?}"
                );
                kill(Pid::from_raw(pid as i32), Signal::SIGKILL).ok();
            }

            // Wait for the process to exit without blocking the runtime.
            let status = tokio::task::spawn_blocking(move || child.wait()).await;
            PGBOUNCER_PID.store(0, Ordering::SeqCst);
            PGBOUNCER_UP.set(0);

            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                info!("pgbouncer: process exited during shutdown");
                break;
            }

            match status {
                Ok(Ok(exit)) => {
                    RESTART_COUNT.fetch_add(1, Ordering::SeqCst);
                    PGBOUNCER_RESTARTS.inc();
                    error!(
                        pid,
                        code = exit.code(),
                        restarts = RESTART_COUNT.load(Ordering::SeqCst),
                        "pgbouncer: process exited unexpectedly; restarting"
                    );
                }
                Ok(Err(err)) => error!("pgbouncer: failed to reap process: {err}"),
                Err(err) => error!("pgbouncer: wait task failed: {err}"),
            }

            let backoff = next_backoff(attempt);
            info!("pgbouncer: restarting in {:?}", backoff);
            tokio::time::sleep(backoff).await;
            attempt += 1;
        }
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(0);
        SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
    });
}

/// Keep `pgbouncer_exporter` alive (idempotent, one per process).
fn ensure_exporter_started(cfg: PgBouncerRuntimeConfig) {
    if EXPORTER_SUPERVISOR_ALIVE.swap(true, Ordering::SeqCst) {
        return;
    }
    if !Path::new(PGBOUNCER_EXPORTER_BIN).exists() {
        warn!(
            "{PGBOUNCER_EXPORTER_BIN} is missing from the image; pooler metrics will be unavailable"
        );
        return;
    }
    tokio::spawn(async move {
        let mut attempt: u32 = 0;
        loop {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                info!("pgbouncer_exporter: supervisor observed shutdown request, exiting");
                break;
            }
            let mut child = match spawn_exporter_process(&cfg) {
                Ok(child) => child,
                Err(err) => {
                    error!("pgbouncer_exporter: failed to spawn process: {err:#}");
                    tokio::time::sleep(next_backoff(attempt)).await;
                    attempt += 1;
                    continue;
                }
            };
            let pid = child.id();
            EXPORTER_PID.store(pid, Ordering::SeqCst);

            let status = tokio::task::spawn_blocking(move || child.wait()).await;
            EXPORTER_PID.store(0, Ordering::SeqCst);
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                info!("pgbouncer_exporter: process exited during shutdown");
                break;
            }
            match status {
                Ok(Ok(exit)) => error!(
                    pid,
                    code = exit.code(),
                    "pgbouncer_exporter: process exited unexpectedly; restarting"
                ),
                Ok(Err(err)) => error!("pgbouncer_exporter: failed to reap process: {err}"),
                Err(err) => error!("pgbouncer_exporter: wait task failed: {err}"),
            }
            let backoff = next_backoff(attempt);
            tokio::time::sleep(backoff).await;
            attempt += 1;
        }
        EXPORTER_PID.store(0, Ordering::SeqCst);
        EXPORTER_SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
    });
}

/// Derive the PgBouncer admin credentials and Postgres backend port from the
/// compute connection config (the `<cloud_admin>` superuser URL that compute_ctl
/// already parses).
pub fn endpoint_from_conn_conf(conf: &tokio_postgres::Config) -> (String, Option<String>, u16) {
    let user = conf.get_user().unwrap_or("cloud_admin").to_string();
    let password = conf
        .get_password()
        .map(|p| String::from_utf8_lossy(p).to_string());
    let port = conf.get_ports().first().copied().unwrap_or(55433);
    (user, password, port)
}

/// Reconcile PgBouncer against the current compute spec.
///
/// * `settings: Some(..)` -> ensure the process runs (start if needed) and apply
///   the control-plane pool settings; `tune_pgbouncer` is invoked only after the
///   process accepts connections.
/// * `settings: None` -> the pooler was disabled on the control plane; make sure a
///   previously started PgBouncer is shut down gracefully (rollback path, JS-07).
/// * VM computes -> keep upstream behaviour (sysvinit owns the process, tune only).
pub async fn reconcile(
    conn_user: &str,
    conn_password: Option<&str>,
    backend_port: u16,
    settings: Option<&IndexMap<String, String>>,
    tls_config: Option<TlsConfig>,
) -> Result<()> {
    if !is_k8s() {
        // VM: sysvinit respawn owns PgBouncer; only push settings like upstream did.
        if let Some(settings) = settings {
            let admin = AdminCreds::resolve(conn_user, conn_password);
            if let Err(err) =
                crate::pg_helpers::tune_pgbouncer(settings.clone(), tls_config, Some(&admin)).await
            {
                error!("error while tuning pgbouncer (VM): {err:?}");
            }
        }
        return Ok(());
    }

    if !is_enabled() {
        return Ok(());
    }

    let Some(settings) = settings else {
        if is_running() || PGBOUNCER_PID.load(Ordering::SeqCst) != 0 {
            info!("pgbouncer_settings removed from the spec; shutting PgBouncer down (rollback)");
            shutdown_gracefully();
        }
        return Ok(());
    };

    let admin = AdminCreds::resolve(conn_user, conn_password);
    let cfg = PgBouncerRuntimeConfig::build(
        backend_port,
        conn_user,
        admin.clone(),
        settings.clone(),
        tls_config.clone(),
    );

    // 1. Files first: the first client must already hit the right backend port and
    //    the correct admin/auth users (a later RELOAD would be too late). A failure
    //    here means PgBouncer cannot start => the control plane must keep routing
    //    this Pod to 55433 (readiness on 6432 will never pass), so log FATAL loudly.
    if let Err(err) = cfg.write_userlist() {
        error!(
            "pgbouncer: FATAL cannot prepare {}: {err:#}; PgBouncer will not start for this \
             compute and the control plane must keep routing to 55433 (pooling disabled)",
            cfg.userlist_path
        );
        return Err(err);
    }
    if let Err(err) = cfg.write_ini() {
        error!(
            "pgbouncer: FATAL cannot prepare {}: {err:#}; PgBouncer will not start for this \
             compute and the control plane must keep routing to 55433 (pooling disabled)",
            cfg.ini_path
        );
        return Err(err);
    }

    // 2. Process + supervision. Clearing the shutdown latch makes the pooler
    //    startable again when it was disabled and later re-enabled (rollback and
    //    roll-forward on a live compute).
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    let mut last_err = None;
    for attempt in 0..2 {
        ensure_supervisor_started(cfg.clone());

        // 3. Wait for the port, so `tune_pgbouncer` (admin console) cannot race startup.
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        while !port_connectable(cfg.port) {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                bail!("pgbouncer startup aborted: shutdown requested");
            }
            if Instant::now() >= deadline {
                last_err = Some(format!(
                    "pgbouncer did not accept connections on 127.0.0.1:{} within {:?}",
                    cfg.port, STARTUP_TIMEOUT
                ));
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if last_err.is_none() {
            break;
        }
        if attempt == 1 {
            bail!(last_err.take().unwrap());
        }
        warn!("pgbouncer: startup attempt {} failed, retrying once", attempt + 1);
    }

    // 4. Exporter (AOM scraping, CD-7).
    ensure_exporter_started(cfg.clone());

    // 5. Admin-console tune: makes the runtime state match the ini right away and
    //    surfaces bad ini keys instead of failing silently on the next restart.
    if let Err(err) =
        crate::pg_helpers::tune_pgbouncer(settings.clone(), tls_config, Some(&admin)).await
    {
        // Do not fail compute startup because of pooler tuning, but make it loud.
        error!("error while tuning pgbouncer: {err:#}");
    }

    Ok(())
}

/// Gracefully stop PgBouncer and the exporter. Safe to call multiple times and
/// from a signal-handling context (no async runtime required).
pub fn shutdown_gracefully() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);

    if exporter_running() {
        let pid = EXPORTER_PID.swap(0, Ordering::SeqCst);
        info!(pid, "pgbouncer_exporter: sending SIGTERM");
        kill(Pid::from_raw(pid as i32), Signal::SIGTERM).ok();
        if !wait_for_exit(pid, Duration::from_secs(2)) {
            warn!(pid, "pgbouncer_exporter: still alive, sending SIGKILL");
            kill(Pid::from_raw(pid as i32), Signal::SIGKILL).ok();
        }
    }

    let pid = match PGBOUNCER_PID.load(Ordering::SeqCst) {
        0 => match read_pidfile() {
            Some(pid) => pid,
            None => {
                info!("pgbouncer: not running, nothing to shut down");
                return;
            }
        },
        pid => pid,
    };
    if !process_alive(pid) {
        info!(pid, "pgbouncer: process already gone");
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(0);
        return;
    }

    // SIGINT is PgBouncer's "safe shutdown": stop accepting new clients and wait
    // for existing ones, which is what Pod graceful deletion needs. Escalate to
    // SIGTERM/SIGKILL only when the budget is exhausted.
    info!(pid, "pgbouncer: sending SIGINT for safe shutdown");
    kill(Pid::from_raw(pid as i32), Signal::SIGINT).ok();
    if wait_for_exit(pid, SHUTDOWN_SAFE_TIMEOUT) {
        info!(pid, "pgbouncer: gracefully stopped");
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(0);
        return;
    }

    warn!(pid, "pgbouncer: graceful shutdown timed out, sending SIGTERM");
    kill(Pid::from_raw(pid as i32), Signal::SIGTERM).ok();
    if wait_for_exit(pid, SHUTDOWN_TERM_TIMEOUT) {
        info!(pid, "pgbouncer: stopped after SIGTERM");
    } else {
        warn!(pid, "pgbouncer: still alive, sending SIGKILL");
        kill(Pid::from_raw(pid as i32), Signal::SIGKILL).ok();
    }
    PGBOUNCER_PID.store(0, Ordering::SeqCst);
    PGBOUNCER_UP.set(0);
}

fn wait_for_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !process_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !process_alive(pid)
}

fn read_pidfile() -> Option<u32> {
    let content = std::fs::read_to_string(PGBOUNCER_PIDFILE).ok()?;
    content.trim().parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(next_backoff(0), Duration::from_secs(1));
        assert_eq!(next_backoff(1), Duration::from_secs(2));
        assert_eq!(next_backoff(2), Duration::from_secs(4));
        assert_eq!(next_backoff(10), RESTART_BACKOFF_MAX);
        assert_eq!(next_backoff(u32::MAX), RESTART_BACKOFF_MAX);
    }

    #[test]
    fn userlist_lines_are_escaped() {
        assert_eq!(
            userlist_line("cloud_admin", "p@ss"),
            "\"cloud_admin\" \"p@ss\"\n"
        );
        assert_eq!(userlist_line("u", "a\"b\\c"), "\"u\" \"a\\\"b\\\\c\"\n");
    }

    #[test]
    fn connstr_values_are_quoted_when_needed() {
        assert_eq!(quote_connstr_value("simple"), "simple");
        assert_eq!(quote_connstr_value("has space"), "'has space'");
        assert_eq!(quote_connstr_value("a'b"), "'a\\'b'");
        assert_eq!(quote_connstr_value("a\\b"), "'a\\\\b'");
    }

    #[test]
    fn admin_credentials_are_masked_in_logs() {
        let admin = AdminCreds {
            user: "cloud_admin".to_string(),
            password: "secret".to_string(),
            source: "test",
            extra_userlist: vec![],
        };
        assert_eq!(
            admin.connstr_fragment(),
            "user=cloud_admin sslmode=disable password=secret"
        );
        assert!(!admin.masked().contains("secret"));
    }

    #[test]
    fn database_entry_targets_local_postgres() {
        let cfg = PgBouncerRuntimeConfig::build(
            55433,
            "cloud_admin",
            AdminCreds {
                user: "cloud_admin".to_string(),
                password: "generated".to_string(),
                source: "test",
                extra_userlist: vec![],
            },
            IndexMap::new(),
            None,
        );
        assert_eq!(
            cfg.database_entry(),
            "host=127.0.0.1 port=55433 auth_user=cloud_admin application_name=pgbouncer"
        );
    }

    #[test]
    fn exporter_connstr_is_url_encoded() {
        assert_eq!(
            url_encode_userinfo("cloud_admin", Some("p@ss/word")),
            "cloud_admin:p%40ss%2Fword"
        );
        assert_eq!(url_encode_userinfo("cloud_admin", None), "cloud_admin");
    }

    #[test]
    fn credentials_are_generated_when_nothing_is_provided() {
        // Mirrors the LakeBase K8s reality: no env, no password in `-C`.
        let admin = AdminCreds::resolve_with(None, None, "cloud_admin", None);
        assert_eq!(admin.user, PGBOUNCER_LOCAL_ADMIN_USER);
        assert!(!admin.password.is_empty(), "password must be generated");
        assert!(admin.password.len() >= 32);
        assert_eq!(admin.source, "generated");
        // R-4: no fabricated credential for the auth_query user. Only the admin
        // identity is written to userlist.txt.
        assert!(
            admin.extra_userlist.is_empty(),
            "must not fabricate a password for the auth_query user: {:?}",
            admin.extra_userlist
        );
        assert!(!admin.masked().contains(&admin.password));
    }

    #[test]
    fn env_credentials_win_and_are_not_duplicated() {
        let admin = AdminCreds::resolve_with(
            Some("cloud_admin".to_string()),
            Some("s3cret".to_string()),
            "cloud_admin",
            None,
        );
        assert_eq!(admin.user, "cloud_admin");
        assert_eq!(admin.password, "s3cret");
        assert_eq!(admin.source, "env");
        // The admin user already covers auth_query: no duplicate userlist entry.
        assert!(admin.extra_userlist.is_empty());
    }

    #[test]
    fn upstream_postgres_password_convention_is_supported() {
        let admin = AdminCreds::resolve_with(None, Some("pg-pass".to_string()), "cloud_admin", None);
        assert_eq!(admin.user, "postgres");
        assert_eq!(admin.password, "pg-pass");
        assert_eq!(admin.source, "env (PGBOUNCER_PASSWORD)");
        // R-4: PGBOUNCER_PASSWORD is the admin console password only; the
        // auth_query user gets an entry solely when a real password is known.
        assert!(admin.extra_userlist.is_empty());
    }

    #[test]
    fn connstring_password_is_seeded_for_auth_query() {
        let admin = AdminCreds::resolve_with(None, None, "cloud_admin", Some("conn-pass"));
        assert_eq!(admin.user, PGBOUNCER_LOCAL_ADMIN_USER);
        assert_eq!(admin.extra_userlist.len(), 1);
        assert_eq!(admin.extra_userlist[0].0, "cloud_admin");
        // real value, never synthesised
        assert_eq!(admin.extra_userlist[0].1, "conn-pass");
    }

    #[test]
    fn empty_connstring_password_is_treated_as_absent() {
        let admin = AdminCreds::resolve_with(None, None, "cloud_admin", Some(""));
        assert!(
            admin.extra_userlist.is_empty(),
            "empty password must not be seeded"
        );
    }

    #[test]
    fn write_userlist_creates_a_non_empty_0600_file_in_a_writable_dir() {
        let dir = std::env::temp_dir().join(format!(
            "pgbouncer-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let userlist = dir.join("userlist.txt").to_string_lossy().to_string();

        let cfg = PgBouncerRuntimeConfig {
            ini_path: "/nonexistent/pgbouncer.ini".to_string(),
            userlist_path: userlist.clone(),
            port: PGBOUNCER_PORT,
            backend_host: "127.0.0.1".to_string(),
            backend_port: 55433,
            auth_user: "cloud_admin".to_string(),
            admin: AdminCreds::resolve_with(None, None, "cloud_admin", None),
            settings: IndexMap::new(),
            tls_config: None,
        };
        cfg.write_userlist().expect("userlist must be writable");

        let content = std::fs::read_to_string(&userlist).expect("userlist must exist");
        assert!(!content.trim().is_empty(), "userlist must not be empty");
        assert!(content.contains(PGBOUNCER_LOCAL_ADMIN_USER));
        // R-4: without a real password the auth_query user must NOT be listed,
        // otherwise PgBouncer would verify superuser clients against a fake secret.
        assert!(
            !content.contains("cloud_admin"),
            "userlist must not contain a fabricated cloud_admin entry: {content}"
        );
        assert_eq!(content.lines().count(), 1, "only the admin entry: {content}");

        let mode = std::fs::metadata(&userlist).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "userlist must be 0600, got {mode:o}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_userlist_reports_unwritable_path() {
        let cfg = PgBouncerRuntimeConfig {
            ini_path: "/nonexistent/pgbouncer.ini".to_string(),
            // `/proc` is never writable for a non-root user.
            userlist_path: "/proc/pgbouncer-denied/userlist.txt".to_string(),
            port: PGBOUNCER_PORT,
            backend_host: "127.0.0.1".to_string(),
            backend_port: 55433,
            auth_user: "cloud_admin".to_string(),
            admin: AdminCreds::resolve_with(None, None, "cloud_admin", None),
            settings: IndexMap::new(),
            tls_config: None,
        };
        let err = cfg.write_userlist().expect_err("must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("failed to create PgBouncer state dir"), "unexpected: {msg}");
    }

    /// Unique temp dir per test. Unit tests run as an arbitrary user in CI, so the
    /// real paths (`/etc/pgbouncer.ini`, `/var/db/postgres/pgbouncer`) are never used.
    fn temp_dir_for(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pgbouncer-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("create PgBouncer test dir");
        dir
    }

    /// Config whose admin identity differs from `auth_user`, so the `admin_users`
    /// and `userlist.txt` joins have a second, distinct user to add - plus a
    /// duplicate that must be dropped.
    fn temp_config(dir: &std::path::Path) -> PgBouncerRuntimeConfig {
        PgBouncerRuntimeConfig {
            ini_path: dir.join("pgbouncer.ini").to_string_lossy().to_string(),
            userlist_path: dir
                .join("state")
                .join("userlist.txt")
                .to_string_lossy()
                .to_string(),
            port: PGBOUNCER_PORT,
            backend_host: "127.0.0.1".to_string(),
            backend_port: 55433,
            auth_user: "cloud_admin".to_string(),
            admin: AdminCreds {
                user: "pgbouncer_admin".to_string(),
                password: "admin-secret".to_string(),
                source: "test",
                extra_userlist: vec![
                    // Same user as the admin identity: must be deduplicated.
                    ("pgbouncer_admin".to_string(), "stale-secret".to_string()),
                    ("cloud_admin".to_string(), "conn-pass".to_string()),
                ],
            },
            settings: IndexMap::new(),
            tls_config: None,
        }
    }

    /// Set (`Some`) or clear (`None`) one environment variable.
    #[allow(unsafe_code)]
    fn set_env(key: &str, value: Option<&std::ffi::OsStr>) {
        // SAFETY: unit tests in this crate share one process, but no other test in
        // `compute_tools` reads `AUTOSCALING`, `NEON_PGBOUNCER_DISABLED`,
        // `PGBOUNCER_ADMIN_USER` or `PGBOUNCER_PASSWORD` concurrently, and every
        // caller restores the previous values before returning.
        unsafe {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }

    /// Serializes the two tests that inspect the process-wide pid atomics, so
    /// `--test-threads=4` cannot let one observe the other's pid.
    static PID_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn pid_guard() -> std::sync::MutexGuard<'static, ()> {
        PID_LOCK.lock().unwrap_or_else(|err| err.into_inner())
    }

    #[test]
    fn write_ini_rewrites_the_runtime_section() {
        let dir = temp_dir_for("ini-runtime");
        let cfg = temp_config(&dir);
        std::fs::write(
            &cfg.ini_path,
            "[databases]\n\n[pgbouncer]\npool_mode = transaction\nmax_client_conn = 500\n",
        )
        .expect("seed the image-provided ini");

        cfg.write_ini().expect("write_ini must succeed");

        let conf = Ini::load_from_file(&cfg.ini_path).expect("the rewritten ini must parse");
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "listen_addr"),
            Some("0.0.0.0")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "listen_port"),
            Some(PGBOUNCER_PORT.to_string().as_str())
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "auth_file"),
            Some(cfg.userlist_path.as_str())
        );
        // Admin and stats users are exactly the users listed in `userlist.txt`.
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "admin_users"),
            Some("pgbouncer_admin,cloud_admin")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "stats_users"),
            Some("pgbouncer_admin,cloud_admin")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "pidfile"),
            Some(PGBOUNCER_PIDFILE)
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "unix_socket_dir"),
            Some("/tmp/")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "server_reset_query"),
            Some("DISCARD ALL")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "server_reset_query_always"),
            Some("1")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "max_prepared_statements"),
            Some("200")
        );
        // Untouched image defaults survive the rewrite.
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "pool_mode"),
            Some("transaction")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "max_client_conn"),
            Some("500")
        );
        // One wildcard database entry pointing at this compute's Postgres.
        assert_eq!(
            conf.get_from(Some("databases"), "*"),
            Some(cfg.database_entry().as_str())
        );
    }

    #[test]
    fn write_ini_applies_control_plane_settings_and_client_tls() {
        let dir = temp_dir_for("ini-settings");
        let mut cfg = temp_config(&dir);
        std::fs::write(
            &cfg.ini_path,
            "[databases]\n\n[pgbouncer]\npool_mode = transaction\n",
        )
        .expect("seed the image-provided ini");
        cfg.settings
            .insert("default_pool_size".to_string(), "42".to_string());
        cfg.settings
            .insert("pool_mode".to_string(), "session".to_string());
        cfg.tls_config = Some(TlsConfig {
            key_path: "/tls/tls.key".to_string(),
            cert_path: "/tls/tls.crt".to_string(),
        });

        cfg.write_ini().expect("write_ini must succeed");

        let conf = Ini::load_from_file(&cfg.ini_path).expect("the rewritten ini must parse");
        // Control-plane settings win over the image defaults ...
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "default_pool_size"),
            Some("42")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "pool_mode"),
            Some("session")
        );
        // ... and TLS is terminated inside PgBouncer when the control plane asks.
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "client_tls_cert_file"),
            Some("/tls/tls.crt")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "client_tls_key_file"),
            Some("/tls/tls.key")
        );
        assert_eq!(
            conf.get_from(Some("pgbouncer"), "client_tls_sslmode"),
            Some("allow")
        );
    }

    #[test]
    fn write_ini_reports_a_missing_pgbouncer_section() {
        let dir = temp_dir_for("ini-no-section");
        let cfg = temp_config(&dir);
        let seeded = "[databases]\n\n[users]\nsomeone = 1\n";
        std::fs::write(&cfg.ini_path, seeded).expect("seed an ini without [pgbouncer]");

        let err = cfg
            .write_ini()
            .expect_err("a missing [pgbouncer] section must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("has no [pgbouncer] section"),
            "unexpected: {msg}"
        );
        assert!(msg.contains(&cfg.ini_path), "the path must be in: {msg}");
        // The operator's file is left untouched instead of being half-rewritten.
        assert_eq!(std::fs::read_to_string(&cfg.ini_path).unwrap(), seeded);
    }

    #[test]
    fn write_ini_reports_a_missing_ini_file() {
        let dir = temp_dir_for("ini-missing");
        let cfg = temp_config(&dir); // the ini is never created

        let err = cfg.write_ini().expect_err("a missing ini must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to load PgBouncer ini"),
            "unexpected: {msg}"
        );
        assert!(msg.contains(&cfg.ini_path), "the path must be in: {msg}");
    }

    #[test]
    fn write_userlist_dedups_extra_users() {
        let dir = temp_dir_for("userlist-dedup");
        let cfg = temp_config(&dir); // `state/` does not exist yet

        cfg.write_userlist().expect("userlist must be writable");

        let content = std::fs::read_to_string(&cfg.userlist_path).expect("userlist must exist");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "the duplicate admin entry must be dropped: {content}"
        );
        assert_eq!(lines[0], "\"pgbouncer_admin\" \"admin-secret\"");
        assert_eq!(lines[1], "\"cloud_admin\" \"conn-pass\"");

        let mode = std::fs::metadata(&cfg.userlist_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "userlist must be 0600, got {mode:o}");
    }

    #[test]
    fn write_userlist_reports_a_write_failure() {
        let dir = temp_dir_for("userlist-write-error");
        let cfg = temp_config(&dir);
        // The parent exists, so creating the state dir succeeds and `write` is what
        // fails - true for root as well, unlike permission bits.
        std::fs::create_dir_all(&cfg.userlist_path).expect("create the state dir");

        let err = cfg
            .write_userlist()
            .expect_err("writing over a directory must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to write PgBouncer userlist"),
            "unexpected: {msg}"
        );
        assert!(
            msg.contains(&cfg.userlist_path),
            "the path must be in: {msg}"
        );
    }

    #[test]
    fn connstr_fragment_quotes_awkward_passwords() {
        let admin = AdminCreds {
            user: "cloud_admin".to_string(),
            password: "p@ss word'".to_string(),
            source: "test",
            extra_userlist: vec![],
        };
        // A generated/env password with a space or a quote must stay one value.
        assert_eq!(
            admin.connstr_fragment(),
            "user=cloud_admin sslmode=disable password='p@ss word\\''"
        );
        // ... and the redacted form never leaks it.
        let masked = admin.masked();
        assert!(!masked.contains("p@ss"), "the password leaked: {masked}");
        assert!(masked.contains("<redacted>"), "unexpected: {masked}");
    }

    #[test]
    fn endpoint_from_conn_conf_prefers_the_connstring_values() {
        let conf: tokio_postgres::Config = "host=127.0.0.1 port=55444 user=cloud_admin \
                                            password=s3cret"
            .parse()
            .expect("valid libpq connstring");
        let (user, password, port) = endpoint_from_conn_conf(&conf);
        assert_eq!(user, "cloud_admin");
        assert_eq!(password.as_deref(), Some("s3cret"));
        assert_eq!(port, 55444);

        // The `-C` connstring may carry nothing but the host: fall back to the
        // LakeBase defaults (superuser name and local Postgres port).
        let bare: tokio_postgres::Config =
            "host=127.0.0.1".parse().expect("valid libpq connstring");
        let (user, password, port) = endpoint_from_conn_conf(&bare);
        assert_eq!(user, "cloud_admin");
        assert_eq!(password, None);
        assert_eq!(port, 55433);
    }

    #[test]
    fn is_running_and_process_liveness_track_the_pid() {
        let _guard = pid_guard();
        // Nothing recorded yet: neither process is considered running.
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        EXPORTER_PID.store(0, Ordering::SeqCst);
        assert!(!is_running(), "pid 0 must not be reported as running");
        assert!(!exporter_running(), "pid 0 must not be reported as running");

        // Our own pid is alive; a live pid must not be reported as exited.
        let self_pid = std::process::id();
        PGBOUNCER_PID.store(self_pid, Ordering::SeqCst);
        EXPORTER_PID.store(self_pid, Ordering::SeqCst);
        assert!(is_running());
        assert!(exporter_running());
        assert!(process_alive(self_pid));
        assert!(!wait_for_exit(self_pid, Duration::ZERO));

        // A reaped child is gone, so the wait loop reports it immediately.
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .expect("spawn /bin/sh");
        let dead_pid = child.id();
        child.wait().expect("reap the helper process");
        assert!(!process_alive(dead_pid));
        assert!(wait_for_exit(dead_pid, Duration::from_millis(10)));

        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        EXPORTER_PID.store(0, Ordering::SeqCst);
    }

    #[test]
    fn exporter_start_is_a_noop_without_the_binary() {
        let _guard = pid_guard();
        // The image ships `/bin/pgbouncer_exporter`; on a build/dev machine it is
        // absent, which is exactly the "metrics unavailable" branch.
        if Path::new(PGBOUNCER_EXPORTER_BIN).exists() {
            return;
        }
        let dir = temp_dir_for("exporter-missing");
        ensure_exporter_started(temp_config(&dir));
        assert!(
            !exporter_running(),
            "no exporter may be reported when the binary is missing"
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn env_switches_control_enablement_and_credentials() {
        let _guard = pid_guard();
        // Restored before returning so no other test observes leaked state.
        const KEYS: [&str; 4] = [
            "AUTOSCALING",
            "NEON_PGBOUNCER_DISABLED",
            "PGBOUNCER_ADMIN_USER",
            "PGBOUNCER_PASSWORD",
        ];
        let saved: Vec<Option<OsString>> = KEYS.iter().map(|key| std::env::var_os(key)).collect();

        for key in KEYS {
            set_env(key, None);
        }

        // K8s compute (no `AUTOSCALING`) with no disable flag: the pooler is on.
        assert!(is_k8s(), "an unset AUTOSCALING means a K8s compute");
        assert!(is_enabled(), "the pooler must default to enabled");
        for value in ["", "0", "false", "False"] {
            set_env("NEON_PGBOUNCER_DISABLED", Some(OsStr::new(value)));
            assert!(is_enabled(), "{value:?} must keep the pooler enabled");
        }
        // The check trims and is case-insensitive, so `" false "` still means "on".
        set_env("NEON_PGBOUNCER_DISABLED", Some(OsStr::new(" false ")));
        assert!(is_enabled(), "the disable check must trim the value");
        for value in ["1", "true", "yes", " 1 "] {
            set_env("NEON_PGBOUNCER_DISABLED", Some(OsStr::new(value)));
            assert!(!is_enabled(), "{value:?} must disable the pooler");
        }

        // VM computes are owned by sysvinit, so compute_ctl never manages the process.
        set_env("AUTOSCALING", Some(OsStr::new("1")));
        assert!(!is_k8s());
        assert!(!is_enabled());

        for key in KEYS {
            set_env(key, None);
        }

        // `resolve()` reads the same matrix out of the process environment.
        let admin = AdminCreds::resolve("cloud_admin", None);
        assert_eq!(admin.user, PGBOUNCER_LOCAL_ADMIN_USER);
        assert_eq!(admin.source, "generated");
        assert!(!admin.password.is_empty());
        assert!(admin.extra_userlist.is_empty());

        set_env("PGBOUNCER_ADMIN_USER", Some(OsStr::new("pool_admin")));
        let admin = AdminCreds::resolve("cloud_admin", None);
        assert_eq!(admin.user, "pool_admin");
        assert_eq!(admin.source, "generated (env user, no password)");
        assert!(!admin.password.is_empty());
        assert!(admin.extra_userlist.is_empty());

        set_env("PGBOUNCER_PASSWORD", Some(OsStr::new("env-pass")));
        let admin = AdminCreds::resolve("cloud_admin", Some("conn-pass"));
        assert_eq!(admin.user, "pool_admin");
        assert_eq!(admin.password, "env-pass");
        assert_eq!(admin.source, "env");
        // A real superuser password is still seeded for `auth_query`.
        assert_eq!(
            admin.extra_userlist,
            vec![("cloud_admin".to_string(), "conn-pass".to_string())]
        );

        for (key, value) in KEYS.iter().zip(saved) {
            set_env(key, value.as_deref());
        }
    }

    /// A `Read` fixture that reports from `Drop` once the forwarding thread is done
    /// with the stream, so the test never has to sleep and never waits forever.
    struct SignalReader {
        data: Option<std::io::Cursor<Vec<u8>>>,
        error: Option<std::io::ErrorKind>,
        done: std::sync::mpsc::Sender<()>,
    }

    impl std::io::Read for SignalReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(kind) = self.error.take() {
                return Err(std::io::Error::new(kind, "simulated log stream failure"));
            }
            match &mut self.data {
                Some(data) => std::io::Read::read(data, buf),
                None => Ok(0),
            }
        }
    }

    impl Drop for SignalReader {
        fn drop(&mut self) {
            // The receiver is only gone if the test thread already panicked.
            let _ = self.done.send(());
        }
    }

    fn signal_reader(
        data: Option<&[u8]>,
        error: Option<std::io::ErrorKind>,
    ) -> (SignalReader, std::sync::mpsc::Receiver<()>) {
        let (done, wait) = std::sync::mpsc::channel();
        let reader = SignalReader {
            data: data.map(|bytes| std::io::Cursor::new(bytes.to_vec())),
            error,
            done,
        };
        (reader, wait)
    }

    /// `/bin/sleep` stands in for the supervised processes: these tests exercise the
    /// signal handling and pid bookkeeping, but never start PgBouncer or Postgres.
    fn spawn_sleeper() -> Child {
        Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("/bin/sleep must be available")
    }

    /// Spawn the stand-in and reap it from a helper thread. Without the reaping the
    /// exit would leave a zombie, which `process_alive` still reports as alive, so
    /// the shutdown would sit out its full SIGINT timeout instead of moving on.
    fn spawn_reaped_sleeper() -> (u32, std::sync::mpsc::Receiver<std::process::ExitStatus>) {
        let mut child = spawn_sleeper();
        let pid = child.id();
        let (reaped, status) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let exit = child.wait().expect("/bin/sleep must be waitable");
            // The receiver only goes away if the test already failed.
            let _ = reaped.send(exit);
        });
        (pid, status)
    }

    /// Keeps `/tmp/pgbouncer.pid` out of the way for the duration of one test and
    /// puts back whatever was there, so a leftover file on a build machine cannot
    /// make a test pass without exercising anything.
    ///
    /// A machine that really runs PgBouncer is skipped instead of signalled.
    struct PidfileGuard {
        saved: Option<Vec<u8>>,
    }

    impl PidfileGuard {
        fn acquire() -> Option<Self> {
            let saved = std::fs::read(PGBOUNCER_PIDFILE).ok();
            if read_pidfile().is_some_and(process_alive) {
                return None;
            }
            let _ = std::fs::remove_file(PGBOUNCER_PIDFILE);
            Some(Self { saved })
        }
    }

    impl Drop for PidfileGuard {
        fn drop(&mut self) {
            match self.saved.take() {
                Some(bytes) => {
                    let _ = std::fs::write(PGBOUNCER_PIDFILE, bytes);
                }
                None => {
                    let _ = std::fs::remove_file(PGBOUNCER_PIDFILE);
                }
            }
        }
    }

    fn save_env(keys: &[&str]) -> Vec<Option<OsString>> {
        keys.iter().map(|key| std::env::var_os(key)).collect()
    }

    fn restore_env(keys: &[&str], saved: Vec<Option<OsString>>) {
        for (key, value) in keys.iter().zip(saved) {
            set_env(key, value.as_deref());
        }
    }

    fn current_thread_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime")
    }

    /// Run `setup` (which spawns background tasks) on a current-thread runtime and
    /// yield to the scheduler until `done` holds.
    fn run_with_tasks<S, D>(setup: S, done: D)
    where
        S: FnOnce(),
        D: Fn() -> bool,
    {
        let runtime = current_thread_runtime();
        runtime.block_on(async {
            setup();
            for _ in 0..1_000 {
                if done() {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!("the spawned task never settled");
        });
    }

    const RECONCILE_ENV: [&str; 2] = ["AUTOSCALING", "NEON_PGBOUNCER_DISABLED"];

    #[test]
    fn log_forwarder_drains_lines_and_gives_up_on_read_errors() {
        let (stream, done) =
            signal_reader(Some(b"pfg: listening on 0.0.0.0:6432\nsecond line\n"), None);
        spawn_log_forwarder("pgbouncer", stream);
        done.recv_timeout(Duration::from_secs(10))
            .expect("the forwarding thread must consume the whole log stream");

        let (stream, done) = signal_reader(None, Some(std::io::ErrorKind::BrokenPipe));
        spawn_log_forwarder("pgbouncer_exporter", stream);
        done.recv_timeout(Duration::from_secs(10))
            .expect("a broken log stream must end the forwarding thread");
    }

    #[test]
    fn port_connectable_tracks_a_loopback_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let port = listener.local_addr().expect("bound address").port();
        assert!(
            port_connectable(port),
            "a bound loopback port must accept connections"
        );
        // Drain the probe connection first: a connection left in the accept queue
        // keeps the closed port answerable for a moment.
        listener
            .set_nonblocking(true)
            .expect("make the listener non-blocking");
        for _ in 0..100 {
            match listener.accept() {
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(err) => panic!("accepting the probe connection failed: {err}"),
            }
        }
        drop(listener);

        let mut attempts = 0;
        while port_connectable(port) {
            attempts += 1;
            assert!(attempts < 100, "a closed port must not stay reachable");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn supervisor_exits_immediately_when_shutdown_was_requested() {
        let _guard = pid_guard();
        let previous = SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst);
        SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(0);
        let dir = temp_dir_for("supervisor-shutdown");
        let cfg = temp_config(&dir);

        run_with_tasks(
            || {
                ensure_supervisor_started(cfg.clone());
                // A second reconcile must reuse the running supervisor.
                ensure_supervisor_started(cfg.clone());
                assert!(
                    SUPERVISOR_ALIVE.load(Ordering::SeqCst),
                    "the supervisor must be registered before the task runs"
                );
            },
            || !SUPERVISOR_ALIVE.load(Ordering::SeqCst),
        );

        assert_eq!(
            PGBOUNCER_PID.load(Ordering::SeqCst),
            0,
            "a shutdown request must not lead to a spawn"
        );
        assert_eq!(PGBOUNCER_UP.get(), 0);
        SHUTDOWN_REQUESTED.store(previous, Ordering::SeqCst);
    }

    #[test]
    fn exporter_start_is_idempotent_and_observes_the_shutdown_latch() {
        let _guard = pid_guard();
        let previous_shutdown = SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst);
        EXPORTER_SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
        EXPORTER_PID.store(0, Ordering::SeqCst);
        let dir = temp_dir_for("exporter-supervisor");
        let cfg = temp_config(&dir);
        let binary_missing = !Path::new(PGBOUNCER_EXPORTER_BIN).exists();

        run_with_tasks(
            || {
                ensure_exporter_started(cfg.clone());
                // Without the binary the supervisor task is not started at all, so a
                // second call returns before doing any work.
                ensure_exporter_started(cfg.clone());
                assert!(
                    EXPORTER_SUPERVISOR_ALIVE.load(Ordering::SeqCst),
                    "the exporter supervisor must be registered before the task runs"
                );
            },
            || binary_missing || !EXPORTER_SUPERVISOR_ALIVE.load(Ordering::SeqCst),
        );

        assert_eq!(
            EXPORTER_PID.load(Ordering::SeqCst),
            0,
            "a shutdown request must not lead to a spawn"
        );
        if !binary_missing {
            assert!(
                !EXPORTER_SUPERVISOR_ALIVE.load(Ordering::SeqCst),
                "the exporter supervisor must exit on the shutdown latch"
            );
        }
        EXPORTER_SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
        SHUTDOWN_REQUESTED.store(previous_shutdown, Ordering::SeqCst);
    }

    #[test]
    fn reconcile_on_a_vm_returns_without_managing_the_process() {
        let _guard = pid_guard();
        let saved = save_env(&RECONCILE_ENV);
        set_env("AUTOSCALING", Some(OsStr::new("1")));
        set_env("NEON_PGBOUNCER_DISABLED", None);
        SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
        PGBOUNCER_PID.store(0, Ordering::SeqCst);

        current_thread_runtime().block_on(async {
            reconcile("cloud_admin", None, 55433, None, None)
                .await
                .expect("the VM path must not fail the compute");
        });

        assert!(!is_k8s(), "AUTOSCALING marks a VM compute");
        assert!(
            !SUPERVISOR_ALIVE.load(Ordering::SeqCst),
            "sysvinit owns the process on a VM, compute_ctl must not supervise it"
        );
        restore_env(&RECONCILE_ENV, saved);
    }

    #[test]
    fn reconcile_returns_early_when_the_pooler_is_disabled() {
        let _guard = pid_guard();
        let saved = save_env(&RECONCILE_ENV);
        set_env("AUTOSCALING", None);
        set_env("NEON_PGBOUNCER_DISABLED", Some(OsStr::new("1")));
        SUPERVISOR_ALIVE.store(false, Ordering::SeqCst);
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(0);
        let mut settings = IndexMap::new();
        settings.insert("default_pool_size".to_string(), "42".to_string());

        current_thread_runtime().block_on(async {
            reconcile("cloud_admin", None, 55433, Some(&settings), None)
                .await
                .expect("a disabled pooler must not fail the compute");
        });

        assert!(is_k8s(), "an unset AUTOSCALING means a K8s compute");
        assert!(
            !is_enabled(),
            "NEON_PGBOUNCER_DISABLED turns the pooler off"
        );
        assert!(
            !SUPERVISOR_ALIVE.load(Ordering::SeqCst),
            "a disabled pooler must not be supervised"
        );
        assert_eq!(PGBOUNCER_PID.load(Ordering::SeqCst), 0);
        restore_env(&RECONCILE_ENV, saved);
    }

    #[test]
    fn reconcile_without_settings_stops_a_running_pooler() {
        let _guard = pid_guard();
        let Some(_pidfile) = PidfileGuard::acquire() else {
            return;
        };
        let saved = save_env(&RECONCILE_ENV);
        set_env("AUTOSCALING", None);
        set_env("NEON_PGBOUNCER_DISABLED", None);
        assert!(is_k8s() && is_enabled());
        let (pid, reaped) = spawn_reaped_sleeper();
        PGBOUNCER_PID.store(pid, Ordering::SeqCst);
        PGBOUNCER_UP.set(1);

        let runtime = current_thread_runtime();
        runtime.block_on(async {
            // The control plane dropped `pgbouncer_settings`: roll back.
            reconcile("cloud_admin", None, 55433, None, None)
                .await
                .expect("the rollback path must not fail the compute");
        });
        let status = reaped
            .recv_timeout(Duration::from_secs(20))
            .expect("the pooler stand-in must be reaped");
        assert_eq!(
            status.signal(),
            Some(Signal::SIGINT as i32),
            "a rollback must stop the pooler gracefully before anything harsher"
        );
        assert_eq!(
            PGBOUNCER_PID.load(Ordering::SeqCst),
            0,
            "the pid must be forgotten after a successful shutdown"
        );
        assert_eq!(PGBOUNCER_UP.get(), 0, "the pooler must be reported down");

        // Idempotent: nothing is running any more, so the rollback is a no-op.
        runtime.block_on(async {
            reconcile("cloud_admin", None, 55433, None, None)
                .await
                .expect("a repeated rollback must not fail");
        });
        assert_eq!(PGBOUNCER_PID.load(Ordering::SeqCst), 0);
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
        restore_env(&RECONCILE_ENV, saved);
    }

    #[test]
    fn shutdown_without_a_pidfile_is_a_noop() {
        let _guard = pid_guard();
        let Some(_pidfile) = PidfileGuard::acquire() else {
            return;
        };
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        EXPORTER_PID.store(0, Ordering::SeqCst);

        shutdown_gracefully();

        assert!(
            SHUTDOWN_REQUESTED.load(Ordering::SeqCst),
            "the supervisor must be told to stop as well"
        );
        assert!(
            !is_running(),
            "nothing was running, nothing must be recorded"
        );
        assert_eq!(PGBOUNCER_PID.load(Ordering::SeqCst), 0);
        assert_eq!(EXPORTER_PID.load(Ordering::SeqCst), 0);
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn shutdown_uses_the_pidfile_when_no_pid_is_recorded() {
        let _guard = pid_guard();
        let Some(_pidfile) = PidfileGuard::acquire() else {
            return;
        };
        let (pid, reaped) = spawn_reaped_sleeper();
        std::fs::write(PGBOUNCER_PIDFILE, format!("{pid}\n")).expect("write the pgbouncer pidfile");
        PGBOUNCER_PID.store(0, Ordering::SeqCst);
        EXPORTER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(1);

        shutdown_gracefully();

        let status = reaped
            .recv_timeout(Duration::from_secs(20))
            .expect("the pooler stand-in must be reaped");
        assert_eq!(
            status.signal(),
            Some(Signal::SIGINT as i32),
            "the pidfile pid must be stopped gracefully"
        );
        std::fs::remove_file(PGBOUNCER_PIDFILE).expect("remove the pidfile");
        assert_eq!(PGBOUNCER_PID.load(Ordering::SeqCst), 0);
        assert_eq!(PGBOUNCER_UP.get(), 0, "the pooler must be reported down");
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn shutdown_terminates_the_exporter_and_clears_its_pid() {
        let _guard = pid_guard();
        let Some(_pidfile) = PidfileGuard::acquire() else {
            return;
        };
        let (pid, reaped) = spawn_reaped_sleeper();
        EXPORTER_PID.store(pid, Ordering::SeqCst);
        PGBOUNCER_PID.store(0, Ordering::SeqCst);

        shutdown_gracefully();

        let status = reaped
            .recv_timeout(Duration::from_secs(20))
            .expect("the exporter stand-in must be reaped");
        assert_eq!(
            status.signal(),
            Some(Signal::SIGTERM as i32),
            "the exporter must be stopped with SIGTERM"
        );
        assert_eq!(
            EXPORTER_PID.load(Ordering::SeqCst),
            0,
            "the exporter pid must be forgotten"
        );
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn shutdown_is_safe_when_the_pooler_is_already_gone() {
        let _guard = pid_guard();
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .expect("spawn a short-lived helper");
        let dead = child.id();
        child.wait().expect("reap the helper");
        assert!(!process_alive(dead));
        PGBOUNCER_PID.store(dead, Ordering::SeqCst);
        EXPORTER_PID.store(0, Ordering::SeqCst);
        PGBOUNCER_UP.set(1);

        shutdown_gracefully();

        assert_eq!(
            PGBOUNCER_PID.load(Ordering::SeqCst),
            0,
            "a stale pid must be forgotten without signalling anyone"
        );
        assert_eq!(PGBOUNCER_UP.get(), 0);
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    }
}
