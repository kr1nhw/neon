use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Child;
use std::str::FromStr;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use compute_api::responses::TlsConfig;
use compute_api::spec::{
    Database, DatabricksSettings, GenericOption, GenericOptions, PgIdent, Role,
};
use futures::StreamExt;
use indexmap::IndexMap;
use ini::Ini;
use notify::{RecursiveMode, Watcher};
use postgres::config::Config;
use tokio::io::AsyncBufReadExt;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres;
use tokio_postgres::NoTls;
use tracing::{debug, error, info, instrument};

use crate::pgbouncer::{AdminCreds, PGBOUNCER_INI_PATH, PGBOUNCER_SHARED_INI_PATH};

const POSTGRES_WAIT_TIMEOUT: Duration = Duration::from_millis(60 * 1000); // milliseconds

/// Escape a string for including it in a SQL literal.
///
/// Wrapping the result with `E'{}'` or `'{}'` is not required,
/// as it returns a ready-to-use SQL string literal, e.g. `'db'''` or `E'db\\'`.
/// See <https://github.com/postgres/postgres/blob/da98d005cdbcd45af563d0c4ac86d0e9772cd15f/src/backend/utils/adt/quote.c#L47>
/// for the original implementation.
pub fn escape_literal(s: &str) -> String {
    let res = s.replace('\'', "''").replace('\\', "\\\\");

    if res.contains('\\') {
        format!("E'{res}'")
    } else {
        format!("'{res}'")
    }
}

/// Escape a string so that it can be used in postgresql.conf. Wrapping the result
/// with `'{}'` is not required, as it returns a ready-to-use config string.
pub fn escape_conf_value(s: &str) -> String {
    let res = s.replace('\'', "''").replace('\\', "\\\\");
    format!("'{res}'")
}

pub trait GenericOptionExt {
    fn to_pg_option(&self) -> String;
    fn to_pg_setting(&self) -> String;
}

impl GenericOptionExt for GenericOption {
    /// Represent `GenericOption` as SQL statement parameter.
    fn to_pg_option(&self) -> String {
        if let Some(val) = &self.value {
            match self.vartype.as_ref() {
                "string" => format!("{} {}", self.name, escape_literal(val)),
                _ => format!("{} {}", self.name, val),
            }
        } else {
            self.name.to_owned()
        }
    }

    /// Represent `GenericOption` as configuration option.
    fn to_pg_setting(&self) -> String {
        if let Some(val) = &self.value {
            match self.vartype.as_ref() {
                "string" => format!("{} = {}", self.name, escape_conf_value(val)),
                _ => format!("{} = {}", self.name, val),
            }
        } else {
            self.name.to_owned()
        }
    }
}

pub trait PgOptionsSerialize {
    fn as_pg_options(&self) -> String;
    fn as_pg_settings(&self) -> String;
}

impl PgOptionsSerialize for GenericOptions {
    /// Serialize an optional collection of `GenericOption`'s to
    /// Postgres SQL statement arguments.
    fn as_pg_options(&self) -> String {
        if let Some(ops) = &self {
            ops.iter()
                .map(|op| op.to_pg_option())
                .collect::<Vec<String>>()
                .join(" ")
        } else {
            "".to_string()
        }
    }

    /// Serialize an optional collection of `GenericOption`'s to
    /// `postgresql.conf` compatible format.
    fn as_pg_settings(&self) -> String {
        if let Some(ops) = &self {
            ops.iter()
                .map(|op| op.to_pg_setting())
                .collect::<Vec<String>>()
                .join("\n")
                + "\n" // newline after last setting
        } else {
            "".to_string()
        }
    }
}

pub trait GenericOptionsSearch {
    fn find(&self, name: &str) -> Option<String>;
    fn find_ref(&self, name: &str) -> Option<&GenericOption>;
}

impl GenericOptionsSearch for GenericOptions {
    /// Lookup option by name
    fn find(&self, name: &str) -> Option<String> {
        let ops = self.as_ref()?;
        let op = ops.iter().find(|s| s.name == name)?;
        op.value.clone()
    }

    /// Lookup option by name, returning ref
    fn find_ref(&self, name: &str) -> Option<&GenericOption> {
        let ops = self.as_ref()?;
        ops.iter().find(|s| s.name == name)
    }
}

pub trait RoleExt {
    fn to_pg_options(&self) -> String;
}

impl RoleExt for Role {
    /// Serialize a list of role parameters into a Postgres-acceptable
    /// string of arguments.
    fn to_pg_options(&self) -> String {
        // XXX: consider putting LOGIN as a default option somewhere higher, e.g. in control-plane.
        let mut params: String = self.options.as_pg_options();
        params.push_str(" LOGIN");

        if let Some(pass) = &self.encrypted_password {
            // Some time ago we supported only md5 and treated all encrypted_password as md5.
            // Now we also support SCRAM-SHA-256 and to preserve compatibility
            // we treat all encrypted_password as md5 unless they starts with SCRAM-SHA-256.
            if pass.starts_with("SCRAM-SHA-256") {
                write!(params, " PASSWORD '{pass}'")
                    .expect("String is documented to not to error during write operations");
            } else {
                write!(params, " PASSWORD 'md5{pass}'")
                    .expect("String is documented to not to error during write operations");
            }
        } else {
            params.push_str(" PASSWORD NULL");
        }

        params
    }
}

pub trait DatabaseExt {
    fn to_pg_options(&self) -> String;
}

impl DatabaseExt for Database {
    /// Serialize a list of database parameters into a Postgres-acceptable
    /// string of arguments.
    /// NB: `TEMPLATE` is actually also an identifier, but so far we only need
    /// to use `template0` and `template1`, so it is not a problem. Yet in the future
    /// it may require a proper quoting too.
    fn to_pg_options(&self) -> String {
        let mut params: String = self.options.as_pg_options();
        write!(params, " OWNER {}", &self.owner.pg_quote())
            .expect("String is documented to not to error during write operations");

        params
    }
}

pub trait DatabricksSettingsExt {
    fn as_pg_settings(&self) -> String;
}

impl DatabricksSettingsExt for DatabricksSettings {
    fn as_pg_settings(&self) -> String {
        // Postgres GUCs rendered from DatabricksSettings
        vec![
            // ssl_ca_file
            Some(format!(
                "ssl_ca_file = '{}'",
                self.pg_compute_tls_settings.ca_file
            )),
            // [Optional] databricks.workspace_url
            Some(format!(
                "databricks.workspace_url = '{}'",
                &self.databricks_workspace_host
            )),
            // todo(vikas.jain): these are not required anymore as they are moved to static
            // conf but keeping these to avoid image mismatch between hcc and pg.
            // Once hcc and pg are in sync, we can remove these.
            //
            // databricks.enable_databricks_identity_login
            Some("databricks.enable_databricks_identity_login = true".to_string()),
            // databricks.enable_sql_restrictions
            Some("databricks.enable_sql_restrictions = true".to_string()),
        ]
        .into_iter()
        // Removes `None`s
        .flatten()
        .collect::<Vec<String>>()
        .join("\n")
            + "\n"
    }
}

/// Generic trait used to provide quoting / encoding for strings used in the
/// Postgres SQL queries and DATABASE_URL.
pub trait Escaping {
    fn pg_quote(&self) -> String;
    fn pg_quote_dollar(&self) -> (String, String);
}

impl Escaping for PgIdent {
    /// This is intended to mimic Postgres quote_ident(), but for simplicity it
    /// always quotes provided string with `""` and escapes every `"`.
    /// **Not idempotent**, i.e. if string is already escaped it will be escaped again.
    /// N.B. it's not useful for escaping identifiers that are used inside WHERE
    /// clause, use `escape_literal()` instead.
    fn pg_quote(&self) -> String {
        format!("\"{}\"", self.replace('"', "\"\""))
    }

    /// This helper is intended to be used for dollar-escaping strings for usage
    /// inside PL/pgSQL procedures. In addition to dollar-escaping the string,
    /// it also returns a tag that is intended to be used inside the outer
    /// PL/pgSQL procedure. If you do not need an outer tag, just discard it.
    /// Here we somewhat mimic the logic of Postgres' `pg_get_functiondef()`,
    /// <https://github.com/postgres/postgres/blob/8b49392b270b4ac0b9f5c210e2a503546841e832/src/backend/utils/adt/ruleutils.c#L2924>
    fn pg_quote_dollar(&self) -> (String, String) {
        let mut tag: String = "x".to_string();
        let mut outer_tag = "xx".to_string();

        // Find the first suitable tag that is not present in the string.
        // Postgres' max role/DB name length is 63 bytes, so even in the
        // worst case it won't take long. Outer tag is always `tag + "x"`,
        // so if `tag` is not present in the string, `outer_tag` is not
        // present in the string either.
        while self.contains(&tag.to_string()) {
            tag += "x";
            outer_tag = tag.clone() + "x";
        }

        let escaped = format!("${tag}${self}${tag}$");

        (escaped, outer_tag)
    }
}

/// Build a list of existing Postgres roles
pub async fn get_existing_roles_async(client: &tokio_postgres::Client) -> Result<Vec<Role>> {
    let postgres_roles = client
        .query_raw::<str, &String, &[String; 0]>(
            "SELECT rolname, rolpassword FROM pg_catalog.pg_authid",
            &[],
        )
        .await?
        .filter_map(|row| async { row.ok() })
        .map(|row| Role {
            name: row.get("rolname"),
            encrypted_password: row.get("rolpassword"),
            options: None,
        })
        .collect()
        .await;

    Ok(postgres_roles)
}

/// Build a list of existing Postgres databases
pub async fn get_existing_dbs_async(
    client: &tokio_postgres::Client,
) -> Result<HashMap<String, Database>> {
    // `pg_database.datconnlimit = -2` means that the database is in the
    // invalid state. See:
    //   https://github.com/postgres/postgres/commit/a4b4cc1d60f7e8ccfcc8ff8cb80c28ee411ad9a9
    let rowstream = client
        // We use a subquery instead of a fancy `datdba::regrole::text AS owner`,
        // because the latter automatically wraps the result in double quotes,
        // if the role name contains special characters.
        .query_raw::<str, &String, &[String; 0]>(
            "SELECT
                datname AS name,
                (SELECT rolname FROM pg_catalog.pg_roles WHERE oid OPERATOR(pg_catalog.=) datdba) AS owner,
                NOT datallowconn AS restrict_conn,
                datconnlimit OPERATOR(pg_catalog.=) (OPERATOR(pg_catalog.-) 2) AS invalid
            FROM
                pg_catalog.pg_database;",
            &[],
        )
        .await?;

    let dbs_map = rowstream
        .filter_map(|r| async { r.ok() })
        .map(|row| Database {
            name: row.get("name"),
            owner: row.get("owner"),
            restrict_conn: row.get("restrict_conn"),
            invalid: row.get("invalid"),
            options: None,
        })
        .map(|db| (db.name.clone(), db.clone()))
        .collect::<HashMap<_, _>>()
        .await;

    Ok(dbs_map)
}

/// Wait for Postgres to become ready to accept connections. It's ready to
/// accept connections when the state-field in `pgdata/postmaster.pid` says
/// 'ready'.
#[instrument(skip_all, fields(pgdata = %pgdata.display()))]
pub fn wait_for_postgres(pg: &mut Child, pgdata: &Path) -> Result<()> {
    let pid_path = pgdata.join("postmaster.pid");

    // PostgreSQL writes line "ready" to the postmaster.pid file, when it has
    // completed initialization and is ready to accept connections. We want to
    // react quickly and perform the rest of our initialization as soon as
    // PostgreSQL starts accepting connections. Use 'notify' to be notified
    // whenever the PID file is changed, and whenever it changes, read it to
    // check if it's now "ready".
    //
    // You cannot actually watch a file before it exists, so we first watch the
    // data directory, and once the postmaster.pid file appears, we switch to
    // watch the file instead. We also wake up every 100 ms to poll, just in
    // case we miss some events for some reason. Not strictly necessary, but
    // better safe than sorry.
    let (tx, rx) = std::sync::mpsc::channel();
    let watcher_res = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    });
    let (mut watcher, rx): (Box<dyn Watcher>, _) = match watcher_res {
        Ok(watcher) => (Box::new(watcher), rx),
        Err(e) => {
            match e.kind {
                notify::ErrorKind::Io(os) if os.raw_os_error() == Some(38) => {
                    // docker on m1 macs does not support recommended_watcher
                    // but return "Function not implemented (os error 38)"
                    // see https://github.com/notify-rs/notify/issues/423
                    let (tx, rx) = std::sync::mpsc::channel();

                    // let's poll it faster than what we check the results for (100ms)
                    let config =
                        notify::Config::default().with_poll_interval(Duration::from_millis(50));

                    let watcher = notify::PollWatcher::new(
                        move |res| {
                            let _ = tx.send(res);
                        },
                        config,
                    )?;

                    (Box::new(watcher), rx)
                }
                _ => return Err(e.into()),
            }
        }
    };

    watcher.watch(pgdata, RecursiveMode::NonRecursive)?;

    let started_at = Instant::now();
    let mut postmaster_pid_seen = false;
    loop {
        if let Ok(Some(status)) = pg.try_wait() {
            // Postgres exited, that is not what we expected, bail out earlier.
            let code = status.code().unwrap_or(-1);
            bail!("Postgres exited unexpectedly with code {}", code);
        }

        let res = rx.recv_timeout(Duration::from_millis(100));
        debug!("woken up by notify: {res:?}");
        // If there are multiple events in the channel already, we only need to be
        // check once. Swallow the extra events before we go ahead to check the
        // pid file.
        while let Ok(res) = rx.try_recv() {
            debug!("swallowing extra event: {res:?}");
        }

        // Check that we can open pid file first.
        if let Ok(file) = File::open(&pid_path) {
            if !postmaster_pid_seen {
                debug!("postmaster.pid appeared");
                watcher
                    .unwatch(pgdata)
                    .expect("Failed to remove pgdata dir watch");
                watcher
                    .watch(&pid_path, RecursiveMode::NonRecursive)
                    .expect("Failed to add postmaster.pid file watch");
                postmaster_pid_seen = true;
            }

            let file = BufReader::new(file);
            let last_line = file.lines().last();

            // Pid file could be there and we could read it, but it could be empty, for example.
            if let Some(Ok(line)) = last_line {
                let status = line.trim();
                debug!("last line of postmaster.pid: {status:?}");

                // Now Postgres is ready to accept connections
                if status == "ready" {
                    break;
                }
            }
        }

        // Give up after POSTGRES_WAIT_TIMEOUT.
        let duration = started_at.elapsed();
        if duration >= POSTGRES_WAIT_TIMEOUT {
            bail!("timed out while waiting for Postgres to start");
        }
    }

    tracing::info!("PostgreSQL is now running, continuing to configure it");

    Ok(())
}

/// Remove `pgdata` directory and create it again with right permissions.
pub fn create_pgdata(pgdata: &str) -> Result<()> {
    // Ignore removal error, likely it is a 'No such file or directory (os error 2)'.
    // If it is something different then create_dir() will error out anyway.
    let _ok = fs::remove_dir_all(pgdata);
    fs::create_dir(pgdata)?;
    fs::set_permissions(pgdata, fs::Permissions::from_mode(0o700))?;

    Ok(())
}

/// Update pgbouncer.ini with provided options
fn update_pgbouncer_ini(
    pgbouncer_config: IndexMap<String, String>,
    pgbouncer_ini_path: &str,
) -> Result<()> {
    let mut conf = Ini::load_from_file(pgbouncer_ini_path)?;
    let section = conf.section_mut(Some("pgbouncer")).unwrap();

    for (option_name, value) in pgbouncer_config.iter() {
        section.insert(option_name, value);
        debug!(
            "Updating pgbouncer.ini with new values {}={}",
            option_name, value
        );
    }

    conf.write_to_file(pgbouncer_ini_path)?;
    Ok(())
}

/// Tune pgbouncer.
/// 1. Apply new config using pgbouncer admin console
/// 2. Add new values to pgbouncer.ini to preserve them after restart
///
/// IMPORTANT: the admin console only exists while the PgBouncer process is
/// running. In K8s the process is owned by `compute_ctl` (see
/// `crate::pgbouncer::reconcile`), which starts it and waits for port 6432 before
/// calling this function. Tuning a not-yet-started pooler would just fail.
///
/// `admin` carries the credentials to log into the admin console
/// (`PGBOUNCER_ADMIN_USER`/`PGBOUNCER_PASSWORD` if the deployment sets them,
/// otherwise the compute superuser identity derived from the connection string).
pub async fn tune_pgbouncer(
    mut pgbouncer_config: IndexMap<String, String>,
    tls_config: Option<TlsConfig>,
    admin: Option<&AdminCreds>,
) -> Result<()> {
    let (pgbouncer_connstr, admin_label) = if std::env::var_os("AUTOSCALING").is_some() {
        // for VMs use pgbouncer specific way to connect to
        // pgbouncer admin console without password
        // when pgbouncer is running under the same user.
        (
            "host=/tmp port=6432 dbname=pgbouncer user=pgbouncer".to_string(),
            "pgbouncer via unix socket".to_string(),
        )
    } else {
        // for k8s use normal connection string with password to connect to the
        // pgbouncer admin console (loopback only, TLS disabled on purpose).
        let admin_fragment = match admin {
            Some(admin) => admin.connstr_fragment(),
            None => {
                // Backwards-compatible path: upstream `PGBOUNCER_PASSWORD` convention.
                let mut fragment = "user=postgres sslmode=disable".to_string();
                if let Ok(pass) = std::env::var("PGBOUNCER_PASSWORD") {
                    fragment.push_str(" password=");
                    fragment.push_str(&crate::pgbouncer::quote_connstr_value(&pass));
                }
                fragment
            }
        };
        let label = match admin {
            Some(admin) => admin.masked(),
            None => "postgres via PGBOUNCER_PASSWORD".to_string(),
        };
        (
            format!("host=127.0.0.1 port=6432 dbname=pgbouncer {admin_fragment}"),
            label,
        )
    };

    // Never log the password: only the resolved identity is emitted.
    info!("Connecting to pgbouncer admin console as {admin_label}");

    // connect to pgbouncer, retrying several times
    // because pgbouncer may not be ready yet
    let mut retries = 3;
    let client = loop {
        match tokio_postgres::connect(&pgbouncer_connstr, NoTls).await {
            Ok((client, connection)) => {
                tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        eprintln!("connection error: {e}");
                    }
                });
                break client;
            }
            Err(e) => {
                if retries == 0 {
                    return Err(e.into());
                }
                error!("Failed to connect to pgbouncer: pgbouncer_connstr {}", e);
                retries -= 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };

    if let Some(tls_config) = tls_config {
        // pgbouncer starts in a half-ok state if it cannot find these files.
        // It will default to client_tls_sslmode=deny, which causes proxy to error.
        // There is a small window at startup where these files don't yet exist in the VM.
        // Best to wait until it exists.
        loop {
            if let Ok(true) = tokio::fs::try_exists(&tls_config.key_path).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await
        }

        pgbouncer_config.insert("client_tls_cert_file".to_string(), tls_config.cert_path);
        pgbouncer_config.insert("client_tls_key_file".to_string(), tls_config.key_path);
        pgbouncer_config.insert("client_tls_sslmode".to_string(), "allow".to_string());
    }

    // save values to pgbouncer.ini
    // so that they are preserved after pgbouncer restart
    // In pods compute_ctl starts PgBouncer with /etc/pgbouncer.ini, so that is the
    // file a restart must read. The shared-volume copy is kept in sync on a
    // best-effort basis for the upstream sidecar layout.
    let pgbouncer_ini_path = PGBOUNCER_INI_PATH.to_string();
    update_pgbouncer_ini(pgbouncer_config, &pgbouncer_ini_path)?;
    if std::env::var_os("AUTOSCALING").is_none() {
        if let Some(parent) = std::path::Path::new(PGBOUNCER_SHARED_INI_PATH).parent() {
            if parent.exists() {
                if let Err(err) = std::fs::copy(&pgbouncer_ini_path, PGBOUNCER_SHARED_INI_PATH) {
                    error!(
                        "failed to mirror pgbouncer.ini to {}: {err}",
                        PGBOUNCER_SHARED_INI_PATH
                    );
                }
            }
        }
    }

    info!("Applying pgbouncer setting change");

    if let Err(err) = client.simple_query("RELOAD").await {
        // Don't fail on error, just print it into log
        error!("Failed to apply pgbouncer setting change,  {err}",);
    };

    Ok(())
}

/// Spawn a task that will read Postgres logs from `stderr`, join multiline logs
/// and send them to the logger. In the future we may also want to add context to
/// these logs.
pub fn handle_postgres_logs(stderr: std::process::ChildStderr) -> JoinHandle<Result<()>> {
    tokio::spawn(async move {
        let stderr = tokio::process::ChildStderr::from_std(stderr)?;
        handle_postgres_logs_async(stderr).await
    })
}

/// Read Postgres logs from `stderr` until EOF. Buffer is flushed on one of the following conditions:
/// - next line starts with timestamp
/// - EOF
/// - no new lines were written for the last 100 milliseconds
async fn handle_postgres_logs_async(stderr: tokio::process::ChildStderr) -> Result<()> {
    let mut lines = tokio::io::BufReader::new(stderr).lines();
    let timeout_duration = Duration::from_millis(100);
    let ts_regex =
        regex::Regex::new(r"^\d+-\d{2}-\d{2} \d{2}:\d{2}:\d{2}").expect("regex is valid");

    let mut buf = vec![];
    loop {
        let next_line = timeout(timeout_duration, lines.next_line()).await;

        // we should flush lines from the buffer if we cannot continue reading multiline message
        let should_flush_buf = match next_line {
            // Flushing if new line starts with timestamp
            Ok(Ok(Some(ref line))) => ts_regex.is_match(line),
            // Flushing on EOF, timeout or error
            _ => true,
        };

        if !buf.is_empty() && should_flush_buf {
            // join multiline message into a single line, separated by unicode Zero Width Space.
            // "PG:" suffix is used to distinguish postgres logs from other logs.
            let combined = format!("PG:{}\n", buf.join("\u{200B}"));
            buf.clear();

            // sync write to stderr to avoid interleaving with other logs
            use std::io::Write;
            let res = std::io::stderr().lock().write_all(combined.as_bytes());
            if let Err(e) = res {
                tracing::error!("error while writing to stderr: {}", e);
            }
        }

        // if not timeout, append line to the buffer
        if next_line.is_ok() {
            match next_line?? {
                Some(line) => buf.push(line),
                // EOF
                None => break,
            };
        }
    }

    Ok(())
}

/// `Postgres::config::Config` handles database names with whitespaces
/// and special characters properly.
pub fn postgres_conf_for_db(connstr: &url::Url, dbname: &str) -> Result<Config> {
    let mut conf = Config::from_str(connstr.as_str())?;
    conf.dbname(dbname);
    Ok(conf)
}

#[cfg(test)]
mod tests {
    use compute_api::spec::PgComputeTlsSettings;

    use super::*;
    use crate::compute::tests::fake_pg;

    fn option(name: &str, value: Option<&str>, vartype: &str) -> GenericOption {
        GenericOption {
            name: name.to_string(),
            value: value.map(str::to_string),
            vartype: vartype.to_string(),
        }
    }

    fn role(name: &str, encrypted_password: Option<&str>) -> Role {
        Role {
            name: PgIdent::from(name),
            encrypted_password: encrypted_password.map(str::to_string),
            options: None,
        }
    }

    fn database(name: &str, owner: &str) -> Database {
        Database {
            name: PgIdent::from(name),
            owner: PgIdent::from(owner),
            options: None,
            restrict_conn: false,
            invalid: false,
        }
    }

    /// Path inside the OS temp dir, so that no files are created inside the repo.
    /// The name is unique per process *and* per call, so that tests running in
    /// parallel (or repeated runs in the same process) never share a directory.
    fn temp_dir(test_name: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "compute_tools_pg_helpers_{}_{}_{}",
            test_name,
            std::process::id(),
            unique
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("failed to create temp dir");
        dir
    }

    #[test]
    fn escape_literal_quotes_and_backslashes() {
        assert_eq!(escape_literal("plain"), "'plain'");
        assert_eq!(escape_literal("it's"), "'it''s'");
        assert_eq!(escape_literal(""), "''");
        // Backslashes force the E'' form.
        assert_eq!(escape_literal("a\\b"), "E'a\\\\b'");
        assert_eq!(escape_literal("a'b\\c"), "E'a''b\\\\c'");
    }

    #[test]
    fn escape_conf_value_wraps_and_escapes() {
        assert_eq!(escape_conf_value("plain"), "'plain'");
        assert_eq!(escape_conf_value("it's"), "'it''s'");
        assert_eq!(escape_conf_value("C:\\pg"), "'C:\\\\pg'");
    }

    #[test]
    fn generic_option_to_pg_option_and_setting() {
        let string_opt = option("search_path", Some("public"), "string");
        assert_eq!(string_opt.to_pg_option(), "search_path 'public'");
        assert_eq!(string_opt.to_pg_setting(), "search_path = 'public'");

        let quoted = option("application_name", Some("it's me"), "string");
        assert_eq!(quoted.to_pg_option(), "application_name 'it''s me'");
        assert_eq!(quoted.to_pg_setting(), "application_name = 'it''s me'");

        // Non-string values are inlined verbatim.
        let int_opt = option("max_connections", Some("42"), "integer");
        assert_eq!(int_opt.to_pg_option(), "max_connections 42");
        assert_eq!(int_opt.to_pg_setting(), "max_connections = 42");

        // No value, no separator.
        let bool_opt = option("fsync", None, "bool");
        assert_eq!(bool_opt.to_pg_option(), "fsync");
        assert_eq!(bool_opt.to_pg_setting(), "fsync");
    }

    #[test]
    fn pg_options_serialize_joins_with_space() {
        let options: GenericOptions = Some(vec![
            option("a", Some("x"), "string"),
            option("b", Some("7"), "integer"),
            option("c", None, "bool"),
        ]);
        assert_eq!(options.as_pg_options(), "a 'x' b 7 c");
        assert_eq!(options.as_pg_settings(), "a = 'x'\nb = 7\nc\n");

        let empty: GenericOptions = Some(vec![]);
        assert_eq!(empty.as_pg_options(), "");
        assert_eq!(empty.as_pg_settings(), "\n");

        let missing: GenericOptions = None;
        assert_eq!(missing.as_pg_options(), "");
        assert_eq!(missing.as_pg_settings(), "");
    }

    #[test]
    fn generic_options_search_finds_and_misses() {
        let options: GenericOptions = Some(vec![
            option("neon.tenant_id", Some("t1"), "string"),
            option("neon.timeline_id", None, "string"),
        ]);

        assert_eq!(options.find("neon.tenant_id"), Some("t1".to_string()));
        assert_eq!(options.find("neon.timeline_id"), None);
        assert_eq!(options.find("absent"), None);
        assert_eq!(
            options
                .find_ref("neon.timeline_id")
                .map(|o| o.name.as_str()),
            Some("neon.timeline_id")
        );
        assert!(options.find_ref("absent").is_none());

        let missing: GenericOptions = None;
        assert!(missing.find("anything").is_none());
        assert!(missing.find_ref("anything").is_none());
    }

    #[test]
    fn role_options_render_passwords() {
        assert_eq!(role("app", None).to_pg_options(), " LOGIN PASSWORD NULL");

        assert_eq!(
            role("app", Some("SCRAM-SHA-256$abc")).to_pg_options(),
            " LOGIN PASSWORD 'SCRAM-SHA-256$abc'"
        );

        // Legacy hashes are treated as md5 and get the prefix.
        assert_eq!(
            role("app", Some("deadbeef")).to_pg_options(),
            " LOGIN PASSWORD 'md5deadbeef'"
        );

        let mut with_options = role("app", None);
        with_options.options = Some(vec![option("statement_timeout", Some("1s"), "string")]);
        assert_eq!(
            with_options.to_pg_options(),
            "statement_timeout '1s' LOGIN PASSWORD NULL"
        );
    }

    #[test]
    fn database_options_quote_owner() {
        let db = database("mydb", "cloud_admin");
        assert_eq!(db.to_pg_options(), " OWNER \"cloud_admin\"");

        let mut with_options = database("mydb", "we\"ird");
        with_options.options = Some(vec![option("TEMPLATE", Some("template0"), "string")]);
        assert_eq!(
            with_options.to_pg_options(),
            "TEMPLATE 'template0' OWNER \"we\"\"ird\""
        );
    }

    #[test]
    fn databricks_settings_render_gucs() {
        let settings = DatabricksSettings {
            pg_compute_tls_settings: PgComputeTlsSettings {
                cert_file: "/certs/server.crt".to_string(),
                key_file: "/certs/server.key".to_string(),
                ca_file: "/certs/ca.crt".to_string(),
            },
            databricks_pg_hba: "/databricks/pg_hba.conf".to_string(),
            databricks_pg_ident: "/databricks/pg_ident.conf".to_string(),
            databricks_workspace_host: "workspace.example.com".to_string(),
        };

        let rendered = settings.as_pg_settings();
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "ssl_ca_file = '/certs/ca.crt'");
        assert_eq!(
            lines[1],
            "databricks.workspace_url = 'workspace.example.com'"
        );
        assert_eq!(
            lines[2],
            "databricks.enable_databricks_identity_login = true"
        );
        assert_eq!(lines[3], "databricks.enable_sql_restrictions = true");
        assert!(rendered.ends_with('\n'));
    }

    #[test]
    fn pg_quote_and_dollar_escaping() {
        let ident = PgIdent::from("mydb");
        assert_eq!(ident.pg_quote(), "\"mydb\"");
        assert_eq!(
            ident.pg_quote_dollar(),
            ("$x$mydb$x$".to_string(), "xx".to_string())
        );

        let quoted = PgIdent::from("we\"ird");
        assert_eq!(quoted.pg_quote(), "\"we\"\"ird\"");

        // Tag escalates while it is still a substring of the identifier.
        let colliding = PgIdent::from("x_db");
        assert_eq!(
            colliding.pg_quote_dollar(),
            ("$xx$x_db$xx$".to_string(), "xxx".to_string())
        );

        let double_colliding = PgIdent::from("xx_db");
        assert_eq!(
            double_colliding.pg_quote_dollar(),
            ("$xxx$xx_db$xxx$".to_string(), "xxxx".to_string())
        );
    }

    #[test]
    fn postgres_conf_for_db_overrides_dbname() {
        let raw = "postgresql://cloud_admin@localhost:55432/postgres";
        let connstr = url::Url::parse(raw).unwrap();
        let conf = postgres_conf_for_db(&connstr, "neondb").expect("should parse connstr");

        assert_eq!(conf.get_dbname(), Some("neondb"));
        assert_eq!(conf.get_user(), Some("cloud_admin"));
        assert_eq!(conf.get_ports(), &[55432]);

        let invalid = url::Url::parse("http://localhost:8080/db").unwrap();
        assert!(postgres_conf_for_db(&invalid, "neondb").is_err());
    }

    #[test]
    fn update_pgbouncer_ini_updates_section() {
        let dir = temp_dir("update_pgbouncer_ini");
        let ini_path = dir.join("pgbouncer.ini");
        fs::write(
            &ini_path,
            "[databases]\n* = host=localhost\n\n[pgbouncer]\npool_mode = session\n",
        )
        .expect("failed to write ini");

        let mut config: IndexMap<String, String> = IndexMap::new();
        config.insert("pool_mode".to_string(), "transaction".to_string());
        config.insert("max_client_conn".to_string(), "1000".to_string());

        update_pgbouncer_ini(config, ini_path.to_str().unwrap()).expect("failed to update ini");

        let written = Ini::load_from_file(&ini_path).expect("failed to reload ini");
        let section = written.section(Some("pgbouncer")).expect("missing section");
        assert_eq!(section.get("pool_mode"), Some("transaction"));
        assert_eq!(section.get("max_client_conn"), Some("1000"));
        assert!(written.section(Some("databases")).is_some());

        // A missing file is an error, not a panic.
        let missing = dir.join("absent.ini");
        assert!(update_pgbouncer_ini(IndexMap::new(), missing.to_str().unwrap()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_pgdata_recreates_directory_with_tight_permissions() {
        let dir = temp_dir("create_pgdata");
        let pgdata = dir.join("pgdata");
        fs::create_dir_all(pgdata.join("base")).expect("failed to pre-create pgdata");
        fs::write(pgdata.join("base").join("stale"), b"old").expect("failed to write stale file");

        create_pgdata(pgdata.to_str().unwrap()).expect("create_pgdata should succeed");

        assert!(pgdata.is_dir());
        assert!(
            !pgdata.join("base").exists(),
            "old contents should have been removed"
        );
        let mode = fs::metadata(&pgdata)
            .expect("failed to stat pgdata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Serializes the tests below: they mutate the process-global environment,
    /// bind the fixed PgBouncer admin port and rewrite the PgBouncer ini files,
    /// all of which must not be shared with a concurrent test.
    static PGBOUNCER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_pgbouncer_tests() -> std::sync::MutexGuard<'static, ()> {
        // A panic in one of these tests must not make the others fail, so a
        // poisoned lock is still taken.
        PGBOUNCER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A current-thread runtime, so that both the `tune_pgbouncer` future and the
    /// connection task spawned by `tokio_postgres` are driven to completion.
    fn tune_test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to build the test runtime")
    }

    /// Sets (or clears) an environment variable and restores the previous value
    /// on drop. Every use must happen under `PGBOUNCER_TEST_LOCK`.
    struct EnvGuard {
        name: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        #[allow(unsafe_code)]
        fn set(name: &'static str, value: Option<&str>) -> Self {
            let previous = std::env::var_os(name);
            // SAFETY: the caller holds `PGBOUNCER_TEST_LOCK` for as long as the
            // guard lives, so no other thread of this process reads or writes the
            // environment while it is mutated here (and in `drop`).
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
            Self { name, previous }
        }
    }

    impl Drop for EnvGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: see `EnvGuard::set`.
            unsafe {
                match self.previous.take() {
                    Some(previous) => std::env::set_var(self.name, previous),
                    None => std::env::remove_var(self.name),
                }
            }
        }
    }

    /// Restores a file to the exact bytes it was found with (or removes it when it
    /// did not exist), so VM-wide paths survive the test unchanged.
    struct FileBackup {
        path: std::path::PathBuf,
        contents: Option<Vec<u8>>,
    }

    impl FileBackup {
        fn capture(path: &str) -> Self {
            let path = std::path::PathBuf::from(path);
            let contents = fs::read(&path).ok();
            Self { path, contents }
        }
    }

    impl Drop for FileBackup {
        fn drop(&mut self) {
            match self.contents.take() {
                Some(contents) => {
                    let _ = fs::write(&self.path, contents);
                }
                None => {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }

    /// Creates the shared-volume directory with a *directory* at the mirrored ini
    /// path, so `fs::copy` has to fail, and removes both again on drop.
    struct SharedIniGuard {
        dir: std::path::PathBuf,
        created_dir: bool,
    }

    impl SharedIniGuard {
        fn new() -> std::io::Result<Self> {
            let ini = std::path::PathBuf::from(PGBOUNCER_SHARED_INI_PATH);
            let dir = ini
                .parent()
                .expect("the shared pgbouncer.ini must have a parent directory")
                .to_path_buf();
            let created_dir = !dir.exists();
            fs::create_dir_all(&dir)?;
            // A leftover from an interrupted run would either satisfy the copy
            // (making the test pass without exercising the failure) or make the
            // setup below fail, so start from a clean path.
            let _ = fs::remove_file(&ini);
            let _ = fs::remove_dir(&ini);
            // Copying onto a directory is an error, which is the failure the
            // best-effort mirror has to survive.
            fs::create_dir(&ini)?;
            Ok(Self { dir, created_dir })
        }
    }

    impl Drop for SharedIniGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir(PGBOUNCER_SHARED_INI_PATH);
            if self.created_dir {
                // Fails when somebody else left files behind, which means the
                // directory is not ours to remove.
                let _ = fs::remove_dir(&self.dir);
            }
        }
    }

    /// The ini PgBouncer owns in a Pod, with a `[pgbouncer]` section to update and
    /// a `[databases]` section that has to survive the update.
    const TEST_PGBOUNCER_INI: &str =
        "[databases]\n* = host=localhost\n\n[pgbouncer]\npool_mode = session\n";

    /// Seeds the ini `tune_pgbouncer` updates. Returns false (and skips the test)
    /// when this process may not write the VM-wide path.
    fn write_test_pgbouncer_ini() -> bool {
        match fs::write(PGBOUNCER_INI_PATH, TEST_PGBOUNCER_INI) {
            Ok(()) => true,
            Err(err) => {
                eprintln!("skipping tune_pgbouncer: cannot write {PGBOUNCER_INI_PATH}: {err}");
                false
            }
        }
    }

    fn read_test_pgbouncer_ini() -> Ini {
        Ini::load_from_file(PGBOUNCER_INI_PATH)
            .expect("tune_pgbouncer must have written a readable pgbouncer.ini")
    }

    #[test]
    fn tune_pgbouncer_connects_with_the_upstream_password_and_logs_a_failed_mirror() {
        let _lock = lock_pgbouncer_tests();
        let _ini = FileBackup::capture(PGBOUNCER_INI_PATH);
        // K8s (not autoscaling) with only the upstream `PGBOUNCER_PASSWORD` set.
        let _autoscaling = EnvGuard::set("AUTOSCALING", None);
        let _password = EnvGuard::set("PGBOUNCER_PASSWORD", Some("s3cr3t-pass"));
        if !write_test_pgbouncer_ini() {
            return;
        }
        // On a normal VM the shared volume does not exist; only with the directory
        // below is the best-effort mirror actually exercised.
        let shared = match SharedIniGuard::new() {
            Ok(guard) => Some(guard),
            Err(err) => {
                eprintln!("shared pgbouncer state is not preparable, skipping the mirror: {err}");
                None
            }
        };
        let admin_port = crate::pgbouncer::PGBOUNCER_PORT;
        let _server =
            match fake_pg::FakePostgres::start_on_port(admin_port, fake_pg::QueryReply::NoRows) {
                Ok(server) => server,
                Err(err) => {
                    eprintln!("skipping tune_pgbouncer: cannot listen on port {admin_port}: {err}");
                    return;
                }
            };

        let mut config: IndexMap<String, String> = IndexMap::new();
        config.insert("pool_mode".to_string(), "transaction".to_string());
        config.insert("max_client_conn".to_string(), "1000".to_string());

        tune_test_runtime()
            .block_on(tune_pgbouncer(config, None, None))
            .expect("tuning against the fake admin console must succeed");

        let written = read_test_pgbouncer_ini();
        let section = written
            .section(Some("pgbouncer"))
            .expect("missing [pgbouncer] section");
        assert_eq!(section.get("pool_mode"), Some("transaction"));
        assert_eq!(section.get("max_client_conn"), Some("1000"));
        assert!(
            written.section(Some("databases")).is_some(),
            "the update must not drop other sections"
        );
        if shared.is_some() {
            assert!(
                Path::new(PGBOUNCER_SHARED_INI_PATH).is_dir(),
                "a failed mirror must leave the destination alone"
            );
        }
    }

    #[test]
    fn tune_pgbouncer_uses_the_resolved_admin_credentials() {
        let _lock = lock_pgbouncer_tests();
        let _ini = FileBackup::capture(PGBOUNCER_INI_PATH);
        let _autoscaling = EnvGuard::set("AUTOSCALING", None);
        let _password = EnvGuard::set("PGBOUNCER_PASSWORD", Some("from-env"));
        if !write_test_pgbouncer_ini() {
            return;
        }
        let admin_port = crate::pgbouncer::PGBOUNCER_PORT;
        let _server =
            match fake_pg::FakePostgres::start_on_port(admin_port, fake_pg::QueryReply::NoRows) {
                Ok(server) => server,
                Err(err) => {
                    eprintln!("skipping tune_pgbouncer: cannot listen on port {admin_port}: {err}");
                    return;
                }
            };
        let admin = AdminCreds {
            user: "cloud_admin".to_string(),
            password: "p@ssword".to_string(),
            source: "env",
            extra_userlist: Vec::new(),
        };

        let mut config: IndexMap<String, String> = IndexMap::new();
        config.insert("default_pool_size".to_string(), "42".to_string());

        tune_test_runtime()
            .block_on(tune_pgbouncer(config, None, Some(&admin)))
            .expect("tuning with explicit admin credentials must succeed");

        let written = read_test_pgbouncer_ini();
        let section = written
            .section(Some("pgbouncer"))
            .expect("missing [pgbouncer] section");
        assert_eq!(section.get("default_pool_size"), Some("42"));
        assert_eq!(section.get("pool_mode"), Some("session"));
    }

    #[test]
    fn tune_pgbouncer_uses_the_unix_socket_admin_console_on_vms() {
        let _lock = lock_pgbouncer_tests();
        let _ini = FileBackup::capture(PGBOUNCER_INI_PATH);
        // On a VM (`AUTOSCALING` set) the admin console is reached over the unix
        // socket `/tmp/.s.PGSQL.6432` instead of loopback TCP.
        let _autoscaling = EnvGuard::set("AUTOSCALING", Some("true"));
        if !write_test_pgbouncer_ini() {
            return;
        }
        let _server = match fake_pg::FakePostgres::start_on_unix_socket(
            Path::new("/tmp"),
            fake_pg::QueryReply::NoRows,
        ) {
            Ok(server) => server,
            Err(err) => {
                eprintln!("skipping tune_pgbouncer: cannot bind /tmp/.s.PGSQL.6432: {err}");
                return;
            }
        };

        let mut config: IndexMap<String, String> = IndexMap::new();
        config.insert("max_client_conn".to_string(), "7".to_string());

        tune_test_runtime()
            .block_on(tune_pgbouncer(config, None, None))
            .expect("tuning over the unix socket must succeed");

        let written = read_test_pgbouncer_ini();
        let section = written
            .section(Some("pgbouncer"))
            .expect("missing [pgbouncer] section");
        assert_eq!(section.get("max_client_conn"), Some("7"));
    }
}
