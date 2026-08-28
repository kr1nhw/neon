//! Code to manage safekeepers
//!
//! In the local test environment, the data for each safekeeper is stored in
//!
//! ```text
//!   .neon/safekeepers/<safekeeper id>
//! ```
use std::error::Error as _;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;
use std::{io, result};

use anyhow::{Context, bail};
use camino::Utf8PathBuf;
use postgres_connection::PgConnectionConfig;
use safekeeper_api::models::TimelineCreateRequest;
use safekeeper_client::mgmt_api;
use thiserror::Error;
use url::Url;
use utils::auth::{Claims, Scope};
use utils::id::NodeId;

use crate::background_process;
use crate::local_env::{
    ENV_SAFEKEEPER_ENCRYPTION, ENV_SAFEKEEPER_KEY_SERVICE_URL, EncryptionMode, LocalEnv,
    SafekeeperConf,
};

#[derive(Error, Debug)]
pub enum SafekeeperHttpError {
    #[error("request error: {0}{}", .0.source().map(|e| format!(": {e}")).unwrap_or_default())]
    Transport(#[from] reqwest::Error),

    #[error("Error: {0}")]
    Response(String),
}

type Result<T> = result::Result<T, SafekeeperHttpError>;

fn err_from_client_err(err: mgmt_api::Error) -> SafekeeperHttpError {
    use mgmt_api::Error::*;
    match err {
        ApiError(_, str) => SafekeeperHttpError::Response(str),
        Cancelled => SafekeeperHttpError::Response("Cancelled".to_owned()),
        ReceiveBody(err) => SafekeeperHttpError::Transport(err),
        ReceiveErrorBody(err) => SafekeeperHttpError::Response(err),
        Timeout(str) => SafekeeperHttpError::Response(format!("timeout: {str}")),
    }
}

//
// Control routines for safekeeper.
//
// Used in CLI and tests.
//
#[derive(Debug)]
pub struct SafekeeperNode {
    pub id: NodeId,

    pub conf: SafekeeperConf,

    pub pg_connection_config: PgConnectionConfig,
    pub env: LocalEnv,
    pub http_client: mgmt_api::Client,
    pub listen_addr: String,
}

impl SafekeeperNode {
    pub fn from_env(env: &LocalEnv, conf: &SafekeeperConf) -> SafekeeperNode {
        let listen_addr = if let Some(ref listen_addr) = conf.listen_addr {
            listen_addr.clone()
        } else {
            "127.0.0.1".to_string()
        };
        let jwt = None;
        let http_base_url = format!("http://{}:{}", listen_addr, conf.http_port);
        SafekeeperNode {
            id: conf.id,
            conf: conf.clone(),
            pg_connection_config: Self::safekeeper_connection_config(&listen_addr, conf.pg_port),
            env: env.clone(),
            http_client: mgmt_api::Client::new(env.create_http_client(), http_base_url, jwt),
            listen_addr,
        }
    }

    /// Construct libpq connection string for connecting to this safekeeper.
    fn safekeeper_connection_config(addr: &str, port: u16) -> PgConnectionConfig {
        PgConnectionConfig::new_host_port(url::Host::parse(addr).unwrap(), port)
    }

    pub fn datadir_path_by_id(env: &LocalEnv, sk_id: NodeId) -> PathBuf {
        env.safekeeper_data_dir(&format!("sk{sk_id}"))
    }

    pub fn datadir_path(&self) -> PathBuf {
        SafekeeperNode::datadir_path_by_id(&self.env, self.id)
    }

    pub fn pid_file(&self) -> Utf8PathBuf {
        Utf8PathBuf::from_path_buf(self.datadir_path().join("safekeeper.pid"))
            .expect("non-Unicode path")
    }

    /// Initializes a safekeeper node by creating all necessary files,
    /// e.g. SSL certificates and JWT token file.
    pub fn initialize(&self) -> anyhow::Result<()> {
        if self.env.generate_local_ssl_certs {
            self.env.generate_ssl_cert(
                &self.datadir_path().join("server.crt"),
                &self.datadir_path().join("server.key"),
            )?;
        }

        // Generate a token file for authentication with other safekeepers
        if self.conf.auth_enabled {
            let token = self
                .env
                .generate_auth_token(&Claims::new(None, Scope::SafekeeperData))?;

            let token_path = self.datadir_path().join("peer_jwt_token");
            std::fs::write(token_path, token)?;
        }

        Ok(())
    }

    pub async fn start(
        &self,
        extra_opts: &[String],
        retry_timeout: &Duration,
    ) -> anyhow::Result<()> {
        println!(
            "Starting safekeeper at '{}' in '{}', retrying for {:?}",
            self.pg_connection_config.raw_address(),
            self.datadir_path().display(),
            retry_timeout,
        );
        io::stdout().flush().unwrap();

        let listen_pg = format!("{}:{}", self.listen_addr, self.conf.pg_port);
        let listen_http = format!("{}:{}", self.listen_addr, self.conf.http_port);
        let id = self.id;
        let datadir = self.datadir_path();

        let id_string = id.to_string();
        // TODO: add availability_zone to the config.
        // Right now we just specify any value here and use it to check metrics in tests.
        let availability_zone = format!("sk-{id_string}");

        let mut args = vec![
            "-D".to_owned(),
            datadir
                .to_str()
                .with_context(|| {
                    format!("Datadir path {datadir:?} cannot be represented as a unicode string")
                })?
                .to_owned(),
            "--id".to_owned(),
            id_string,
            "--listen-pg".to_owned(),
            listen_pg,
            "--listen-http".to_owned(),
            listen_http,
            "--availability-zone".to_owned(),
            availability_zone,
        ];
        if let Some(pg_tenant_only_port) = self.conf.pg_tenant_only_port {
            let listen_pg_tenant_only = format!("{}:{}", self.listen_addr, pg_tenant_only_port);
            args.extend(["--listen-pg-tenant-only".to_owned(), listen_pg_tenant_only]);
        }
        if !self.conf.sync {
            args.push("--no-sync".to_owned());
        }

        // 结构化加密配置（替代旧的 NEON_SAFEKEEPER_EXTRA_ARGS 原始 argv 注入）：
        // 优先使用 .neon/config 中 SafekeeperConf 的类型化字段；环境变量
        // NEON_SAFEKEEPER_ENCRYPTION / NEON_SAFEKEEPER_KEY_SERVICE_URL 仅作为
        // 严格校验的覆盖通道，非法值直接 fail-fast，不再原样拼入命令行。
        args.extend(encryption_args(
            &self.conf,
            std::env::var(ENV_SAFEKEEPER_ENCRYPTION).ok().as_deref(),
            std::env::var(ENV_SAFEKEEPER_KEY_SERVICE_URL)
                .ok()
                .as_deref(),
        )?);

        let broker_endpoint = format!("{}", self.env.broker.client_url());
        args.extend(["--broker-endpoint".to_owned(), broker_endpoint]);

        let mut backup_threads = String::new();
        if let Some(threads) = self.conf.backup_threads {
            backup_threads = threads.to_string();
            args.extend(["--backup-threads".to_owned(), backup_threads]);
        } else {
            drop(backup_threads);
        }

        if let Some(ref remote_storage) = self.conf.remote_storage {
            args.extend(["--remote-storage".to_owned(), remote_storage.clone()]);
        }

        let key_path = self.env.base_data_dir.join("auth_public_key.pem");
        if self.conf.auth_enabled {
            let key_path_string = key_path
                .to_str()
                .with_context(|| {
                    format!("Key path {key_path:?} cannot be represented as a unicode string")
                })?
                .to_owned();
            args.extend([
                "--pg-auth-public-key-path".to_owned(),
                key_path_string.clone(),
            ]);
            args.extend([
                "--pg-tenant-only-auth-public-key-path".to_owned(),
                key_path_string.clone(),
            ]);
            args.extend([
                "--http-auth-public-key-path".to_owned(),
                key_path_string.clone(),
            ]);
        }

        if let Some(https_port) = self.conf.https_port {
            args.extend([
                "--listen-https".to_owned(),
                format!("{}:{}", self.listen_addr, https_port),
            ]);
        }
        if let Some(ssl_ca_file) = self.env.ssl_ca_cert_path() {
            args.push(format!("--ssl-ca-file={}", ssl_ca_file.to_str().unwrap()));
        }

        if self.conf.auth_enabled {
            let token_path = self.datadir_path().join("peer_jwt_token");
            let token_path_str = token_path
                .to_str()
                .with_context(|| {
                    format!("Token path {token_path:?} cannot be represented as a unicode string")
                })?
                .to_owned();
            args.extend(["--auth-token-path".to_owned(), token_path_str]);
        }

        args.extend_from_slice(extra_opts);

        let env_variables = Vec::new();
        background_process::start_process(
            &format!("safekeeper-{id}"),
            &datadir,
            &self.env.safekeeper_bin(),
            &args,
            env_variables,
            background_process::InitialPidFile::Expect(self.pid_file()),
            retry_timeout,
            || async {
                match self.check_status().await {
                    Ok(()) => Ok(true),
                    Err(SafekeeperHttpError::Transport(_)) => Ok(false),
                    Err(e) => Err(anyhow::anyhow!("Failed to check node status: {e}")),
                }
            },
        )
        .await
    }

    ///
    /// Stop the server.
    ///
    /// If 'immediate' is true, we use SIGQUIT, killing the process immediately.
    /// Otherwise we use SIGTERM, triggering a clean shutdown
    ///
    /// If the server is not running, returns success
    ///
    pub fn stop(&self, immediate: bool) -> anyhow::Result<()> {
        background_process::stop_process(
            immediate,
            &format!("safekeeper {}", self.id),
            &self.pid_file(),
        )
    }

    pub async fn check_status(&self) -> Result<()> {
        self.http_client
            .status()
            .await
            .map_err(err_from_client_err)?;
        Ok(())
    }

    pub async fn create_timeline(&self, req: &TimelineCreateRequest) -> Result<()> {
        self.http_client
            .create_timeline(req)
            .await
            .map_err(err_from_client_err)?;
        Ok(())
    }
}

/// Parse the typed `NEON_SAFEKEEPER_ENCRYPTION` override. `None` when unset;
/// an invalid value is a hard error (fail-fast) instead of being silently
/// ignored.
fn parse_encryption_override(raw: Option<&str>) -> anyhow::Result<Option<EncryptionMode>> {
    match raw {
        None => Ok(None),
        Some("default") => Ok(Some(EncryptionMode::Default)),
        Some("enabled") => Ok(Some(EncryptionMode::Enabled)),
        Some("disabled") => Ok(Some(EncryptionMode::Disabled)),
        Some(other) => bail!(
            "invalid {ENV_SAFEKEEPER_ENCRYPTION}={other:?}: expected one of default|enabled|disabled"
        ),
    }
}

/// Only http/https make sense for the storage controller key service; anything
/// else (e.g. `file://`) would redirect key fetches to an unexpected endpoint.
fn validate_key_service_url(url: &Url, source: &str) -> anyhow::Result<()> {
    match url.scheme() {
        "http" | "https" => Ok(()),
        scheme => {
            bail!("invalid {source} URL scheme {scheme:?} for {url}: only http/https are allowed")
        }
    }
}

/// Resolve the effective encryption configuration for a safekeeper node:
/// `.neon/config` fields first, then typed environment overrides. Returns the
/// controlled CLI arguments to pass to the safekeeper binary.
fn encryption_args(
    conf: &SafekeeperConf,
    encryption_override: Option<&str>,
    key_service_url_override: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let encryption = parse_encryption_override(encryption_override)?.unwrap_or(conf.encryption);

    let key_service_url = match key_service_url_override {
        Some(raw) => {
            let url = Url::parse(raw)
                .with_context(|| format!("invalid {ENV_SAFEKEEPER_KEY_SERVICE_URL}={raw:?}"))?;
            validate_key_service_url(&url, ENV_SAFEKEEPER_KEY_SERVICE_URL)?;
            Some(url)
        }
        None => conf.key_service_url.clone(),
    };
    if let Some(url) = &key_service_url {
        validate_key_service_url(url, "key_service_url")?;
    }

    let mut args = Vec::new();
    match encryption {
        EncryptionMode::Disabled => {
            tracing::warn!(
                "safekeeper {} runs with WAL encryption DISABLED (dev/test only)",
                conf.id
            );
            args.push("--enable-encryption=false".to_owned());
        }
        EncryptionMode::Enabled => {
            let Some(url) = &key_service_url else {
                bail!(
                    "safekeeper {}: encryption is enabled but key_service_url is not set \
                     (set `encryption = \"enabled\"` and `key_service_url` in .neon/config, \
                     or {ENV_SAFEKEEPER_KEY_SERVICE_URL})",
                    conf.id
                );
            };
            args.push("--enable-encryption=true".to_owned());
            args.extend(["--key-service-url".to_owned(), url.to_string()]);
            if let Some(token_file) = &conf.key_service_token_file {
                args.extend(["--key-service-token-file".to_owned(), token_file.clone()]);
            }
        }
        EncryptionMode::Default => {
            // Follow the safekeeper binary's secure default (encryption on).
            // Pass the URL when configured; without it the binary itself refuses
            // to start (fail-fast) rather than silently falling back to plaintext.
            if let Some(url) = &key_service_url {
                args.push("--enable-encryption=true".to_owned());
                args.extend(["--key-service-url".to_owned(), url.to_string()]);
                if let Some(token_file) = &conf.key_service_token_file {
                    args.extend(["--key-service-token-file".to_owned(), token_file.clone()]);
                }
            }
        }
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(encryption: EncryptionMode, url: Option<&str>) -> SafekeeperConf {
        SafekeeperConf {
            encryption,
            key_service_url: url.map(|u| Url::parse(u).unwrap()),
            ..Default::default()
        }
    }

    #[test]
    fn disabled_maps_to_plaintext_flag() {
        let args = encryption_args(&conf(EncryptionMode::Disabled, None), None, None).unwrap();
        assert_eq!(args, vec!["--enable-encryption=false"]);
    }

    #[test]
    fn enabled_requires_key_service_url() {
        let err = encryption_args(&conf(EncryptionMode::Enabled, None), None, None).unwrap_err();
        assert!(err.to_string().contains("key_service_url is not set"));
    }

    #[test]
    fn enabled_with_url_passes_key_service_url() {
        let args = encryption_args(
            &conf(EncryptionMode::Enabled, Some("http://127.0.0.1:9002")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "--key-service-url".to_owned(),
                "http://127.0.0.1:9002/".to_owned()
            ]
        );
    }

    #[test]
    fn default_passes_url_when_configured() {
        let args = encryption_args(
            &conf(EncryptionMode::Default, Some("https://sc:9002")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "--key-service-url".to_owned(),
                "https://sc:9002/".to_owned()
            ]
        );
    }

    #[test]
    fn default_without_url_relies_on_binary_failfast() {
        let args = encryption_args(&conf(EncryptionMode::Default, None), None, None).unwrap();
        assert!(args.is_empty());
    }

    #[test]
    fn env_override_disables_encryption() {
        let args =
            encryption_args(&conf(EncryptionMode::Default, None), Some("disabled"), None).unwrap();
        assert_eq!(args, vec!["--enable-encryption=false"]);
    }

    #[test]
    fn invalid_env_encryption_value_fails_fast() {
        let err =
            encryption_args(&conf(EncryptionMode::Default, None), Some("true"), None).unwrap_err();
        assert!(err.to_string().contains(ENV_SAFEKEEPER_ENCRYPTION));
    }

    #[test]
    fn invalid_key_service_url_fails_fast() {
        let err = encryption_args(
            &conf(EncryptionMode::Default, None),
            None,
            Some("not a url"),
        )
        .unwrap_err();
        assert!(err.to_string().contains(ENV_SAFEKEEPER_KEY_SERVICE_URL));
    }

    #[test]
    fn non_http_scheme_rejected() {
        let err = encryption_args(
            &conf(EncryptionMode::Enabled, None),
            None,
            Some("file:///tmp/keys"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("only http/https are allowed"));
    }
}
