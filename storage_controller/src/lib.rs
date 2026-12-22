use serde::Serialize;
use utils::seqwait::MonotonicCounter;

extern crate hyper0 as hyper;

mod auth;
mod background_node_operations;
pub mod compute_hook;
pub mod gaussdb;
pub mod hadron_utils;
mod heartbeater;
pub mod http;
mod id_lock_map;
mod key_material;
pub use lakebase_csms;
mod leadership;
pub mod metrics;
mod node;
mod operation_utils;
mod pageserver_client;
mod peer_client;
pub mod persistence;
mod portable_sql;
mod reconciler;
mod safekeeper;
mod safekeeper_client;
mod scheduler;
mod schema;
pub mod service;
mod tenant_shard;
mod timeline_import;

/// Load trusted root CA certificates for outbound HTTPS clients.
///
/// Precedence:
/// 1. `explicit` path (e.g. the `--ssl-ca-file` CLI arg)
/// 2. `SSL_CERT_FILE` env var (standard OpenSSL convention; the K8s deployment
///    sets it to the merged system + private CA bundle)
/// 3. Default path `/etc/ssl/certs/ca-certificates.crt` when present
///
/// Returns an empty vec when no source is available, in which case reqwest
/// keeps rustls' built-in root store (webpki-roots).
pub async fn load_root_cas(
    explicit: Option<&std::path::Path>,
) -> anyhow::Result<Vec<reqwest::Certificate>> {
    let path = match explicit {
        Some(p) => Some(p.to_path_buf()),
        None => std::env::var("SSL_CERT_FILE")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| {
                let default = std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt");
                default.exists().then_some(default)
            }),
    };
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    tracing::info!("Using ssl root CA file: {path:?}");
    let buf = tokio::fs::read(&path).await?;
    let certs = reqwest::Certificate::from_pem_bundle(&buf)?;
    Ok(certs)
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Copy, Clone, Serialize)]
struct Sequence(u64);

impl Sequence {
    fn initial() -> Self {
        Self(0)
    }
}

impl std::fmt::Display for Sequence {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Debug for Sequence {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl MonotonicCounter<Sequence> for Sequence {
    fn cnt_advance(&mut self, v: Sequence) {
        assert!(*self <= v);
        *self = v;
    }
    fn cnt_value(&self) -> Sequence {
        *self
    }
}

impl Sequence {
    fn next(&self) -> Sequence {
        Sequence(self.0 + 1)
    }
}

#[cfg(test)]
mod tests {
    // `SSL_CERT_FILE` is process-global and `set_var`/`remove_var` are `unsafe`
    // in edition 2024; the tests that touch them are serialized by ENV_LOCK.
    #![allow(unsafe_code)]

    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    use super::load_root_cas;

    /// Self-signed EC P-256 certificate, CN=neon-storage-controller-test-ca,
    /// valid until 2126.  `load_root_cas` only parses the bundle, so the key
    /// material and the trust chain are irrelevant here.
    const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBrDCCAVGgAwIBAgIUMmv6j7GFnvBxdpS0YEro0jnbQi4wCgYIKoZIzj0EAwIw
KjEoMCYGA1UEAwwfbmVvbi1zdG9yYWdlLWNvbnRyb2xsZXItdGVzdC1jYTAgFw0y
NjEyMTcxMzEyMjRaGA8yMTI2MTEyMzEzMTIyNFowKjEoMCYGA1UEAwwfbmVvbi1z
dG9yYWdlLWNvbnRyb2xsZXItdGVzdC1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABNT4YFRWAhtuQm3quvJbRfELsTJMFk6wGLZkp5JsD5XYSv84Eu3++Js9jTrY
RHGtc4K12kwN7XJrMLsYSAWbqXOjUzBRMB0GA1UdDgQWBBR79wOPvp4DPcPYGHJG
VyxZbTBnsTAfBgNVHSMEGDAWgBR79wOPvp4DPcPYGHJGVyxZbTBnsTAPBgNVHRMB
Af8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDTGLkEsveLEZB/55iKH+MS4LNx
E1MyoFVwtm22y7HUVAIhAMVNvCGGIBVipzF1y9PYrYQyfGwx6sV3Q2mEJNlI4dGU
-----END CERTIFICATE-----
";

    /// `SSL_CERT_FILE` is process-global, so the tests that mutate it (or that
    /// read it, expecting a specific absence) must not run concurrently.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_lock() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A path under the system temp dir which is guaranteed not to exist (the
    /// last component lives in a directory which is never created).
    fn missing_temp_path(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!(
                "storage-controller-load-root-cas-missing-{}-{tag}-{seq}",
                std::process::id()
            ))
            .join("ca.pem")
    }

    /// A file holding `contents`, removed (together with its parent directory)
    /// on drop.
    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn new(tag: &str, contents: &[u8]) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "storage-controller-load-root-cas-{}-{tag}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("ca.pem");
            std::fs::write(&path, contents).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            if let Some(dir) = self.path.parent() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }

    /// Two identical certificates: lets a test distinguish "this bundle was
    /// read" from "the other bundle was read" by the number of certificates.
    fn double_cert_pem() -> Vec<u8> {
        let mut bundle = TEST_CERT_PEM.as_bytes().to_vec();
        bundle.extend_from_slice(TEST_CERT_PEM.as_bytes());
        bundle
    }

    /// Sets or removes `SSL_CERT_FILE` and restores the previous value (or its
    /// absence) on drop.
    struct EnvGuard {
        previous: Option<OsString>,
    }

    impl EnvGuard {
        fn set(path: &Path) -> Self {
            let previous = std::env::var_os("SSL_CERT_FILE");
            // SAFETY: all tests which read or write SSL_CERT_FILE hold ENV_LOCK,
            // so no other test observes the value while it is overwritten.
            unsafe {
                std::env::set_var("SSL_CERT_FILE", path);
            }
            Self { previous }
        }

        fn unset() -> Self {
            let previous = std::env::var_os("SSL_CERT_FILE");
            // SAFETY: as in `set`.
            unsafe {
                std::env::remove_var("SSL_CERT_FILE");
            }
            Self { previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: as in `set`.
            unsafe {
                match self.previous.take() {
                    Some(value) => std::env::set_var("SSL_CERT_FILE", value),
                    None => std::env::remove_var("SSL_CERT_FILE"),
                }
            }
        }
    }

    /// Explicit `--ssl-ca-file`: the PEM bundle is parsed into certificates.
    #[tokio::test]
    async fn load_root_cas_reads_explicit_pem_bundle() {
        let file = TempFile::new("explicit", double_cert_pem().as_slice());
        let cas = load_root_cas(Some(file.path())).await.unwrap();
        assert_eq!(cas.len(), 2);
    }

    /// An explicit path which cannot be read is an error, not an empty result.
    #[tokio::test]
    async fn load_root_cas_errors_on_unreadable_explicit_path() {
        let missing = missing_temp_path("explicit");
        let err = load_root_cas(Some(&missing)).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("No such file") || msg.contains("os error 2"),
            "unexpected error: {msg}"
        );
    }

    /// No explicit path: `SSL_CERT_FILE` supplies the bundle.
    #[tokio::test]
    async fn load_root_cas_reads_ssl_cert_file_env_var() {
        let _lock = env_lock();
        let bundle = TempFile::new("env", double_cert_pem().as_slice());
        let _env = EnvGuard::set(bundle.path());

        let cas = load_root_cas(None).await.unwrap();
        assert_eq!(cas.len(), 2);
    }

    /// The explicit path wins over `SSL_CERT_FILE`.
    #[tokio::test]
    async fn load_root_cas_prefers_explicit_path_over_env_var() {
        let _lock = env_lock();
        let explicit = TempFile::new("explicit-wins", TEST_CERT_PEM.as_bytes());
        let env_bundle = TempFile::new("env-loses", double_cert_pem().as_slice());
        let _env = EnvGuard::set(env_bundle.path());

        let cas = load_root_cas(Some(explicit.path())).await.unwrap();
        assert_eq!(cas.len(), 1);
    }

    /// A nonexistent `SSL_CERT_FILE` is a configuration error: silently falling
    /// back to the system roots would hide the typo.
    #[tokio::test]
    async fn load_root_cas_errors_when_ssl_cert_file_is_missing() {
        let _lock = env_lock();
        let missing = missing_temp_path("env");
        let _env = EnvGuard::set(&missing);

        let err = load_root_cas(None).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("No such file") || msg.contains("os error 2"),
            "unexpected error: {msg}"
        );
    }

    /// A `BEGIN CERTIFICATE` block with a corrupt body is rejected instead of
    /// being treated as an empty bundle.
    #[tokio::test]
    async fn load_root_cas_rejects_malformed_pem() {
        let file = TempFile::new(
            "malformed",
            b"-----BEGIN CERTIFICATE-----\nthis is not base64\n-----END CERTIFICATE-----\n",
        );
        let err = load_root_cas(Some(file.path())).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("certificate"), "unexpected error: {msg}");
        assert!(!msg.contains("No such file"), "unexpected error: {msg}");
    }

    /// No explicit path and no `SSL_CERT_FILE`: the default system bundle is
    /// used when it exists, otherwise an empty vec is returned (reqwest then
    /// keeps its built-in roots).
    #[tokio::test]
    async fn load_root_cas_falls_back_to_system_bundle() {
        let _lock = env_lock();
        let _env = EnvGuard::unset();

        let system_bundle = Path::new("/etc/ssl/certs/ca-certificates.crt");
        let cas = load_root_cas(None).await.unwrap();
        assert_eq!(cas.is_empty(), !system_bundle.exists());
        if system_bundle.exists() {
            assert!(!cas.is_empty(), "system bundle should yield certificates");
        }
    }
}
