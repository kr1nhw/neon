use serde::Serialize;
use utils::seqwait::MonotonicCounter;

extern crate hyper0 as hyper;

mod auth;
mod background_node_operations;
pub mod compute_hook;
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
