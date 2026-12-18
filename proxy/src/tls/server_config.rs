use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use itertools::Itertools;
use rustls::crypto::ring::{self, sign};
use rustls::server::ProducesTickets;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_cert::der::{Reader, SliceReader};
use zeroize::Zeroizing;

use super::{PG_ALPN_PROTOCOL, TlsServerEndPoint};

/// Number of TLS sessions remembered per replica for stateful resumption
/// (TLS 1.2 session IDs). The requirement asks for 10000 entries.
pub const TLS_SESSION_CACHE_ENTRIES: usize = 10_000;

/// Build the TLS session ticket producer (stateless resumption, the only
/// resumption mechanism available for TLS 1.3 in rustls).
///
/// Without this, `rustls::ServerConfig` defaults to `NeverProducesTickets`, so
/// every reconnect performs a full handshake: TLS 1.3 clients cannot resume at
/// all. Tickets are encrypted with per-process random keys, so a ticket issued by
/// one proxy replica is not honoured by another one - that only costs a full
/// handshake, never a failure.
pub fn new_session_ticketer() -> anyhow::Result<Arc<dyn ProducesTickets>> {
    rustls::crypto::ring::Ticketer::new().context("failed to create TLS session ticketer")
}

pub struct TlsConfig {
    // unfortunate split since we cannot change the ALPN on demand.
    // <https://github.com/rustls/rustls/issues/2260>
    pub http_config: Arc<rustls::ServerConfig>,
    pub pg_config: Arc<rustls::ServerConfig>,
    pub common_names: HashSet<String>,
    pub cert_resolver: Arc<CertResolver>,
}

/// Where the server certificate's private key comes from.
///
/// In the LakeBase deployment the key is not mounted from a Kubernetes Secret:
/// at startup the proxy fetches it from DEW CSMS and hands it over as
/// [`TlsKeySource::Inline`], so no plaintext copy of the key exists in the
/// cluster. `File` keeps the legacy `--tls-key` path for local development and
/// for the local test config reload.
pub enum TlsKeySource {
    /// Read the PEM from a file on disk.
    File(PathBuf),
    /// PEM text already in memory (e.g. resolved from DEW CSMS).
    Inline(Zeroizing<String>),
}

impl TlsKeySource {
    /// Construct a file-backed source from anything path-like.
    pub fn from_file(path: impl AsRef<Path>) -> Self {
        Self::File(path.as_ref().to_path_buf())
    }

    /// Description used in error messages. Never includes key material.
    fn describe(&self) -> String {
        match self {
            Self::File(path) => format!("file '{}'", path.display()),
            Self::Inline(_) => "in-memory key".to_string(),
        }
    }

    fn pem_bytes(&self) -> anyhow::Result<Cow<'_, [u8]>> {
        match self {
            Self::File(path) => {
                let bytes = std::fs::read(path)
                    .with_context(|| format!("Failed to read TLS keys from {}", self.describe()))?;
                Ok(Cow::Owned(bytes))
            }
            Self::Inline(pem) => Ok(Cow::Borrowed(pem.as_bytes())),
        }
    }
}

/// Configure TLS for the main endpoint.
pub fn configure_tls(
    key_path: &Path,
    cert_path: &Path,
    certs_dir: Option<&Path>,
    allow_tls_keylogfile: bool,
) -> anyhow::Result<TlsConfig> {
    configure_tls_with_key(
        &TlsKeySource::from_file(key_path),
        cert_path,
        certs_dir,
        allow_tls_keylogfile,
    )
}

/// Configure TLS for the main endpoint, with the private key either read from a
/// file (`--tls-key`) or supplied in memory (fetched from DEW CSMS at startup).
pub fn configure_tls_with_key(
    key: &TlsKeySource,
    cert_path: &Path,
    certs_dir: Option<&Path>,
    allow_tls_keylogfile: bool,
) -> anyhow::Result<TlsConfig> {
    // add default certificate
    let mut cert_resolver = CertResolver::parse_new(key, cert_path)?;

    // add extra certificates
    if let Some(certs_dir) = certs_dir {
        for entry in std::fs::read_dir(certs_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                // file names aligned with default cert-manager names
                let key_path = path.join("tls.key");
                let cert_path = path.join("tls.crt");
                if key_path.exists() && cert_path.exists() {
                    cert_resolver.add_cert_path(&key_path, &cert_path)?;
                }
            }
        }
    }

    let common_names = cert_resolver.get_common_names();

    let cert_resolver = Arc::new(cert_resolver);

    // allow TLS 1.2 to be compatible with older client libraries
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .context("ring should support TLS1.2 and TLS1.3")?
            .with_no_client_auth()
            .with_cert_resolver(cert_resolver.clone());

    config.alpn_protocols = vec![PG_ALPN_PROTOCOL.to_vec()];

    // TLS session resumption: keeps the handshake
    // cost off reconnects (Serverless wake-ups, pooler restarts, JDBC pools). The
    // rustls defaults are "256 session IDs, no tickets", which makes TLS 1.3
    // clients re-handshake every time, so both mechanisms are configured here.
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(TLS_SESSION_CACHE_ENTRIES);
    config.ticketer = new_session_ticketer()?;

    if allow_tls_keylogfile {
        // KeyLogFile will check for the SSLKEYLOGFILE environment variable.
        config.key_log = Arc::new(rustls::KeyLogFile::new());
    }

    let mut http_config = config.clone();
    let mut pg_config = config;

    http_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    pg_config.alpn_protocols = vec![b"postgresql".to_vec()];

    Ok(TlsConfig {
        http_config: Arc::new(http_config),
        pg_config: Arc::new(pg_config),
        common_names,
        cert_resolver,
    })
}

#[derive(Debug)]
pub struct CertResolver {
    certs: HashMap<String, (Arc<rustls::sign::CertifiedKey>, TlsServerEndPoint)>,
    default: (Arc<rustls::sign::CertifiedKey>, TlsServerEndPoint),
}

impl CertResolver {
    fn parse_new(key: &TlsKeySource, cert_path: &Path) -> anyhow::Result<Self> {
        let (priv_key, cert_chain) = parse_key_cert(key, cert_path)?;
        Self::new(priv_key, cert_chain)
    }

    pub fn new(
        priv_key: PrivateKeyDer<'static>,
        cert_chain: Vec<CertificateDer<'static>>,
    ) -> anyhow::Result<Self> {
        let (common_name, cert, tls_server_end_point) = process_key_cert(priv_key, cert_chain)?;

        let mut certs = HashMap::new();
        let default = (cert.clone(), tls_server_end_point);
        certs.insert(common_name, (cert, tls_server_end_point));
        Ok(Self { certs, default })
    }

    fn add_cert_path(&mut self, key_path: &Path, cert_path: &Path) -> anyhow::Result<()> {
        let (priv_key, cert_chain) =
            parse_key_cert(&TlsKeySource::from_file(key_path), cert_path)?;
        self.add_cert(priv_key, cert_chain)
    }

    fn add_cert(
        &mut self,
        priv_key: PrivateKeyDer<'static>,
        cert_chain: Vec<CertificateDer<'static>>,
    ) -> anyhow::Result<()> {
        let (common_name, cert, tls_server_end_point) = process_key_cert(priv_key, cert_chain)?;
        self.certs.insert(common_name, (cert, tls_server_end_point));
        Ok(())
    }

    pub fn get_common_names(&self) -> HashSet<String> {
        self.certs.keys().cloned().collect()
    }
}

fn parse_key_cert(
    key: &TlsKeySource,
    cert_path: &Path,
) -> anyhow::Result<(PrivateKeyDer<'static>, Vec<CertificateDer<'static>>)> {
    let priv_key = {
        let key_bytes = key.pem_bytes()?;
        // The underlying PEM error embeds the (flattened) section label, which
        // can be key material: drop it and keep only a sanitized message.
        rustls_pemfile::private_key(&mut &key_bytes[..])
            .map_err(|_| {
                anyhow::anyhow!(
                    "Failed to parse TLS keys from {} (invalid PEM encoding)",
                    key.describe()
                )
            })?
            .with_context(|| format!("Failed to parse TLS keys from {}", key.describe()))?
    };

    let cert_chain_bytes = std::fs::read(cert_path).context(format!(
        "Failed to read TLS cert file at '{}.'",
        cert_path.display()
    ))?;

    let cert_chain = {
        rustls_pemfile::certs(&mut &cert_chain_bytes[..])
            .try_collect()
            .map_err(|_| {
                anyhow::anyhow!(
                    "Failed to read TLS certificate chain from bytes from file at '{}' (invalid PEM encoding).",
                    cert_path.display()
                )
            })?
    };

    Ok((priv_key, cert_chain))
}

fn process_key_cert(
    priv_key: PrivateKeyDer<'static>,
    cert_chain: Vec<CertificateDer<'static>>,
) -> anyhow::Result<(String, Arc<CertifiedKey>, TlsServerEndPoint)> {
    let key = sign::any_supported_type(&priv_key).context("invalid private key")?;

    let first_cert = &cert_chain[0];
    let tls_server_end_point = TlsServerEndPoint::new(first_cert)?;

    let certificate = SliceReader::new(first_cert)
        .context("Failed to parse cerficiate")?
        .decode::<x509_cert::Certificate>()
        .context("Failed to parse cerficiate")?;

    let common_name = certificate.tbs_certificate.subject.to_string();

    // We need to get the canonical name for this certificate so we can match them against any domain names
    // seen within the proxy codebase.
    //
    // In scram-proxy we use wildcard certificates only, with the database endpoint as the wildcard subdomain, taken from SNI.
    // We need to remove the wildcard prefix for the purposes of certificate selection.
    //
    // auth-broker does not use SNI and instead uses the Neon-Connection-String header.
    // Auth broker has the subdomain `apiauth` we need to remove for the purposes of validating the Neon-Connection-String.
    //
    // Console Redirect proxy does not use any wildcard domains and does not need any certificate selection or conn string
    // validation, so let's we can continue with any common-name
    let common_name = if let Some(s) = common_name.strip_prefix("CN=*.") {
        s.to_string()
    } else if let Some(s) = common_name.strip_prefix("CN=apiauth.") {
        s.to_string()
    } else if let Some(s) = common_name.strip_prefix("CN=") {
        s.to_string()
    } else {
        bail!("Failed to parse common name from certificate")
    };

    let cert = Arc::new(rustls::sign::CertifiedKey::new(cert_chain, key));

    Ok((common_name, cert, tls_server_end_point))
}

impl rustls::server::ResolvesServerCert for CertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.resolve(client_hello.server_name()).0)
    }
}

impl CertResolver {
    pub fn resolve(
        &self,
        server_name: Option<&str>,
    ) -> (Arc<rustls::sign::CertifiedKey>, TlsServerEndPoint) {
        // loop here and cut off more and more subdomains until we find
        // a match to get a proper wildcard support. OTOH, we now do not
        // use nested domains, so keep this simple for now.
        //
        // With the current coding foo.com will match *.foo.com and that
        // repeats behavior of the old code.
        if let Some(mut sni_name) = server_name {
            loop {
                if let Some(cert) = self.certs.get(sni_name) {
                    return cert.clone();
                }
                if let Some((_, rest)) = sni_name.split_once('.') {
                    sni_name = rest;
                } else {
                    // The customer has some custom DNS mapping - just return
                    // a default certificate.
                    //
                    // This will error if the customer uses anything stronger
                    // than sslmode=require. That's a choice they can make.
                    return self.default.clone();
                }
            }
        } else {
            // No SNI, use the default certificate, otherwise we can't get to
            // options parameter which can be used to set endpoint name too.
            // That means that non-SNI flow will not work for CNAME domains in
            // verify-full mode.
            //
            // If that will be a problem we can:
            //
            // a) Instead of multi-cert approach use single cert with extra
            //    domains listed in Subject Alternative Name (SAN).
            // b) Deploy separate proxy instances for extra domains.
            self.default.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn session_ticketer_is_enabled_and_has_lifetime() {
        let ticketer = new_session_ticketer().expect("ticketer must be created");
        assert!(ticketer.enabled(), "session tickets must be produced");
        assert!(
            ticketer.lifetime() > 0,
            "tickets must have a non-zero lifetime"
        );
    }

    /// Generate a self-signed cert + PKCS#8 key PEM for the TLS tests below.
    fn self_signed_pem(common_name: &str) -> (String, String) {
        let key_pair = rcgen::KeyPair::generate().expect("generate key");
        let mut params =
            rcgen::CertificateParams::new(vec![common_name.to_owned()]).expect("cert params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        (key_pair.serialize_pem(), cert.pem())
    }

    fn write_cert(dir: &camino_tempfile::Utf8TempDir, name: &str, pem: &str) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(path.as_std_path(), pem).expect("write cert");
        path.into_std_path_buf()
    }

    /// `TlsKeySource::Inline` (the DEW CSMS path) must build a working TLS
    /// config with no private key file on disk.
    #[test]
    fn configure_tls_with_inline_private_key() {
        let (key_pem, cert_pem) = self_signed_pem("localhost");
        let dir = camino_tempfile::tempdir().unwrap();
        let cert_path = write_cert(&dir, "tls.crt", &cert_pem);

        let tls = configure_tls_with_key(
            &TlsKeySource::Inline(Zeroizing::new(key_pem)),
            &cert_path,
            None,
            false,
        )
        .expect("TLS config from in-memory key");
        assert!(tls.common_names.contains("localhost"));
        assert_eq!(
            tls.pg_config.alpn_protocols,
            vec![PG_ALPN_PROTOCOL.to_vec()]
        );
        assert_eq!(
            tls.http_config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    /// A malformed PEM must not echo key material in the error: the online
    /// incident printed the whole flattened base64 through
    /// `section end "-----END PRIVATE KEY----- ..." missing`.
    #[test]
    fn configure_tls_parse_error_does_not_echo_key_material() {
        let (key_pem, cert_pem) = self_signed_pem("localhost");
        let dir = camino_tempfile::tempdir().unwrap();
        let cert_path = write_cert(&dir, "tls.crt", &cert_pem);

        // Flatten the PEM and drop the END marker: parsing fails and the raw
        // pem error would otherwise embed the flattened key body as a label.
        let broken = key_pem
            .replace('\n', " ")
            .replace("-----END PRIVATE KEY-----", "");
        let sample: String = key_pem
            .lines()
            .find(|line| !line.starts_with("-----"))
            .expect("key body line")
            .chars()
            .take(16)
            .collect();
        assert!(broken.contains(&sample));

        let err = configure_tls_with_key(
            &TlsKeySource::Inline(Zeroizing::new(broken)),
            &cert_path,
            None,
            false,
        )
        .err()
        .expect("a PEM without an END marker must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("in-memory key"), "unexpected error: {msg}");
        assert!(!msg.contains(&sample), "key material leaked into error: {msg}");
    }

    /// The legacy file-backed path (`--tls-key`) keeps working through both
    /// `configure_tls` and `configure_tls_with_key`.
    #[test]
    fn configure_tls_with_file_private_key() {
        let (key_pem, cert_pem) = self_signed_pem("localhost");
        let dir = camino_tempfile::tempdir().unwrap();
        let key_path = write_cert(&dir, "tls.key", &key_pem);
        let cert_path = write_cert(&dir, "tls.crt", &cert_pem);

        let tls =
            configure_tls_with_key(&TlsKeySource::from_file(&key_path), &cert_path, None, false)
                .expect("TLS config from file key");
        assert!(tls.common_names.contains("localhost"));

        let tls = configure_tls(&key_path, &cert_path, None, false)
            .expect("legacy configure_tls must still work");
        assert!(tls.common_names.contains("localhost"));
    }

    /// A non-PEM in-memory key must fail without echoing key material.
    #[test]
    fn configure_tls_rejects_invalid_inline_key() {
        let (_key_pem, cert_pem) = self_signed_pem("localhost");
        let dir = camino_tempfile::tempdir().unwrap();
        let cert_path = write_cert(&dir, "tls.crt", &cert_pem);

        let err = configure_tls_with_key(
            &TlsKeySource::Inline(Zeroizing::new("SUPER-SECRET-GARBAGE".to_string())),
            &cert_path,
            None,
            false,
        )
        .err()
        .expect("a non-PEM key must be rejected");
        let msg = format!("{err:#}");
        assert!(msg.contains("in-memory key"), "unexpected error: {msg}");
        assert!(!msg.contains("SUPER-SECRET-GARBAGE"));
    }

    /// Missing key file is reported with the path, never the key contents.
    #[test]
    fn configure_tls_reports_missing_key_file() {
        let (_key_pem, cert_pem) = self_signed_pem("localhost");
        let dir = camino_tempfile::tempdir().unwrap();
        let cert_path = write_cert(&dir, "tls.crt", &cert_pem);
        let missing_key = dir.path().join("missing.key").into_std_path_buf();

        let err = configure_tls_with_key(
            &TlsKeySource::from_file(&missing_key),
            &cert_path,
            None,
            false,
        )
        .err()
        .expect("a missing key file must be rejected");
        assert!(format!("{err:#}").contains("Failed to read TLS keys from file"));
    }

    /// `describe()` identifies the source without leaking key material.
    #[test]
    fn tls_key_source_describe_never_leaks_key_material() {
        let file = TlsKeySource::from_file("/etc/lakebase-proxy/tls/tls.key");
        assert_eq!(file.describe(), "file '/etc/lakebase-proxy/tls/tls.key'");
        match file {
            TlsKeySource::File(path) => {
                assert_eq!(path, PathBuf::from("/etc/lakebase-proxy/tls/tls.key"));
            }
            TlsKeySource::Inline(_) => panic!("from_file must produce a File source"),
        }

        let inline = TlsKeySource::Inline(Zeroizing::new("SUPER-SECRET-MATERIAL".to_string()));
        let described = inline.describe();
        assert_eq!(described, "in-memory key");
        assert!(!described.contains("SUPER-SECRET"));
    }

    /// `certs_dir` extra certificates still load (and go through the file
    /// source).
    #[test]
    fn configure_tls_loads_extra_certs_from_certs_dir() {
        let (key_pem, cert_pem) = self_signed_pem("localhost");
        let (extra_key, extra_cert) = self_signed_pem("extra.example");
        let dir = camino_tempfile::tempdir().unwrap();
        let cert_path = write_cert(&dir, "tls.crt", &cert_pem);

        let extra_dir = dir.path().join("extra");
        std::fs::create_dir_all(extra_dir.as_std_path()).unwrap();
        std::fs::write(extra_dir.join("tls.key").as_std_path(), extra_key).unwrap();
        std::fs::write(extra_dir.join("tls.crt").as_std_path(), extra_cert).unwrap();

        let tls = configure_tls_with_key(
            &TlsKeySource::Inline(Zeroizing::new(key_pem)),
            &cert_path,
            Some(dir.path().as_std_path()),
            false,
        )
        .expect("TLS config with extra certs");
        assert!(tls.common_names.contains("localhost"));
        assert!(tls.common_names.contains("extra.example"));
    }
}
