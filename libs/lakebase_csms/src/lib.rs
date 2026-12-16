//! LakeBase CSMS integration: fetch secrets (the RDS/Redis password and the
//! proxy's TLS private key) from Huawei Cloud DEW CSMS using CCE Pod Identity
//! temporary credentials, so they never appear in plaintext in the deployment
//! YAML.
//!
//! Flow: Pod Identity → temporary AK/SK → CSMS REST API → secret value (in
//! memory only) → substitute into a URL template (`LAKEBASE_DB_URL_TEMPLATE`,
//! `LAKEBASE_REDIS_URL_TEMPLATE`) or hand to the TLS stack.
//!
//! DEW stores the secret encrypted with a KMS key on its own side and returns
//! the plaintext to an authorised caller, so there is no client-side
//! decryption here — the caller only selects the wanted entry of the secret.

use anyhow::{Context, anyhow};
use hmac::{Hmac, Mac};
use once_cell::sync::OnceCell;
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Environment variable naming the CSMS secret that holds the RDS password.
pub const CSMS_SECRET_NAME_ENV: &str = "LAKEBASE_CSMS_SECRET_NAME";
/// Environment variable with the database URL template; the literal
/// `__PASSWORD__` placeholder is replaced with the password fetched from CSMS.
pub const DB_URL_TEMPLATE_ENV: &str = "LAKEBASE_DB_URL_TEMPLATE";
/// Optional explicit region; falls back to `HC_CLOUD_REGION` / `cn-north-7`.
pub const CSMS_REGION_ENV: &str = "LAKEBASE_CSMS_REGION";
/// Optional explicit project id.
pub const CSMS_PROJECT_ID_ENV: &str = "LAKEBASE_CSMS_PROJECT_ID";
/// Optional explicit DEW API endpoint (scheme+host). Defaults to
/// `https://kms.{region}.myhuaweicloud.com` — the DEW unified gateway, since
/// the `csms.` subdomain does not exist in all environments (203 intranet
/// only resolves `kms.`; both KMS and CSMS APIs are served under it).
pub const CSMS_ENDPOINT_ENV: &str = "LAKEBASE_CSMS_ENDPOINT";
/// Optional key inside a key/value (JSON) CSMS secret. When set, the secret
/// value is parsed as a JSON object and this key is used as the password.
/// Needed for CSMS "key/value" secrets such as `{"lakebase-redis-pwd":"..."}`.
pub const CSMS_SECRET_KEY_ENV: &str = "LAKEBASE_CSMS_SECRET_KEY";
/// Environment variable naming the CSMS secret that holds the proxy's TLS
/// private key. The DEW credential is a generic (key/value) one whose
/// `secret_string` is a JSON object, e.g. the `lakebase_proxy_tls_pwd`
/// credential: `{"key":"-----BEGIN PRIVATE KEY-----\n..."}`.
///
/// When unset (or empty) the proxy keeps using `--tls-key` from disk, so
/// existing deployments are unaffected.
pub const PROXY_TLS_KEY_SECRET_NAME_ENV: &str = "LAKEBASE_PROXY_TLS_KEY_SECRET_NAME";
/// Optional entry name inside the JSON `secret_string` of the proxy TLS
/// secret. Defaults to `key`, the entry name DEW shows for its key/value
/// credentials.
pub const PROXY_TLS_KEY_SECRET_KEY_ENV: &str = "LAKEBASE_PROXY_TLS_KEY_SECRET_KEY";
/// Default entry name inside the proxy TLS secret.
const PROXY_TLS_KEY_DEFAULT_SECRET_KEY: &str = "key";

/// How long a cached password is considered fresh before re-fetching from CSMS.
/// RDS passwords rotate on the order of hours to days; 5 minutes balances CSMS
/// API load against rotation responsiveness.
const CSMS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

const DEFAULT_REGION: &str = "cn-north-7";

/// Response shape of the CCE Pod Identity credential endpoint.
#[derive(Deserialize)]
struct PodIdentityResponse {
    credentials: PodIdentityCreds,
}

#[derive(Deserialize)]
struct PodIdentityCreds {
    #[serde(rename = "accessKeyId")]
    access_key_id: String,
    #[serde(rename = "secretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "securityToken")]
    security_token: String,
    /// RFC 3339 timestamp, e.g. "2026-09-09T10:49:09.931Z".
    expiration: String,
}

/// Temporary IAM credentials obtained from CCE Pod Identity.
struct TempCredentials {
    access_key_id: String,
    secret_access_key: String,
    security_token: String,
}

/// Response shape of the CSMS `ShowSecretVersion` API
/// (`GET /v1/{project_id}/secrets/{secret_name}/versions/latest`).
///
/// Per the DEW API reference, the response body is:
/// ```json
/// {
///   "version": {
///     "version_metadata": { ... },
///     "secret_string": "the secret value",
///     "secret_binary": "..."
///   }
/// }
/// ```
/// `secret_string` carries the plaintext for text-type secrets; `secret_binary`
/// for binary-type ones. We only support text-type here.
#[derive(Deserialize)]
struct CsmsSecretResponse {
    #[serde(rename = "version")]
    version: CsmsSecretVersion,
}

#[derive(Deserialize)]
struct CsmsSecretVersion {
    #[serde(rename = "secret_string")]
    secret_string: Option<String>,
    #[serde(rename = "secret_binary")]
    secret_binary: Option<String>,
}

/// Shape of a rotation-style (RDS instance) credential, where the secret
/// value is a JSON object carrying `username` and `password`.
#[derive(Deserialize)]
struct RotationCredentialJson {
    #[serde(default)]
    username: Option<String>,
    password: Option<String>,
}

/// Credentials extracted from a CSMS secret value.
pub struct ExtractedCredentials {
    username: Option<String>,
    password: String,
}

/// Extract the RDS credentials (username + password) from a CSMS secret value
/// (the plaintext carried by `secret_string` / `secret_binary`).
///
/// Two formats are supported so that both plain (generic) and rotation
/// (RDS-instance) credentials work:
///   * rotation style: the value is JSON like
///     `{"username":"root","password":"..."}` → parse and return both.
///   * generic style: the value is the raw password text → return it
///     as the password with `username = None` (the caller's URL template
///     keeps its literal username in that case).
fn extract_credentials(secret_value: &str) -> anyhow::Result<ExtractedCredentials> {
    extract_credentials_with_key(secret_value, None)
}

/// Extract credentials from a CSMS secret value, optionally selecting a key
/// inside a key/value (JSON) secret.
///
/// * `key = Some(k)`: the value is a JSON object; `k` must exist and be a string.
///   This is the shape produced by CSMS key/value secrets, e.g.
///   `{"lakebase-redis-pwd":"..."}`.
/// * `key = None`: legacy behavior (rotation-style `username`/`password` JSON,
///   or a bare password string).
fn extract_credentials_with_key(
    secret_value: &str,
    key: Option<&str>,
) -> anyhow::Result<ExtractedCredentials> {
    if let Some(key) = key {
        let password = select_json_key(secret_value, key)?
            .ok_or_else(|| anyhow!("CSMS secret is not a JSON object (expected key '{key}')"))?;
        return Ok(ExtractedCredentials {
            username: None,
            password,
        });
    }

    // Try to parse as JSON first (rotation / RDS-instance credentials).
    if let Ok(parsed) = serde_json::from_str::<RotationCredentialJson>(secret_value) {
        if let Some(password) = parsed.password {
            if !password.is_empty() {
                return Ok(ExtractedCredentials {
                    username: parsed.username.filter(|u| !u.is_empty()),
                    password,
                });
            }
        }
    }
    // Otherwise treat the whole secret value as the raw password.
    if secret_value.is_empty() {
        return Err(anyhow!("CSMS secret is empty"));
    }
    Ok(ExtractedCredentials {
        username: None,
        password: secret_value.to_string(),
    })
}

/// Select `key` from a CSMS key/value secret value.
///
/// DEW generic credentials store their entries as a JSON object, e.g.
/// `{"key":"-----BEGIN PRIVATE KEY-----\n..."}`. Returns `Ok(None)` when the
/// value is not a JSON object at all (a bare secret string pasted into the
/// console); errors when the value *is* an object but has no usable `key`.
fn select_json_key(secret_value: &str, key: &str) -> anyhow::Result<Option<String>> {
    if !secret_value.trim_start().starts_with('{') {
        return Ok(None);
    }
    let parsed: serde_json::Value = serde_json::from_str(secret_value)
        .with_context(|| format!("CSMS secret is not a JSON object (expected key '{key}')"))?;
    let selected = parsed
        .get(key)
        .ok_or_else(|| anyhow!("CSMS secret does not contain key '{key}'"))?;
    let value = selected
        .as_str()
        .ok_or_else(|| anyhow!("CSMS secret key '{key}' is not a string"))?;
    if value.is_empty() {
        return Err(anyhow!("CSMS secret key '{key}' is empty"));
    }
    Ok(Some(value.to_string()))
}

/// Exchange the ServiceAccount token for temporary IAM credentials via CCE
/// Pod Identity, mirroring `libs/remote_storage/src/obs_bucket.rs`.
async fn fetch_pod_identity_credentials(
    client: &reqwest::Client,
) -> anyhow::Result<TempCredentials> {
    let endpoint = std::env::var("HC_CONTAINER_CREDENTIALS_FULL_URI").with_context(
        || "HC_CONTAINER_CREDENTIALS_FULL_URI env var is required for Pod Identity",
    )?;
    let token_file = std::env::var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE").with_context(
        || "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE env var is required for Pod Identity",
    )?;

    let token = tokio::fs::read_to_string(&token_file)
        .await
        .with_context(|| format!("failed to read Pod Identity token file at {token_file}"))?;

    let resp = client
        .post(&endpoint)
        .header(AUTHORIZATION, token.trim())
        .send()
        .await
        .with_context(|| format!("failed to POST to Pod Identity endpoint {endpoint}"))?
        .error_for_status()
        .with_context(|| "Pod Identity endpoint returned an error status")?
        .json::<PodIdentityResponse>()
        .await
        .with_context(|| "failed to parse Pod Identity credentials response")?;

    tracing::debug!(
        "Obtained temporary IAM credentials via Pod Identity (expires_at={})",
        resp.credentials.expiration
    );

    Ok(TempCredentials {
        access_key_id: resp.credentials.access_key_id,
        secret_access_key: resp.credentials.secret_access_key,
        security_token: resp.credentials.security_token,
    })
}

/// Sign a GET request with Huawei Cloud's SDK-HMAC-SHA256 signature.
///
/// Verified against live APIGW responses: canonical parts joined with `\n`, the
/// signing path normalized with a trailing `/`, `StringToSign` is 3 lines with
/// NO scope, and the signature is `HMAC-SHA256(SK, StringToSign)` directly —
/// no key derivation.
///
/// Returns the `(authorization, x_sdk_date)` pair so the caller sends the exact
/// `X-Sdk-Date` header that was signed (a one-second skew fails validation).
fn sign_request(
    method: &str,
    url: &str,
    creds: &TempCredentials,
    _region: &str,
    _service: &str,
) -> anyhow::Result<(String, String)> {
    let now = chrono::Utc::now();
    let x_sdk_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let authorization = sign_request_with_time(method, url, creds, &x_sdk_date)?;
    tracing::debug!("Signed {method} {url}");
    Ok((authorization, x_sdk_date))
}

/// Deterministic core of [`sign_request`] — given a fixed `x_sdk_date`, the
/// resulting `Authorization` value is fully determined, which makes the
/// algorithm testable against a known-good signature.
fn sign_request_with_time(
    method: &str,
    url: &str,
    creds: &TempCredentials,
    x_sdk_date: &str,
) -> anyhow::Result<String> {
    let parsed = url::Url::parse(url).with_context(|| format!("invalid URL {url}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL has no host: {url}"))?;
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };

    // The signing path must end with `/` (server's canonical_request always
    // echoes the trailing slash even when the request URL lacks it).
    let canonical_uri = if path_and_query.ends_with('/') || path_and_query.contains('?') {
        path_and_query
    } else {
        format!("{path_and_query}/")
    };

    let canonical_headers = format!("host:{host}\nx-sdk-date:{x_sdk_date}\n");
    let signed_headers = "host;x-sdk-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{}",
        hex::encode(sha256_digest(b""))
    );

    // 3-line StringToSign, no scope/derivation info.
    let string_to_sign = format!(
        "SDK-HMAC-SHA256\n{x_sdk_date}\n{}",
        hex::encode(sha256_digest(canonical_request.as_bytes()))
    );

    // Direct HMAC with the raw SK — no key derivation chain.
    let signature = hex::encode(hmac_sha256(
        creds.secret_access_key.as_bytes(),
        string_to_sign.as_bytes(),
    ));

    Ok(format!(
        "SDK-HMAC-SHA256 Access={}, SignedHeaders={}, Signature={}",
        creds.access_key_id, signed_headers, signature
    ))
}

fn sha256_digest(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key length is valid");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Derive the CSMS region and project id from the environment, with fallbacks.
fn csms_region() -> String {
    std::env::var(CSMS_REGION_ENV)
        .or_else(|_| std::env::var("HC_CLOUD_REGION"))
        .unwrap_or_else(|_| DEFAULT_REGION.to_string())
}

/// Derive the DEW API endpoint (scheme + host, no trailing slash).
///
/// Priority: `LAKEBASE_CSMS_ENDPOINT` > default `https://kms.{region}.myhuaweicloud.com`.
fn csms_endpoint(region: &str) -> String {
    std::env::var(CSMS_ENDPOINT_ENV)
        .unwrap_or_else(|_| format!("https://kms.{region}.myhuaweicloud.com"))
}

fn csms_project_id() -> anyhow::Result<String> {
    if let Ok(v) = std::env::var(CSMS_PROJECT_ID_ENV) {
        return Ok(v);
    }
    // Fall back to parsing the Pod Identity endpoint, which embeds the
    // project id in the CCE API URL, e.g.
    // https://cce.cn-north-7.myhuaweicloud.com/api/v3/projects/{project_id}/...
    if let Ok(endpoint) = std::env::var("HC_CONTAINER_CREDENTIALS_FULL_URI") {
        if let Some(idx) = endpoint.find("/projects/") {
            let rest = &endpoint[idx + "/projects/".len()..];
            if let Some(end) = rest.find('/') {
                let pid = &rest[..end];
                if !pid.is_empty() && pid.len() == 32 {
                    return Ok(pid.to_string());
                }
            }
        }
    }
    Err(anyhow!(
        "cannot determine CSMS project id: set {CSMS_PROJECT_ID_ENV} env var"
    ))
}

/// Resolve the CSMS project id: env > Pod Identity URL > IAM query (cached
/// for the process lifetime — it is fixed per environment; a restart
/// re-resolves).
async fn resolve_project_id(
    client: &reqwest::Client,
    creds: &TempCredentials,
    region: &str,
) -> anyhow::Result<String> {
    if let Ok(v) = std::env::var(CSMS_PROJECT_ID_ENV) {
        return Ok(v);
    }
    if let Some(pid) = PROJECT_ID_CACHE.get() {
        return Ok(pid.clone());
    }
    if let Ok(pid) = csms_project_id() {
        // From Pod Identity URL parsing.
        if !pid.is_empty() {
            return Ok(pid);
        }
    }
    let pid = fetch_project_id_from_iam(client, creds, region).await?;
    let _ = PROJECT_ID_CACHE.set(pid.clone());
    Ok(pid)
}

/// Process-lifetime cache of the IAM-resolved project id (fixed per environment).
static PROJECT_ID_CACHE: OnceCell<String> = OnceCell::new();

/// IAM projects response: `{"projects": [{"name": ..., "id": ...}, ...]}`.
#[derive(Deserialize)]
struct IamProjectsResponse {
    projects: Vec<IamProject>,
}

#[derive(Deserialize)]
struct IamProject {
    name: String,
    id: String,
}

/// Call IAM `GET /v3/projects` with the temporary credentials and return the
/// id of the project whose name matches `region`.
async fn fetch_project_id_from_iam(
    client: &reqwest::Client,
    creds: &TempCredentials,
    region: &str,
) -> anyhow::Result<String> {
    let host = format!("iam.{region}.myhuaweicloud.com");
    let url = format!("https://{host}/v3/projects");
    let (authorization, x_sdk_date) = sign_request("GET", &url, creds, region, "iam")?;

    let resp = client
        .get(&url)
        .header(AUTHORIZATION, authorization)
        .header("X-Security-Token", &creds.security_token)
        .header("X-Sdk-Date", x_sdk_date)
        .send()
        .await
        .with_context(|| format!("failed to call IAM projects API {url}"))?;

    let status = resp.status();
    let body = match resp.text().await {
        Ok(text) => text,
        Err(e) => format!("<failed to decode response body: {e}>"),
    };
    if !status.is_success() {
        return Err(anyhow!(
            "IAM projects API returned {status}: {body} (url={url})"
        ));
    }

    let parsed: IamProjectsResponse = serde_json::from_str(&body)
        .with_context(|| format!("failed to parse IAM projects response: {body}"))?;
    parsed
        .projects
        .into_iter()
        .find(|p| p.name == region)
        .map(|p| p.id)
        .ok_or_else(|| anyhow!("IAM returned no project with name {region}"))
}

/// Fetch the secret value (the RDS password) from DEW CSMS using the
/// temporary Pod Identity credentials.
async fn fetch_csms_secret(
    client: &reqwest::Client,
    creds: &TempCredentials,
    secret_name: &str,
) -> anyhow::Result<String> {
    let region = csms_region();
    let project_id = resolve_project_id(client, creds, &region).await?;
    // The DEW unified gateway: `csms.{region}.myhuaweicloud.com` does NOT exist
    // in all environments (the 203 intranet deployment only resolves `kms.`).
    // Default to the `kms.` gateway, overridable via LAKEBASE_CSMS_ENDPOINT.
    let endpoint = csms_endpoint(&region);
    let url = format!("{endpoint}/v1/{project_id}/secrets/{secret_name}/versions/latest");

    let (authorization, x_sdk_date) = sign_request("GET", &url, creds, &region, "csms")?;

    let resp = client
        .get(&url)
        .header(AUTHORIZATION, authorization)
        .header("X-Security-Token", &creds.security_token)
        .header("X-Sdk-Date", x_sdk_date)
        .send()
        .await
        .with_context(|| format!("failed to call CSMS API {url}"))?;

    let status = resp.status();
    let body = match resp.text().await {
        Ok(text) => text,
        Err(e) => format!("<failed to decode response body: {e}>"),
    };
    if !status.is_success() {
        return Err(anyhow!("CSMS API returned {status}: {body} (url={url})"));
    }

    let parsed: CsmsSecretResponse = serde_json::from_str(&body)
        .with_context(|| format!("failed to parse CSMS response: {body}"))?;
    // Prefer `secret_string` (text-type secrets); fall back to base64-decoded
    // `secret_binary` if only a binary-type secret is configured.
    let secret_value = if let Some(text) = parsed.version.secret_string {
        text
    } else if let Some(binary) = parsed.version.secret_binary {
        let decoded = base64_decode(&binary)
            .with_context(|| "failed to base64-decode secret_binary value")?;
        String::from_utf8(decoded).with_context(|| "secret_binary value is not valid UTF-8")?
    } else {
        return Err(anyhow!(
            "CSMS response has no secret_string or secret_binary"
        ));
    };

    tracing::debug!(
        "Fetched secret {secret_name} from CSMS (length={})",
        secret_value.len()
    );

    Ok(secret_value)
}

/// Base64-decode a string (used for `secret_binary` values).
fn base64_decode(input: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .with_context(|| "base64 decode failed")
}

/// A cached raw CSMS secret value (the `secret_string` returned by DEW) plus
/// the instant it was fetched.
struct CachedSecret {
    value: String,
    fetched_at: Instant,
}

/// Process-wide cache of raw CSMS secret values, keyed by secret name.
/// Initialized lazily on first use; entries younger than [`CSMS_CACHE_TTL`]
/// are served without hitting CSMS.
static SECRET_CACHE: OnceCell<Arc<Mutex<HashMap<String, CachedSecret>>>> = OnceCell::new();

fn secret_cache() -> &'static Arc<Mutex<HashMap<String, CachedSecret>>> {
    SECRET_CACHE.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

/// Whether CSMS-based password resolution is enabled. Returns `true` only
/// when both `LAKEBASE_CSMS_SECRET_NAME` and `LAKEBASE_DB_URL_TEMPLATE` are
/// set, so existing deployments that pass `--database-url` directly are
/// unaffected.
pub fn csms_enabled() -> bool {
    std::env::var(CSMS_SECRET_NAME_ENV).is_ok() && std::env::var(DB_URL_TEMPLATE_ENV).is_ok()
}

/// Fetch the raw value (`secret_string`) of the CSMS secret `secret_name`,
/// with a short cache to avoid hitting the CSMS API on every connection-pool
/// reconnect (the pool reuses connections aggressively and only reconnects
/// every ~60s, but we still avoid burst traffic during pool warm-up or mass
/// reconnects).
///
/// The cache is keyed by secret name and its TTL is [`CSMS_CACHE_TTL`] (5
/// minutes). Every consumer (RDS/Redis password, proxy TLS private key) goes
/// through this single entry point, so adding another secret is just another
/// call — the cache is per secret rather than a single global slot. After an
/// RDS password rotation the storage-controller picks up the new password
/// within at most 5 minutes, without a restart; a failed connection attempt
/// also invalidates the cache immediately (see [`invalidate_cache`]).
///
/// Uses double-checked locking: the lock is released before the (slow) network
/// calls so concurrent callers are not blocked on each other.
pub async fn fetch_secret_value(secret_name: &str) -> anyhow::Result<String> {
    let cache = secret_cache();

    // First check: return immediately if a fresh entry is cached (lock held
    // only for the fast path).
    {
        let guard = cache.lock().await;
        if let Some(cached) = guard.get(secret_name) {
            let age = cached.fetched_at.elapsed();
            if age < CSMS_CACHE_TTL {
                return Ok(cached.value.clone());
            }
            tracing::debug!(
                "CSMS secret cache expired (secret={secret_name}, age={age:?}, ttl={CSMS_CACHE_TTL:?}), refreshing"
            );
        }
    } // lock released here

    // Network calls run without holding the lock, so concurrent callers do
    // not block on each other (worst case: a few parallel CSMS fetches, which
    // is fine at the 5-minute refresh cadence).
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to build HTTP client")?;

    let creds = fetch_pod_identity_credentials(&client).await?;
    let secret_text = fetch_csms_secret(&client, &creds, secret_name).await?;

    // Second check + write under the lock.
    let mut guard = cache.lock().await;
    guard.insert(
        secret_name.to_string(),
        CachedSecret {
            value: secret_text.clone(),
            fetched_at: Instant::now(),
        },
    );

    tracing::info!(
        "Refreshed CSMS secret (secret={secret_name}, value_len={})",
        secret_text.len()
    );

    Ok(secret_text)
}

/// Fetch the RDS/Redis credentials from CSMS, extracting the password (and the
/// username, for rotation-style JSON secrets) from the cached raw secret value
/// of `LAKEBASE_CSMS_SECRET_NAME` / `LAKEBASE_CSMS_SECRET_KEY`.
pub async fn fetch_credentials_cached() -> anyhow::Result<ExtractedCredentials> {
    let secret_name = std::env::var(CSMS_SECRET_NAME_ENV).with_context(|| {
        format!("{CSMS_SECRET_NAME_ENV} env var is required for CSMS credentials")
    })?;
    let secret_text = fetch_secret_value(&secret_name).await?;
    let secret_key = std::env::var(CSMS_SECRET_KEY_ENV).ok();
    match secret_key.as_deref() {
        Some(key) => extract_credentials_with_key(&secret_text, Some(key)),
        None => extract_credentials(&secret_text),
    }
}

/// Drop every cached secret value so the next [`fetch_secret_value`] call
/// hits the CSMS API again. Used when a connection attempt fails with the
/// cached password (e.g. RDS password was rotated out from under us):
/// invalidating forces an immediate re-fetch of the freshest credentials,
/// mirroring the OBS "fail fast, re-fetch" behaviour.
pub fn invalidate_cache() {
    let cache = secret_cache();
    if let Ok(mut guard) = cache.try_lock() {
        guard.clear();
        tracing::debug!("CSMS secret cache invalidated");
    } else {
        // The cache is currently being refreshed by another task; clearing is
        // best-effort and will be picked up on the next refresh anyway.
        tracing::debug!("CSMS credentials cache busy, skipping immediate invalidation");
    }
}

/// Resolve the proxy's TLS private key PEM from DEW CSMS.
///
/// Reads the secret named by [`PROXY_TLS_KEY_SECRET_NAME_ENV`] and selects the
/// entry named by [`PROXY_TLS_KEY_SECRET_KEY_ENV`] (default `key`) from its
/// JSON key/value `secret_string`; a bare PEM secret value is accepted too.
/// DEW keeps the secret encrypted at rest with the customer KMS key and hands
/// the plaintext to an authorised caller, so no client-side decryption is
/// involved — the PEM is passed to rustls as-is.
///
/// Returns `Ok(None)` when no secret name is configured, leaving the proxy on
/// the legacy `--tls-key` file path.
pub async fn resolve_proxy_tls_private_key() -> anyhow::Result<Option<String>> {
    let secret_name = match std::env::var(PROXY_TLS_KEY_SECRET_NAME_ENV) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(None),
    };
    let secret_key = std::env::var(PROXY_TLS_KEY_SECRET_KEY_ENV)
        .ok()
        .filter(|k| !k.trim().is_empty())
        .unwrap_or_else(|| PROXY_TLS_KEY_DEFAULT_SECRET_KEY.to_string());

    let raw = fetch_secret_value(&secret_name).await?;
    let pem = match select_json_key(&raw, &secret_key)? {
        Some(value) => value,
        // Not a JSON object: treat the whole secret value as the PEM itself.
        None => raw,
    };
    validate_private_key_pem(&pem, &secret_name)?;
    Ok(Some(pem))
}

/// Sanity-check that a CSMS value looks like an unencrypted PEM private key
/// before handing it to the TLS stack. Never includes key material in errors.
fn validate_private_key_pem(pem: &str, secret_name: &str) -> anyhow::Result<()> {
    let trimmed = pem.trim_start();
    if !(trimmed.starts_with("-----BEGIN ") && trimmed.contains("PRIVATE KEY")) {
        return Err(anyhow!(
            "CSMS secret '{secret_name}' does not hold a PEM private key (length={})",
            pem.len()
        ));
    }
    if trimmed.contains("ENCRYPTED PRIVATE KEY") {
        return Err(anyhow!(
            "CSMS secret '{secret_name}' holds an encrypted private key, which is not supported; \
             store the unencrypted PKCS#8 PEM (-----BEGIN PRIVATE KEY-----)"
        ));
    }
    Ok(())
}

/// Resolve the database URL by substituting the latest credentials from CSMS
/// into the `LAKEBASE_DB_URL_TEMPLATE` template's `__USERNAME__` and
/// `__PASSWORD__` placeholders.
///
/// Two placeholders are supported:
///   * `__PASSWORD__` — always replaced with the URL-encoded password from CSMS.
///   * `__USERNAME__` — replaced with the username from CSMS if the secret
///     carries one (rotation / RDS-instance credentials in JSON format).
///     If the secret is a bare password (generic credentials), the template's
///     literal username is kept as-is (i.e. `__USERNAME__` is left unchanged
///     only if it isn't present, otherwise the template author already wrote
///     a concrete username).
///
/// Intended to be called from the connection pool's `custom_setup` hook
/// (`establish_connection_rustls`), so that every new connection uses the
/// most recent credentials — enabling automatic RDS password (and username,
/// for dual-account rotation) rotation without restarting the
/// storage-controller.
pub async fn resolve_database_url() -> anyhow::Result<String> {
    let template = std::env::var(DB_URL_TEMPLATE_ENV).with_context(|| {
        format!(
            "{DB_URL_TEMPLATE_ENV} env var is required for CSMS credentials \
             (expected a __PASSWORD__ placeholder, optional __USERNAME__)"
        )
    })?;
    resolve_url(&template).await
}

/// Resolve an arbitrary URL template using the cached CSMS credentials.
///
/// The template must contain `__PASSWORD__`; `__USERNAME__` may be used only
/// when the CSMS secret carries a username (rotation-style JSON). This is the
/// generic variant used by non-database consumers (e.g. the proxy Redis URL)
/// while [`resolve_database_url`] keeps the original SC contract.
pub async fn resolve_url(template: &str) -> anyhow::Result<String> {
    let extracted = fetch_credentials_cached().await?;
    let encoded_password =
        url::form_urlencoded::byte_serialize(extracted.password.as_bytes()).collect::<String>();
    if !template.contains("__PASSWORD__") {
        return Err(anyhow!(
            "URL template must contain a __PASSWORD__ placeholder"
        ));
    }

    let url = if let Some(username) = &extracted.username {
        let encoded_username =
            url::form_urlencoded::byte_serialize(username.as_bytes()).collect::<String>();
        template
            .replace("__USERNAME__", &encoded_username)
            .replace("__PASSWORD__", &encoded_password)
    } else {
        if template.contains("__USERNAME__") {
            return Err(anyhow!(
                "URL template contains a __USERNAME__ placeholder but the CSMS secret is a \
                 bare password without a username; write the concrete username in the template \
                 or use rotation-style credentials (JSON with username+password)"
            ));
        }
        template.replace("__PASSWORD__", &encoded_password)
    };

    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify the signature algorithm deterministically, pinning the exact
    /// output for a fixed (fictitious) request: `\n`-separated canonical
    /// request, trailing `/` on the signing path, 3-line StringToSign, direct
    /// HMAC(SK, StringToSign). The expected signature was computed with an
    /// independent implementation for these fictitious inputs; changing any
    /// input below requires recomputing the pinned signature.
    #[test]
    fn sign_request_matches_verified_signature() {
        let creds = TempCredentials {
            access_key_id: "LAKEBASE_TEST_AKID".to_string(),
            secret_access_key: "LAKEBASE_TEST_SECRET_ACCESS_KEY_0123456789".to_string(),
            security_token: "dummy-token".to_string(),
        };
        // Fictitious project id and secret name: no real credentials or
        // resource identifiers are embedded in the test.
        let url = "https://kms.cn-north-7.myhuaweicloud.com/v1/0123456789abcdef0123456789abcdef/secrets/lakebase-test-secret/versions/latest";
        let auth = sign_request_with_time("GET", url, &creds, "20260101T000000Z").unwrap();

        let sig = auth.split("Signature=").nth(1).expect("signature present");
        assert_eq!(
            sig,
            "b2c6c688adb579099c7bcf36d33ba969fb22ba9865a8d07bfde2d1d0e008175f"
        );
    }

    /// `extract_credentials` handles both plain-password and JSON formats.
    #[test]
    fn extract_credentials_handles_keyed_json() {
        let value = r#"{"lakebase-redis-pwd":"s3cret-test-value","other":"x"}"#;
        let parsed = extract_credentials_with_key(value, Some("lakebase-redis-pwd")).unwrap();
        assert_eq!(parsed.password, "s3cret-test-value");
        assert!(parsed.username.is_none());
        assert!(extract_credentials_with_key(value, Some("missing")).is_err());
        assert!(extract_credentials_with_key("not-json", Some("k")).is_err());
    }

    #[test]
    fn extract_credentials_handles_formats() {
        let plain = extract_credentials("s3cret-test-value").unwrap();
        assert_eq!(plain.password, "s3cret-test-value");
        assert!(plain.username.is_none());

        let json =
            extract_credentials(r#"{"username":"root","password":"s3cret-test-value"}"#).unwrap();
        assert_eq!(json.password, "s3cret-test-value");
        assert_eq!(json.username.as_deref(), Some("root"));
    }

    /// `resolve_database_url` URL-encodes the password into the template.
    #[tokio::test]
    async fn resolve_database_url_encodes_password() {
        // Bypass the cache/network by seeding it directly.
        let cache = secret_cache();
        cache.lock().await.insert(
            "lakebase-test-secret".to_string(),
            CachedSecret {
                value: "s3cret-test-value".to_string(),
                fetched_at: Instant::now(),
            },
        );

        // SAFETY: tests are single-threaded; no other thread reads this env var.
        unsafe {
            std::env::set_var(CSMS_SECRET_NAME_ENV, "lakebase-test-secret");
            std::env::remove_var(CSMS_SECRET_KEY_ENV);
            std::env::set_var(
                DB_URL_TEMPLATE_ENV,
                "postgresql://root:__PASSWORD__@db.lakebase.internal:5432/storage_controller",
            );
        }
        let url = resolve_database_url().await.unwrap();
        assert_eq!(
            url,
            "postgresql://root:s3cret-test-value@db.lakebase.internal:5432/storage_controller"
        );
        // SAFETY: as above.
        unsafe {
            std::env::remove_var(DB_URL_TEMPLATE_ENV);
            std::env::remove_var(CSMS_SECRET_NAME_ENV);
        }
    }

    /// A dummy unencrypted PKCS#8 PEM, as stored in the DEW generic credential
    /// `lakebase_proxy_tls_pwd` under the entry name `key`.
    const TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----\n";

    /// The DEW generic credential is a JSON key/value secret: the PEM must come
    /// out of `{"key": "..."}` with the escapes resolved.
    #[test]
    fn select_json_key_picks_the_private_key_entry() {
        let value = format!(r#"{{"key":{}}}"#, serde_json::to_string(TEST_PEM).unwrap());
        let selected = select_json_key(&value, "key").unwrap();
        assert_eq!(selected.as_deref(), Some(TEST_PEM));

        // A bare PEM (not a JSON object) is reported as "not a JSON key".
        assert_eq!(select_json_key(TEST_PEM, "key").unwrap(), None);

        // A JSON object without the requested entry, or with an empty value,
        // is an error rather than a silent fallback.
        assert!(select_json_key(r#"{"other":"x"}"#, "key").is_err());
        assert!(select_json_key(r#"{"key":""}"#, "key").is_err());
    }

    #[test]
    fn validate_private_key_pem_checks_shape_only() {
        assert!(validate_private_key_pem(TEST_PEM, "lakebase_proxy_tls_pwd").is_ok());
        // Not a PEM at all.
        assert!(validate_private_key_pem("hunter2", "lakebase_proxy_tls_pwd").is_err());
        // Encrypted private keys are rejected: the proxy expects plain PKCS#8.
        assert!(
            validate_private_key_pem(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
                "lakebase_proxy_tls_pwd",
            )
            .is_err()
        );
    }

    /// The cache is per secret name: a cached secret for one name must not be
    /// returned for another.
    #[tokio::test]
    async fn secret_cache_is_keyed_by_secret_name() {
        let cache = secret_cache();
        let mut guard = cache.lock().await;
        guard.insert(
            "lakebase-test-secret-a".to_string(),
            CachedSecret {
                value: "value-a".to_string(),
                fetched_at: Instant::now(),
            },
        );
        guard.insert(
            "lakebase-test-secret-b".to_string(),
            CachedSecret {
                value: "value-b".to_string(),
                fetched_at: Instant::now(),
            },
        );
        drop(guard);

        assert_eq!(
            fetch_secret_value("lakebase-test-secret-a").await.unwrap(),
            "value-a"
        );
        assert_eq!(
            fetch_secret_value("lakebase-test-secret-b").await.unwrap(),
            "value-b"
        );
    }

    /// Seed the in-process cache directly, so tests do not need network access
    /// to Pod Identity / DEW CSMS.
    async fn seed_cached_secret(secret_name: &str, value: &str) {
        secret_cache().lock().await.insert(
            secret_name.to_string(),
            CachedSecret {
                value: value.to_string(),
                fetched_at: Instant::now(),
            },
        );
    }

    /// Unset (or empty) `LAKEBASE_PROXY_TLS_KEY_SECRET_NAME` keeps the legacy
    /// `--tls-key` file path: no CSMS lookup is attempted.
    #[tokio::test]
    async fn resolve_proxy_tls_private_key_returns_none_when_unset() {
        // SAFETY: CI runs lakebase_csms tests with --test-threads=1; no other
        // test reads this env var concurrently.
        unsafe {
            std::env::remove_var(PROXY_TLS_KEY_SECRET_NAME_ENV);
            std::env::remove_var(PROXY_TLS_KEY_SECRET_KEY_ENV);
        }
        assert!(resolve_proxy_tls_private_key().await.unwrap().is_none());

        // SAFETY: as above.
        unsafe { std::env::set_var(PROXY_TLS_KEY_SECRET_NAME_ENV, "   ") };
        assert!(resolve_proxy_tls_private_key().await.unwrap().is_none());
        // SAFETY: as above.
        unsafe { std::env::remove_var(PROXY_TLS_KEY_SECRET_NAME_ENV) };
    }

    /// The DEW generic credential holds a JSON key/value object; the default
    /// entry name is `key` and escapes in the PEM are resolved.
    #[tokio::test]
    async fn resolve_proxy_tls_private_key_extracts_default_key_entry() {
        let secret_name = "lakebase-test-tls-json";
        let json = serde_json::json!({ "key": TEST_PEM }).to_string();
        seed_cached_secret(secret_name, &json).await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(PROXY_TLS_KEY_SECRET_NAME_ENV, secret_name);
            std::env::remove_var(PROXY_TLS_KEY_SECRET_KEY_ENV);
        }
        let pem = resolve_proxy_tls_private_key()
            .await
            .unwrap()
            .expect("a PEM must be resolved");
        assert_eq!(pem, TEST_PEM);
        // SAFETY: as above.
        unsafe { std::env::remove_var(PROXY_TLS_KEY_SECRET_NAME_ENV) };
    }

    /// A secret whose value is a bare PEM (not JSON) is accepted as-is.
    #[tokio::test]
    async fn resolve_proxy_tls_private_key_accepts_bare_pem_value() {
        let secret_name = "lakebase-test-tls-bare";
        seed_cached_secret(secret_name, TEST_PEM).await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(PROXY_TLS_KEY_SECRET_NAME_ENV, secret_name);
            std::env::remove_var(PROXY_TLS_KEY_SECRET_KEY_ENV);
        }
        assert_eq!(
            resolve_proxy_tls_private_key().await.unwrap().as_deref(),
            Some(TEST_PEM)
        );
        // SAFETY: as above.
        unsafe { std::env::remove_var(PROXY_TLS_KEY_SECRET_NAME_ENV) };
    }

    /// `LAKEBASE_PROXY_TLS_KEY_SECRET_KEY` selects another JSON entry name.
    #[tokio::test]
    async fn resolve_proxy_tls_private_key_honours_custom_entry_name() {
        let secret_name = "lakebase-test-tls-custom-key";
        let json = serde_json::json!({ "pem": TEST_PEM }).to_string();
        seed_cached_secret(secret_name, &json).await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(PROXY_TLS_KEY_SECRET_NAME_ENV, secret_name);
            std::env::set_var(PROXY_TLS_KEY_SECRET_KEY_ENV, "pem");
        }
        assert_eq!(
            resolve_proxy_tls_private_key().await.unwrap().as_deref(),
            Some(TEST_PEM)
        );
        // SAFETY: as above.
        unsafe {
            std::env::remove_var(PROXY_TLS_KEY_SECRET_NAME_ENV);
            std::env::remove_var(PROXY_TLS_KEY_SECRET_KEY_ENV);
        }
    }

    /// Missing JSON entry, non-PEM JSON value and non-PEM bare value are all
    /// errors rather than silent fallbacks.
    #[tokio::test]
    async fn resolve_proxy_tls_private_key_rejects_invalid_secret_values() {
        let secret_name = "lakebase-test-tls-missing-entry";
        seed_cached_secret(secret_name, r#"{"other":"x"}"#).await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(PROXY_TLS_KEY_SECRET_NAME_ENV, secret_name);
            std::env::remove_var(PROXY_TLS_KEY_SECRET_KEY_ENV);
        }
        assert!(resolve_proxy_tls_private_key().await.is_err());

        // JSON entry exists but is not a PEM.
        seed_cached_secret(secret_name, r#"{"key":"hunter2"}"#).await;
        assert!(resolve_proxy_tls_private_key().await.is_err());

        // Bare value is not a PEM either.
        let bare = "lakebase-test-tls-not-pem";
        seed_cached_secret(bare, "hunter2").await;
        // SAFETY: as above.
        unsafe { std::env::set_var(PROXY_TLS_KEY_SECRET_NAME_ENV, bare) };
        assert!(resolve_proxy_tls_private_key().await.is_err());

        // SAFETY: as above.
        unsafe { std::env::remove_var(PROXY_TLS_KEY_SECRET_NAME_ENV) };
    }

    /// `invalidate_cache` drops every cached secret so the next fetch goes back
    /// to CSMS (used after a failed connection with a stale password).
    #[tokio::test]
    async fn invalidate_cache_drops_every_cached_secret() {
        seed_cached_secret("lakebase-test-invalidate", "value").await;
        invalidate_cache();
        let cache = secret_cache();
        assert!(!cache.lock().await.contains_key("lakebase-test-invalidate"));
    }

    /// `LAKEBASE_CSMS_SECRET_KEY` picks an entry from a JSON key/value secret.
    #[tokio::test]
    async fn fetch_credentials_cached_reads_keyed_json_secret() {
        let secret_name = "lakebase-test-redis-json";
        seed_cached_secret(secret_name, r#"{"lakebase-redis-pwd":"s3cret-test-value"}"#).await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(CSMS_SECRET_NAME_ENV, secret_name);
            std::env::set_var(CSMS_SECRET_KEY_ENV, "lakebase-redis-pwd");
        }
        let creds = fetch_credentials_cached().await.unwrap();
        assert_eq!(creds.password, "s3cret-test-value");
        assert!(creds.username.is_none());
        // SAFETY: as above.
        unsafe {
            std::env::remove_var(CSMS_SECRET_NAME_ENV);
            std::env::remove_var(CSMS_SECRET_KEY_ENV);
        }
    }

    /// Missing `LAKEBASE_CSMS_SECRET_NAME` is an error naming the env var.
    #[tokio::test]
    async fn fetch_credentials_cached_requires_secret_name_env() {
        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe { std::env::remove_var(CSMS_SECRET_NAME_ENV) };
        let err = fetch_credentials_cached()
            .await
            .err()
            .expect("missing env must fail");
        assert!(format!("{err:#}").contains(CSMS_SECRET_NAME_ENV));
    }

    /// `resolve_url` rejects templates without `__PASSWORD__` and templates
    /// with `__USERNAME__` when the secret carries no username.
    #[tokio::test]
    async fn resolve_url_rejects_bad_templates() {
        let secret_name = "lakebase-test-url-plain";
        seed_cached_secret(secret_name, "s3cret-test-value").await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(CSMS_SECRET_NAME_ENV, secret_name);
            std::env::remove_var(CSMS_SECRET_KEY_ENV);
        }
        let err = resolve_url("redis://host:6379").await.unwrap_err();
        assert!(format!("{err:#}").contains("__PASSWORD__"));

        let err = resolve_url("postgresql://__USERNAME__:__PASSWORD__@db/x")
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("__USERNAME__"));
        // SAFETY: as above.
        unsafe { std::env::remove_var(CSMS_SECRET_NAME_ENV) };
    }

    /// Rotation-style JSON (username + password) substitutes both placeholders.
    #[tokio::test]
    async fn resolve_url_substitutes_username_from_rotation_secret() {
        let secret_name = "lakebase-test-url-rotation";
        seed_cached_secret(
            secret_name,
            r#"{"username":"root","password":"s3cret-test-value"}"#,
        )
        .await;

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(CSMS_SECRET_NAME_ENV, secret_name);
            std::env::remove_var(CSMS_SECRET_KEY_ENV);
        }
        let url = resolve_url("postgresql://__USERNAME__:__PASSWORD__@db/x")
            .await
            .unwrap();
        assert_eq!(url, "postgresql://root:s3cret-test-value@db/x");
        // SAFETY: as above.
        unsafe { std::env::remove_var(CSMS_SECRET_NAME_ENV) };
    }

    /// Malformed JSON and non-string entries are reported as errors.
    #[test]
    fn select_json_key_rejects_malformed_and_non_string_values() {
        assert!(select_json_key("{not json", "key").is_err());
        assert!(select_json_key(r#"{"key":123}"#, "key").is_err());
        assert!(select_json_key("{}", "key").is_err());
        // Leading whitespace is still recognised as a JSON object.
        assert_eq!(
            select_json_key(r#"  {"key":"v"}"#, "key")
                .unwrap()
                .as_deref(),
            Some("v")
        );
    }

    #[test]
    fn validate_private_key_pem_accepts_rsa_and_rejects_certificates() {
        assert!(
            validate_private_key_pem(
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
                "s",
            )
            .is_ok()
        );
        assert!(validate_private_key_pem("", "s").is_err());
        assert!(
            validate_private_key_pem(
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                "s",
            )
            .is_err()
        );
    }

    #[test]
    fn base64_decode_roundtrips_and_rejects_garbage() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(base64_decode("not base64!!").is_err());
    }

    /// Minimal local HTTP server: responds to `responses.len()` requests with
    /// the given bodies (used to exercise the Pod Identity → CSMS flow offline).
    fn spawn_mock_http_server(responses: Vec<String>) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            for body in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("write response");
            }
        });
        (port, handle)
    }

    /// Exercises the whole Pod Identity → CSMS fetch path against a local
    /// mock server (no real DEW / CCE access in unit tests).
    #[tokio::test]
    async fn fetch_secret_value_pod_identity_and_csms_flow() {
        let pod_identity = r#"{"credentials":{"accessKeyId":"lakebase-test-ak","secretAccessKey":"lakebase-test-sk","securityToken":"token","expiration":"2099-01-01T00:00:00Z"}}"#.to_string();
        let csms = r#"{"version":{"secret_string":"s3cret-test-value"}}"#.to_string();
        let (port, handle) = spawn_mock_http_server(vec![pod_identity, csms]);

        let token_file =
            std::env::temp_dir().join(format!("lakebase-test-token-{}", std::process::id()));
        std::fs::write(&token_file, "dummy-token").expect("write token file");

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(
                "HC_CONTAINER_CREDENTIALS_FULL_URI",
                format!("http://127.0.0.1:{port}/pod-identity"),
            );
            std::env::set_var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE", &token_file);
            std::env::set_var(CSMS_ENDPOINT_ENV, format!("http://127.0.0.1:{port}"));
            std::env::set_var(CSMS_PROJECT_ID_ENV, "0123456789abcdef0123456789abcdef");
            std::env::set_var(CSMS_REGION_ENV, "cn-north-7");
            std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
            std::env::set_var("no_proxy", "127.0.0.1,localhost");
        }

        let value = fetch_secret_value("lakebase-test-mock-secret")
            .await
            .unwrap();
        assert_eq!(value, "s3cret-test-value");
        handle.join().expect("mock server thread");

        // SAFETY: as above; clean up test environment.
        unsafe {
            std::env::remove_var("HC_CONTAINER_CREDENTIALS_FULL_URI");
            std::env::remove_var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE");
            std::env::remove_var(CSMS_ENDPOINT_ENV);
            std::env::remove_var(CSMS_PROJECT_ID_ENV);
            std::env::remove_var(CSMS_REGION_ENV);
            std::env::remove_var("NO_PROXY");
            std::env::remove_var("no_proxy");
        }
        let _ = std::fs::remove_file(&token_file);
    }

    /// `secret_binary` (base64) is decoded when `secret_string` is absent.
    #[tokio::test]
    async fn fetch_secret_value_decodes_binary_secret() {
        let pod_identity = r#"{"credentials":{"accessKeyId":"lakebase-test-ak","secretAccessKey":"lakebase-test-sk","securityToken":"token","expiration":"2099-01-01T00:00:00Z"}}"#.to_string();
        // base64("mock-secret") == "bW9jay1zZWNyZXQ="
        let csms = r#"{"version":{"secret_binary":"bW9jay1zZWNyZXQ="}}"#.to_string();
        let (port, handle) = spawn_mock_http_server(vec![pod_identity, csms]);

        let token_file =
            std::env::temp_dir().join(format!("lakebase-test-token-binary-{}", std::process::id()));
        std::fs::write(&token_file, "dummy-token").expect("write token file");

        // SAFETY: CI runs lakebase_csms tests with --test-threads=1.
        unsafe {
            std::env::set_var(
                "HC_CONTAINER_CREDENTIALS_FULL_URI",
                format!("http://127.0.0.1:{port}/pod-identity"),
            );
            std::env::set_var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE", &token_file);
            std::env::set_var(CSMS_ENDPOINT_ENV, format!("http://127.0.0.1:{port}"));
            std::env::set_var(CSMS_PROJECT_ID_ENV, "0123456789abcdef0123456789abcdef");
            std::env::set_var(CSMS_REGION_ENV, "cn-north-7");
            std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
            std::env::set_var("no_proxy", "127.0.0.1,localhost");
        }

        let value = fetch_secret_value("lakebase-test-mock-binary")
            .await
            .unwrap();
        assert_eq!(value, "mock-secret");
        handle.join().expect("mock server thread");

        // SAFETY: as above; clean up test environment.
        unsafe {
            std::env::remove_var("HC_CONTAINER_CREDENTIALS_FULL_URI");
            std::env::remove_var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE");
            std::env::remove_var(CSMS_ENDPOINT_ENV);
            std::env::remove_var(CSMS_PROJECT_ID_ENV);
            std::env::remove_var(CSMS_REGION_ENV);
            std::env::remove_var("NO_PROXY");
            std::env::remove_var("no_proxy");
        }
        let _ = std::fs::remove_file(&token_file);
    }
}
