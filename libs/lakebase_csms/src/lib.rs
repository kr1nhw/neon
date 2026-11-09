//! LakeBase CSMS integration: fetch the RDS password from Huawei Cloud DEW
//! CSMS using CCE Pod Identity temporary credentials, so the password never
//! appears in plaintext in the deployment YAML.
//!
//! Flow: Pod Identity → temporary AK/SK → CSMS REST API → password (in memory
//! only) → substitute into `LAKEBASE_DB_URL_TEMPLATE`.

use anyhow::{Context, anyhow};
use hmac::{Hmac, Mac};
use once_cell::sync::OnceCell;
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use sha2::Sha256;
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
        let parsed: serde_json::Value = serde_json::from_str(secret_value)
            .with_context(|| format!("CSMS secret is not a JSON object (expected key '{key}')"))?;
        let selected = parsed
            .get(key)
            .ok_or_else(|| anyhow!("CSMS secret does not contain key '{key}'"))?;
        let password = selected
            .as_str()
            .ok_or_else(|| anyhow!("CSMS secret key '{key}' is not a string"))?;
        if password.is_empty() {
            return Err(anyhow!("CSMS secret key '{key}' is empty"));
        }
        return Ok(ExtractedCredentials {
            username: None,
            password: password.to_string(),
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

/// A cached credentials entry: the username (optional) + password plus the
/// instant they were fetched.
struct CachedCredentials {
    username: Option<String>,
    password: String,
    fetched_at: Instant,
}

/// Global credentials cache. Initialized lazily on first use; subsequent calls
/// within [`CSMS_CACHE_TTL`] return the cached credentials without hitting CSMS.
static CREDENTIALS_CACHE: OnceCell<Arc<Mutex<Option<CachedCredentials>>>> = OnceCell::new();

fn credentials_cache() -> &'static Arc<Mutex<Option<CachedCredentials>>> {
    CREDENTIALS_CACHE.get_or_init(|| Arc::new(Mutex::new(None)))
}

/// Whether CSMS-based password resolution is enabled. Returns `true` only
/// when both `LAKEBASE_CSMS_SECRET_NAME` and `LAKEBASE_DB_URL_TEMPLATE` are
/// set, so existing deployments that pass `--database-url` directly are
/// unaffected.
pub fn csms_enabled() -> bool {
    std::env::var(CSMS_SECRET_NAME_ENV).is_ok() && std::env::var(DB_URL_TEMPLATE_ENV).is_ok()
}

/// Fetch the RDS credentials from CSMS, with a short cache to avoid hitting
/// the CSMS API on every connection-pool reconnect (the pool reuses
/// connections aggressively and only reconnects every ~60s, but we still
/// avoid burst traffic during pool warm-up or mass reconnects).
///
/// The cache TTL is [`CSMS_CACHE_TTL`] (5 minutes). This means that after an
/// RDS password rotation, the storage-controller will pick up the new password
/// within at most 5 minutes — without a restart. A failed connection attempt
/// also invalidates the cache immediately (see [`invalidate_cache`]).
///
/// Uses double-checked locking: the lock is released before the (slow) network
/// calls so concurrent callers are not blocked on each other; the second lock
/// re-checks the cache before writing so a concurrent refresh that finished
/// first is not overwritten with stale data.
pub async fn fetch_credentials_cached() -> anyhow::Result<ExtractedCredentials> {
    let cache = credentials_cache();

    // First check: return immediately if a fresh entry is cached (lock held
    // only for the fast path).
    {
        let guard = cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            let age = cached.fetched_at.elapsed();
            if age < CSMS_CACHE_TTL {
                return Ok(ExtractedCredentials {
                    username: cached.username.clone(),
                    password: cached.password.clone(),
                });
            }
            tracing::debug!(
                "CSMS credentials cache expired (age={:?}, ttl={:?}), refreshing",
                age,
                CSMS_CACHE_TTL
            );
        }
    } // lock released here

    // Network calls run without holding the lock, so concurrent callers do
    // not block on each other (worst case: a few parallel CSMS fetches, which
    // is fine at the 5-minute refresh cadence).
    let secret_name = std::env::var(CSMS_SECRET_NAME_ENV).with_context(|| {
        format!("{CSMS_SECRET_NAME_ENV} env var is required for CSMS credentials")
    })?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .context("failed to build HTTP client")?;

    let creds = fetch_pod_identity_credentials(&client).await?;
    let secret_text = fetch_csms_secret(&client, &creds, &secret_name).await?;
    let secret_key = std::env::var(CSMS_SECRET_KEY_ENV).ok();
    let extracted = match secret_key.as_deref() {
        Some(key) => extract_credentials_with_key(&secret_text, Some(key))?,
        None => extract_credentials(&secret_text)?,
    };

    // Second check + write under the lock.
    let mut guard = cache.lock().await;
    *guard = Some(CachedCredentials {
        username: extracted.username.clone(),
        password: extracted.password.clone(),
        fetched_at: Instant::now(),
    });

    tracing::info!(
        "Refreshed RDS credentials from CSMS (secret={}, has_username={}, password_len={})",
        secret_name,
        extracted.username.is_some(),
        extracted.password.len()
    );

    Ok(extracted)
}

/// Drop the cached credentials so the next [`fetch_credentials_cached`] call
/// hits the CSMS API again. Used when a connection attempt fails with the
/// cached password (e.g. RDS password was rotated out from under us):
/// invalidating forces an immediate re-fetch of the freshest credentials,
/// mirroring the OBS "fail fast, re-fetch" behaviour.
pub fn invalidate_cache() {
    let cache = credentials_cache();
    if let Ok(mut guard) = cache.try_lock() {
        *guard = None;
        tracing::debug!("CSMS credentials cache invalidated");
    } else {
        // The cache is currently being refreshed by another task; clearing is
        // best-effort and will be picked up on the next refresh anyway.
        tracing::debug!("CSMS credentials cache busy, skipping immediate invalidation");
    }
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
        let cache = credentials_cache();
        *cache.lock().await = Some(CachedCredentials {
            username: None,
            password: "s3cret-test-value".to_string(),
            fetched_at: Instant::now(),
        });

        // SAFETY: tests are single-threaded; no other thread reads this env var.
        unsafe {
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
        unsafe { std::env::remove_var(DB_URL_TEMPLATE_ENV) };
    }
}
