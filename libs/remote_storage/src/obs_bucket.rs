//! Huawei Cloud OBS (Object Storage Service) backend for remote storage.
//!
//! This module implements the [`RemoteStorage`] trait using raw HTTP/reqwest
//! calls to the OBS REST API, following the same pattern as the GCS backend.
//!
//! Authentication uses OBS V2 signature (HMAC-SHA1):
//!   StringToSign = METHOD\n + Content-MD5\n + Content-Type\n + Date\n
//!                  + CanonicalizedOBSHeaders + CanonicalizedResource
//!   Signature = Base64(HMAC-SHA1(SecretKey, StringToSign))
//!   Authorization: AWS {AccessKeyId}:{Signature}
//!
//! Credentials (AK/SK) are obtained through an [`ObsCredentialProvider`]. Two
//! providers are supported, selected automatically based on environment:
//!
//!   * Static env vars (default): reads `OBS_ACCESS_KEY_ID`,
//!     `OBS_SECRET_ACCESS_KEY`, and optional `OBS_SECURITY_TOKEN` once at
//!     construction time.
//!
//!   * CCE Pod Identity: when `HC_CONTAINER_CREDENTIALS_FULL_URI` and
//!     `HC_CONTAINER_AUTHORIZATION_TOKEN_FILE` are set (CCE injects these into
//!     pods with Pod Identity enabled), the provider POSTs the Service Account
//!     token to the credential endpoint, receives temporary IAM credentials
//!     with an `expiration`, caches them, and refreshes before expiry.
//!     See <https://support.huaweicloud.com/usermanual-cce/cce_01_0301.html>.
//!
//! OBS REST API reference:
//!   <https://support.huaweicloud.com/intl/en-us/api-obs/obs_02_0001.html>

use crate::config::ObsConfig;
use crate::error::Cancelled;
pub(super) use crate::metrics::RequestKind;
use crate::metrics::{start_counting_cancelled_wait, start_measuring_requests};
use crate::{
    ConcurrencyLimiter, Download, DownloadError, DownloadOpts, Listing, ListingMode,
    ListingObject, REMOTE_STORAGE_PREFIX_SEPARATOR, RemotePath,
    RemoteStorage, StorageMetadata, TimeTravelError, TimeoutOrCancel,
};

use anyhow::Context;
use async_trait::async_trait;
use azure_core::Etag;
use base64::Engine;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::stream::Stream;
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use http::Method;
use http::StatusCode;
use reqwest::{Client, header};
use scopeguard::ScopeGuard;
use serde::Deserialize;
use sha1::Sha1;
use std::fmt::Debug;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;
use tracing;
use url::Url;

type HmacSha1 = Hmac<Sha1>;

/// Percent-encode set for the `x-obs-copy-source` header value: keep `/` so object
/// key path separators survive, but encode every other non-alphanumeric character
/// (spaces, `&`, `=`, `?`, etc.) as required by the OBS copy-object API.
const OBS_COPY_SOURCE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'/');

/// Convert an RFC 1123 / RFC 2822 timestamp string (as used in OBS responses) to SystemTime.
fn parse_rfc1123_to_system_time(ts: &str) -> Option<SystemTime> {
    DateTime::parse_from_rfc2822(ts).ok().map(|dt| dt.into())
}

// ---------
// Credentials
// ---------

/// OBS credentials (AK/SK + optional security token) used to sign requests.
///
/// Fetched on demand from an [`ObsCredentialProvider`]; for temporary
/// credentials (CCE Pod Identity) the provider is responsible for refreshing
/// them before expiry.
#[derive(Clone)]
struct ObsCredentials {
    access_key_id: String,
    secret_access_key: String,
    security_token: Option<String>,
}

/// Source of OBS credentials.
///
/// Two implementations exist:
///   * [`StaticEnvCredentials`] — reads `OBS_*` env vars once at construction.
///   * [`PodIdentityCredentials`] — fetches temporary IAM credentials from the
///     CCE Pod Identity endpoint, caching them with single-flight refresh.
///
/// Selected automatically in [`OBSBucket::new`] based on which env vars are
/// present.
#[async_trait]
trait ObsCredentialProvider: Send + Sync + 'static {
    async fn get_credentials(&self) -> anyhow::Result<ObsCredentials>;
}

/// Static credentials read from `OBS_*` environment variables at construction
/// time. Suitable for long-lived AK/SK pairs.
struct StaticEnvCredentials {
    credentials: ObsCredentials,
}

impl StaticEnvCredentials {
    fn from_env() -> anyhow::Result<Self> {
        let access_key_id = std::env::var("OBS_ACCESS_KEY_ID")
            .with_context(|| "OBS_ACCESS_KEY_ID env var is required for OBS backend")?;
        let secret_access_key = std::env::var("OBS_SECRET_ACCESS_KEY")
            .with_context(|| "OBS_SECRET_ACCESS_KEY env var is required for OBS backend")?;
        let security_token = std::env::var("OBS_SECURITY_TOKEN").ok();
        Ok(Self {
            credentials: ObsCredentials {
                access_key_id,
                secret_access_key,
                security_token,
            },
        })
    }
}

#[async_trait]
impl ObsCredentialProvider for StaticEnvCredentials {
    async fn get_credentials(&self) -> anyhow::Result<ObsCredentials> {
        Ok(self.credentials.clone())
    }
}

/// Refresh margin: refresh Pod Identity credentials this long before their
/// expiration to avoid signing requests with tokens the server may already
/// consider expired (clock skew, request latency).
const POD_IDENTITY_REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

/// JSON shape of the CCE Pod Identity credential endpoint response.
/// Only the `credentials` field is used; other fields (assumedAgency,
/// podIdentityAssociationId, subject) are ignored.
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
    /// RFC 3339 timestamp, e.g. "2026-08-24T12:32:11.539Z".
    expiration: String,
}

struct CachedCreds {
    creds: ObsCredentials,
    expires_at: SystemTime,
}

/// CCE Pod Identity credentials provider.
///
/// Reads the ServiceAccount token from the file at
/// `HC_CONTAINER_AUTHORIZATION_TOKEN_FILE` (the file is rotated by CCE, so it
/// is re-read on every refresh), POSTs it to
/// `HC_CONTAINER_CREDENTIALS_FULL_URI`, and caches the returned temporary IAM
/// credentials until they are within [`POD_IDENTITY_REFRESH_MARGIN`] of
/// expiry.
///
/// Refresh is single-flight: the cache [`tokio::sync::Mutex`] is held across
/// the HTTP fetch so concurrent callers block on a single request rather than
/// hammering the rate-limited CCE endpoint.
struct PodIdentityCredentials {
    endpoint: String,
    token_file: String,
    client: reqwest::Client,
    cache: tokio::sync::Mutex<Option<CachedCreds>>,
}

impl PodIdentityCredentials {
    fn from_env() -> anyhow::Result<Self> {
        let endpoint = std::env::var("HC_CONTAINER_CREDENTIALS_FULL_URI")
            .with_context(|| "HC_CONTAINER_CREDENTIALS_FULL_URI env var is required for Pod Identity")?;
        let token_file = std::env::var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE")
            .with_context(|| "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE env var is required for Pod Identity")?;
        Ok(Self {
            endpoint,
            token_file,
            client: reqwest::Client::new(),
            cache: tokio::sync::Mutex::new(None),
        })
    }
}

/// Decide whether cached credentials are still fresh enough to use, or whether
/// a refresh is needed. Extracted from [`PodIdentityCredentials`] so it can be
/// unit-tested without going through the HTTP path.
fn should_refresh(now: SystemTime, expires_at: SystemTime, margin: Duration) -> bool {
    match expires_at.checked_sub(margin) {
        Some(threshold) => now >= threshold,
        // expires_at is earlier than margin (e.g. very short-lived token): always refresh.
        None => true,
    }
}

#[async_trait]
impl ObsCredentialProvider for PodIdentityCredentials {
    async fn get_credentials(&self) -> anyhow::Result<ObsCredentials> {
        let mut guard = self.cache.lock().await;

        if let Some(cached) = guard.as_ref() {
            if !should_refresh(SystemTime::now(), cached.expires_at, POD_IDENTITY_REFRESH_MARGIN) {
                return Ok(cached.creds.clone());
            }
        }

        // Re-read the token file on every refresh: CCE rotates the projected
        // ServiceAccount token, and using a stale token would fail auth.
        let token = tokio::fs::read_to_string(&self.token_file)
            .await
            .with_context(|| {
                format!("failed to read Pod Identity token file at {}", self.token_file)
            })?;

        let resp = self
            .client
            .post(&self.endpoint)
            .header(reqwest::header::AUTHORIZATION, token.trim())
            .send()
            .await
            .with_context(|| {
                format!("failed to POST to Pod Identity endpoint {}", self.endpoint)
            })?
            .json::<PodIdentityResponse>()
            .await
            .with_context(|| "failed to parse Pod Identity credentials response")?;

        let expires_at = DateTime::parse_from_rfc3339(&resp.credentials.expiration)
            .with_context(|| {
                format!(
                    "failed to parse Pod Identity expiration {:?} as RFC 3339",
                    resp.credentials.expiration
                )
            })?
            .into();

        let creds = ObsCredentials {
            access_key_id: resp.credentials.access_key_id,
            secret_access_key: resp.credentials.secret_access_key,
            security_token: Some(resp.credentials.security_token),
        };

        tracing::debug!(
            "Pod Identity credentials refreshed (access_key_id_len={}, expires_at={:?})",
            creds.access_key_id.len(),
            expires_at
        );

        *guard = Some(CachedCreds {
            creds: creds.clone(),
            expires_at,
        });

        Ok(creds)
    }
}

/// Pick the credential provider based on which environment variables are set.
///
/// If `HC_CONTAINER_CREDENTIALS_FULL_URI` is present (CCE Pod Identity is
/// enabled), use [`PodIdentityCredentials`]; otherwise fall back to static
/// `OBS_*` env vars via [`StaticEnvCredentials`].
///
/// Exposed as a free function so provider selection can be unit-tested without
/// constructing a full `OBSBucket`.
fn pick_credential_provider() -> anyhow::Result<Arc<dyn ObsCredentialProvider>> {
    if std::env::var("HC_CONTAINER_CREDENTIALS_FULL_URI").is_ok() {
        Ok(Arc::new(PodIdentityCredentials::from_env()?))
    } else {
        Ok(Arc::new(StaticEnvCredentials::from_env()?))
    }
}

/// The OBS backend struct.
pub struct OBSBucket {
    credentials: Arc<dyn ObsCredentialProvider>,
    bucket_name: String,
    endpoint: String,
    #[allow(dead_code)]
    bucket_region: String,
    prefix_in_bucket: Option<String>,
    max_keys_per_list: i32,
    max_keys_per_list_response: Option<i32>,
    max_keys_per_delete: usize,
    concurrency_limiter: ConcurrencyLimiter,
    pub timeout: Duration,
    /// Test-only base URL used by the unit tests to drive the real transfer
    /// methods against a loopback HTTP server. The field is compiled out of
    /// non-test builds, so production URL construction cannot see it.
    #[cfg(test)]
    base_url_override: Option<String>,
}

impl OBSBucket {
    pub async fn new(remote_storage_config: &ObsConfig, timeout: Duration) -> anyhow::Result<Self> {
        tracing::debug!(
            "creating remote storage for OBS bucket {} at endpoint {}",
            remote_storage_config.bucket_name,
            remote_storage_config.endpoint,
        );

        // Clean up 'prefix_in_bucket': strip leading/trailing '/' (mirrors gcs_bucket.rs:73-89)
        let prefix_in_bucket = remote_storage_config
            .prefix_in_bucket
            .as_deref()
            .map(|prefix| {
                let mut prefix = prefix;
                while prefix.starts_with(REMOTE_STORAGE_PREFIX_SEPARATOR) {
                    prefix = &prefix[1..];
                }
                let mut prefix = prefix.to_string();
                if prefix.ends_with(REMOTE_STORAGE_PREFIX_SEPARATOR) {
                    prefix.pop();
                }
                prefix
            });

        // Select credential provider by env var detection. The neon convention
        // keeps credentials out of `ObsConfig` (see config.rs docs): Pod Identity
        // is a runtime-environment property, exactly like AWS_PROFILE / HOME.
        let credentials = pick_credential_provider()?;

        // Eagerly warm the cache: surface missing env vars, an unreachable
        // Pod Identity endpoint, or a malformed token file at startup rather
        // than on the first OBS request. For the static provider this is a
        // cheap clone; for Pod Identity it issues one HTTP POST.
        let warm = credentials
            .get_credentials()
            .await
            .context("warming OBS credentials")?;
        tracing::info!(
            "OBS credentials ready (access_key_id_len={})",
            warm.access_key_id.len()
        );

        Ok(OBSBucket {
            credentials,
            bucket_name: remote_storage_config.bucket_name.clone(),
            endpoint: remote_storage_config.endpoint.clone(),
            bucket_region: remote_storage_config.bucket_region.clone(),
            prefix_in_bucket,
            max_keys_per_list: remote_storage_config.max_keys_per_list,
            max_keys_per_list_response: remote_storage_config.max_keys_per_list_response,
            max_keys_per_delete: remote_storage_config.max_keys_per_delete,
            timeout,
            concurrency_limiter: ConcurrencyLimiter::new(
                remote_storage_config.concurrency_limit.get(),
            ),
            #[cfg(test)]
            base_url_override: None,
        })
    }

    /// Convert `RemotePath` -> OBS object key (with prefix prepended).
    pub fn relative_path_to_obs_object(&self, path: &RemotePath) -> String {
        let path_string = path.get_path().as_str();
        match &self.prefix_in_bucket {
            Some(prefix) => format!("{prefix}/{path_string}"),
            None => path_string.to_string(),
        }
    }

    /// Convert an OBS object key back to `RemotePath` (stripping prefix).
    pub fn obs_object_to_relative_path(&self, key: &str) -> RemotePath {
        let relative_path =
            match key.strip_prefix(self.prefix_in_bucket.as_deref().unwrap_or_default()) {
                Some(stripped) => stripped,
                None => panic!(
                    "Key {} does not start with bucket prefix {:?}",
                    key, self.prefix_in_bucket
                ),
            };
        RemotePath(
            relative_path
                .split(REMOTE_STORAGE_PREFIX_SEPARATOR)
                .collect(),
        )
    }

    pub fn bucket_name(&self) -> &str {
        &self.bucket_name
    }

    /// Redirect every request to `base` instead of the configured OBS endpoint.
    ///
    /// Test-only seam: the unit tests use it to run the real transfer methods
    /// against a loopback HTTP server. It is compiled out of non-test builds.
    #[cfg(test)]
    pub(super) fn set_base_url_override(&mut self, base: String) {
        self.base_url_override = Some(base);
    }

    /// Test-only variant of [`Self::base_url`]: honour `base_url_override` when
    /// it is set, so the transfer methods can be driven against a loopback HTTP
    /// server. This function (and the field it reads) does not exist outside of
    /// test builds.
    #[cfg(test)]
    fn base_url(&self) -> anyhow::Result<Url> {
        if let Some(base) = &self.base_url_override {
            return Ok(Url::parse(base)?);
        }
        self.production_base_url()
    }

    /// Non-test variant of [`Self::base_url`]: there is no override to consult,
    /// so every build configuration ends up at the same production URL code.
    #[cfg(not(test))]
    fn base_url(&self) -> anyhow::Result<Url> {
        self.production_base_url()
    }

    /// The virtual-hosted-style base `https://{bucket}.{endpoint}`.
    fn production_base_url(&self) -> anyhow::Result<Url> {
        let base = format!("https://{}.{}", self.bucket_name, self.endpoint);
        let url = Url::parse(&base)?;
        Ok(url)
    }

    /// Build the virtual-hosted-style URL: `https://{bucket}.{endpoint}/{key}`
    fn object_url(&self, key: &str) -> anyhow::Result<Url> {
        let mut url = self.base_url()?;
        // Keep whatever path the base carries (the test override appends
        // `/{bucket}/`), then use set_path so reqwest/url percent-encodes
        // unsafe characters in the path, while keeping '/' as a path separator.
        // In production the base path is just "/", so this yields the same URL
        // as `set_path(key)`.
        let base_path = url.path().trim_end_matches('/').to_string();
        url.set_path(&format!("{base_path}/{key}"));
        Ok(url)
    }

    /// Build the URL for a bucket-level operation (list, batch delete): `https://{bucket}.{endpoint}/`
    fn bucket_url(&self) -> anyhow::Result<Url> {
        self.base_url()
    }

    /// OBS V2 signature.
    ///
    /// `obs_headers`: canonicalized OBS headers, sorted alphabetically by header name,
    /// each line terminated by '\n'. Example: `"x-obs-security-token:foo\n"`.
    /// Empty string if no OBS headers.
    ///
    /// `canonicalized_resource`: `/{bucket}/{key}` optionally followed by sub-resource
    /// query string (without leading '?'). Example: `"/mybucket/mykey"` or
    /// `"/mybucket?delete"`.
    ///
    /// Note: only OBS sub-resources (e.g. `delete`, `acl`, `location`) are included
    /// in the canonicalized resource. Regular query parameters like `prefix`,
    /// `max-keys`, `delimiter`, `marker` are NOT sub-resources and must NOT be
    /// included in the signature.
    fn sign_v2(
        &self,
        creds: &ObsCredentials,
        method: &Method,
        content_md5: &str,
        content_type: &str,
        date: &str,
        obs_headers: &str,
        canonicalized_resource: &str,
    ) -> anyhow::Result<String> {
        let string_to_sign = format!(
            "{}\n{}\n{}\n{}\n{}{}",
            method, content_md5, content_type, date, obs_headers, canonicalized_resource
        );

        // Only log non-sensitive metadata. The full string_to_sign and obs_headers
        // may contain credentials (e.g. x-obs-security-token) and must not be logged.
        tracing::debug!(
            "OBS sign_v2: method={}, content_md5_len={}, content_type_len={}, date_len={}, obs_headers_len={}, canonicalized_resource={:?}, string_to_sign_len={}",
            method,
            content_md5.len(),
            content_type.len(),
            date.len(),
            obs_headers.len(),
            canonicalized_resource,
            string_to_sign.len()
        );

        let mut mac = HmacSha1::new_from_slice(creds.secret_access_key.as_bytes())
            .context("HMAC key error")?;
        mac.update(string_to_sign.as_bytes());
        let signature = mac.finalize().into_bytes();
        let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);

        // The Authorization header carries the signature derived from the secret
        // key; treat it as sensitive and keep it at DEBUG level only.
        //
        // Prefix selection (Huawei Cloud OBS specific):
        //   * `AWS` — long-lived AK/SK credentials (no security token).
        //   * `OBS` — temporary credentials (security token present, e.g. CCE
        //     Pod Identity or STS). The OBS server returns 403
        //     InvalidAccessKeyId when a temporary AK is sent with the `AWS`
        //     prefix instead of `OBS`.
        let prefix = if creds.security_token.is_some() {
            "OBS"
        } else {
            "AWS"
        };
        tracing::debug!("OBS authorization header constructed (prefix={})", prefix);
        Ok(format!("{} {}:{}", prefix, creds.access_key_id, signature_b64))
    }

    /// Build the canonicalized OBS headers string from optional security token and
    /// custom metadata headers. Returns empty string if none.
    ///
    /// Headers must be lowercase, sorted alphabetically, each formatted as
    /// `header:value\n` with no spaces around the colon.
    fn canonical_obs_headers(
        &self,
        creds: &ObsCredentials,
        extra: &[(&str, &str)],
    ) -> String {
        let mut headers: Vec<(String, String)> = Vec::new();

        if let Some(token) = &creds.security_token {
            headers.push(("x-obs-security-token".to_string(), token.clone()));
        }
        for (k, v) in extra {
            headers.push((k.to_lowercase(), v.to_string()));
        }

        headers.sort_by(|a, b| a.0.cmp(&b.0));
        let mut result = String::new();
        for (k, v) in &headers {
            result.push_str(k);
            result.push(':');
            result.push_str(v);
            result.push('\n');
        }
        result
    }

    /// Build a `reqwest::Client` with the Authorization header set for the given request.
    /// Returns the request builder ready to be sent.
    ///
    /// Async because credential refresh (CCE Pod Identity) may issue an HTTP
    /// POST to fetch fresh temporary credentials before signing.
    async fn build_request(
        &self,
        method: Method,
        url: &Url,
        key_or_resource: &str,
        content_type: &str,
        content_md5: &str,
        extra_obs_headers: &[(&str, &str)],
    ) -> anyhow::Result<reqwest::RequestBuilder> {
        let creds = self.credentials.get_credentials().await?;
        let date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let obs_headers = self.canonical_obs_headers(&creds, extra_obs_headers);

        // Canonicalized resource: /{bucket}/{key} for object ops, /{bucket}/?{subresource} for bucket ops
        let canonicalized_resource = if key_or_resource.starts_with('?') {
            // Bucket-level operation with sub-resource (e.g., ?delete)
            // URL path is "/", so OBS server computes canonicalized_resource as "/{bucket}/?{subresource}"
            format!("/{}/{}", self.bucket_name, key_or_resource)
        } else if key_or_resource.is_empty() {
            // List operation: URL path is "/" (reqwest auto-adds it when set_query is used),
            // so OBS server computes canonicalized_resource as "/{bucket}/". Match that.
            format!("/{}/", self.bucket_name)
        } else {
            format!("/{}/{}", self.bucket_name, key_or_resource)
        };

        tracing::info!(
            "OBS build_request: method={}, url={}, key_or_resource={:?}, canonicalized_resource={:?}",
            method, url, key_or_resource, canonicalized_resource
        );

        let authorization = self.sign_v2(
            &creds,
            &method,
            content_md5,
            content_type,
            &date,
            &obs_headers,
            &canonicalized_resource,
        )?;

        let mut req = Client::new()
            .request(method, url.as_str())
            .header("Date", &date)
            .header("Authorization", authorization);

        // Add the actual OBS headers to the request (not just the signature)
        if let Some(token) = &creds.security_token {
            req = req.header("x-obs-security-token", token);
        }
        for (k, v) in extra_obs_headers {
            req = req.header(*k, *v);
        }

        Ok(req)
    }

    /// Map an OBS error HTTP response to a `DownloadError`.
    async fn map_obs_error_response(
        status: StatusCode,
        body: String,
    ) -> DownloadError {
        if status == StatusCode::NOT_FOUND {
            return DownloadError::NotFound;
        }
        // Try to parse OBS XML error response: <Error><Code>..</Code><Message>..</Message></Error>
        let detail = match quick_xml::de::from_str::<ObsErrorResponse>(&body) {
            Ok(e) => {
                if let Some(sts) = &e.string_to_sign {
                    tracing::error!("OBS server StringToSign:\n{}", sts);
                }
                format!("{}: {}", e.code, e.message)
            }
            Err(_) => body,
        };
        DownloadError::Other(anyhow::anyhow!("OBS error {}: {}", status, detail))
    }

    async fn permit(
        &self,
        kind: RequestKind,
        cancel: &CancellationToken,
    ) -> Result<tokio::sync::SemaphorePermit<'_>, Cancelled> {
        let started_at = start_counting_cancelled_wait(kind);
        let acquire = self.concurrency_limiter.acquire(kind);

        let permit = tokio::select! {
            permit = acquire => permit.expect("semaphore is never closed"),
            _ = cancel.cancelled() => return Err(Cancelled),
        };

        let started_at = ScopeGuard::into_inner(started_at);
        crate::metrics::BUCKET_METRICS
            .wait_seconds
            .observe_elapsed(kind, started_at);

        Ok(permit)
    }

    async fn owned_permit(
        &self,
        kind: RequestKind,
        cancel: &CancellationToken,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, Cancelled> {
        let started_at = start_counting_cancelled_wait(kind);
        let acquire = self.concurrency_limiter.acquire_owned(kind);

        let permit = tokio::select! {
            permit = acquire => permit.expect("semaphore is never closed"),
            _ = cancel.cancelled() => return Err(Cancelled),
        };

        let started_at = ScopeGuard::into_inner(started_at);
        crate::metrics::BUCKET_METRICS
            .wait_seconds
            .observe_elapsed(kind, started_at);
        Ok(permit)
    }

    /// Build the query string for a list objects request (without leading '?').
    fn build_list_query(
        &self,
        prefix: &str,
        mode: ListingMode,
        max_keys: i32,
        marker: &Option<String>,
    ) -> String {
        let mut params: Vec<(String, String)> = Vec::new();
        params.push(("prefix".to_string(), prefix.to_string()));
        params.push(("max-keys".to_string(), max_keys.to_string()));
        if let ListingMode::WithDelimiter = mode {
            params.push(("delimiter".to_string(), REMOTE_STORAGE_PREFIX_SEPARATOR.to_string()));
        }
        if let Some(m) = marker {
            params.push(("marker".to_string(), m.clone()));
        }
        // Encode and join
        params
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encoding::utf8_percent_encode(k, percent_encoding::NON_ALPHANUMERIC),
                    percent_encoding::utf8_percent_encode(v, percent_encoding::NON_ALPHANUMERIC),
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    }
}

impl RemoteStorage for OBSBucket {
    fn list_streaming(
        &self,
        prefix: Option<&RemotePath>,
        mode: ListingMode,
        max_keys: Option<NonZeroU32>,
        cancel: &CancellationToken,
    ) -> impl Stream<Item = Result<Listing, DownloadError>> + Send {
        let kind = RequestKind::List;

        let mut max_keys_i32 = max_keys.map(|mk| mk.get() as i32);

        let list_prefix = prefix
            .map(|p| self.relative_path_to_obs_object(p))
            .or_else(|| {
                self.prefix_in_bucket.clone().map(|mut s| {
                    s.push(REMOTE_STORAGE_PREFIX_SEPARATOR);
                    s
                })
            })
            .unwrap_or_default();

        let request_max_keys = self
            .max_keys_per_list_response
            .into_iter()
            .chain(max_keys_i32.into_iter())
            .min()
            .unwrap_or(self.max_keys_per_list);

        let self_clone_prefix = list_prefix.clone();

        async_stream::stream! {
            // Guard against an externally controlled max_keys value of 0: in
            // release builds the debug_assert below would be stripped, so
            // surface this as an explicit error before entering the list loop.
            if max_keys_i32 == Some(0) {
                yield Err(DownloadError::Other(anyhow::anyhow!(
                    "OBS list: max_keys must be greater than 0, got 0"
                )));
                return;
            }

            let mut marker: Option<String> = None;

            'outer: loop {
                let started_at = start_measuring_requests(kind);

                let query = self.build_list_query(&self_clone_prefix, mode, request_max_keys, &marker);
                // list operation has no sub-resources; canonicalized_resource is just "/{bucket}".
                // Query params (prefix, max-keys, delimiter, marker) go in the URL but NOT in the signature.
                let resource = "";
                let mut url = self.bucket_url().map_err(DownloadError::Other)?;
                url.set_query(Some(&query));

                let req = self
                    .build_request(Method::GET, &url, resource, "", "", &[])
                    .await
                    .map_err(DownloadError::Other)?;

                let send_future = req.send();

                let response = tokio::select! {
                    res = send_future => Ok(res),
                    _ = tokio::time::sleep(self.timeout) => Err(DownloadError::Timeout),
                    _ = cancel.cancelled() => Err(DownloadError::Cancelled),
                };

                let response = response.and_then(|r| r.map_err(|e| DownloadError::Other(e.into())));

                let started_at = ScopeGuard::into_inner(started_at);
                crate::metrics::BUCKET_METRICS
                    .req_seconds
                    .observe_elapsed(kind, &response, started_at);

                let response = match response {
                    Ok(response) => response,
                    Err(e) => {
                        yield Err(e);
                        continue 'outer;
                    }
                };

                let status = response.status();
                if !status.is_success() {
                    let body = response.text().await.unwrap_or_default();
                    yield Err(Self::map_obs_error_response(status, body).await);
                    // For non-permanent errors, the stream can be retried.
                    continue 'outer;
                }

                let body = response
                    .text()
                    .await
                    .map_err(|e: reqwest::Error| DownloadError::Other(e.into()))?;

                let resp: ObsListBucketResult = quick_xml::de::from_str(&body)
                    .map_err(|e| DownloadError::Other(e.into()))?;

                tracing::debug!(
                    "OBS list: {} prefixes, {} keys, is_truncated={}",
                    resp.common_prefixes.len(),
                    resp.contents.len(),
                    resp.is_truncated
                );

                let mut result = Listing::default();

                for obj in resp.contents.iter() {
                    let last_modified = parse_rfc1123_to_system_time(&obj.last_modified)
                        .unwrap_or(SystemTime::now());
                    let size = obj.size.max(0) as u64;
                    let key = self.obs_object_to_relative_path(&obj.key);

                    result.keys.push(ListingObject {
                        key,
                        last_modified,
                        size,
                    });

                    if let Some(mut mk) = max_keys_i32 {
                        // Invariant: guarded by the check before entering the loop,
                        // and only decremented while strictly positive, so mk can
                        // never go below 0 here.
                        debug_assert!(mk > 0);
                        mk -= 1;
                        if mk == 0 {
                            tracing::debug!("reached limit set by max_keys");
                            yield Ok(result);
                            break 'outer;
                        }
                        max_keys_i32 = Some(mk);
                    }
                }

                result.prefixes.extend(resp.common_prefixes.iter().filter_map(|p| {
                    Some(self.obs_object_to_relative_path(
                        p.prefix.trim_end_matches(REMOTE_STORAGE_PREFIX_SEPARATOR),
                    ))
                }));

                yield Ok(result);

                if resp.is_truncated {
                    marker = resp.next_marker.or_else(|| {
                        // If NextMarker is not returned, use the last key as marker
                        resp.contents.last().map(|c| c.key.clone())
                    });
                } else {
                    break;
                }
            }
        }
    }

    async fn list_versions(
        &self,
        _prefix: Option<&RemotePath>,
        _mode: ListingMode,
        _max_keys: Option<NonZeroU32>,
        _cancel: &CancellationToken,
    ) -> Result<crate::VersionListing, DownloadError> {
        // OBS versioning is not implemented yet, mirroring LocalFs behavior.
        unimplemented!()
    }

    async fn head_object(
        &self,
        key: &RemotePath,
        cancel: &CancellationToken,
    ) -> Result<ListingObject, DownloadError> {
        let kind = RequestKind::Head;
        let _permit = self.permit(kind, cancel).await?;

        let obs_key = self.relative_path_to_obs_object(key);
        let url = self.object_url(&obs_key).map_err(DownloadError::Other)?;

        let started_at = start_measuring_requests(kind);

        let req = self
            .build_request(Method::HEAD, &url, &obs_key, "", "", &[])
            .await
            .map_err(DownloadError::Other)?;

        let head_future = req.send();

        let res = tokio::select! {
            res = head_future => res,
            _ = tokio::time::sleep(self.timeout) => return Err(DownloadError::Timeout),
            _ = cancel.cancelled() => return Err(DownloadError::Cancelled),
        };

        let started_at = ScopeGuard::into_inner(started_at);
        crate::metrics::BUCKET_METRICS
            .req_seconds
            .observe_elapsed(kind, &res, started_at);

        let resp = res.map_err(|e| DownloadError::Other(e.into()))?;

        let status = resp.status();
        if !status.is_success() {
            if status == StatusCode::NOT_FOUND {
                return Err(DownloadError::NotFound);
            }
            return Err(DownloadError::Other(anyhow::anyhow!(
                "OBS HEAD error: {}",
                status
            )));
        }

        // Read Content-Length and Last-Modified from headers
        let size = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                DownloadError::Other(anyhow::anyhow!("Missing Content-Length header in OBS HEAD response"))
            })?;

        let last_modified = resp
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_rfc1123_to_system_time(s))
            .unwrap_or(SystemTime::now());

        Ok(ListingObject {
            key: self.obs_object_to_relative_path(&obs_key),
            last_modified,
            size,
        })
    }

    async fn upload(
        &self,
        from: impl Stream<Item = std::io::Result<Bytes>> + Send + Sync + 'static,
        data_size_bytes: usize,
        to: &RemotePath,
        metadata: Option<StorageMetadata>,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        let kind = RequestKind::Put;
        let _permit = self.permit(kind, cancel).await?;

        let started_at = start_measuring_requests(kind);

        let obs_key = self.relative_path_to_obs_object(to);
        let url = self.object_url(&obs_key)?;

        // Build extra OBS headers for custom metadata (x-obs-meta-{key})
        let metadata_headers: Vec<(String, String)> = metadata
            .as_ref()
            .map(|m| {
                m.0.iter()
                    .map(|(k, v)| (format!("x-obs-meta-{}", k), v.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let metadata_headers_refs: Vec<(&str, &str)> = metadata_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let content_type = "application/octet-stream";

        let req = self
            .build_request(
                Method::PUT,
                &url,
                &obs_key,
                content_type,
                "",
                &metadata_headers_refs,
            )
            .await?;

        let body = reqwest::Body::wrap_stream(from);
        let req = req
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, data_size_bytes.to_string())
            .body(body);

        let upload_future = req.send();

        let res = tokio::select! {
            res = upload_future => res,
            _ = tokio::time::sleep(self.timeout) => return Err(TimeoutOrCancel::Timeout.into()),
            _ = cancel.cancelled() => return Err(TimeoutOrCancel::Cancel.into()),
        };

        let started_at = ScopeGuard::into_inner(started_at);
        crate::metrics::BUCKET_METRICS
            .req_seconds
            .observe_elapsed(kind, &res, started_at);

        let resp = res?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!("OBS PUT error {}: {}", status, body));
        }

        Ok(())
    }

    async fn download(
        &self,
        from: &RemotePath,
        opts: &DownloadOpts,
        cancel: &CancellationToken,
    ) -> Result<Download, DownloadError> {
        let kind = RequestKind::Get;
        let _permit = self.owned_permit(kind, cancel).await?;

        let started_at = start_measuring_requests(kind);

        let obs_key = self.relative_path_to_obs_object(from);
        let url = self.object_url(&obs_key).map_err(DownloadError::Other)?;

        let req = self
            .build_request(Method::GET, &url, &obs_key, "", "", &[])
            .await
            .map_err(DownloadError::Other)?;

        // Add Range header if specified
        let mut req = req;
        if let Some(range) = opts.byte_range_header() {
            req = req.header(header::RANGE, range);
        }

        // Add If-None-Match for etag-based conditional download
        if let Some(etag) = &opts.etag {
            req = req.header(header::IF_NONE_MATCH, etag.as_ref());
        }

        let get_future = req.send();

        let res = tokio::select! {
            res = get_future => res,
            _ = tokio::time::sleep(self.timeout) => return Err(DownloadError::Timeout),
            _ = cancel.cancelled() => return Err(DownloadError::Cancelled),
        };

        let started_at = ScopeGuard::into_inner(started_at);
        crate::metrics::BUCKET_METRICS
            .req_seconds
            .observe_elapsed(kind, &res, started_at);

        let resp = res.map_err(|e| DownloadError::Other(e.into()))?;

        let status = resp.status();
        if status == StatusCode::NOT_MODIFIED {
            return Err(DownloadError::Unmodified);
        }
        if status == StatusCode::NOT_FOUND {
            return Err(DownloadError::NotFound);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Self::map_obs_error_response(status, body).await);
        }

        // Extract metadata from response headers
        let etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| Etag::from(s.to_string()))
            .unwrap_or_else(|| Etag::from(String::new()));

        let last_modified = resp
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_rfc1123_to_system_time(s))
            .unwrap_or(SystemTime::now());

        // Stream the response body
        let download_stream = Box::pin(resp.bytes_stream().map(|item| {
            item.map_err(|e: reqwest::Error| {
                std::io::Error::new(std::io::ErrorKind::Other, e)
            })
        }));

        Ok(Download {
            download_stream,
            etag,
            last_modified,
            metadata: None,
        })
    }

    async fn delete_objects(
        &self,
        paths: &[RemotePath],
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        let kind = RequestKind::Delete;
        let _permit = self.permit(kind, cancel).await?;

        let keys: Vec<String> = paths
            .iter()
            .map(|p| self.relative_path_to_obs_object(p))
            .collect();

        for chunk in keys.chunks(self.max_keys_per_delete.max(1)) {
            let started_at = start_measuring_requests(kind);

            // Build the XML request body for batch delete
            // <Delete><Quiet>true</Quiet><Object><Key>k1</Key></Object>...</Delete>
            let body = {
                let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Delete><Quiet>true</Quiet>");
                for k in chunk {
                    s.push_str(&format!("<Object><Key>{}</Key></Object>", xml_escape(k)));
                }
                s.push_str("</Delete>");
                s
            };

            let mut url = self.bucket_url()?;
            url.set_query(Some("delete"));
            // The sub-resource for batch delete is "?delete"
            let resource = "?delete";

            let content_type = "application/xml";

            // Calculate MD5 of the request body (required by OBS for batch delete)
            let md5_digest = md5::compute(body.as_bytes());
            let content_md5 = base64::engine::general_purpose::STANDARD.encode(md5_digest.0);

            let req = self
                .build_request(Method::POST, &url, resource, content_type, &content_md5, &[])
                .await?;
            let req = req
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_LENGTH, body.as_bytes().len().to_string())
                .header("Content-MD5", &content_md5)
                .body(body);

            let delete_future = req.send();

            let res = tokio::select! {
                res = delete_future => res,
                _ = tokio::time::sleep(self.timeout) => return Err(TimeoutOrCancel::Timeout.into()),
                _ = cancel.cancelled() => return Err(TimeoutOrCancel::Cancel.into()),
            };

            let started_at = ScopeGuard::into_inner(started_at);
            crate::metrics::BUCKET_METRICS
                .req_seconds
                .observe_elapsed(kind, &res, started_at);

            let resp = res?;
            let status = resp.status();
            let body = resp.text().await?;

            if !status.is_success() {
                return Err(anyhow::anyhow!("OBS batch delete error {}: {}", status, body));
            }

            // Parse DeleteResult XML to check for per-object errors
            let result: ObsDeleteResult = quick_xml::de::from_str(&body)
                .map_err(|e| anyhow::anyhow!("Failed to parse OBS DeleteResult: {}", e))?;

            if !result.errors.is_empty() {
                let errors: Vec<String> = result
                    .errors
                    .iter()
                    .map(|e| format!("{}: {}", e.key, e.message))
                    .collect();
                return Err(anyhow::anyhow!(
                    "OBS batch delete had {} errors: {}",
                    result.errors.len(),
                    errors.join("; ")
                ));
            }

            crate::metrics::BUCKET_METRICS
                .deleted_objects_total
                .inc_by(chunk.len() as u64);
        }

        Ok(())
    }

    fn max_keys_per_delete(&self) -> usize {
        self.max_keys_per_delete.max(1)
    }

    async fn delete(&self, path: &RemotePath, cancel: &CancellationToken) -> anyhow::Result<()> {
        let paths = std::array::from_ref(path);
        self.delete_objects(paths, cancel).await
    }

    async fn copy(
        &self,
        from: &RemotePath,
        to: &RemotePath,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        let kind = RequestKind::Copy;
        let _permit = self.permit(kind, cancel).await?;

        let started_at = start_measuring_requests(kind);

        let from_key = self.relative_path_to_obs_object(from);
        let to_key = self.relative_path_to_obs_object(to);
        let url = self.object_url(&to_key)?;

        // OBS copy: PUT /{to_key} with x-obs-copy-source header. The source key
        // must be percent-encoded per the OBS API spec; keep '/' as a path
        // separator so multi-segment keys survive intact.
        let encoded_from_key =
            percent_encoding::utf8_percent_encode(&from_key, OBS_COPY_SOURCE_ENCODE_SET);
        let copy_source = format!("/{}/{}", self.bucket_name, encoded_from_key);

        let extra_headers = vec![("x-obs-copy-source", copy_source.as_str())];

        let req = self
            .build_request(Method::PUT, &url, &to_key, "", "", &extra_headers)
            .await?;
        let req = req
            .header("x-obs-copy-source", &copy_source)
            .header(header::CONTENT_LENGTH, "0");

        let copy_future = req.send();

        let res = tokio::select! {
            res = copy_future => res,
            _ = tokio::time::sleep(self.timeout) => return Err(TimeoutOrCancel::Timeout.into()),
            _ = cancel.cancelled() => return Err(TimeoutOrCancel::Cancel.into()),
        };

        let started_at = ScopeGuard::into_inner(started_at);
        crate::metrics::BUCKET_METRICS
            .req_seconds
            .observe_elapsed(kind, &res, started_at);

        let resp = res?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!("OBS copy error {}: {}", status, body));
        }

        Ok(())
    }

    async fn time_travel_recover(
        &self,
        _prefix: Option<&RemotePath>,
        _timestamp: SystemTime,
        _done_if_after: SystemTime,
        _cancel: &CancellationToken,
        _complexity_limit: Option<NonZeroU32>,
    ) -> Result<(), TimeTravelError> {
        // OBS time travel recovery is not implemented yet, mirroring LocalFs behavior.
        Err(TimeTravelError::Unimplemented)
    }
}

// ---------
// XML types for OBS responses (parsed via quick-xml + serde)
// ---------

/// OBS ListBucketResult XML response.
/// <https://support.huaweicloud.com/intl/en-us/api-obs/obs_02_0003.html>
#[derive(Deserialize, Debug)]
struct ObsListBucketResult {
    #[serde(rename = "Name", default)]
    #[allow(dead_code)]
    name: String,
    #[serde(rename = "Prefix", default)]
    #[allow(dead_code)]
    prefix: String,
    #[serde(rename = "Delimiter", default)]
    #[allow(dead_code)]
    delimiter: Option<String>,
    #[serde(rename = "Marker", default)]
    #[allow(dead_code)]
    marker: Option<String>,
    #[serde(rename = "NextMarker", default)]
    next_marker: Option<String>,
    #[serde(rename = "MaxKeys", default)]
    #[allow(dead_code)]
    max_keys: i32,
    #[serde(rename = "IsTruncated", default)]
    is_truncated: bool,
    #[serde(rename = "Contents", default)]
    contents: Vec<ObsContents>,
    #[serde(rename = "CommonPrefixes", default)]
    common_prefixes: Vec<ObsCommonPrefix>,
}

#[derive(Deserialize, Debug)]
struct ObsContents {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "LastModified")]
    last_modified: String,
    #[serde(rename = "Size", default)]
    size: i64,
}

#[derive(Deserialize, Debug)]
struct ObsCommonPrefix {
    #[serde(rename = "Prefix")]
    prefix: String,
}

/// OBS DeleteResult XML response for batch delete.
/// <https://support.huaweicloud.com/intl/en-us/api-obs/obs_02_0009.html>
#[derive(Deserialize, Debug)]
struct ObsDeleteResult {
    #[serde(rename = "Deleted", default)]
    #[allow(dead_code)]
    deleted: Vec<ObsDeleted>,
    #[serde(rename = "Error", default)]
    errors: Vec<ObsDeleteError>,
}

#[derive(Deserialize, Debug)]
struct ObsDeleted {
    #[serde(rename = "Key")]
    #[allow(dead_code)]
    key: String,
}

#[derive(Deserialize, Debug)]
struct ObsDeleteError {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "Code")]
    #[allow(dead_code)]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

/// OBS error response XML.
/// <https://support.huaweicloud.com/intl/en-us/api-obs/obs_02_0010.html>
#[derive(Deserialize, Debug)]
struct ObsErrorResponse {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
    #[serde(rename = "StringToSign", default)]
    string_to_sign: Option<String>,
}

/// Escape the five XML 1.0 predefined characters (`&`, `<`, `>`, `"`, `'`) for
/// safe embedding inside an XML text node. Character-by-character processing
/// avoids the double-escaping pitfall of chained `str::replace` (where `&`
/// introduced by an earlier replacement would be re-escaped by a later one).
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
#[allow(unsafe_code)] // 测试代码用 std::env::set_var/remove_var 设置测试环境变量，
                     // Rust 2024 edition 下这两个函数是 unsafe，需要 unsafe 包裹。
                     // 但 lib.rs 有 #![deny(unsafe_code)]，这里 allow 覆盖只对测试模块生效。
mod tests {
    use super::*;
    use super::{xml_escape, ObsCredentials, PodIdentityResponse, should_refresh};
    use base64::Engine;
    use futures_util::StreamExt;
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime};
    use serial_test::serial;

    #[test]
    fn xml_escape_predefined_chars() {
        assert_eq!(xml_escape("plain"), "plain");
        assert_eq!(xml_escape("&"), "&amp;");
        assert_eq!(xml_escape("<"), "&lt;");
        assert_eq!(xml_escape(">"), "&gt;");
        assert_eq!(xml_escape("\""), "&quot;");
        assert_eq!(xml_escape("'"), "&apos;");
    }

    #[test]
    fn xml_escape_no_double_escaping() {
        // '&' introduced by escaping must not be re-escaped.
        assert_eq!(xml_escape("&<"), "&amp;&lt;");
        assert_eq!(xml_escape("a&b<c>d"), "a&amp;b&lt;c&gt;d");
    }

    #[test]
    fn xml_escape_preserves_multibyte() {
        // Multi-byte (non-ASCII) characters must pass through unchanged so that
        // the byte-length of the body stays consistent with Content-Length.
        assert_eq!(xml_escape("键值/路径"), "键值/路径");
        assert_eq!(xml_escape("键&值"), "键&amp;值");
    }

    // ---------
    // Pod Identity credential response parsing
    // ---------

    /// Sample response taken from a real CCE Pod Identity endpoint (curl output
    /// from the user's reference deployment). Only the `credentials` object is
    /// modeled; the surrounding `assumedAgency`, `podIdentityAssociationId`,
    /// `subject` fields are intentionally ignored.
    const SAMPLE_POD_IDENTITY_JSON: &str = r#"{
        "assumedAgency": {"urn": "", "id": ""},
        "credentials": {
            "accessKeyId": "HST3AEMC2M6CEBRW22N5",
            "secretAccessKey": "AKmZUDHzW5nyKWuKfRmN1KX3uV9R7KXCy4mWd9a1",
            "securityToken": "ggpjbi1ub3J0aC03UNF7ImFjY2VzcyI6IkhTVDNBRU1DMk02Q0VCUlcyMk41In0",
            "expiration": "2026-08-24T12:32:11.539Z"
        },
        "podIdentityAssociationId": "ab42d81e-9c6e-11f1-8719-0255ac1001b2",
        "subject": {"namespace": "neon", "serviceAccount": "my-service-account"}
    }"#;

    #[test]
    fn parse_pod_identity_response_happy_path() {
        let resp: PodIdentityResponse = serde_json::from_str(SAMPLE_POD_IDENTITY_JSON).unwrap();
        assert_eq!(resp.credentials.access_key_id, "HST3AEMC2M6CEBRW22N5");
        assert_eq!(
            resp.credentials.secret_access_key,
            "AKmZUDHzW5nyKWuKfRmN1KX3uV9R7KXCy4mWd9a1"
        );
        assert_eq!(
            resp.credentials.security_token,
            "ggpjbi1ub3J0aC03UNF7ImFjY2VzcyI6IkhTVDNBRU1DMk02Q0VCUlcyMk41In0"
        );
        assert_eq!(resp.credentials.expiration, "2026-08-24T12:32:11.539Z");
    }

    #[test]
    fn parse_pod_identity_response_missing_field() {
        // Missing `secretAccessKey` -> deserialization must fail.
        let json = r#"{
            "credentials": {
                "accessKeyId": "AK",
                "securityToken": "ST",
                "expiration": "2026-08-24T12:32:11.539Z"
            }
        }"#;
        let res: Result<PodIdentityResponse, _> = serde_json::from_str(json);
        assert!(res.is_err(), "missing secretAccessKey must produce an error");
    }

    #[test]
    fn pod_identity_expiration_parses_as_rfc3339() {
        let resp: PodIdentityResponse = serde_json::from_str(SAMPLE_POD_IDENTITY_JSON).unwrap();
        let dt = chrono::DateTime::parse_from_rfc3339(&resp.credentials.expiration);
        assert!(dt.is_ok(), "expiration must parse as RFC 3339");
        // 2026-08-24T12:32:11.539Z -> Unix epoch seconds 1787574731 (the 539ms is fractional).
        let dt = dt.unwrap();
        assert_eq!(dt.timestamp(), 1787574731);
    }

    // ---------
    // should_refresh logic
    // ---------

    #[test]
    fn should_refresh_returns_false_when_far_from_expiry() {
        let now = SystemTime::UNIX_EPOCH;
        let expires_at = now + Duration::from_secs(60 * 60); // 1 hour later
        let margin = Duration::from_secs(5 * 60); // 5 minutes
        assert!(!should_refresh(now, expires_at, margin));
    }

    #[test]
    fn should_refresh_returns_true_when_within_margin() {
        let margin = Duration::from_secs(5 * 60);
        let now = SystemTime::UNIX_EPOCH;
        // Expiry 3 minutes in the future: within the 5-minute margin.
        let expires_at = now + Duration::from_secs(3 * 60);
        assert!(should_refresh(now, expires_at, margin));
    }

    #[test]
    fn should_refresh_returns_true_when_expired() {
        let margin = Duration::from_secs(5 * 60);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(60 * 60);
        // Expiry in the past.
        let expires_at = SystemTime::UNIX_EPOCH;
        assert!(should_refresh(now, expires_at, margin));
    }

    #[test]
    fn should_refresh_returns_true_when_margin_exceeds_lifetime() {
        // Pathological: a credential with a 1-minute lifetime but a 5-minute
        // refresh margin. We must always refresh because expires_at - margin
        // is before the epoch.
        let margin = Duration::from_secs(5 * 60);
        let now = SystemTime::UNIX_EPOCH;
        let expires_at = now + Duration::from_secs(60);
        assert!(should_refresh(now, expires_at, margin));
    }

    // ---------
    // Static env credentials
    // ---------

    /// Helper that snapshots the three OBS_* env vars for the duration of a
    /// test and restores them on drop, so tests do not leak env state to each
    /// other (Rust runs tests in parallel by default in the same process).
    struct EnvGuard {
        keys: Vec<&'static str>,
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl EnvGuard {
        fn new(keys: &[&'static str]) -> Self {
            let saved = keys
                .iter()
                .map(|k| (*k, std::env::var(k).ok()))
                .collect();
            for k in keys {
                unsafe { std::env::remove_var(k); }
            }
            Self {
                keys: keys.to_vec(),
                saved,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => unsafe { std::env::set_var(k, val) },
                    None => unsafe { std::env::remove_var(k) },
                }
            }
            let _ = &self.keys; // suppress unused warning if no keys
        }
    }

    #[serial]
    #[test]
    fn static_env_credentials_from_env() {
        let _g = EnvGuard::new(&[
            "OBS_ACCESS_KEY_ID",
            "OBS_SECRET_ACCESS_KEY",
            "OBS_SECURITY_TOKEN",
        ]);
        unsafe { std::env::set_var("OBS_ACCESS_KEY_ID", "AKID_EXAMPLE"); }
        unsafe { std::env::set_var("OBS_SECRET_ACCESS_KEY", "SK_EXAMPLE"); }
        unsafe { std::env::set_var("OBS_SECURITY_TOKEN", "STS_EXAMPLE"); }

        let creds = super::StaticEnvCredentials::from_env()
            .expect("static credentials must construct from env");
        let got = creds.credentials;
        assert_eq!(got.access_key_id, "AKID_EXAMPLE");
        assert_eq!(got.secret_access_key, "SK_EXAMPLE");
        assert_eq!(got.security_token.as_deref(), Some("STS_EXAMPLE"));
    }

    #[serial]
    #[test]
    fn static_env_credentials_missing_required_var() {
        let _g = EnvGuard::new(&[
            "OBS_ACCESS_KEY_ID",
            "OBS_SECRET_ACCESS_KEY",
            "OBS_SECURITY_TOKEN",
        ]);
        // Only set the secret; access key id is missing -> error.
        unsafe { std::env::set_var("OBS_SECRET_ACCESS_KEY", "SK_EXAMPLE"); }
        let res = super::StaticEnvCredentials::from_env();
        assert!(res.is_err(), "missing OBS_ACCESS_KEY_ID must surface as error");
    }

    #[serial]
    #[test]
    fn static_env_credentials_optional_security_token() {
        let _g = EnvGuard::new(&[
            "OBS_ACCESS_KEY_ID",
            "OBS_SECRET_ACCESS_KEY",
            "OBS_SECURITY_TOKEN",
        ]);
        unsafe { std::env::set_var("OBS_ACCESS_KEY_ID", "AKID_EXAMPLE"); }
        unsafe { std::env::set_var("OBS_SECRET_ACCESS_KEY", "SK_EXAMPLE"); }
        // OBS_SECURITY_TOKEN is unset.

        let creds = super::StaticEnvCredentials::from_env()
            .expect("static credentials construct without OBS_SECURITY_TOKEN");
        assert!(creds.credentials.security_token.is_none());
    }

    // ---------
    // Provider auto-detection
    // ---------

    #[serial]
    #[test]
    fn pick_provider_chooses_pod_identity_when_uri_set() {
        let _g = EnvGuard::new(&[
            "HC_CONTAINER_CREDENTIALS_FULL_URI",
            "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "OBS_ACCESS_KEY_ID",
            "OBS_SECRET_ACCESS_KEY",
            "OBS_SECURITY_TOKEN",
        ]);
        // Pod Identity env vars present: pick_credential_provider must
        // succeed (PodIdentityCredentials::from_env just stores env values;
        // it does not fetch). It does not matter that the endpoint is fake.
        unsafe {
            std::env::set_var(
                "HC_CONTAINER_CREDENTIALS_FULL_URI",
                "http://169.254.170.23:3230/v1/credentials",
            );
            std::env::set_var(
                "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE",
                "/var/run/secrets/service.cce.pods/serviceaccount/cce-pod-identity-token",
            );
        }
        let provider = super::pick_credential_provider()
            .expect("provider must construct with Pod Identity env vars");
        // Confirm by behavior: get_credentials will fail (no real endpoint),
        // but the provider type is PodIdentity, not Static. We assert by
        // attempting a get_credentials — a StaticEnvCredentials provider would
        // instead error with "OBS_ACCESS_KEY_ID env var is required" because
        // we did not set OBS_* vars. A PodIdentity provider will error during
        // the token-file read or HTTP fetch. Either way, it is the Pod
        // Identity path.
        // We can't easily assert on trait-object type, so this is a smoke
        // test: pick_credential_provider returned Ok, meaning PodIdentity
        // was selected (since OBS_* is unset, the static branch would have
        // returned Err).
        drop(provider);
    }

    #[serial]
    #[test]
    fn pick_provider_chooses_static_when_pod_identity_unset() {
        let _g = EnvGuard::new(&[
            "HC_CONTAINER_CREDENTIALS_FULL_URI",
            "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "OBS_ACCESS_KEY_ID",
            "OBS_SECRET_ACCESS_KEY",
            "OBS_SECURITY_TOKEN",
        ]);
        unsafe { std::env::set_var("OBS_ACCESS_KEY_ID", "AKID_EXAMPLE"); }
        unsafe { std::env::set_var("OBS_SECRET_ACCESS_KEY", "SK_EXAMPLE"); }

        let provider = super::pick_credential_provider()
            .expect("static provider must construct when OBS_* env vars are set and Pod Identity env vars are absent");
        let creds = futures::executor::block_on(provider.get_credentials())
            .expect("static provider returns credentials without I/O");
        assert_eq!(creds.access_key_id, "AKID_EXAMPLE");
        assert_eq!(creds.secret_access_key, "SK_EXAMPLE");
    }

    #[serial]
    #[test]
    fn pick_provider_errors_when_no_credential_source() {
        let _g = EnvGuard::new(&[
            "HC_CONTAINER_CREDENTIALS_FULL_URI",
            "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE",
            "OBS_ACCESS_KEY_ID",
            "OBS_SECRET_ACCESS_KEY",
            "OBS_SECURITY_TOKEN",
        ]);
        // Neither Pod Identity env vars nor OBS_* env vars are set.
        let res = super::pick_credential_provider();
        assert!(res.is_err(), "must error when no credential source is configured");
    }

    // ---------
    // Compile-time check that ObsCredentials is Clone (required by the
    // credential provider trait return type).
    // ---------

    #[test]
    fn obs_credentials_is_clone() {
        let c = ObsCredentials {
            access_key_id: "a".into(),
            secret_access_key: "b".into(),
            security_token: Some("t".into()),
        };
        let _clone = c.clone();
        let c2 = ObsCredentials {
            access_key_id: "a".into(),
            secret_access_key: "b".into(),
            security_token: None,
        };
        let _clone2 = c2.clone();
    }

    // =========================================================================
    // Offline coverage of the request-building / parsing logic.
    //
    // Everything below only exercises pure code paths: request signing, URL and
    // query construction, prefix mapping, XML error mapping and config
    // plumbing. No test here performs network I/O or needs real OBS
    // credentials, so they all run in a plain `cargo test` sandbox.
    // =========================================================================

    const TEST_BUCKET: &str = "my-bucket";
    const TEST_ENDPOINT: &str = "obs.cn-north-4.myhuaweicloud.com";
    const TEST_BUCKET_URL: &str = "https://my-bucket.obs.cn-north-4.myhuaweicloud.com/";
    /// Fixed `Date` header value, so the expected HMAC-SHA1 signatures below are
    /// stable constants instead of depending on the wall clock.
    const TEST_DATE: &str = "Thu, 01 Jan 2026 00:00:00 GMT";
    /// `TEST_DATE` as Unix seconds: 2026-01-01T00:00:00Z.
    const TEST_DATE_EPOCH: u64 = 1_767_225_600;
    /// 2021-01-01T00:00:00Z as Unix seconds.
    const NEW_YEAR_2021_EPOCH: u64 = 1_609_459_200;

    /// Every env var either credential provider reads.
    const CREDENTIAL_ENV_VARS: &[&str] = &[
        "HC_CONTAINER_CREDENTIALS_FULL_URI",
        "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        "OBS_ACCESS_KEY_ID",
        "OBS_SECRET_ACCESS_KEY",
        "OBS_SECURITY_TOKEN",
    ];

    /// Credential provider with hard-coded credentials: lets us build signed
    /// requests without touching the environment or the network.
    struct FixedCredentials {
        credentials: ObsCredentials,
    }

    #[async_trait]
    impl ObsCredentialProvider for FixedCredentials {
        async fn get_credentials(&self) -> anyhow::Result<ObsCredentials> {
            Ok(self.credentials.clone())
        }
    }

    fn fake_creds() -> ObsCredentials {
        ObsCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "SECRETEXAMPLE".to_string(),
            security_token: None,
        }
    }

    fn fake_temporary_creds() -> ObsCredentials {
        ObsCredentials {
            security_token: Some("TOKENVALUE".to_string()),
            ..fake_creds()
        }
    }

    fn test_bucket_with(credentials: ObsCredentials, prefix_in_bucket: Option<&str>) -> OBSBucket {
        OBSBucket {
            credentials: Arc::new(FixedCredentials { credentials }),
            bucket_name: TEST_BUCKET.to_string(),
            endpoint: TEST_ENDPOINT.to_string(),
            bucket_region: "cn-north-4".to_string(),
            prefix_in_bucket: prefix_in_bucket.map(|p| p.to_string()),
            max_keys_per_list: 1000,
            max_keys_per_list_response: None,
            max_keys_per_delete: 1000,
            concurrency_limiter: ConcurrencyLimiter::new(1),
            timeout: Duration::from_secs(30),
            base_url_override: None,
        }
    }

    fn test_bucket() -> OBSBucket {
        test_bucket_with(fake_creds(), None)
    }

    fn test_config(prefix_in_bucket: Option<&str>) -> ObsConfig {
        ObsConfig {
            bucket_name: TEST_BUCKET.to_string(),
            endpoint: TEST_ENDPOINT.to_string(),
            bucket_region: "cn-north-4".to_string(),
            prefix_in_bucket: prefix_in_bucket.map(|p| p.to_string()),
            concurrency_limit: std::num::NonZeroUsize::new(4).unwrap(),
            max_keys_per_list_response: Some(100),
            max_keys_per_delete: 3,
            max_keys_per_list: 7,
        }
    }

    fn remote_path(path: &str) -> RemotePath {
        RemotePath::from_string(path).expect("test path must be a valid remote path")
    }

    // ---------
    // Timestamp parsing
    // ---------

    #[test]
    fn parse_rfc1123_to_system_time_parses_gmt_timestamp() {
        let parsed = parse_rfc1123_to_system_time(TEST_DATE).expect("GMT timestamp must parse");
        assert_eq!(
            parsed,
            SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_DATE_EPOCH)
        );
    }

    #[test]
    fn parse_rfc1123_to_system_time_parses_numeric_zone() {
        let parsed = parse_rfc1123_to_system_time("Fri, 01 Jan 2021 00:00:00 +0000")
            .expect("numeric zone offset must parse");
        assert_eq!(
            parsed,
            SystemTime::UNIX_EPOCH + Duration::from_secs(NEW_YEAR_2021_EPOCH)
        );
    }

    #[test]
    fn parse_rfc1123_to_system_time_returns_none_for_invalid_input() {
        assert!(parse_rfc1123_to_system_time("").is_none());
        assert!(parse_rfc1123_to_system_time("not a timestamp").is_none());
        // RFC 3339 is not RFC 2822: the auth response format must be rejected here.
        assert!(parse_rfc1123_to_system_time("2026-01-01T00:00:00Z").is_none());
    }

    // ---------
    // OBS V2 request signing
    // ---------

    #[test]
    fn sign_v2_matches_known_hmac_sha1_for_static_credentials() {
        let bucket = test_bucket();
        let authorization = bucket
            .sign_v2(
                &fake_creds(),
                &Method::GET,
                "",
                "",
                TEST_DATE,
                "",
                "/my-bucket/prefix/key.txt",
            )
            .expect("signing must not fail");
        // StringToSign:
        // "GET\n\n\nThu, 01 Jan 2026 00:00:00 GMT\n/my-bucket/prefix/key.txt"
        assert_eq!(authorization, "AWS AKIDEXAMPLE:vrxjrIvS2i8rfv1PecbRR4ZJnDg=");
    }

    #[test]
    fn sign_v2_uses_obs_prefix_and_signs_security_token_header() {
        let bucket = test_bucket();
        let credentials = fake_temporary_creds();
        let obs_headers = bucket.canonical_obs_headers(&credentials, &[]);
        assert_eq!(obs_headers, "x-obs-security-token:TOKENVALUE\n");

        let authorization = bucket
            .sign_v2(
                &credentials,
                &Method::POST,
                "",
                "",
                TEST_DATE,
                &obs_headers,
                "/my-bucket/?delete",
            )
            .unwrap();
        // Temporary credentials use the "OBS" prefix instead of "AWS".
        assert_eq!(
            authorization,
            "OBS AKIDEXAMPLE:Rs89ySAqF3/0XmvlOy2x5Kw+aso="
        );
    }

    #[test]
    fn sign_v2_includes_content_md5_and_content_type() {
        let bucket = test_bucket();
        // Content-MD5 of the empty batch-delete body ("<Delete></Delete>"-less
        // variant) is irrelevant here: only the literal in StringToSign matters.
        let authorization = bucket
            .sign_v2(
                &fake_creds(),
                &Method::POST,
                "1B2M2Y8AsgTpgAmY7PhCfg==",
                "application/xml",
                TEST_DATE,
                "",
                "/my-bucket/?delete",
            )
            .unwrap();
        assert_eq!(authorization, "AWS AKIDEXAMPLE:fCSSmoSMiC5pIos/Pvw+bxeW6jw=");
    }

    #[test]
    fn sign_v2_signs_canonical_headers_in_sorted_order() {
        let bucket = test_bucket();
        let credentials = fake_creds();
        // Input order is deliberately unsorted and mixed-case; the canonical
        // form must be lower-cased and sorted by header name.
        let obs_headers = bucket.canonical_obs_headers(
            &credentials,
            &[("x-obs-meta-zeta", "2"), ("X-Obs-Meta-Alpha", "1")],
        );
        assert_eq!(obs_headers, "x-obs-meta-alpha:1\nx-obs-meta-zeta:2\n");

        let authorization = bucket
            .sign_v2(
                &credentials,
                &Method::GET,
                "",
                "",
                TEST_DATE,
                &obs_headers,
                "/my-bucket/some/key",
            )
            .unwrap();
        assert_eq!(authorization, "AWS AKIDEXAMPLE:kgkCy/C7mBQaJJ2GX2hj1aODlsc=");
    }

    #[test]
    fn canonical_obs_headers_is_empty_without_token_or_extra_headers() {
        let bucket = test_bucket();
        assert_eq!(bucket.canonical_obs_headers(&fake_creds(), &[]), "");
    }

    #[test]
    fn canonical_obs_headers_sorts_security_token_with_other_headers() {
        let bucket = test_bucket();
        let headers =
            bucket.canonical_obs_headers(&fake_temporary_creds(), &[("x-obs-meta-alpha", "1")]);
        assert_eq!(
            headers,
            "x-obs-meta-alpha:1\nx-obs-security-token:TOKENVALUE\n"
        );
    }

    // ---------
    // URL / query / key construction
    // ---------

    #[test]
    fn build_list_query_with_delimiter() {
        let bucket = test_bucket();
        assert_eq!(
            bucket.build_list_query("/pageserver/", ListingMode::WithDelimiter, 1000, &None),
            "prefix=%2Fpageserver%2F&max%2Dkeys=1000&delimiter=%2F"
        );
    }

    #[test]
    fn build_list_query_without_delimiter_and_with_marker() {
        let bucket = test_bucket();
        assert_eq!(
            bucket.build_list_query(
                "",
                ListingMode::NoDelimiter,
                7,
                &Some("a b/c".to_string())
            ),
            "prefix=&max%2Dkeys=7&marker=a%20b%2Fc"
        );
        // '%' in the prefix must be encoded rather than passed through.
        assert_eq!(
            bucket.build_list_query("p%", ListingMode::NoDelimiter, 1, &None),
            "prefix=p%25&max%2Dkeys=1"
        );
    }

    #[test]
    fn object_url_percent_encodes_unsafe_characters_but_keeps_slashes() {
        let bucket = test_bucket();
        assert_eq!(
            bucket.object_url("prefix/some key.txt").unwrap().as_str(),
            "https://my-bucket.obs.cn-north-4.myhuaweicloud.com/prefix/some%20key.txt"
        );
        // Spaces are encoded per path segment, and '/' stays a separator so the
        // object stays addressable as a nested key.
        assert_eq!(
            bucket.object_url("a b/c d.txt").unwrap().as_str(),
            "https://my-bucket.obs.cn-north-4.myhuaweicloud.com/a%20b/c%20d.txt"
        );
        // The empty key maps onto the bucket root.
        assert_eq!(bucket.object_url("").unwrap().as_str(), TEST_BUCKET_URL);
    }

    #[test]
    fn bucket_url_ends_with_a_slash() {
        let bucket = test_bucket();
        assert_eq!(bucket.bucket_url().unwrap().as_str(), TEST_BUCKET_URL);
    }

    #[test]
    fn obs_copy_source_encode_set_keeps_slashes_and_encodes_the_rest() {
        // This is exactly what `copy` puts into `x-obs-copy-source`.
        let encoded = percent_encoding::utf8_percent_encode(
            "pageserver/tenants/a b&c=d:e*.txt",
            OBS_COPY_SOURCE_ENCODE_SET,
        )
        .to_string();
        assert_eq!(encoded, "pageserver/tenants/a%20b%26c%3Dd%3Ae%2A%2Etxt");
    }

    #[test]
    fn relative_path_to_obs_object_prepends_prefix() {
        let bucket = test_bucket_with(fake_creds(), Some("pageserver"));
        assert_eq!(
            bucket.relative_path_to_obs_object(&remote_path("a/b.txt")),
            "pageserver/a/b.txt"
        );
    }

    #[test]
    fn relative_path_to_obs_object_without_prefix_returns_plain_key() {
        let bucket = test_bucket();
        assert_eq!(
            bucket.relative_path_to_obs_object(&remote_path("a/b.txt")),
            "a/b.txt"
        );
    }

    #[test]
    fn obs_object_to_relative_path_strips_prefix() {
        // `strip_prefix` removes the prefix but keeps the separator, so the
        // mapped path must still compare equal to the unprefixed path.
        let bucket = test_bucket_with(fake_creds(), Some("pageserver"));
        assert_eq!(
            bucket.obs_object_to_relative_path("pageserver/a/b.txt"),
            remote_path("a/b.txt")
        );
    }

    #[test]
    fn obs_object_to_relative_path_without_prefix_keeps_key() {
        let bucket = test_bucket();
        assert_eq!(
            bucket.obs_object_to_relative_path("a/b.txt"),
            remote_path("a/b.txt")
        );
    }

    #[test]
    #[should_panic(expected = "does not start with bucket prefix")]
    fn obs_object_to_relative_path_panics_on_foreign_key() {
        // A key outside of the configured prefix means the bucket layout changed
        // underneath us; this must be a loud failure, not a silent miss.
        let bucket = test_bucket_with(fake_creds(), Some("pageserver"));
        let _ = bucket.obs_object_to_relative_path("other/a.txt");
    }

    #[test]
    fn bucket_name_accessor_returns_configured_name() {
        assert_eq!(test_bucket().bucket_name(), TEST_BUCKET);
    }

    #[test]
    fn max_keys_per_delete_is_clamped_to_at_least_one() {
        let mut bucket = test_bucket();
        bucket.max_keys_per_delete = 0;
        assert_eq!(bucket.max_keys_per_delete(), 1);
        bucket.max_keys_per_delete = 5;
        assert_eq!(bucket.max_keys_per_delete(), 5);
    }

    // ---------
    // Request building (signed, but never sent)
    // ---------

    #[tokio::test]
    async fn build_request_signs_object_resource_with_the_request_date() {
        let bucket = test_bucket();
        let key = "prefix/some key.txt";
        let url = bucket.object_url(key).unwrap();
        let request = bucket
            .build_request(Method::GET, &url, key, "", "", &[])
            .await
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(request.method(), Method::GET);
        assert_eq!(
            request.url().as_str(),
            "https://my-bucket.obs.cn-north-4.myhuaweicloud.com/prefix/some%20key.txt"
        );

        // The canonicalized resource uses the *raw* object key, while the URL is
        // percent-encoded. Recompute the signature with the Date header that was
        // actually used, which pins both the resource string and the header names.
        let date = request
            .headers()
            .get(header::DATE)
            .expect("Date header must be set")
            .to_str()
            .unwrap()
            .to_string();
        assert!(date.ends_with(" GMT"), "unexpected Date header: {date}");

        let expected = bucket
            .sign_v2(
                &fake_creds(),
                &Method::GET,
                "",
                "",
                &date,
                "",
                "/my-bucket/prefix/some key.txt",
            )
            .unwrap();
        assert_eq!(
            request.headers().get(header::AUTHORIZATION).unwrap().to_str().unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn build_request_uses_bucket_root_resource_for_list() {
        let bucket = test_bucket();
        let url = bucket.bucket_url().unwrap();
        let request = bucket
            .build_request(Method::GET, &url, "", "", "", &[])
            .await
            .unwrap()
            .build()
            .unwrap();

        let date = request.headers().get(header::DATE).unwrap().to_str().unwrap();
        let expected = bucket
            .sign_v2(&fake_creds(), &Method::GET, "", "", date, "", "/my-bucket/")
            .unwrap();
        assert_eq!(
            request.headers().get(header::AUTHORIZATION).unwrap().to_str().unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn build_request_uses_sub_resource_as_canonicalized_resource() {
        let bucket = test_bucket();
        let url = bucket.bucket_url().unwrap();
        let body_md5 = "1B2M2Y8AsgTpgAmY7PhCfg==";
        let request = bucket
            .build_request(Method::POST, &url, "?delete", "application/xml", body_md5, &[])
            .await
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(request.method(), Method::POST);
        // Content-Type/Content-MD5 are attached by the caller that has the body;
        // `build_request` only feeds them into the signature, which is verified
        // through the Authorization header below.
        assert!(request.headers().get(header::CONTENT_TYPE).is_none());
        assert!(request.headers().get("content-md5").is_none());

        let date = request.headers().get(header::DATE).unwrap().to_str().unwrap();
        let expected = bucket
            .sign_v2(
                &fake_creds(),
                &Method::POST,
                body_md5,
                "application/xml",
                date,
                "",
                "/my-bucket/?delete",
            )
            .unwrap();
        assert_eq!(
            request.headers().get(header::AUTHORIZATION).unwrap().to_str().unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn build_request_signs_security_token_header() {
        let bucket = test_bucket_with(fake_temporary_creds(), None);
        let key = "key.txt";
        let url = bucket.object_url(key).unwrap();
        let request = bucket
            .build_request(Method::PUT, &url, key, "", "", &[])
            .await
            .unwrap()
            .build()
            .unwrap();

        let token = request
            .headers()
            .get("x-obs-security-token")
            .expect("security token header must be present for temporary credentials");
        assert_eq!(token.to_str().unwrap(), "TOKENVALUE");

        let date = request.headers().get(header::DATE).unwrap().to_str().unwrap();
        let obs_headers = "x-obs-security-token:TOKENVALUE\n";
        let expected = bucket
            .sign_v2(
                &fake_temporary_creds(),
                &Method::PUT,
                "",
                "",
                date,
                obs_headers,
                "/my-bucket/key.txt",
            )
            .unwrap();
        assert_eq!(
            request.headers().get(header::AUTHORIZATION).unwrap().to_str().unwrap(),
            expected
        );
        assert!(
            request
                .headers()
                .get(header::AUTHORIZATION)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("OBS AKIDEXAMPLE:"),
            "temporary credentials must use the OBS authorization prefix"
        );
    }

    #[tokio::test]
    async fn build_request_signs_and_forwards_extra_headers() {
        let bucket = test_bucket();
        let key = "dests/key.txt";
        let url = bucket.object_url(key).unwrap();
        let copy_source = "/my-bucket/src%20key.txt";
        let extra = [("x-obs-copy-source", copy_source)];
        let request = bucket
            .build_request(Method::PUT, &url, key, "", "", &extra)
            .await
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(
            request.headers().get("x-obs-copy-source").unwrap().to_str().unwrap(),
            copy_source
        );

        let date = request.headers().get(header::DATE).unwrap().to_str().unwrap();
        let obs_headers = format!("x-obs-copy-source:{copy_source}\n");
        let expected = bucket
            .sign_v2(
                &fake_creds(),
                &Method::PUT,
                "",
                "",
                date,
                &obs_headers,
                "/my-bucket/dests/key.txt",
            )
            .unwrap();
        assert_eq!(
            request.headers().get(header::AUTHORIZATION).unwrap().to_str().unwrap(),
            expected
        );
    }

    // ---------
    // Response parsing and error mapping
    // ---------

    const SAMPLE_LIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult>
          <Name>my-bucket</Name>
          <Prefix>pageserver/</Prefix>
          <Delimiter>/</Delimiter>
          <Marker>pageserver/a</Marker>
          <NextMarker>pageserver/b/</NextMarker>
          <MaxKeys>2</MaxKeys>
          <IsTruncated>true</IsTruncated>
          <Contents>
            <Key>pageserver/a/b</Key>
            <LastModified>Thu, 01 Jan 2026 00:00:00 GMT</LastModified>
            <ETag>"etag1"</ETag>
            <Size>42</Size>
          </Contents>
          <Contents>
            <Key>pageserver/c</Key>
            <LastModified>Fri, 01 Jan 2021 00:00:00 +0000</LastModified>
            <ETag>"etag2"</ETag>
            <Size>0</Size>
          </Contents>
          <CommonPrefixes><Prefix>pageserver/x/</Prefix></CommonPrefixes>
          <CommonPrefixes><Prefix>pageserver/y/</Prefix></CommonPrefixes>
        </ListBucketResult>"#;

    const SAMPLE_DELETE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
        <DeleteResult>
          <Deleted><Key>pageserver/a</Key></Deleted>
          <Deleted><Key>pageserver/c</Key></Deleted>
          <Error>
            <Key>pageserver/d</Key>
            <Code>AccessDenied</Code>
            <Message>Access Denied</Message>
          </Error>
        </DeleteResult>"#;

    const SAMPLE_ERROR_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
        <Error>
          <Code>NoSuchKey</Code>
          <Message>The specified key does not exist.</Message>
          <RequestId>0000-1111</RequestId>
          <StringToSign>GET\n\n\nThu, 01 Jan 2026 00:00:00 GMT\n/my-bucket/key</StringToSign>
        </Error>"#;

    #[test]
    fn obs_list_bucket_result_parses_full_response() {
        let result: ObsListBucketResult = quick_xml::de::from_str(SAMPLE_LIST_XML)
            .expect("sample list response must deserialize");
        assert_eq!(result.name, "my-bucket");
        assert_eq!(result.prefix, "pageserver/");
        assert_eq!(result.delimiter.as_deref(), Some("/"));
        assert_eq!(result.marker.as_deref(), Some("pageserver/a"));
        assert_eq!(result.next_marker.as_deref(), Some("pageserver/b/"));
        assert_eq!(result.max_keys, 2);
        assert!(result.is_truncated);

        assert_eq!(result.contents.len(), 2);
        assert_eq!(result.contents[0].key, "pageserver/a/b");
        assert_eq!(result.contents[0].size, 42);
        assert_eq!(result.contents[0].last_modified, TEST_DATE);
        assert_eq!(result.contents[1].key, "pageserver/c");
        assert_eq!(result.contents[1].size, 0);

        assert_eq!(result.common_prefixes.len(), 2);
        assert_eq!(result.common_prefixes[0].prefix, "pageserver/x/");
        assert_eq!(result.common_prefixes[1].prefix, "pageserver/y/");

        // The stream maps `LastModified` through the RFC 1123 parser and strips
        // the bucket prefix; verify the fixture works with both helpers.
        assert_eq!(
            parse_rfc1123_to_system_time(&result.contents[0].last_modified).unwrap(),
            SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_DATE_EPOCH)
        );
        assert_eq!(
            parse_rfc1123_to_system_time(&result.contents[1].last_modified).unwrap(),
            SystemTime::UNIX_EPOCH + Duration::from_secs(NEW_YEAR_2021_EPOCH)
        );
        let bucket = test_bucket_with(fake_creds(), Some("pageserver"));
        assert_eq!(
            bucket.obs_object_to_relative_path(&result.contents[0].key),
            remote_path("a/b")
        );
    }

    #[test]
    fn obs_list_bucket_result_parses_minimal_response() {
        let xml = r#"<ListBucketResult>
              <Name>b</Name>
              <Prefix>p/</Prefix>
              <MaxKeys>0</MaxKeys>
              <IsTruncated>false</IsTruncated>
            </ListBucketResult>"#;
        let result: ObsListBucketResult =
            quick_xml::de::from_str(xml).expect("minimal list response must deserialize");
        assert_eq!(result.name, "b");
        assert_eq!(result.prefix, "p/");
        assert_eq!(result.max_keys, 0);
        assert!(!result.is_truncated);
        assert!(result.contents.is_empty());
        assert!(result.common_prefixes.is_empty());
        assert_eq!(result.next_marker, None);
        assert_eq!(result.delimiter, None);
        assert_eq!(result.marker, None);
    }

    #[test]
    fn obs_delete_result_parses_deleted_and_error_entries() {
        let result: ObsDeleteResult =
            quick_xml::de::from_str(SAMPLE_DELETE_XML).expect("delete result must deserialize");
        assert_eq!(result.deleted.len(), 2);
        assert_eq!(result.deleted[0].key, "pageserver/a");
        assert_eq!(result.deleted[1].key, "pageserver/c");
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].key, "pageserver/d");
        assert_eq!(result.errors[0].code, "AccessDenied");
        assert_eq!(result.errors[0].message, "Access Denied");
    }

    #[test]
    fn obs_delete_result_parses_response_without_entries() {
        let result: ObsDeleteResult = quick_xml::de::from_str("<DeleteResult/>")
            .expect("empty delete result must deserialize");
        assert!(result.deleted.is_empty());
        assert!(result.errors.is_empty());
    }

    #[test]
    fn obs_error_response_parses_code_message_and_string_to_sign() {
        let error: ObsErrorResponse =
            quick_xml::de::from_str(SAMPLE_ERROR_XML).expect("error response must deserialize");
        assert_eq!(error.code, "NoSuchKey");
        assert_eq!(error.message, "The specified key does not exist.");
        assert_eq!(
            error.string_to_sign.as_deref(),
            Some("GET\\n\\n\\nThu, 01 Jan 2026 00:00:00 GMT\\n/my-bucket/key")
        );
    }

    #[test]
    fn obs_error_response_defaults_string_to_sign_to_none() {
        let error: ObsErrorResponse = quick_xml::de::from_str(
            "<Error><Code>AccessDenied</Code><Message>Denied</Message></Error>",
        )
        .expect("error response without StringToSign must deserialize");
        assert_eq!(error.code, "AccessDenied");
        assert_eq!(error.string_to_sign, None);
    }

    #[tokio::test]
    async fn map_obs_error_response_maps_not_found_without_parsing_body() {
        let error = OBSBucket::map_obs_error_response(
            StatusCode::NOT_FOUND,
            SAMPLE_ERROR_XML.to_string(),
        )
        .await;
        assert!(
            matches!(error, DownloadError::NotFound),
            "404 must map to DownloadError::NotFound, got {error:?}"
        );
    }

    #[tokio::test]
    async fn map_obs_error_response_formats_xml_code_and_message() {
        let error = OBSBucket::map_obs_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            SAMPLE_ERROR_XML.to_string(),
        )
        .await;
        let DownloadError::Other(error) = error else {
            panic!("non-404 must map to DownloadError::Other");
        };
        assert_eq!(
            error.to_string(),
            "OBS error 500 Internal Server Error: NoSuchKey: The specified key does not exist."
        );
    }

    #[tokio::test]
    async fn map_obs_error_response_passes_through_non_xml_body() {
        let error = OBSBucket::map_obs_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "<html>503 Service Unavailable</html>".to_string(),
        )
        .await;
        let DownloadError::Other(error) = error else {
            panic!("non-404 must map to DownloadError::Other");
        };
        // Unparseable XML must not hide the status code; the raw body is kept.
        assert_eq!(
            error.to_string(),
            "OBS error 503 Service Unavailable: <html>503 Service Unavailable</html>"
        );
    }

    // ---------
    // Bucket construction: prefix normalization + credential plumbing
    // ---------

    #[tokio::test]
    #[serial]
    async fn new_normalizes_prefix_and_copies_config_values() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);
        unsafe {
            std::env::set_var("OBS_ACCESS_KEY_ID", "AKID_EXAMPLE");
            std::env::set_var("OBS_SECRET_ACCESS_KEY", "SK_EXAMPLE");
        }

        let config = test_config(Some("/pageserver/"));
        let bucket = OBSBucket::new(&config, Duration::from_secs(30))
            .await
            .expect("static credentials must construct without any I/O");

        // Surrounding slashes are removed, so keys are joined with a single '/'.
        assert_eq!(bucket.prefix_in_bucket.as_deref(), Some("pageserver"));
        assert_eq!(bucket.timeout, Duration::from_secs(30));
        assert_eq!(bucket.bucket_name(), TEST_BUCKET);
        assert_eq!(bucket.max_keys_per_list, 7);
        assert_eq!(bucket.max_keys_per_list_response, Some(100));
        assert_eq!(bucket.max_keys_per_delete(), 3);
        assert_eq!(
            bucket.relative_path_to_obs_object(&remote_path("a/b.txt")),
            "pageserver/a/b.txt"
        );
    }

    #[tokio::test]
    #[serial]
    async fn new_keeps_none_prefix_and_strips_only_one_trailing_slash() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);
        unsafe {
            std::env::set_var("OBS_ACCESS_KEY_ID", "AKID_EXAMPLE");
            std::env::set_var("OBS_SECRET_ACCESS_KEY", "SK_EXAMPLE");
        }

        let without_prefix = OBSBucket::new(&test_config(None), Duration::from_secs(1))
            .await
            .expect("bucket without prefix must construct");
        assert_eq!(without_prefix.prefix_in_bucket, None);

        let plain = OBSBucket::new(&test_config(Some("pageserver")), Duration::from_secs(1))
            .await
            .expect("bucket with slash-free prefix must construct");
        assert_eq!(plain.prefix_in_bucket.as_deref(), Some("pageserver"));

        // Only a single trailing separator is dropped, and every leading one is
        // dropped, so "//pageserver//" normalizes to "pageserver/".
        let odd = OBSBucket::new(&test_config(Some("//pageserver//")), Duration::from_secs(1))
            .await
            .expect("bucket with repeated slashes must construct");
        assert_eq!(odd.prefix_in_bucket.as_deref(), Some("pageserver/"));
    }

    #[tokio::test]
    #[serial]
    async fn new_fails_when_pod_identity_token_file_is_missing() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);
        let token_file = "/nonexistent-obs-pod-identity-token-for-test";
        unsafe {
            std::env::set_var("HC_CONTAINER_CREDENTIALS_FULL_URI", "http://127.0.0.1:9/creds");
            std::env::set_var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE", token_file);
        }

        let error = match OBSBucket::new(&test_config(None), Duration::from_secs(5)).await {
            Ok(_) => panic!("a missing Pod Identity token file must fail bucket creation"),
            Err(error) => error,
        };
        let chain = format!("{error:#}");
        assert!(
            chain.contains("warming OBS credentials"),
            "error chain must be annotated with the warm-up context: {chain}"
        );
        assert!(
            chain.contains(&format!(
                "failed to read Pod Identity token file at {token_file}"
            )),
            "error chain must mention the token file: {chain}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn new_fails_without_any_credential_source() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);

        let error = match OBSBucket::new(&test_config(None), Duration::from_secs(5)).await {
            Ok(_) => panic!("bucket creation must fail when no credentials are configured"),
            Err(error) => error,
        };
        let chain = format!("{error:#}");
        assert!(
            chain.contains("OBS_ACCESS_KEY_ID env var is required for OBS backend"),
            "error chain must name the missing env var: {chain}"
        );
    }

    #[tokio::test]
    async fn time_travel_recover_reports_unimplemented() {
        let bucket = test_bucket();
        let now = SystemTime::now();

        let error = bucket
            .time_travel_recover(None, now, now, &CancellationToken::new(), None)
            .await
            .expect_err("OBS time travel recovery must report Unimplemented");

        assert!(matches!(error, TimeTravelError::Unimplemented));
    }

    #[tokio::test]
    #[should_panic(expected = "not implemented")]
    async fn list_versions_panics_because_obs_versioning_is_unimplemented() {
        let bucket = test_bucket();

        let _ = bucket
            .list_versions(None, ListingMode::NoDelimiter, None, &CancellationToken::new())
            .await;
    }

    #[tokio::test]
    async fn pod_identity_get_credentials_returns_cached_credentials_without_io() {
        let cached = fake_temporary_creds();
        let provider = PodIdentityCredentials {
            endpoint: "http://127.0.0.1:9/creds".to_string(),
            // A path that does not exist proves that the cached credentials
            // short-circuit both the token file read and the HTTP POST.
            token_file: "/nonexistent-obs-pod-identity-token-for-cache-test".to_string(),
            client: Client::new(),
            cache: tokio::sync::Mutex::new(Some(CachedCreds {
                creds: fake_temporary_creds(),
                expires_at: SystemTime::now() + Duration::from_secs(3600),
            })),
        };

        let creds = provider
            .get_credentials()
            .await
            .expect("cached credentials must be returned without any I/O");

        assert_eq!(creds.access_key_id, cached.access_key_id);
        assert_eq!(creds.secret_access_key, cached.secret_access_key);
        assert_eq!(creds.security_token, cached.security_token);
    }

    #[test]
    fn should_refresh_returns_true_when_expiration_is_older_than_the_margin() {
        // An entry expiring before the margin cannot be `checked_sub`-ed, so it
        // is always treated as stale.
        assert!(should_refresh(
            SystemTime::now(),
            SystemTime::UNIX_EPOCH,
            POD_IDENTITY_REFRESH_MARGIN
        ));
    }

    #[tokio::test]
    async fn permit_acquires_when_the_limiter_has_capacity() {
        let bucket = test_bucket();
        let cancel = CancellationToken::new();

        let permit = bucket
            .permit(RequestKind::Get, &cancel)
            .await
            .expect("an uncancelled request must acquire a semaphore permit");
        drop(permit);

        let owned = bucket
            .owned_permit(RequestKind::Put, &cancel)
            .await
            .expect("an uncancelled request must acquire an owned permit");
        drop(owned);
    }

    #[tokio::test]
    async fn permit_reports_cancelled_while_waiting_for_a_saturated_limiter() {
        // The test bucket allows a single concurrent write, so holding the write
        // permit keeps write-kind helpers parked until the token fires.
        let bucket = test_bucket();
        let cancel = CancellationToken::new();
        let _held = bucket
            .permit(RequestKind::Put, &cancel)
            .await
            .expect("the first write request must acquire the only write permit");

        // Read and write limits are independent, so a saturated write side must
        // not block reads.
        let read_permit = bucket
            .permit(RequestKind::Get, &cancel)
            .await
            .expect("read requests must not be blocked by the write limiter");
        drop(read_permit);

        let canceller = cancel.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            canceller.cancel();
        });

        assert!(bucket.permit(RequestKind::Copy, &cancel).await.is_err());
        assert!(bucket.owned_permit(RequestKind::Delete, &cancel).await.is_err());
    }

    // =========================================================================
    // Loopback HTTP coverage of the real transfer methods
    //
    // The tests below drive `upload` / `download` / `head_object` /
    // `list_streaming` / `copy` / `delete` / `delete_objects` end to end. The
    // bucket is pointed at a throwaway server bound to 127.0.0.1 through the
    // test-only `set_base_url_override` seam, so every request really goes
    // through reqwest, the V2 signing code and the response parsing code, while
    // no credentials and no external network are involved. Each test answers
    // exactly the requests it expects and the server is shut down in `Drop`.
    // =========================================================================

    /// One request as seen by [`TestHttpServer`].
    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl RecordedRequest {
        /// First value of `name`, matched case-insensitively. `reqwest` appends
        /// repeated headers, so this works like the `http` crate's `get`.
        fn header(&self, name: &str) -> Option<&str> {
            let name = name.to_ascii_lowercase();
            self.headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
        }

        fn path(&self) -> &str {
            self.target.split('?').next().unwrap_or_default()
        }

        fn query(&self) -> &str {
            self.target.split_once('?').map_or("", |(_, query)| query)
        }
    }

    /// A canned response, handed out by [`TestHttpServer`] in order.
    struct TestResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        /// Suppress the automatic `Content-Length` header, so a response can
        /// carry no size at all. Used by the HEAD error path, which rejects a
        /// 200 response that does not report an object size.
        omit_content_length: bool,
    }

    impl TestResponse {
        fn new(status: u16, headers: &[(&str, &str)], body: &str) -> Self {
            Self {
                status,
                headers: headers
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect(),
                body: body.as_bytes().to_vec(),
                omit_content_length: false,
            }
        }

        fn ok(body: &str) -> Self {
            Self::new(200, &[], body)
        }

        /// A response that advertises neither a length nor a chunked body.
        fn without_content_length(status: u16, headers: &[(&str, &str)], body: &str) -> Self {
            Self {
                omit_content_length: true,
                ..Self::new(status, headers, body)
            }
        }

        /// `Content-Length` is only added when the response does not set one:
        /// the HEAD tests must advertise a size while sending no body.
        fn encode(&self) -> Vec<u8> {
            let mut head = format!(
                "HTTP/1.1 {} {}\r\n",
                self.status,
                reason_phrase(self.status)
            );
            for (name, value) in &self.headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            let has_content_length = self
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
            if !has_content_length && !self.omit_content_length {
                head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
            }
            head.push_str("Connection: close\r\n\r\n");
            let mut bytes = head.into_bytes();
            bytes.extend_from_slice(&self.body);
            bytes
        }
    }

    fn reason_phrase(status: u16) -> &'static str {
        match status {
            200 => "OK",
            206 => "Partial Content",
            304 => "Not Modified",
            403 => "Forbidden",
            404 => "Not Found",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Unknown",
        }
    }

    fn assert_header(request: &RecordedRequest, name: &str, expected: &str) {
        assert_eq!(
            request.header(name),
            Some(expected),
            "unexpected {name} header in {request:?}"
        );
    }

    /// Minimal HTTP/1.1 server on 127.0.0.1: it records the single request of
    /// each connection and answers with the next canned response.
    struct TestHttpServer {
        port: u16,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        shutdown: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl TestHttpServer {
        fn start(responses: Vec<TestResponse>) -> Self {
            let listener =
                TcpListener::bind(("127.0.0.1", 0)).expect("a loopback port must be available");
            let port = listener
                .local_addr()
                .expect("a bound listener must report its address")
                .port();
            let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
            let shutdown = Arc::new(AtomicBool::new(false));

            let thread_requests = Arc::clone(&requests);
            let thread_shutdown = Arc::clone(&shutdown);
            let thread = std::thread::spawn(move || {
                let mut responses: VecDeque<TestResponse> = responses.into();
                loop {
                    let accepted = listener.accept();
                    // `Drop` raises the flag and connects once to wake us up.
                    if thread_shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    let Some(request) = read_request(&mut stream) else {
                        continue;
                    };
                    thread_requests
                        .lock()
                        .expect("the request log is only used by the tests")
                        .push(request);
                    let Some(response) = responses.pop_front() else {
                        // Ran out of canned responses: close the connection so
                        // the client sees a transport error instead of hanging.
                        break;
                    };
                    stream.write_all(&response.encode()).ok();
                    stream.flush().ok();
                    stream.shutdown(std::net::Shutdown::Write).ok();
                }
            });

            Self {
                port,
                requests,
                shutdown,
                thread: Some(thread),
            }
        }

        /// Path-style base URL with a trailing slash, matching what
        /// `object_url` appends keys to.
        fn base_url(&self) -> String {
            format!("http://127.0.0.1:{}/{TEST_BUCKET}/", self.port)
        }

        fn bucket(&self) -> OBSBucket {
            self.bucket_with_creds(fake_creds())
        }

        fn temporary_bucket(&self) -> OBSBucket {
            self.bucket_with_creds(fake_temporary_creds())
        }

        fn bucket_with_creds(&self, credentials: ObsCredentials) -> OBSBucket {
            let mut bucket = test_bucket_with(credentials, None);
            bucket.set_base_url_override(self.base_url());
            bucket
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.requests
                .lock()
                .expect("the request log is only used by the tests")
                .clone()
        }

        /// The single request the server saw; panics if there is not exactly one.
        fn only_request(&self) -> RecordedRequest {
            let requests = self.requests();
            assert_eq!(requests.len(), 1, "expected one request, got {requests:?}");
            requests.into_iter().next().expect("length was checked")
        }
    }

    impl Drop for TestHttpServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            // Wake the blocking accept() so the thread can notice the flag.
            TcpStream::connect(("127.0.0.1", self.port)).ok();
            if let Some(thread) = self.thread.take() {
                assert!(thread.join().is_ok(), "the test HTTP server panicked");
            }
        }
    }

    /// Read one request head plus its `Content-Length` body.
    fn read_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).ok()?;
            head.push(byte[0]);
            if head.len() > 64 * 1024 {
                return None;
            }
        }

        let head = String::from_utf8_lossy(&head);
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next()?.split(' ');
        let method = request_line.next()?.to_string();
        let target = request_line.next()?.to_string();

        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':')?;
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }

        let content_length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0_u8; content_length];
        if !body.is_empty() {
            stream.read_exact(body.as_mut_slice()).ok()?;
        }

        Some(RecordedRequest {
            method,
            target,
            headers,
            body,
        })
    }

    /// Last page of a listing: terminates the `list_streaming` pagination loop.
    const LIST_LAST_PAGE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult>
          <Name>my-bucket</Name>
          <Prefix>pageserver/</Prefix>
          <IsTruncated>false</IsTruncated>
          <Contents>
            <Key>pageserver/z</Key>
            <LastModified>Thu, 01 Jan 2026 00:00:00 GMT</LastModified>
            <Size>3</Size>
          </Contents>
        </ListBucketResult>"#;

    #[test]
    fn base_url_override_only_affects_the_url_when_it_is_set() {
        // Self-check of the test-only seam: without an override the URLs are the
        // production virtual-hosted-style ones, byte for byte.
        let mut bucket = test_bucket();
        assert_eq!(
            bucket.object_url("dir/obj.bin").unwrap().as_str(),
            "https://my-bucket.obs.cn-north-4.myhuaweicloud.com/dir/obj.bin"
        );
        assert_eq!(bucket.object_url("").unwrap().as_str(), TEST_BUCKET_URL);
        assert_eq!(bucket.bucket_url().unwrap().as_str(), TEST_BUCKET_URL);

        bucket.set_base_url_override("http://127.0.0.1:9/my-bucket/".to_string());
        assert_eq!(
            bucket.object_url("dir/obj.bin").unwrap().as_str(),
            "http://127.0.0.1:9/my-bucket/dir/obj.bin"
        );
        // Keys are still percent-encoded on top of the override.
        assert_eq!(
            bucket.object_url("some key.txt").unwrap().as_str(),
            "http://127.0.0.1:9/my-bucket/some%20key.txt"
        );
        assert_eq!(
            bucket.bucket_url().unwrap().as_str(),
            "http://127.0.0.1:9/my-bucket/"
        );
    }

    #[tokio::test]
    async fn head_object_over_http_returns_size_and_last_modified() {
        let server = TestHttpServer::start(vec![TestResponse::new(
            200,
            &[("Content-Length", "7"), ("Last-Modified", TEST_DATE)],
            "",
        )]);
        let bucket = server.temporary_bucket();
        let key = remote_path("dir/obj.bin");

        let object = bucket
            .head_object(&key, &CancellationToken::new())
            .await
            .expect("a 200 response must produce object metadata");

        assert_eq!(object.key, key);
        assert_eq!(object.size, 7);
        assert_eq!(
            object.last_modified,
            SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_DATE_EPOCH)
        );

        let request = server.only_request();
        assert_eq!(request.method, "HEAD");
        assert_eq!(request.path(), "/my-bucket/dir/obj.bin");
        let host = format!("127.0.0.1:{}", server.port);
        assert_header(&request, "host", &host);
        // Temporary credentials must be sent as the OBS security token.
        assert_header(&request, "x-obs-security-token", "TOKENVALUE");
        let authorization = request
            .header("authorization")
            .expect("every OBS request must be signed");
        // Temporary credentials (security token present) are signed with the
        // `OBS` prefix, long-lived ones with `AWS`; see `sign_v2`.
        assert!(
            authorization.starts_with("OBS AKIDEXAMPLE:"),
            "unexpected Authorization header: {authorization}"
        );
        assert_eq!(
            authorization.len(),
            "OBS AKIDEXAMPLE:".len() + 28,
            "the V2 signature is a base64-encoded 20 byte HMAC-SHA1"
        );
        let date = request
            .header("date")
            .expect("every OBS request must carry a Date header");
        assert!(
            date.ends_with(" GMT"),
            "Date must be an RFC 1123 date: {date}"
        );
    }

    #[tokio::test]
    async fn head_object_over_http_maps_missing_object_to_not_found() {
        let server = TestHttpServer::start(vec![TestResponse::new(404, &[], "")]);
        let bucket = server.bucket();
        let error = bucket
            .head_object(&remote_path("missing.bin"), &CancellationToken::new())
            .await
            .expect_err("a 404 response must be reported as NotFound");

        assert!(matches!(error, DownloadError::NotFound), "got {error:?}");
    }

    #[tokio::test]
    async fn head_object_over_http_reports_other_status_codes() {
        let server = TestHttpServer::start(vec![TestResponse::new(403, &[], "denied")]);
        let bucket = server.bucket();
        let error = bucket
            .head_object(&remote_path("denied.bin"), &CancellationToken::new())
            .await
            .expect_err("a 403 response must be reported as an error");

        match error {
            DownloadError::Other(error) => {
                assert_eq!(error.to_string(), "OBS HEAD error: 403 Forbidden");
            }
            other => panic!("expected DownloadError::Other, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn upload_over_http_sends_body_metadata_and_signed_headers() {
        let server = TestHttpServer::start(vec![TestResponse::ok("")]);
        let bucket = server.bucket();
        let payload = b"hello obs".to_vec();
        let stream = futures::stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from(
            payload.clone(),
        ))]);

        bucket
            .upload(
                stream,
                payload.len(),
                &remote_path("dir/obj.bin"),
                Some(StorageMetadata::from([("alpha", "1"), ("beta", "2")])),
                &CancellationToken::new(),
            )
            .await
            .expect("a 200 response must report success");

        let request = server.only_request();
        assert_eq!(request.method, "PUT");
        assert_eq!(request.path(), "/my-bucket/dir/obj.bin");
        assert_eq!(request.body, payload);
        let content_length = payload.len().to_string();
        assert_header(&request, "content-length", &content_length);
        assert_header(&request, "content-type", "application/octet-stream");
        assert_header(&request, "x-obs-meta-alpha", "1");
        assert_header(&request, "x-obs-meta-beta", "2");
        let authorization = request
            .header("authorization")
            .expect("every OBS request must be signed");
        assert!(authorization.starts_with("AWS AKIDEXAMPLE:"));
    }

    #[tokio::test]
    async fn upload_over_http_reports_the_response_body_on_error() {
        let server = TestHttpServer::start(vec![TestResponse::new(500, &[], "boom")]);
        let bucket = server.bucket();
        let stream =
            futures::stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from_static(b"x"))]);

        let error = bucket
            .upload(
                stream,
                1,
                &remote_path("dir/obj.bin"),
                None,
                &CancellationToken::new(),
            )
            .await
            .expect_err("a 500 response must fail the upload");

        assert_eq!(
            error.to_string(),
            "OBS PUT error 500 Internal Server Error: boom"
        );
    }

    #[tokio::test]
    async fn download_over_http_sends_range_and_conditional_headers() {
        let server = TestHttpServer::start(vec![TestResponse::new(
            206,
            &[("ETag", "\"abc\""), ("Last-Modified", TEST_DATE)],
            "2345",
        )]);
        let bucket = server.bucket();
        let opts = DownloadOpts {
            etag: Some(Etag::from("\"abc\"")),
            byte_start: std::ops::Bound::Included(2),
            byte_end: std::ops::Bound::Included(5),
            ..DownloadOpts::default()
        };

        let download = bucket
            .download(
                &remote_path("dir/obj.bin"),
                &opts,
                &CancellationToken::new(),
            )
            .await
            .expect("a 206 response must produce a download");

        assert_eq!(download.etag, Etag::from("\"abc\""));
        assert_eq!(
            download.last_modified,
            SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_DATE_EPOCH)
        );
        assert!(download.metadata.is_none());

        let body = download
            .download_stream
            .fold(Vec::new(), |mut acc, chunk| async move {
                acc.extend_from_slice(&chunk.expect("the body stream must not fail"));
                acc
            })
            .await;
        assert_eq!(body, b"2345".to_vec());

        let request = server.only_request();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path(), "/my-bucket/dir/obj.bin");
        assert_header(&request, "range", "bytes=2-5");
        assert_header(&request, "if-none-match", "\"abc\"");
    }

    #[tokio::test]
    async fn download_over_http_maps_not_modified_to_unmodified() {
        let server = TestHttpServer::start(vec![TestResponse::new(304, &[], "")]);
        let bucket = server.bucket();
        let error = bucket
            .download(
                &remote_path("dir/obj.bin"),
                &DownloadOpts::default(),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a 304 response must be reported as Unmodified");

        assert!(matches!(error, DownloadError::Unmodified), "got {error:?}");
    }

    #[tokio::test]
    async fn download_over_http_maps_missing_object_to_not_found() {
        let server = TestHttpServer::start(vec![TestResponse::new(404, &[], "")]);
        let bucket = server.bucket();
        let error = bucket
            .download(
                &remote_path("missing.bin"),
                &DownloadOpts::default(),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a 404 response must be reported as NotFound");

        assert!(matches!(error, DownloadError::NotFound), "got {error:?}");
    }

    #[tokio::test]
    async fn download_over_http_maps_obs_error_xml() {
        let server = TestHttpServer::start(vec![TestResponse::new(403, &[], SAMPLE_ERROR_XML)]);
        let bucket = server.bucket();
        let error = bucket
            .download(
                &remote_path("dir/obj.bin"),
                &DownloadOpts::default(),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a 403 response must be reported as an error");

        match error {
            DownloadError::Other(error) => assert_eq!(
                error.to_string(),
                "OBS error 403 Forbidden: NoSuchKey: The specified key does not exist."
            ),
            other => panic!("expected DownloadError::Other, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn list_streaming_over_http_parses_keys_prefixes_and_follows_the_marker() {
        let server = TestHttpServer::start(vec![
            TestResponse::ok(SAMPLE_LIST_XML),
            TestResponse::ok(LIST_LAST_PAGE_XML),
        ]);
        let bucket = server.bucket();
        let prefix = remote_path("pageserver");
        let cancel = CancellationToken::new();

        let listings = Box::pin(bucket.list_streaming(
            Some(&prefix),
            ListingMode::WithDelimiter,
            None,
            &cancel,
        ))
        .collect::<Vec<_>>()
        .await;
        let listings: Vec<Listing> = listings
            .into_iter()
            .map(|item| item.expect("both list pages must deserialize"))
            .collect();

        assert_eq!(listings.len(), 2);
        let first = &listings[0];
        assert_eq!(
            first
                .keys
                .iter()
                .map(|key| key.key.clone())
                .collect::<Vec<_>>(),
            vec![remote_path("pageserver/a/b"), remote_path("pageserver/c")]
        );
        assert_eq!(first.keys[0].size, 42);
        assert_eq!(first.keys[1].size, 0);
        assert_eq!(
            first.keys[0].last_modified,
            SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_DATE_EPOCH)
        );
        // `LastModified` with a numeric zone must parse too, not fall back to now.
        assert_eq!(
            first.keys[1].last_modified,
            SystemTime::UNIX_EPOCH + Duration::from_secs(NEW_YEAR_2021_EPOCH)
        );
        assert_eq!(
            first.prefixes,
            vec![remote_path("pageserver/x"), remote_path("pageserver/y")]
        );

        let second = &listings[1];
        assert_eq!(
            second
                .keys
                .iter()
                .map(|key| key.key.clone())
                .collect::<Vec<_>>(),
            vec![remote_path("pageserver/z")]
        );
        assert_eq!(second.keys[0].size, 3);
        assert!(second.prefixes.is_empty());

        let requests = server.requests();
        assert_eq!(
            requests.len(),
            2,
            "pagination must issue one request per page"
        );
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path(), "/my-bucket/");
        assert_eq!(
            requests[0].query(),
            "prefix=pageserver&max%2Dkeys=1000&delimiter=%2F"
        );
        // The second page must continue after the marker from the first page.
        assert_eq!(
            requests[1].query(),
            "prefix=pageserver&max%2Dkeys=1000&delimiter=%2F&marker=pageserver%2Fb%2F"
        );
    }

    #[tokio::test]
    async fn list_streaming_over_http_stops_at_the_requested_max_keys() {
        let server = TestHttpServer::start(vec![TestResponse::ok(SAMPLE_LIST_XML)]);
        let bucket = server.bucket();
        let prefix = remote_path("pageserver");
        let cancel = CancellationToken::new();

        let mut stream = Box::pin(bucket.list_streaming(
            Some(&prefix),
            ListingMode::WithDelimiter,
            NonZeroU32::new(1),
            &cancel,
        ));

        let first = stream
            .next()
            .await
            .expect("the first page must arrive")
            .expect("it must deserialize");
        assert_eq!(
            first
                .keys
                .iter()
                .map(|key| key.key.clone())
                .collect::<Vec<_>>(),
            vec![remote_path("pageserver/a/b")]
        );
        // The page is truncated by max_keys, so the stream ends there even
        // though the response says it has more objects.
        assert!(stream.next().await.is_none());
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn list_streaming_over_http_maps_obs_error_xml() {
        let server = TestHttpServer::start(vec![
            TestResponse::new(503, &[], SAMPLE_ERROR_XML),
            TestResponse::new(503, &[], SAMPLE_ERROR_XML),
        ]);
        let bucket = server.bucket();
        let cancel = CancellationToken::new();

        let mut stream =
            Box::pin(bucket.list_streaming(None, ListingMode::NoDelimiter, None, &cancel));

        let item = stream
            .next()
            .await
            .expect("an error response must still yield an item");
        // `Listing` does not implement Debug, so pattern match instead of
        // printing the item in the failure message.
        match item {
            Err(DownloadError::Other(error)) => assert_eq!(
                error.to_string(),
                "OBS error 503 Service Unavailable: NoSuchKey: The specified key does not exist."
            ),
            Ok(_) => panic!("expected an OBS error, got a listing"),
            Err(other) => panic!("expected DownloadError::Other, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn delete_objects_over_http_sends_batch_delete_requests() {
        let server = TestHttpServer::start(vec![TestResponse::ok("<DeleteResult></DeleteResult>")]);
        let bucket = server.bucket();

        bucket
            .delete_objects(
                &[remote_path("dir/one.txt"), remote_path("dir/two.txt")],
                &CancellationToken::new(),
            )
            .await
            .expect("an empty DeleteResult must report success");

        let request = server.only_request();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path(), "/my-bucket/");
        assert_eq!(request.query(), "delete");
        assert_header(&request, "content-type", "application/xml");
        let expected_md5 =
            base64::engine::general_purpose::STANDARD.encode(md5::compute(&request.body).0);
        assert_header(&request, "content-md5", &expected_md5);

        let body = String::from_utf8(request.body.clone()).expect("the delete body is UTF-8");
        assert!(body.contains("<Quiet>true</Quiet>"), "body was {body}");
        assert!(
            body.contains("<Object><Key>dir/one.txt</Key></Object>"),
            "body was {body}"
        );
        assert!(
            body.contains("<Object><Key>dir/two.txt</Key></Object>"),
            "body was {body}"
        );
    }

    #[tokio::test]
    async fn delete_objects_over_http_reports_object_errors() {
        let server = TestHttpServer::start(vec![TestResponse::ok(SAMPLE_DELETE_XML)]);
        let bucket = server.bucket();

        let error = bucket
            .delete_objects(&[remote_path("pageserver/a")], &CancellationToken::new())
            .await
            .expect_err("a per-object error must fail the batch delete");

        assert_eq!(
            error.to_string(),
            "OBS batch delete had 1 errors: pageserver/d: Access Denied"
        );
    }

    #[tokio::test]
    async fn delete_objects_over_http_reports_non_success_status() {
        let server = TestHttpServer::start(vec![TestResponse::new(403, &[], SAMPLE_ERROR_XML)]);
        let bucket = server.bucket();

        let error = bucket
            .delete_objects(&[remote_path("pageserver/a")], &CancellationToken::new())
            .await
            .expect_err("a 403 response must fail the batch delete");

        let message = error.to_string();
        assert!(
            message.starts_with("OBS batch delete error 403 Forbidden:"),
            "message was {message}"
        );
    }

    #[tokio::test]
    async fn delete_objects_over_http_rejects_malformed_xml() {
        let server = TestHttpServer::start(vec![TestResponse::ok("<DeleteResult><Deleted>")]);
        let bucket = server.bucket();

        let error = bucket
            .delete_objects(&[remote_path("pageserver/a")], &CancellationToken::new())
            .await
            .expect_err("an unparsable DeleteResult must fail the batch delete");

        assert!(
            error
                .to_string()
                .contains("Failed to parse OBS DeleteResult"),
            "message was {error}"
        );
    }

    #[tokio::test]
    async fn delete_objects_over_http_splits_requests_by_max_keys_per_delete() {
        let server = TestHttpServer::start(vec![
            TestResponse::ok("<DeleteResult></DeleteResult>"),
            TestResponse::ok("<DeleteResult></DeleteResult>"),
        ]);
        let mut bucket = server.bucket();
        bucket.max_keys_per_delete = 2;

        bucket
            .delete_objects(
                &[
                    remote_path("dir/one.txt"),
                    remote_path("dir/two.txt"),
                    remote_path("dir/three.txt"),
                ],
                &CancellationToken::new(),
            )
            .await
            .expect("both chunks must succeed");

        let requests = server.requests();
        assert_eq!(
            requests.len(),
            2,
            "3 keys with a limit of 2 need two requests"
        );
        let first = String::from_utf8(requests[0].body.clone()).expect("the delete body is UTF-8");
        assert!(first.contains("dir/one.txt"), "body was {first}");
        assert!(first.contains("dir/two.txt"), "body was {first}");
        assert!(!first.contains("dir/three.txt"), "body was {first}");
        let second = String::from_utf8(requests[1].body.clone()).expect("the delete body is UTF-8");
        assert!(second.contains("dir/three.txt"), "body was {second}");
    }

    #[tokio::test]
    async fn delete_over_http_deletes_a_single_object_through_batch_delete() {
        let server = TestHttpServer::start(vec![TestResponse::ok("<DeleteResult></DeleteResult>")]);
        let bucket = server.bucket();

        bucket
            .delete(&remote_path("dir/one.txt"), &CancellationToken::new())
            .await
            .expect("deleting one object must succeed");

        let request = server.only_request();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path(), "/my-bucket/");
        assert_eq!(request.query(), "delete");
        let body = String::from_utf8(request.body.clone()).expect("the delete body is UTF-8");
        assert!(
            body.contains("<Object><Key>dir/one.txt</Key></Object>"),
            "body was {body}"
        );
    }

    #[tokio::test]
    async fn copy_over_http_sends_the_copy_source_header() {
        let server = TestHttpServer::start(vec![TestResponse::ok("")]);
        let bucket = server.bucket();

        bucket
            .copy(
                &remote_path("src/a.txt"),
                &remote_path("dst/c.txt"),
                &CancellationToken::new(),
            )
            .await
            .expect("a 200 response must report success");

        let request = server.only_request();
        assert_eq!(request.method, "PUT");
        assert_eq!(request.path(), "/my-bucket/dst/c.txt");
        // The source is bucket-qualified, keeps '/' as a separator and
        // percent-encodes everything else ('.' included).
        assert_header(&request, "x-obs-copy-source", "/my-bucket/src/a%2Etxt");
        assert_header(&request, "content-length", "0");
    }

    #[tokio::test]
    async fn copy_over_http_reports_the_error_body() {
        let server = TestHttpServer::start(vec![TestResponse::new(404, &[], "no such key")]);
        let bucket = server.bucket();

        let error = bucket
            .copy(
                &remote_path("src/a.txt"),
                &remote_path("dst/c.txt"),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a 404 response must fail the copy");

        assert_eq!(
            error.to_string(),
            "OBS copy error 404 Not Found: no such key"
        );
    }

    // ---------
    // Log capture
    // ---------

    thread_local! {
        /// The buffer the capturing subscriber appends to on this thread. It is
        /// only set between [`capture_logs`] and the drop of its guard, so the
        /// events of unrelated tests are dropped instead of accumulating.
        static LOG_SINK: std::cell::RefCell<Option<Arc<Mutex<Vec<String>>>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// A minimal [`tracing::Subscriber`] that renders every event to a `String`
    /// and keeps the lines in arrival order. The crate (and its test
    /// dependencies) do not pull in `tracing-subscriber`, so the visitor below
    /// is the whole implementation we need: record the `message` field and
    /// append every other field as `name=value`.
    ///
    /// The subscriber is installed as the *process-wide* default rather than
    /// with `set_default`: `tracing` caches the interest of every callsite, and
    /// a callsite first reached on a thread without a subscriber stays disabled
    /// for the rest of the process. A global default rebuilds that cache, so the
    /// arguments of the `debug!` calls in this module are always evaluated, no
    /// matter which test reaches them first.
    struct CapturingSubscriber;

    impl tracing::Subscriber for CapturingSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let sink = LOG_SINK.with(|sink| sink.borrow().clone());
            if let Some(events) = sink {
                let mut fields = CapturedFields::default();
                event.record(&mut fields);
                events
                    .lock()
                    .expect("the captured log buffer must not be poisoned")
                    .push(fields.into_line());
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Detaches this thread's buffer when the test body ends or panics.
    struct CaptureGuard;

    impl Drop for CaptureGuard {
        fn drop(&mut self) {
            LOG_SINK.with(|sink| *sink.borrow_mut() = None);
        }
    }

    #[derive(Default)]
    struct CapturedFields {
        message: String,
        other: Vec<String>,
    }

    impl CapturedFields {
        fn into_line(self) -> String {
            let mut line = self.message;
            for field in self.other {
                line.push(' ');
                line.push_str(&field);
            }
            line
        }
    }

    impl tracing::field::Visit for CapturedFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.message = format!("{value:?}");
            } else {
                self.other.push(format!("{}={value:?}", field.name()));
            }
        }
    }

    /// Install the capturing subscriber and start recording on the current
    /// thread. The returned guard must stay alive for the whole test body.
    fn capture_logs() -> (Arc<Mutex<Vec<String>>>, CaptureGuard) {
        static INSTALL: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        INSTALL.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(CapturingSubscriber);
        });

        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        LOG_SINK.with(|sink| *sink.borrow_mut() = Some(Arc::clone(&events)));
        (events, CaptureGuard)
    }

    fn captured(events: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        events
            .lock()
            .expect("the captured log buffer must not be poisoned")
            .clone()
    }

    fn assert_logged(events: &Arc<Mutex<Vec<String>>>, needle: &str) {
        let logs = captured(events);
        assert!(
            logs.iter().any(|line| line.contains(needle)),
            "expected a log line containing {needle:?}, got {logs:?}"
        );
    }

    fn assert_not_logged(events: &Arc<Mutex<Vec<String>>>, needle: &str) {
        let logs = captured(events);
        assert!(
            !logs.iter().any(|line| line.contains(needle)),
            "no log line may contain {needle:?}, got {logs:?}"
        );
    }

    // ---------
    // Credential refresh and construction logging
    // ---------

    const POD_IDENTITY_CREDENTIALS_JSON: &str = r#"{"credentials":{"accessKeyId":"AKID_POD","secretAccessKey":"SECRET_POD","securityToken":"STS_POD","expiration":"2999-01-01T00:00:00Z"}}"#;

    fn pod_identity_credentials(endpoint: &str, token_file: &str) -> PodIdentityCredentials {
        PodIdentityCredentials {
            endpoint: endpoint.to_string(),
            token_file: token_file.to_string(),
            client: Client::new(),
            cache: tokio::sync::Mutex::new(None),
        }
    }

    #[test]
    fn should_refresh_requires_a_refresh_when_the_margin_underflows_the_expiry() {
        // `expires_at - margin` cannot be represented, so the credentials must be
        // treated as stale instead of relying on the wrapped subtraction.
        assert!(should_refresh(
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH,
            Duration::from_secs(u64::MAX)
        ));
    }

    #[tokio::test]
    async fn pod_identity_get_credentials_refreshes_a_stale_cache() {
        let dir = camino_tempfile::tempdir().expect("a temporary directory must be created");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "PROJECTED-TOKEN\n").expect("the token file must be written");

        let server = TestHttpServer::start(vec![TestResponse::ok(POD_IDENTITY_CREDENTIALS_JSON)]);
        let provider = pod_identity_credentials(
            &format!("http://127.0.0.1:{}/creds", server.port),
            token_file.as_str(),
        );
        // A cache entry that is already expired must be refreshed.
        *provider.cache.lock().await = Some(CachedCreds {
            creds: ObsCredentials {
                access_key_id: "STALE".to_string(),
                secret_access_key: "STALE_SECRET".to_string(),
                security_token: None,
            },
            expires_at: SystemTime::UNIX_EPOCH,
        });
        let (events, _guard) = capture_logs();

        let creds = provider
            .get_credentials()
            .await
            .expect("a well-formed Pod Identity response must yield credentials");

        assert_eq!(creds.access_key_id, "AKID_POD");
        assert_eq!(creds.secret_access_key, "SECRET_POD");
        assert_eq!(creds.security_token.as_deref(), Some("STS_POD"));
        assert_logged(
            &events,
            "Pod Identity credentials refreshed (access_key_id_len=8",
        );
        // The secret must never be logged.
        assert_not_logged(&events, "SECRET_POD");
        assert_not_logged(&events, "STALE_SECRET");

        let request = server.only_request();
        assert_eq!(request.method, "POST");
        assert_header(&request, "authorization", "PROJECTED-TOKEN");

        // The refreshed credentials replace the stale cache entry.
        let cache = provider.cache.lock().await;
        let cached = cache
            .as_ref()
            .expect("the cache must be populated after a refresh");
        assert_eq!(cached.creds.access_key_id, "AKID_POD");
        assert!(
            cached.expires_at > SystemTime::now(),
            "a year 2999 expiration must be in the future"
        );
    }

    #[tokio::test]
    async fn pod_identity_get_credentials_reports_a_malformed_response() {
        let dir = camino_tempfile::tempdir().expect("a temporary directory must be created");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "PROJECTED-TOKEN").expect("the token file must be written");

        let server = TestHttpServer::start(vec![TestResponse::ok(r#"{"credentials":{}}"#)]);
        let provider = pod_identity_credentials(
            &format!("http://127.0.0.1:{}/creds", server.port),
            token_file.as_str(),
        );

        let error = match provider.get_credentials().await {
            Ok(_) => panic!("an incomplete credentials document must be rejected"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "failed to parse Pod Identity credentials response"
        );
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn pod_identity_get_credentials_reports_a_malformed_expiration() {
        let dir = camino_tempfile::tempdir().expect("a temporary directory must be created");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "PROJECTED-TOKEN").expect("the token file must be written");

        let body = r#"{"credentials":{"accessKeyId":"AKID_POD","secretAccessKey":"SECRET_POD","securityToken":"STS_POD","expiration":"not-a-date"}}"#;
        let server = TestHttpServer::start(vec![TestResponse::ok(body)]);
        let provider = pod_identity_credentials(
            &format!("http://127.0.0.1:{}/creds", server.port),
            token_file.as_str(),
        );

        let error = match provider.get_credentials().await {
            Ok(_) => panic!("a non-RFC-3339 expiration must be rejected"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "failed to parse Pod Identity expiration \"not-a-date\" as RFC 3339"
        );
    }

    #[tokio::test]
    async fn pod_identity_get_credentials_reports_an_unreachable_endpoint() {
        let dir = camino_tempfile::tempdir().expect("a temporary directory must be created");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "PROJECTED-TOKEN").expect("the token file must be written");

        let provider = pod_identity_credentials("http://127.0.0.1:1/", token_file.as_str());

        let error = match provider.get_credentials().await {
            Ok(_) => panic!("an unreachable endpoint must not yield credentials"),
            Err(error) => error,
        };
        let chain = format!("{error:#}");
        assert!(
            chain.contains("failed to POST to Pod Identity endpoint http://127.0.0.1:1/"),
            "error chain must name the endpoint: {chain}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn new_logs_the_bucket_endpoint_and_the_credential_length() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);
        unsafe {
            std::env::set_var("OBS_ACCESS_KEY_ID", "AKIDSTATICENV");
            std::env::set_var("OBS_SECRET_ACCESS_KEY", "SECRETSTATICENV");
        }
        let (events, _logs) = capture_logs();

        let bucket = OBSBucket::new(&test_config(None), Duration::from_secs(120))
            .await
            .expect("static credentials must construct without any I/O");

        assert_eq!(bucket.bucket_name(), TEST_BUCKET);
        assert_logged(
            &events,
            "creating remote storage for OBS bucket my-bucket at endpoint obs.cn-north-4.myhuaweicloud.com",
        );
        assert_logged(&events, "OBS credentials ready (access_key_id_len=13");
        assert_not_logged(&events, "SECRETSTATICENV");
    }

    // ---------
    // Signing / request logging
    // ---------

    #[tokio::test]
    async fn head_object_logs_the_signed_request_details() {
        let server = TestHttpServer::start(vec![TestResponse::new(
            200,
            &[("Content-Length", "7"), ("Last-Modified", TEST_DATE)],
            "",
        )]);
        let bucket = server.bucket();
        let (events, _guard) = capture_logs();

        let object = bucket
            .head_object(&remote_path("dir/obj.bin"), &CancellationToken::new())
            .await
            .expect("a 200 response must produce an object description");
        assert_eq!(object.size, 7);

        assert_logged(&events, "OBS sign_v2: method=HEAD");
        assert_logged(&events, "OBS build_request: method=HEAD");
        assert_logged(&events, "OBS authorization header constructed (prefix=");
        assert_not_logged(&events, "SECRETEXAMPLE");

        let request = server.only_request();
        let authorization = request
            .header("authorization")
            .expect("every OBS request must be signed");
        assert!(authorization.starts_with("AWS AKIDEXAMPLE:"));
    }

    #[tokio::test]
    async fn download_logs_the_server_string_to_sign_on_a_signed_request_error() {
        let server = TestHttpServer::start(vec![TestResponse::new(403, &[], SAMPLE_ERROR_XML)]);
        let bucket = server.bucket();
        let (events, _guard) = capture_logs();

        let error = bucket
            .download(
                &remote_path("dir/obj.bin"),
                &DownloadOpts::default(),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a 403 response must fail the download");

        assert!(
            matches!(error, DownloadError::Other(_)),
            "expected DownloadError::Other, got {error:?}"
        );
        assert_logged(&events, "OBS server StringToSign");
    }

    // ---------
    // List streaming: prefix fallback, marker fallback, malformed responses
    // ---------

    #[tokio::test]
    async fn list_streaming_falls_back_to_the_configured_bucket_prefix() {
        let server = TestHttpServer::start(vec![TestResponse::ok(LIST_LAST_PAGE_XML)]);
        let mut bucket = test_bucket_with(fake_creds(), Some("pageserver"));
        bucket.set_base_url_override(server.base_url());
        let cancel = CancellationToken::new();

        let listings =
            Box::pin(bucket.list_streaming(None, ListingMode::NoDelimiter, None, &cancel))
                .collect::<Vec<_>>()
                .await;
        let listings: Vec<Listing> = listings
            .into_iter()
            .map(|item| item.expect("the page must deserialize"))
            .collect();

        assert_eq!(listings.len(), 1);
        assert_eq!(
            listings[0]
                .keys
                .iter()
                .map(|key| key.key.clone())
                .collect::<Vec<_>>(),
            vec![remote_path("z")]
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        // A `None` prefix lists the whole configured prefix, and the query
        // carries it with the trailing separator.
        assert_eq!(requests[0].query(), "prefix=pageserver%2F&max%2Dkeys=1000");
    }

    #[tokio::test]
    async fn list_streaming_continues_after_the_last_key_when_next_marker_is_missing() {
        const TRUNCATED_WITHOUT_MARKER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>my-bucket</Name>
  <Prefix>pageserver/</Prefix>
  <IsTruncated>true</IsTruncated>
  <Contents>
    <Key>pageserver/m</Key>
    <LastModified>Thu, 01 Jan 2026 00:00:00 GMT</LastModified>
    <Size>1</Size>
  </Contents>
</ListBucketResult>"#;

        let server = TestHttpServer::start(vec![
            TestResponse::ok(TRUNCATED_WITHOUT_MARKER_XML),
            TestResponse::ok(LIST_LAST_PAGE_XML),
        ]);
        let bucket = server.bucket();
        let prefix = remote_path("pageserver");
        let cancel = CancellationToken::new();

        let listings =
            Box::pin(bucket.list_streaming(Some(&prefix), ListingMode::NoDelimiter, None, &cancel))
                .collect::<Vec<_>>()
                .await;
        let listings: Vec<Listing> = listings
            .into_iter()
            .map(|item| item.expect("both pages must deserialize"))
            .collect();

        assert_eq!(listings.len(), 2);
        assert_eq!(
            listings[0]
                .keys
                .iter()
                .map(|key| key.key.clone())
                .collect::<Vec<_>>(),
            vec![remote_path("pageserver/m")]
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        // Without a `NextMarker` the last key of the page becomes the marker.
        assert_eq!(
            requests[1].query(),
            "prefix=pageserver&max%2Dkeys=1000&marker=pageserver%2Fm"
        );
    }

    #[tokio::test]
    async fn list_streaming_reports_a_malformed_list_response() {
        let server = TestHttpServer::start(vec![TestResponse::ok("not xml")]);
        let bucket = server.bucket();
        let cancel = CancellationToken::new();

        let listings =
            Box::pin(bucket.list_streaming(None, ListingMode::NoDelimiter, None, &cancel))
                .collect::<Vec<_>>()
                .await;

        assert_eq!(
            listings.len(),
            1,
            "an error must be yielded as the only item"
        );
        assert!(
            listings[0].is_err(),
            "a body that is not XML must not deserialize"
        );
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn list_streaming_reports_a_truncated_list_response() {
        let server = TestHttpServer::start(vec![TestResponse::new(
            200,
            &[("Content-Length", "64")],
            "<ListBucketResult>",
        )]);
        let bucket = server.bucket();
        let cancel = CancellationToken::new();

        let listings =
            Box::pin(bucket.list_streaming(None, ListingMode::NoDelimiter, None, &cancel))
                .collect::<Vec<_>>()
                .await;

        assert_eq!(
            listings.len(),
            1,
            "an error must be yielded as the only item"
        );
        assert!(
            listings[0].is_err(),
            "a body shorter than Content-Length must fail to read"
        );
    }

    // ---------
    // Transfer error paths
    // ---------

    #[tokio::test]
    async fn head_object_reports_a_missing_content_length() {
        let server = TestHttpServer::start(vec![TestResponse::without_content_length(
            200,
            &[("Last-Modified", TEST_DATE)],
            "",
        )]);
        let bucket = server.bucket();

        let error = bucket
            .head_object(&remote_path("dir/obj.bin"), &CancellationToken::new())
            .await
            .expect_err("a HEAD response without Content-Length must be rejected");

        match error {
            DownloadError::Other(error) => assert_eq!(
                error.to_string(),
                "Missing Content-Length header in OBS HEAD response"
            ),
            other => panic!("expected DownloadError::Other, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn download_over_http_reports_a_truncated_body() {
        let server = TestHttpServer::start(vec![TestResponse::new(
            200,
            &[("Content-Length", "64")],
            "abc",
        )]);
        let bucket = server.bucket();

        let download = bucket
            .download(
                &remote_path("dir/obj.bin"),
                &DownloadOpts::default(),
                &CancellationToken::new(),
            )
            .await
            .expect("the response head must be accepted");

        let mut stream = download.download_stream;
        let mut errors = Vec::new();
        while let Some(item) = stream.next().await {
            if let Err(error) = item {
                errors.push(error);
            }
        }
        assert_eq!(
            errors.len(),
            1,
            "a body shorter than Content-Length must fail with exactly one error"
        );
        assert_eq!(errors[0].kind(), std::io::ErrorKind::Other);
    }

    // ---------
    // Env guard restoration
    // ---------

    #[test]
    #[serial]
    fn env_guard_drop_restores_a_previously_set_variable() {
        const KEY: &str = "HC_CONTAINER_AUTHORIZATION_TOKEN_FILE";
        let outer = EnvGuard::new(&[KEY]);
        // SAFETY: single-threaded access is guaranteed by `#[serial]`, and the
        // guard above saves the previous value for restoration.
        unsafe { std::env::set_var(KEY, "PRESET") };
        {
            let inner = EnvGuard::new(&[KEY]);
            assert!(
                std::env::var(KEY).is_err(),
                "a new guard must clear the variable it tracks"
            );
            // SAFETY: same as above; the inner guard owns this variable.
            unsafe { std::env::set_var(KEY, "CHANGED") };
            drop(inner);
        }
        assert_eq!(
            std::env::var(KEY).expect("the inner guard must restore the saved value"),
            "PRESET"
        );
        drop(outer);
        assert!(
            std::env::var(KEY).is_err(),
            "the outermost guard must restore the original state"
        );
    }

    // ---------
    // Dispatch through `GenericRemoteStorage`
    // ---------

    #[tokio::test]
    async fn generic_remote_storage_dispatches_to_obs() {
        let server = TestHttpServer::start(vec![
            TestResponse::ok(LIST_LAST_PAGE_XML),
            TestResponse::ok(LIST_LAST_PAGE_XML),
            TestResponse::ok(LIST_LAST_PAGE_XML),
            TestResponse::ok("<DeleteResult></DeleteResult>"),
            TestResponse::new(
                200,
                &[("Content-Length", "12"), ("Last-Modified", TEST_DATE)],
                "",
            ),
            TestResponse::ok(""),
            TestResponse::ok("payload"),
            TestResponse::ok("<DeleteResult></DeleteResult>"),
            TestResponse::ok("<DeleteResult></DeleteResult>"),
            TestResponse::ok(""),
        ]);
        let storage: crate::GenericRemoteStorage =
            crate::GenericRemoteStorage::OBS(Arc::new(server.bucket()));
        let prefix = remote_path("pageserver");
        let cancel = CancellationToken::new();

        // list
        let listing = storage
            .list(Some(&prefix), ListingMode::NoDelimiter, None, &cancel)
            .await
            .expect("list must be forwarded to the OBS bucket");
        assert_eq!(listing.keys.len(), 1);
        assert_eq!(listing.keys[0].key, remote_path("pageserver/z"));
        assert_eq!(listing.keys[0].size, 3);

        // list_streaming
        let mut stream = Box::pin(storage.list_streaming(
            Some(&prefix),
            ListingMode::NoDelimiter,
            None,
            &cancel,
        ));
        let streamed = stream
            .next()
            .await
            .expect("the page must arrive")
            .expect("the page must deserialize");
        assert_eq!(streamed.keys.len(), 1);
        assert!(stream.next().await.is_none());

        // delete_prefix: one list request followed by one batch delete.
        storage
            .delete_prefix(&prefix, &cancel)
            .await
            .expect("delete_prefix must be forwarded to the OBS bucket");

        // head_object
        let object = storage
            .head_object(&remote_path("pageserver/z"), &cancel)
            .await
            .expect("head_object must be forwarded to the OBS bucket");
        assert_eq!(object.size, 12);
        assert_eq!(object.key, remote_path("pageserver/z"));

        // upload
        let payload = b"hello obs".to_vec();
        storage
            .upload(
                futures::stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from(
                    payload.clone(),
                ))]),
                payload.len(),
                &remote_path("pageserver/z"),
                None,
                &cancel,
            )
            .await
            .expect("upload must be forwarded to the OBS bucket");

        // download
        let download = storage
            .download(
                &remote_path("pageserver/z"),
                &DownloadOpts::default(),
                &cancel,
            )
            .await
            .expect("download must be forwarded to the OBS bucket");
        let body = download
            .download_stream
            .fold(Vec::new(), |mut acc, chunk| async move {
                acc.extend_from_slice(&chunk.expect("the body stream must not fail"));
                acc
            })
            .await;
        assert_eq!(body, b"payload".to_vec());

        // delete
        storage
            .delete(&remote_path("pageserver/z"), &cancel)
            .await
            .expect("delete must be forwarded to the OBS bucket");

        // delete_objects
        storage
            .delete_objects(&[remote_path("pageserver/z")], &cancel)
            .await
            .expect("delete_objects must be forwarded to the OBS bucket");

        // copy_object
        storage
            .copy_object(
                &remote_path("pageserver/z"),
                &remote_path("pageserver/y"),
                &cancel,
            )
            .await
            .expect("copy_object must be forwarded to the OBS bucket");

        // time_travel_recover: forwarded, and OBS reports it as unimplemented.
        let now = SystemTime::now();
        let error = storage
            .time_travel_recover(None, now, now, &cancel, None)
            .await
            .expect_err("OBS must report time travel recovery as unimplemented");
        assert!(matches!(error, TimeTravelError::Unimplemented));

        // Non-request accessors.
        assert_eq!(storage.bucket_name(), Some(TEST_BUCKET));
        assert_eq!(storage.max_keys_per_delete(), 1000);

        let methods = server
            .requests()
            .into_iter()
            .map(|request| request.method)
            .collect::<Vec<_>>();
        assert_eq!(
            methods,
            vec![
                "GET", "GET", "GET", "POST", "HEAD", "PUT", "GET", "POST", "POST", "PUT",
            ]
        );
    }

    #[tokio::test]
    #[should_panic(expected = "not implemented")]
    async fn generic_remote_storage_list_versions_panics_for_obs() {
        let storage: crate::GenericRemoteStorage =
            crate::GenericRemoteStorage::OBS(Arc::new(test_bucket()));
        let _ = storage
            .list_versions(
                None,
                ListingMode::NoDelimiter,
                None,
                &CancellationToken::new(),
            )
            .await;
    }

    #[tokio::test]
    #[serial]
    async fn from_config_builds_obs_bucket_from_static_env_credentials() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);
        unsafe {
            std::env::set_var("OBS_ACCESS_KEY_ID", "AKIDSTATIC");
            std::env::set_var("OBS_SECRET_ACCESS_KEY", "SECRETSTATIC");
        }
        let (events, _logs) = capture_logs();

        let config = crate::config::RemoteStorageConfig {
            storage: crate::config::RemoteStorageKind::OBS(test_config(None)),
            timeout: crate::config::RemoteStorageConfig::DEFAULT_TIMEOUT,
            small_timeout: crate::config::RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT,
        };
        let storage = crate::GenericRemoteStorage::from_config(&config)
            .await
            .expect("an OBS config with static credentials must construct");

        assert!(matches!(storage, crate::GenericRemoteStorage::OBS(_)));
        assert_eq!(storage.bucket_name(), Some(TEST_BUCKET));
        assert_eq!(storage.max_keys_per_delete(), 3);
        assert_logged(&events, "credential source: static-env");
        assert_not_logged(&events, "SECRETSTATIC");
    }

    #[tokio::test]
    #[serial]
    async fn from_config_builds_obs_bucket_from_pod_identity_credentials() {
        let _guard = EnvGuard::new(CREDENTIAL_ENV_VARS);
        let dir = camino_tempfile::tempdir().expect("a temporary directory must be created");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "PROJECTED-TOKEN").expect("the token file must be written");
        let server = TestHttpServer::start(vec![TestResponse::ok(POD_IDENTITY_CREDENTIALS_JSON)]);
        unsafe {
            std::env::set_var(
                "HC_CONTAINER_CREDENTIALS_FULL_URI",
                format!("http://127.0.0.1:{}/creds", server.port),
            );
            std::env::set_var("HC_CONTAINER_AUTHORIZATION_TOKEN_FILE", token_file.as_str());
        }
        let (events, _logs) = capture_logs();

        let config = crate::config::RemoteStorageConfig {
            storage: crate::config::RemoteStorageKind::OBS(test_config(None)),
            timeout: crate::config::RemoteStorageConfig::DEFAULT_TIMEOUT,
            small_timeout: crate::config::RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT,
        };
        let storage = crate::GenericRemoteStorage::from_config(&config)
            .await
            .expect("an OBS config with Pod Identity credentials must construct");

        assert!(matches!(storage, crate::GenericRemoteStorage::OBS(_)));
        assert_eq!(storage.bucket_name(), Some(TEST_BUCKET));
        assert_logged(&events, "credential source: pod-identity");
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn unreliable_wrapper_wraps_an_obs_storage() {
        let inner: crate::GenericRemoteStorage =
            crate::GenericRemoteStorage::OBS(Arc::new(test_bucket()));
        let wrapped = crate::UnreliableWrapper::new(inner, 1, 0);
        assert_eq!(wrapped.max_keys_per_delete(), 1000);
    }
}
