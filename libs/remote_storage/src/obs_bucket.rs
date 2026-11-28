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

    /// Build the virtual-hosted-style URL: `https://{bucket}.{endpoint}/{key}`
    fn object_url(&self, key: &str) -> anyhow::Result<Url> {
        let base = format!("https://{}.{}", self.bucket_name, self.endpoint);
        let mut url = Url::parse(&base)?;
        // Use set_path so reqwest/url percent-encodes unsafe characters in the path,
        // while keeping '/' as a path separator.
        url.set_path(key);
        Ok(url)
    }

    /// Build the URL for a bucket-level operation (list, batch delete): `https://{bucket}.{endpoint}/`
    fn bucket_url(&self) -> anyhow::Result<Url> {
        let base = format!("https://{}.{}", self.bucket_name, self.endpoint);
        let url = Url::parse(&base)?;
        Ok(url)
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
    use super::{xml_escape, ObsCredentials, PodIdentityResponse, should_refresh};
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
}
