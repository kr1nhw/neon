use std::fmt::Debug;
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::time::Duration;

use aws_sdk_s3::types::StorageClass;
use camino::Utf8PathBuf;
use serde::{Deserialize, Serialize};

use crate::{
    DEFAULT_MAX_KEYS_PER_LIST_RESPONSE, DEFAULT_REMOTE_STORAGE_AZURE_CONCURRENCY_LIMIT,
    DEFAULT_REMOTE_STORAGE_LOCALFS_CONCURRENCY_LIMIT, DEFAULT_REMOTE_STORAGE_OBS_CONCURRENCY_LIMIT,
    DEFAULT_REMOTE_STORAGE_S3_CONCURRENCY_LIMIT, MAX_KEYS_PER_DELETE_OBS,
};

/// External backup storage configuration, enough for creating a client for that storage.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RemoteStorageConfig {
    /// The storage connection configuration.
    #[serde(flatten)]
    pub storage: RemoteStorageKind,
    /// A common timeout enforced for all requests after concurrency limiter permit has been
    /// acquired.
    #[serde(
        with = "humantime_serde",
        default = "default_timeout",
        skip_serializing_if = "is_default_timeout"
    )]
    pub timeout: Duration,
    /// Alternative timeout used for metadata objects which are expected to be small
    #[serde(
        with = "humantime_serde",
        default = "default_small_timeout",
        skip_serializing_if = "is_default_small_timeout"
    )]
    pub small_timeout: Duration,
}

impl RemoteStorageKind {
    pub fn bucket_name(&self) -> Option<&str> {
        match self {
            RemoteStorageKind::LocalFs { .. } => None,
            RemoteStorageKind::AwsS3(config) => Some(&config.bucket_name),
            RemoteStorageKind::AzureContainer(config) => Some(&config.container_name),
            RemoteStorageKind::GCS(config) => Some(&config.bucket_name),
            RemoteStorageKind::OBS(config) => Some(&config.bucket_name),
        }
    }
}

impl RemoteStorageConfig {
    /// Helper to fetch the configured concurrency limit.
    pub fn concurrency_limit(&self) -> usize {
        match &self.storage {
            RemoteStorageKind::LocalFs { .. } => DEFAULT_REMOTE_STORAGE_LOCALFS_CONCURRENCY_LIMIT,
            RemoteStorageKind::AwsS3(c) => c.concurrency_limit.into(),
            RemoteStorageKind::GCS(c) => c.concurrency_limit.into(),
            RemoteStorageKind::AzureContainer(c) => c.concurrency_limit.into(),
            RemoteStorageKind::OBS(c) => c.concurrency_limit.into(),
        }
    }
}

fn default_timeout() -> Duration {
    RemoteStorageConfig::DEFAULT_TIMEOUT
}

fn default_small_timeout() -> Duration {
    RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
}

fn is_default_timeout(d: &Duration) -> bool {
    *d == RemoteStorageConfig::DEFAULT_TIMEOUT
}

fn is_default_small_timeout(d: &Duration) -> bool {
    *d == RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
}

/// A kind of a remote storage to connect to, with its connection configuration.
///
/// Deserialization uses field-based dispatch (not enum variant order): each storage type
/// has a unique discriminating field that determines which variant to deserialize.
/// This avoids the ambiguity of `#[serde(untagged)]` where `S3Config` (with optional
/// `endpoint` and no `deny_unknown_fields`) would match OBS input.
///
/// Discriminating fields:
/// - `local_path` → `LocalFs`
/// - `obs_endpoint` → `OBS`
/// - `container_name` → `AzureContainer`
/// - `bucket_name` + `bucket_region` → `AwsS3`
/// - `bucket_name` (no `bucket_region`) → `GCS`
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RemoteStorageKind {
    /// Storage based on local file system.
    /// Specify a root folder to place all stored files into.
    LocalFs { local_path: Utf8PathBuf },

    /// Huawei Cloud OBS based storage, storing all files in the OBS bucket
    /// specified by the config.
    OBS(ObsConfig),

    /// AWS S3 based storage, storing all files in the S3 bucket
    /// specified by the config
    AwsS3(S3Config),
    /// Azure Blob based storage, storing all files in the container
    /// specified by the config
    AzureContainer(AzureConfig),
    /// Google Cloud based storage, storing all files in the GCS bucket
    /// specified by the config
    GCS(GCSConfig),
}

impl<'de> Deserialize<'de> for RemoteStorageKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;

        // Deserialize to a generic value first so we can inspect fields and
        // dispatch deterministically, without relying on enum variant order.
        let value = serde_json::Value::deserialize(deserializer)?;

        // Check for discriminating fields without keeping a borrow alive,
        // so `value` can be moved into the chosen branch.
        let has_local_path = value.get("local_path").is_some();
        let has_obs_endpoint = value.get("obs_endpoint").is_some();
        let has_container_name = value.get("container_name").is_some();
        let has_bucket_name = value.get("bucket_name").is_some();
        let has_bucket_region = value.get("bucket_region").is_some();

        if has_local_path {
            let local_path: Utf8PathBuf = serde_json::from_value(
                value.get("local_path").cloned().unwrap_or_default(),
            )
            .map_err(|e| D::Error::custom(format!("invalid local_path: {e}")))?;
            Ok(RemoteStorageKind::LocalFs { local_path })
        } else if has_obs_endpoint {
            let config: ObsConfig = serde_json::from_value(value)
                .map_err(|e| D::Error::custom(format!("invalid OBS config: {e}")))?;
            Ok(RemoteStorageKind::OBS(config))
        } else if has_container_name {
            let config: AzureConfig = serde_json::from_value(value)
                .map_err(|e| D::Error::custom(format!("invalid Azure config: {e}")))?;
            Ok(RemoteStorageKind::AzureContainer(config))
        } else if has_bucket_name {
            // Both S3 and GCS have bucket_name.
            // S3 requires bucket_region; GCS does not have bucket_region.
            if has_bucket_region {
                let config: S3Config = serde_json::from_value(value)
                    .map_err(|e| D::Error::custom(format!("invalid S3 config: {e}")))?;
                Ok(RemoteStorageKind::AwsS3(config))
            } else {
                let config: GCSConfig = serde_json::from_value(value)
                    .map_err(|e| D::Error::custom(format!("invalid GCS config: {e}")))?;
                Ok(RemoteStorageKind::GCS(config))
            }
        } else {
            Err(D::Error::custom(
                "cannot determine remote storage type: missing discriminating field \
                 (expected one of: local_path, obs_endpoint, container_name, bucket_name)",
            ))
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type")]
/// Version of RemoteStorageKind which deserializes with type: LocalFs | AwsS3 | AzureContainer
/// Needed for endpoint storage service
pub enum TypedRemoteStorageKind {
    LocalFs { local_path: Utf8PathBuf },
    AwsS3(S3Config),
    AzureContainer(AzureConfig),
    OBS(ObsConfig),
}

impl From<TypedRemoteStorageKind> for RemoteStorageKind {
    fn from(value: TypedRemoteStorageKind) -> Self {
        match value {
            TypedRemoteStorageKind::LocalFs { local_path } => {
                RemoteStorageKind::LocalFs { local_path }
            }
            TypedRemoteStorageKind::AwsS3(v) => RemoteStorageKind::AwsS3(v),
            TypedRemoteStorageKind::AzureContainer(v) => RemoteStorageKind::AzureContainer(v),
            TypedRemoteStorageKind::OBS(v) => RemoteStorageKind::OBS(v),
        }
    }
}

/// AWS S3 bucket coordinates and access credentials to manage the bucket contents (read and write).
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct S3Config {
    /// Name of the bucket to connect to.
    pub bucket_name: String,
    /// The region where the bucket is located at.
    pub bucket_region: String,
    /// A "subfolder" in the bucket, to use the same bucket separately by multiple remote storage users at once.
    pub prefix_in_bucket: Option<String>,
    /// A base URL to send S3 requests to.
    /// By default, the endpoint is derived from a region name, assuming it's
    /// an AWS S3 region name, erroring on wrong region name.
    /// Endpoint provides a way to support other S3 flavors and their regions.
    ///
    /// Example: `http://127.0.0.1:5000`
    pub endpoint: Option<String>,
    /// AWS S3 has various limits on its API calls, we need not to exceed those.
    /// See [`DEFAULT_REMOTE_STORAGE_S3_CONCURRENCY_LIMIT`] for more details.
    #[serde(default = "default_remote_storage_s3_concurrency_limit")]
    pub concurrency_limit: NonZeroUsize,
    #[serde(default = "default_max_keys_per_list_response")]
    pub max_keys_per_list_response: Option<i32>,
    #[serde(
        deserialize_with = "deserialize_storage_class",
        serialize_with = "serialize_storage_class",
        default
    )]
    pub upload_storage_class: Option<StorageClass>,
}

fn default_remote_storage_s3_concurrency_limit() -> NonZeroUsize {
    DEFAULT_REMOTE_STORAGE_S3_CONCURRENCY_LIMIT
        .try_into()
        .unwrap()
}

fn default_max_keys_per_list_response() -> Option<i32> {
    DEFAULT_MAX_KEYS_PER_LIST_RESPONSE
}

fn default_azure_conn_pool_size() -> usize {
    // By default, the Azure SDK does no connection pooling, due to historic reports of hard-to-reproduce issues
    // (https://github.com/hyperium/hyper/issues/2312)
    //
    // However, using connection pooling is important to avoid exhausting client ports when
    // doing huge numbers of requests (https://github.com/neondatabase/cloud/issues/20971)
    //
    // We therefore enable a modest pool size by default: this may be configured to zero if
    // issues like the alleged upstream hyper issue appear.
    8
}

impl Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("bucket_name", &self.bucket_name)
            .field("bucket_region", &self.bucket_region)
            .field("prefix_in_bucket", &self.prefix_in_bucket)
            .field("concurrency_limit", &self.concurrency_limit)
            .field(
                "max_keys_per_list_response",
                &self.max_keys_per_list_response,
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct GCSConfig {
    /// Name of the bucket to connect to.
    pub bucket_name: String,
    /// A "subfolder" in the bucket, to use the same bucket separately by multiple remote storage users at once.
    pub prefix_in_bucket: Option<String>,
    #[serde(default = "default_remote_storage_s3_concurrency_limit")]
    pub concurrency_limit: NonZeroUsize,
    #[serde(default = "default_max_keys_per_list_response")]
    pub max_keys_per_list_response: Option<i32>,
}

impl Debug for GCSConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GCSConfig")
            .field("bucket_name", &self.bucket_name)
            .field("prefix_in_bucket", &self.prefix_in_bucket)
            .field("concurrency_limit", &self.concurrency_limit)
            .field(
                "max_keys_per_list_response",
                &self.max_keys_per_list_response,
            )
            .finish()
    }
}

/// Huawei Cloud OBS bucket coordinates and access credentials to manage the bucket contents (read and write).
///
/// Credentials (AK/SK) are NOT stored in this struct; they are read from environment variables
/// `OBS_ACCESS_KEY_ID`, `OBS_SECRET_ACCESS_KEY`, and optionally `OBS_SECURITY_TOKEN` at runtime,
/// following the same convention as S3 (AWS SDK chain) and GCS (GOOGLE_APPLICATION_CREDENTIALS).
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ObsConfig {
    /// Name of the OBS bucket to connect to.
    pub bucket_name: String,
    /// OBS endpoint, e.g. "obs.cn-north-4.myhuaweicloud.com".
    /// Required: OBS does not support region-to-endpoint derivation like AWS S3.
    ///
    /// Serialized as `obs_endpoint` in config to disambiguate from S3's optional `endpoint` field.
    /// The custom `Deserialize` impl on `RemoteStorageKind` uses `obs_endpoint` as the
    /// discriminating field to route to the `OBS` variant.
    #[serde(rename = "obs_endpoint")]
    pub endpoint: String,
    /// The region where the bucket is located, e.g. "cn-north-4".
    pub bucket_region: String,
    /// A "subfolder" in the bucket, to use the same bucket separately by multiple remote storage users at once.
    pub prefix_in_bucket: Option<String>,
    /// OBS has various limits on its API calls, we need not to exceed those.
    /// See [`DEFAULT_REMOTE_STORAGE_OBS_CONCURRENCY_LIMIT`] for more details.
    #[serde(default = "default_remote_storage_obs_concurrency_limit")]
    pub concurrency_limit: NonZeroUsize,
    #[serde(default = "default_max_keys_per_list_response")]
    pub max_keys_per_list_response: Option<i32>,
    /// Maximum number of keys per batch delete request. OBS supports up to 1000.
    #[serde(default = "default_obs_max_keys_per_delete")]
    pub max_keys_per_delete: usize,
    /// Maximum keys per single list request (page size). OBS default is 1000.
    #[serde(default = "default_obs_list_max_keys")]
    pub max_keys_per_list: i32,
}

fn default_remote_storage_obs_concurrency_limit() -> NonZeroUsize {
    NonZeroUsize::new(DEFAULT_REMOTE_STORAGE_OBS_CONCURRENCY_LIMIT).unwrap()
}

fn default_obs_max_keys_per_delete() -> usize {
    MAX_KEYS_PER_DELETE_OBS
}

fn default_obs_list_max_keys() -> i32 {
    1000
}

impl Debug for ObsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObsConfig")
            .field("bucket_name", &self.bucket_name)
            .field("endpoint", &self.endpoint)
            .field("bucket_region", &self.bucket_region)
            .field("prefix_in_bucket", &self.prefix_in_bucket)
            .field("concurrency_limit", &self.concurrency_limit)
            .field(
                "max_keys_per_list_response",
                &self.max_keys_per_list_response,
            )
            .field("max_keys_per_delete", &self.max_keys_per_delete)
            .field("max_keys_per_list", &self.max_keys_per_list)
            .finish()
    }
}

/// Azure  bucket coordinates and access credentials to manage the bucket contents (read and write).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureConfig {
    /// Name of the container to connect to.
    pub container_name: String,
    /// Name of the storage account the container is inside of
    pub storage_account: Option<String>,
    /// The region where the bucket is located at.
    pub container_region: String,
    /// A "subfolder" in the container, to use the same container separately by multiple remote storage users at once.
    pub prefix_in_container: Option<String>,
    /// Azure has various limits on its API calls, we need not to exceed those.
    /// See [`DEFAULT_REMOTE_STORAGE_AZURE_CONCURRENCY_LIMIT`] for more details.
    #[serde(default = "default_remote_storage_azure_concurrency_limit")]
    pub concurrency_limit: NonZeroUsize,
    #[serde(default = "default_max_keys_per_list_response")]
    pub max_keys_per_list_response: Option<i32>,
    #[serde(default = "default_azure_conn_pool_size")]
    pub conn_pool_size: usize,
    /* BEGIN_HADRON */
    #[serde(default = "default_azure_put_block_size_mb")]
    pub put_block_size_mb: Option<usize>,
    /* END_HADRON */
}

/* BEGIN_HADRON */
fn default_azure_put_block_size_mb() -> Option<usize> {
    // Disable parallel upload by default.
    Some(0)
}
/* END_HADRON */

fn default_remote_storage_azure_concurrency_limit() -> NonZeroUsize {
    NonZeroUsize::new(DEFAULT_REMOTE_STORAGE_AZURE_CONCURRENCY_LIMIT).unwrap()
}

impl Debug for AzureConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureConfig")
            .field("bucket_name", &self.container_name)
            .field("storage_account", &self.storage_account)
            .field("bucket_region", &self.container_region)
            .field("prefix_in_container", &self.prefix_in_container)
            .field("concurrency_limit", &self.concurrency_limit)
            .field(
                "max_keys_per_list_response",
                &self.max_keys_per_list_response,
            )
            /* BEGIN_HADRON */
            .field("put_block_size_mb", &self.put_block_size_mb)
            /* END_HADRON */
            .finish()
    }
}

fn deserialize_storage_class<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<StorageClass>, D::Error> {
    Option::<String>::deserialize(deserializer).and_then(|s| {
        if let Some(s) = s {
            use serde::de::Error;
            let storage_class = StorageClass::from_str(&s).expect("infallible");
            #[allow(deprecated)]
            if matches!(storage_class, StorageClass::Unknown(_)) {
                return Err(D::Error::custom(format!(
                    "Specified storage class unknown to SDK: '{s}'. Allowed values: {:?}",
                    StorageClass::values()
                )));
            }
            Ok(Some(storage_class))
        } else {
            Ok(None)
        }
    })
}

fn serialize_storage_class<S: serde::Serializer>(
    val: &Option<StorageClass>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let val = val.as_ref().map(StorageClass::as_str);
    Option::<&str>::serialize(&val, serializer)
}

impl RemoteStorageConfig {
    pub const DEFAULT_TIMEOUT: Duration = std::time::Duration::from_secs(120);
    pub const DEFAULT_SMALL_TIMEOUT: Duration = std::time::Duration::from_secs(30);

    pub fn from_toml(toml: &toml_edit::Item) -> anyhow::Result<RemoteStorageConfig> {
        Ok(utils::toml_edit_ext::deserialize_item(toml)?)
    }

    pub fn from_toml_str(input: &str) -> anyhow::Result<RemoteStorageConfig> {
        let toml_document = toml_edit::DocumentMut::from_str(input)?;
        if let Some(item) = toml_document.get("remote_storage") {
            return Self::from_toml(item);
        }
        Self::from_toml(toml_document.as_item())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> anyhow::Result<RemoteStorageConfig> {
        RemoteStorageConfig::from_toml_str(input)
    }

    #[test]
    fn parse_localfs_config_with_timeout() {
        let input = "local_path = '.'
timeout = '5s'";

        let config = parse(input).unwrap();

        assert_eq!(
            config,
            RemoteStorageConfig {
                storage: RemoteStorageKind::LocalFs {
                    local_path: Utf8PathBuf::from(".")
                },
                timeout: Duration::from_secs(5),
                small_timeout: RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
            }
        );
    }

    #[test]
    fn test_gcs_parsing() {
        let toml = "\
    bucket_name = 'foo-bar'
    prefix_in_bucket = 'pageserver/'
    ";

        let config = parse(toml).unwrap();

        assert_eq!(
            config,
            RemoteStorageConfig {
                storage: RemoteStorageKind::GCS(GCSConfig {
                    bucket_name: "foo-bar".into(),
                    prefix_in_bucket: Some("pageserver/".into()),
                    max_keys_per_list_response: DEFAULT_MAX_KEYS_PER_LIST_RESPONSE,
                    concurrency_limit: std::num::NonZero::new(100).unwrap(),
                }),
                timeout: Duration::from_secs(120),
                small_timeout: RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
            }
        );
    }

    #[test]
    fn test_s3_parsing() {
        let toml = "\
    bucket_name = 'foo-bar'
    bucket_region = 'eu-central-1'
    upload_storage_class = 'INTELLIGENT_TIERING'
    timeout = '7s'
    ";

        let config = parse(toml).unwrap();

        assert_eq!(
            config,
            RemoteStorageConfig {
                storage: RemoteStorageKind::AwsS3(S3Config {
                    bucket_name: "foo-bar".into(),
                    bucket_region: "eu-central-1".into(),
                    prefix_in_bucket: None,
                    endpoint: None,
                    concurrency_limit: default_remote_storage_s3_concurrency_limit(),
                    max_keys_per_list_response: DEFAULT_MAX_KEYS_PER_LIST_RESPONSE,
                    upload_storage_class: Some(StorageClass::IntelligentTiering),
                }),
                timeout: Duration::from_secs(7),
                small_timeout: RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
            }
        );
    }

    #[test]
    fn test_storage_class_serde_roundtrip() {
        let classes = [
            None,
            Some(StorageClass::Standard),
            Some(StorageClass::IntelligentTiering),
        ];
        for class in classes {
            #[derive(Serialize, Deserialize)]
            struct Wrapper {
                #[serde(
                    deserialize_with = "deserialize_storage_class",
                    serialize_with = "serialize_storage_class"
                )]
                class: Option<StorageClass>,
            }
            let wrapped = Wrapper {
                class: class.clone(),
            };
            let serialized = serde_json::to_string(&wrapped).unwrap();
            let deserialized: Wrapper = serde_json::from_str(&serialized).unwrap();
            assert_eq!(class, deserialized.class);
        }
    }

    #[test]
    fn test_azure_parsing() {
        let toml = "\
    container_name = 'foo-bar'
    container_region = 'westeurope'
    upload_storage_class = 'INTELLIGENT_TIERING'
    timeout = '7s'
    conn_pool_size = 8
    put_block_size_mb = 1024
    ";

        let config = parse(toml).unwrap();

        assert_eq!(
            config,
            RemoteStorageConfig {
                storage: RemoteStorageKind::AzureContainer(AzureConfig {
                    container_name: "foo-bar".into(),
                    storage_account: None,
                    container_region: "westeurope".into(),
                    prefix_in_container: None,
                    concurrency_limit: default_remote_storage_azure_concurrency_limit(),
                    max_keys_per_list_response: DEFAULT_MAX_KEYS_PER_LIST_RESPONSE,
                    conn_pool_size: 8,
                    /* BEGIN_HADRON */
                    put_block_size_mb: Some(1024),
                    /* END_HADRON */
                }),
                timeout: Duration::from_secs(7),
                small_timeout: RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
            }
        );
    }

    #[test]
    fn test_obs_parsing() {
        let toml = "\
    bucket_name = 'foo-bar'
    obs_endpoint = 'obs.cn-north-4.myhuaweicloud.com'
    bucket_region = 'cn-north-4'
    prefix_in_bucket = 'pageserver/'
    ";

        let config = parse(toml).unwrap();

        assert_eq!(
            config,
            RemoteStorageConfig {
                storage: RemoteStorageKind::OBS(ObsConfig {
                    bucket_name: "foo-bar".into(),
                    endpoint: "obs.cn-north-4.myhuaweicloud.com".into(),
                    bucket_region: "cn-north-4".into(),
                    prefix_in_bucket: Some("pageserver/".into()),
                    concurrency_limit: default_remote_storage_obs_concurrency_limit(),
                    max_keys_per_list_response: DEFAULT_MAX_KEYS_PER_LIST_RESPONSE,
                    max_keys_per_delete: MAX_KEYS_PER_DELETE_OBS,
                    max_keys_per_list: 1000,
                }),
                timeout: Duration::from_secs(120),
                small_timeout: RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT
            }
        );
    }

    /// An [`ObsConfig`] whose every field differs from the defaults, so the
    /// assertions below can tell the fields apart.
    fn obs_config() -> ObsConfig {
        ObsConfig {
            bucket_name: "obs-bucket".to_string(),
            endpoint: "obs.cn-north-4.myhuaweicloud.com".to_string(),
            bucket_region: "cn-north-4".to_string(),
            prefix_in_bucket: Some("pageserver".to_string()),
            concurrency_limit: NonZeroUsize::new(11).expect("11 is not zero"),
            max_keys_per_list_response: Some(42),
            max_keys_per_delete: 7,
            max_keys_per_list: 3,
        }
    }

    fn obs_remote_storage_config() -> RemoteStorageConfig {
        RemoteStorageConfig {
            storage: RemoteStorageKind::OBS(obs_config()),
            timeout: RemoteStorageConfig::DEFAULT_TIMEOUT,
            small_timeout: RemoteStorageConfig::DEFAULT_SMALL_TIMEOUT,
        }
    }

    #[test]
    fn remote_storage_kind_reports_the_obs_bucket_name() {
        assert_eq!(
            RemoteStorageKind::OBS(obs_config()).bucket_name(),
            Some("obs-bucket")
        );
    }

    #[test]
    fn remote_storage_config_reports_the_obs_concurrency_limit() {
        assert_eq!(obs_remote_storage_config().concurrency_limit(), 11);
    }

    #[test]
    fn parse_reports_a_missing_discriminating_field() {
        let error = parse("timeout = '5s'")
            .expect_err("a configuration without any storage kind must be rejected");

        let rendered = format!("{error:#}");
        assert!(
            rendered.contains(
                "cannot determine remote storage type: missing discriminating field \
                 (expected one of: local_path, obs_endpoint, container_name, bucket_name)"
            ),
            "unexpected error: {rendered}"
        );
    }

    #[test]
    fn typed_remote_storage_kind_converts_an_obs_config() {
        let typed = TypedRemoteStorageKind::OBS(obs_config());

        let kind: RemoteStorageKind = typed.into();

        assert_eq!(kind, RemoteStorageKind::OBS(obs_config()));
    }

    #[test]
    fn obs_config_serializes_the_endpoint_under_its_config_name() {
        let value = serde_json::to_value(obs_config()).expect("an OBS config must serialize");

        let object = value
            .as_object()
            .expect("an OBS config must serialize to a JSON object");
        assert_eq!(
            object
                .get("obs_endpoint")
                .and_then(|endpoint| endpoint.as_str()),
            Some("obs.cn-north-4.myhuaweicloud.com")
        );
        assert!(
            !object.contains_key("endpoint"),
            "the endpoint must be serialized as `obs_endpoint`, got {object:?}"
        );
    }

    #[test]
    fn obs_config_debug_prints_every_field() {
        let rendered = format!("{:?}", obs_config());

        assert_eq!(
            rendered,
            "ObsConfig { bucket_name: \"obs-bucket\", \
             endpoint: \"obs.cn-north-4.myhuaweicloud.com\", \
             bucket_region: \"cn-north-4\", \
             prefix_in_bucket: Some(\"pageserver\"), \
             concurrency_limit: 11, \
             max_keys_per_list_response: Some(42), \
             max_keys_per_delete: 7, \
             max_keys_per_list: 3 }"
        );
    }

    #[test]
    fn obs_config_debug_prints_absent_optional_fields() {
        let config = ObsConfig {
            prefix_in_bucket: None,
            max_keys_per_list_response: None,
            ..obs_config()
        };

        let rendered = format!("{config:?}");

        assert!(
            rendered.contains("prefix_in_bucket: None, concurrency_limit: 11"),
            "unexpected Debug output: {rendered}"
        );
        assert!(
            rendered.contains("max_keys_per_list_response: None, max_keys_per_delete: 7"),
            "unexpected Debug output: {rendered}"
        );
    }
}
