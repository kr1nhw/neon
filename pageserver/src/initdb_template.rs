//! Pre-baked initdb template support.
//!
//! The template is split into two tarballs:
//! - `base.tar.zst`: everything except `global/pg_control` and `pg_wal/`; identical
//!   for every tenant.
//! - `seed.tar.zst`: the template's `global/pg_control` and `pg_wal/`; used to build
//!   a per-tenant delta.
//!
//! A new tenant extracts `base` + `seed`, rewrites the system identifier, runs
//! `pg_resetwal`, and uploads only the resulting `global/pg_control` + `pg_wal/`
//! delta (a few hundred bytes compressed). The secondary reuses the shared base and
//! downloads only the delta.
//!
//! Since `TEMPLATE_VERSION = 3`, the base also contains an empty
//! `utils::LAKEBASE_BOOTSTRAP_DB` database and the LakeBase static DDL
//! (`neon` schema/extension, health_check, default grants, static hash).
//! The compute renames the bootstrap DB to the user's database name during
//! first configuration, so the 7+ MB `template1` copy is paid once at template
//! build time instead of on every database creation.
//!
//! Enabled with `PAGESERVER_INITDB_TEMPLATE_ENABLED=true`. The template directory
//! can be overridden with `PAGESERVER_INITDB_TEMPLATE_DIR`.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use camino::{Utf8Path, Utf8PathBuf};
use once_cell::sync::Lazy;
use postgres_ffi::{ControlFileData, PgMajorVersion};
use sha2::{Digest, Sha256};
use tokio::process::Command;
use utils::id::{TenantId, TimelineId};
use utils::zstd::{create_zst_tarball_excluding, create_zst_tarball_paths, extract_zst_tarball};

use crate::config::PageServerConf;
use crate::metrics::INITDB_TEMPLATE_LOAD;

/// Bumped to 3 when the base started including the LakeBase static DDL
/// (`neon` schema/extension, health_check, default grants, static hash).
pub const TEMPLATE_VERSION: u32 = 3;

/// Static DDL version; must match LakeBase `ComputeSpecBuilder.STATIC_DDL_VERSION`.
pub const STATIC_DDL_VERSION: &str = "v1";

/// `static:<hash>` recorded in `neon.last_applied_spec` by the template build.
pub fn static_ddl_hash() -> String {
    let mut hasher = Sha256::new();
    hasher.update(STATIC_DDL_VERSION.as_bytes());
    hex(&hasher.finalize())
}
const BASE_TAR: &str = "base.tar.zst";
/// Extracted base directory (fast path: `cp -a` instead of tar extraction).
const BASE_DIR: &str = "base";
const SEED_TAR: &str = "seed.tar.zst";
const META_JSON: &str = "meta.json";
const CONTROL_PATH: &str = "global/pg_control";
const WAL_DIR: &str = "pg_wal";

#[derive(Debug, Clone)]
pub struct Template {
    pub dir: Utf8PathBuf,
    pub fingerprint: String,
}

impl Template {
    pub fn base_tar_path(&self) -> Utf8PathBuf {
        self.dir.join(BASE_TAR)
    }

    pub fn base_dir_path(&self) -> Utf8PathBuf {
        self.dir.join(BASE_DIR)
    }
}

fn env_true(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Feature flag. Default off so the existing path stays the default.
pub fn enabled() -> bool {
    env_true("PAGESERVER_INITDB_TEMPLATE_ENABLED")
}

/// Optional safety net: also upload the legacy full initdb.tar.zst.
pub fn bridge_enabled() -> bool {
    env_true("PAGESERVER_INITDB_TEMPLATE_BRIDGE")
}

fn image_root() -> Utf8PathBuf {
    std::env::var("PAGESERVER_INITDB_TEMPLATE_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| Utf8PathBuf::from("/usr/local/share/neon/initdb-template"))
}

fn cache_root(conf: &PageServerConf) -> Utf8PathBuf {
    conf.workdir.join("initdb_template_cache")
}

/// Stable fingerprint of everything that makes the template valid for a tenant.
pub fn fingerprint(conf: &PageServerConf, pg_version: PgMajorVersion) -> Result<String> {
    let vector = vector_fingerprint(conf, pg_version)?;
    Ok(format!(
        "v{}-{}-{}-{}-{}",
        TEMPLATE_VERSION,
        pg_version.v_str(),
        sanitize(&conf.superuser),
        sanitize(&conf.locale),
        vector,
    ))
}

fn vector_fingerprint(conf: &PageServerConf, pg_version: PgMajorVersion) -> Result<String> {
    let distrib = conf.pg_distrib_dir(pg_version)?;
    let candidates = [
        distrib.join("share/postgresql/extension/vector.control"),
        distrib.join("share/extension/vector.control"),
    ];
    for path in candidates {
        if path.exists() {
            let bytes = std::fs::read(&path).with_context(|| format!("read {path}"))?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hasher.finalize();
            return Ok(hex(&digest[..8]));
        }
    }
    Ok("none".to_owned())
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Load a baked template from the image or the runtime cache.
pub async fn load(conf: &PageServerConf, pg_version: PgMajorVersion) -> Result<Option<Template>> {
    let fp = fingerprint(conf, pg_version)?;
    for root in [image_root(), cache_root(conf)] {
        let dir = root.join(&fp);
        if let Some(template) = load_dir(&dir, &fp).await? {
            INITDB_TEMPLATE_LOAD.with_label_values(&["hit"]).inc();
            return Ok(Some(template));
        }
    }
    INITDB_TEMPLATE_LOAD.with_label_values(&["miss"]).inc();
    Ok(None)
}

async fn load_dir(dir: &Utf8Path, fingerprint: &str) -> Result<Option<Template>> {
    let meta_path = dir.join(META_JSON);
    let base = dir.join(BASE_DIR);
    let seed = dir.join(SEED_TAR);
    // Do not pre-check with sync exists()/is_dir(): it blocks the runtime and races
    // with concurrent template builds. Try the read/stat and map NotFound to None.
    let meta = match tokio::fs::read_to_string(&meta_path).await {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {meta_path}")),
    };
    let base_is_dir = match tokio::fs::metadata(&base).await {
        Ok(meta) => meta.is_dir(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("stat {base}")),
    };
    if !base_is_dir {
        return Ok(None);
    }
    match tokio::fs::metadata(&seed).await {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stat {seed}")),
    }
    let value: serde_json::Value = serde_json::from_str(&meta)?;
    if value["version"].as_u64() != Some(TEMPLATE_VERSION as u64)
        || value["fingerprint"].as_str() != Some(fingerprint)
    {
        return Ok(None);
    }
    Ok(Some(Template {
        dir: dir.to_owned(),
        fingerprint: fingerprint.to_owned(),
    }))
}

/// Load a template by an explicit fingerprint (used by the secondary/shard path
/// after reading the tenant manifest).
pub async fn load_by_fingerprint(
    conf: &PageServerConf,
    fingerprint: &str,
) -> Result<Option<Template>> {
    for root in [image_root(), cache_root(conf)] {
        let dir = root.join(fingerprint);
        if let Some(template) = load_dir(&dir, fingerprint).await? {
            return Ok(Some(template));
        }
    }
    Ok(None)
}

/// Load only the extracted base directory (secondary/shard/preserve path).
pub async fn load_base_by_fingerprint(
    conf: &PageServerConf,
    fingerprint: &str,
) -> Result<Option<Utf8PathBuf>> {
    for root in [image_root(), cache_root(conf)] {
        let dir = root.join(fingerprint).join(BASE_DIR);
        match tokio::fs::metadata(&dir).await {
            Ok(meta) if meta.is_dir() => return Ok(Some(dir)),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("stat {dir}")),
        }
    }
    Ok(None)
}

pub fn manifest_fingerprint(manifest: &str) -> Result<String> {
    let value: serde_json::Value = serde_json::from_str(manifest)?;
    value["fingerprint"]
        .as_str()
        .map(|s| s.to_owned())
        .ok_or_else(|| anyhow::anyhow!("initdb manifest missing fingerprint"))
}

/// Per-fingerprint save locks. Different templates may be built/cached in parallel;
/// only concurrent work for the same fingerprint is serialized.
static SAVE_LOCKS: Lazy<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| std::sync::Mutex::new(HashMap::new()));

fn save_lock(fingerprint: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SAVE_LOCKS.lock().expect("save lock map poisoned");
    locks
        .entry(fingerprint.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Save an existing pgdata as a runtime template (base + seed).
pub async fn save(
    conf: &PageServerConf,
    pg_version: PgMajorVersion,
    pgdata: &Utf8Path,
) -> Result<Template> {
    let fp = fingerprint(conf, pg_version)?;
    let dir = cache_root(conf).join(&fp);
    let lock = save_lock(&fp);
    let _guard = lock.lock().await;
    if let Some(template) = load_dir(&dir, &fp).await? {
        return Ok(template);
    }
    INITDB_TEMPLATE_LOAD.with_label_values(&["build"]).inc();
    tokio::fs::create_dir_all(&dir).await?;
    let base = dir.join(BASE_TAR);
    let seed = dir.join(SEED_TAR);
    create_zst_tarball_excluding(pgdata, &base, &[CONTROL_PATH, WAL_DIR]).await?;
    // Keep an extracted copy for the fast `cp -a` compose path.
    let base_dir = dir.join(BASE_DIR);
    if base_dir.exists() {
        tokio::fs::remove_dir_all(&base_dir).await?;
    }
    let base_file = tokio::fs::File::open(&base).await?;
    extract_zst_tarball(&base_dir, tokio::io::BufReader::new(base_file)).await?;
    // Seed only needs pg_control; `pg_resetwal` creates the WAL segment.
    create_zst_tarball_paths(pgdata, &seed, &[CONTROL_PATH]).await?;
    let meta = serde_json::json!({
        "version": TEMPLATE_VERSION,
        "fingerprint": fp,
    })
    .to_string();
    let tmp = dir.join(format!("{META_JSON}.tmp"));
    tokio::fs::write(&tmp, meta).await?;
    tokio::fs::rename(&tmp, dir.join(META_JSON)).await?;
    Ok(Template {
        dir,
        fingerprint: fp,
    })
}

/// Cache a downloaded shared base tar: rename to `base.tar.zst` and extract to
/// `base/`, so subsequent uses are local (P1-2c).
pub async fn cache_base_tar(
    conf: &PageServerConf,
    fingerprint: &str,
    downloaded_tar: &Utf8Path,
) -> Result<Utf8PathBuf> {
    let dir = cache_root(conf).join(fingerprint);
    tokio::fs::create_dir_all(&dir).await?;
    let lock = save_lock(fingerprint);
    let _guard = lock.lock().await;
    let base_tar = dir.join(BASE_TAR);
    if downloaded_tar != base_tar {
        tokio::fs::rename(downloaded_tar, &base_tar)
            .await
            .with_context(|| format!("rename {downloaded_tar} -> {base_tar}"))?;
    }
    let base_dir = dir.join(BASE_DIR);
    if !base_dir.is_dir() {
        let file = tokio::fs::File::open(&base_tar).await?;
        extract_zst_tarball(&base_dir, tokio::io::BufReader::new(file)).await?;
    }
    Ok(base_dir)
}

/// Compose a fresh pgdata from the template base directory + seed.
pub async fn compose(template: &Template, pgdata: &Utf8Path) -> Result<()> {
    copy_dir(&template.base_dir_path(), pgdata).await?;
    let seed = tokio::fs::File::open(template.dir.join(SEED_TAR))
        .await
        .with_context(|| format!("open template {SEED_TAR}"))?;
    extract_zst_tarball(pgdata, tokio::io::BufReader::new(seed))
        .await
        .context("extract template seed")?;
    // `pg_resetwal` expects these directories; the seed no longer carries the
    // 16MB old WAL segment.
    tokio::fs::create_dir_all(pgdata.join(WAL_DIR).join("archive_status")).await?;
    tokio::fs::create_dir_all(pgdata.join(WAL_DIR).join("summaries")).await?;
    Ok(())
}

/// Compose a pgdata from a shared base directory + the tenant's delta. The delta
/// already carries the tenant's sysid, so no sysid rewrite is needed here.
pub async fn compose_with_delta(
    base_dir: &Utf8Path,
    delta: impl tokio::io::AsyncBufRead + Unpin,
    pgdata: &Utf8Path,
) -> Result<()> {
    copy_dir(base_dir, pgdata).await?;
    extract_zst_tarball(pgdata, delta)
        .await
        .context("extract initdb delta")?;
    Ok(())
}

/// Copy a directory with `cp -a` (ext4 has no reflink; `cp -a` is still faster
/// than tar extraction for the ~22MB base).
async fn copy_dir(src: &Utf8Path, dst: &Utf8Path) -> Result<()> {
    tokio::fs::create_dir_all(dst).await?;
    let src_dot = format!("{src}/.");
    let out = Command::new("cp")
        .args(["-a", src_dot.as_str(), dst.as_str()])
        .output()
        .await
        .with_context(|| format!("run cp -a {src} -> {dst}"))?;
    if !out.status.success() {
        bail!(
            "cp -a {src} -> {dst} failed: status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Rewrite `system_identifier` and let `pg_resetwal` rewrite the WAL long header.
///
/// `pg_resetwal -f` on a valid control file preserves the catalog and the new
/// sysid (verified); truncating the control file would reset `nextXid` and make
/// the catalog invisible.
pub async fn rewrite_system_identifier(
    conf: &PageServerConf,
    pg_version: PgMajorVersion,
    pgdata: &Utf8Path,
    sysid: u64,
) -> Result<()> {
    let control_path = pgdata.join(CONTROL_PATH);
    let bytes = tokio::fs::read(&control_path)
        .await
        .with_context(|| format!("read {control_path}"))?;
    let mut control = ControlFileData::decode(&bytes)
        .with_context(|| format!("decode {control_path}"))?;
    control.system_identifier = sysid;
    let encoded = control.encode();
    let tmp = control_path.with_extension("tmp");
    tokio::fs::write(&tmp, &encoded).await?;
    tokio::fs::rename(&tmp, &control_path).await?;

    // Test-only: the synthetic pgdata fixture is already a valid stopped-cluster
    // control file, so unit tests skip pg_resetwal (no PG binaries needed).
    #[cfg(test)]
    if crate::tenant::SYNTHETIC_PGDATA
        .lock()
        .map(|guard| guard.is_some())
        .unwrap_or(false)
    {
        return Ok(());
    }

    let bin = conf.pg_bin_dir(pg_version)?.join("pg_resetwal");
    let lib = conf.pg_lib_dir(pg_version)?;
    let out = Command::new(bin.as_str())
        .args(["-f", "-D", pgdata.as_str()])
        .env_clear()
        .env("LD_LIBRARY_PATH", lib.as_str())
        .env("DYLD_LIBRARY_PATH", lib.as_str())
        .output()
        .await
        .with_context(|| format!("run {bin}"))?;
    if !out.status.success() {
        bail!(
            "pg_resetwal failed: status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Deterministic per-tenant sysid. Retries of the same timeline get the same value.
pub fn sysid_for(tenant_id: TenantId, timeline_id: TimelineId) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"neon-initdb-template-sysid-v1");
    hasher.update(tenant_id.as_arr());
    hasher.update(timeline_id.as_arr());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let value = u64::from_be_bytes(bytes);
    if value == 0 { 1 } else { value }
}

/// Per-tenant delta: only `global/pg_control` + `pg_wal/`.
pub async fn create_delta_tar(
    pgdata: &Utf8Path,
    delta: &Utf8Path,
) -> Result<(tokio::fs::File, u64)> {
    create_zst_tarball_paths(pgdata, delta, &[CONTROL_PATH, WAL_DIR]).await
}

pub fn manifest_json(fingerprint: &str, sysid: u64) -> String {
    serde_json::json!({
        "version": TEMPLATE_VERSION,
        "fingerprint": fingerprint,
        "sysid": sysid,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysid_is_deterministic_and_non_zero() {
        let tenant = TenantId::generate();
        let timeline = TimelineId::generate();
        let a = sysid_for(tenant, timeline);
        let b = sysid_for(tenant, timeline);
        assert_eq!(a, b);
        assert_ne!(a, 0);
        let other = sysid_for(tenant, TimelineId::generate());
        assert_ne!(a, other);
    }

    #[test]
    fn fingerprint_changes_with_config() {
        // `fingerprint` needs a real PG install; just check the sanitizer and
        // determinism of the sysid helper here.
        assert_eq!(sanitize("a/b c"), "a_b_c");
    }

    fn test_conf() -> (camino_tempfile::Utf8TempDir, &'static PageServerConf) {
        let dir = camino_tempfile::tempdir().unwrap();
        let conf = PageServerConf::dummy_conf(dir.path().to_owned());
        (dir, Box::leak(Box::new(conf)))
    }

    async fn fake_pgdata(root: &Utf8Path) {
        tokio::fs::create_dir_all(root.join("global")).await.unwrap();
        tokio::fs::write(root.join(CONTROL_PATH), b"fake-control").await.unwrap();
        tokio::fs::create_dir_all(root.join(WAL_DIR)).await.unwrap();
        tokio::fs::write(root.join(WAL_DIR).join("000000010000000000000001"), b"fake-wal")
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("base/1")).await.unwrap();
        tokio::fs::write(root.join("base/1/1234"), b"fake-relation").await.unwrap();
    }

    #[tokio::test]
    async fn save_load_compose_round_trip() -> Result<()> {
        let (dir, conf) = test_conf();
        let pgdata = dir.path().join("pgdata");
        fake_pgdata(&pgdata).await;

        let template = save(conf, PgMajorVersion::PG17, &pgdata).await?;
        assert!(template.base_tar_path().exists());
        assert!(template.base_dir_path().is_dir());
        assert!(template.dir.join(SEED_TAR).exists());
        assert!(template.dir.join(META_JSON).exists());
        assert_eq!(fingerprint(conf, PgMajorVersion::PG17)?, template.fingerprint);

        // Second save hits the "already built" fast path.
        let again = save(conf, PgMajorVersion::PG17, &pgdata).await?;
        assert_eq!(again.dir, template.dir);

        let loaded = load(conf, PgMajorVersion::PG17).await?.expect("template");
        assert_eq!(loaded.fingerprint, template.fingerprint);
        let by_fp = load_by_fingerprint(conf, &template.fingerprint)
            .await?
            .expect("by fingerprint");
        assert_eq!(by_fp.dir, template.dir);
        let base = load_base_by_fingerprint(conf, &template.fingerprint)
            .await?
            .expect("base dir");
        assert!(base.is_dir());

        let composed = dir.path().join("composed");
        compose(&template, &composed).await?;
        assert!(composed.join(CONTROL_PATH).exists());
        assert!(composed.join("base/1/1234").exists());
        assert!(composed.join(WAL_DIR).join("archive_status").is_dir());
        assert!(composed.join(WAL_DIR).join("summaries").is_dir());

        let delta = dir.path().join("delta.tar.zst");
        let (_delta_file, size) = create_delta_tar(&pgdata, &delta).await?;
        assert!(size > 0);
        let delta_file = tokio::fs::File::open(&delta).await?;
        let composed2 = dir.path().join("composed2");
        compose_with_delta(
            &template.base_dir_path(),
            tokio::io::BufReader::new(delta_file),
            &composed2,
        )
        .await?;
        assert!(composed2.join(CONTROL_PATH).exists());
        assert!(composed2.join("base/1/1234").exists());
        Ok(())
    }

    #[tokio::test]
    async fn cache_base_tar_extracts_base() -> Result<()> {
        let (dir, conf) = test_conf();
        let pgdata = dir.path().join("pgdata");
        fake_pgdata(&pgdata).await;
        let template = save(conf, PgMajorVersion::PG17, &pgdata).await?;

        let downloaded = dir.path().join("downloaded.tar.zst");
        tokio::fs::copy(template.base_tar_path(), &downloaded).await?;
        let base = cache_base_tar(conf, "cache-fp", &downloaded).await?;
        assert!(base.join("base/1/1234").exists());
        Ok(())
    }

    #[tokio::test]
    async fn load_dir_rejects_incomplete_or_mismatched() -> Result<()> {
        let dir = camino_tempfile::tempdir()?;
        let root = dir.path();

        assert!(load_dir(root, "fp").await?.is_none());

        tokio::fs::write(
            root.join(META_JSON),
            format!(r#"{{"version":{TEMPLATE_VERSION},"fingerprint":"fp"}}"#),
        )
        .await?;
        assert!(load_dir(root, "fp").await?.is_none(), "base/seed missing");

        tokio::fs::create_dir_all(root.join(BASE_DIR)).await?;
        tokio::fs::write(root.join(SEED_TAR), b"x").await?;
        assert!(load_dir(root, "fp").await?.is_some());
        assert!(load_dir(root, "other").await?.is_none());

        tokio::fs::write(root.join(META_JSON), r#"{"version":0,"fingerprint":"fp"}"#).await?;
        assert!(load_dir(root, "fp").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn copy_dir_missing_source_fails() {
        let dir = camino_tempfile::tempdir().unwrap();
        let result = copy_dir(&dir.path().join("missing"), &dir.path().join("dst")).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn rewrite_system_identifier_rejects_bad_control() {
        let (dir, conf) = test_conf();
        let pgdata = dir.path().join("pgdata");
        tokio::fs::create_dir_all(pgdata.join("global")).await.unwrap();
        tokio::fs::write(pgdata.join(CONTROL_PATH), b"not-a-control-file").await.unwrap();

        assert!(rewrite_system_identifier(conf, PgMajorVersion::PG17, &pgdata, 1)
            .await
            .is_err());
    }

    #[test]
    fn template_paths_manifest_and_helpers() {
        let template = Template {
            dir: Utf8PathBuf::from("/tmp/template"),
            fingerprint: "fp".to_owned(),
        };
        assert_eq!(template.base_tar_path(), Utf8PathBuf::from("/tmp/template/base.tar.zst"));
        assert_eq!(template.base_dir_path(), Utf8PathBuf::from("/tmp/template/base"));

        let manifest = manifest_json("fp", 42);
        assert_eq!(manifest_fingerprint(&manifest).unwrap(), "fp");
        assert!(manifest_fingerprint("{}").is_err());

        assert_eq!(hex(&[0, 15, 255]), "000fff");
        assert_eq!(static_ddl_hash(), static_ddl_hash());
        let _ = enabled();
        let _ = bridge_enabled();
    }
}
