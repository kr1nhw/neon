use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use async_compression::Level;
use async_compression::tokio::bufread::ZstdDecoder;
use async_compression::tokio::write::ZstdEncoder;
use async_compression::zstd::CParameter;
use camino::Utf8Path;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncBufRead, AsyncSeekExt, AsyncWriteExt};
use tokio_tar::{Archive, Builder, HeaderMode};
use walkdir::WalkDir;

/// Creates a Zstandard tarball.
pub async fn create_zst_tarball(path: &Utf8Path, tarball: &Utf8Path) -> Result<(File, u64)> {
    create_zst_tarball_filtered(path, tarball, |_| true).await
}

/// Creates a Zstandard tarball, excluding the given paths (relative to `path`).
///
/// `exclude` entries match a path and everything below it, e.g. `"pg_wal"` excludes
/// `pg_wal/` and all of its contents.
pub async fn create_zst_tarball_excluding(
    path: &Utf8Path,
    tarball: &Utf8Path,
    exclude: &[&str],
) -> Result<(File, u64)> {
    let exclude: Vec<String> = exclude.iter().map(|s| (*s).to_owned()).collect();
    create_zst_tarball_filtered(path, tarball, move |rel| {
        !exclude
            .iter()
            .any(|ex| rel == Path::new(ex.as_str()) || rel.starts_with(ex.as_str()))
    })
    .await
}

/// Creates a Zstandard tarball containing only the given paths (relative to `path`).
///
/// Each entry may be a file or a directory; directories are walked recursively.
pub async fn create_zst_tarball_paths(
    path: &Utf8Path,
    tarball: &Utf8Path,
    include: &[&str],
) -> Result<(File, u64)> {
    let root = path.to_owned();
    let include: Vec<String> = include.iter().map(|s| (*s).to_owned()).collect();
    let paths = tokio::task::spawn_blocking(move || collect_included_paths(&root, &include))
        .await
        .context("join initdb tarball path walk")??;
    write_tarball(tarball, paths).await
}

fn collect_included_paths(
    root: &Utf8Path,
    include: &[String],
) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut paths: Vec<(PathBuf, PathBuf)> = Vec::new();
    for inc in include {
        let inc_path = root.join(inc);
        let metadata = std::fs::symlink_metadata(&inc_path)
            .with_context(|| format!("stat {inc_path}"))?;
        if metadata.is_dir() {
            for entry in WalkDir::new(&inc_path) {
                let entry = entry?;
                let metadata = entry.metadata().expect("error getting dir entry metadata");
                if !(metadata.is_file() || metadata.is_dir()) {
                    continue;
                }
                let p = entry.into_path();
                let rel = p
                    .strip_prefix(root)
                    .expect("walked path is under root")
                    .to_owned();
                paths.push((p, rel));
            }
        } else if metadata.is_file() {
            let rel = inc_path
                .strip_prefix(root)
                .expect("include path is under root")
                .to_owned()
                .into_std_path_buf();
            paths.push((inc_path.into_std_path_buf(), rel));
        } else {
            anyhow::bail!("include path {inc_path} is not a file or directory");
        }
    }
    paths.sort_unstable_by(|a, b| a.1.cmp(&b.1));
    paths.dedup_by(|a, b| a.1 == b.1);
    Ok(paths)
}

async fn create_zst_tarball_filtered(
    path: &Utf8Path,
    tarball: &Utf8Path,
    filter: impl Fn(&Path) -> bool + Send + 'static,
) -> Result<(File, u64)> {
    let root = path.to_owned();
    let paths = tokio::task::spawn_blocking(move || collect_filtered_paths(&root, filter))
        .await
        .context("join initdb tarball walk")??;
    write_tarball(tarball, paths).await
}

fn collect_filtered_paths(
    root: &Utf8Path,
    filter: impl Fn(&Path) -> bool,
) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut paths = Vec::new();
    for entry in WalkDir::new(root) {
        let entry = entry?;
        let metadata = entry.metadata().expect("error getting dir entry metadata");
        // Also allow directories so that we also get empty directories
        if !(metadata.is_file() || metadata.is_dir()) {
            continue;
        }
        let p = entry.into_path();
        let rel = p
            .strip_prefix(root)
            .expect("walked path is under root")
            .to_owned();
        if rel.as_os_str().is_empty() {
            // The top directory should not be compressed,
            // the tar crate doesn't like that
            continue;
        }
        if !filter(rel.as_path()) {
            continue;
        }
        paths.push((p, rel));
    }
    // Do a sort to get a more consistent listing
    paths.sort_unstable_by(|a, b| a.1.cmp(&b.1));
    Ok(paths)
}

async fn write_tarball(
    tarball: &Utf8Path,
    paths: Vec<(PathBuf, PathBuf)>,
) -> Result<(File, u64)> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&tarball)
        .await
        .with_context(|| format!("tempfile creation {tarball}"))?;

    let zstd = ZstdEncoder::with_quality_and_params(
        file,
        Level::Default,
        &[CParameter::enable_long_distance_matching(true)],
    );
    let mut builder = Builder::new(zstd);
    // Use reproducible header mode
    builder.mode(HeaderMode::Deterministic);
    for (p, rel_path) in paths {
        builder.append_path_with_name(&p, rel_path).await?;
    }
    let mut zstd = builder.into_inner().await?;
    zstd.shutdown().await?;
    let mut compressed = zstd.into_inner();
    let compressed_len = compressed.metadata().await?.len();
    compressed.seek(SeekFrom::Start(0)).await?;
    Ok((compressed, compressed_len))
}

/// Creates a Zstandard tarball.
pub async fn extract_zst_tarball(
    path: &Utf8Path,
    tarball: impl AsyncBufRead + Unpin,
) -> Result<()> {
    let decoder = Box::pin(ZstdDecoder::new(tarball));
    let mut archive = Archive::new(decoder);
    archive.unpack(path).await?;
    Ok(())
}
