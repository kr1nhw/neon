//! This module has everything to deal with WAL -- reading and writing to disk.
//!
//! Safekeeper WAL is stored in the timeline directory, in format similar to pg_wal.
//! PG timeline is always 1, so WAL segments are usually have names like this:
//! - 000000010000000000000001
//! - 000000010000000000000002.partial
//!
//! Note that last file has `.partial` suffix, that's different from postgres.

use std::cmp::{max, min};
use std::future::Future;
use std::io::{ErrorKind, SeekFrom};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use camino::{Utf8Path, Utf8PathBuf};
use futures::future::BoxFuture;
use postgres_ffi::v14::xlog_utils::{IsPartialXLogFileName, IsXLogFileName, XLogFromFileName};
use postgres_ffi::waldecoder::WalStreamDecoder;
use postgres_ffi::{PG_TLI, XLogFileName, XLogSegNo, dispatch_pgversion};
use postgres_versioninfo::{PgMajorVersion, PgVersionId};
use pq_proto::SystemId;
use remote_storage::RemotePath;
use tokio::fs::{self, File, OpenOptions, remove_file};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tracing::*;
use utils::crashsafe::durable_rename;
use utils::id::TenantTimelineId;
use utils::lsn::Lsn;

use crate::metrics::{
    REMOVED_WAL_SEGMENTS, WAL_DECRYPT_ERRORS, WAL_DISK_IO_ERRORS, WAL_OP_STAGE_SECONDS,
    WAL_STORAGE_OPERATION_SECONDS,
    WalStorageMetrics, time_io_closure,
};
use crate::encryption::{
    SegmentEncryption, WAL_SEGMENT_PREFIX_LEN, detect_segment_encryption, encode_segment_prefix,
};
use crate::state::TimelinePersistentState;
use crate::wal_backup::{WalBackup, read_object, remote_timeline_path};

/// 按密钥版本异步解析 WAL crypto（M4：轮换后读取旧版本 segment 用）。
pub type CryptoResolver = Arc<
    dyn Fn(u32) -> Pin<
            Box<
                dyn Future<Output = anyhow::Result<Option<Arc<dyn crate::encryption::WalCrypto>>>>
                    + Send
                    + 'static,
            >,
        > + Send
        + Sync,
>;

/// 供 `find_end_of_wal` 使用的按版本异步解密器解析器。
type VersionDecryptorResolver = Box<
    dyn Fn(
            u32,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = anyhow::Result<
                            Option<Arc<dyn postgres_ffi::WalDecryptor>>,
                        >,
                    > + Send
                    + 'static,
            >,
        > + Send
        + Sync,
>;

/// 由 `SafeKeeperConf` + tenant/timeline 构造版本解析器。
pub fn make_crypto_resolver(
    conf: Arc<crate::SafeKeeperConf>,
    ttid: utils::id::TenantTimelineId,
) -> CryptoResolver {
    Arc::new(move |version: u32| {
        let conf = conf.clone();
        let ttid = ttid;
        Box::pin(async move { conf.crypto_for_version(&ttid, version).await })
    })
}

/// 供 `find_end_of_wal` 使用的每 segment 信息检测：返回 `(prefix_len, key_version)`。
fn segment_info_for(head: &[u8]) -> anyhow::Result<(usize, Option<u32>)> {
    Ok(match detect_segment_encryption(head)? {
        SegmentEncryption::Plaintext => (0, None),
        SegmentEncryption::Encrypted { version, prefix_len } => (prefix_len, Some(version)),
    })
}

/// 读取 segment 文件头并检测加密形态。
///
/// 返回 `(prefix_len, key_version, is_plaintext)`：
/// - `is_plaintext = true`：明确识别为明文 segment（历史明文数据），调用方
///   必须**不**为它配置解密器/加密器；
/// - `is_plaintext = false` 且 `key_version = Some(v)`：加密 segment；
/// - `is_plaintext = false` 且 `key_version = None`：头未识别（由调用方决定
///   是否回退到当前加密配置）。
async fn detect_segment_head(file: &mut File) -> Result<(usize, Option<u32>, bool)> {
    let mut head = [0u8; 8];
    file.seek(SeekFrom::Start(0)).await?;
    let n = file.read(&mut head).await?;
    Ok(match detect_segment_encryption(&head[..n])? {
        SegmentEncryption::Plaintext => (0, None, true),
        SegmentEncryption::Encrypted { version, prefix_len } => (prefix_len, Some(version), false),
    })
}

pub trait Storage {
    // Last written LSN.
    fn write_lsn(&self) -> Lsn;
    /// LSN of last durably stored WAL record.
    fn flush_lsn(&self) -> Lsn;

    /// Returns true if WAL truncation is pending. This happens when the storage
    /// was loaded from the control file with a non-zero commit_lsn but no WAL
    /// files on disk, indicating the first segment needs initialization.
    fn pending_wal_truncation(&self) -> bool;

    /// Initialize segment by creating proper long header at the beginning of
    /// the segment and short header at the page of given LSN. This is only used
    /// for timeline initialization because compute will stream data only since
    /// init_lsn. Other segment headers are included in compute stream.
    fn initialize_first_segment(
        &mut self,
        init_lsn: Lsn,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Write piece of WAL from buf to disk, but not necessarily sync it.
    fn write_wal(&mut self, startpos: Lsn, buf: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Truncate WAL at specified LSN, which must be the end of WAL record.
    fn truncate_wal(&mut self, end_pos: Lsn) -> impl Future<Output = Result<()>> + Send;

    /// Durably store WAL on disk, up to the last written WAL record.
    fn flush_wal(&mut self) -> impl Future<Output = Result<()>> + Send;

    /// Remove all segments <= given segno. Returns function doing that as we
    /// want to perform it without timeline lock.
    fn remove_up_to(&self, segno_up_to: XLogSegNo) -> BoxFuture<'static, anyhow::Result<()>>;

    /// Release resources associated with the storage -- technically, close FDs.
    /// Currently we don't remove timelines until restart (#3146), so need to
    /// spare descriptors. This would be useful for temporary tli detach as
    /// well.
    fn close(&mut self) {}

    /// Get metrics for this timeline.
    fn get_metrics(&self) -> WalStorageMetrics;
}

/// PhysicalStorage is a storage that stores WAL on disk. Writes are separated from flushes
/// for better performance. Storage is initialized in the constructor.
///
/// WAL is stored in segments, each segment is a file. Last segment has ".partial" suffix in
/// its filename and may be not fully flushed.
///
/// Relationship of LSNs:
/// `write_lsn` >= `write_record_lsn` >= `flush_record_lsn`
///
/// When storage is created first time, all LSNs are zeroes and there are no segments on disk.
pub struct PhysicalStorage {
    metrics: WalStorageMetrics,
    timeline_dir: Utf8PathBuf,

    /// Disables fsync if true.
    no_sync: bool,

    /// Size of WAL segment in bytes.
    wal_seg_size: usize,
    pg_version: PgVersionId,
    system_id: u64,

    /// Written to disk, but possibly still in the cache and not fully persisted.
    /// Also can be ahead of record_lsn, if happen to be in the middle of a WAL record.
    write_lsn: Lsn,

    /// The LSN of the last WAL record written to disk. Still can be not fully
    /// flushed.
    ///
    /// Note: Normally it (and flush_record_lsn) is <= write_lsn, but after xlog
    /// switch ingest the reverse is true because we don't bump write_lsn up to
    /// the next segment: WAL stream from the compute doesn't have the gap and
    /// for simplicity / as a sanity check we disallow any non-sequential
    /// writes, so write zeros as is.
    ///
    /// Similar effect is in theory possible due to LSN alignment: if record
    /// ends at *2, decoder will report end lsn as *8 even though we haven't
    /// written these zeros yet. In practice compute likely never sends
    /// non-aligned chunks of data.
    write_record_lsn: Lsn,

    /// The last LSN flushed to disk. May be in the middle of a record.
    ///
    /// NB: when the rest of the system refers to `flush_lsn`, it usually
    /// actually refers to `flush_record_lsn`. This ambiguity can be dangerous
    /// and should be resolved.
    flush_lsn: Lsn,

    /// The LSN of the last WAL record flushed to disk.
    flush_record_lsn: Lsn,

    /// Decoder is required for detecting boundaries of WAL records.
    decoder: WalStreamDecoder,

    /// Cached open file for the last segment.
    ///
    /// If Some(file) is open, then it always:
    /// - has ".partial" suffix
    /// - points to write_lsn, so no seek is needed for writing
    /// - doesn't point to the end of the segment
    file: Option<File>,

    /// When true, WAL truncation potentially has been interrupted and we need
    /// to finish it before allowing WAL writes; see truncate_wal for details.
    /// In this case [`write_lsn`] can be less than actually written WAL on
    /// disk. In particular, there can be a case with unexpected .partial file.
    ///
    /// Imagine the following:
    /// - 000000010000000000000001
    ///   - it was fully written, but the last record is split between 2
    ///     segments
    ///   - after restart, `find_end_of_wal()` returned 0/1FFFFF0, which is in
    ///     the end of this segment
    ///   - `write_lsn`, `write_record_lsn` and `flush_record_lsn` were
    ///     initialized to 0/1FFFFF0
    /// - 000000010000000000000002.partial
    ///   - it has only 1 byte written, which is not enough to make a full WAL
    ///     record
    ///
    /// Partial segment 002 has no WAL records, and it will be removed by the
    /// next truncate_wal(). This flag will be set to false after the first
    /// successful truncate_wal() call.
    ///
    /// [`write_lsn`]: Self::write_lsn
    pending_wal_truncation: bool,

    /// WAL encryption crypto instance. None = no encryption (backward compatible).
    crypto: Option<Arc<dyn crate::encryption::WalCrypto>>,

    /// 按密钥版本解析旧 DK 的 resolver（M4：轮换后写/读旧版本 segment 用）。
    crypto_resolver: Option<CryptoResolver>,

    /// 当前打开 segment 使用的 crypto（钉住版本：轮换只影响新建 segment）。
    file_crypto: Option<Arc<dyn crate::encryption::WalCrypto>>,
}

impl PhysicalStorage {
    /// Create new storage. If commit_lsn is not zero, flush_lsn is tried to be restored from
    /// the disk. Otherwise, all LSNs are set to zero.
    pub async fn new(
        ttid: &TenantTimelineId,
        timeline_dir: &Utf8Path,
        state: &TimelinePersistentState,
        no_sync: bool,
        crypto: Option<Arc<dyn crate::encryption::WalCrypto>>,
        crypto_resolver: Option<CryptoResolver>,
    ) -> Result<PhysicalStorage> {
        let wal_seg_size = state.server.wal_seg_size as usize;

        // Find out where stored WAL ends, starting at commit_lsn which is a
        // known recent record boundary (unless we don't have WAL at all).
        //
        // NB: find_end_of_wal MUST be backwards compatible with the previously
        // written WAL. If find_end_of_wal fails to read any WAL written by an
        // older version of the code, we could lose data forever.
        let write_lsn = if state.commit_lsn == Lsn(0) {
            Lsn(0)
        } else {
            let version = PgMajorVersion::try_from(state.server.pg_version).unwrap();
            // 每 segment 检测 `(prefix_len, key_version)`。
            let segment_info: Option<
                &(dyn Fn(&[u8]) -> anyhow::Result<(usize, Option<u32>)> + Send + Sync),
            > = crypto.as_ref().map(|_| {
                &segment_info_for
                    as &(dyn Fn(&[u8]) -> anyhow::Result<(usize, Option<u32>)> + Send + Sync)
            });
            // 按版本异步解析解密器：当前版本直接用 crypto，旧版本经 resolver 取 DK。
            // crypto 为 Some 时才构造 resolver；当前密钥版本直接取自 crypto，不回退默认 version 1。
            let decryptor_resolver: Option<VersionDecryptorResolver> = crypto.as_ref().map(|c| {
                let current_key_version = c.key_version();
                let crypto = crypto.clone();
                let resolver = crypto_resolver.clone();
                Box::new(
                    move |ver: u32| -> Pin<
                        Box<
                            dyn Future<
                                    Output = anyhow::Result<
                                        Option<Arc<dyn postgres_ffi::WalDecryptor>>,
                                    >,
                                > + Send
                                + 'static,
                        >,
                    > {
                    let crypto = crypto.clone();
                    let resolver = resolver.clone();
                    Box::pin(async move {
                        let c = if ver == current_key_version {
                            crypto.clone()
                        } else if let Some(r) = resolver {
                            r(ver).await?
                        } else {
                            anyhow::bail!("WAL key version {ver} not resolvable");
                        };
                        Ok(c.map(|c| {
                            Arc::new(crate::encryption::WalCryptoDecryptorAdapter::new(c))
                            as Arc<dyn postgres_ffi::WalDecryptor>
                        }))
                    })
                    },
                ) as VersionDecryptorResolver
            });

            dispatch_pgversion!(
                version,
                pgv::xlog_utils::find_end_of_wal(
                    timeline_dir.as_std_path(),
                    wal_seg_size,
                    state.commit_lsn,
                    segment_info,
                    decryptor_resolver.as_deref(),
                )
                .await?,
                bail!("unsupported postgres version: {}", version)
            )
        };

        // note: this assumes we fsync'ed whole datadir on start.
        let flush_lsn = write_lsn;

        debug!(
            "initialized storage for timeline {}, flush_lsn={}, commit_lsn={}, peer_horizon_lsn={}",
            ttid.timeline_id, flush_lsn, state.commit_lsn, state.peer_horizon_lsn,
        );
        if flush_lsn < state.commit_lsn {
            // note: can never happen. find_end_of_wal returns provided start_lsn
            // (state.commit_lsn in our case) if it doesn't find anything.
            bail!(
                "timeline {} potential data loss: flush_lsn {} by find_end_of_wal is less than commit_lsn  {} from control file",
                ttid.timeline_id,
                flush_lsn,
                state.commit_lsn
            );
        }
        if flush_lsn < state.peer_horizon_lsn {
            warn!(
                "timeline {}: flush_lsn {} is less than cfile peer_horizon_lsn {}",
                ttid.timeline_id, flush_lsn, state.peer_horizon_lsn
            );
        }

        Ok(PhysicalStorage {
            metrics: WalStorageMetrics::default(),
            timeline_dir: timeline_dir.to_path_buf(),
            no_sync,
            wal_seg_size,
            pg_version: state.server.pg_version,
            system_id: state.server.system_id,
            write_lsn,
            write_record_lsn: write_lsn,
            flush_lsn,
            flush_record_lsn: flush_lsn,
            decoder: WalStreamDecoder::new(
                write_lsn,
                PgMajorVersion::try_from(state.server.pg_version).unwrap(),
            ),
            file: None,
            pending_wal_truncation: true,
            crypto,
            crypto_resolver,
            file_crypto: None,
        })
    }

    /// Get all known state of the storage.
    pub fn internal_state(&self) -> (Lsn, Lsn, Lsn, bool) {
        (
            self.write_lsn,
            self.write_record_lsn,
            self.flush_record_lsn,
            self.file.is_some(),
        )
    }

    /// Call fsync if config requires so.
    async fn fsync_file(&mut self, file: &File) -> Result<()> {
        if !self.no_sync {
            self.metrics
                .observe_flush_seconds(time_io_closure(file.sync_all()).await?);
        }
        Ok(())
    }

    /// Call fdatasync if config requires so.
    async fn fdatasync_file(&mut self, file: &File) -> Result<()> {
        if !self.no_sync {
            self.metrics
                .observe_flush_seconds(time_io_closure(file.sync_data()).await?);
        }
        Ok(())
    }

    /// 按版本解析 crypto：当前版本直接用 `self.crypto`；旧版本经 resolver。
    async fn crypto_for_version(
        &self,
        version: u32,
    ) -> Result<Option<Arc<dyn crate::encryption::WalCrypto>>> {
        if let Some(c) = &self.crypto {
            if c.key_version() == version {
                return Ok(Some(c.clone()));
            }
            if let Some(resolver) = &self.crypto_resolver {
                return resolver(version).await;
            }
            bail!(
                "WAL key version {version} does not match current {} and no resolver",
                c.key_version()
            );
        }
        Ok(None)
    }

    /// 确定目标 segment 的 crypto（钉住版本：已打开的 segment 沿用其版本；
    /// 否则按文件前缀检测，新 segment 用当前版本）。
    async fn crypto_for_segment(
        &mut self,
        lsn: Lsn,
    ) -> Result<Option<Arc<dyn crate::encryption::WalCrypto>>> {
        if let Some(c) = &self.file_crypto {
            return Ok(Some(c.clone()));
        }
        let segno = lsn.segment_number(self.wal_seg_size);
        let (wal_file_path, wal_file_partial_path) =
            wal_file_paths(&self.timeline_dir, segno, self.wal_seg_size);
        for path in [&wal_file_path, &wal_file_partial_path] {
            if let Ok(mut file) = File::open(path).await {
                match detect_segment_head(&mut file).await {
                    Ok((_, version, _is_plaintext)) => {
                        return match version {
                            Some(v) => self.crypto_for_version(v).await,
                            None => Ok(None),
                        };
                    }
                    Err(_) => {
                        // File exists but header is not initialized (e.g. all
                        // zeros from truncate_wal before initialize_first_segment
                        // ran, or when initialize_first_segment was skipped
                        // because commit_lsn was already set). Fall through to
                        // use current crypto.
                        break;
                    }
                }
            }
        }
        // 新 segment 或 header 未初始化：当前版本
        Ok(self.crypto.clone())
    }

    /// Open or create WAL segment file. Caller must call seek to the wanted position.
    /// Returns `file` and `is_partial`.
    async fn open_or_create(&mut self, segno: XLogSegNo) -> Result<(File, bool)> {
        let (wal_file_path, wal_file_partial_path) =
            wal_file_paths(&self.timeline_dir, segno, self.wal_seg_size);

        // Try to open already completed segment
        if let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_file_path)
            .await
        {
            Ok((file, false))
        } else if let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_file_partial_path)
            .await
        {
            // Try to open existing partial file
            Ok((file, true))
        } else {
            let _timer = WAL_STORAGE_OPERATION_SECONDS
                .with_label_values(&["initialize_segment"])
                .start_timer();
            // Create and fill new partial file
            //
            // We're using fdatasync during WAL writing, so file size must not
            // change; to this end it is filled with zeros here. To avoid using
            // half initialized segment, first bake it under tmp filename and
            // then rename.
            let tmp_path = self.timeline_dir.join("waltmp");
            let mut file: File = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .await
                .with_context(|| {
                /* BEGIN_HADRON */
                WAL_DISK_IO_ERRORS.inc();
                /* END_HADRON */
                format!("Failed to open tmp wal file {:?}", &tmp_path)
            })?;

            fail::fail_point!("sk-zero-segment", |_| {
                info!("sk-zero-segment failpoint hit");
                Err(anyhow::anyhow!("failpoint: sk-zero-segment"))
            });
            let prefix_len = if self.crypto.is_some() {
                WAL_SEGMENT_PREFIX_LEN
            } else {
                0
            };
            file.set_len((self.wal_seg_size + prefix_len) as u64).await?;
            if prefix_len > 0 {
                // 新建加密 segment：先写入明文版本前缀（"NEK1" + u32 版本）。
                let prefix = encode_segment_prefix(
                    self.crypto
                        .as_ref()
                        .expect("prefix_len > 0 implies crypto enabled")
                        .key_version(),
                );
                file.seek(SeekFrom::Start(0)).await?;
                file.write_all(&prefix).await?;
                file.flush().await?;
            }

            if let Err(e) = durable_rename(&tmp_path, &wal_file_partial_path, !self.no_sync).await {
                // Probably rename succeeded, but fsync of it failed. Remove
                // the file then to avoid using it.
                remove_file(wal_file_partial_path)
                    .await
                    .or_else(utils::fs_ext::ignore_not_found)?;
                return Err(e.into());
            }
            Ok((file, true))
        }
    }

    /// Write WAL bytes, which are known to be located in a single WAL segment. Returns true if the
    /// segment was completed, closed, and flushed to disk.
    async fn write_in_segment(&mut self, segno: u64, xlogoff: usize, buf: &[u8]) -> Result<bool> {
        let t_open = Instant::now();
        let mut file = if let Some(file) = self.file.take() {
            file
        } else {
            let (mut file, is_partial) = self.open_or_create(segno).await?;
            assert!(is_partial, "unexpected write into non-partial segment file");
            let (prefix_len, version, is_plaintext) = match detect_segment_head(&mut file).await {
                Ok(x) => x,
                Err(_) => {
                    // Header not recognized (e.g., all zeros from open_or_create
                    // before initialize_first_segment wrote the XLOG page header).
                    // Fall back to current crypto configuration.
                    let prefix_len = if self.crypto.is_some() {
                        WAL_SEGMENT_PREFIX_LEN
                    } else {
                        0
                    };
                    (prefix_len, None, false)
                }
            };
            // 钉住该 segment 的密钥版本（轮换只影响新建 segment）。
            // 明确明文 segment 不设 crypto（历史明文数据不可加密续写、也不解密）。
            self.file_crypto = if is_plaintext {
                None
            } else {
                match version {
                    Some(v) => self.crypto_for_version(v).await?,
                    None => self.crypto.clone(),
                }
            };
            file.seek(SeekFrom::Start((xlogoff + prefix_len) as u64)).await?;
            file
        };
        WAL_OP_STAGE_SECONDS
            .with_label_values(&["write_in_segment.open"])
            .observe(t_open.elapsed().as_secs_f64());

        let t_write = Instant::now();
        file.write_all(buf).await?;
        // Note: flush just ensures write above reaches the OS (this is not
        // needed in case of sync IO as Write::write there calls directly write
        // syscall, but needed in case of async). It does *not* fsyncs the file.
        file.flush().await?;
        WAL_OP_STAGE_SECONDS
            .with_label_values(&["write_in_segment.write"])
            .observe(t_write.elapsed().as_secs_f64());

        if xlogoff + buf.len() == self.wal_seg_size {
            // If we reached the end of a WAL segment, flush and close it.
            let t_close = Instant::now();
            self.fdatasync_file(&file).await?;

            // Rename partial file to completed file
            let (wal_file_path, wal_file_partial_path) =
                wal_file_paths(&self.timeline_dir, segno, self.wal_seg_size);
            fs::rename(wal_file_partial_path, wal_file_path).await?;
            self.file_crypto = None;
            WAL_OP_STAGE_SECONDS
                .with_label_values(&["write_in_segment.close"])
                .observe(t_close.elapsed().as_secs_f64());
            Ok(true)
        } else {
            // otherwise, file can be reused later
            self.file = Some(file);
            Ok(false)
        }
    }

    /// Writes WAL to the segment files, until everything is writed. If some segments
    /// are fully written, they are flushed to disk. The last (partial) segment can
    /// be flushed separately later.
    ///
    /// Updates `write_lsn` and `flush_lsn`.
    async fn write_exact(&mut self, pos: Lsn, mut buf: &[u8]) -> Result<()> {
        // TODO: this shouldn't be possible, except possibly with write_lsn == 0.
        // Rename this method to `append_exact`, and make it append-only, removing
        // the `pos` parameter and this check. For this reason, we don't update
        // `flush_lsn` here.
        if self.write_lsn != pos {
            // need to flush the file before discarding it
            if let Some(file) = self.file.take() {
                self.fdatasync_file(&file).await?;
                self.file_crypto = None;
            }

            self.write_lsn = pos;
        }

        while !buf.is_empty() {
            // Extract WAL location for this block
            let xlogoff = self.write_lsn.segment_offset(self.wal_seg_size);
            let segno = self.write_lsn.segment_number(self.wal_seg_size);

            // If crossing a WAL boundary, only write up until we reach wal segment size.
            let bytes_write = if xlogoff + buf.len() > self.wal_seg_size {
                self.wal_seg_size - xlogoff
            } else {
                buf.len()
            };

            let flushed = self
                .write_in_segment(segno, xlogoff, &buf[..bytes_write])
                .await
                /* BEGIN_HADRON */
                .inspect_err(|_| WAL_DISK_IO_ERRORS.inc())?;
            /* END_HADRON */

            self.write_lsn += bytes_write as u64;
            if flushed {
                self.flush_lsn = self.write_lsn;
            }
            buf = &buf[bytes_write..];
        }

        Ok(())
    }
}

impl Storage for PhysicalStorage {
    // Last written LSN.
    fn write_lsn(&self) -> Lsn {
        self.write_lsn
    }
    /// flush_lsn returns LSN of last durably stored WAL record.
    ///
    /// TODO: flush_lsn() returns flush_record_lsn, but write_lsn() returns write_lsn: confusing.
    #[allow(clippy::misnamed_getters)]
    fn flush_lsn(&self) -> Lsn {
        self.flush_record_lsn
    }

    fn pending_wal_truncation(&self) -> bool {
        self.pending_wal_truncation
    }

    async fn initialize_first_segment(&mut self, init_lsn: Lsn) -> Result<()> {
        let _timer = WAL_STORAGE_OPERATION_SECONDS
            .with_label_values(&["initialize_first_segment"])
            .start_timer();

        let segno = init_lsn.segment_number(self.wal_seg_size);
        let (mut file, _) = self.open_or_create(segno).await?;

        // 段文件已存在且有合法段头（明文 XLOG magic 或加密 NEK1 头）时，
        // 说明该段已初始化/已有 WAL 数据，直接跳过，避免整段覆盖清空数据。
        // 只有全零/未初始化的段（如 open_or_create 新建的文件）才需要写入。
        if detect_segment_head(&mut file).await.is_ok() {
            info!(
                "skipping initialize_first_segment for segno {} at lsn {}: segment already initialized",
                segno, init_lsn
            );
            return Ok(());
        }

        let major_pg_version = PgMajorVersion::try_from(self.pg_version).unwrap();
        let wal_seg =
            postgres_ffi::generate_wal_segment(segno, self.system_id, major_pg_version, init_lsn)?;

        // Encrypt segment header if crypto is enabled.
        // `generate_wal_segment` returns `Bytes`; encrypt produces `Vec<u8>`.
        let wal_seg: Vec<u8> = match &self.crypto {
            Some(c) => c
                .encrypt(init_lsn.0, &wal_seg)
                .context("segment header encryption failed")?,
            None => wal_seg.to_vec(),
        };

        // Determine prefix length based on crypto configuration.
        // The file might be newly created (all zeros) by open_or_create,
        // so we can't call detect_segment_head here.
        let prefix_len = if self.crypto.is_some() {
            WAL_SEGMENT_PREFIX_LEN
        } else {
            0
        };
        file.seek(SeekFrom::Start(prefix_len as u64)).await?;
        file.write_all(&wal_seg).await?;
        file.flush().await?;
        info!("initialized segno {} at lsn {}", segno, init_lsn);
        // note: file is *not* fsynced
        Ok(())
    }

    /// Write WAL to disk.
    async fn write_wal(&mut self, startpos: Lsn, buf: &[u8]) -> Result<()> {
        // Disallow any non-sequential writes, which can result in gaps or overwrites.
        // If we need to move the pointer, use truncate_wal() instead.
        if self.write_lsn > startpos {
            bail!(
                "write_wal rewrites WAL written before, write_lsn={}, startpos={}",
                self.write_lsn,
                startpos
            );
        }
        if self.write_lsn < startpos && self.write_lsn != Lsn(0) {
            bail!(
                "write_wal creates gap in written WAL, write_lsn={}, startpos={}",
                self.write_lsn,
                startpos
            );
        }
        if self.pending_wal_truncation {
            bail!(
                "write_wal called with pending WAL truncation, write_lsn={}, startpos={}",
                self.write_lsn,
                startpos
            );
        }

        // Figure out the last record's end LSN and update `write_record_lsn`
        // (if we got a whole record). The write may also have closed and
        // flushed a segment, so update `flush_record_lsn` as well.
        // Note: decoder must see plaintext, so we feed it before encryption.
        if self.decoder.available() != startpos {
            info!(
                "restart decoder from {} to {}",
                self.decoder.available(),
                startpos,
            );
            let pg_version = self.decoder.pg_version;
            self.decoder = WalStreamDecoder::new(startpos, pg_version);
        }
        self.decoder.feed_bytes(buf);

        let t_decode = Instant::now();
        if self.write_record_lsn <= self.flush_lsn {
            // We may have flushed a previously written record.
            self.flush_record_lsn = self.write_record_lsn;
        }
        while let Some((lsn, _rec)) = self.decoder.poll_decode()? {
            self.write_record_lsn = lsn;
            if lsn <= self.flush_lsn {
                self.flush_record_lsn = lsn;
            }
        }
        WAL_OP_STAGE_SECONDS
            .with_label_values(&["write_wal.decode"])
            .observe(t_decode.elapsed().as_secs_f64());

        // Encrypt before writing to disk (if crypto is enabled).
        // Disk sees ciphertext; decoder saw plaintext above.
        // 用目标 segment 的钉住版本加密（轮换只影响新建 segment）。
        // 仅在实际加密时采样 write_wal.encrypt（加密关闭时不产生误导性采样，
        // 与 PS 侧 blob_io.rs encrypt_blob_payload 内采样一致）。
        let seg_crypto = self.crypto_for_segment(startpos).await?;
        let to_write: Vec<u8> = match seg_crypto {
            Some(c) => {
                let t_encrypt = Instant::now();
                // 按段边界切分 buf，每段用各自的段内 LSN 加密。
                // encrypt() 内部用 lsn 派生 keystream：counter = segment_id(含段号) +
                // 段内 block_index。若 buf 跨段却沿用起始 LSN 加密，非首段部分会用错
                // keystream，pageserver 按段解密后得到无效 xlog page header
                // （invalid xlog page header: xlp_magic=..., expected 53526）。
                let mut out = Vec::with_capacity(buf.len());
                let mut cur_lsn = startpos;
                let mut remaining = buf;
                while !remaining.is_empty() {
                    let seg_off = cur_lsn.segment_offset(self.wal_seg_size);
                    let bytes_in_seg = self.wal_seg_size - seg_off;
                    let bytes_this = remaining.len().min(bytes_in_seg);
                    out.extend_from_slice(&c.encrypt(cur_lsn.0, &remaining[..bytes_this])?);
                    cur_lsn = Lsn(cur_lsn.0 + bytes_this as u64);
                    remaining = &remaining[bytes_this..];
                }
                WAL_OP_STAGE_SECONDS
                    .with_label_values(&["write_wal.encrypt"])
                    .observe(t_encrypt.elapsed().as_secs_f64());
                out
            }
            None => buf.to_vec(),
        };

        let write_seconds = time_io_closure(self.write_exact(startpos, &to_write)).await?;
        WAL_OP_STAGE_SECONDS
            .with_label_values(&["write_wal.write"])
            .observe(write_seconds);
        // WAL is written, updating write metrics
        self.metrics.observe_write_seconds(write_seconds);
        self.metrics.observe_write_bytes(buf.len());

        Ok(())
    }

    async fn flush_wal(&mut self) -> Result<()> {
        if self.flush_record_lsn == self.write_record_lsn {
            // no need to do extra flush
            return Ok(());
        }

        if let Some(unflushed_file) = self.file.take() {
            let t_fsync = Instant::now();
            self.fdatasync_file(&unflushed_file)
                .await
                /* BEGIN_HADRON */
                .inspect_err(|_| WAL_DISK_IO_ERRORS.inc())?;
            /* END_HADRON */
            WAL_OP_STAGE_SECONDS
                .with_label_values(&["flush_wal.fdatasync"])
                .observe(t_fsync.elapsed().as_secs_f64());
            self.file_crypto = None;
            self.file = Some(unflushed_file);
        } else {
            // We have no open file. This is expected when:
            // 1. The last write completed a WAL segment exactly at a segment
            //    boundary: write_in_segment flushes and closes the segment on
            //    completion (renames partial to completed), leaving no open file.
            // 2. The storage was initialized from control file with non-zero
            //    commit_lsn but no WAL files on disk (fresh timeline). In this
            //    case write_lsn == flush_record_lsn and there's nothing to flush.
            //
            // Any other case means an inconsistency we must not silently accept.
            if self.write_lsn != self.flush_record_lsn
                && self.write_lsn.segment_offset(self.wal_seg_size) != 0
            {
                bail!(
                    "unexpected unflushed data with no open file, write_lsn={}, flush_lsn={}",
                    self.write_lsn,
                    self.flush_record_lsn
                );
            }
        }

        // everything is flushed now, let's update flush_lsn
        self.flush_lsn = self.write_lsn;
        self.flush_record_lsn = self.write_record_lsn;
        Ok(())
    }

    /// Truncate written WAL by removing all WAL segments after the given LSN.
    /// end_pos must point to the end of the WAL record.
    async fn truncate_wal(&mut self, end_pos: Lsn) -> Result<()> {
        let _timer = WAL_STORAGE_OPERATION_SECONDS
            .with_label_values(&["truncate_wal"])
            .start_timer();

        // Streaming must not create a hole, so truncate cannot be called on
        // non-written lsn.
        if self.write_record_lsn != Lsn(0) && end_pos > self.write_record_lsn {
            bail!(
                "truncate_wal called on non-written WAL, write_record_lsn={}, end_pos={}",
                self.write_record_lsn,
                end_pos
            );
        }

        // Quick exit if nothing to do and we know that the state is clean to
        // avoid writing up to 16 MiB of zeros on disk (this happens on each
        // connect).
        if !self.pending_wal_truncation
            && end_pos == self.write_lsn
            && end_pos == self.flush_record_lsn
        {
            return Ok(());
        }

        // Atomicity: we start with LSNs reset because once on disk deletion is
        // started it can't be reversed. However, we might crash/error in the
        // middle, leaving garbage above the truncation point. In theory,
        // concatenated with previous records it might form bogus WAL (though
        // very unlikely in practice because CRC would guard from that). To
        // protect, set pending_wal_truncation flag before beginning: it means
        // truncation must be retried and WAL writes are prohibited until it
        // succeeds. Flag is also set on boot because we don't know if the last
        // state was clean.
        //
        // Protocol (HandleElected before first AppendRequest) ensures we'll
        // always try to ensure clean truncation before any writes.
        self.pending_wal_truncation = true;

        self.write_lsn = end_pos;
        self.flush_lsn = end_pos;
        self.write_record_lsn = end_pos;
        self.flush_record_lsn = end_pos;

        // Close previously opened file, if any
        if let Some(unflushed_file) = self.file.take() {
            self.fdatasync_file(&unflushed_file).await?;
        }

        let xlogoff = end_pos.segment_offset(self.wal_seg_size);
        let segno = end_pos.segment_number(self.wal_seg_size);

        // Remove all segments after the given LSN.
        remove_segments_from_disk(&self.timeline_dir, self.wal_seg_size, |x| x > segno).await?;

        let (file, is_partial) = self.open_or_create(segno).await?;

        // Determine prefix length based on crypto configuration.
        // We can't call detect_segment_head here because the file might be
        // newly created (all zeros) by open_or_create, which would fail.
        let prefix_len = if self.crypto.is_some() {
            WAL_SEGMENT_PREFIX_LEN
        } else {
            0
        };

        // Fill end with zeroes
        file.set_len((xlogoff + prefix_len) as u64).await?;
        file.set_len((self.wal_seg_size + prefix_len) as u64).await?;
        self.fsync_file(&file).await?;

        if !is_partial {
            // Make segment partial once again
            let (wal_file_path, wal_file_partial_path) =
                wal_file_paths(&self.timeline_dir, segno, self.wal_seg_size);
            fs::rename(wal_file_path, wal_file_partial_path).await?;
        }

        self.pending_wal_truncation = false;
        info!("truncated WAL to {}", end_pos);
        Ok(())
    }

    fn remove_up_to(&self, segno_up_to: XLogSegNo) -> BoxFuture<'static, anyhow::Result<()>> {
        let timeline_dir = self.timeline_dir.clone();
        let wal_seg_size = self.wal_seg_size;
        Box::pin(async move {
            remove_segments_from_disk(&timeline_dir, wal_seg_size, |x| x <= segno_up_to).await
        })
    }

    fn close(&mut self) {
        // close happens in destructor
        let _open_file = self.file.take();
    }

    fn get_metrics(&self) -> WalStorageMetrics {
        self.metrics.clone()
    }
}

/// Remove all WAL segments in timeline_dir that match the given predicate.
async fn remove_segments_from_disk(
    timeline_dir: &Utf8Path,
    wal_seg_size: usize,
    remove_predicate: impl Fn(XLogSegNo) -> bool,
) -> Result<()> {
    let _timer = WAL_STORAGE_OPERATION_SECONDS
        .with_label_values(&["remove_segments_from_disk"])
        .start_timer();

    let mut n_removed = 0;
    let mut min_removed = u64::MAX;
    let mut max_removed = u64::MIN;

    let mut entries = fs::read_dir(timeline_dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let entry_path = entry.path();
        let fname = entry_path.file_name().unwrap();
        /* Ignore files that are not XLOG segments */
        if !IsXLogFileName(fname) && !IsPartialXLogFileName(fname) {
            continue;
        }
        let (segno, _) = XLogFromFileName(fname, wal_seg_size)?;
        if remove_predicate(segno) {
            remove_file(entry_path).await?;
            n_removed += 1;
            min_removed = min(min_removed, segno);
            max_removed = max(max_removed, segno);
            REMOVED_WAL_SEGMENTS.inc();
        }
    }

    if n_removed > 0 {
        info!(
            "removed {} WAL segments [{}; {}]",
            n_removed, min_removed, max_removed
        );
    }
    Ok(())
}

pub struct WalReader {
    remote_path: RemotePath,
    timeline_dir: Utf8PathBuf,
    wal_seg_size: usize,
    pos: Lsn,
    wal_segment: Option<Pin<Box<dyn AsyncRead + Send + Sync>>>,

    // S3 will be used to read WAL if LSN is not available locally
    wal_backup: Arc<WalBackup>,

    // We don't have WAL locally if LSN is less than local_start_lsn
    local_start_lsn: Lsn,
    // We will respond with zero-ed bytes before this Lsn as long as
    // pos is in the same segment as timeline_start_lsn.
    timeline_start_lsn: Lsn,
    // integer version number of PostgreSQL, e.g. 14; 15; 16
    pg_version: PgMajorVersion,
    system_id: SystemId,
    timeline_start_segment: Option<Bytes>,

    /// WAL encryption crypto instance. None = no encryption (backward compatible).
    /// Used to decrypt WAL data read from disk or S3.
    crypto: Option<Arc<dyn crate::encryption::WalCrypto>>,

    /// 按密钥版本解析旧 DK 的 resolver（M4：轮换后读取旧版本 segment 用）。
    crypto_resolver: Option<CryptoResolver>,

    /// 当前打开 segment 使用的 crypto（随 `wal_segment` 一起钉住）。
    wal_segment_crypto: Option<Arc<dyn crate::encryption::WalCrypto>>,

}

impl WalReader {
    pub fn new(
        ttid: &TenantTimelineId,
        timeline_dir: Utf8PathBuf,
        state: &TimelinePersistentState,
        start_pos: Lsn,
        wal_backup: Arc<WalBackup>,
        crypto: Option<Arc<dyn crate::encryption::WalCrypto>>,
        crypto_resolver: Option<CryptoResolver>,
    ) -> Result<Self> {
        if state.server.wal_seg_size == 0 || state.local_start_lsn == Lsn(0) {
            bail!("state uninitialized, no data to read");
        }

        // TODO: Upgrade to bail!() once we know this couldn't possibly happen
        if state.timeline_start_lsn == Lsn(0) {
            warn!("timeline_start_lsn uninitialized before initializing wal reader");
        }

        if start_pos
            < state
                .timeline_start_lsn
                .segment_lsn(state.server.wal_seg_size as usize)
        {
            bail!(
                "Requested streaming from {}, which is before the start of the timeline {}, and also doesn't start at the first segment of that timeline",
                start_pos,
                state.timeline_start_lsn
            );
        }

        Ok(Self {
            remote_path: remote_timeline_path(ttid)?,
            timeline_dir,
            wal_seg_size: state.server.wal_seg_size as usize,
            pos: start_pos,
            wal_segment: None,
            wal_backup,
            local_start_lsn: state.local_start_lsn,
            timeline_start_lsn: state.timeline_start_lsn,
            pg_version: PgMajorVersion::try_from(state.server.pg_version).unwrap(),
            system_id: state.server.system_id,
            timeline_start_segment: None,
            crypto,
            crypto_resolver,
            wal_segment_crypto: None,
        })
    }

    /// 按版本解析 crypto：当前版本直接用 `self.crypto`；旧版本经 resolver。
    async fn crypto_for_version(
        &self,
        version: u32,
    ) -> Result<Option<Arc<dyn crate::encryption::WalCrypto>>> {
        if let Some(c) = &self.crypto {
            if c.key_version() == version {
                return Ok(Some(c.clone()));
            }
            if let Some(resolver) = &self.crypto_resolver {
                return resolver(version).await;
            }
            bail!(
                "WAL key version {version} does not match current {} and no resolver",
                c.key_version()
            );
        }
        Ok(None)
    }

    /// Read WAL at current position into provided buf, returns number of bytes
    /// read. It can be smaller than buf size only if segment boundary is
    /// reached.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        // If this timeline is new, we may not have a full segment yet, so
        // we pad the first bytes of the timeline's first WAL segment with 0s
        if self.pos < self.timeline_start_lsn {
            debug_assert_eq!(
                self.pos.segment_number(self.wal_seg_size),
                self.timeline_start_lsn.segment_number(self.wal_seg_size)
            );

            // All bytes after timeline_start_lsn are in WAL, but those before
            // are not, so we manually construct an empty segment for the bytes
            // not available in this timeline.
            if self.timeline_start_segment.is_none() {
                let it = postgres_ffi::generate_wal_segment(
                    self.timeline_start_lsn.segment_number(self.wal_seg_size),
                    self.system_id,
                    self.pg_version,
                    self.timeline_start_lsn,
                )?;
                self.timeline_start_segment = Some(it);
            }

            assert!(self.timeline_start_segment.is_some());
            let segment = self.timeline_start_segment.take().unwrap();

            let seg_bytes = &segment[..];

            // How much of the current segment have we already consumed?
            let pos_seg_offset = self.pos.segment_offset(self.wal_seg_size);

            // How many bytes may we consume in total?
            let tl_start_seg_offset = self.timeline_start_lsn.segment_offset(self.wal_seg_size);

            debug_assert!(seg_bytes.len() > pos_seg_offset);
            debug_assert!(seg_bytes.len() > tl_start_seg_offset);

            // Copy as many bytes as possible into the buffer
            let len = (tl_start_seg_offset - pos_seg_offset).min(buf.len());
            buf[0..len].copy_from_slice(&seg_bytes[pos_seg_offset..pos_seg_offset + len]);

            self.pos += len as u64;

            // If we're done with the segment, we can release it's memory.
            // However, if we're not yet done, store it so that we don't have to
            // construct the segment the next time this function is called.
            if self.pos < self.timeline_start_lsn {
                self.timeline_start_segment = Some(segment);
            }

            return Ok(len);
        }

        let mut wal_segment = match self.wal_segment.take() {
            Some(reader) => reader,
            None => self.open_segment().await?,
        };

        // How much to read and send in message? We cannot cross the WAL file
        // boundary, and we don't want send more than provided buffer.
        let xlogoff = self.pos.segment_offset(self.wal_seg_size);
        let send_size = min(buf.len(), self.wal_seg_size - xlogoff);

        // Read some data from the file.
        let buf = &mut buf[0..send_size];
        // Record LSN before reading (used for tweak derivation in decryption)
        let read_lsn = self.pos;
        let send_size = wal_segment.read_exact(buf).await?;
        self.pos += send_size as u64;

        // Decrypt after reading (if crypto is enabled).
        // The synthetic padding path above returns in-memory plaintext and
        // never hits disk, so it correctly skips decryption.
        if let Some(c) = &self.wal_segment_crypto {
            let decrypted = match c.decrypt(read_lsn.0, &buf[..send_size]) {
                Ok(d) => d,
                Err(e) => {
                    WAL_DECRYPT_ERRORS.inc();
                    tracing::warn!(
                        event = "wal.decrypt_error",
                        component = "crypto",
                        lsn = %read_lsn,
                        error_msg = format!("{e:#}"),
                        "WAL decryption failed"
                    );
                    return Err(e).context("WAL decryption failed");
                }
            };
            buf[..send_size].copy_from_slice(&decrypted);
        }

        // Decide whether to reuse this file. If we don't set wal_segment here
        // a new reader will be opened next time.
        if self.pos.segment_offset(self.wal_seg_size) != 0 {
            self.wal_segment = Some(wal_segment);
        }

        Ok(send_size)
    }

    /// Open WAL segment at the current position of the reader.
    async fn open_segment(&mut self) -> Result<Pin<Box<dyn AsyncRead + Send + Sync>>> {
        let xlogoff = self.pos.segment_offset(self.wal_seg_size);
        let segno = self.pos.segment_number(self.wal_seg_size);
        let wal_file_name = XLogFileName(PG_TLI, segno, self.wal_seg_size);

        // Try to open local file, if we may have WAL locally
        if self.pos >= self.local_start_lsn {
            let res = open_wal_file(&self.timeline_dir, segno, self.wal_seg_size).await?;
            if let Some((mut file, _)) = res {
                let (prefix_len, version, is_plaintext) = match detect_segment_head(&mut file).await {
                    Ok(x) => x,
                    Err(_) => {
                        // Header not recognized (e.g., all zeros from open_or_create
                        // before initialize_first_segment wrote the XLOG page header,
                        // or a freshly truncated segment). Fall back to the current
                        // crypto configuration; for plaintext segments this means
                        // prefix_len=0 and no decryption.
                        let prefix_len = if self.crypto.is_some() {
                            WAL_SEGMENT_PREFIX_LEN
                        } else {
                            0
                        };
                        (prefix_len, None, false)
                    }
                };
                // 明确明文 segment 必须原样输出（历史明文数据，不做解密）；
                // 加密 segment 按版本解析 crypto；头未识别回退当前配置。
                self.wal_segment_crypto = if is_plaintext {
                    None
                } else {
                    match version {
                        Some(v) => self.crypto_for_version(v).await?,
                        None => self.crypto.clone(),
                    }
                };
                file.seek(SeekFrom::Start((xlogoff + prefix_len) as u64)).await?;
                return Ok(Box::pin(file));
            } else {
                // NotFound is expected, fall through to remote read
            }
        }

        // Try to open remote file, if remote reads are enabled
        if let Some(storage) = self.wal_backup.get_storage() {
            let remote_wal_file_path = self.remote_path.join(&wal_file_name);
            // 远端 segment：先取头部检测前缀与密钥版本（一次小请求），再按偏移下载。
            let mut head_stream = read_object(&storage, &remote_wal_file_path, 0).await?;
            let mut head = [0u8; 8];
            let n = head_stream.read(&mut head).await?;
            let (prefix_len, version, is_plaintext) = match detect_segment_encryption(&head[..n]) {
                Ok(SegmentEncryption::Plaintext) => (0, None, true),
                Ok(SegmentEncryption::Encrypted { version, prefix_len }) => {
                    (prefix_len, Some(version), false)
                }
                Err(_) => {
                    // Header not recognized; fall back to current crypto configuration.
                    let prefix_len = if self.crypto.is_some() {
                        WAL_SEGMENT_PREFIX_LEN
                    } else {
                        0
                    };
                    (prefix_len, None, false)
                }
            };
            // 明确明文 segment 原样输出；加密 segment 按版本解析 crypto。
            self.wal_segment_crypto = if is_plaintext {
                None
            } else {
                match version {
                    Some(v) => self.crypto_for_version(v).await?,
                    None => self.crypto.clone(),
                }
            };
            return read_object(
                &storage,
                &remote_wal_file_path,
                (xlogoff + prefix_len) as u64,
            )
            .await;
        }

        bail!("WAL segment is not found")
    }

}

/// Helper function for opening WAL segment `segno` in `dir`. Returns file and
/// whether it is .partial.
pub(crate) async fn open_wal_file(
    timeline_dir: &Utf8Path,
    segno: XLogSegNo,
    wal_seg_size: usize,
) -> Result<Option<(tokio::fs::File, bool)>> {
    let (wal_file_path, wal_file_partial_path) = wal_file_paths(timeline_dir, segno, wal_seg_size);

    // First try to open the .partial file.
    let mut partial_path = wal_file_path.to_owned();
    partial_path.set_extension("partial");
    if let Ok(opened_file) = tokio::fs::File::open(&wal_file_partial_path).await {
        return Ok(Some((opened_file, true)));
    }

    // If that failed, try it without the .partial extension.
    let pf_res = tokio::fs::File::open(&wal_file_path).await;
    if let Err(e) = &pf_res {
        if e.kind() == ErrorKind::NotFound {
            return Ok(None);
        }
    }
    let pf = pf_res
        .with_context(|| format!("failed to open WAL file {wal_file_path:#}"))
        .map_err(|e| {
            warn!("{e}");
            e
        })?;

    Ok(Some((pf, false)))
}

/// Helper returning full path to WAL segment file and its .partial brother.
pub fn wal_file_paths(
    timeline_dir: &Utf8Path,
    segno: XLogSegNo,
    wal_seg_size: usize,
) -> (Utf8PathBuf, Utf8PathBuf) {
    let wal_file_name = XLogFileName(PG_TLI, segno, wal_seg_size);
    let wal_file_path = timeline_dir.join(wal_file_name.clone());
    let wal_file_partial_path = timeline_dir.join(wal_file_name + ".partial");
    (wal_file_path, wal_file_partial_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{CtrWalCrypto, KmsWalCrypto, WalCrypto};
    use neon_encryption::key::DataKey;
    use postgres_ffi::v17::wal_generator::{LogicalMessageGenerator, WalGenerator};
    use utils::id::{TenantId, TimelineId};

    fn make_ttid() -> TenantTimelineId {
        TenantTimelineId::new(
            TenantId::from([0x11; 16]),
            TimelineId::from([0x22; 16]),
        )
    }

    fn make_state(ttid: &TenantTimelineId, start_lsn: Lsn) -> TimelinePersistentState {
        let mut state = TimelinePersistentState::empty();
        state.tenant_id = ttid.tenant_id;
        state.timeline_id = ttid.timeline_id;
        state.local_start_lsn = start_lsn;
        state.timeline_start_lsn = start_lsn;
        state
    }

    /// M1 端到端闭环：write_wal 加密落盘 → 磁盘是密文 → read_wal 解密还原明文。
    #[tokio::test]
    async fn encrypted_write_read_roundtrip() -> anyhow::Result<()> {
        let tempdir = camino_tempfile::tempdir()?;
        let timeline_dir = tempdir.path().join("timeline");
        tokio::fs::create_dir_all(&timeline_dir).await?;

        let ttid = make_ttid();
        // Real PG WAL records start at 8-byte alignment, not 16-byte
        // alignment. Use a start LSN that is 8 mod 16 like production
        // (e.g. a checkpoint end LSN) to exercise mid-block encryption.
        let start_lsn = Lsn(0x1008);
        let state = make_state(&ttid, start_lsn);

        let crypto: Arc<dyn WalCrypto> = Arc::new(CtrWalCrypto::test_default());
        let mut storage =
            PhysicalStorage::new(&ttid, &timeline_dir, &state, true, Some(crypto.clone()), None)
                .await?;

        // 初始化：truncate 到起始 LSN（清 pending 标志并建立 segment 文件）
        storage.truncate_wal(start_lsn).await?;

        // 生成若干条真实 WAL record
        let mut generator = WalGenerator::new(
            LogicalMessageGenerator::new(c"m1-test", b"encrypted payload"),
            start_lsn,
        );
        let mut written = Vec::new();
        let mut next_lsn = start_lsn;
        for _ in 0..3 {
            let (lsn, bytes) = generator.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            storage.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }

        // 拼接写入的明文，应与读回一致（reader 可能一次读多/少，按 LSN 范围对拍）
        let mut expected = Vec::new();
        for (lsn, bytes) in &written {
            let start_off = (lsn.0 - start_lsn.0) as usize;
            while expected.len() < start_off + bytes.len() {
                expected.push(0);
            }
            expected[start_off..start_off + bytes.len()].copy_from_slice(bytes);
        }

        // 读回并验证明文一致。读取缓冲只覆盖已写入区域：
        // 未写入区域是 truncate 时扩展的全零字节，会被 XTS 解密成伪随机数据，
        // 真实读取者只请求已写入 LSN 范围，不会读到它们。
        let mut buf = vec![0u8; expected.len()];
        let mut reader = WalReader::new(
            &ttid,
            timeline_dir.clone(),
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            Some(crypto.clone()),
            None,
        )?;
        let n = reader.read(&mut buf).await?;
        assert_eq!(n, expected.len(), "reader must return exactly the written bytes");
        assert_eq!(
            &buf[..n], &expected,
            "decrypted WAL mismatch"
        );
        // 关键验证：磁盘上是密文，不是明文
        // truncate 后 segment 处于 `.partial` 状态，读该文件验证
        let segno = start_lsn.segment_number(storage.wal_seg_size);
        let (_, partial_path) = wal_file_paths(&timeline_dir, segno, storage.wal_seg_size);
        let path = partial_path;
        let disk_bytes = tokio::fs::read(&path).await?;
        let offset = start_lsn.segment_offset(storage.wal_seg_size);
        assert!(
            !disk_bytes[offset..offset + expected.len()].starts_with(&expected),
            "disk must contain ciphertext, not plaintext"
        );

        // 再验证：不带 crypto 的 reader 读出来不是明文（证明磁盘确实加密）
        let mut plain_reader = WalReader::new(
            &ttid,
            timeline_dir.clone(),
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            None,
            None,
        )?;
        let mut raw_buf = vec![0u8; expected.len()];
        let m = plain_reader.read(&mut raw_buf).await?;
        assert_ne!(
            &raw_buf[..m],
            &expected,
            "reader without crypto must see ciphertext"
        );

        // M4：验证 segment 文件头是明文版本前缀（NEK1 + version）
        assert_eq!(
            detect_segment_encryption(&disk_bytes[..WAL_SEGMENT_PREFIX_LEN]).unwrap(),
            SegmentEncryption::Encrypted {
                version: crypto.key_version(),
                prefix_len: WAL_SEGMENT_PREFIX_LEN
            },
            "encrypted segment must carry NEK1 version prefix"
        );

        // M4：模拟重启 —— 设置 commit_lsn 后重新构造存储，
        // find_end_of_wal 必须能跳过前缀扫描并找到正确终点。
        let mut state2 = make_state(&ttid, start_lsn);
        state2.commit_lsn = next_lsn;
        let storage2 = PhysicalStorage::new(
            &ttid,
            &timeline_dir,
            &state2,
            true,
            Some(crypto.clone()),
            None,
        )
        .await?;
        assert_eq!(
            storage2.write_lsn, next_lsn,
            "find_end_of_wal must scan prefixed segment correctly"
        );
        assert_eq!(storage2.flush_lsn, next_lsn);

        Ok(())
    }

    /// 回归：SK 开启加密（crypto=Some）但 timeline 存在历史明文 segment
    /// （加密迁移/启用前的旧数据，如混合状态 timeline）时，streaming 读取
    /// 必须原样输出明文，**不能**对明文执行解密。
    ///
    /// 背景 bug：`open_segment` 把 `version=None`（明文段）与"头未识别"
    /// 混为一谈，统一绑定当前 crypto，导致 `WalReader::read` 对明文做
    /// AES-CTR 解密，输出乱码，`InterpretedWalReader` 解码失败
    /// （invalid xlog page header: xlp_magic=0x7B15, expected 0xD116）。
    #[tokio::test]
    async fn plaintext_segment_with_crypto_enabled_reads_as_plaintext() -> anyhow::Result<()> {
        let tempdir = camino_tempfile::tempdir()?;
        let timeline_dir = tempdir.path().join("timeline");
        tokio::fs::create_dir_all(&timeline_dir).await?;

        let ttid = make_ttid();
        // 对齐 segment 开头，保证明文 XLOG header 落在文件头（可被识别为明文）。
        let start_lsn = Lsn(0x2000000);
        let state = make_state(&ttid, start_lsn);

        // 1. 用无 crypto 的 storage 写入明文 WAL（模拟加密启用前的历史明文数据）
        let mut plain_storage =
            PhysicalStorage::new(&ttid, &timeline_dir, &state, true, None, None).await?;
        plain_storage.truncate_wal(start_lsn).await?;

        let mut generator = WalGenerator::new(
            LogicalMessageGenerator::new(c"plaintext-seg", b"legacy plaintext data"),
            start_lsn,
        );
        let mut written = Vec::new();
        let mut next_lsn = start_lsn;
        for _ in 0..3 {
            let (lsn, bytes) = generator.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            plain_storage.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }
        let total = written.iter().map(|(_, b)| b.len()).sum::<usize>();

        // 2. 带 crypto 的 reader 读取，必须得到明文（修复前会被错误解密成乱码）
        let crypto: Arc<dyn WalCrypto> = Arc::new(CtrWalCrypto::test_default());
        let mut reader = WalReader::new(
            &ttid,
            timeline_dir.clone(),
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            Some(crypto.clone()),
            None,
        )?;
        let mut buf = vec![0u8; total];
        let n = reader.read(&mut buf).await?;
        assert_eq!(n, total, "reader must return exactly the written bytes");

        // 3. 逐条对拍：明文段必须原样读出，不得被解密破坏
        let mut off = 0usize;
        for (lsn, bytes) in &written {
            let start_off = (lsn.0 - start_lsn.0) as usize;
            assert_eq!(
                &buf[start_off..start_off + bytes.len()],
                &bytes[..],
                "plaintext segment must be read back as-is (no decryption) at LSN {lsn}"
            );
            off = start_off + bytes.len();
        }
        assert_eq!(off, total);

        // 4. 磁盘验证：明文段文件头确实是 XLOG magic（明文），不是 NEK1 前缀
        let segno = start_lsn.segment_number(reader.wal_seg_size);
        let (_, partial_path) = wal_file_paths(&timeline_dir, segno, reader.wal_seg_size);
        let disk_bytes = tokio::fs::read(&partial_path).await?;
        assert_eq!(
            detect_segment_encryption(&disk_bytes[..8]).unwrap(),
            SegmentEncryption::Plaintext,
            "plaintext segment must carry XLOG magic, not NEK1 prefix"
        );

        Ok(())
    }

    /// M4 混合版本读取：第 1 段用 v1 加密、第 2 段用 v2 加密，统一读回必须全部正确。
    #[tokio::test]
    async fn mixed_version_segments_roundtrip() -> anyhow::Result<()> {
        let tempdir = camino_tempfile::tempdir()?;
        let timeline_dir = tempdir.path().join("timeline");
        tokio::fs::create_dir_all(&timeline_dir).await?;

        let ttid = make_ttid();
        let start_lsn = Lsn(0x1000);

        // 不同版本的两把密钥
        let crypto_v1: Arc<dyn WalCrypto> = Arc::new(CtrWalCrypto::test_default());
        let dk2 = DataKey::new([0x77; 32], 2);
        let crypto_v2: Arc<dyn WalCrypto> = Arc::new(KmsWalCrypto::new(&dk2, [0x11; 16], [1, 2, 3, 4]));

        // resolver：按版本返回对应 crypto
        let resolver: CryptoResolver = {
            let crypto_v1 = crypto_v1.clone();
            let crypto_v2 = crypto_v2.clone();
            Arc::new(move |version: u32| {
            let v1 = crypto_v1.clone();
            let v2 = crypto_v2.clone();
            Box::pin(async move {
                Ok(match version {
                    1 => Some(v1 as Arc<dyn WalCrypto>),
                    2 => Some(v2 as Arc<dyn WalCrypto>),
                    _ => None,
                })
            })
            })
        };

        // 探一条记录长度，据此把小 segment 设为 k 条记录正好一段
        let mut probe = WalGenerator::new(
            LogicalMessageGenerator::new(c"mix", b"payload"),
            start_lsn,
        );
        let (_, first_bytes) = probe.next().expect("wal generator exhausted");
        let rec_len = first_bytes.len() as u64;
        let k = 8u64;
        let mut state = make_state(&ttid, start_lsn);
        state.server.wal_seg_size = (rec_len * k) as u32;
        let boundary = start_lsn.0 + rec_len * k;

        // 第 1 段：v1 写入恰好 k 条（到 segment 边界）
        let mut storage1 =
            PhysicalStorage::new(&ttid, &timeline_dir, &state, true, Some(crypto_v1.clone()), Some(resolver.clone()))
                .await?;
        storage1.truncate_wal(start_lsn).await?;
        let mut generator = WalGenerator::new(
            LogicalMessageGenerator::new(c"mix", b"payload"),
            start_lsn,
        );
        let mut written = Vec::new();
        let mut next_lsn = start_lsn;
        for _ in 0..k {
            let (lsn, bytes) = generator.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            storage1.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }
        assert_eq!(next_lsn.0, boundary, "v1 must fill the first segment exactly");

        // 第 2 段：v2 从 segment 边界继续写（新 segment 带 v2 前缀）
        let mut storage2 =
            PhysicalStorage::new(&ttid, &timeline_dir, &state, true, Some(crypto_v2.clone()), Some(resolver.clone()))
                .await?;
        storage2.truncate_wal(Lsn(boundary)).await?;
        let mut generator2 = WalGenerator::new(
            LogicalMessageGenerator::new(c"mix", b"payload"),
            Lsn(boundary),
        );
        for _ in 0..k {
            let (lsn, bytes) = generator2.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            storage2.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }

        // 读回（当前 crypto=v2，旧段经 resolver 用 v1）：整段明文必须与写入一致
        let mut expected = Vec::new();
        for (_, bytes) in &written {
            expected.extend_from_slice(bytes);
        }
        let mut buf = vec![0u8; expected.len()];
        let mut reader = WalReader::new(
            &ttid,
            timeline_dir,
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            Some(crypto_v2.clone()),
            Some(resolver),
        )?;
        let mut n = 0usize;
        while n < expected.len() {
            n += reader.read(&mut buf[n..]).await?;
        }
        assert_eq!(n, expected.len(), "reader must return all mixed-version bytes");
        assert_eq!(&buf[..n], &expected[..], "mixed v1/v2 WAL mismatch");

        Ok(())
    }

    /// 回归：位置可寻址 CTR 下，非 16B 倍数（8B）的加密 WAL 分块读取必须
    /// 成功且内容正确，不误增解密错误计数（`safekeeper_wal_decrypt_errors_total`）。
    #[tokio::test]
    async fn wal_decrypt_short_chunk_succeeds() -> anyhow::Result<()> {
        let tempdir = camino_tempfile::tempdir()?;
        let timeline_dir = tempdir.path().join("timeline");
        tokio::fs::create_dir_all(&timeline_dir).await?;

        let ttid = make_ttid();
        let start_lsn = Lsn(0x1000);
        let state = make_state(&ttid, start_lsn);

        let crypto: Arc<dyn WalCrypto> = Arc::new(CtrWalCrypto::test_default());
        let mut storage = PhysicalStorage::new(
            &ttid,
            &timeline_dir,
            &state,
            true,
            Some(crypto.clone()),
            None,
        )
        .await?;
        storage.truncate_wal(start_lsn).await?;
        // 写入 8 字节明文 WAL（非 16B 倍数）
        storage.write_wal(start_lsn, b"12345678").await?;
        storage.flush_wal().await?;

        let before = WAL_DECRYPT_ERRORS.get();
        let mut reader = WalReader::new(
            &ttid,
            timeline_dir.clone(),
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            Some(crypto.clone()),
            None,
        )?;
        let mut buf = vec![0u8; 8];
        let n = reader.read(&mut buf).await?;
        assert_eq!(n, 8);
        assert_eq!(&buf[..n], b"12345678");
        assert_eq!(WAL_DECRYPT_ERRORS.get(), before);
        Ok(())
    }

    /// Regression: encrypted WAL must be readable back when records cross
    /// segment boundaries and the reader uses fixed-size chunks that do not
    /// align to record boundaries. Reproduces the production failure where
    /// the interpreted WAL sender hit "invalid xlog page header".
    /// Fixed by making the CTR keystream position-continuous (16B block +
    /// intra-block byte offset derived from the absolute LSN), so any chunk
    /// can be decrypted independently of record/write-buffer boundaries.
    #[tokio::test]
    async fn encrypted_streaming_read_across_segments() -> anyhow::Result<()> {
        let tempdir = camino_tempfile::tempdir()?;
        let timeline_dir = tempdir.path().join("timeline");
        tokio::fs::create_dir_all(&timeline_dir).await?;

        let ttid = make_ttid();
        let start_lsn = Lsn(0x1000);
        let crypto: Arc<dyn WalCrypto> = Arc::new(CtrWalCrypto::test_default());

        // Probe record length from the generator.
        let mut probe = WalGenerator::new(
            LogicalMessageGenerator::new(c"repro", b"payload"),
            start_lsn,
        );
        let (_, first_bytes) = probe.next().expect("wal generator exhausted");
        let rec_len = first_bytes.len() as u64;
        assert_eq!(rec_len % 8, 0);

        // Real 16MB segments (default from `empty()`); records are written one
        // per write_wal call, exactly like whole-record AppendRequests.
        let state = make_state(&ttid, start_lsn);
        assert_eq!(state.server.wal_seg_size, 16 * 1024 * 1024);

        let mut storage = PhysicalStorage::new(
            &ttid,
            &timeline_dir,
            &state,
            true,
            Some(crypto.clone()),
            None,
        )
        .await?;
        storage.truncate_wal(start_lsn).await?;

        let n = 1000u64;
        let mut generator = WalGenerator::new(
            LogicalMessageGenerator::new(c"repro", b"payload"),
            start_lsn,
        );
        let mut written = Vec::new();
        let mut next_lsn = start_lsn;
        for _ in 0..n {
            let (lsn, bytes) = generator.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            storage.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }
        storage.flush_wal().await?;

        // Read back exactly like the streaming WAL sender: fixed 128-byte
        // chunks that cross record and segment boundaries.
        let mut reader = WalReader::new(
            &ttid,
            timeline_dir,
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            Some(crypto.clone()),
            None,
        )?;
        const CHUNK: usize = 128;
        let mut buf = vec![0u8; CHUNK];
        let mut expected = Vec::new();
        for (_, bytes) in &written {
            expected.extend_from_slice(bytes);
        }
        let mut got = Vec::new();
        while got.len() < expected.len() {
            let nread = reader.read(&mut buf).await?;
            assert!(nread > 0, "unexpected EOF before all records were read");
            // The reader returns whole records and may overshoot the requested
            // end; the streaming caller bounds the output by its end LSN.
            let take = min(nread, expected.len() - got.len());
            got.extend_from_slice(&buf[..take]);
        }
        assert_eq!(got.len(), expected.len());
        if let Some(i) = got.iter().zip(expected.iter()).position(|(a, b)| a != b) {
            panic!(
                "first mismatch at byte {i} (lsn 0x{:X}): got {:02x?} expected {:02x?}",
                start_lsn.0 + i as u64,
                &got[i..(i + 32).min(got.len())],
                &expected[i..(i + 32).min(expected.len())]
            );
        }
        assert_eq!(
            got, expected,
            "streaming read of encrypted WAL must match written plaintext"
        );

        Ok(())
    }

    /// Regression: flush_wal must not bail when the last write completed a WAL
    /// segment exactly at a segment boundary. In that case write_in_segment
    /// fsyncs, renames and closes the segment file, leaving no open file, while
    /// flush_record_lsn still lags behind write_record_lsn. This reproduces the
    /// production failure "unexpected unflushed data with no open file" seen
    /// once WAL crossed a 16MB segment boundary mid-stream.
    #[tokio::test]
    async fn flush_wal_at_segment_boundary() -> anyhow::Result<()> {
        let tempdir = camino_tempfile::tempdir()?;
        let timeline_dir = tempdir.path().join("timeline");
        tokio::fs::create_dir_all(&timeline_dir).await?;

        let ttid = make_ttid();
        let start_lsn = Lsn(0x1000);
        let crypto: Arc<dyn WalCrypto> = Arc::new(CtrWalCrypto::test_default());

        // Probe record length; make one segment hold exactly `k` records.
        let mut probe = WalGenerator::new(
            LogicalMessageGenerator::new(c"reg", b"payload"),
            start_lsn,
        );
        let (_, first_bytes) = probe.next().expect("wal generator exhausted");
        let rec_len = first_bytes.len() as u64;
        let k = 8u64;

        let mut state = make_state(&ttid, start_lsn);
        state.server.wal_seg_size = (rec_len * k) as u32;
        let boundary = start_lsn.0 + rec_len * k;
        let end_after_second_segment = start_lsn.0 + 2 * rec_len * k;

        let mut storage = PhysicalStorage::new(
            &ttid,
            &timeline_dir,
            &state,
            true,
            Some(crypto.clone()),
            None,
        )
        .await?;
        storage.truncate_wal(start_lsn).await?;

        // Fill the first segment exactly up to the boundary WITHOUT flushing in
        // between: write_lsn == write_record_lsn == boundary, but
        // flush_record_lsn lags behind (the pre-fix bail condition).
        let mut generator = WalGenerator::new(
            LogicalMessageGenerator::new(c"reg", b"payload"),
            start_lsn,
        );
        let mut written = Vec::new();
        let mut next_lsn = start_lsn;
        for _ in 0..k {
            let (lsn, bytes) = generator.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            storage.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }
        assert_eq!(
            next_lsn.0, boundary,
            "records must fill the first segment exactly"
        );
        assert_eq!(storage.write_lsn, Lsn(boundary));
        assert_eq!(
            storage.flush_lsn, Lsn(boundary),
            "completed segment must advance flush_lsn"
        );
        assert!(
            storage.flush_record_lsn < storage.write_record_lsn,
            "test precondition: flush_record_lsn must lag write_record_lsn"
        );

        // The bug: this used to bail with "unexpected unflushed data with no
        // open file" because self.file was None at a segment boundary.
        storage.flush_wal().await?;
        assert_eq!(storage.flush_record_lsn, storage.write_record_lsn);
        assert_eq!(storage.flush_lsn, Lsn(boundary));

        // Continue writing in the next segment and flush again.
        for _ in 0..k {
            let (lsn, bytes) = generator.next().expect("wal generator exhausted");
            assert_eq!(lsn, next_lsn);
            storage.write_wal(lsn, &bytes).await?;
            written.push((lsn, bytes.to_vec()));
            next_lsn += bytes.len() as u64;
        }
        storage.flush_wal().await?;
        assert_eq!(storage.write_lsn, Lsn(end_after_second_segment));
        assert_eq!(storage.flush_lsn, storage.write_lsn);
        assert_eq!(storage.flush_record_lsn, storage.write_record_lsn);

        // Read everything back across both segments; must match plaintext.
        let mut expected = Vec::new();
        for (_, bytes) in &written {
            expected.extend_from_slice(bytes);
        }
        let mut buf = vec![0u8; expected.len()];
        let mut reader = WalReader::new(
            &ttid,
            timeline_dir,
            &state,
            start_lsn,
            Arc::new(WalBackup::new(&crate::SafeKeeperConf::dummy()).await?),
            Some(crypto.clone()),
            None,
        )?;
        let mut n = 0usize;
        while n < expected.len() {
            n += reader.read(&mut buf[n..]).await?;
        }
        assert_eq!(n, expected.len(), "reader must return all boundary bytes");
        assert_eq!(&buf[..n], &expected[..], "WAL mismatch after boundary flush");

        Ok(())
    }

    /// Perf probe (not a correctness test): measure safekeeper WAL write-path
    /// stage costs with crypto disabled vs enabled, reusing the
    /// `WAL_OP_STAGE_SECONDS` instrumentation. Run explicitly with:
    /// `cargo test -p safekeeper --lib wal_write_stage_cost_probe -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn wal_write_stage_cost_probe() -> anyhow::Result<()> {
        use std::collections::HashMap;

        fn stage_stats() -> HashMap<String, (f64, u64)> {
            let mut out = HashMap::new();
            for mf in metrics::gather() {
                if mf.get_name() != "safekeeper_wal_op_stage_seconds" {
                    continue;
                }
                for m in mf.get_metric() {
                    let op = m
                        .get_label()
                        .iter()
                        .find(|l| l.get_name() == "operation")
                        .map(|l| l.get_value().to_string())
                        .unwrap_or_default();
                    let h = m.get_histogram();
                    out.insert(op, (h.get_sample_sum(), h.get_sample_count()));
                }
            }
            out
        }

        async fn run_once(
            encrypted: bool,
            n: usize,
            flush_every: usize,
        ) -> anyhow::Result<(f64, u64, HashMap<String, (f64, u64)>)> {
            let tempdir = camino_tempfile::tempdir()?;
            let timeline_dir = tempdir.path().join("timeline");
            tokio::fs::create_dir_all(&timeline_dir).await?;
            let ttid = make_ttid();
            let start_lsn = Lsn(0x1000);
            let state = make_state(&ttid, start_lsn);
            let crypto: Option<Arc<dyn WalCrypto>> = if encrypted {
                Some(Arc::new(CtrWalCrypto::test_default()))
            } else {
                None
            };
            let mut storage = PhysicalStorage::new(&ttid, &timeline_dir, &state, true, crypto, None)
                .await?;
            storage.truncate_wal(start_lsn).await?;

            let before = stage_stats();
            let payload = vec![0xabu8; 6000];
            let mut generator = WalGenerator::new(
                LogicalMessageGenerator::new(c"probe", &payload),
                start_lsn,
            );
            let mut next_lsn = start_lsn;
            let t_total = Instant::now();
            let mut flushes = 0u64;
            for i in 0..n {
                let (lsn, bytes) = generator.next().expect("wal generator exhausted");
                assert_eq!(lsn, next_lsn);
                storage.write_wal(lsn, &bytes).await?;
                next_lsn += bytes.len() as u64;
                if i % flush_every == flush_every - 1 {
                    storage.flush_wal().await?;
                    flushes += 1;
                }
            }
            let total = t_total.elapsed().as_secs_f64();
            let after = stage_stats();
            let mut delta = HashMap::new();
            for (k, v) in &after {
                let b = before.get(k).copied().unwrap_or((0.0, 0));
                delta.insert(k.clone(), (v.0 - b.0, v.1 - b.1));
            }
            Ok((total, flushes, delta))
        }

        const N: usize = 20000;
        const FLUSH_EVERY: usize = 128;

        let (plain_total, plain_flushes, plain_stages) = run_once(false, N, FLUSH_EVERY).await?;
        let (enc_total, enc_flushes, enc_stages) = run_once(true, N, FLUSH_EVERY).await?;

        println!("=== safekeeper WAL write path, {N} x 6KB records, flush every {FLUSH_EVERY} ===");
        println!(
            "{:<22} {:>12} {:>12} {:>12}",
            "stage", "plain_avg_us", "enc_avg_us", "delta_us"
        );
        let mut keys: Vec<&String> = plain_stages
            .keys()
            .chain(enc_stages.keys())
            .collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            let (ps, pc) = plain_stages.get(k).copied().unwrap_or((0.0, 0));
            let (es, ec) = enc_stages.get(k).copied().unwrap_or((0.0, 0));
            let pavg = if pc > 0 { ps / pc as f64 * 1e6 } else { 0.0 };
            let eavg = if ec > 0 { es / ec as f64 * 1e6 } else { 0.0 };
            println!(
                "{:<22} {:>12.2} {:>12.2} {:>12.2}",
                k,
                pavg,
                eavg,
                eavg - pavg
            );
        }
        println!(
            "write_wal total (wall): plain={plain_total:.3}s enc={enc_total:.3}s delta={:.3}s ({:+.1}%)",
            enc_total - plain_total,
            (enc_total - plain_total) / plain_total * 100.0
        );
        println!("flushes: plain={plain_flushes} enc={enc_flushes}");

        Ok(())
    }
}
