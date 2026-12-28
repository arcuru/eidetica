//! Crash-durable content-addressed files for the SQL blob tier.
//!
//! SQL holds the size, Bao outboard, recency and location; large blob bytes live
//! in files named by row-owned IDs. Writes sync a same-directory temporary file, rename
//! atomically, then sync the containing directory. Range reads seek to a window.

use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

use crate::Result;
use crate::backend::{DEFAULT_MAX_BLOB_BYTES, errors::BackendError, verify_blob_size};
use crate::entry::ID;

/// Map an I/O failure to a backend error, preserving the source.
fn io_err(source: std::io::Error) -> crate::Error {
    BackendError::FileIo { source }.into()
}

/// The parsed file ID is always a single safe path segment.
fn blob_path(dir: &Path, file_id: Uuid) -> PathBuf {
    dir.join(file_id.to_string())
}

/// Owns only the exclusively created staging name, never the published path.
struct StagingPath {
    path: PathBuf,
    published: bool,
}

impl StagingPath {
    async fn create(dir: &Path) -> Result<(tokio::fs::File, Self)> {
        let path = dir.join(format!(".tmp-{}", Uuid::new_v4()));
        // Open and arm cleanup in the same blocking action. Cancellation of
        // the await drops its output even if the open finishes after cancellation.
        let (file, staging) = tokio::task::spawn_blocking(move || {
            let file = std::fs::File::create_new(&path)?;
            Ok::<_, std::io::Error>((
                file,
                Self {
                    path,
                    published: false,
                },
            ))
        })
        .await
        .map_err(|error| io_err(std::io::Error::other(error)))?
        .map_err(io_err)?;
        Ok((tokio::fs::File::from_std(file), staging))
    }

    async fn publish(mut self, final_path: &Path) -> Result<()> {
        tokio::fs::rename(&self.path, final_path)
            .await
            .map_err(io_err)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagingPath {
    fn drop(&mut self) {
        // Best effort, including when the future is cancelled. If rename won
        // the race or already completed, the staging name no longer exists.
        if !self.published {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Publish verified bytes for a fresh generation. A same-directory temporary
/// file keeps the rename on one device.
pub async fn write_atomic(dir: &Path, file_id: Uuid, data: &[u8]) -> Result<()> {
    let final_path = blob_path(dir, file_id);
    tokio::fs::create_dir_all(dir).await.map_err(io_err)?;

    let (mut file, staging) = StagingPath::create(dir).await?;
    file.write_all(data).await.map_err(io_err)?;
    // Tokio can defer write errors until flush. Surface them before
    // syncing or publishing the file.
    file.flush().await.map_err(io_err)?;
    file.sync_all().await.map_err(io_err)?;
    drop(file);

    staging.publish(&final_path).await?;

    // Durably persist the rename itself: POSIX does not guarantee a rename (or
    // create) survives a crash until the *containing directory* is fsync'd.
    // Without this, `sync_all` above makes the bytes durable but the publish can
    // still be lost on power failure, leaving a row pointing at a file that
    // never appeared. fsync the directory so the row and the file stay
    // consistent across a crash.
    // Also persist newly-created directory entries, not only the blob rename.
    // `create_dir_all` can have created more than one level for a configured tier.
    let absolute_dir = std::path::absolute(dir).map_err(io_err)?;
    for directory in absolute_dir.ancestors() {
        let handle = tokio::fs::File::open(directory).await.map_err(io_err)?;
        handle.sync_all().await.map_err(io_err)?;
    }
    Ok(())
}

fn check_size_limit(size: u64) -> Result<()> {
    if size > DEFAULT_MAX_BLOB_BYTES as u64 {
        return Err(BackendError::BlobTooLarge {
            size: usize::try_from(size).unwrap_or(usize::MAX),
            max: DEFAULT_MAX_BLOB_BYTES,
        }
        .into());
    }
    Ok(())
}

/// Read only the requested window of an on-disk blob. Clamp to the declared
/// length after checking it against the open file. An empty or past-end range
/// yields empty bytes. Returns `None` if the file is absent.
pub async fn read_range(
    dir: &Path,
    file_id: Uuid,
    cid: &ID,
    size: u64,
    range: std::ops::Range<u64>,
) -> Result<Option<Vec<u8>>> {
    check_size_limit(size)?;
    let mut file = match tokio::fs::File::open(blob_path(dir, file_id)).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(e)),
    };

    check_file_size(&file, cid, size).await?;
    read_window(&mut file, cid, size, range).await.map(Some)
}

async fn check_file_size(file: &tokio::fs::File, cid: &ID, size: u64) -> Result<()> {
    let actual = file.metadata().await.map_err(io_err)?.len();
    check_size_limit(actual)?;
    verify_blob_size(cid, size, actual)
}

async fn read_window(
    file: &mut tokio::fs::File,
    cid: &ID,
    size: u64,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>> {
    let start = range.start.min(size);
    let end = range.end.clamp(start, size);
    let mut buf = vec![0u8; (end - start) as usize];
    if !buf.is_empty() {
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(io_err)?;
        file.read_exact(&mut buf).await.map_err(io_err)?;
    }
    // Recheck the same open file, even for empty windows. A fixed-length read
    // cannot on its own distinguish an unchanged file from one that grew.
    check_file_size(file, cid, size).await?;
    Ok(buf)
}

/// Delete a blob's on-disk file. Absent is success (the goal state is reached).
pub async fn delete(dir: &Path, file_id: Uuid) -> Result<()> {
    match tokio::fs::remove_file(blob_path(dir, file_id)).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disk_blob_staging_path_is_removed_on_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("unrelated");
        std::fs::write(&other, b"keep").unwrap();
        let (ready, opened) = tokio::sync::oneshot::channel();
        let writer = tokio::spawn({
            let dir = dir.path().to_owned();
            async move {
                let (_file, staging) = StagingPath::create(&dir).await.unwrap();
                ready.send(staging.path.clone()).unwrap();
                std::future::pending::<()>().await;
            }
        });
        let staging = opened.await.unwrap();
        assert!(staging.exists());
        writer.abort();
        assert!(writer.await.unwrap_err().is_cancelled());
        assert!(!staging.exists());
        assert_eq!(std::fs::read(other).unwrap(), b"keep");
    }

    #[tokio::test]
    async fn disk_blob_failed_rename_cleans_only_the_staging_file() {
        let dir = tempfile::tempdir().unwrap();
        let existing = Uuid::new_v4();
        write_atomic(dir.path(), existing, b"keep").await.unwrap();
        let replacement = Uuid::new_v4();
        let blocked = blob_path(dir.path(), replacement);
        std::fs::create_dir(&blocked).unwrap();

        let result = write_atomic(dir.path(), replacement, b"new bytes").await;
        assert!(
            matches!(result, Err(crate::Error::Backend(error)) if matches!(error.as_ref(),
                BackendError::FileIo { source } if source.kind() == std::io::ErrorKind::IsADirectory
            ))
        );
        assert!(blocked.is_dir());
        assert_eq!(
            std::fs::read(blob_path(dir.path(), existing)).unwrap(),
            b"keep"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn disk_blob_read_rejects_growth_after_length_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blob");
        let bytes = b"blob";
        tokio::fs::write(&path, bytes).await.unwrap();
        let mut file = tokio::fs::File::open(&path).await.unwrap();
        let len = file.metadata().await.unwrap().len();
        // Enlarge the same inode after the reader has sampled its length.
        let writer = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .await
            .unwrap();
        writer.set_len(len + 1).await.unwrap();
        let cid = ID::from_bytes(bytes);
        for range in [0..len, len..len] {
            let result = read_window(&mut file, &cid, len, range).await;
            assert!(
                matches!(result, Err(crate::Error::Backend(e)) if matches!(*e,
                    BackendError::BlobSizeMismatch { declared, actual, .. }
                        if declared == len && actual == len + 1
                ))
            );
        }
    }
}
