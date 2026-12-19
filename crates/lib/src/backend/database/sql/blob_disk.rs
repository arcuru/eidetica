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

/// Write a blob's bytes to its backing file atomically.
///
/// Always publish the verified bytes, even if the final path already exists:
/// an earlier write may have been cancelled before syncing its rename, or the
/// existing file may be corrupt. A same-directory temporary file keeps the
/// rename on one device.
pub async fn write_atomic(dir: &Path, file_id: Uuid, data: &[u8]) -> Result<()> {
    let final_path = blob_path(dir, file_id);
    tokio::fs::create_dir_all(dir).await.map_err(io_err)?;

    // Unique temp name so concurrent writers of the same (or different) blobs
    // never collide on the staging file. Same directory => same device => the
    // final rename is atomic.
    let tmp_path = dir.join(format!(".tmp-{}", uuid::Uuid::new_v4()));

    // Scope the file handle so it is closed before the rename.
    {
        let mut file = tokio::fs::File::create(&tmp_path).await.map_err(io_err)?;
        file.write_all(data).await.map_err(io_err)?;
        // Tokio can defer write errors until flush. Surface them before
        // syncing or replacing the published file.
        file.flush().await.map_err(io_err)?;
        file.sync_all().await.map_err(io_err)?;
    }

    // Atomic publish. A re-put can replace a damaged file at the same path.
    if let Err(e) = tokio::fs::rename(&tmp_path, &final_path).await {
        // Best-effort cleanup of our temp file; ignore failure.
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(io_err(e));
    }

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
