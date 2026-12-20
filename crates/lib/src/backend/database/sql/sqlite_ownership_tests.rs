use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use rustix::io::retry_on_intr;
use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

use super::{prepare_sqlite, sqlite_path_url};
use crate::backend::database::{Sqlite, SqliteCache};
use crate::backend::{BackendError, DerivedCachePolicy};

/// A two-way barrier: the child signals readiness, then holds its inherited
/// descriptors until the parent finishes its assertions and releases it.
struct PausedChild {
    pid: Option<Pid>,
    socket: UnixStream,
}

impl PausedChild {
    /// # Safety
    /// If there are other threads, `in_child` may only do async-signal-safe work.
    unsafe fn fork(in_child: impl FnOnce()) -> Self {
        let (socket, child) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(30));
        socket.set_read_timeout(timeout).unwrap();
        child.set_read_timeout(timeout).unwrap();
        let parent_fd = socket.as_raw_fd();
        let child_fd = child.as_raw_fd();

        // SAFETY: The caller constrains the callback. The child uses only raw
        // async-signal-safe syscalls otherwise and never leaves this branch.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: Both socket descriptors are live in the child, and the
            // one-byte buffers are valid for the corresponding I/O call.
            unsafe {
                libc::close(parent_fd);
                in_child();
                let mut byte = 1_u8;
                if libc::write(child_fd, (&raw const byte).cast(), 1) != 1
                    || libc::read(child_fd, (&raw mut byte).cast(), 1) != 1
                {
                    libc::_exit(1);
                }
                libc::_exit(0);
            }
        }

        drop(child);
        let mut child = Self {
            pid: Some(Pid::from_raw(pid).unwrap()),
            socket,
        };
        child.socket.read_exact(&mut [0]).expect("child readiness");
        child
    }

    fn finish(mut self) {
        self.socket.write_all(&[1]).expect("release paused child");
        let pid = self.pid.take().unwrap();
        let (_, status) = retry_on_intr(|| waitpid(Some(pid), WaitOptions::empty()))
            .unwrap()
            .unwrap();
        assert_eq!(status.exit_status(), Some(0), "child: {status:?}");
    }
}

impl Drop for PausedChild {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            let _ = kill_process(pid, Signal::KILL);
            let _ = retry_on_intr(|| waitpid(Some(pid), WaitOptions::empty()));
        }
    }
}

fn assert_owned<T>(result: crate::Result<T>, path: &Path) {
    let error = result
        .err()
        .expect("a live owner must exclude a competitor");
    assert!(
        matches!(&error, crate::Error::Backend(error)
            if matches!(&**error, BackendError::StorageAlreadyOwned { namespace }
                if Path::new(namespace) == path)),
        "expected StorageAlreadyOwned for {}, got {error:?}",
        path.display(),
    );
}

#[tokio::test]
async fn sqlite_owner_drop_releases_both_sidecars_with_a_paused_fork_child() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().canonicalize().unwrap().join("history.db");
    let cache = history.with_file_name("cache.db");
    let policy = DerivedCachePolicy::persistent;

    let owner = Sqlite::open_with_cache_path(&history, &cache, policy())
        .await
        .unwrap();
    drop(owner);
    let owner = Sqlite::open_with_cache_path(&history, &cache, policy())
        .await
        .expect("immediate reopen without fork must work");

    // SAFETY: The child does not run Rust destructors or touch either SQL pool.
    let child = unsafe { PausedChild::fork(|| {}) };
    assert_owned(Sqlite::open(&history).await, &history);
    assert_owned(SqliteCache::open(&cache, policy()).await, &cache);
    drop(owner);

    let reopened = Sqlite::open_with_cache_path(&history, &cache, policy())
        .await
        .expect("immediate reopen must work while the child retains both descriptors");
    child.finish();
    drop(reopened);
}

const GUARD_HELPER_ENV: &str = "EIDETICA_TEST_INHERITED_SQLITE_GUARD_DROP";

#[test]
fn child_drop_of_inherited_sqlite_guards_preserves_parent_claims() {
    let status = Command::new(std::env::current_exe().unwrap())
        .env(GUARD_HELPER_ENV, "1")
        .status()
        .unwrap();
    assert!(status.success(), "guard-drop helper: {status}");
}

// Runs in a fresh process before libtest starts threads. Do not start a SQL
// pool here: the child should run the real guard destructor, and nothing else.
#[ctor::ctor]
fn run_inherited_sqlite_guard_drop_helper() {
    if std::env::var_os(GUARD_HELPER_ENV).is_none() {
        return;
    }
    let result = std::panic::catch_unwind(check_inherited_guard_drop);
    std::process::exit(i32::from(result.is_err()));
}

fn check_inherited_guard_drop() {
    let dir = tempfile::tempdir().unwrap();
    let history = dir.path().canonicalize().unwrap().join("history.db");
    let cache = history.with_file_name("cache.db");
    let history_url = sqlite_path_url(&history).unwrap();
    let cache_url = sqlite_path_url(&cache).unwrap();
    let mut history_claim = prepare_sqlite(&history_url).unwrap();
    let mut cache_claim = prepare_sqlite(&cache_url).unwrap();

    // SAFETY: The helper has not started any other threads or SQL pools.
    let child = unsafe { PausedChild::fork(|| drop((history_claim.take(), cache_claim.take()))) };
    assert_owned(prepare_sqlite(&history_url), &history);
    assert_owned(prepare_sqlite(&cache_url), &cache);
    child.finish();
}
