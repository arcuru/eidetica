//! Per-registration latest-Snapshot dispatch. Only mailbox updates run under
//! the tree lock; even the synchronous prefix of a user closure runs here.

use std::sync::{Arc, Mutex};

use tokio::{
    sync::{oneshot, watch},
    task::{AbortHandle, JoinSet},
};

use super::{AsyncWriteCallbackFn, CallbackId};
use crate::{
    Database, Snapshot,
    backend::{BackendError, BackendImpl},
    entry::ID,
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum WatchFailure {
    Limit,
    Empty,
    Interrupted,
}

pub(super) type Invalidate = Box<dyn Fn(WatchFailure) + Send + Sync>;

pub(super) struct PerDbCallbackEntry {
    pub(super) id: CallbackId,
    pub(super) database: Database,
    state: Mutex<Mailbox>,
    task: Option<AbortHandle>,
    stream: Option<(usize, Invalidate)>,
}

struct Mailbox {
    last: Option<Snapshot>,
    initial: Option<oneshot::Sender<Snapshot>>,
    latest: watch::Sender<Snapshot>,
}

/// The consuming half of the core mailbox: one non-replaceable initial cut
/// followed by a single latest-wins slot. A streaming adapter does not need a
/// callback task or a second notification queue.
pub(crate) struct SnapshotReceiver {
    first: Option<oneshot::Receiver<Snapshot>>,
    updates: watch::Receiver<Snapshot>,
}

impl SnapshotReceiver {
    pub(crate) async fn next(&mut self) -> Option<Snapshot> {
        if let Some(first) = &mut self.first {
            let result = first.await.ok();
            self.first = None;
            return result;
        }
        self.updates.changed().await.ok()?;
        Some(self.updates.borrow_and_update().clone())
    }
}

impl Mailbox {
    fn channel() -> (Self, SnapshotReceiver) {
        let (initial, first) = oneshot::channel();
        let (latest, updates) = watch::channel(Snapshot::EMPTY);
        (
            Self {
                last: None,
                initial: Some(initial),
                latest,
            },
            SnapshotReceiver {
                first: Some(first),
                updates,
            },
        )
    }
}

impl PerDbCallbackEntry {
    pub(super) fn new(
        id: CallbackId,
        database: Database,
        callback: AsyncWriteCallbackFn,
    ) -> Arc<Self> {
        let (state, snapshots) = Mailbox::channel();
        let task = tokio::spawn(run(database.clone(), callback, snapshots)).abort_handle();
        Arc::new(Self {
            id,
            database,
            state: Mutex::new(state),
            task: Some(task),
            stream: None,
        })
    }

    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(super) fn for_stream(
        id: CallbackId,
        database: Database,
        initial: Snapshot,
        max_tips: usize,
        invalidate: Invalidate,
    ) -> (Arc<Self>, SnapshotReceiver) {
        let (state, receiver) = Mailbox::channel();
        let entry = Arc::new(Self {
            id,
            database,
            state: Mutex::new(state),
            task: None,
            stream: Some((max_tips, invalidate)),
        });
        entry.offer(initial);
        (entry, receiver)
    }

    pub(super) fn cancel(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }

    /// Called in tree order (or wire order for a remote registration).
    /// The first Snapshot is never replaced by a subsequent update. Thereafter
    /// only one pending Snapshot is retained, irrespective of callback speed.
    pub(super) fn offer(&self, snapshot: Snapshot) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.last.as_ref() == Some(&snapshot) {
            return;
        }
        state.last = Some(snapshot.clone());
        if let Some(initial) = state.initial.take() {
            let _ = initial.send(snapshot);
        } else {
            state.latest.send_replace(snapshot);
        }
    }
}

/// Own the lock from before the first possible commit until publication.
/// An error or cancelled future can leave durable changes behind, so a
/// stream must not survive an abandoned publication as if it were current.
pub(crate) struct Publication {
    pub(super) _lock: tokio::sync::OwnedMutexGuard<()>,
    pub(super) caller: oneshot::Sender<()>,
    pub(super) entries: super::PerDbCallbackVec,
    pub(super) dirty: bool,
}

impl Drop for Publication {
    fn drop(&mut self) {
        if !self.dirty {
            return;
        }
        for entry in &self.entries {
            if let Some((_, invalidate)) = &entry.stream {
                invalidate(WatchFailure::Interrupted);
            }
        }
    }
}

impl Publication {
    pub(crate) fn cancelled(&self) -> bool {
        self.caller.is_closed()
    }

    /// A stalled verification read need not outlive the caller. Never use this
    /// for mutations, publication of a committed prefix, or its sync hooks.
    pub(crate) async fn read<T>(
        &mut self,
        read: impl Future<Output = crate::Result<T>>,
    ) -> crate::Result<T> {
        tokio::select! {
            biased;
            () = self.caller.closed() => Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into()),
            result = read => result,
        }
    }

    pub(crate) async fn mutate(
        &mut self,
        mutation: impl Future<Output = crate::Result<()>>,
    ) -> crate::Result<()> {
        // Validation may have yielded since the last cancellation check.
        // Once started, though, never race a mutation against caller loss.
        if self.cancelled() {
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
        }
        self.dirty = true;
        mutation.await
    }

    pub(super) async fn publish(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
    ) -> crate::Result<()> {
        let mut result = Ok(());
        for diagnostic in [false, true] {
            let limit = self
                .entries
                .iter()
                .filter(|e| e.database.includes_unverified() == diagnostic)
                .find_map(|e| e.stream.as_ref().map(|s| s.0));
            if let Some(limit) = limit {
                // Socket registrations share one cap. Never enlist the native
                // unbounded read or clone its result into a socket mailbox.
                let cut = if diagnostic {
                    backend.non_failed_snapshot_bounded(tree, limit).await
                } else {
                    backend.verified_snapshot_bounded(tree, limit).await
                };
                for entry in self
                    .entries
                    .iter()
                    .filter(|e| e.database.includes_unverified() == diagnostic)
                {
                    let Some((max, invalidate)) = &entry.stream else {
                        continue;
                    };
                    match &cut {
                        Ok(snapshot) if snapshot.is_empty() => invalidate(WatchFailure::Empty),
                        Ok(snapshot) if snapshot.len() > *max => invalidate(WatchFailure::Limit),
                        Ok(snapshot) => entry.offer(snapshot.clone()),
                        Err(crate::Error::Backend(err))
                            if matches!(
                                **err,
                                BackendError::VerifiedFrontierTooLarge { .. }
                                    | BackendError::NonFailedFrontierTooLarge { .. }
                            ) =>
                        {
                            invalidate(WatchFailure::Limit)
                        }
                        Err(_) => invalidate(WatchFailure::Interrupted),
                    }
                }
            }
            let native = |e: &Arc<PerDbCallbackEntry>| {
                e.database.includes_unverified() == diagnostic && e.stream.is_none()
            };
            if self.entries.iter().any(native) {
                let cut = if diagnostic {
                    backend.non_failed_snapshot(tree).await
                } else {
                    backend.verified_snapshot(tree).await
                };
                match cut {
                    Ok(snapshot) => self
                        .entries
                        .iter()
                        .filter(|e| native(e))
                        .for_each(|entry| entry.offer(snapshot.clone())),
                    Err(error) => result = result.and(Err(error)),
                }
            }
        }
        self.entries.clear();
        result
    }
}

impl Drop for PerDbCallbackEntry {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn run(database: Database, callback: AsyncWriteCallbackFn, mut snapshots: SnapshotReceiver) {
    // JoinSet both contains user panics and aborts an in-flight closure if
    // cancellation drops this worker. No callback tasks outlive registration.
    let mut calls = JoinSet::new();
    while let Some(snapshot) = snapshots.next().await {
        let Ok(instance) = database.instance() else {
            return;
        };
        let lock = instance.tree_lock(database.root_id());
        // Publication wakes us under this lock. Cross the lock boundary before
        // user work, without holding a guard while invoking or awaiting it.
        drop(lock.lock().await);
        drop(instance);
        let db = database.clone();
        let cb = callback.clone();
        calls.spawn(async move { cb(&snapshot, &db).await });
        match calls.join_next().await {
            Some(Ok(Ok(()))) => {}
            result => {
                tracing::error!(tree_id = %database.root_id(), ?result, "Snapshot callback failed")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Instance, NewAccount, auth::crypto::PrivateKey, backend::database::InMemory, crdt::Doc,
        entry::ID,
    };

    #[tokio::test]
    async fn snapshot_watch_cancelled_writer_remains_bounded_through_sync_hook() {
        use crate::{Entry, Error, WriteSource, backend::VerificationStatus};
        use tokio::{sync::Notify, time::timeout};

        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let db = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let root = db.root_id();
        let slots = &instance.inner.publications;
        let capacity = slots.available_permits();
        let reserved = slots.try_acquire_many(capacity as u32 - 1).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        instance.register_global_write_callback({
            let entered = entered.clone();
            let release = release.clone();
            move |_, _| {
                entered.notify_one();
                let release = release.clone();
                async move {
                    release.notified().await;
                    Ok(())
                }
            }
        });
        let child = |value| {
            Entry::builder(root.clone())
                .add_parent(root.clone())
                .set_height(1)
                .set_subtree_data("data", [value])
                .build()
                .unwrap()
        };
        let budget = std::time::Duration::from_secs(5);
        let mut write = Box::pin(instance.put_entry(
            root,
            VerificationStatus::Verified,
            child(1),
            WriteSource::Local,
        ));
        tokio::select! {
            result = &mut write => panic!("returned before hook completed: {result:?}"),
            result = timeout(budget, entered.notified()) => result.unwrap(),
        }
        drop(write);
        let next = child(2);
        let id = next.id();
        let result = timeout(
            budget,
            instance.put_entry(
                root,
                VerificationStatus::Unverified,
                next.clone(),
                WriteSource::Remote,
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock));
        assert!(
            instance
                .require_local_engine()
                .unwrap()
                .get(&id)
                .await
                .unwrap_err()
                .is_not_found()
        );
        drop(reserved);
        // The caller is gone and the tree unlocked, but the hook can still
        // enqueue sync work. Shutdown must wait without reserving capacity
        // that the hook may itself need.
        let mut drain = Box::pin(instance.drain_publications());
        assert!(
            futures_util::poll!(&mut drain).is_pending(),
            "drained before detached hook finished"
        );
        // Inbound sync is still accepting publications. A later operation
        // must not extend this drain, even if another drain starts as well.
        let guard = instance.tree_lock(root).lock_owned().await;
        let late_release = Arc::new(Notify::new());
        let gate = late_release.clone();
        let mut late =
            Box::pin(
                instance.run_publication(guard, root, move |_, _guard| async move {
                    gate.notified().await;
                    Ok(())
                }),
            );
        assert!(futures_util::poll!(&mut late).is_pending());
        let mut second = Box::pin(instance.drain_publications());
        assert!(futures_util::poll!(&mut second).is_pending());
        release.notify_one();
        timeout(budget, drain).await.unwrap();
        assert!(futures_util::poll!(&mut second).is_pending());
        late_release.notify_one();
        timeout(budget, late).await.unwrap().unwrap();
        timeout(budget, second).await.unwrap();
        assert_eq!(slots.available_permits(), capacity);
        instance
            .put_entry(
                root,
                VerificationStatus::Unverified,
                next,
                WriteSource::Remote,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn snapshot_watch_mailbox_suppresses_unchanged_and_retains_only_latest() {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let db = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let initial = db.snapshot().await.unwrap();
        let entry = PerDbCallbackEntry::new(
            CallbackId(1),
            db,
            Arc::new(|_, _| Box::pin(std::future::pending())),
        );
        let mut pending = entry.state.lock().unwrap().latest.subscribe();
        entry.offer(initial.clone());
        entry.offer(initial);
        assert!(
            !pending.has_changed().unwrap(),
            "unchanged selected frontier queued an event"
        );
        let mut latest = Snapshot::EMPTY;
        for i in 0..4096 {
            latest = Snapshot::new(vec![ID::from_bytes(i.to_string())]);
            entry.offer(latest.clone());
        }
        assert_eq!(
            *pending.borrow_and_update(),
            latest,
            "pending storage is a single replacement slot, not a FIFO"
        );
        assert!(!pending.has_changed().unwrap());
        entry.offer(latest);
        assert!(!pending.has_changed().unwrap());
    }

    #[tokio::test]
    async fn snapshot_watch_initial_cannot_be_replaced_before_first_poll() {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let db = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let initial = db.snapshot().await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let entry = PerDbCallbackEntry::new(
            CallbackId(1),
            db,
            Arc::new(move |snapshot, _| {
                let _ = tx.send(snapshot.clone());
                Box::pin(async { Ok(()) })
            }),
        );
        entry.offer(initial.clone());
        let mut latest = Snapshot::EMPTY;
        // Single-thread runtime and no yield: every offer precedes the first
        // poll of the callback worker, not merely a slow in-flight callback.
        for i in 0..64 {
            latest = Snapshot::new(vec![ID::from_bytes(i.to_string())]);
            entry.offer(latest.clone());
        }
        let timeout = std::time::Duration::from_secs(5);
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap()
                .unwrap(),
            initial
        );
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap()
                .unwrap(),
            latest
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn snapshot_watch_sync_prefix_and_future_cross_tree_lock_boundary() {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let db = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let lock = instance.tree_lock(db.root_id());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let _cb = db
            .on_write(move |snapshot, db| {
                let lock = db.instance().unwrap().tree_lock(db.root_id());
                assert!(
                    lock.try_lock().is_ok(),
                    "user prefix owns the publisher's tree lock"
                );
                let tx = tx.clone();
                let snapshot = snapshot.clone();
                let db = db.clone();
                async move {
                    db.verify().await?;
                    tx.send(snapshot).unwrap();
                    Ok(())
                }
            })
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let guard = lock.lock().await;
        let selected = Snapshot::new(vec![ID::from_bytes("next")]);
        let callbacks = instance
            .inner
            .write_callbacks
            .lock()
            .unwrap()
            .get(db.root_id())
            .unwrap()
            .clone();
        callbacks[0].offer(selected.clone());
        // Explicitly hold publication's lock across a scheduling opportunity.
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
        drop(guard);
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap(),
            selected
        );
    }
}
