//! Per-registration latest-Snapshot dispatch. Only mailbox updates run under
//! the tree lock; even the synchronous prefix of a user closure runs here.

use std::sync::{Arc, Mutex};

use tokio::{
    sync::{oneshot, watch},
    task::{AbortHandle, JoinSet},
};

use super::{AsyncWriteCallbackFn, CallbackId};
use crate::{Database, Snapshot};

pub(super) struct PerDbCallbackEntry {
    pub(super) id: CallbackId,
    pub(super) database: Database,
    observe_unavailable: bool,
    state: Mutex<Mailbox>,
    task: AbortHandle,
}

struct Mailbox {
    last: Option<(Snapshot, bool)>,
    initial: Option<oneshot::Sender<Snapshot>>,
    latest: watch::Sender<(Snapshot, bool)>,
}

impl PerDbCallbackEntry {
    pub(super) fn new(
        id: CallbackId,
        database: Database,
        observe_unavailable: bool,
        callback: AsyncWriteCallbackFn,
    ) -> Arc<Self> {
        let (initial, first) = oneshot::channel();
        let (latest, updates) = watch::channel((Snapshot::EMPTY, false));
        let task = tokio::spawn(run(database.clone(), callback, first, updates)).abort_handle();
        Arc::new(Self {
            id,
            database,
            observe_unavailable,
            state: Mutex::new(Mailbox {
                last: None,
                initial: Some(initial),
                latest,
            }),
            task,
        })
    }

    pub(super) fn cancel(&self) {
        self.task.abort();
    }

    /// Called in tree order (or wire order for a remote registration).
    /// The first Snapshot is never replaced by a subsequent update. Thereafter
    /// only one pending Snapshot is retained, irrespective of callback speed.
    pub(super) fn offer(&self, snapshot: Snapshot) {
        self.offer_observation(snapshot, false);
    }

    pub(super) fn offer_unavailable(&self) {
        if !self.observe_unavailable {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // Reuse the last real cursor for compatibility; never invent a cut.
        if let Some((snapshot, _)) = &state.last {
            let snapshot = snapshot.clone();
            state.offer(snapshot, true);
        }
    }

    pub(super) fn offer_observation(&self, snapshot: Snapshot, unavailable: bool) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .offer(snapshot, unavailable && self.observe_unavailable);
    }
}

impl Mailbox {
    fn offer(&mut self, snapshot: Snapshot, unavailable: bool) {
        // An independent read may recover the view between failures at the
        // same cursor. Deliver another invalidation without growing the mailbox.
        if !unavailable
            && self
                .last
                .as_ref()
                .is_some_and(|(last, failed)| last == &snapshot && !failed)
        {
            return;
        }
        self.last = Some((snapshot.clone(), unavailable));
        if let Some(initial) = self.initial.take() {
            debug_assert!(!unavailable, "initial observation ordered first");
            let _ = initial.send(snapshot);
        } else {
            self.latest.send_replace((snapshot, unavailable));
        }
    }
}

impl Drop for PerDbCallbackEntry {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn run(
    database: Database,
    callback: AsyncWriteCallbackFn,
    initial: oneshot::Receiver<Snapshot>,
    mut updates: watch::Receiver<(Snapshot, bool)>,
) {
    let Ok(mut snapshot) = initial.await else {
        return;
    };
    let mut unavailable = false;
    // JoinSet both contains user panics and aborts an in-flight closure if
    // cancellation drops this worker. No callback tasks outlive registration.
    let mut calls = JoinSet::new();
    loop {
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
        calls.spawn(async move { cb(&snapshot, &db, unavailable).await });
        match calls.join_next().await {
            Some(Ok(Ok(()))) => {}
            result => {
                tracing::error!(tree_id = %database.root_id(), ?result, "Snapshot callback failed")
            }
        }
        if updates.changed().await.is_err() {
            return;
        }
        (snapshot, unavailable) = updates.borrow_and_update().clone();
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
            false,
            Arc::new(|_, _, _| Box::pin(std::future::pending())),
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
            (latest.clone(), false),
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
            true,
            Arc::new(move |snapshot, _, unavailable| {
                let _ = tx.send((snapshot.clone(), unavailable));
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
            (initial, false)
        );
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap()
                .unwrap(),
            (latest.clone(), false)
        );
        assert!(rx.try_recv().is_err());
        entry.offer_unavailable();
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap()
                .unwrap(),
            (latest.clone(), true)
        );
        entry.offer_unavailable();
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .expect("consecutive local failure was lost")
                .unwrap(),
            (latest.clone(), true)
        );
        entry.offer_observation(latest.clone(), true);
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .expect("consecutive remote failure was lost")
                .unwrap(),
            (latest.clone(), true)
        );
        entry.offer(latest.clone());
        assert_eq!(
            tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap()
                .unwrap(),
            (latest, false)
        );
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
