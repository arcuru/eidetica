//! Attempt-local transfer safety: a response is not evidence of a complete replica.

use std::{
    any::Any,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use tokio::sync::mpsc;

use super::{
    Sync,
    background::SyncCommand,
    error::SyncError,
    protocol::{BootstrapResponse, IncrementalResponse, SyncResponse, SyncTreeRequest},
};
use crate::{
    Database, Entry, Error, Instance, NewAccount, Result, Snapshot, WriteCallback, WriteSource,
    auth::{Permission, crypto::generate_keypair},
    backend::{
        BackendImpl, InstanceMetadata, InstanceSecrets, RecordMutations, RecordPage, RecordRange,
        RecordView, StagingToken, StoreStateRequest, VerificationStatus, database::InMemory,
    },
    crdt::Doc,
    entry::ID,
    store::DocStore,
    sync::Address,
};

#[derive(Clone, Copy, Debug)]
enum Fault {
    Put,
    Promote,
    WatchSnapshot,
    PutTree,
    PromoteTree,
    AckTree,
    AckThenUnreadableTree,
    ReadVerifiedTree,
    ReadRecord,
    LocalState,
    AckLocalState,
    ReadAfterLocalState,
    ReadLocalState,
}

/// Only the named operation fails; all other operations use the real backend.
struct FaultBackend {
    inner: Arc<dyn BackendImpl>,
    fault: Arc<Mutex<Option<(Fault, ID)>>>,
}

#[async_trait]
impl BackendImpl for FaultBackend {
    async fn local_account_state_format(&self) -> Result<crate::backend::LocalAccountStateFormat> {
        self.inner.local_account_state_format().await
    }
    async fn local_account_record(&self, name: &str) -> Result<Option<Vec<u8>>> {
        if self.fault.lock().unwrap().as_ref().is_some_and(|(op, id)| {
            matches!(op, Fault::ReadLocalState) && *id == ID::from_bytes(name)
        }) {
            return Err(std::io::Error::other("injected private record reread failure").into());
        }
        self.inner.local_account_record(name).await
    }
    async fn local_account_names(&self) -> Result<Vec<String>> {
        self.inner.local_account_names().await
    }
    async fn compare_exchange_local_account_record(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        let fault = self.fault.lock().unwrap().clone();
        let target = ID::from_bytes(name);
        if fault
            .as_ref()
            .is_some_and(|(op, id)| matches!(op, Fault::LocalState) && id == &target)
        {
            return Err(std::io::Error::other("injected local state persistence failure").into());
        }
        let exchanged = self
            .inner
            .compare_exchange_local_account_record(name, expected, replacement)
            .await?;
        if exchanged
            && fault
                .as_ref()
                .is_some_and(|(op, id)| matches!(op, Fault::ReadAfterLocalState) && id == &target)
        {
            *self.fault.lock().unwrap() = Some((Fault::ReadLocalState, target.clone()));
        }
        if exchanged
            && fault
                .as_ref()
                .is_some_and(|(op, id)| matches!(op, Fault::AckLocalState) && id == &target)
        {
            return Err(std::io::Error::other("injected local state lost acknowledgement").into());
        }
        Ok(exchanged)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn put(&self, entry: Entry) -> Result<()> {
        if self.fault.lock().unwrap().as_ref().is_some_and(|(op, id)| {
            (matches!(op, Fault::Put) && *id == entry.id())
                || (matches!(op, Fault::PutTree) && entry.root().as_ref() == Some(id))
        }) {
            return Err(std::io::Error::other("injected put failure").into());
        }
        self.inner.put(entry).await
    }
    async fn update_verification_status(&self, id: &ID, status: VerificationStatus) -> Result<()> {
        let root = self
            .inner
            .get(id)
            .await?
            .root()
            .unwrap_or_else(|| id.clone());
        let fault = self.fault.lock().unwrap().clone();
        if fault.as_ref().is_some_and(|(op, target)| {
            (matches!(op, Fault::Promote) && target == id)
                || (matches!(op, Fault::PromoteTree) && *target == root)
        }) {
            return Err(std::io::Error::other("injected promotion failure").into());
        }
        self.inner.update_verification_status(id, status).await?;
        if fault.as_ref().is_some_and(|(op, target)| {
            matches!(op, Fault::AckThenUnreadableTree) && *target == root
        }) {
            *self.fault.lock().unwrap() = Some((Fault::ReadVerifiedTree, root));
            return Err(std::io::Error::other("injected lost commit acknowledgement").into());
        }
        if fault
            .as_ref()
            .is_some_and(|(op, target)| matches!(op, Fault::AckTree) && *target == root)
        {
            return Err(std::io::Error::other("injected lost commit acknowledgement").into());
        }
        Ok(())
    }
    async fn get(&self, id: &ID) -> Result<Entry> {
        self.inner.get(id).await
    }
    async fn get_verification_status(&self, id: &ID) -> Result<VerificationStatus> {
        self.inner.get_verification_status(id).await
    }
    async fn get_entries_by_verification_status(
        &self,
        status: VerificationStatus,
    ) -> Result<Vec<ID>> {
        self.inner.get_entries_by_verification_status(status).await
    }
    async fn non_failed_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        if self
            .fault
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(op, id)| matches!(op, Fault::WatchSnapshot) && id == tree)
        {
            return Err(std::io::Error::other("injected watch snapshot failure").into());
        }
        self.inner.non_failed_snapshot(tree).await
    }
    async fn snapshot(&self, tree: &ID) -> Result<Snapshot> {
        self.inner.snapshot(tree).await
    }
    async fn verified_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        if self
            .fault
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(op, id)| matches!(op, Fault::ReadVerifiedTree) && id == tree)
        {
            return Err(std::io::Error::other("injected verified snapshot read failure").into());
        }
        self.inner.verified_snapshot(tree).await
    }
    async fn verified_index_parents(&self, tree: &ID, id: &ID) -> Result<Option<Vec<ID>>> {
        self.inner.verified_index_parents(tree, id).await
    }
    async fn store_snapshot(&self, tree: &ID, store: &str) -> Result<Snapshot> {
        self.inner.store_snapshot(tree, store).await
    }
    async fn store_snapshot_at(
        &self,
        tree: &ID,
        store: &str,
        main_snapshot: &Snapshot,
    ) -> Result<Snapshot> {
        self.inner
            .store_snapshot_at(tree, store, main_snapshot)
            .await
    }
    async fn all_roots(&self) -> Result<Vec<ID>> {
        self.inner.all_roots().await
    }
    async fn find_merge_base(
        &self,
        tree: &ID,
        store: &str,
        entry_ids: &[ID],
    ) -> Result<Option<ID>> {
        self.inner.find_merge_base(tree, store, entry_ids).await
    }
    async fn get_tree(&self, tree: &ID) -> Result<Vec<Entry>> {
        self.inner.get_tree(tree).await
    }
    async fn get_store(&self, tree: &ID, store: &str) -> Result<Vec<Entry>> {
        self.inner.get_store(tree, store).await
    }
    async fn get_tree_from_tips(&self, tree: &ID, tips: &[ID]) -> Result<Vec<Entry>> {
        self.inner.get_tree_from_tips(tree, tips).await
    }
    async fn store_at(&self, tree: &ID, store: &str, snapshot: &Snapshot) -> Result<Vec<Entry>> {
        self.inner.store_at(tree, store, snapshot).await
    }
    async fn get_sorted_store_parents(
        &self,
        tree_id: &ID,
        entry_id: &ID,
        store: &str,
    ) -> Result<Vec<ID>> {
        self.inner
            .get_sorted_store_parents(tree_id, entry_id, store)
            .await
    }
    async fn get_path_from_to(
        &self,
        tree_id: &ID,
        store: &str,
        from_id: Option<&ID>,
        to_ids: &[ID],
    ) -> Result<Vec<ID>> {
        self.inner
            .get_path_from_to(tree_id, store, from_id, to_ids)
            .await
    }
    async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>> {
        self.inner.get_instance_metadata().await
    }
    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> Result<()> {
        self.inner.set_instance_metadata(metadata).await
    }
    async fn get_instance_secrets(&self) -> Result<Option<InstanceSecrets>> {
        self.inner.get_instance_secrets().await
    }
    async fn set_instance_secrets(&self, secrets: &InstanceSecrets) -> Result<()> {
        self.inner.set_instance_secrets(secrets).await
    }
    async fn resolve_store_state(&self, request: &StoreStateRequest) -> Result<Option<RecordView>> {
        self.inner.resolve_store_state(request).await
    }
    async fn begin_store_state_staging(&self, request: StoreStateRequest) -> Result<StagingToken> {
        self.inner.begin_store_state_staging(request).await
    }
    async fn stage_store_state_records(
        &self,
        token: &StagingToken,
        records: RecordMutations,
    ) -> Result<()> {
        self.inner.stage_store_state_records(token, records).await
    }
    async fn publish_store_state(&self, token: StagingToken) -> Result<RecordView> {
        self.inner.publish_store_state(token).await
    }
    async fn abort_store_state(&self, token: StagingToken) -> Result<()> {
        self.inner.abort_store_state(token).await
    }
    async fn store_state_record_get(
        &self,
        view: &RecordView,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if self
            .fault
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(op, id)| matches!(op, Fault::ReadRecord) && *id == ID::from_bytes(key))
        {
            return Err(std::io::Error::other("injected point record read failure").into());
        }
        self.inner.store_state_record_get(view, key).await
    }
    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<RecordPage> {
        self.inner
            .store_state_record_scan(view, range, after, limit)
            .await
    }
    async fn clear_derived_store_state(&self) -> Result<()> {
        self.inner.clear_derived_store_state().await
    }
}

async fn source() -> Result<(Instance, ID, Vec<Entry>)> {
    let (instance, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let key = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &key).await?;
    for value in ["ancestor", "final"] {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("content")
                .await?
                .set_string("message", value)
                .await
        })
        .await?;
    }
    let tree = db.root_id().clone();
    let entries = instance.require_local_engine()?.get_tree(&tree).await?;
    Ok((instance, tree, entries))
}

async fn destination(
    inner: Arc<dyn BackendImpl>,
) -> Result<(Instance, Sync, Arc<Mutex<Option<(Fault, ID)>>>)> {
    let fault = Arc::new(Mutex::new(None));
    let (instance, _) = Instance::create_backend(
        Box::new(FaultBackend {
            inner,
            fault: fault.clone(),
        }),
        NewAccount::passwordless("client"),
    )
    .await?;
    let sync = Sync::new(instance.clone()).await?;
    Ok((instance, sync, fault))
}

fn bootstrap(tree: &ID, entries: &[Entry]) -> SyncResponse {
    SyncResponse::Bootstrap(BootstrapResponse {
        tree_id: tree.clone(),
        root_entry: entries.iter().find(|e| e.id() == *tree).unwrap().clone(),
        all_entries: entries
            .iter()
            .filter(|e| e.id() != *tree)
            .cloned()
            .collect(),
        key_approved: true,
        granted_permission: Some(Permission::Read),
    })
}

/// Exercise the real exchange response handler, without a remote response oracle.
/// Unexpected send-back fails loudly instead of hiding a confidentiality leak.
async fn exchange(sync: &Sync, tree: &ID, response: SyncResponse) -> Result<()> {
    exchange_with_access(sync, tree, response, None).await
}

async fn exchange_with_access(
    sync: &Sync,
    tree: &ID,
    response: SyncResponse,
    access: Option<(crate::auth::crypto::PublicKey, Permission)>,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(1);
    let mut sync = sync.clone();
    sync.background_tx = std::sync::OnceLock::from(tx);
    let task = tokio::spawn(async move {
        let SyncCommand::SendRequest {
            response: reply, ..
        } = rx.recv().await.unwrap()
        else {
            panic!("expected tree request")
        };
        reply.send(Ok(response)).unwrap();
        while let Some(command) = rx.recv().await {
            if let SyncCommand::SendRequest { response, .. } = command {
                response
                    .send(Err(std::io::Error::other("unexpected send-back").into()))
                    .unwrap();
            }
        }
    });
    let (_, peer) = generate_keypair();
    sync.register_peer(&peer, None).await?;
    let result = sync
        .exchange_tree_request_at(
            &Address::http("unused"),
            &peer,
            SyncTreeRequest {
                tree_id: tree.clone(),
                our_tips: Snapshot::EMPTY,
                peer_pubkey: None,
                requesting_key: access.as_ref().map(|(key, _)| key.clone()),
                requesting_key_name: access.as_ref().map(|_| "requester".to_string()),
                requested_permission: access.as_ref().map(|(_, permission)| *permission),
                metadata: None,
                auth: None,
                dependency_path: vec![],
                bounds: None,
            },
            None,
        )
        .await;
    if result.is_err() {
        assert!(
            sync.get_tree_peers(tree).await?.is_empty(),
            "failed transfer published routing"
        );
    }
    drop(sync);
    task.await.unwrap();
    result
}

#[tokio::test]
async fn join_transfer_confines_every_response_before_storage() -> Result<()> {
    let (_source, tree, entries) = source().await?;
    let (_foreign, foreign_tree, foreign) = source().await?;
    let foreign_entry = foreign.last().unwrap().clone();
    let mut envelope = bootstrap(&foreign_tree, &foreign);
    let mut root = bootstrap(&tree, &entries);
    if let SyncResponse::Bootstrap(response) = &mut root {
        response.root_entry = foreign[0].clone();
    }
    let mut member = bootstrap(&tree, &entries);
    if let SyncResponse::Bootstrap(response) = &mut member {
        response.all_entries.push(foreign_entry.clone());
    }
    let incremental = SyncResponse::Incremental(IncrementalResponse {
        tree_id: tree.clone(),
        their_tips: vec![],
        missing_entries: vec![foreign_entry.clone()],
    });
    let incremental_envelope = SyncResponse::Incremental(IncrementalResponse {
        tree_id: foreign_tree.clone(),
        their_tips: vec![],
        missing_entries: foreign.clone(),
    });
    // Keep the claimed tree different from the root even if the member is valid elsewhere.
    if let SyncResponse::Bootstrap(response) = &mut envelope {
        response.key_approved = true;
    }
    for response in [envelope, root, member, incremental, incremental_envelope] {
        let (local, sync, _) = destination(Arc::new(InMemory::new())).await?;
        assert!(
            exchange(&sync, &tree, response).await.is_err(),
            "foreign response accepted"
        );
        assert!(
            local.backend().get(&foreign_entry.id()).await.is_err(),
            "foreign entry stored"
        );
        assert!(
            local.backend().get(&foreign_tree).await.is_err(),
            "foreign root stored"
        );
        assert!(
            local.backend().get(&tree).await.is_err(),
            "batch partially stored before confinement check"
        );
    }
    Ok(())
}

#[tokio::test]
async fn join_transfer_requires_every_supplied_entry_verified() -> Result<()> {
    let (_source, tree, entries) = source().await?;
    let mut incomplete = entries.clone();
    incomplete.remove(1);
    let (local, sync, _) = destination(Arc::new(InMemory::new())).await?;
    assert!(
        exchange(&sync, &tree, bootstrap(&tree, &incomplete))
            .await
            .is_err(),
        "missing ancestor reported complete"
    );
    assert_eq!(
        local
            .require_local_engine()?
            .get_verification_status(&entries.last().unwrap().id())
            .await?,
        VerificationStatus::Unverified
    );
    exchange(&sync, &tree, bootstrap(&tree, &entries)).await?;
    assert_eq!(
        local
            .require_local_engine()?
            .get_verification_status(&entries.last().unwrap().id())
            .await?,
        VerificationStatus::Verified
    );

    let (local, sync, _) = destination(Arc::new(InMemory::new())).await?;
    for entry in &entries {
        local.backend().put(entry.clone()).await?;
    }
    local
        .require_local_engine()?
        .update_verification_status(&entries.last().unwrap().id(), VerificationStatus::Failed)
        .await?;
    assert!(
        exchange(&sync, &tree, bootstrap(&tree, &entries))
            .await
            .is_err(),
        "Failed entry reported complete"
    );
    Ok(())
}

#[tokio::test]
async fn join_transfer_propagates_put_and_promotion_failures() -> Result<()> {
    let (_source, tree, entries) = source().await?;
    for op in [Fault::Put, Fault::Promote] {
        for entry in &entries {
            let (local, sync, fault) = destination(Arc::new(InMemory::new())).await?;
            *fault.lock().unwrap() = Some((op, entry.id()));
            assert!(
                exchange(&sync, &tree, bootstrap(&tree, &entries))
                    .await
                    .is_err(),
                "failed write reported complete"
            );
            *fault.lock().unwrap() = None;
            exchange(&sync, &tree, bootstrap(&tree, &entries)).await?;
            for entry in &entries {
                assert_eq!(
                    local
                        .require_local_engine()?
                        .get_verification_status(&entry.id())
                        .await?,
                    VerificationStatus::Verified
                );
            }
            let db = Database::open(&local, &tree).await?;
            assert_eq!(
                db.get_store_viewer::<DocStore>("content")
                    .await?
                    .get_string("message")
                    .await?,
                "final"
            );
        }
    }
    Ok(())
}

async fn watch_frontier(
    db: &Database,
) -> Result<(WriteCallback, mpsc::UnboundedReceiver<Snapshot>)> {
    let (tx, rx) = mpsc::unbounded_channel();
    let watch = db
        .on_write(move |snapshot, _| {
            tx.send(snapshot.clone()).unwrap();
            async { Ok(()) }
        })
        .await?;
    Ok((watch, rx))
}

async fn next_frontier(rx: &mut mpsc::UnboundedReceiver<Snapshot>) -> Snapshot {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("watch missed a frontier change on a quiet tree")
        .expect("watch closed")
}

#[tokio::test]
async fn partial_remote_ingestion_publishes_committed_frontier() -> Result<()> {
    let (_source, tree, entries) = source().await?;
    let [root, first, last] = entries.as_slice() else {
        panic!("expected a signed chain of three entries");
    };
    let (local, _sync, fault) = destination(Arc::new(InMemory::new())).await?;
    local
        .put_entry(
            &tree,
            VerificationStatus::Verified,
            root.clone(),
            WriteSource::Remote,
        )
        .await?;
    let db = Database::open(&local, &tree).await?;
    let (_verified, mut verified) = watch_frontier(&db).await?;
    let (_opted, mut opted) = watch_frontier(&db.allow_unverified()).await?;
    let initial = Snapshot::new(vec![tree.clone()]);
    assert_eq!(next_frontier(&mut verified).await, initial);
    assert_eq!(next_frontier(&mut opted).await, initial);

    *fault.lock().unwrap() = Some((Fault::Put, last.id()));
    let result = local
        .put_remote_entries(&tree, vec![first.clone(), last.clone()])
        .await;
    assert!(matches!(result, Err(Error::Io(e)) if e.to_string() == "injected put failure"));
    let backend = local.require_local_engine()?;
    assert_eq!(
        backend.get_verification_status(&first.id()).await?,
        VerificationStatus::Unverified
    );
    assert!(matches!(backend.get(&last.id()).await, Err(e) if e.is_not_found()));
    // No read through Database::snapshot or later write can repair the missing event.
    assert_eq!(
        next_frontier(&mut opted).await,
        Snapshot::new(vec![first.id()])
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), verified.recv())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn watch_snapshot_failure_still_notifies_sync_hook() -> Result<()> {
    let (_source, tree, entries) = source().await?;
    let [root, first, _] = entries.as_slice() else {
        panic!("expected a signed chain of three entries");
    };
    let (local, _sync, fault) = destination(Arc::new(InMemory::new())).await?;
    local
        .put_entry(
            &tree,
            VerificationStatus::Verified,
            root.clone(),
            WriteSource::Remote,
        )
        .await?;
    let db = Database::open(&local, &tree).await?.allow_unverified();
    let (_watch, mut updates) = watch_frontier(&db).await?;
    assert_eq!(
        next_frontier(&mut updates).await,
        Snapshot::new(vec![tree.clone()])
    );

    let (tx, mut hooks) = mpsc::unbounded_channel();
    local.register_global_write_callback(move |source, db| {
        let db = db.clone();
        let tx = tx.clone();
        async move {
            let instance = db.instance()?;
            let lock = instance.tree_lock(db.root_id());
            let _guard = lock.try_lock().expect("sync hook ran under the tree lock");
            tx.send((source, db.verified_frontier().await?)).unwrap();
            Ok(())
        }
    });

    *fault.lock().unwrap() = Some((Fault::WatchSnapshot, tree.clone()));
    let result = local
        .put_entry(
            &tree,
            VerificationStatus::Verified,
            first.clone(),
            WriteSource::Local,
        )
        .await;
    assert!(
        matches!(result, Err(Error::Io(e)) if e.to_string() == "injected watch snapshot failure")
    );
    assert_eq!(
        local
            .require_local_engine()?
            .get_verification_status(&first.id())
            .await?,
        VerificationStatus::Verified
    );
    // Hooks are joined before put_entry returns, so no later write or wait is needed.
    assert_eq!(
        hooks.try_recv().expect("missing sync hook"),
        (WriteSource::Local, vec![first.id()])
    );
    assert_eq!(hooks.try_recv(), Err(mpsc::error::TryRecvError::Empty));
    Ok(())
}

#[tokio::test]
async fn partial_verification_publishes_committed_frontier() -> Result<()> {
    let (_source, tree, entries) = source().await?;
    let [root, first, last] = entries.as_slice() else {
        panic!("expected a signed chain of three entries");
    };
    let (local, _sync, fault) = destination(Arc::new(InMemory::new())).await?;
    local
        .put_entry(
            &tree,
            VerificationStatus::Verified,
            root.clone(),
            WriteSource::Remote,
        )
        .await?;
    let db = Database::open(&local, &tree).await?;
    let (_watch, mut updates) = watch_frontier(&db).await?;
    assert_eq!(
        next_frontier(&mut updates).await,
        Snapshot::new(vec![tree.clone()])
    );
    let (tx, mut hooks) = mpsc::unbounded_channel();
    local.register_global_write_callback(move |source, db| {
        let db = db.clone();
        let tx = tx.clone();
        async move {
            let lock = db.instance()?.tree_lock(db.root_id());
            drop(
                tokio::time::timeout(Duration::from_secs(5), lock.lock())
                    .await
                    .expect("publisher held the tree lock while waiting for sync"),
            );
            tx.send((source, db.verified_frontier().await?)).unwrap();
            Ok(())
        }
    });
    let backend = local.require_local_engine()?;
    backend.put(first.clone()).await?;
    backend.put(last.clone()).await?;
    *fault.lock().unwrap() = Some((Fault::Promote, last.id()));
    let result = db.verify_with_source(WriteSource::Local).await;
    assert!(matches!(result, Err(Error::Io(e)) if e.to_string() == "injected promotion failure"));
    assert_eq!(
        backend.get_verification_status(&first.id()).await?,
        VerificationStatus::Verified
    );
    assert_eq!(
        backend.get_verification_status(&last.id()).await?,
        VerificationStatus::Unverified
    );
    assert_eq!(
        next_frontier(&mut updates).await,
        Snapshot::new(vec![first.id()])
    );
    assert_eq!(
        hooks.try_recv().unwrap(),
        (WriteSource::Local, vec![first.id()])
    );
    assert!(hooks.try_recv().is_err());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn join_transfer_reuses_partial_entries_after_sqlite_reopen() -> Result<()> {
    use crate::backend::database::Sqlite;
    let (_source, tree, entries) = source().await?;
    for op in [Fault::Put, Fault::Promote] {
        for entry in &entries {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("replica.sqlite");
            let (local, sync, fault) = destination(Arc::new(Sqlite::open(&path).await?)).await?;
            *fault.lock().unwrap() = Some((op, entry.id()));
            assert!(
                exchange(&sync, &tree, bootstrap(&tree, &entries))
                    .await
                    .is_err()
            );
            let before = local.require_local_engine()?.get_tree(&tree).await?;
            drop(sync);
            drop(local);
            drop(fault);

            // Reopen the file, not an in-memory snapshot of its apparent state.
            let reopened = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
            let after = reopened.require_local_engine()?.get_tree(&tree).await?;
            assert_eq!(
                before.iter().map(Entry::id).collect::<Vec<_>>(),
                after.iter().map(Entry::id).collect::<Vec<_>>()
            );
            let sync = Sync::new(reopened.clone()).await?;
            exchange(&sync, &tree, bootstrap(&tree, &entries)).await?;
            for entry in &entries {
                assert_eq!(
                    reopened
                        .require_local_engine()?
                        .get_verification_status(&entry.id())
                        .await?,
                    VerificationStatus::Verified
                );
            }
            let tips = reopened.backend().snapshot(&tree).await?;
            exchange(&sync, &tree, bootstrap(&tree, &entries)).await?;
            assert_eq!(
                tips,
                reopened.backend().snapshot(&tree).await?,
                "duplicate transfer changed target history"
            );
            assert_eq!(
                Database::open(&reopened, &tree)
                    .await?
                    .get_store_viewer::<DocStore>("content")
                    .await?
                    .get_string("message")
                    .await?,
                "final"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn join_user_pending_and_rejected_leave_user_history_unchanged() -> Result<()> {
    use crate::account::SyncSettings;
    let (instance, mut user) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("client"),
    )
    .await?;
    let key = user.get_default_key()?;
    let tree = ID::from_bytes("not-yet-replicated");
    let before = user.account().database().snapshot().await?;
    for rejected in [false, false, true, true] {
        let error = if rejected {
            super::SyncError::BootstrapRejected {
                request_id: "same".into(),
                message: "rejected".into(),
            }
        } else {
            super::SyncError::BootstrapPending {
                request_id: "same".into(),
                message: "pending".into(),
            }
        };
        assert!(
            user.record_database_access(&tree, &key, SyncSettings::on_commit(), Err(error.into()))
                .await
                .is_err()
        );
        assert_eq!(
            before,
            user.account().database().snapshot().await?,
            "non-success appended Account history"
        );
        assert_eq!(user.key_mapping(&key, &tree)?, None);
        assert!(user.database(&tree).await.is_err());
    }
    drop(instance);
    Ok(())
}

async fn wildcard_database(instance: &Instance) -> Result<Database> {
    let (owner, _) = generate_keypair();
    let db = Database::create(instance, owner, Doc::new()).await?;
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_global_auth_key(crate::auth::AuthKey::active(None, Permission::Write(0)))
            .await
    })
    .await?;
    Ok(db)
}

#[cfg(any(feature = "sqlite", all(unix, feature = "service")))]
async fn retry_managed_projection(backend: Arc<dyn BackendImpl>, connected: bool) -> Result<()> {
    use super::account_sync_manager::AccountSyncManager;
    use crate::account::{AccountError, SyncSettings, local_db};

    let (server, _, fault) = destination(backend.clone()).await?;
    server.enable_sync().await?;
    let sync = server.sync().unwrap();
    #[cfg(all(unix, feature = "service"))]
    let dir = tempfile::tempdir()?;
    #[cfg(all(unix, feature = "service"))]
    let (client, service) = if connected {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("retry.sock");
        let service = crate::service::ServiceServer::bind(server.clone(), &path).await?;
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        let client = Instance::connect(format!("unix://{}", path.display())).await?;
        assert!(client.sync().is_none());
        let connection = client.remote_connection().unwrap();
        assert!(
            connection
                .request_ok(
                    crate::service::protocol::ServiceRequest::ReconcileLocalAccountSync {
                        login_id: "not-proved".into(),
                    }
                )
                .await
                .is_err()
        );
        (client, Some((shutdown, task)))
    } else {
        (server.clone(), None)
    };
    #[cfg(not(all(unix, feature = "service")))]
    let client = {
        assert!(!connected);
        server.clone()
    };
    let mut user = client.login_account("client", "").await?;
    let key = user.get_default_key()?;
    let target = wildcard_database(&server).await?;
    let account = user.account().id();
    let root = local_db::local_bound_root(&server, account).await?.unwrap();
    let before = backend.verified_snapshot(&root).await?;
    let projected = || async {
        let tx = sync.sync_tree.new_transaction().await?;
        AccountSyncManager::new(&tx)
            .get_combined_settings(target.root_id())
            .await
    };
    assert!(projected().await?.is_none());
    *fault.lock().unwrap() = Some((Fault::PutTree, sync.sync_tree.root_id().clone()));
    let settings = SyncSettings::enabled().with_interval(43);
    let error = user
        .track_database(target.root_id(), &key, settings.clone())
        .await
        .unwrap_err();
    *fault.lock().unwrap() = None;
    let committed = backend.verified_snapshot(&root).await?;
    let [entry_id] = committed.tips() else {
        panic!("expected one committed working-set tip, got {committed:?}");
    };
    assert_eq!(
        backend.get(entry_id).await?.parents()?,
        before.tips(),
        "tracking did not append directly to the captured frontier; first result: {error}"
    );
    assert!(user.is_sync_enabled(target.root_id()).await?);
    assert!(
        projected().await?.is_none(),
        "projection should have failed"
    );
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = client.remote_connection() {
        assert!(
            connection
                .request_ok(
                    crate::service::protocol::ServiceRequest::ReconcileLocalAccountSync {
                        login_id: "not-proved".into(),
                    }
                )
                .await
                .is_err()
        );
        assert!(
            projected().await?.is_none(),
            "unproved request must not reconcile"
        );
    }
    let history_len = backend.get_tree(&root).await?.len();

    user.track_database(target.root_id(), &key, settings.clone())
        .await?;
    assert_eq!(backend.verified_snapshot(&root).await?, committed);
    assert_eq!(backend.get_tree(&root).await?.len(), history_len);
    assert_eq!(
        projected().await?,
        Some(settings),
        "retry must repair daemon policy; first result: {error}"
    );
    assert!(
        matches!(error, Error::Account(ref error)
        if matches!(error.as_ref(), AccountError::LocalStateSyncPending { entry_id: reported, .. }
            if reported == entry_id)),
        "{error}"
    );

    // The same submit path must not claim a confirmed commit if the backend
    // lost its acknowledgement before the daemon started reconciliation.
    #[cfg(all(unix, feature = "service"))]
    if connected {
        // A different connection must observe the persisted mapping without
        // an async lookup, another write, or a new login.
        let peer = Instance::connect(format!(
            "unix://{}",
            dir.path().join("retry.sock").display()
        ))
        .await?
        .login_account("client", "")
        .await?;
        let alternate = crate::auth::SigKey::from_name("new-identity");
        assert_eq!(
            peer.key_mapping(&key, target.root_id())?,
            Some(crate::auth::SigKey::global(&key))
        );
        *fault.lock().unwrap() = Some((Fault::AckTree, root.clone()));
        let error = user
            .map_key(&key, target.root_id(), alternate.clone())
            .await
            .unwrap_err();
        *fault.lock().unwrap() = None;
        let cut = backend.verified_snapshot(&root).await?;
        let [entry_id] = cut.tips() else {
            panic!("expected one working-set tip after acknowledgement loss, got {cut:?}");
        };
        assert_eq!(backend.get(entry_id).await?.parents()?, committed.tips());
        assert!(
            matches!(error, Error::Account(ref error)
            if matches!(error.as_ref(), AccountError::LocalStateCommitUnacknowledged { entry_id: reported, .. }
                if reported == entry_id)),
            "{error}"
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if peer
                    .key_mapping(&key, target.root_id())
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(&alternate)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("retained connected login did not observe the persisted mapping");

        let wait_unavailable = || async {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if matches!(peer.key_mapping(&key, target.root_id()), Err(Error::Account(error))
                        if matches!(error.as_ref(), AccountError::LocalStateUnavailable { .. }))
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
        };
        let recovered = crate::auth::SigKey::from_pubkey(&key);
        *fault.lock().unwrap() = Some((Fault::AckThenUnreadableTree, root.clone()));
        let error = user
            .map_key(&key, target.root_id(), recovered.clone())
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Account(ref error)
            if matches!(error.as_ref(), AccountError::LocalStateCommitUnacknowledged { .. })));
        wait_unavailable()
            .await
            .expect("first unavailable publication was lost");
        *fault.lock().unwrap() = None;

        // An explicit read repairs the view without a successful publication
        // to either the server watch or the client's subscription mailbox.
        peer.databases().await?;
        assert_eq!(peer.key_mapping(&key, target.root_id())?, Some(recovered));
        *fault.lock().unwrap() = Some((Fault::AckThenUnreadableTree, root.clone()));
        let error = user
            .map_key(&key, target.root_id(), alternate)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Account(ref error)
            if matches!(error.as_ref(), AccountError::LocalStateCommitUnacknowledged { .. })));
        wait_unavailable()
            .await
            .expect("second unavailable publication left a stale connected mapping");
        *fault.lock().unwrap() = None;
    }

    *fault.lock().unwrap() = Some((Fault::PutTree, sync.sync_tree.root_id().clone()));
    let error = user.untrack_database(target.root_id()).await.unwrap_err();
    let removed = backend.verified_snapshot(&root).await?;
    assert!(
        matches!(error, Error::Account(ref error)
        if matches!(error.as_ref(), AccountError::LocalStateSyncPending { entry_id, .. }
            if removed.tips() == [entry_id.clone()])),
        "{error}"
    );
    let is_not_tracked = |error| {
        matches!(error, Error::Account(error)
        if matches!(error.as_ref(), AccountError::DatabaseNotTracked { database_id }
            if database_id == target.root_id()))
    };
    assert!(is_not_tracked(
        user.database(target.root_id()).await.unwrap_err()
    ));
    assert!(projected().await?.is_some());
    let retry_error = user.untrack_database(target.root_id()).await.unwrap_err();
    assert!(
        retry_error.to_string().contains("injected"),
        "retry hid refresh failure: {retry_error}"
    );

    *fault.lock().unwrap() = None;
    assert!(is_not_tracked(
        user.untrack_database(target.root_id()).await.unwrap_err()
    ));
    assert!(projected().await?.is_none(), "retry left stale sync policy");
    assert_eq!(backend.verified_snapshot(&root).await?, removed);

    drop(user);
    drop(client);
    #[cfg(all(unix, feature = "service"))]
    if let Some((shutdown, task)) = service {
        drop(shutdown);
        task.await.unwrap()?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn managed_projection_retry_embedded_sqlite() -> Result<()> {
    let backend = Arc::new(crate::backend::database::Sqlite::in_memory().await?);
    backend.activate_managed_local_account_state().await?;
    retry_managed_projection(backend, false).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn managed_projection_retry_connected() -> Result<()> {
    let backend = Arc::new(InMemory::new());
    backend.activate_managed_local_account_state().await?;
    retry_managed_projection(backend, true).await
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn managed_pending_opt_out_blocks_inheritance() -> Result<()> {
    use super::{account_sync_manager::AccountSyncManager, peer_manager::PeerManager};
    use crate::{
        account::{AccountError, SyncSettings, local_db},
        backend::database::Sqlite,
    };

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pending.sqlite");
    let backend = Arc::new(Sqlite::open(&path).await?);
    backend.activate_managed_local_account_state().await?;
    let child = {
        let (instance, _, fault) = destination(backend.clone()).await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let mut user = instance.login_account("client", "").await?;
        let key = user.get_default_key()?;
        let parent = wildcard_database(&instance).await?;
        let child = wildcard_database(&instance).await?.root_id().clone();
        user.track_database(parent.root_id(), &key, SyncSettings::on_commit())
            .await?;
        let tx = sync.sync_tree.new_transaction().await?;
        PeerManager::new(&tx)
            .add_dependency(parent.root_id(), &child)
            .await?;
        tx.commit().await?;
        let decision = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            PeerManager::new(&tx)
                .inherited_settings(&instance, &child, &AccountSyncManager::new(&tx))
                .await
        };
        assert_eq!(decision().await?, Some(SyncSettings::on_commit()));
        let root = local_db::local_bound_root(&instance, user.account().id())
            .await?
            .unwrap();
        let before = backend.verified_snapshot(&root).await?;
        let guard = sync.reconciliation.lock().await;
        *fault.lock().unwrap() = Some((Fault::PutTree, sync.sync_tree.root_id().clone()));
        let (write, during) = tokio::join!(
            user.track_database(&child, &key, SyncSettings::disabled()),
            async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    while backend.verified_snapshot(&root).await.unwrap() == before {
                        tokio::task::yield_now().await;
                    }
                    let during = decision().await;
                    drop(guard);
                    during
                })
                .await
                .expect("committed working set must be observable before reconciliation")
            }
        );
        assert!(
            matches!(write, Err(Error::Account(error)) if matches!(*error, AccountError::LocalStateSyncPending { .. }))
        );
        *fault.lock().unwrap() = None;
        let after = decision().await;
        for result in [during, after] {
            assert!(
                matches!(result, Ok(Some(ref policy)) if !policy.sync_enabled),
                "pending decision: {result:?}"
            );
        }
        let committed = backend.verified_snapshot(&root).await?;
        user.track_database(&child, &key, SyncSettings::disabled())
            .await?;
        assert_eq!(backend.verified_snapshot(&root).await?, committed);
        assert_eq!(decision().await?, Some(SyncSettings::disabled()));
        // Leave a second first opt-out pending across a real reopen.
        user.untrack_database(&child).await?;
        assert_eq!(decision().await?, Some(SyncSettings::on_commit()));
        *fault.lock().unwrap() = Some((Fault::PutTree, sync.sync_tree.root_id().clone()));
        assert!(
            matches!(user.track_database(&child, &key, SyncSettings::disabled()).await, Err(Error::Account(error)) if matches!(*error, AccountError::LocalStateSyncPending { .. }))
        );
        child
    };
    drop(backend);
    let reopened = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
    reopened.enable_sync().await?;
    let sync = reopened.sync().unwrap();
    let tx = sync.sync_tree.new_transaction().await?;
    assert_eq!(
        PeerManager::new(&tx)
            .inherited_settings(&reopened, &child, &AccountSyncManager::new(&tx))
            .await?,
        Some(SyncSettings::disabled())
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn managed_untrack_persists_without_point_record_read() -> Result<()> {
    use super::account_sync_manager::AccountSyncManager;
    use crate::{account::SyncSettings, backend::database::Sqlite};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("untrack.sqlite");
    let backend = Sqlite::open(&path).await?;
    backend.activate_managed_local_account_state().await?;
    let (target, projection_removed) = {
        let (instance, _, fault) = destination(Arc::new(backend)).await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let mut user = instance.login_account("client", "").await?;
        let key = user.get_default_key()?;
        let target = wildcard_database(&instance).await?.root_id().clone();
        let settings = SyncSettings::enabled().with_interval(43);
        user.track_database(&target, &key, settings.clone()).await?;
        let projected = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            AccountSyncManager::new(&tx)
                .get_combined_settings(&target)
                .await
        };
        assert!(user.tracked_database(&target).await?.is_some());
        assert_eq!(projected().await?, Some(settings));

        // The before-state scan still returns the row. Only the redundant
        // point lookup of its primary key fails during the untrack.
        *fault.lock().unwrap() = Some((Fault::ReadRecord, ID::from_bytes(target.to_string())));
        user.untrack_database(&target).await?;
        *fault.lock().unwrap() = None;
        let projection_removed = projected().await?.is_none();
        (target, projection_removed)
    };

    let reopened = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
    let user = reopened.login_account("client", "").await?;
    let durable_row_removed = user.tracked_database(&target).await?.is_none();
    assert!(
        durable_row_removed && projection_removed,
        "untrack must remove both the durable row ({durable_row_removed}) and its sync projection ({projection_removed})"
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn managed_working_set_reports_unacknowledged_cid() -> Result<()> {
    use crate::account::{AccountError, SyncSettings, TrackedDatabase, local_db};

    let backend = Arc::new(crate::backend::database::Sqlite::in_memory().await?);
    backend.activate_managed_local_account_state().await?;
    let (instance, _sync, fault) = destination(backend.clone()).await?;
    let mut user = instance.login_account("client", "").await?;
    let peer = instance.login_account("client", "").await?;
    let key = user.get_default_key()?;
    let target = wildcard_database(&instance).await?;
    let root = local_db::local_bound_root(&instance, user.account().id())
        .await?
        .expect("managed login provisions its working set");
    let previous = backend.verified_snapshot(&root).await?;
    assert_eq!(peer.key_mapping(&key, target.root_id())?, None);
    *fault.lock().unwrap() = Some((Fault::AckTree, root.clone()));
    let settings = SyncSettings::disabled().with_interval(43);
    let error = user
        .track_database(target.root_id(), &key, settings.clone())
        .await
        .unwrap_err();
    *fault.lock().unwrap() = None;

    let cut = backend.verified_snapshot(&root).await?;
    let [entry_id] = cut.tips() else {
        panic!("expected one verified working-set tip, got {cut:?}");
    };
    assert!(
        matches!(error, Error::Account(ref error)
            if matches!(error.as_ref(), AccountError::LocalStateCommitUnacknowledged { entry_id: reported, .. }
                if reported == entry_id)),
        "{error}"
    );
    assert_eq!(
        backend.get_verification_status(entry_id).await?,
        VerificationStatus::Verified
    );
    assert_eq!(backend.get(entry_id).await?.parents()?, previous.tips());
    let working = Database::open(&instance, &root).await?;
    let rows = local_db::WorkingSet::read_at(&working, &cut).await?;
    assert_eq!(
        peer.key_mapping(&key, target.root_id())?,
        Some(crate::auth::SigKey::global(&key)),
        "retained embedded login did not observe the persisted mapping"
    );
    assert_eq!(
        rows.databases.get(&target.root_id().to_string()),
        Some(&TrackedDatabase {
            database_id: target.root_id().clone(),
            key_id: key,
            sync_settings: settings,
        })
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn managed_edit_race_active_identity_keeps_commit_error() -> Result<()> {
    use crate::{
        account::{AccountError, SyncSettings, local_db},
        sync::DatabaseTicket,
    };

    let backend = Arc::new(crate::backend::database::Sqlite::in_memory().await?);
    backend.activate_managed_local_account_state().await?;
    let (instance, _, fault) = destination(backend.clone()).await?;
    let mut user = instance.login_account("client", "").await?;
    let key = user.get_default_key()?;
    let identity = user.create_identity("active", &key).await?;
    let target = identity.root_id();
    user.untrack_database(target).await?;
    let root = local_db::local_bound_root(&instance, user.account().id())
        .await?
        .unwrap();
    let before = backend.verified_snapshot(&root).await?;

    *fault.lock().unwrap() = Some((Fault::AckThenUnreadableTree, root.clone()));
    let error = Box::pin(user.register_identity(
        "active",
        &DatabaseTicket::new(target.clone()),
        &key,
        Permission::Admin(0),
        SyncSettings::disabled(),
    ))
    .await
    .expect_err("injected commit and reread failures");
    assert!(matches!(
        fault.lock().unwrap().take(),
        Some((Fault::ReadVerifiedTree, _))
    ));
    let cut = backend.verified_snapshot(&root).await?;
    let [entry_id] = cut.tips() else {
        panic!("expected one committed tip")
    };
    assert_eq!(backend.get(entry_id).await?.parents()?, before.tips());
    assert!(
        matches!(error, Error::Account(ref error)
        if matches!(error.as_ref(), AccountError::LocalStateCommitUnacknowledged { entry_id: reported, .. }
            if reported == entry_id)),
        "{error}"
    );
    assert!(user.tracked_database(target).await?.is_some());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn managed_key_import_reports_failed_postcommit_reread() -> Result<()> {
    use crate::account::AccountError;

    let backend = Arc::new(crate::backend::database::Sqlite::in_memory().await?);
    backend.activate_managed_local_account_state().await?;
    let (instance, _, fault) = destination(backend).await?;
    let mut user = instance.login_account("client", "").await?;
    let (private, key) = generate_keypair();
    let name = ID::from_bytes(format!("account-credentials:{}", user.login_id()));
    *fault.lock().unwrap() = Some((Fault::LocalState, name.clone()));
    let error = user
        .import_private_key(private.clone(), None)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected local state persistence failure")
    );
    assert!(!matches!(error, Error::Account(ref error)
        if matches!(error.as_ref(), AccountError::KeyMetadataIncomplete { .. })));

    *fault.lock().unwrap() = Some((Fault::ReadAfterLocalState, name));
    let error = user
        .import_private_key(private.clone(), Some("persisted"))
        .await
        .unwrap_err();
    *fault.lock().unwrap() = None;
    let recovered = instance.login_account("client", "").await?;
    assert_eq!(
        recovered.get_signing_key(&key)?.to_bytes(),
        private.to_bytes()
    );
    assert!(
        matches!(error, Error::Account(ref error)
        if matches!(error.as_ref(), AccountError::KeyMetadataIncomplete { key_id, source }
            if key_id == &key.to_string()
                && source.to_string().contains("injected private record reread failure"))),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
#[cfg(feature = "sqlite")]
async fn managed_key_import_reports_uncommitted_description_as_incomplete() -> Result<()> {
    use crate::account::{AccountError, local_db};

    let backend = Arc::new(crate::backend::database::Sqlite::in_memory().await?);
    backend.activate_managed_local_account_state().await?;
    let (instance, _, fault) = destination(backend.clone()).await?;
    let mut user = instance.login_account("client", "").await?;
    let root = local_db::local_bound_root(&instance, user.account().id())
        .await?
        .unwrap();
    let before = backend.verified_snapshot(&root).await?;
    let (private, key) = generate_keypair();
    *fault.lock().unwrap() = Some((Fault::PutTree, root.clone()));
    let error = user
        .import_private_key(private, Some("not committed"))
        .await
        .unwrap_err();
    *fault.lock().unwrap() = None;
    assert!(
        matches!(error, Error::Account(ref error)
        if matches!(error.as_ref(), AccountError::KeyMetadataIncomplete { key_id, .. }
            if key_id == &key.to_string())),
        "{error}"
    );
    assert_eq!(backend.verified_snapshot(&root).await?, before);
    let working = Database::open(&instance, &root).await?;
    assert!(
        !local_db::WorkingSet::read_at(&working, &before)
            .await?
            .keys
            .contains_key(&key.to_string())
    );
    let recovered = instance.login_account("client", "").await?;
    assert!(recovered.list_keys()?.contains(&key));
    Ok(())
}

#[tokio::test]
async fn join_user_commit_failure_does_not_publish_speculative_cache() -> Result<()> {
    use crate::account::SyncSettings;
    for op in [Fault::LocalState, Fault::AckLocalState] {
        let (instance, _sync, fault) = destination(Arc::new(InMemory::new())).await?;
        let mut user = instance.login_account("client", "").await?;
        let key = user.get_default_key()?;
        let db = wildcard_database(&instance).await?;
        *fault.lock().unwrap() = Some((
            op,
            ID::from_bytes(format!("account-state:{}", user.login_id())),
        ));
        assert!(
            user.track_database(db.root_id(), &key, SyncSettings::disabled())
                .await
                .is_err()
        );
        if matches!(op, Fault::AckLocalState) {
            assert_eq!(
                user.key_mapping(&key, db.root_id())?,
                Some(crate::auth::SigKey::global(&key)),
                "cache did not reconcile verified lost-ack outcome"
            );
        } else {
            assert_eq!(
                user.key_mapping(&key, db.root_id())?,
                None,
                "uncommitted mapping escaped into cache"
            );
        }
        *fault.lock().unwrap() = None;
        user.track_database(db.root_id(), &key, SyncSettings::disabled())
            .await?;
        assert_eq!(
            user.key_mapping(&key, db.root_id())?,
            Some(crate::auth::SigKey::global(&key))
        );
        let before = user.account().database().snapshot().await?;
        user.track_database(db.root_id(), &key, SyncSettings::disabled())
            .await?;
        assert_eq!(
            before,
            user.account().database().snapshot().await?,
            "identical retry appended Account history"
        );
        let fresh = instance.login_account("client", "").await?;
        assert_eq!(
            fresh.key_mapping(&key, db.root_id())?,
            user.key_mapping(&key, db.root_id())?
        );
    }
    Ok(())
}

#[tokio::test]
async fn join_user_rediscovers_legacy_mapping_and_preserves_unrelated_intent() -> Result<()> {
    use crate::account::SyncSettings;
    let (instance, mut user) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("client"),
    )
    .await?;
    let key = user.get_default_key()?;
    let db = wildcard_database(&instance).await?;
    user.track_database(db.root_id(), &key, SyncSettings::disabled())
        .await?;
    // Simulate a legacy provisional direct mapping on an unchanged tracked key.
    user.map_key(&key, db.root_id(), crate::auth::SigKey::from_pubkey(&key))
        .await?;
    let other = wildcard_database(&instance).await?;
    let mut another_session = instance.login_account("client", "").await?;
    another_session
        .track_database(
            other.root_id(),
            &key,
            SyncSettings::on_commit().with_interval(43),
        )
        .await?;
    user.record_database_access(db.root_id(), &key, SyncSettings::disabled(), Ok(()))
        .await?;
    assert_eq!(
        user.key_mapping(&key, db.root_id())?,
        Some(crate::auth::SigKey::global(&key)),
        "successful retry kept provisional identity"
    );
    assert!(
        user.key_mapping(&key, other.root_id())?.is_some(),
        "cache dropped other session's persisted mapping"
    );
    assert_eq!(
        user.database(other.root_id())
            .await?
            .sync_settings
            .interval_seconds,
        Some(43)
    );
    Ok(())
}

async fn pending_request(
    sync: &Sync,
    tree: &ID,
    key: &crate::auth::crypto::PublicKey,
    permission: Permission,
) -> Result<String> {
    use super::{
        BootstrapRequest, RequestStatus, bootstrap_request_manager::BootstrapRequestManager,
    };
    let tx = sync.sync_tree.new_transaction().await?;
    let id = BootstrapRequestManager::new(&tx)
        .store_request(BootstrapRequest {
            tree_id: tree.clone(),
            requesting_pubkey: key.clone(),
            requesting_key_name: "requester".into(),
            requested_permission: permission,
            require_direct_key: false,
            timestamp: "2026-10-03T18:00:00Z".into(),
            status: RequestStatus::Pending,
            peer_address: Address::http("unused"),
            metadata: None,
        })
        .await?;
    tx.commit().await?;
    Ok(id)
}

#[tokio::test]
async fn join_approval_reconciles_split_commit_without_regrant() -> Result<()> {
    for op in [Fault::PutTree, Fault::PromoteTree, Fault::AckTree] {
        let (instance, sync, fault) = destination(Arc::new(InMemory::new())).await?;
        let mut owner = instance.login_account("client", "").await?;
        let owner_key = owner.get_default_key()?;
        let db = owner.create_database(Doc::new(), &owner_key).await?;
        let (_, requester) = generate_keypair();
        let request =
            pending_request(&sync, db.root_id(), &requester, Permission::Write(5)).await?;
        *fault.lock().unwrap() = Some((op, sync.sync_tree.root_id().clone()));
        assert!(
            owner
                .approve_bootstrap_request(&sync, &request, &owner_key)
                .await
                .is_err()
        );
        assert!(
            Database::can_access(&instance, db.root_id(), &requester, &Permission::Write(5))
                .await?
        );
        let after_grant = db.snapshot().await?;
        *fault.lock().unwrap() = None;
        owner
            .approve_bootstrap_request(&sync, &request, &owner_key)
            .await?;
        assert_eq!(
            after_grant,
            db.snapshot().await?,
            "approval retry reissued active grant"
        );
        let after_decision = sync.sync_tree.snapshot().await?;
        owner
            .approve_bootstrap_request(&sync, &request, &owner_key)
            .await?;
        assert_eq!(
            after_decision,
            sync.sync_tree.snapshot().await?,
            "completed decision not idempotent"
        );
    }
    Ok(())
}

/// Approval commits the grant before the `_sync` decision. When the decision
/// commit fails, the requester's own retry must complete on the live grant
/// without waiting for an administrator to approve again.
#[tokio::test]
async fn join_requester_retry_completes_after_split_approval_commit() -> Result<()> {
    use super::{
        RequestStatus,
        account_sync_manager::AccountSyncManager,
        handler::{SyncHandler, SyncHandlerImpl},
        protocol::{RequestContext, SyncRequest, SyncRequestAuth},
    };
    use crate::{account::SyncSettings, auth::crypto::PrivateKey};

    for op in [Fault::PutTree, Fault::PromoteTree, Fault::AckTree] {
        let (instance, sync, fault) = destination(Arc::new(InMemory::new())).await?;
        let mut owner = instance.login_account("client", "").await?;
        let owner_key = owner.get_default_key()?;
        let db = owner.create_database(Doc::new(), &owner_key).await?;
        let tree = db.root_id().clone();
        let tx = sync.sync_tree.new_transaction().await?;
        AccountSyncManager::new(&tx)
            .set_combined_settings(&tree, &SyncSettings::enabled())
            .await?;
        tx.commit().await?;
        let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree.root_id().clone());
        let requester = PrivateKey::generate();
        let permission = Permission::Write(5);
        let join = || {
            SyncRequest::SyncTree(SyncTreeRequest {
                tree_id: tree.clone(),
                our_tips: Snapshot::EMPTY,
                peer_pubkey: None,
                requesting_key: Some(requester.public_key()),
                requesting_key_name: Some("requester".to_string()),
                requested_permission: Some(permission),
                metadata: None,
                auth: Some(SyncRequestAuth::sign(
                    &requester,
                    &instance.id(),
                    &tree,
                    &Snapshot::EMPTY,
                    &[],
                    instance.clock().now_millis(),
                )),
                dependency_path: vec![],
                bounds: None,
            })
        };
        let context = RequestContext::default();

        let request_id = match handler.handle_request(&join(), &context).await {
            SyncResponse::BootstrapPending { request_id, .. } => request_id,
            other => panic!("{op:?}: first join was not held for approval: {other:?}"),
        };

        *fault.lock().unwrap() = Some((op, sync.sync_tree.root_id().clone()));
        assert!(
            owner
                .approve_bootstrap_request(&sync, &request_id, &owner_key)
                .await
                .is_err(),
            "{op:?}: decision commit fault did not surface"
        );
        *fault.lock().unwrap() = None;
        assert!(
            Database::can_access(&instance, &tree, &requester.public_key(), &permission).await?,
            "{op:?}: grant commit did not land before the decision commit"
        );
        if matches!(op, Fault::PutTree) {
            let (_, stored) = sync.get_bootstrap_request(&request_id).await?.unwrap();
            assert!(
                matches!(stored.status, RequestStatus::Pending),
                "{op:?}: decision unexpectedly recorded: {:?}",
                stored.status
            );
        }

        match handler.handle_request(&join(), &context).await {
            SyncResponse::Bootstrap(response) => {
                assert!(response.key_approved, "{op:?}: retry not approved");
                assert_eq!(response.granted_permission, Some(permission));
            }
            other => panic!("{op:?}: requester wedged after split approval: {other:?}"),
        }
    }
    Ok(())
}

#[tokio::test]
async fn join_approval_retry_refuses_observed_reduction_and_revocation() -> Result<()> {
    for revoke in [false, true] {
        let (instance, sync, _) = destination(Arc::new(InMemory::new())).await?;
        let mut owner = instance.login_account("client", "").await?;
        let owner_key = owner.get_default_key()?;
        let db = owner.create_database(Doc::new(), &owner_key).await?;
        let (_, requester) = generate_keypair();
        let request =
            pending_request(&sync, db.root_id(), &requester, Permission::Write(5)).await?;
        db.with_transaction(|tx| {
            let requester = requester.clone();
            async move {
                let auth = if revoke {
                    crate::auth::AuthKey::new(
                        None,
                        Permission::Write(5),
                        crate::auth::KeyStatus::Revoked,
                    )
                } else {
                    crate::auth::AuthKey::active(None, Permission::Read)
                };
                tx.get_settings()?.set_auth_key(&requester, auth).await
            }
        })
        .await?;
        let before = db.snapshot().await?;
        assert!(
            owner
                .approve_bootstrap_request(&sync, &request, &owner_key)
                .await
                .is_err(),
            "retry restored reduced/revoked grant"
        );
        assert_eq!(before, db.snapshot().await?);
    }
    Ok(())
}

#[tokio::test]
async fn join_transfer_checks_grant_and_rejects_incremental_send_back() -> Result<()> {
    let (source, tree, entries) = source().await?;
    let (local, sync, _) = destination(Arc::new(InMemory::new())).await?;
    let (_, requester) = generate_keypair();
    let access = (requester.clone(), Permission::Write(5));
    assert!(
        exchange_with_access(
            &sync,
            &tree,
            SyncResponse::Incremental(IncrementalResponse {
                tree_id: tree.clone(),
                their_tips: vec![tree.clone()],
                missing_entries: entries.clone(),
            }),
            Some(access.clone())
        )
        .await
        .is_err()
    );
    assert!(
        local.backend().get(&tree).await.is_err(),
        "hostile incremental join wrote before refusing send-back"
    );
    assert!(
        exchange_with_access(
            &sync,
            &tree,
            bootstrap(&tree, &entries),
            Some(access.clone())
        )
        .await
        .is_err(),
        "peer's approved flag substituted for requested authority"
    );
    let owner = source.login_account("owner", "").await?;
    let db = owner.open_database(&tree).await?;
    db.with_transaction(|tx| {
        let requester = requester.clone();
        async move {
            tx.get_settings()?
                .set_auth_key(
                    &requester,
                    crate::auth::AuthKey::active(None, Permission::Write(5)),
                )
                .await
        }
    })
    .await?;
    let entries = source.require_local_engine()?.get_tree(&tree).await?;
    let grant = entries.last().unwrap().id();
    for op in [Fault::Put, Fault::Promote] {
        let (local, sync, fault) = destination(Arc::new(InMemory::new())).await?;
        *fault.lock().unwrap() = Some((op, grant.clone()));
        assert!(
            exchange_with_access(
                &sync,
                &tree,
                bootstrap(&tree, &entries),
                Some(access.clone())
            )
            .await
            .is_err()
        );
        *fault.lock().unwrap() = None;
        exchange_with_access(
            &sync,
            &tree,
            bootstrap(&tree, &entries),
            Some(access.clone()),
        )
        .await?;
        assert!(Database::can_access(&local, &tree, &requester, &Permission::Write(5)).await?);
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn join_user_and_approval_reconcile_persisted_faults_after_reopen() -> Result<()> {
    use crate::{account::SyncSettings, backend::database::Sqlite};
    for op in [Fault::LocalState, Fault::AckLocalState] {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("join.sqlite");
        let (instance, sync, fault) = destination(Arc::new(Sqlite::open(&file).await?)).await?;
        let mut user = instance.login_account("client", "").await?;
        let key = user.get_default_key()?;
        let target = wildcard_database(&instance).await?;
        let target_id = target.root_id().clone();
        *fault.lock().unwrap() = Some((
            op,
            ID::from_bytes(format!("account-state:{}", user.login_id())),
        ));
        assert!(
            user.track_database(&target_id, &key, SyncSettings::disabled())
                .await
                .is_err()
        );
        drop(user);
        drop(target);
        drop(sync);
        drop(instance);
        drop(fault);
        let instance = Instance::open_backend(Box::new(Sqlite::open(&file).await?)).await?;
        let mut user = instance.login_account("client", "").await?;
        user.track_database(&target_id, &key, SyncSettings::disabled())
            .await?;
        let tips = user.account().database().snapshot().await?;
        user.track_database(&target_id, &key, SyncSettings::disabled())
            .await?;
        assert_eq!(tips, user.account().database().snapshot().await?);
        assert_eq!(
            user.key_mapping(&key, &target_id)?,
            Some(crate::auth::SigKey::global(&key))
        );
        assert!(user.open_database(&target_id).await.is_ok());
    }
    for target_fault in [false, true] {
        for op in [Fault::PutTree, Fault::PromoteTree, Fault::AckTree] {
            let dir = tempfile::tempdir()?;
            let file = dir.path().join("peer.sqlite");
            let (instance, sync, fault) = destination(Arc::new(Sqlite::open(&file).await?)).await?;
            let mut owner = instance.login_account("client", "").await?;
            let key = owner.get_default_key()?;
            let target = owner.create_database(Doc::new(), &key).await?;
            let tree = target.root_id().clone();
            let (_, requester) = generate_keypair();
            let request = pending_request(&sync, &tree, &requester, Permission::Write(5)).await?;
            let sync_id = sync.sync_tree.root_id().clone();
            *fault.lock().unwrap() = Some((
                op,
                if target_fault {
                    tree.clone()
                } else {
                    sync_id.clone()
                },
            ));
            assert!(
                owner
                    .approve_bootstrap_request(&sync, &request, &key)
                    .await
                    .is_err()
            );
            drop(owner);
            drop(target);
            drop(sync);
            drop(instance);
            drop(fault);
            let instance = Instance::open_backend(Box::new(Sqlite::open(&file).await?)).await?;
            let sync = Sync::load(instance.clone(), &sync_id).await?;
            assert_eq!(sync.sync_tree.root_id(), &sync_id);
            let owner = instance.login_account("client", "").await?;
            owner
                .approve_bootstrap_request(&sync, &request, &key)
                .await?;
            assert!(
                Database::can_access(&instance, &tree, &requester, &Permission::Write(5)).await?
            );
            let target_tips = Database::open(&instance, &tree).await?.snapshot().await?;
            let decision_tips = sync.sync_tree.snapshot().await?;
            owner
                .approve_bootstrap_request(&sync, &request, &key)
                .await?;
            assert_eq!(
                target_tips,
                Database::open(&instance, &tree).await?.snapshot().await?
            );
            assert_eq!(decision_tips, sync.sync_tree.snapshot().await?);
        }
    }
    Ok(())
}

#[tokio::test]
async fn join_approval_refuses_removed_key_and_rejection_is_idempotent() -> Result<()> {
    let (instance, sync, _) = destination(Arc::new(InMemory::new())).await?;
    let mut owner = instance.login_account("client", "").await?;
    let key = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &key).await?;
    let (_, requester) = generate_keypair();
    let request = pending_request(&sync, db.root_id(), &requester, Permission::Write(5)).await?;
    db.with_transaction(|tx| {
        let requester = requester.clone();
        async move {
            tx.get_settings()?
                .set_auth_key(
                    &requester,
                    crate::auth::AuthKey::active(None, Permission::Write(5)),
                )
                .await
        }
    })
    .await?;
    let path = format!("auth.keys.{requester}");
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>(crate::constants::SETTINGS)
            .await?
            .delete(path)
            .await
    })
    .await?;
    let before = db.snapshot().await?;
    let refusal = owner
        .approve_bootstrap_request(&sync, &request, &key)
        .await
        .expect_err("removed grant was reactivated");
    let Error::Sync(error) = refusal else {
        panic!("expected a sync refusal, got {refusal:?}");
    };
    let SyncError::PermissionDenied(reason) = *error else {
        panic!("expected permission denied, got {error:?}");
    };
    assert_eq!(before, db.snapshot().await?);

    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("content")
            .await?
            .set_string("message", "unrelated write")
            .await
    })
    .await?;
    let after_write = db.snapshot().await?;
    assert_ne!(before, after_write);
    let retry_refusal = owner
        .approve_bootstrap_request(&sync, &request, &key)
        .await
        .expect_err("removed grant was reactivated after an unrelated Store write");
    assert!(
        matches!(&retry_refusal, Error::Sync(error)
            if matches!(error.as_ref(), SyncError::PermissionDenied(message) if message == &reason)),
        "expected the same refusal, got {retry_refusal:?}"
    );
    assert_eq!(after_write, db.snapshot().await?);

    owner
        .reject_bootstrap_request(&sync, &request, &key)
        .await?;
    let decision = sync.sync_tree.snapshot().await?;
    owner
        .reject_bootstrap_request(&sync, &request, &key)
        .await?;
    assert_eq!(decision, sync.sync_tree.snapshot().await?);
    assert!(
        owner
            .approve_bootstrap_request(&sync, &request, &key)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn join_transfer_missing_delegated_history_is_not_complete() -> Result<()> {
    use crate::auth::{
        DelegatedTreeRef, DelegationStep, KeyHint, PermissionBounds, SigKey, TreeReference,
    };
    use crate::database::DatabaseKey;
    let (source, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let (delegate, delegate_pub) = generate_keypair();
    let identity = Database::create(&source, delegate.clone(), Doc::new()).await?;
    let target = Database::create(&source, generate_keypair().0, Doc::new()).await?;
    let delegated_tips = identity.snapshot().await?.into_tips();
    target
        .with_transaction(|tx| {
            let tree = identity.root_id().clone();
            let tips = delegated_tips.clone();
            async move {
                tx.get_settings()?
                    .add_delegated_tree(DelegatedTreeRef {
                        permission_bounds: PermissionBounds {
                            max: Permission::Write(10),
                            min: None,
                        },
                        tree: TreeReference { root: tree, tips },
                    })
                    .await
            }
        })
        .await?;
    let delegated = target.clone().with_key(DatabaseKey::with_identity(
        delegate,
        SigKey::Delegation {
            path: vec![DelegationStep {
                tree: identity.root_id().clone(),
                tips: delegated_tips,
            }],
            hint: KeyHint::from_pubkey(&delegate_pub),
        },
    ));
    delegated
        .with_transaction(|tx| async move {
            tx.get_store::<DocStore>("content")
                .await?
                .set_string("message", "delegated")
                .await
        })
        .await?;
    let entries = source
        .require_local_engine()?
        .get_tree(target.root_id())
        .await?;
    let delegated_id = delegated.snapshot().await?.tips()[0].clone();
    let history = source
        .require_local_engine()?
        .get_tree(identity.root_id())
        .await?;
    let (local, sync, _) = destination(Arc::new(InMemory::new())).await?;
    assert!(
        exchange(
            &sync,
            target.root_id(),
            bootstrap(target.root_id(), &entries)
        )
        .await
        .is_err(),
        "missing delegated history was reported complete"
    );
    assert_eq!(
        local
            .require_local_engine()?
            .get_verification_status(&delegated_id)
            .await?,
        VerificationStatus::Unverified,
        "missing proof must remain retryable, not terminal Failed"
    );
    // Landed native verification permits dependency-first manual retry on the
    // same replica. This bypasses ticket admission: it does not prove automatic
    // acquisition or recovery of an unreadable already-held tree via AccountSession::join.
    exchange(
        &sync,
        identity.root_id(),
        bootstrap(identity.root_id(), &history),
    )
    .await?;
    exchange(
        &sync,
        target.root_id(),
        bootstrap(target.root_id(), &entries),
    )
    .await?;
    assert_eq!(
        local
            .require_local_engine()?
            .get_verification_status(&delegated_id)
            .await?,
        VerificationStatus::Verified
    );
    assert_eq!(
        Database::open(&local, target.root_id())
            .await?
            .get_store_viewer::<DocStore>("content")
            .await?
            .get_string("message")
            .await?,
        "delegated"
    );
    #[cfg(feature = "sqlite")]
    {
        use crate::backend::database::Sqlite;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("replica.sqlite");
        let (local, sync, fault) = destination(Arc::new(Sqlite::open(&path).await?)).await?;
        assert!(
            exchange(
                &sync,
                target.root_id(),
                bootstrap(target.root_id(), &entries)
            )
            .await
            .is_err()
        );
        drop(sync);
        drop(local);
        drop(fault);

        let reopened = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
        assert_eq!(
            reopened
                .require_local_engine()?
                .get_verification_status(&delegated_id)
                .await?,
            VerificationStatus::Unverified,
            "missing proof must remain retryable across a real file reopen"
        );
        let sync = Sync::new(reopened.clone()).await?;
        exchange(
            &sync,
            identity.root_id(),
            bootstrap(identity.root_id(), &history),
        )
        .await?;
        exchange(
            &sync,
            target.root_id(),
            bootstrap(target.root_id(), &entries),
        )
        .await?;
        assert_eq!(
            reopened
                .require_local_engine()?
                .get_verification_status(&delegated_id)
                .await?,
            VerificationStatus::Verified
        );
        assert_eq!(
            Database::open(&reopened, target.root_id())
                .await?
                .get_store_viewer::<DocStore>("content")
                .await?
                .get_string("message")
                .await?,
            "delegated"
        );
    }
    Ok(())
}

#[tokio::test]
async fn join_concurrent_approval_and_routing_are_idempotent() -> Result<()> {
    let (instance, sync, _) = destination(Arc::new(InMemory::new())).await?;
    let mut owner = instance.login_account("client", "").await?;
    let key = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &key).await?;
    let (_, requester) = generate_keypair();
    let request = pending_request(&sync, db.root_id(), &requester, Permission::Read).await?;
    let count = instance
        .require_local_engine()?
        .get_tree(db.root_id())
        .await?
        .len();
    let (a, b) = tokio::join!(
        owner.approve_bootstrap_request(&sync, &request, &key),
        owner.approve_bootstrap_request(&sync, &request, &key)
    );
    a?;
    b?;
    assert_eq!(
        count + 1,
        instance
            .require_local_engine()?
            .get_tree(db.root_id())
            .await?
            .len()
    );
    let (_, peer) = generate_keypair();
    sync.register_peer(&peer, None).await?;
    let count = instance
        .require_local_engine()?
        .get_tree(sync.sync_tree.root_id())
        .await?
        .len();
    let (a, b) = tokio::join!(
        sync.add_tree_sync(&peer, db.root_id()),
        sync.add_tree_sync(&peer, db.root_id())
    );
    a?;
    b?;
    assert_eq!(
        count + 1,
        instance
            .require_local_engine()?
            .get_tree(sync.sync_tree.root_id())
            .await?
            .len()
    );
    let after = sync.sync_tree.snapshot().await?;
    sync.add_tree_sync(&peer, db.root_id()).await?;
    assert_eq!(after, sync.sync_tree.snapshot().await?);
    Ok(())
}
