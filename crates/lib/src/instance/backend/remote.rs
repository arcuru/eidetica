//! [`RemoteBackend`]: the seam backed by a service connection.

use async_trait::async_trait;

use super::{Backend, MergeSlice};
use crate::{
    Result,
    auth::SigKey,
    backend::{
        BackendError, InstanceMetadata, RecordMutations, RecordPage, RecordRange, RecordView,
        StagingToken, StoreStateRequest, VerificationStatus,
    },
    entry::{Entry, ID},
    instance::WriteSource,
    service::{client::RemoteConnection, protocol::ReadScope},
    snapshot::Snapshot,
};

/// A [`Backend`] that translates every storage operation to a wire RPC over a
/// shared [`RemoteConnection`].
///
/// The only per-handle state is the acting identity: `None` means "use the
/// connection's current session identity" (the instance-level backend), and
/// `Some(k)` means "act as `k`" (a `Database` handle opened with key `k`).
/// Every clone shares the same socket and session. Keyed handles retain their
/// own client-side signer to renew possession when reauthentication replaces
/// the connection keyset, without retaining the login's entire bundle.
///
/// Tree-scoped methods use the `tree` argument the caller already supplies
/// (`Transaction` passes the owning database's root), so no root is bound here.
/// `get` derives its gating tree server-side from the fetched entry, so it
/// passes `ID::default()` as the (waved-through) request root.
///
/// Published record views carry their own database route alongside the opaque
/// server token, so the backend need not retain routes for discarded views.
#[derive(Debug, Clone)]
pub struct RemoteBackend {
    conn: RemoteConnection,
    identity: Option<SigKey>,
}

const RECORD_VIEW_PREFIX: &str = "remote-view:";

fn routed_view(database: &ID, token: &str) -> RecordView {
    RecordView {
        namespace_id: format!("{RECORD_VIEW_PREFIX}{database}:{token}"),
    }
}

fn record_view_route(view: &RecordView) -> Result<(ID, &str)> {
    let (database, token) = view
        .namespace_id
        .strip_prefix(RECORD_VIEW_PREFIX)
        .and_then(|route| route.split_once(':'))
        .filter(|(database, token)| !database.is_empty() && !token.is_empty())
        .ok_or(BackendError::InvalidStoreStateView)?;
    let database = ID::parse(database).map_err(|_| BackendError::InvalidStoreStateView)?;
    // This is routing metadata, not authorization. The daemon still checks
    // the acting identity and binds the unmodified token to its own context.
    Ok((database, token))
}

impl RemoteBackend {
    pub fn new(conn: RemoteConnection, identity: Option<SigKey>) -> Self {
        Self { conn, identity }
    }

    /// The acting identity for authenticated RPCs: the bound per-handle
    /// identity, else the connection's current session identity.
    fn identity(&self) -> SigKey {
        self.identity
            .clone()
            .or_else(|| self.conn.session_identity())
            .unwrap_or_default()
    }
}

#[async_trait]
impl Backend for RemoteBackend {
    async fn resolve_store_state(&self, request: &StoreStateRequest) -> Result<Option<RecordView>> {
        let token = self
            .conn
            .resolve_store_state(self.identity(), request.clone())
            .await?;
        Ok(token.map(|token| routed_view(&request.database, &token)))
    }

    async fn begin_store_state_staging(&self, request: StoreStateRequest) -> Result<StagingToken> {
        let namespace_id = self
            .conn
            .begin_store_state_staging(self.identity(), request.clone())
            .await?;
        Ok(StagingToken {
            namespace_id,
            target: request,
        })
    }

    async fn stage_store_state_records(
        &self,
        token: &StagingToken,
        records: RecordMutations,
    ) -> Result<()> {
        let mut chunk_id = 0;
        let mut chunk = RecordMutations::new();
        let mut encoded = 0usize;
        for (key, value) in records {
            let size = serde_json::to_vec(&(key.clone(), value.clone()))?.len();
            if size > crate::service::protocol::MAX_RECORD_CHUNK_BYTES as usize {
                return Err(crate::backend::BackendError::RecordTooLarge {
                    encoded_bytes: size,
                }
                .into());
            }
            if !chunk.is_empty()
                && encoded + size > crate::service::protocol::MAX_RECORD_CHUNK_BYTES as usize
            {
                self.conn
                    .stage_store_state_records(
                        token.target.database.clone(),
                        self.identity(),
                        token.namespace_id.clone(),
                        chunk_id,
                        std::mem::take(&mut chunk),
                    )
                    .await?;
                chunk_id += 1;
                encoded = 0;
            }
            encoded += size;
            chunk.insert(key, value);
        }
        if !chunk.is_empty() {
            self.conn
                .stage_store_state_records(
                    token.target.database.clone(),
                    self.identity(),
                    token.namespace_id.clone(),
                    chunk_id,
                    chunk,
                )
                .await?;
        }
        Ok(())
    }

    async fn publish_store_state(&self, token: StagingToken) -> Result<RecordView> {
        let database = token.target.database;
        let view_token = self
            .conn
            .publish_store_state(database.clone(), self.identity(), token.namespace_id)
            .await?;
        Ok(routed_view(&database, &view_token))
    }

    async fn abort_store_state(&self, token: StagingToken) -> Result<()> {
        self.conn
            .abort_store_state(token.target.database, self.identity(), token.namespace_id)
            .await
    }

    async fn store_state_record_get(
        &self,
        view: &RecordView,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let (database, token) = record_view_route(view)?;
        self.conn
            .store_state_record_get(database, self.identity(), token.to_owned(), key.to_vec())
            .await
    }

    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<RecordPage> {
        let (database, token) = record_view_route(view)?;
        self.conn
            .store_state_record_scan(
                database,
                self.identity(),
                token.to_owned(),
                range.clone(),
                after.map(ToOwned::to_owned),
                u32::try_from(limit).unwrap_or(u32::MAX),
                crate::service::protocol::MAX_RECORD_PAGE_BYTES,
            )
            .await
    }

    async fn clear_derived_store_state(&self) -> Result<()> {
        // Clearing is an administrative operation on daemon-owned derived
        // state. A connected client cannot safely clear published record sets used by
        // other sessions, so a client-side clear is a no-op; natural
        // descriptor/source misses rebuild through the record seam.
        Ok(())
    }

    async fn get(&self, id: &ID) -> Result<Entry> {
        // `ID::default()` is never a real database, so the pre-dispatch gate
        // waves it through; the server then gates post-fetch against the
        // fetched entry's owning tree using our identity.
        self.conn
            .db_get_entry(ID::default(), self.identity(), id.clone())
            .await
    }

    async fn verified_index_parents(&self, tree: &ID, id: &ID) -> Result<Option<Vec<ID>>> {
        self.conn
            .verified_index_parents(tree.clone(), self.identity(), id.clone())
            .await
    }

    async fn snapshot(&self, tree: &ID) -> Result<Snapshot> {
        match self
            .conn
            .get_verified_tips(tree.clone(), self.identity())
            .await
        {
            Ok(snapshot) => Ok(snapshot),
            Err(e) if e.is_not_found() => Ok(Snapshot::EMPTY),
            Err(e) => Err(e),
        }
    }

    async fn store_snapshot(&self, tree: &ID, store: &str) -> Result<Snapshot> {
        let tree_tips = match self
            .conn
            .get_verified_tips(tree.clone(), self.identity())
            .await
        {
            Ok(tips) => tips,
            Err(e) if e.is_not_found() => return Ok(Snapshot::EMPTY),
            Err(e) => return Err(e),
        };
        if tree_tips.is_empty() {
            return Ok(Snapshot::EMPTY);
        }
        self.conn
            .store_snapshot_at(
                tree.clone(),
                self.identity(),
                store.to_string(),
                tree_tips.into_tips(),
            )
            .await
    }

    async fn store_snapshot_at(
        &self,
        tree: &ID,
        store: &str,
        main_snapshot: &Snapshot,
    ) -> Result<Snapshot> {
        match self
            .conn
            .store_snapshot_at(
                tree.clone(),
                self.identity(),
                store.to_string(),
                main_snapshot.tips().to_vec(),
            )
            .await
        {
            Ok(snapshot) => Ok(snapshot),
            // Genesis may ask before the root exists. An empty boundary has no
            // ancestry to validate; only that not-found case means empty.
            Err(e) if main_snapshot.is_empty() && e.is_not_found() => Ok(Snapshot::EMPTY),
            Err(e) => Err(e),
        }
    }

    async fn try_verified_store_snapshot(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<Snapshot>> {
        self.conn
            .try_verified_store_snapshot(tree.clone(), self.identity(), store.to_owned())
            .await
    }

    async fn store_at(&self, tree: &ID, store: &str, snapshot: &Snapshot) -> Result<Vec<Entry>> {
        // The Store snapshot already fixes the boundary. Verified fills the
        // legacy wire field even when selection allowed unverified Entries.
        self.conn
            .get_store_entries(
                tree.clone(),
                self.identity(),
                store.to_string(),
                snapshot.tips().to_vec(),
                ReadScope::Verified,
            )
            .await
    }

    async fn compute_merge_state(
        &self,
        tree: &ID,
        store: &str,
        entry_ids: &[ID],
    ) -> Result<MergeSlice> {
        // One RPC resolves base and path against a single server-side view;
        // see the trait doc for why they must not be two round-trips.
        let state = self
            .conn
            .compute_merge_state(
                tree.clone(),
                self.identity(),
                store.to_string(),
                entry_ids.to_vec(),
            )
            .await?;
        Ok(MergeSlice {
            merge_base: state.merge_base,
            path: state.path,
        })
    }

    async fn put(&self, entry: Entry) -> Result<()> {
        let tree_root = entry.root().unwrap_or_else(|| entry.id());
        self.conn
            .submit_signed_entry(tree_root, self.identity(), entry)
            .await
    }

    async fn write_entry(
        &self,
        _verification: VerificationStatus,
        entry: Entry,
        _source: WriteSource,
    ) -> Result<()> {
        // The server stores the submitted entry `Unverified` and runs its own
        // verification pass; a client-asserted status is never trusted.
        let tree_root = entry.root().unwrap_or_else(|| entry.id());
        self.conn
            .submit_signed_entry(tree_root, self.identity(), entry)
            .await
    }

    async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>> {
        self.conn.get_instance_metadata().await
    }

    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> Result<()> {
        self.conn.set_instance_metadata(metadata).await
    }

    fn remote_identity(&self) -> SigKey {
        self.identity()
    }

    fn remote_connection(&self) -> Option<RemoteConnection> {
        Some(self.conn.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::{
        Instance, NewAccount,
        backend::{CacheScope, ProjectionDescriptor, StoreStateLifecycle, database::InMemory},
        service::ServiceServer,
    };

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Unix sockets
    async fn record_views_route_without_backend_history() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let socket = dir.path().join("record-views.sock");
        let (server, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await?;
        let daemon = ServiceServer::bind(server, &socket).await?;
        let (shutdown, wait) = tokio::sync::watch::channel(());
        let server_task = tokio::spawn(daemon.run(wait));

        let client = Instance::connect(format!("unix://{}", socket.display())).await?;
        let mut admin = client.login_account("admin", "").await?;
        let (db, _) = admin.new_database().build().await?;
        let conn = client.remote_connection().unwrap();
        let identity = db.auth_identity().cloned().expect("keyed database");
        let request = StoreStateRequest {
            database: db.root_id().clone(),
            store: "records".to_owned(),
            lifecycle: StoreStateLifecycle::Derived,
            scope: CacheScope::Shared,
            projection: ProjectionDescriptor {
                name: "test-records".to_owned(),
                version: 0,
            },
            source_key: b"tips".to_vec(),
        };
        let writer = RemoteBackend::new(conn.clone(), Some(identity.clone()));
        let staging = writer.begin_store_state_staging(request.clone()).await?;
        let (key, value) = (b"key".to_vec(), b"value".to_vec());
        writer
            .stage_store_state_records(&staging, [(key.clone(), Some(value.clone()))].into())
            .await?;
        let published = writer.publish_store_state(staging).await?;
        let resolved = writer
            .resolve_store_state(&request)
            .await?
            .expect("cache hit");
        drop(writer);

        // A new handle shares the authenticated socket, not any backend-local route history.
        let reader = RemoteBackend::new(conn, Some(identity));
        for view in [published, resolved] {
            assert_eq!(
                reader.store_state_record_get(&view, &key).await?,
                Some(value.clone())
            );
            let page = reader
                .store_state_record_scan(&view, &RecordRange::default(), None, 10)
                .await?;
            assert_eq!(page.records, vec![(key.clone(), value.clone())]);
        }

        for namespace_id in [
            "raw-token".to_owned(),
            format!("{RECORD_VIEW_PREFIX}{}", request.database),
            "remote-view::token".to_owned(),
            "remote-view:invalid-cid:token".to_owned(),
            format!("{RECORD_VIEW_PREFIX}{}:", request.database),
        ] {
            let malformed = RecordView { namespace_id };
            assert!(
                reader
                    .store_state_record_get(&malformed, &key)
                    .await
                    .unwrap_err()
                    .is_invalid_store_state_view()
            );
            assert!(
                reader
                    .store_state_record_scan(&malformed, &RecordRange::default(), None, 10)
                    .await
                    .unwrap_err()
                    .is_invalid_store_state_view()
            );
        }

        let _ = shutdown.send(());
        server_task.await.unwrap()?;
        Ok(())
    }
}
