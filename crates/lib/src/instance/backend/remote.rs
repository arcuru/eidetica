//! [`RemoteBackend`]: the seam backed by a service connection.

use async_trait::async_trait;
use uuid::Uuid;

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
/// The acting identity is optional: `None` uses the connection's current session
/// identity (the instance-level backend), and `Some(k)` acts as `k` (a `Database`
/// handle opened with key `k`).
/// Every clone shares the same socket and session. Keyed handles retain their
/// own client-side signer to renew possession when reauthentication replaces
/// the connection keyset, without retaining the login's entire bundle.
///
/// Tree-scoped methods use the `tree` argument the caller already supplies
/// (`Transaction` passes the owning database's root), so no root is bound here.
/// `get` derives its gating tree server-side from the fetched entry, so it
/// passes `ID::default()` as the (waved-through) request root.
///
/// Published views carry their database and opaque daemon token in a client-only
/// envelope scoped to this backend and its clones. The daemon still authorizes
/// each read using the original token and database.
#[derive(Debug, Clone)]
pub struct RemoteBackend {
    conn: RemoteConnection,
    identity: Option<SigKey>,
    view_scope: Uuid,
}

impl RemoteBackend {
    pub fn new(conn: RemoteConnection, identity: Option<SigKey>) -> Self {
        Self {
            conn,
            identity,
            view_scope: Uuid::new_v4(),
        }
    }

    /// The acting identity for authenticated RPCs: the bound per-handle
    /// identity, else the connection's current session identity.
    fn identity(&self) -> SigKey {
        self.identity
            .clone()
            .or_else(|| self.conn.session_identity())
            .unwrap_or_default()
    }

    fn record_view(&self, database: &ID, token: &str) -> Result<RecordView> {
        Ok(RecordView {
            namespace_id: serde_json::to_string(&(self.view_scope, database, token))?,
        })
    }

    fn record_view_route(&self, view: &RecordView) -> Result<(ID, String)> {
        let (scope, database, token): (Uuid, ID, String) = serde_json::from_str(&view.namespace_id)
            .map_err(|_| BackendError::InvalidStoreStateView)?;
        if scope != self.view_scope || database.is_empty() || token.is_empty() {
            return Err(BackendError::InvalidStoreStateView.into());
        }
        Ok((database, token))
    }
}

#[async_trait]
impl Backend for RemoteBackend {
    async fn resolve_store_state(&self, request: &StoreStateRequest) -> Result<Option<RecordView>> {
        let token = self
            .conn
            .resolve_store_state(self.identity(), request.clone())
            .await?;
        token
            .map(|token| self.record_view(&request.database, &token))
            .transpose()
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
                return Err(BackendError::RecordTooLarge {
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
        self.record_view(&database, &view_token)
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
        let (database, token) = self.record_view_route(view)?;
        self.conn
            .store_state_record_get(database, self.identity(), token, key.to_vec())
            .await
    }

    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<RecordPage> {
        let (database, token) = self.record_view_route(view)?;
        self.conn
            .store_state_record_scan(
                database,
                self.identity(),
                token,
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
    use super::*;

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Unix sockets
    async fn record_view_routes_survive_cloning_and_reject_invalid_views() {
        let (conn, _peer) = crate::service::client::connect_peer().await;
        let backend = RemoteBackend::new(conn.clone(), None);
        let retained = backend.clone();
        let database = ID::from_bytes(b"retained database");
        let token = "opaque:\"daemon token";
        let view = backend.record_view(&database, token).unwrap();
        for i in 0u32..4096 {
            let database = ID::from_bytes(i.to_le_bytes());
            backend.record_view(&database, &i.to_string()).unwrap();
        }
        drop(backend);
        assert_eq!(
            retained.record_view_route(&view).unwrap(),
            (database, token.to_owned())
        );

        // Invalid views must fail locally, even on a retired connection.
        conn.retire();
        let foreign = RemoteBackend::new(conn, None);
        let malformed = RecordView {
            namespace_id: token.to_owned(),
        };
        let empty_database = retained.record_view(&ID::default(), token).unwrap();
        for (backend, view) in [
            (&foreign, &view),
            (&retained, &malformed),
            (&retained, &empty_database),
        ] {
            assert!(
                backend
                    .store_state_record_get(view, b"key")
                    .await
                    .unwrap_err()
                    .is_invalid_store_state_view()
            );
            assert!(
                backend
                    .store_state_record_scan(view, &RecordRange::default(), None, 1)
                    .await
                    .unwrap_err()
                    .is_invalid_store_state_view()
            );
        }
    }
}
