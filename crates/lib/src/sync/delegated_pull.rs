//! One-shot acquisition along an explicit, already approved Identity path.

use std::{collections::HashSet, io};

use super::{
    Address, DatabaseTicket, Sync, SyncError,
    account_sync_manager::AccountSyncManager,
    handler::SyncHandlerImpl,
    operation::SyncOperation,
    protocol::{
        DelegatedPull, DelegatedPullEntries, DelegatedPullPeer, SyncRequest, SyncResponse,
        delegated_probe_bytes,
    },
};
use crate::{
    Database, Entry, ID, Instance, Result, Snapshot,
    auth::{
        CHALLENGE_SIZE, Permission, PrivateKey, PublicKey, create_challenge_response,
        generate_challenge,
        types::KeyHint,
        validation::{
            delegation::DelegationResolver,
            permissions::{resolve_identity_permission, select_effective_permission},
        },
        verify_challenge_response,
    },
    backend::{BackendImpl, Reachability, VerificationStatus},
};

// This deliberately fits in one response on all built-in transports, including
// Iroh's 1 MiB receive limit. Larger histories need a separate paging contract.
const MAX_WIRE_BYTES: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 4096;

fn refused() -> crate::Error {
    SyncError::PermissionDenied("delegated pull refused".into()).into()
}

impl SyncHandlerImpl {
    pub(super) fn delegated_pull_probe(&self, challenge: &[u8]) -> SyncResponse {
        if challenge.len() == CHALLENGE_SIZE
            && let Ok(instance) = self.instance()
            && let Ok(key) = instance.signing_key()
        {
            return SyncResponse::DelegatedPullPeerV1(DelegatedPullPeer {
                key: key.public_key(),
                signature: create_challenge_response(delegated_probe_bytes(challenge), key),
            });
        }
        SyncResponse::Error("delegated pull refused".into())
    }

    pub(super) async fn serve_delegated_pull(
        &self,
        pull: &DelegatedPull,
        before_handoff: impl AsyncFnOnce(),
    ) -> SyncResponse {
        let result = async {
            let instance = self.instance()?;
            let backend = instance.require_local_engine()?;
            pull.verify(&instance.id())?;
            instance
                .spent_request_nonces()
                .consume(&instance, &pull.auth)?;

            let trees = [&pull.tree, &pull.identity, &self.sync_tree_id];
            let captured = backend.verified_pull_frontiers(trees).await?;
            let [target, identity, policy] = &captured;
            if target.is_empty() || identity.is_empty() || policy.is_empty() {
                return Err(refused());
            }
            let tx = self
                .get_sync_tree()
                .await?
                .new_transaction_at(policy)
                .await?;
            if !AccountSyncManager::new(&tx)
                .get_combined_settings(&pull.tree)
                .await?
                .is_some_and(|s| s.sync_enabled)
            {
                return Err(refused());
            }
            let auth = Database::open(&instance, &pull.tree)
                .await?
                .auth_settings_at(target)
                .await?;
            let candidates = DelegationResolver::new()
                .resolve_live_single_hop_at(
                    &pull.step(),
                    identity,
                    &KeyHint::from_pubkey(&pull.auth.key),
                    &auth,
                    &instance,
                )
                .await?;
            if !select_effective_permission(&candidates, &pull.auth.key)
                .is_some_and(|permission| permission >= Permission::Read)
            {
                return Err(refused());
            }
            require_hints(backend.as_ref(), pull, identity).await?;

            let response = collect(backend.as_ref(), &pull.tree, target).await?;
            before_handoff().await;
            // This is the disclosure point, not the completion of I/O. Compare
            // exact tip sets, including the cut that supplied the allow policy,
            // in one backend read. Never substitute a new cut or reuse a verdict.
            if backend.verified_pull_frontiers(trees).await? != captured {
                return Err(refused());
            }
            Ok(SyncResponse::DelegatedPullEntriesV1(response))
        }
        .await;
        match result {
            Ok(response) => response,
            Err(error) => {
                tracing::debug!(%error, "Delegated pull refused");
                SyncResponse::Error("delegated pull refused".into())
            }
        }
    }
}

async fn require_hints(
    backend: &dyn BackendImpl,
    pull: &DelegatedPull,
    accepted: &Snapshot,
) -> Result<()> {
    // A hint must be an ancestor of the accepted Identity cut, but no hint
    // can select the state at which the member's rights are evaluated.
    if !matches!(
        backend
            .check_targets_reachable_from(&pull.identity, accepted, &pull.hints)
            .await?,
        Reachability::Reachable
    ) {
        return Err(refused());
    }
    for hint in pull.hints.iter() {
        if backend.get_verification_status(hint).await? != VerificationStatus::Verified {
            return Err(refused());
        }
    }
    Ok(())
}

async fn collect(
    backend: &dyn BackendImpl,
    tree: &ID,
    tips: &Snapshot,
) -> Result<DelegatedPullEntries> {
    if tips.len() > MAX_ENTRIES {
        return Err(refused());
    }
    let mut pending = tips.tips().to_vec();
    let mut seen: HashSet<_> = pending.iter().cloned().collect();
    let mut entries = Vec::new();
    let mut budget = WireBudget(MAX_WIRE_BYTES);
    // Account for the exact wire envelope, then the entries it will contain.
    serde_json::to_writer(
        &mut budget,
        &SyncResponse::DelegatedPullEntriesV1(DelegatedPullEntries {
            tips: tips.clone(),
            entries: Vec::new(),
        }),
    )
    .map_err(|_| refused())?;
    while let Some(id) = pending.pop() {
        if backend.get_verification_status(&id).await? != VerificationStatus::Verified {
            return Err(refused());
        }
        let entry = backend.get(&id).await?;
        if entry.id() != id || !entry.in_tree(tree) {
            return Err(refused());
        }
        if !entries.is_empty() {
            io::Write::write_all(&mut budget, b",").map_err(|_| refused())?;
        }
        serde_json::to_writer(&mut budget, &entry).map_err(|_| refused())?;
        for parent in entry.parents()? {
            if seen.insert(parent.clone()) {
                if seen.len() > MAX_ENTRIES {
                    return Err(refused());
                }
                pending.push(parent);
            }
        }
        entries.push(entry);
    }
    entries.sort_by_key(Entry::height);
    let response = DelegatedPullEntries {
        tips: tips.clone(),
        entries,
    };
    require_closure(tree, &response)?;
    Ok(response)
}

struct WireBudget(usize);

impl io::Write for WireBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.checked_sub(bytes.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "delegated pull exceeds wire budget",
            )
        })?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn require_closure(tree: &ID, response: &DelegatedPullEntries) -> Result<()> {
    let invalid = || SyncError::InvalidEntry("incomplete delegated pull closure".into());
    if response.entries.is_empty() || response.entries.len() > MAX_ENTRIES {
        return Err(invalid().into());
    }
    let first = &response.entries[0];
    if !first.is_root() || first.id() != *tree {
        return Err(invalid().into());
    }
    let mut seen = HashSet::new();
    let mut tips = HashSet::new();
    for entry in &response.entries {
        let id = entry.id();
        let parents = entry.parents()?;
        if !entry.in_tree(tree)
            || (!entry.is_root() && parents.is_empty())
            || !parents.iter().all(|parent| seen.contains(parent))
            || !seen.insert(id.clone())
        {
            return Err(invalid().into());
        }
        for parent in parents {
            tips.remove(&parent);
        }
        tips.insert(id);
    }
    if Snapshot::new(tips.into_iter().collect()) != response.tips {
        return Err(invalid().into());
    }
    Ok(())
}

impl Sync {
    pub(super) async fn probe_delegated_pull_peer(&self, address: &Address) -> Result<PublicKey> {
        let challenge = generate_challenge();
        let response = self
            .send_request_at(
                address,
                SyncRequest::DelegatedPullProbeV1(challenge.clone()),
            )
            .await?;
        let SyncResponse::DelegatedPullPeerV1(proof) = response else {
            return Err(SyncError::SyncProtocolError(
                "peer does not support delegated pull v1".into(),
            )
            .into());
        };
        verify_challenge_response(
            delegated_probe_bytes(&challenge),
            &proof.signature,
            &proof.key,
        )
        .map_err(|_| SyncError::HandshakeFailed("invalid delegated pull peer proof".into()))?;
        Ok(proof.key)
    }

    pub(crate) async fn prepare_delegated_pull(
        &self,
        ticket: &DatabaseTicket,
    ) -> Result<(Address, PublicKey)> {
        let mut operation = SyncOperation::new("prepare_delegated_pull");
        let result = super::route::race_routes(
            ticket.addresses(),
            None,
            &mut operation,
            |address| {
                Some(async move {
                    self.probe_delegated_pull_peer(&address)
                        .await
                        .map(|peer| ((), peer))
                })
            },
            SyncError::InvalidAddress("Ticket has no address hints".into()),
        )
        .await
        .map(|((), address, peer)| (address, peer));
        operation.finish(&result);
        result
    }

    pub(crate) async fn pull_delegated(
        &self,
        ticket: &DatabaseTicket,
        key: &PrivateKey,
        identity: &ID,
        hints: &Snapshot,
    ) -> Result<()> {
        let (address, peer) = self.prepare_delegated_pull(ticket).await?;
        let pull = DelegatedPull::sign(
            key,
            &peer,
            ticket.database_id().clone(),
            identity.clone(),
            hints.clone(),
            self.instance()?.clock().now_millis(),
        );
        self.pull_delegated_at(&address, &peer, pull).await
    }

    pub(crate) async fn pull_delegated_at(
        &self,
        address: &Address,
        peer: &PublicKey,
        pull: DelegatedPull,
    ) -> Result<()> {
        pull.verify(peer)?;
        let instance = self.instance()?;
        let backend = instance.require_local_engine()?;
        let proof = backend.verified_snapshot(&pull.identity).await?;
        require_hints(backend.as_ref(), &pull, &proof).await?;
        let auth = Database::open(&instance, &pull.identity)
            .await?
            .auth_settings_at(&proof)
            .await?;
        if !auth.get_key_by_pubkey(&pull.auth.key)?.is_active() {
            return Err(refused());
        }
        // A connected caller cannot mutate a held private tree its exact path
        // cannot already read. Absent is allowed, uncertainty is not.
        match backend.get(&pull.tree).await {
            Ok(_) => require_local_target(&instance, &pull).await?,
            Err(error) if error.is_not_found() => {}
            Err(error) => return Err(error),
        }
        // Service clients supply the route they signed for. Re-prove it without
        // registering a device/peer, or letting a changed address get the proof.
        if self.probe_delegated_pull_peer(address).await? != *peer {
            return Err(refused());
        }
        let response = self
            .send_request_at(address, SyncRequest::DelegatedPullV1(pull.clone()))
            .await?;
        let SyncResponse::DelegatedPullEntriesV1(response) = response else {
            return Err(refused()); // no legacy response, approval, or retry mode
        };
        require_closure(&pull.tree, &response)?;
        // Verify using proof already on this installation, without invoking
        // ordinary sync's dependency acquisition or publishing peer routes.
        let ids = response.entries.iter().map(Entry::id).collect();
        instance
            .put_remote_entries(&pull.tree, response.entries)
            .await?;
        Self::require_verified_response_entries(&instance, ids).await?;
        require_local_target(&instance, &pull).await
    }
}

async fn require_local_target(instance: &Instance, pull: &DelegatedPull) -> Result<()> {
    let auth = Database::open(instance, &pull.tree)
        .await?
        .live_auth_settings()
        .await?;
    let permission =
        resolve_identity_permission(&pull.auth.key, &pull.identity(), &auth, Some(instance))
            .await?;
    if permission < Permission::Read {
        return Err(refused());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
