//! Pull-only reads through one existing delegation. No bootstrap or reverse sync.

use crate::{
    Database, Instance, Result, Snapshot,
    auth::{
        DelegationStep, SigKey, crypto::PublicKey, types::KeyHint,
        validation::permissions::resolve_identity_permission,
    },
    entry::ID,
};

pub(crate) fn identity(agent: &ID, key: &PublicKey) -> SigKey {
    SigKey::Delegation {
        // Live reads use the evaluator's accepted frontier, never caller tips.
        path: vec![DelegationStep {
            tree: agent.clone(),
            tips: vec![],
        }],
        hint: KeyHint::from_pubkey(key),
    }
}

/// Pin selection and authorization to the same Verified target settings. Unlike
/// historical transfer, authority follows the current local delegation head.
pub(super) async fn authorized_snapshot(
    instance: &Instance,
    tree: &ID,
    agent: &ID,
    key: &PublicKey,
) -> Result<Snapshot> {
    let snapshot = instance
        .require_local_engine()?
        .verified_snapshot(tree)
        .await?;
    if snapshot.is_empty() {
        return Err(super::SyncError::PermissionDenied("no verified target".into()).into());
    }
    let auth = Database::open(instance, tree)
        .await?
        .auth_settings_at(&snapshot)
        .await?;
    resolve_identity_permission(key, &identity(agent, key), &auth, Some(instance)).await?;
    Ok(snapshot)
}

#[cfg(all(unix, feature = "service"))]
mod daemon {
    use super::*;
    use crate::{
        service::protocol::PassiveReadRequest,
        sync::{
            Address, DatabaseTicket, Sync, SyncError, history,
            operation::SyncOperation,
            protocol::{SyncRequest, SyncResponse},
        },
    };

    fn denied() -> crate::Error {
        SyncError::PermissionDenied("passive read unavailable".into()).into()
    }

    /// Only actual absence permits a cold request. A retained root or orphan
    /// history without a readable frontier is not a recovery opportunity.
    async fn local_tips(
        instance: &Instance,
        tree: &ID,
        agent: &ID,
        key: &PublicKey,
    ) -> Result<Snapshot> {
        let backend = instance.require_local_engine()?;
        crate::sync::utils::require_network_root(backend.as_ref(), tree)
            .await
            .map_err(|_| denied())?;
        if backend.snapshot(tree).await?.is_empty() {
            match backend.get(tree).await {
                Err(e) if e.is_not_found() => return Ok(Snapshot::EMPTY),
                Err(e) => return Err(e),
                Ok(_) => return Err(denied()),
            }
        }
        authorized_snapshot(instance, tree, agent, key)
            .await
            .map_err(|_| denied())
    }

    impl Sync {
        pub(crate) async fn prepare_passive_read(
            &self,
            ticket: &DatabaseTicket,
            peer: &PublicKey,
            agent: &ID,
            key: &PublicKey,
        ) -> Result<(Address, Snapshot)> {
            let (address, _) = self
                .select_address(
                    ticket.addresses(),
                    Some(peer),
                    &mut SyncOperation::new("passive_prepare"),
                )
                .await?;
            let tips = local_tips(&self.instance()?, ticket.database_id(), agent, key).await?;
            Ok((address, tips))
        }

        pub(crate) async fn passive_read(&self, request: PassiveReadRequest) -> Result<Snapshot> {
            let PassiveReadRequest {
                database_id: tree,
                agent,
                address,
                peer,
                tips,
                auth,
            } = request;
            auth.verify_passive(&peer, &tree, &agent, &tips)
                .map_err(|_| denied())?;
            self.select_address(
                std::slice::from_ref(&address),
                Some(&peer),
                &mut SyncOperation::new("passive_read"),
            )
            .await?;
            let instance = self.instance()?;
            let key = auth.key.clone();
            if local_tips(&instance, &tree, &agent, &key).await? != tips {
                return Err(denied());
            }
            let pull = SyncRequest::PassiveRead {
                tree_id: tree.clone(),
                agent: agent.clone(),
                tips,
                auth,
            };
            let SyncResponse::PassiveRead(response) = self.send_request(&pull, &address).await?
            else {
                return Err(denied());
            };
            if response.tree_id != tree || response.their_tips.is_empty() {
                return Err(denied());
            }
            let served = Snapshot::new(response.their_tips);
            let received: Vec<_> = response
                .missing_entries
                .iter()
                .map(crate::Entry::id)
                .collect();
            // Validates every entry's tree before storage, then verifies locally.
            // Do not invoke dependency acquisition, even for a partial transfer.
            instance
                .put_remote_entries(&tree, response.missing_entries)
                .await?;
            let history = history::verified_entries(&instance, &tree, &served).await?;
            let ids: std::collections::HashSet<_> = history.iter().map(crate::Entry::id).collect();
            if !received.iter().all(|id| ids.contains(id)) {
                return Err(denied());
            }
            authorized_snapshot(&instance, &tree, &agent, &key)
                .await
                .map_err(|_| denied())?;
            Ok(served)
        }
    }
}
