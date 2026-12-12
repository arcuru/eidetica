//! Join automatic sync policy with the existing v0 routing inventory. The
//! registration matrix selects candidates, not authorization: the signed
//! SyncTree exchange still goes through the remote live read checks.

use std::collections::{HashMap, HashSet};

use tokio::time::Instant;
use tracing::warn;

use super::{
    RoundContext,
    schedule::{DEFAULT_INTERVAL, Periods, Schedule},
};
use crate::{
    Result,
    entry::ID,
    sync::{
        account_sync_manager::{AccountSyncManager, CombinedSettingsSnapshot},
        peer_manager::{DependencyParents, PeerManager},
        peer_types::{Address, PeerId, PeerStatus},
    },
};

impl RoundContext {
    pub(super) async fn refresh_schedule(&self, schedule: &mut Schedule) {
        match self.periodic_snapshot().await {
            Ok(snapshot) => schedule.refresh(snapshot, Instant::now()),
            Err(error) => {
                warn!(%error, "Could not refresh automatic sync schedule; retaining prior due-times")
            }
        }
    }

    async fn periodic_snapshot(&self) -> Result<HashMap<PeerId, Periods>> {
        let txn = self.get_sync_tree().await?.new_transaction().await?;
        let peers = PeerManager::new(&txn);
        let active: HashSet<_> = peers
            .list_peers()
            .await?
            .into_iter()
            .filter(|peer| peer.status == PeerStatus::Active)
            .map(|peer| peer.id)
            .collect();
        let settings = AccountSyncManager::new(&txn)
            .combined_settings_snapshot()
            .await?;
        let parents = peers.dependency_parents().await?;
        let mut snapshot: HashMap<_, Periods> = HashMap::new();
        for tree in peers.registered_trees().await? {
            if let Some(interval) = effective_interval(&settings, &parents, &tree).await {
                for peer in peers.get_tree_peers(&tree).await? {
                    if active.contains(&peer) {
                        snapshot
                            .entry(peer)
                            .or_default()
                            .insert(tree.clone(), interval);
                    }
                }
            }
        }
        Ok(snapshot)
    }

    /// Revalidate only the candidate peer against one current transaction
    /// before admitting a network round. A removed due pair cannot wake a
    /// peer just because it still has another, not-yet-due database.
    pub(super) async fn periodic_plan(&self, peer: &PeerId) -> Result<(Vec<Address>, Periods)> {
        let txn = self.get_sync_tree().await?.new_transaction().await?;
        let peers = PeerManager::new(&txn);
        if !peers
            .get_peer_info(peer.public_key())
            .await?
            .is_some_and(|info| info.status == PeerStatus::Active)
        {
            return Ok((Vec::new(), Periods::new()));
        }
        let settings = AccountSyncManager::new(&txn)
            .combined_settings_snapshot()
            .await?;
        let parents = peers.dependency_parents().await?;
        let mut periods = Periods::new();
        for tree in peers.get_peer_trees(peer.public_key()).await? {
            if let Some(interval) = effective_interval(&settings, &parents, &tree).await {
                periods.insert(tree, interval);
            }
        }
        let addresses = peers.outbound_addresses(peer.public_key()).await?;
        Ok((addresses, periods))
    }
}

async fn effective_interval(
    settings: &CombinedSettingsSnapshot,
    parents: &DependencyParents,
    tree: &ID,
) -> Option<u64> {
    let effective = match settings.get(tree) {
        Ok(None) => {
            parents
                .inherited_settings(tree, |id| std::future::ready(settings.get(&id)))
                .await
        }
        direct => direct,
    };
    match effective {
        Ok(Some(row)) if row.sync_enabled => Some(row.interval_seconds.unwrap_or(DEFAULT_INTERVAL)),
        Ok(_) => None,
        Err(error) => {
            warn!(%tree, %error, "Ignoring malformed combined sync settings");
            None
        }
    }
}
