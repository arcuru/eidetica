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
    auth::crypto::PublicKey,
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
        for (tree, keys) in peers.tree_registrations().await? {
            if let Some(interval) = effective_interval(&settings, &parents, &tree).await {
                for peer in keys
                    .iter()
                    .filter_map(|key| PublicKey::from_prefixed_string(key).ok())
                    .map(PeerId::new)
                {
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
        let Some(addresses) = peers.active_outbound_addresses(peer.public_key()).await? else {
            return Ok((Vec::new(), Periods::new()));
        };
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
            warn!(%tree, %error, "Ignoring malformed automatic sync policy");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Instance, NewAccount,
        account::SyncSettings,
        backend::database::InMemory,
        crdt::doc::{Value, path},
        store::DocStore,
        sync::{
            Sync,
            background::TransportManager,
            peer_manager::{DEPENDENCIES_SUBTREE, PEERS_SUBTREE},
        },
    };

    async fn context() -> Result<(Instance, RoundContext)> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let round = RoundContext {
            transport_manager: TransportManager::new(),
            instance: instance.downgrade(),
            sync_tree_id: sync.sync_tree_root_id().clone(),
            peer_state: sync.peer_state.clone(),
        };
        Ok((instance, round))
    }

    #[tokio::test]
    async fn malformed_dependency_ids_only_exclude_affected_inheritance() -> Result<()> {
        let (_instance, round) = context().await?;
        let enabled = ID::from_bytes("enabled");
        let disabled = ID::from_bytes("disabled");
        let inherited = ID::from_bytes("inherited");
        let affected = ID::from_bytes("affected");
        let direct = ID::from_bytes("direct");
        let peer = PeerId::new(PublicKey::random());
        let txn = round.get_sync_tree().await?.new_transaction().await?;
        let peers = PeerManager::new(&txn);
        let settings = AccountSyncManager::new(&txn);
        for (tree, policy) in [
            (&enabled, SyncSettings::enabled().with_interval(300)),
            (&disabled, SyncSettings::disabled().with_interval(5)),
            (&direct, SyncSettings::enabled().with_interval(90)),
        ] {
            settings.set_combined_settings(tree, &policy).await?;
        }
        for (parent, child) in [
            (&enabled, &inherited),
            (&disabled, &inherited),
            (&enabled, &affected),
        ] {
            peers.add_dependency(parent, child).await?;
        }
        let dependencies = txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        let corrupt_parent = ID::from_bytes("corrupt parent");
        dependencies
            .set_path(
                path!(corrupt_parent.to_string(), "database_ids"),
                serde_json::json!([affected.to_string(), direct.to_string(), "not-a-cid"])
                    .to_string(),
            )
            .await?;
        peers.register_peer(peer.public_key(), None).await?;
        for tree in [&inherited, &affected, &direct] {
            peers.add_tree_sync(peer.public_key(), tree).await?;
        }
        txn.commit().await?;

        let expected = Periods::from([(inherited, 300), (direct, 90)]);
        assert_eq!(
            round.periodic_snapshot().await?,
            HashMap::from([(peer.clone(), expected.clone())])
        );
        assert_eq!(round.periodic_plan(&peer).await?.1, expected);
        Ok(())
    }

    #[tokio::test]
    async fn malformed_status_is_not_the_legacy_missing_status() -> Result<()> {
        let (_instance, round) = context().await?;
        let peer = PeerId::new(PublicKey::random());
        let tree = ID::from_bytes("direct");
        let txn = round.get_sync_tree().await?.new_transaction().await?;
        let peers = PeerManager::new(&txn);
        peers.register_peer(peer.public_key(), None).await?;
        peers.add_tree_sync(peer.public_key(), &tree).await?;
        AccountSyncManager::new(&txn)
            .set_combined_settings(&tree, &SyncSettings::enabled())
            .await?;
        assert!(
            txn.get_store::<DocStore>(PEERS_SUBTREE)
                .await?
                .delete(path!(peer.to_string(), "status").as_str())
                .await?
        );
        txn.commit().await?;
        assert!(round.periodic_plan(&peer).await?.1.contains_key(&tree));

        for status in [Value::from(false), "typo".into()] {
            let txn = round.get_sync_tree().await?.new_transaction().await?;
            txn.get_store::<DocStore>(PEERS_SUBTREE)
                .await?
                .set_path(path!(peer.to_string(), "status"), status)
                .await?;
            txn.commit().await?;
            assert!(round.periodic_snapshot().await.is_err());
            assert!(round.periodic_plan(&peer).await.is_err());
        }
        Ok(())
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn periodic_inventory_store_reads_do_not_scale_with_registrations() -> Result<()> {
        let (instance, round) = context().await?;
        let engine = instance.require_local_engine()?;
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let mut expected = HashMap::new();
        let mut first_peer = None;
        let mut baseline = None;
        for added in [1, 24] {
            let txn = round.get_sync_tree().await?.new_transaction().await?;
            let peers = PeerManager::new(&txn);
            let settings = AccountSyncManager::new(&txn);
            for i in 0..added {
                let peer = PeerId::new(PublicKey::random());
                let tree = ID::from_bytes(format!("{added}-{i}"));
                peers.register_peer(peer.public_key(), None).await?;
                peers.add_tree_sync(peer.public_key(), &tree).await?;
                settings
                    .set_combined_settings(&tree, &SyncSettings::enabled())
                    .await?;
                first_peer.get_or_insert_with(|| peer.clone());
                expected.insert(peer, Periods::from([(tree, DEFAULT_INTERVAL)]));
            }
            txn.commit().await?;
            // Warm the derived Store cache before measuring whole-Doc reads.
            assert_eq!(round.periodic_snapshot().await?, expected);
            let before = memory.store_state_read_counts().0;
            assert_eq!(round.periodic_snapshot().await?, expected);
            let snapshot_reads = memory.store_state_read_counts().0 - before;
            let peer = first_peer.as_ref().unwrap();
            let before = memory.store_state_read_counts().0;
            assert_eq!(round.periodic_plan(peer).await?.1, expected[peer]);
            let plan_reads = memory.store_state_read_counts().0 - before;
            let reads = (snapshot_reads, plan_reads);
            assert!(snapshot_reads > 0 && plan_reads > 0);
            assert_eq!(reads, *baseline.get_or_insert(reads));
        }
        Ok(())
    }
}
