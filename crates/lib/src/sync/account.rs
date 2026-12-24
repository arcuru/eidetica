//! Reconcile installation policy into the existing sync tree. Direct policy
//! and the derived links commit independently; a missing link proves nothing.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::{Sync, account_sync_manager::AccountSyncManager};
use crate::{
    Error, Instance, Result,
    account::{AccountError, AccountStatus, SyncSettings, local_db, local_logins, local_state},
    entry::ID,
    instance::settings_merge::merge_sync_settings,
};

type Policies = BTreeMap<ID, SyncSettings>;

// A failed source remains distinct from an observed empty source. In
// particular it cannot authorize inheritance or contribute a cached cadence.
#[derive(Default)]
pub(super) struct Inventory {
    rows: BTreeMap<String, Policies>,
    failures: BTreeMap<String, Error>,
}

fn combined(mut settings: Vec<SyncSettings>) -> SyncSettings {
    // Disabled rows can set cadence, but cannot turn on commit push for
    // another contributor. Legacy native zeros must not mask a positive value.
    let interval = settings
        .iter()
        .filter_map(|s| s.interval_seconds.filter(|&s| s > 0))
        .min();
    if settings.iter().any(|s| s.sync_enabled) {
        settings.retain(|s| s.sync_enabled);
    }
    let mut result = merge_sync_settings(settings);
    result.interval_seconds = interval;
    result
}

impl Inventory {
    async fn working(
        instance: &Instance,
        removed: &mut HashSet<String>,
        request: &Request<'_>,
    ) -> Result<Self> {
        let mut result = Self::default();
        let mut accounts = BTreeSet::new();
        for (login, info) in local_logins::records(instance).await? {
            if info.status != AccountStatus::Active {
                continue;
            }
            match *request {
                Request::Remove(id) if login == id => {
                    removed.insert(login);
                    continue;
                }
                Request::Refresh(id, account) if login == id && info.account_id == *account => {
                    removed.remove(&login);
                }
                _ => {}
            }
            if !removed.contains(&login) {
                accounts.insert(info.account_id);
            }
        }
        for account in accounts {
            let source = format!("account:{account}");
            match Box::pin(local_db::policy(instance, &account)).await {
                Ok(policy) => {
                    if let Some(error) = policy.retry {
                        result.failures.insert(source.clone(), error);
                    }
                    result.rows.insert(source, policy.rows);
                }
                Err(error) => {
                    tracing::warn!(%account, %error, "Cannot observe direct sync policy");
                    result.failures.insert(source, error);
                }
            }
        }
        Ok(result)
    }

    /// Take one current observation for a dependency walk. Never wait on a
    /// projection from a write hook; during an edit check all aliases.
    pub(super) async fn current(instance: &Instance) -> Result<Option<Self>> {
        if !instance.uses_working_storage() {
            return Ok(None);
        }
        let mut removed = instance
            .sync()
            .and_then(|sync| sync.reconciliation.try_lock().ok().map(|ids| ids.clone()))
            .unwrap_or_default();
        Ok(Some(
            Self::working(instance, &mut removed, &Request::All).await?,
        ))
    }

    fn unknown(&self, source: &str) -> bool {
        self.failures.contains_key(source) && !self.rows.contains_key(source)
    }

    pub(super) fn cadence(&self) -> Option<u64> {
        self.rows
            .values()
            .flat_map(|rows| rows.values())
            .filter_map(|s| s.interval_seconds.filter(|&n| n > 0))
            .min()
    }
}

impl AccountSyncManager<'_> {
    /// Keep the native token format and targeted edit path. Unchanged logins
    /// can contribute to a shared target without another storage read.
    async fn native_changes(
        &self,
        instance: &Instance,
        request: &Request<'_>,
        inventory: &mut Inventory,
    ) -> Result<BTreeSet<String>> {
        let sources = match *request {
            Request::All => local_logins::records(instance)
                .await?
                .into_iter()
                .map(|(login, info)| (login, info.account_id))
                .collect(),
            Request::Refresh(login, id) => vec![(login.to_owned(), id.clone())],
            Request::Remove(login) => return Ok(BTreeSet::from([login.to_owned()])),
            Request::Restore => return Err(AccountError::InvalidLocalState.into()),
        };
        let mut changed = BTreeSet::new();
        for (login, account) in sources {
            let local = local_state::read(instance, &login).await?;
            let mut rows: Vec<_> = local.databases.into_values().collect();
            rows.sort_by_key(|row| row.database_id.to_string());
            let bytes = serde_json::to_vec(&("direct-serving-policy-v2", &rows))
                .map_err(|_| AccountError::InvalidLocalState)?;
            let token = ID::from_bytes(bytes);
            inventory.rows.insert(
                login.clone(),
                rows.into_iter()
                    .map(|row| (row.database_id, row.sync_settings))
                    .collect(),
            );
            match self.get_tracked_account_state(&login).await? {
                Some((_, tips)) if tips == std::slice::from_ref(&token) => continue,
                None => self.track_account_preferences(&login, &account).await?,
                _ => {}
            }
            self.update_tracked_tips(&login, &[token]).await?;
            changed.insert(login);
        }
        Ok(changed)
    }

    pub(super) async fn effective_settings(
        &self,
        target: &ID,
        current: Option<&Inventory>,
    ) -> Result<Option<SyncSettings>> {
        let stored = self.get_combined_settings(target).await?;
        let Some(current) = current else {
            return Ok(stored);
        };
        // A fresh row can veto inheritance before projection, not enable
        // serving. Only linked, currently device-readable contributions count.
        let Some(policy) = stored else {
            if current.rows.values().any(|rows| rows.contains_key(target)) {
                return Ok(Some(SyncSettings::disabled()));
            }
            if current
                .failures
                .keys()
                .any(|source| current.unknown(source))
            {
                return Err(AccountError::InvalidLocalState.into());
            }
            return Ok(None);
        };
        if !policy.sync_enabled {
            return Ok(Some(policy));
        }
        let linked = self.get_linked_accounts(target).await?;
        Ok(Some(combined(
            linked
                .iter()
                .filter_map(|source| current.rows.get(source)?.get(target).cloned())
                .collect(),
        )))
    }
}

enum Request<'a> {
    All,
    Restore,
    Refresh(&'a str, &'a ID),
    Remove(&'a str),
}

impl Sync {
    /// Project onto the existing sync history without installing or starting a coordinator.
    pub(crate) async fn restore_activation(instance: &Instance, root: &ID) -> Result<()> {
        Self::open(instance, root)
            .await?
            .project(Request::Restore)
            .await?;
        Ok(())
    }

    /// Refresh a login's direct policies after a local edit. A projection
    /// failure does not roll back the edit; repeating the refresh is safe.
    pub async fn sync_account(
        &self,
        login_id: impl AsRef<str>,
        preferences_db_id: &ID,
    ) -> Result<()> {
        self.project(Request::Refresh(login_id.as_ref(), preferences_db_id))
            .await
            .map(|_| ())
    }

    /// Stop projecting a login. Other aliases of the same Account still count.
    pub async fn remove_account(&self, login_id: impl AsRef<str>) -> Result<()> {
        self.project(Request::Remove(login_id.as_ref()))
            .await
            .map(|_| ())
    }

    /// The settings timer can use the same observation to retry incomplete
    /// projections and refresh cadence without reading the Accounts twice.
    pub(super) async fn reconcile_account_settings(&self) -> Result<Option<u64>> {
        self.project(Request::All).await
    }

    async fn project(&self, request: Request<'_>) -> Result<Option<u64>> {
        let mut removed = self.reconciliation.lock().await;
        let instance = self.instance()?;
        let tx = self.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        let managed = instance.uses_working_storage();
        let mut inventory = Inventory::default();
        let changed = if managed {
            inventory = Inventory::working(&instance, &mut removed, &request).await?;
            BTreeSet::new()
        } else {
            let changed = manager
                .native_changes(&instance, &request, &mut inventory)
                .await?;
            if changed.is_empty() {
                return Ok(None);
            }
            changed
        };
        // Only native updates stage activation tokens. Managed reconciliation
        // compares the actual projection so partial reads never bless a token.
        let mut dirty = !managed && !matches!(request, Request::Remove(_));
        if matches!(request, Request::Restore) {
            // A live coordinator can retry an incomplete observation. An
            // offline replacement must not certify it as a complete image.
            if let Some((_, error)) = inventory.failures.pop_first() {
                return Err(error);
            }
            let tokens = tx
                .get_store::<crate::store::DocStore>(
                    super::account_sync_manager::USER_TRACKING_SUBTREE,
                )
                .await?;
            for login in tokens.get_all().await?.keys() {
                dirty |= tokens.delete_literal(login).await?;
            }
        }

        let mut additions = BTreeMap::<ID, Vec<String>>::new();
        for (source, rows) in &inventory.rows {
            if managed || changed.contains(source) {
                for target in rows.keys() {
                    additions
                        .entry(target.clone())
                        .or_default()
                        .push(source.clone());
                }
            }
        }
        let mut targets = manager.linked_databases().await?;
        for id in additions.keys() {
            targets.entry(id.clone()).or_default();
        }
        for (target, previous) in targets {
            let mut added = additions.remove(&target).unwrap_or_default();
            if !managed && added.is_empty() && !previous.iter().any(|s| changed.contains(s)) {
                continue;
            }
            let mut sources = previous.clone();
            // Retain failed links as disabled until a successful retry. Never
            // treat failure as an untrack or reuse its old enabled settings.
            sources.retain(|s| {
                if managed {
                    inventory.unknown(s)
                } else {
                    // Keep existing merge order for native property overrides.
                    !changed.contains(s) || added.contains(s)
                }
            });
            added.retain(|s| !sources.contains(s));
            sources.extend(added);
            if managed {
                sources.sort();
            }
            if sources != previous {
                manager.set_linked_accounts(&target, &sources).await?;
                dirty = true;
            }
            if sources.is_empty() {
                continue;
            }
            let mut settings = Vec::new();
            for source in sources {
                if !managed && !inventory.rows.contains_key(&source) {
                    let local = local_state::read(&instance, &source).await?;
                    inventory.rows.insert(
                        source.clone(),
                        local
                            .databases
                            .into_values()
                            .map(|row| (row.database_id, row.sync_settings))
                            .collect(),
                    );
                }
                if let Some(policy) = inventory
                    .rows
                    .get(&source)
                    .and_then(|rows| rows.get(&target))
                {
                    settings.push(policy.clone());
                }
            }
            let policy = combined(settings);
            if manager.get_combined_settings(&target).await?.as_ref() != Some(&policy) {
                manager.set_combined_settings(&target, &policy).await?;
                dirty = true;
            }
        }
        if dirty {
            tx.commit().await?;
        }
        if let Request::Refresh(_, account) = request
            && let Some(error) = inventory.failures.remove(&format!("account:{account}"))
        {
            return Err(error);
        }
        Ok(inventory.cadence())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewAccount, account::SyncSettings, backend::database::InMemory, crdt::Doc};

    #[tokio::test]
    async fn exact_accounts_retry_independently_and_count_aliases_once() -> Result<()> {
        use crate::backend::BackendImpl;
        use crate::{
            account::{AccountSigner, local_db::fixture},
            store::Table,
        };
        let backend = Box::new(InMemory::new())
            .activate_managed_local_account_state()
            .await?;
        let (instance, first) =
            Instance::create_backend(backend, NewAccount::passwordless("first")).await?;
        let admin = first.admin().await?;
        let alias = admin
            .register_account_login(
                first.account().id(),
                first.default_signing_key()?,
                NewAccount::passwordless("alias"),
            )
            .await?;
        admin
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let second = instance.login_account("second", "").await?;
        let shared = ID::from_bytes("shared");
        let other = ID::from_bytes("other");
        let child = ID::from_bytes("dependency");
        for (login, targets, interval) in [
            (&first, vec![&shared, &child], 30),
            (&second, vec![&shared, &other], 90),
        ] {
            let signer =
                AccountSigner::new(login.account().id().clone(), login.default_signing_key()?);
            fixture::provision(&instance, &signer).await?;
            let tx = fixture::transaction(&instance, &signer).await?;
            let table = tx
                .get_store::<Table<serde_json::Value>>("tracked_databases")
                .await?;
            for id in targets {
                table.set(id.to_string(), serde_json::json!({
                    "database_id": id, "key_id": signer.key_id(),
                    "sync_settings": {"sync_enabled": id != &child, "sync_on_commit": false, "interval_seconds": interval}
                })).await?;
            }
            tx.commit().await?;
        }
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let tx = sync.sync_tree.new_transaction().await?;
        super::super::peer_manager::PeerManager::new(&tx)
            .add_dependency(&other, &child)
            .await?;
        tx.commit().await?;
        let serves_child = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            let setting = super::super::peer_manager::PeerManager::new(&tx)
                .inherited_settings(&instance, &child, &AccountSyncManager::new(&tx))
                .await?;
            Ok::<_, Error>(setting.unwrap().sync_enabled)
        };
        assert!(!serves_child().await?, "startup lost the direct opt-out");
        let check = |count, seconds| {
            let sync = &sync;
            let shared = &shared;
            let other = &other;
            async move {
                let tx = sync.sync_tree.new_transaction().await?;
                let manager = AccountSyncManager::new(&tx);
                assert_eq!(manager.get_linked_accounts(shared).await?.len(), count);
                assert_eq!(
                    manager.get_combined_settings(shared).await?,
                    Some(SyncSettings::enabled().with_interval(seconds))
                );
                assert_eq!(
                    manager.get_combined_settings(other).await?,
                    Some(SyncSettings::enabled().with_interval(90))
                );
                Ok::<_, Error>(())
            }
        };
        check(2, 30).await?;
        sync.remove_account(&alias).await?;
        check(2, 30).await?;
        let refresh = || sync.sync_account(first.login_id(), first.account().id());
        let lock = instance.tree_lock(first.account().id()).lock_owned().await;
        assert!(refresh().await.unwrap_err().is_conflict());
        sync.sync_account(second.login_id(), second.account().id())
            .await?;
        check(2, 90).await?;
        drop(lock);
        // The minute check retries an unchanged contributor in one pass.
        assert_eq!(sync.reconcile_account_settings().await?, Some(30));
        check(2, 30).await?;
        let before = sync.sync_tree.snapshot().await?;
        refresh().await?;
        assert_eq!(sync.sync_tree.snapshot().await?, before);
        let tx = first.account().database().new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&instance.id()).await?;
        tx.commit().await?;
        assert!(!serves_child().await?, "denial cannot restore inheritance");
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        let current = Inventory::current(&instance).await?;
        assert_eq!(
            manager
                .effective_settings(&shared, current.as_ref())
                .await?,
            Some(SyncSettings::enabled().with_interval(90))
        );
        refresh().await?; // confirmed denial, not a retryable fault
        assert_eq!(sync.reconcile_account_settings().await?, Some(90));
        check(2, 90).await?;
        assert!(!serves_child().await?);
        sync.remove_account(first.login_id()).await?;
        check(1, 90).await?;
        assert!(serves_child().await?, "last alias removed; parent applies");
        Ok(())
    }

    #[tokio::test]
    async fn managed_snapshot_restore_preserves_peer_history_and_direct_denial() -> Result<()> {
        use super::super::{
            account_sync_manager::USER_TRACKING_SUBTREE, peer_manager::PeerManager,
        };
        use crate::{Database, Snapshot, auth::crypto::PrivateKey, store::DocStore, sync::PeerId};
        use zeroize::Zeroizing;

        let (source, mut login) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await?;
        assert!(!source.uses_working_storage());
        let key = login.get_default_key()?;
        let parent = login.create_database(Doc::new(), &key).await?;
        login
            .admin()
            .await?
            .create_account(NewAccount::passwordless("other"))
            .await?;
        let mut other = source.login_account("other", "").await?;
        let other_key = other.get_default_key()?;
        let child = other.create_database(Doc::new(), &other_key).await?;
        let (parent, child) = (parent.root_id(), child.root_id());
        let enabled = SyncSettings::enabled().with_interval(120);
        login.track_database(parent, &key, enabled.clone()).await?;
        other
            .track_database(child, &other_key, enabled.clone())
            .await?;
        // Native activation is enabled. The managed projection must keep
        // direct presence but deny serving without device Read on this Account.
        let tx = other.account().database().new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&source.id()).await?;
        tx.commit().await?;
        source.enable_sync().await?;
        let sync = source.sync().unwrap();
        let sync_root = sync.sync_tree_root_id();
        let peer = PrivateKey::generate().public_key();
        let tx = sync.sync_tree().new_transaction().await?;
        let peers = PeerManager::new(&tx);
        peers.register_peer(&peer, Some("restore fixture")).await?;
        peers.add_tree_sync(&peer, parent).await?;
        peers.add_dependency(parent, child).await?;
        let peer_history = Snapshot::new(vec![tx.commit().await?]);

        let tx = sync.sync_tree().new_transaction_at(&peer_history).await?;
        let original_peer = PeerManager::new(&tx).get_peer_info(&peer).await?.unwrap();
        let manager = AccountSyncManager::new(&tx);
        for (target, user) in [(parent, &login), (child, &other)] {
            assert_eq!(
                manager.get_linked_accounts(target).await?,
                [user.login_id()]
            );
            assert_eq!(
                manager.get_combined_settings(target).await?.as_ref(),
                Some(&enabled)
            );
        }
        assert!(
            manager
                .get_tracked_account_state(login.login_id())
                .await?
                .is_some()
        );

        let engine = source.require_local_engine()?;
        let backend = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let input = Zeroizing::new(serde_json::to_vec(backend)?);
        let prepared = InMemory::prepare_managed_account_restore(&input, |_| {
            Ok(Zeroizing::new(String::new()))
        })
        .await?;
        let disabled = SyncSettings::disabled();

        // Read the detached image first: loading Sync would reconcile it and
        // could hide a missing offline rebuild. Then reopen it as on restart.
        for restart in [false, true] {
            let restored =
                Instance::open_backend(Box::new(serde_json::from_slice::<InMemory>(&prepared)?))
                    .await?;
            assert!(restored.uses_working_storage());
            assert!(restored.sync().is_none());
            let tree = if restart {
                restored.enable_sync().await?;
                let sync = restored.sync().unwrap();
                assert_eq!(sync.sync_tree_root_id(), sync_root);
                sync.sync_tree().clone()
            } else {
                Database::open(&restored, sync_root).await?
            };
            let history = tree.new_transaction_at(&peer_history).await?;
            let tx = tree.new_transaction().await?;
            for view in [&history, &tx] {
                assert_eq!(
                    PeerManager::new(view).get_peer_info(&peer).await?.as_ref(),
                    Some(&original_peer)
                );
            }
            let peers = PeerManager::new(&tx);
            assert_eq!(peers.get_tree_peers(parent).await?, [PeerId::from(&peer)]);
            assert_eq!(
                peers.get_dependencies(parent).await?,
                std::slice::from_ref(child)
            );
            assert!(
                tx.get_store::<DocStore>(USER_TRACKING_SUBTREE)
                    .await?
                    .get_all()
                    .await?
                    .is_empty()
            );

            let manager = AccountSyncManager::new(&tx);
            for (target, user, policy) in [(parent, &login, &enabled), (child, &other, &disabled)] {
                assert_eq!(
                    manager.get_linked_accounts(target).await?,
                    [format!("account:{}", user.account().id())]
                );
                assert_eq!(
                    manager.get_combined_settings(target).await?.as_ref(),
                    Some(policy)
                );
                assert_eq!(
                    peers
                        .inherited_settings(&restored, target, &manager)
                        .await?
                        .as_ref(),
                    Some(policy)
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn managed_login_repairs_projection_after_committed_preference_edit() -> Result<()> {
        use tokio::time::{Duration, sleep, timeout};

        use crate::backend::BackendImpl;
        let backend = Box::new(InMemory::new())
            .activate_managed_local_account_state()
            .await?;
        let (instance, initial) =
            Instance::create_backend(backend, NewAccount::passwordless("first")).await?;
        drop(initial);
        let mut session = instance.login_account("first", "").await?;
        let account = session.account().id().clone();
        let key = session.get_default_key()?;
        let target = session.create_database(Doc::new(), &key).await?;
        let root = target.root_id();

        // Keep the background settings timer from repairing the projection first.
        tokio::time::pause();
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let projected = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            AccountSyncManager::new(&tx)
                .get_combined_settings(root)
                .await
        };
        let durable = || async {
            let policy = local_db::policy(&instance, &account).await?;
            Ok::<_, Error>(policy.rows.get(root).cloned())
        };
        let disabled = SyncSettings::disabled();
        let enabled = SyncSettings::enabled();
        assert_eq!(projected().await?, Some(disabled.clone()));

        timeout(Duration::from_secs(5), async {
            {
                let reconciliation = sync.reconciliation.lock().await;
                let update = session.set_sync_preferences(root, true, false, None);
                tokio::pin!(update);
                tokio::select! {
                    result = &mut update => panic!("edit finished before projection was released: {result:?}"),
                    observed = async {
                        while durable().await?.as_ref() != Some(&enabled) {
                            sleep(Duration::from_millis(100)).await;
                        }
                        Ok::<_, Error>(())
                    } => observed?,
                }
                // Fault the device read, not the already committed policy write.
                let lock = instance.tree_lock(&account).lock_owned().await;
                drop(reconciliation);
                let result = update.await;
                drop(lock);
                assert!(result.unwrap_err().is_conflict());
            }
            assert_eq!(durable().await?, Some(enabled.clone()));
            assert_eq!(projected().await?, Some(disabled));
            drop(session);
            drop(instance.login_account("first", "").await?);
            assert_eq!(projected().await?, Some(enabled));
            Ok(())
        })
        .await
        .expect("preference edit or login retry timed out")
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn legacy_zero_cadence_restart_reprojects_without_rewriting_logins() -> Result<()> {
        use crate::{
            account::local_state,
            auth::{AuthKey, Permission},
            backend::database::Sqlite,
        };

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy.sqlite");
        let (instance, mut first) = Instance::create_backend(
            Box::new(Sqlite::open(&path).await?),
            NewAccount::passwordless("first"),
        )
        .await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let mut second = instance.login_account("second", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let target = first.create_database(Doc::new(), &first_key).await?;
        let tx = target.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&second_key, AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        let root = target.root_id().clone();
        first
            .track_database(&root, &first_key, SyncSettings::enabled())
            .await?;
        second
            .track_database(
                &root,
                &second_key,
                SyncSettings::disabled().with_interval(90),
            )
            .await?;
        let first_login = first.login_id().to_owned();
        let second_login = second.login_id().to_owned();
        // Recreate a valid v1 projection/token with a legacy zero masking the
        // disabled login's cadence on the same database.
        let sync = Sync::new(instance.clone()).await?;
        local_state::update(&instance, &first_login, |state| {
            state
                .databases
                .get_mut(&root.to_string())
                .unwrap()
                .sync_settings
                .interval_seconds = Some(0);
            Ok(())
        })
        .await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        manager
            .set_combined_settings(&root, &SyncSettings::enabled().with_interval(0))
            .await?;
        let before = [
            local_state::read_raw(&instance, &first_login).await?,
            local_state::read_raw(&instance, &second_login).await?,
        ];
        for login in [&first_login, &second_login] {
            let rows: Vec<_> = local_state::read(&instance, login)
                .await?
                .databases
                .into_values()
                .collect();
            let old =
                ID::from_bytes(serde_json::to_vec(&("direct-serving-policy-v1", rows)).unwrap());
            manager.update_tracked_tips(login, &[old]).await?;
        }
        tx.commit().await?;
        let sync_root = sync.sync_tree_root_id().clone();
        drop((target, first, second, sync, instance));

        let restarted = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
        let sync = Sync::load(restarted.clone(), &sync_root).await?;
        let tx = sync.sync_tree.new_transaction().await?;
        assert_eq!(
            AccountSyncManager::new(&tx)
                .get_combined_settings(&root)
                .await?,
            Some(SyncSettings::enabled().with_interval(90)),
        );
        assert_eq!(
            [
                local_state::read_raw(&restarted, &first_login).await?,
                local_state::read_raw(&restarted, &second_login).await?,
            ],
            before,
        );
        Ok(())
    }

    #[tokio::test]
    async fn direct_preference_refresh_serializes_shared_account_links() -> Result<()> {
        let (instance, mut first) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("first"))
                .await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let mut second = instance.login_account("second", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let target = first.create_database(Doc::new(), &first_key).await?;
        let tx = target.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(
                &second_key,
                crate::auth::AuthKey::active(None, crate::auth::Permission::Write(0)),
            )
            .await?;
        tx.commit().await?;
        // Both native choices exist before the coordinator is initialized.
        first
            .track_database(target.root_id(), &first_key, SyncSettings::enabled())
            .await?;
        second
            .track_database(target.root_id(), &second_key, SyncSettings::enabled())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        {
            let guard = sync.reconciliation.lock().await;
            let refresh = sync.sync_account(first.login_id(), first.account().id());
            tokio::pin!(refresh);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(refresh.as_mut().poll(cx)))
                    .await
                    .is_pending(),
                "direct refresh bypassed shared reconciliation serialization"
            );
            drop(guard);
            refresh.await?;
        }
        first
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        second
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        let (a, b) = tokio::join!(
            first.set_sync_preferences(target.root_id(), true, true, None),
            second.set_sync_preferences(target.root_id(), true, true, None),
        );
        a?;
        b?;
        first
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        let linked = manager.get_linked_accounts(target.root_id()).await?;
        assert_eq!(linked.len(), 2);
        assert!(linked.iter().any(|id| id == first.login_id()));
        assert!(linked.iter().any(|id| id == second.login_id()));
        assert!(
            manager
                .get_combined_settings(target.root_id())
                .await?
                .unwrap()
                .sync_enabled
        );
        sync.remove_account(second.login_id()).await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        assert!(
            !manager
                .get_combined_settings(target.root_id())
                .await?
                .unwrap()
                .sync_enabled,
            "when the last enabled user leaves, the remaining disabled direct policy must win"
        );
        Ok(())
    }
}
