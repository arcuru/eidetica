//! Blobs an Account's Database registration wants this Instance to keep.
//!
//! The wanted set belongs to the existing registration: an Account root's
//! installation-local login record and a Database it tracks. It is recorded in
//! the backend's instance-local retention records, keyed by that owner and
//! Database, so it survives app exit, service reconnect and restart without
//! replicating to other Instances. A blob is kept while any registration wants
//! it. Fetching missing bytes asks only the registered Database's peers, and
//! only while that registration is syncing.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{Arc, Mutex},
};

use tokio::{sync::Notify, task::JoinHandle};

use super::{Instance, WeakInstance};
use crate::{
    Result,
    account::AccountError,
    blob::{BlobFetchAttempt, MAX_WANTED_BLOBS, WantedBlobState, WantedBlobStatus},
    entry::ID,
    sync::{Sync, peer_manager::BlobProvider},
};

/// Fetch bookkeeping for requested blobs. Not durable: it describes what this
/// running Instance observed, never what it owns.
#[derive(Default)]
pub(crate) struct BlobFetchState {
    outcomes: HashMap<ID, BlobFetchAttempt>,
    in_flight: HashSet<ID>,
    #[cfg(test)]
    planned: Option<tokio::sync::mpsc::UnboundedSender<Vec<ID>>>,
}

/// Owned by the Instance, but the worker only upgrades a weak reference for
/// local reads and writes, never while waiting for a slot or a peer.
pub(super) struct WantedBlobRunner {
    dirty: Arc<Notify>,
    task: JoinHandle<()>,
}

impl WantedBlobRunner {
    fn start(instance: WeakInstance) -> Self {
        let dirty = Arc::new(Notify::new());
        let wake = dirty.clone();
        let task = tokio::spawn(async move {
            loop {
                wake.notified().await;
                if let Err(e) = Instance::reconcile_wanted_blobs(&instance).await {
                    tracing::debug!(error = %e, "Wanted blob reconciliation failed");
                }
            }
        });
        Self { dirty, task }
    }
}

impl Drop for WantedBlobRunner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Covers a whole fetch, including publication. Dropping a cancelled caller
/// must not leave the CID permanently ineligible for reconciliation.
struct BlobFetchGuard<'a> {
    state: &'a Mutex<BlobFetchState>,
    cid: &'a ID,
}

impl<'a> BlobFetchGuard<'a> {
    fn claim(state: &'a Mutex<BlobFetchState>, cid: &'a ID) -> Option<Self> {
        if !state.lock().unwrap().in_flight.insert(cid.clone()) {
            return None;
        }
        Some(Self { state, cid })
    }
}

impl Drop for BlobFetchGuard<'_> {
    fn drop(&mut self) {
        self.state.lock().unwrap().in_flight.remove(self.cid);
    }
}

/// Concurrent wanted fetches across all rounds, including local publication.
pub(super) const MAX_CONCURRENT_BLOB_FETCHES: usize = 4;

/// The local owner of a registration: an Account root and the
/// installation-local login record that holds its Database registrations.
///
/// This is the existing registration's identity, not a separate principal.
/// The login name is never part of it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlobOwner {
    account_id: ID,
    login_id: String,
}

impl BlobOwner {
    pub(crate) fn new(login_id: &str, account_id: &ID) -> Result<Self> {
        // Explicit signer connections have no login record and own nothing.
        if login_id.is_empty() || login_id.starts_with("signer:") {
            return Err(AccountError::InvalidLocalState.into());
        }
        Ok(Self {
            account_id: account_id.clone(),
            login_id: login_id.to_owned(),
        })
    }

    /// The owner key in the engine's retention records. An Account root's
    /// text form never contains `/`, so the first one separates the parts.
    fn key(&self) -> String {
        format!("{}/{}", self.account_id, self.login_id)
    }

    /// Parse an owner key. Records that do not name a registration owner are
    /// not this module's to manage and are left untouched.
    fn parse(key: &str) -> Option<Self> {
        let (account, login) = key.split_once('/')?;
        let account_id = ID::parse(account).ok()?;
        Self::new(login, &account_id).ok()
    }
}

/// A registration: its owner and the Database it tracks.
type Registration = (BlobOwner, ID);
type WantedBlobPlan<'a> = BTreeMap<ID, Vec<&'a Registration>>;

/// Validate and deduplicate a named blob set.
pub(crate) fn normalize_wanted(cids: impl IntoIterator<Item = ID>) -> Result<BTreeSet<ID>> {
    let mut set = BTreeSet::new();
    for cid in cids {
        crate::backend::validate_blob_cid(&cid)?;
        set.insert(cid);
        check_wanted_count(set.len())?;
    }
    Ok(set)
}

fn check_wanted_count(count: usize) -> Result<()> {
    if count > MAX_WANTED_BLOBS {
        return Err(AccountError::TooManyWantedBlobs {
            count,
            max: MAX_WANTED_BLOBS,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn validate_status_cids(cids: &[ID]) -> Result<()> {
    check_wanted_count(cids.len())?;
    for cid in cids {
        crate::backend::validate_blob_cid(cid)?;
    }
    Ok(())
}

impl Instance {
    pub(crate) fn blob_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.inner.blob_lock
    }

    /// Read whether a registration still exists and whether it is syncing.
    ///
    /// `None` means the login record no longer belongs to the Account root or
    /// no longer tracks the Database.
    async fn registration_sync_enabled(
        &self,
        owner: &BlobOwner,
        database: &ID,
    ) -> Result<Option<bool>> {
        let linked = crate::account::local_logins::records(self)
            .await?
            .into_iter()
            .any(|(login_id, info)| {
                login_id == owner.login_id && info.account_id == owner.account_id
            });
        if !linked {
            return Ok(None);
        }
        let state = crate::account::local_state::read(self, &owner.login_id).await?;
        Ok(state
            .databases
            .get(&database.to_string())
            .map(|tracked| tracked.sync_settings.sync_enabled))
    }

    /// Replace a registration's wanted set for a caller holding `blob_lock`.
    ///
    /// The lock serializes registration changes with GC and fetch admission;
    /// the engine commits the whole replacement or none of it.
    async fn replace_wanted_blobs_locked(
        &self,
        owner: &BlobOwner,
        database: &ID,
        wanted: &BTreeSet<ID>,
    ) -> Result<()> {
        self.local_blob_engine()?
            .replace_blob_pins(&owner.key(), &database.to_string(), wanted)
            .await
    }

    /// Replace a registration's wanted set after checking that it exists.
    ///
    /// The registration is read under `blob_lock`, so this serializes with an
    /// untrack's release: either the release runs after these records and
    /// clears them, or this call sees the registration gone and records
    /// nothing. An empty set releases the registration's ownership.
    pub(crate) async fn set_wanted_blobs_local(
        &self,
        owner: &BlobOwner,
        database: &ID,
        wanted: BTreeSet<ID>,
    ) -> Result<()> {
        {
            let _guard = self.inner.blob_lock.lock().await;
            if self
                .registration_sync_enabled(owner, database)
                .await?
                .is_none()
            {
                return Err(AccountError::DatabaseNotTracked {
                    database_id: database.clone(),
                }
                .into());
            }
            self.replace_wanted_blobs_locked(owner, database, &wanted)
                .await?;
        }
        self.request_blob_reconciliation();
        Ok(())
    }

    /// Release a registration's wanted set if it no longer exists.
    ///
    /// Re-reads the registration under `blob_lock`, so a registration that was
    /// tracked again and given a new set after an earlier read is left intact.
    pub(crate) async fn release_if_unregistered(
        &self,
        owner: &BlobOwner,
        database: &ID,
    ) -> Result<()> {
        let _guard = self.inner.blob_lock.lock().await;
        self.release_if_unregistered_locked(owner, database).await
    }

    async fn release_if_unregistered_locked(&self, owner: &BlobOwner, database: &ID) -> Result<()> {
        if self
            .registration_sync_enabled(owner, database)
            .await?
            .is_none()
        {
            self.replace_wanted_blobs_locked(owner, database, &BTreeSet::new())
                .await?;
        }
        Ok(())
    }

    /// Called before the local CAS creates a registration, with the blob lock
    /// held and the absence of those registrations confirmed. Abandoned pins
    /// from an interrupted untrack cannot carry over to the new registration.
    pub(crate) async fn clear_retracked_blob_pins_locked(
        &self,
        login_id: &str,
        databases: &BTreeSet<&str>,
    ) -> Result<()> {
        let engine = self.local_blob_engine()?;
        let abandoned: BTreeSet<_> = engine
            .all_blob_pins()
            .await?
            .into_iter()
            .filter(|(key, db, _)| {
                databases.contains(db.as_str())
                    && BlobOwner::parse(key).is_some_and(|owner| owner.login_id == login_id)
            })
            .map(|(key, db, _)| (key, db))
            .collect();
        for (key, db) in abandoned {
            engine
                .replace_blob_pins(&key, &db, &BTreeSet::new())
                .await?;
        }
        Ok(())
    }

    /// Explicit GC also works with synchronization disabled.
    pub(super) async fn prune_unregistered_blob_pins_locked(&self) -> Result<()> {
        for (owner, db) in self.wanted_registrations().await?.into_keys() {
            self.release_if_unregistered_locked(&owner, &db).await?;
        }
        Ok(())
    }

    /// Schedule reconciliation without waiting for work or retaining a plan.
    /// One Notify permit represents all signals since the runner last woke;
    /// a signal during a round is still available when the runner loops.
    pub(crate) fn request_blob_reconciliation(&self) {
        if self.sync().is_none() || self.inner.backend.local_engine().is_none() {
            return;
        }
        self.inner
            .blob_runner
            .get_or_init(|| WantedBlobRunner::start(self.downgrade()))
            .dirty
            .notify_one();
    }

    /// The registration's current wanted set, sorted.
    pub(crate) async fn wanted_blobs_local(
        &self,
        owner: &BlobOwner,
        database: &ID,
    ) -> Result<Vec<ID>> {
        let _guard = self.inner.blob_lock.lock().await;
        if self
            .registration_sync_enabled(owner, database)
            .await?
            .is_none()
        {
            return Ok(Vec::new());
        }
        let set = self.registration_wanted(owner, database).await?;
        Ok(set.into_iter().collect())
    }

    /// One registration's recorded wanted set.
    async fn registration_wanted(&self, owner: &BlobOwner, database: &ID) -> Result<BTreeSet<ID>> {
        self.local_blob_engine()?
            .blob_pins_for(&owner.key(), &database.to_string())
            .await
    }

    /// Local availability of explicitly named blobs, in the given order.
    pub(crate) async fn blob_status_local(&self, cids: &[ID]) -> Result<Vec<WantedBlobStatus>> {
        validate_status_cids(cids)?;
        let mut statuses = Vec::with_capacity(cids.len());
        for cid in cids {
            // A zero-byte read checks that disk-backed records have a backing
            // file without loading the blob or updating access times.
            let present = {
                let _guard = self.inner.blob_lock.lock().await;
                self.local_blob_engine()?
                    .get_blob_range(cid, 0..0)
                    .await?
                    .is_some()
            };
            let state = if present {
                WantedBlobState::Available
            } else {
                let last_fetch = self
                    .inner
                    .blob_fetch
                    .lock()
                    .unwrap()
                    .outcomes
                    .get(cid)
                    .copied();
                WantedBlobState::Pending { last_fetch }
            };
            statuses.push(WantedBlobStatus {
                cid: cid.clone(),
                state,
            });
        }
        Ok(statuses)
    }

    /// Every registration with recorded wanted blobs, with its wanted set.
    async fn wanted_registrations(&self) -> Result<BTreeMap<Registration, BTreeSet<ID>>> {
        let engine = self.local_blob_engine()?;
        let mut registrations: BTreeMap<Registration, BTreeSet<ID>> = BTreeMap::new();
        for (owner, database, cid) in engine.all_blob_pins().await? {
            // Engine records that do not name a registration are not wanted
            // sets; leave them untouched rather than guess an owner.
            let (Some(owner), Ok(database)) = (BlobOwner::parse(&owner), ID::parse(&database))
            else {
                continue;
            };
            registrations
                .entry((owner, database))
                .or_default()
                .insert(cid);
        }
        Ok(registrations)
    }

    /// Reconcile every registration's wanted blobs.
    ///
    /// Releases records whose registration no longer exists (a removal that
    /// was interrupted before its release ran), then fetches missing blobs for
    /// registrations that are syncing. Paused registrations keep ownership and
    /// contribute no fetches.
    async fn reconcile_wanted_blobs(instance: &WeakInstance) -> Result<()> {
        let Some(local) = instance.upgrade() else {
            return Ok(());
        };
        let active = local.active_wanted_registrations().await?;
        if local.sync().is_none() {
            return Ok(());
        }
        let plan = local.plan_wanted_blobs(&active).await?;
        drop(local);
        Self::fetch_wanted_plan(instance, plan).await;
        Ok(())
    }

    async fn active_wanted_registrations(&self) -> Result<BTreeMap<Registration, BTreeSet<ID>>> {
        let mut active = BTreeMap::new();
        let mut wanted = HashSet::new();
        for ((owner, database), cids) in self.wanted_registrations().await? {
            match self.registration_sync_enabled(&owner, &database).await {
                Ok(None) => {
                    self.release_if_unregistered(&owner, &database).await?;
                    continue;
                }
                Ok(Some(true)) => {
                    wanted.extend(cids.iter().cloned());
                    active.insert((owner, database), cids);
                    continue;
                }
                Ok(Some(false)) => {}
                // An unreadable registration is not evidence it was removed.
                Err(e) => {
                    tracing::debug!(?owner, %database, error = %e, "Skipping unreadable blob registration")
                }
            }
            wanted.extend(cids);
        }
        // Forget outcomes for blobs no registration wants any more.
        self.inner
            .blob_fetch
            .lock()
            .unwrap()
            .outcomes
            .retain(|cid, _| wanted.contains(cid));
        Ok(active)
    }

    /// Fetch one registration's missing blobs if it is syncing.
    pub(crate) async fn fetch_registration_blobs(
        &self,
        owner: &BlobOwner,
        database: &ID,
    ) -> Result<()> {
        if self.registration_sync_enabled(owner, database).await? == Some(true)
            && self.sync().is_some()
        {
            let registration = (owner.clone(), database.clone());
            let plan = self.plan_registration_blobs(&registration).await?;
            Self::fetch_wanted_plan(&self.downgrade(), plan).await;
        }
        Ok(())
    }

    /// Revalidate the snapshot after obtaining a slot. The lock covers the
    /// local plan, not the network request or its publication.
    async fn wanted_blob_providers(
        &self,
        sync: &Sync,
        cid: &ID,
        registrations: &[&Registration],
    ) -> Result<Option<Vec<BlobProvider>>> {
        let _guard = self.inner.blob_lock.lock().await;
        if self.has_blob_local(cid).await? {
            return Ok(None);
        }
        let engine = self.local_blob_engine()?;
        let mut databases = BTreeSet::new();
        for (owner, database) in registrations {
            if databases.contains(database) {
                continue;
            }
            let eligible = async {
                Ok::<_, crate::Error>(
                    self.registration_sync_enabled(owner, database).await? == Some(true)
                        && engine
                            .has_blob_pin(&owner.key(), &database.to_string(), cid)
                            .await?,
                )
            };
            match eligible.await {
                Ok(true) => {
                    databases.insert(database);
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::debug!(%database, %cid, error = %e, "Skipping unreadable blob registration")
                }
            }
        }
        if databases.is_empty() {
            return Ok(None);
        }
        let mut providers = Vec::new();
        let mut peers = HashSet::new();
        for database in databases {
            match sync.blob_providers(database).await {
                Ok(current) => providers.extend(
                    current
                        .providers
                        .into_iter()
                        .filter(|p| peers.insert(p.id.clone())),
                ),
                Err(e) => {
                    tracing::debug!(%database, %cid, error = %e, "Skipping unreadable blob providers")
                }
            }
        }
        Ok(Some(providers))
    }

    async fn plan_registration_blobs<'a>(
        &self,
        registration: &'a Registration,
    ) -> Result<WantedBlobPlan<'a>> {
        let (owner, database) = registration;
        let wanted = self.registration_wanted(owner, database).await?;
        self.plan_wanted_blobs([(registration, &wanted)]).await
    }

    async fn plan_wanted_blobs<'a, 'b>(
        &self,
        registrations: impl IntoIterator<Item = (&'a Registration, &'b BTreeSet<ID>)>,
    ) -> Result<WantedBlobPlan<'a>> {
        let mut registrations_by_cid = WantedBlobPlan::new();
        for (registration, wanted) in registrations {
            for cid in wanted {
                if self.has_blob_local(cid).await? {
                    continue;
                }
                registrations_by_cid
                    .entry(cid.clone())
                    .or_default()
                    .push(registration);
            }
        }

        #[cfg(test)]
        if let Some(planned) = &self.inner.blob_fetch.lock().unwrap().planned {
            let _ = planned.send(registrations_by_cid.keys().cloned().collect());
        }

        Ok(registrations_by_cid)
    }

    /// Revalidate ownership and eligible peers after admission. A fetch never
    /// records ownership, even when it finishes after a registration releases it.
    async fn fetch_wanted_plan(instance: &WeakInstance, plan: WantedBlobPlan<'_>) {
        let Some(local) = instance.upgrade() else {
            return;
        };
        let Some(sync) = local.sync() else {
            return;
        };
        let state = local.inner.blob_fetch.clone();
        let slots = local.inner.blob_fetch_slots.clone();
        drop(local);

        use futures_util::stream::StreamExt;
        futures_util::stream::iter(plan)
            .for_each_concurrent(MAX_CONCURRENT_BLOB_FETCHES, |(cid, registrations)| {
                let (sync, state, slots) = (&sync, &state, &slots);
                async move {
                    let Some(_claim) = BlobFetchGuard::claim(state, &cid) else {
                        return;
                    };
                    let Ok(_slot) = slots.acquire().await else {
                        return;
                    };
                    let Some(local) = instance.upgrade() else {
                        return;
                    };
                    let providers = local
                        .wanted_blob_providers(sync, &cid, &registrations)
                        .await;
                    drop(local);
                    let providers = match providers {
                        Ok(Some(providers)) => providers,
                        Ok(None) => return,
                        Err(e) => {
                            tracing::debug!(%cid, error = %e, "Could not plan wanted blob fetch");
                            return;
                        }
                    };
                    let (bytes, mut attempt) = sync
                        .fetch_blob_from_providers(&providers, &cid, 0..u64::MAX)
                        .await;
                    let mut published = false;
                    if let Some(bytes) = bytes {
                        let Some(local) = instance.upgrade() else {
                            return;
                        };
                        // The persist path re-verifies that the bytes hash to
                        // the CID, so only a whole verified blob is published.
                        match local.persist_blob(&cid, bytes).await {
                            Ok(()) => published = true,
                            Err(e) => {
                                tracing::warn!(%cid, error = %e, "Fetched blob failed to publish");
                                attempt.failed += 1;
                            }
                        }
                    }
                    let mut state = state.lock().unwrap();
                    if published {
                        state.outcomes.remove(&cid);
                    } else {
                        state.outcomes.insert(cid.clone(), attempt);
                    }
                }
            })
            .await;
    }
}

#[cfg(test)]
mod blob_ownership_tests {
    use super::*;
    use crate::{
        Error, NewAccount, account::AccountSession, backend::database::InMemory, crdt::Doc,
        instance::GcOptions,
    };

    async fn instance_with_account() -> Result<(Instance, AccountSession)> {
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner")).await
    }

    fn owner_of(account: &AccountSession) -> BlobOwner {
        BlobOwner::new(account.login_id(), account.account().id()).unwrap()
    }

    /// Hold the fetch slots so planning can be observed without racing a peer or
    /// relying on a transport deadline. Declare the first CID after enabling
    /// sync so the fixture does not wait for the 30-second retry timer.
    async fn blocked_automatic_round() -> Result<(
        Instance,
        crate::Database,
        ID,
        tokio::sync::mpsc::UnboundedReceiver<Vec<ID>>,
    )> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let db = account.create_database(Doc::new(), &key).await?;
        db.share().await?;
        let first = ID::from_bytes(b"first wanted");
        let (planned, plans) = tokio::sync::mpsc::unbounded_channel();
        instance.inner.blob_fetch.lock().unwrap().planned = Some(planned);
        instance
            .inner
            .blob_fetch_slots
            .acquire_many(MAX_CONCURRENT_BLOB_FETCHES as u32)
            .await
            .unwrap()
            .forget();
        instance.enable_sync().await?;
        db.set_wanted_blobs([first.clone()]).await?;
        Ok((instance, db, first, plans))
    }

    async fn next_automatic_plan(
        plans: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<ID>>,
    ) -> Vec<ID> {
        tokio::time::timeout(std::time::Duration::from_secs(5), plans.recv())
            .await
            .expect("automatic round did not plan")
            .expect("automatic plan source closed")
    }

    #[tokio::test]
    async fn blob_wanted_automatic_round_coalesces_latest_intent() -> Result<()> {
        let (instance, db, first, mut plans) = blocked_automatic_round().await?;
        assert_eq!(next_automatic_plan(&mut plans).await, vec![first]);

        for n in 0..8u8 {
            db.set_wanted_blobs([ID::from_bytes([n])]).await?;
            db.stop_sharing().await?;
            db.share().await?;
            tokio::task::yield_now().await;
        }
        let latest = ID::from_bytes(b"latest wanted");
        db.set_wanted_blobs([latest.clone()]).await?;
        tokio::task::yield_now().await;
        assert_eq!(
            plans.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        );

        instance
            .inner
            .blob_fetch_slots
            .add_permits(MAX_CONCURRENT_BLOB_FETCHES);
        assert_eq!(next_automatic_plan(&mut plans).await, vec![latest.clone()]);
        assert_eq!(db.wanted_blobs().await?, vec![latest]);
        Ok(())
    }

    #[tokio::test]
    async fn blob_wanted_automatic_round_does_not_hold_instance_open() -> Result<()> {
        let (instance, _db, first, mut plans) = blocked_automatic_round().await?;
        assert_eq!(next_automatic_plan(&mut plans).await, vec![first]);
        let weak = instance.downgrade();
        drop(instance);
        assert!(
            weak.upgrade().is_none(),
            "slot waiter retained the Instance"
        );
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), plans.recv())
                .await
                .unwrap(),
            None,
            "the blocked automatic worker must stop on last drop"
        );
        Ok(())
    }

    #[tokio::test]
    async fn blob_wanted_shared_cid_keeps_only_current_owners_providers() -> Result<()> {
        let (instance, mut first) = instance_with_account().await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("other"))
            .await?;
        let mut second = instance.login_account("other", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let cleared = first.create_database(Doc::new(), &first_key).await?;
        let kept = second.create_database(Doc::new(), &second_key).await?;
        let cid = ID::from_bytes(b"shared wanted blob, not present");
        for db in [&cleared, &kept] {
            db.share().await?;
            db.set_wanted_blobs([cid.clone()]).await?;
        }
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let stale = crate::auth::crypto::generate_keypair().1;
        let valid = crate::auth::crypto::generate_keypair().1;
        let stale_address = crate::sync::Address::http("127.0.0.1:1");
        let valid_address = crate::sync::Address::http("127.0.0.1:2");
        for (db, key, address) in [
            (&cleared, &stale, &stale_address),
            (&kept, &valid, &valid_address),
        ] {
            sync.register_peer(key, None).await?;
            sync.add_peer_address(key, address.clone()).await?;
            sync.add_tree_sync(key, db.root_id()).await?;
        }
        // Both registrations were in the round's original snapshot.
        let first_registration = (owner_of(&first), cleared.root_id().clone());
        let second_registration = (owner_of(&second), kept.root_id().clone());
        let snapshot = [&first_registration, &second_registration];
        let initial = instance
            .wanted_blob_providers(&sync, &cid, &snapshot)
            .await?
            .unwrap();
        assert_eq!(initial.len(), 2);

        cleared.set_wanted_blobs([]).await?;
        let current = instance
            .wanted_blob_providers(&sync, &cid, &snapshot)
            .await?
            .unwrap();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].addresses(), &[valid_address]);
        assert_eq!(kept.wanted_blobs().await?, vec![cid]);
        Ok(())
    }

    #[tokio::test]
    async fn blob_wanted_single_registration_does_not_scan_all_pins() -> Result<()> {
        use crate::backend::database::ReadEvent;

        // Leave sync disabled so the trace contains no background reconciliation.
        let (instance, mut account) = instance_with_account().await?;
        assert!(instance.sync().is_none());
        let key = account.get_default_key()?;
        let db = account.create_database(Doc::new(), &key).await?;
        let other_db = account.create_database(Doc::new(), &key).await?;
        account
            .admin()
            .await?
            .create_account(NewAccount::passwordless("other"))
            .await?;
        let other = instance.login_account("other", "").await?;
        let owner = owner_of(&account);
        let other_owner = owner_of(&other);
        let shared = ID::from_bytes(b"shared wanted");
        let exclusive = ID::from_bytes(b"wanted only here");
        let expected = BTreeSet::from([shared.clone(), exclusive]);
        db.set_wanted_blobs(expected.iter().cloned()).await?;

        let engine = instance.local_blob_engine()?;
        for (user, database, cid) in [
            (other_owner.key(), db.root_id().to_string(), shared),
            (
                other_owner.key(),
                db.root_id().to_string(),
                ID::from_bytes(b"other owner only"),
            ),
            (
                owner.key(),
                other_db.root_id().to_string(),
                ID::from_bytes(b"other database only"),
            ),
            (
                "operation-hold".to_owned(),
                String::new(),
                ID::from_bytes(b"engine hold only"),
            ),
        ] {
            engine.pin_blob(&user, &database, &cid).await?;
        }
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let registration = (owner, db.root_id().clone());
        let inventory_read = ReadEvent::General("all_blob_pins");

        memory.start_read_trace();
        let listed = db.wanted_blobs().await?;
        let list_trace = memory.take_read_trace();
        memory.start_read_trace();
        let plan = instance.plan_registration_blobs(&registration).await?;
        let plan_trace = memory.take_read_trace();

        assert_eq!(listed, expected.iter().cloned().collect::<Vec<_>>());
        assert!(plan.keys().eq(expected.iter()));
        assert_eq!(
            (
                list_trace.contains(&inventory_read),
                plan_trace.contains(&inventory_read),
            ),
            (false, false),
            "neither wanted listing nor single-registration planning needs the global inventory"
        );
        Ok(())
    }

    #[tokio::test]
    async fn blob_status_bounds_duplicate_rows() -> Result<()> {
        let (_, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let database = account.create_database(Doc::new(), &key).await?;
        let cid = ID::from_bytes(b"duplicated status row");
        assert!(
            matches!(database.blob_status(&vec![cid; MAX_WANTED_BLOBS + 1]).await,
                Err(Error::Account(e)) if matches!(*e, AccountError::TooManyWantedBlobs { .. })
            )
        );
        Ok(())
    }

    #[tokio::test]
    async fn blob_set_stops_consuming_after_capacity() -> Result<()> {
        let (_, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let database = account.create_database(Doc::new(), &key).await?;
        let over_limit = (0..=MAX_WANTED_BLOBS + 1).map(|i| {
            assert!(
                i <= MAX_WANTED_BLOBS,
                "consumed input after rejecting the set"
            );
            ID::from_bytes(i.to_le_bytes())
        });
        assert!(matches!(database.set_wanted_blobs(over_limit).await,
            Err(Error::Account(e)) if matches!(*e, AccountError::TooManyWantedBlobs { .. })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn blob_interrupted_untrack_does_not_keep_pins_without_sync() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let database = account.create_database(Doc::new(), &key).await?;
        let cid = instance.put_blob(vec![1]).await?;
        database.set_wanted_blobs([cid]).await?;
        remove_row_only(&instance, &account, database.root_id()).await;
        assert!(account.wanted_blobs(database.root_id()).await?.is_empty());
        let report = instance
            .gc_blobs(GcOptions {
                min_age_ms: 0,
                ..Default::default()
            })
            .await?;
        assert_eq!(report.evicted_count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn blob_retrack_does_not_inherit_interrupted_untracks_set() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let database = account.create_database(Doc::new(), &key).await?;
        database
            .set_wanted_blobs([ID::from_bytes(b"old set")])
            .await?;
        remove_row_only(&instance, &account, database.root_id()).await;
        account
            .track_database(
                database.root_id(),
                &key,
                crate::account::SyncSettings::disabled(),
            )
            .await?;
        assert!(database.wanted_blobs().await?.is_empty());
        Ok(())
    }

    /// Remove a registration row without the untrack's blob release, as an
    /// untrack interrupted between its two steps would.
    async fn remove_row_only(instance: &Instance, account: &AccountSession, database: &ID) {
        crate::account::local_state::update(instance, account.login_id(), |state| {
            state.databases.remove(&database.to_string());
            Ok(())
        })
        .await
        .unwrap();
    }

    /// An interrupted untrack leaves records with no registration;
    /// reconciliation releases exactly those and keeps every live
    /// registration's ownership and unrelated engine records.
    #[tokio::test]
    async fn blob_reconcile_releases_only_removed_registrations() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let kept_db = account.create_database(Doc::new(), &key).await?;
        let removed_db = account.create_database(Doc::new(), &key).await?;
        let kept = instance.put_blob(b"still wanted".to_vec()).await?;
        let orphaned = instance.put_blob(b"left behind".to_vec()).await?;
        let foreign = instance.put_blob(b"engine record".to_vec()).await?;
        kept_db.set_wanted_blobs([kept.clone()]).await?;
        removed_db.set_wanted_blobs([orphaned.clone()]).await?;
        instance
            .local_blob_engine()?
            .pin_blob("not-a-registration", "", &foreign)
            .await?;
        remove_row_only(&instance, &account, removed_db.root_id()).await;
        let owner = owner_of(&account);
        assert_eq!(
            instance
                .registration_wanted(&owner, removed_db.root_id())
                .await?,
            BTreeSet::from([orphaned.clone()]),
            "the interrupted untrack left its records"
        );

        Instance::reconcile_wanted_blobs(&instance.downgrade()).await?;

        assert!(
            instance
                .wanted_blobs_local(&owner, removed_db.root_id())
                .await?
                .is_empty()
        );
        assert_eq!(kept_db.wanted_blobs().await?, vec![kept.clone()]);
        let report = instance
            .gc_blobs(GcOptions {
                min_age_ms: 0,
                ..Default::default()
            })
            .await?;
        assert_eq!(report.evicted_count, 1);
        assert!(instance.get_blob_local(&orphaned).await?.is_none());
        assert!(instance.get_blob_local(&kept).await?.is_some());
        assert!(instance.get_blob_local(&foreign).await?.is_some());
        Ok(())
    }

    /// A release decided from an earlier "registration gone" observation
    /// re-checks under the blob lock: a registration tracked again and given a
    /// new set in between keeps it. Setting a set for an untracked
    /// registration records nothing.
    #[tokio::test]
    async fn blob_stale_release_keeps_a_retracked_registration() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let database = account.create_database(Doc::new(), &key).await?;
        let root = database.root_id().clone();
        let owner = owner_of(&account);
        let blob = instance.put_blob(b"wanted again".to_vec()).await?;

        // Untrack's first step runs, then the Database is tracked again and
        // given a new set before the untrack's release step.
        remove_row_only(&instance, &account, &root).await;
        assert!(
            database.set_wanted_blobs([blob.clone()]).await.is_err(),
            "an untracked registration records nothing"
        );
        assert!(instance.wanted_blobs_local(&owner, &root).await?.is_empty());
        account
            .track_database(
                root.clone(),
                &key,
                crate::account::types::SyncSettings::disabled(),
            )
            .await?;
        database.set_wanted_blobs([blob.clone()]).await?;

        instance.release_if_unregistered(&owner, &root).await?;
        assert_eq!(database.wanted_blobs().await?, vec![blob.clone()]);
        Instance::reconcile_wanted_blobs(&instance.downgrade()).await?;
        assert_eq!(database.wanted_blobs().await?, vec![blob.clone()]);

        // A full untrack releases it.
        account.untrack_database(&root).await?;
        assert!(instance.wanted_blobs_local(&owner, &root).await?.is_empty());
        Ok(())
    }

    /// The owner is the login record and its Account root: a key naming the
    /// same login with a different Account root owns nothing and is released.
    #[tokio::test]
    async fn blob_owner_requires_matching_account_root() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let database = account.create_database(Doc::new(), &key).await?;
        let blob = instance.put_blob(b"owner check".to_vec()).await?;
        let impostor = BlobOwner::new(account.login_id(), database.root_id())?;
        assert!(
            instance
                .set_wanted_blobs_local(&impostor, database.root_id(), BTreeSet::from([blob]))
                .await
                .is_err()
        );
        assert!(BlobOwner::parse(&owner_of(&account).key()) == Some(owner_of(&account)));
        assert!(BlobOwner::parse("not-a-registration").is_none());
        let too_many: Vec<ID> = (0..=MAX_WANTED_BLOBS)
            .map(|i| ID::from_bytes(i.to_le_bytes()))
            .collect();
        assert!(matches!(
            database.set_wanted_blobs(too_many).await,
            Err(Error::Account(e)) if matches!(*e, AccountError::TooManyWantedBlobs { .. })
        ));
        assert!(
            database
                .set_wanted_blobs([ID::from_dagcbor_bytes(b"not raw")])
                .await
                .is_err()
        );
        Ok(())
    }
}
