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
    account::{AccountError, AccountInfo, local_logins, local_state},
    auth::{types::Permission, validation::permissions::resolve_identity_permission},
    blob::{BlobFetchAttempt, MAX_WANTED_BLOBS, WantedBlobState, WantedBlobStatus},
    entry::ID,
    sync::{Sync, peer_manager::BlobProvider},
};

/// Fetch bookkeeping for requested blobs. Not durable: it describes what this
/// running Instance observed, never what it owns.
#[derive(Default)]
pub(crate) struct BlobFetchState {
    // Only a lookup hint: always re-read the named record before using it.
    // None marks duplicate IDs in pre-existing, append-only directories.
    login_names: HashMap<String, Option<String>>,
    outcomes: HashMap<ID, BlobFetchAttempt>,
    last_provider_start: HashMap<ID, ID>, // CID → last starting Database
    in_flight: HashSet<ID>,
    #[cfg(test)]
    planned: Option<tokio::sync::mpsc::UnboundedSender<Vec<ID>>>,
    #[cfg(test)]
    write_gate: Option<tokio::sync::oneshot::Sender<tokio::sync::oneshot::Sender<()>>>,
}

/// Owned by the Instance, but the worker only upgrades a weak reference for
/// local reads and writes, never while waiting for a slot or a peer.
pub(super) struct WantedBlobRunner {
    dirty: Arc<Notify>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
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
        Self {
            dirty,
            task: tokio::sync::Mutex::new(Some(task)),
        }
    }

    async fn shutdown(&self) {
        // Keep the handle in place until joined: a timed-out drain must not
        // detach the writer or let a second drain return prematurely.
        let mut task = self.task.lock().await;
        if let Some(handle) = task.as_mut() {
            handle.abort();
            let _ = handle.await;
            *task = None;
        }
    }
}

impl Drop for WantedBlobRunner {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut() {
            task.abort();
        }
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

    /// The owner suffix within an installation namespace. An Account root's
    /// text form never contains `/`, so the first one separates the parts.
    fn key(&self) -> String {
        format!("{}/{}", self.account_id, self.login_id)
    }

    fn key_proof(&self, key: &crate::auth::crypto::PublicKey) -> String {
        format!("wanted-key:{key}/{}", self.key())
    }

    /// Parse an owner key. Records that do not name a registration owner are
    /// not this module's to manage and are left untouched.
    fn parse(key: &str) -> Option<Self> {
        let (account, login) = key.split_once('/')?;
        let account_id = ID::parse(account).ok()?;
        let owner = Self::new(login, &account_id).ok()?;
        (owner.key() == key).then_some(owner)
    }
}

/// A registration: its owner and the Database it tracks.
type Registration = (BlobOwner, ID);
type WantedBlobPlan<'a> = BTreeMap<ID, Vec<&'a Registration>>;

/// Public mappings are mutable by the login. They select a key but cannot
/// establish that this login ever proved possession of it.
pub(crate) enum BlobAccess<'a> {
    Key(Option<&'a crate::auth::crypto::PrivateKey>),
    #[cfg(all(unix, feature = "service"))]
    Session {
        proven: &'a HashSet<crate::auth::crypto::PublicKey>,
        expected: Option<&'a crate::auth::crypto::PublicKey>,
    },
    Retry,
}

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
    #[cfg(test)]
    pub(crate) fn gate_next_wanted_write(
        &self,
    ) -> tokio::sync::oneshot::Receiver<tokio::sync::oneshot::Sender<()>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.inner.blob_fetch.lock().unwrap().write_gate = Some(tx);
        rx
    }

    #[cfg(test)]
    async fn before_wanted_write(&self) {
        let gate = self.inner.blob_fetch.lock().unwrap().write_gate.take();
        if let Some(gate) = gate {
            let (resume, wait) = tokio::sync::oneshot::channel();
            gate.send(resume).unwrap();
            let _ = wait.await;
        }
    }

    pub(crate) fn blob_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.inner.blob_lock
    }

    // The directory is keyed by username, not login ID. Index its immutable
    // names once, but never cache membership, status, keys or permissions.
    async fn blob_login(&self, login_id: &str) -> Result<Option<AccountInfo>> {
        let name = self
            .inner
            .blob_fetch
            .lock()
            .unwrap()
            .login_names
            .get(login_id)
            .cloned();
        if let Some(name) = name {
            let name = name.ok_or(AccountError::InvalidLocalState)?;
            if let Some((id, info)) = local_logins::lookup_record(self, &name).await?
                && id == login_id
            {
                return Ok(Some(info));
            }
            self.inner
                .blob_fetch
                .lock()
                .unwrap()
                .login_names
                .remove(login_id);
        }
        let mut names = HashMap::new();
        let mut found = None;
        for (id, info) in local_logins::records(self).await? {
            names
                .entry(id.clone())
                .and_modify(|name| *name = None)
                .or_insert_with(|| Some(info.username.clone()));
            if id == login_id {
                found = Some(info);
            }
        }
        let ambiguous = matches!(names.get(login_id), Some(None));
        self.inner.blob_fetch.lock().unwrap().login_names = names;
        if ambiguous {
            return Err(AccountError::InvalidLocalState.into());
        }
        Ok(found)
    }

    /// Persist possession, never authority. Recording this before a tracking
    /// CAS is safe on a miss: the proof names only the login and actual key,
    /// not a registration, mapping or permission from the proposed state.
    pub(crate) async fn remember_blob_key(
        &self,
        owner: &BlobOwner,
        key: &crate::auth::crypto::PublicKey,
    ) -> Result<()> {
        let proof = owner.key_proof(key);
        let engine = self.require_local_engine()?;
        if engine.local_account_record(&proof).await?.is_none() {
            engine
                .compare_exchange_local_account_record(&proof, None, b"1")
                .await?;
        }
        Ok(())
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
        let Some(info) = self
            .blob_login(&owner.login_id)
            .await?
            .filter(|info| info.account_id == owner.account_id)
        else {
            return Ok(None);
        };
        let state = crate::account::local_state::read(self, &owner.login_id).await?;
        Ok(state.databases.get(&database.to_string()).map(|tracked| {
            info.status == crate::account::AccountStatus::Active
                && tracked.sync_settings.sync_enabled
        }))
    }

    /// Resolve the current tracked mapping, including delegated identities,
    /// against accepted target settings. Neither the local-state CAS nor a
    /// previous successful fetch is a permission verdict.
    async fn readable_registration(
        &self,
        owner: &BlobOwner,
        database: &ID,
        access: BlobAccess<'_>,
    ) -> Result<bool> {
        let denied = || AccountError::InsufficientPermissions;
        let info = self
            .blob_login(&owner.login_id)
            .await?
            .filter(|info| {
                info.account_id == owner.account_id
                    && info.status == crate::account::AccountStatus::Active
            })
            .ok_or_else(denied)?;
        let state = local_state::read(self, &owner.login_id).await?;
        let tracked = state
            .databases
            .get(&database.to_string())
            .filter(|tracked| &tracked.database_id == database)
            .ok_or_else(|| AccountError::DatabaseNotTracked {
                database_id: database.clone(),
            })?;
        let key = &tracked.key_id;
        let identity = state.tracked_identity_for_database(tracked, database)?;

        // Only the login key has an immutable binding in the login record.
        // Remember proof for additional keys outside client-writable state so
        // unattended retries can check possession even after daemon restart.
        // This stores no credentials, pin set or target permission.
        let extra = *key != info.credentials.root_key_id;

        let proven = match access {
            BlobAccess::Key(actual) => actual.is_some_and(|signer| signer.public_key() == *key),
            #[cfg(all(unix, feature = "service"))]
            BlobAccess::Session { proven, expected } => {
                expected.is_none_or(|signer| signer == key) && proven.contains(key)
            }
            BlobAccess::Retry => {
                !extra
                    || self
                        .require_local_engine()?
                        .local_account_record(&owner.key_proof(key))
                        .await?
                        .is_some()
            }
        };
        if !proven {
            return Err(denied().into());
        }
        let db = crate::Database::open(self, database)
            .await
            .map_err(|_| denied())?;
        let settings = db.live_auth_settings().await.map_err(|_| denied())?;
        if resolve_identity_permission(key, &identity, &settings, Some(self))
            .await
            .map_err(|_| denied())?
            < Permission::Read
        {
            return Err(denied().into());
        }
        if extra && !matches!(access, BlobAccess::Retry) {
            self.remember_blob_key(owner, key).await?;
        }
        Ok(tracked.sync_settings.sync_enabled)
    }

    /// Engine owners were arbitrary strings before wanted sets existed. Only
    /// manage pins in the random namespace bound to this installation. A
    /// concurrent first writer must use the same durable winner, even on reopen.
    async fn wanted_pin_prefix(&self) -> Result<String> {
        const RECORD: &str = "wanted-pin-namespace:v1";
        let engine = self.require_local_engine()?;
        let namespace = match engine.local_account_record(RECORD).await? {
            Some(bytes) => bytes,
            None => {
                let id = uuid::Uuid::new_v4();
                if engine
                    .compare_exchange_local_account_record(RECORD, None, id.as_bytes())
                    .await?
                {
                    id.into_bytes().to_vec()
                } else {
                    engine
                        .local_account_record(RECORD)
                        .await?
                        .ok_or(AccountError::InvalidLocalState)?
                }
            }
        };
        let id = uuid::Uuid::from_slice(&namespace).map_err(|_| AccountError::InvalidLocalState)?;
        Ok(format!("eidetica:wanted:v1/{id}/"))
    }

    async fn wanted_pin_key(&self, owner: &BlobOwner) -> Result<String> {
        Ok(self.wanted_pin_prefix().await? + &owner.key())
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
            .replace_blob_pins(
                &self.wanted_pin_key(owner).await?,
                &database.to_string(),
                wanted,
            )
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
        access: BlobAccess<'_>,
    ) -> Result<()> {
        self.set_wanted_blobs_local_checked(owner, database, wanted, access, async { Ok(()) })
            .await
    }

    /// Run the caller's admission check under the lock before using the registration.
    pub(crate) async fn set_wanted_blobs_local_checked(
        &self,
        owner: &BlobOwner,
        database: &ID,
        wanted: BTreeSet<ID>,
        access: BlobAccess<'_>,
        validate: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        {
            let _guard = self.inner.blob_lock.lock().await;
            validate.await?;
            if !wanted.is_empty() {
                self.readable_registration(owner, database, access).await?;
            } else if self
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
        match self.registration_sync_enabled(owner, database).await {
            Ok(None) => {
                self.replace_wanted_blobs_locked(owner, database, &BTreeSet::new())
                    .await
            }
            Ok(Some(_)) => Ok(()),
            // Ambiguous or malformed local state cannot prove removal. Keep
            // these pins without blocking collection for unrelated owners.
            Err(crate::Error::Account(e)) if matches!(*e, AccountError::InvalidLocalState) => {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Called before the local CAS creates a registration, with the blob lock
    /// held and the absence of those registrations confirmed. Abandoned pins
    /// from an interrupted untrack cannot carry over to the new registration.
    pub(crate) async fn clear_retracked_blob_pins_locked(
        &self,
        login_id: &str,
        databases: &BTreeSet<&str>,
    ) -> Result<()> {
        let info = self
            .blob_login(login_id)
            .await?
            .ok_or(AccountError::InvalidLocalState)?;
        let key = self
            .wanted_pin_key(&BlobOwner::new(login_id, &info.account_id)?)
            .await?;
        let engine = self.local_blob_engine()?;
        for db in databases {
            engine.replace_blob_pins(&key, db, &BTreeSet::new()).await?;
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
        if let Some(runner) = self
            .inner
            .blob_runner
            .get_or_init(|| Some(WantedBlobRunner::start(self.downgrade())))
        {
            runner.dirty.notify_one();
        }
    }

    /// Race lazy startup through the same OnceLock. No signal can create a
    /// replacement after the sole notification consumer has been joined.
    pub(crate) async fn drain_wanted_blobs_for_shutdown(&self) {
        if let Some(runner) = self.inner.blob_runner.get_or_init(|| None) {
            runner.shutdown().await;
        }
    }

    /// The registration's current wanted set, sorted.
    pub(crate) async fn wanted_blobs_local(
        &self,
        owner: &BlobOwner,
        database: &ID,
    ) -> Result<Vec<ID>> {
        self.wanted_blobs_local_checked(owner, database, async { Ok(()) })
            .await
    }

    /// Run the caller's admission check under the lock before using the registration.
    pub(crate) async fn wanted_blobs_local_checked(
        &self,
        owner: &BlobOwner,
        database: &ID,
        validate: impl Future<Output = Result<()>>,
    ) -> Result<Vec<ID>> {
        let _guard = self.inner.blob_lock.lock().await;
        validate.await?;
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
            .blob_pins_for(&self.wanted_pin_key(owner).await?, &database.to_string())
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
        let pins = engine.all_blob_pins().await?;
        if pins.is_empty() {
            return Ok(registrations);
        }
        let prefix = self.wanted_pin_prefix().await?;
        for (owner, database, cid) in pins {
            // Engine records that do not name a registration are not wanted
            // sets; leave them untouched rather than guess an owner.
            let (Some(owner), Ok(database)) = (
                owner.strip_prefix(&prefix).and_then(BlobOwner::parse),
                ID::parse(&database),
            ) else {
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
                    #[cfg(test)]
                    self.before_wanted_write().await;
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
        // Forget fetch history for blobs no registration wants any more.
        let mut state = self.inner.blob_fetch.lock().unwrap();
        state.outcomes.retain(|cid, _| wanted.contains(cid));
        state
            .last_provider_start
            .retain(|cid, _| wanted.contains(cid));
        Ok(active)
    }

    /// Fetch one registration's missing blobs if it is syncing.
    pub(crate) async fn fetch_registration_blobs(
        &self,
        owner: &BlobOwner,
        database: &ID,
        access: BlobAccess<'_>,
    ) -> Result<()> {
        // Admit the caller against one selection, serialized with retracking
        // just like replacement. Release before planning or waiting for slots.
        let enabled = {
            let _guard = self.inner.blob_lock.lock().await;
            self.readable_registration(owner, database, access).await?
        };
        if enabled && self.sync().is_some() {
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
        let prefix = self.wanted_pin_prefix().await?;
        let mut databases = BTreeSet::new();
        for (owner, database) in registrations {
            if databases.contains(database) {
                continue;
            }
            let eligible = async {
                Ok::<_, crate::Error>(
                    engine
                        .has_blob_pin(
                            &format!("{prefix}{}", owner.key()),
                            &database.to_string(),
                            cid,
                        )
                        .await?
                        && self
                            .readable_registration(owner, database, BlobAccess::Retry)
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
        let databases: Vec<_> = databases.into_iter().collect();
        let start = if databases.len() > 1 {
            let mut state = self.inner.blob_fetch.lock().unwrap();
            // Resume after the previous starting DB, even if it is no longer
            // eligible. Single-DB fetches do not reset a shared CID's rotation.
            let start = state.last_provider_start.get(cid).map_or(0, |last| {
                databases.partition_point(|db| *db <= last) % databases.len()
            });
            state
                .last_provider_start
                .insert(cid.clone(), databases[start].clone());
            start
        } else {
            0
        };

        let mut providers = Vec::new();
        let mut peers = HashSet::new();
        for &database in databases[start..].iter().chain(&databases[..start]) {
            let remaining = Sync::MAX_BLOB_PROVIDERS - providers.len();
            if remaining == 0 {
                break;
            }
            match sync.blob_providers(database).await {
                Ok(current) => providers.extend(
                    current
                        .providers
                        .into_iter()
                        .filter(|p| peers.insert(p.id.clone()))
                        .take(remaining),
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
                        #[cfg(test)]
                        local.before_wanted_write().await;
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
                        state.last_provider_start.remove(&cid);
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
        Database, Error, NewAccount,
        account::AccountSession,
        backend::database::InMemory,
        crdt::Doc,
        instance::GcOptions,
        sync::{Address, SyncPeerInfo, transports::http::HttpTransport},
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
    async fn blob_wanted_pause_serializes_with_local_admission() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let key = account.get_default_key()?;
        let db = account.create_database(Doc::new(), &key).await?;
        db.share().await?;
        // Hold the exact lock used during provider preparation. On the
        // synchronous InMemory backend a bypass would complete in this poll.
        let admission = instance.blob_lock().lock().await;
        let mut pause = std::pin::pin!(db.stop_sharing());
        assert!(futures_util::poll!(&mut pause).is_pending());
        assert!(account.is_sync_enabled(db.root_id()).await?);
        drop(admission);
        pause.await?;
        assert!(!account.is_sync_enabled(db.root_id()).await?);
        Ok(())
    }

    /// Two owners, with one Database each and any extra Databases on the
    /// first owner. Record intent before enabling sync so it cannot start a
    /// fetch while the test is still setting up peers.
    async fn shared_cid_databases(
        cid: &ID,
        count: usize,
    ) -> Result<(Instance, Vec<(BlobOwner, Database)>)> {
        let (instance, mut first) = instance_with_account().await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("other"))
            .await?;
        let mut second = instance.login_account("other", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let mut databases = vec![(
            owner_of(&second),
            second.create_database(Doc::new(), &second_key).await?,
        )];
        let first_owner = owner_of(&first);
        for index in 1..count {
            let mut settings = Doc::new();
            settings.set("name", format!("shared CID {index}"));
            databases.push((
                first_owner.clone(),
                first.create_database(settings, &first_key).await?,
            ));
        }
        databases.sort_by(|(_, left), (_, right)| left.root_id().cmp(right.root_id()));
        for (_, db) in &databases {
            db.share().await?;
            db.set_wanted_blobs([cid.clone()]).await?;
        }
        Ok((instance, databases))
    }

    #[tokio::test]
    async fn blob_wanted_shared_cid_keeps_only_current_owners_providers() -> Result<()> {
        let cid = ID::from_bytes(b"shared wanted blob, not present");
        let (instance, databases) = shared_cid_databases(&cid, 2).await?;
        let (cleared_owner, cleared) = &databases[0];
        let (kept_owner, kept) = &databases[1];
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let stale = crate::auth::crypto::generate_keypair().1;
        let valid = crate::auth::crypto::generate_keypair().1;
        let stale_address = Address::http("127.0.0.1:1");
        let valid_address = Address::http("127.0.0.1:2");
        for (db, key, address) in [
            (cleared, &stale, &stale_address),
            (kept, &valid, &valid_address),
        ] {
            sync.register_peer(key, None).await?;
            sync.add_peer_address(key, address.clone()).await?;
            sync.add_tree_sync(key, db.root_id()).await?;
        }
        sync.add_tree_sync(&valid, cleared.root_id()).await?;
        // Both registrations were in the round's original snapshot.
        let first_registration = (cleared_owner.clone(), cleared.root_id().clone());
        let second_registration = (kept_owner.clone(), kept.root_id().clone());
        let snapshot = [&first_registration, &second_registration];
        let engine = instance.local_blob_engine()?;
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        memory.start_read_trace();
        let initial = instance
            .wanted_blob_providers(&sync, &cid, &snapshot)
            .await?
            .unwrap();
        assert_eq!(initial.len(), 2, "the shared peer is collected only once");
        assert!(
            !memory
                .take_read_trace()
                .contains(&crate::backend::database::ReadEvent::General(
                    "local_account_names"
                ))
        );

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

    async fn serve_blob_peer(instance: &Instance) -> Result<(Arc<Sync>, Address)> {
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await?;
        sync.accept_connections().await?;
        let address = Address::http(sync.get_server_address_for("http").await?);
        Ok((sync, address))
    }

    #[tokio::test]
    async fn blob_wanted_rotates_past_saturated_database_and_publishes() -> Result<()> {
        let bytes = b"shared CID held by a later database peer";
        let (holder, _) = instance_with_account().await?;
        let cid = holder.put_blob(bytes.to_vec()).await?;
        let (nonholder, _) = instance_with_account().await?;
        let (instance, databases) =
            shared_cid_databases(&cid, Sync::MAX_BLOB_PROVIDERS + 2).await?;
        let first = databases.first().unwrap().1.root_id();
        let last = databases.last().unwrap().1.root_id();
        let (holder_sync, holder_address) = serve_blob_peer(&holder).await?;
        let (nonholder_sync, nonholder_address) = serve_blob_peer(&nonholder).await?;

        // Drive both rounds explicitly, before the first periodic retry (30s).
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            instance.enable_sync().await?;
            let sync = instance.sync().unwrap();
            sync.register_transport("http", HttpTransport::builder())
                .await?;
            // Distinct registered providers reuse one HTTP endpoint that
            // answers absent. The only holder belongs to the last Database.
            for _ in 0..Sync::MAX_BLOB_PROVIDERS {
                sync.register_sync_peer(SyncPeerInfo {
                    peer_pubkey: crate::auth::crypto::generate_keypair().1,
                    tree_id: first.clone(),
                    addresses: vec![nonholder_address.clone()],
                    auth: None,
                    display_name: None,
                })
                .await?;
            }
            sync.register_sync_peer(SyncPeerInfo {
                peer_pubkey: holder.id(),
                tree_id: last.clone(),
                addresses: vec![holder_address],
                auth: None,
                display_name: None,
            })
            .await?;

            Instance::reconcile_wanted_blobs(&instance.downgrade()).await?;
            assert!(instance.get_blob_local(&cid).await?.is_none());
            let status = instance
                .blob_status_local(std::slice::from_ref(&cid))
                .await?;
            assert!(
                matches!(
                    status[0].state,
                    WantedBlobState::Pending { last_fetch: Some(attempt) }
                        if attempt.absent_from_all_queried()
                            && attempt.providers as usize == Sync::MAX_BLOB_PROVIDERS
                ),
                "the first round should exhaust its budget on the first Database: {status:?}"
            );

            Instance::reconcile_wanted_blobs(&instance.downgrade()).await?;
            assert_eq!(
                instance.get_blob_local(&cid).await?.as_deref(),
                Some(&bytes[..])
            );
            holder_sync.stop_server().await?;
            nonholder_sync.stop_server().await?;
            Ok(())
        })
        .await
        .expect("wanted blob reconciliation did not finish before the retry timer")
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
            (
                instance.wanted_pin_key(&other_owner).await?,
                db.root_id().to_string(),
                shared,
            ),
            (
                instance.wanted_pin_key(&other_owner).await?,
                db.root_id().to_string(),
                ID::from_bytes(b"other owner only"),
            ),
            (
                instance.wanted_pin_key(&owner).await?,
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

    #[cfg(all(unix, feature = "service"))]
    #[tokio::test]
    async fn blob_retry_requires_proof_not_a_remote_mapping() -> Result<()> {
        use crate::{
            account::SyncSettings,
            auth::{AuthKey, SigKey},
            service::ServiceServer,
        };
        use std::os::unix::fs::PermissionsExt;
        let (instance, mut account) = instance_with_account().await?;
        let db = account
            .create_database(Doc::new(), &account.get_default_key()?)
            .await?;
        let root = db.root_id();
        let reader = account.add_private_key(Some("reader")).await?;
        let tx = db.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&reader, AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        account
            .map_key(&reader, root, SigKey::from_pubkey(&reader))
            .await?;
        let cid = ID::from_bytes(b"missing across key change");
        db.set_wanted_blobs([cid.clone()]).await?;
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let socket = dir.path().join("retry.sock");
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let server = tokio::spawn(
            ServiceServer::bind(instance.clone(), &socket)
                .await?
                .run(rx),
        );
        let client = Instance::connect(format!("unix://{}", socket.display())).await?;
        let mut login = client.login_account("owner", "").await?;
        local_state::update(&client, login.login_id(), |state| {
            state.databases.get_mut(&root.to_string()).unwrap().key_id = reader.clone();
            Ok(())
        })
        .await?;
        let owner = owner_of(&account);
        assert!(
            instance
                .readable_registration(&owner, root, BlobAccess::Retry)
                .await
                .is_err()
        );
        login
            .track_database(root, &reader, SyncSettings::enabled())
            .await?;
        drop((login, client, shutdown));
        server.await.unwrap()?;
        assert!(
            instance
                .readable_registration(&owner, root, BlobAccess::Retry)
                .await?
        );
        assert_eq!(db.wanted_blobs().await?, [cid]);
        Ok(())
    }

    #[tokio::test]
    async fn blob_login_rejects_duplicate_registration() -> Result<()> {
        let (instance, _) = instance_with_account().await?;
        let (id, mut info) = local_logins::lookup(&instance, "owner").await?;
        info.username = "alias".into();
        assert!(local_logins::register(&instance, &id, &info).await.is_err());
        assert!(local_logins::lookup(&instance, "alias").await.is_err());

        let mut other = info.clone();
        other.username = "other".into();
        let (first, second) = tokio::join!(
            local_logins::register(&instance, "same-id", &info),
            local_logins::register(&instance, "same-id", &other),
        );
        assert_ne!(first.is_ok(), second.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn blob_login_ambiguous_on_reopen_preserves_pins_without_admission() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let owner = owner_of(&account);
        let db = account
            .create_database(Doc::new(), &account.get_default_key()?)
            .await?;
        db.share().await?;
        let cid = instance.put_blob(vec![1]).await?;
        db.set_wanted_blobs([cid.clone()]).await?;
        let root = db.root_id().clone();
        let engine = instance.require_local_engine()?;
        // Pre-existing installations could contain a second login with the same ID.
        let (_, mut alias) = local_logins::lookup(&instance, "owner").await?;
        alias.username = "zzz".into();
        alias.account_id = root.clone();
        let bytes =
            serde_json::to_vec(&serde_json::json!({"login_id": account.login_id(), "info": alias}))
                .unwrap();
        assert!(
            engine
                .compare_exchange_local_account_record("login:zzz", None, &bytes)
                .await?
        );
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("snapshot");
        instance.snapshot_to_path(&path)?;
        let reopened =
            Instance::open_backend(Box::new(InMemory::load_from_file(&path).await?)).await?;
        for _ in 0..2 {
            assert!(
                reopened
                    .readable_registration(&owner, &root, BlobAccess::Retry)
                    .await
                    .is_err()
            );
            assert!(reopened.active_wanted_registrations().await?.is_empty());
            reopened.put_blob(vec![2]).await?;
            assert_eq!(
                reopened
                    .gc_blobs(GcOptions {
                        min_age_ms: 0,
                        ..Default::default()
                    })
                    .await?
                    .evicted_count,
                1
            );
            assert_eq!(
                reopened.registration_wanted(&owner, &root).await?,
                BTreeSet::from([cid.clone()])
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn blob_login_inactive_preserves_pins_and_missing_releases() -> Result<()> {
        use crate::account::AccountStatus;
        let (instance, mut account) = instance_with_account().await?;
        let owner = owner_of(&account);
        let db = account
            .create_database(Doc::new(), &account.get_default_key()?)
            .await?;
        db.share().await?;
        let cid = instance.put_blob(vec![1]).await?;
        db.set_wanted_blobs([cid.clone()]).await?;
        let engine = instance.require_local_engine()?;
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let collect = GcOptions {
            min_age_ms: 0,
            ..Default::default()
        };
        let (_, mut info) = local_logins::lookup(&instance, "owner").await?;
        for status in [AccountStatus::Locked, AccountStatus::Disabled] {
            if status == AccountStatus::Disabled {
                instance
                    .inner
                    .blob_fetch
                    .lock()
                    .unwrap()
                    .login_names
                    .clear();
            }
            info.status = status;
            let bytes = serde_json::to_vec(
                &serde_json::json!({"login_id": account.login_id(), "info": info}),
            )
            .unwrap();
            memory
                .inner
                .write()
                .unwrap()
                .local_accounts
                .insert("login:owner".into(), bytes);
            instance.put_blob(vec![2]).await?;
            assert_eq!(instance.gc_blobs(collect.clone()).await?.evicted_count, 1);
            assert!(
                instance
                    .readable_registration(&owner, db.root_id(), BlobAccess::Retry)
                    .await
                    .is_err()
            );
            assert_eq!(db.wanted_blobs().await?, vec![cid.clone()]);
        }
        memory
            .inner
            .write()
            .unwrap()
            .local_accounts
            .remove("login:owner");
        assert_eq!(instance.gc_blobs(collect).await?.evicted_count, 1);
        assert!(instance.get_blob_local(&cid).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn blob_shutdown_prevents_late_runner_start() -> Result<()> {
        let (instance, _) = instance_with_account().await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        sync.stop_server_for_shutdown().await?;
        sync.drain_peer_work_for_shutdown().await;
        instance.request_blob_reconciliation();
        assert!(matches!(instance.inner.blob_runner.get(), Some(None)));
        Ok(())
    }

    #[tokio::test]
    async fn blob_shutdown_joins_automatic_pin_cleanup() -> Result<()> {
        let (instance, mut account) = instance_with_account().await?;
        let db = account
            .create_database(Doc::new(), &account.get_default_key()?)
            .await?;
        db.set_wanted_blobs([ID::from_bytes(b"missing")]).await?;
        remove_row_only(&instance, &account, db.root_id()).await;
        let gate = instance.gate_next_wanted_write();
        instance.enable_sync().await?;
        instance.request_blob_reconciliation();
        let limit = std::time::Duration::from_secs(5);
        let cleanup = tokio::time::timeout(limit, gate).await.unwrap().unwrap();
        let sync = instance.sync().unwrap();
        tokio::time::timeout(limit, sync.stop_server_for_shutdown())
            .await
            .unwrap()?;
        tokio::time::timeout(limit, sync.drain_peer_work_for_shutdown())
            .await
            .unwrap();
        assert!(cleanup.is_closed(), "cleanup outlived terminal drain");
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
        let engine = instance.local_blob_engine()?;
        let historical = format!(
            "eidetica:wanted:v1/{}/{}",
            account.account().id(),
            account.login_id()
        );
        let foreign = instance.put_blob(b"pre-existing pin".to_vec()).await?;
        let root = database.root_id().to_string();
        engine.pin_blob(&historical, &root, &foreign).await?;
        assert_eq!(
            database.wanted_blobs().await?,
            vec![ID::from_bytes(b"old set")]
        );
        remove_row_only(&instance, &account, database.root_id()).await;
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        memory.start_read_trace();
        account
            .track_database(
                database.root_id(),
                &key,
                crate::account::SyncSettings::disabled(),
            )
            .await?;
        assert!(database.wanted_blobs().await?.is_empty());
        assert!(engine.has_blob_pin(&historical, &root, &foreign).await?);
        assert!(
            !memory
                .take_read_trace()
                .contains(&crate::backend::database::ReadEvent::General(
                    "all_blob_pins"
                ))
        );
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
            .pin_blob(
                &format!("eidetica:wanted:v1/{}/archive", account.account().id()),
                &removed_db.root_id().to_string(),
                &foreign,
            )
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
                .set_wanted_blobs_local(
                    &impostor,
                    database.root_id(),
                    BTreeSet::from([blob]),
                    BlobAccess::Key(Some(&account.get_signing_key(&key)?))
                )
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
