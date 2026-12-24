//! Installation-local key metadata and activation choices, never Account Entries.
//!
//! Native storage keeps one opaque record per login. Managed storage splits it:
//! the login-private credential record stays native, and the public working
//! set lives in the Instance-local Account state database shared by every
//! login of the exact Account on this Instance (see [`super::local_db`]).

mod restore;

use super::{AccountKey, AccountSigner, TrackedDatabase, local_db};
use crate::{
    Database, Error, ID, Instance, Result, Snapshot, backend::LocalAccountStateFormat,
    transaction::TransactionError,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock, RwLock, Weak},
    time::Duration,
};
use tokio::sync::{oneshot, watch};

use crate::instance::{ManagedAccountViewRegistration, WriteCallback};

pub(super) const MAPPING_VIEW_ATTEMPTS: usize = 8;
const EDIT_ATTEMPTS: usize = 8;

/// The session owns the watches, but replacing its connection proof can
/// retire them earlier, even if the caller retains the stale session.
pub(crate) type MappingWatches = std::sync::Mutex<Option<[WriteCallback; 2]>>;

/// One session's public compatibility view. The callback and writer registry
/// use weak references, and never touch session keys or native credentials.
pub(crate) struct MappingView {
    state: RwLock<MappingObservation>,
    source: OnceLock<(Database, Weak<LocalScope>)>,
    registration: OnceLock<ManagedAccountViewRegistration>,
    #[cfg(test)]
    pub(crate) sample_steps: std::sync::Mutex<std::collections::VecDeque<MappingSampleStep>>,
}

#[cfg(test)]
pub(crate) enum MappingSampleStep {
    Fail,
    Pause(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>),
}

#[cfg(test)]
impl MappingSampleStep {
    fn before_read(&self) -> Result<()> {
        if matches!(self, Self::Fail) {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        }
        Ok(())
    }

    async fn after_read(self) {
        if let Self::Pause(entered, resume) = self {
            entered.notify_one();
            resume.notified().await;
        }
    }
}

struct MappingObservation {
    revision: u64,
    // Successful inventory reads advance revision, but only a new write
    // or loss of authority invalidates an in-flight writer barrier.
    fence: u64,
    keys: Option<BTreeMap<String, AccountKey>>,
    refresh: Option<MappingRefresh>,
}

struct MappingRefresh {
    // The latest writer on either root subsumes earlier releases on that
    // root. A working-tree release cannot subsume an authority-tree release.
    releases: [Option<oneshot::Receiver<()>>; 2],
    attempted: watch::Sender<u64>,
}

enum RefreshNext {
    Done,
    WriterPending,
    Backoff,
}

impl MappingView {
    pub(super) fn new(keys: BTreeMap<String, AccountKey>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(MappingObservation {
                revision: 0,
                fence: 0,
                keys: Some(keys),
                refresh: None,
            }),
            source: OnceLock::new(),
            registration: OnceLock::new(),
            #[cfg(test)]
            sample_steps: Default::default(),
        })
    }

    pub(super) async fn observe(
        self: &Arc<Self>,
        database: Database,
        account: &Database,
        scope: &Arc<LocalScope>,
    ) -> Result<Option<Arc<MappingWatches>>> {
        self.source
            .set((database.clone(), Arc::downgrade(scope)))
            .map_err(|_| invalid_state())?;
        // A registered login uses a direct Account key. Its working rows and
        // the current authority to read them can change on different trees.
        let instance = database.instance()?;
        if instance.backend().local_engine().is_some() {
            self.registration
                .set(instance.register_managed_account_view(
                    [database.root_id().clone(), account.root_id().clone()],
                    self,
                ))
                .map_err(|_| invalid_state())?;
            return Ok(None);
        }
        let watches = Arc::new(MappingWatches::new(Some([
            self.watch(&database).await?,
            self.watch(account).await?,
        ])));
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            connection
                .bind_mapping_watches(scope.proof_epoch.ok_or_else(invalid_state)?, &watches)?;
        }
        Ok(Some(watches))
    }

    async fn watch(self: &Arc<Self>, database: &Database) -> Result<WriteCallback> {
        let view = Arc::downgrade(self);
        database
            .on_snapshot_observation(true, move |_, _, unavailable| {
                let view = view.clone();
                async move {
                    if let Some(view) = view.upgrade() {
                        if unavailable {
                            view.invalidate();
                        }
                        let refresh = view.refresh();
                        #[cfg(all(unix, feature = "service"))]
                        let refresh =
                            crate::service::RemoteConnection::finish_observation_frames(refresh);
                        refresh.await?;
                    }
                    Ok(())
                }
            })
            .await
    }

    pub(super) fn with_keys<T>(
        &self,
        f: impl FnOnce(&BTreeMap<String, AccountKey>) -> T,
    ) -> Result<T> {
        let state = self.state.read().unwrap();
        state.keys.as_ref().map(f).ok_or_else(|| {
            super::AccountError::LocalStateUnavailable {
                reason: "mapping view needs a verified refresh".to_owned(),
            }
            .into()
        })
    }

    pub(super) fn revision(&self) -> u64 {
        self.state.read().unwrap().revision
    }

    pub(crate) fn invalidate(&self) {
        let mut state = self.state.write().unwrap();
        state.revision += 1;
        state.fence = state.revision;
        state.keys = None;
    }

    pub(super) fn publish(
        &self,
        revision: u64,
        keys: Option<BTreeMap<String, AccountKey>>,
    ) -> bool {
        let mut state = self.state.write().unwrap();
        if state.revision != revision {
            return false;
        }
        state.revision += 1;
        if keys.is_none() {
            state.fence = state.revision;
        }
        state.keys = keys;
        true
    }

    /// Fence stale samples and give the embedded refresh worker its release
    /// barrier before the writer can suspend. A benign working-set write
    /// preserves the last authorized view while waiting for a new sample.
    pub(crate) fn enqueue_refresh(
        self: &Arc<Self>,
        tree: &ID,
        released: oneshot::Receiver<()>,
    ) -> (u64, watch::Receiver<u64>) {
        let (working, _) = self.source.get().expect("registered mapping view");
        let authority_write = tree != working.root_id();
        let mut state = self.state.write().unwrap();
        state.revision += 1;
        state.fence = state.revision;
        if authority_write {
            state.keys = None;
        }
        let revision = state.revision;
        let refresh = state.refresh.get_or_insert_with(|| {
            let (attempted, _) = watch::channel(0);
            tokio::spawn(Self::run_refresh(Arc::downgrade(self)));
            MappingRefresh {
                releases: [None, None],
                attempted,
            }
        });
        refresh.releases[usize::from(authority_write)] = Some(released);
        (revision, refresh.attempted.subscribe())
    }

    async fn run_refresh(weak: Weak<Self>) {
        const FIRST_RETRY: Duration = Duration::from_millis(25);
        const MAX_RETRY: Duration = Duration::from_secs(1);
        let mut delay = FIRST_RETRY;
        loop {
            let Some(view) = weak.upgrade() else { return };
            let (revision, releases) = {
                let mut state = view.state.write().unwrap();
                let releases = std::mem::take(&mut state.refresh.as_mut().unwrap().releases);
                (state.revision, releases)
            };
            if releases.iter().any(Option::is_some) {
                drop(view);
                for released in releases.into_iter().flatten() {
                    // Cancellation drops the sender after releasing the lock.
                    let _ = released.await;
                }
                delay = FIRST_RETRY;
                continue;
            }

            let (database, _) = view.source.get().expect("registered mapping view");
            let sample = Self::read_embedded(
                database.clone(),
                #[cfg(test)]
                view.sample_steps.lock().unwrap().pop_front(),
            );
            drop(view);
            let result = sample.await;

            let Some(view) = weak.upgrade() else { return };
            let (keys, error) = match result {
                Ok(keys) => (Some(keys), None),
                Err(error) => (None, Some(error)),
            };
            let retry = error.as_ref().is_some_and(retry_mapping_read);
            let (attempted, next) = view.finish_refresh(revision, keys, retry);
            drop(view);
            if let Some(attempted) = attempted {
                let first = attempted.send_replace(revision) == 0;
                // A dropped writer doesn't drop the work, and an older
                // writer can be acknowledged by a coalesced newer attempt.
                if let Some(error) = error
                    && (first || !retry)
                {
                    tracing::warn!(%error, "local Account mapping view unavailable");
                }
            }
            match next {
                RefreshNext::Done => return,
                RefreshNext::WriterPending => continue,
                RefreshNext::Backoff => {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(MAX_RETRY);
                }
            }
        }
    }

    async fn read_embedded(
        database: Database,
        #[cfg(test)] step: Option<MappingSampleStep>,
    ) -> Result<BTreeMap<String, AccountKey>> {
        #[cfg(test)]
        if let Some(step) = &step {
            step.before_read()?;
        }
        // Read the working cut with live Account authority, not a cached
        // verdict from the delegated identity in the handle.
        let result = local_db::WorkingSet::read(&database).await;
        #[cfg(test)]
        if let Some(step) = step {
            step.after_read().await;
        }
        Ok(compose(PrivateState::default(), result?).keys)
    }

    /// Settle the current revision, or leave a newer sample to the worker.
    fn finish_refresh(
        &self,
        revision: u64,
        keys: Option<BTreeMap<String, AccountKey>>,
        retry: bool,
    ) -> (Option<watch::Sender<u64>>, RefreshNext) {
        let mut state = self.state.write().unwrap();
        let refresh = state.refresh.as_ref().unwrap();
        if state.fence > revision {
            let next = if refresh.releases.iter().any(Option::is_some) {
                RefreshNext::WriterPending
            } else {
                RefreshNext::Backoff
            };
            return (None, next);
        }
        let attempted = refresh.attempted.clone();
        if state.revision != revision && keys.is_some() {
            // A successful authorized read started after the latest fence.
            // Keep that sample rather than racing every subsequent reader.
            state.refresh = None;
            return (Some(attempted), RefreshNext::Done);
        }
        state.revision += 1;
        state.keys = keys;
        let next = if retry {
            RefreshNext::Backoff
        } else {
            state.refresh = None;
            RefreshNext::Done
        };
        (Some(attempted), next)
    }

    async fn refresh(&self) -> Result<()> {
        let (database, scope) = self.source.get().ok_or_else(invalid_state)?;
        let Some(scope) = scope.upgrade() else {
            return Ok(());
        };
        let instance = database.instance()?;
        for _ in 0..MAPPING_VIEW_ATTEMPTS {
            let revision = self.revision();
            let result = async {
                scope.require_live(&instance)?;
                let public = local_db::WorkingSet::read(database).await?;
                scope.require_live(&instance)?;
                Ok(public)
            }
            .await;
            match result {
                Ok(public) => {
                    if self.publish(
                        revision,
                        Some(compose(PrivateState::default(), public).keys),
                    ) {
                        return Ok(());
                    }
                }
                Err(error) => {
                    if self.publish(revision, None) {
                        return Err(error);
                    }
                }
            }
        }
        Err(super::AccountError::LocalStateContended.into())
    }
}

fn retry_mapping_read(error: &Error) -> bool {
    use crate::{auth::AuthError, backend::BackendError, state::StateError};

    match error {
        Error::Io(_) | Error::State(StateError::Refused | StateError::UnavailableHistory) => true,
        Error::Backend(error) => match error.as_ref() {
            BackendError::FileIo { .. } => true,
            #[cfg(any(feature = "sqlite", feature = "postgres"))]
            BackendError::SqlxError { .. } => true,
            _ => false,
        },
        Error::Auth(error) => match error.as_ref() {
            AuthError::DelegatedTreeLoadFailed { source, .. } => retry_mapping_read(source),
            AuthError::DelegatedTreeUnsynced { .. } => true,
            _ => false,
        },
        _ => false,
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalAccountState {
    pub credentials: Option<super::KeyStorage>,
    pub keys: BTreeMap<String, AccountKey>,
    pub last_login: Option<i64>,
    pub databases: BTreeMap<String, TrackedDatabase>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, super::TrackedIdentity>,
    /// Set when `keys` comes from a working set shared with other logins, so
    /// it can describe keys this login does not hold. Never serialized.
    #[serde(skip)]
    pub shared_keys: bool,
}

/// Login-private custody on managed storage: a native record, never an Entry.
/// Unlike [`LocalAccountState`] it has no public rows, so a client that
/// predates managed storage can neither parse it nor write its old format
/// over it: the server validates this exact shape.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateState {
    format: PrivateFormat,
    credentials: Option<super::KeyStorage>,
    last_login: Option<i64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
enum PrivateFormat {
    #[default]
    V1,
}

fn record_name(login_id: &str) -> String {
    format!("account-state:{login_id}")
}

fn private_record_name(login_id: &str) -> String {
    format!("account-credentials:{login_id}")
}

fn invalid_state() -> crate::Error {
    super::AccountError::InvalidLocalState.into()
}

/// Whose local state an operation addresses, and with which authority the
/// shared working set may be opened on managed storage.
pub(crate) struct LocalScope {
    pub login_id: String,
    pub account_id: ID,
    /// The login's proved Account signer. Without it, managed working state
    /// is readable only through the Instance's device grant and not writable.
    signer: Option<AccountSigner>,
    format: tokio::sync::OnceCell<LocalAccountStateFormat>,
    local_db: tokio::sync::OnceCell<Database>,
    #[cfg(all(unix, feature = "service"))]
    proof_epoch: Option<u64>,
}

/// Sharing is separate from the immutable target signer. A managed handle
/// has a non-owning share capability so it cannot keep a login key alive
/// after logout. Native sharing still needs only the login locator.
#[derive(Clone, Debug)]
pub(crate) enum LocalShareScope {
    Native(Arc<LocalScope>),
    Managed(Weak<LocalScope>),
}

impl LocalShareScope {
    pub(crate) fn upgrade(&self) -> Option<Arc<LocalScope>> {
        match self {
            Self::Native(scope) => Some(scope.clone()),
            Self::Managed(scope) => scope.upgrade(),
        }
    }
}

impl std::fmt::Debug for LocalScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalScope")
            .field("login_id", &self.login_id)
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl LocalScope {
    pub(super) fn sharing(self: &Arc<Self>) -> LocalShareScope {
        if self.local_db.get().is_some() {
            LocalShareScope::Managed(Arc::downgrade(self))
        } else {
            LocalShareScope::Native(Arc::new(Self::background(&self.login_id, &self.account_id)))
        }
    }

    /// A registered session's scope, holding its proved login signer.
    pub(crate) fn session(
        login_id: &str,
        signer: AccountSigner,
        _proof_epoch: Option<u64>,
    ) -> Self {
        Self {
            login_id: login_id.to_owned(),
            account_id: signer.account_id().clone(),
            signer: Some(signer),
            format: tokio::sync::OnceCell::new(),
            local_db: tokio::sync::OnceCell::new(),
            #[cfg(all(unix, feature = "service"))]
            proof_epoch: _proof_epoch,
        }
    }

    /// A scope for background reconciliation without any unlocked key.
    pub(crate) fn background(login_id: &str, account_id: &ID) -> Self {
        Self {
            login_id: login_id.to_owned(),
            account_id: account_id.clone(),
            signer: None,
            format: tokio::sync::OnceCell::new(),
            local_db: tokio::sync::OnceCell::new(),
            #[cfg(all(unix, feature = "service"))]
            proof_epoch: None,
        }
    }

    pub(super) fn require_live(&self, _instance: &Instance) -> Result<()> {
        #[cfg(all(unix, feature = "service"))]
        if self.format.get() == Some(&LocalAccountStateFormat::Managed)
            && let Some(connection) = _instance.remote_connection()
            && (self.proof_epoch.is_none() || connection.proof_epoch() != self.proof_epoch)
        {
            return Err(super::AccountError::LocalStateUnavailable {
                reason: "registered login proof has ended".to_owned(),
            }
            .into());
        }
        Ok(())
    }

    /// The working-set database: opened (and on first use provisioned) with
    /// the login signer, or read-only through the device grant.
    async fn working_database(&self, instance: &Instance, write: bool) -> Result<Database> {
        // A cold initializer can prepare and sign a genesis. Keep that
        // transaction frame out of native readers and cached-scope callers.
        if let Some(database) = self.local_db.get() {
            return Ok(database.clone());
        }
        Box::pin(self.local_db.get_or_try_init(|| async {
            match &self.signer {
                Some(signer) => local_db::open_or_provision(instance, signer).await,
                None if write => Err(super::AccountError::LocalStateUnavailable {
                    reason: "writing needs the login's signer".to_owned(),
                }
                .into()),
                None => {
                    let unavailable = |reason: String| -> crate::Error {
                        super::AccountError::LocalStateUnavailable { reason }.into()
                    };
                    let device = AccountSigner::new(
                        self.account_id.clone(),
                        instance.signing_key()?.clone(),
                    );
                    // A missing device grant or binding is an unavailable read,
                    // never empty state.
                    local_db::open_existing(instance, &device)
                        .await
                        .map_err(|error| unavailable(error.to_string()))?
                        .ok_or_else(|| {
                            unavailable("no local Account state database is bound yet".to_owned())
                        })
                }
            }
        }))
        .await
        .cloned()
    }

    pub(super) async fn managed_database(&self, instance: &Instance) -> Result<Option<Database>> {
        match self.format(instance).await? {
            LocalAccountStateFormat::Native => Ok(None),
            LocalAccountStateFormat::Managed => {
                self.working_database(instance, false).await.map(Some)
            }
        }
    }
}

/// The local Account state format of the store this Instance writes to,
/// fixed for the life of a store. Connected clients ask the daemon for their
/// proved login, without guessing a format when the request fails.
async fn format(instance: &Instance) -> Result<LocalAccountStateFormat> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return Ok(match connection.local_account_storage().await? {
            crate::service::protocol::LocalAccountStateStorage::Native => {
                LocalAccountStateFormat::Native
            }
            crate::service::protocol::LocalAccountStateStorage::Managed { .. } => {
                LocalAccountStateFormat::Managed
            }
        });
    }
    instance
        .require_local_engine()?
        .local_account_state_format()
        .await
}

impl LocalScope {
    async fn format(&self, instance: &Instance) -> Result<LocalAccountStateFormat> {
        let format = *self.format.get_or_try_init(|| format(instance)).await?;
        // Native reads keep the existing per-login checks and wire errors.
        // Only managed views need to retire on replacement of this proof.
        self.require_live(instance)?;
        Ok(format)
    }
}

/// The login's native record: the whole state on native storage, only the
/// private credential record on managed storage. A connected client reaches
/// the same record through its proved login on the daemon.
pub(crate) async fn read_raw(instance: &Instance, login_id: &str) -> Result<Option<Vec<u8>>> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return connection.local_account_state(login_id).await;
    }
    let engine = instance.require_local_engine()?;
    let name = match engine.local_account_state_format().await? {
        LocalAccountStateFormat::Native => record_name(login_id),
        LocalAccountStateFormat::Managed => private_record_name(login_id),
    };
    engine.local_account_record(&name).await
}

pub(crate) async fn exchange_raw(
    instance: &Instance,
    login_id: &str,
    expected: Option<&[u8]>,
    value: &[u8],
) -> Result<bool> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return connection
            .exchange_local_account_state(login_id, expected, value)
            .await;
    }
    // Refuse malformed state before enabling a durable writer. No old DAG data
    // is imported or deleted; missing native state starts empty. Each format
    // accepts only its own shape, which also fences old clients of a daemon.
    let engine = instance.require_local_engine()?;
    let name = match engine.local_account_state_format().await? {
        LocalAccountStateFormat::Native => {
            let _: LocalAccountState =
                serde_json::from_slice(value).map_err(|_| invalid_state())?;
            record_name(login_id)
        }
        LocalAccountStateFormat::Managed => {
            let _: PrivateState = serde_json::from_slice(value).map_err(|_| {
                crate::Error::from(super::AccountError::NativeLocalStateOnManagedStorage)
            })?;
            private_record_name(login_id)
        }
    };
    engine
        .compare_exchange_local_account_record(&name, expected, value)
        .await
}

fn parse<T: for<'de> Deserialize<'de> + Default>(bytes: Option<&[u8]>) -> Result<T> {
    match bytes {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| invalid_state()),
        None => Ok(T::default()),
    }
}

fn compose(private: PrivateState, public: local_db::WorkingSet) -> LocalAccountState {
    let mut keys: BTreeMap<String, AccountKey> = public
        .keys
        .into_iter()
        .map(|(id, row)| {
            let key = AccountKey {
                key_id: row.key_id,
                display_name: row.display_name,
                created_at: row.created_at,
                last_used: row.last_used,
                is_default: row.is_default,
                database_sigkeys: Default::default(),
            };
            (id, key)
        })
        .collect();
    for mapping in public.mappings.into_values() {
        // A mapping for a key without a description row is inert.
        if let Some(key) = keys.get_mut(&mapping.key_id.to_string()) {
            key.database_sigkeys
                .insert(mapping.database_id, mapping.sigkey);
        }
    }
    LocalAccountState {
        credentials: private.credentials,
        keys,
        last_login: private.last_login,
        databases: public.databases,
        identities: public.identities,
        shared_keys: true,
    }
}

fn split(state: &LocalAccountState) -> Result<(PrivateState, local_db::WorkingSet)> {
    // Extensible native properties have no shared-data classification.
    // Refuse rather than copy opaque values into immutable history.
    if state
        .databases
        .values()
        .any(|row| !row.sync_settings.properties.is_empty())
        || state
            .identities
            .values()
            .any(|row| !row.sync_settings.properties.is_empty())
    {
        return Err(super::AccountError::UnclassifiedLocalProperties.into());
    }
    let mut public = local_db::WorkingSet {
        databases: state.databases.clone(),
        identities: state.identities.clone(),
        ..Default::default()
    };
    for (id, key) in &state.keys {
        public.keys.insert(id.clone(), description_row(key));
        for (database_id, sigkey) in &key.database_sigkeys {
            public.mappings.insert(
                local_db::mapping_row_key(database_id, &key.key_id),
                local_db::MappingRow {
                    database_id: database_id.clone(),
                    key_id: key.key_id.clone(),
                    sigkey: sigkey.clone(),
                },
            );
        }
    }
    let private = PrivateState {
        format: PrivateFormat::V1,
        credentials: state.credentials.clone(),
        last_login: state.last_login,
    };
    Ok((private, public))
}

fn description_row(key: &AccountKey) -> local_db::KeyRow {
    local_db::KeyRow {
        key_id: key.key_id.clone(),
        display_name: key.display_name.clone(),
        created_at: key.created_at,
        last_used: key.last_used,
        is_default: key.is_default,
    }
}

pub(crate) async fn read(instance: &Instance, scope: &LocalScope) -> Result<LocalAccountState> {
    scope.require_live(instance)?;
    let raw = read_raw(instance, &scope.login_id).await?;
    let state = match scope.format(instance).await? {
        LocalAccountStateFormat::Native => parse(raw.as_deref()),
        LocalAccountStateFormat::Managed => {
            let private: PrivateState = parse(raw.as_deref())?;
            let database = scope.working_database(instance, false).await?;
            Ok(compose(
                private,
                Box::pin(local_db::WorkingSet::read(&database)).await?,
            ))
        }
    }?;
    scope.require_live(instance)?;
    Ok(state)
}

/// Retry against the observed bytes, so independent sessions do not lose each
/// other's keys, mappings or preferences. The closure only edits local data and
/// may run more than once; network operations and key generation stay outside.
///
/// On managed storage the private record keeps the same compare-and-exchange.
/// Public rows are written afterwards, in one signed commit of only the rows
/// this edit changed, so edits of independent rows from other logins merge.
pub(crate) async fn update(
    instance: &Instance,
    scope: &LocalScope,
    mut edit: impl FnMut(&mut LocalAccountState) -> Result<()>,
) -> Result<LocalAccountState> {
    let managed = scope.format(instance).await? == LocalAccountStateFormat::Managed;
    for _ in 0..EDIT_ATTEMPTS {
        scope.require_live(instance)?;
        let before = read_raw(instance, &scope.login_id).await?;
        if !managed {
            let mut state: LocalAccountState = parse(before.as_deref())?;
            edit(&mut state)?;
            let bytes = serde_json::to_vec(&state).map_err(|_| invalid_state())?;
            if exchange_raw(instance, &scope.login_id, before.as_deref(), &bytes).await? {
                return Ok(state);
            }
            continue;
        }
        let private: PrivateState = parse(before.as_deref())?;
        let (database, snapshot) = managed_write_basis(instance, scope).await?;
        let public = local_db::WorkingSet::read_at(&database, &snapshot).await?;
        let mut state = compose(private.clone(), public.clone());
        edit(&mut state)?;
        let (next_private, mut next_public) = split(&state)?;
        // Compose omits mappings without descriptions. Preserve those rows
        // when a description is repaired, or when editing unrelated state.
        for (id, mapping) in &public.mappings {
            if !public.keys.contains_key(&mapping.key_id.to_string()) {
                next_public
                    .mappings
                    .entry(id.clone())
                    .or_insert_with(|| mapping.clone());
            }
        }
        let public_changed = next_public != public;
        // Commit private custody first. Never replay the edit closure after
        // that write succeeded: it can describe a non-repeatable key import.
        let bytes = serde_json::to_vec(&next_private).map_err(|_| invalid_state())?;
        let private_changed = serde_json::to_vec(&private).map_err(|_| invalid_state())? != bytes;
        if private_changed
            && !exchange_raw(instance, &scope.login_id, before.as_deref(), &bytes).await?
        {
            continue;
        }
        if public_changed {
            #[cfg(all(test, unix, feature = "service"))]
            tests::pause_edit(tests::EditPoint::BeforePublicWrite).await;
            match next_public
                .write_changes(&database, &snapshot, &public)
                .await
            {
                Err(error) if !private_changed && working_set_conflict(&error) => continue,
                Err(error) if private_changed => return Err(after_private_update(error)),
                result => result?,
            }
        }
        return Ok(compose(next_private, next_public));
    }
    Err(super::AccountError::LocalStateContended.into())
}

async fn managed_write_basis(
    instance: &Instance,
    scope: &LocalScope,
) -> Result<(Database, Snapshot)> {
    let bound = scope.working_database(instance, true).await?;
    let signer = scope.signer.as_ref().ok_or_else(invalid_state)?;
    // Parents may carry a newer Account proof floor than the cached signer.
    // Capture the working frontier first, then prove the signer against the
    // current Account tips. A later working-set advance is a write conflict.
    let snapshot = bound.local_account_snapshot().await?;
    #[cfg(all(test, unix, feature = "service"))]
    tests::pause_edit(tests::EditPoint::FirstObservation).await;
    let database = local_db::open_bound(instance, signer, bound.root_id()).await?;
    Ok((database, snapshot))
}

fn working_set_conflict(error: &Error) -> bool {
    matches!(error, Error::Transaction(error)
        if matches!(error.as_ref(), TransactionError::LocalAccountStateConflict))
}

fn after_private_update(source: Error) -> Error {
    // A sync failure after the signed commit leaves both custody and the
    // public description durable. Do not misreport it as missing metadata.
    if matches!(&source, Error::Account(error)
        if matches!(error.as_ref(), super::AccountError::LocalStateSyncPending { .. }))
    {
        return source;
    }
    partial_update(source)
}

pub(super) fn partial_update(source: Error) -> Error {
    super::AccountError::LocalStatePartiallyUpdated {
        source: Box::new(source),
    }
    .into()
}

/// Login and import can recover a description after a successful private CAS
/// and a definite public conflict. Never replay the edit or exchange private
/// bytes: the description alone is safe to insert against a new frontier.
pub(super) async fn recover_key_description(
    instance: &Instance,
    scope: &LocalScope,
    metadata: &AccountKey,
    error: Error,
) -> Result<LocalAccountState> {
    if !matches!(&error, Error::Account(error)
        if matches!(error.as_ref(), super::AccountError::LocalStatePartiallyUpdated { source }
            if working_set_conflict(source)))
    {
        return Err(error);
    }

    let key = metadata.key_id.to_string();
    let recover = async {
        for _ in 1..EDIT_ATTEMPTS {
            scope.require_live(instance)?;
            let (database, snapshot) = managed_write_basis(instance, scope).await?;
            let mut public = local_db::WorkingSet::read_at(&database, &snapshot).await?;
            if !public.keys.contains_key(&key) {
                let before = public.clone();
                public.keys.insert(key.clone(), description_row(metadata));
                match public.write_changes(&database, &snapshot, &before).await {
                    Err(error) if working_set_conflict(&error) => continue,
                    result => result?,
                }
            }
            let raw = read_raw(instance, &scope.login_id).await?;
            scope.require_live(instance)?;
            return Ok(compose(parse(raw.as_deref())?, public));
        }
        Err(super::AccountError::LocalStateContended.into())
    };
    recover.await.map_err(after_private_update)
}

impl LocalScope {
    /// Reconcile even if the requested edit changed no rows: the previous
    /// working-set commit may have succeeded without updating sync policy.
    pub(crate) async fn refresh_sync(&self, instance: &Instance) -> Result<()> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            // Native connected edits are already reconciled by the daemon's CAS.
            if self.format(instance).await? == LocalAccountStateFormat::Managed {
                connection
                    .reconcile_local_account_sync(
                        &self.login_id,
                        self.proof_epoch.ok_or_else(invalid_state)?,
                    )
                    .await?;
            }
            return Ok(());
        }
        if let Some(sync) = instance.sync() {
            match self.format(instance).await? {
                LocalAccountStateFormat::Native => {
                    Box::pin(sync.sync_account(&self.login_id, &self.account_id)).await?;
                }
                LocalAccountStateFormat::Managed => {
                    Box::pin(sync.sync_managed_account(&self.account_id)).await?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, unix, feature = "service"))]
mod tests {
    use super::*;
    use crate::{
        Database, NewAccount,
        account::{AccountCredentials, AccountInfo, AccountStatus, KeyStorage, SyncSettings},
        auth::{
            AuthKey, Permission,
            crypto::{generate_keypair, verify_entry_signature},
        },
        backend::database::InMemory,
        crdt::Doc,
        service::ServiceServer,
        store::DocStore,
    };
    use std::os::unix::fs::PermissionsExt;
    use tokio::sync::Notify;

    #[derive(Clone, Copy, PartialEq)]
    pub(super) enum EditPoint {
        FirstObservation,
        BeforePublicWrite,
    }

    tokio::task_local! {
        static EDIT_RACE: (std::cell::Cell<Option<EditPoint>>, Arc<Notify>, Arc<Notify>);
    }

    pub(super) async fn pause_edit(point: EditPoint) {
        if EDIT_RACE
            .try_with(|(pause, _, _)| pause.get() == Some(point) && pause.take().is_some())
            .unwrap_or(false)
        {
            EDIT_RACE.with(|(_, entered, _)| entered.notify_one());
            EDIT_RACE
                .with(|(_, _, resume)| resume.clone())
                .notified()
                .await;
        }
    }

    async fn race<T>(
        point: EditPoint,
        edit: impl std::future::Future<Output = Result<T>>,
        competing_edit: impl std::future::Future<Output = Result<()>>,
    ) -> Result<T> {
        let (result, competing_result) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                let entered = Arc::new(Notify::new());
                let resume = Arc::new(Notify::new());
                tokio::join!(
                    EDIT_RACE.scope(
                        (
                            std::cell::Cell::new(Some(point)),
                            entered.clone(),
                            resume.clone()
                        ),
                        edit
                    ),
                    async {
                        entered.notified().await;
                        let result = competing_edit.await;
                        resume.notify_one();
                        result
                    }
                )
            })
            .await
            .expect("competing edit did not reach and release the pause");
        competing_result?;
        result
    }

    async fn managed_aliases()
    -> Result<(Instance, AccountSigner, [crate::auth::crypto::PublicKey; 2])> {
        use crate::backend::BackendImpl;
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, _) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let owner = instance.login_account("owner", "").await?;
        let owner_key = owner.get_default_key()?;
        let signer = owner.acting_as(&owner_key, None)?;
        let mut keys = Vec::new();
        for name in ["left", "right"] {
            let (secret, key) = generate_keypair();
            let tx = owner.account().database().new_transaction().await?;
            tx.get_settings()?
                .set_auth_key(&key, AuthKey::active(None, Permission::Write(5)))
                .await?;
            tx.commit().await?;
            owner
                .admin()
                .await?
                .register_account_login(
                    owner.account().id(),
                    secret,
                    NewAccount::passwordless(name),
                )
                .await?;
            keys.push(key);
        }
        Ok((instance, signer, keys.try_into().unwrap()))
    }

    async fn with_clients<T>(
        server: &Instance,
        connected: bool,
        run: impl AsyncFnOnce(Instance, Instance) -> Result<T>,
    ) -> Result<T> {
        if !connected {
            return run(server.clone(), server.clone()).await;
        }
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("edit-race.sock");
        let service = ServiceServer::bind(server.clone(), &path).await?;
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        let endpoint = format!("unix://{}", path.display());
        let result = async {
            let left = Instance::connect(&endpoint).await?;
            let right = Instance::connect(&endpoint).await?;
            run(left, right).await
        }
        .await;
        drop(shutdown);
        task.await.unwrap()?;
        result
    }

    #[tokio::test]
    async fn managed_edit_race_first_logins_connected() -> Result<()> {
        let (server, signer, [left_key, right_key]) = managed_aliases().await?;
        with_clients(&server, true, async |left, right| {
            let left_user = race(
                EditPoint::BeforePublicWrite,
                Box::pin(left.login_account("left", "")),
                async {
                    let right_user = Box::pin(right.login_account("right", "")).await?;
                    assert_eq!(
                        right_user.list_keys()?.as_slice(),
                        std::slice::from_ref(&right_key)
                    );
                    Ok(())
                },
            )
            .await?;
            assert_eq!(
                left_user.list_keys()?.as_slice(),
                std::slice::from_ref(&left_key)
            );
            let working = local_db::open_existing(&server, &signer).await?.unwrap();
            let rows = local_db::WorkingSet::read(&working).await?;
            for key in [left_key, right_key] {
                assert_eq!(
                    rows.keys[&key.to_string()].display_name.as_deref(),
                    Some("Root Key")
                );
            }
            Ok(())
        })
        .await
    }

    async fn racing_imports_keep_winner_metadata(connected: bool) -> Result<()> {
        use crate::auth::SigKey;
        let (server, signer, [left_key, right_key]) = managed_aliases().await?;
        with_clients(&server, connected, async |left, right| {
            let mut left_user = Box::pin(left.login_account("left", "")).await?;
            let mut right_user = Box::pin(right.login_account("right", "")).await?;
            let (secret, key) = generate_keypair();
            let target = ID::from_bytes("imported-key-mapping");
            let sigkey = SigKey::from_name("winner");
            let imported = race(
                EditPoint::BeforePublicWrite,
                left_user.import_private_key(secret.clone(), Some("loser")),
                async {
                    right_user
                        .import_private_key(secret, Some("winner"))
                        .await?;
                    right_user.map_key(&key, &target, sigkey.clone()).await
                },
            )
            .await?;
            assert_eq!(imported, key);
            let working = local_db::open_existing(&server, &signer).await?.unwrap();
            let rows = local_db::WorkingSet::read(&working).await?;
            assert_eq!(
                rows.keys[&key.to_string()].display_name.as_deref(),
                Some("winner")
            );
            assert_eq!(
                rows.mappings[&local_db::mapping_row_key(&target, &key)].sigkey,
                Some(sigkey)
            );
            assert!(left_user.list_keys()?.contains(&key));
            assert!(right_user.list_keys()?.contains(&key));
            assert_eq!(left_user.key_display_name(&key), Some("winner"));
            drop((left_user, right_user));
            for (client, login, login_key) in
                [(left, "left", left_key), (right, "right", right_key)]
            {
                let keys = Box::pin(client.login_account(login, ""))
                    .await?
                    .list_keys()?;
                assert_eq!(keys.len(), 2);
                assert!(keys.contains(&login_key) && keys.contains(&key));
            }
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn managed_edit_race_imports_embedded() -> Result<()> {
        Box::pin(racing_imports_keep_winner_metadata(false)).await
    }

    #[tokio::test]
    async fn managed_edit_race_imports_connected() -> Result<()> {
        Box::pin(racing_imports_keep_winner_metadata(true)).await
    }

    #[tokio::test]
    async fn managed_edit_race_advanced_proof_floor() -> Result<()> {
        use crate::auth::SigKey;
        let (instance, signer, [left_key, right_key]) = managed_aliases().await?;
        let mut left = Box::pin(instance.login_account("left", "")).await?;
        let mut right = Box::pin(instance.login_account("right", "")).await?;
        let owner = Box::pin(instance.login_account("owner", "")).await?;
        let mut floor = None;
        let mut parent = None;
        let left_target = ID::from_bytes("left-target");
        let right_target = ID::from_bytes("right-target");
        let working = local_db::open_existing(&instance, &signer).await?.unwrap();
        race(
            EditPoint::FirstObservation,
            left.map_key(&left_key, &left_target, SigKey::from_pubkey(&left_key)),
            async {
                owner.set_reference("races", "floor", &right_target).await?;
                floor = Some(owner.account().database().snapshot().await?);
                right
                    .map_key(&right_key, &right_target, SigKey::from_pubkey(&right_key))
                    .await?;
                parent = Some(working.snapshot().await?);
                Ok(())
            },
        )
        .await?;
        let snapshot = working.snapshot().await?;
        let [tip] = snapshot.tips() else {
            panic!("expected one final tip")
        };
        let entry = working.get_entry(tip).await?;
        assert_eq!(entry.parents()?, parent.unwrap().tips());
        assert!(matches!(&entry.auth().key, SigKey::Delegation { path, .. }
            if path[0].tips.as_slice() == floor.unwrap().tips()));
        let rows = local_db::WorkingSet::read(&working).await?;
        assert!(
            rows.mappings
                .contains_key(&local_db::mapping_row_key(&left_target, &left_key))
        );
        assert!(
            rows.mappings
                .contains_key(&local_db::mapping_row_key(&right_target, &right_key))
        );
        Ok(())
    }

    async fn two_installations(connected: bool, managed: bool) -> Result<()> {
        use crate::backend::BackendImpl;
        let first_backend = InMemory::new();
        let second_backend = InMemory::new();
        if managed {
            first_backend.activate_managed_local_account_state().await?;
            second_backend
                .activate_managed_local_account_state()
                .await?;
        }
        let (first_server, _) = Instance::create_backend(
            Box::new(first_backend),
            NewAccount::with_password("device-one", "first-password"),
        )
        .await?;
        let (second_server, _) = Instance::create_backend(
            Box::new(second_backend),
            NewAccount::passwordless("second-admin"),
        )
        .await?;
        let mut first = first_server
            .login_account("device-one", "first-password")
            .await?;
        let a = first.get_default_key()?;
        let (b_secret, b) = generate_keypair();
        let account = first.account().database().clone();
        let target = first.create_database(Doc::new(), &a).await?;
        for database in [&account, &target] {
            database
                .with_transaction(|tx| {
                    let b = b.clone();
                    async move {
                        tx.get_settings()?
                            .set_auth_key(
                                &b,
                                AuthKey::active(Some("second-device"), Permission::Admin(0)),
                            )
                            .await
                    }
                })
                .await?;
        }
        first.set_reference("app", "root", target.root_id()).await?;
        // Preloaded, independently authorized enrollment fixture. Use the real
        // remote-ingest/verification path, not copied private credentials or
        // synthetic Verified labels. Enrollment UX belongs to its own API.
        for database in [&account, &target] {
            let entries = first_server
                .require_local_engine()?
                .get_tree(database.root_id())
                .await?;
            second_server
                .put_remote_entries(database.root_id(), entries)
                .await?;
            assert_eq!(
                Database::open(&second_server, database.root_id())
                    .await?
                    .with_key(b_secret.clone())
                    .snapshot()
                    .await?,
                database.snapshot().await?
            );
        }
        let info = AccountInfo {
            username: "device-two".to_owned(),
            account_id: account.root_id().clone(),
            credentials: AccountCredentials {
                root_key_id: b.clone(),
                bundle: KeyStorage::seal(account.root_id(), &[b_secret], "second-password")?,
            },
            created_at: second_server.clock().now_secs(),
            status: AccountStatus::Active,
        };
        let second_login = uuid::Uuid::new_v4().to_string();
        super::super::local_logins::register(&second_server, &second_login, &info).await?;
        first_server.enable_sync().await?;
        second_server.enable_sync().await?;
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let mut shutdowns = Vec::new();
        let mut tasks = Vec::new();
        let mut first_client = first_server.clone();
        let mut second_client = second_server.clone();
        if connected {
            for (server, name, client) in [
                (&first_server, "first.sock", &mut first_client),
                (&second_server, "second.sock", &mut second_client),
            ] {
                let path = dir.path().join(name);
                let service = ServiceServer::bind(server.clone(), &path).await?;
                let (shutdown, rx) = tokio::sync::watch::channel(());
                tasks.push(tokio::spawn(service.run(rx)));
                shutdowns.push(shutdown);
                *client = Instance::connect(format!("unix://{}", path.display())).await?;
            }
        }
        let mut first = first_client
            .login_account("device-one", "first-password")
            .await?;
        let mut second = second_client
            .login_account("device-two", "second-password")
            .await?;
        assert_eq!(first.account().id(), second.account().id());
        if managed {
            let first_root = local_db::local_bound_root(&first_server, first.account().id())
                .await?
                .unwrap();
            let second_root = local_db::local_bound_root(&second_server, second.account().id())
                .await?
                .unwrap();
            assert_ne!(first_root, second_root);
        }
        assert_eq!(first.list_keys()?, vec![a.clone()]);
        assert_eq!(second.list_keys()?, vec![b.clone()]);
        assert!(second.get_signing_key(&a).is_err());
        assert!(first.get_signing_key(&b).is_err());
        assert_eq!(
            second.reference("app", "root").await?,
            Some(target.root_id().clone())
        );
        assert!(
            second.open_reference("app", "root").await.is_err(),
            "discovery activated a local signer mapping"
        );
        first
            .track_database(target.root_id(), &a, SyncSettings::enabled())
            .await?;
        second
            .track_database(target.root_id(), &b, SyncSettings::disabled())
            .await?;
        assert!(first.is_sync_enabled(target.root_id()).await?);
        assert!(!second.is_sync_enabled(target.root_id()).await?);
        for (user, expected) in [(&first, &a), (&second, &b)] {
            let database = user.open_reference("app", "root").await?.unwrap();
            let tx = database.new_transaction().await?;
            tx.get_store::<DocStore>("data")
                .await?
                .set(user.username(), "written")
                .await?;
            let id = tx.commit().await?;
            verify_entry_signature(&database.get_entry(id).await?, expected)?;
        }
        first.logout()?;
        second.logout()?;
        let first = first_client
            .login_account("device-one", "first-password")
            .await?;
        let second = second_client
            .login_account("device-two", "second-password")
            .await?;
        assert!(first.is_sync_enabled(target.root_id()).await?);
        assert!(!second.is_sync_enabled(target.root_id()).await?);
        assert_eq!(second.get_default_key()?, b);
        for server in [&first_server, &second_server] {
            for entry in server
                .require_local_engine()?
                .get_tree(account.root_id())
                .await?
            {
                assert!(!entry.in_subtree("keys"));
                assert!(!entry.in_subtree("databases"));
            }
        }
        drop(first);
        drop(second);
        drop(first_client);
        drop(second_client);
        drop(shutdowns);
        for task in tasks {
            task.await.unwrap()?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn two_installations_keep_distinct_signers_and_local_activation_embedded() -> Result<()> {
        two_installations(false, false).await
    }
    #[tokio::test]
    async fn two_installations_keep_distinct_signers_and_local_activation_connected() -> Result<()>
    {
        two_installations(true, false).await
    }

    #[tokio::test]
    async fn managed_two_installations_keep_distinct_signers_and_local_activation_connected()
    -> Result<()> {
        two_installations(true, true).await
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn managed_watches_retire_on_replacement_and_drop() -> Result<()> {
        use crate::{backend::BackendImpl, service::client};
        use std::time::Duration;

        client::set_idle_grace_window_for_test(Duration::from_millis(20));
        client::set_sweep_interval_for_test(Duration::from_millis(5));
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (server, admin) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        admin
            .admin()
            .await?
            .create_account(NewAccount::passwordless("other"))
            .await?;
        let account = admin.account().id().clone();
        let working = local_db::local_bound_root(&server, &account)
            .await?
            .unwrap();
        let counts = || {
            [
                server.write_callback_count(&account),
                server.write_callback_count(&working),
            ]
        };
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("watches.sock");
        let service = ServiceServer::bind(server.clone(), &path).await?;
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        let url = format!("unix://{}", path.display());
        let client = Instance::connect(&url).await?;
        let peer = Instance::connect(&url).await?;
        let retained = peer.login_account("owner", "").await?;
        let old = client.login_account("owner", "").await?;
        assert_eq!(counts(), [2, 2]);
        for _ in 0..8 {
            old.databases().await?;
        }
        let replacement = client.login_account("other", "").await?;
        let wait_for = async |expected| {
            tokio::time::timeout(Duration::from_secs(5), async {
                while counts() != expected {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("expected {expected:?}, got {:?}", counts()));
        };
        wait_for([1, 1]).await;
        assert!(old.databases().await.is_err());
        retained.databases().await?;
        assert_eq!(peer.write_callback_count(&account), 1);
        drop(retained);
        wait_for([0, 0]).await;
        assert!(peer.remote_connection().unwrap().proof_epoch().is_some());
        replacement.databases().await?;
        drop(shutdown);
        task.await.unwrap()?;
        Ok(())
    }

    #[tokio::test]
    async fn managed_scope_uses_the_proof_that_established_it() -> Result<()> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("proof.sock");
        let service = ServiceServer::bind(instance, &path).await?;
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        let client = Instance::connect(format!("unix://{}", path.display())).await?;
        let connection = client.remote_connection().unwrap();

        let (login_id, info, unlocked, first_proof) = connection.trusted_login("owner", "").await?;
        let signer = AccountSigner::new(
            info.account_id,
            unlocked.signer(&info.credentials.root_key_id)?,
        );
        // Establish another proof for the same account and key before the first
        // login constructs its scope. No timing or database operation is needed.
        let (_, _, _, replacement_proof) = connection.trusted_login("owner", "").await?;
        let current = LocalScope::session(&login_id, signer.clone(), Some(replacement_proof));
        let stale = LocalScope::session(&login_id, signer.clone(), Some(first_proof));
        let native = LocalScope::session(&login_id, signer, Some(first_proof));
        current
            .format
            .set(LocalAccountStateFormat::Managed)
            .unwrap();
        stale.format.set(LocalAccountStateFormat::Managed).unwrap();
        native.format.set(LocalAccountStateFormat::Native).unwrap();

        current.require_live(&client)?;
        native.require_live(&client)?;
        let result = stale.require_live(&client);
        drop(client);
        drop(shutdown);
        task.await.unwrap()?;

        assert!(
            matches!(
                result,
                Err(crate::Error::Account(error))
                    if matches!(*error, super::super::AccountError::LocalStateUnavailable { .. })
            ),
            "a managed scope constructed late must not inherit the replacement proof"
        );
        Ok(())
    }

    /// Managed storage neither reads nor writes native per-login state, for
    /// embedded and connected clients alike. A store holding a legacy record
    /// still logs in through the private record and the local database, and
    /// a client that predates managed storage can neither parse the private
    /// record nor write its old format over it.
    #[tokio::test]
    async fn managed_storage_ignores_and_fences_native_account_state() -> Result<()> {
        let (instance, session) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("native-owner"),
        )
        .await?;
        let login_id = session.login_id().to_owned();
        drop(session);
        let engine = instance.require_local_engine()?;
        let before = engine.local_account_record(&record_name(&login_id)).await?;
        let legacy = before
            .clone()
            .expect("positive control: native state exists");
        // Disposable fixture: flag a populated store to model managed storage
        // holding a legacy record. Real activation refuses non-fresh storage.
        engine
            .as_any()
            .downcast_ref::<InMemory>()
            .unwrap()
            .inner
            .write()
            .unwrap()
            .managed_account_state = true;
        let fenced =
            |error: &crate::Error| error.to_string().contains("managed local Account state");

        let embedded = instance.login_account("native-owner", "").await?;
        assert_eq!(embedded.list_keys()?.len(), 1);
        drop(embedded);
        assert!(fenced(
            &exchange_raw(&instance, &login_id, None, &legacy)
                .await
                .unwrap_err()
        ));

        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let path = dir.path().join("managed.sock");
        let service = ServiceServer::bind(instance.clone(), &path).await?;
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        let client = Instance::connect(format!("unix://{}", path.display())).await?;
        let connected = client.login_account("native-owner", "").await?;
        assert_eq!(connected.list_keys()?.len(), 1);
        let connection = client.remote_connection().unwrap();
        let private = connection.local_account_state(&login_id).await?.unwrap();
        assert!(
            serde_json::from_slice::<LocalAccountState>(&private).is_err(),
            "an old client must not parse the private record as native state"
        );
        let error = connection
            .exchange_local_account_state(&login_id, Some(&private), &legacy)
            .await
            .expect_err("the daemon must refuse the native format on managed storage");
        assert!(fenced(&error), "{error}");
        drop(connected);
        drop(client);
        drop(shutdown);
        task.await.unwrap()?;

        assert_eq!(
            engine.local_account_record(&record_name(&login_id)).await?,
            before,
            "native record unchanged"
        );
        Ok(())
    }
}
