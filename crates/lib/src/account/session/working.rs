//! Registered logins only. The directory identifies the login and
//! wraps its first key. Later custody changes must never touch the shared DAG.

use super::*;
use crate::{
    account::{
        AccountSigner, KeyStorage, UnlockedCredentials,
        local_db::{fixture, rows},
    },
    instance::WriteCallback,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Custody {
    credentials: KeyStorage,
    last_login: i64,
}

async fn custody(
    _working: &Working,
    instance: &Instance,
    login: &str,
    initial: Option<&KeyStorage>,
    mut edit: impl FnMut(&mut KeyStorage) -> Result<UnlockedCredentials>,
) -> Result<UnlockedCredentials> {
    #[cfg(all(unix, feature = "service"))]
    let connection = instance.remote_connection();
    #[cfg(all(unix, feature = "service"))]
    let _guard = if let Some(conn) = &connection {
        Some(conn.admit_login(_working.proof()?).await?)
    } else {
        None
    };
    loop {
        let before = local_state::read_raw(instance, login).await?;
        let mut record: Custody = match &before {
            Some(bytes) => {
                serde_json::from_slice(bytes).map_err(|_| AccountError::InvalidLocalState)?
            }
            None => Custody {
                credentials: initial.ok_or(AccountError::InvalidLocalState)?.clone(),
                last_login: 0,
            },
        };
        if initial.is_some() {
            record.last_login = instance.clock().now_secs();
        }
        let unlocked = edit(&mut record.credentials)?;
        if local_state::exchange_raw(
            instance,
            login,
            before.as_deref(),
            &serde_json::to_vec(&record)?,
        )
        .await?
        {
            return Ok(unlocked);
        }
    }
}

/// Only the login owns this capability. Database handles and the two tree
/// registrations borrow it weakly. No session lock is held across a commit:
/// publication calls back into the writer as well as other logins.
pub(crate) struct Working {
    signer: AccountSigner,
    #[cfg(all(unix, feature = "service"))]
    remote: Option<RemoteView>,
    view: Arc<RwLock<KeyView>>,
    // Serialize readers, never writers. A late failing read cannot wipe out
    // a newer successful fill, and cancellation releases the reader slot.
    pub(super) sampling: tokio::sync::Mutex<()>,
    #[cfg(test)]
    pub(super) after_sample: tokio::sync::Mutex<Option<Arc<tokio::sync::Barrier>>>,
}

/// A refresh in flight may keep Working alive, but cannot extend the login.
pub(crate) struct Binding {
    pub(crate) state: Arc<Working>,
    _callbacks: std::sync::Mutex<Option<[WriteCallback; 2]>>,
}

#[cfg(all(unix, feature = "service"))]
struct RemoteView {
    proof: std::sync::Weak<LoginProof>,
    root: ID,
    dirty: tokio::sync::mpsc::Sender<()>,
}

/// Exactly one socket authentication owns the proof. A replacement (even
/// with the same key) ends the binding, not independently keyed databases.
#[cfg(all(unix, feature = "service"))]
#[derive(Debug, Default)]
pub(crate) struct LoginProof(std::sync::Mutex<std::sync::Weak<Binding>>);

#[cfg(all(unix, feature = "service"))]
impl Drop for LoginProof {
    fn drop(&mut self) {
        if let Some(binding) = self.0.get_mut().unwrap().upgrade() {
            binding._callbacks.lock().unwrap().take();
            binding.state.invalidate(binding.state.signer.account_id());
        }
    }
}

fn retryable(error: &Error) -> bool {
    error.is_conflict() || error.is_io_error() || matches!(error, Error::Backend(_))
}

// A busy proof or a superseded cut requires a new transaction. Never
// replay an edit, and don't spin while another writer holds the proof.
async fn retry_read<F>(mut read: impl FnMut() -> F) -> Result<LocalAccountState>
where
    F: Future<Output = Result<LocalAccountState>>,
{
    for delay in [1, 4, 16] {
        match read().await {
            Err(error) if error.is_conflict() => {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            result => return result,
        }
    }
    read().await
}

impl Working {
    #[cfg(all(unix, feature = "service"))]
    pub(crate) fn notify(&self) {
        if let Some(remote) = &self.remote {
            // Fence even consecutive hints before scheduling any socket I/O.
            self.invalidate(self.signer.account_id());
            let _ = remote.dirty.try_send(());
        }
    }

    #[cfg(all(unix, feature = "service"))]
    pub(crate) fn proof(&self) -> Result<&std::sync::Weak<LoginProof>> {
        self.remote
            .as_ref()
            .map(|view| &view.proof)
            .ok_or_else(|| AccountError::InvalidLocalState.into())
    }

    async fn login_database(&self, instance: &Instance) -> Result<(Database, Permission)> {
        #[cfg(all(unix, feature = "service"))]
        if self.remote.is_some() {
            let (db, _, permission) = self.open(instance).await?;
            return Ok((db, permission));
        }
        let db = fixture::provision(instance, &self.signer).await?;
        let permission = db.current_permission().await?;
        Ok((db, permission))
    }

    fn check_login(&self) -> Result<()> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(remote) = &self.remote
            && remote.proof.strong_count() == 0
        {
            return Err(AccountError::InvalidLocalState.into());
        }
        Ok(())
    }

    async fn open(&self, instance: &Instance) -> Result<(Database, crate::Snapshot, Permission)> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(remote) = &self.remote {
            self.check_login()?;
            return fixture::connected(instance, &self.signer, &remote.root).await;
        }
        fixture::open(instance, &self.signer).await
    }

    async fn transaction(&self, instance: &Instance) -> Result<Transaction> {
        let (db, cut, _) = self.open(instance).await?;
        db.new_transaction_at(&cut).await
    }

    pub(crate) fn invalidate(&self, tree: &ID) {
        let mut view = self.view.write().expect("key view lock poisoned");
        view.revision += 1;
        if tree == self.signer.account_id() {
            view.keys = None;
        }
    }

    // A refresh may itself read a Database snapshot and trigger verification.
    // Erase this edge of the publication -> verification future cycle.
    pub(crate) fn refresh<'a>(
        self: &'a Arc<Self>,
        instance: &'a Instance,
    ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(self.refresh_view(instance))
    }

    async fn refresh_view(self: &Arc<Self>, instance: &Instance) {
        let Err(error) = self.inventory(instance).await else {
            return;
        };
        if !retryable(&error) {
            return;
        }
        let revision = self.revision();
        // Only a failed sample needs work beyond acknowledgement. Do not
        // keep the login or Instance alive, or race a newer successful fill.
        let weak = Arc::downgrade(self);
        let instance = instance.downgrade();
        tokio::spawn(async move {
            for delay in [10, 50, 250, 1000] {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                let (Some(view), Some(instance)) = (weak.upgrade(), instance.upgrade()) else {
                    return;
                };
                let _reader = view.sampling.lock().await;
                if view.revision() != revision
                    || view
                        .view
                        .read()
                        .expect("key view lock poisoned")
                        .keys
                        .is_some()
                {
                    return;
                }
                match view.sample(&instance, revision).await {
                    Err(error) if retryable(&error) => continue,
                    _ => return,
                }
            }
            tracing::warn!("Account mappings unavailable; retry with an inventory read");
        });
    }

    fn revision(&self) -> u64 {
        self.view.read().expect("key view lock poisoned").revision
    }

    pub(crate) async fn inventory(&self, instance: &Instance) -> Result<LocalAccountState> {
        let _reader = self.sampling.lock().await;
        // Keep the reader slot across retries: even if a later write fences
        // every sample, no newer fill can be erased on exhaustion.
        let result = retry_read(|| self.sample(instance, self.revision())).await;
        if result.is_err() {
            self.view.write().expect("key view lock poisoned").keys = None;
        }
        result
    }

    async fn sample(&self, instance: &Instance, revision: u64) -> Result<LocalAccountState> {
        let tx = self.transaction(instance).await?;
        let sample = rows::inventory(&tx).await?;
        #[cfg(test)]
        if let Some(pause) = self.after_sample.lock().await.take() {
            pause.wait().await;
            pause.wait().await;
        }
        self.finish_sample(revision, sample)
    }

    pub(super) fn finish_sample(
        &self,
        revision: u64,
        sample: LocalAccountState,
    ) -> Result<LocalAccountState> {
        let mut view = self.view.write().expect("key view lock poisoned");
        // A failed or slow sample must not undo an intervening invalidation or
        // newer inventory. Neither a mapping nor its absence proves target Auth.
        self.check_login()?;
        if revision != view.revision {
            return Err(crate::transaction::TransactionError::LocalAccountStateConflict.into());
        }
        view.keys = Some(sample.keys.clone());
        Ok(sample)
    }

    pub(crate) async fn update(
        &self,
        instance: &Instance,
        edit: impl FnOnce(&mut LocalAccountState) -> Result<()>,
    ) -> Result<LocalAccountState> {
        let (db, cut, permission) = self.open(instance).await?;
        if !permission.can_write() {
            return Err(AccountError::InsufficientPermissions.into());
        }
        let tx = db.new_transaction_at(&cut).await?;
        let before = rows::inventory(&tx).await?;
        let mut after = before.clone();
        edit(&mut after)?;
        if rows::stage(&tx, &before, &after).await? {
            self.check_login()?;
            tx.commit().await?;
            #[cfg(all(unix, feature = "service"))]
            if self.remote.is_some() {
                self.inventory(instance).await?;
            }
        }
        Ok(after)
    }

    /// Only retry insertion of missing descriptions. A new parent or proof
    /// requires a new transaction, never another key import or custody write.
    async fn describe(
        &self,
        instance: &Instance,
        keys: &[AccountKey],
    ) -> Result<LocalAccountState> {
        let mut retries = 3;
        loop {
            let result = self
                .update(instance, |state| {
                    for key in keys {
                        state
                            .keys
                            .entry(key.key_id.to_string())
                            .or_insert_with(|| key.clone());
                    }
                    Ok(())
                })
                .await;
            match result {
                Err(error) if error.is_conflict() && retries > 0 => {
                    retries -= 1;
                    tokio::task::yield_now().await;
                }
                result => return result,
            }
        }
    }
}

fn descriptions(credentials: &UnlockedCredentials, info: &AccountInfo) -> Vec<AccountKey> {
    credentials
        .key_ids()
        .into_iter()
        .map(|key_id| {
            let is_default = key_id == info.credentials.root_key_id;
            AccountKey {
                key_id,
                is_default,
                display_name: is_default.then(|| "Root Key".into()),
                created_at: info.created_at,
                last_used: None,
                database_sigkeys: HashMap::new(),
            }
        })
        .collect()
}

fn manager(
    credentials: UnlockedCredentials,
    mut held: Vec<AccountKey>,
    state: &LocalAccountState,
) -> Result<AccountKeyManager> {
    for key in &mut held {
        if let Some(description) = state.keys.get(&key.key_id.to_string()) {
            *key = AccountKey {
                is_default: key.is_default,
                ..description.clone()
            };
        }
    }
    AccountKeyManager::new(credentials, held)
}

impl AccountSession {
    pub(crate) async fn working_login(
        instance: &Instance,
        login: &str,
        info: &AccountInfo,
        unlocked: UnlockedCredentials,
        account: Database,
        signer: AccountSigner,
        #[cfg(all(unix, feature = "service"))] remote: Option<(std::sync::Weak<LoginProof>, ID)>,
    ) -> Result<Self> {
        #[cfg(all(unix, feature = "service"))]
        let (dirty, mut changes) = tokio::sync::mpsc::channel(1);
        let working = Arc::new(Working {
            signer,
            #[cfg(all(unix, feature = "service"))]
            remote: remote.map(|(proof, root)| RemoteView { proof, root, dirty }),
            view: Default::default(),
            sampling: Default::default(),
            #[cfg(test)]
            after_sample: Default::default(),
        });
        let (db, permission) = working.login_database(instance).await?;
        let current = custody(
            &working,
            instance,
            login,
            Some(&info.credentials.bundle),
            |storage| {
                let current = unlocked.unlock_storage(storage)?;
                current.signer(&info.credentials.root_key_id)?;
                Ok(current)
            },
        )
        .await?;
        let callbacks = [
            instance.observe_account(&account, &working).await?,
            instance.observe_account(&db, &working).await?,
        ];
        let held = descriptions(&current, info);
        if permission.can_write() {
            working.describe(instance, &held).await?;
        }
        let state = working.inventory(instance).await?;
        let keys = manager(current, held, &state)?;
        let mut session = Self::new(
            login.to_owned(),
            info.clone(),
            account,
            instance.clone(),
            keys,
        );
        session.key_view = working.view.clone();
        let binding = Arc::new(Binding {
            state: working,
            _callbacks: std::sync::Mutex::new(Some(callbacks)),
        });
        #[cfg(all(unix, feature = "service"))]
        if let Some(remote) = &binding.state.remote {
            let proof = remote
                .proof
                .upgrade()
                .ok_or(AccountError::InvalidLocalState)?;
            let weak = Arc::downgrade(&binding);
            *proof.0.lock().unwrap() = weak.clone();
            let instance = instance.downgrade();
            // Dropping a watch prevents the next sample but does not abort an
            // admitted frame (which would retire unrelated FIFO callers).
            tokio::spawn(async move {
                while changes.recv().await.is_some() {
                    let Some(state) = weak.upgrade().map(|b| b.state.clone()) else {
                        break;
                    };
                    let Some(instance) = instance.upgrade() else {
                        break;
                    };
                    if tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        state.refresh(&instance),
                    )
                    .await
                    .is_err()
                    {
                        tracing::warn!(
                            "Connected mapping refresh timed out; retry with an inventory read"
                        );
                    }
                }
            });
        }
        session.working = Some(binding);
        Ok(session)
    }

    pub(super) async fn import_working(
        &mut self,
        private: crate::auth::PrivateKey,
        metadata: AccountKey,
    ) -> Result<PublicKey> {
        let info = self
            .account_info
            .as_ref()
            .ok_or(AccountError::InvalidLocalState)?;
        let working = &self
            .working
            .as_ref()
            .ok_or(AccountError::InvalidLocalState)?
            .state;
        let current = custody(working, &self.instance, &self.login_id, None, |storage| {
            let mut current = self.key_manager.unlock_storage(storage)?;
            current.add_key(private.clone())?;
            *storage = current.storage()?;
            Ok(current)
        })
        .await?;
        // Install the durable key before any further await. If the public
        // write fails or the caller cancels, existing names and the actual
        // held key are still available, not just the login anchor.
        let held = descriptions(&current, info)
            .into_iter()
            .map(|key| {
                self.key_manager
                    .get_key_metadata(&key.key_id)
                    .cloned()
                    .unwrap_or(key)
            })
            .collect();
        self.key_manager = AccountKeyManager::new(current, held)?;
        let id = metadata.key_id.clone();
        self.repair_key_metadata(&id, metadata.display_name.as_deref())
            .await
            .map_err(|source| AccountError::KeyMetadataIncomplete {
                key_id: id.to_string(),
                source: Box::new(source),
            })?;
        Ok(id)
    }

    /// Complete only the public half of a partial import. The private fixture
    /// has no external repair API; a writable login also repairs missing rows.
    pub(super) async fn repair_key_metadata(
        &mut self,
        key: &PublicKey,
        name: Option<&str>,
    ) -> Result<()> {
        let mut metadata = self
            .key_manager
            .get_key_metadata(key)
            .cloned()
            .ok_or_else(|| AccountError::KeyNotFound {
                key_id: key.to_string(),
            })?;
        metadata.database_sigkeys.clear();
        metadata.display_name = name.map(str::to_owned);
        metadata.created_at = self.instance.clock().now_secs();
        let binding = self
            .working
            .as_ref()
            .ok_or(AccountError::InvalidLocalState)?;
        let mut state = binding.state.describe(&self.instance, &[metadata]).await?;
        let mut actual = state
            .keys
            .remove(&key.to_string())
            .ok_or(AccountError::InvalidLocalState)?;
        actual.is_default = self.get_default_key()? == *key;
        self.key_manager.add_key(actual)
    }

    pub(super) async fn mapping_state(
        &self,
        target: &ID,
        held: &[PublicKey],
    ) -> Result<LocalAccountState> {
        let Some(working) = &self.working else {
            return self.read_local_state().await;
        };
        retry_read(|| async {
            let tx = working.state.transaction(&self.instance).await?;
            let rows = rows::probe(&tx, target, held).await?;
            working.state.check_login()?;
            Ok(rows)
        })
        .await
    }
}
