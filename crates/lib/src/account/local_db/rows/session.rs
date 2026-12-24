use super::*;
use crate::{
    Store, Transaction,
    account::{AccountKey, TrackedDatabase, TrackedIdentity, local_state::LocalAccountState},
    store::StoreError,
};

impl From<KeyRow> for AccountKey {
    fn from(row: KeyRow) -> Self {
        Self {
            key_id: row.key_id,
            display_name: row.display_name,
            created_at: row.created_at,
            last_used: row.last_used,
            is_default: false,
            database_sigkeys: HashMap::new(),
        }
    }
}

async fn scan<T>(
    tx: &Transaction,
    store: &str,
    mut visit: impl FnMut(String, T) -> Result<()>,
) -> Result<()>
where
    T: Serialize + DeserializeOwned + Clone + Send + Sync,
{
    // Admission fixes the schema. Load directly so observing an empty table
    // does not stage a registration.
    let table = Table::<T>::load(tx, store.to_owned()).await?;
    for (key, row) in table.search(|_| true).await? {
        validate_key(store, &key)?;
        visit(key, row)?;
    }
    Ok(())
}

pub(crate) async fn inventory(tx: &Transaction) -> Result<LocalAccountState> {
    let mut state = LocalAccountState::default();
    scan(tx, KEYS, |key, row: KeyRow| {
        require(key == row.key_id.to_string())?;
        state.keys.insert(key, row.into());
        Ok(())
    })
    .await?;
    scan(tx, SIGNER_MAPPINGS, |key, row: SignerMappingRow| {
        require(key == format!("{}:{}", row.database_id, row.key_id))?;
        row.validate()?;
        let key = row.key_id.to_string();
        // Leave orphan mappings inert and untouched. Adding a description
        // exposes them on the next read, without restaging those mappings.
        if let Some(description) = state.keys.get_mut(&key) {
            description
                .database_sigkeys
                .insert(row.database_id, row.sigkey);
        }
        Ok(())
    })
    .await?;
    scan(tx, TRACKED_DATABASES, |key, row: TrackedDatabaseRow| {
        require(key == row.database_id.to_string())?;
        state.databases.insert(
            key,
            TrackedDatabase {
                database_id: row.database_id,
                key_id: row.key_id,
                sync_settings: row.sync_settings.into(),
            },
        );
        Ok(())
    })
    .await?;
    scan(tx, TRACKED_IDENTITIES, |name, row: TrackedIdentityRow| {
        require(!row.root_id.is_empty())?;
        state.identities.insert(
            name,
            TrackedIdentity {
                root_id: row.root_id,
                status: row.status,
                key_id: row.key_id,
                requested_key_id: row.requested_key_id,
                requested_permission: row.requested_permission,
                sync_settings: row.sync_settings.into(),
            },
        );
        Ok(())
    })
    .await?;
    Ok(state)
}

/// Resolve only the target mappings for keys the caller actually holds.
/// Never use this partial inventory for staging or compatibility publication.
pub(crate) async fn probe(
    tx: &Transaction,
    target: &ID,
    held: &[PublicKey],
) -> Result<LocalAccountState> {
    require(!target.is_empty())?;
    let mut state = LocalAccountState::default();
    let table = Table::<SignerMappingRow>::load(tx, SIGNER_MAPPINGS.to_owned()).await?;
    let descriptions = Table::<KeyRow>::load(tx, KEYS.to_owned()).await?;
    for key in held {
        let row = match table.get(format!("{target}:{key}")).await {
            Ok(row) => row,
            Err(crate::Error::Store(err)) if matches!(*err, StoreError::KeyNotFound { .. }) => {
                continue;
            }
            Err(err) => return Err(err),
        };
        let mut description = match descriptions.get(key.to_string()).await {
            Ok(description) => AccountKey::from(description),
            Err(crate::Error::Store(err)) if matches!(*err, StoreError::KeyNotFound { .. }) => {
                continue;
            }
            Err(err) => return Err(err),
        };
        require(&row.database_id == target && &row.key_id == key && description.key_id == *key)?;
        row.validate()?;
        description
            .database_sigkeys
            .insert(row.database_id, row.sigkey);
        state.keys.insert(key.to_string(), description);
    }
    Ok(state)
}

impl TryFrom<&SyncSettings> for SyncRow {
    type Error = crate::Error;

    fn try_from(sync: &SyncSettings) -> Result<Self> {
        require(sync.properties.is_empty())?;
        Ok(Self {
            sync_enabled: sync.sync_enabled,
            sync_on_commit: sync.sync_on_commit,
            interval_seconds: sync
                .interval_seconds
                .map(|seconds| NonZeroU64::new(seconds).ok_or_else(invalid))
                .transpose()?,
        })
    }
}

#[derive(Default, Clone, PartialEq)]
pub(in crate::account) struct Rows {
    keys: BTreeMap<String, KeyRow>,
    mappings: BTreeMap<String, SignerMappingRow>,
    databases: BTreeMap<String, TrackedDatabaseRow>,
    identities: BTreeMap<String, TrackedIdentityRow>,
}

impl TryFrom<&LocalAccountState> for Rows {
    type Error = crate::Error;

    fn try_from(state: &LocalAccountState) -> Result<Self> {
        let mut rows = Self::default();
        for (key, description) in &state.keys {
            require(description.key_id.to_string() == *key)?;
            rows.keys.insert(
                key.clone(),
                KeyRow {
                    key_id: description.key_id.clone(),
                    display_name: description.display_name.clone(),
                    created_at: description.created_at,
                    last_used: description.last_used,
                },
            );
            rows.add_mappings(&description.key_id, &description.database_sigkeys)?;
        }
        for (key, db) in &state.databases {
            require(!db.database_id.is_empty() && db.database_id.to_string() == *key)?;
            rows.databases.insert(
                key.clone(),
                TrackedDatabaseRow {
                    database_id: db.database_id.clone(),
                    key_id: db.key_id.clone(),
                    sync_settings: (&db.sync_settings).try_into()?,
                },
            );
        }
        for (name, identity) in &state.identities {
            validate_key(TRACKED_IDENTITIES, name)?;
            require(!identity.root_id.is_empty())?;
            rows.identities.insert(
                name.clone(),
                TrackedIdentityRow {
                    root_id: identity.root_id.clone(),
                    status: identity.status.clone(),
                    key_id: identity.key_id.clone(),
                    requested_key_id: identity.requested_key_id.clone(),
                    requested_permission: identity.requested_permission,
                    sync_settings: (&identity.sync_settings).try_into()?,
                },
            );
        }
        Ok(rows)
    }
}

impl Rows {
    /// Combine aliases by table key. A single native key description can
    /// contain different, disjoint target mappings in different logins.
    pub(in crate::account) fn merge(&mut self, account: &ID, other: Self) -> Result<()> {
        fn merge<T: PartialEq>(
            account: &ID,
            rows: &mut BTreeMap<String, T>,
            incoming: BTreeMap<String, T>,
        ) -> Result<()> {
            for (key, row) in incoming {
                if rows.get(&key).is_some_and(|existing| existing != &row) {
                    return Err(AccountError::OfflineRestoreHeld {
                        account_id: account.clone(),
                        reason: "conflicting working-state rows",
                    }
                    .into());
                }
                rows.insert(key, row);
            }
            Ok(())
        }
        merge(account, &mut self.keys, other.keys)?;
        merge(account, &mut self.mappings, other.mappings)?;
        merge(account, &mut self.databases, other.databases)?;
        merge(account, &mut self.identities, other.identities)
    }

    fn add_mappings(
        &mut self,
        key: &PublicKey,
        mappings: &HashMap<ID, Option<SigKey>>,
    ) -> Result<()> {
        for (target, sigkey) in mappings {
            require(!target.is_empty())?;
            let row = SignerMappingRow {
                database_id: target.clone(),
                key_id: key.clone(),
                sigkey: sigkey.clone(),
            };
            row.validate()?;
            self.mappings.insert(format!("{target}:{key}"), row);
        }
        Ok(())
    }
}

async fn stage_table<T>(
    tx: &Transaction,
    store: &str,
    before: BTreeMap<String, T>,
    after: BTreeMap<String, T>,
) -> Result<bool>
where
    T: Serialize + DeserializeOwned + Clone + Send + Sync + PartialEq,
{
    if before == after {
        return Ok(false);
    }
    let table = tx.get_store::<Table<T>>(store).await?;
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        table.stage_delete(key)?;
    }
    for (key, row) in after {
        if before.get(&key) != Some(&row) {
            table.set(key, row).await?;
        }
    }
    Ok(true)
}

/// Stage from a full inventory of this transaction, not a filtered view or probe.
/// The caller must discard the transaction on error and authorize explicit
/// edits using the held credentials; persisted rows are not proof of custody.
pub(crate) async fn stage(
    tx: &Transaction,
    before: &LocalAccountState,
    after: &LocalAccountState,
) -> Result<bool> {
    // Validate both projections before registering or modifying any table.
    let before = Rows::try_from(before)?;
    let after = Rows::try_from(after)?;
    Rows::stage(tx, before, after).await
}

impl Rows {
    pub(in crate::account) async fn stage(
        tx: &Transaction,
        before: Self,
        after: Self,
    ) -> Result<bool> {
        let mut changed = stage_table(tx, KEYS, before.keys, after.keys).await?;
        changed |= stage_table(tx, SIGNER_MAPPINGS, before.mappings, after.mappings).await?;
        changed |= stage_table(tx, TRACKED_DATABASES, before.databases, after.databases).await?;
        changed |= stage_table(tx, TRACKED_IDENTITIES, before.identities, after.identities).await?;
        Ok(changed)
    }
}
