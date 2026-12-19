//! Prepare a separate protected image, never a conversion of an attached primary.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{LocalAccountState, invalid_state, private_record_name, record_name, split};
use crate::{
    ID, Instance, Result,
    account::{
        AccountError, AccountKeyManager, AccountSigner, AccountStatus, local_db, local_logins,
    },
    backend::database::InMemory,
};

fn held(id: &ID, reason: &'static str) -> crate::Error {
    AccountError::OfflineRestoreHeld {
        account_id: id.clone(),
        reason,
    }
    .into()
}

fn combine<T: PartialEq>(
    id: &ID,
    into: &mut BTreeMap<String, T>,
    from: BTreeMap<String, T>,
) -> Result<()> {
    for (k, v) in from {
        match into.entry(k) {
            Entry::Occupied(e) if e.get() != &v => {
                return Err(held(id, "conflicting working-state rows"));
            }
            Entry::Occupied(_) => (),
            Entry::Vacant(e) => {
                e.insert(v);
            }
        }
    }
    Ok(())
}

/// Tolerant native readers may discard unknown fields. Do not publish a
/// lossy projection of an alias, or copy opaque application properties.
fn native_state(id: &ID, bytes: &[u8]) -> Result<LocalAccountState> {
    let bad = || held(id, "unrecognized or inconsistent native working state");
    let state: LocalAccountState = serde_json::from_slice(bytes).map_err(|_| bad())?;
    let wire: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| bad())?;
    if wire["keys"] != serde_json::to_value(&state.keys)?
        || wire["databases"] != serde_json::to_value(&state.databases)?
        || (wire.get("identities").is_some()
            && wire["identities"] != serde_json::to_value(&state.identities)?)
        || state
            .keys
            .iter()
            .any(|(k, row)| k != &row.key_id.to_string())
        || state
            .databases
            .iter()
            .any(|(k, row)| k != &row.database_id.to_string())
    {
        return Err(bad());
    }
    Ok(state)
}

impl InMemory {
    /// Prepare a managed restore image from a trusted, protected native JSON
    /// backup of the **same** installation. No file, active engine, service or
    /// network transport is opened. The caller keeps the immutable source.
    /// The returned bytes also contain private installation material: protect
    /// them separately from Entry exports. Installation is a separate offline
    /// operation; never run two installations from the same device identity.
    ///
    /// Each alias authenticates its own frozen directory anchor and current
    /// bundle. No key is rewrapped, added to another login or used as a device
    /// fallback. An unavailable alias, unknown field, conflicting public row
    /// or Account without a proved admin prevents any output image.
    pub async fn prepare_managed_account_restore(
        snapshot: &[u8],
        mut password_for: impl FnMut(&str) -> Result<Zeroizing<String>>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        #[derive(Deserialize)]
        struct Header {
            #[serde(rename = "_v")]
            revision: u8,
        }
        let header: Header = serde_json::from_slice(snapshot).map_err(|_| invalid_state())?;
        if !matches!(header.revision, 3 | 4) {
            return Err(invalid_state());
        }
        let mut candidate: Self = serde_json::from_slice(snapshot).map_err(|_| invalid_state())?;
        let aliases = local_logins::records_from(&candidate).await?;
        let inner = candidate.inner.get_mut().unwrap();
        if inner
            .local_accounts
            .keys()
            .any(|name| !name.starts_with("login:") && !name.starts_with("account-state:"))
        {
            return Err(invalid_state());
        }
        let mut ids = BTreeSet::new();
        let mut groups = BTreeMap::<ID, (local_db::WorkingSet, Vec<AccountSigner>)>::new();
        for (login_id, info) in aliases {
            let id = &info.account_id;
            if !ids.insert(login_id.clone()) {
                return Err(held(id, "duplicate login UUID"));
            }
            if info.status != AccountStatus::Active {
                return Err(held(id, "login is not active"));
            }
            let anchor = info
                .credentials
                .unlock(id, &password_for(&info.username)?)?;
            let root = &info.credentials.root_key_id;
            let (merged, signers) = groups.entry(id.clone()).or_default();
            signers.push(AccountSigner::new(id.clone(), anchor.signer(root)?));
            let Some(bytes) = inner.local_accounts.remove(&record_name(&login_id)) else {
                // Registered but never logged in: only its directory anchor exists.
                continue;
            };
            let state = native_state(id, &bytes)?;
            let current =
                anchor.unlock_storage(state.credentials.as_ref().ok_or_else(invalid_state)?)?;
            current.signer(root)?;
            AccountKeyManager::new(current, state.keys.values().cloned().collect())?;
            let (private, rows) =
                split(&state).map_err(|_| held(id, "unclassified local properties"))?;
            combine(id, &mut merged.keys, rows.keys)?;
            combine(id, &mut merged.mappings, rows.mappings)?;
            combine(id, &mut merged.databases, rows.databases)?;
            combine(id, &mut merged.identities, rows.identities)?;
            inner.local_accounts.insert(
                private_record_name(&login_id),
                serde_json::to_vec(&private)?,
            );
        }
        // Reject unmatched state and pre-existing managed bindings; never
        // silently drop an orphan or inherit a locator from another format.
        if groups.is_empty()
            || inner
                .local_accounts
                .keys()
                .any(|name| name.starts_with("account-state:"))
        {
            return Err(invalid_state());
        }
        inner.managed_account_state = true;
        let instance = Instance::open_backend(Box::new(candidate)).await?;
        let mut direct = Vec::new();
        for (id, (rows, signers)) in groups {
            direct.extend(
                rows.databases
                    .values()
                    .map(|row| (id.clone(), row.database_id.clone())),
            );
            let mut admin = None;
            for signer in signers {
                let account = signer.open_account(&instance).await?;
                if account.database().current_permission().await?.can_admin() {
                    admin = Some(signer);
                }
            }
            let admin = admin.ok_or_else(|| {
                held(
                    &id,
                    "no active Account admin to provision its working state",
                )
            })?;
            let database = local_db::open_or_provision(&instance, &admin).await?;
            let cut = database.local_account_snapshot().await?;
            rows.write_changes(&database, &cut, &local_db::WorkingSet::default())
                .await?;
            if local_db::WorkingSet::read(&database).await? != rows {
                return Err(held(&id, "signed working-state readback differs"));
            }
        }
        if let Some(sync_root) = instance
            .backend()
            .get_instance_metadata()
            .await?
            .and_then(|metadata| metadata.sync_db)
        {
            crate::sync::Sync::reconcile_account_restore(&instance, &sync_root, &direct).await?;
        }
        let engine = instance.require_local_engine()?;
        let backend = engine
            .as_any()
            .downcast_ref::<Self>()
            .ok_or_else(invalid_state)?;
        Ok(Zeroizing::new(serde_json::to_vec(backend)?))
    }
}
