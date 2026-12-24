//! Offline conversion of a frozen installation, never an attached primary.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use super::{LocalAccountState, invalid_state};
use crate::{
    ID, Instance, Result,
    account::{
        AccountError, AccountKeyManager, AccountSigner, AccountStatus,
        local_db::{
            fixture,
            rows::{self, Rows},
        },
        local_logins,
        session::Custody,
    },
    backend::database::InMemory,
};

fn held(account: &ID, reason: &'static str) -> crate::Error {
    AccountError::OfflineRestoreHeld {
        account_id: account.clone(),
        reason,
    }
    .into()
}

#[derive(Default)]
struct Group {
    signers: Vec<AccountSigner>,
    rows: Rows,
}

impl Group {
    async fn publish(self, instance: &Instance, account: &ID) -> Result<()> {
        let mut admin = None;
        for signer in self.signers {
            let handle = signer.open_account(instance).await?;
            if handle.database().current_permission().await?.can_admin() {
                admin = Some(signer);
            }
        }
        let admin = admin.ok_or_else(|| held(account, "no active Account admin"))?;
        fixture::provision(instance, &admin).await?;
        let tx = fixture::transaction(instance, &admin).await?;
        if Rows::stage(&tx, Rows::default(), self.rows.clone()).await? {
            tx.commit().await?;
        }
        let check = fixture::transaction(instance, &admin).await?;
        if Rows::try_from(&rows::inventory(&check).await?)? != self.rows {
            return Err(held(account, "working-state readback differs"));
        }
        Ok(())
    }
}

impl InMemory {
    /// Prepare a separate managed image from this installation's trusted native
    /// JSON backup (revision 3 or 4). Both images contain device secrets. Keep
    /// them protected and offline; never run both copies of one device.
    ///
    /// Supply each local login's password (empty for passwordless). Unavailable
    /// logins, unsupported rows, conflicts or cancellation yield no replacement.
    /// Does not install the result, open a file, log in or start sync.
    pub async fn prepare_managed_account_restore(
        snapshot: &[u8],
        mut password_for: impl FnMut(&str) -> Result<Zeroizing<String>>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut candidate = Self::restore_candidate(snapshot)?;
        let aliases = local_logins::records_from(&candidate).await?;
        let records = &mut candidate.inner.get_mut().unwrap().local_accounts;
        if aliases.is_empty()
            || records
                .keys()
                .any(|k| !k.starts_with("login:") && !k.starts_with("account-state:"))
        {
            return Err(invalid_state());
        }
        let mut seen = BTreeSet::new();
        let mut groups = BTreeMap::<ID, Group>::new();
        for (login, info) in aliases {
            let id = &info.account_id;
            if !seen.insert(login.clone()) || info.status != AccountStatus::Active {
                return Err(held(id, "duplicate or inactive login"));
            }
            let anchor = info
                .credentials
                .unlock(id, &password_for(&info.username)?)?;
            let root = &info.credentials.root_key_id;
            let group = groups.entry(id.clone()).or_default();
            group
                .signers
                .push(AccountSigner::new(id.clone(), anchor.signer(root)?));
            let Some(bytes) = records.remove(&format!("account-state:{login}")) else {
                // Registration alone only creates a directory anchor.
                continue;
            };
            let state: LocalAccountState =
                serde_json::from_slice(&bytes).map_err(|_| invalid_state())?;
            // Native nested records can ignore unknown fields. Never sign a
            // lossy projection, even when the typed reader would accept it.
            let wire: serde_json::Value = serde_json::from_slice(&bytes)?;
            if wire["databases"] != serde_json::to_value(&state.databases)?
                || wire["keys"] != serde_json::to_value(&state.keys)?
                || (wire.get("identities").is_some()
                    && wire["identities"] != serde_json::to_value(&state.identities)?)
            {
                return Err(held(id, "unknown native fields"));
            }
            let rows =
                Rows::try_from(&state).map_err(|_| held(id, "unsupported native working state"))?;
            let custody = Custody {
                credentials: state.credentials.ok_or_else(invalid_state)?,
                last_login: state.last_login.ok_or_else(invalid_state)?,
            };
            let current = anchor.unlock_storage(&custody.credentials)?;
            current.signer(root)?;
            AccountKeyManager::new(current, state.keys.into_values().collect())?;
            group.rows.merge(id, rows)?;
            records.insert(
                format!("account-credentials:{login}"),
                serde_json::to_vec(&custody)?,
            );
        }
        if records.keys().any(|k| k.starts_with("account-state:")) {
            return Err(invalid_state()); // orphaned login state
        }

        let instance = Instance::open_backend(Box::new(candidate)).await?;
        for (account, group) in groups {
            group.publish(&instance, &account).await?;
        }
        let engine = instance.require_local_engine()?;
        if let Some(root) = engine
            .get_instance_metadata()
            .await?
            .and_then(|m| m.sync_db)
        {
            crate::sync::Sync::restore_activation(&instance, &root).await?;
        }
        let prepared = engine
            .as_any()
            .downcast_ref::<Self>()
            .ok_or_else(invalid_state)?;
        Ok(Zeroizing::new(serde_json::to_vec(prepared)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NewAccount,
        auth::{AuthKey, Permission, crypto::PrivateKey},
        crdt::Doc,
    };
    use serde_json::{Value, json};

    async fn prepare(image: &Value) -> Result<Zeroizing<Vec<u8>>> {
        InMemory::prepare_managed_account_restore(&serde_json::to_vec(image)?, |_| {
            Ok(Zeroizing::default())
        })
        .await
    }

    #[tokio::test]
    async fn offline_restore_holds_different_creation_times_for_one_root_key() -> Result<()> {
        use std::sync::Arc;

        let clock = Arc::new(crate::FixedClock::new(1_700_000_000_000));
        let _hold = clock.hold();
        let (source, owner) = Instance::create_backend_with_clock(
            Box::new(InMemory::new()),
            clock.clone(),
            NewAccount::passwordless("owner"),
        )
        .await?;
        clock.advance(10_000);
        let signer = owner.get_signing_key(&owner.get_default_key()?)?;
        owner
            .admin()
            .await?
            .register_account_login(
                owner.account().id(),
                signer,
                NewAccount::passwordless("later"),
            )
            .await?;
        source.login_account("later", "").await?;
        let engine = source.require_local_engine()?;
        let native = serde_json::to_value(engine.as_any().downcast_ref::<InMemory>().unwrap())?;
        assert!(
            matches!(prepare(&native).await, Err(crate::Error::Account(e))
            if matches!(*e, AccountError::OfflineRestoreHeld { ref account_id, reason: "conflicting working-state rows" }
                if account_id == owner.account().id()))
        );
        Ok(())
    }

    #[tokio::test]
    async fn offline_restore_requires_complete_active_directory_and_admin() -> Result<()> {
        let (source, mut owner) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let target = owner
            .create_database(Doc::new(), &owner.get_default_key()?)
            .await?;
        let writer = PrivateKey::generate();
        let tx = owner.account().database().new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(
                &writer.public_key(),
                AuthKey::active(None, Permission::Write(1)),
            )
            .await?;
        tx.commit().await?;
        owner
            .admin()
            .await?
            .register_account_login(
                owner.account().id(),
                writer,
                NewAccount::passwordless("writer"),
            )
            .await?;
        let engine = source.require_local_engine()?;
        let mut native = serde_json::to_value(engine.as_any().downcast_ref::<InMemory>().unwrap())?;
        native["_v"] = json!(3);
        native.as_object_mut().unwrap().remove("non_failed");
        // A never-used alias has no state yet. Its anchor still has to unlock.
        let output = prepare(&native).await?;
        let restored =
            Instance::open_backend(Box::new(serde_json::from_slice::<InMemory>(&output)?)).await?;
        restored.login_account("writer", "").await?;
        assert!(
            InMemory::prepare_managed_account_restore(&output, |_| Ok(Zeroizing::default()))
                .await
                .is_err()
        );

        let state = format!("account-state:{}", owner.login_id());
        let mut disabled = native.clone();
        let login = &mut disabled["local_accounts"]["login:writer"];
        let mut record: Value =
            serde_json::from_slice(&serde_json::from_value::<Vec<u8>>(login.take())?)?;
        record["info"]["status"] = json!("Disabled");
        *login = json!(serde_json::to_vec(&record)?);
        assert!(prepare(&disabled).await.is_err());

        let mut opaque = native.clone();
        let row = &mut opaque["local_accounts"][&state];
        let mut data: Value =
            serde_json::from_slice(&serde_json::from_value::<Vec<u8>>(row.take())?)?;
        data["databases"][target.root_id().to_string()]["sync_settings"]["properties"]["app"] =
            json!("private");
        *row = json!(serde_json::to_vec(&data)?);
        assert!(
            matches!(prepare(&opaque).await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::OfflineRestoreHeld { reason: "unsupported native working state", .. }))
        );

        native["local_accounts"]
            .as_object_mut()
            .unwrap()
            .remove("login:owner");
        assert!(
            matches!(prepare(&native).await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::InvalidLocalState))
        );
        native["local_accounts"]
            .as_object_mut()
            .unwrap()
            .remove(&state);
        assert!(
            matches!(prepare(&native).await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::OfflineRestoreHeld { reason: "no active Account admin", .. }))
        );
        Ok(())
    }
}
