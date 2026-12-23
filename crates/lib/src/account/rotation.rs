//! Offline login key rotation. The native receipt is not replicated.

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use super::{
    AccountError, AccountKey, UnlockedCredentials,
    local_logins::{self, LoginRecord},
    local_state::{self, LocalAccountState},
};
use crate::{
    Database, ID, Instance, Result,
    auth::{
        AuthKey, AuthSettings, SigKey,
        crypto::{PrivateKey, PublicKey},
        validation::permissions::resolve_identity_permission,
    },
    backend::LocalAccountRecordUpdate,
};

const JOURNAL: &str = "login-key-rotation:v1";

// One operation per installation. Keep the latest completed receipt to make
// a lost response distinguishable from a failed revocation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotation {
    username: String,
    login_id: String,
    account_id: ID,
    old: PublicKey,
    new: PublicKey,
    grant: AuthKey,
    complete: bool,
}

impl Rotation {
    fn matches(&self, login: &LoginRecord, old: &PublicKey) -> bool {
        self.username == login.info.username
            && self.login_id == login.login_id
            && self.account_id == login.info.account_id
            && self.old == *old
    }

    fn pending(&self) -> AccountError {
        AccountError::LoginRotationPending {
            username: self.username.clone(),
        }
    }
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| AccountError::InvalidLocalState.into())
}

async fn journal(instance: &Instance) -> Result<(Option<Vec<u8>>, Option<Rotation>)> {
    let bytes = instance
        .require_local_engine()?
        .local_account_record(JOURNAL)
        .await?;
    let rotation = bytes
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|_| AccountError::InvalidLocalState)?;
    Ok((bytes, rotation))
}

/// Call under a system tree lock or the outer creation admission lock so
/// a rotation cannot start between this check and the protected operation.
pub(crate) async fn require_idle(instance: &Instance) -> Result<()> {
    match journal(instance).await {
        Ok((_, Some(rotation))) if !rotation.complete => Err(rotation.pending().into()),
        Ok(_) => Ok(()),
        // Metadata-only engines cannot stage a rotation. Never hide a failed
        // read or malformed receipt on an engine that implements this store.
        Err(crate::Error::Backend(error))
            if matches!(
                *error,
                crate::backend::BackendError::LocalAccountStorageUnsupported
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn offline_guards(instance: &Instance) -> Result<(OwnedMutexGuard<()>, OwnedMutexGuard<()>)> {
    instance.require_local_engine()?;
    let users = instance
        .tree_lock(instance.users_db_id())
        .lock_owned()
        .await;
    instance.require_offline_login_rotation()?;
    let databases = instance
        .tree_lock(instance.databases_db_id())
        .lock_owned()
        .await;
    Ok((users, databases))
}

struct Login {
    record: LoginRecord,
    name: String,
    before: Vec<u8>,
    anchor: UnlockedCredentials,
}

impl Login {
    async fn read(instance: &Instance, username: &str, password: &str) -> Result<Self> {
        let name = format!("{}{username}", local_logins::PREFIX);
        let before = instance
            .require_local_engine()?
            .local_account_record(&name)
            .await?
            .ok_or_else(|| AccountError::AccountNotFound {
                username: username.to_owned(),
            })?;
        let record = local_logins::active_record(&before, username)?;
        let info = &record.info;
        let anchor = info.credentials.unlock(&info.account_id, password)?;
        anchor.signer(&info.credentials.root_key_id)?;
        Ok(Self {
            record,
            name,
            before,
            anchor,
        })
    }

    async fn state(
        &self,
        instance: &Instance,
    ) -> Result<(Option<Vec<u8>>, LocalAccountState, UnlockedCredentials)> {
        let before = local_state::read_raw(instance, &self.record.login_id).await?;
        let state: LocalAccountState = before
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|_| AccountError::InvalidLocalState)?
            .unwrap_or_default();
        let bundle = state
            .credentials
            .as_ref()
            .unwrap_or(&self.record.info.credentials.bundle);
        let unlocked = self.anchor.unlock_storage(bundle)?;
        Ok((before, state, unlocked))
    }
}

async fn check_scope(
    instance: &Instance,
    login: &LoginRecord,
    old: &PublicKey,
    new: &PublicKey,
) -> Result<()> {
    let backend = instance.require_local_engine()?;
    let metadata = backend
        .get_instance_metadata()
        .await?
        .ok_or(AccountError::InvalidLocalState)?;
    let system = [&metadata.users_db, &metadata.databases_db];
    if old == new
        || *old == metadata.id
        || *new == metadata.id
        || system.contains(&&login.info.account_id)
        || metadata.sync_db.as_ref() == Some(&login.info.account_id)
    {
        return Err(AccountError::LoginRotationUnsupported.into());
    }
    local_logins::visit_records(instance, |record| {
        let key = &record.info.credentials.root_key_id;
        if (record.login_id != login.login_id || record.info.username != login.info.username)
            && (record.login_id == login.login_id || key == old || key == new)
        {
            return Err(AccountError::LoginRotationUnsupported.into());
        }
        Ok(())
    })
    .await?;
    for root in system {
        let database = Database::open(instance, root).await?;
        let auth = database
            .auth_settings_at(&backend.verified_snapshot(root).await?)
            .await?;
        for key in [old, new] {
            if direct(&auth, key)?
                .is_some_and(|grant| grant.is_active() && grant.permissions().can_admin())
            {
                return Err(AccountError::LoginRotationUnsupported.into());
            }
        }
    }
    Ok(())
}

fn direct(auth: &AuthSettings, key: &PublicKey) -> Result<Option<AuthKey>> {
    match auth.get_key_by_pubkey(key) {
        Ok(grant) => Ok(Some(grant)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

fn metadata(
    instance: &Instance,
    key_id: PublicKey,
    display_name: &str,
    is_default: bool,
) -> AccountKey {
    AccountKey {
        key_id,
        display_name: Some(display_name.to_owned()),
        created_at: instance.clock().now_secs(),
        last_used: None,
        is_default,
        database_sigkeys: Default::default(),
    }
}

pub(crate) async fn stage(
    instance: &Instance,
    username: &str,
    password: &str,
    old: &PublicKey,
) -> Result<PublicKey> {
    let _admission = instance.rotation_admission().await;
    let _guards = offline_guards(instance).await?;
    let login = Login::read(instance, username, password).await?;
    let (journal_before, previous) = journal(instance).await?;
    if let Some(previous) = previous {
        if previous.matches(&login.record, old) {
            let anchor = &login.record.info.credentials.root_key_id;
            if anchor == &previous.new || (!previous.complete && anchor == old) {
                return Ok(previous.new);
            }
            return Err(AccountError::LoginRotationMismatch.into());
        }
        if !previous.complete {
            return Err(previous.pending().into());
        }
    }
    if login.record.info.credentials.root_key_id != *old {
        return Err(AccountError::LoginRotationMismatch.into());
    }

    let key = PrivateKey::generate();
    let new = key.public_key();
    check_scope(instance, &login.record, old, &new).await?;
    let backend = instance.require_local_engine()?;
    let root = &login.record.info.account_id;
    let _account = instance.tree_lock(root).lock_owned().await;
    let database = Database::open(instance, root).await?;
    let auth = database
        .auth_settings_at(&backend.verified_snapshot(root).await?)
        .await?;
    let grant = direct(&auth, old)?
        .filter(|grant| grant.is_active() && grant.permissions().can_admin())
        .ok_or(AccountError::LoginRotationUnsupported)?;
    if direct(&auth, &new)?.is_some() {
        return Err(AccountError::LoginRotationMismatch.into());
    }
    let (state_before, mut state, mut credentials) = login.state(instance).await?;
    credentials.signer(old)?;
    credentials.add_key(key)?;
    state.credentials = Some(credentials.storage()?);
    state
        .keys
        .entry(old.to_string())
        .or_insert_with(|| metadata(instance, old.clone(), "Root Key", true));
    state.keys.insert(
        new.to_string(),
        metadata(instance, new.clone(), "Login key", false),
    );
    let rotation = Rotation {
        username: username.to_owned(),
        login_id: login.record.login_id.clone(),
        account_id: root.clone(),
        old: old.clone(),
        new: new.clone(),
        grant,
        complete: false,
    };
    // Make the independently generated secret durable in the complete bundle
    // in the same transaction that publishes its explicit recovery binding.
    let written = backend
        .compare_exchange_local_account_records([
            LocalAccountRecordUpdate {
                name: JOURNAL,
                expected: journal_before.as_deref(),
                replacement: &encode(&rotation)?,
            },
            LocalAccountRecordUpdate {
                name: &local_state::record_name(&rotation.login_id),
                expected: state_before.as_deref(),
                replacement: &encode(&state)?,
            },
        ])
        .await?;
    if !written {
        return Err(AccountError::LoginMaintenanceConflict.into());
    }
    Ok(new)
}

pub(crate) async fn finish(
    instance: &Instance,
    username: &str,
    password: &str,
    old: &PublicKey,
    new: &PublicKey,
) -> Result<()> {
    let _guards = offline_guards(instance).await?;
    // Registration, password changes and system grants cannot change scope
    // under these guards. Recheck Account Auth at every durable boundary.
    for step in 0..4 {
        if advance(instance, username, password, old, new, step == 0).await? {
            return Ok(());
        }
    }
    Err(AccountError::LoginRotationMismatch.into())
}

// Each call crosses at most one durable boundary. A commit can fail after
// persistence; the next call always decides from current verified Auth and
// native anchor, not from a remembered step number.
async fn advance(
    instance: &Instance,
    username: &str,
    password: &str,
    old: &PublicKey,
    new: &PublicKey,
    first_step: bool,
) -> Result<bool> {
    let mut login = Login::read(instance, username, password).await?;
    let (journal_before, rotation) = journal(instance).await?;
    let mut rotation = rotation
        .filter(|r| r.matches(&login.record, old) && r.new == *new)
        .ok_or(AccountError::LoginRotationMismatch)?;
    let anchor = &login.record.info.credentials.root_key_id;
    let switched = anchor == new;
    if (!switched && anchor != old) || (rotation.complete && !switched) {
        return Err(AccountError::LoginRotationMismatch.into());
    }
    if rotation.complete {
        return Ok(true);
    }
    if first_step {
        check_scope(instance, &login.record, old, new).await?;
    }
    let backend = instance.require_local_engine()?;
    let guard = instance.tree_lock(&rotation.account_id).lock_owned().await;
    let database = Database::open(instance, &rotation.account_id).await?;
    let snapshot = backend.verified_snapshot(&rotation.account_id).await?;
    let (state_before, mut state, credentials) = login.state(instance).await?;
    let tx = database
        .with_key(credentials.signer(anchor)?)
        .new_transaction_at(&snapshot)
        .await?;
    let settings = tx.get_settings()?;
    let auth = settings.auth_snapshot().await?;
    let same_grant = |key: &AuthKey| {
        key.name() == rotation.grant.name() && key.permissions() == rotation.grant.permissions()
    };
    let old_grant = direct(&auth, old)?
        .filter(same_grant)
        .ok_or(AccountError::LoginRotationAuthConflict)?;
    if !switched && !old_grant.is_active() {
        return Err(AccountError::LoginRotationAuthConflict.into());
    }
    match direct(&auth, new)? {
        None if !switched => {
            settings.set_auth_key(new, rotation.grant).await?;
            tx.commit_under_tree_lock(guard).await?;
            return Ok(false);
        }
        Some(grant) if grant.is_active() && same_grant(&grant) => (),
        _ => return Err(AccountError::LoginRotationAuthConflict.into()),
    }
    // The exact direct identity's current grant was checked at the verified
    // frontier while holding the tree lock. Prove the replacement is in the
    // decrypted complete bundle before switching (not merely public metadata).
    credentials.signer(new)?;
    resolve_identity_permission(new, &SigKey::from_pubkey(new), &auth, None).await?;
    if !switched {
        login.record.info.credentials.root_key_id = new.clone();
        login.record.info.credentials.bundle = credentials.seal_login_anchor(new)?;
        if !state.keys.contains_key(&new.to_string()) {
            return Err(AccountError::InvalidLocalState.into());
        }
        for key in state.keys.values_mut() {
            key.is_default = key.key_id == *new;
        }
        let switched = backend
            .compare_exchange_local_account_records([
                LocalAccountRecordUpdate {
                    name: &login.name,
                    expected: Some(&login.before),
                    replacement: &encode(&login.record)?,
                },
                LocalAccountRecordUpdate {
                    name: &local_state::record_name(&rotation.login_id),
                    expected: state_before.as_deref(),
                    replacement: &encode(&state)?,
                },
            ])
            .await?;
        if !switched {
            return Err(AccountError::LoginMaintenanceConflict.into());
        }
        return Ok(false);
    }
    if old_grant.is_active() {
        settings.revoke_auth_key(old).await?;
        tx.commit_under_tree_lock(guard).await?;
        return Ok(false);
    }
    rotation.complete = true;
    if !backend
        .compare_exchange_local_account_record(
            JOURNAL,
            journal_before.as_deref(),
            &encode(&rotation)?,
        )
        .await?
    {
        return Err(AccountError::LoginMaintenanceConflict.into());
    }
    Ok(true)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::{NewAccount, account::AccountSigner, backend::database::SqlxBackend, crdt::Doc};

    #[tokio::test]
    async fn offline_login_rotation_resumes_at_each_durable_boundary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("disposable.db");
        let reopen = || async {
            Instance::open_backend(Box::new(SqlxBackend::open_sqlite(&path).await?)).await
        };
        let (instance, admin) = Instance::create_backend(
            Box::new(SqlxBackend::open_sqlite(&path).await?),
            NewAccount::passwordless("operator"),
        )
        .await?;
        let admin_key = admin.get_default_key()?;
        assert!(matches!(
            instance.stage_login_key_rotation("operator", "", &admin_key).await,
            Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationUnsupported)
        ));
        admin
            .admin()
            .await?
            .create_account(NewAccount::with_password("app", "first"))
            .await?;
        let mut app = instance.login_account("app", "first").await?;
        let old = app.get_default_key()?;
        let old_secret = app.get_signing_key(&old)?.clone();
        let extra = app.add_private_key(Some("unrelated")).await?;
        let root = app.account().id().clone();
        let login_id = app.login_id().to_owned();
        let target = app.create_database(Doc::new(), &old).await?;
        let target_id = target.root_id().clone();
        app.set_reference("agents", "one", &target_id).await?;
        let new = instance
            .stage_login_key_rotation("app", "first", &old)
            .await?;
        let backend = instance.require_local_engine()?;
        let roots = backend.all_roots().await?;
        assert!(
            matches!(admin.admin().await?.create_account(NewAccount::passwordless("blocked")).await,
            Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationPending { .. }))
        );
        assert_eq!(backend.all_roots().await?.len(), roots.len());
        drop((backend, instance, admin, app, target));

        let mut password = "first";
        for (step, expected_anchor) in [&old, &old, &new, &new].into_iter().enumerate() {
            let instance = reopen().await?;
            assert_eq!(
                instance
                    .stage_login_key_rotation("app", password, &old)
                    .await?,
                new
            );
            let app = instance.login_account("app", password).await?;
            assert_eq!(app.get_default_key()?, *expected_anchor);
            assert_eq!(app.login_id(), login_id);
            assert_eq!(app.account().id(), &root);
            assert_eq!(
                app.open_reference("agents", "one")
                    .await?
                    .unwrap()
                    .root_id(),
                &target_id
            );
            let admin = instance.login_account("operator", "").await?;
            let admin = admin.admin().await?;
            for denied in [
                admin.grant_instance_admin(&old).await,
                admin.grant_login_admin("app").await,
                instance.enable_sync().await,
            ] {
                assert!(
                    matches!(denied, Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationPending { .. }))
                );
            }
            #[cfg(all(unix, feature = "service"))]
            assert!(matches!(
                crate::service::ServiceServer::bind(instance.clone(), dir.path().join("blocked.sock")).await,
                Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationPending { .. })
            ));
            #[cfg(all(unix, feature = "service-read-v1"))]
            assert!(matches!(
                crate::service::read_v1::ReadServer::bind(instance.clone(), dir.path().join("read.sock")).await,
                Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationPending { .. })
            ));
            if expected_anchor == &old {
                assert!(matches!(
                    admin.register_account_login(&root, old_secret.clone(), NewAccount::passwordless("alias")).await,
                    Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationPending { .. })
                ));
            }
            assert!(matches!(
                instance.finish_login_key_rotation("app", password, &old, &extra).await,
                Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationMismatch)
            ));
            let auth = app.account().database().live_auth_settings().await?;
            assert_eq!(
                direct(&auth, &new)?.is_some_and(|grant| grant.is_active()),
                step > 0
            );
            assert_eq!(auth.get_key_by_pubkey(&old)?.is_active(), step < 3);
            if step == 1 {
                // A conflicting direct grant requires an authorized correction,
                // not a blind retry or deletion of the pending receipt.
                let db = Database::open(&instance, &root)
                    .await?
                    .with_key(old_secret.clone());
                let tx = db.new_transaction().await?;
                tx.get_settings()?
                    .rename_auth_key(&new, Some("conflict"))
                    .await?;
                tx.commit().await?;
                assert!(
                    matches!(instance.finish_login_key_rotation("app", password, &old, &new).await,
                    Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationAuthConflict))
                );
                assert!(require_idle(&instance).await.is_err());
                let tx = db.new_transaction().await?;
                tx.get_settings()?
                    .set_auth_key(&new, auth.get_key_by_pubkey(&old)?)
                    .await?;
                tx.commit().await?;
                instance
                    .change_login_password("app", password, "second")
                    .await?;
                assert!(instance.login_account("app", password).await.is_err());
                password = "second";
            }
            let _guards = offline_guards(&instance).await?;
            let done = advance(&instance, "app", password, &old, &new, true).await?;
            assert_eq!(done, step == 3);
        }

        let instance = reopen().await?;
        instance
            .finish_login_key_rotation("app", password, &old, &new)
            .await?;
        let denied = AccountSigner::new(root.clone(), old_secret)
            .open_account(&instance)
            .await;
        assert!(matches!(denied, Err(crate::Error::Auth(e))
            if matches!(e.as_ref(), crate::auth::AuthError::KeyNotFound { key_name } if key_name == &old.to_string())));
        let app = instance.login_account("app", password).await?;
        assert_eq!(app.account().id(), &root);
        assert_eq!(app.login_id(), login_id);
        assert_eq!(app.get_default_key()?, new);
        assert_eq!(app.list_keys()?.len(), 3);
        assert_eq!(app.get_signing_key(&extra)?.public_key(), extra);
        assert!(app.admin().await.is_err());
        app.set_reference("agents", "two", &target_id).await?;
        assert_eq!(
            app.open_reference("agents", "two")
                .await?
                .unwrap()
                .root_id(),
            &target_id
        );
        instance.enable_sync().await?;
        assert!(
            matches!(instance.stage_login_key_rotation("app", password, &new).await,
            Err(crate::Error::Account(e)) if matches!(*e, AccountError::LoginRotationRequiresOffline))
        );
        Ok(())
    }
}
