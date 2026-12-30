//! Native installation login directory. Nothing here is an Entry or sync input.
use super::{
    AccountCredentials, AccountError, AccountInfo, AccountSigner, AccountStatus, KeyStorage,
    local_state::{self, LocalAccountState},
};
use crate::{
    Database, ID, Instance, Result, auth::crypto::PrivateKey, backend::LocalAccountRecordUpdate,
};
use serde::{Deserialize, Serialize};

pub(super) const PREFIX: &str = "login:";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoginRecord {
    pub(super) login_id: String,
    pub(super) info: AccountInfo,
}

/// Wrap exactly one installation key for the ordinary login path.
pub(crate) async fn register_key(
    instance: &Instance,
    account_id: &ID,
    username: &str,
    password: &str,
    key: PrivateKey,
) -> Result<(String, AccountInfo)> {
    let info = AccountInfo {
        username: username.to_owned(),
        account_id: account_id.clone(),
        credentials: AccountCredentials {
            root_key_id: key.public_key(),
            bundle: KeyStorage::seal(account_id, &[key], password)?,
        },
        created_at: instance.clock().now_secs(),
        status: AccountStatus::Active,
    };
    let login_id = uuid::Uuid::new_v4().to_string();
    register(instance, &login_id, &info).await?;
    Ok((login_id, info))
}

pub(crate) async fn register(
    instance: &Instance,
    login_id: &str,
    info: &AccountInfo,
) -> Result<()> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return connection.register_local_account(login_id, info).await;
    }
    let _registration = instance
        .tree_lock(instance.users_db_id())
        .lock_owned()
        .await;
    super::rotation::require_idle(instance).await?;
    // Recheck at registration, not just when an admin first opens the Account.
    // An alias request begun before rotation cannot register the retired key.
    let backend = instance.require_local_engine()?;
    let account = Database::open(instance, &info.account_id).await?;
    let snapshot = backend.verified_snapshot(&info.account_id).await?;
    let direct = account.auth_settings_at(&snapshot).await?;
    if !direct
        .get_key_by_pubkey(&info.credentials.root_key_id)?
        .is_active()
    {
        return Err(AccountError::InsufficientPermissions.into());
    }
    let bytes = serde_json::to_vec(&LoginRecord {
        login_id: login_id.to_owned(),
        info: info.clone(),
    })
    .map_err(|_| AccountError::InvalidLocalState)?;
    if !backend
        .compare_exchange_local_account_record(&format!("{PREFIX}{}", info.username), None, &bytes)
        .await?
    {
        return Err(AccountError::LoginNameAlreadyExists {
            username: info.username.clone(),
        }
        .into());
    }
    Ok(())
}

pub(crate) async fn lookup(instance: &Instance, username: &str) -> Result<(String, AccountInfo)> {
    let bytes = instance
        .require_local_engine()?
        .local_account_record(&format!("{PREFIX}{username}"))
        .await?
        .ok_or_else(|| AccountError::AccountNotFound {
            username: username.to_owned(),
        })?;
    let record = active_record(&bytes, username)?;
    Ok((record.login_id, record.info))
}

pub(super) fn active_record(bytes: &[u8], username: &str) -> Result<LoginRecord> {
    let record: LoginRecord =
        serde_json::from_slice(bytes).map_err(|_| AccountError::InvalidLocalState)?;
    if record.info.username != username || record.login_id.is_empty() {
        return Err(AccountError::InvalidLocalState.into());
    }
    if record.info.status != AccountStatus::Active {
        return Err(AccountError::AccountDisabled {
            username: username.to_owned(),
        }
        .into());
    }
    Ok(record)
}

/// Change both encrypted envelopes or neither. Keeping the login ID and all
/// non-credential state intact also preserves local activation and key hints.
pub(crate) async fn change_password(
    instance: &Instance,
    username: &str,
    current: &str,
    replacement: &str,
) -> Result<()> {
    let backend = instance.require_local_engine()?;
    let _users = instance
        .tree_lock(instance.users_db_id())
        .lock_owned()
        .await;
    let name = format!("{PREFIX}{username}");
    let before = backend.local_account_record(&name).await?.ok_or_else(|| {
        AccountError::AccountNotFound {
            username: username.to_owned(),
        }
    })?;
    let mut record = active_record(&before, username)?;
    let info = &mut record.info;
    let unlocked = info.credentials.unlock(&info.account_id, current)?;
    let key = &info.credentials.root_key_id;
    AccountSigner::new(info.account_id.clone(), unlocked.signer(key)?)
        .open_account(instance)
        .await?;

    let state_name = local_state::record_name(&record.login_id);
    let state_before = backend.local_account_record(&state_name).await?;
    let mut state: LocalAccountState = match &state_before {
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| AccountError::InvalidLocalState)?
        }
        None => LocalAccountState::default(),
    };
    let full = match &state.credentials {
        Some(storage) => unlocked.unlock_storage(storage)?,
        None if state.keys.is_empty() => unlocked,
        None => return Err(AccountError::InvalidLocalState.into()),
    };
    let (anchor, complete) = full.rewrap_login(key, replacement)?;
    info.credentials.bundle = anchor;
    state.credentials = Some(complete);

    let record_bytes = serde_json::to_vec(&record).map_err(|_| AccountError::InvalidLocalState)?;
    let state_bytes = serde_json::to_vec(&state).map_err(|_| AccountError::InvalidLocalState)?;
    if !backend
        .compare_exchange_local_account_records([
            LocalAccountRecordUpdate {
                name: &name,
                expected: Some(&before),
                replacement: &record_bytes,
            },
            LocalAccountRecordUpdate {
                name: &state_name,
                expected: state_before.as_deref(),
                replacement: &state_bytes,
            },
        ])
        .await?
    {
        return Err(AccountError::LoginMaintenanceConflict.into());
    }
    Ok(())
}

pub(crate) async fn list(users_db: &Database) -> Result<Vec<String>> {
    let instance = users_db.instance()?;
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return connection.list_local_accounts().await;
    }
    Ok(instance
        .require_local_engine()?
        .local_account_names()
        .await?
        .into_iter()
        .filter_map(|name| name.strip_prefix(PREFIX).map(str::to_owned))
        .collect())
}

/// Internal daemon enumeration includes disabled logins without unlocking keys.
pub(crate) async fn records(instance: &Instance) -> Result<Vec<(String, AccountInfo)>> {
    let mut records = Vec::new();
    visit_records(instance, |record| {
        records.push((record.login_id, record.info));
        Ok(())
    })
    .await?;
    Ok(records)
}

pub(super) async fn visit_records(
    instance: &Instance,
    mut visit: impl FnMut(LoginRecord) -> Result<()>,
) -> Result<()> {
    let backend = instance.require_local_engine()?;
    for name in backend.local_account_names().await? {
        if let Some(username) = name.strip_prefix(PREFIX) {
            let bytes = backend
                .local_account_record(&name)
                .await?
                .ok_or(AccountError::InvalidLocalState)?;
            let record: LoginRecord =
                serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidLocalState)?;
            if record.info.username != username || record.login_id.is_empty() {
                return Err(AccountError::InvalidLocalState.into());
            }
            visit(record)?;
        }
    }
    Ok(())
}
