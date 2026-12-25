//! Native installation login directory. Nothing here is an Entry or sync input.
use super::{AccountCredentials, AccountError, AccountInfo, AccountStatus, KeyStorage};
use crate::{Database, ID, Instance, Result, auth::crypto::PrivateKey};
use serde::{Deserialize, Serialize};

const PREFIX: &str = "login:";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRecord {
    login_id: String,
    info: AccountInfo,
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
    // Older directories only indexed usernames. Check those records too,
    // then reserve the ID before publishing a new name. CAS protects against
    // concurrent registrations even through separate handles to the backend.
    let engine = instance.require_local_engine()?;
    let name = format!("{PREFIX}{}", info.username);
    if engine.local_account_record(&name).await?.is_some() {
        return Err(AccountError::LoginNameAlreadyExists {
            username: info.username.clone(),
        }
        .into());
    }
    if login_id.is_empty()
        || records(instance)
            .await?
            .iter()
            .any(|(id, _)| id == login_id)
    {
        return Err(AccountError::InvalidLocalState.into());
    }
    let bytes = serde_json::to_vec(&LoginRecord {
        login_id: login_id.to_owned(),
        info: info.clone(),
    })
    .map_err(|_| AccountError::InvalidLocalState)?;
    let reservation = format!("login-id:{login_id}");
    // A cancelled writer can retry its own binding, never repurpose the ID.
    let binding = serde_json::to_vec(&(
        &info.username,
        &info.account_id,
        &info.credentials.root_key_id,
    ))
    .map_err(|_| AccountError::InvalidLocalState)?;
    if !engine
        .compare_exchange_local_account_record(&reservation, None, &binding)
        .await?
        && engine.local_account_record(&reservation).await?.as_ref() != Some(&binding)
    {
        return Err(AccountError::InvalidLocalState.into());
    }
    if !engine
        .compare_exchange_local_account_record(&name, None, &bytes)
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
    let (id, info) =
        lookup_record(instance, username)
            .await?
            .ok_or_else(|| AccountError::AccountNotFound {
                username: username.to_owned(),
            })?;
    if info.status != AccountStatus::Active {
        return Err(AccountError::AccountDisabled {
            username: username.to_owned(),
        }
        .into());
    }
    Ok((id, info))
}

/// Directory lookup, not authentication. Inactive logins still own local state.
pub(crate) async fn lookup_record(
    instance: &Instance,
    username: &str,
) -> Result<Option<(String, AccountInfo)>> {
    let Some(bytes) = instance
        .require_local_engine()?
        .local_account_record(&format!("{PREFIX}{username}"))
        .await?
    else {
        return Ok(None);
    };
    let record: LoginRecord =
        serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidLocalState)?;
    if record.info.username != username || record.login_id.is_empty() {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(Some((record.login_id, record.info)))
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
    let backend = instance.require_local_engine()?;
    let mut records = Vec::new();
    for name in backend.local_account_names().await? {
        if let Some(username) = name.strip_prefix(PREFIX)
            && let Some(record) = lookup_record(instance, username).await?
        {
            records.push(record);
        }
    }
    Ok(records)
}
