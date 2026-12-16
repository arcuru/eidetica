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
    let bytes = serde_json::to_vec(&LoginRecord {
        login_id: login_id.to_owned(),
        info: info.clone(),
    })
    .map_err(|_| AccountError::InvalidLocalState)?;
    if !instance
        .require_local_engine()?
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
    let record: LoginRecord =
        serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidLocalState)?;
    if record.info.username != username || record.login_id.is_empty() {
        return Err(AccountError::InvalidLocalState.into());
    }
    if record.info.status != AccountStatus::Active {
        return Err(AccountError::AccountDisabled {
            username: username.to_owned(),
        }
        .into());
    }
    Ok((record.login_id, record.info))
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
            records.push((record.login_id, record.info));
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, NewAccount, backend::database::InMemory};

    const FIRST: &str = "fixture-first";
    const SECOND: &str = "fixture-second";

    async fn fixture() -> Result<(Instance, String, AccountInfo)> {
        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::with_password(FIRST, "synthetic-test-password"),
        )
        .await?;
        let (id, info) = lookup(&instance, FIRST).await?;
        Ok((instance, id, info))
    }

    async fn assert_login(
        instance: &Instance,
        username: &str,
        expected_id: &str,
        expected: &AccountInfo,
    ) -> Result<()> {
        let (id, info) = lookup(instance, username).await?;
        assert_eq!(id, expected_id);
        assert_eq!(info.username, username);
        assert_eq!(info.account_id, expected.account_id);
        assert_eq!(
            info.credentials.root_key_id,
            expected.credentials.root_key_id
        );
        assert_eq!(info.status, AccountStatus::Active);
        Ok(())
    }

    #[tokio::test]
    async fn test_exact_login_selection_and_duplicate_name() -> Result<()> {
        let (instance, first_id, first) = fixture().await?;
        let second_id = uuid::Uuid::new_v4().to_string();
        assert_ne!(first_id, second_id);
        let mut second = first.clone();
        second.username = SECOND.to_owned();
        register(&instance, &second_id, &second).await?;

        // A different ID cannot replace the first name's existing binding.
        assert!(matches!(
            register(&instance, &second_id, &first).await,
            Err(Error::Account(err))
                if matches!(err.as_ref(), AccountError::LoginNameAlreadyExists { username } if username == FIRST)
        ));
        assert_login(&instance, FIRST, &first_id, &first).await?;
        assert_login(&instance, SECOND, &second_id, &first).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_duplicate_login_id_across_names_is_currently_accepted() -> Result<()> {
        let (instance, shared_id, first) = fixture().await?;
        let mut second = first.clone();
        second.username = SECOND.to_owned();
        register(&instance, &shared_id, &second).await?;

        assert_login(&instance, FIRST, &shared_id, &first).await?;
        assert_login(&instance, SECOND, &shared_id, &first).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_rejects_missing_invalid_and_inactive_rows() -> Result<()> {
        let (instance, id, first) = fixture().await?;
        let engine = instance.require_local_engine()?;
        assert!(matches!(
            lookup(&instance, "missing").await,
            Err(Error::Account(err))
                if matches!(err.as_ref(), AccountError::AccountNotFound { username } if username == "missing")
        ));

        for (name, stored_name, login_id, status) in [
            ("mismatch", FIRST, id.as_str(), AccountStatus::Active),
            ("empty-id", "empty-id", "", AccountStatus::Active),
            ("disabled", "disabled", id.as_str(), AccountStatus::Disabled),
            ("locked", "locked", id.as_str(), AccountStatus::Locked),
        ] {
            // Inject a stored row directly so lookup's checks are tested in isolation.
            let bytes = serde_json::to_vec(&LoginRecord {
                login_id: login_id.to_owned(),
                info: AccountInfo {
                    username: stored_name.to_owned(),
                    status: status.clone(),
                    ..first.clone()
                },
            })
            .expect("serialize synthetic login row");
            assert!(
                engine
                    .compare_exchange_local_account_record(&format!("{PREFIX}{name}"), None, &bytes)
                    .await?
            );
            assert!(
                matches!(
                    lookup(&instance, name).await,
                    Err(Error::Account(err)) if match (&status, err.as_ref()) {
                        (AccountStatus::Active, AccountError::InvalidLocalState) => true,
                        (AccountStatus::Disabled | AccountStatus::Locked, AccountError::AccountDisabled { username }) => username == name,
                        _ => false,
                    }
                ),
                "unexpected lookup result for {name}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_fresh_lookup_observes_replacement_login_id() -> Result<()> {
        let (instance, old_id, info) = fixture().await?;
        let new_id = uuid::Uuid::new_v4().to_string();
        assert_ne!(old_id, new_id);
        assert_login(&instance, FIRST, &old_id, &info).await?;

        let engine = instance.require_local_engine()?;
        let name = format!("{PREFIX}{FIRST}");
        let before = engine
            .local_account_record(&name)
            .await?
            .expect("fixture row");
        let replacement = serde_json::to_vec(&LoginRecord {
            login_id: new_id.clone(),
            info: info.clone(),
        })
        .expect("serialize replacement login row");
        assert!(
            engine
                .compare_exchange_local_account_record(&name, Some(&before), &replacement)
                .await?
        );
        assert_login(&instance, FIRST, &new_id, &info).await?;
        Ok(())
    }
}
