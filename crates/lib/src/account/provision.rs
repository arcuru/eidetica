//! Staging is deliberately separate from owner validation and publication.
#[cfg(all(unix, feature = "service"))]
mod connected;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod validation_tests;
use super::{AccountError, AccountInfo, AccountSession, AccountStatus, local_logins};
use crate::{
    Database, Entry, ID, Instance, NewAccount, Result, Snapshot,
    auth::{
        AuthKey, AuthSettings, Permission, SigKey,
        crypto::{PrivateKey, PublicKey},
        types::{DelegatedTreeRef, PermissionBounds, TreeReference},
    },
    backend::{ValidatedInstall, VerificationStatus},
    constants::SETTINGS,
    crdt::{Codec, Doc},
    database::DatabaseKey,
};

pub(super) const APP_ADMIN: Permission = Permission::Admin(20);

/// Non-secret coordinates to retain before submitting a cancellable install.
/// An absent login while a writer may still be active is not proof of rollback.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProvisionIntent {
    pub instance: PublicKey,
    pub root: ID,
    pub login_id: String,
    pub key: PublicKey,
    pub username: String,
    pub kind: ProvisionKind,
}

/// The later link of an owned Account is not part of the installation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProvisionKind {
    Ordinary,
    Owned { alias: String },
    Existing,
}

/// A signed candidate with client-sealed credentials. Not a reusable grant.
/// Save the intent before consuming this value; never retry an uncertain commit.
pub struct PreparedLogin {
    intent: ProvisionIntent,
    admin: PublicKey,
    info: AccountInfo,
    genesis: Option<Entry>,
    #[cfg(all(unix, feature = "service"))]
    installation_proof: Vec<u8>,
}

pub(super) fn ordinary_settings(username: &str) -> Doc {
    let mut settings = Doc::new();
    settings.set("name", format!("_user_{username}"));
    settings.set("type", "user");
    settings.set("description", format!("Account database for {username}"));
    settings
}

pub(super) fn app_auth(owner: &ID, tips: Vec<ID>, key: &PublicKey) -> Result<AuthSettings> {
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(DelegatedTreeRef {
        tree: TreeReference {
            root: owner.clone(),
            tips,
        },
        permission_bounds: PermissionBounds {
            max: Permission::Admin(0),
            min: None,
        },
    })?;
    auth.add_key(key, AuthKey::active(None, APP_ADMIN))?;
    Ok(auth)
}

fn app_settings(alias: &str, auth: AuthSettings) -> Doc {
    let mut settings = Doc::new();
    settings.set("name", alias);
    settings.set("auth", auth.as_doc().clone());
    settings
}

impl PreparedLogin {
    pub fn intent(&self) -> &ProvisionIntent {
        &self.intent
    }

    pub(crate) async fn ordinary(
        instance: &Instance,
        admin: PublicKey,
        login: &NewAccount,
    ) -> Result<Self> {
        let key = PrivateKey::generate();
        let entry =
            Database::prepare_genesis(instance, key.clone(), ordinary_settings(&login.username))
                .await?;
        Self::seal(
            instance,
            admin,
            login,
            key,
            ProvisionKind::Ordinary,
            entry.id(),
            Some(entry),
        )
    }

    pub(super) async fn owned(
        instance: &Instance,
        admin: PublicKey,
        login: &NewAccount,
        key: PrivateKey,
        alias: &str,
        signer: DatabaseKey,
        auth: AuthSettings,
    ) -> Result<Self> {
        let entry = Database::prepare_genesis(instance, signer, app_settings(alias, auth)).await?;
        Self::seal(
            instance,
            admin,
            login,
            key,
            ProvisionKind::Owned {
                alias: alias.to_owned(),
            },
            entry.id(),
            Some(entry),
        )
    }

    pub(super) fn existing(
        instance: &Instance,
        admin: PublicKey,
        login: &NewAccount,
        key: PrivateKey,
        root: &ID,
    ) -> Result<Self> {
        Self::seal(
            instance,
            admin,
            login,
            key,
            ProvisionKind::Existing,
            root.clone(),
            None,
        )
    }

    fn seal(
        instance: &Instance,
        admin: PublicKey,
        login: &NewAccount,
        key: PrivateKey,
        kind: ProvisionKind,
        root: ID,
        genesis: Option<Entry>,
    ) -> Result<Self> {
        let (login_id, info) =
            local_logins::seal(instance, &root, &login.username, &login.password, &key)?;
        let intent = ProvisionIntent {
            instance: instance.id(),
            root,
            login_id,
            key: info.credentials.root_key_id.clone(),
            username: info.username.clone(),
            kind,
        };
        Ok(Self {
            #[cfg(all(unix, feature = "service"))]
            installation_proof: if instance.remote_connection().is_some() {
                connected::endorse(&key, &intent, &admin, &info)?
            } else {
                Vec::new()
            },
            intent,
            admin,
            info,
            genesis,
        })
    }

    fn record(&self) -> Result<(String, Vec<u8>)> {
        Ok((
            format!("{}{}", local_logins::PREFIX, self.info.username),
            local_logins::encode(&self.intent.login_id, &self.info)?,
        ))
    }

    pub(crate) async fn preflight(&self, instance: &Instance) -> Result<()> {
        let (name, bytes) = self.record()?;
        instance
            .require_local_engine()?
            .check_local_login(&name, &bytes)
            .await
    }

    async fn validate(&self, instance: &Instance, admin: &PublicKey) -> Result<ValidatedInstall> {
        if self.admin != *admin
            || self.intent.instance != instance.id()
            || !self.intent.matches(&self.intent.login_id, &self.info)
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        let users = instance.users_db_id();
        let (cut, auth) = live(instance, users).await?;
        if !auth
            .get_key_by_pubkey(admin)
            .is_ok_and(|key| key.is_active() && key.permissions().can_admin())
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        let mut cuts = vec![(users.clone(), cut)];
        let mut pins = Vec::new();
        let (name, bytes) = self.record()?;
        let root = &self.info.account_id;
        let key = &self.info.credentials.root_key_id;
        if let Some(entry) = &self.genesis {
            let db = database(instance, root);
            db.validate_account_genesis(entry).await?;
            let expected = match (&self.intent.kind, &entry.auth().key) {
                (ProvisionKind::Ordinary, signer) if *signer == SigKey::from_pubkey(key) => {
                    let mut auth = AuthSettings::new();
                    auth.add_key(key, AuthKey::active(None, Permission::Admin(0)))?;
                    let mut settings = ordinary_settings(&self.info.username);
                    settings.set("auth", auth.as_doc().clone());
                    settings
                }
                (ProvisionKind::Owned { alias }, SigKey::Delegation { path, hint })
                    if path.len() == 1 && !hint.is_global && hint.name.is_none() =>
                {
                    let step = &path[0];
                    let member = hint
                        .pubkey
                        .as_ref()
                        .ok_or(AccountError::InsufficientPermissions)?;
                    let owner = database(instance, &step.tree);
                    let membership = owner
                        .auth_settings_at(&Snapshot::from(step.tips.clone()))
                        .await?;
                    if member == key
                        || step.tips.is_empty()
                        || !membership.get_key_by_pubkey(member).is_ok_and(|grant| {
                            grant.is_active() && *grant.permissions() > APP_ADMIN
                        })
                    {
                        return Err(AccountError::InsufficientPermissions.into());
                    }
                    pins.push((step.tree.clone(), step.tips.clone()));
                    app_settings(alias, app_auth(&step.tree, step.tips.clone(), key)?)
                }
                _ => return Err(AccountError::InsufficientPermissions.into()),
            };
            if Doc::decode(entry.data(SETTINGS)?)? != expected {
                return Err(AccountError::InvalidLocalState.into());
            }
        } else {
            let (cut, target) = live(instance, root).await?;
            if self.intent.kind != ProvisionKind::Existing
                || !target
                    .get_key_by_pubkey(key)
                    .is_ok_and(|grant| grant.is_active())
            {
                return Err(AccountError::InsufficientPermissions.into());
            }
            cuts.push((root.clone(), cut));
        }
        Ok(ValidatedInstall {
            name,
            bytes,
            genesis: self.genesis.clone(),
            cuts,
            pins,
        })
    }

    pub(crate) async fn install(
        self,
        instance: &Instance,
        admin: &PublicKey,
    ) -> Result<(ProvisionIntent, AccountInfo)> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            if self.intent.instance != instance.id() || self.admin != *admin {
                return Err(AccountError::InsufficientPermissions.into());
            }
            return self.submit(connection).await;
        }
        let install = self.validate(instance, admin).await?;
        match instance.install_login(install).await {
            Err(crate::Error::Backend(err))
                if matches!(*err, crate::backend::BackendError::LocalLoginOutcomeUnknown) =>
            {
                return Err(AccountError::ProvisionOutcomeUnknown {
                    intent: Box::new(self.intent),
                }
                .into());
            }
            result => result?,
        }
        Ok((self.intent, self.info))
    }
}

fn database(instance: &Instance, root: &ID) -> Database {
    Database::from_parts(
        root.clone(),
        instance.downgrade(),
        instance.backend().clone(),
    )
}

async fn live(instance: &Instance, root: &ID) -> Result<(Vec<ID>, AuthSettings)> {
    let backend = instance.require_local_engine()?;
    let snapshot = backend.verified_snapshot(root).await?;
    if snapshot.is_empty()
        || backend.get_verification_status(root).await? != VerificationStatus::Verified
        || !backend.get(root).await?.is_root()
    {
        return Err(AccountError::InsufficientPermissions.into());
    }
    let auth = database(instance, root).auth_settings_at(&snapshot).await?;
    Ok((snapshot.into_tips(), auth))
}

impl ProvisionIntent {
    pub(crate) fn matches(&self, id: &str, info: &AccountInfo) -> bool {
        self.login_id == id
            && self.username == info.username
            && self.root == info.account_id
            && self.key == info.credentials.root_key_id
            && info.status == AccountStatus::Active
    }

    /// Reconcile against the same owner before doing session bookkeeping.
    /// Drain the original writer or reopen exclusively before interpreting absence.
    pub async fn login(&self, instance: &Instance, password: &str) -> Result<AccountSession> {
        if instance.id() != self.instance {
            return Err(AccountError::InvalidLocalState.into());
        }
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            let (id, info, unlocked) = connection
                .trusted_login_checked(&self.username, password, Some(self))
                .await?;
            let account = super::AccountSigner::new(self.root.clone(), unlocked.signer(&self.key)?)
                .open_account(instance)
                .await?;
            let auth = account.database().live_auth_settings().await?;
            if !auth
                .get_key_by_pubkey(&self.key)
                .is_ok_and(|grant| grant.is_active())
            {
                return Err(AccountError::InsufficientPermissions.into());
            }
            return super::system_databases::build_account_session(instance, &id, &info, unlocked)
                .await;
        }
        let (id, info) = local_logins::lookup(instance, &self.username).await?;
        if !self.matches(&id, &info) {
            return Err(AccountError::InvalidLocalState.into());
        }
        let unlocked = info.credentials.unlock(&self.root, password)?;
        let (_, auth) = live(instance, &self.root).await?;
        if !auth
            .get_key_by_pubkey(&self.key)
            .is_ok_and(|grant| grant.is_active())
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        super::system_databases::build_account_session(instance, &id, &info, unlocked).await
    }
}
