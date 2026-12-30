//! Instance-admin capability view.
//!
//! [`InstanceAdmin`] is the gateway for operations gated by `Admin` on the
//! `_users` / `_databases` system databases — creating accounts, listing accounts,
//! promoting other admins.
//!
//! It is obtained via [`AccountSession::admin`](crate::account::AccountSession::admin), which only
//! constructs it when the account actually holds instance-admin. Because the
//! permission can change after construction, operations check it again before
//! use:
//!
//! ```ignore
//! let admin = account.admin().await?;          // Err if not an instance admin
//! admin.create_account(NewAccount::passwordless("alice")).await?;
//! ```
//!
//! Promotion signs system Auth with the account's session key. Native login
//! registration/listing use instance-admin-gated RPC on connected instances;
//! passwords and plaintext signing keys remain client-side.

use serde::Serialize;

use super::{
    Account, AccountError, AccountSigner, AccountStatus, Identity, local_logins,
    session::AccountSession, system_databases,
};
use crate::{
    Database, NewAccount, Result, Transaction,
    auth::{
        AuthKey, AuthSettings, Permission,
        crypto::{PrivateKey, PublicKey},
        types::{DelegatedTreeRef, PermissionBounds, TreeReference},
    },
    database::DatabaseKey,
    entry::ID,
};

enum RoleTarget<'a> {
    Key(&'a PublicKey),
    Login(&'a str),
}

const ACCOUNT_REFERENCES: &str = "accounts";
const APP_ADMIN: Permission = Permission::Admin(20);

/// Non-secret metadata from one installation-local login record.
#[derive(Debug, Serialize)]
pub struct LoginSummary {
    /// Installation-local login ID.
    pub login_id: String,
    /// Login name.
    pub username: String,
    /// Whether the login is available for authentication.
    pub status: AccountStatus,
    /// Root ID of the Account that this login opens.
    pub account_id: ID,
    /// Public login anchor key.
    pub login_key: PublicKey,
}

/// Registered logins and active direct instance-admin grants, excluding the device key.
/// Admin key lists can include keys without a login or grants on only one system tree.
#[derive(Debug, Serialize)]
pub struct LoginInventory {
    /// Login records sorted by username.
    pub logins: Vec<LoginSummary>,
    /// Sorted public key IDs with active Admin on `_users`.
    pub users_admins: Vec<String>,
    /// Sorted public key IDs with active Admin on `_databases`.
    pub databases_admins: Vec<String>,
}

fn active_admin(key: &AuthKey) -> bool {
    key.is_active() && matches!(key.permissions(), Permission::Admin(_))
}

fn admin_ids(auth: &AuthSettings, device_id: &PublicKey) -> Result<Vec<String>> {
    let device_id = device_id.to_string();
    let mut ids: Vec<_> = auth
        .get_all_keys()?
        .into_iter()
        .filter_map(|(id, key)| (id != device_id && active_admin(&key)).then_some(id))
        .collect();
    ids.sort_unstable();
    Ok(ids)
}

/// Instance-admin capability view over an [`AccountSession`] session.
///
/// Obtain via [`AccountSession::admin`](crate::account::AccountSession::admin). See the
/// [module docs](self) for the rationale behind the separate type.
#[derive(Debug)]
pub struct InstanceAdmin<'a> {
    user: &'a AccountSession,
}

impl<'a> InstanceAdmin<'a> {
    /// Wrap an account session as an admin view.
    ///
    /// Only [`AccountSession::admin`](crate::account::AccountSession::admin) calls this, and only
    /// after confirming the account holds instance-admin — do not construct
    /// `InstanceAdmin` any other way.
    pub(crate) fn new(user: &'a AccountSession) -> Self {
        Self { user }
    }

    /// Create a new account.
    ///
    /// Authors the Account database with its new key and registers its wrapped
    /// credentials in native local storage. Connected registration is gated by
    /// the admin's session key; passwords and plaintext keys are not
    /// sent to the daemon. First login retains the existing device-Read grant.
    ///
    /// Returns the new instance-local login ID (see
    /// [`AccountSession::login_id`]), not the Account root ID. Use
    /// [`Instance::login_account`] to obtain an [`AccountSession`] session for the new
    /// account; materialising it directly here would require the admin's
    /// connection to read the new account's own tree over the wire, where the
    /// session gate (correctly) rejects the admin as a non-member.
    ///
    /// # Arguments
    /// * `new_account` - Username and password string (including empty) for the account to create.
    ///   See [`NewAccount`].
    ///
    /// [`Instance::login_account`]: crate::Instance::login_account
    pub async fn create_account(&self, new_account: NewAccount) -> Result<String> {
        self.require_admin().await?;
        let instance = self.user.instance();
        let signing_key = self.user.default_signing_key()?;
        let users_db = instance.users_db_for_session(&signing_key).await?;
        let (login_id, _user_info, _root_key) = system_databases::create_account(
            &users_db,
            instance,
            &new_account.username,
            &new_account.password,
        )
        .await?;
        Ok(login_id)
    }

    /// Register a normal local login for an existing Account and an already
    /// authorized direct key from this installation. This creates no Account,
    /// grants no Auth, and refuses to replace a login of the same name.
    /// Public readability or a delegated grant alone is not a direct key grant.
    /// Password wrapping stays client-side, including on a daemon connection.
    /// Returns the installation-local login ID, not the Account root ID.
    pub async fn register_account_login(
        &self,
        account_id: &ID,
        key: PrivateKey,
        login: NewAccount,
    ) -> Result<String> {
        self.require_admin().await?;
        let instance = self.user.instance();
        let signer = AccountSigner::new(account_id.clone(), key.clone());
        let account = signer.open_account(instance).await?;
        let direct = account.database().live_auth_settings().await?;
        if !direct
            .get_key_by_pubkey(&signer.key_id())
            .is_ok_and(|entry| entry.is_active())
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        let (login_id, _) =
            local_logins::register_key(instance, account_id, &login.username, &login.password, key)
                .await?;
        Ok(login_id)
    }

    /// Provision one owned app Account, a fresh scoped key and its ordinary
    /// local login. The chosen Identity must have an active member stronger
    /// than the app's `Admin(20)` grant; that exact member signs genesis through
    /// the Identity. The app key is not enrolled in the Identity.
    ///
    /// On success the administering Account remembers the root in `accounts`
    /// under `alias`. Serialize setup for this alias: reference writes are
    /// ordinary CRDT writes, not distributed create-if-absent. Reuse this root
    /// on later installations rather than calling this method again.
    ///
    /// Genesis, local login registration and linking are separate writes. If a
    /// later step fails, [`crate::Error::created_database_id`] identifies the
    /// known created root. A link error means login registration succeeded;
    /// after a transport error, read back login/reference state before retrying.
    pub async fn provision_owned_app(
        &self,
        alias: &str,
        owner: &Identity,
        login: NewAccount,
    ) -> Result<ID> {
        if self
            .user
            .reference(ACCOUNT_REFERENCES, alias)
            .await?
            .is_some()
        {
            return Err(AccountError::AccountLinkAlreadyExists {
                name: alias.to_owned(),
            }
            .into());
        }
        if self.list_accounts().await?.contains(&login.username) {
            return Err(AccountError::LoginNameAlreadyExists {
                username: login.username,
            }
            .into());
        }

        let snapshot = owner.database().snapshot().await?;
        // Read membership and build the grant and signing path from one cut.
        // Do not select a different key if the supplied member lacks priority.
        let membership = owner
            .database()
            .new_transaction_at(&snapshot)
            .await?
            .get_settings()?
            .auth_snapshot()
            .await?;
        if !membership
            .get_key_by_pubkey(owner.key_id())
            .is_ok_and(|entry| entry.is_active() && *entry.permissions() > APP_ADMIN)
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        let tips = snapshot.into_tips();
        let signer = DatabaseKey::with_identity(
            owner.signing_key().clone(),
            owner.delegation_key_at(tips.clone()),
        );
        let app_key = PrivateKey::generate();
        let mut auth = AuthSettings::new();
        auth.add_delegated_tree(DelegatedTreeRef {
            tree: TreeReference {
                root: owner.root_id().clone(),
                tips,
            },
            permission_bounds: PermissionBounds {
                max: Permission::Admin(0),
                min: None,
            },
        })?;
        auth.add_key(&app_key.public_key(), AuthKey::active(None, APP_ADMIN))?;
        let _admission = self.user.instance().admit_account_creation().await?;
        let account = Account::create(self.user.instance(), signer, alias, auth).await?;
        let id = account.id();

        let post_genesis = |step, source| {
            crate::Error::from(AccountError::OwnedAppSetup {
                step,
                source: Box::new(source),
            })
            .after_database_creation(id)
        };
        // The key is already explicitly present in the verified genesis we just
        // created. Register it without transferring the owner's Identity key.
        local_logins::register_key(
            self.user.instance(),
            id,
            &login.username,
            &login.password,
            app_key,
        )
        .await
        .map_err(|source| post_genesis("login registration", source))?;
        self.user
            .set_reference(ACCOUNT_REFERENCES, alias, id)
            .await
            .map_err(|source| post_genesis("Account link", source))?;
        Ok(id.clone())
    }

    /// List the login names of all accounts registered on this instance.
    ///
    /// Reads native local login names. Connected requests require instance-admin
    /// on the daemon's `_users` Auth and return no credential records.
    pub async fn list_accounts(&self) -> Result<Vec<String>> {
        self.require_admin().await?;
        let signing_key = self.user.default_signing_key()?;
        let users_db = self
            .user
            .instance()
            .users_db_for_session(&signing_key)
            .await?;
        system_databases::list_accounts(&users_db).await
    }

    /// Grant instance-admin to another key.
    ///
    /// Adds `new_admin` as `Admin(0)` on the system databases that gate
    /// instance-level admin operations (`_users` and `_databases`), with the
    /// write signed by this admin's own key. The first instance admin is
    /// created automatically during instance bootstrap; this is how every
    /// subsequent admin is promoted.
    ///
    /// Idempotent: re-granting an existing admin re-asserts the same
    /// `Admin(0)` entry.
    pub async fn grant_instance_admin(&self, new_admin: &PublicKey) -> Result<()> {
        if self.user.instance().backend().local_engine().is_some() {
            return self
                .change_local_admin(RoleTarget::Key(new_admin), true)
                .await;
        }
        self.require_admin().await?;
        let users_db = self
            .admin_keyed_system_db(self.user.instance().users_db_id())
            .await?;
        let databases_db = self
            .admin_keyed_system_db(self.user.instance().databases_db_id())
            .await?;
        system_databases::grant_admin_on_system_dbs(&users_db, &databases_db, new_admin).await
    }

    // Access-time verification can take the tree lock itself. Run it before
    // taking either lock, then pin fresh verified cuts under both locks.
    async fn maintenance_transactions(
        &self,
    ) -> Result<[(Transaction, tokio::sync::OwnedMutexGuard<()>); 2]> {
        let instance = self.user.instance();
        let backend = instance.require_local_engine()?;
        let users = self.admin_keyed_system_db(instance.users_db_id()).await?;
        let databases = self
            .admin_keyed_system_db(instance.databases_db_id())
            .await?;
        users.snapshot().await?;
        databases.snapshot().await?;
        let users_guard = instance.tree_lock(users.root_id()).lock_owned().await;
        let databases_guard = instance.tree_lock(databases.root_id()).lock_owned().await;
        let users_tx = users
            .new_transaction_at(&backend.verified_snapshot(users.root_id()).await?)
            .await?;
        let databases_tx = databases
            .new_transaction_at(&backend.verified_snapshot(databases.root_id()).await?)
            .await?;
        Ok([(users_tx, users_guard), (databases_tx, databases_guard)])
    }

    /// List non-secret login metadata and the active direct grants on both system trees.
    /// Requires a local engine; this is not a daemon RPC.
    pub async fn login_inventory(&self) -> Result<LoginInventory> {
        let instance = self.user.instance();
        let [(users, _users), (databases, _databases)] = self.maintenance_transactions().await?;
        let auth = users.get_settings()?.auth_snapshot().await?;
        if !auth
            .get_key_by_pubkey(&self.user.default_signing_key()?.public_key())
            .is_ok_and(|key| active_admin(&key))
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        let mut logins: Vec<_> = local_logins::records(instance)
            .await?
            .into_iter()
            .map(|(login_id, info)| LoginSummary {
                login_id,
                username: info.username,
                status: info.status,
                account_id: info.account_id,
                login_key: info.credentials.root_key_id,
            })
            .collect();
        logins.sort_unstable_by(|a, b| a.username.cmp(&b.username));
        Ok(LoginInventory {
            logins,
            users_admins: admin_ids(&auth, &instance.id())?,
            databases_admins: admin_ids(
                &databases.get_settings()?.auth_snapshot().await?,
                &instance.id(),
            )?,
        })
    }

    /// Grant Admin on both system trees to an active local login (embedded only).
    /// Names sharing a signing key are refused; use independently keyed logins.
    /// The two trees commit separately: inspect inventory and retry on partial failure.
    pub async fn grant_login_admin(&self, username: &str) -> Result<()> {
        self.change_local_admin(RoleTarget::Login(username), true)
            .await
    }

    /// Revoke a local login's direct instance-admin grants without changing the login
    /// or its Account (embedded only). Sign in as a distinct active login with Admin
    /// on both system trees before demoting the old admin. The device does not count.
    ///
    /// The trees commit separately, `_databases` first. If interrupted, inspect
    /// inventory and retry as the replacement; already removed grants are skipped.
    pub async fn revoke_login_admin(&self, username: &str) -> Result<()> {
        self.change_local_admin(RoleTarget::Login(username), false)
            .await
    }

    async fn change_local_admin(&self, target: RoleTarget<'_>, grant: bool) -> Result<()> {
        let instance = self.user.instance();
        // Keep _users locked through the registry commit: two admins cannot
        // both pass the check and demote each other in supported operations.
        let [(users, users_guard), (databases, databases_guard)] =
            self.maintenance_transactions().await?;
        super::rotation::require_idle(instance).await?;
        let actor = self.user.default_signing_key()?.public_key();
        for tx in [&users, &databases] {
            let auth = tx.get_settings()?.auth_snapshot().await?;
            if !auth
                .get_key_by_pubkey(&actor)
                .is_ok_and(|key| active_admin(&key))
            {
                return Err(AccountError::InsufficientPermissions.into());
            }
        }

        let target = match target {
            RoleTarget::Key(key) => key.clone(),
            RoleTarget::Login(username) => {
                let records = local_logins::records(instance).await?;
                let key = if grant {
                    local_logins::lookup(instance, username)
                        .await?
                        .1
                        .credentials
                        .root_key_id
                } else {
                    records
                        .iter()
                        .find(|(_, info)| info.username == username)
                        .ok_or_else(|| AccountError::AccountNotFound {
                            username: username.to_owned(),
                        })?
                        .1
                        .credentials
                        .root_key_id
                        .clone()
                };
                if !grant
                    && (actor == key
                        || actor == instance.id()
                        || !records.iter().any(|(id, info)| {
                            id == self.user.login_id()
                                && info.status == AccountStatus::Active
                                && info.credentials.root_key_id == actor
                        }))
                {
                    return Err(AccountError::ReplacementAdminRequired.into());
                }
                if records.iter().any(|(_, info)| {
                    info.username != username && info.credentials.root_key_id == key
                }) {
                    return Err(AccountError::SharedLoginRoleKey.into());
                }
                if key == instance.id() {
                    return Err(AccountError::DeviceLoginRoleKey.into());
                }
                key
            }
        };

        for (tx, guard) in [(databases, databases_guard), (users, users_guard)] {
            let settings = tx.get_settings()?;
            let current = settings.auth_snapshot().await?.get_key_by_pubkey(&target);
            if grant {
                if current.is_ok_and(|key| {
                    key.is_active()
                        && key.name() == Some("admin")
                        && *key.permissions() == Permission::Admin(0)
                }) {
                    continue;
                }
                settings
                    .set_auth_key(
                        &target,
                        AuthKey::active(Some("admin"), Permission::Admin(0)),
                    )
                    .await?;
            } else if current.is_ok_and(|key| active_admin(&key)) {
                settings.revoke_auth_key(&target).await?;
            } else {
                continue;
            }
            tx.commit_under_tree_lock(guard).await?;
        }
        Ok(())
    }

    async fn require_admin(&self) -> Result<()> {
        if !self.user.is_admin().await? {
            return Err(AccountError::InsufficientPermissions.into());
        }
        Ok(())
    }

    /// Open a system database keyed by this admin's default signing key.
    ///
    /// Unlike `AccountSession::open_database`, this does not require a tracked-database
    /// SigKey mapping: the instance-admin bootstrap writes the account's pubkey
    /// straight into the system DB's `auth_settings`, so the default-pubkey
    /// identity resolves directly. Routes through
    /// [`Instance::open_system_db_for_session`], so reads go over the wire on
    /// a remote instance instead of hitting the client's empty local backend.
    async fn admin_keyed_system_db(&self, root_id: &ID) -> Result<Database> {
        let signing_key = self.user.default_signing_key()?;
        self.user
            .instance()
            .open_system_db_for_session(root_id, &signing_key)
            .await
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Instance, NewAccount, Result,
        backend::{VerificationStatus, database::InMemory},
    };
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn maintenance_transactions_verify_before_locking() -> Result<()> {
        let (instance, first) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("first"))
                .await?;
        let admin = first.admin().await?;
        admin
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let backend = instance.require_local_engine()?;
        let users = instance.users_db_id();
        let databases = instance.databases_db_id();
        let limit = Duration::from_secs(10);
        for tree in [users, databases] {
            let tip = backend.snapshot(tree).await?.tips()[0].clone();
            backend
                .update_verification_status(&tip, VerificationStatus::Unverified)
                .await?;
            timeout(limit, admin.login_inventory()).await.unwrap()?;
            assert_eq!(
                backend.get_verification_status(&tip).await?,
                VerificationStatus::Verified
            );
        }
        let tip = backend.snapshot(databases).await?.tips()[0].clone();
        backend
            .update_verification_status(&tip, VerificationStatus::Unverified)
            .await?;
        timeout(limit, admin.grant_login_admin("second"))
            .await
            .unwrap()?;
        let before = (
            backend.snapshot(users).await?,
            backend.snapshot(databases).await?,
        );
        admin.grant_login_admin("second").await?;
        assert_eq!(
            before,
            (
                backend.snapshot(users).await?,
                backend.snapshot(databases).await?
            )
        );
        backend
            .update_verification_status(&before.0.tips()[0], VerificationStatus::Unverified)
            .await?;
        timeout(limit, admin.revoke_login_admin("second"))
            .await
            .unwrap()?;
        admin.grant_login_admin("second").await?;
        let second = instance.login_account("second", "").await?;
        let other = second.admin().await?;
        // Force the first caller to hold _users while waiting on _databases.
        // The second must wait, then recheck its now-revoked authority.
        tokio::task::yield_now().await;
        let blocked = instance.tree_lock(databases).lock_owned().await;
        let mut a = std::pin::pin!(admin.revoke_login_admin("second"));
        let mut b = std::pin::pin!(other.revoke_login_admin("first"));
        assert!(futures_util::poll!(&mut a).is_pending());
        assert!(instance.tree_lock(users).try_lock().is_err());
        assert!(futures_util::poll!(&mut b).is_pending());
        drop(blocked);
        let (winner, loser) = timeout(limit, async { tokio::join!(a, b) }).await.unwrap();
        winner?;
        assert!(loser.is_err());
        assert!(second.admin().await.is_err());
        let inventory = admin.login_inventory().await?;
        assert_eq!(
            inventory.users_admins,
            vec![first.get_default_key()?.to_string()]
        );
        assert_eq!(inventory.databases_admins, inventory.users_admins);
        Ok(())
    }
}
