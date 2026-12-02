//! Instance-local Account state database: genesis and its install-private locator.
//!
//! Each exact (Instance, Account) pair on managed storage has one signed database
//! whose Auth delegates to the Account. Its root is found through a native record
//! keyed by the authenticated Account ID, never through a row in the database it
//! locates, and never by display name or login. The genesis carries the reserved
//! marker that excludes the tree from network sync from its first Entry.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "registered sessions adopt the local Account state database in a following change"
    )
)]

use serde::{Deserialize, Serialize};

use super::{AccountError, AccountSigner};
use crate::{
    Database, ID, Instance, Result,
    auth::{
        AuthSettings,
        types::{
            DelegatedTreeRef, DelegationStep, Permission, PermissionBounds, SigKey, TreeReference,
        },
    },
    backend::LocalAccountStateFormat,
    constants::{LOCAL_ACCOUNT_STATE, SETTINGS},
    crdt::Doc,
    database::DatabaseKey,
};

const LOCATOR_PREFIX: &str = "account-db:";
const LOCATOR_VERSION: u8 = 1;
const MARKER_VERSION: u8 = 1;

/// Install-private binding `(I, A) -> L`. Not an Entry and never synced.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    version: u8,
    account_id: ID,
    root_id: ID,
}

/// Public genesis payload binding the database to its exact scope.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    account_id: ID,
    instance_id: crate::auth::crypto::PublicKey,
}

fn invalid(reason: &str) -> crate::Error {
    AccountError::InvalidLocalAccountDatabase {
        reason: reason.to_owned(),
    }
    .into()
}

/// The signer's identity in the local database: the Account delegation step
/// followed by the signer's own path within the Account.
fn local_identity(signer: &AccountSigner, account_tips: Vec<ID>) -> SigKey {
    let step = DelegationStep {
        tree: signer.account_id().clone(),
        tips: account_tips,
    };
    match signer.identity() {
        SigKey::Direct { hint } => SigKey::Delegation {
            path: vec![step],
            hint: hint.clone(),
        },
        SigKey::Delegation { path, hint } => SigKey::Delegation {
            path: std::iter::once(step).chain(path.iter().cloned()).collect(),
            hint: hint.clone(),
        },
    }
}

/// Open the local Account state database for the signer's exact Account on
/// this Instance, provisioning it on first use. The signer must already be
/// authorized on its Account; provisioning additionally needs Account Admin.
///
/// A present locator naming a missing, foreign or malformed database is an
/// error, never first use. Racing first provisions publish exactly one root;
/// the loser opens the winner and leaves its unpublished empty candidate,
/// which is excluded from network sync like any marked genesis.
pub(crate) async fn open_or_provision(
    instance: &Instance,
    signer: &AccountSigner,
) -> Result<Database> {
    let engine = instance.require_local_engine()?;
    if engine.local_account_state_format().await? != LocalAccountStateFormat::Managed {
        return Err(invalid("storage does not use managed local Account state"));
    }
    let name = format!("{LOCATOR_PREFIX}{}", signer.account_id());
    if let Some(bytes) = engine.local_account_record(&name).await? {
        return open_bound(instance, signer, &bytes).await;
    }
    let candidate = provision_candidate(instance, signer).await?;
    publish(instance, signer, candidate.root_id()).await
}

/// Author an empty, marked genesis owned by the signer's Account. It is
/// excluded from network sync from its first Entry and serves no session
/// until published.
async fn provision_candidate(instance: &Instance, signer: &AccountSigner) -> Result<Database> {
    let account = signer.open_account(instance).await?;
    let account_tips = account.database().snapshot().await?.into_tips();
    if account_tips.is_empty() {
        return Err(invalid("Account has no verified state"));
    }
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(DelegatedTreeRef {
        tree: TreeReference {
            root: signer.account_id().clone(),
            tips: account_tips.clone(),
        },
        permission_bounds: PermissionBounds {
            max: Permission::Admin(0),
            min: None,
        },
    })?;
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());
    let marker = serde_json::to_vec(&Marker {
        version: MARKER_VERSION,
        account_id: signer.account_id().clone(),
        instance_id: instance.id(),
    })
    .map_err(|_| invalid("marker encoding"))?;
    let key = DatabaseKey::with_identity(
        signer.signing_key().clone(),
        local_identity(signer, account_tips),
    );
    Database::create_with_init(instance, key, settings, async |tx| {
        tx.update_subtree(LOCAL_ACCOUNT_STATE, marker).await
    })
    .await
}

/// Publish a candidate only if no binding exists; a loser opens the winner
/// and never overwrites it.
async fn publish(instance: &Instance, signer: &AccountSigner, root_id: &ID) -> Result<Database> {
    let engine = instance.require_local_engine()?;
    let name = format!("{LOCATOR_PREFIX}{}", signer.account_id());
    let locator = serde_json::to_vec(&Locator {
        version: LOCATOR_VERSION,
        account_id: signer.account_id().clone(),
        root_id: root_id.clone(),
    })
    .map_err(|_| invalid("locator encoding"))?;
    if engine
        .compare_exchange_local_account_record(&name, None, &locator)
        .await?
    {
        return open_bound(instance, signer, &locator).await;
    }
    let winner = engine
        .local_account_record(&name)
        .await?
        .ok_or_else(|| invalid("locator vanished after a lost publication"))?;
    open_bound(instance, signer, &winner).await
}

/// Validate a published binding and open it with the signer's actual path.
async fn open_bound(instance: &Instance, signer: &AccountSigner, bytes: &[u8]) -> Result<Database> {
    let locator: Locator =
        serde_json::from_slice(bytes).map_err(|_| invalid("malformed locator"))?;
    if locator.version != LOCATOR_VERSION {
        return Err(invalid("unsupported locator version"));
    }
    if &locator.account_id != signer.account_id() {
        return Err(invalid("locator is bound to another Account"));
    }
    let engine = instance.require_local_engine()?;
    let genesis = engine
        .get(&locator.root_id)
        .await
        .map_err(|_| invalid("bound root is unavailable"))?;
    if !genesis.is_instance_local_root() {
        return Err(invalid("bound root is not a local Account state genesis"));
    }
    let marker: Marker = serde_json::from_slice(
        genesis
            .data(LOCAL_ACCOUNT_STATE)
            .map_err(|_| invalid("missing marker"))?,
    )
    .map_err(|_| invalid("unsupported marker"))?;
    let expected = Marker {
        version: MARKER_VERSION,
        account_id: signer.account_id().clone(),
        instance_id: instance.id(),
    };
    if marker != expected {
        return Err(invalid("marker is bound to another scope"));
    }
    // Owner: exactly one delegation, to this Account, and no direct grants.
    let settings: Doc = genesis
        .data(SETTINGS)
        .ok()
        .and_then(|bytes| <Doc as crate::crdt::Codec>::decode(bytes).ok())
        .ok_or_else(|| invalid("genesis settings"))?;
    let auth: AuthSettings = match settings.get("auth") {
        Some(crate::crdt::doc::Value::Doc(auth)) => auth.clone().into(),
        _ => return Err(invalid("genesis Auth")),
    };
    let delegated = auth.get_all_delegated_trees()?;
    if delegated.len() != 1
        || !delegated.contains_key(signer.account_id())
        || !auth.get_all_keys()?.is_empty()
        || auth.has_global_permission()
    {
        return Err(invalid("genesis Auth is not owned by the Account alone"));
    }

    let account_tips = signer
        .open_account(instance)
        .await?
        .database()
        .snapshot()
        .await?
        .into_tips();
    let local = signer.with_identity(local_identity(signer, account_tips));
    let database = local.open_database(instance, &locator.root_id).await?;
    if database.snapshot().await?.is_empty() {
        return Err(invalid("bound root has no verified state"));
    }
    Ok(database)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NewAccount,
        auth::{AuthKey, crypto::PrivateKey},
        backend::database::InMemory,
    };

    /// Native fixture flagged managed after creation. Real activation needs
    /// fresh storage, and managed Instance bootstrap belongs to a later step.
    async fn managed_instance(user: &str) -> (Instance, AccountSigner, Database) {
        let (instance, session) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless(user))
                .await
                .unwrap();
        let key = session
            .get_signing_key(&session.get_default_key().unwrap())
            .unwrap();
        let account = session.account().database().clone();
        let signer = AccountSigner::new(account.root_id().clone(), key);
        flag_managed(&instance);
        (instance, signer, account)
    }

    fn flag_managed(instance: &Instance) {
        instance
            .require_local_engine()
            .unwrap()
            .as_any()
            .downcast_ref::<InMemory>()
            .unwrap()
            .inner
            .write()
            .unwrap()
            .managed_account_state = true;
    }

    async fn grant(account: &Database, key: &PrivateKey, permission: Permission) {
        let public = key.public_key();
        account
            .with_transaction(|tx| {
                let public = public.clone();
                async move {
                    tx.get_settings()?
                        .set_auth_key(&public, AuthKey::active(None, permission))
                        .await
                }
            })
            .await
            .unwrap();
    }

    fn locator_name(account: &ID) -> String {
        format!("{LOCATOR_PREFIX}{account}")
    }

    #[tokio::test]
    async fn logins_sharing_an_account_resolve_one_root_and_it_never_syncs() {
        let (instance, first, account) = managed_instance("owner").await;
        let other_key = PrivateKey::generate();
        grant(&account, &other_key, Permission::Admin(5)).await;
        let second = AccountSigner::new(account.root_id().clone(), other_key);

        // Concurrent first provisions publish exactly one root.
        let (a, b) = tokio::join!(
            open_or_provision(&instance, &first),
            open_or_provision(&instance, &second)
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.root_id(), b.root_id());
        let again = open_or_provision(&instance, &second).await.unwrap();
        assert_eq!(again.root_id(), a.root_id());

        // Deterministic lost publication: a candidate prepared before the
        // winner published opens the winner, and the binding is unchanged.
        let late = provision_candidate(&instance, &second).await.unwrap();
        assert_ne!(late.root_id(), a.root_id());
        let opened = publish(&instance, &second, late.root_id()).await.unwrap();
        assert_eq!(opened.root_id(), a.root_id());
        let engine = instance.require_local_engine().unwrap();
        let bound: Locator = serde_json::from_slice(
            &engine
                .local_account_record(&locator_name(account.root_id()))
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(&bound.root_id, a.root_id());
        assert!(
            crate::sync::utils::require_network_root(engine.as_ref(), late.root_id())
                .await
                .is_err(),
            "an unpublished orphan is still excluded from network sync"
        );

        // Each signer writes through its own delegated path.
        for database in [&a, &again] {
            let tx = database.new_transaction().await.unwrap();
            tx.get_store::<crate::store::DocStore>("rows")
                .await
                .unwrap()
                .set("probe", "ok")
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let engine = instance.require_local_engine().unwrap();
        let genesis = engine.get(a.root_id()).await.unwrap();
        assert!(genesis.is_instance_local_root());
        assert!(
            crate::sync::utils::require_network_root(engine.as_ref(), a.root_id())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn distinct_accounts_and_instances_get_distinct_roots() {
        let (instance, owner, account) = managed_instance("owner").await;
        let local = open_or_provision(&instance, &owner).await.unwrap();

        // A sibling Account held by the same key gets its own root, and the
        // owner's path cannot open it.
        let key = owner.signing_key().clone();
        let sibling = Database::create(&instance, key.clone(), Doc::new())
            .await
            .unwrap();
        let sibling_signer = AccountSigner::new(sibling.root_id().clone(), key.clone());
        let sibling_local = open_or_provision(&instance, &sibling_signer).await.unwrap();
        assert_ne!(local.root_id(), sibling_local.root_id());
        let account_tips = account.snapshot().await.unwrap().into_tips();
        let cross = owner.with_identity(local_identity(&owner, account_tips));
        assert!(
            cross
                .open_database(&instance, sibling_local.root_id())
                .await
                .is_err(),
            "an Account path must not open a sibling's local root"
        );

        // The same Account on a second Instance provisions its own root.
        let (second, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("second-admin"),
        )
        .await
        .unwrap();
        let entries = instance
            .require_local_engine()
            .unwrap()
            .get_tree(account.root_id())
            .await
            .unwrap();
        second
            .put_remote_entries(account.root_id(), entries)
            .await
            .unwrap();
        flag_managed(&second);
        let remote_local = open_or_provision(&second, &owner).await.unwrap();
        assert_ne!(remote_local.root_id(), local.root_id());
        assert!(
            second
                .require_local_engine()
                .unwrap()
                .get(local.root_id())
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn native_storage_present_broken_slots_and_non_admins_fail_closed() {
        let (native, session) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("n"))
                .await
                .unwrap();
        let signer = AccountSigner::new(
            session.account().id().clone(),
            session
                .get_signing_key(&session.get_default_key().unwrap())
                .unwrap(),
        );
        assert!(open_or_provision(&native, &signer).await.is_err());
        let engine = native.require_local_engine().unwrap();
        assert!(
            engine
                .local_account_record(&locator_name(signer.account_id()))
                .await
                .unwrap()
                .is_none()
        );

        // A writer cannot author the owner genesis or publish a binding.
        let (instance, owner, account) = managed_instance("owner").await;
        let writer_key = PrivateKey::generate();
        grant(&account, &writer_key, Permission::Write(10)).await;
        let writer = AccountSigner::new(account.root_id().clone(), writer_key);
        assert!(open_or_provision(&instance, &writer).await.is_err());
        let engine = instance.require_local_engine().unwrap();
        let name = locator_name(account.root_id());
        assert!(engine.local_account_record(&name).await.unwrap().is_none());

        // A present slot naming an ordinary database is an error, not first use.
        let control = Database::create(&instance, owner.signing_key().clone(), Doc::new())
            .await
            .unwrap();
        let broken = serde_json::to_vec(&Locator {
            version: LOCATOR_VERSION,
            account_id: account.root_id().clone(),
            root_id: control.root_id().clone(),
        })
        .unwrap();
        assert!(
            engine
                .compare_exchange_local_account_record(&name, None, &broken)
                .await
                .unwrap()
        );
        let error = open_or_provision(&instance, &owner).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not a local Account state genesis")
        );
        assert_eq!(
            engine.local_account_record(&name).await.unwrap(),
            Some(broken)
        );
    }
}
