//! Identity database wrapper.
//!
//! An identity is an ordinary database whose authentication settings contain the
//! identity's member keys. Its root ID is the stable address used by delegations.

use crate::{
    Database, Result,
    account::{Account, AccountSigner},
    auth::{
        crypto::{PrivateKey, PublicKey},
        settings::AuthSettings,
        types::{
            AuthKey, DelegatedTreeRef, DelegationStep, PermissionBounds, SigKey, TreeReference,
        },
    },
    entry::ID,
    sync::DatabaseTicket,
};

/// A locally tracked identity backed by a dedicated database.
#[derive(Debug)]
pub struct Identity {
    database: Database,
    key_id: PublicKey,
    signer: AccountSigner,
    name: String,
}

/// The outcome of registering an existing identity.
// Return the ordinary handle directly, like create_identity, without another allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum IdentityRegistration {
    /// Membership is visible locally and the returned handle is ready to use.
    Active(Identity),
    /// Approval or its synced state is still pending; activate explicitly later.
    Pending,
}

impl Identity {
    pub(crate) fn new(
        database: Database,
        key_id: PublicKey,
        signer: AccountSigner,
        name: String,
    ) -> Self {
        Self {
            database,
            key_id,
            signer,
            name,
        }
    }

    /// The stable identity address.
    pub fn root_id(&self) -> &ID {
        self.database.root_id()
    }

    /// The selected local signing key's public key.
    pub fn key_id(&self) -> &PublicKey {
        &self.key_id
    }

    /// The local tracking name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The underlying identity database.
    pub fn database(&self) -> &Database {
        &self.database
    }

    /// Open a database specifically through this identity root.
    ///
    /// Direct and global paths for the same public key are deliberately ignored:
    /// the selected path must start at this identity's root.
    pub async fn open_database(&self, root_id: &ID) -> Result<Database> {
        let instance = self.database.instance()?;
        self.signer
            .with_identity(self.delegation_key().await?)
            .open_database(&instance, root_id)
            .await
    }

    /// Open a referenced Account through this exact Identity, without logging in to it.
    pub async fn open_account(&self, root_id: &ID) -> Result<Account> {
        self.open_database(root_id).await.map(Account::new)
    }

    /// Fetch an already-delegating Account from an ordinary ticket and open it
    /// using this locally Verified Identity membership and its exact path.
    ///
    /// This is a foreground, read-authorized pull, not a membership request,
    /// Account login, key grant, or enrollment for background sync. The peer
    /// must support delegated pull v1 and allow serving the entire accepted
    /// cut. Missing proof, oversized history and moved authority or policy
    /// refuse the pull; no legacy join or alternate signer is attempted.
    /// The caller retains the signing key in both embedded and connected use.
    ///
    /// Use an encrypted, authenticated transport (e.g. Iroh) for private data
    /// over an untrusted network. The request signature does not encrypt it.
    /// A failed local verification or open can leave received entries in storage;
    /// it does not return an Account or imply that missing Identity proof was fetched.
    pub async fn fetch_account(&self, ticket: &DatabaseTicket) -> Result<Account> {
        let instance = self.database.instance()?;
        let proof = self.database.snapshot().await?;
        let root = ticket.database_id();
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            connection
                .pull_delegated(
                    ticket,
                    self.signing_key(),
                    self.root_id(),
                    &proof,
                    instance.clock().now_millis(),
                )
                .await?;
        } else {
            self.fetch_local(&instance, ticket, &proof).await?;
        }
        #[cfg(not(all(unix, feature = "service")))]
        self.fetch_local(&instance, ticket, &proof).await?;
        self.signer
            .with_identity(self.delegation_key_at(proof.into_tips()))
            .open_database(&instance, root)
            .await
            .map(Account::new)
    }

    async fn fetch_local(
        &self,
        instance: &crate::Instance,
        ticket: &DatabaseTicket,
        proof: &crate::Snapshot,
    ) -> Result<()> {
        let sync = instance
            .sync()
            .ok_or(crate::sync::SyncError::SyncNotEnabled)?;
        sync.pull_delegated(ticket, self.signing_key(), self.root_id(), proof)
            .await
    }

    /// Add or update a member key.
    pub async fn add_key(&self, pubkey: &PublicKey, auth_key: AuthKey) -> Result<()> {
        let tx = self.database.new_transaction().await?;
        tx.get_settings()?.set_auth_key(pubkey, auth_key).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Revoke a member key.
    pub async fn revoke_key(&self, pubkey: &PublicKey) -> Result<()> {
        let tx = self.database.new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(pubkey).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Read the identity's authentication settings.
    pub async fn keys(&self) -> Result<AuthSettings> {
        self.database.get_settings().await?.auth_snapshot().await
    }

    /// Build a delegation reference to the identity's current snapshot.
    pub async fn as_delegation(
        &self,
        permission_bounds: PermissionBounds,
    ) -> Result<DelegatedTreeRef> {
        Ok(DelegatedTreeRef {
            permission_bounds,
            tree: TreeReference {
                root: self.root_id().clone(),
                tips: self.database.snapshot().await?.into_tips(),
            },
        })
    }

    /// Build the exact signing identity rooted at this identity database.
    pub async fn delegation_key(&self) -> Result<SigKey> {
        Ok(self.delegation_key_at(self.database.snapshot().await?.into_tips()))
    }

    pub(crate) fn delegation_key_at(&self, tips: Vec<ID>) -> SigKey {
        SigKey::Delegation {
            path: vec![DelegationStep {
                tree: self.root_id().clone(),
                tips,
            }],
            hint: crate::auth::types::KeyHint::from_pubkey(&self.key_id),
        }
    }

    pub(crate) fn signing_key(&self) -> &PrivateKey {
        self.signer.signing_key()
    }

    /// Retrieve the ordinary ticket locator after enabling sharing on this handle.
    pub async fn ticket(&self) -> Result<DatabaseTicket> {
        self.database.ticket().await
    }
}
