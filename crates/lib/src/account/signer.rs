//! Immutable acting handles, independent of bundle storage and login names.

use crate::{
    Database, ID, Instance, Result,
    auth::{SigKey, crypto::PublicKey},
    database::{DatabaseKey, VerifiedStoreTip, store_tips::StoreTipObservation},
};

/// An Account locator paired with one actual signer and explicit Auth identity.
///
/// The locator is organizational context, never authorization. A direct key
/// needs no Identity database. Delegated use passes the exact `DatabaseKey`
/// identity produced by the Identity API; no referenced Identity or default
/// signer is implicitly selected. Constructing another handle never rebinds
/// this one, nor does dropping a bundle invalidate a retained signer handle.
#[derive(Clone, Debug)]
pub struct AccountSigner {
    account_id: ID,
    key: DatabaseKey,
    // Standalone signers use the non-session checkpoint partition.
    writer_scope: Option<uuid::Uuid>,
}

impl AccountSigner {
    /// Bind an explicit signer and Account locator. This performs no storage
    /// lookup, authorization grant, key import, or daemon login.
    pub fn new(account_id: ID, key: impl Into<DatabaseKey>) -> Self {
        let (signer, mut identity) = key.into().into_parts();
        // A name-only hint must not fall back to the service connection's login
        // key. Narrow the hint to this actual signer, without changing its path.
        if identity.hint().pubkey.is_none() {
            identity.hint_mut().pubkey = Some(signer.public_key());
        }
        Self {
            account_id,
            key: DatabaseKey::with_identity(signer, identity),
            writer_scope: None,
        }
    }

    pub(crate) fn with_writer_scope(mut self, writer_scope: uuid::Uuid) -> Self {
        self.writer_scope = Some(writer_scope);
        self
    }

    pub(crate) fn signing_key(&self) -> &crate::auth::crypto::PrivateKey {
        self.key.signing_key()
    }

    pub fn account_id(&self) -> &ID {
        &self.account_id
    }
    pub fn key_id(&self) -> PublicKey {
        self.key.public_key()
    }
    pub fn identity(&self) -> &SigKey {
        self.key.identity()
    }

    /// Return a newly bound handle using this actual key and an explicit Auth
    /// identity. The old handle retains its original identity and signer.
    pub fn with_identity(&self, identity: SigKey) -> Self {
        Self {
            writer_scope: self.writer_scope,
            ..Self::new(
                self.account_id.clone(),
                DatabaseKey::with_identity(self.key.signing_key().clone(), identity),
            )
        }
    }

    /// Open an already-initialized instance and prove signer possession to a
    /// service without fetching or registering a daemon-held login bundle.
    /// Embedded connections use the same signer API without a wire handshake.
    /// Each call creates its own connection; no existing connection is rebound.
    pub async fn connect(&self, url: impl AsRef<str>) -> Result<Instance> {
        let instance = Instance::connect(url).await?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            connection
                .authenticate_signer(self.key.signing_key())
                .await?;
        }
        Ok(instance)
    }

    /// Open this locator with this signer under ordinary Account Auth.
    pub async fn open_account(&self, instance: &Instance) -> Result<super::Account> {
        self.open_database(instance, &self.account_id)
            .await
            .map(super::Account::new)
    }

    /// Open exactly this target with this actual signer/identity. A locator or
    /// reference is not a grant; target Auth and proof validation are unchanged.
    pub async fn open_database(&self, instance: &Instance, root_id: &ID) -> Result<Database> {
        self.check_identity()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            connection
                .register_session_key(self.key.signing_key())
                .await?;
            return Ok(Database::open_remote(
                instance,
                connection.with_signer(self.key.signing_key().clone()),
                root_id,
                self.key.identity().clone(),
            )
            .await?
            .with_key(self.key.clone())
            .with_writer_scope(self.writer_scope));
        }
        let database = Database::open(instance, root_id)
            .await?
            .with_key(self.key.clone());
        // Local opening alone is a handle construction. Check the selected Auth
        // path as the remote open gate does; do not return a fallback identity.
        database.current_permission().await?;
        Ok(database.with_writer_scope(self.writer_scope))
    }

    /// Observe the current verified tips of one named Store with this identity.
    /// Pass an embedded instance or an authenticated service connection.
    /// Unlike [`Self::open_database`], this does not open a general read handle,
    /// read application history, or run opportunistic verification. The engine
    /// checks current Read (including live delegation) on every call.
    ///
    /// `None` means no complete observation: for example a missing Store,
    /// unsettled verification, a concurrent change, or a work limit. It is
    /// neither an empty Store nor permission to fall back to raw history.
    /// A main frontier over 256 tips or a Store frontier over 64 tips (including
    /// Settings) makes the observation unavailable, not partial. Only the ID,
    /// advisory time and delta presence cross the service. The engine still
    /// loads whole Entries for the selected tips and bounded authority evidence.
    pub async fn try_verified_store_tips(
        &self,
        instance: &Instance,
        root_id: &ID,
        store: &str,
    ) -> Result<Option<Vec<VerifiedStoreTip>>> {
        self.check_identity()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = instance.remote_connection() {
            return connection
                .with_signer(self.key.signing_key().clone())
                .try_verified_store_tips(
                    root_id.clone(),
                    self.key.identity().clone(),
                    store.to_owned(),
                )
                .await;
        }
        StoreTipObservation::read(
            instance,
            &self.key.public_key(),
            self.key.identity(),
            root_id,
            store,
        )
        .await
    }

    fn check_identity(&self) -> Result<()> {
        if self.key.identity().hint().pubkey.as_ref() != Some(&self.key.public_key()) {
            return Err(crate::auth::AuthError::InvalidAuthConfiguration {
                reason: "Signer does not match the Auth identity public-key hint".to_owned(),
            }
            .into());
        }
        Ok(())
    }
}
