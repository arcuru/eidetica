//! Request-local tracking and signer hints, never cached permissions.

use std::sync::Arc;

use super::AccountSession;
use crate::{
    ID, Result,
    account::{
        AccountError, TrackedDatabase,
        local_state::{self, LocalAccountState},
    },
    constants::SETTINGS,
    database::VerifiedStoreTip,
    state::StateError,
};

/// An owned inventory of tracked databases and signer mappings. It does not
/// keep the session or its keys unlocked; each probe requires the creating
/// session. Discard the listing and any partial results on
/// [`AccountError::StaleInventory`]. Each Store observation is independent;
/// this does not freeze target databases or confer Read permission.
pub struct StoreTipListing {
    writer_scope: uuid::Uuid,
    state: Arc<LocalAccountState>,
    // Native login records use exact bytes as their compare/exchange token.
    // Caller-held state instead has immutable, session-local Arc identity.
    raw: Option<Vec<u8>>,
}

impl AccountSession {
    /// Read tracking and signer mappings together for one listing request.
    /// Native sessions still read the full record to check freshness, but
    /// only decode it once. No target is opened or verified.
    pub async fn store_tip_listing(&self) -> Result<StoreTipListing> {
        let (state, raw) = match &self.caller_state {
            Some(state) => (state.lock().await.clone(), None),
            None => {
                let raw = local_state::read_raw(&self.instance, &self.login_id).await?;
                (Arc::new(local_state::decode(raw.as_deref())?), raw)
            }
        };
        self.store_tip_account_boundary().await?;
        Ok(StoreTipListing {
            writer_scope: self.writer_scope,
            state,
            raw,
        })
    }

    // Use the Account handle's actual identity, not the target signer or a
    // default key. The indexed probe also checks delegated Read without
    // opening a transaction or promoting pending Entries on either backend.
    async fn store_tip_account_boundary(&self) -> Result<Vec<VerifiedStoreTip>> {
        let account = &self.account;
        let identity = account
            .database()
            .auth_identity()
            .ok_or(AccountError::InvalidLocalState)?;
        let key = identity
            .hint()
            .pubkey
            .as_ref()
            .ok_or(AccountError::InvalidLocalState)?;
        self.acting_as(key, Some(identity.clone()))?
            .try_verified_store_tips(&self.instance, account.id(), SETTINGS)
            .await?
            .ok_or_else(|| StateError::UnavailableHistory.into())
    }
}

impl StoreTipListing {
    /// Tracking rows as of the start of this request, not access grants.
    pub fn databases(&self) -> impl Iterator<Item = &TrackedDatabase> {
        self.state.databases.values()
    }

    async fn check_inventory(&self, session: &AccountSession) -> Result<()> {
        let current = match &session.caller_state {
            Some(state) => Arc::ptr_eq(&*state.lock().await, &self.state),
            None => local_state::read_raw(&session.instance, &session.login_id).await? == self.raw,
        };
        if !current {
            return Err(AccountError::StaleInventory.into());
        }
        Ok(())
    }

    /// Observe a tracked Store under current Account and target Read. Uses
    /// the session's held keys in normal selection order, but takes mappings
    /// from the same inventory as tracking, not login-time key metadata.
    /// See [`AccountSession::try_verified_store_tips`] for target limits.
    ///
    /// Returns [`AccountError::StaleInventory`] if the supplied session did not
    /// create the listing (including another login to the same Account) or if
    /// a freshness check finds a different local inventory. Native checks
    /// compare record bytes, not a revision counter.
    pub async fn try_verified_store_tips(
        &self,
        session: &AccountSession,
        root_id: &ID,
        store: &str,
    ) -> Result<Option<Vec<VerifiedStoreTip>>> {
        if self.writer_scope != session.writer_scope {
            return Err(AccountError::StaleInventory.into());
        }
        self.check_inventory(session).await?;
        let boundary = session.store_tip_account_boundary().await?;
        if !self.state.databases.contains_key(&root_id.to_string()) {
            return Err(AccountError::DatabaseNotTracked {
                database_id: root_id.clone(),
            }
            .into());
        }
        let (key, identity) = session
            .find_held_key_mapping(root_id, |key| self.state.keys.get(&key.to_string()))
            .ok_or_else(|| AccountError::NoKeyForDatabase {
                database_id: root_id.clone(),
            })?;
        let tips = session
            .acting_as(&key, identity.clone())?
            .try_verified_store_tips(&session.instance, root_id, store)
            .await?;
        if session.store_tip_account_boundary().await? != boundary {
            return Err(StateError::UnavailableHistory.into());
        }
        self.check_inventory(session).await?;
        Ok(tips)
    }
}
