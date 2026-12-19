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

/// One listing of tracked databases. Discard it and restart the listing on
/// [`AccountError::StaleInventory`]. Each Store observation is independent;
/// this does not freeze target databases or confer Read permission.
pub struct StoreTipListing<'a> {
    session: &'a AccountSession,
    state: Arc<LocalAccountState>,
    // Native login records use exact bytes as their compare/exchange token.
    // Caller-held state instead has immutable, session-local Arc identity.
    raw: Option<Vec<u8>>,
}

impl AccountSession {
    /// Read tracking and signer mappings together for one listing request.
    /// Native sessions still read the full record to check freshness, but
    /// only decode it once. No target is opened or verified.
    pub async fn store_tip_listing(&self) -> Result<StoreTipListing<'_>> {
        let (state, raw) = match &self.caller_state {
            Some(state) => (state.lock().await.clone(), None),
            None => {
                let raw = local_state::read_raw(&self.instance, &self.login_id).await?;
                (Arc::new(local_state::decode(raw.as_deref())?), raw)
            }
        };
        let listing = StoreTipListing {
            session: self,
            state,
            raw,
        };
        listing.account_boundary().await?;
        Ok(listing)
    }
}

impl StoreTipListing<'_> {
    /// Tracking rows as of the start of this request, not access grants.
    pub fn databases(&self) -> impl Iterator<Item = &TrackedDatabase> {
        self.state.databases.values()
    }

    async fn check_inventory(&self) -> Result<()> {
        let current = match &self.session.caller_state {
            Some(state) => Arc::ptr_eq(&*state.lock().await, &self.state),
            None => {
                local_state::read_raw(&self.session.instance, &self.session.login_id).await?
                    == self.raw
            }
        };
        if !current {
            return Err(AccountError::StaleInventory.into());
        }
        Ok(())
    }

    // Use the Account handle's actual identity, not the target signer or a
    // default key. The indexed probe also checks delegated Read without
    // opening a transaction or promoting pending Entries on either backend.
    async fn account_boundary(&self) -> Result<Vec<VerifiedStoreTip>> {
        let account = &self.session.account;
        let identity = account
            .database()
            .auth_identity()
            .ok_or(AccountError::InvalidLocalState)?;
        let key = identity
            .hint()
            .pubkey
            .as_ref()
            .ok_or(AccountError::InvalidLocalState)?;
        self.session
            .acting_as(key, Some(identity.clone()))?
            .try_verified_store_tips(&self.session.instance, account.id(), SETTINGS)
            .await?
            .ok_or_else(|| StateError::UnavailableHistory.into())
    }

    /// Observe a tracked Store under current Account and target Read. Uses
    /// the session's held keys in normal selection order, but takes mappings
    /// from the same inventory as tracking, not login-time key metadata.
    /// See [`AccountSession::try_verified_store_tips`] for target limits.
    pub async fn try_verified_store_tips(
        &self,
        root_id: &ID,
        store: &str,
    ) -> Result<Option<Vec<VerifiedStoreTip>>> {
        self.check_inventory().await?;
        let boundary = self.account_boundary().await?;
        if !self.state.databases.contains_key(&root_id.to_string()) {
            return Err(AccountError::DatabaseNotTracked {
                database_id: root_id.clone(),
            }
            .into());
        }
        let (key, identity) = self
            .session
            .key_manager
            .list_key_ids()
            .into_iter()
            .find_map(|key| {
                let metadata = self.state.keys.get(&key.to_string())?;
                let identity = metadata.database_sigkeys.get(root_id)?;
                Some((key, identity.clone()))
            })
            .ok_or_else(|| AccountError::NoKeyForDatabase {
                database_id: root_id.clone(),
            })?;
        let tips = self
            .session
            .acting_as(&key, identity)?
            .try_verified_store_tips(&self.session.instance, root_id, store)
            .await?;
        if self.account_boundary().await? != boundary {
            return Err(StateError::UnavailableHistory.into());
        }
        self.check_inventory().await?;
        Ok(tips)
    }
}
