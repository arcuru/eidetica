//! Core entry validation for authentication
//!
//! This module provides the main entry point for validating entries
//! and the AuthValidator struct that coordinates all validation operations.

use std::collections::HashMap;

use tracing::debug;

use super::{ValidationWork, floors::DerivedFloors, resolver::KeyResolver};
use crate::{
    Entry, Error, Instance, Result,
    auth::{
        crypto::verify_entry_signature,
        settings::AuthSettings,
        types::{Operation, ResolvedAuth, SigKey},
    },
    constants::SETTINGS,
};

/// Authentication validator for validating entries and resolving auth information
pub struct AuthValidator {
    /// Cache for resolved authentication data to improve performance
    auth_cache: HashMap<String, ResolvedAuth>,
    /// Key resolver for handling key resolution
    pub(crate) resolver: KeyResolver,
}

impl AuthValidator {
    /// Create a new authentication validator
    pub fn new() -> Self {
        Self {
            auth_cache: HashMap::new(),
            resolver: KeyResolver::new(),
        }
    }

    /// Validate an entry's authentication
    ///
    /// This method answers: "Is this entry valid?" which includes:
    /// 1. Is the signature valid (or is unsigned allowed)?
    /// 2. Does the signing key have permission for what this entry does?
    ///    Settings writes also require permission covering every changed Auth
    ///    grant, before and after the delta, against the causal pre-write state.
    ///    Settings subtree heights must match the main-tree height.
    ///
    /// For entries with name hints that match multiple keys, this method
    /// tries signature verification against each matching key until one succeeds.
    ///
    /// # Returns
    /// - `Ok(true)` - Entry is valid (signature verified with sufficient permissions, or unsigned allowed)
    /// - `Ok(false)` - Entry is invalid (malformed, bad signature, insufficient permissions, etc.)
    /// - `Err(...)` - Actual error (I/O, database failures)
    ///
    /// # Arguments
    /// * `entry` - The entry to validate
    /// * `auth_settings` - Causal pre-write settings for key lookup and Auth-delta
    ///   comparison (genuine genesis uses its own settings)
    /// * `instance` - Instance for loading delegated trees (optional for direct keys)
    pub async fn validate_entry(
        &mut self,
        entry: &Entry,
        auth_settings: &AuthSettings,
        instance: Option<&Instance>,
    ) -> Result<bool> {
        if let Some(verdict) = Self::precheck(entry, auth_settings, ValidationWork::default())? {
            return Ok(verdict);
        }
        self.validate_signed(entry, auth_settings, instance).await
    }

    pub(crate) fn precheck(
        entry: &Entry,
        auth_settings: &AuthSettings,
        work: ValidationWork,
    ) -> Result<Option<bool>> {
        // Malformed entries fail validation
        if entry.auth().malformed_reason().is_some() {
            debug!("Malformed entry detected");
            return Ok(Some(false));
        }

        // Delegation-only databases are authenticated too, at genesis and later.
        let has_auth = !auth_settings.keys_with_work(None, work)?.is_empty()
            || !auth_settings.delegated_trees_with_work(work)?.is_empty()
            || auth_settings.has_global_permission();

        // Handle unsigned entries
        if entry.auth().is_unsigned() {
            if has_auth {
                // Auth is configured but entry is unsigned - invalid
                debug!("Unsigned entry in authenticated database");
                return Ok(Some(false));
            }
            // No auth configured, unsigned is valid
            debug!("Unsigned entry allowed (no auth configured)");
            return Ok(Some(true));
        }

        // Entry is signed but no auth configured - invalid
        if !has_auth {
            debug!("Signed entry but no auth configured");
            return Ok(Some(false));
        }
        Ok(None)
    }

    async fn validate_signed(
        &mut self,
        entry: &Entry,
        auth_settings: &AuthSettings,
        instance: Option<&Instance>,
    ) -> Result<bool> {
        let mut floors =
            if let Some(engine) = instance.and_then(|inst| inst.backend().local_engine()) {
                let mut floors = DerivedFloors::for_entry(engine, entry);
                match floors.prepare(entry).await {
                    Err(Error::Auth(e)) if e.is_delegated_tree_unsynced() => {
                        return Err(Error::Auth(e));
                    }
                    Err(Error::Auth(_)) => return Ok(false),
                    Err(e) => return Err(e),
                    Ok(()) => {}
                }
                Some(floors)
            } else {
                None
            };

        // Resolve matching keys against the signature's pinned snapshots,
        // not live delegated heads. Each step must cover its parent-joined
        // derived floor and its configured pointer.
        let resolution = match (&entry.auth().key, instance) {
            (SigKey::Delegation { .. }, Some(_)) if floors.is_some() => {
                let floors = floors.as_mut().expect("local backend available");
                self.resolver
                    .resolve_sig_key_for_entry(&entry.auth().key, auth_settings, instance, floors)
                    .await
            }
            _ => {
                self.resolver
                    .resolve_sig_key(&entry.auth().key, auth_settings, instance)
                    .await
            }
        };
        let valid =
            self.validate_resolved(entry, auth_settings, resolution, ValidationWork::default())?;
        if valid && let Some(floors) = floors.as_mut() {
            floors.finish(entry).await?;
        }
        Ok(valid)
    }

    pub(crate) fn validate_resolved(
        &self,
        entry: &Entry,
        auth_settings: &AuthSettings,
        resolution: Result<Vec<ResolvedAuth>>,
        work: ValidationWork,
    ) -> Result<bool> {
        work.checkpoint()?;
        let resolved_auths = match resolution {
            Ok(auths) => auths,
            // Not a verdict: the history needed to decide is not held locally.
            // Surface it so the caller can keep the entry unverified and retry.
            Err(Error::Auth(e)) if e.is_delegated_tree_unsynced() => {
                return Err(Error::Auth(e));
            }
            Err(Error::Auth(e)) => {
                debug!("Key resolution failed: {:?}", e);
                return Ok(false);
            }
            Err(e) => return Err(e),
        };

        // Determine operation type from entry content
        let operation = if entry.subtrees().contains(&SETTINGS.to_string()) {
            Operation::WriteSettings
        } else {
            Operation::WriteData
        };

        // Settings replay orders by `_settings` height. System subtrees inherit
        // the entry height, which keeps a settings delta after its causal
        // pre-write state; an explicit override could replay it elsewhere.
        if matches!(operation, Operation::WriteSettings)
            && entry.subtree_height(SETTINGS)? != entry.height()
        {
            debug!("Settings subtree height differs from entry height");
            return Ok(false);
        }

        // Auth changes additionally require the signer to outrank every grant
        // they touch, judged against this entry's pre-write auth state.
        let required_auth = match (&operation, entry.data(SETTINGS)) {
            (Operation::WriteSettings, Ok(delta)) => {
                match super::permissions::required_auth_change_permission(auth_settings, delta) {
                    Ok(required) => required,
                    Err(e) => {
                        debug!("Undecodable settings delta: {:?}", e);
                        return Ok(false);
                    }
                }
            }
            _ => None,
        };

        // Try signature verification + permission check against each candidate
        work.candidates(resolved_auths.len())?;
        for resolved_auth in resolved_auths {
            work.checkpoint()?;
            // Skip keys that do not currently grant access
            if !resolved_auth.grants_access() {
                debug!("Skipping inactive key: {:?}", resolved_auth.key_status);
                continue;
            }

            // Try to verify the signature with this key
            if verify_entry_signature(entry, &resolved_auth.public_key).is_ok() {
                debug!("Signature verified, checking permissions");
                // Signature verified - now check permissions
                if self.check_permissions(&resolved_auth, &operation)?
                    && required_auth.is_none_or(|r| resolved_auth.effective_permission >= r)
                {
                    debug!("Entry valid: signature verified with sufficient permissions");
                    return Ok(true);
                }
                debug!("Signature valid but insufficient permissions, trying next key");
                // Continue to try other keys that might have higher permissions
            }
        }

        // No key verified with sufficient permissions
        debug!("Entry invalid: no key verified with sufficient permissions");
        Ok(false)
    }

    /// Resolve authentication identifier to concrete authentication information
    ///
    /// Returns all matching ResolvedAuth entries. For name hints that match
    /// multiple keys, all matches are returned so the caller can try signature
    /// verification against each.
    ///
    /// # Arguments
    /// * `sig_key` - The signature key identifier to resolve
    /// * `auth_settings` - Authentication settings containing auth configuration
    /// * `instance` - Instance for loading delegated trees (required for Delegation sig_key)
    pub async fn resolve_sig_key(
        &mut self,
        sig_key: &SigKey,
        auth_settings: &AuthSettings,
        instance: Option<&Instance>,
    ) -> Result<Vec<ResolvedAuth>> {
        // Delegate to the resolver
        self.resolver
            .resolve_sig_key(sig_key, auth_settings, instance)
            .await
    }

    /// Check if a resolved authentication has sufficient permissions for an operation
    pub fn check_permissions(
        &self,
        resolved: &ResolvedAuth,
        operation: &Operation,
    ) -> Result<bool> {
        super::permissions::check_permissions(resolved, operation)
    }

    /// Clear the authentication cache
    pub fn clear_cache(&mut self) {
        self.auth_cache.clear();
        self.resolver.clear_cache();
    }
}

impl Default for AuthValidator {
    fn default() -> Self {
        Self::new()
    }
}
