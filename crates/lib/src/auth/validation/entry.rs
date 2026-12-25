//! Core entry validation for authentication
//!
//! This module provides the main entry point for validating entries
//! and the AuthValidator struct that coordinates all validation operations.

use std::collections::HashMap;

use tracing::debug;

use super::{floors::DerivedFloors, resolver::KeyResolver};
use crate::{
    Entry, Error, Instance, Result,
    auth::{
        crypto::verify_entry_signature,
        settings::AuthSettings,
        types::{Operation, ResolvedAuth, SigKey},
    },
    constants::SETTINGS,
    database::scoped::{Decision, Need, Rejection, ScopedEvidence},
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
        // The shared resolver can reconstruct delegated floors and Settings;
        // don't inline its whole future into every legacy transaction.
        let decision =
            Box::pin(self.validate_entry_with_evidence(entry, auth_settings, instance, None))
                .await?;
        Ok(decision == Decision::Accepted)
    }

    pub(crate) async fn validate_entry_with_evidence(
        &mut self,
        entry: &Entry,
        auth_settings: &AuthSettings,
        instance: Option<&Instance>,
        evidence: Option<ScopedEvidence<'_>>,
    ) -> Result<Decision> {
        let invalid = Decision::Invalid(Rejection::HistoricalAuthority);
        // Malformed entries fail validation
        if entry.auth().malformed_reason().is_some() {
            debug!("Malformed entry detected");
            return Ok(invalid);
        }

        // Delegation-only databases are authenticated too, at genesis and later.
        let has_auth = !auth_settings.get_all_keys()?.is_empty()
            || !auth_settings.get_all_delegated_trees()?.is_empty()
            || auth_settings.has_global_permission();

        // The pre-state selects signature mode. A first unsigned Settings
        // write still has to prove the pointers in its resulting state.
        let unsigned = entry.auth().is_unsigned();
        if unsigned == has_auth {
            return Ok(invalid);
        }
        let operation = if entry.in_subtree(SETTINGS) {
            // Settings replay must follow the causal pre-write state.
            if entry.subtree_height(SETTINGS)? != entry.height() {
                return Ok(invalid);
            }
            Operation::WriteSettings
        } else if unsigned {
            return Ok(Decision::Accepted);
        } else {
            Operation::WriteData
        };

        let mut needs = Vec::new();
        let mut floors =
            if let Some(engine) = instance.and_then(|inst| inst.backend().local_engine()) {
                let mut floors = DerivedFloors::for_entry(engine, entry);
                floors.evidence = evidence;
                match floors.prepare(entry).await {
                    Err(Error::Auth(e)) if e.is_delegated_tree_unsynced() => {
                        return Err(Error::Auth(e));
                    }
                    Err(Error::Auth(_)) => return Ok(invalid),
                    Err(e) => return Err(e),
                    Ok(pointer_needs) => needs = pointer_needs,
                }
                Some(floors)
            } else {
                None
            };

        if unsigned {
            // Without a local engine we cannot establish the post-write floors.
            let Some(floors) = floors.as_mut() else {
                return Ok(invalid);
            };
            return floors.finish(entry, needs).await;
        }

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
        let resolved_auths = match resolution {
            Ok(auths) => Some(auths),
            // Not a verdict: the history needed to decide is not held locally.
            // Surface it so the caller can keep the entry unverified and retry.
            Err(Error::Auth(e)) if e.is_delegated_tree_unsynced() => {
                let Some(floors) = floors
                    .as_ref()
                    .filter(|_| evidence.is_some_and(|e| !e.allows_legacy()))
                else {
                    return Err(Error::Auth(e));
                };
                needs.extend(Need::delegated(*e)?);
                match floors.check_claims(entry, &mut needs).await {
                    Ok(()) => None,
                    Err(Error::Auth(_)) => return Ok(invalid),
                    Err(e) => return Err(e),
                }
            }
            Err(Error::Auth(e)) => {
                debug!("Key resolution failed: {:?}", e);
                return Ok(invalid);
            }
            Err(e) => return Err(e),
        };

        // Auth changes additionally require the signer to outrank every grant
        // they touch, judged against this entry's pre-write auth state.
        let required_auth = match (&operation, entry.data(SETTINGS)) {
            (Operation::WriteSettings, Ok(delta)) => {
                match super::permissions::required_auth_change_permission(auth_settings, delta) {
                    Ok(required) => required,
                    Err(e) => {
                        debug!("Undecodable settings delta: {:?}", e);
                        return Ok(invalid);
                    }
                }
            }
            _ => None,
        };

        let Some(resolved_auths) = resolved_auths else {
            // Missing proof cannot give a signer more than the already
            // established delegation ceiling, including for grant changes.
            if let Some(max) = floors.as_ref().and_then(|f| f.signer_ceiling)
                && (!super::permissions::allows_operation(max, &operation)
                    || required_auth.is_some_and(|required| max < required))
            {
                return Ok(invalid);
            }
            return Ok(Decision::pending(needs));
        };

        // Try signature verification + permission check against each candidate
        for resolved_auth in resolved_auths {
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
                    if let Some(floors) = floors.as_mut() {
                        return floors.finish(entry, needs).await;
                    }
                    return Ok(Decision::Accepted);
                }
                debug!("Signature valid but insufficient permissions, trying next key");
                // Continue to try other keys that might have higher permissions
            }
        }

        // No key verified with sufficient permissions
        debug!("Entry invalid: no key verified with sufficient permissions");
        Ok(invalid)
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
