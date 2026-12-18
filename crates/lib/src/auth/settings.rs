//! Authentication settings management for Eidetica
//!
//! This module provides a wrapper around Doc for managing authentication
//! settings. Public keys index direct grants; optional display names may repeat
//! and can be used as lookup hints in signatures.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::errors::AuthError;
use crate::{
    Result,
    auth::{
        crypto::PublicKey,
        permission::validate_permission_bounds,
        types::{AuthKey, DelegatedTreeRef, KeyHint, KeyStatus, Permission, ResolvedAuth, SigKey},
    },
    crdt::{Doc, doc::Value},
    entry::ID,
};

/// Authentication settings view/interface over Doc data
///
/// Keys are stored by pubkey in the "keys" sub-object.
/// Delegations are stored by root tree ID in the "delegations" sub-object.
/// Global permission is stored in the "global" sub-object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSettings {
    /// Doc data from _settings.auth - this is a view, not the authoritative copy
    inner: Doc,
}

impl From<Doc> for AuthSettings {
    fn from(doc: Doc) -> Self {
        Self { inner: doc }
    }
}

impl From<AuthSettings> for Doc {
    fn from(settings: AuthSettings) -> Doc {
        settings.inner
    }
}

impl AuthSettings {
    /// Create a new empty auth settings view
    pub fn new() -> Self {
        Self { inner: Doc::new() }
    }

    /// Get the underlying Doc for direct access
    pub fn as_doc(&self) -> &Doc {
        &self.inner
    }

    /// Get mutable access to the underlying Doc
    pub fn as_doc_mut(&mut self) -> &mut Doc {
        &mut self.inner
    }

    /// Check recognized policy before scoped verification uses the permissive
    /// native lookup APIs. Doc lookups and iteration exclude tombstones.
    pub(crate) fn validate_scoped_policy(&self) -> Result<()> {
        let malformed = |field: &str| AuthError::InvalidAuthConfiguration {
            reason: format!("malformed scoped auth field: {field}"),
        };
        let valid_key = |value: &Value| {
            value.as_doc().is_some_and(|doc| {
                AuthKey::try_from(doc).is_ok()
                    && doc.get("name").is_none_or(|name| name.as_text().is_some())
            })
        };

        if let Some(keys) = self.inner.get("keys") {
            for (name, value) in keys.as_doc().ok_or_else(|| malformed("keys"))?.iter() {
                if PublicKey::from_prefixed_string(name).is_err() || !valid_key(value) {
                    return Err(malformed("keys").into());
                }
            }
        }
        if let Some(global) = self.inner.get("global")
            && !valid_key(global)
        {
            return Err(malformed("global").into());
        }
        if let Some(delegations) = self.inner.get("delegations") {
            let invalid = || malformed("delegations");
            for (name, value) in delegations.as_doc().ok_or_else(invalid)?.iter() {
                let doc = value.as_doc().ok_or_else(invalid)?;
                let reference = DelegatedTreeRef::try_from(doc).map_err(|_| invalid())?;
                let root = ID::parse(name).map_err(|_| invalid())?;
                if root.is_empty() || root != reference.tree.root {
                    return Err(invalid().into());
                }
                if !validate_permission_bounds(&reference.permission_bounds) {
                    return Err(invalid().into());
                }
                // The native decoder can skip malformed optional fields.
                if doc
                    .get("permission_bounds.min")
                    .is_some_and(|v| v.as_doc().is_none())
                {
                    return Err(invalid().into());
                }
                if let Some(tips) = doc.get("tree.tips") {
                    for (index, value) in tips.as_doc().ok_or_else(invalid)?.iter() {
                        if index.parse::<usize>().is_err() || value.as_text().is_none() {
                            return Err(invalid().into());
                        }
                    }
                    if reference.tree.tips.iter().any(ID::is_empty) {
                        return Err(invalid().into());
                    }
                }
            }
        }
        Ok(())
    }

    // ==================== Key Operations ====================

    /// Add a new authentication key by pubkey (fails if key already exists)
    ///
    /// # Arguments
    /// * `pubkey` - The public key
    /// * `key` - The AuthKey containing permissions, status, and optional name
    pub fn add_key(&mut self, pubkey: &PublicKey, key: AuthKey) -> Result<()> {
        let pubkey_str = pubkey.to_string();

        // Check if key already exists
        if self.get_key_by_str(&pubkey_str).is_ok() {
            return Err(AuthError::KeyAlreadyExists {
                key_name: pubkey_str,
            }
            .into());
        }

        self.inner.set(format!("keys.{pubkey_str}"), key);
        Ok(())
    }

    /// Explicitly overwrite an existing authentication key
    pub fn overwrite_key(&mut self, pubkey: &PublicKey, key: AuthKey) -> Result<()> {
        let pubkey_str = pubkey.to_string();
        self.inner.set(format!("keys.{pubkey_str}"), key);
        Ok(())
    }

    /// Get a key by its public key
    pub fn get_key_by_pubkey(&self, pubkey: &PublicKey) -> Result<AuthKey> {
        self.get_key_by_str(&pubkey.to_string())
    }

    /// Get a key by its public key string
    ///
    /// Internal helper used by `get_key_by_pubkey` and `resolve_hint` (which
    /// already has strings from Doc storage).
    fn get_key_by_str(&self, pubkey: &str) -> Result<AuthKey> {
        match self.inner.get(format!("keys.{pubkey}")) {
            Some(Value::Doc(doc)) => AuthKey::try_from(doc).map_err(|e| {
                AuthError::InvalidKeyFormat {
                    reason: e.to_string(),
                }
                .into()
            }),
            Some(_) => Err(AuthError::InvalidKeyFormat {
                reason: format!("key '{pubkey}' is not a Doc"),
            }
            .into()),
            None => Err(AuthError::KeyNotFound {
                key_name: pubkey.to_string(),
            }
            .into()),
        }
    }

    /// Find keys by name (may return multiple if names collide)
    ///
    /// Returns Vec of (pubkey, AuthKey) tuples sorted by pubkey for deterministic ordering.
    pub fn find_keys_by_name(&self, name: &str) -> Vec<(String, AuthKey)> {
        let mut matches = Vec::new();

        // Get all keys and filter by name
        if let Ok(all_keys) = self.get_all_keys() {
            for (pubkey, auth_key) in all_keys {
                if auth_key.name() == Some(name) {
                    matches.push((pubkey, auth_key));
                }
            }
        }

        // Sort by pubkey for deterministic ordering
        matches.sort_by(|a, b| a.0.cmp(&b.0));
        matches
    }

    /// Get all authentication keys
    pub fn get_all_keys(&self) -> Result<HashMap<String, AuthKey>> {
        let mut result: HashMap<String, AuthKey> = HashMap::new();

        // Get the "keys" sub-doc
        if let Some(Value::Doc(keys_doc)) = self.inner.get("keys") {
            for (pubkey, value) in keys_doc.iter() {
                if let Value::Doc(key_doc) = value
                    && let Ok(auth_key) = AuthKey::try_from(key_doc)
                {
                    result.insert(pubkey.clone(), auth_key);
                }
            }
        }

        Ok(result)
    }

    /// Rename a key by pubkey
    ///
    /// Updates only the display name of an existing key, preserving its
    /// permissions and status.
    pub fn rename_key(&mut self, pubkey: &PublicKey, name: Option<&str>) -> Result<()> {
        let pubkey_str = pubkey.to_string();
        let mut auth_key = self.get_key_by_str(&pubkey_str)?;
        auth_key.set_name(name);
        self.inner.set(format!("keys.{pubkey_str}"), auth_key);
        Ok(())
    }

    /// Revoke a key by pubkey
    pub fn revoke_key(&mut self, pubkey: &PublicKey) -> Result<()> {
        let pubkey_str = pubkey.to_string();
        let mut auth_key = self.get_key_by_str(&pubkey_str)?;
        auth_key.set_status(KeyStatus::Revoked);
        self.inner.set(format!("keys.{pubkey_str}"), auth_key);
        Ok(())
    }

    // ==================== Delegation Operations ====================

    /// Add or update a delegated tree reference
    ///
    /// The delegation is stored by root tree ID, extracted from `tree_ref.tree.root`.
    /// This ensures collision-resistant storage similar to key storage by pubkey.
    pub fn add_delegated_tree(&mut self, tree_ref: DelegatedTreeRef) -> Result<()> {
        let root_id = tree_ref.tree.root.to_string();
        self.inner.set(format!("delegations.{root_id}"), tree_ref);
        Ok(())
    }

    /// Get a delegated tree reference by root tree ID
    pub fn get_delegated_tree(&self, root_id: &ID) -> Result<DelegatedTreeRef> {
        match self.inner.get(format!("delegations.{root_id}")) {
            Some(Value::Doc(doc)) => DelegatedTreeRef::try_from(doc).map_err(|e| {
                AuthError::InvalidAuthConfiguration {
                    reason: format!("Invalid delegated tree format: {e}"),
                }
                .into()
            }),
            Some(_) => Err(AuthError::InvalidAuthConfiguration {
                reason: format!("delegation '{root_id}' is not a Doc"),
            }
            .into()),
            None => Err(AuthError::DelegationNotFound {
                tree_id: root_id.clone(),
            }
            .into()),
        }
    }

    /// Get all delegated tree references
    ///
    /// Returns a map from root tree ID to the delegation reference.
    pub fn get_all_delegated_trees(&self) -> Result<HashMap<ID, DelegatedTreeRef>> {
        let mut result: HashMap<ID, DelegatedTreeRef> = HashMap::new();

        // Get the "delegations" sub-doc
        if let Some(Value::Doc(delegations_doc)) = self.inner.get("delegations") {
            for (root_id_str, value) in delegations_doc.iter() {
                if let Value::Doc(doc) = value
                    && let Ok(tree_ref) = DelegatedTreeRef::try_from(doc)
                {
                    let root_id = ID::parse(root_id_str)?;
                    result.insert(root_id, tree_ref);
                }
            }
        }

        Ok(result)
    }

    // ==================== Global Permission ====================

    /// Set the global permission
    ///
    /// Stores the global permission at the `global` path, separate from
    /// individual key entries in the `keys` namespace.
    pub fn set_global_permission(&mut self, key: AuthKey) {
        self.inner.set("global", key);
    }

    /// Get the global permission AuthKey
    ///
    /// Reads from the `global` path.
    pub fn get_global_key(&self) -> Result<AuthKey> {
        match self.inner.get("global") {
            Some(Value::Doc(doc)) => AuthKey::try_from(doc).map_err(|e| {
                AuthError::InvalidKeyFormat {
                    reason: e.to_string(),
                }
                .into()
            }),
            Some(_) => Err(AuthError::InvalidKeyFormat {
                reason: "global key is not a Doc".to_string(),
            }
            .into()),
            None => Err(AuthError::KeyNotFound {
                key_name: "global".to_string(),
            }
            .into()),
        }
    }

    // ==================== Key Hint Resolution ====================

    /// Resolve a key hint to matching authentication info
    ///
    /// Returns Vec of ResolvedAuth. For pubkey hints, returns at most one.
    /// A name-only hint may return multiple candidates. For entry validation the
    /// same active candidate must verify the signature and authorize the operation.
    ///
    /// # Name Collision Handling
    ///
    /// When multiple keys share the same name, all matching keys are returned.
    /// The order is deterministic, but it does not identify the signer.
    pub fn resolve_hint(&self, hint: &KeyHint) -> Result<Vec<ResolvedAuth>> {
        // Handle global permission
        if hint.is_global() {
            // Global hint - check that global permission exists
            let global_key =
                self.get_global_key()
                    .map_err(|_| AuthError::InvalidAuthConfiguration {
                        reason: "Global hint used but no global permission configured".to_string(),
                    })?;

            // The actual pubkey is directly in hint.pubkey
            let actual_pubkey =
                hint.pubkey
                    .as_ref()
                    .ok_or_else(|| AuthError::InvalidAuthConfiguration {
                        reason: "Global hint has no pubkey".to_string(),
                    })?;

            // Return ResolvedAuth with actual pubkey and global permission
            // There is only 1 global, no need to look for others
            return Ok(vec![ResolvedAuth {
                public_key: actual_pubkey.clone(),
                effective_permission: *global_key.permissions(),
                key_status: global_key.status().clone(),
            }]);
        }

        // Direct pubkey lookup
        if let Some(pubkey) = &hint.pubkey {
            return match self.get_key_by_pubkey(pubkey) {
                Ok(key) => Ok(vec![ResolvedAuth {
                    public_key: pubkey.clone(),
                    effective_permission: *key.permissions(),
                    key_status: key.status().clone(),
                }]),
                Err(e) => Err(e),
            };
        }

        // Name lookup - may return multiple matches
        if let Some(name) = &hint.name {
            let matches = self.find_keys_by_name(name);
            if matches.is_empty() {
                return Err(AuthError::KeyNotFound {
                    key_name: name.clone(),
                }
                .into());
            }
            // Convert all matches to ResolvedAuth
            let mut results = Vec::with_capacity(matches.len());
            for (pubkey, auth_key) in matches {
                results.push(ResolvedAuth {
                    public_key: PublicKey::from_prefixed_string(&pubkey)?,
                    effective_permission: *auth_key.permissions(),
                    key_status: auth_key.status().clone(),
                });
            }
            return Ok(results);
        }

        // No hint set - empty/unsigned
        Ok(vec![])
    }

    // ==================== Permission Helpers ====================

    /// Check if global permission exists and is active
    pub fn has_global_permission(&self) -> bool {
        self.get_global_permission().is_some()
    }

    /// Get global permission level if it exists and is active
    pub fn get_global_permission(&self) -> Option<Permission> {
        if let Ok(key) = self.get_global_key()
            && *key.status() == KeyStatus::Active
        {
            Some(*key.permissions())
        } else {
            None
        }
    }

    /// Find all SigKeys that a public key can use to access this database
    ///
    /// Returns (SigKey, Permission) tuples sorted by permission (highest first)
    pub fn find_all_sigkeys_for_pubkey(&self, pubkey: &PublicKey) -> Vec<(SigKey, Permission)> {
        let mut results = Vec::new();

        // Check if this pubkey has an active direct key entry. A revoked or
        // inactive key is not a usable access method, and callers treat a
        // returned SigKey as authorization (bootstrap access checks,
        // `open_database`, operation signing), so discovery must not offer it.
        if let Ok(auth_key) = self.get_key_by_pubkey(pubkey)
            && auth_key.is_active()
        {
            results.push((SigKey::from_pubkey(pubkey), *auth_key.permissions()));
        }

        // Check if global permission exists
        if let Some(global_perm) = self.get_global_permission() {
            results.push((SigKey::global(pubkey), global_perm));
        }

        // Note: Delegation path discovery happens at the Database::find_sigkeys() level
        // because it requires async Instance access to load delegated tree auth settings.

        // Sort by permission, highest first (reverse sort since Permission Ord has higher > lower)
        results.sort_by_key(|b| std::cmp::Reverse(b.1));
        results
    }

    /// Resolve which SigKey should be used for an operation
    ///
    /// Returns the SigKey with highest permission for the given pubkey.
    pub fn resolve_sig_key_for_operation(
        &self,
        pubkey: &PublicKey,
    ) -> Result<(SigKey, Permission)> {
        let matches = self.find_all_sigkeys_for_pubkey(pubkey);

        matches.into_iter().next().ok_or_else(|| {
            AuthError::PermissionDenied {
                reason: format!("No active key found for pubkey: {pubkey}"),
            }
            .into()
        })
    }

    // ==================== Key Modification Authorization ====================

    /// Check if a signing key can modify an existing target key
    pub fn can_modify_key(
        &self,
        signing_key: &ResolvedAuth,
        target_pubkey: &PublicKey,
    ) -> Result<bool> {
        // Must have admin permissions to modify keys
        if !signing_key.effective_permission.can_admin() {
            return Ok(false);
        }

        // Get target key info
        let target_key = self.get_key_by_pubkey(target_pubkey)?;

        // Signing key must be >= target key permissions
        Ok(signing_key.effective_permission >= *target_key.permissions())
    }

    /// Check if a signing key can create a new key with the specified permissions
    pub fn can_create_key(
        &self,
        signing_key: &ResolvedAuth,
        new_key_permissions: &Permission,
    ) -> Result<bool> {
        // Must have admin permissions to create keys
        if !signing_key.effective_permission.can_admin() {
            return Ok(false);
        }

        // Signing key must be >= new key permissions
        Ok(signing_key.effective_permission >= *new_key_permissions)
    }
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::types::{PermissionBounds, TreeReference},
        crdt::CRDT,
    };

    #[test]
    fn test_scoped_policy_checks_delegation_bounds() {
        let root = ID::from_bytes("delegated root");
        let mut reference = DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(10),
                min: Some(Permission::Write(20)),
            },
            tree: TreeReference {
                root: root.clone(),
                tips: vec![root],
            },
        };
        let mut settings = AuthSettings::new();
        settings.add_delegated_tree(reference.clone()).unwrap();
        settings.validate_scoped_policy().unwrap();

        reference.permission_bounds.min = Some(Permission::Write(5));
        settings.add_delegated_tree(reference).unwrap();
        assert!(matches!(
            settings.validate_scoped_policy(),
            Err(crate::Error::Auth(err)) if matches!(*err, AuthError::InvalidAuthConfiguration { .. })
        ));
    }

    #[test]
    fn test_auth_settings_basic_operations() {
        let mut settings = AuthSettings::new();

        let pubkey = PublicKey::random();
        let auth_key = AuthKey::active(Some("laptop"), Permission::Write(10));

        settings.add_key(&pubkey, auth_key.clone()).unwrap();

        // Retrieve the key
        let retrieved = settings.get_key_by_pubkey(&pubkey).unwrap();
        assert_eq!(retrieved.name(), Some("laptop"));
        assert_eq!(retrieved.permissions(), auth_key.permissions());
        assert_eq!(retrieved.status(), auth_key.status());
    }

    #[test]
    fn test_find_keys_by_name() {
        let mut settings = AuthSettings::new();

        let pubkey1 = PublicKey::random();
        let pubkey2 = PublicKey::random();

        // Add two keys with same name
        settings
            .add_key(
                &pubkey1,
                AuthKey::active(Some("device"), Permission::Write(10)),
            )
            .unwrap();
        settings
            .add_key(
                &pubkey2,
                AuthKey::active(Some("device"), Permission::Admin(1)),
            )
            .unwrap();

        // Find by name should return both
        let matches = settings.find_keys_by_name("device");
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn test_revoke_key() {
        let mut settings = AuthSettings::new();

        let pubkey = PublicKey::random();
        let auth_key = AuthKey::active(Some("laptop"), Permission::Admin(5));

        settings.add_key(&pubkey, auth_key).unwrap();

        // Revoke the key
        settings.revoke_key(&pubkey).unwrap();

        // Check that it's revoked
        let retrieved = settings.get_key_by_pubkey(&pubkey).unwrap();
        assert_eq!(retrieved.status(), &KeyStatus::Revoked);
    }

    #[test]
    fn test_global_permission() {
        let mut settings = AuthSettings::new();

        // No global permission initially
        assert!(!settings.has_global_permission());
        assert_eq!(settings.get_global_permission(), None);

        // Set global Write(10) permission
        let global_key = AuthKey::active(None, Permission::Write(10));
        settings.set_global_permission(global_key);

        // Global permission should now be detected
        assert!(settings.has_global_permission());
        assert_eq!(
            settings.get_global_permission(),
            Some(Permission::Write(10))
        );
    }

    #[test]
    fn test_resolve_hint_pubkey() {
        let mut settings = AuthSettings::new();

        let pubkey = PublicKey::random();
        settings
            .add_key(
                &pubkey,
                AuthKey::active(Some("laptop"), Permission::Write(10)),
            )
            .unwrap();

        // Resolve by pubkey hint
        let hint = KeyHint::from_pubkey(&pubkey);
        let matches = settings.resolve_hint(&hint).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].public_key, pubkey);
        assert_eq!(matches[0].effective_permission, Permission::Write(10));
    }

    #[test]
    fn test_resolve_hint_name() {
        let mut settings = AuthSettings::new();

        let pubkey = PublicKey::random();
        settings
            .add_key(
                &pubkey,
                AuthKey::active(Some("laptop"), Permission::Write(10)),
            )
            .unwrap();

        // Resolve by name hint
        let hint = KeyHint::from_name("laptop");
        let matches = settings.resolve_hint(&hint).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].public_key, pubkey);
        assert_eq!(matches[0].effective_permission, Permission::Write(10));
    }

    #[test]
    fn test_resolve_hint_global() {
        let mut settings = AuthSettings::new();

        // Set global permission
        settings.set_global_permission(AuthKey::active(None, Permission::Write(10)));

        let actual_pubkey = PublicKey::random();
        let hint = KeyHint::global(&actual_pubkey);
        let matches = settings.resolve_hint(&hint).unwrap();

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].public_key, actual_pubkey);
        assert_eq!(matches[0].effective_permission, Permission::Write(10));
    }

    #[test]
    fn test_find_all_sigkeys_for_pubkey() {
        let mut settings = AuthSettings::new();

        let pubkey = PublicKey::random();

        // No keys - should return empty vec
        let results = settings.find_all_sigkeys_for_pubkey(&pubkey);
        assert_eq!(results.len(), 0);

        // Add direct key
        settings
            .add_key(
                &pubkey,
                AuthKey::active(Some("device1"), Permission::Write(5)),
            )
            .unwrap();

        let results = settings.find_all_sigkeys_for_pubkey(&pubkey);
        assert_eq!(results.len(), 1);

        // Set global permission
        settings.set_global_permission(AuthKey::active(None, Permission::Write(10)));

        let results = settings.find_all_sigkeys_for_pubkey(&pubkey);
        assert_eq!(results.len(), 2);

        // A revoked direct key is not a usable access method and must not be
        // discovered — otherwise a revoked (delegated) key could bootstrap.
        // Checked against fresh settings so no global '*' grant masks the result.
        let mut revoked_settings = AuthSettings::new();
        let revoked_pubkey = PublicKey::random();
        revoked_settings
            .add_key(
                &revoked_pubkey,
                AuthKey::new(Some("revoked"), Permission::Admin(0), KeyStatus::Revoked),
            )
            .unwrap();
        assert!(
            revoked_settings
                .find_all_sigkeys_for_pubkey(&revoked_pubkey)
                .is_empty(),
            "revoked direct key should not be offered as an access method"
        );
    }

    #[test]
    fn test_resolve_sig_key_for_operation() {
        let mut settings = AuthSettings::new();

        let pubkey = PublicKey::random();

        // No keys configured - should fail
        let result = settings.resolve_sig_key_for_operation(&pubkey);
        assert!(result.is_err());

        // Add device key
        settings
            .add_key(
                &pubkey,
                AuthKey::active(Some("device"), Permission::Write(5)),
            )
            .unwrap();

        // Should resolve to direct pubkey
        let (sig_key, granted_perm) = settings.resolve_sig_key_for_operation(&pubkey).unwrap();
        assert!(sig_key.has_pubkey_hint(&pubkey));
        assert_eq!(granted_perm, Permission::Write(5));
    }

    #[test]
    fn test_auth_settings_merge() {
        let mut settings1 = AuthSettings::new();
        let mut settings2 = AuthSettings::new();

        let pubkey1 = PublicKey::random();
        let pubkey2 = PublicKey::random();

        settings1
            .add_key(
                &pubkey1,
                AuthKey::active(Some("key1"), Permission::Write(10)),
            )
            .unwrap();
        settings2
            .add_key(
                &pubkey2,
                AuthKey::active(Some("key2"), Permission::Admin(5)),
            )
            .unwrap();

        // Merge at Doc level
        let merged_doc = settings1.as_doc().merge(settings2.as_doc()).unwrap();
        let merged_settings: AuthSettings = merged_doc.into();

        // Both keys should be present
        assert!(merged_settings.get_key_by_pubkey(&pubkey1).is_ok());
        assert!(merged_settings.get_key_by_pubkey(&pubkey2).is_ok());
    }
}
