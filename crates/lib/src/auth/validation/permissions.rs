//! Permission checking for authentication operations
//!
//! This module provides utilities for checking if resolved authentication
//! has sufficient permissions for specific operations.

use std::collections::BTreeSet;

use super::{delegation::DelegationResolver, floors::DerivedFloors, indexed::IndexedAuthority};
use crate::{
    Error, ID, Result, Snapshot,
    auth::{
        crypto::PublicKey,
        errors::AuthError,
        settings::AuthSettings,
        types::{AuthKey, DelegatedTreeRef, Operation, Permission, ResolvedAuth, SigKey},
    },
    crdt::{CRDT, Codec, Doc, doc::Value},
};

/// Resolve live access for a pubkey + identity against current accepted auth settings.
///
/// Delegated paths use the verifier's current accepted state at every hop, never
/// caller-claimed historical tips. Historical Entry validation instead uses
/// `AuthValidator::resolve_sig_key` at its pinned snapshots.
///
/// Shared validation logic used by both the local path (`Database::validate_key`,
/// which holds a `DatabaseKey` that bundles signing key + identity) and the
/// remote path (the service server, which has the pubkey from the session
/// challenge-response and the identity from the request's authenticated scope).
///
/// # Arguments
/// * `pubkey` - The public key to validate
/// * `identity` - The `SigKey` identity claiming access
/// * `auth_settings` - The database's auth configuration
/// * `instance` - Optional `Instance` for delegation resolution; required when
///   `identity` is a `SigKey::Delegation`
pub async fn resolve_identity_permission(
    pubkey: &PublicKey,
    identity: &SigKey,
    auth_settings: &AuthSettings,
    instance: Option<&crate::Instance>,
) -> Result<Permission> {
    resolve_live_permission(pubkey, identity, auth_settings, instance, LiveMode::Live).await
}

pub(crate) enum LiveMode<'a> {
    Live,
    /// Require a valid signing identity at the same cut as the live Auth read.
    WriteCheck {
        tree: &'a ID,
        cut: &'a Snapshot,
    },
}

pub(crate) async fn resolve_live_permission(
    pubkey: &PublicKey,
    identity: &SigKey,
    auth_settings: &AuthSettings,
    instance: Option<&crate::Instance>,
    mode: LiveMode<'_>,
) -> Result<Permission> {
    resolve_permission(
        pubkey,
        identity,
        auth_settings,
        Authority::Current(instance, mode),
    )
    .await
}

/// Resolve Read authority as recorded at a validated database cut. Delegated
/// authority follows the committed pointers in those settings, not caller tips.
pub(crate) async fn resolve_snapshot_identity_permission(
    pubkey: &PublicKey,
    identity: &SigKey,
    auth_settings: &AuthSettings,
    instance: &crate::Instance,
) -> Result<Permission> {
    resolve_permission(
        pubkey,
        identity,
        auth_settings,
        Authority::Committed(instance),
    )
    .await
}

pub(crate) async fn resolve_indexed_identity_permission(
    pubkey: &PublicKey,
    identity: &SigKey,
    auth_settings: &AuthSettings,
    indexed: &mut IndexedAuthority<'_>,
) -> Result<Permission> {
    resolve_permission(pubkey, identity, auth_settings, Authority::Indexed(indexed)).await
}

pub(crate) enum Authority<'a, 'b> {
    Current(Option<&'a crate::Instance>, LiveMode<'a>),
    Committed(&'a crate::Instance),
    Indexed(&'a mut IndexedAuthority<'b>),
    #[cfg(all(unix, feature = "service-read-v1"))]
    Bounded(&'a crate::Instance, crate::state::bounded::CaptureBudget),
}

pub(crate) async fn resolve_permission(
    pubkey: &PublicKey,
    identity: &SigKey,
    auth_settings: &AuthSettings,
    authority: Authority<'_, '_>,
) -> Result<Permission> {
    match identity {
        SigKey::Direct { hint }
            if matches!(
                authority,
                Authority::Current(_, LiveMode::WriteCheck { .. })
            ) =>
        {
            // The reference Entry will use this exact hint. Unlike a live
            // read, an unlisted direct signer cannot inherit the global grant.
            let candidates = auth_settings.resolve_hint(hint)?;
            select_effective_permission(&candidates, pubkey).ok_or_else(|| {
                AuthError::PermissionDenied {
                    reason: "no active grant for the configured signing key and hint".to_string(),
                }
                .into()
            })
        }
        SigKey::Direct { hint } if hint.is_global() => {
            if let Some(embedded_pubkey) = &hint.pubkey
                && *embedded_pubkey != *pubkey
            {
                return Err(Error::Auth(Box::new(AuthError::SigningKeyMismatch {
                    reason: format!(
                        "pubkey '{pubkey}' but global identity claims '{embedded_pubkey}'"
                    ),
                })));
            }
            let global = auth_settings.get_global_key().map_err(|_| {
                Error::Auth(Box::new(AuthError::InvalidAuthConfiguration {
                    reason: "Global '*' permission not configured".to_string(),
                }))
            })?;
            if !global.is_active() {
                return Err(Error::Auth(Box::new(AuthError::InvalidAuthConfiguration {
                    reason: "Global '*' permission is not active".to_string(),
                })));
            }
            Ok(*global.permissions())
        }
        SigKey::Direct { hint } => {
            // Anti-spoof: a pubkey-bearing hint must claim the proven key.
            if let Some(claimed_pubkey) = &hint.pubkey
                && *claimed_pubkey != *pubkey
            {
                return Err(Error::Auth(Box::new(AuthError::SigningKeyMismatch {
                    reason: format!("pubkey '{pubkey}' but identity claims '{claimed_pubkey}'"),
                })));
            }
            if hint.pubkey.is_none() && hint.name.is_none() {
                return Err(Error::Auth(Box::new(AuthError::InvalidAuthConfiguration {
                    reason: "identity has empty hint".to_string(),
                })));
            }
            // Resolve the hint through the shared resolver, then take the
            // highest active grant that belongs to the proven pubkey. Direct
            // membership wins; otherwise fall back to the wildcard ('*') slot —
            // the tree's grant to "any key not otherwise listed". The caller
            // already proved possession of `pubkey` (session keyset check on
            // the wire path, signature verification locally), so accepting the
            // wildcard level is the structural intent of a global grant.
            if let Ok(candidates) = auth_settings.resolve_hint(hint)
                && let Some(permission) = select_effective_permission(&candidates, pubkey)
            {
                return Ok(permission);
            }
            if let Ok(global) = auth_settings.get_global_key()
                && global.is_active()
            {
                return Ok(*global.permissions());
            }
            Err(Error::Auth(Box::new(AuthError::KeyNotFound {
                key_name: hint.name.clone().unwrap_or_else(|| pubkey.to_string()),
            })))
        }
        SigKey::Delegation { path, hint } => {
            let mut resolver = DelegationResolver::new();
            let legacy_error = |e| AuthError::InvalidAuthConfiguration {
                reason: format!("Delegation resolution failed: {e}"),
            };
            let no_signer = || AuthError::SigningKeyMismatch {
                reason: format!("no active resolved delegation key matches pubkey '{pubkey}'"),
            };
            let resolved_auths = match authority {
                Authority::Committed(instance) => resolver
                    .resolve_committed_delegation_path(path, hint, auth_settings, instance)
                    .await
                    .map_err(legacy_error)?,
                Authority::Current(instance, mode) => {
                    let instance = instance.ok_or_else(|| AuthError::DatabaseRequired {
                        operation: "live delegated access".to_string(),
                    })?;
                    let map_error = |error: Error| {
                        // Missing history and invalid proofs keep the legacy mapping.
                        if matches!(mode, LiveMode::WriteCheck { .. }) && error.is_io_error() {
                            error
                        } else {
                            legacy_error(error).into()
                        }
                    };
                    let live = resolver
                        .resolve_live_delegation_path(path, hint, auth_settings, instance)
                        .await
                        .map_err(map_error)?;
                    if let LiveMode::WriteCheck { tree, cut } = mode {
                        let permission =
                            select_effective_permission(&live, pubkey).ok_or_else(no_signer)?;
                        if !permission.can_write() {
                            return Ok(permission);
                        }
                        // Live authority ignores claimed tips. The reference Entry
                        // will use them verbatim and inherit the cut's floors.
                        let mut floors = DerivedFloors::at_verified_cut(
                            instance.require_local_engine()?,
                            tree,
                            cut,
                        )
                        .await
                        .map_err(map_error)?;
                        let proof = resolver
                            .resolve_delegation_path_for_entry(
                                path,
                                hint,
                                auth_settings,
                                instance,
                                &mut floors,
                            )
                            .await
                            .map_err(map_error)?;
                        let proof_permission =
                            select_effective_permission(&proof, pubkey).ok_or_else(no_signer)?;
                        return Ok(permission.min(proof_permission));
                    }
                    live
                }
                Authority::Indexed(indexed) => {
                    resolver
                        .resolve_indexed_delegation_path(path, hint, auth_settings, indexed)
                        .await?
                }
                #[cfg(all(unix, feature = "service-read-v1"))]
                Authority::Bounded(instance, mut budget) => resolver
                    .resolve_bounded_committed_path(
                        path,
                        hint,
                        auth_settings,
                        instance,
                        &mut budget,
                    )
                    .await
                    .map_err(|e| match e {
                        Error::State(_) => e,
                        _ => legacy_error(e).into(),
                    })?,
            };

            Ok(select_effective_permission(&resolved_auths, pubkey).ok_or_else(no_signer)?)
        }
    }
}

/// Highest permission among resolved candidates that belong to `pubkey` and
/// currently grant access.
///
/// The single place auth paths turn resolved candidates into an effective
/// permission: resolvers return candidates regardless of key status, so this is
/// where revocation is honoured — identically for direct, wildcard, and
/// delegated authority. Returns `None` when no active candidate matches.
pub(crate) fn select_effective_permission(
    candidates: &[ResolvedAuth],
    pubkey: &PublicKey,
) -> Option<Permission> {
    candidates
        .iter()
        .filter(|ra| ra.public_key == *pubkey && ra.grants_access())
        .map(|ra| ra.effective_permission)
        .max()
}

/// Minimum signer permission needed for the `_settings.auth` changes in `delta`.
///
/// `pre_auth` is the entry's pre-write auth state. Every grant whose stored value
/// differs after applying `delta` — added, removed, revoked, renamed or replaced,
/// whether through one key path, a whole map or a tombstone — requires the signer
/// to rank at least as high as both its old and its new permission. A weaker signer
/// therefore cannot strip a stronger grant or manufacture one. Delegations count
/// at their bounds, and the wildcard `global` grant at its permission. Malformed
/// resulting grants or auth containers are rejected regardless of signer privilege.
///
/// Returns `None` when no grant changes, and an error for malformed resulting auth
/// state or when `delta` is not a Doc.
pub(crate) fn required_auth_change_permission(
    pre_auth: &AuthSettings,
    delta: &[u8],
) -> Result<Option<Permission>> {
    let delta = Doc::decode(delta)?;
    let mut before = Doc::new();
    before.set("auth", pre_auth.as_doc().clone());
    let after = before.merge(&delta)?;
    let empty = Doc::new();
    let malformed = || AuthError::InvalidAuthConfiguration {
        reason: "settings write leaves malformed authentication state".to_string(),
    };
    let after_auth = match after.get("auth") {
        Some(Value::Doc(auth)) => auth,
        // Deletion is distinct from a present value of the wrong type.
        None => &empty,
        Some(_) => return Err(malformed().into()),
    };
    let before_auth = pre_auth.as_doc();

    let mut required = None;
    let mut require = |old: Option<&Value>,
                       new: Option<&Value>,
                       grant: fn(&Doc) -> Option<Permission>|
     -> Result<()> {
        let parsed = match new {
            Some(Value::Doc(doc)) => Some(grant(doc).ok_or_else(malformed)?),
            Some(_) => return Err(malformed().into()),
            None => None,
        };
        if old == new {
            return Ok(());
        }
        if let Some(Value::Doc(doc)) = old {
            required = required.max(grant(doc));
        }
        required = required.max(parsed);
        Ok(())
    };
    let key_grant = |doc: &Doc| AuthKey::try_from(doc).ok().map(|key| *key.permissions());
    let delegation_grant = |doc: &Doc| {
        DelegatedTreeRef::try_from(doc).ok().map(|delegation| {
            let bounds = delegation.permission_bounds;
            bounds.min.map_or(bounds.max, |min| min.max(bounds.max))
        })
    };

    for (map, grant) in [
        ("keys", key_grant as fn(&Doc) -> Option<Permission>),
        ("delegations", delegation_grant),
    ] {
        let entries = |auth: &Doc| match auth.get(map) {
            Some(Value::Doc(entries)) => entries.clone(),
            _ => Doc::new(),
        };
        if after_auth
            .get(map)
            .is_some_and(|value| !matches!(value, Value::Doc(_)))
        {
            return Err(malformed().into());
        }
        let (old, new) = (entries(before_auth), entries(after_auth));
        let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        for name in names {
            require(old.get(name), new.get(name), grant)?;
        }
    }
    require(
        before_auth.get("global"),
        after_auth.get("global"),
        key_grant,
    )?;
    Ok(required)
}

/// Check if a resolved authentication has sufficient permissions for an operation
pub fn check_permissions(resolved: &ResolvedAuth, operation: &Operation) -> Result<bool> {
    match operation {
        Operation::WriteData => {
            Ok(resolved.effective_permission.can_write()
                || resolved.effective_permission.can_admin())
        }
        Operation::WriteSettings => Ok(resolved.effective_permission.can_admin()),
    }
}
