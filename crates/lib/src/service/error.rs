//! Wire-format error type for the service protocol.
//!
//! `ServiceError` carries enough information to reconstruct an appropriate
//! `crate::Error` on the client side without requiring the full error type
//! hierarchy to be serializable.

use serde::{Deserialize, Serialize};

use crate::backend::BackendError;
use crate::entry::ID;
use crate::instance::InstanceError;
use crate::state::StateError;

/// Wire-format error for the service protocol.
///
/// Captures the originating module, the discriminant name, and the Display message
/// of a `crate::Error` so the client can reconstruct an appropriate error variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceError {
    /// The originating module (from `Error::module()`)
    pub module: String,
    /// The discriminant name (e.g. "EntryNotFound")
    pub kind: String,
    /// A diagnostic message (the source error for `LocalStateSyncPending`).
    pub message: String,
    /// The verified working-set Entry for a confirmed post-commit failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_entry_id: Option<ID>,
}

impl From<&crate::Error> for ServiceError {
    fn from(err: &crate::Error) -> Self {
        if let crate::Error::Account(error) = err
            && let crate::account::AccountError::LocalStateSyncPending { entry_id, source } =
                error.as_ref()
        {
            return Self {
                module: err.module().to_owned(),
                kind: "LocalStateSyncPending".to_owned(),
                message: source.to_string(),
                committed_entry_id: Some(entry_id.clone()),
            };
        }
        let module = err.module().to_string();
        let kind = error_kind_name(err);
        let message = err.to_string();
        ServiceError {
            module,
            kind,
            message,
            committed_entry_id: None,
        }
    }
}

/// Reconstruct a `crate::Error` from a `ServiceError`.
///
/// Matches on module + kind to produce the most specific error variant possible.
/// Falls back to a generic IO error with the original message for unrecognized
/// combinations.
pub fn service_error_to_eidetica_error(err: ServiceError) -> crate::Error {
    match (err.module.as_str(), err.kind.as_str()) {
        ("backend", "InvalidStoreStateStagingToken") => {
            BackendError::InvalidStoreStateStagingToken.into()
        }
        ("backend", "StoreStateNotRetained") => BackendError::StoreStateNotRetained {
            reason: err.message,
        }
        .into(),
        ("backend", "StoreStateStorageUnsupported") => {
            BackendError::StoreStateStorageUnsupported.into()
        }
        ("backend", "InvalidStoreStateView") => BackendError::InvalidStoreStateView.into(),
        ("backend", "RecordTooLarge") => BackendError::RecordTooLarge { encoded_bytes: 0 }.into(),
        ("backend", "EntryNotFound") => BackendError::EntryNotFound {
            id: extract_id_from_message(&err.message).unwrap_or_default(),
        }
        .into(),
        ("backend", "VerificationStatusNotFound") => BackendError::VerificationStatusNotFound {
            id: extract_id_from_message(&err.message).unwrap_or_default(),
        }
        .into(),
        ("backend", "EntryNotInTree") => BackendError::EntryNotInTree {
            entry_id: ID::default(),
            tree_id: ID::default(),
        }
        .into(),
        // Emitted only by peers running versions whose find_merge_base
        // errored on disjoint histories; this engine returns Ok(None) there.
        ("backend", "NoCommonAncestor") => {
            BackendError::NoCommonAncestor { entry_ids: vec![] }.into()
        }
        ("backend", "EmptyEntryList") => BackendError::EmptyEntryList {
            operation: err.message.clone(),
        }
        .into(),
        ("instance", "DatabaseNotFound") => InstanceError::DatabaseNotFound {
            name: err.message.clone(),
        }
        .into(),
        ("instance", "EntryNotFound") => InstanceError::EntryNotFound {
            entry_id: extract_id_from_message(&err.message).unwrap_or_default(),
        }
        .into(),
        ("instance", "InstanceAlreadyExists") => InstanceError::InstanceAlreadyExists.into(),
        ("instance", "DeviceKeyNotFound") => InstanceError::DeviceKeyNotFound.into(),
        ("instance", "AuthenticationRequired") => InstanceError::AuthenticationRequired.into(),
        ("transaction", "EntryValidationFailed") => {
            crate::transaction::TransactionError::EntryValidationFailed.into()
        }
        ("sync", "AccessGrantRequired") => crate::sync::SyncError::AccessGrantRequired.into(),
        ("transaction", "LocalAccountStateConflict") => {
            crate::transaction::TransactionError::LocalAccountStateConflict.into()
        }
        ("account", "LocalStateSyncPending") if err.committed_entry_id.is_some() => {
            crate::account::AccountError::LocalStateSyncPending {
                entry_id: err.committed_entry_id.unwrap(),
                source: Box::new(std::io::Error::other(err.message).into()),
            }
            .into()
        }
        ("state", "Refused") => StateError::Refused.into(),
        ("state", "Denied") => StateError::Denied.into(),
        ("state", "InvalidBoundary") => StateError::InvalidBoundary.into(),
        ("state", "UnavailableHistory") => StateError::UnavailableHistory.into(),
        ("state", "UnsupportedProjection") => StateError::UnsupportedProjection.into(),
        _ => {
            // Fall back to an IO error carrying the original message
            crate::Error::Io(std::io::Error::other(format!(
                "[{}::{}] {}",
                err.module, err.kind, err.message
            )))
        }
    }
}

/// Extract an ID from an error message like "Entry not found: <id>".
fn extract_id_from_message(message: &str) -> Option<ID> {
    message
        .rsplit(": ")
        .next()
        .and_then(|s| ID::parse(s.trim()).ok())
}

/// Get the discriminant name of an error variant.
fn error_kind_name(err: &crate::Error) -> String {
    match err {
        crate::Error::Io(_) => "Io".to_string(),
        crate::Error::Serialize(_) => "Serialize".to_string(),
        crate::Error::DatabaseCreation { .. } => "DatabaseCreation".to_string(),
        crate::Error::Auth(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Backend(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Instance(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::CRDT(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Store(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Transaction(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::State(e) => format!("{e:?}"),
        crate::Error::Sync(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Entry(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Id(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
        crate::Error::Account(e) => format!("{e:?}")
            .split_once(|c: char| !c.is_alphanumeric())
            .map_or_else(|| format!("{e:?}"), |(name, _)| name.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_service_error_from_backend_not_found() {
        let test_id = ID::from_bytes("abc123");
        let err = crate::Error::Backend(Box::new(BackendError::EntryNotFound { id: test_id }));
        let se = ServiceError::from(&err);
        assert_eq!(se.module, "backend");
        assert_eq!(se.kind, "EntryNotFound");
        assert!(se.message.contains("abc123") || se.message.contains("Entry not found"));
    }

    #[test]
    fn test_service_error_from_instance_error() {
        let err = crate::Error::Instance(Box::new(InstanceError::DeviceKeyNotFound));
        let se = ServiceError::from(&err);
        assert_eq!(se.module, "instance");
        assert_eq!(se.kind, "DeviceKeyNotFound");
    }

    #[test]
    fn test_roundtrip_backend_entry_not_found() {
        let original = crate::Error::Backend(Box::new(BackendError::EntryNotFound {
            id: ID::from_bytes("test-id"),
        }));
        let se = ServiceError::from(&original);
        let reconstructed = service_error_to_eidetica_error(se);
        assert!(reconstructed.is_not_found());
    }

    #[test]
    fn test_roundtrip_instance_already_exists() {
        let original = crate::Error::Instance(Box::new(InstanceError::InstanceAlreadyExists));
        let se = ServiceError::from(&original);
        let reconstructed = service_error_to_eidetica_error(se);
        assert!(reconstructed.is_conflict());
    }

    #[test]
    fn service_sync_pending_requires_structured_commit_id() {
        use crate::account::AccountError;

        let entry_id = ID::from_bytes("committed");
        let original = AccountError::LocalStateSyncPending {
            entry_id: entry_id.clone(),
            source: Box::new(std::io::Error::other("projection failed").into()),
        }
        .into();
        let mut wire = ServiceError::from(&original);
        let json = serde_json::to_vec(&wire).unwrap();
        let round = service_error_to_eidetica_error(serde_json::from_slice(&json).unwrap());
        assert!(matches!(round, crate::Error::Account(error)
            if matches!(error.as_ref(), AccountError::LocalStateSyncPending { entry_id: actual, .. }
                if actual == &entry_id)));

        wire.committed_entry_id = None;
        wire.message = original.to_string();
        assert!(service_error_to_eidetica_error(wire).is_io_error());
    }

    #[test]
    fn test_unknown_error_falls_back_to_io() {
        let se = ServiceError {
            module: "unknown".to_string(),
            kind: "SomethingWeird".to_string(),
            message: "something happened".to_string(),
            committed_entry_id: None,
        };
        let err = service_error_to_eidetica_error(se);
        assert!(err.is_io_error());
    }

    #[test]
    fn test_store_state_view_and_staging_token_stay_distinct_on_wire() {
        // Published-view expiry must cross the wire as a retryable
        // `InvalidStoreStateView`; private-build token failures stay
        // `InvalidStoreStateStagingToken`. Collapsing the two would either
        // retry staging misuse or stop retrying stale views.
        let view = crate::Error::Backend(Box::new(BackendError::InvalidStoreStateView));
        let view_round = service_error_to_eidetica_error(ServiceError::from(&view));
        assert!(view_round.is_invalid_store_state_view());

        let staging = crate::Error::Backend(Box::new(BackendError::InvalidStoreStateStagingToken));
        let staging_round = service_error_to_eidetica_error(ServiceError::from(&staging));
        assert!(
            matches!(
                staging_round,
                crate::Error::Backend(ref e)
                    if matches!(**e, BackendError::InvalidStoreStateStagingToken)
            ),
            "staging-token failure must stay a staging-token error, got {staging_round:?}"
        );
        assert!(!staging_round.is_invalid_store_state_view());
    }

    /// Every `(module, kind)` pair that `service_error_to_eidetica_error`
    /// claims to map specifically must survive a full round-trip with its
    /// `(module, kind)` intact.
    ///
    /// This is the regression net for the stringly-typed wire mapping: the
    /// reverse table keys off the `{:?}` discriminant string produced by
    /// `error_kind_name`. If a `BackendError`/`InstanceError` variant is
    /// renamed (or its mapping arm dropped), reconstruction silently falls
    /// through the `_ =>` wildcard to a generic IO error, whose `(module,
    /// kind)` no longer matches the original — failing this test instead of
    /// silently degrading error fidelity for every wire client.
    #[test]
    fn test_all_mapped_pairs_roundtrip_module_and_kind() {
        let cases: Vec<crate::Error> = vec![
            crate::Error::Backend(Box::new(BackendError::InvalidStoreStateStagingToken)),
            crate::Error::Backend(Box::new(BackendError::InvalidStoreStateView)),
            crate::Error::Backend(Box::new(BackendError::RecordTooLarge { encoded_bytes: 42 })),
            crate::Error::Backend(Box::new(BackendError::EntryNotFound {
                id: ID::from_bytes("rt-entry"),
            })),
            crate::Error::Backend(Box::new(BackendError::VerificationStatusNotFound {
                id: ID::from_bytes("rt-vs"),
            })),
            crate::Error::Backend(Box::new(BackendError::EntryNotInTree {
                entry_id: ID::from_bytes("rt-e"),
                tree_id: ID::from_bytes("rt-t"),
            })),
            crate::Error::Backend(Box::new(BackendError::NoCommonAncestor {
                entry_ids: vec![ID::from_bytes("rt-a")],
            })),
            crate::Error::Backend(Box::new(BackendError::EmptyEntryList {
                operation: "rt".to_string(),
            })),
            crate::Error::Instance(Box::new(InstanceError::DatabaseNotFound {
                name: "rt-db".to_string(),
            })),
            crate::Error::Instance(Box::new(InstanceError::EntryNotFound {
                entry_id: ID::from_bytes("rt-ie"),
            })),
            crate::Error::Instance(Box::new(InstanceError::InstanceAlreadyExists)),
            crate::Error::Instance(Box::new(InstanceError::DeviceKeyNotFound)),
            crate::Error::Instance(Box::new(InstanceError::AuthenticationRequired)),
            crate::Error::Transaction(Box::new(
                crate::transaction::TransactionError::EntryValidationFailed,
            )),
            crate::sync::SyncError::AccessGrantRequired.into(),
            StateError::Refused.into(),
            StateError::Denied.into(),
            StateError::InvalidBoundary.into(),
            StateError::UnavailableHistory.into(),
            StateError::UnsupportedProjection.into(),
        ];

        for original in &cases {
            let se = ServiceError::from(original);
            let reconstructed = service_error_to_eidetica_error(se.clone());
            let round = ServiceError::from(&reconstructed);
            assert_eq!(
                (round.module.as_str(), round.kind.as_str()),
                (se.module.as_str(), se.kind.as_str()),
                "mapped pair ({}::{}) fell through the wildcard on reconstruction \
                 — its mapping arm or discriminant name has drifted",
                se.module,
                se.kind,
            );
        }
    }

    /// Compile-time guard: if a new top-level `crate::Error` variant is added,
    /// this match stops being exhaustive and the test build fails, forcing the
    /// author to decide how the variant crosses the service wire (update
    /// `error_kind_name` and, if it needs a specific client-side reconstruction,
    /// `service_error_to_eidetica_error`). Mirrors `error_kind_name`'s arms.
    #[allow(dead_code)]
    fn wire_mapping_exhaustiveness_guard(err: &crate::Error) {
        match err {
            crate::Error::Io(_) => {}
            crate::Error::Serialize(_) => {}
            // Creation context is attached client-side after the genesis RPC.
            // The existing generic wire fallback is sufficient if forwarded.
            crate::Error::DatabaseCreation { .. } => {}
            crate::Error::Auth(_) => {}
            crate::Error::Backend(_) => {}
            crate::Error::Instance(_) => {}
            crate::Error::CRDT(_) => {}
            crate::Error::Store(_) => {}
            crate::Error::Transaction(_) => {}
            crate::Error::State(_) => {}
            crate::Error::Sync(_) => {}
            crate::Error::Entry(_) => {}
            crate::Error::Id(_) => {}
            crate::Error::Account(_) => {}
        }
    }

    #[test]
    fn test_service_error_serde_roundtrip() {
        let se = ServiceError {
            module: "backend".to_string(),
            kind: "EntryNotFound".to_string(),
            message: "Entry not found: test123".to_string(),
            committed_entry_id: None,
        };
        let json = serde_json::to_string(&se).unwrap();
        let deserialized: ServiceError = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.module, se.module);
        assert_eq!(deserialized.kind, se.kind);
        assert_eq!(deserialized.message, se.message);
    }
}
