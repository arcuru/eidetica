//! Persistence operations for InMemory database
//!
//! This module handles serialization and file I/O for saving/loading
//! the in-memory database state to/from JSON files.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::{Mutex, RwLock},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{InMemory, InMemoryInner, NonFailedState, TreeTipsCache, VerifiedState, storage};
use crate::{
    Error, Result,
    backend::{
        DerivedCachePolicy, InstanceMetadata, InstanceSecrets, VerificationStatus,
        database::{recency::RecencyState, verification::repair_plan},
        errors::BackendError,
    },
    entry::{Entry, ID},
};

/// Internal JSON format revision counter, independent of release versions and
/// the SQL schema counter. v0 reconstructs verification on load; v2 persists
/// Verified tips; v3 adds local account records; v4 retains the non-Failed
/// frontier and child counts. Unreleased v1 prefix files are refused.
const PERSISTENCE_VERSION: u8 = 4;

/// Helper to check if version is default (0) for serde skip_serializing_if
fn is_v0(v: &u8) -> bool {
    *v == 0
}

/// Validates the persistence version during deserialization.
fn validate_persistence_version<'de, D>(deserializer: D) -> std::result::Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::Deserialize;
    let version = u8::deserialize(deserializer)?;
    if !matches!(version, 0 | 2 | 3 | PERSISTENCE_VERSION) {
        return Err(serde::de::Error::custom(format!(
            "unsupported persistence version {version}; newest supported version \
             is {PERSISTENCE_VERSION} (v0 files rebuild retained state on load)"
        )));
    }
    Ok(version)
}

/// Serializable version of InMemory database for persistence
#[derive(Serialize, Deserialize)]
struct SerializableDatabase {
    /// File format version for compatibility checking
    #[serde(
        rename = "_v",
        default,
        skip_serializing_if = "is_v0",
        deserialize_with = "validate_persistence_version"
    )]
    version: u8,
    entries: HashMap<ID, Entry>,
    #[serde(default)]
    verification_status: HashMap<ID, VerificationStatus>,
    /// Instance metadata containing device public key and system database IDs
    #[serde(default)]
    instance_metadata: Option<InstanceMetadata>,
    /// Instance secrets containing the device signing key
    #[serde(default)]
    instance_secrets: Option<InstanceSecrets>,
    #[serde(default)]
    local_accounts: BTreeMap<String, Vec<u8>>,
    /// CRDT state cache *was* serialized here pre-unification. The cache is
    /// now scope-keyed (Shared vs Login) and bounded by an LRU; rather than
    /// serializing an opaque LRU snapshot, we treat the cache as ephemeral
    /// performance state and rebuild lazily on load. Field retained as
    /// `#[serde(default, skip_serializing)]` so old snapshots still
    /// deserialize cleanly; the bytes are discarded.
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    cache: Option<serde_json::Value>,
    /// Cached tips grouped by tree
    #[serde(default)]
    tips: HashMap<ID, TreeTipsCache>,
    /// Retained verified frontier per tree. Absent in v0 files and
    /// rebuilt on load; persisted since v2.
    #[serde(default)]
    verified: HashMap<ID, VerifiedState>,
    /// Persisted since v4; older supported files reconstruct only this index.
    #[serde(default)]
    non_failed: Option<HashMap<ID, NonFailedState>>,
}

impl Serialize for InMemory {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Clone data under locks, then release before serializing.
        // The CRDT cache is deliberately not persisted; see the
        // SerializableDatabase docs.
        let serializable = {
            let inner = self.inner.read().unwrap();
            SerializableDatabase {
                version: PERSISTENCE_VERSION,
                entries: inner.entries.clone(),
                verification_status: inner.verification_status.clone(),
                instance_metadata: inner.instance_metadata.clone(),
                instance_secrets: inner.instance_secrets.clone(),
                local_accounts: inner.local_accounts.clone(),
                cache: None,
                tips: inner.tips.clone(),
                verified: inner
                    .verified
                    .iter()
                    .map(|(tree, state)| {
                        (
                            tree.clone(),
                            VerifiedState {
                                frontier: state.frontier.clone(),
                                store_state: None,
                            },
                        )
                    })
                    .collect(),
                non_failed: Some(inner.non_failed.clone()),
            }
        };

        serializable.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InMemory {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Version validation happens via deserialize_with on SerializableDatabase._v
        let serializable = SerializableDatabase::deserialize(deserializer)?;

        if serializable.version == 3 && serializable.non_failed.is_some() {
            return Err(serde::de::Error::custom(
                "unsupported experimental v3 non-Failed persistence layout",
            ));
        }
        let mut inner = InMemoryInner {
            #[cfg(feature = "testing")]
            main_ancestry_walks: Default::default(),
            entries: serializable.entries,
            // Derived and staging Store-state records are disposable.
            store_state_namespaces: HashMap::new(),
            verification_status: serializable.verification_status,
            instance_metadata: serializable.instance_metadata,
            instance_secrets: serializable.instance_secrets,
            local_accounts: serializable.local_accounts,
            tips: serializable.tips,
            verified: serializable.verified,
            verified_index_parents: HashMap::new(),
            non_failed: serializable.non_failed.unwrap_or_default(),
        };
        // v0 files predate the retained verified state: rebuild every
        // touched tree from entries and statuses so the hot path never
        // depends on state that was never persisted.
        if serializable.version == 0 {
            let mut trees: Vec<ID> = inner.tips.keys().cloned().collect();
            for entry in inner.entries.values() {
                let tree = entry.root().unwrap_or_else(|| entry.id());
                if !trees.contains(&tree) {
                    trees.push(tree);
                }
            }
            for tree in &trees {
                storage::repair_verification(&mut inner, tree).map_err(serde::de::Error::custom)?;
            }
        } else {
            inner.verified_index_parents =
                storage::rebuild_index_parents(&inner, inner.entries.keys());
            // Group by persisted ID before touching Entry bytes. Unverified
            // payloads must remain lazy for bounded reads after restart.
            let mut trees: HashMap<ID, Vec<_>> = HashMap::new();
            for (id, entry) in &inner.entries {
                if inner.verification_status.get(id) == Some(&VerificationStatus::Verified) {
                    trees
                        .entry(entry.root().unwrap_or_else(|| id.clone()))
                        .or_default()
                        .push((entry.clone(), VerificationStatus::Verified));
                }
            }
            for (tree, entries) in trees {
                // This is not repair. Keep legacy labels/frontiers, even
                // with gaps, and enable the shortcut only for certified cuts.
                if let Ok(plan) = repair_plan(&tree, &entries)
                    && let Some(state) = inner.verified.get_mut(&tree)
                    && plan.demoted.is_empty()
                    && state.frontier.len() == plan.snapshot.tips().len()
                    && plan.snapshot.tips().iter().all(|id| {
                        state.frontier.contains(id) && inner.verified_index_parents.contains_key(id)
                    })
                {
                    state.store_state = Some(plan.store_tips);
                }
            }
        }

        if serializable.version < PERSISTENCE_VERSION {
            inner.non_failed =
                storage::rebuild_all_non_failed(&inner, false).map_err(serde::de::Error::custom)?;
        }

        Ok(InMemory {
            inner: RwLock::new(inner),
            store_state_point_reads: std::sync::atomic::AtomicUsize::new(0),
            store_state_scan_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(feature = "testing")]
            store_history_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(feature = "testing")]
            entry_loads: Default::default(),
            #[cfg(test)]
            read_trace: Mutex::new(None),
            // Derived Store-state namespaces are disposable performance
            // state and are never persisted; the policy resets to defaults
            // and recency restarts empty on load.
            derived_cache_policy: RwLock::new(DerivedCachePolicy::default()),
            cache_recency: Mutex::new(RecencyState::default()),
        })
    }
}

/// Saves the entire database state (all entries) to a specified file as JSON.
///
/// **Atomicity:** the write goes to `<path>.tmp` first, then renames into
/// place. On POSIX the final rename is atomic — a process crash mid-write
/// leaves the previous snapshot intact and any stale `.tmp` is overwritten
/// on the next save. On Windows the rename is not atomic when the
/// destination already exists, so a crash during the rename can leave a
/// stale `.tmp` and an out-of-date snapshot.
///
/// # Arguments
/// * `backend` - The InMemory database to save
/// * `path` - The path to the file where the state should be saved.
///
/// # Returns
/// A `Result` indicating success or an I/O or serialization error.
pub(crate) fn save_to_file<P: AsRef<Path>>(backend: &InMemory, path: P) -> Result<()> {
    let json = serde_json::to_string_pretty(backend)
        .map_err(|e| -> Error { BackendError::SerializationFailed { source: e }.into() })?;

    // Write to a sibling tempfile, then atomic rename. `<path>.tmp` is the
    // standard convention; a stale tempfile from a crashed previous run is
    // overwritten on the next save.
    let path = path.as_ref();
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp);

    std::fs::write(&tmp_path, json.as_bytes())
        .map_err(|e| -> Error { BackendError::FileIo { source: e }.into() })?;
    std::fs::rename(&tmp_path, path).map_err(|e| -> Error {
        // Best-effort cleanup of the tempfile if rename failed; ignore
        // any cleanup error (the original failure is what the caller
        // needs to see).
        let _ = std::fs::remove_file(&tmp_path);
        BackendError::FileIo { source: e }.into()
    })
}

/// Attempts to load the database state from a specified JSON file.
///
/// Returns `Ok(None)` when the file does not exist; the caller decides
/// whether that's a fresh-start signal or an error (strict load vs.
/// bootstrap). Other I/O errors and deserialisation errors surface
/// directly.
///
/// Reading the bytes and parsing happen in a single call so there's no
/// TOCTOU window between an external "does this snapshot exist?" check
/// and the actual read.
pub(crate) fn try_load_from_file<P: AsRef<Path>>(path: P) -> Result<Option<InMemory>> {
    match std::fs::read_to_string(path) {
        Ok(json) => {
            let database: InMemory = serde_json::from_str(&json).map_err(|e| -> Error {
                BackendError::DeserializationFailed { source: e }.into()
            })?;
            Ok(Some(database))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(BackendError::FileIo { source: e }.into()),
    }
}

/// Loads the database state from a specified JSON file.
///
/// If the file does not exist, a new, empty `InMemory` database is returned.
/// Callers that need to distinguish "missing" from "loaded empty" should
/// use [`try_load_from_file`] instead.
///
/// # Arguments
/// * `path` - The path to the file from which to load the state.
///
/// # Returns
/// A `Result` containing the loaded `InMemory` database or an I/O or deserialization error.
pub(crate) fn load_from_file<P: AsRef<Path>>(path: P) -> Result<InMemory> {
    Ok(try_load_from_file(path)?.unwrap_or_else(InMemory::new))
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use crate::entry::Entry;

    /// Build a backend holding root → a → b with root and a Verified.
    fn verified_chain() -> (InMemory, ID, ID) {
        let backend = InMemory::new();
        let root = Entry::root_builder().build().expect("root builds");
        let root_id = root.id();
        let a = Entry::builder(root_id.clone())
            .add_parent(root_id.clone())
            .set_subtree_data("test", b"a")
            .build()
            .expect("child a builds");
        let a_id = a.id();
        let b = Entry::builder(root_id.clone())
            .add_parent(a_id.clone())
            .set_subtree_data("test", b"b")
            .build()
            .expect("child b builds");
        {
            let mut inner = backend.inner.write().unwrap();
            super::super::storage::put(&mut inner, root).unwrap();
            super::super::storage::put(&mut inner, a).unwrap();
            super::super::storage::put(&mut inner, b).unwrap();
            super::super::storage::update_verification_status(
                &mut inner,
                &root_id,
                VerificationStatus::Verified,
            )
            .unwrap();
            super::super::storage::update_verification_status(
                &mut inner,
                &a_id,
                VerificationStatus::Verified,
            )
            .unwrap();
        }
        (backend, root_id, a_id)
    }

    #[tokio::test]
    async fn current_round_trip_rebuilds_store_tips_without_persisting_them() {
        use crate::backend::BackendImpl;

        let (backend, root_id, a_id) = verified_chain();
        let before = backend.verified_snapshot(&root_id).await.unwrap();
        assert_eq!(before.tips(), std::slice::from_ref(&a_id));

        let value = serde_json::to_value(&backend).expect("serializes");
        assert_eq!(value["_v"], 4);
        let tree_key = root_id.to_string();
        assert_eq!(
            value["verified"][tree_key.as_str()]
                .as_object()
                .unwrap()
                .len(),
            1
        );

        let loaded: InMemory = serde_json::from_value(value.clone()).expect("deserializes");
        assert!(
            loaded.inner.read().unwrap().verified[&root_id]
                .store_state
                .is_some()
        );
        let after = loaded.verified_snapshot(&root_id).await.unwrap();
        assert_eq!(after, before);
        assert_ne!(loaded.snapshot(&root_id).await.unwrap(), after);
        assert_eq!(
            loaded
                .store_snapshot_at(&root_id, "test", &after)
                .await
                .unwrap(),
            after
        );
        assert!(
            loaded
                .store_snapshot_at(&root_id, "absent", &after)
                .await
                .unwrap()
                .is_empty()
        );
        #[cfg(feature = "testing")]
        assert_eq!(loaded.main_history_read_counts().1, 0);

        let mut future = value;
        future["_v"] = 5.into();
        assert!(
            serde_json::from_value::<InMemory>(future)
                .unwrap_err()
                .to_string()
                .contains("unsupported persistence version 5")
        );
    }

    #[tokio::test]
    async fn bounded_frontiers_follow_live_width_after_merge_and_reload() {
        use std::collections::BTreeSet;

        use crate::{backend::BackendImpl, snapshot::Snapshot};

        const STORE: &str = "test";
        const WIDTH: usize = 32;
        let backend = InMemory::new();
        let put_verified = async |entry: Entry| {
            let id = entry.id();
            backend.put(entry).await.unwrap();
            backend
                .update_verification_status(&id, VerificationStatus::Verified)
                .await
                .unwrap();
            id
        };
        let tree = put_verified(
            Entry::root_builder()
                .set_subtree_data(STORE, b"root")
                .build()
                .unwrap(),
        )
        .await;

        let mut tips = Vec::new();
        for i in 0..WIDTH {
            let fork = Entry::builder(tree.clone())
                .add_parent(tree.clone())
                .add_subtree_parent(STORE, tree.clone())
                .set_subtree_data(STORE, i.to_string())
                .build()
                .unwrap();
            tips.push(put_verified(fork).await);
        }
        let wide_cut = Snapshot::new(tips.clone());
        // Existing snapshots encode these sets as arrays in arbitrary order.
        let mut saved = serde_json::to_value(&backend).unwrap();
        let tree_key = tree.to_string();
        saved["tips"][&tree_key]["tree_tips"]
            .as_array_mut()
            .unwrap()
            .reverse();
        saved["tips"][&tree_key]["subtree_tips"][STORE]
            .as_array_mut()
            .unwrap()
            .reverse();
        saved["verified"][&tree_key]["frontier"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let reordered: InMemory = serde_json::from_value(saved).unwrap();
        assert_eq!(
            reordered
                .try_verified_store_boundary_with_limits(&tree, STORE, WIDTH, WIDTH)
                .await
                .unwrap(),
            Some((wide_cut.clone(), wide_cut))
        );
        let mut merge = Entry::builder(tree.clone()).set_subtree_data(STORE, b"merge");
        for tip in tips {
            merge = merge.add_parent(tip.clone()).add_subtree_parent(STORE, tip);
        }
        let head = put_verified(merge.build().unwrap()).await;

        {
            let inner = backend.inner.read().unwrap();
            let raw = &inner.tips[&tree];
            // BTreeSet equality and iteration visit live IDs, not a high-water
            // capacity. Check the representations the bounded path consumes.
            let frontiers: [&BTreeSet<ID>; 3] = [
                &raw.tree_tips,
                &inner.verified[&tree].frontier,
                &raw.subtree_tips[STORE],
            ];
            assert!(
                frontiers
                    .iter()
                    .all(|tips| tips.len() == 1 && tips.contains(&head))
            );
        }

        let loaded: InMemory =
            serde_json::from_value(serde_json::to_value(&backend).unwrap()).unwrap();
        let expected = Snapshot::from([head]);
        for backend in [&backend, &loaded] {
            assert_eq!(
                backend.verified_snapshot_bounded(&tree, 1).await.unwrap(),
                expected
            );
            assert_eq!(
                backend
                    .try_verified_store_boundary_with_limits(&tree, STORE, 1, 1)
                    .await
                    .unwrap(),
                Some((expected.clone(), expected.clone()))
            );
        }
    }

    /// v0 files predate the retained state: loading rebuilds the frontier
    /// from entries and statuses instead of failing or serving empty.
    #[test]
    fn v0_file_rebuilds_verified_frontier_on_load() {
        let (backend, root_id, a_id) = verified_chain();
        let mut value = serde_json::to_value(&backend).expect("serializes");
        value.as_object_mut().unwrap().remove("verified");
        value.as_object_mut().unwrap().remove("_v");

        let loaded: InMemory = serde_json::from_value(value).expect("v0 still loads");
        let after =
            super::super::storage::verified_snapshot(&loaded.inner.read().unwrap(), &root_id);
        assert_eq!(after.tips(), &[a_id]);
    }

    /// A current file is trusted as persisted: an emptied retained map loads
    /// empty rather than silently rescanning history. (Repair is an
    /// explicit `repair_verification` call, not a load side effect.)
    #[test]
    fn v2_file_trusts_persisted_verified_state() {
        let (backend, root_id, _) = verified_chain();
        let mut value = serde_json::to_value(&backend).expect("serializes");
        value["_v"] = 2.into();
        value.as_object_mut().unwrap().remove("local_accounts");
        value.as_object_mut().unwrap().remove("non_failed");
        value["verified"] = serde_json::Value::Object(Default::default());

        let loaded: InMemory = serde_json::from_value(value).expect("deserializes");
        let after =
            super::super::storage::verified_snapshot(&loaded.inner.read().unwrap(), &root_id);
        assert!(after.is_empty());
    }
}

#[cfg(test)]
mod repair_tests {
    use super::*;
    use crate::{backend::BackendImpl, constants::INDEX};

    #[tokio::test]
    async fn verified_index_parents_follow_main_ancestry_and_fail_closed_on_reload() {
        async fn indexed(backend: &InMemory, tree: &ID, id: &ID) -> Option<Vec<ID>> {
            backend.verified_index_parents(tree, id).await.unwrap()
        }

        let backend = InMemory::new();
        let root = Entry::root_builder()
            .set_subtree_data(INDEX, b"")
            .build()
            .unwrap();
        let tree = root.id();
        let writer = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .set_subtree_data(INDEX, b"writer")
            .build()
            .unwrap();
        let writer_id = writer.id();
        let left = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .add_subtree_parent(INDEX, writer_id.clone())
            .build()
            .unwrap();
        let left_id = left.id();
        let right = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .build()
            .unwrap();
        let right_id = right.id();
        let merge = Entry::builder(tree.clone())
            .add_parent(writer_id.clone())
            .add_parent(left_id.clone())
            .add_parent(right_id.clone())
            .set_subtree_data(INDEX, b"merge")
            .build()
            .unwrap();
        let merge_id = merge.id();
        for entry in [root, writer, left, right, merge] {
            backend.put(entry).await.unwrap();
        }
        assert_eq!(indexed(&backend, &tree, &merge_id).await, None);
        for id in [&tree, &writer_id, &left_id, &right_id, &merge_id] {
            backend
                .update_verification_status(id, VerificationStatus::Verified)
                .await
                .unwrap();
        }
        assert_eq!(indexed(&backend, &tree, &tree).await, Some(vec![]));
        assert_eq!(indexed(&backend, &merge_id, &merge_id).await, None);
        let mut expected = vec![tree.clone(), writer_id.clone()];
        expected.sort();
        assert_eq!(
            indexed(&backend, &tree, &merge_id).await,
            Some(expected.clone())
        );

        let mut value = serde_json::to_value(&backend).unwrap();
        let loaded: InMemory = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(indexed(&loaded, &tree, &merge_id).await, Some(expected));
        loaded
            .update_verification_status(&writer_id, VerificationStatus::Failed)
            .await
            .unwrap();
        assert_eq!(indexed(&loaded, &tree, &merge_id).await, None);
        assert_eq!(
            indexed(&loaded, &tree, &left_id).await,
            Some(vec![tree.clone()])
        );

        // Keep the old persisted frontier, but introduce an ancestry gap
        // behind an INDEX writer. It must not certify that writer or its users.
        value["verification_status"][tree.to_string()] = serde_json::json!("Unverified");
        let gapped: InMemory = serde_json::from_value(value).unwrap();
        assert_eq!(
            gapped.get_verification_status(&merge_id).await.unwrap(),
            VerificationStatus::Verified
        );
        assert_eq!(indexed(&gapped, &tree, &merge_id).await, None);
        let inner = gapped.inner.read().unwrap();
        assert_eq!(inner.verified[&tree].frontier.len(), 1);
        assert!(inner.verified[&tree].frontier.contains(&merge_id));
        assert!(inner.verified[&tree].store_state.is_none());
    }

    #[tokio::test]
    async fn persisted_tips_scale_with_frontier_not_history_and_repair_is_conservative() {
        let backend = InMemory::new();
        let root = Entry::root_builder().build().unwrap();
        let tree = root.id();
        backend.put(root).await.unwrap();
        backend
            .update_verification_status(&tree, VerificationStatus::Verified)
            .await
            .unwrap();
        let mut ids = vec![tree.clone()];
        for _ in 0..128 {
            let entry = Entry::builder(tree.clone())
                .add_parent(ids.last().unwrap().clone())
                .build()
                .unwrap();
            let id = entry.id();
            backend.put(entry).await.unwrap();
            backend
                .update_verification_status(&id, VerificationStatus::Verified)
                .await
                .unwrap();
            ids.push(id);
        }
        let value = serde_json::to_value(&backend).unwrap();
        let state = &value["verified"][tree.to_string()];
        assert_eq!(state["frontier"].as_array().unwrap().len(), 1);
        assert!(state.get("prefix").is_none());
        assert_eq!(
            backend
                .get_entries_by_verification_status(VerificationStatus::Verified)
                .await
                .unwrap()
                .len(),
            129
        );
        // Corrupt only local labels, as an old mainline database can contain.
        backend
            .inner
            .write()
            .unwrap()
            .verification_status
            .insert(ids[64].clone(), VerificationStatus::Failed);
        let report = backend.repair_verification(&tree).await.unwrap();
        assert_eq!(report.demoted, 64);
        assert_eq!(report.snapshot.tips(), &[ids[63].clone()]);
        assert_eq!(
            backend.get_verification_status(&ids[64]).await.unwrap(),
            VerificationStatus::Failed
        );
        assert_eq!(backend.repair_verification(&tree).await.unwrap().demoted, 0);
        assert_eq!(backend.inner.read().unwrap().entries.len(), 129);
        let loaded: InMemory =
            serde_json::from_value(serde_json::to_value(&backend).unwrap()).unwrap();
        assert_eq!(
            loaded.verified_snapshot(&tree).await.unwrap(),
            report.snapshot
        );
    }

    #[tokio::test]
    async fn mainline_file_repairs_inconsistent_labels_and_candidate_file_is_refused() {
        let backend = InMemory::new();
        let root = Entry::root_builder().build().unwrap();
        let tree = root.id();
        let child = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .build()
            .unwrap();
        let child_id = child.id();
        backend.put(root.clone()).await.unwrap();
        backend.put(child.clone()).await.unwrap();
        let mut mainline = serde_json::json!({
            "entries": { tree.to_string(): root, child_id.to_string(): child },
            "verification_status": { tree.to_string(): "Unverified", child_id.to_string(): "Verified" },
            "tips": {}, "instance_metadata": null, "instance_secrets": null
        });
        let loaded: InMemory = serde_json::from_value(mainline.clone()).unwrap();
        assert_eq!(
            loaded.get_verification_status(&child_id).await.unwrap(),
            VerificationStatus::Unverified
        );
        assert_eq!(
            loaded.get(&child_id).await.unwrap(),
            backend.get(&child_id).await.unwrap()
        );
        loaded
            .update_verification_status(&tree, VerificationStatus::Verified)
            .await
            .unwrap();
        loaded
            .update_verification_status(&child_id, VerificationStatus::Verified)
            .await
            .unwrap();
        assert_eq!(
            loaded.verified_snapshot(&tree).await.unwrap().tips(),
            &[child_id]
        );
        mainline["_v"] = serde_json::json!(1);
        mainline["verified"] =
            serde_json::json!({ tree.to_string(): {"prefix": [tree], "frontier": []} });
        assert!(serde_json::from_value::<InMemory>(mainline).is_err());
    }
}

#[cfg(test)]
mod non_failed_tests {
    use super::*;
    use crate::{backend::BackendImpl, snapshot::Snapshot};

    #[tokio::test]
    async fn non_failed_load_preserves_accounts_labels_and_missing_parent_counts() {
        let backend = InMemory::new();
        let root = Entry::root_builder().build().unwrap();
        let tree = root.id();
        let parent = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .build()
            .unwrap();
        let leaf = Entry::builder(tree.clone())
            .add_parent(parent.id())
            .build()
            .unwrap();
        let failed = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .set_subtree_data("test", b"failed")
            .build()
            .unwrap();
        backend.put(root).await.unwrap();
        backend
            .update_verification_status(&tree, VerificationStatus::Verified)
            .await
            .unwrap();
        backend.put(leaf.clone()).await.unwrap();
        backend.put(failed.clone()).await.unwrap();
        backend
            .update_verification_status(&failed.id(), VerificationStatus::Failed)
            .await
            .unwrap();
        assert!(
            backend
                .compare_exchange_local_account_record("app", None, b"encrypted")
                .await
                .unwrap()
        );
        let original = serde_json::to_value(&backend).unwrap();
        for version in [2, 3, PERSISTENCE_VERSION] {
            let mut value = original.clone();
            value["_v"] = version.into();
            if version == 3 {
                assert!(
                    serde_json::from_value::<InMemory>(value.clone()).is_err(),
                    "the divergent experimental v3 layout is not a mainline fixture"
                );
            }
            if version < PERSISTENCE_VERSION {
                value.as_object_mut().unwrap().remove("non_failed");
            }
            if version == 2 {
                value.as_object_mut().unwrap().remove("local_accounts");
            }
            let loaded: InMemory = serde_json::from_value(value.clone()).unwrap();
            let saved = serde_json::to_value(&loaded).unwrap();
            assert_eq!(saved["_v"], PERSISTENCE_VERSION);
            for field in ["entries", "verification_status", "verified"] {
                assert_eq!(saved[field], value[field], "preserve persisted {field}");
            }
            assert_eq!(
                loaded.snapshot(&tree).await.unwrap(),
                backend.snapshot(&tree).await.unwrap()
            );
            assert_eq!(
                loaded.local_account_record("app").await.unwrap().as_deref(),
                if version >= 3 {
                    Some(b"encrypted".as_slice())
                } else {
                    None
                }
            );
            let loaded: InMemory = serde_json::from_value(saved).unwrap();
            assert_eq!(
                loaded.non_failed_snapshot(&tree).await.unwrap(),
                Snapshot::from([tree.clone(), leaf.id()])
            );
            assert_eq!(
                loaded.get_verification_status(&failed.id()).await.unwrap(),
                VerificationStatus::Failed
            );
            loaded.put(parent.clone()).await.unwrap();
            assert_eq!(
                loaded.non_failed_snapshot(&tree).await.unwrap(),
                Snapshot::from([leaf.id()])
            );
            loaded
                .update_verification_status(&leaf.id(), VerificationStatus::Failed)
                .await
                .unwrap();
            assert_eq!(
                loaded.non_failed_snapshot(&tree).await.unwrap(),
                Snapshot::from([parent.id()])
            );
        }
    }

    #[tokio::test]
    async fn non_failed_current_load_does_not_repair_but_explicit_repair_does() {
        let backend = InMemory::new();
        let root = Entry::root_builder().build().unwrap();
        let tree = root.id();
        backend.put(root).await.unwrap();
        let mut value = serde_json::to_value(&backend).unwrap();
        value["non_failed"] = serde_json::json!({});
        let loaded: InMemory = serde_json::from_value(value).unwrap();
        assert!(loaded.non_failed_snapshot(&tree).await.unwrap().is_empty());
        loaded.repair_verification(&tree).await.unwrap();
        assert_eq!(
            loaded.non_failed_snapshot(&tree).await.unwrap(),
            Snapshot::from([tree])
        );
    }
}
