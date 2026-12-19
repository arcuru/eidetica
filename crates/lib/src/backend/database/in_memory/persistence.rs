//! Persistence operations for InMemory database
//!
//! This module handles serialization and file I/O for saving/loading
//! the in-memory database state to/from JSON files.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    fs::File,
    io::{BufReader, BufWriter, Write},
    path::Path,
    sync::{Mutex, RwLock},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{InMemory, InMemoryInner, NonFailedState, TreeTipsCache, VerifiedState, storage};
use crate::{
    Error, Result,
    backend::{
        DEFAULT_MAX_BLOB_BYTES, DerivedCachePolicy, InstanceMetadata, InstanceSecrets,
        VerificationStatus,
        database::{recency::RecencyState, verification::repair_plan},
        errors::BackendError,
        validate_blob_size,
    },
    entry::{Entry, ID},
};

/// Internal JSON format revision counter, independent of release versions and
/// the SQL schema counter. v0 reconstructs verification on load; v2 persists
/// Verified tips; v3 adds local account records; v4 retains the non-Failed
/// frontier and child counts; v5 adds blob storage. Experimental layouts
/// that reused mainline markers are refused.
const NON_FAILED_VERSION: u8 = 4;
const PERSISTENCE_VERSION: u8 = 5;

/// Validates the persistence version during deserialization.
fn validate_persistence_version<'de, D>(deserializer: D) -> std::result::Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::Deserialize;
    let version = u8::deserialize(deserializer)?;
    if !matches!(
        version,
        0 | 2 | 3 | NON_FAILED_VERSION | PERSISTENCE_VERSION
    ) {
        return Err(serde::de::Error::custom(format!(
            "unsupported persistence version {version}; newest supported version \
             is {PERSISTENCE_VERSION} (v0 files rebuild retained state on load)"
        )));
    }
    Ok(version)
}

/// Owned snapshot used when loading current and legacy files.
#[derive(Deserialize)]
struct SerializableDatabase {
    /// File format version for compatibility checking
    #[serde(
        rename = "_v",
        default,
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
    /// performance state and rebuild lazily on load. Old snapshots can still
    /// deserialize; the cache is discarded.
    #[serde(default)]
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
    /// Blob bytes cannot be rebuilt from Entries, so snapshots include them.
    /// Presence is tracked so experimental snapshots cannot masquerade as mainline.
    #[serde(default, deserialize_with = "present_bounded_blobs")]
    blobs: Option<HashMap<ID, Vec<u8>>>,
    /// Per-blob last-access time (epoch ms) for LRU eviction.
    #[serde(default, deserialize_with = "present")]
    blob_accessed: Option<HashMap<ID, i64>>,
    /// Blob pins (`(user_id, database_id, blob_cid)`): the local GC root set.
    #[serde(default, deserialize_with = "present")]
    blob_pins: Option<HashSet<(String, String, ID)>>,
}

// Unlike Option's normal decoder, an explicitly present null is not treated as
// an absent field. Old supported snapshots have no blob fields at all.
fn present<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn present_bounded_blobs<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<HashMap<ID, Vec<u8>>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct BoundedBlob(#[serde(deserialize_with = "bounded_blob_bytes")] Vec<u8>);

    // Deserialize the map, not Option<Map>, so an explicit null stays invalid.
    let blobs = HashMap::<ID, BoundedBlob>::deserialize(deserializer)?;
    Ok(Some(
        blobs.into_iter().map(|(id, blob)| (id, blob.0)).collect(),
    ))
}

fn bounded_blob_bytes<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedBytes;

    impl<'de> de::Visitor<'de> for BoundedBytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a byte array of at most {DEFAULT_MAX_BLOB_BYTES} bytes")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Vec<u8>, A::Error> {
            let mut bytes = Vec::new();
            while let Some(byte) = seq.next_element::<u8>()? {
                let len = bytes.len();
                validate_blob_size(len + 1).map_err(de::Error::custom)?;
                if len == bytes.capacity() {
                    // Bound the requested capacity as well as the length.
                    // Don't preallocate based on an untrusted size hint.
                    bytes.reserve_exact(len.max(8).min(DEFAULT_MAX_BLOB_BYTES - len));
                }
                bytes.push(byte);
            }
            Ok(bytes)
        }
    }

    deserializer.deserialize_seq(BoundedBytes)
}

impl Serialize for InMemory {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Use the same layout as SerializableDatabase without duplicating the
        // live data, in particular the potentially large blob byte vectors.
        #[derive(Serialize)]
        #[serde(rename = "SerializableDatabase")]
        struct SnapshotRef<'a> {
            #[serde(rename = "_v")]
            version: u8,
            entries: &'a HashMap<ID, Entry>,
            verification_status: &'a HashMap<ID, VerificationStatus>,
            instance_metadata: &'a Option<InstanceMetadata>,
            instance_secrets: &'a Option<InstanceSecrets>,
            local_accounts: &'a BTreeMap<String, Vec<u8>>,
            tips: &'a HashMap<ID, TreeTipsCache>,
            verified: &'a HashMap<ID, VerifiedState>,
            non_failed: Option<&'a HashMap<ID, NonFailedState>>,
            blobs: Option<&'a HashMap<ID, Vec<u8>>>,
            blob_accessed: Option<&'a HashMap<ID, i64>>,
            blob_pins: Option<HashSet<(String, String, ID)>>,
        }

        let inner = self.inner.read().unwrap();
        SnapshotRef {
            version: PERSISTENCE_VERSION,
            entries: &inner.entries,
            verification_status: &inner.verification_status,
            instance_metadata: &inner.instance_metadata,
            instance_secrets: &inner.instance_secrets,
            local_accounts: &inner.local_accounts,
            tips: &inner.tips,
            verified: &inner.verified,
            non_failed: Some(&inner.non_failed),
            blobs: Some(&inner.blobs),
            blob_accessed: Some(&inner.blob_accessed),
            blob_pins: Some(storage::all_blob_pins(&inner).collect()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InMemory {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Version validation happens via deserialize_with on SerializableDatabase._v
        let serializable = SerializableDatabase::deserialize(deserializer)?;
        let blob_fields = [
            serializable.blobs.is_some(),
            serializable.blob_accessed.is_some(),
            serializable.blob_pins.is_some(),
        ];
        if serializable.version < PERSISTENCE_VERSION && blob_fields.iter().any(|present| *present)
        {
            return Err(serde::de::Error::custom(
                "unsupported experimental blob snapshot",
            ));
        }
        if serializable.version == PERSISTENCE_VERSION
            && blob_fields.iter().any(|present| !*present)
        {
            return Err(serde::de::Error::custom(
                "current snapshot is missing authoritative blob fields",
            ));
        }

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
            blobs: serializable.blobs.unwrap_or_default(),
            blob_accessed: serializable.blob_accessed.unwrap_or_default(),
            blob_pins: HashMap::new(),
        };
        for (user, database, cid) in serializable.blob_pins.unwrap_or_default() {
            inner
                .blob_pins
                .entry((user, database))
                .or_default()
                .insert(cid);
        }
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

        if serializable.version < NON_FAILED_VERSION {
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
    let io_error = |source| -> Error { BackendError::FileIo { source }.into() };
    let path = path.as_ref();
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp);

    #[cfg(unix)]
    let parent = File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )
    .map_err(io_error)?;

    // Unlink stale staging without following aliases to the live snapshot.
    match std::fs::remove_file(&tmp_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(e)),
    }
    let file = File::create_new(&tmp_path).map_err(io_error)?;
    let publish = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, backend).map_err(|source| -> Error {
            if source.is_io() {
                io_error(source.into())
            } else {
                BackendError::SerializationFailed { source }.into()
            }
        })?;
        writer.flush().map_err(io_error)?;
        writer.get_ref().sync_all().map_err(io_error)?;
        drop(writer);
        std::fs::rename(&tmp_path, path).map_err(io_error)
    })();
    if let Err(error) = publish {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    #[cfg(unix)]
    parent.sync_all().map_err(io_error)?;
    Ok(())
}

/// Attempts to load the database state from a specified JSON file.
///
/// Returns `Ok(None)` when the file does not exist; the caller decides
/// whether that's a fresh-start signal or an error (strict load vs.
/// bootstrap). Other I/O errors and deserialisation errors surface
/// directly.
///
/// Parse from one open file, without buffering the entire JSON document
/// before applying the per-blob decode limit.
pub(crate) fn try_load_from_file<P: AsRef<Path>>(path: P) -> Result<Option<InMemory>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(BackendError::FileIo { source }.into()),
    };
    serde_json::from_reader(BufReader::new(file))
        .map(Some)
        .map_err(|source: serde_json::Error| {
            if source.is_io() {
                BackendError::FileIo {
                    source: source.into(),
                }
                .into()
            } else {
                BackendError::DeserializationFailed { source }.into()
            }
        })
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
        assert_eq!(value["_v"], PERSISTENCE_VERSION);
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
        future["_v"] = (PERSISTENCE_VERSION + 1).into();
        assert!(
            serde_json::from_value::<InMemory>(future)
                .unwrap_err()
                .to_string()
                .contains(&format!(
                    "unsupported persistence version {}",
                    PERSISTENCE_VERSION + 1
                ))
        );
    }

    #[tokio::test]
    async fn blob_wanted_v5_flat_pins_round_trip() -> Result<()> {
        use crate::backend::BackendImpl;

        let shared = ID::from_bytes(b"shared");
        let exclusive = ID::from_bytes(b"exclusive");
        let rows = HashSet::from([
            ("owner".to_owned(), "db".to_owned(), exclusive.clone()),
            ("owner".to_owned(), "db".to_owned(), shared.clone()),
            ("owner".to_owned(), "other-db".to_owned(), shared.clone()),
            ("other".to_owned(), "db".to_owned(), shared.clone()),
            ("operation-hold".to_owned(), String::new(), shared.clone()),
        ]);
        let mut snapshot = serde_json::to_value(InMemory::new()).unwrap();
        assert_eq!(snapshot["_v"], 5);
        snapshot["blob_pins"] = serde_json::to_value(&rows).unwrap();

        let loaded: InMemory = serde_json::from_value(snapshot).unwrap();
        assert_eq!(
            loaded.blob_pins_for("owner", "db").await?,
            std::collections::BTreeSet::from([exclusive, shared.clone()])
        );
        let saved = serde_json::to_value(&loaded).unwrap();
        assert_eq!(saved["_v"], 5);
        let saved_rows: HashSet<(String, String, ID)> =
            serde_json::from_value(saved["blob_pins"].clone()).unwrap();
        assert_eq!(saved_rows, rows);

        loaded
            .replace_blob_pins("owner", "db", &Default::default())
            .await?;
        assert!(loaded.blob_pins_for("owner", "db").await?.is_empty());
        assert_eq!(loaded.pinned_cids().await?, HashSet::from([shared]));
        Ok(())
    }

    /// v0 files predate the retained state: loading rebuilds the frontier
    /// from entries and statuses instead of failing or serving empty.
    #[test]
    fn v0_file_rebuilds_verified_frontier_on_load() {
        let (backend, root_id, a_id) = verified_chain();
        let mut value = serde_json::to_value(&backend).expect("serializes");
        value.as_object_mut().unwrap().remove("verified");
        value.as_object_mut().unwrap().remove("_v");
        value.as_object_mut().unwrap().remove("non_failed");
        for field in ["blobs", "blob_accessed", "blob_pins"] {
            value.as_object_mut().unwrap().remove(field);
        }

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
        for field in ["blobs", "blob_accessed", "blob_pins"] {
            value.as_object_mut().unwrap().remove(field);
        }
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
        for version in [2, 3, NON_FAILED_VERSION, PERSISTENCE_VERSION] {
            let mut value = original.clone();
            value["_v"] = version.into();
            if version < PERSISTENCE_VERSION {
                for field in ["blobs", "blob_accessed", "blob_pins"] {
                    value.as_object_mut().unwrap().remove(field);
                }
            }
            if version == 3 {
                assert!(
                    serde_json::from_value::<InMemory>(value.clone()).is_err(),
                    "the divergent experimental v3 layout is not a mainline fixture"
                );
            }
            if version < NON_FAILED_VERSION {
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
        let loaded: InMemory = serde_json::from_value(value.clone()).unwrap();
        assert!(loaded.non_failed_snapshot(&tree).await.unwrap().is_empty());

        value["_v"] = NON_FAILED_VERSION.into();
        assert!(serde_json::from_value::<InMemory>(value.clone()).is_err());
        for field in ["blobs", "blob_accessed", "blob_pins"] {
            value.as_object_mut().unwrap().remove(field);
        }
        let upgraded: InMemory = serde_json::from_value(value).unwrap();
        assert!(
            upgraded
                .non_failed_snapshot(&tree)
                .await
                .unwrap()
                .is_empty()
        );
        loaded.repair_verification(&tree).await.unwrap();
        assert_eq!(
            loaded.non_failed_snapshot(&tree).await.unwrap(),
            Snapshot::from([tree])
        );
    }
}
