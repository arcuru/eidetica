//! Tests for Entry and EntryBuilder

use super::*;
use crate::auth::types::{AuthInfo, DelegationStep, KeyHint, SigKey};

#[test]
fn test_committed_at_ms_reads_only_unsigned_integer_timestamps() {
    let entry = Entry::root_builder().build().unwrap();
    assert_eq!(entry.committed_at_ms(), None);
    for (json, expected) in [
        (r#"{"settings_tips":[],"entropy":123}"#, None),
        (r#"{"settings_tips":[],"ts":0}"#, Some(0)),
        (
            r#"{"settings_tips":[],"ts":18446744073709551615}"#,
            Some(u64::MAX),
        ),
        (r#"{"settings_tips":[],"ts":18446744073709551616}"#, None),
        (r#"{"settings_tips":[],"ts":-1}"#, None),
        (r#"{"settings_tips":[],"ts":"42"}"#, None),
        (r#"{"settings_tips":[],"ts":1.5}"#, None),
        (r#"{"settings_tips":[],"ts":null}"#, None),
        (r#"{"settings_tips":[],"ts":1,"ts":2}"#, None),
        (r#"{"settings_tips":[],"ts":1"#, None),
        ("[42]", None),
    ] {
        let entry = Entry::root_builder().set_metadata(json).build().unwrap();
        assert_eq!(entry.committed_at_ms(), expected, "{json}");
    }
}

#[test]
fn test_builder_genesis_requires_marker_no_main_parents_and_no_root() {
    let root = Entry::root_builder();
    assert!(root.is_root());
    assert!(!root.clone().add_parent(ID::from_bytes("parent")).is_root());
    assert!(!root.clone().set_root(ID::from_bytes("tree")).is_root());
    assert!(!Entry::builder(ID::default()).is_root());
    assert!(
        !Entry::builder(ID::from_bytes("tree"))
            .set_subtree_data(crate::constants::ROOT, b"marker")
            .is_root()
    );
}

#[test]
fn test_validate_root_entry_without_parents_succeeds() {
    // Root entries (with "_root" subtree) should be valid without parents
    let entry = Entry::root_builder()
        .build()
        .expect("Root entry should build successfully");

    // Should pass validation
    assert!(
        entry.validate().is_ok(),
        "Root entry should be valid without parents"
    );
    assert!(entry.is_root(), "Entry should be identified as root");
}

#[test]
fn test_validate_root_entry_with_parents_fails() {
    // Root entries with parents should fail at build time
    let result = Entry::root_builder()
        .add_parent(ID::from_bytes("some_parent"))
        .build();
    assert!(
        result.is_err(),
        "Root entry with parents should fail to build"
    );
}

#[test]
fn test_validate_non_root_entry_without_parents_fails() {
    // Non-root entries MUST have parents to be valid
    let result = Entry::builder(ID::from_bytes("tree")).build();
    assert!(
        result.is_err(),
        "Non-root entry without parents should fail to build"
    );

    // Check that it's the correct error type
    let error_msg = format!("{:?}", result.unwrap_err());
    assert!(
        error_msg.contains("EntryValidationFailed"),
        "Should be EntryValidationFailed error, got: {error_msg}"
    );
    assert!(
        error_msg.contains("empty main tree parents"),
        "Error should mention empty parent requirement, got: {error_msg}"
    );
}

#[test]
fn test_validate_non_root_entry_with_parents_succeeds() {
    // Non-root entries with parents should be valid
    let entry = Entry::builder(ID::from_bytes("tree"))
        .add_parent(ID::from_bytes("parent"))
        .build()
        .expect("Entry with parent should build successfully");

    // Should pass validation
    assert!(
        entry.validate().is_ok(),
        "Non-root entry with parents should be valid"
    );
    assert!(!entry.is_root(), "Entry should not be identified as root");
}

#[test]
fn test_validate_empty_parent_id_fails() {
    // Empty parent IDs should be rejected
    let result = Entry::builder(ID::from_bytes("tree"))
        .add_parent(ID::default()) // Empty parent ID
        .build();
    assert!(
        result.is_err(),
        "Entry with empty parent ID should fail to build"
    );

    // Check that it's the correct error type
    let error_msg = format!("{:?}", result.unwrap_err());
    assert!(
        error_msg.contains("EntryValidationFailed"),
        "Should be EntryValidationFailed error, got: {error_msg}"
    );
    assert!(
        error_msg.contains("empty parent ID"),
        "Error should mention empty parent ID, got: {error_msg}"
    );
}

#[test]
fn test_validate_subtree_with_empty_parent_id_fails() {
    // Subtrees with empty parent IDs should be rejected
    let result = Entry::root_builder()
        .set_subtree_data("messages", b"test_data")
        .set_subtree_parents("messages", vec![ID::default()]) // Empty subtree parent ID
        .build();
    assert!(
        result.is_err(),
        "Entry with empty subtree parent ID should fail to build"
    );

    // Check that it's the correct error type
    let error_msg = format!("{:?}", result.unwrap_err());
    assert!(
        error_msg.contains("EntryValidationFailed"),
        "Should be EntryValidationFailed error, got: {error_msg}"
    );
    assert!(
        error_msg.contains("empty parent ID"),
        "Error should mention empty parent ID, got: {error_msg}"
    );
}

#[test]
fn test_validate_non_root_independent_subtree_root() {
    // Empty ordinary Store parents start an independent branch
    // This is deferred to transaction layer for deeper validation
    let entry = Entry::builder(ID::from_bytes("tree"))
        .add_parent(ID::from_bytes("main_parent"))
        .set_subtree_data("messages", b"test_data")
        .set_subtree_parents("messages", vec![]) // Empty subtree parents
        .build()
        .expect("Entry with main parent should build successfully");

    // Should pass validation (deeper validation happens in transaction layer)
    assert!(
        entry.validate().is_ok(),
        "Non-root entry with empty subtree parents should pass entry-level validation"
    );
    assert!(!entry.is_root(), "Entry should not be identified as root");

    // Verify it has main tree parents but empty subtree parents
    assert!(
        !entry.parents().unwrap().is_empty(),
        "Should have main tree parents"
    );
    assert!(
        entry.subtree_parents("messages").unwrap().is_empty(),
        "Should have empty subtree parents"
    );
}

#[test]
fn test_validate_root_entry_with_empty_subtree_parents_succeeds() {
    // Root entries can have empty subtree parents (they establish subtree roots)
    let entry = Entry::root_builder()
        .set_subtree_data("messages", b"test_data")
        .set_subtree_parents("messages", vec![]) // Empty subtree parents - valid for root
        .build()
        .expect("Root entry should build successfully");

    // Should pass validation
    assert!(
        entry.validate().is_ok(),
        "Root entry with empty subtree parents should be valid"
    );
    assert!(entry.is_root(), "Entry should be identified as root");
}

#[test]
fn test_validate_settings_subtree_follows_standard_rules() {
    // Settings subtree follows the same validation rules as other subtrees

    // Root entry with empty settings subtree parents should be valid
    let root_entry = Entry::root_builder()
        .set_subtree_data("_settings", b"auth_config")
        .set_subtree_parents("_settings", vec![]) // Empty - valid for root
        .build()
        .expect("Root entry should build successfully");

    assert!(
        root_entry.validate().is_ok(),
        "Root entry with empty settings subtree parents should be valid"
    );

    // Non-root entry with empty settings subtree parents should pass entry validation
    // (deeper validation deferred to transaction layer)
    let non_root_entry = Entry::builder(ID::from_bytes("tree"))
        .add_parent(ID::from_bytes("main_parent"))
        .set_subtree_data("_settings", b"auth_config")
        .set_subtree_parents("_settings", vec![]) // Empty - logs but passes entry validation
        .build()
        .expect("Entry with main parent should build successfully");

    assert!(
        non_root_entry.validate().is_ok(),
        "Non-root entry with empty settings subtree parents should pass entry validation"
    );
}

#[test]
fn test_validate_multiple_subtrees_with_mixed_parent_scenarios() {
    // Test entry with multiple subtrees having different parent scenarios
    let entry = Entry::builder(ID::from_bytes("tree"))
        .add_parent(ID::from_bytes("main_parent"))
        .set_subtree_data("messages", b"msg_data")
        .set_subtree_parents("messages", vec![ID::from_bytes("msg_parent")]) // Valid parent
        .set_subtree_data("users", b"user_data")
        .set_subtree_parents("users", vec![]) // Empty parents - deferred validation
        .build()
        .expect("Entry with main parent should build successfully");

    // Should pass entry-level validation
    assert!(
        entry.validate().is_ok(),
        "Entry with mixed subtree parent scenarios should pass entry validation"
    );

    // Verify the structure
    assert!(
        !entry.parents().unwrap().is_empty(),
        "Should have main tree parents"
    );
    assert!(
        !entry.subtree_parents("messages").unwrap().is_empty(),
        "Messages should have parents"
    );
    assert!(
        entry.subtree_parents("users").unwrap().is_empty(),
        "Users should have empty parents"
    );
}

#[test]
fn test_validate_root_subtree_marker_skipped() {
    // The "_root" marker subtree should be skipped during validation
    let entry = Entry::root_builder()
        .set_subtree_data("other_subtree", b"data")
        .build()
        .expect("Root entry should build successfully");

    // Should pass validation - _root subtree validation is skipped
    assert!(
        entry.validate().is_ok(),
        "Entry with _root marker subtree should pass validation"
    );

    // Verify it has the _root marker
    assert!(
        entry.subtrees().contains(&"_root".to_string()),
        "Root entry should contain _root marker"
    );
}

#[test]
fn test_subtreenode_serde_roundtrip() {
    // Verify SubTreeNode round-trips through DAG-CBOR with the opaque-bytes payload.

    // Missing data field deserializes as None.
    let no_data = r#"{
        "name": "test_subtree",
        "parents": []
    }"#;
    let node: SubTreeNode =
        serde_json::from_str(no_data).expect("Should deserialize with missing data");
    assert_eq!(node.name, "test_subtree");
    assert_eq!(node.data, None);

    // Explicit null data deserializes as None.
    let null_data = r#"{
        "name": "test_subtree",
        "parents": [],
        "data": null
    }"#;
    let node: SubTreeNode = serde_json::from_str(null_data).expect("Should deserialize null data");
    assert_eq!(node.data, None);

    // None data is skipped in serialization.
    let node_with_none = SubTreeNode {
        name: "test".to_string(),
        parents: vec![],
        data: None,
        height: None,
    };
    let serialized = serde_json::to_string(&node_with_none).unwrap();
    assert!(
        !serialized.contains("\"data\""),
        "None data should be skipped in serialization: {serialized}"
    );

    // Bytes round-trip through DAG-CBOR (which is the on-wire format).
    let node_with_bytes = SubTreeNode {
        name: "test".to_string(),
        parents: vec![],
        data: Some(b"content".to_vec()),
        height: None,
    };
    let cbor = serde_ipld_dagcbor::to_vec(&node_with_bytes).unwrap();
    let decoded: SubTreeNode = serde_ipld_dagcbor::from_slice(&cbor).unwrap();
    assert_eq!(decoded, node_with_bytes);

    // Height None is omitted; Some(n) serializes as `h: n`.
    let node_no_height = SubTreeNode {
        name: "test".to_string(),
        parents: vec![],
        data: None,
        height: None,
    };
    let serialized = serde_json::to_string(&node_no_height).unwrap();
    assert!(
        !serialized.contains("\"h\""),
        "None height should be omitted: {serialized}"
    );

    let node_with_height = SubTreeNode {
        name: "test".to_string(),
        parents: vec![],
        data: None,
        height: Some(42),
    };
    let serialized = serde_json::to_string(&node_with_height).unwrap();
    assert!(
        serialized.contains(r#""h":42"#),
        "Some(42) should serialize as h:42, not Some(42): {serialized}"
    );
}

/// Verify that subtree payloads and metadata are encoded as CBOR byte strings
/// (major type 2), not as CBOR arrays of u8. This is required for IPLD /
/// DAG-CBOR interop — other IPLD implementations expect major type 2 for byte
/// data, and the IPLD model has no separate "array of small ints" path that
/// other languages would round-trip as bytes.
///
/// Decodes via `ipld_core::Ipld` and structurally inspects the value rather
/// than scanning raw bytes, so length-prefix encoding (inline / 1-byte /
/// 2-byte / 4-byte / 8-byte length) doesn't matter — payloads of any size
/// must land in the `Ipld::Bytes` variant.
#[test]
fn test_subtree_data_is_cbor_byte_string() {
    use ipld_core::ipld::Ipld;

    // Cover the empty case (zero-length CBOR byte string, header `0x40`), the
    // inline (≤23), 1-byte length (≤255), and 2-byte length (≤65535) length-prefix
    // forms so we don't only validate one header shape. The empty case also
    // exercises the `Some(vec![])` "explicit empty data" state that the design
    // doc distinguishes from `None` (subtree participates with no data change).
    let cases: &[(&str, Vec<u8>)] = &[
        ("empty", vec![]),
        ("inline_5", b"hello".to_vec()),
        ("len1_24", vec![0xab; 24]),
        ("len2_300", vec![0xcd; 300]),
    ];

    for (name, payload) in cases {
        let metadata = vec![0xee; payload.len()];
        let entry = Entry::root_builder()
            .set_subtree_data(*name, payload.clone())
            .set_metadata(metadata.clone())
            .build()
            .expect("Root entry should build successfully");

        let cbor = entry.to_dagcbor().expect("DAG-CBOR serialization");
        let value: Ipld =
            serde_ipld_dagcbor::from_slice(&cbor).expect("decode entry as Ipld value");

        // Walk { tree: { metadata: <Bytes> }, subtrees: [ { name, data: <Bytes> } ] }.
        let root = match &value {
            Ipld::Map(m) => m,
            other => panic!("entry root is not a map: {other:?}"),
        };

        let tree = match root.get("tree") {
            Some(Ipld::Map(m)) => m,
            other => panic!("tree field is not a map: {other:?}"),
        };
        match tree.get("metadata") {
            Some(Ipld::Bytes(b)) => assert_eq!(b, &metadata, "[{name}] metadata bytes mismatch"),
            other => {
                panic!("[{name}] metadata must be Ipld::Bytes (CBOR major type 2), got: {other:?}")
            }
        }

        let subtrees = match root.get("subtrees") {
            Some(Ipld::List(l)) => l,
            other => panic!("subtrees field is not a list: {other:?}"),
        };
        let subtree = subtrees
            .iter()
            .find_map(|st| match st {
                Ipld::Map(m) => match m.get("name") {
                    Some(Ipld::String(s)) if s == name => Some(m),
                    _ => None,
                },
                _ => None,
            })
            .unwrap_or_else(|| panic!("[{name}] subtree not found in {subtrees:?}"));
        match subtree.get("data") {
            Some(Ipld::Bytes(b)) => assert_eq!(b, payload, "[{name}] subtree bytes mismatch"),
            other => panic!(
                "[{name}] subtree data must be Ipld::Bytes (CBOR major type 2), got: {other:?}"
            ),
        }

        // And the entry round-trips through DAG-CBOR.
        let decoded: Entry = serde_ipld_dagcbor::from_slice(&cbor).unwrap();
        assert_eq!(entry, decoded, "[{name}] round-trip mismatch");
    }
}

#[test]
fn test_entry_dagcbor_roundtrip_direct_sigkey() {
    // Test DAG-CBOR roundtrip with a Direct SigKey (default, unsigned)
    let entry = Entry::root_builder()
        .set_subtree_data("users", br#"{"user1":"data"}"#)
        .build()
        .expect("Root entry should build successfully");

    let bytes = serde_ipld_dagcbor::to_vec(&entry).unwrap();
    let decoded: Entry = serde_ipld_dagcbor::from_slice(&bytes).unwrap();
    assert_eq!(entry, decoded);

    // Verify the ID can be computed and contains a valid CID
    let id = entry.id();
    let cid = id.as_cid().expect("ID should contain a CID");
    assert_eq!(cid.version(), cid::Version::V1);
    assert_eq!(cid.codec(), 0x71); // dag-cbor codec
}

#[test]
fn test_entry_dagcbor_roundtrip_delegation_sigkey() {
    // Test DAG-CBOR roundtrip with a Delegation SigKey (uses untagged enum + flatten)
    let sig = AuthInfo {
        signature: Some("dGVzdF9zaWduYXR1cmU=".to_string()),
        key: SigKey::Delegation {
            path: vec![DelegationStep {
                tree: ID::from_bytes("delegated_tree_id"),
                tips: vec![ID::from_bytes("tip1"), ID::from_bytes("tip2")],
            }],
            hint: KeyHint::from_name("alice"),
        },
    };

    let entry = Entry::builder(ID::from_bytes("tree_root"))
        .add_parent(ID::from_bytes("parent_entry"))
        .set_subtree_data("data_store", br#"{"key":"value"}"#)
        .set_auth(sig)
        .build()
        .expect("Entry with delegation should build successfully");

    let bytes = serde_ipld_dagcbor::to_vec(&entry).unwrap();
    let decoded: Entry = serde_ipld_dagcbor::from_slice(&bytes).unwrap();
    assert_eq!(entry, decoded);
}

#[test]
fn test_entry_dagcbor_roundtrip_with_pubkey_sigkey() {
    use crate::auth::crypto::PrivateKey;

    // Test with a Direct SigKey using pubkey hint
    let private_key = PrivateKey::generate();
    let sig = AuthInfo::from_pubkey(&private_key.public_key());

    let entry = Entry::builder(ID::from_bytes("tree_root"))
        .add_parent(ID::from_bytes("parent_entry"))
        .set_subtree_data("store", b"data")
        .set_auth(sig)
        .build()
        .expect("Entry with pubkey sig should build successfully");

    let bytes = serde_ipld_dagcbor::to_vec(&entry).unwrap();
    let decoded: Entry = serde_ipld_dagcbor::from_slice(&bytes).unwrap();
    assert_eq!(entry, decoded);
}

#[test]
fn test_entry_to_dagcbor_method() {
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .build()
        .expect("Root entry should build successfully");

    // to_dagcbor() should produce valid CBOR
    let bytes = entry
        .to_dagcbor()
        .expect("DAG-CBOR serialization should succeed");
    let decoded: Entry = serde_ipld_dagcbor::from_slice(&bytes).unwrap();
    assert_eq!(entry, decoded);

    // id() should be deterministic
    let id1 = entry.id();
    let id2 = entry.id();
    assert_eq!(id1, id2);
}

/// Compute an entry's ID without consulting the memo, so tests can compare the
/// memoized value against ground truth.
fn uncached_id(entry: &Entry) -> ID {
    ID::from_dagcbor_bytes(entry.to_dagcbor().expect("serialization should succeed"))
}

#[test]
fn test_id_memo_matches_uncached_computation() {
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .build()
        .expect("Root entry should build successfully");

    let expected = uncached_id(&entry);
    assert_eq!(entry.id(), expected, "first call must compute the true ID");
    assert_eq!(entry.id(), expected, "memoized call must agree");
}

#[test]
fn test_id_memo_is_invalidated_by_set_signature() {
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .build()
        .expect("Root entry should build successfully");

    let unsigned_id = entry.id();
    let entry = entry.with_auth(|auth| auth.signature = Some("c2lnbmF0dXJl".to_string()));

    assert_eq!(
        entry.id(),
        uncached_id(&entry),
        "setting a signature must invalidate the memoized ID"
    );
    assert_ne!(
        entry.id(),
        unsigned_id,
        "a signed entry must not report the unsigned entry's ID"
    );
}

#[test]
fn test_id_memo_is_invalidated_by_set_auth() {
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .build()
        .expect("Root entry should build successfully");

    let original_id = entry.id();
    let entry = entry.with_auth(|auth| {
        *auth = AuthInfo::builder()
            .key(SigKey::from_name("KEY_LAPTOP"))
            .build()
    });

    assert_eq!(
        entry.id(),
        uncached_id(&entry),
        "replacing the signature info must invalidate the memoized ID"
    );
    assert_ne!(entry.id(), original_id);
}

#[test]
fn test_sign_attaches_verifiable_signature_and_invalidates_memo() {
    use crate::auth::crypto::{PrivateKey, sign_entry, verify_entry_signature};

    let key = PrivateKey::generate();
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .set_auth(AuthInfo::from_pubkey(&key.public_key()))
        .build()
        .expect("Root entry should build successfully");
    let expected_signature = sign_entry(&entry, &key).unwrap();
    let unsigned_id = entry.id();

    let signed = entry.sign(&key).unwrap();

    assert_eq!(signed.auth().signature, Some(expected_signature));
    verify_entry_signature(&signed, &key.public_key()).unwrap();
    assert_eq!(signed.id(), uncached_id(&signed));
    assert_ne!(signed.id(), unsigned_id);
}

#[test]
fn test_sign_replaces_existing_signature() {
    use crate::auth::crypto::{PrivateKey, verify_entry_signature};

    let first = PrivateKey::generate();
    let second = PrivateKey::generate();
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .set_auth(AuthInfo::from_pubkey(&second.public_key()))
        .build()
        .expect("Root entry should build successfully");

    let resigned = entry.sign(&first).unwrap().sign(&second).unwrap();

    verify_entry_signature(&resigned, &second.public_key()).unwrap();
    assert!(verify_entry_signature(&resigned, &first.public_key()).is_err());
}

#[test]
fn test_id_memo_does_not_leak_across_canonical_for_signing() {
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .build()
        .expect("Root entry should build successfully");
    let entry = entry.with_auth(|auth| auth.signature = Some("c2lnbmF0dXJl".to_string()));

    // Populate the memo before deriving the canonical form.
    let signed_id = entry.id();

    let canonical = entry.canonical_for_signing();
    assert_eq!(
        canonical.id(),
        uncached_id(&canonical),
        "the canonical copy must not inherit the signed entry's ID"
    );
    assert_ne!(canonical.id(), signed_id);
    assert_eq!(
        entry.id(),
        signed_id,
        "deriving a canonical copy must not disturb the original"
    );
}

#[test]
fn test_id_memo_is_not_serialized() {
    let entry = Entry::root_builder()
        .set_subtree_data("test", b"value")
        .build()
        .expect("Root entry should build successfully");

    let before = entry.to_dagcbor().expect("serialization should succeed");
    let id = entry.id();
    let after = entry.to_dagcbor().expect("serialization should succeed");

    assert_eq!(
        before, after,
        "the memo must not change the DAG-CBOR encoding"
    );

    let decoded: Entry = serde_ipld_dagcbor::from_slice(&after).unwrap();
    assert_eq!(decoded, entry, "the memo must not participate in equality");
    assert_eq!(
        decoded.id(),
        id,
        "a decoded entry must compute the same content ID"
    );
}

#[tokio::test]
async fn test_bounded_entry_size_stays_lazy_after_json_restart() {
    use crate::{
        Error,
        backend::{BackendError, BackendImpl, database::InMemory},
    };

    let backend = InMemory::new();
    let entry = Entry::root_builder()
        .set_subtree_data("large", vec![42; 8192])
        .build()
        .unwrap();
    let id = entry.id();
    let bytes = entry.canonical_bytes().unwrap();
    backend.put(entry).await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("entries.json");
    backend.save_to_file(&path).unwrap();
    let loaded = InMemory::load_from_file(&path).await.unwrap();
    assert!(loaded.get(&id).await.unwrap().id_cache.0.get().is_none());
    assert!(matches!(
        loaded.get_bounded(&id, 4096).await,
        Err(Error::Backend(err)) if matches!(*err, BackendError::EntryTooLarge { max_bytes: 4096 })
    ));
    // The lower-bound check refuses this payload without encoding or hashing it.
    assert!(loaded.get(&id).await.unwrap().id_cache.0.get().is_none());
    let (entry, measured) = loaded.get_bounded(&id, bytes.len()).await.unwrap();
    assert_eq!(measured, bytes.len());
    assert_eq!(entry.id(), id);
    assert_eq!(entry.canonical_bytes().unwrap(), bytes);
}

const WIRE_FORMAT_GOLDEN: &str = "a363736967a1636b6579a166446972656374a16468696e74a06474726565a264726f6f74d82a58250001551e2092a2b787a06d7272df43eaf87acc3b9c1d315d79d599d61c285983483e43199867706172656e747381d82a58250001551e20ebdea6058df2230dc25b7a7c7b487b470c508c2e0a5119c96893c443de3a9e7968737562747265657381a364646174614576616c7565646e616d65647465737467706172656e747380";
const WIRE_FORMAT_GOLDEN_ID: &str = "bafyr4if5qqizbeab6d2g5swlaa7mw5cvo554v6jb3pvfd5s6nmdmjc6qdu";

/// Pins the DAG-CBOR wire encoding of an entry.
///
/// An entry's ID is the hash of these exact bytes, so any change here silently
/// re-addresses every entry ever written. Rust-side field renames must therefore
/// carry a `#[serde(rename = ...)]` that keeps this encoding fixed; that is what
/// this test enforces. A deliberate format change updates the expectation, and the
/// diff is the record that it was deliberate.
#[test]
fn test_dagcbor_wire_format_is_pinned() {
    // A non-root entry: root entries carry random metadata entropy, so only this
    // shape has a stable encoding to pin.
    let entry = Entry::builder(ID::from_bytes("root"))
        .add_parent(ID::from_bytes("parent"))
        .set_subtree_data("test", b"value")
        .build()
        .expect("Entry should build successfully");

    let hex: String = entry
        .to_dagcbor()
        .expect("serialization should succeed")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    assert_eq!(hex, WIRE_FORMAT_GOLDEN, "entry wire format changed");
    assert_eq!(entry.id().to_string(), WIRE_FORMAT_GOLDEN_ID);
}

/// Covers the signed nested-delegation shape, which the unsigned direct-key
/// golden above does not exercise. Derived floors must never enter these bytes.
#[test]
fn test_delegated_dagcbor_wire_format_is_pinned() {
    let key = SigKey::Delegation {
        path: vec![
            DelegationStep {
                tree: ID::from_bytes("identity"),
                tips: vec![ID::from_bytes("identity-tip")],
            },
            DelegationStep {
                tree: ID::from_bytes("nested"),
                tips: vec![ID::from_bytes("left"), ID::from_bytes("right")],
            },
        ],
        hint: KeyHint::from_name("member"),
    };
    let entry = Entry::builder(ID::from_bytes("root"))
        .add_parent(ID::from_bytes("parent"))
        .set_subtree_data("test", b"value")
        .set_auth(AuthInfo {
            signature: Some("fixed-signature".to_string()),
            key,
        })
        .build()
        .unwrap();
    let bytes = entry.to_dagcbor().unwrap();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "a363736967a2636b6579a16a44656c65676174696f6ea26468696e74a1646e616d65666d656d626572647061746882a2647469707381d82a58250001551e205799b0a0daf874cf76d9d025ed81ec75215c326ee35f3679e639a7edac1f36da6474726565d82a58250001551e2078556dc9bafdbe46049cacf3dc16fe70f259d220b9d2898771bf3a6c56d7d0a6a2647469707382d82a58250001551e2087e596f34bdd4ba9812a5222449c3ed968ef3313c6dc4316dd4e4fcea27e55f2d82a58250001551e20744caf711c80a1e8bfac2972e9b12c216ef03ea16489e78981a415c6eb11373a6474726565d82a58250001551e20dab52cf75933db6e195b1e9fb3428e91a177ab372af1d644bf15290ca15e3b63637369676f66697865642d7369676e61747572656474726565a264726f6f74d82a58250001551e2092a2b787a06d7272df43eaf87acc3b9c1d315d79d599d61c285983483e43199867706172656e747381d82a58250001551e20ebdea6058df2230dc25b7a7c7b487b470c508c2e0a5119c96893c443de3a9e7968737562747265657381a364646174614576616c7565646e616d65647465737467706172656e747380",
        "delegated entry wire format changed"
    );
    assert_eq!(
        entry.id().to_string(),
        "bafyr4ifmouago5xqkoa5onoxcxkxlr6jlja4o37cu3wka47mo7hscbzy4y"
    );
    let decoded: Entry = serde_ipld_dagcbor::from_slice(&bytes).unwrap();
    assert_eq!(
        decoded.bounded_canonical_len(bytes.len()),
        Some(bytes.len())
    );
    assert_eq!(decoded, entry);
}
