//! Authorization tests for the incremental sync path.
//!
//! Bootstrap (empty tips) enforces the database's auth policy. Incremental
//! (non-empty tips) is the branch the *caller* selects by sending any tip at
//! all, so it must enforce the same policy — otherwise a fabricated tip is a
//! complete bypass of manual approval.

use eidetica::{
    Clock, Entry, FixedClock,
    auth::{Permission, crypto::PrivateKey, generate_keypair, types::AuthKey},
    entry::ID,
    store::DocStore,
    sync::{
        handler::SyncHandler,
        protocol::{RequestContext, SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
    },
};

use super::helpers;
use crate::helpers::LocalBackendTestExt;

use super::helpers::TransportFactory;

const SECRET: &str = "TOP_SECRET_VALUE";

/// Write a recognizable secret into the database so disclosure is detectable.
async fn write_secret(database: &eidetica::Database) {
    let txn = database.new_transaction().await.unwrap();
    let store = txn.get_store::<DocStore>("data").await.unwrap();
    store.set("secret", SECRET).await.unwrap();
    txn.commit().await.unwrap();
}

/// An incremental request carrying a tip we have never seen.
///
/// `our_tips` is non-empty, so the handler takes the incremental branch; the
/// tip matches nothing in our DAG, so it never stops the ancestor walk.
fn fabricated_tip_request(tree_id: &ID) -> SyncRequest {
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips: vec![ID::from_bytes("nonexistent_tip")].into(),
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        auth: None,
        dependency_path: vec![],
        bounds: None,
    })
}

/// Entries served by this response, or an empty slice if it served none.
fn served_entries(response: &SyncResponse) -> &[Entry] {
    match response {
        SyncResponse::Incremental(incremental) => &incremental.missing_entries,
        _ => &[],
    }
}

/// Whether any served entry carries the secret in any of its subtrees.
///
/// Checks the decoded subtree payloads. `Entry`'s `Debug` renders payloads as
/// byte arrays, so string-matching a `{:?}` dump reports "clean" while the
/// secret is plainly present — do not simplify this into a Debug match.
fn discloses_secret(response: &SyncResponse) -> bool {
    served_entries(response).iter().any(|entry| {
        entry.subtrees().iter().any(|subtree| {
            entry
                .data(subtree)
                .is_ok_and(|data| String::from_utf8_lossy(data).contains(SECRET))
        })
    })
}

/// An unauthorized caller must not be served by the incremental path.
///
/// The caller presents no credentials at all and never touches bootstrap:
/// no handshake, no `requesting_key`, never approved.
#[tokio::test]
async fn unauthenticated_incremental_pull_is_refused() {
    let (_instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &fabricated_tip_request(&tree_id),
            &RequestContext::default(),
        )
        .await;

    assert!(
        !discloses_secret(&response),
        "incremental sync served database contents to an unauthorized caller: {response:?}"
    );
    assert!(
        served_entries(&response).is_empty(),
        "incremental sync served {} entries to an unauthorized caller",
        served_entries(&response).len()
    );
}

/// The auth key list is as sensitive as the data: it discloses the member set
/// and each member's permission level, which is targeting information.
#[tokio::test]
async fn unauthenticated_incremental_pull_does_not_leak_auth_settings() {
    let (_instance, _user, _key_id, _database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &fabricated_tip_request(&tree_id),
            &RequestContext::default(),
        )
        .await;

    assert!(
        !served_entries(&response)
            .iter()
            .any(|entry| entry.data("_settings").is_ok()),
        "incremental sync disclosed _settings (auth key list) to an unauthorized caller"
    );
}

/// A database with a global wildcard grant is legitimately world-readable and
/// documented as a supported mode. Gating the incremental path must not break it.
#[tokio::test]
async fn public_database_still_serves_incremental() {
    let (_instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_global_wildcard_server().await;
    write_secret(&database).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &fabricated_tip_request(&tree_id),
            &RequestContext::default(),
        )
        .await;

    assert!(
        matches!(response, SyncResponse::Incremental(_)),
        "public database refused an incremental request: {response:?}"
    );
    assert!(
        discloses_secret(&response),
        "public database served no data: {response:?}"
    );
}

/// The current time on the same clock the test instances run on.
///
/// Test instances are built with [`FixedClock::default`], not the system clock,
/// so a real epoch timestamp would land years outside the freshness window.
fn now_ms() -> u64 {
    FixedClock::default().now_millis()
}

/// A request signed by `key`, addressed to `server_pubkey`.
fn signed_request(
    key: &PrivateKey,
    server_pubkey: &eidetica::auth::crypto::PublicKey,
    tree_id: &ID,
    timestamp_ms: u64,
) -> SyncRequest {
    let our_tips: eidetica::Snapshot = vec![ID::from_bytes("nonexistent_tip")].into();
    let auth = SyncRequestAuth::sign(key, server_pubkey, tree_id, &our_tips, &[], timestamp_ms);
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips,
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        auth: Some(auth),
        dependency_path: vec![],
        bounds: None,
    })
}

fn signed_request_with_dependency_path(
    key: &PrivateKey,
    server_pubkey: &eidetica::auth::crypto::PublicKey,
    tree_id: &ID,
    dependency_path: Vec<ID>,
) -> SyncRequest {
    let our_tips: eidetica::Snapshot = vec![ID::from_bytes("nonexistent_tip")].into();
    let auth = SyncRequestAuth::sign(
        key,
        server_pubkey,
        tree_id,
        &our_tips,
        &dependency_path,
        FixedClock::default().now_millis(),
    );
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips,
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        auth: Some(auth),
        dependency_path,
        bounds: None,
    })
}

/// Grant `pubkey` read access on the database.
async fn grant_read(database: &eidetica::Database, pubkey: &eidetica::auth::crypto::PublicKey) {
    let txn = database.new_transaction().await.unwrap();
    let settings = txn.get_settings().unwrap();
    settings
        .set_auth_key(pubkey, AuthKey::active(Some("client"), Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();
}

/// A caller holding an authorized key still syncs normally.
#[tokio::test]
async fn authorized_signed_incremental_pull_is_served() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;

    let (client_key, client_pubkey) = generate_keypair();
    grant_read(&database, &client_pubkey).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &signed_request(&client_key, &instance.id(), &tree_id, now_ms()),
            &RequestContext::default(),
        )
        .await;

    assert!(
        discloses_secret(&response),
        "authorized peer was not served: {response:?}"
    );
}

/// A valid signature from a key with no grant on this tree proves identity,
/// not authority.
#[tokio::test]
async fn signed_pull_from_unauthorized_key_is_refused() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;

    let (stranger_key, _stranger_pubkey) = generate_keypair();

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &signed_request(&stranger_key, &instance.id(), &tree_id, now_ms()),
            &RequestContext::default(),
        )
        .await;

    assert!(
        served_entries(&response).is_empty(),
        "a key with no grant was served: {response:?}"
    );
}

/// The dependency path controls which parent's authority and delegation graph
/// the server trusts. It therefore has to be covered by the request signature;
/// otherwise a captured request can be rewritten into a dependency pull.
#[tokio::test]
async fn signed_dependency_path_cannot_be_rewritten() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    let (client_key, client_pubkey) = generate_keypair();
    grant_read(&database, &client_pubkey).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let signed_path = vec![tree_id.clone()];
    let mut request =
        signed_request_with_dependency_path(&client_key, &instance.id(), &tree_id, signed_path);
    let SyncRequest::SyncTree(tree_request) = &mut request else {
        unreachable!();
    };
    tree_request.dependency_path.clear();

    let response = handler
        .handle_request(&request, &RequestContext::default())
        .await;
    assert!(
        served_entries(&response).is_empty(),
        "a request with a rewritten dependency path was served: {response:?}"
    );
    assert!(
        matches!(response, SyncResponse::Error(ref error) if error.contains("invalid request signature")),
        "rewriting the signed dependency path must fail authentication: {response:?}"
    );
}

/// A captured request must not work a second time: without this, anyone who
/// observes one legitimate signed request on a plaintext transport can pull the
/// database at will.
#[tokio::test]
async fn replayed_signed_request_is_refused() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;

    let (client_key, client_pubkey) = generate_keypair();
    grant_read(&database, &client_pubkey).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let request = signed_request(&client_key, &instance.id(), &tree_id, now_ms());

    let first = handler
        .handle_request(&request, &RequestContext::default())
        .await;
    assert!(
        discloses_secret(&first),
        "the original request should have been served: {first:?}"
    );

    let replay = handler
        .handle_request(&request, &RequestContext::default())
        .await;
    assert!(
        served_entries(&replay).is_empty(),
        "a replayed request was served: {replay:?}"
    );
}

/// Signatures age out, so a capture kept past the window is worthless even
/// against a server that has since restarted and forgotten the nonce.
#[tokio::test]
async fn stale_signed_request_is_refused() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;

    let (client_key, client_pubkey) = generate_keypair();
    grant_read(&database, &client_pubkey).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let stale = now_ms() - 10 * 60 * 1000;
    let response = handler
        .handle_request(
            &signed_request(&client_key, &instance.id(), &tree_id, stale),
            &RequestContext::default(),
        )
        .await;

    assert!(
        served_entries(&response).is_empty(),
        "a stale request was served: {response:?}"
    );
}

/// The signature names the server it was made for, so a request captured en
/// route to one peer cannot be relayed to another that holds the same tree.
#[tokio::test]
async fn request_signed_for_another_server_is_refused() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;

    let (client_key, client_pubkey) = generate_keypair();
    grant_read(&database, &client_pubkey).await;
    let (_other_server_key, other_server_pubkey) = generate_keypair();

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &signed_request(&client_key, &other_server_pubkey, &tree_id, now_ms()),
            &RequestContext::default(),
        )
        .await;

    assert!(
        served_entries(&response).is_empty(),
        "a request addressed to a different server was served: {response:?}"
    );
    assert_ne!(instance.id(), other_server_pubkey);
}

/// Positive control for the two refusal tests above: the probe must be able to
/// observe disclosure when it happens, or a passing refusal test proves nothing.
///
/// Uses the same fabricated tip against a public database — same code path,
/// same assertions, authorization deliberately satisfied.
#[tokio::test]
async fn probe_detects_disclosure_when_it_occurs() {
    let (_instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_global_wildcard_server().await;
    write_secret(&database).await;

    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &fabricated_tip_request(&tree_id),
            &RequestContext::default(),
        )
        .await;

    assert!(
        discloses_secret(&response),
        "probe cannot detect a positive"
    );
    assert!(
        served_entries(&response)
            .iter()
            .any(|entry| entry.data("_settings").is_ok()),
        "probe cannot detect _settings disclosure"
    );
}

#[tokio::test]
async fn live_delegation_sync_rechecks_member_and_target_grants() {
    use crate::auth::helpers::create_delegation_ref;
    use crate::auth::live_authority::live_delegation_pair;

    let (instance, sync) = helpers::setup().await;
    let (key, member) = generate_keypair();
    let (identity, target, _) = live_delegation_pair(&instance, &member).await;
    helpers::enable_sync_for_instance_database(&sync, target.root_id())
        .await
        .unwrap();
    helpers::enable_sync_for_instance_database(&sync, identity.root_id())
        .await
        .unwrap();
    write_secret(&target).await;
    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        discloses_secret(&response),
        "accepted member must be served"
    );

    let txn = identity.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&member)
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let txn = target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(
            create_delegation_ref(&identity, Permission::Write(10), None)
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let response = handler
        .handle_request(
            &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        served_entries(&response).is_empty(),
        "an adopted revocation must not be bypassed via public identity metadata"
    );
    let response = handler
        .handle_request(
            &signed_request(&key, &instance.id(), identity.root_id(), now_ms()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        !served_entries(&response).is_empty(),
        "identity metadata stays public"
    );

    grant_read(&target, &member).await;
    let response = handler
        .handle_request(
            &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        discloses_secret(&response),
        "independent direct grant stays valid"
    );
    let txn = target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&member)
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let txn = identity.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(&member, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let txn = target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(
            create_delegation_ref(&identity, Permission::Read, None)
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let response = handler
        .handle_request(
            &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        discloses_secret(&response),
        "Read member is sufficient for live Read"
    );
    let txn = target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .as_doc_store()
        .delete(format!("auth.delegations.{}", identity.root_id()))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let response = handler
        .handle_request(
            &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        served_entries(&response).is_empty(),
        "current target path removal must stop sync"
    );
}

#[tokio::test]
async fn live_delegation_sync_ignores_unaccepted_identity_tip() {
    use crate::auth::{helpers::create_delegation_ref, live_authority::live_delegation_pair};
    use eidetica::auth::types::KeyStatus;
    use eidetica::backend::VerificationStatus;

    let (instance, sync) = helpers::setup().await;
    let (key, member) = generate_keypair();
    let (identity, target, _) = live_delegation_pair(&instance, &member).await;
    helpers::enable_sync_for_instance_database(&sync, target.root_id())
        .await
        .unwrap();
    write_secret(&target).await;
    let handler = helpers::create_test_sync_handler(&sync);
    // Unaccepted state can neither remove a grant nor restore a removed one.
    for (status, expected_access) in [(KeyStatus::Revoked, true), (KeyStatus::Active, false)] {
        let accepted = identity.snapshot().await.unwrap();
        let parent = instance.backend().get(&accepted.tips()[0]).await.unwrap();
        let settings_tips = instance
            .backend()
            .store_snapshot(identity.root_id(), "_settings")
            .await
            .unwrap();
        let mut pending_settings = eidetica::crdt::Doc::new();
        pending_settings.set(
            format!("auth.keys.{member}"),
            AuthKey::new(Some("member"), Permission::Write(5), status),
        );
        let pending = Entry::builder(identity.root_id().clone())
            .set_parents(vec![parent.id(), ID::from_bytes("missing-identity-parent")])
            .set_height(parent.height() + 1)
            .set_subtree_parents("_settings", settings_tips.into_tips())
            .set_subtree_height(
                "_settings",
                Some(parent.subtree_height("_settings").unwrap() + 1),
            )
            .set_subtree_data("_settings", serde_json::to_vec(&pending_settings).unwrap())
            .build()
            .unwrap();
        let pending_id = pending.id();
        instance.backend().put(pending).await.unwrap();
        assert_eq!(
            identity.snapshot().await.unwrap(),
            accepted,
            "incomplete unsigned tip is not accepted"
        );
        assert_eq!(
            instance
                .backend()
                .get_verification_status(&pending_id)
                .await
                .unwrap(),
            VerificationStatus::Unverified
        );
        let response = handler
            .handle_request(
                &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
                &RequestContext::default(),
            )
            .await;
        assert_eq!(
            discloses_secret(&response),
            expected_access,
            "only accepted identity state may change the live grant"
        );
        if expected_access {
            let txn = identity.new_transaction().await.unwrap();
            txn.get_settings()
                .unwrap()
                .revoke_auth_key(&member)
                .await
                .unwrap();
            txn.commit().await.unwrap();
            let txn = target.new_transaction().await.unwrap();
            txn.get_settings()
                .unwrap()
                .add_delegated_tree(
                    create_delegation_ref(&identity, Permission::Write(10), None)
                        .await
                        .unwrap(),
                )
                .await
                .unwrap();
            txn.commit().await.unwrap();
        } else {
            instance
                .backend()
                .local_engine()
                .unwrap()
                .update_verification_status(&pending_id, VerificationStatus::Failed)
                .await
                .unwrap();
            let response = handler
                .handle_request(
                    &signed_request(&key, &instance.id(), target.root_id(), now_ms()),
                    &RequestContext::default(),
                )
                .await;
            assert!(
                served_entries(&response).is_empty(),
                "Failed history cannot restore access"
            );
        }
    }
}

fn bounded_request(
    key: &PrivateKey,
    instance: &eidetica::Instance,
    tree: &ID,
    snapshot: eidetica::Snapshot,
) -> SyncRequest {
    let bounds = eidetica::sync::protocol::SyncBounds {
        snapshot,
        path_snapshots: vec![],
    };
    let tips = vec![ID::from_bytes("nonexistent historical peer tip")].into();
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree.clone(),
        auth: Some(SyncRequestAuth::sign_bounded(
            key,
            &instance.id(),
            tree,
            &tips,
            &[],
            Some(&bounds),
            now_ms(),
        )),
        our_tips: tips,
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        dependency_path: vec![],
        bounds: Some(bounds),
    })
}

fn all_served_ids(response: &SyncResponse) -> Vec<ID> {
    match response {
        SyncResponse::Bootstrap(b) => std::iter::once(b.root_entry.id())
            .chain(b.all_entries.iter().map(Entry::id))
            .collect(),
        SyncResponse::Incremental(i) => i.missing_entries.iter().map(Entry::id).collect(),
        _ => vec![],
    }
}

#[tokio::test]
async fn historical_reader_survives_revocation_without_newer_disclosure() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    let key = PrivateKey::generate();
    grant_read(&database, &key.public_key()).await;
    write_secret(&database).await;
    let before = database.snapshot().await.unwrap();
    let txn = database.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&key.public_key())
        .await
        .unwrap();
    let removal = txn.commit().await.unwrap();
    write_secret(&database).await;
    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &bounded_request(&key, &instance, &tree_id, before.clone()),
            &Default::default(),
        )
        .await;
    let ids = all_served_ids(&response);
    assert!(
        ids.contains(&before[0]),
        "old entitlement must still serve its snapshot: {response:?}"
    );
    assert!(
        !ids.contains(&removal),
        "historical entitlement cannot cross revocation"
    );
    let refused = handler
        .handle_request(
            &bounded_request(
                &key,
                &instance,
                &tree_id,
                database.snapshot().await.unwrap(),
            ),
            &Default::default(),
        )
        .await;
    assert!(
        matches!(refused, SyncResponse::Error(_)),
        "revoked key must not read current history"
    );
}

/// Incremental, historical and recursive proof pulls all use the evaluating
/// database's accepted cut, even when peers hold different Identity histories.
#[tokio::test]
async fn sync_uses_target_adopted_identity_frontier() -> eidetica::Result<()> {
    use crate::auth::{helpers::create_delegation_ref, live_authority::live_delegation_pair};
    use eidetica::{
        Database, Snapshot,
        auth::{DelegationStep, KeyHint, SigKey},
        crdt::Doc,
        database::DatabaseKey,
        sync::protocol::SyncBounds,
    };

    let (instance, sync) = helpers::setup().await;
    let old = PrivateKey::generate();
    let new = PrivateKey::generate();
    let (identity, target, _) = live_delegation_pair(&instance, &old.public_key()).await;
    let proof = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
    let proof_cut = proof.snapshot().await?;
    let txn = target.new_transaction().await?;
    txn.get_settings()?
        .add_delegated_tree(create_delegation_ref(&proof, Permission::Read, None).await?)
        .await?;
    txn.commit().await?;
    write_secret(&target).await;
    let before = target.snapshot().await?;
    helpers::enable_sync_for_instance_database(&sync, target.root_id()).await?;

    let (replica, replica_sync) = helpers::setup().await;
    for db in [&identity, &proof, &target] {
        for entry in db.get_all_entries().await? {
            replica.backend().put(entry).await?;
        }
        let replica_db = Database::open(&replica, db.root_id()).await?;
        assert_eq!(replica_db.verify().await?.still_unverified, 0);
        assert_eq!(replica_db.snapshot().await?, db.snapshot().await?);
    }
    helpers::enable_sync_for_instance_database(&replica_sync, target.root_id()).await?;

    let txn = identity.new_transaction().await?;
    txn.get_settings()?
        .revoke_auth_key(&old.public_key())
        .await?;
    txn.get_settings()?
        .set_auth_key(&new.public_key(), AuthKey::active(None, Permission::Read))
        .await?;
    let identity_change = txn.commit().await?;
    assert!(!replica.has_entry(&identity_change).await);
    write_secret(&target).await;
    let intervening = target.snapshot().await?;
    replica
        .backend()
        .put(instance.backend().get(&intervening[0]).await?)
        .await?;
    let replica_target = Database::open(&replica, target.root_id()).await?;
    assert_eq!(replica_target.verify().await?.verified, 1);
    write_secret(&proof).await;
    let unrelated_proof_head = proof.snapshot().await?;

    let proof_request =
        |key: &PrivateKey, peer: &eidetica::Instance, parent: Snapshot, child: Snapshot| {
            let bounds = SyncBounds {
                snapshot: child,
                path_snapshots: vec![parent],
            };
            let path = vec![target.root_id().clone()];
            SyncRequest::SyncTree(SyncTreeRequest {
                tree_id: proof.root_id().clone(),
                our_tips: Snapshot::EMPTY,
                peer_pubkey: None,
                requesting_key: None,
                requesting_key_name: None,
                requested_permission: None,
                metadata: None,
                auth: Some(SyncRequestAuth::sign_bounded(
                    key,
                    &peer.id(),
                    proof.root_id(),
                    &Snapshot::EMPTY,
                    &path,
                    Some(&bounds),
                    now_ms(),
                )),
                dependency_path: path,
                bounds: Some(bounds),
            })
        };
    for (peer, sync) in [(&instance, &sync), (&replica, &replica_sync)] {
        let handler = helpers::create_test_sync_handler(sync);
        for (key, allowed) in [(&old, true), (&new, false)] {
            for request in [
                signed_request(key, &peer.id(), target.root_id(), now_ms()),
                bounded_request(key, peer, target.root_id(), intervening.clone()),
            ] {
                let response = handler.handle_request(&request, &Default::default()).await;
                assert_eq!(
                    all_served_ids(&response).contains(&intervening[0]),
                    allowed,
                    "identity changes not adopted by the target: {response:?}"
                );
            }
            let response = handler
                .handle_request(
                    &proof_request(key, peer, intervening.clone(), proof_cut.clone()),
                    &Default::default(),
                )
                .await;
            assert_eq!(
                !all_served_ids(&response).is_empty(),
                allowed,
                "same cut authorizes exactly the required proof: {response:?}"
            );
        }
    }

    // Advance the effective frontier with a normal signed data entry. The
    // configured delegation and its bounds do not change.
    let identity_tips = identity.snapshot().await?.into_tips();
    let settings_before = target.get_settings().await?.auth_snapshot().await?;
    let signer = instance.signing_key()?.clone();
    let writer = target.clone().with_key(DatabaseKey::with_identity(
        signer.clone(),
        SigKey::Delegation {
            path: vec![DelegationStep {
                tree: identity.root_id().clone(),
                tips: identity_tips.clone(),
            }],
            hint: KeyHint::from_pubkey(&signer.public_key()),
        },
    ));
    write_secret(&writer).await;
    let after = target.snapshot().await?;
    assert_ne!(after, intervening);
    assert_eq!(
        target.get_settings().await?.auth_snapshot().await?.as_doc(),
        settings_before.as_doc()
    );
    assert!(
        matches!(&instance.backend().get(&after[0]).await?.auth().key,
        SigKey::Delegation { path, .. } if path[0].tips == identity_tips)
    );

    let handler = helpers::create_test_sync_handler(&sync);
    let backend = instance.backend().local_engine().unwrap();
    for cut in [&before, &intervening] {
        let mut expected: Vec<_> = backend
            .get_tree_from_tips(target.root_id(), cut.tips())
            .await?
            .iter()
            .map(Entry::id)
            .collect();
        expected.sort();
        let response = handler
            .handle_request(
                &bounded_request(&old, &instance, target.root_id(), cut.clone()),
                &Default::default(),
            )
            .await;
        let mut actual = all_served_ids(&response);
        actual.sort();
        assert_eq!(actual, expected, "only the selected old ancestry");
        let response = handler
            .handle_request(
                &proof_request(&old, &instance, cut.clone(), proof_cut.clone()),
                &Default::default(),
            )
            .await;
        assert_eq!(all_served_ids(&response), proof_cut.tips());
    }
    for request in [
        signed_request(&old, &instance.id(), target.root_id(), now_ms()),
        bounded_request(&old, &instance, target.root_id(), after.clone()),
        proof_request(&old, &instance, after.clone(), proof_cut.clone()),
        proof_request(&old, &instance, intervening.clone(), unrelated_proof_head),
    ] {
        let response = handler.handle_request(&request, &Default::default()).await;
        assert!(
            matches!(response, SyncResponse::Error(_)),
            "unauthorized history: {response:?}"
        );
    }
    for request in [
        signed_request(&new, &instance.id(), target.root_id(), now_ms()),
        bounded_request(&new, &instance, target.root_id(), after.clone()),
        proof_request(&new, &instance, after, proof_cut.clone()),
    ] {
        let response = handler.handle_request(&request, &Default::default()).await;
        assert!(
            !all_served_ids(&response).is_empty(),
            "new grant now applies: {response:?}"
        );
    }

    // Demotion leaves the proof bytes present but no longer Verified on this
    // replica. An otherwise entitled request cannot use or receive that proof.
    let replica_handler = helpers::create_test_sync_handler(&replica_sync);
    let replica_identity = Database::open(&replica, identity.root_id()).await?;
    let pinned_identity_tip = replica_identity.snapshot().await?[0].clone();
    replica
        .demote_to_unverified(identity.root_id(), &pinned_identity_tip)
        .await?;
    for request in [
        signed_request(&old, &replica.id(), target.root_id(), now_ms()),
        bounded_request(&old, &replica, target.root_id(), intervening.clone()),
        proof_request(&old, &replica, before.clone(), proof_cut.clone()),
    ] {
        let response = replica_handler
            .handle_request(&request, &Default::default())
            .await;
        assert!(
            matches!(response, SyncResponse::Error(_)),
            "unverified Identity proof cannot authorize: {response:?}"
        );
    }
    assert_eq!(replica_identity.verify().await?.verified, 1);
    replica
        .demote_to_unverified(proof.root_id(), &proof_cut[0])
        .await?;
    let missing = replica_handler
        .handle_request(
            &proof_request(&old, &replica, before, proof_cut),
            &Default::default(),
        )
        .await;
    assert!(
        matches!(missing, SyncResponse::Error(_)),
        "unverified proof cannot be served"
    );
    Ok(())
}

/// Advancing the pointer anchors the end of delegated access in the target, so
/// older history stays readable while the new pointer refuses current data.
#[tokio::test]
async fn delegated_history_survives_a_target_pointer_advance() {
    use crate::auth::{helpers::create_delegation_ref, live_authority::live_delegation_pair};

    let (instance, sync) = helpers::setup().await;
    let key = PrivateKey::generate();
    let (identity, target, _) = live_delegation_pair(&instance, &key.public_key()).await;
    helpers::enable_sync_for_instance_database(&sync, target.root_id())
        .await
        .unwrap();
    let handler = helpers::create_test_sync_handler(&sync);
    write_secret(&target).await;
    let granted = target.snapshot().await.unwrap();
    let txn = identity.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&key.public_key())
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let txn = target.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(
            create_delegation_ref(&identity, Permission::Write(10), None)
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    write_secret(&target).await;

    let ask = |snapshot| bounded_request(&key, &instance, target.root_id(), snapshot);
    let historical = handler
        .handle_request(&ask(granted), &RequestContext::default())
        .await;
    assert!(
        discloses_secret(&historical),
        "older entitlement must survive: {historical:?}"
    );
    let current = handler
        .handle_request(
            &ask(target.snapshot().await.unwrap()),
            &RequestContext::default(),
        )
        .await;
    assert!(
        matches!(current, SyncResponse::Error(_)),
        "advanced pointer must refuse current data: {current:?}"
    );
}

#[tokio::test]
async fn current_reader_gets_only_selected_ancestry_not_descendants_or_siblings() {
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    write_secret(&database).await;
    let before = database.snapshot().await.unwrap();
    let sibling_txn = database.new_transaction_at(&before).await.unwrap();
    sibling_txn
        .get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("sibling", "not selected")
        .await
        .unwrap();
    let sibling = sibling_txn.commit().await.unwrap();
    let txn = database.new_transaction_at(&before).await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("selected", "yes")
        .await
        .unwrap();
    let selected = txn.commit().await.unwrap();
    let key = PrivateKey::generate();
    grant_read(&database, &key.public_key()).await;
    let latest = database.snapshot().await.unwrap();
    let handler = helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &bounded_request(&key, &instance, &tree_id, vec![selected.clone()].into()),
            &Default::default(),
        )
        .await;
    let ids = all_served_ids(&response);
    assert!(
        ids.contains(&selected),
        "current read grant includes its ancestry: {response:?}"
    );
    assert!(
        !ids.contains(&sibling),
        "a selected snapshot excludes its siblings"
    );
    assert!(
        !ids.contains(&latest[0]),
        "a selected snapshot excludes newer descendants"
    );
}

fn resign_bounded(request: &mut SyncRequest, key: &PrivateKey, instance: &eidetica::Instance) {
    let SyncRequest::SyncTree(r) = request else {
        unreachable!()
    };
    r.auth = Some(SyncRequestAuth::sign_bounded(
        key,
        &instance.id(),
        &r.tree_id,
        &r.our_tips,
        &r.dependency_path,
        r.bounds.as_ref(),
        now_ms(),
    ));
}

#[tokio::test]
async fn bounded_requests_reject_foreign_unverified_and_tampered_limits() {
    use crate::helpers::LocalBackendTestExt;
    let (instance, _user, _key_id, database, sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    let key = PrivateKey::generate();
    grant_read(&database, &key.public_key()).await;
    let allowed = database.snapshot().await.unwrap();
    let handler = helpers::create_test_sync_handler(&sync);
    let valid = bounded_request(&key, &instance, &tree_id, allowed.clone());
    let served = handler.handle_request(&valid, &Default::default()).await;
    assert!(
        all_served_ids(&served).contains(&allowed[0]),
        "positive control must reach serving"
    );
    assert!(
        matches!(
            handler.handle_request(&valid, &Default::default()).await,
            SyncResponse::Error(_)
        ),
        "nonce must be single-use"
    );

    let foreign = eidetica::Database::create(&instance, PrivateKey::generate(), Default::default())
        .await
        .unwrap();
    let mut wrong_tree =
        bounded_request(&key, &instance, &tree_id, foreign.snapshot().await.unwrap());
    resign_bounded(&mut wrong_tree, &key, &instance);
    let mut tampered = bounded_request(&key, &instance, &tree_id, allowed.clone());
    if let SyncRequest::SyncTree(r) = &mut tampered {
        r.bounds.as_mut().unwrap().snapshot = vec![tree_id.clone()].into();
    }
    let mut unbound = bounded_request(&key, &instance, &tree_id, allowed.clone());
    if let SyncRequest::SyncTree(r) = &mut unbound {
        r.auth = Some(SyncRequestAuth::sign(
            &key,
            &instance.id(),
            &tree_id,
            &r.our_tips,
            &[],
            now_ms(),
        ));
    }
    let mut too_wide = bounded_request(
        &key,
        &instance,
        &tree_id,
        (0u8..65)
            .map(|x| ID::from_bytes([x]))
            .collect::<Vec<_>>()
            .into(),
    );
    resign_bounded(&mut too_wide, &key, &instance);
    let mut stale = bounded_request(&key, &instance, &tree_id, allowed.clone());
    if let SyncRequest::SyncTree(r) = &mut stale {
        r.auth = Some(SyncRequestAuth::sign_bounded(
            &key,
            &instance.id(),
            &tree_id,
            &r.our_tips,
            &[],
            r.bounds.as_ref(),
            now_ms() - 61_000,
        ));
    }
    for request in [
        wrong_tree,
        tampered,
        unbound,
        too_wide,
        stale,
        bounded_request(&key, &instance, &tree_id, Default::default()),
    ] {
        let response = handler.handle_request(&request, &Default::default()).await;
        assert!(
            matches!(response, SyncResponse::Error(_)),
            "invalid bound must fail without entries: {response:?}"
        );
    }
    // Presence of a genuine signed grant is not local verification authority.
    instance
        .backend()
        .update_verification_status(
            &allowed[0],
            eidetica::backend::VerificationStatus::Unverified,
        )
        .await
        .unwrap();
    let response = handler
        .handle_request(
            &bounded_request(&key, &instance, &tree_id, allowed),
            &Default::default(),
        )
        .await;
    assert!(
        matches!(response, SyncResponse::Error(_)),
        "Unverified history must not grant serving authority"
    );
}

#[tokio::test]
async fn ordinary_historical_pull_bootstraps_then_retries_without_expanding() {
    let (instance, _user, _key_id, database, server_sync, tree_id) =
        helpers::setup_manual_approval_server().await;
    let key = PrivateKey::generate();
    grant_read(&database, &key.public_key()).await;
    write_secret(&database).await;
    let selected = database.snapshot().await.unwrap();
    let txn = database.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&key.public_key())
        .await
        .unwrap();
    let removal = txn.commit().await.unwrap();
    server_sync
        .register_transport(
            "http",
            eidetica::sync::transports::http::HttpTransport::builder().bind("127.0.0.1:0"),
        )
        .await
        .unwrap();
    server_sync.accept_connections().await.unwrap();
    let address = eidetica::sync::Address::http(server_sync.get_server_address().await.unwrap());
    let client = crate::helpers::test_local_instance().await;
    let sync = super::helpers::HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    sync.register_peer(&instance.id(), None).await.unwrap();
    sync.add_peer_address(&instance.id(), address)
        .await
        .unwrap();
    for _ in 0..2 {
        sync.sync_tree_snapshot_with_peer_as(&instance.id(), &tree_id, &selected, Some(&key))
            .await
            .unwrap();
        assert!(
            client.backend().get(&removal).await.is_err(),
            "historical pulls must never expand across removal"
        );
        assert_eq!(
            eidetica::Database::open(&client, &tree_id)
                .await
                .unwrap()
                .get_store_viewer::<DocStore>("data")
                .await
                .unwrap()
                .get_string("secret")
                .await
                .unwrap(),
            SECRET
        );
    }
    server_sync.stop_server().await.unwrap();
}

/// An authorized pull can succeed even when sending local entries back would
/// disclose them to a device that is no longer a reader at the sender's cut.
#[tokio::test]
async fn protected_reverse_sync_requires_recipient_read() -> eidetica::Result<()> {
    use eidetica::{
        Database,
        crdt::Doc,
        sync::{Address, transports::iroh::IrohTransport},
    };

    let (first, sender) = helpers::setup().await;
    let (second, receiver) = helpers::setup().await;
    for sync in [&sender, &receiver] {
        sync.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
            .await?;
        sync.accept_connections().await?;
    }
    for (sync, other, expected) in [
        (&sender, &receiver, second.id()),
        (&receiver, &sender, first.id()),
    ] {
        let address = Address::iroh(&other.get_server_address().await?);
        assert_eq!(sync.connect_to_peer(&address).await?, expected);
        sync.add_peer_address(&expected, address).await?;
    }
    let db = Database::create(&first, first.signing_key()?.clone(), Doc::new()).await?;
    let tree = db.root_id();
    let tx = db.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&second.id(), AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    helpers::enable_sync_for_instance_database(&sender, tree).await?;
    receiver.sync_tree_with_peer(&first.id(), tree).await?;
    helpers::enable_sync_for_instance_database(&receiver, tree).await?;

    write_secret(&db).await;
    let sent = db.snapshot().await?;
    sender.sync_tree_with_peer(&second.id(), tree).await?;
    let replica = Database::open(&second, tree).await?;
    assert_eq!(
        replica.snapshot().await?,
        sent,
        "positive control: reverse send completed"
    );

    let tx = db.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&second.id()).await?;
    tx.commit().await?;
    write_secret(&db).await;
    let after = db.snapshot().await?;
    sender.sync_tree_with_peer(&second.id(), tree).await?;
    assert_eq!(replica.snapshot().await?, sent);
    assert!(!second.has_entry(&after[0]).await);
    Ok(())
}

#[tokio::test]
async fn protected_sends_distinguish_suppression_from_proof_failure() -> eidetica::Result<()> {
    use std::{
        net::Ipv4Addr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    use super::delegated_dependencies_tests::{delegate, delegated_write};
    use eidetica::{
        Database, Error,
        backend::VerificationStatus,
        crdt::Doc,
        sync::{
            Address, PeerId, SyncError,
            handler::SyncHandlerImpl,
            transports::{
                SyncTransport, http::HttpTransport, iroh::IrohTransport, shared::JsonHandler,
            },
        },
        testing::set_global_auth_key,
    };
    use iroh::{
        Endpoint, EndpointAddr, NetReportConfig,
        endpoint::{BindOpts, PortmapperConfig, presets},
    };
    use iroh_tickets::{Ticket, endpoint::EndpointTicket};
    use tokio::task::JoinSet;

    struct Recorder {
        handler: SyncHandlerImpl,
        submitted: Mutex<Vec<ID>>,
        probes: AtomicUsize,
        reset_proof: AtomicBool,
    }

    #[async_trait::async_trait]
    impl SyncHandler for Recorder {
        async fn handle_request(
            &self,
            request: &SyncRequest,
            context: &RequestContext,
        ) -> SyncResponse {
            if let SyncRequest::SendEntries(entries) = request {
                // Observe submission before any ingest or authorization could reject it.
                self.submitted
                    .lock()
                    .unwrap()
                    .extend(entries.iter().map(Entry::id));
                return if entries.len() <= 1 {
                    SyncResponse::Ack
                } else {
                    SyncResponse::Count(entries.len())
                };
            }
            self.handler.handle_request(request, context).await
        }
    }

    let (origin, sender) = helpers::setup().await;
    let (replica, receiver) = helpers::setup().await;
    for sync in [&sender, &receiver] {
        sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await?;
    }
    sender.accept_connections().await?;
    let origin_address = Address::http(sender.get_server_address_for("http").await?);
    let http = HttpTransport::builder().bind("127.0.0.1:0").build_sync()?;
    let recorder = Arc::new(Recorder {
        handler: helpers::create_test_sync_handler(&receiver),
        submitted: Mutex::default(),
        probes: AtomicUsize::new(0),
        reset_proof: AtomicBool::new(false),
    });
    http.start_server(recorder.clone()).await?;
    let http_address = Address::http(http.get_server_address()?);
    let device = replica.id();
    assert_eq!(sender.connect_to_peer(&http_address).await?, device);
    sender
        .add_peer_address(&device, http_address.clone())
        .await?;
    receiver.register_peer(&origin.id(), None).await?;
    receiver
        .add_peer_address(&origin.id(), origin_address)
        .await?;

    let private = Database::create(&origin, origin.signing_key()?.clone(), Doc::new()).await?;
    let tree = private.root_id();
    grant_read(&private, &device).await;
    helpers::enable_sync_for_instance_database(&sender, tree).await?;
    receiver.sync_tree_with_peer(&origin.id(), tree).await?;
    helpers::enable_sync_for_instance_database(&receiver, tree).await?;
    write_secret(&private).await;
    let private_tip = private.snapshot().await?.tips()[0].clone();
    assert!(!replica.has_entry(&private_tip).await);

    // A successful ordinary handshake is not proof on the send channel.
    sender.sync_tree_with_peer(&device, tree).await?;
    assert!(recorder.submitted.lock().unwrap().is_empty());

    let public = Database::create(&origin, origin.signing_key()?.clone(), Doc::new()).await?;
    set_global_auth_key(&public, AuthKey::active(None, Permission::Read)).await?;
    let public_tip = public.snapshot().await?.tips()[0].clone();
    let batch = vec![
        public.get_entry(&public_tip).await?,
        private.get_entry(&private_tip).await?,
    ];
    let error = sender
        .send_entries(&batch, &http_address)
        .await
        .unwrap_err();
    assert!(matches!(&error, Error::Sync(e) if matches!(**e, SyncError::PermissionDenied(_))));
    assert!(
        recorder.submitted.lock().unwrap().is_empty(),
        "a direct mixed batch is refused as a whole"
    );

    // Queue admission instead separates work by database. Only the protected
    // entry is discarded, and lack of proof support is not a transient retry.
    sender.flush().await?;
    sender
        .send_entries_to_peer(&PeerId::from(&device), batch)
        .await?;
    let error = sender.flush().await.unwrap_err();
    assert!(
        matches!(&error, Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(message)
            if message == "Flush incomplete: 1 discarded entries, 0 entries scheduled for retry")),
        "unexpected queue accounting: {error}"
    );
    assert_eq!(
        std::mem::take(&mut *recorder.submitted.lock().unwrap()).as_slice(),
        std::slice::from_ref(&public_tip)
    );
    sender.flush().await?;

    // The real QUIC stream can finish empty or reset. Keep ordinary requests
    // on the same endpoint and delegate them to the regular sync handler.
    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind_addr_with_opts(
            (Ipv4Addr::LOCALHOST, 0),
            BindOpts::default().set_prefix_len(8),
        )
        .unwrap()
        .alpns(vec![b"eidetica/v0".to_vec()])
        .bind()
        .await
        .unwrap();
    let socket = endpoint.bound_sockets()[0];
    let ticket = EndpointTicket::new(EndpointAddr::new(endpoint.id()).with_ip_addr(socket));
    let iroh_address = Address::iroh(ticket.encode_string());
    let server = tokio::spawn({
        let endpoint = endpoint.clone();
        let recorder = recorder.clone();
        async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let recorder = recorder.clone();
                        connections.spawn(async move {
                            let conn = incoming.await.unwrap();
                            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                                let bytes = recv.read_to_end(1024 * 1024).await.unwrap();
                                if bytes == b"eidetica:push-recipient:v1" {
                                    recorder.probes.fetch_add(1, Ordering::Relaxed);
                                    if recorder.reset_proof.load(Ordering::Relaxed) {
                                        send.reset(1u32.into()).unwrap();
                                    } else {
                                        send.finish().unwrap();
                                    }
                                    continue;
                                }
                                let request = JsonHandler::deserialize_request(&bytes).unwrap();
                                let peer_pubkey = match &request {
                                    SyncRequest::SyncTree(request) => request.peer_pubkey.clone(),
                                    _ => None,
                                };
                                let context = RequestContext { remote_address: None, peer_pubkey };
                                let response = recorder.handle_request(&request, &context).await;
                                send.write_all(&JsonHandler::serialize_response(&response).unwrap()).await.unwrap();
                                send.finish().unwrap();
                            }
                        });
                    }
                    Some(result) = connections.join_next() => result.unwrap(),
                }
            }
        }
    });
    sender
        .register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    sender.add_peer_address(&device, iroh_address).await?;
    assert!(sender.remove_peer_address(&device, &http_address).await?);

    sender.sync_tree_with_peer(&device, tree).await?;
    assert_eq!(
        recorder.probes.load(Ordering::Relaxed),
        1,
        "granted device reached proof exchange"
    );
    assert!(recorder.submitted.lock().unwrap().is_empty());

    // Remove only the grant. The stale remote cut still serves the pull,
    // but the current local cut denies the push before attempting the proof.
    let tx = private.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&device).await?;
    tx.commit().await?;
    sender.sync_tree_with_peer(&device, tree).await?;
    assert_eq!(
        recorder.probes.load(Ordering::Relaxed),
        1,
        "denied device must not reach proof exchange"
    );
    assert!(recorder.submitted.lock().unwrap().is_empty());
    grant_read(&private, &device).await;

    // Each pull has a new delegated entry whose proof must be acquired from
    // the peer. Only the subsequent reverse proof stream is reset.
    recorder.reset_proof.store(true, Ordering::Relaxed);
    let incoming = Database::open(&replica, tree)
        .await?
        .with_key(origin.signing_key()?.clone());
    for authenticated in [false, true] {
        let key = PrivateKey::generate();
        let dependency = Database::create(&replica, key.clone(), Doc::new()).await?;
        let step = delegate(&incoming, &dependency).await;
        let tip = delegated_write(&incoming, &key, vec![step], "remote").await;
        assert!(!origin.has_entry(&tip).await);
        assert!(!origin.has_database(dependency.root_id()).await);
        sender.remove_tree_sync(&device, tree).await?;
        assert!(!sender.get_peer_trees(&device).await?.contains(tree));

        let result = if authenticated {
            sender
                .sync_tree_with_peer_auth(&device, tree, None, None, None, None)
                .await
        } else {
            sender.sync_tree_with_peer(&device, tree).await
        };
        let error = result.unwrap_err();
        assert!(
            matches!(&error, Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(message)
                if message.starts_with("Failed to read recipient channel proof:"))),
            "expected a reverse proof stream error, got {error}"
        );
        assert!(
            origin.has_database(dependency.root_id()).await,
            "pull must acquire the missing dependency before reporting the reverse failure"
        );
        assert_eq!(
            origin.backend().get_verification_status(&tip).await?,
            VerificationStatus::Verified
        );
        let trees = sender.get_peer_trees(&device).await?;
        assert!(
            trees.contains(tree) && trees.contains(dependency.root_id()),
            "the verified pull must publish its relationship despite reverse failure (authenticated={authenticated})"
        );
        assert!(recorder.submitted.lock().unwrap().is_empty());
    }
    assert_eq!(recorder.probes.load(Ordering::Relaxed), 3);

    endpoint.close().await;
    server.await.unwrap();
    http.stop_server().await?;
    sender.stop_server().await?;
    Ok(())
}
