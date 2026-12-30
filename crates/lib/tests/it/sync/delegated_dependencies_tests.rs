//! Delegated-database dependency acquisition and lifecycle tests.

use eidetica::{
    Database, Instance, NewAccount,
    account::{StorageReasonKind, StorageRetainer, SyncSettings},
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, crypto::PrivateKey,
    },
    backend::VerificationStatus,
    crdt::Doc,
    database::DatabaseKey,
    store::DocStore,
    sync::{Address, Sync, handler::SyncHandler},
};

use super::helpers::{HttpTransportFactory, TransportFactory};
use crate::helpers::{LocalBackendTestExt, test_local_instance_with_user_and_key};

struct Fixture {
    server: Instance,
    server_user: eidetica::account::AccountSession,
    delegated_key: PrivateKey,
    parent: Database,
    parent_id: eidetica::ID,
    dependency_id: eidetica::ID,
}

async fn fixture() -> Fixture {
    let (server, mut server_user, server_key) =
        test_local_instance_with_user_and_key("server", Some("device")).await;

    let delegated_key = PrivateKey::generate();
    let delegated_pubkey = delegated_key.public_key();
    let dependency = Database::create(&server, delegated_key.clone(), Doc::new())
        .await
        .unwrap();
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(
            &delegated_pubkey,
            AuthKey::active(Some("delegate"), Permission::Admin(0)),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let dependency_tips = dependency.snapshot().await.unwrap().into_tips();

    let parent = server_user
        .create_database(Doc::new(), &server_key)
        .await
        .unwrap();
    let txn = parent.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(0),
                min: None,
            },
            tree: TreeReference {
                root: dependency.root_id().clone(),
                tips: dependency_tips.clone(),
            },
        })
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let txn = parent.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();

    let delegated_parent = Database::open(&server, parent.root_id())
        .await
        .unwrap()
        .with_key(DatabaseKey::with_identity(
            delegated_key.clone(),
            SigKey::Delegation {
                path: vec![DelegationStep {
                    tree: dependency.root_id().clone(),
                    tips: dependency_tips,
                }],
                hint: KeyHint::from_pubkey(&delegated_pubkey),
            },
        ));
    let txn = delegated_parent.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("delegated", "verified")
        .await
        .unwrap();
    txn.commit().await.unwrap();

    server_user
        .track_database(
            parent.root_id().clone(),
            &server_key,
            SyncSettings::enabled(),
        )
        .await
        .unwrap();

    Fixture {
        server,
        server_user,
        delegated_key,
        parent_id: parent.root_id().clone(),
        dependency_id: dependency.root_id().clone(),
        parent,
    }
}

async fn start_server(fixture: &Fixture) -> (Sync, Address) {
    let sync = HttpTransportFactory
        .create_sync(fixture.server.clone())
        .await
        .unwrap();
    sync.accept_connections().await.unwrap();
    let address = Address::http(sync.get_server_address().await.unwrap());
    (sync, address)
}

#[tokio::test]
async fn sync_acquires_and_records_delegated_dependency() {
    let fixture = fixture().await;
    let (_server_sync, address) = start_server(&fixture).await;
    let client = crate::helpers::test_local_instance().await;
    let client_sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();

    client_sync
        .sync_with_peer(&address, Some(&fixture.parent_id))
        .await
        .unwrap();

    assert!(client.has_database(&fixture.dependency_id).await);
    assert_eq!(
        client_sync
            .database_dependencies(&fixture.parent_id)
            .await
            .unwrap(),
        vec![fixture.dependency_id.clone()]
    );
    assert_eq!(
        client_sync
            .get_peer_trees(&_server_sync.get_device_pubkey().unwrap())
            .await
            .unwrap()
            .iter()
            .filter(|id| **id == fixture.dependency_id)
            .count(),
        1,
        "same-peer acquisition must deduplicate the inherited relationship"
    );

    let parent = Database::open(&client, &fixture.parent_id).await.unwrap();
    assert_eq!(
        parent
            .get_store_viewer::<DocStore>("data")
            .await
            .unwrap()
            .get_string("delegated")
            .await
            .unwrap(),
        "verified",
        "the blocked parent must be retried after its dependency arrives"
    );

    let admin = client.login_account("admin", "").await.unwrap();
    let admin = admin.admin().await.unwrap();
    admin
        .create_account(NewAccount::passwordless("steve"))
        .await
        .unwrap();
    let mut steve = client.login_account("steve", "").await.unwrap();
    let steve_id = steve.account().id().clone();
    let steve_key = steve.get_default_key().unwrap();
    steve
        .track_database(&fixture.parent_id, &steve_key, SyncSettings::disabled())
        .await
        .unwrap();
    assert!(
        steve
            .tracked_database(&fixture.dependency_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(steve.admin().await.is_err());

    // A discoverable reference, even to a database that allows Steve to write,
    // is not a local tracked database.
    let orphan = Database::create(
        &client,
        steve.get_signing_key(&steve_key).unwrap(),
        Doc::new(),
    )
    .await
    .unwrap();
    steve
        .set_reference("storage", "orphan", orphan.root_id())
        .await
        .unwrap();

    let bytes = client
        .backend()
        .get_tree(&fixture.dependency_id)
        .await
        .unwrap()
        .iter()
        .map(|entry| u64::try_from(entry.canonical_bytes().unwrap().len()).unwrap())
        .sum::<u64>();
    let report = admin.storage_report().await.unwrap();
    let row = &report.databases[&fixture.dependency_id];
    assert_eq!(row.entry_bytes, bytes);
    assert_eq!(row.reasons.len(), 1);
    let reason = row.reasons.first().unwrap();
    assert_eq!(reason.retainer, StorageRetainer::Account(steve_id.clone()));
    assert_eq!(reason.origin_database, fixture.parent_id);
    assert_eq!(reason.via_parent.as_ref(), Some(&fixture.parent_id));
    assert_eq!(reason.kind, StorageReasonKind::TrackedDatabase);
    assert_eq!(
        report.account_names[&steve_id],
        ["steve".to_string()].into()
    );
    assert!(report.databases[orphan.root_id()].reasons.is_empty());
    assert_eq!(
        report.exclusive_account_bytes[&steve_id],
        bytes
            + report.databases[&fixture.parent_id].entry_bytes
            + report.databases[&steve_id].entry_bytes
    );

    admin
        .create_account(NewAccount::passwordless("alex"))
        .await
        .unwrap();
    let mut alex = client.login_account("alex", "").await.unwrap();
    let alex_key = alex.get_default_key().unwrap();
    alex.track_database(&fixture.parent_id, &alex_key, SyncSettings::disabled())
        .await
        .unwrap();
    let shared = admin.storage_report().await.unwrap();
    assert_eq!(shared.databases[&fixture.dependency_id].reasons.len(), 2);
    assert_eq!(
        shared.exclusive_account_bytes[&steve_id],
        shared.databases[&steve_id].entry_bytes
    );
    assert_eq!(
        shared.shared_entry_bytes,
        bytes + shared.databases[&fixture.parent_id].entry_bytes
    );
    alex.untrack_database(&fixture.parent_id).await.unwrap();
    let exclusive = admin.storage_report().await.unwrap();
    assert_eq!(&exclusive.databases[&fixture.dependency_id], row);
    assert_eq!(
        exclusive.exclusive_account_bytes[&steve_id],
        report.exclusive_account_bytes[&steve_id]
    );
    assert_eq!(exclusive.shared_entry_bytes, 0);
}

#[tokio::test]
async fn dependency_inherits_serving_policy() {
    let mut fixture = fixture().await;
    let (server_sync, address) = start_server(&fixture).await;
    let (client, mut client_user, client_key) =
        test_local_instance_with_user_and_key("client", Some("device")).await;
    let client_sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    client_sync
        .sync_with_peer(&address, Some(&fixture.parent_id))
        .await
        .unwrap();

    client_user
        .track_database(
            fixture.parent_id.clone(),
            &client_key,
            SyncSettings::enabled(),
        )
        .await
        .unwrap();
    let requester = PrivateKey::generate();
    let path = vec![fixture.parent_id.clone()];
    let auth = eidetica::sync::protocol::SyncRequestAuth::sign(
        &requester,
        &client.id(),
        &fixture.dependency_id,
        &Default::default(),
        &path,
        eidetica::Clock::now_millis(&eidetica::FixedClock::default()),
    );
    let handler = super::helpers::create_test_sync_handler(&client_sync);
    let response = handler
        .handle_request(
            &eidetica::sync::protocol::SyncRequest::SyncTree(
                eidetica::sync::protocol::SyncTreeRequest {
                    tree_id: fixture.dependency_id.clone(),
                    our_tips: Default::default(),
                    peer_pubkey: None,
                    requesting_key: None,
                    requesting_key_name: None,
                    requested_permission: None,
                    metadata: None,
                    auth: Some(auth),
                    dependency_path: path,
                    bounds: None,
                },
            ),
            &Default::default(),
        )
        .await;
    assert!(
        matches!(response, eidetica::sync::protocol::SyncResponse::Bootstrap(ref bootstrap)
            if bootstrap.root_entry.id() == fixture.dependency_id
            && !bootstrap.all_entries.is_empty()),
        "a dependency replica must be serveable under inherited sync policy"
    );

    assert_eq!(fixture.parent.root_id(), &fixture.parent_id);
    assert!(
        server_sync
            .database_dependencies(&fixture.parent_id)
            .await
            .unwrap()
            .is_empty()
    );

    let delegated_pubkey = fixture
        .server_user
        .add_private_key(Some("direct dependency"))
        .await
        .unwrap();
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(
            &delegated_pubkey,
            AuthKey::active(Some("direct dependency"), Permission::Read),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    fixture
        .server_user
        .track_database(
            fixture.dependency_id.clone(),
            &delegated_pubkey,
            SyncSettings::on_commit(),
        )
        .await
        .unwrap();
    assert!(
        fixture
            .server_user
            .database(&fixture.dependency_id)
            .await
            .unwrap()
            .sync_settings
            .sync_on_commit,
        "direct tracking must promote the same replica to explicit policy"
    );
}

async fn delegate(parent: &Database, child: &Database) -> DelegationStep {
    let step = DelegationStep {
        tree: child.root_id().clone(),
        tips: child.snapshot().await.unwrap().into_tips(),
    };
    let txn = parent.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .add_delegated_tree(DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                max: Permission::Write(0),
                min: None,
            },
            tree: TreeReference {
                root: step.tree.clone(),
                tips: step.tips.clone(),
            },
        })
        .await
        .unwrap();
    txn.commit().await.unwrap();
    step
}

async fn delegated_write(
    database: &Database,
    key: &PrivateKey,
    path: Vec<DelegationStep>,
    marker: &str,
) -> eidetica::ID {
    let delegated = database.clone().with_key(DatabaseKey::with_identity(
        key.clone(),
        SigKey::Delegation {
            path,
            hint: KeyHint::from_pubkey(&key.public_key()),
        },
    ));
    let txn = delegated.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set(marker, "verified")
        .await
        .unwrap();
    txn.commit().await.unwrap()
}

/// Every history entry is genuinely signed and validated on the source. The
/// receiver starts with no trusted status labels, even when bytes are preloaded.
async fn assert_graph_settles(preload: bool, shared: bool) {
    let (server, mut user, user_key) =
        test_local_instance_with_user_and_key("graph server", Some("device")).await;
    let leaf_key = PrivateKey::generate();
    let leaf = Database::create(&server, leaf_key.clone(), Doc::new())
        .await
        .unwrap();
    let parent = user.create_database(Doc::new(), &user_key).await.unwrap();
    let txn = parent.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();

    let mut replicas = vec![leaf.root_id().clone()];
    let mut writes = Vec::new();
    for marker in if shared {
        vec!["left", "right"]
    } else {
        vec!["middle"]
    } {
        let middle = Database::create(&server, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let leaf_step = delegate(&middle, &leaf).await;
        writes.push(delegated_write(&middle, &leaf_key, vec![leaf_step.clone()], marker).await);
        let middle_step = delegate(&parent, &middle).await;
        writes
            .push(delegated_write(&parent, &leaf_key, vec![middle_step, leaf_step], marker).await);
        replicas.push(middle.root_id().clone());
    }
    user.track_database(parent.root_id().clone(), &user_key, SyncSettings::enabled())
        .await
        .unwrap();
    let server_sync = HttpTransportFactory
        .create_sync(server.clone())
        .await
        .unwrap();
    server_sync.accept_connections().await.unwrap();
    let address = Address::http(server_sync.get_server_address().await.unwrap());
    let client = crate::helpers::test_local_instance().await;
    if preload {
        for root in &replicas {
            for entry in server.backend().get_tree(root).await.unwrap() {
                let id = entry.id();
                client.backend().put(entry).await.unwrap();
                assert_eq!(
                    client.backend().get_verification_status(&id).await.unwrap(),
                    VerificationStatus::Unverified,
                );
            }
        }
    }
    let client_sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    client_sync
        .sync_with_peer(&address, Some(parent.root_id()))
        .await
        .unwrap();

    // Inspect raw statuses before opening a viewer: access-time verification
    // must not conceal a missing dependency-first retry in the sync operation.
    for id in &writes {
        assert_eq!(
            client.backend().get_verification_status(id).await.unwrap(),
            VerificationStatus::Verified,
            "sync must settle nested dependencies and promote every parent before returning",
        );
    }
    assert_eq!(
        client_sync
            .database_dependencies(parent.root_id())
            .await
            .unwrap()
            .len(),
        if shared { 2 } else { 1 }
    );
    for middle in replicas.iter().skip(1) {
        assert_eq!(
            client_sync.database_dependencies(middle).await.unwrap(),
            vec![leaf.root_id().clone()]
        );
    }
    let peer_trees = client_sync.get_peer_trees(&server.id()).await.unwrap();
    for root in &replicas {
        assert_eq!(peer_trees.iter().filter(|id| *id == root).count(), 1);
        for entry in server.backend().get_tree(root).await.unwrap() {
            assert_eq!(
                client
                    .backend()
                    .get_verification_status(&entry.id())
                    .await
                    .unwrap(),
                VerificationStatus::Verified
            );
        }
    }
    let local_parent = Database::open(&client, parent.root_id()).await.unwrap();
    assert_eq!(
        local_parent
            .get_store_viewer::<DocStore>("data")
            .await
            .unwrap()
            .get_string(if shared { "right" } else { "middle" })
            .await
            .unwrap(),
        "verified"
    );
    // A second exchange reuses the complete replicas and durable edges.
    client_sync
        .sync_with_peer(&address, Some(parent.root_id()))
        .await
        .unwrap();
    server_sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn chained_dependencies_settle_before_parent_promotion() {
    assert_graph_settles(false, false).await;
}

#[tokio::test]
async fn present_unverified_dependencies_settle_before_parent_promotion() {
    assert_graph_settles(true, false).await;
}

#[tokio::test]
async fn shared_dependencies_settle_all_parents() {
    assert_graph_settles(false, true).await;
}

#[tokio::test]
async fn cyclic_declarations_settle_historical_proofs_without_refetching() {
    let fixture = fixture().await;
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    // The cycle is between replicas, not signed entries: each pointer pins
    // strictly older history. It is a valid, finite proof and must settle.
    delegate(&dependency, &fixture.parent).await;
    delegate(&fixture.parent, &dependency).await;
    let expected = fixture.parent.snapshot().await.unwrap();
    let (server_sync, address) = start_server(&fixture).await;
    let client = crate::helpers::test_local_instance().await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sync.sync_with_peer(&address, Some(&fixture.parent_id)),
    )
    .await
    .expect("cyclic acquisition must terminate")
    .unwrap();
    for tip in expected.iter() {
        assert_eq!(
            client.backend().get_verification_status(tip).await.unwrap(),
            VerificationStatus::Verified,
            "historically acyclic proofs must promote"
        );
    }
    assert_eq!(
        sync.database_dependencies(&fixture.dependency_id)
            .await
            .unwrap(),
        vec![fixture.parent_id.clone()]
    );
    server_sync.stop_server().await.unwrap();
}

fn dependency_request(
    fixture: &Fixture,
    key: &PrivateKey,
    path: Vec<eidetica::ID>,
) -> eidetica::sync::protocol::SyncRequest {
    use eidetica::{
        Clock, FixedClock, Snapshot,
        sync::protocol::{SyncRequest, SyncRequestAuth, SyncTreeRequest},
    };
    let tips = Snapshot::EMPTY;
    SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: fixture.dependency_id.clone(),
        auth: Some(SyncRequestAuth::sign(
            key,
            &fixture.server.id(),
            &fixture.dependency_id,
            &tips,
            &path,
            FixedClock::default().now_millis(),
        )),
        our_tips: tips,
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        dependency_path: path,
        bounds: None,
    })
}

#[tokio::test]
async fn dependency_requests_require_signed_bounded_direct_paths() {
    use eidetica::sync::protocol::{SyncRequest, SyncResponse};
    let fixture = fixture().await;
    let (sync, _) = start_server(&fixture).await;
    let handler = super::helpers::create_test_sync_handler(&sync);
    let key = PrivateKey::generate();
    let valid = dependency_request(&fixture, &key, vec![fixture.parent_id.clone()]);
    assert!(
        matches!(
            handler.handle_request(&valid, &Default::default()).await,
            SyncResponse::Bootstrap(_)
        ),
        "positive control must serve required dependency history through parent read authority"
    );
    let mut unsigned = dependency_request(&fixture, &key, vec![fixture.parent_id.clone()]);
    if let SyncRequest::SyncTree(req) = &mut unsigned {
        req.auth = None;
    }
    let unrelated = dependency_request(
        &fixture,
        &key,
        vec![fixture.parent_id.clone(), fixture.dependency_id.clone()],
    );
    let deep = dependency_request(&fixture, &key, vec![fixture.parent_id.clone(); 11]);
    let mut tampered = dependency_request(&fixture, &key, vec![]);
    if let SyncRequest::SyncTree(req) = &mut tampered {
        req.dependency_path.push(fixture.parent_id.clone());
    }
    for request in [unsigned, unrelated, deep, tampered] {
        assert!(
            matches!(
                handler.handle_request(&request, &Default::default()).await,
                SyncResponse::Error(_)
            ),
            "invalid dependency proofs must not serve any entries"
        );
    }
    sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn direct_disabled_dependency_refuses_parent_path() {
    use eidetica::sync::protocol::SyncResponse;
    let mut fixture = fixture().await;
    let (sync, _) = start_server(&fixture).await;
    let key = PrivateKey::generate();
    let handler = super::helpers::create_test_sync_handler(&sync);
    assert!(matches!(
        handler
            .handle_request(
                &dependency_request(&fixture, &key, vec![fixture.parent_id.clone()]),
                &Default::default()
            )
            .await,
        SyncResponse::Bootstrap(_)
    ));
    let direct_key = fixture
        .server_user
        .add_private_key(Some("direct dependency"))
        .await
        .unwrap();
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(&direct_key, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    fixture
        .server_user
        .track_database(
            fixture.dependency_id.clone(),
            &direct_key,
            SyncSettings::disabled(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            handler
                .handle_request(
                    &dependency_request(&fixture, &key, vec![fixture.parent_id.clone()]),
                    &Default::default()
                )
                .await,
            SyncResponse::Error(_)
        ),
        "explicit direct disabled policy must override the parent's serving policy"
    );
    sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn removed_declaration_still_acquires_required_historical_proof() {
    let fixture = fixture().await;
    let txn = fixture.parent.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("_settings")
        .await
        .unwrap()
        .delete(format!("auth.delegations.{}", fixture.dependency_id))
        .await
        .unwrap();
    let removal = txn.commit().await.unwrap();
    assert_eq!(
        fixture
            .server
            .backend()
            .get_verification_status(&removal)
            .await
            .unwrap(),
        VerificationStatus::Verified,
        "the source removal and its historical ancestry must be valid"
    );
    let (server_sync, address) = start_server(&fixture).await;
    let client = crate::helpers::test_local_instance().await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    let result = sync
        .sync_with_peer(&address, Some(&fixture.parent_id))
        .await;
    server_sync.stop_server().await.unwrap();
    result.expect("a valid parent must acquire the dependency required by its older history");
    assert_eq!(
        client
            .backend()
            .get_verification_status(&removal)
            .await
            .unwrap(),
        VerificationStatus::Verified,
        "historical proof acquisition must settle before parent completion"
    );
}

#[tokio::test]
async fn authenticated_bootstrap_settles_delegated_dependencies() {
    let fixture = fixture().await;
    let (server_sync, address) = start_server(&fixture).await;
    let expected = fixture.parent.snapshot().await.unwrap();
    let client = crate::helpers::test_local_instance().await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    let peer = sync.connect_to_peer(&address).await.unwrap();
    sync.add_peer_address(&peer, address).await.unwrap();
    sync.sync_tree_with_peer_auth(&peer, &fixture.parent_id, None, None, None, None)
        .await
        .unwrap();
    for tip in expected.iter() {
        assert_eq!(
            client.backend().get_verification_status(tip).await.unwrap(),
            VerificationStatus::Verified,
            "bootstrap completion must include dependency settlement"
        );
    }
    assert!(client.has_database(&fixture.dependency_id).await);
    server_sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn dependency_path_does_not_disclose_newer_replica_history() {
    let fixture = fixture().await;
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    let before = dependency.snapshot().await.unwrap();
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("private", "later dependency data")
        .await
        .unwrap();
    let newer = txn.commit().await.unwrap();
    let (sync, _) = start_server(&fixture).await;
    let handler = super::helpers::create_test_sync_handler(&sync);
    let response = handler
        .handle_request(
            &dependency_request(
                &fixture,
                &PrivateKey::generate(),
                vec![fixture.parent_id.clone()],
            ),
            &Default::default(),
        )
        .await;
    let eidetica::sync::protocol::SyncResponse::Bootstrap(b) = response else {
        panic!("historical proof must remain available: {response:?}");
    };
    assert!(b.all_entries.iter().any(|e| e.id() == before[0]));
    assert!(
        !b.all_entries.iter().any(|e| e.id() == newer),
        "parent proof authority is not authority for newer child data"
    );
    sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn denied_child_retains_unverified_reads_and_independent_settlement_then_retries() {
    use eidetica::sync::SyncError;
    let mut fixture = fixture().await;
    let independent = Database::create(&fixture.server, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    delegate(&fixture.parent, &independent).await;
    let expected = fixture.parent.snapshot().await.unwrap();
    let direct_key = fixture
        .server_user
        .add_private_key(Some("disabled proof"))
        .await
        .unwrap();
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_auth_key(&direct_key, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    fixture
        .server_user
        .track_database(
            fixture.dependency_id.clone(),
            &direct_key,
            SyncSettings::disabled(),
        )
        .await
        .unwrap();
    let (server_sync, address) = start_server(&fixture).await;
    let client = crate::helpers::test_local_instance().await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    for _ in 0..2 {
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sync.sync_with_peer(&address, Some(&fixture.parent_id)),
        )
        .await
        .expect("no-progress retries must terminate")
        .unwrap_err();
        let eidetica::Error::Sync(error) = error else {
            panic!("expected partial report");
        };
        let SyncError::PartialSync { reports, failures } = *error else {
            panic!("expected partial report: {error:?}");
        };
        assert!(
            reports
                .iter()
                .any(|(tree, report)| *tree == fixture.parent_id && report.still_unverified > 0)
        );
        assert!(
            failures
                .iter()
                .any(|(tree, error)| *tree == fixture.dependency_id
                    && error.to_string().contains("Tree not found"))
        );
        for tip in independent.snapshot().await.unwrap().iter() {
            assert_eq!(
                client.backend().get_verification_status(tip).await.unwrap(),
                VerificationStatus::Verified,
                "a refusal cannot stop independent signed child settlement"
            );
        }
        let parent = Database::open(&client, &fixture.parent_id).await.unwrap();
        assert!(
            parent
                .get_store_viewer::<DocStore>("data")
                .await
                .unwrap()
                .get_string("delegated")
                .await
                .is_err(),
            "default reads must stay at the Verified frontier"
        );
        assert_eq!(
            parent
                .allow_unverified()
                .get_store_viewer::<DocStore>("data")
                .await
                .unwrap()
                .get_string("delegated")
                .await
                .unwrap(),
            "verified",
            "existing Unverified opt-in retains fetched data"
        );
    }
    fixture
        .server_user
        .track_database(
            fixture.dependency_id.clone(),
            &direct_key,
            SyncSettings::enabled(),
        )
        .await
        .unwrap();
    sync.sync_with_peer(&address, Some(&fixture.parent_id))
        .await
        .unwrap();
    for tip in expected.iter() {
        assert_eq!(
            client.backend().get_verification_status(tip).await.unwrap(),
            VerificationStatus::Verified,
            "later proof access must promote actual signed history"
        );
    }
    server_sync.stop_server().await.unwrap();
}

async fn bounded_dependency_request(
    fixture: &Fixture,
    key: &PrivateKey,
) -> eidetica::sync::protocol::SyncRequest {
    use eidetica::sync::protocol::{SyncBounds, SyncRequest, SyncRequestAuth};
    let mut request = dependency_request(fixture, key, vec![fixture.parent_id.clone()]);
    if let SyncRequest::SyncTree(r) = &mut request {
        r.bounds = Some(SyncBounds {
            snapshot: Database::open(&fixture.server, &fixture.dependency_id)
                .await
                .unwrap()
                .snapshot()
                .await
                .unwrap(),
            path_snapshots: vec![fixture.parent.snapshot().await.unwrap()],
        });
        r.auth = Some(SyncRequestAuth::sign_bounded(
            key,
            &fixture.server.id(),
            &r.tree_id,
            &r.our_tips,
            &r.dependency_path,
            r.bounds.as_ref(),
            eidetica::Clock::now_millis(&eidetica::FixedClock::default()),
        ));
    }
    request
}

#[tokio::test]
async fn authenticated_dependency_bounds_cannot_expand_or_change_path_evidence() {
    use eidetica::sync::protocol::{SyncRequest, SyncRequestAuth, SyncResponse};
    let fixture = fixture().await;
    let key = PrivateKey::generate();
    let original = bounded_dependency_request(&fixture, &key).await;
    let (sync, _) = start_server(&fixture).await;
    let handler = super::helpers::create_test_sync_handler(&sync);
    assert!(matches!(
        handler.handle_request(&original, &Default::default()).await,
        SyncResponse::Bootstrap(_)
    ));
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("later", "private")
        .await
        .unwrap();
    let newer = txn.commit().await.unwrap();
    let mut expanded = original.clone();
    if let SyncRequest::SyncTree(r) = &mut expanded {
        r.bounds.as_mut().unwrap().snapshot = vec![newer.clone()].into();
        r.auth = Some(SyncRequestAuth::sign_bounded(
            &key,
            &fixture.server.id(),
            &r.tree_id,
            &r.our_tips,
            &r.dependency_path,
            r.bounds.as_ref(),
            eidetica::Clock::now_millis(&eidetica::FixedClock::default()),
        ));
    }
    let mut tampered = original.clone();
    if let SyncRequest::SyncTree(r) = &mut tampered {
        r.bounds.as_mut().unwrap().path_snapshots[0] = vec![fixture.parent_id.clone()].into();
    }
    let mut tampered_child = original.clone();
    if let SyncRequest::SyncTree(r) = &mut tampered_child {
        r.bounds.as_mut().unwrap().snapshot = vec![newer].into();
    }
    for request in [expanded, tampered, tampered_child] {
        assert!(
            matches!(
                handler.handle_request(&request, &Default::default()).await,
                SyncResponse::Error(_)
            ),
            "a signed root snapshot cannot authorize expansion; unsigned path/bound changes cannot authenticate"
        );
    }
    // An enabled root cannot override unreadable direct child policy.
    let txn = sync.sync_tree().new_transaction().await.unwrap();
    txn.get_store::<DocStore>("database_users")
        .await
        .unwrap()
        .set_path(
            eidetica::crdt::doc::path!(fixture.dependency_id.to_string(), "combined_settings"),
            false,
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    assert!(
        matches!(
            handler
                .handle_request(
                    &dependency_request(&fixture, &key, vec![fixture.parent_id.clone()]),
                    &Default::default()
                )
                .await,
            SyncResponse::Error(_)
        ),
        "policy read errors must fail closed instead of inheriting enabled serving"
    );
    sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn invalid_retained_proof_is_failed_and_excluded_not_hidden_as_pending() {
    let fixture = fixture().await;
    let tip = fixture.parent.snapshot().await.unwrap()[0].clone();
    let invalid = fixture
        .server
        .backend()
        .get(&tip)
        .await
        .unwrap()
        .with_auth(|auth| {
            auth.signature = Some("not a valid signature".into());
        });
    let invalid_id = invalid.id();
    let client = crate::helpers::test_local_instance().await;
    // A conforming source serves only Verified history. Model an out-of-order
    // arrival already held by the recipient, before the good ancestry arrives.
    client.backend().put(invalid).await.unwrap();
    assert_eq!(
        client
            .backend()
            .get_verification_status(&invalid_id)
            .await
            .unwrap(),
        VerificationStatus::Unverified
    );
    let (server_sync, address) = start_server(&fixture).await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    let error = sync
        .sync_with_peer(&address, Some(&fixture.parent_id))
        .await
        .unwrap_err();
    assert!(matches!(error, eidetica::Error::Sync(ref error)
        if matches!(**error, eidetica::sync::SyncError::PartialSync { ref reports, .. }
            if reports.iter().any(|(tree, report)| *tree == fixture.parent_id && report.failed > 0))));
    assert_eq!(
        client
            .backend()
            .get_verification_status(&invalid_id)
            .await
            .unwrap(),
        VerificationStatus::Failed
    );
    let parent = Database::open(&client, &fixture.parent_id).await.unwrap();
    assert!(!parent.snapshot().await.unwrap().contains(&invalid_id));
    assert!(
        !parent
            .allow_unverified()
            .snapshot()
            .await
            .unwrap()
            .contains(&invalid_id),
        "Unverified opt-in never includes Failed data"
    );
    server_sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn revoked_delegated_reader_can_pull_only_its_authorized_historical_snapshot() {
    let fixture = fixture().await;
    let txn = fixture.parent.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::new(
            None,
            Permission::Read,
            eidetica::auth::KeyStatus::Revoked,
        ))
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let selected = fixture.parent.snapshot().await.unwrap();
    let dependency = Database::open(&fixture.server, &fixture.dependency_id)
        .await
        .unwrap()
        .with_key(fixture.delegated_key.clone());
    let txn = dependency.new_transaction().await.unwrap();
    txn.get_settings()
        .unwrap()
        .revoke_auth_key(&fixture.delegated_key.public_key())
        .await
        .unwrap();
    let revocation = txn.commit().await.unwrap();
    let txn = fixture.parent.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("_settings")
        .await
        .unwrap()
        .delete(format!("auth.delegations.{}", fixture.dependency_id))
        .await
        .unwrap();
    let removal = txn.commit().await.unwrap();
    let (server_sync, address) = start_server(&fixture).await;
    let client = crate::helpers::test_local_instance().await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    sync.register_peer(&fixture.server.id(), None)
        .await
        .unwrap();
    sync.add_peer_address(&fixture.server.id(), address)
        .await
        .unwrap();
    sync.sync_tree_snapshot_with_peer_as(
        &fixture.server.id(),
        &fixture.parent_id,
        &selected,
        Some(&fixture.delegated_key),
    )
    .await
    .unwrap();
    assert!(client.backend().get(&revocation).await.is_err());
    assert!(client.backend().get(&removal).await.is_err());
    assert_eq!(
        Database::open(&client, &fixture.parent_id)
            .await
            .unwrap()
            .get_store_viewer::<DocStore>("data")
            .await
            .unwrap()
            .get_string("delegated")
            .await
            .unwrap(),
        "verified"
    );
    assert!(
        sync.sync_tree_snapshot_with_peer_as(
            &fixture.server.id(),
            &fixture.parent_id,
            &fixture.parent.snapshot().await.unwrap(),
            Some(&fixture.delegated_key)
        )
        .await
        .is_err()
    );
    server_sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn nested_claim_newer_than_pointer_preserves_every_intermediate_policy() {
    use eidetica::sync::protocol::{
        SyncBounds, SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest,
    };
    let fixture = fixture().await;
    let leaf_key = PrivateKey::generate();
    let leaf = Database::create(&fixture.server, leaf_key.clone(), Doc::new())
        .await
        .unwrap();
    let middle = Database::create(&fixture.server, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    delegate(&middle, &leaf).await;
    let middle_step = delegate(&fixture.parent, &middle).await;
    // The middle pointer is older than this new signed proof. The parent
    // explicitly observes both snapshots in its valid nested signature.
    let txn = leaf.new_transaction().await.unwrap();
    txn.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("later", "needed proof")
        .await
        .unwrap();
    let later = txn.commit().await.unwrap();
    let leaf_step = DelegationStep {
        tree: leaf.root_id().clone(),
        tips: leaf.snapshot().await.unwrap().into_tips(),
    };
    delegated_write(
        &fixture.parent,
        &leaf_key,
        vec![middle_step.clone(), leaf_step.clone()],
        "nested",
    )
    .await;
    let parent_snapshot = fixture.parent.snapshot().await.unwrap();
    let (server_sync, address) = start_server(&fixture).await;
    let client = crate::helpers::test_local_instance().await;
    let sync = HttpTransportFactory
        .create_sync(client.clone())
        .await
        .unwrap();
    sync.sync_with_peer(&address, Some(&fixture.parent_id))
        .await
        .unwrap();
    assert_eq!(
        client
            .backend()
            .get_verification_status(&later)
            .await
            .unwrap(),
        VerificationStatus::Verified
    );
    assert_eq!(
        Database::open(&client, &fixture.parent_id)
            .await
            .unwrap()
            .get_store_viewer::<DocStore>("data")
            .await
            .unwrap()
            .get_string("nested")
            .await
            .unwrap(),
        "verified"
    );
    let handler = super::helpers::create_test_sync_handler(&server_sync);
    let requester = PrivateKey::generate();
    let make_request = |path: Vec<eidetica::ID>, snapshots| {
        let bounds = SyncBounds {
            snapshot: leaf_step.tips.clone().into(),
            path_snapshots: snapshots,
        };
        let tips = eidetica::Snapshot::EMPTY;
        SyncRequest::SyncTree(SyncTreeRequest {
            tree_id: leaf.root_id().clone(),
            our_tips: tips.clone(),
            peer_pubkey: None,
            requesting_key: None,
            requesting_key_name: None,
            requested_permission: None,
            metadata: None,
            auth: Some(SyncRequestAuth::sign_bounded(
                &requester,
                &fixture.server.id(),
                leaf.root_id(),
                &tips,
                &path,
                Some(&bounds),
                eidetica::Clock::now_millis(&eidetica::FixedClock::default()),
            )),
            dependency_path: path,
            bounds: Some(bounds),
        })
    };
    let valid = make_request(
        vec![fixture.parent_id.clone(), middle.root_id().clone()],
        vec![parent_snapshot.clone(), middle_step.tips.clone().into()],
    );
    assert!(matches!(
        handler.handle_request(&valid, &Default::default()).await,
        SyncResponse::Bootstrap(_)
    ));
    let shortcut = make_request(
        vec![fixture.parent_id.clone()],
        vec![parent_snapshot.clone()],
    );
    assert!(
        matches!(
            handler.handle_request(&shortcut, &Default::default()).await,
            SyncResponse::Error(_)
        ),
        "a nested signed claim is not a direct root→leaf grant"
    );
    let txn = server_sync.sync_tree().new_transaction().await.unwrap();
    txn.get_store::<DocStore>("database_users")
        .await
        .unwrap()
        .set_path(
            eidetica::crdt::doc::path!(middle.root_id().to_string(), "combined_settings"),
            serde_json::to_string(&SyncSettings::disabled()).unwrap(),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    let refused = make_request(
        vec![fixture.parent_id.clone(), middle.root_id().clone()],
        vec![parent_snapshot, middle_step.tips.into()],
    );
    assert!(
        matches!(
            handler.handle_request(&refused, &Default::default()).await,
            SyncResponse::Error(_)
        ),
        "intermediate direct-disabled policy cannot be bypassed by the historical path"
    );
    server_sync.stop_server().await.unwrap();
}
