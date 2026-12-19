//! Tests for automatic peer registration during sync operations.
//!
//! This module tests the automatic peer registration behavior that occurs
//! during handshakes and sync tree requests.

use eidetica::{
    Clock, FixedClock,
    account::types::SyncSettings,
    auth::{
        Permission,
        crypto::{generate_challenge, generate_keypair},
        types::AuthKey,
    },
    crdt::{Doc, doc::path},
    store::DocStore,
    sync::{
        Address, PeerId,
        handler::{SyncHandler, SyncHandlerImpl},
        protocol::{
            HandshakeRequest, PROTOCOL_VERSION, RequestContext, SyncRequest, SyncRequestAuth,
            SyncResponse, SyncTreeRequest,
        },
        transports::{SyncTransport, http::HttpTransport},
    },
};

use super::helpers::*;
use crate::helpers::test_local_instance as setup_empty_db;

/// Test that peers are automatically registered when they send a handshake request
#[tokio::test]
async fn test_handshake_automatically_registers_peer() {
    let (_base_db, sync) = setup().await;
    let instance = sync.instance().expect("Failed to get instance");
    let sync_tree_id = sync.sync_tree_root_id().clone();

    // Create handler
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    // Generate a peer key
    let (_, peer_verifying_key) = generate_keypair();

    // Verify peer doesn't exist yet
    assert!(
        sync.get_peer_info(&peer_verifying_key)
            .await
            .unwrap()
            .is_none()
    );

    // Create handshake request with listen addresses
    let listen_addresses = vec![
        Address::http("192.168.1.100:8080"),
        Address::iroh("peer_node_id_123"),
    ];

    let handshake_request = HandshakeRequest {
        device_id: peer_verifying_key.clone(),
        public_key: peer_verifying_key.clone(),
        display_name: Some("Test Peer".to_string()),
        protocol_version: PROTOCOL_VERSION,
        challenge: generate_challenge(),
        listen_addresses: listen_addresses.clone(),
    };

    // Create request context with remote address
    let remote_address = Address::iroh("peer_endpoint");
    let context = RequestContext {
        remote_address: Some(remote_address.clone()),
        peer_pubkey: None,
    };

    // Send handshake
    let request = SyncRequest::Handshake(handshake_request);
    let response = handler.handle_request(&request, &context).await;

    // Verify we got a successful handshake response
    assert!(matches!(response, SyncResponse::Handshake(_)));

    // Verify peer was automatically registered
    let peer_info = sync.get_peer_info(&peer_verifying_key).await.unwrap();
    assert!(peer_info.is_some());

    let peer_info = peer_info.unwrap();
    assert_eq!(*peer_info.id.public_key(), peer_verifying_key);
    assert_eq!(peer_info.display_name, Some("Test Peer".to_string()));

    // Verify addresses were added (both advertised and remote)
    let all_addresses = sync
        .get_peer_addresses(&peer_verifying_key, None)
        .await
        .unwrap();
    assert_eq!(all_addresses.len(), 3); // 2 advertised + 1 remote

    // Check that all expected addresses are present
    for addr in &listen_addresses {
        assert!(
            all_addresses.contains(addr),
            "Missing advertised address: {addr:?}"
        );
    }
    assert!(
        all_addresses.contains(&remote_address),
        "Missing remote address"
    );
}

/// Test that duplicate handshakes don't cause errors
#[tokio::test]
async fn test_duplicate_handshakes_handled_gracefully() {
    let (_base_db, sync) = setup().await;
    let instance = sync.instance().expect("Failed to get instance");
    let sync_tree_id = sync.sync_tree_root_id().clone();

    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    let (_, peer_verifying_key) = generate_keypair();

    let handshake_request = HandshakeRequest {
        device_id: peer_verifying_key.clone(),
        public_key: peer_verifying_key.clone(),
        display_name: Some("Test Peer".to_string()),
        protocol_version: PROTOCOL_VERSION,
        challenge: generate_challenge(),
        listen_addresses: vec![Address::http("192.168.1.100:8080")],
    };

    let context = RequestContext {
        remote_address: Some(Address::iroh("peer_endpoint")),
        peer_pubkey: None,
    };

    // Send first handshake
    let request = SyncRequest::Handshake(handshake_request.clone());
    let response1 = handler.handle_request(&request, &context).await;
    assert!(matches!(response1, SyncResponse::Handshake(_)));

    // Send second identical handshake - should not fail
    let response2 = handler.handle_request(&request, &context).await;
    assert!(matches!(response2, SyncResponse::Handshake(_)));

    // Peer should still exist and be registered only once
    let peers = sync.list_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(*peers[0].id.public_key(), peer_verifying_key);
}

/// Test that handshake works without advertised addresses
#[tokio::test]
async fn test_handshake_without_listen_addresses() {
    let (_base_db, sync) = setup().await;
    let instance = sync.instance().expect("Failed to get instance");
    let sync_tree_id = sync.sync_tree_root_id().clone();

    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    let (_, peer_verifying_key) = generate_keypair();

    // Handshake with empty listen_addresses
    let handshake_request = HandshakeRequest {
        device_id: peer_verifying_key.clone(),
        public_key: peer_verifying_key.clone(),
        display_name: Some("Test Peer".to_string()),
        protocol_version: PROTOCOL_VERSION,
        challenge: generate_challenge(),
        listen_addresses: vec![],
    };

    let remote_address = Address::iroh("peer_endpoint");
    let context = RequestContext {
        remote_address: Some(remote_address.clone()),
        peer_pubkey: None,
    };

    let request = SyncRequest::Handshake(handshake_request);
    let response = handler.handle_request(&request, &context).await;

    assert!(matches!(response, SyncResponse::Handshake(_)));

    // Peer should still be registered with just the remote address
    let peer_info = sync
        .get_peer_info(&peer_verifying_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*peer_info.id.public_key(), peer_verifying_key);

    let addresses = sync
        .get_peer_addresses(&peer_verifying_key, None)
        .await
        .unwrap();
    assert_eq!(addresses.len(), 1);
    assert!(addresses.contains(&remote_address));
}

/// A registered peer with no access proof must not publish a serving relationship.
#[tokio::test]
async fn test_unproven_bootstrap_does_not_track_tree_peer_relationship() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Create a test database
    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    // Enable sync for this database
    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    // Generate peer credentials
    let (_, peer_verifying_key) = generate_keypair();

    // Register the peer first (would normally happen during handshake)
    sync.register_peer(&peer_verifying_key, Some("Test Peer"))
        .await
        .unwrap();

    // Create bootstrap request (empty tips)
    let sync_request = SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips: Vec::new().into(), // Empty tips = bootstrap
        peer_pubkey: None,
        requesting_key: Some(peer_verifying_key.clone()),
        requesting_key_name: Some("peer_key".to_string()),
        requested_permission: None,
        metadata: None,
        auth: None,
        dependency_path: vec![],
        bounds: None,
    };

    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: Some(peer_verifying_key.clone()),
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;
    assert!(matches!(response, SyncResponse::Error(_)));

    // Verify tree/peer relationship was tracked
    assert!(
        !sync
            .is_tree_synced_with_peer(&peer_verifying_key, &tree_id)
            .await
            .unwrap()
    );

    // Verify peer can be found in tree's peer list
    let tree_peers = sync.get_tree_peers(&tree_id).await.unwrap();
    assert!(!tree_peers.contains(&PeerId::new(peer_verifying_key.clone())));

    // Verify tree can be found in peer's tree list
    let peer_trees = sync.get_peer_trees(&peer_verifying_key).await.unwrap();
    assert!(!peer_trees.contains(&tree_id));
}

/// Nonempty tips do not make an unproven key eligible for serving relationships.
#[tokio::test]
async fn test_unproven_incremental_does_not_track_tree_peer_relationship() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Create a test database with some content
    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    // Enable sync
    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    // Add an entry to the database
    let tx = db.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("test").await.unwrap();
    store.set_path(path!("key"), "value").await.unwrap();
    tx.commit().await.unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let handler = SyncHandlerImpl::new(instance.clone(), sync_tree_id);

    // Generate peer credentials
    let (_, peer_verifying_key) = generate_keypair();

    // Register the peer first (would normally happen during handshake)
    sync.register_peer(&peer_verifying_key, Some("Test Peer"))
        .await
        .unwrap();

    // Get current tips for incremental sync
    let tips = instance.backend().snapshot(&tree_id).await.unwrap();

    // Create incremental sync request (non-empty tips)
    let sync_request = SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips: tips, // Non-empty tips = incremental
        peer_pubkey: None,
        requesting_key: Some(peer_verifying_key.clone()),
        requesting_key_name: Some("peer_key".to_string()),
        requested_permission: None,
        metadata: None,
        auth: None,
        dependency_path: vec![],
        bounds: None,
    };

    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: Some(peer_verifying_key.clone()),
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;
    assert!(matches!(response, SyncResponse::Error(_)));

    // Verify tree/peer relationship was tracked
    assert!(
        !sync
            .is_tree_synced_with_peer(&peer_verifying_key, &tree_id)
            .await
            .unwrap()
    );
}

/// Test that unauthorized keys are rejected when requested_permission is not specified
#[tokio::test]
async fn test_relationship_tracking_skipped_without_peer_pubkey() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let server_pubkey = instance.id();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    let (peer_signing_key, peer_verifying_key) = generate_keypair();

    // Register the peer first (would normally happen during handshake)
    sync.register_peer(&peer_verifying_key, Some("Test Peer"))
        .await
        .unwrap();

    let our_tips: eidetica::Snapshot = Vec::new().into();
    let sync_request = SyncTreeRequest {
        dependency_path: vec![],
        tree_id: tree_id.clone(),
        our_tips: our_tips.clone(),
        peer_pubkey: None,
        requesting_key: Some(peer_verifying_key.clone()),
        requesting_key_name: Some("peer_key".to_string()),
        requested_permission: None,
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &peer_signing_key,
            &server_pubkey,
            &tree_id,
            &our_tips,
            &[],
            FixedClock::default().now_millis(),
        )),
        bounds: None,
    };

    // Context without peer_pubkey - tracking should be skipped
    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: None,
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;

    // Should be rejected because the requesting_key is not authorized for this database
    match response {
        SyncResponse::Error(msg) => {
            assert!(
                msg.contains("not authorized"),
                "Expected authorization error, got: {msg}"
            );
        }
        other => panic!("Expected Error response, got: {other:?}"),
    }

    // Relationship should NOT be tracked (rejected before that point)
    assert!(
        !sync
            .is_tree_synced_with_peer(&peer_verifying_key, &tree_id)
            .await
            .unwrap()
    );
}

/// Test that multiple trees can be tracked with the same peer
#[tokio::test]
async fn test_multiple_trees_tracked_with_same_peer() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Create two test databases
    let mut settings1 = Doc::new();
    settings1.set("name", "test_database_1");
    let db1 = user.create_database(settings1, &key_id).await.unwrap();
    let tree_id1 = db1.root_id().clone();

    let mut settings2 = Doc::new();
    settings2.set("name", "test_database_2");
    let db2 = user.create_database(settings2, &key_id).await.unwrap();
    let tree_id2 = db2.root_id().clone();

    // Enable sync for both
    user.track_database(tree_id1.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    user.track_database(tree_id2.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let server_pubkey = instance.id();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    let (_, peer_verifying_key) = generate_keypair();

    // Register the peer first (would normally happen during handshake)
    sync.register_peer(&peer_verifying_key, Some("Test Peer"))
        .await
        .unwrap();

    let context = RequestContext {
        remote_address: Some(Address::iroh("peer_endpoint")),
        peer_pubkey: Some(peer_verifying_key.clone()),
    };

    // Request first tree
    let request1 = SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id1.clone(),
        our_tips: Vec::new().into(),
        peer_pubkey: None,
        requesting_key: Some(key_id.clone()),
        requesting_key_name: Some("peer_key".to_string()),
        requested_permission: None,
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &user.get_signing_key(&key_id).unwrap(),
            &server_pubkey,
            &tree_id1,
            &eidetica::Snapshot::EMPTY,
            &[],
            FixedClock::default().now_millis(),
        )),
        dependency_path: vec![],
        bounds: None,
    });
    assert!(matches!(
        handler.handle_request(&request1, &context).await,
        SyncResponse::Bootstrap(_)
    ));

    // Request second tree
    let request2 = SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree_id2.clone(),
        our_tips: Vec::new().into(),
        peer_pubkey: None,
        requesting_key: Some(key_id.clone()),
        requesting_key_name: Some("peer_key".to_string()),
        requested_permission: None,
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &user.get_signing_key(&key_id).unwrap(),
            &server_pubkey,
            &tree_id2,
            &eidetica::Snapshot::EMPTY,
            &[],
            FixedClock::default().now_millis(),
        )),
        dependency_path: vec![],
        bounds: None,
    });
    assert!(matches!(
        handler.handle_request(&request2, &context).await,
        SyncResponse::Bootstrap(_)
    ));

    // Verify both trees are tracked
    let peer_trees = sync.get_peer_trees(&peer_verifying_key).await.unwrap();
    assert_eq!(peer_trees.len(), 2);
    assert!(peer_trees.contains(&tree_id1));
    assert!(peer_trees.contains(&tree_id2));
}

/// Only matching handshakes succeed, without changing persistent HTTP routing state.
#[tokio::test]
async fn test_http_handshake_rejects_v3_and_accepts_v4_without_registering_a_route() {
    let (_base_db, sync) = setup().await;
    let instance = sync.instance().expect("Failed to get instance");
    let sync_tree_id = sync.sync_tree_root_id().clone();

    // Create handler
    let handler = std::sync::Arc::new(SyncHandlerImpl::new(instance, sync_tree_id));

    // Start HTTP server
    let transport = HttpTransport::builder()
        .bind("127.0.0.1:0")
        .build_sync()
        .unwrap();
    transport.start_server(handler.clone()).await.unwrap();

    let server_addr = transport.get_server_address().unwrap();

    // Generate peer credentials
    let (_peer_signing_key, peer_verifying_key) = generate_keypair();

    // Create handshake request
    let challenge = generate_challenge();
    let handshake_request = HandshakeRequest {
        device_id: peer_verifying_key.clone(),
        public_key: peer_verifying_key.clone(),
        display_name: Some("HTTP Test Peer".to_string()),
        protocol_version: 3,
        challenge: challenge.clone(),
        listen_addresses: vec![],
    };

    // Send handshake via HTTP transport
    let server_address = Address::http(&server_addr);
    let request = SyncRequest::Handshake(handshake_request.clone());
    let response = transport
        .send_request(&server_address, &request)
        .await
        .unwrap();

    assert_eq!(
        response,
        SyncResponse::Error("Protocol version mismatch: expected 4, got 3".into())
    );

    let request = SyncRequest::Handshake(HandshakeRequest {
        protocol_version: 4,
        ..handshake_request
    });
    let response = transport
        .send_request(&server_address, &request)
        .await
        .unwrap();
    let SyncResponse::Handshake(response) = response else {
        panic!("expected a v4 handshake response, got {response:?}");
    };
    assert_eq!(response.protocol_version, 4);

    assert!(
        sync.get_peer_info(&peer_verifying_key)
            .await
            .unwrap()
            .is_none()
    );

    // Cleanup
    transport.stop_server().await.unwrap();
}

/// Test that sync requests fail without peer identifiers
#[tokio::test]
async fn test_sync_without_peer_identifier_works() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    // Sync request without any peer identifier
    let sync_request = SyncTreeRequest {
        tree_id: tree_id.clone(),
        our_tips: Vec::new().into(),
        peer_pubkey: None,
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        auth: None,
        dependency_path: vec![],
        bounds: None,
    };

    // Context also without peer_pubkey
    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: None,
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;

    assert!(matches!(response, SyncResponse::Error(_)));
}

/// An authorized HTTP pull must not alter the private tree's push recipients.
#[tokio::test]
async fn test_http_private_pull_preserves_configured_recipients() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Create database with auth
    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    // Enable sync
    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let handler = SyncHandlerImpl::new(instance.clone(), sync_tree_id);

    // The reader is known locally, but only the separately configured peer
    // is configured to receive pushes for this tree.
    let (_, recipient) = generate_keypair();
    sync.register_peer(&recipient, None).await.unwrap();
    sync.add_tree_sync(&recipient, &tree_id).await.unwrap();
    sync.register_peer(&key_id, None).await.unwrap();

    // Bootstrap request with authorized key but no requested_permission
    let our_tips: eidetica::Snapshot = Vec::new().into();
    let sync_request = SyncTreeRequest {
        dependency_path: vec![],
        tree_id: tree_id.clone(),
        our_tips: our_tips.clone(),
        peer_pubkey: Some(key_id.clone()),
        requesting_key: Some(key_id.clone()),
        requesting_key_name: Some(key_id.to_string()),
        requested_permission: None, // Should auto-detect from auth settings
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &user.get_signing_key(&key_id).unwrap(),
            &instance.id(),
            &tree_id,
            &our_tips,
            &[],
            FixedClock::default().now_millis(),
        )),
        bounds: None,
    };

    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: Some(key_id.clone()),
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;

    // Should succeed with auto-detected permission
    match response {
        SyncResponse::Bootstrap(bootstrap_response) => {
            assert_eq!(bootstrap_response.tree_id, tree_id);
            assert!(bootstrap_response.key_approved);
            assert!(bootstrap_response.granted_permission.is_some());
            // Should have detected Admin(0) permission
            assert_eq!(
                bootstrap_response.granted_permission.unwrap(),
                Permission::Admin(0)
            );
        }
        other => panic!("Expected Bootstrap response, got: {other:?}"),
    }
    assert_eq!(
        sync.get_tree_peers(&tree_id).await.unwrap(),
        vec![PeerId::new(recipient)]
    );
}

/// Test that bootstrap rejects unauthorized keys when requested_permission is None
#[tokio::test]
async fn test_bootstrap_rejects_unauthorized_key_when_permission_not_specified() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Create database with auth (only user's key is authorized)
    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    // Enable sync
    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let server_pubkey = instance.id();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    // Generate an unauthorized key
    let (unauthorized_signing_key, unauthorized_verifying_key) = generate_keypair();

    // Bootstrap request with unauthorized key and no requested_permission
    let our_tips: eidetica::Snapshot = Vec::new().into();
    let sync_request = SyncTreeRequest {
        dependency_path: vec![],
        tree_id: tree_id.clone(),
        our_tips: our_tips.clone(),
        peer_pubkey: None,
        requesting_key: Some(unauthorized_verifying_key.clone()),
        requesting_key_name: Some("unauthorized_key".to_string()),
        requested_permission: None,
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &unauthorized_signing_key,
            &server_pubkey,
            &tree_id,
            &our_tips,
            &[],
            FixedClock::default().now_millis(),
        )),
        bounds: None,
    };

    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: None,
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;

    // Should be rejected
    match response {
        SyncResponse::Error(msg) => {
            assert!(
                msg.contains("not authorized"),
                "Expected authorization error, got: {msg}"
            );
        }
        other => panic!("Expected Error response, got: {other:?}"),
    }
}

/// Test auto-detection using global wildcard permission
#[tokio::test]
async fn test_bootstrap_auto_detects_global_wildcard_permission() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Create database (user's key will be auto-added as Admin)
    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    // Add global wildcard permission with Read access
    {
        let tx = db.new_transaction().await.unwrap();
        let settings_store = tx.get_settings().unwrap();
        settings_store
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Enable sync
    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let server_pubkey = instance.id();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    // Generate a random key (any key should work due to global '*')
    let (random_signing_key, random_verifying_key) = generate_keypair();

    // Bootstrap request with random key and no requested_permission
    let our_tips: eidetica::Snapshot = Vec::new().into();
    let sync_request = SyncTreeRequest {
        dependency_path: vec![],
        tree_id: tree_id.clone(),
        our_tips: our_tips.clone(),
        peer_pubkey: None,
        requesting_key: Some(random_verifying_key.clone()),
        requesting_key_name: Some("random_key".to_string()),
        requested_permission: None, // Should auto-detect global '*' permission
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &random_signing_key,
            &server_pubkey,
            &tree_id,
            &our_tips,
            &[],
            FixedClock::default().now_millis(),
        )),
        bounds: None,
    };

    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: None,
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;

    // Should succeed with global wildcard permission
    match response {
        SyncResponse::Bootstrap(bootstrap_response) => {
            assert_eq!(bootstrap_response.tree_id, tree_id);
            assert!(bootstrap_response.key_approved);
            assert_eq!(
                bootstrap_response.granted_permission.unwrap(),
                Permission::Read
            );
        }
        other => panic!("Expected Bootstrap response, got: {other:?}"),
    }
}

/// Test that highest permission is used when key has multiple permissions
#[tokio::test]
async fn test_bootstrap_uses_highest_permission_when_key_has_multiple() {
    let instance = setup_empty_db().await;
    instance.enable_sync().await.unwrap();
    crate::helpers::create_account(&instance, "test_user", "")
        .await
        .unwrap();
    let mut user = instance.login_account("test_user", "").await.unwrap();
    let key_id = user.add_private_key(Some("test_key")).await.unwrap();

    // Generate a key that will have both direct and global permissions
    let (special_signing_key, special_verifying_key) = generate_keypair();

    // Create database (user's key will be auto-added as Admin)
    let mut settings = Doc::new();
    settings.set("name", "test_database");
    let db = user.create_database(settings, &key_id).await.unwrap();
    let tree_id = db.root_id().clone();

    // Add both the special key (Write) and global '*' (Read)
    {
        let tx = db.new_transaction().await.unwrap();
        let settings_store = tx.get_settings().unwrap();

        // Add the special key directly with Write(5) permission (keyed by pubkey)
        let special_auth_key = AuthKey::active(Some("special_key"), Permission::Write(5));
        settings_store
            .set_auth_key(&special_verifying_key, special_auth_key)
            .await
            .unwrap();

        // Add global wildcard with Read permission
        settings_store
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await
            .unwrap();

        tx.commit().await.unwrap();
    }

    // Enable sync
    user.track_database(tree_id.clone(), &key_id, SyncSettings::enabled())
        .await
        .unwrap();

    let sync = instance.sync().unwrap();
    sync.sync_account(user.login_id(), user.account().id())
        .await
        .unwrap();

    let sync_tree_id = sync.sync_tree_root_id().clone();
    let server_pubkey = instance.id();
    let handler = SyncHandlerImpl::new(instance, sync_tree_id);

    // Bootstrap with the special key (has both Write(5) and Read via global)
    let our_tips: eidetica::Snapshot = Vec::new().into();
    let sync_request = SyncTreeRequest {
        dependency_path: vec![],
        tree_id: tree_id.clone(),
        our_tips: our_tips.clone(),
        peer_pubkey: None,
        requesting_key: Some(special_verifying_key.clone()),
        requesting_key_name: Some("special_key".to_string()),
        requested_permission: None, // Should auto-detect highest (Write(5))
        metadata: None,
        auth: Some(SyncRequestAuth::sign(
            &special_signing_key,
            &server_pubkey,
            &tree_id,
            &our_tips,
            &[],
            FixedClock::default().now_millis(),
        )),
        bounds: None,
    };

    let context = RequestContext {
        remote_address: Some(Address::http("203.0.113.42:54321")),
        peer_pubkey: None,
    };

    let request = SyncRequest::SyncTree(sync_request);
    let response = handler.handle_request(&request, &context).await;

    // Should succeed with highest permission (Write(5), not Read)
    match response {
        SyncResponse::Bootstrap(bootstrap_response) => {
            assert_eq!(bootstrap_response.tree_id, tree_id);
            assert!(bootstrap_response.key_approved);
            assert_eq!(
                bootstrap_response.granted_permission.unwrap(),
                Permission::Write(5)
            );
        }
        other => panic!("Expected Bootstrap response, got: {other:?}"),
    }
}
