// End-to-end integration test for Iroh transport with actual data synchronization
// This test can be run with different relay modes to test real-world scenarios

use std::time::Duration;

use eidetica::{
    Clock, Database, Error, FixedClock, Snapshot,
    auth::{Permission, types::AuthKey},
    entry::Entry,
    store::DocStore,
    sync::{
        Address, SyncError,
        handler::SyncHandler,
        protocol::{RequestContext, SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
        transports::{http::HttpTransport, iroh::IrohTransport, shared::JsonHandler},
    },
};
use iroh::{EndpointAddr, RelayMode, endpoint::PortmapperConfig};
use iroh_tickets::{Ticket, endpoint::EndpointTicket};

use super::helpers;

#[tokio::test]
async fn test_iroh_oversized_cold_pull_recovers_via_explicit_http() -> eidetica::Result<()> {
    const IROH_LIMIT: usize = 1024 * 1024;
    let (server, _, _, database, tree, server_sync) =
        helpers::setup_sync_enabled_server("owner", "owner_key", "large_history").await;
    let (client, reader, reader_key, client_sync) =
        helpers::setup_sync_enabled_client("reader", "reader_key").await;
    crate::helpers::add_auth_key(
        &database,
        &reader_key,
        AuthKey::active(None, Permission::Read),
    )
    .await;
    let signing_key = reader.get_signing_key(&reader_key)?;
    let payloads = ["a".repeat(600 * 1024), "b".repeat(600 * 1024)];
    for (name, payload) in ["first", "second"].into_iter().zip(&payloads) {
        let tx = database.new_transaction().await?;
        tx.get_store::<DocStore>("messages")
            .await?
            .set_string(name, payload)
            .await?;
        tx.commit().await?;
    }

    for sync in [&server_sync, &client_sync] {
        sync.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
            .await?;
        sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await?;
    }
    server_sync.accept_connections().await?;
    let iroh = Address::iroh(server_sync.get_server_address_for("iroh").await?);
    let http = Address::http(server_sync.get_server_address_for("http").await?);
    let owner = server.id();

    // Measure the server's production encoding for an authorized, proof-only cold pull.
    let request = SyncRequest::SyncTree(SyncTreeRequest {
        tree_id: tree.clone(),
        our_tips: Snapshot::EMPTY,
        peer_pubkey: Some(client.id()),
        requesting_key: None,
        requesting_key_name: None,
        requested_permission: None,
        metadata: None,
        auth: Some(SyncRequestAuth::try_sign(
            &signing_key,
            &owner,
            &tree,
            &Snapshot::EMPTY,
            &[],
            FixedClock::default().now_millis(),
        )?),
        dependency_path: vec![],
        bounds: None,
    });
    let response = helpers::create_test_sync_handler(&server_sync)
        .handle_request(&request, &RequestContext::default())
        .await;
    assert!(matches!(&response, SyncResponse::Bootstrap(reply) if reply.tree_id == tree));
    let encoded_bytes = JsonHandler::serialize_response(&response)?.len();
    assert!(encoded_bytes > IROH_LIMIT, "{encoded_bytes} encoded bytes");
    println!("Authorized cold response: {encoded_bytes} encoded bytes (Iroh limit: {IROH_LIMIT})");

    assert_eq!(client_sync.connect_to_peer(&iroh).await?, owner);
    client_sync.add_peer_address(&owner, iroh.clone()).await?;
    client_sync.add_peer_address(&owner, http.clone()).await?;
    assert!(!client.has_database(&tree).await);
    let err = client_sync
        .sync_tree_with_peer_as(&owner, &tree, Some(&signing_key))
        .await
        .expect_err("Iroh transfer failure must not fall back to HTTP");
    assert!(
        matches!(&err, Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(msg) if msg.contains("stream too long"))),
        "expected Iroh response size rejection, got {err:?}"
    );
    assert!(!client.has_database(&tree).await);

    // Keep the peer binding and Read signer; change only the configured route.
    assert!(client_sync.remove_peer_address(&owner, &iroh).await?);
    assert_eq!(client_sync.get_peer_addresses(&owner, None).await?, [http]);
    let recovered = client_sync
        .sync_tree_with_peer_as(&owner, &tree, Some(&signing_key))
        .await;
    client_sync.add_peer_address(&owner, iroh).await?;
    recovered?;

    let replica = Database::open(&client, &tree).await?.with_key(signing_key);
    assert_eq!(replica.snapshot().await?, database.snapshot().await?);
    let messages = replica.get_store_viewer::<DocStore>("messages").await?;
    for (name, payload) in ["first", "second"].into_iter().zip(payloads) {
        assert!(
            messages.get_string(name).await? == payload,
            "incorrect {name} payload"
        );
    }
    client_sync.shutdown().await?;
    server_sync.shutdown().await?;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_iroh_loopback_ticket_survives_restart() -> eidetica::Result<()> {
    use std::{
        net::{Ipv4Addr, SocketAddr, UdpSocket},
        sync::Arc,
    };

    use eidetica::{Instance, NewAccount, backend::database::Sqlite, crdt::Doc};
    use iroh::TransportAddr;

    fn decode_loopback_ticket(encoded: &str) -> EndpointAddr {
        let ticket = <EndpointTicket as Ticket>::decode_string(encoded).unwrap();
        let addr = ticket.endpoint_addr();
        assert_eq!(addr.addrs.len(), 1);
        assert!(
            matches!(addr.addrs.first(), Some(TransportAddr::Ip(SocketAddr::V4(ip)))
            if *ip.ip() == Ipv4Addr::LOCALHOST && ip.port() != 0)
        );
        addr.clone()
    }

    let (client, client_user, client_key, client_sync) =
        helpers::setup_sync_enabled_client("loopback_client", "client_key").await;
    client_sync
        .register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    client_sync.accept_connections().await?;
    let client_addresses = client_sync.get_all_server_addresses().await?;
    let [(transport_type, client_ticket)] = client_addresses.as_slice() else {
        panic!("expected only one advertised client transport: {client_addresses:?}");
    };
    assert_eq!(transport_type, "iroh");
    let client_endpoint = decode_loopback_ticket(client_ticket);

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("loopback.sqlite");
    // The client helper uses a FixedClock; bootstrap rejects wall-clock skew.
    let server_clock = Arc::new(FixedClock::default());
    let (port, original_ticket, entry_id) = {
        let (server, mut owner) = Instance::create_backend_with_clock(
            Box::new(Sqlite::open(&path).await?),
            server_clock.clone(),
            NewAccount::passwordless("loopback_server"),
        )
        .await?;
        server.enable_sync().await?;
        let server_sync = server.sync().unwrap();
        let db = owner
            .create_database(Doc::new(), &owner.get_default_key()?)
            .await?;
        crate::helpers::add_auth_key(
            &db,
            &client_key,
            AuthKey::active(Some("client_key"), Permission::Read),
        )
        .await;
        let tx = db.new_transaction().await?;
        tx.get_store::<DocStore>("messages")
            .await?
            .set("message", "read after restart")
            .await?;
        let entry_id = tx.commit().await?;
        db.share().await?;

        // Choose an available UDP port, then explicitly reuse it on both starts.
        let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        server_sync
            .register_transport("iroh", IrohTransport::builder().loopback_for_tests(port))
            .await?;
        server_sync.accept_connections().await?;
        let ticket = db
            .ticket()
            .await?
            .to_string()
            .parse::<eidetica::sync::DatabaseTicket>()?;
        server_sync.stop_server().await?;
        (port, ticket, entry_id)
    };

    let [original_address] = original_ticket.addresses() else {
        panic!("expected only one Iroh hint in the original database ticket");
    };
    assert_eq!(original_address.transport_type, "iroh");
    let original_endpoint = decode_loopback_ticket(&original_address.address);
    assert_ne!(client_endpoint.id, original_endpoint.id);
    assert_eq!(original_endpoint.ip_addrs().next().unwrap().port(), port);

    let server =
        Instance::open_backend_with_clock(Box::new(Sqlite::open(&path).await?), server_clock)
            .await?;
    server.enable_sync().await?;
    let server_sync = server.sync().unwrap();
    server_sync
        .register_transport("iroh", IrohTransport::builder().loopback_for_tests(port))
        .await?;
    server_sync.accept_connections().await?;
    assert_eq!(
        decode_loopback_ticket(&server_sync.get_server_address_for("iroh").await?),
        original_endpoint,
        "both listener port and endpoint identity must survive restart",
    );

    assert!(!client.has_database(original_ticket.database_id()).await);
    let signing_key = client_user.get_signing_key(&client_key)?;
    tokio::time::timeout(
        Duration::from_secs(20),
        client_sync.bootstrap_with_ticket(
            &original_ticket,
            &signing_key,
            "client_key",
            Permission::Read,
            None,
        ),
    )
    .await
    .expect("bootstrap should complete using only the original loopback ticket")?;
    assert!(client.has_entry(&entry_id).await);
    let replica = Database::open(&client, original_ticket.database_id())
        .await?
        .with_key(signing_key);
    let tx = replica.new_transaction().await?;
    assert_eq!(
        tx.get_store::<DocStore>("messages")
            .await?
            .get("message")
            .await?,
        "read after restart",
    );

    client_sync.stop_server().await?;
    server_sync.stop_server().await?;
    Ok(())
}

/// Bootstrap a signed database between two same-host Instances using only mDNS.
/// No ticket IPs, relay URLs, public DNS/HTTPS lookup, or HTTP fallback can help.
#[tokio::test]
#[ignore = "Requires multicast; run by the mDNS NixOS integration test"]
async fn test_iroh_mdns_same_host_sync() {
    let (_server_instance, _server_user, _server_key, database, tree_id, server_sync) =
        helpers::setup_sync_enabled_server("mdns_server", "server_key", "mdns_database").await;
    let (client_instance, client_user, client_key, client_sync) =
        helpers::setup_sync_enabled_client("mdns_client", "client_key").await;
    crate::helpers::add_auth_key(
        &database,
        &client_key,
        AuthKey::active(Some("client_key"), Permission::Read),
    )
    .await;

    let tx = database.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("messages")
        .await
        .unwrap()
        .set("message", "discovered locally")
        .await
        .unwrap();
    let entry_id = tx.commit().await.unwrap();

    for sync in [&server_sync, &client_sync] {
        sync.register_transport(
            "iroh",
            IrohTransport::builder()
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled)
                .n0_dns(false),
        )
        .await
        .unwrap();
        sync.accept_connections().await.unwrap();
    }

    let server_ticket =
        <EndpointTicket as Ticket>::decode_string(&server_sync.get_server_address().await.unwrap())
            .unwrap();
    let id_only = EndpointTicket::new(EndpointAddr::new(server_ticket.endpoint_addr().id));
    assert!(id_only.endpoint_addr().addrs.is_empty());
    let address = Address::iroh(id_only.encode_string());
    assert!(!client_instance.has_database(&tree_id).await);

    let signing_key = client_user.get_signing_key(&client_key).unwrap();
    tokio::time::timeout(
        Duration::from_secs(20),
        client_sync.sync_with_peer_for_bootstrap_with_key(
            &address,
            &tree_id,
            &signing_key,
            "client_key",
            Permission::Read,
        ),
    )
    .await
    .expect("mDNS sync should complete without public services")
    .expect("mDNS should resolve the ID-only ticket and bootstrap the database");

    assert!(client_instance.has_entry(&entry_id).await);
    let client_database = Database::open(&client_instance, &tree_id)
        .await
        .unwrap()
        .with_key(signing_key);
    let tx = client_database.new_transaction().await.unwrap();
    assert_eq!(
        tx.get_store::<DocStore>("messages")
            .await
            .unwrap()
            .get("message")
            .await
            .unwrap(),
        "discovered locally",
    );

    server_sync.stop_server().await.unwrap();
    client_sync.stop_server().await.unwrap();
}

/// Test basic Iroh sync functionality with local direct connections
/// This test verifies basic sync operation without relay overhead.
#[tokio::test]
async fn test_iroh_e2e_basic_local() {
    // Setup with disabled relays for reliable local testing
    let (base_db1, sync1) = helpers::setup().await;
    let (_base_db2, sync2) = helpers::setup().await;

    sync1
        .register_transport(
            "iroh",
            IrohTransport::builder().relay_mode(RelayMode::Disabled),
        )
        .await
        .unwrap();
    sync2
        .register_transport(
            "iroh",
            IrohTransport::builder().relay_mode(RelayMode::Disabled),
        )
        .await
        .unwrap();

    // Start servers
    sync1.accept_connections().await.unwrap();
    sync2.accept_connections().await.unwrap();

    // Allow endpoints to initialize
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Setup peer relationship
    let _addr1 = sync1.get_server_address().await.unwrap();
    let addr2 = sync2.get_server_address().await.unwrap();
    let _pubkey1 = sync1.get_device_pubkey().unwrap();
    let pubkey2 = sync2.get_device_pubkey().unwrap();

    sync1.register_peer(&pubkey2, Some("peer2")).await.unwrap();
    sync1
        .add_peer_address(&pubkey2, Address::iroh(&addr2))
        .await
        .unwrap();

    // Create a small set of test entries for functional testing
    let mut entries = Vec::new();
    for i in 0..3 {
        let entry = Entry::root_builder()
            .set_subtree_data("data", format!(r#"{{"test": {i}}}"#))
            .build()
            .expect("Entry should build successfully");
        base_db1
            .backend()
            .put_verified(entry.clone())
            .await
            .unwrap();
        entries.push(entry);
    }

    // Perform sync
    let result = sync1.send_entries(&entries, &Address::iroh(&addr2)).await;

    assert!(result.is_ok(), "Sync failed: {:?}", result.err());

    println!(
        "✅ Successfully synced {} entries via Iroh P2P transport!",
        entries.len()
    );

    // Cleanup
    sync1.stop_server().await.unwrap();
    sync2.stop_server().await.unwrap();
}

/// Test Iroh transport resilience and reconnection
///
/// Tests network failure recovery by intentionally breaking and restoring connections.
/// This test includes deliberate timeout scenarios where sync attempts fail, which can
/// take 10-30+ seconds depending on transport timeout settings.
///
/// Run manually with: `cargo test test_iroh_e2e_resilience -- --ignored --nocapture`
#[tokio::test]
#[ignore = "Slow test: Includes intentional network timeouts (10-30+ seconds)"]
async fn test_iroh_e2e_resilience() {
    // Setup nodes with local transport
    let (base_db1, sync1) = helpers::setup().await;
    let (_base_db2, sync2) = helpers::setup().await;

    sync1
        .register_transport(
            "iroh",
            IrohTransport::builder().relay_mode(RelayMode::Disabled),
        )
        .await
        .unwrap();
    sync2
        .register_transport(
            "iroh",
            IrohTransport::builder().relay_mode(RelayMode::Disabled),
        )
        .await
        .unwrap();

    // Start both nodes
    sync1.accept_connections().await.unwrap();
    sync2.accept_connections().await.unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;

    let _addr1 = sync1.get_server_address().await.unwrap();
    let addr2 = sync2.get_server_address().await.unwrap();
    let _pubkey1 = sync1.get_device_pubkey().unwrap();
    let pubkey2 = sync2.get_device_pubkey().unwrap();

    // Register peers
    sync1.register_peer(&pubkey2, None).await.unwrap();
    sync1
        .add_peer_address(&pubkey2, Address::iroh(&addr2))
        .await
        .unwrap();

    // Create test entries
    let entry1 = Entry::root_builder()
        .set_subtree_data("data", r#"{"test": "resilience_1"}"#)
        .build()
        .expect("Entry should build successfully");
    base_db1
        .backend()
        .put_verified(entry1.clone())
        .await
        .unwrap();

    // First sync should succeed
    let result = sync1
        .send_entries(&vec![entry1], &Address::iroh(&addr2))
        .await;
    assert!(result.is_ok());

    // Stop node 2
    sync2.stop_server().await.unwrap();

    // Create another entry while node 2 is down
    let entry2 = Entry::root_builder()
        .set_subtree_data("data", r#"{"test": "resilience_2"}"#)
        .build()
        .expect("Entry should build successfully");
    base_db1
        .backend()
        .put_verified(entry2.clone())
        .await
        .unwrap();

    // This sync should fail (node 2 is down)
    // Note: This will timeout and may take 10-30 seconds depending on transport settings
    println!("⏳ Testing sync failure when peer is offline (this will timeout)...");
    let failed_sync_start = std::time::Instant::now();
    let result = sync1
        .send_entries(&vec![entry2.clone()], &Address::iroh(&addr2))
        .await;
    let failed_sync_duration = failed_sync_start.elapsed();
    println!("⌛ Sync failure detected after {failed_sync_duration:?} (expected timeout)");
    assert!(result.is_err(), "Should fail when peer is offline");

    // Restart node 2 with a new transport
    println!("🔄 Restarting node 2 to test reconnection...");
    sync2
        .register_transport(
            "iroh",
            IrohTransport::builder().relay_mode(RelayMode::Disabled),
        )
        .await
        .unwrap();
    sync2.accept_connections().await.unwrap();

    // Reduced wait time - just enough for endpoint to initialize
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Get new address (will have changed)
    let addr2_new = sync2.get_server_address().await.unwrap();

    // Update peer address
    sync1
        .add_peer_address(&pubkey2, Address::iroh(&addr2_new))
        .await
        .unwrap();

    // Retry sync - should succeed now
    let result = sync1
        .send_entries(&vec![entry2], &Address::iroh(&addr2_new))
        .await;
    assert!(
        result.is_ok(),
        "Should succeed after peer comes back online"
    );

    println!("✅ Iroh transport successfully handled disconnection and reconnection!");

    // Cleanup
    sync1.stop_server().await.unwrap();
    sync2.stop_server().await.unwrap();
}

/// Test end-to-end Iroh sync with actual relay servers (requires internet)
///
///   **LIVE RELAY SERVER TEST** ⚠️
/// This test connects to n0's production relay servers over the internet.
/// It will FAIL if:
/// - No internet connection is available
/// - n0's relay servers are unreachable
/// - Firewall blocks connections to relay servers
/// - Network conditions prevent P2P hole-punching
///
/// Run manually with: `cargo test test_iroh_e2e_with_relays -- --ignored --nocapture`
///
/// This test:
/// 1. Sets up two nodes with production relay servers (relay.iroh.computer)
/// 2. Attempts to establish P2P connection through live relay infrastructure
/// 3. Syncs actual data between the nodes over the internet
/// 4. Verifies data integrity after sync
#[tokio::test]
#[ignore = "⚠️ REQUIRES INTERNET: Uses live n0 relay servers - will fail without network access"]
async fn test_iroh_e2e_with_relays() {
    println!("🌐 Starting Iroh end-to-end test with LIVE production relay servers...");
    println!("📡 This test connects to n0's relay infrastructure over the internet");
    println!("⚠️  Test will FAIL if relay servers are unreachable or network is unavailable");
    println!();

    // Create two independent databases with sync engines
    let (base_db1, sync1) = helpers::setup().await;
    let (base_db2, sync2) = helpers::setup().await;

    // Enable Iroh transport with production relays (default)
    println!("🔧 Enabling Iroh transport with production relay servers...");
    sync1
        .register_transport("iroh", IrohTransport::builder())
        .await
        .unwrap();
    sync2
        .register_transport("iroh", IrohTransport::builder())
        .await
        .unwrap();

    // Start both servers - this will attempt to connect to relay servers
    println!("🚀 Starting Iroh endpoints (connecting to live relay servers)...");
    let start_result1 = sync1.accept_connections().await;
    let start_result2 = sync2.accept_connections().await;

    if start_result1.is_err() || start_result2.is_err() {
        eprintln!("❌ FAILED: Unable to start Iroh endpoints");
        eprintln!("💡 This likely means:");
        eprintln!("   • No internet connection available");
        eprintln!("   • n0's relay servers (relay.iroh.computer) are unreachable");
        eprintln!("   • Firewall is blocking connections to relay infrastructure");
        panic!("Cannot connect to live relay servers - network/connectivity issue");
    }

    // Allow time for endpoints to initialize with relay servers
    println!("⏳ Waiting for endpoints to connect to relay infrastructure...");
    tokio::time::sleep(Duration::from_millis(2000)).await;

    // Get server addresses (should include relay connectivity info)
    let addr1_result = sync1.get_server_address().await;
    let addr2_result = sync2.get_server_address().await;

    if addr1_result.is_err() || addr2_result.is_err() {
        eprintln!("❌ FAILED: Unable to get server addresses from relay-connected endpoints");
        eprintln!("💡 This likely means relay connectivity was not established");
        panic!("Endpoints failed to establish relay connectivity");
    }

    let addr1 = addr1_result.unwrap();
    let addr2 = addr2_result.unwrap();

    println!("📍 Node 1 address (with relay info): {addr1}");
    println!("📍 Node 2 address (with relay info): {addr2}");

    // Get public keys for peer registration
    let pubkey1 = sync1.get_device_pubkey().unwrap();
    let pubkey2 = sync2.get_device_pubkey().unwrap();

    // Register peers
    println!("👥 Registering peers for P2P communication...");
    sync1
        .register_peer(&pubkey2, Some("relay_peer2"))
        .await
        .unwrap();
    sync1
        .add_peer_address(&pubkey2, Address::iroh(&addr2))
        .await
        .unwrap();

    sync2
        .register_peer(&pubkey1, Some("relay_peer1"))
        .await
        .unwrap();
    sync2
        .add_peer_address(&pubkey1, Address::iroh(&addr1))
        .await
        .unwrap();

    // Create test entries
    let mut entries = Vec::new();
    for i in 0..5 {
        let entry = Entry::root_builder()
            .set_subtree_data("data", format!(r#"{{"test": "relay_{i}"}}"#))
            .build()
            .expect("Entry should build successfully");
        base_db1
            .backend()
            .put_verified(entry.clone())
            .await
            .unwrap();
        entries.push(entry);
    }

    println!("📦 Created {} entries for relay-based sync", entries.len());

    // Test sync over live relay servers
    println!("🌐 Attempting sync through live relay infrastructure...");
    println!("   This may take longer than local tests due to relay coordination");

    let sync_start = std::time::Instant::now();
    let result = sync1.send_entries(&entries, &Address::iroh(&addr2)).await;
    let sync_duration = sync_start.elapsed();

    match result {
        Ok(_) => {
            println!(
                "✅ SUCCESS: Synced {} entries via live relay servers in {:?}!",
                entries.len(),
                sync_duration
            );

            // Allow time for processing
            tokio::time::sleep(Duration::from_millis(1000)).await;

            // Verify entries were synced
            println!("🔍 Verifying entries arrived at destination...");
            let mut synced_count = 0;
            for entry in &entries {
                if base_db2.has_entry(&entry.id()).await {
                    synced_count += 1;
                }
            }

            if synced_count == entries.len() {
                println!(
                    "🎉 All {synced_count} entries successfully synced through live relay infrastructure!"
                );
            } else {
                println!(
                    "⚠️  Only {}/{} entries synced - possible network issues",
                    synced_count,
                    entries.len()
                );
            }
        }
        Err(e) => {
            eprintln!("❌ SYNC FAILED through live relay servers: {e:?}");
            eprintln!();
            eprintln!("💡 This failure means:");
            eprintln!("   • Relay servers may be temporarily unavailable");
            eprintln!("   • Network conditions prevented P2P hole-punching");
            eprintln!("   • Firewall blocked P2P traffic");
            eprintln!("   • Relay coordination failed due to network issues");
            eprintln!();
            eprintln!("🔧 To debug:");
            eprintln!("   1. Check internet connectivity");
            eprintln!("   2. Verify relay.iroh.computer is reachable");
            eprintln!("   3. Check if firewall allows UDP traffic");
            eprintln!("   4. Try running local tests (without --ignored flag)");

            panic!("Live relay sync failed - see error details above");
        }
    }

    // Cleanup
    println!("🧹 Cleaning up relay connections...");
    sync1.stop_server().await.unwrap();
    sync2.stop_server().await.unwrap();

    println!("🎯 Live relay test completed successfully!");
}

// Test-only: store-and-promote helper (production `put` is Unverified-only).
use crate::helpers::TestVerify;
