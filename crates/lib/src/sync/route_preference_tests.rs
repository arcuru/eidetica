//! Exercise the selectors without relying on real network or relay timing.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;

use super::{
    Address, DatabaseTicket, Sync, SyncError, SyncPeerInfo, TimeoutPhase,
    handler::{SyncHandler, SyncHandlerImpl},
    peer_manager::PeerManager,
    protocol::{RequestContext, SyncRequest, SyncResponse},
    transports::SyncTransport,
};
use crate::{
    Database, Error, Instance, NewAccount, Result,
    account::types::SyncSettings,
    auth::{AuthKey, Permission},
    backend::database::InMemory,
    crdt::Doc,
};

#[derive(Clone, Default)]
pub(super) struct RouteLog(Arc<Mutex<Vec<(&'static str, &'static str)>>>);

impl RouteLog {
    pub(super) fn take(&self) -> Vec<(&'static str, &'static str)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

pub(super) struct Fixture {
    pub(super) kind: &'static str,
    pub(super) log: RouteLog,
    pub(super) source: Arc<SyncHandlerImpl>,
    pub(super) down: Arc<AtomicBool>,
}

#[async_trait]
impl SyncTransport for Fixture {
    fn transport_type(&self) -> &'static str {
        self.kind
    }

    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == self.kind
    }

    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse> {
        let kind = match request {
            SyncRequest::Handshake(_) => "handshake",
            SyncRequest::SyncTree(_) => "tree",
            SyncRequest::SendEntries(_) => "push",
            SyncRequest::PassiveRead { .. } => {
                return Ok(SyncResponse::Error(
                    "passive read not supported by fixture".into(),
                ));
            }
        };
        self.log.0.lock().unwrap().push((self.kind, kind));
        if matches!(request, SyncRequest::Handshake(_)) {
            match address.address.as_str() {
                "refused" => return Ok(SyncResponse::Error("handshake refused".into())),
                "connect-timeout" => {
                    return Err(SyncError::Timeout {
                        phase: TimeoutPhase::Connect,
                        address: address.address.clone(),
                        elapsed: std::time::Duration::ZERO,
                    }
                    .into());
                }
                _ => {}
            }
            if self.down.load(Ordering::Relaxed) {
                return Err(SyncError::ConnectionFailed {
                    address: address.address.clone(),
                    reason: "fixture is down".into(),
                }
                .into());
            }
        }
        if kind == "tree" && address.address == "tree-refused" {
            return Ok(SyncResponse::Error("tree refused".into()));
        }
        // Push only needs an acknowledgement for these empty fixture batches.
        if kind == "push" {
            return Ok(SyncResponse::Ack);
        }
        Ok(self
            .source
            .handle_request(
                request,
                &RequestContext {
                    remote_address: Some(Address::new(self.kind, "caller")),
                    peer_pubkey: None,
                },
            )
            .await)
    }

    async fn start_server(&self, _: Arc<dyn SyncHandler>) -> Result<()> {
        unreachable!()
    }
    async fn stop_server(&self) -> Result<()> {
        unreachable!()
    }
    fn is_server_running(&self) -> bool {
        false
    }
    fn get_server_address(&self) -> Result<String> {
        Err(SyncError::ServerNotRunning.into())
    }
}

async fn source() -> Result<(Instance, Sync, Database)> {
    let (instance, mut owner) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("source"),
    )
    .await?;
    let sync = Sync::new(instance.clone()).await?;
    let key = owner.get_default_key()?;
    let tree = owner.create_database(Doc::new(), &key).await?;
    let txn = tree.new_transaction().await?;
    txn.get_settings()?
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await?;
    txn.commit().await?;
    owner
        .track_database(tree.root_id().clone(), &key, SyncSettings::enabled())
        .await?;
    sync.sync_account(owner.login_id(), owner.account().id())
        .await?;
    Ok((instance, sync, tree))
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn v1_blob_hints_cannot_authorize_http_or_widen_provider_window()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::{sync::atomic::AtomicUsize, time::Duration};

    use axum::{Router, http::StatusCode, routing::post};
    use tokio::{net::TcpListener, sync::watch, time::timeout};

    use super::{peer_manager::TREES_SUBTREE, transports::http::HttpTransport};
    use crate::{
        DatabaseKey, ID, PrivateKey,
        crdt::doc::path,
        service::read_v1::{ReadClient, ReadError, ReadServer},
        store::DocStore,
    };

    async fn probe() -> (Address, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::http(listener.local_addr().unwrap().to_string());
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let range_count = hits.clone();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route(
                        "/api/v0/blob/has",
                        post(move || async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            r#"{"available":[false]}"#
                        }),
                    )
                    .route(
                        "/api/v0/blob",
                        post(move || async move {
                            range_count.fetch_add(1, Ordering::Relaxed);
                            (StatusCode::NOT_FOUND, [("x-eidetica-blob", "0")])
                        }),
                    ),
            )
            .await
            .unwrap();
        });
        (address, hits, task)
    }

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("route-admin"),
    )
    .await?;
    let key = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let root = db.root_id();
    instance.enable_sync().await?;
    let sync = instance.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder())
        .await?;
    let (denied_addr, denied_hits, denied_task) = probe().await;
    let (allowed_addr, allowed_hits, allowed_task) = probe().await;
    let unconfigured = PrivateKey::generate().public_key();
    sync.register_peer(&unconfigured, None).await?;
    sync.add_tree_sync(&unconfigured, root).await?;
    let txn = sync.sync_tree.new_transaction().await?;
    // Mimic an existing learned address without the daemon's outbound marker.
    PeerManager::new(&txn)
        .add_address(&unconfigured, denied_addr.clone())
        .await?;
    txn.commit().await?;
    let mut allowed = Vec::new();
    for _ in 0..Sync::MAX_BLOB_PROVIDERS {
        let peer = PrivateKey::generate().public_key();
        sync.register_peer(&peer, None).await?;
        sync.add_tree_sync(&peer, root).await?;
        sync.add_peer_address(&peer, allowed_addr.clone()).await?;
        allowed.push(peer);
    }
    let outside_window = PrivateKey::generate().public_key();
    sync.register_peer(&outside_window, None).await?;
    sync.add_tree_sync(&outside_window, root).await?;
    sync.add_peer_address(&outside_window, denied_addr).await?;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path).await?;
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await?;
    let cids = [ID::from_bytes(b"missing")];
    let hints = [unconfigured.into(), outside_window.clone().into()];
    assert_eq!(
        timeout(
            Duration::from_secs(20),
            client.database_blob_availability(&key, root, &cids, &hints)
        )
        .await??,
        [false]
    );
    assert_eq!(
        allowed_hits.load(Ordering::Relaxed),
        Sync::MAX_BLOB_PROVIDERS
    );
    assert_eq!(denied_hits.load(Ordering::Relaxed), 0);

    // The scan can now see just one eligible peer, with another beyond the
    // candidate scan cap. Its definitive no is not a conclusive round.
    let txn = sync.sync_tree.new_transaction().await?;
    let trees = txn.get_store::<DocStore>(TREES_SUBTREE).await?;
    let mut sparse = vec!["invalid key".to_owned(); 255];
    sparse.extend([allowed[0].to_string(), outside_window.to_string()]);
    trees
        .set_path(
            path!(&root.to_string(), "peer_pubkeys"),
            serde_json::to_string(&sparse)?,
        )
        .await?;
    txn.commit().await?;
    assert!(matches!(
        client.database_blob_availability(&key, root, &cids, &hints).await,
        Err(ReadError::BlobAvailabilityUnavailable { answered: 1, failures }) if failures.had_no_providers()
    ));
    assert!(matches!(
        client.fetch_blob_range_with_hints(&key, root, &cids[0], 0..1, &hints).await,
        Err(ReadError::BlobUnavailable { attempt, .. }) if attempt.providers == 1 && attempt.absent == 1
    ));
    assert_eq!(
        allowed_hits.load(Ordering::Relaxed),
        Sync::MAX_BLOB_PROVIDERS + 2
    );
    assert_eq!(denied_hits.load(Ordering::Relaxed), 0);
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    denied_task.abort();
    allowed_task.abort();
    Ok(())
}

#[tokio::test]
async fn route_preference_ticket_and_known_peer_pull() -> Result<()> {
    let (source, source_sync, tree) = source().await?;
    let peer = source.id();
    let handler = Arc::new(SyncHandlerImpl::new(
        source.clone(),
        source_sync.sync_tree_root_id().clone(),
    ));
    let (client, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("recipient"),
    )
    .await?;
    let sync = Sync::new(client.clone()).await?;
    let log = RouteLog::default();
    let down = Arc::new(AtomicBool::new(false));
    for kind in ["http", "iroh"] {
        sync.add_transport(
            kind,
            Box::new(Fixture {
                kind,
                log: log.clone(),
                source: Arc::clone(&handler),
                down: if kind == "iroh" {
                    Arc::clone(&down)
                } else {
                    Arc::default()
                },
            }),
        )
        .await?;
    }

    let http = Address::new("http", "peer");
    let iroh = Address::new("iroh", "peer");
    let tree = tree.root_id();
    let ticket = DatabaseTicket::with_addresses(tree.clone(), vec![http.clone(), iroh.clone()]);
    sync.sync_with_ticket(&ticket).await?;
    assert!(client.has_entry(tree).await);
    assert_eq!(log.take(), [("iroh", "handshake"), ("iroh", "tree")]);
    let (bootstrap, answered, _) = sync.prepare_ticket_bootstrap(&ticket).await?;
    assert_eq!((bootstrap, answered), (iroh.clone(), peer.clone()));
    assert_eq!(log.take(), [("iroh", "handshake")]);

    // The ticket's HTTP alternative was not dialed but has durable provenance.
    down.store(true, Ordering::Relaxed);
    sync.sync_tree_with_peer(&peer, tree).await?;
    assert_eq!(
        log.take(),
        [
            ("iroh", "handshake"),
            ("http", "handshake"),
            ("http", "tree")
        ]
    );

    assert!(sync.remove_peer_address(&peer, &http).await?);
    let txn = sync.sync_tree.new_transaction().await?;
    PeerManager::new(&txn)
        .add_address(&peer, http.clone())
        .await?;
    txn.commit().await?;
    assert!(sync.get_peer_addresses(&peer, None).await?.contains(&http));
    let err = sync.sync_tree_with_peer(&peer, tree).await.unwrap_err();
    assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::ConnectionFailed { .. })));
    assert_eq!(log.take(), [("iroh", "handshake")]);

    // Explicitly re-adding a mixed-list address opts it in without duplication.
    assert!(sync.remove_peer_address(&peer, &iroh).await?);
    assert!(sync.blob_providers(tree).await?.providers.is_empty());
    let other = crate::auth::crypto::generate_keypair().1;
    sync.register_peer(&other, None).await?;
    sync.add_tree_sync(&other, tree).await?;
    sync.add_peer_address(&other, http.clone()).await?;
    let providers = sync.blob_providers(tree).await?.providers;
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].id.public_key(), &other);
    assert_eq!(providers[0].addresses, std::slice::from_ref(&http));
    sync.register_sync_peer(SyncPeerInfo {
        peer_pubkey: peer.clone(),
        tree_id: tree.clone(),
        addresses: vec![http.clone(), Address::new("iroh", "connect-timeout")],
        auth: None,
        display_name: None,
    })
    .await?;
    assert!(
        sync.blob_providers(tree)
            .await?
            .providers
            .iter()
            .any(|info| { info.id.public_key() == &peer && info.addresses.contains(&http) })
    );
    sync.sync_tree_with_peer(&peer, tree).await?;
    assert_eq!(
        log.take(),
        [
            ("iroh", "handshake"),
            ("http", "handshake"),
            ("http", "tree")
        ]
    );

    // A non-connect failure in the same tier must not be masked by a connect timeout.
    let timed_out = Address::new("iroh", "connect-timeout");
    assert!(sync.remove_peer_address(&peer, &timed_out).await?);
    sync.add_peer_address(&peer, Address::new("iroh", "refused"))
        .await?;
    sync.add_peer_address(&peer, timed_out).await?;
    let error = sync.sync_tree_with_peer(&peer, tree).await.unwrap_err();
    assert!(
        matches!(error, Error::Sync(e) if matches!(*e, SyncError::HandshakeFailed(ref reason) if reason == "handshake refused"))
    );
    assert_eq!(log.take(), [("iroh", "handshake"), ("iroh", "handshake")]);

    // Explicit APIs use their exact route despite stored Iroh alternatives.
    sync.sync_with_peer(&http, Some(tree)).await?;
    assert_eq!(log.take(), [("http", "handshake"), ("http", "tree")]);

    down.store(false, Ordering::Relaxed);
    let ticket = DatabaseTicket::with_addresses(
        tree.clone(),
        vec![http, Address::new("iroh", "tree-refused")],
    );
    let err = sync.sync_with_ticket(&ticket).await.unwrap_err();
    assert!(
        matches!(&err, Error::Sync(e) if matches!(e.as_ref(), SyncError::SyncProtocolError(message) if message == "Sync error: tree refused")),
        "{err:?}"
    );
    assert_eq!(log.take(), [("iroh", "handshake"), ("iroh", "tree")]);
    Ok(())
}
