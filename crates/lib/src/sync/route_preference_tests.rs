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

    // A one-off recovery can use a learned route without opting it in.
    let configured = Address::http("configured");
    sync.add_peer_address(&peer, configured.clone()).await?;
    let addresses = sync.get_peer_addresses(&peer, None).await?;
    let outbound = async || {
        let txn = sync.sync_tree.new_transaction().await?;
        PeerManager::new(&txn).outbound_addresses(&peer).await
    };
    let eligible = outbound().await?;
    assert!(eligible.contains(&configured));
    assert!(!eligible.contains(&http));

    sync.sync_tree_with_peer_over_http_as(&peer, &http.address, tree, None)
        .await?;
    assert_eq!(log.take(), [("http", "handshake"), ("http", "tree")]);
    assert_eq!(sync.get_peer_addresses(&peer, None).await?, addresses);
    assert_eq!(outbound().await?, eligible);

    let err = sync
        .sync_tree_with_peer_over_http_as(&peer, "tree-refused", tree, None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::SyncProtocolError(_))));
    assert_eq!(log.take(), [("http", "handshake"), ("http", "tree")]);
    assert_eq!(sync.get_peer_addresses(&peer, None).await?, addresses);
    assert_eq!(outbound().await?, eligible);

    let err = sync
        .sync_tree_with_peer_over_http_as(&client.id(), &http.address, tree, None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Sync(e) if matches!(*e, SyncError::HandshakeFailed(_))));
    assert_eq!(log.take(), [("http", "handshake")]);
    assert_eq!(outbound().await?, eligible);
    assert!(sync.remove_peer_address(&peer, &configured).await?);

    // Explicitly re-adding a mixed-list address opts it in without duplication.
    assert!(sync.remove_peer_address(&peer, &iroh).await?);
    sync.register_sync_peer(SyncPeerInfo {
        peer_pubkey: peer.clone(),
        tree_id: tree.clone(),
        addresses: vec![http.clone(), Address::new("iroh", "connect-timeout")],
        auth: None,
        display_name: None,
    })
    .await?;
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
