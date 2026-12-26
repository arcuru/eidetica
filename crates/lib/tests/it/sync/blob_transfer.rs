//! Actual network bytes through Database reads, including explicit daemon callers.
//! The backend factory is matrix-aware; daemon cases additionally connect over a
//! real Unix socket. TEST_BACKEND=service alone is not a daemon-transfer test.

use std::{
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use eidetica::{
    Database, FixedClock, GcOptions, Instance, NewAccount, Result,
    account::AccountSession,
    auth::crypto::{PublicKey, generate_keypair},
    backend::BackendError,
    crdt::{Doc, doc::path},
    entry::ID,
    store::DocStore,
    sync::{
        Sync, SyncError,
        handler::{SyncHandler, SyncHandlerImpl},
        peer_types::Address,
        protocol::{RequestContext, SyncRequest, SyncResponse},
        transports::{SyncTransport, http::HttpTransport, iroh::IrohTransport},
    },
};
use tokio::{net::TcpListener, task::JoinHandle};

use crate::helpers::test_backend;

const WAIT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug)]
enum Transport {
    Http,
    Iroh,
}

impl Transport {
    fn build(self) -> Box<dyn SyncTransport> {
        match self {
            Self::Http => Box::new(
                HttpTransport::builder()
                    .bind("127.0.0.1:0")
                    .build_sync()
                    .unwrap(),
            ),
            Self::Iroh => Box::new(
                IrohTransport::builder()
                    .loopback_for_tests(0)
                    .build()
                    .unwrap(),
            ),
        }
    }
    fn address(self, address: String) -> Address {
        match self {
            Self::Http => Address::http(address),
            Self::Iroh => Address::iroh(address),
        }
    }
}

struct Node {
    instance: Instance,
    account: AccountSession,
    sync: Arc<Sync>,
    address: Address,
}

impl Node {
    async fn new(name: &str, transport: Transport) -> Self {
        let (instance, account) =
            Instance::create_backend(test_backend().await, NewAccount::passwordless(name))
                .await
                .unwrap();
        instance.enable_sync().await.unwrap();
        let sync = instance.sync().unwrap();
        match transport {
            Transport::Http => sync
                .register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
                .await
                .unwrap(),
            Transport::Iroh => sync
                .register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
                .await
                .unwrap(),
        }
        sync.accept_connections().await.unwrap();
        let address = transport.address(sync.get_server_address().await.unwrap());
        Self {
            instance,
            account,
            sync,
            address,
        }
    }
    async fn database(&mut self) -> Database {
        let key = self.account.get_default_key().unwrap();
        self.account
            .create_database(Doc::new(), &key)
            .await
            .unwrap()
    }
    fn pubkey(&self) -> PublicKey {
        self.sync.get_device_pubkey().unwrap()
    }
}

async fn link(sync: &Sync, peer: &PublicKey, address: Address, database: Option<&ID>) {
    sync.register_peer(peer, None).await.unwrap();
    sync.add_peer_address(peer, address).await.unwrap();
    if let Some(database) = database {
        sync.add_tree_sync(peer, database).await.unwrap();
    }
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn v1_blob_range_preserves_stall_fallback_and_round_outcome() {
    use eidetica::{
        DatabaseKey,
        service::read_v1::{ReadClient, ReadError, ReadServer},
    };
    use tokio::{
        sync::{mpsc, watch},
        time::{advance, pause, resume, timeout},
    };

    struct Stall(mpsc::UnboundedSender<String>);

    #[async_trait]
    impl SyncTransport for Stall {
        fn transport_type(&self) -> &'static str {
            "stall"
        }

        fn can_handle_address(&self, address: &Address) -> bool {
            address.transport_type == self.transport_type()
        }

        async fn fetch_blob_range(
            &self,
            address: &Address,
            _: &ID,
            _: Range<u64>,
        ) -> Result<Option<Vec<u8>>> {
            self.0.send(address.address.clone()).unwrap();
            std::future::pending().await
        }

        async fn query_blobs(&self, address: &Address, _: &[ID]) -> Result<Vec<bool>> {
            self.0.send(address.address.clone()).unwrap();
            std::future::pending().await
        }

        async fn start_server(&self, _: Arc<dyn SyncHandler>) -> Result<()> {
            unreachable!()
        }

        async fn stop_server(&self) -> Result<()> {
            Ok(())
        }

        async fn send_request(&self, _: &Address, _: &SyncRequest) -> Result<SyncResponse> {
            Ok(SyncResponse::Ack)
        }

        fn is_server_running(&self) -> bool {
            false
        }

        fn get_server_address(&self) -> Result<String> {
            unreachable!()
        }
    }

    let receiver = Node::new("receiver", Transport::Http).await;
    let holder = Node::new("holder", Transport::Http).await;
    let signer = DatabaseKey::new(eidetica::PrivateKey::generate());
    let database = Database::create(&receiver.instance, signer.clone(), Doc::new())
        .await
        .unwrap();
    let mut settings = Doc::new();
    settings.set("name", "all routes stall");
    let stalled = Database::create(&receiver.instance, signer.clone(), settings)
        .await
        .unwrap();
    let (started, mut starts) = mpsc::unbounded_channel();
    receiver
        .sync
        .add_transport("stall", Box::new(Stall(started)))
        .await
        .unwrap();
    let bytes = b"verified after fallback".to_vec();
    let cid = holder.instance.put_blob(bytes.clone()).await.unwrap();
    link(
        &receiver.sync,
        &holder.pubkey(),
        Address::new("stall", "before-holder"),
        Some(database.root_id()),
    )
    .await;
    receiver
        .sync
        .add_peer_address(&holder.pubkey(), holder.address.clone())
        .await
        .unwrap();
    let peer = generate_keypair().1;
    link(
        &receiver.sync,
        &peer,
        Address::new("stall", "first"),
        Some(stalled.root_id()),
    )
    .await;
    for route in ["second", "past-round-deadline"] {
        receiver
            .sync
            .add_peer_address(&peer, Address::new("stall", route))
            .await
            .unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(receiver.instance.clone(), &path)
        .await
        .unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await.unwrap();
    for (db, routes) in [
        (&database, &["before-holder"][..]),
        (&stalled, &["first", "second"][..]),
    ] {
        let (sdk, key, root, requested) = (
            client.clone(),
            signer.clone(),
            db.root_id().clone(),
            cid.clone(),
        );
        let fetch = tokio::spawn(async move {
            sdk.fetch_blob_range(&key, &root, &requested, 0..u64::MAX)
                .await
        });
        for &route in routes {
            assert_eq!(
                timeout(WAIT, starts.recv()).await.unwrap().as_deref(),
                Some(route)
            );
            // Jump only after the transport starts; don't auto-advance the
            // local socket's handshake or the live HTTP fallback.
            pause();
            advance(Duration::from_secs(61)).await;
            resume();
        }
        let result = timeout(WAIT, fetch).await.unwrap().unwrap();
        if routes.len() == 1 {
            assert_eq!(result.unwrap(), Some(bytes.clone()));
        } else {
            assert!(
                matches!(result, Err(ReadError::BlobUnavailable { cid: failed, attempt })
                if failed == cid && attempt.providers == 1 && attempt.stalled == 1)
            );
            assert!(starts.try_recv().is_err(), "no route after round expiry");
        }
    }
    // The range cases advanced this connection's clock by 183 seconds.
    // Use a fresh one so the query cases don't also test its 300s age limit.
    drop(client);
    let client = ReadClient::connect(&path).await.unwrap();
    for (db, routes) in [
        (&database, &["before-holder"][..]),
        (&stalled, &["first", "second"][..]),
    ] {
        let (sdk, key, root, requested) = (
            client.clone(),
            signer.clone(),
            db.root_id().clone(),
            cid.clone(),
        );
        let query = tokio::spawn(async move {
            sdk.database_blob_availability(&key, &root, &[requested], &[])
                .await
        });
        for &route in routes {
            assert_eq!(
                timeout(WAIT, starts.recv()).await.unwrap().as_deref(),
                Some(route)
            );
            pause();
            advance(Duration::from_secs(61)).await;
            resume();
        }
        let result = timeout(WAIT, query).await.unwrap().unwrap();
        if routes.len() == 1 {
            assert_eq!(result.unwrap(), [true]);
        } else {
            assert!(
                matches!(result, Err(ReadError::BlobAvailabilityUnavailable { answered: 0, failures })
                if failures.providers == 1 && failures.stalled == 1),
                "{result:?}"
            );
            assert!(starts.try_recv().is_err(), "no query after round expiry");
        }
    }
    drop((client, stop));
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn v1_blob_range_uses_associated_peers_and_never_publishes() {
    use eidetica::{
        DatabaseKey,
        service::read_v1::{ReadClient, ReadError, ReadServer},
    };
    use tokio::{sync::watch, time::timeout};

    let receiver = Node::new("receiver", Transport::Http).await;
    let holder = Node::new("holder", Transport::Http).await;
    let signer = DatabaseKey::new(eidetica::PrivateKey::generate());
    let database = Database::create(&receiver.instance, signer.clone(), Doc::new())
        .await
        .unwrap();
    let root = database.root_id();
    let bytes = b"only held by the peer".to_vec();
    let cid = holder.instance.put_blob(bytes.clone()).await.unwrap();
    let refused_route = fake_peer(StatusCode::SERVICE_UNAVAILABLE, Vec::new()).await;
    link(
        &receiver.sync,
        &holder.pubkey(),
        Address::new("unsupported", "opaque"),
        None,
    )
    .await;
    receiver
        .sync
        .add_peer_address(&holder.pubkey(), refused_route.address.clone())
        .await
        .unwrap();
    receiver
        .sync
        .add_peer_address(&holder.pubkey(), holder.address.clone())
        .await
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(receiver.instance.clone(), &path)
        .await
        .unwrap();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await.unwrap();
    let fetch = async |cid: &ID, range| {
        timeout(WAIT, client.fetch_blob_range(&signer, root, cid, range))
            .await
            .unwrap()
    };
    assert!(
        matches!(fetch(&cid, 0..u64::MAX).await, Err(ReadError::BlobUnavailable { cid: failed, attempt }) if failed == cid && attempt.had_no_providers())
    );
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    let absent_key = generate_keypair().1;
    link(
        &receiver.sync,
        &absent_key,
        absent.address.clone(),
        Some(root),
    )
    .await;
    assert_eq!(
        fetch(&cid, 0..u64::MAX).await.unwrap(),
        None,
        "unassociated holder cannot satisfy a read"
    );
    assert_eq!(refused_route.hits.load(Ordering::SeqCst), 0);

    receiver
        .sync
        .add_tree_sync(&holder.pubkey(), root)
        .await
        .unwrap();
    assert_eq!(fetch(&cid, 0..u64::MAX).await.unwrap(), Some(bytes.clone()));
    assert_eq!(
        refused_route.hits.load(Ordering::SeqCst),
        1,
        "verified bytes used the fallback address"
    );
    assert_eq!(fetch(&cid, 3..6).await.unwrap(), Some(bytes[3..6].to_vec()));
    assert_eq!(fetch(&cid, 100..105).await.unwrap(), Some(Vec::new()));
    assert_eq!(fetch(&cid, 3..3).await.unwrap(), Some(Vec::new()));
    let empty = holder.instance.put_blob(Vec::new()).await.unwrap();
    assert_eq!(fetch(&empty, 0..u64::MAX).await.unwrap(), Some(Vec::new()));
    assert!(receiver.instance.get_blob(&cid).await.unwrap().is_none());
    assert!(receiver.instance.get_blob(&empty).await.unwrap().is_none());

    let corrupt = fake_peer(StatusCode::OK, vec![0xAB; 4096]).await;
    for address in [corrupt.address.clone(), unreachable().await] {
        link(&receiver.sync, &generate_keypair().1, address, Some(root)).await;
    }
    let missing = ID::from_bytes(b"missing blob");
    let Err(ReadError::BlobUnavailable {
        cid: failed,
        attempt,
    }) = fetch(&missing, 0..5).await
    else {
        panic!("mixed failure cannot be a negative answer");
    };
    assert_eq!(failed, missing);
    assert_eq!(
        (
            attempt.providers,
            attempt.absent,
            attempt.invalid,
            attempt.unreachable
        ),
        (4, 2, 1, 1)
    );

    // One eligible peer answers absent, but the bounded route scan cannot
    // complete. The SDK must preserve the typed failure, not return None.
    let mut entries = vec!["not a peer key".to_string(); 255];
    entries.extend([absent_key.to_string(), "uninspected".into()]);
    let txn = receiver.sync.sync_tree().new_transaction().await.unwrap();
    txn.get_store::<DocStore>("trees")
        .await
        .unwrap()
        .set_path(
            path!(root.to_string(), "peer_pubkeys"),
            serde_json::to_string(&entries).unwrap(),
        )
        .await
        .unwrap();
    txn.commit().await.unwrap();
    assert!(matches!(
        fetch(&missing, 0..5).await,
        Err(ReadError::BlobUnavailable { cid, attempt })
            if cid == missing && attempt.absent_from_all_queried()
    ));

    drop((client, stop));
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn v1_blob_hints_prefer_eligible_peers_and_keep_unhinted_fallback() {
    use eidetica::{
        DatabaseKey, PrivateKey,
        service::read_v1::{MAX_BLOB_PEER_HINTS, ReadClient, ReadError, ReadServer},
        sync::{PeerId, PeerStatus},
    };
    use tokio::{sync::watch, time::timeout};

    let receiver = Node::new("receiver", Transport::Http).await;
    let holder = Node::new("holder", Transport::Http).await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&receiver.instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let mut settings = Doc::new();
    settings.set("name", "another database");
    let other = Database::create(&receiver.instance, owner.clone(), settings)
        .await
        .unwrap();
    let root = db.root_id();
    let cid = holder
        .instance
        .put_blob(b"peer bytes".to_vec())
        .await
        .unwrap();
    let local = receiver
        .instance
        .put_blob(b"local bytes".to_vec())
        .await
        .unwrap();
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    let absent_pk = generate_keypair().1;
    // This candidate would be tried first in an ordinary round.
    link(
        &receiver.sync,
        &absent_pk,
        absent.address.clone(),
        Some(root),
    )
    .await;
    link(
        &receiver.sync,
        &holder.pubkey(),
        holder.address.clone(),
        Some(root),
    )
    .await;

    let denied = fake_peer(StatusCode::OK, Vec::new()).await;
    let blocked = generate_keypair().1;
    let other_peer = generate_keypair().1;
    let no_route = generate_keypair().1;
    link(&receiver.sync, &blocked, denied.address.clone(), Some(root)).await;
    receiver
        .sync
        .update_peer_status(&blocked, PeerStatus::Blocked)
        .await
        .unwrap();
    link(
        &receiver.sync,
        &other_peer,
        denied.address.clone(),
        Some(other.root_id()),
    )
    .await;
    link(
        &receiver.sync,
        &no_route,
        denied.address.clone(),
        Some(root),
    )
    .await;
    receiver
        .sync
        .remove_peer_address(&no_route, &denied.address)
        .await
        .unwrap();
    let holder_hint = PeerId::new(holder.pubkey());
    let hints = [
        blocked.into(),
        other_peer.into(),
        no_route.into(),
        generate_keypair().1.into(),
        holder_hint.clone(),
    ];

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(receiver.instance.clone(), &path)
        .await
        .unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await.unwrap();

    let check = async {
        assert_eq!(
            client
                .fetch_blob_range(&owner, root, &cid, 0..4)
                .await
                .unwrap(),
            Some(b"peer".to_vec())
        );
        assert_eq!(absent.hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            client
                .fetch_blob_range_with_hints(&owner, root, &cid, 0..4, &hints)
                .await
                .unwrap(),
            Some(b"peer".to_vec())
        );
        assert_eq!(
            client
                .fetch_blob_range_with_hints(&owner, root, &cid, 200..201, &hints)
                .await
                .unwrap(),
            Some(vec![])
        );
        assert_eq!(
            client
                .fetch_blob_range_with_hints(
                    &owner,
                    root,
                    &local,
                    0..5,
                    &[absent_pk.clone().into()]
                )
                .await
                .unwrap(),
            Some(b"local".to_vec())
        );
        assert_eq!(
            absent.hits.load(Ordering::SeqCst),
            1,
            "preferred peer and local hit bypass first peer"
        );
        assert_eq!(
            client
                .fetch_blob_range_with_hints(&owner, root, &cid, 0..4, &[absent_pk.into()])
                .await
                .unwrap(),
            Some(b"peer".to_vec())
        );
        assert_eq!(
            absent.hits.load(Ordering::SeqCst),
            2,
            "an unhinted peer still provides verified bytes"
        );
        assert_eq!(
            client
                .database_blob_availability(&owner, root, std::slice::from_ref(&cid), &hints)
                .await
                .unwrap(),
            [true]
        );
        assert_eq!(
            absent.hits.load(Ordering::SeqCst),
            2,
            "preferred affirmative resolves the whole batch"
        );

        let cids = [cid.clone()];
        let stranger = DatabaseKey::new(PrivateKey::generate());
        for (key, root) in [
            (&stranger, root),
            (&owner, &ID::from_dagcbor_bytes(b"no such database")),
        ] {
            assert!(matches!(
                client
                    .database_blob_availability(key, root, &cids, &[])
                    .await,
                Err(ReadError::Denied)
            ));
            assert!(matches!(
                client
                    .fetch_blob_range_with_hints(key, root, &cid, 0..1, &hints)
                    .await,
                Err(ReadError::Denied)
            ));
        }
        assert!(matches!(
            client
                .database_blob_availability(
                    &owner,
                    root,
                    &cids,
                    &vec![holder_hint; MAX_BLOB_PEER_HINTS + 1]
                )
                .await,
            Err(ReadError::LocalLimit)
        ));
        assert_eq!(
            absent.hits.load(Ordering::SeqCst),
            2,
            "authorization precedes provider work"
        );
        assert_eq!(
            denied.hits.load(Ordering::SeqCst),
            0,
            "other-Database, no-route and blocked peers receive no traffic"
        );
        assert!(receiver.instance.get_blob(&cid).await.unwrap().is_none());
    };
    timeout(WAIT, check).await.unwrap();

    drop((client, stop));
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn v1_blob_availability_preserves_positions_and_never_invents_negatives() {
    use eidetica::{
        DatabaseKey, PrivateKey,
        blob::MAX_BLOB_AVAILABILITY_BATCH,
        service::read_v1::{ReadClient, ReadError, ReadServer},
    };
    use tokio::{sync::watch, time::timeout};

    let receiver = Node::new("receiver", Transport::Http).await;
    let holder = Node::new("holder", Transport::Http).await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&receiver.instance, owner.clone(), Doc::new())
        .await
        .unwrap();
    let root = db.root_id();
    let held = holder
        .instance
        .put_blob(b"only peer has this".to_vec())
        .await
        .unwrap();
    let local = receiver
        .instance
        .put_blob(b"only daemon has this".to_vec())
        .await
        .unwrap();
    let cids = [local.clone(), held.clone(), local, held.clone()];
    let hint = [holder.pubkey().into()];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(receiver.instance.clone(), &path)
        .await
        .unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await.unwrap();
    let availability = async |cids: &[ID]| {
        timeout(
            WAIT,
            client.database_blob_availability(&owner, root, cids, &hint),
        )
        .await
        .unwrap()
    };
    assert!(
        matches!(availability(&cids).await, Err(ReadError::BlobAvailabilityUnavailable { answered: 0, failures }) if failures.had_no_providers())
    );
    link(
        &receiver.sync,
        &holder.pubkey(),
        holder.address.clone(),
        Some(root),
    )
    .await;
    assert_eq!(
        availability(&cids).await.unwrap(),
        [false, true, false, true]
    );
    assert_eq!(
        availability(&vec![held.clone(); MAX_BLOB_AVAILABILITY_BATCH])
            .await
            .unwrap(),
        vec![true; MAX_BLOB_AVAILABILITY_BATCH]
    );
    assert!(matches!(
        availability(&vec![held.clone(); MAX_BLOB_AVAILABILITY_BATCH + 1]).await,
        Err(ReadError::LocalLimit)
    ));
    assert!(matches!(
        availability(&[]).await,
        Err(ReadError::InvalidData(_))
    ));

    let wrong_count = fake_peer(StatusCode::OK, br#"{"available":[false]}"#.to_vec()).await;
    link(
        &receiver.sync,
        &generate_keypair().1,
        wrong_count.address.clone(),
        Some(root),
    )
    .await;
    link(
        &receiver.sync,
        &generate_keypair().1,
        unreachable().await,
        Some(root),
    )
    .await;
    let Err(ReadError::BlobAvailabilityUnavailable { answered, failures }) =
        availability(&cids).await
    else {
        panic!("unresolved positions must not become negative answers");
    };
    assert_eq!(
        (
            answered,
            failures.providers,
            failures.invalid,
            failures.unreachable,
            failures.absent
        ),
        (1, 2, 1, 1, 0)
    );
    assert_eq!(
        wrong_count.hits.load(Ordering::SeqCst),
        1,
        "one batch, not one RPC per CID"
    );
    assert_eq!(availability(&[held]).await.unwrap(), [true]);
    assert_eq!(wrong_count.hits.load(Ordering::SeqCst), 1);

    drop((client, stop));
    timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service"))]
struct Daemon {
    client: Instance,
    shutdown: tokio::sync::watch::Sender<()>,
    task: JoinHandle<Result<()>>,
    _dir: tempfile::TempDir,
}

#[cfg(all(unix, feature = "service"))]
impl Daemon {
    async fn connect(instance: &Instance) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("blob.sock");
        let service = eidetica::service::ServiceServer::bind(instance.clone(), socket.clone())
            .await
            .unwrap();
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        let client = Instance::connect(format!("unix://{}", socket.display()))
            .await
            .unwrap();
        Self {
            client,
            shutdown,
            task,
            _dir: dir,
        }
    }
    async fn stop(self) {
        drop(self.client);
        self.shutdown.send(()).unwrap();
        tokio::time::timeout(WAIT, self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

async fn disabled_sync(daemon: bool) {
    let (instance, mut account) =
        Instance::create_backend(test_backend().await, NewAccount::passwordless("receiver"))
            .await
            .unwrap();
    assert!(instance.sync().is_none());
    let key = account.get_default_key().unwrap();
    let database = account.create_database(Doc::new(), &key).await.unwrap();
    let cid = instance.put_blob(b"local bytes".to_vec()).await.unwrap();
    #[cfg(all(unix, feature = "service"))]
    let connected = if daemon {
        Some(Daemon::connect(&instance).await)
    } else {
        None
    };
    #[cfg(all(unix, feature = "service"))]
    let database = if let Some(remote) = &connected {
        remote
            .client
            .login_account("receiver", "")
            .await
            .unwrap()
            .open_database(database.root_id())
            .await
            .unwrap()
    } else {
        database
    };
    #[cfg(not(all(unix, feature = "service")))]
    assert!(!daemon);
    assert_eq!(
        database
            .get_blob_range(&cid, 0..5)
            .await
            .unwrap()
            .as_deref(),
        Some(b"local".as_slice())
    );
    let error = database
        .get_blob_range(&ID::from_bytes(b"missing"), 0..5)
        .await
        .unwrap_err();
    #[cfg(all(unix, feature = "service"))]
    if let Some(remote) = connected {
        remote.stop().await;
    }
    assert!(
        matches!(&error, eidetica::Error::Sync(e) if matches!(**e, SyncError::SyncNotEnabled)),
        "expected SyncNotEnabled, got {error:?}"
    );
}

#[tokio::test]
async fn blob_embedded_read_without_sync_keeps_local_hit_and_typed_miss() {
    disabled_sync(false).await;
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_daemon_read_without_sync_keeps_local_hit_and_typed_miss() {
    disabled_sync(true).await;
}

async fn transfer_scenario(transport: Transport, daemon: bool) {
    let mut holder = Node::new("holder", transport).await;
    if matches!(transport, Transport::Http) {
        holder.address = Address::http(format!("http://{}/", holder.address.address));
    }
    let mut receiver = Node::new("receiver", transport).await;
    let database = receiver.database().await;
    link(
        &receiver.sync,
        &holder.pubkey(),
        holder.address.clone(),
        Some(database.root_id()),
    )
    .await;
    // The holder has no relationship to this Database: named-CID reads have no DB auth.
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let cid = ID::from_bytes(&data);
    #[cfg(all(unix, feature = "service"))]
    let connected = if daemon {
        Some(Daemon::connect(&receiver.instance).await)
    } else {
        None
    };
    #[cfg(all(unix, feature = "service"))]
    let database = if let Some(remote) = &connected {
        remote
            .client
            .login_account("receiver", "")
            .await
            .unwrap()
            .open_database(database.root_id())
            .await
            .unwrap()
    } else {
        database
    };
    #[cfg(not(all(unix, feature = "service")))]
    assert!(!daemon);

    assert_eq!(database.get_blob_range(&cid, 0..10).await.unwrap(), None);
    holder.instance.put_blob(data.clone()).await.unwrap();
    let reversed = Range { start: 8, end: 4 };
    for range in [
        40_000..60_123,
        0..u64::MAX,
        100_000..100_200,
        3..3,
        reversed,
    ] {
        let start = range.start.min(data.len() as u64) as usize;
        let end = range.end.clamp(start as u64, data.len() as u64) as usize;
        assert_eq!(
            database
                .get_blob_range(&cid, range.clone())
                .await
                .unwrap()
                .as_deref(),
            Some(&data[start..end]),
            "{transport:?} daemon={daemon} range={range:?}"
        );
    }
    let empty = holder.instance.put_blob(Vec::new()).await.unwrap();
    assert_eq!(
        database.get_blob_range(&empty, 0..u64::MAX).await.unwrap(),
        Some(Vec::new())
    );
    // Neither whole nor partial explicit receive publishes or retains bytes.
    assert!(receiver.instance.get_blob(&cid).await.unwrap().is_none());
    #[cfg(all(unix, feature = "service"))]
    if let Some(remote) = &connected {
        assert!(remote.client.get_blob(&cid).await.unwrap().is_none());
    }
    assert_eq!(
        receiver
            .sync
            .query_blob_availability(
                &holder.address,
                &[ID::from_bytes(b"missing"), cid.clone(), cid.clone()]
            )
            .await
            .unwrap(),
        vec![false, true, true]
    );
    // Database reads remain usable independently of remote byte presence.
    let tx = database.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("key", "value")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    println!(
        "BLOB_BYTES transport={transport:?} caller={} backend={} whole=100000 range=20123 empty=0 persisted=false",
        if daemon { "daemon" } else { "embedded" },
        std::env::var("TEST_BACKEND").unwrap_or_else(|_| "inmemory".into())
    );
    #[cfg(all(unix, feature = "service"))]
    if let Some(remote) = connected {
        remote.stop().await;
    }
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_http_embedded_whole_and_range() {
    transfer_scenario(Transport::Http, false).await;
}
#[tokio::test]
async fn blob_iroh_embedded_whole_and_range() {
    transfer_scenario(Transport::Iroh, false).await;
}
#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_http_daemon_whole_and_range() {
    transfer_scenario(Transport::Http, true).await;
}
#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_iroh_daemon_whole_and_range() {
    transfer_scenario(Transport::Iroh, true).await;
}

struct FakePeer {
    address: Address,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Drop for FakePeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn fake_peer(status: StatusCode, body: Vec<u8>) -> FakePeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let handler = move || {
        let counter = counter.clone();
        let body = body.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            (status, [("x-eidetica-blob", "0")], body)
        }
    };
    let router = Router::new()
        .route("/api/v0/blob", post(handler.clone()))
        .route("/api/v0/blob/has", post(handler));
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    FakePeer {
        address,
        hits,
        task,
    }
}
async fn unreachable() -> Address {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    Address::http(listener.local_addr().unwrap().to_string())
}
fn attempt(error: eidetica::Error) -> eidetica::blob::BlobFetchAttempt {
    match error {
        eidetica::Error::Sync(e) => match *e {
            SyncError::BlobUnavailable { attempt, .. } => attempt,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn blob_peer_range_does_not_refresh_local_gc_grace() {
    let clock = Arc::new(FixedClock::new(1_000));
    let (instance, _account) = Instance::create_backend_with_clock(
        test_backend().await,
        clock.clone(),
        NewAccount::passwordless("holder"),
    )
    .await
    .unwrap();
    instance.enable_sync().await.unwrap();
    let handler = SyncHandlerImpl::new(
        instance.clone(),
        instance.sync().unwrap().sync_tree_root_id().clone(),
    );
    let peer = instance.put_blob(b"peer".to_vec()).await.unwrap();
    let local = instance.put_blob(b"local".to_vec()).await.unwrap();
    let gc = GcOptions::default();
    clock.advance(2 * gc.min_age_ms);

    let encoded = handler
        .serve_blob_range(&peer, 0..2)
        .await
        .unwrap()
        .unwrap();
    assert!(!encoded.is_empty());
    assert_eq!(
        instance.get_blob_range(&local, 0..2).await.unwrap(),
        Some(b"lo".to_vec())
    );

    let report = instance.gc_blobs(gc).await.unwrap();
    assert_eq!(report.evicted_count, 1);
    assert!(instance.get_blob_local(&peer).await.unwrap().is_none());
    assert!(instance.get_blob_local(&local).await.unwrap().is_some());
}

#[tokio::test]
async fn blob_database_peers_only_with_unrelated_positive_control_and_address_fallback() {
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    let holder = Node::new("holder", Transport::Http).await;
    let bytes = b"held by an unrelated provider".to_vec();
    let cid = holder.instance.put_blob(bytes.clone()).await.unwrap();
    let handler = SyncHandlerImpl::new(
        holder.instance.clone(),
        holder.sync.sync_tree_root_id().clone(),
    );
    let encoded = handler
        .serve_blob_range(&cid, 0..u64::MAX)
        .await
        .unwrap()
        .unwrap();
    let unrelated = fake_peer(StatusCode::OK, encoded).await;
    let unrelated_key = generate_keypair().1;
    link(
        &receiver.sync,
        &unrelated_key,
        unrelated.address.clone(),
        None,
    )
    .await;
    let summary = attempt(
        database
            .get_blob_range(&cid, 0..u64::MAX)
            .await
            .unwrap_err(),
    );
    assert!(summary.had_no_providers());
    assert_eq!(unrelated.hits.load(Ordering::SeqCst), 0);
    // A Database peer actually says absent, even though the unrelated peer holds X.
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    link(
        &receiver.sync,
        &generate_keypair().1,
        absent.address.clone(),
        Some(database.root_id()),
    )
    .await;
    assert!(
        database
            .get_blob_range(&cid, 0..u64::MAX)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        unrelated.hits.load(Ordering::SeqCst),
        0,
        "unrelated holder must not be queried"
    );
    // Positive control: after association, that same peer delivers real verified X.
    receiver
        .sync
        .add_tree_sync(&unrelated_key, database.root_id())
        .await
        .unwrap();
    assert_eq!(
        database.get_blob_range(&cid, 0..u64::MAX).await.unwrap(),
        Some(bytes)
    );
    assert_eq!(
        unrelated.hits.load(Ordering::SeqCst),
        1,
        "positive control must be queried"
    );
    // Same peer: unavailable transports must not consume the usable-route
    // budget. A refused usable address also falls back to the working route.
    let fallback_db = receiver.database().await;
    link(
        &receiver.sync,
        &holder.pubkey(),
        Address::new("unsupported", "opaque"),
        Some(fallback_db.root_id()),
    )
    .await;
    for i in 0..20 {
        receiver
            .sync
            .add_peer_address(
                &holder.pubkey(),
                Address::new("unsupported", format!("opaque-{i}")),
            )
            .await
            .unwrap();
    }
    receiver
        .sync
        .add_peer_address(&holder.pubkey(), unreachable().await)
        .await
        .unwrap();
    receiver
        .sync
        .add_peer_address(&holder.pubkey(), holder.address.clone())
        .await
        .unwrap();
    let bytes = b"address fallback reaches verified bytes".to_vec();
    let cid = holder.instance.put_blob(bytes.clone()).await.unwrap();
    assert_eq!(
        fallback_db.get_blob_range(&cid, 0..u64::MAX).await.unwrap(),
        Some(bytes)
    );
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_provider_preparation_cutoff_is_not_absence() {
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    let absent_key = generate_keypair().1;
    link(
        &receiver.sync,
        &absent_key,
        absent.address.clone(),
        Some(database.root_id()),
    )
    .await;
    let cid = ID::from_bytes(b"wanted");
    let root = database.root_id().to_string();

    // At exactly 256 stored entries, an actual negative from the only
    // eligible peer is definitive. Invalid keys must consume the scan budget.
    let mut entries = vec!["not a peer key".to_string(); 255];
    entries.push(absent_key.to_string());
    for truncated in [false, true] {
        if truncated {
            entries.push("uninspected".into());
        }
        let txn = receiver.sync.sync_tree().new_transaction().await.unwrap();
        txn.get_store::<DocStore>("trees")
            .await
            .unwrap()
            .set_path(
                path!(&root, "peer_pubkeys"),
                serde_json::to_string(&entries).unwrap(),
            )
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let answer = database.get_blob_range(&cid, 0..5).await;
        if truncated {
            let summary = attempt(answer.unwrap_err());
            assert_eq!((summary.providers, summary.absent), (1, 1));
        } else {
            assert_eq!(answer.unwrap(), None);
        }
    }
    assert_eq!(absent.hits.load(Ordering::SeqCst), 2);
    receiver.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_route_preparation_does_not_dial_past_raw_scan_limit() {
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    let key = generate_keypair().1;
    link(
        &receiver.sync,
        &key,
        absent.address.clone(),
        Some(database.root_id()),
    )
    .await;
    let other = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    link(
        &receiver.sync,
        &generate_keypair().1,
        other.address.clone(),
        Some(database.root_id()),
    )
    .await;
    // A configured route after the scan cap isn't tried. Unregistered
    // transports count toward that cap, as do unconfigured HTTP hints.
    for transport in ["unsupported", "http"] {
        let mut routes: Vec<_> = (0..256)
            .map(|n| Address::new(transport, format!("unused-{n}")))
            .collect();
        routes.push(absent.address.clone());
        let txn = receiver.sync.sync_tree().new_transaction().await.unwrap();
        txn.get_store::<DocStore>("peers")
            .await
            .unwrap()
            .set_path(
                path!(&key.to_string(), "addresses"),
                serde_json::to_string(&routes).unwrap(),
            )
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let answer = database
            .get_blob_range(&ID::from_bytes(b"wanted"), 0..5)
            .await;
        assert_eq!(absent.hits.load(Ordering::SeqCst), 0);
        let summary = attempt(answer.unwrap_err());
        let unsupported = u32::from(transport == "unsupported");
        assert_eq!(
            (summary.providers, summary.absent, summary.unsupported),
            (1 + unsupported, 1, unsupported)
        );
    }
    assert_eq!(other.hits.load(Ordering::SeqCst), 2);
    receiver.sync.stop_server().await.unwrap();
}

async fn failure_outcomes(daemon: bool) {
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    let corrupt = fake_peer(StatusCode::OK, vec![0xAB; 4096]).await;
    for address in [
        absent.address.clone(),
        corrupt.address.clone(),
        unreachable().await,
        Address::new("unknown", "x"),
    ] {
        link(
            &receiver.sync,
            &generate_keypair().1,
            address,
            Some(database.root_id()),
        )
        .await;
    }
    #[cfg(all(unix, feature = "service"))]
    let connected = if daemon {
        Some(Daemon::connect(&receiver.instance).await)
    } else {
        None
    };
    #[cfg(all(unix, feature = "service"))]
    let database = if let Some(remote) = &connected {
        remote
            .client
            .login_account("receiver", "")
            .await
            .unwrap()
            .open_database(database.root_id())
            .await
            .unwrap()
    } else {
        database
    };
    #[cfg(not(all(unix, feature = "service")))]
    assert!(!daemon);
    let summary = attempt(
        database
            .get_blob_range(&ID::from_bytes(b"valid cid"), 0..20)
            .await
            .unwrap_err(),
    );
    assert_eq!(
        (
            summary.providers,
            summary.absent,
            summary.invalid,
            summary.unreachable,
            summary.unsupported
        ),
        (4, 1, 1, 1, 1)
    );
    assert!(!summary.absent_from_all_queried());
    #[cfg(all(unix, feature = "service"))]
    if let Some(remote) = connected {
        remote.stop().await;
    }
    receiver.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_embedded_provider_failure_outcomes_are_not_absence() {
    failure_outcomes(false).await;
}
#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_daemon_provider_failure_outcomes_are_not_absence() {
    failure_outcomes(true).await;
}

/// Implements only the original request method, like a pre-blob handler.
struct SyncOnlyHandler(SyncHandlerImpl);

#[async_trait]
impl SyncHandler for SyncOnlyHandler {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        self.0.handle_request(request, context).await
    }
}

async fn unsupported_blob_handler(transport: Transport) {
    let holder = Node::new("holder", transport).await;
    let asker = Node::new("asker", transport).await;
    let sync_only = transport.build();
    sync_only
        .start_server(Arc::new(SyncOnlyHandler(SyncHandlerImpl::new(
            holder.instance.clone(),
            holder.sync.sync_tree_root_id().clone(),
        ))))
        .await
        .unwrap();
    let legacy = transport.address(sync_only.get_server_address().unwrap());
    let cid = ID::from_bytes(b"missing");
    let cids = std::slice::from_ref(&cid);
    // Both transports still support normal sync requests on this listener.
    assert_eq!(
        asker.sync.connect_to_peer(&legacy).await.unwrap(),
        holder.pubkey()
    );
    // A capable handler can distinguish explicit absence from failure.
    assert_eq!(
        asker
            .sync
            .fetch_blob_range_from_peer(&holder.address, &cid, 0..5)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        asker
            .sync
            .query_blob_availability(&holder.address, cids)
            .await
            .unwrap(),
        [false]
    );
    let range = asker
        .sync
        .fetch_blob_range_from_peer(&legacy, &cid, 0..5)
        .await;
    let availability = asker.sync.query_blob_availability(&legacy, cids).await;
    assert_eq!(
        asker.sync.connect_to_peer(&legacy).await.unwrap(),
        holder.pubkey()
    );
    sync_only.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
    asker.sync.stop_server().await.unwrap();
    assert!(
        matches!(&range, Err(eidetica::Error::Sync(e)) if matches!(**e, SyncError::Network(_)))
            && matches!(&availability, Err(eidetica::Error::Sync(e)) if matches!(**e, SyncError::Network(_))),
        "expected transport failures, got range={range:?}, availability={availability:?}"
    );
}

#[tokio::test]
async fn blob_http_legacy_handler_fails_instead_of_reporting_absence() {
    unsupported_blob_handler(Transport::Http).await;
}

#[tokio::test]
async fn blob_iroh_legacy_handler_fails_instead_of_reporting_absence() {
    unsupported_blob_handler(Transport::Iroh).await;
}

struct CountingBlobHandler {
    inner: SyncHandlerImpl,
    hits: Arc<AtomicUsize>,
}

#[async_trait]
impl SyncHandler for CountingBlobHandler {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        self.inner.handle_request(request, context).await
    }
    async fn serve_blob_range(&self, cid: &ID, range: Range<u64>) -> Result<Option<Vec<u8>>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        self.inner.serve_blob_range(cid, range).await
    }
    async fn blob_availability(&self, cids: &[ID]) -> Result<Vec<bool>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        self.inner.blob_availability(cids).await
    }
}

async fn named_only(transport: Transport) {
    let mut holder = Node::new("holder", transport).await;
    let asker = Node::new("asker", transport).await;
    let db = holder.database().await;
    let upstream = Node::new("upstream", transport).await;
    let bytes = b"held only upstream".to_vec();
    let elsewhere = upstream.instance.put_blob(bytes.clone()).await.unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = transport.build();
    counted
        .start_server(Arc::new(CountingBlobHandler {
            inner: SyncHandlerImpl::new(
                upstream.instance.clone(),
                upstream.sync.sync_tree_root_id().clone(),
            ),
            hits: hits.clone(),
        }))
        .await
        .unwrap();
    let upstream_address = transport.address(counted.get_server_address().unwrap());
    link(
        &holder.sync,
        &generate_keypair().1,
        upstream_address,
        Some(db.root_id()),
    )
    .await;
    let held = holder.instance.put_blob(b"held".to_vec()).await.unwrap();
    assert_eq!(
        asker
            .sync
            .query_blob_availability(&holder.address, &[elsewhere.clone(), held])
            .await
            .unwrap(),
        vec![false, true]
    );
    assert!(
        asker
            .sync
            .fetch_blob_range_from_peer(&holder.address, &elsewhere, 0..10)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0, "serving must not recurse");
    // Positive control over the same transport: this provider really can deliver
    // the missing CID, and the counter observes a Database-associated fetch.
    assert_eq!(
        db.get_blob_range(&elsewhere, 0..u64::MAX).await.unwrap(),
        Some(bytes)
    );
    assert!(hits.load(Ordering::SeqCst) > 0);
    assert!(
        holder
            .instance
            .get_blob(&elsewhere)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        asker
            .sync
            .query_blob_availability(&holder.address, &[])
            .await
            .unwrap(),
        Vec::<bool>::new()
    );
    let max = vec![elsewhere.clone(); eidetica::blob::MAX_BLOB_AVAILABILITY_BATCH];
    assert_eq!(
        asker
            .sync
            .query_blob_availability(&holder.address, &max)
            .await
            .unwrap(),
        vec![false; max.len()]
    );
    let mut excessive = max;
    excessive.push(elsewhere);
    assert!(
        asker
            .sync
            .query_blob_availability(&holder.address, &excessive)
            .await
            .is_err()
    );
    let valid = ID::from_bytes(b"valid");
    let digest = valid.as_cid().unwrap().hash().digest();
    for invalid in [
        ID::from_dagcbor_bytes(b"not raw"),
        ID::from(cid::Cid::new_v1(
            0x55,
            cid::multihash::Multihash::<64>::wrap(0x12, digest).unwrap(),
        )),
        ID::from(cid::Cid::new_v1(
            0x55,
            cid::multihash::Multihash::<64>::wrap(0x1e, &digest[..31]).unwrap(),
        )),
    ] {
        assert!(
            asker
                .sync
                .query_blob_availability(&holder.address, std::slice::from_ref(&invalid))
                .await
                .is_err()
        );
        assert!(
            asker
                .sync
                .fetch_blob_range_from_peer(&holder.address, &invalid, 0..10)
                .await
                .is_err()
        );
    }
    counted.stop_server().await.unwrap();
    upstream.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
    asker.sync.stop_server().await.unwrap();
}
#[tokio::test]
async fn blob_http_blind_named_bounded_no_recursion() {
    named_only(Transport::Http).await;
}
#[tokio::test]
async fn blob_iroh_blind_named_bounded_no_recursion() {
    named_only(Transport::Iroh).await;
}

struct BadHandler {
    stream: Vec<u8>,
    available: Vec<bool>,
}
#[async_trait]
impl SyncHandler for BadHandler {
    async fn handle_request(&self, _: &SyncRequest, _: &RequestContext) -> SyncResponse {
        SyncResponse::Ack
    }
    async fn serve_blob_range(&self, _: &ID, _: Range<u64>) -> Result<Option<Vec<u8>>> {
        Ok(Some(self.stream.clone()))
    }
    async fn blob_availability(&self, _: &[ID]) -> Result<Vec<bool>> {
        Ok(self.available.clone())
    }
}

async fn invalid_streams(transport: Transport) {
    let holder = Node::new("holder", Transport::Http).await;
    let data = vec![37u8; 100_000];
    let cid = holder.instance.put_blob(data).await.unwrap();
    let handler = SyncHandlerImpl::new(
        holder.instance.clone(),
        holder.sync.sync_tree_root_id().clone(),
    );
    let valid = handler
        .serve_blob_range(&cid, 40_000..40_100)
        .await
        .unwrap()
        .unwrap();
    let client = transport.build();
    client
        .start_server(Arc::new(BadHandler {
            stream: Vec::new(),
            available: Vec::new(),
        }))
        .await
        .unwrap();
    let good = transport.build();
    good.start_server(Arc::new(BadHandler {
        stream: valid.clone(),
        available: vec![true],
    }))
    .await
    .unwrap();
    let address = transport.address(good.get_server_address().unwrap());
    // The shared dial path still selects the JSON sync protocol, not blob ALPN.
    assert_eq!(
        client
            .send_request(&address, &SyncRequest::SendEntries(Vec::new()))
            .await
            .unwrap(),
        SyncResponse::Ack
    );
    assert_eq!(
        client
            .fetch_blob_range(&address, &cid, 40_000..40_100)
            .await
            .unwrap(),
        Some(vec![37; 100])
    );
    let wrong_cid = ID::from_bytes(b"wrong logical CID");
    let wrong = client
        .fetch_blob_range(&address, &wrong_cid, 40_000..40_100)
        .await;
    assert!(
        matches!(&wrong, Err(eidetica::Error::Backend(e)) if matches!(e.as_ref(), BackendError::BlobStreamInvalid { cid: rejected } if rejected == &wrong_cid)),
        "{transport:?}: {wrong:?}"
    );
    good.stop_server().await.unwrap();
    let mut tampered = valid.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let mut size = valid.clone();
    size[..8].copy_from_slice(&(u64::MAX).to_le_bytes());
    let truncated = valid[..valid.len() - 1].to_vec();
    // An unproved short size must not turn a requested nonempty range into
    // successful empty bytes. The declared size itself needs CID authentication.
    for (stream, too_large) in [
        (0u64.to_le_bytes().to_vec(), false),
        (1u64.to_le_bytes().to_vec(), false),
        (tampered, false),
        (size, true),
        (truncated, false),
    ] {
        let server = transport.build();
        server
            .start_server(Arc::new(BadHandler {
                stream,
                available: Vec::new(),
            }))
            .await
            .unwrap();
        let address = transport.address(server.get_server_address().unwrap());
        let error = client
            .fetch_blob_range(&address, &cid, 40_000..40_100)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, eidetica::Error::Backend(e) if match e.as_ref() {
                BackendError::BlobTooLarge { .. } => too_large,
                BackendError::BlobStreamInvalid { cid: rejected } => !too_large && rejected == &cid,
                _ => false,
            }),
            "{transport:?}: {error:?}"
        );
        server.stop_server().await.unwrap();
    }
    // The same oversize declaration would be BlobTooLarge if passed to Bao.
    // Padding beyond the wire budget must instead be rejected by the transport.
    let mut over_budget = u64::MAX.to_le_bytes().to_vec();
    over_budget.resize(1024 * 1024 + 100 + 1, 0);
    let oversized = transport.build();
    oversized
        .start_server(Arc::new(BadHandler {
            stream: over_budget,
            available: Vec::new(),
        }))
        .await
        .unwrap();
    let address = transport.address(oversized.get_server_address().unwrap());
    let result = client
        .fetch_blob_range(&address, &cid, 40_000..40_100)
        .await;
    assert!(
        matches!(&result, Err(eidetica::Error::Backend(e)) if matches!(e.as_ref(), BackendError::BlobStreamInvalid { cid: rejected } if rejected == &cid)),
        "{transport:?}: expected wire-budget rejection, got {result:?}"
    );
    oversized.stop_server().await.unwrap();

    let extra_answers = transport.build();
    extra_answers
        .start_server(Arc::new(BadHandler {
            stream: Vec::new(),
            available: vec![true, false],
        }))
        .await
        .unwrap();
    let address = transport.address(extra_answers.get_server_address().unwrap());
    let result = client
        .query_blobs(&address, std::slice::from_ref(&cid))
        .await;
    assert!(
        matches!(&result, Err(eidetica::Error::Sync(e)) if matches!(e.as_ref(), SyncError::UnexpectedResponse { .. })),
        "extra availability result must be refused: {result:?}"
    );
    extra_answers.stop_server().await.unwrap();
    client.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}
#[tokio::test]
async fn blob_http_distinguishes_receive_limit_proof_and_cardinality_errors() {
    invalid_streams(Transport::Http).await;
}
#[tokio::test]
async fn blob_iroh_distinguishes_receive_limit_proof_and_cardinality_errors() {
    invalid_streams(Transport::Iroh).await;
}

#[tokio::test]
async fn blob_stalled_receive_leaves_database_sync_and_healthy_blob_work_running() {
    use tokio::io::AsyncReadExt;
    let mut holder = Node::new("holder", Transport::Http).await;
    let receiver = Node::new("receiver", Transport::Http).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let (started, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        started.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    let sync = receiver.sync.clone();
    let fetch = tokio::spawn(async move {
        sync.fetch_blob_range_from_peer(&address, &ID::from_bytes(b"stall"), 0..10)
            .await
    });
    tokio::time::timeout(WAIT, rx).await.unwrap().unwrap();
    let cid = holder.instance.put_blob(b"healthy".to_vec()).await.unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        receiver
            .sync
            .query_blob_availability(&holder.address, &[cid]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer, vec![true]);
    // A real database bootstrap runs on the same background engine while the
    // range transfer remains stalled, not just another local helper call.
    let database = holder.database().await;
    database.share().await.unwrap();
    let key = holder.account.get_default_key().unwrap();
    let signing_key = holder.account.get_signing_key(&key).unwrap();
    tokio::time::timeout(
        WAIT,
        receiver.sync.sync_with_peer_for_bootstrap_with_key(
            &holder.address,
            database.root_id(),
            &signing_key,
            &key.to_string(),
            eidetica::auth::Permission::Read,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(receiver.instance.has_database(database.root_id()).await);
    assert!(!fetch.is_finished());
    fetch.abort();
    server.abort();
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_http_missing_endpoint_is_unsupported_and_server_checks_named_bounds() {
    let holder = Node::new("holder", Transport::Http).await;
    let client = reqwest::Client::new();
    let endpoint = format!("http://{}/api/v0/blob/has", holder.address.address);
    let excessive = vec![ID::from_bytes(b"named"); eidetica::blob::MAX_BLOB_AVAILABILITY_BATCH + 1];
    let response = client
        .post(&endpoint)
        .json(&serde_json::json!({ "cids": excessive }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = client
        .post(&endpoint)
        .json(&serde_json::json!({ "cids": [ID::from_dagcbor_bytes(b"not raw")] }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        !client
            .post(&endpoint)
            .json(&serde_json::json!({ "prefix": "bafk" }))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legacy = Address::http(listener.local_addr().unwrap().to_string());
    let server = tokio::spawn(async move {
        axum::serve(listener, Router::new()).await.unwrap();
    });
    let error = holder
        .sync
        .fetch_blob_range_from_peer(&legacy, &ID::from_bytes(b"not known"), 0..10)
        .await
        .unwrap_err();
    assert!(
        matches!(error, eidetica::Error::Sync(ref e) if matches!(**e, SyncError::UnsupportedTransport { .. }))
    );
    server.abort();
    holder.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_outbound_task_capacity_is_bounded_without_blocking_engine_commands() {
    assert_blob_outbound_capacity(false).await;
}

#[tokio::test]
async fn blob_availability_cancellation_releases_outbound_capacity() {
    assert_blob_outbound_capacity(true).await;
}

async fn assert_blob_outbound_capacity(query: bool) {
    let receiver = Node::new("receiver", Transport::Http).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let (started, mut rx) = tokio::sync::mpsc::channel(4);
    let release = Arc::new(tokio::sync::Notify::new());
    let notify = release.clone();
    let router = Router::new().route(
        if query {
            "/api/v0/blob/has"
        } else {
            "/api/v0/blob"
        },
        post(move || {
            let started = started.clone();
            let notify = notify.clone();
            async move {
                started.send(()).await.unwrap();
                notify.notified().await;
                if query {
                    Json(serde_json::json!({ "available": [] })).into_response()
                } else {
                    (StatusCode::NOT_FOUND, [("x-eidetica-blob", "0")]).into_response()
                }
            }
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let sync = receiver.sync.clone();
        let address = address.clone();
        tasks.push(tokio::spawn(async move {
            if query {
                assert!(
                    sync.query_blob_availability(&address, &[])
                        .await?
                        .is_empty()
                );
            } else {
                assert!(
                    sync.fetch_blob_range_from_peer(&address, &ID::from_bytes(b"stall"), 0..10)
                        .await?
                        .is_none()
                );
            }
            Ok::<_, eidetica::Error>(())
        }));
    }
    for _ in 0..4 {
        tokio::time::timeout(WAIT, rx.recv())
            .await
            .unwrap()
            .unwrap();
    }
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        receiver
            .sync
            .fetch_blob_range_from_peer(&address, &ID::from_bytes(b"fifth"), 0..10),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(error.to_string().contains("capacity reached"), "{error}");
    // An engine command still completes while all blob slots are occupied.
    tokio::time::timeout(Duration::from_secs(5), receiver.sync.get_server_address())
        .await
        .unwrap()
        .unwrap();

    let abandoned = tasks.pop().unwrap();
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    // The transport's read timeout is longer than this probe. Keep the other
    // requests stalled so only cancellation can make a slot available.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match receiver
                .sync
                .query_blob_availability(&receiver.address, &[])
                .await
            {
                Ok(answer) => break assert!(answer.is_empty()),
                Err(error) if error.to_string().contains("capacity reached") => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("healthy availability request failed: {error}"),
            }
        }
    })
    .await
    .expect("caller cancellation should release its blob slot before the stalled peer replies");
    assert!(tasks.iter().all(|task| !task.is_finished()));

    release.notify_waiters();
    for task in tasks {
        tokio::time::timeout(WAIT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    // Permits are released on actual task completion, not on command launch.
    assert_eq!(
        receiver
            .sync
            .query_blob_availability(&receiver.address, &[])
            .await
            .unwrap(),
        Vec::<bool>::new()
    );
    server.abort();
    receiver.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_daemon_peer_receive_still_refuses_oversized_json_frame_and_keeps_connection() {
    use crate::helpers::LocalBackendTestExt;

    let holder = Node::new("holder", Transport::Http).await;
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    link(
        &receiver.sync,
        &holder.pubkey(),
        holder.address.clone(),
        Some(database.root_id()),
    )
    .await;
    // 17 MiB is below the blob cap, but its JSON number array exceeds 64 MiB.
    let data = vec![255; 17 * 1024 * 1024];
    let cid = holder.instance.put_blob(data.clone()).await.unwrap();
    let connected = Daemon::connect(&receiver.instance).await;
    let database = connected
        .client
        .login_account("receiver", "")
        .await
        .unwrap()
        .open_database(database.root_id())
        .await
        .unwrap();
    let error = tokio::time::timeout(WAIT, database.get_blob_range(&cid, 0..u64::MAX))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, eidetica::Error::Backend(ref e) if matches!(**e, BackendError::BlobResponseTooLarge { .. })),
        "{error:?}"
    );
    assert_eq!(
        database.get_blob_range(&cid, 4096..4112).await.unwrap(),
        Some(vec![255; 16])
    );
    assert!(
        connected.client.get_blob(&cid).await.unwrap().is_none(),
        "explicit receive never publishes even after a frame refusal"
    );

    // The same RPC on a local hit must admit the response before stamping.
    assert_eq!(receiver.instance.put_blob(data).await.unwrap(), cid);
    let engine = receiver.instance.backend().engine();
    let accessed = async || {
        engine
            .all_blob_meta()
            .await
            .unwrap()
            .into_iter()
            .find(|meta| meta.cid == cid)
            .unwrap()
            .last_accessed
    };
    engine.touch_blob_accessed(&cid, 1).await.unwrap();
    let error = tokio::time::timeout(WAIT, database.get_blob_range(&cid, 0..u64::MAX))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, eidetica::Error::Backend(ref e) if matches!(**e, BackendError::BlobResponseTooLarge { .. })),
        "{error:?}"
    );
    assert_eq!(
        accessed().await,
        1,
        "refused local hit must not stamp access"
    );
    assert_eq!(
        database.get_blob_range(&cid, 4096..4112).await.unwrap(),
        Some(vec![255; 16])
    );
    assert!(accessed().await > 1, "fitting local hit stamps access");
    connected.stop().await;
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}
