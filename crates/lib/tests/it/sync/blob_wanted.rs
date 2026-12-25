//! Registration-owned wanted blobs: durable intent, retention and fetching
//! from the registered Database's peers, through embedded and explicitly
//! connected daemon callers over real HTTP and Iroh transports.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::StatusCode, routing::post};
use eidetica::{
    Database, Instance, NewAccount,
    account::{AccountSession, SyncSettings},
    auth::{AuthKey, Permission, PermissionBounds, SigKey},
    backend::database::InMemory,
    blob::{WantedBlobState, WantedBlobStatus},
    crdt::Doc,
    entry::ID,
    instance::GcOptions,
    sync::{
        handler::{SyncHandler, SyncHandlerImpl},
        peer_types::Address,
        transports::http::HttpTransport,
    },
};
#[cfg(all(unix, feature = "service"))]
use eidetica::{
    auth::crypto::create_challenge_response,
    service::protocol::{
        Handshake, HandshakeAck, PROTOCOL_REVISION, PROTOCOL_VERSION, ServerFrame, ServiceRequest,
        ServiceResponse, read_frame, write_frame,
    },
};
#[cfg(all(unix, feature = "service"))]
use tokio::net::UnixStream;
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};

use super::blob_transfer::{Node, Transport, WAIT, fake_peer, link};
use crate::helpers::{LocalBackendTestExt, add_auth_key, test_backend};

const COLLECT_ALL: GcOptions = GcOptions {
    max_total_bytes: None,
    min_age_ms: 0,
};

fn data(label: &str) -> Vec<u8> {
    let mut bytes = label.as_bytes().to_vec();
    bytes.extend((0..70_000u32).map(|i| (i % 241) as u8));
    bytes
}

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    tokio::time::timeout(WAIT, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

async fn status(database: &Database, cid: &ID) -> WantedBlobStatus {
    database
        .blob_status(std::slice::from_ref(cid))
        .await
        .unwrap()
        .remove(0)
}

/// Run explicit rounds until the CID's recorded outcome satisfies `check`.
async fn fetched_outcome(
    database: &Database,
    cid: &ID,
    check: impl Fn(&eidetica::blob::BlobFetchAttempt) -> bool,
) {
    let check = &check;
    eventually("the expected fetch outcome", || async move {
        database.fetch_wanted_blobs().await.unwrap();
        match status(database, cid).await.state {
            WantedBlobState::Pending {
                last_fetch: Some(attempt),
            } => check(&attempt),
            WantedBlobState::Pending { last_fetch: None } => false,
            other => panic!("{other:?}"),
        }
    })
    .await;
}

/// An explicitly connected daemon whose clients can disconnect and reconnect.
#[cfg(all(unix, feature = "service"))]
struct Daemon {
    socket: std::path::PathBuf,
    shutdown: tokio::sync::watch::Sender<()>,
    task: JoinHandle<eidetica::Result<()>>,
    _dir: tempfile::TempDir,
}

#[cfg(all(unix, feature = "service"))]
impl Daemon {
    async fn serve(instance: &Instance) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("wanted.sock");
        let service = eidetica::service::ServiceServer::bind(instance.clone(), socket.clone())
            .await
            .unwrap();
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(service.run(rx));
        Self {
            socket,
            shutdown,
            task,
            _dir: dir,
        }
    }
    async fn client(&self) -> Instance {
        Instance::connect(format!("unix://{}", self.socket.display()))
            .await
            .unwrap()
    }
    // Test the daemon's own fetch gate, independently of the Database handle's
    // authorization check. Authenticate as the actual registration owner.
    async fn wire_login(&self, account: &AccountSession) -> UnixStream {
        let mut stream = UnixStream::connect(&self.socket).await.unwrap();
        write_frame(
            &mut stream,
            &Handshake {
                protocol_version: PROTOCOL_VERSION,
                protocol_revision: PROTOCOL_REVISION,
            },
        )
        .await
        .unwrap();
        let _: HandshakeAck = tokio::time::timeout(WAIT, read_frame(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let response = wanted_request(
            &mut stream,
            ServiceRequest::TrustedLoginAccount {
                username: account.username().to_owned(),
            },
        )
        .await;
        let ServiceResponse::TrustedLoginChallenge {
            challenge,
            login_id,
            ..
        } = response
        else {
            panic!("expected login challenge, got {response:?}");
        };
        assert_eq!(login_id, account.login_id());
        let key = account
            .get_signing_key(&account.get_default_key().unwrap())
            .unwrap();
        let response = wanted_request(
            &mut stream,
            ServiceRequest::TrustedLoginProve {
                signature: create_challenge_response(&challenge, &key),
            },
        )
        .await;
        assert!(matches!(response, ServiceResponse::TrustedLoginOk));
        stream
    }
    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        tokio::time::timeout(WAIT, self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[cfg(all(unix, feature = "service"))]
async fn wanted_request(stream: &mut UnixStream, request: ServiceRequest) -> ServiceResponse {
    tokio::time::timeout(WAIT, async {
        write_frame(stream, &request).await.unwrap();
        match read_frame(stream).await.unwrap().unwrap() {
            ServerFrame::Response(response) => *response,
            other => panic!("expected a service response, got {other:?}"),
        }
    })
    .await
    .expect("wanted blob service request timed out")
}

/// The caller's view: an Instance, its AccountSession and the Database handle.
struct Caller {
    instance: Instance,
    account: AccountSession,
    database: Database,
}

async fn embedded_caller(node: &Node, database: &Database) -> Caller {
    Caller {
        instance: node.instance.clone(),
        account: node.instance.login_account("receiver", "").await.unwrap(),
        database: database.clone(),
    }
}

#[cfg(all(unix, feature = "service"))]
async fn daemon_caller(daemon: &Daemon, database: &ID) -> Caller {
    let instance = daemon.client().await;
    let account = instance.login_account("receiver", "").await.unwrap();
    let database = account.open_database(database).await.unwrap();
    Caller {
        instance,
        account,
        database,
    }
}

async fn wanted_scenario(transport: Transport, daemon: bool) {
    let holder = Node::new("holder", transport).await;
    let mut receiver = Node::new("receiver", transport).await;
    let database = receiver.database().await;
    link(
        &receiver.sync,
        &holder.pubkey(),
        holder.address.clone(),
        Some(database.root_id()),
    )
    .await;
    let bytes = data("wanted before presence");
    let cid = ID::from_bytes(&bytes);
    #[cfg(all(unix, feature = "service"))]
    let served = if daemon {
        Some(Daemon::serve(&receiver.instance).await)
    } else {
        None
    };
    #[cfg(not(all(unix, feature = "service")))]
    assert!(!daemon);
    let connect = async || -> Caller {
        #[cfg(all(unix, feature = "service"))]
        if let Some(served) = &served {
            return daemon_caller(served, database.root_id()).await;
        }
        embedded_caller(&receiver, &database).await
    };
    let mut caller = connect().await;

    // Want-before-presence: no Instance holds the bytes yet, and the
    // registration is not sharing. Success records intent only.
    let key = caller.account.get_default_key().unwrap();
    caller
        .account
        .track_database_with_wanted_blobs(
            database.root_id(),
            &key,
            eidetica::account::SyncSettings::disabled(),
            [cid.clone(), cid.clone()],
        )
        .await
        .unwrap();
    assert_eq!(
        caller.database.wanted_blobs().await.unwrap(),
        vec![cid.clone()]
    );
    assert_eq!(
        caller
            .account
            .wanted_blobs(database.root_id())
            .await
            .unwrap(),
        vec![cid.clone()]
    );
    assert_eq!(
        status(&caller.database, &cid).await.state,
        WantedBlobState::Pending { last_fetch: None }
    );

    // A paused registration does not fetch even once a provider holds X.
    holder.instance.put_blob(bytes.clone()).await.unwrap();
    caller.database.fetch_wanted_blobs().await.unwrap();
    assert_eq!(
        status(&caller.database, &cid).await.state,
        WantedBlobState::Pending { last_fetch: None },
        "paused registration must not fetch"
    );
    // Database data stays usable while the wanted blob is missing.
    let tx = caller.database.new_transaction().await.unwrap();
    tx.get_store::<eidetica::store::DocStore>("data")
        .await
        .unwrap()
        .set("key", "value")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Reconnect: a new client session sees the same durable wanted set.
    drop(caller);
    let caller = connect().await;
    assert_eq!(
        caller.database.wanted_blobs().await.unwrap(),
        vec![cid.clone()]
    );

    // Resuming sharing resumes fetching without an explicit fetch call.
    caller.database.share().await.unwrap();
    let (db, wanted) = (&caller.database, &cid);
    eventually("resumed fetch to publish X", || async move {
        status(db, wanted).await.is_available()
    })
    .await;
    assert_eq!(
        caller.instance.get_blob(&cid).await.unwrap().as_deref(),
        Some(bytes.as_slice())
    );
    // The fixed-set wait returns at once for available bytes.
    tokio::time::timeout(
        WAIT,
        caller.database.wait_for_blobs(std::slice::from_ref(&cid)),
    )
    .await
    .unwrap()
    .unwrap();

    // Owned bytes survive GC, including while sharing is paused.
    caller.instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert!(caller.instance.get_blob(&cid).await.unwrap().is_some());
    caller.database.stop_sharing().await.unwrap();
    assert_eq!(
        caller.database.wanted_blobs().await.unwrap(),
        vec![cid.clone()]
    );
    caller.instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert!(caller.instance.get_blob(&cid).await.unwrap().is_some());

    // Untracking releases this registration; the bytes become collectible.
    let mut account = caller.account;
    account.untrack_database(database.root_id()).await.unwrap();
    assert!(
        account
            .wanted_blobs(database.root_id())
            .await
            .unwrap()
            .is_empty()
    );
    let report = caller.instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert_eq!(report.evicted_count, 1);
    assert!(caller.instance.get_blob(&cid).await.unwrap().is_none());
    println!(
        "BLOB_WANTED transport={transport:?} caller={} backend={} want_before_presence=true paused_no_fetch=true reconnect=true resumed_fetch=true retained_paused=true released_on_untrack=true",
        if daemon { "daemon" } else { "embedded" },
        std::env::var("TEST_BACKEND").unwrap_or_else(|_| "inmemory".into())
    );
    drop(caller.instance);
    #[cfg(all(unix, feature = "service"))]
    if let Some(served) = served {
        served.stop().await;
    }
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn blob_wanted_http_embedded_owns_fetches_and_releases() {
    wanted_scenario(Transport::Http, false).await;
}
#[tokio::test]
async fn blob_wanted_iroh_embedded_owns_fetches_and_releases() {
    wanted_scenario(Transport::Iroh, false).await;
}
#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_http_daemon_owns_fetches_and_releases() {
    wanted_scenario(Transport::Http, true).await;
}
#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_iroh_daemon_owns_fetches_and_releases() {
    wanted_scenario(Transport::Iroh, true).await;
}

#[derive(Clone, Copy)]
enum ReadGrant {
    Direct,
    Delegated,
}

#[tokio::test]
async fn blob_wanted_embedded_rejects_revoked_read() -> eidetica::Result<()> {
    Box::pin(wanted_read_scenario(ReadGrant::Direct, false)).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_daemon_rejects_revoked_read() -> eidetica::Result<()> {
    Box::pin(wanted_read_scenario(ReadGrant::Direct, true)).await
}

#[tokio::test]
async fn blob_wanted_embedded_rejects_tracked_but_unreadable_target() -> eidetica::Result<()> {
    Box::pin(wanted_read_scenario(ReadGrant::Delegated, false)).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_daemon_rejects_tracked_but_unreadable_target() -> eidetica::Result<()> {
    Box::pin(wanted_read_scenario(ReadGrant::Delegated, true)).await
}

#[tokio::test]
async fn blob_wanted_multiple_keys_embedded() -> eidetica::Result<()> {
    multiple_keys(false).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_multiple_keys_daemon() -> eidetica::Result<()> {
    multiple_keys(true).await
}

#[tokio::test]
async fn blob_wanted_transition_single_key_open() -> eidetica::Result<()> {
    let (instance, mut owner) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("receiver"),
    )
    .await?;
    let first = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &first).await?;
    let root = db.root_id();
    let early = instance.login_account("receiver", "").await?;
    #[cfg(all(unix, feature = "service"))]
    let daemon = Daemon::serve(&instance).await;
    #[cfg(all(unix, feature = "service"))]
    let connected = daemon.client().await.login_account("receiver", "").await?;
    let second = owner.add_private_key(Some("later")).await?;
    add_auth_key(&db, &second, AuthKey::active(None, Permission::Read)).await;
    owner
        .track_database(root, &second, SyncSettings::disabled())
        .await?;
    for session in [
        early,
        #[cfg(all(unix, feature = "service"))]
        connected,
    ] {
        assert!(matches!(session.open_database(root).await,
            Err(eidetica::Error::Account(e)) if matches!(e.as_ref(),
                eidetica::account::AccountError::KeyNotFound { key_id } if *key_id == second.to_string())));
    }
    #[cfg(all(unix, feature = "service"))]
    daemon.stop().await;
    Ok(())
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_transition_warm_socket() -> eidetica::Result<()> {
    let (instance, mut owner) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("receiver"),
    )
    .await?;
    let first = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &first).await?;
    let root = db.root_id().clone();
    let second = owner.add_private_key(Some("alternate")).await?;
    add_auth_key(&db, &second, AuthKey::active(None, Permission::Read)).await;
    owner
        .track_database(&root, &second, SyncSettings::disabled())
        .await?;
    owner
        .track_database(&root, &first, SyncSettings::disabled())
        .await?;
    let original = ID::from_bytes(b"unchanged");
    db.set_wanted_blobs([original.clone()]).await?;

    // Forward real traffic. Stop each final request after the handle's
    // checks but before the daemon can admit it on the warm connection.
    let daemon = Daemon::serve(&instance).await;
    let path = daemon.socket.with_file_name("gate.sock");
    let listener = tokio::net::UnixListener::bind(&path)?;
    let upstream = daemon.socket.clone();
    let (pause, mut paused) = tokio::sync::mpsc::channel(1);
    let proxy = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut server = UnixStream::connect(upstream).await.unwrap();
        let hello: Handshake = read_frame(&mut client).await.unwrap().unwrap();
        write_frame(&mut server, &hello).await.unwrap();
        let ack: HandshakeAck = read_frame(&mut server).await.unwrap().unwrap();
        write_frame(&mut client, &ack).await.unwrap();
        while let Some(request) = read_frame::<_, ServiceRequest>(&mut client).await.unwrap() {
            if matches!(
                request,
                ServiceRequest::SetWantedBlobsAs { .. } | ServiceRequest::FetchWantedBlobsAs { .. }
            ) {
                let (resume, wait) = tokio::sync::oneshot::channel();
                pause.send(resume).await.unwrap();
                wait.await.unwrap();
            }
            write_frame(&mut server, &request).await.unwrap();
            let response: ServerFrame = read_frame(&mut server).await.unwrap().unwrap();
            write_frame(&mut client, &response).await.unwrap();
        }
    });
    let client = Instance::connect(format!("unix://{}", path.display())).await?;
    let session = client.login_account("receiver", "").await?;
    session.open_database_with_key(&root, &second).await?;
    let handle = session.open_database(&root).await?;
    let replacement = ID::from_bytes(b"replacement");
    let mut rejected = Vec::new();
    for fetch in [true, false] {
        owner
            .track_database(&root, &first, SyncSettings::disabled())
            .await?;
        let operation = async {
            if fetch {
                handle.fetch_wanted_blobs().await
            } else {
                handle.set_wanted_blobs([replacement.clone()]).await
            }
        };
        let switch = async {
            let resume = paused.recv().await.unwrap();
            owner
                .track_database(&root, &second, SyncSettings::disabled())
                .await
                .unwrap();
            resume.send(()).unwrap();
        };
        let (result, ()) = tokio::time::timeout(WAIT, async { tokio::join!(operation, switch) })
            .await
            .unwrap();
        rejected.push(result.is_err());
        assert!(db.fetch_wanted_blobs().await.is_err());
        assert!(db.set_wanted_blobs([replacement.clone()]).await.is_err());
    }
    proxy.abort();
    let _ = proxy.await;
    daemon.stop().await;
    assert_eq!(
        (rejected, db.wanted_blobs().await?),
        (vec![true, true], vec![original])
    );
    Ok(())
}

async fn multiple_keys(remote: bool) -> eidetica::Result<()> {
    let (instance, mut account) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("receiver"),
    )
    .await?;
    let a = account.add_private_key(Some("a")).await?;
    let b = account.add_private_key(Some("b")).await?;
    let early = instance.login_account("receiver", "").await?;
    let db = account.create_database(Doc::new(), &a).await?;
    let root = db.root_id();
    add_auth_key(&db, &b, AuthKey::active(None, Permission::Read)).await;
    let tx = db.new_transaction().await?;
    tx.get_store::<eidetica::store::DocStore>("content")
        .await?
        .set("key", "value")
        .await?;
    let tip = tx.commit().await?;
    account
        .track_database(root, &b, SyncSettings::disabled())
        .await?;
    let first = account.find_key(root)?.unwrap();
    let tracked = if first == a { b } else { a };
    account
        .track_database(root, &tracked, SyncSettings::disabled())
        .await?;
    let identity = SigKey::from_pubkey(&tracked);
    assert_eq!(
        early.open_database(root).await?.auth_identity(),
        Some(&identity)
    );
    #[cfg(all(unix, feature = "service"))]
    let daemon = if remote {
        Some(Daemon::serve(&instance).await)
    } else {
        None
    };
    #[cfg(all(unix, feature = "service"))]
    let client = match &daemon {
        Some(server) => server.client().await,
        None => instance.clone(),
    };
    #[cfg(not(all(unix, feature = "service")))]
    let client = {
        assert!(!remote);
        instance.clone()
    };
    let user = client.login_account("receiver", "").await?;
    let alternate = user.open_database_with_key(root, &first).await?;
    let cid = ID::from_bytes(b"multi-key");
    assert!(alternate.set_wanted_blobs([cid.clone()]).await.is_err());
    assert!(alternate.fetch_wanted_blobs().await.is_err());
    let ordinary = user.open_database(root).await?;
    assert_eq!(ordinary.auth_identity(), Some(&identity));
    assert_eq!(
        alternate.auth_identity(),
        Some(&SigKey::from_pubkey(&first))
    );
    assert_eq!(
        user.try_verified_store_tips(root, "content")
            .await?
            .unwrap()[0]
            .id,
        tip
    );
    ordinary.set_wanted_blobs([cid.clone()]).await?;
    ordinary.fetch_wanted_blobs().await?;
    assert_eq!(user.wanted_blobs(root).await?, vec![cid.clone()]);
    user.set_wanted_blobs(root, [cid.clone()]).await?;
    assert!(alternate.set_wanted_blobs([cid.clone()]).await.is_err());
    assert!(alternate.fetch_wanted_blobs().await.is_err());
    assert_eq!(alternate.wanted_blobs().await?, vec![cid]);
    alternate.set_wanted_blobs([]).await?;
    assert!(ordinary.wanted_blobs().await?.is_empty());
    #[cfg(all(unix, feature = "service"))]
    if let Some(server) = daemon {
        drop((ordinary, alternate, user, client));
        server.stop().await;
    }
    Ok(())
}

async fn wanted_read_scenario(grant: ReadGrant, remote: bool) -> eidetica::Result<()> {
    let (instance, mut owner) =
        Instance::create_backend(test_backend().await, NewAccount::passwordless("owner")).await?;
    owner
        .admin()
        .await?
        .create_account(NewAccount::passwordless("receiver"))
        .await?;
    let mut receiver = instance.login_account("receiver", "").await?;
    // The tracked key, not the login key, has Read on the target.
    let reader = receiver.add_private_key(Some("blob reader")).await?;
    let owner_key = owner.get_default_key()?;
    let target = owner.create_database(Doc::new(), &owner_key).await?;
    let root = target.root_id();
    let identity = match grant {
        ReadGrant::Direct => {
            add_auth_key(&target, &reader, AuthKey::active(None, Permission::Read)).await;
            None
        }
        ReadGrant::Delegated => {
            let identity = owner.create_identity("readers", &owner_key).await?;
            identity
                .add_key(&reader, AuthKey::active(None, Permission::Read))
                .await?;
            let delegation = identity.as_delegation(PermissionBounds::default()).await?;
            let tx = target.new_transaction().await?;
            tx.get_settings()?.add_delegated_tree(delegation).await?;
            tx.commit().await?;
            Some(identity)
        }
    };
    receiver
        .track_database(root, &reader, SyncSettings::enabled())
        .await?;
    let registered = receiver.open_database(root).await?;
    assert_eq!(registered.current_permission().await?, Permission::Read);
    assert_eq!(
        matches!(registered.auth_identity(), Some(SigKey::Delegation { .. })),
        identity.is_some()
    );

    #[cfg(all(unix, feature = "service"))]
    let daemon = if remote {
        Some(Daemon::serve(&instance).await)
    } else {
        None
    };
    #[cfg(all(unix, feature = "service"))]
    let mut wire = match &daemon {
        Some(daemon) => Some(daemon.wire_login(&receiver).await),
        None => None,
    };
    #[cfg(all(unix, feature = "service"))]
    let client = match &daemon {
        Some(daemon) => daemon.client().await,
        None => instance.clone(),
    };
    #[cfg(not(all(unix, feature = "service")))]
    let client = {
        assert!(!remote);
        instance.clone()
    };
    let mut account = client.login_account("receiver", "").await?;

    let held = client
        .put_blob(b"retained across loss of Read".to_vec())
        .await?;
    let missing = ID::from_bytes(b"wanted but absent from the provider");
    account
        .set_wanted_blobs(root, [held.clone(), missing.clone()])
        .await?;
    let mut wanted = vec![held.clone(), missing.clone()];
    wanted.sort();
    assert_eq!(account.wanted_blobs(root).await?, wanted);
    let database = account.open_database(root).await?;

    // Start sync after declaring the set, so the explicit round can start
    // without competing with the declaration's automatic round.
    instance.enable_sync().await?;
    let sync = instance.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await?;
    let provider = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    link(
        &sync,
        &eidetica::auth::crypto::generate_keypair().1,
        provider.address.clone(),
        Some(root),
    )
    .await;
    fetched_outcome(&database, &missing, |attempt| {
        attempt.absent_from_all_queried()
    })
    .await;

    #[cfg(all(unix, feature = "service"))]
    let fetch_request = ServiceRequest::FetchWantedBlobs {
        login_id: account.login_id().to_owned(),
        database: root.clone(),
    };
    #[cfg(all(unix, feature = "service"))]
    if let Some(wire) = &mut wire {
        // A valid login and tracked mapping alone are not proof that this
        // connection has the extra key, even after another client used it.
        assert!(matches!(
            wanted_request(wire, fetch_request.clone()).await,
            ServiceResponse::Error(_)
        ));
        assert!(matches!(
            wanted_request(
                wire,
                ServiceRequest::SetWantedBlobs {
                    login_id: account.login_id().to_owned(),
                    database: root.clone(),
                    cids: wanted.clone()
                }
            )
            .await,
            ServiceResponse::Error(_)
        ));
        let ServiceResponse::SessionKeyChallenge { challenge } = wanted_request(
            wire,
            ServiceRequest::SessionKeyChallenge {
                pubkey: reader.clone(),
            },
        )
        .await
        else {
            panic!("expected session key challenge")
        };
        let signature = receiver.get_signing_key(&reader)?.try_sign(&challenge)?;
        assert!(matches!(
            wanted_request(
                wire,
                ServiceRequest::SessionKeyRegister {
                    pubkey: reader.clone(),
                    signature
                }
            )
            .await,
            ServiceResponse::Ok
        ));
        assert!(matches!(
            wanted_request(wire, fetch_request.clone()).await,
            ServiceResponse::Ok
        ));
    }
    let warm_hits = provider.hits.load(Ordering::SeqCst);
    assert!(
        warm_hits > 0,
        "Read must allow the wanted fetch to reach its provider"
    );

    let tx = target.new_transaction().await?;
    let settings = tx.get_settings()?;
    if let Some(identity) = &identity {
        // Remove the only path to Read without revoking the identity's member key.
        settings
            .as_doc_store()
            .delete(format!("auth.delegations.{}", identity.root_id()))
            .await?;
    } else {
        settings.revoke_auth_key(&reader).await?;
    }
    tx.commit().await?;
    assert!(!Database::can_access(&instance, root, &reader, &Permission::Read).await?);
    assert!(account.database(root).await?.sync_settings.sync_enabled);

    let fetch = tokio::time::timeout(WAIT, database.fetch_wanted_blobs())
        .await
        .unwrap();
    #[cfg(all(unix, feature = "service"))]
    let daemon_fetch = match &mut wire {
        Some(wire) => Some(wanted_request(wire, fetch_request).await),
        None => None,
    };
    let explicit_hits = provider.hits.load(Ordering::SeqCst);
    drive_automatic_retry(&instance, &mut owner).await?;
    let retry_hits = provider.hits.load(Ordering::SeqCst);

    let replacement = ID::from_bytes(b"replacement after loss of Read");
    let replace = account.set_wanted_blobs(root, [replacement]).await;
    assert!(
        fetch.is_err(),
        "the retained handle must refuse an explicit fetch"
    );
    #[cfg(all(unix, feature = "service"))]
    if let Some(response) = daemon_fetch {
        assert!(
            matches!(response, ServiceResponse::Error(_)),
            "daemon accepted the fetch: {response:?}"
        );
    }
    assert!(
        replace.is_err(),
        "tracking alone must not allow a nonempty wanted set"
    );
    assert_eq!(explicit_hits, warm_hits, "explicit retry hit the provider");
    assert_eq!(retry_hits, warm_hits, "automatic retry hit the provider");
    assert_eq!(account.wanted_blobs(root).await?, wanted);
    assert_eq!(database.wanted_blobs().await?, wanted);
    let statuses = database.wanted_blob_status().await?;
    assert!(statuses.iter().map(|status| &status.cid).eq(&wanted));
    for status in statuses {
        assert_eq!(status.is_available(), status.cid == held);
    }
    client.gc_blobs(COLLECT_ALL).await?;
    assert!(client.get_blob(&held).await?.is_some());

    // Exercise both cleanup routes with a live pin and without target Read.
    match grant {
        ReadGrant::Direct => account.untrack_database(root).await?,
        ReadGrant::Delegated => account.set_wanted_blobs(root, []).await?,
    }
    assert_eq!(
        account.tracked_database(root).await?.is_some(),
        matches!(grant, ReadGrant::Delegated)
    );
    assert!(account.wanted_blobs(root).await?.is_empty());
    client.gc_blobs(COLLECT_ALL).await?;
    assert!(client.get_blob(&held).await?.is_none());

    #[cfg(all(unix, feature = "service"))]
    if let Some(daemon) = daemon {
        drop((wire, database, account, client));
        daemon.stop().await;
    }
    Ok(())
}

async fn drive_automatic_retry(
    instance: &Instance,
    owner: &mut AccountSession,
) -> eidetica::Result<()> {
    let key = owner.get_default_key()?;
    let marker = owner.create_database(Doc::new(), &key).await?;
    marker.share().await?;
    let provider = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    link(
        &instance.sync().unwrap(),
        &eidetica::auth::crypto::generate_keypair().1,
        provider.address.clone(),
        Some(marker.root_id()),
    )
    .await;

    // A marker outcome proves the worker ran, but other CIDs in that round
    // may still be in flight. A fresh outcome from the next round proves the
    // first round finished, without sleeping through the periodic retry timer.
    for label in [b"first retry marker", b"final retry marker"] {
        let cid = ID::from_bytes(label);
        owner
            .set_wanted_blobs(marker.root_id(), [cid.clone()])
            .await?;
        let (marker, cid) = (&marker, &cid);
        eventually("the automatic retry marker", || async move {
            matches!(status(marker, cid).await.state,
                WantedBlobState::Pending { last_fetch: Some(attempt) }
                    if attempt.absent_from_all_queried())
        })
        .await;
    }
    Ok(())
}

/// The wanted set and missing-byte intent survive an Instance restart, and
/// enabling sharing afterwards fetches from the Database's peer.
#[tokio::test]
async fn blob_wanted_set_survives_restart_before_presence() {
    let (instance, mut account) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("receiver"),
    )
    .await
    .unwrap();
    let key = account.get_default_key().unwrap();
    let database = account.create_database(Doc::new(), &key).await.unwrap();
    let root = database.root_id().clone();
    let bytes = data("wanted across restart");
    let cid = ID::from_bytes(&bytes);
    database.set_wanted_blobs([cid.clone()]).await.unwrap();
    let reader = account.add_private_key(Some("new reader")).await.unwrap();
    add_auth_key(&database, &reader, AuthKey::active(None, Permission::Read)).await;
    account
        .track_database(&root, &reader, SyncSettings::disabled())
        .await
        .unwrap();

    drop((database, account));
    restart_and_resume(instance, root, bytes, key).await;
}

#[tokio::test]
async fn blob_wanted_transition_identity_embedded() -> eidetica::Result<()> {
    Box::pin(identity_transition(false)).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_transition_identity_daemon() -> eidetica::Result<()> {
    Box::pin(identity_transition(true)).await
}

async fn identity_transition(remote: bool) -> eidetica::Result<()> {
    let (instance, mut setup) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("receiver"),
    )
    .await?;
    let key = setup.get_default_key()?;
    let identity = setup.create_identity("personal", &key).await?;
    let root = identity.root_id().clone();
    let second = setup.add_private_key(Some("second member")).await?;
    identity
        .add_key(&second, AuthKey::active(None, Permission::Admin(0)))
        .await?;
    drop((identity, setup));
    #[cfg(all(unix, feature = "service"))]
    let daemon = if remote {
        Some(Daemon::serve(&instance).await)
    } else {
        None
    };
    #[cfg(all(unix, feature = "service"))]
    let client = match &daemon {
        Some(server) => server.client().await,
        None => instance.clone(),
    };
    #[cfg(not(all(unix, feature = "service")))]
    let client = {
        assert!(!remote);
        instance.clone()
    };
    let mut account = client.login_account("receiver", "").await?;
    let bytes = data("wanted across active identity key change");
    let cid = ID::from_bytes(&bytes);
    account.set_wanted_blobs(&root, [cid.clone()]).await?;
    account.select_identity_key("personal", &second).await?;
    // Active repair uses the original enrollment parameters, not the new signer.
    Box::pin(account.register_identity(
        "personal",
        &eidetica::sync::DatabaseTicket::new(root.clone()),
        &key,
        Permission::Admin(0),
        SyncSettings::enabled(),
    ))
    .await?;
    let tracked = account.database(&root).await?;
    assert_eq!(tracked.key_id, second);
    assert!(!tracked.sync_settings.sync_enabled);
    assert_eq!(account.wanted_blobs(&root).await?, vec![cid]);
    drop((account, client));
    #[cfg(all(unix, feature = "service"))]
    if let Some(server) = daemon {
        server.stop().await;
    }
    restart_and_resume(instance, root, bytes, key).await;
    Ok(())
}

async fn restart_and_resume(
    instance: Instance,
    root: ID,
    bytes: Vec<u8>,
    original: eidetica::auth::crypto::PublicKey,
) {
    let cid = ID::from_bytes(&bytes);
    let path = tempfile::tempdir().unwrap();
    let file = path.path().join("instance.json");
    instance
        .backend()
        .engine()
        .as_any()
        .downcast_ref::<InMemory>()
        .unwrap()
        .save_to_file(&file)
        .unwrap();
    drop(instance);

    let instance = Instance::open_backend(Box::new(InMemory::load_from_file(&file).await.unwrap()))
        .await
        .unwrap();
    let account = instance.login_account("receiver", "").await.unwrap();
    // Resume without re-proving the selected member on the reopened Instance.
    let database = account
        .open_database_with_key(&root, &original)
        .await
        .unwrap();
    assert_eq!(database.wanted_blobs().await.unwrap(), vec![cid.clone()]);
    assert!(!status(&database, &cid).await.is_available());

    let holder = Node::new("holder", Transport::Http).await;
    holder.instance.put_blob(bytes.clone()).await.unwrap();
    instance.enable_sync().await.unwrap();
    let sync = instance.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await
        .unwrap();
    link(&sync, &holder.pubkey(), holder.address.clone(), Some(&root)).await;
    database.share().await.unwrap();
    tokio::time::timeout(WAIT, database.wait_for_blobs(std::slice::from_ref(&cid)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        instance.get_blob(&cid).await.unwrap().as_deref(),
        Some(bytes.as_slice())
    );
    instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert!(instance.get_blob(&cid).await.unwrap().is_some());
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service", feature = "sqlite"))]
#[tokio::test]
async fn blob_wanted_sqlite_daemon_restart_before_presence_preserves_paused_owner() {
    use eidetica::backend::database::Sqlite;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("wanted.db");
    let backend = Sqlite::open(&file).await.unwrap();
    let (instance, mut account) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("receiver"))
            .await
            .unwrap();
    let key = account.get_default_key().unwrap();
    let database = account.create_database(Doc::new(), &key).await.unwrap();
    let root = database.root_id().clone();
    let reader = account.add_private_key(Some("new reader")).await.unwrap();
    add_auth_key(&database, &reader, AuthKey::active(None, Permission::Read)).await;
    drop((database, account));

    let bytes = data("wanted across daemon restart");
    let cid = ID::from_bytes(&bytes);
    let daemon = Daemon::serve(&instance).await;
    let mut caller = daemon_caller(&daemon, &root).await;
    caller.database.stop_sharing().await.unwrap();
    caller
        .database
        .set_wanted_blobs([cid.clone()])
        .await
        .unwrap();
    assert_eq!(
        status(&caller.database, &cid).await.state,
        WantedBlobState::Pending { last_fetch: None }
    );
    caller
        .account
        .track_database(&root, &reader, SyncSettings::disabled())
        .await
        .unwrap();
    drop(caller);
    daemon.stop().await;
    drop(instance);

    let backend = Sqlite::open(&file).await.unwrap();
    let instance = Instance::open_backend(Box::new(backend)).await.unwrap();
    assert!(instance.get_blob(&cid).await.unwrap().is_none());
    let holder = Node::new("holder", Transport::Http).await;
    holder.instance.put_blob(bytes.clone()).await.unwrap();
    instance.enable_sync().await.unwrap();
    let sync = instance.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await
        .unwrap();
    link(&sync, &holder.pubkey(), holder.address.clone(), Some(&root)).await;

    let daemon = Daemon::serve(&instance).await;
    // Resume with the original admin handle: proving the reader again on the
    // new socket would mask a missing durable proof from the key transition.
    let client = daemon.client().await;
    let login = client.login_account("receiver", "").await.unwrap();
    let admin = login.open_database_with_key(&root, &key).await.unwrap();
    let mut caller = Caller {
        instance: client,
        account: login,
        database: admin,
    };
    assert_eq!(
        caller.database.wanted_blobs().await.unwrap(),
        vec![cid.clone()]
    );
    assert!(!caller.account.is_sync_enabled(&root).await.unwrap());
    drive_automatic_retry(
        &instance,
        &mut instance.login_account("receiver", "").await.unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        status(&caller.database, &cid).await.state,
        WantedBlobState::Pending { last_fetch: None },
        "the reopened registration must remain paused even with a provider"
    );
    caller.database.share().await.unwrap();
    tokio::time::timeout(
        WAIT,
        caller.database.wait_for_blobs(std::slice::from_ref(&cid)),
    )
    .await
    .unwrap()
    .unwrap();
    caller.database.stop_sharing().await.unwrap();
    assert_eq!(
        caller
            .instance
            .gc_blobs(COLLECT_ALL)
            .await
            .unwrap()
            .evicted_count,
        0
    );
    assert_eq!(
        caller.instance.get_blob(&cid).await.unwrap().as_deref(),
        Some(bytes.as_slice())
    );
    caller.account.untrack_database(&root).await.unwrap();
    assert_eq!(
        caller
            .instance
            .gc_blobs(COLLECT_ALL)
            .await
            .unwrap()
            .evicted_count,
        1
    );
    assert!(caller.instance.get_blob(&cid).await.unwrap().is_none());
    drop(caller);
    daemon.stop().await;
    sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn blob_wanted_status_refuses_a_missing_disk_file() {
    let dir = tempfile::tempdir().unwrap();
    let backend = eidetica::backend::database::Sqlite::open(dir.path().join("test.db"))
        .await
        .unwrap();
    let (instance, mut account) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let key = account.get_default_key().unwrap();
    let database = account.create_database(Doc::new(), &key).await.unwrap();
    let cid = instance.put_blob(data("disk status")).await.unwrap();
    database.set_wanted_blobs([cid.clone()]).await.unwrap();
    assert!(status(&database, &cid).await.is_available());
    let file = crate::helpers::only_blob_file(&dir.path().join("test.db.blobs"));
    std::fs::remove_file(file).unwrap();
    assert!(matches!(database.wanted_blob_status().await,
        Err(eidetica::Error::Backend(e)) if matches!(*e, eidetica::backend::BackendError::BlobFileMissing { .. })
    ));
    #[cfg(all(unix, feature = "service"))]
    {
        let daemon = Daemon::serve(&instance).await;
        let client = daemon.client().await;
        let remote = client.login_account("owner", "").await.unwrap();
        let db = remote.open_database(database.root_id()).await.unwrap();
        let error = db.wanted_blob_status().await.unwrap_err();
        assert!(error.to_string().contains("BlobFileMissing"));
        daemon.stop().await;
    }
}

/// Only the registered Database's peers are asked. An unrelated Instance peer
/// that holds X is never queried until it becomes a peer of that Database.
#[tokio::test]
async fn blob_wanted_fetch_asks_only_database_peers() {
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    database.share().await.unwrap();
    let holder = Node::new("holder", Transport::Http).await;
    let bytes = data("held by an unrelated peer");
    let cid = holder.instance.put_blob(bytes.clone()).await.unwrap();
    let encoded = SyncHandlerImpl::new(
        holder.instance.clone(),
        holder.sync.sync_tree_root_id().clone(),
    )
    .serve_blob_range(&cid, 0..u64::MAX)
    .await
    .unwrap()
    .unwrap();
    let unrelated = fake_peer(StatusCode::OK, encoded).await;
    let unrelated_key = eidetica::auth::crypto::generate_keypair().1;
    link(
        &receiver.sync,
        &unrelated_key,
        unrelated.address.clone(),
        None,
    )
    .await;

    database.set_wanted_blobs([cid.clone()]).await.unwrap();
    // Declaring the set starts its own round, and an explicit round skips a
    // CID already in flight, so wait for the recorded outcome.
    fetched_outcome(&database, &cid, |attempt| attempt.had_no_providers()).await;
    // A Database peer that answers "absent" is the only one asked.
    let absent = fake_peer(StatusCode::NOT_FOUND, Vec::new()).await;
    link(
        &receiver.sync,
        &eidetica::auth::crypto::generate_keypair().1,
        absent.address.clone(),
        Some(database.root_id()),
    )
    .await;
    fetched_outcome(&database, &cid, |attempt| attempt.absent_from_all_queried()).await;
    assert!(absent.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        unrelated.hits.load(Ordering::SeqCst),
        0,
        "an unrelated Instance peer must not be queried"
    );
    // Positive control: once associated, the same peer supplies verified X.
    receiver
        .sync
        .add_tree_sync(&unrelated_key, database.root_id())
        .await
        .unwrap();
    let (db, wanted) = (&database, &cid);
    eventually("the associated peer to supply X", || async move {
        db.fetch_wanted_blobs().await.unwrap();
        status(db, wanted).await.is_available()
    })
    .await;
    assert!(unrelated.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        receiver.instance.get_blob(&cid).await.unwrap().as_deref(),
        Some(bytes.as_slice())
    );
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn blob_status_v1_distinguishes_partial_receive_and_failed_fetch() {
    use eidetica::{
        PrivateKey,
        service::read_v1::{ReadClient, ReadServer},
    };
    use tokio::sync::watch;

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
    let bytes = data("available at the provider, not the receiver");
    let partial = holder.instance.put_blob(bytes.clone()).await.unwrap();
    let failed = ID::from_bytes(b"no valid provider");
    assert_eq!(
        database
            .get_blob_range(&partial, 8..32)
            .await
            .unwrap()
            .as_deref(),
        Some(&bytes[8..32])
    );

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("status.sock");
    let server = ReadServer::bind(receiver.instance.clone(), &socket)
        .await
        .unwrap()
        .with_blob_status();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&socket).await.unwrap();
    let signer = PrivateKey::generate();
    let cids = [partial, failed.clone()];
    let rows = client.blob_status(&signer, &cids).await.unwrap();
    assert_eq!(rows[0].state, WantedBlobState::Pending { last_fetch: None });
    assert!(database.wanted_blobs().await.unwrap().is_empty());

    // Keep the verified range outside the wanted set. An unsuccessful round
    // for the other CID mixes an actual absent answer with an invalid proof.
    let corrupt = fake_peer(StatusCode::OK, vec![0xAB; 4096]).await;
    link(
        &receiver.sync,
        &PrivateKey::generate().public_key(),
        corrupt.address.clone(),
        Some(database.root_id()),
    )
    .await;
    database.share().await.unwrap();
    database.set_wanted_blobs([failed.clone()]).await.unwrap();
    fetched_outcome(&database, &failed, |a| a.absent == 1 && a.invalid == 1).await;
    let rows = client.blob_status(&signer, &cids).await.unwrap();
    assert_eq!(rows, database.blob_status(&cids).await.unwrap());
    assert_eq!(rows[0].state, WantedBlobState::Pending { last_fetch: None });
    assert!(
        matches!(rows[1].state, WantedBlobState::Pending { last_fetch: Some(a) }
        if a.providers == 2 && a.absent == 1 && a.invalid == 1 && !a.absent_from_all_queried())
    );

    drop((client, stop));
    tokio::time::timeout(WAIT, task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

/// A provider that answers blob reads only after `gate` opens.
struct GatedPeer {
    address: Address,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Drop for GatedPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn gated_peer(body: Vec<u8>, gate: Arc<Notify>) -> GatedPeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let handler = move || {
        let counter = counter.clone();
        let body = body.clone();
        let gate = gate.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            gate.notified().await;
            (StatusCode::OK, [("x-eidetica-blob", "0")], body)
        }
    };
    let router = Router::new().route("/api/v0/blob", post(handler));
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    GatedPeer {
        address,
        hits,
        task,
    }
}

/// Declare before enabling sync to avoid racing an automatic fetch round.
async fn sharing_registration(cids: Vec<ID>) -> (Instance, Database) {
    let (instance, mut account) =
        Instance::create_backend(test_backend().await, NewAccount::passwordless("receiver"))
            .await
            .unwrap();
    let key = account.get_default_key().unwrap();
    let database = account.create_database(Doc::new(), &key).await.unwrap();
    database.share().await.unwrap();
    database.set_wanted_blobs(cids).await.unwrap();
    (instance, database)
}

async fn start_gated_sync(instance: &Instance, database: &Database) -> (GatedPeer, Arc<Notify>) {
    instance.enable_sync().await.unwrap();
    let sync = instance.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await
        .unwrap();
    let gate = Arc::new(Notify::new());
    let provider = gated_peer(Vec::new(), gate.clone()).await;
    link(
        &sync,
        &eidetica::auth::crypto::generate_keypair().1,
        provider.address.clone(),
        Some(database.root_id()),
    )
    .await;
    (provider, gate)
}

async fn manual_round(cids: Vec<ID>) -> (Instance, Database, GatedPeer, Arc<Notify>) {
    let (instance, database) = sharing_registration(cids).await;
    let (provider, gate) = start_gated_sync(&instance, &database).await;
    (instance, database, provider, gate)
}

#[tokio::test]
async fn blob_wanted_wait_keeps_its_original_set() {
    let (instance, mut account) =
        Instance::create_backend(test_backend().await, NewAccount::passwordless("receiver"))
            .await
            .unwrap();
    let key = account.get_default_key().unwrap();
    let database = account.create_database(Doc::new(), &key).await.unwrap();
    let x = ID::from_bytes(b"original");
    let y = instance.put_blob(b"replacement".to_vec()).await.unwrap();
    database.set_wanted_blobs([x.clone()]).await.unwrap();
    let cids = [x];
    let wait = database.wait_for_blobs(&cids);
    tokio::pin!(wait);
    tokio::time::timeout(WAIT, async {
        // Keep polling the same wait: a pending status read can hold the lock
        // needed by both replacement and insertion.
        tokio::select! {
            biased;
            result = &mut wait => panic!("missing original blob ended wait: {result:?}"),
            () = async {
                tokio::time::sleep(Duration::from_millis(25)).await;
                database.set_wanted_blobs([y.clone()]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(250)).await;
            } => {}
        }
        let (result, inserted) = tokio::join!(wait, instance.put_blob(b"original".to_vec()));
        inserted.unwrap();
        result.unwrap();
        assert_eq!(database.wanted_blobs().await.unwrap(), vec![y]);
    })
    .await
    .expect("wanted replacement and original blob wait timed out");
}

#[cfg(all(unix, feature = "service", feature = "testing"))]
#[tokio::test]
async fn blob_wanted_unbound_daemon_handle_rejects_before_rpc() -> eidetica::Result<()> {
    use eidetica::{Error, account::AccountError};

    let (instance, registered) = sharing_registration(vec![]).await;
    let daemon = Daemon::serve(&instance).await;
    let client = daemon.client().await;
    let account = client.login_account("receiver", "").await?;
    let root = registered.root_id();
    let unbound = Database::open(&client, root).await?;
    let conn = client.remote_connection().unwrap();
    let sent = conn.requests_sent();
    for error in [
        unbound.wanted_blobs().await.unwrap_err(),
        unbound.fetch_wanted_blobs().await.unwrap_err(),
    ] {
        assert!(matches!(error, Error::Account(e) if matches!(&*e,
            AccountError::MissingDatabaseCapability { database_id } if database_id == root)));
    }
    assert_eq!(conn.requests_sent(), sent, "unbound handle sent an RPC");
    drop((conn, unbound, account, client));
    daemon.stop().await;
    Ok(())
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn blob_wanted_wait_does_not_hold_the_daemon_connection() {
    let cid = ID::from_bytes(b"held back");
    let (instance, database) = sharing_registration(vec![cid.clone()]).await;
    let daemon = Daemon::serve(&instance).await;
    let caller = daemon_caller(&daemon, database.root_id()).await;
    let (provider, _gate) = start_gated_sync(&instance, &database).await;
    // Re-declare after the provider is linked to start an automatic round now.
    caller
        .database
        .set_wanted_blobs([cid.clone()])
        .await
        .unwrap();
    let conn = caller.instance.remote_connection().unwrap();
    let sent_before_wait = conn.requests_sent();
    let cids = [cid.clone()];
    let wait = caller.database.wait_for_blobs(&cids);
    tokio::pin!(wait);
    tokio::time::timeout(WAIT, async {
        tokio::select! {
            result = &mut wait => panic!("missing blob ended wait: {result:?}"),
            () = async {
                eventually("the provider hit and the wait's first request", || async {
                    provider.hits.load(Ordering::SeqCst) > 0 && conn.requests_sent() > sent_before_wait
                })
                .await;
                let probe = tokio::time::timeout(Duration::from_secs(1), caller.database.snapshot());
                assert!(probe.await.expect("Database read occupied by blob wait").is_ok());
            } => {}
        }
        let (result, inserted) = tokio::join!(wait, instance.put_blob(b"held back".to_vec()));
        inserted.unwrap();
        result.unwrap();
    })
    .await
    .expect("daemon probe and blob wait timed out");
    daemon.stop().await;
}

#[tokio::test]
async fn blob_wanted_cancelled_fetch_can_be_retried() {
    let cid = ID::from_bytes(b"retry after cancel");
    let (_instance, database, provider, gate) = manual_round(vec![cid.clone()]).await;
    let db = database.clone();
    let round = tokio::spawn(async move { db.fetch_wanted_blobs().await });
    eventually("first request", || async {
        provider.hits.load(Ordering::SeqCst) == 1
    })
    .await;
    round.abort();
    assert!(round.await.unwrap_err().is_cancelled());
    gate.notify_waiters();

    let check_retry = async {
        eventually("retry after cancellation", || async {
            provider.hits.load(Ordering::SeqCst) == 2
        })
        .await;
        gate.notify_waiters();
    };
    let (result, ()) = tokio::join!(database.fetch_wanted_blobs(), check_retry);
    result.unwrap();
    assert_eq!(database.wanted_blobs().await.unwrap().len(), 1);
}

#[tokio::test]
async fn blob_wanted_pause_prevents_queued_fetches() {
    check_queued_fetch(QueueChange::Pause).await;
}

#[tokio::test]
async fn blob_wanted_clear_prevents_queued_fetches() {
    check_queued_fetch(QueueChange::Clear).await;
}

#[tokio::test]
async fn blob_wanted_unlink_prevents_queued_fetches() {
    check_queued_fetch(QueueChange::Unlink).await;
}

enum QueueChange {
    Pause,
    Clear,
    Unlink,
}

async fn check_queued_fetch(change: QueueChange) {
    let cids = (0..5u8).map(|i| ID::from_bytes([i])).collect();
    let (instance, database, provider, gate) = manual_round(cids).await;
    let db = database.clone();
    let round = tokio::spawn(async move { db.fetch_wanted_blobs().await });
    eventually("four in-flight requests", || async {
        provider.hits.load(Ordering::SeqCst) == 4
    })
    .await;
    match change {
        QueueChange::Pause => database.stop_sharing().await.unwrap(),
        QueueChange::Clear => database.set_wanted_blobs([]).await.unwrap(),
        QueueChange::Unlink => {
            let sync = instance.sync().unwrap();
            let root = database.root_id();
            let peers = sync.get_tree_peers(root).await.unwrap();
            assert_eq!(peers.len(), 1);
            sync.remove_tree_sync(peers[0].public_key(), root)
                .await
                .unwrap();
            assert!(sync.get_tree_peers(root).await.unwrap().is_empty());
        }
    }
    gate.notify_waiters();
    gate.notify_one(); // The negative control's fifth request can also finish.
    tokio::time::timeout(WAIT, round)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(provider.hits.load(Ordering::SeqCst), 4);
    let remaining = if matches!(change, QueueChange::Clear) {
        0
    } else {
        5
    };
    assert_eq!(database.wanted_blobs().await.unwrap().len(), remaining);
}

/// Replacing `[X, Y]` with `[Y, Z]` keeps Y owned throughout, and a fetch of
/// X that completes after the replacement publishes only unowned cache bytes.
#[tokio::test]
async fn blob_wanted_replacement_and_late_fetch_do_not_restore_ownership() {
    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    database.share().await.unwrap();
    let holder = Node::new("holder", Transport::Http).await;
    let x_bytes = data("replaced X");
    let x = holder.instance.put_blob(x_bytes.clone()).await.unwrap();
    let encoded = SyncHandlerImpl::new(
        holder.instance.clone(),
        holder.sync.sync_tree_root_id().clone(),
    )
    .serve_blob_range(&x, 0..u64::MAX)
    .await
    .unwrap()
    .unwrap();
    let gate = Arc::new(Notify::new());
    let provider = gated_peer(encoded, gate.clone()).await;
    link(
        &receiver.sync,
        &eidetica::auth::crypto::generate_keypair().1,
        provider.address.clone(),
        Some(database.root_id()),
    )
    .await;
    let y = receiver
        .instance
        .put_blob(b"kept Y".to_vec())
        .await
        .unwrap();
    let z = ID::from_bytes(b"not yet anywhere Z");

    // Declaring the set starts a fetch of X that blocks at the provider.
    database
        .set_wanted_blobs([x.clone(), y.clone()])
        .await
        .unwrap();
    let hits = provider.hits.clone();
    eventually("the X fetch to reach the provider", || {
        let hits = hits.clone();
        async move { hits.load(Ordering::SeqCst) > 0 }
    })
    .await;
    database
        .set_wanted_blobs([y.clone(), z.clone()])
        .await
        .unwrap();
    let mut expected = vec![y.clone(), z.clone()];
    expected.sort();
    assert_eq!(database.wanted_blobs().await.unwrap(), expected);
    // Y was in both sets and stays owned.
    receiver.instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert!(receiver.instance.get_blob(&y).await.unwrap().is_some());

    // The late completion publishes verified X but cannot restore ownership.
    gate.notify_waiters();
    gate.notify_one();
    let (local, late) = (&receiver.instance, &x);
    eventually("the late fetch to publish X", || async move {
        local.get_blob(late).await.unwrap().is_some()
    })
    .await;
    assert_eq!(database.wanted_blobs().await.unwrap(), expected);
    let report = receiver.instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert_eq!(report.evicted_count, 1, "only unowned X is collected");
    assert!(receiver.instance.get_blob(&x).await.unwrap().is_none());
    assert!(receiver.instance.get_blob(&y).await.unwrap().is_some());
    receiver.sync.stop_server().await.unwrap();
    holder.sync.stop_server().await.unwrap();
}

#[cfg(all(unix, feature = "service-read-v1"))]
#[tokio::test]
async fn blob_wanted_v1_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    use eidetica::{
        PrivateKey,
        service::read_v1::{ReadClient, ReadServer},
    };
    use tokio::{sync::watch, time::timeout};

    let mut receiver = Node::new("receiver", Transport::Http).await;
    let database = receiver.database().await;
    let root = database.root_id();
    let local = &receiver.instance;
    receiver
        .account
        .admin()
        .await?
        .create_account(NewAccount::passwordless("other"))
        .await?;
    let mut other = local.login_account("other", "").await?;
    let key = other.get_default_key()?;
    let other_db = other.create_database(Doc::new(), &key).await?;
    let other_root = other_db.root_id();

    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("wanted-v1.sock");
    let server = ReadServer::bind(local.clone(), &socket)
        .await?
        .with_blob_status()
        .with_wanted_blobs();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&socket).await?;
    let account = local.login_account("receiver", "").await?;
    let signer = PrivateKey::generate();
    let x_bytes = data("v1 late X");
    let x = ID::from_bytes(&x_bytes);
    let y = ID::from_bytes(b"v1 shared Y");
    let mut original = [x.clone(), y.clone()];
    original.sort();
    client.set_wanted_blobs(&account, root, &original).await?;
    client
        .set_wanted_blobs(&other, other_root, std::slice::from_ref(&y))
        .await?;

    // A fresh connection and local login can read the intent before any bytes arrive.
    drop((client, account));
    let client = ReadClient::connect(&socket).await?;
    let mut account = local.login_account("receiver", "").await?;
    assert_eq!(client.wanted_blobs(&account, root).await?, original);
    let rows = client.blob_status(&signer, &original).await?;
    assert_eq!(rows.len(), original.len());
    for row in rows {
        assert_eq!(row.state, WantedBlobState::Pending { last_fetch: None });
    }

    assert_eq!(local.put_blob(b"v1 shared Y".to_vec()).await?, y);
    let z = local.put_blob(b"v1 first owner only Z".to_vec()).await?;
    let holder = Node::new("holder", Transport::Http).await;
    assert_eq!(holder.instance.put_blob(x_bytes.clone()).await?, x);
    let encoded = SyncHandlerImpl::new(
        holder.instance.clone(),
        holder.sync.sync_tree_root_id().clone(),
    )
    .serve_blob_range(&x, 0..u64::MAX)
    .await?
    .unwrap();
    let gate = Arc::new(Notify::new());
    let provider = gated_peer(encoded, gate.clone()).await;
    link(
        &receiver.sync,
        &PrivateKey::generate().public_key(),
        provider.address.clone(),
        Some(root),
    )
    .await;
    database.share().await?;
    eventually("the v1-declared X fetch to reach the provider", || async {
        provider.hits.load(Ordering::SeqCst) > 0
    })
    .await;

    let mut replacement = [y.clone(), z.clone()];
    replacement.sort();
    {
        let wait = client.wait_for_blobs(&signer, &original);
        tokio::pin!(wait);
        assert!(
            timeout(Duration::from_millis(250), &mut wait)
                .await
                .is_err()
        );
        client
            .set_wanted_blobs(&account, root, &replacement)
            .await?;
        assert_eq!(client.wanted_blobs(&account, root).await?, replacement);
        assert!(
            timeout(Duration::from_millis(500), &mut wait)
                .await
                .is_err(),
            "replacing the wanted set must not release the wait or retarget it to available Y and Z"
        );
        gate.notify_waiters();
        gate.notify_one();
        timeout(WAIT, wait).await??;
    }

    // Late X completes the original wait, but does not regain ownership.
    assert_eq!(
        local.get_blob(&x).await?.as_deref(),
        Some(x_bytes.as_slice())
    );
    assert_eq!(client.wanted_blobs(&account, root).await?, replacement);
    assert_eq!(local.gc_blobs(COLLECT_ALL).await?.evicted_count, 1);
    assert!(local.get_blob(&x).await?.is_none());
    assert!(local.get_blob(&y).await?.is_some());
    assert!(local.get_blob(&z).await?.is_some());

    account.untrack_database(root).await?;
    assert!(client.wanted_blobs(&account, root).await?.is_empty());
    assert_eq!(
        client.wanted_blobs(&other, other_root).await?,
        vec![y.clone()]
    );
    assert_eq!(local.gc_blobs(COLLECT_ALL).await?.evicted_count, 1);
    assert!(local.get_blob(&z).await?.is_none());
    assert!(
        local.get_blob(&y).await?.is_some(),
        "the other owner still wants Y"
    );
    client.set_wanted_blobs(&other, other_root, &[]).await?;
    assert_eq!(local.gc_blobs(COLLECT_ALL).await?.evicted_count, 1);
    assert!(local.get_blob(&y).await?.is_none());

    drop((client, stop));
    timeout(WAIT, task).await???;
    receiver.sync.stop_server().await?;
    holder.sync.stop_server().await?;
    Ok(())
}

/// Two registrations of different Accounts want X. Releasing or pausing one
/// keeps X while the other owns it; releasing the last makes it collectible.
#[tokio::test]
async fn blob_wanted_union_of_registrations_controls_gc() {
    let (instance, mut first) =
        Instance::create_backend(test_backend().await, NewAccount::passwordless("first"))
            .await
            .unwrap();
    first
        .admin()
        .await
        .unwrap()
        .create_account(NewAccount::passwordless("second"))
        .await
        .unwrap();
    let mut second = instance.login_account("second", "").await.unwrap();
    let first_key = first.get_default_key().unwrap();
    let second_key = second.get_default_key().unwrap();
    let first_db = first.create_database(Doc::new(), &first_key).await.unwrap();
    let other_db = first.create_database(Doc::new(), &first_key).await.unwrap();
    let second_db = second
        .create_database(Doc::new(), &second_key)
        .await
        .unwrap();
    let x = instance.put_blob(b"shared X".to_vec()).await.unwrap();
    let only_first = instance.put_blob(b"first only".to_vec()).await.unwrap();

    // Registration-level declaration, alongside the registration itself.
    first
        .set_wanted_blobs(first_db.root_id(), [x.clone(), only_first.clone()])
        .await
        .unwrap();
    other_db
        .set_wanted_blobs([only_first.clone()])
        .await
        .unwrap();
    second_db.set_wanted_blobs([x.clone()]).await.unwrap();
    // Another Account's registration is not visible through this one.
    assert_eq!(
        second.wanted_blobs(first_db.root_id()).await.unwrap(),
        vec![]
    );
    assert!(
        second
            .set_wanted_blobs(first_db.root_id(), [x.clone()])
            .await
            .is_err(),
        "an Account cannot declare blobs for a registration it does not hold"
    );

    first.untrack_database(first_db.root_id()).await.unwrap();
    assert!(
        first
            .wanted_blobs(first_db.root_id())
            .await
            .unwrap()
            .is_empty()
    );
    instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert!(
        instance.get_blob(&x).await.unwrap().is_some(),
        "second still owns X"
    );
    assert!(
        instance.get_blob(&only_first).await.unwrap().is_some(),
        "the same Account's other registration still owns it"
    );
    second_db.stop_sharing().await.unwrap();
    instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert!(
        instance.get_blob(&x).await.unwrap().is_some(),
        "pause keeps X"
    );

    second.untrack_database(second_db.root_id()).await.unwrap();
    other_db.set_wanted_blobs([]).await.unwrap();
    let report = instance.gc_blobs(COLLECT_ALL).await.unwrap();
    assert_eq!(report.evicted_count, 2);
    assert!(instance.get_blob(&x).await.unwrap().is_none());
    // Releasing ownership never changed Database data.
    assert!(!second_db.snapshot().await.unwrap().is_empty());
}
