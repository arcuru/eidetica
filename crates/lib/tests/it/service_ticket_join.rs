//! Ticket joins and passive reads through a service daemon against a real HTTP peer.

#![cfg(all(unix, feature = "service"))]

use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use eidetica::{
    AccountSession, Database, Entry, Error, Instance, NewAccount, Snapshot, WriteSource,
    account::{AccountError, Identity, IdentityRegistration, IdentityStatus, types::SyncSettings},
    auth::{
        AuthKey, DelegatedTreeRef, Permission, PermissionBounds, SigKey, TreeReference,
        crypto::{
            PrivateKey, PublicKey, create_challenge_response, generate_keypair,
            verify_entry_signature,
        },
        types::{DelegationStep, KeyHint},
    },
    backend::{BackendImpl, VerificationStatus, database::InMemory},
    crdt::Doc,
    entry::ID,
    service::{
        ServiceServer,
        protocol::{
            Handshake, HandshakeAck, PROTOCOL_VERSION, ServerFrame, ServiceRequest,
            ServiceResponse, TicketBootstrapOutcome, TicketBootstrapRequest, read_frame,
            write_frame,
        },
    },
    store::DocStore,
    sync::{
        BootstrapRequest, DatabaseTicket, RequestStatus, SyncError,
        handler::{SyncHandler, SyncHandlerImpl},
        peer_types::Address,
        protocol::{RequestContext, SyncRequest, SyncRequestAuth, SyncResponse},
        transports::http::HttpTransport,
    },
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, UnixStream},
    sync::watch,
    task::JoinHandle,
};

use crate::sync::helpers::{
    setup_global_wildcard_server, setup_sync_enabled_client, start_sync_server,
};

/// A sharing peer on the system clock, like the daemon and its clients, so
/// request proofs signed by a connected client are fresh to it.
struct Peer {
    instance: Instance,
    user: eidetica::account::AccountSession,
    admin_key: eidetica::auth::crypto::PublicKey,
    db: eidetica::Database,
    sync: std::sync::Arc<eidetica::sync::Sync>,
    ticket: DatabaseTicket,
}

impl Peer {
    /// `open` grants every key Write; otherwise requests need approval.
    async fn start(open: bool) -> Self {
        let mut peer = Self::prepare(open).await;
        let address = start_sync_server(&peer.sync).await;
        peer.ticket = DatabaseTicket::with_addresses(peer.tree(), vec![address]);
        peer
    }

    async fn prepare(open: bool) -> Self {
        let (instance, mut user) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await
                .unwrap();
        instance.enable_sync().await.unwrap();
        let admin_key = user.get_default_key().unwrap();
        let mut settings = Doc::new();
        settings.set("name", "shared");
        let db = user.create_database(settings, &admin_key).await.unwrap();
        let device = instance.id();
        db.with_transaction(|tx| async move {
            let settings = tx.get_settings()?;
            settings
                .set_auth_key(
                    &device,
                    AuthKey::active(Some("device"), Permission::Admin(0)),
                )
                .await?;
            if open {
                settings
                    .set_global_auth_key(AuthKey::active(None, Permission::Write(0)))
                    .await?;
            }
            Ok(())
        })
        .await
        .unwrap();
        let tree = db.root_id().clone();
        user.track_database(tree.clone(), &admin_key, SyncSettings::enabled())
            .await
            .unwrap();
        let sync = instance.sync().unwrap();
        let ticket = DatabaseTicket::new(tree);
        Self {
            instance,
            user,
            admin_key,
            db,
            sync,
            ticket,
        }
    }

    fn tree(&self) -> eidetica::entry::ID {
        self.ticket.database_id().clone()
    }
}

/// A daemon whose only user is `alice`.
struct Daemon {
    instance: Instance,
    socket: PathBuf,
    _shutdown: watch::Sender<()>,
    _dir: TempDir,
}

impl Daemon {
    async fn start() -> Self {
        Self::start_with(|_| async { Box::new(InMemory::new()) as Box<dyn BackendImpl> }).await
    }

    async fn start_with<F, Fut>(backend: F) -> Self
    where
        F: FnOnce(PathBuf) -> Fut,
        Fut: Future<Output = Box<dyn BackendImpl>>,
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("daemon.sock");
        let (instance, _alice) = Instance::create_backend(
            backend(dir.path().join("daemon.sqlite")).await,
            NewAccount::passwordless("alice"),
        )
        .await
        .unwrap();
        instance.enable_sync().await.unwrap();
        instance
            .sync()
            .unwrap()
            .register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await
            .unwrap();
        let (shutdown, rx) = watch::channel(());
        let server = ServiceServer::bind(instance.clone(), &socket)
            .await
            .unwrap();
        tokio::spawn(server.run(rx));
        Self {
            instance,
            socket,
            _shutdown: shutdown,
            _dir: dir,
        }
    }

    async fn connect(&self) -> Instance {
        Instance::connect(format!("unix://{}", self.socket.display()))
            .await
            .unwrap()
    }
}

/// Records real HTTP exchanges and allows a test to replace a single reply.
struct ObservedPeer {
    handler: SyncHandlerImpl,
    exchanges: Mutex<Vec<(SyncRequest, SyncResponse)>>,
    nonces: Mutex<BTreeSet<Vec<u8>>>,
    next_reply: Mutex<Option<SyncResponse>>,
}

#[async_trait::async_trait]
impl SyncHandler for ObservedPeer {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        let mut response = self.handler.handle_request(request, context).await;
        if !matches!(request, SyncRequest::Handshake(_)) {
            if let Some(replacement) = self.next_reply.lock().unwrap().take() {
                response = replacement;
            }
            self.exchanges
                .lock()
                .unwrap()
                .push((request.clone(), response.clone()));
        }
        response
    }
}

struct PassiveFixture {
    peer: Peer,
    daemon: Daemon,
    user: AccountSession,
    key: PublicKey,
    peer_agent: Database,
    local_agent: Database,
    observer: Arc<ObservedPeer>,
    http: JoinHandle<()>,
}

impl Drop for PassiveFixture {
    fn drop(&mut self) {
        self.http.abort();
    }
}

impl PassiveFixture {
    async fn start() -> eidetica::Result<Self> {
        let mut peer = Peer::prepare(false).await;
        #[cfg(feature = "sqlite")]
        let daemon = Daemon::start_with(|file| async move {
            Box::new(
                eidetica::backend::database::Sqlite::open(&file)
                    .await
                    .unwrap(),
            ) as Box<dyn BackendImpl>
        })
        .await;
        #[cfg(not(feature = "sqlite"))]
        let daemon = Daemon::start().await;
        let service = daemon.connect().await;
        assert!(service.sync().is_none());
        let mut user = service.login_account("alice", "").await?;
        let key = user.add_private_key(Some("Agent signing key")).await?;
        let login = user.get_default_key()?;
        let device = daemon.instance.id();
        assert_ne!(key, login);
        assert_ne!(key, device);

        // Keep a fixture admin on both replicas so either side can independently
        // append a real revocation without advancing the other side's frontier.
        let agent_admin = PrivateKey::generate();
        let peer_agent = Database::create(&peer.instance, agent_admin.clone(), Doc::new()).await?;
        let tx = peer_agent.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&key, AuthKey::active(None, Permission::Write(10)))
            .await?;
        tx.commit().await?;
        let agent = peer_agent.root_id();
        let agent_cut = peer_agent.snapshot().await?;
        let entries = peer
            .instance
            .backend()
            .local_engine()
            .unwrap()
            .get_tree(agent)
            .await?;
        for entry in entries {
            daemon
                .instance
                .put_entry(
                    agent,
                    VerificationStatus::Unverified,
                    entry,
                    WriteSource::Remote,
                )
                .await?;
        }
        let local_agent = Database::open(&daemon.instance, agent)
            .await?
            .with_key(agent_admin);
        assert_eq!(local_agent.verify().await?.still_unverified, 0);
        assert_eq!(local_agent.snapshot().await?, agent_cut);

        let tx = peer.db.new_transaction().await?;
        tx.get_settings()?
            .add_delegated_tree(DelegatedTreeRef {
                permission_bounds: PermissionBounds {
                    max: Permission::Read,
                    min: None,
                },
                tree: TreeReference {
                    root: agent.clone(),
                    tips: agent_cut.into_tips(),
                },
            })
            .await?;
        tx.commit().await?;
        let auth = peer.db.get_settings().await?.auth_snapshot().await?;
        assert!(auth.get_global_key().is_err());
        assert!(auth.get_key_by_pubkey(&key).is_err());
        for other in [&login, &device] {
            assert!(
                !Database::can_access(&peer.instance, &peer.tree(), other, &Permission::Read)
                    .await?
            );
        }
        assert!(Database::can_access(&peer.instance, &peer.tree(), &key, &Permission::Read).await?);
        assert!(!daemon.instance.has_entry(&peer.tree()).await);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        peer.ticket
            .add_address(Address::http(listener.local_addr()?.to_string()));
        let observer = Arc::new(ObservedPeer {
            handler: SyncHandlerImpl::new(
                peer.instance.clone(),
                peer.sync.sync_tree_root_id().clone(),
            ),
            exchanges: Mutex::default(),
            nonces: Mutex::default(),
            next_reply: Mutex::default(),
        });
        let router = HttpTransport::create_router(observer.clone());
        let http = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Ok(Self {
            peer,
            daemon,
            user,
            key,
            peer_agent,
            local_agent,
            observer,
            http,
        })
    }

    async fn read(&self, signer: &PublicKey) -> eidetica::Result<(Database, Snapshot)> {
        self.user
            .passive_read(
                &self.peer.ticket,
                &self.peer.instance.id(),
                self.peer_agent.root_id(),
                signer,
            )
            .await
    }

    /// Exactly one target exchange, with caller proof and no Join or push fallback.
    fn take_pull(&self, expected_tips: &Snapshot) -> SyncResponse {
        let mut exchanges = std::mem::take(&mut *self.observer.exchanges.lock().unwrap());
        assert_eq!(exchanges.len(), 1, "expected one passive HTTP exchange");
        let (request, response) = exchanges.pop().unwrap();
        let SyncRequest::PassiveRead {
            tree_id,
            agent,
            tips,
            auth,
        } = request
        else {
            panic!("expected a passive read request, got {request:?}");
        };
        assert_eq!(&tree_id, self.peer.ticket.database_id());
        assert_eq!(&agent, self.peer_agent.root_id());
        assert_eq!(&tips, expected_tips);
        assert_eq!(auth.key, self.key);
        auth.verify_passive(&self.peer.instance.id(), &tree_id, &agent, &tips)
            .unwrap();
        assert!(
            self.observer.nonces.lock().unwrap().insert(auth.nonce),
            "each pull needs a fresh proof"
        );
        response
    }

    async fn mark(&self, name: &str, detail: &str) -> eidetica::Result<ID> {
        let tx = self.peer.db.new_transaction().await?;
        tx.get_store::<DocStore>("messages")
            .await?
            .set_string(name, detail)
            .await?;
        let id = tx.commit().await?;
        assert!(
            !self.daemon.instance.has_entry(&id).await,
            "marker arrived before pull"
        );
        Ok(id)
    }

    async fn assert_verified(&self, id: &ID) -> eidetica::Result<()> {
        let backend = self.daemon.instance.backend().local_engine().unwrap();
        assert_eq!(
            backend.get_verification_status(id).await?,
            VerificationStatus::Verified
        );
        Ok(())
    }

    async fn bookkeeping(&self) -> eidetica::Result<PassiveBookkeeping> {
        let tree = self.peer.tree();
        let sync = &self.peer.sync;
        let requests = sync
            .pending_bootstrap_requests()
            .await?
            .into_iter()
            .chain(sync.approved_bootstrap_requests().await?)
            .chain(sync.rejected_bootstrap_requests().await?)
            .filter(|(_, request)| request.tree_id == tree)
            .collect();
        let backend = self.peer.instance.backend().local_engine().unwrap();
        // This dedicated peer handles requests for only this target. Observe the
        // native request sub-DAG, not the whole Sync DB (which also holds routes).
        let request_history = backend
            .get_store(sync.sync_tree_root_id(), "bootstrap_requests")
            .await?
            .iter()
            .map(Entry::id)
            .collect();
        let grant_history = backend
            .get_store(&tree, "_settings")
            .await?
            .iter()
            .map(Entry::id)
            .collect();
        assert_eq!(self.user.tracked_database(&tree).await?, None);
        assert_eq!(self.user.key_mapping(&self.key, &tree)?, None);
        let account = self.user.account().database().snapshot().await?;
        Ok(PassiveBookkeeping {
            requests,
            request_history,
            grant_history,
            account,
        })
    }

    async fn cold_read(&self, marker: &ID) -> eidetica::Result<(Database, Snapshot)> {
        assert!(!self.daemon.instance.has_entry(&self.peer.tree()).await);
        let (db, cut) = self.read(&self.key).await?;
        assert_eq!(db.root_id(), self.peer.ticket.database_id());
        let SyncResponse::PassiveRead(response) = self.take_pull(&Snapshot::EMPTY) else {
            panic!("expected the peer to serve the cold history");
        };
        let ids: BTreeSet<_> = response.missing_entries.iter().map(Entry::id).collect();
        assert!(ids.contains(&self.peer.tree()));
        assert!(ids.contains(marker));
        assert_eq!(cut, Snapshot::from(response.their_tips));
        assert_eq!(cut, self.peer.db.snapshot().await?);
        self.assert_verified(marker).await?;
        assert_eq!(
            read_passive_marker(&db, &cut, "first").await?,
            "first detail"
        );
        Ok((db, cut))
    }

    async fn warm_delta(&self, cold_cut: &Snapshot) -> eidetica::Result<Snapshot> {
        let second = self.mark("second", "second detail").await?;
        let (db, warm_cut) = self.read(&self.key).await?;
        let SyncResponse::PassiveRead(delta) = self.take_pull(cold_cut) else {
            panic!("expected the peer to serve a warm delta");
        };
        assert_eq!(delta.missing_entries.len(), 1);
        assert_eq!(delta.missing_entries[0].id(), second);
        assert_eq!(warm_cut, Snapshot::from(delta.their_tips));
        assert_eq!(warm_cut, self.peer.db.snapshot().await?);
        self.assert_verified(&second).await?;
        assert_eq!(
            read_passive_marker(&db, &warm_cut, "first").await?,
            "first detail"
        );
        assert_eq!(
            read_passive_marker(&db, &warm_cut, "second").await?,
            "second detail"
        );
        Ok(warm_cut)
    }
}

#[derive(Debug, PartialEq)]
struct PassiveBookkeeping {
    requests: BTreeMap<String, BootstrapRequest>,
    request_history: BTreeSet<ID>,
    grant_history: BTreeSet<ID>,
    account: Snapshot,
}

async fn read_passive_marker(
    db: &Database,
    cut: &Snapshot,
    marker: &str,
) -> eidetica::Result<String> {
    db.new_transaction_at(cut)
        .await?
        .get_store::<DocStore>("messages")
        .await?
        .get_string(marker)
        .await
}

async fn revoke_agent_key(agent: &Database, key: &PublicKey) -> eidetica::Result<ID> {
    let tx = agent.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(key).await?;
    tx.commit().await
}

#[tokio::test]
async fn connected_passive_read_cold_warm_delta_and_unchanged() -> eidetica::Result<()> {
    let fixture = PassiveFixture::start().await?;
    let first = fixture.mark("first", "first detail").await?;
    let before = fixture.bookkeeping().await?;
    assert!(before.requests.is_empty());
    assert!(before.request_history.is_empty());
    assert!(!before.grant_history.is_empty());
    let (_, cold_cut) = fixture.cold_read(&first).await?;
    assert_eq!(fixture.bookkeeping().await?, before);

    let warm_cut = fixture.warm_delta(&cold_cut).await?;
    assert_eq!(fixture.bookkeeping().await?, before);

    let (db, unchanged) = fixture.read(&fixture.key).await?;
    let SyncResponse::PassiveRead(delta) = fixture.take_pull(&warm_cut) else {
        panic!("an unchanged read must succeed");
    };
    assert!(delta.missing_entries.is_empty());
    assert_eq!(unchanged, warm_cut);
    assert_eq!(
        read_passive_marker(&db, &unchanged, "second").await?,
        "second detail"
    );
    assert_eq!(fixture.bookkeeping().await?, before);
    Ok(())
}

#[tokio::test]
async fn connected_passive_read_accepts_newly_verified_identity_key_without_target_advance()
-> eidetica::Result<()> {
    let mut fixture = PassiveFixture::start().await?;
    let first = fixture.mark("first", "first detail").await?;
    let (_, target_cut) = fixture.cold_read(&first).await?;
    fixture.key = fixture
        .user
        .add_private_key(Some("New Agent member"))
        .await?;
    let before = fixture.bookkeeping().await?;

    // The held target must not divulge its tips before the new key is a member.
    assert!(fixture.read(&fixture.key).await.is_err());
    assert!(fixture.observer.exchanges.lock().unwrap().is_empty());

    let agent = fixture.peer_agent.root_id();
    let tx = fixture.peer_agent.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&fixture.key, AuthKey::active(None, Permission::Write(10)))
        .await?;
    let grant = tx.commit().await?;
    let entry = fixture
        .peer
        .instance
        .backend()
        .local_engine()
        .unwrap()
        .get(&grant)
        .await?;
    fixture
        .daemon
        .instance
        .put_entry(
            agent,
            VerificationStatus::Unverified,
            entry,
            WriteSource::Remote,
        )
        .await?;
    assert_eq!(fixture.local_agent.verify().await?.still_unverified, 0);
    fixture.assert_verified(&grant).await?;
    let agent_cut = Snapshot::from([grant]);
    assert_eq!(fixture.peer_agent.snapshot().await?, agent_cut);
    assert_eq!(fixture.local_agent.snapshot().await?, agent_cut);
    assert_eq!(fixture.peer.db.snapshot().await?, target_cut);

    let (db, cut) = fixture.read(&fixture.key).await?;
    let SyncResponse::PassiveRead(delta) = fixture.take_pull(&target_cut) else {
        panic!("the newly Verified Identity member must have live read access");
    };
    assert!(delta.missing_entries.is_empty());
    assert_eq!(cut, target_cut);
    assert_eq!(
        read_passive_marker(&db, &cut, "first").await?,
        "first detail"
    );
    assert_eq!(fixture.bookkeeping().await?, before);
    Ok(())
}

#[tokio::test]
async fn connected_passive_read_requires_peer_and_verified_response() -> eidetica::Result<()> {
    use eidetica::sync::protocol::IncrementalResponse;

    let fixture = PassiveFixture::start().await?;
    let first = fixture.mark("first", "first detail").await?;
    let (_, cut) = fixture.cold_read(&first).await?;
    let before = fixture.bookkeeping().await?;
    assert!(
        fixture
            .user
            .passive_read(
                &fixture.peer.ticket,
                &fixture.daemon.instance.id(),
                fixture.peer_agent.root_id(),
                &fixture.key,
            )
            .await
            .is_err()
    );
    assert!(fixture.observer.exchanges.lock().unwrap().is_empty());

    let second = fixture.mark("second", "not yet confirmed").await?;
    let missing = IncrementalResponse {
        tree_id: fixture.peer.tree(),
        their_tips: vec![second.clone()],
        missing_entries: vec![],
    };
    let foreign = fixture
        .peer
        .instance
        .backend()
        .local_engine()
        .unwrap()
        .get(fixture.peer.user.account().database().root_id())
        .await?;
    for reply in [
        SyncResponse::Error("unsupported".into()),
        SyncResponse::Incremental(missing.clone()),
        SyncResponse::PassiveRead(missing.clone()),
        SyncResponse::PassiveRead(IncrementalResponse {
            their_tips: cut.tips().to_vec(),
            missing_entries: vec![foreign.clone()],
            ..missing
        }),
    ] {
        *fixture.observer.next_reply.lock().unwrap() = Some(reply);
        assert!(fixture.read(&fixture.key).await.is_err());
        fixture.take_pull(&cut);
        assert!(!fixture.daemon.instance.has_entry(&second).await);
        assert!(!fixture.daemon.instance.has_entry(&foreign.id()).await);
        assert_eq!(fixture.bookkeeping().await?, before);
    }
    Ok(())
}

#[tokio::test]
async fn connected_passive_read_cold_peer_revocation() -> eidetica::Result<()> {
    assert_peer_agent_revocation(false).await
}

#[tokio::test]
async fn connected_passive_read_warm_peer_revocation() -> eidetica::Result<()> {
    assert_peer_agent_revocation(true).await
}

async fn assert_peer_agent_revocation(warm: bool) -> eidetica::Result<()> {
    let fixture = PassiveFixture::start().await?;
    let first = fixture.mark("first", "first detail").await?;
    let held_cut = if warm {
        let (_, cut) = fixture.cold_read(&first).await?;
        fixture.warm_delta(&cut).await?
    } else {
        Snapshot::EMPTY
    };
    let stale_agent = fixture.local_agent.snapshot().await?;
    let revoked = revoke_agent_key(&fixture.peer_agent, &fixture.key).await?;
    assert_eq!(
        fixture.peer_agent.snapshot().await?,
        Snapshot::from([revoked])
    );
    assert_ne!(fixture.peer_agent.snapshot().await?, stale_agent);
    let fresh = fixture.mark("after_revoke", "must not transfer").await?;
    let before = fixture.bookkeeping().await?;
    for _ in 0..3 {
        let error = fixture.read(&fixture.key).await.unwrap_err();
        assert!(!is_pending(&error));
        assert!(matches!(
            fixture.take_pull(&held_cut),
            SyncResponse::Error(_)
        ));
        assert_eq!(fixture.local_agent.snapshot().await?, stale_agent);
        assert!(!fixture.daemon.instance.has_entry(&fresh).await);
        assert_eq!(
            fixture
                .daemon
                .instance
                .has_entry(&fixture.peer.tree())
                .await,
            warm
        );
        if warm {
            fixture.assert_verified(&first).await?;
            let unchanged = Database::open(&fixture.daemon.instance, &fixture.peer.tree()).await?;
            assert_eq!(unchanged.snapshot().await?, held_cut);
        }
        assert_eq!(fixture.bookkeeping().await?, before);
    }
    Ok(())
}

#[tokio::test]
async fn connected_passive_read_local_revocation_and_wrong_signer_never_advertise_held_tips()
-> eidetica::Result<()> {
    let fixture = PassiveFixture::start().await?;
    let first = fixture.mark("first", "first detail").await?;
    let (held, cut) = fixture.cold_read(&first).await?;
    let before = fixture.bookkeeping().await?;

    let login = fixture.user.get_default_key()?;
    assert!(fixture.read(&login).await.is_err());
    assert!(fixture.observer.exchanges.lock().unwrap().is_empty());
    assert_eq!(fixture.bookkeeping().await?, before);

    let agent_cut = fixture.peer_agent.snapshot().await?;
    let revoked = revoke_agent_key(&fixture.local_agent, &fixture.key).await?;
    fixture.assert_verified(&revoked).await?;
    assert_eq!(
        fixture.local_agent.snapshot().await?,
        Snapshot::from([revoked])
    );
    assert_ne!(fixture.local_agent.snapshot().await?, agent_cut);
    assert_eq!(fixture.peer_agent.snapshot().await?, agent_cut);
    assert!(
        Database::can_access(
            &fixture.peer.instance,
            &fixture.peer.tree(),
            &fixture.key,
            &Permission::Read
        )
        .await?
    );
    let fresh = fixture
        .mark("after_local_revoke", "must not transfer")
        .await?;
    for _ in 0..3 {
        assert!(fixture.read(&fixture.key).await.is_err());
        assert!(
            fixture.observer.exchanges.lock().unwrap().is_empty(),
            "local denial must not send held tips"
        );
        assert!(
            read_passive_marker(&held, &cut, "first").await.is_err(),
            "the old scoped handle must not expose its historical cut after local revocation"
        );
        assert!(!fixture.daemon.instance.has_entry(&fresh).await);
        fixture.assert_verified(&first).await?;
        assert_eq!(fixture.bookkeeping().await?, before);
    }
    Ok(())
}

#[tokio::test]
async fn connected_explicit_join_changes_passive_request_observers() -> eidetica::Result<()> {
    let mut fixture = PassiveFixture::start().await?;
    fixture.mark("first", "first detail").await?;
    // An actual outsider, not a former member at a committed Agent cut:
    // explicit Join can recognize historical authority at that cut.
    fixture.key = fixture.user.add_private_key(Some("unadmitted")).await?;
    let before = fixture.bookkeeping().await?;
    let error = fixture
        .user
        .join(
            &fixture.peer.ticket,
            &fixture.key,
            Permission::Read,
            SyncSettings::disabled(),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        is_pending(&error),
        "expected explicit Join to create Pending: {error:?}"
    );
    let pending = fixture.bookkeeping().await?;
    assert_eq!(pending.requests.len(), before.requests.len() + 1);
    let (id, request) = pending.requests.first_key_value().unwrap();
    assert!(!before.requests.contains_key(id));
    assert_eq!(request.requesting_pubkey, fixture.key);
    assert_eq!(request.status, RequestStatus::Pending);
    assert_eq!(
        pending.request_history.len(),
        before.request_history.len() + 1
    );
    assert_eq!(pending.grant_history, before.grant_history);
    assert_eq!(pending.account, before.account);
    fixture.observer.exchanges.lock().unwrap().clear();

    assert!(fixture.read(&fixture.key).await.is_err());
    assert!(matches!(
        fixture.take_pull(&Snapshot::EMPTY),
        SyncResponse::Error(_)
    ));
    assert!(
        !fixture
            .daemon
            .instance
            .has_entry(&fixture.peer.tree())
            .await
    );
    assert_eq!(
        fixture.bookkeeping().await?,
        pending,
        "passive denial must leave existing Pending untouched"
    );
    Ok(())
}

#[tokio::test]
async fn embedded_identity_membership_uses_shared_request_lifecycle() -> eidetica::Result<()> {
    identity_membership_round_trip(false, false).await
}

#[tokio::test]
async fn connected_identity_membership_on_missing_root() -> eidetica::Result<()> {
    identity_membership_round_trip(true, false).await
}

#[tokio::test]
async fn connected_identity_membership_on_replicated_public_root() -> eidetica::Result<()> {
    identity_membership_round_trip(true, true).await
}

async fn identity_membership_round_trip(connected: bool, replicated: bool) -> eidetica::Result<()> {
    let sharer = Daemon::start().await;
    let requester = Daemon::start().await;
    let (owner_client, requester_client) = if connected {
        (sharer.connect().await, requester.connect().await)
    } else {
        (sharer.instance.clone(), requester.instance.clone())
    };
    if connected {
        assert!(owner_client.sync().is_none() && requester_client.sync().is_none());
    }
    let mut owner = owner_client.login_account("alice", "").await?;
    let mut joiner = requester_client.login_account("alice", "").await?;
    let owner_key = owner.get_default_key()?;
    let key = joiner.add_private_key(Some("new member")).await?;
    assert_ne!(key, owner_key);

    let identity = owner.create_identity("team", &owner_key).await?;
    let other = owner.create_identity("other", &owner_key).await?;
    let root = identity.root_id();
    let sharer_sync = sharer.instance.sync().unwrap();
    sharer_sync.accept_connections().await?;
    identity.database().share().await?;
    let ticket = identity.ticket().await?;
    assert_eq!(ticket.database_id(), root);
    if replicated {
        requester
            .instance
            .sync()
            .unwrap()
            .sync_with_ticket(&ticket)
            .await?;
        assert!(requester.instance.has_database(root).await);
        let public = joiner
            .acting_as(&key, None)?
            .open_database(&requester_client, root)
            .await?;
        assert_eq!(public.current_permission().await?, Permission::Read);
        assert!(
            public
                .get_settings()
                .await?
                .auth_snapshot()
                .await?
                .get_key_by_pubkey(&key)
                .is_err()
        );
    } else {
        assert!(!requester.instance.has_database(root).await);
    }

    let permission = Permission::Write(5);
    let invalid_root = if replicated { root } else { other.root_id() };
    Box::pin(assert_addressless_membership_refused(
        &mut joiner,
        &DatabaseTicket::new(invalid_root.clone()),
        &key,
        permission,
    ))
    .await?;
    let unreachable = DatabaseTicket::new(root.clone());
    assert!(matches!(
        joiner
            .register_identity("team", &ticket, &key, permission, SyncSettings::disabled())
            .await?,
        IdentityRegistration::Pending
    ));
    assert_eq!(joiner.identity_id("team").await?.as_ref(), Some(root));
    assert!(joiner.get_identity("team").await?.is_none());
    assert!(joiner.activate_identity("team").await.is_err());
    let pending = owner.pending_access_requests(root, &owner_key).await?;
    let [(request_id, request)] = pending.as_slice() else {
        panic!("expected one request: {pending:?}")
    };
    assert_eq!(&request.requesting_pubkey, &key);
    assert_eq!(request.requested_permission, permission);
    assert!(request.require_direct_key);
    assert!(
        owner
            .pending_access_requests(other.root_id(), &owner_key)
            .await?
            .is_empty()
    );
    assert!(
        owner
            .complete_access_request(other.root_id(), request_id, &owner_key)
            .await
            .is_err()
    );

    // Proof of an ordinary member key is not decision authority.
    let weaker = owner.add_private_key(Some("write only")).await?;
    identity
        .add_key(&weaker, AuthKey::active(None, Permission::Write(10)))
        .await?;
    assert!(owner.pending_access_requests(root, &weaker).await.is_err());
    assert!(
        owner
            .reject_access_request(root, request_id, &weaker)
            .await
            .is_err()
    );
    assert!(
        owner
            .complete_access_request(root, request_id, &weaker)
            .await
            .is_err()
    );
    assert!(
        owner
            .complete_access_request(root, request_id, &owner_key)
            .await
            .is_err()
    );
    identity
        .add_key(&key, AuthKey::active(None, Permission::Write(6)))
        .await?;
    assert!(
        owner
            .complete_access_request(root, request_id, &owner_key)
            .await
            .is_err(),
        "insufficient priority is not the requested grant"
    );
    if replicated {
        requester
            .instance
            .sync()
            .unwrap()
            .sync_with_ticket(&ticket)
            .await?;
        assert!(
            joiner.activate_identity("team").await.is_err(),
            "activation must not accept a weaker verified grant"
        );
    }

    // Relogin sees the same local request. A failed retry keeps it; identical
    // requests, even with changed local preferences, keep the same remote ID.
    joiner.logout()?;
    let mut joiner = requester_client.login_account("alice", "").await?;
    let previous = joiner.tracked_identity("team").await?.unwrap();
    assert_eq!(previous.status, IdentityStatus::Pending);
    assert!(
        matches!(joiner.register_identity("team", &ticket, &key, Permission::Read, SyncSettings::disabled()).await,
        Err(Error::Account(error)) if matches!(*error, AccountError::IdentityRegistrationConflict { .. }))
    );
    assert!(
        joiner
            .register_identity(
                "team",
                &unreachable,
                &key,
                permission,
                SyncSettings::disabled()
            )
            .await
            .is_err()
    );
    assert_eq!(joiner.tracked_identity("team").await?, Some(previous));
    let settings = SyncSettings::disabled().with_interval(456);
    assert!(matches!(
        joiner
            .register_identity("team", &ticket, &key, permission, settings.clone())
            .await?,
        IdentityRegistration::Pending
    ));
    assert_eq!(
        owner.pending_access_requests(root, &owner_key).await?[0].0,
        *request_id
    );
    assert_eq!(
        joiner
            .tracked_identity("team")
            .await?
            .unwrap()
            .pending_sync_settings(),
        Some(&settings)
    );

    // Keep the separate rejection scenario's future out of this already large
    // debug-build test frame. The embedded path uses the default thread stack.
    Box::pin(assert_membership_rejection(
        &mut joiner,
        &owner,
        &identity,
        &ticket,
    ))
    .await?;

    identity
        .add_key(&key, AuthKey::active(None, permission))
        .await?;
    if connected {
        owner
            .complete_access_request(root, request_id, &owner_key)
            .await?;
    } else {
        // A durable grant can survive interruption before recording the
        // decision. The retry below must verify it without a second grant.
        assert_eq!(
            owner.pending_access_requests(root, &owner_key).await?[0].0,
            *request_id
        );
    }

    let IdentityRegistration::Active(member) = joiner
        .register_identity("team", &ticket, &key, permission, settings.clone())
        .await?
    else {
        panic!("verified grant should permit activation")
    };
    assert_eq!(member.root_id(), root);
    assert_eq!(
        member.keys().await?.get_key_by_pubkey(&key)?.permissions(),
        &permission
    );
    assert_eq!(joiner.database(root).await?.sync_settings, settings);
    let tx = member.database().new_transaction().await?;
    tx.get_store::<DocStore>("messages")
        .await?
        .set("signed", "new member")
        .await?;
    let entry = tx.commit().await?;
    let verified = member.database().get_entry(&entry).await?;
    assert!(
        matches!(verified.auth().key, SigKey::Direct { ref hint } if hint.pubkey.as_ref() == Some(&key))
    );
    eidetica::auth::crypto::verify_entry_signature(&verified, &key)?;
    assert_eq!(
        read_string(member.database(), "signed").await?,
        "new member"
    );

    let grant_snapshot = identity.database().snapshot().await?;
    owner
        .complete_access_request(root, request_id, &owner_key)
        .await?;
    owner
        .complete_access_request(root, request_id, &owner_key)
        .await?;
    assert!(
        owner
            .reject_access_request(root, request_id, &owner_key)
            .await
            .is_err()
    );
    assert!(
        owner
            .pending_access_requests(root, &owner_key)
            .await?
            .is_empty()
    );
    assert_eq!(
        identity.database().snapshot().await?,
        grant_snapshot,
        "finalization never rewrites the signed grant"
    );

    // The actual login persistence contains an encrypted credential, not a
    // serialized plaintext key. The positive control checks the same bundle
    // can recover the precise requester key after the on-wire exchanges.
    let engine = requester.instance.backend().local_engine().unwrap();
    let bytes = engine
        .local_account_record(&format!("account-state:{}", joiner.login_id()))
        .await?
        .unwrap();
    let secret = joiner.get_signing_key(&key)?.to_prefixed_string();
    assert!(
        !std::str::from_utf8(&bytes)
            .unwrap()
            .contains(secret.as_str())
    );
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let eidetica::account::KeyStorage::Encrypted { bundle } =
        serde_json::from_value(value["credentials"].clone())?;
    assert_eq!(
        bundle
            .unlock_for(joiner.account().id(), "")?
            .signer(&key)?
            .public_key(),
        key
    );
    sharer_sync.stop_server().await?;
    Ok(())
}

async fn assert_addressless_membership_refused(
    joiner: &mut AccountSession,
    ticket: &DatabaseTicket,
    key: &PublicKey,
    permission: Permission,
) -> eidetica::Result<()> {
    let error = joiner
        .register_identity("team", ticket, key, permission, SyncSettings::disabled())
        .await
        .unwrap_err();
    assert!(
        match &error {
            Error::Sync(error) =>
                matches!(error.as_ref(), SyncError::InvalidAddress(message) if message == "Ticket has no address hints"),
            Error::Io(error) =>
                error.to_string().starts_with("[sync::InvalidAddress]")
                    && error.to_string().ends_with("Ticket has no address hints"),
            _ => false,
        },
        "unexpected addressless registration error: {error:?}"
    );
    assert!(joiner.tracked_identity("team").await?.is_none());
    assert!(joiner.identity_id("team").await?.is_none());
    Ok(())
}

async fn assert_membership_rejection(
    joiner: &mut AccountSession,
    owner: &AccountSession,
    identity: &Identity,
    ticket: &DatabaseTicket,
) -> eidetica::Result<()> {
    let root = identity.root_id();
    let owner_key = identity.key_id();
    let key = joiner.add_private_key(Some("read candidate")).await?;
    // Explicit Read membership stays pending despite the public floor.
    assert!(matches!(
        joiner
            .register_identity(
                "rejected",
                ticket,
                &key,
                Permission::Read,
                SyncSettings::disabled()
            )
            .await?,
        IdentityRegistration::Pending
    ));
    let (rejected, _) = owner
        .pending_access_requests(root, owner_key)
        .await?
        .into_iter()
        .find(|(_, request)| request.requesting_pubkey == key)
        .unwrap();
    owner
        .reject_access_request(root, &rejected, owner_key)
        .await?;
    owner
        .reject_access_request(root, &rejected, owner_key)
        .await?;
    assert!(
        owner
            .complete_access_request(root, &rejected, owner_key)
            .await
            .is_err()
    );
    assert!(
        matches!(joiner.register_identity("rejected", ticket, &key, Permission::Read, SyncSettings::disabled()).await,
        Err(Error::Sync(error)) if matches!(error.as_ref(), SyncError::BootstrapRejected { request_id, .. } if request_id == &rejected))
    );
    assert!(joiner.activate_identity("rejected").await.is_err());
    assert!(identity.keys().await?.get_key_by_pubkey(&key).is_err());
    Ok(())
}

fn is_pending(error: &Error) -> bool {
    matches!(error, Error::Sync(e) if matches!(**e, SyncError::BootstrapPending { .. }))
}

async fn read_string(db: &eidetica::Database, key: &str) -> eidetica::Result<String> {
    db.get_store_viewer::<DocStore>("messages")
        .await?
        .get_string(key)
        .await
}

#[tokio::test]
async fn connected_join_uses_and_rechecks_delegated_write() -> eidetica::Result<()> {
    let daemon = Daemon::start().await;
    let admin_client = daemon.connect().await;
    let admin = admin_client.login_account("alice", "").await?;
    admin
        .admin()
        .await?
        .create_account(NewAccount::passwordless("app"))
        .await?;
    let client = daemon.connect().await;
    assert!(client.sync().is_none());
    let mut app = client.login_account("app", "").await?;
    let app_key = app.add_private_key(Some("executor".into())).await?;
    let device = daemon.instance.id();
    assert_ne!(app_key, device);

    let mut peer = Peer::start(false).await;
    let permission = Permission::Write(5);
    // Establish direct membership on the authority tree before sharing the target.
    let authority = peer
        .user
        .create_database(Doc::new(), &peer.admin_key)
        .await?;
    let tx = authority.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&peer.instance.id(), AuthKey::active(None, Permission::Read))
        .await?;
    tx.get_settings()?
        .set_auth_key(&app_key, AuthKey::active(None, Permission::Write(0)))
        .await?;
    tx.get_settings()?
        .set_auth_key(&device, AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    let authority_ticket = authority.share_ticket().await?;
    let member = Box::pin(app.join(
        &authority_ticket,
        &app_key,
        permission,
        SyncSettings::disabled(),
        None,
    ))
    .await?;
    assert_eq!(member.auth_identity(), Some(&SigKey::from_pubkey(&app_key)));
    assert_eq!(member.current_permission().await?, Permission::Write(0));

    let authority_root = authority.root_id().clone();
    let tips = authority.snapshot().await?.into_tips();
    let target = &peer.db;
    let tx = target.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&device, AuthKey::active(None, Permission::Read))
        .await?;
    tx.get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            tree: TreeReference {
                root: authority_root.clone(),
                tips: tips.clone(),
            },
            permission_bounds: PermissionBounds {
                max: permission,
                min: None,
            },
        })
        .await?;
    tx.commit().await?;
    let ticket = peer.ticket;
    let root = target.root_id();
    assert!(app.tracked_database(root).await?.is_none());

    let joined = Box::pin(app.join(
        &ticket,
        &app_key,
        permission,
        SyncSettings::disabled(),
        None,
    ))
    .await
    .expect("the existing delegation should authorize a Write join without approval");
    assert_eq!(joined.root_id(), root);
    assert_eq!(joined.current_permission().await?, permission);
    let auth = joined.get_settings().await?.auth_snapshot().await?;
    assert!(auth.get_key_by_pubkey(&app_key).is_err());
    assert!(auth.get_global_permission().is_none());
    let expected = SigKey::Delegation {
        path: vec![DelegationStep {
            tree: authority_root,
            tips,
        }],
        hint: KeyHint::from_pubkey(&app_key),
    };
    let entry = joined
        .get_entry(write_message(&joined, "joined").await?)
        .await?;
    assert_eq!(entry.auth().key, expected);
    verify_entry_signature(&entry, &app_key)?;

    app.logout()?;
    let returning = daemon.connect().await;
    let app = returning.login_account("app", "").await?;
    assert_eq!(app.database(root).await?.key_id, app_key);
    let reopened = app.open_database(root).await?;
    let entry = reopened
        .get_entry(write_message(&reopened, "reopened").await?)
        .await?;
    assert_eq!(entry.auth().key, expected);
    verify_entry_signature(&entry, &app_key)?;
    assert_eq!(read_string(&reopened, "signed").await?, "reopened");
    assert_eq!(read_string(&joined, "signed").await?, "reopened");

    let tx = authority.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&app_key).await?;
    let revocation = tx.commit().await?;
    assert!(!daemon.instance.has_entry(&revocation).await);
    // Pull only the authority tree over HTTP, using the daemon's still-active Read grant.
    Box::pin(
        daemon
            .instance
            .sync()
            .unwrap()
            .sync_with_ticket(&authority_ticket),
    )
    .await?;
    let receiver = daemon.instance.backend().local_engine().unwrap();
    assert_eq!(
        receiver.get_verification_status(&revocation).await?,
        VerificationStatus::Verified
    );

    for (label, db) in [("joined", &joined), ("reopened", &reopened)] {
        let error = write_message(db, "revoked")
            .await
            .expect_err("a retained handle must lose Write after revocation");
        assert_revoked_denial(label, &error, root, &app_key);
    }
    let error = match app.open_database(root).await {
        Ok(db) => write_message(&db, "revoked mapping")
            .await
            .expect_err("a fresh handle must not restore Write after revocation"),
        Err(error) => error,
    };
    assert_revoked_denial("fresh open or write", &error, root, &app_key);
    peer.sync.stop_server().await?;
    Ok(())
}

fn assert_revoked_denial(label: &str, error: &Error, root: &eidetica::ID, key: &PublicKey) {
    // The service currently decodes this wire error as Io. Require the daemon's
    // authorization code for this tree and signer, not an arbitrary I/O failure.
    let denial = format!(
        "[auth::PermissionDenied] Permission denied: tree {root}: pubkey {key} not permitted for "
    );
    assert!(
        matches!(error, Error::Io(error)
            if matches!(error.to_string().strip_prefix(denial.as_str()), Some("Read" | "Write"))),
        "{label}: expected authorization denial after revocation, got {error:?}"
    );
}

async fn write_message(db: &eidetica::Database, value: &str) -> eidetica::Result<eidetica::ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("messages")
        .await?
        .set_string("signed", value)
        .await?;
    tx.commit().await
}

/// Global Write authorizes both the joining user and the daemon device; this
/// is not private device enrollment. The daemon owns every network exchange.
#[tokio::test]
async fn connected_join_opens_database_and_wildcard_authorizes_daemon_sync() {
    let peer = Peer::start(true).await;
    let (tree, ticket, peer_db) = (peer.tree(), peer.ticket.clone(), peer.db.clone());
    peer_db
        .with_transaction(|tx| async move {
            tx.get_store::<DocStore>("messages")
                .await?
                .set_string("from_peer", "hello")
                .await
        })
        .await
        .unwrap();

    let daemon = Daemon::start().await;
    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    // A key other than the login key must be proven to the daemon first.
    let key = user.add_private_key(Some("joiner")).await.unwrap();

    let db = user
        .join(
            &ticket,
            &key,
            Permission::Write(5),
            SyncSettings::on_commit().with_interval(19),
            None,
        )
        .await
        .expect("an authorized ticket join should open the database");

    assert_eq!(db.root_id(), &tree);
    assert_eq!(read_string(&db, "from_peer").await.unwrap(), "hello");
    let tracked = user.database(&tree).await.unwrap();
    assert_eq!(tracked.key_id, key);
    assert!(tracked.sync_settings.sync_enabled);
    assert_eq!(tracked.sync_settings.interval_seconds, Some(19));
    assert!(db.is_shared().await.unwrap());
    assert!(
        service.sync().is_none(),
        "a connected client must not start its own sync engine"
    );
    assert!(
        user.open_database(&tree).await.is_ok(),
        "the recorded mapping must make the database openable again"
    );

    // Client write -> daemon -> peer.
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("messages")
            .await?
            .set_string("from_client", "world")
            .await
    })
    .await
    .unwrap();
    daemon.instance.flush_sync().await.unwrap();
    assert_eq!(read_string(&peer_db, "from_client").await.unwrap(), "world");

    // Peer write -> daemon, pulled by the daemon's own sync engine.
    peer_db
        .with_transaction(|tx| async move {
            tx.get_store::<DocStore>("messages")
                .await?
                .set_string("later", "again")
                .await
        })
        .await
        .unwrap();
    daemon
        .instance
        .sync()
        .unwrap()
        .sync_tree_with_peer(&peer.instance.id(), &tree)
        .await
        .unwrap();
    assert_eq!(read_string(&db, "later").await.unwrap(), "again");

    peer.sync.stop_server().await.unwrap();
}

/// Pending keeps only the peer request; retry after approval records Account state.
#[tokio::test]
async fn connected_join_pending_then_approved_retry_opens_database() {
    let peer = Peer::start(false).await;
    let (tree, ticket) = (peer.tree(), peer.ticket.clone());

    let daemon = Daemon::start().await;
    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let mut metadata = Doc::new();
    metadata.set("device", "laptop");
    let settings = SyncSettings::on_commit().with_interval(29);
    let user_before = user.account().database().snapshot().await.unwrap();

    let error = user
        .join(
            &ticket,
            &key,
            Permission::Write(5),
            settings.clone(),
            Some(metadata),
        )
        .await
        .expect_err("a manual-approval peer should leave the join pending");
    assert!(
        is_pending(&error),
        "expected BootstrapPending, got {error:?}"
    );
    assert!(user.database(&tree).await.is_err());
    assert_eq!(user.key_mapping(&key, &tree).unwrap(), None);
    assert_eq!(
        user_before,
        user.account().database().snapshot().await.unwrap()
    );
    assert!(user.open_database(&tree).await.is_err());

    // Retrying while still pending resumes the same request.
    let retry = user
        .join(&ticket, &key, Permission::Write(5), settings.clone(), None)
        .await
        .unwrap_err();
    assert!(
        is_pending(&retry),
        "expected BootstrapPending, got {retry:?}"
    );
    assert_eq!(
        user_before,
        user.account().database().snapshot().await.unwrap()
    );
    let pending = peer.sync.pending_bootstrap_requests().await.unwrap();
    assert_eq!(pending.len(), 1, "a retry must not duplicate the request");
    let (request_id, request) = &pending[0];
    assert_eq!(request.requesting_pubkey, key);
    assert_eq!(
        request
            .metadata
            .as_ref()
            .and_then(|m| m.get_as::<String>("device")),
        Some("laptop".to_string()),
        "approver metadata must cross the socket"
    );

    peer.user
        .approve_bootstrap_request(&peer.sync, request_id, &peer.admin_key)
        .await
        .unwrap();
    assert!(
        user.open_database(&tree).await.is_err(),
        "peer approval alone must not complete the join"
    );
    let db = user
        .join(&ticket, &key, Permission::Write(5), settings, None)
        .await
        .expect("join should succeed once approved");
    let auth = peer
        .db
        .new_transaction()
        .await
        .unwrap()
        .get_settings()
        .unwrap()
        .auth_snapshot()
        .await
        .unwrap();
    assert!(
        auth.get_key_by_pubkey(&daemon.instance.id()).is_err(),
        "approving the user key must not enroll the daemon device"
    );
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("messages")
            .await?
            .set_string("approved", "yes")
            .await
    })
    .await
    .expect("the approved key should be able to write");

    peer.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn connected_join_reports_rejection() {
    let peer = Peer::start(false).await;
    let ticket = peer.ticket.clone();

    let daemon = Daemon::start().await;
    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();

    let error = user
        .join(
            &ticket,
            &key,
            Permission::Write(5),
            SyncSettings::on_commit(),
            None,
        )
        .await
        .unwrap_err();
    assert!(is_pending(&error));
    let pending = peer.sync.pending_bootstrap_requests().await.unwrap();
    peer.user
        .reject_bootstrap_request(&peer.sync, &pending[0].0, &peer.admin_key)
        .await
        .unwrap();

    let error = user
        .join(
            &ticket,
            &key,
            Permission::Write(5),
            SyncSettings::on_commit(),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Sync(e) if matches!(**e, SyncError::BootstrapRejected { .. })),
        "expected BootstrapRejected, got {error:?}"
    );

    peer.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn connected_join_with_unreachable_ticket_records_nothing() {
    let daemon = Daemon::start().await;
    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    // Bind and drop a listener so the port is closed.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = Address::http(closed.local_addr().unwrap().to_string());
    drop(closed);
    let tree = eidetica::entry::ID::from_bytes("absent-database");
    let ticket = DatabaseTicket::with_addresses(tree.clone(), vec![address]);

    user.join(
        &ticket,
        &key,
        Permission::Read,
        SyncSettings::on_commit(),
        None,
    )
    .await
    .expect_err("an unreachable ticket cannot be joined");
    assert!(
        user.database(&tree).await.is_err(),
        "a failed join must not track the database"
    );
}

/// Read the next response frame, failing on notifications.
async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> ServiceResponse {
    match read_frame::<_, ServerFrame>(reader).await.unwrap().unwrap() {
        ServerFrame::Response(response) => *response,
        ServerFrame::Notification(n) => panic!("unexpected notification: {n:?}"),
    }
}

async fn request<R, W>(reader: &mut R, writer: &mut W, request: ServiceRequest) -> ServiceResponse
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    write_frame(writer, &request).await.unwrap();
    read_response(reader).await
}

/// The daemon acts only for a key the connection has proven, and only with a
/// proof that covers the route it selected; a refused request leaves nothing
/// pending on the peer. The wire request carries a proof, never a private key.
#[tokio::test]
async fn daemon_refuses_unproven_keys_and_mismatched_proofs() {
    let peer = Peer::start(false).await;
    let (tree, ticket) = (peer.tree(), peer.ticket.clone());

    let daemon = Daemon::start().await;
    let alice = daemon.instance.login_account("alice", "").await.unwrap();
    let login_key = alice
        .get_signing_key(&alice.get_default_key().unwrap())
        .unwrap();

    let stream = UnixStream::connect(&daemon.socket).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    write_frame(
        &mut writer,
        &Handshake {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: eidetica::service::protocol::PROTOCOL_REVISION,
        },
    )
    .await
    .unwrap();
    let _: HandshakeAck = read_frame(&mut reader).await.unwrap().unwrap();

    // Before login, even route selection is refused.
    let response = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TicketBootstrapPrepare {
            ticket: ticket.clone(),
        },
    )
    .await;
    assert!(
        matches!(response, ServiceResponse::Error(_)),
        "{response:?}"
    );

    let ServiceResponse::TrustedLoginChallenge { challenge, .. } = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TrustedLoginAccount {
            username: "alice".to_string(),
        },
    )
    .await
    else {
        panic!("expected a login challenge");
    };
    let response = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TrustedLoginProve {
            signature: create_challenge_response(&challenge, &login_key),
        },
    )
    .await;
    assert!(matches!(response, ServiceResponse::TrustedLoginOk));

    let ServiceResponse::TicketBootstrapRoute {
        address,
        peer: route_peer,
        tips,
    } = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TicketBootstrapPrepare {
            ticket: ticket.clone(),
        },
    )
    .await
    else {
        panic!("expected a ticket route");
    };
    assert!(tips.is_empty(), "the daemon does not hold the database yet");
    let now = eidetica::Clock::now_millis(&eidetica::SystemClock);
    let bootstrap = |auth: SyncRequestAuth| {
        ServiceRequest::TicketBootstrap(Box::new(TicketBootstrapRequest {
            database_id: tree.clone(),
            address: address.clone(),
            peer: route_peer.clone(),
            tips: tips.clone(),
            requesting_key_name: "device".to_string(),
            requested_permission: Permission::Write(5),
            metadata: None,
            auth,
        }))
    };

    // A key this connection never proved.
    let (unproven, _) = generate_keypair();
    let agent = ID::from_bytes("agent");
    let passive = |auth| {
        ServiceRequest::PassiveRead(Box::new(eidetica::service::protocol::PassiveReadRequest {
            database_id: tree.clone(),
            agent: agent.clone(),
            peer: route_peer.clone(),
            address: address.clone(),
            tips: tips.clone(),
            auth,
        }))
    };
    for invalid in [
        ServiceRequest::PassiveReadPrepare {
            ticket: Box::new(ticket.clone()),
            peer: route_peer.clone(),
            agent: agent.clone(),
            key: unproven.public_key(),
        },
        passive(
            SyncRequestAuth::try_sign_passive(&unproven, &route_peer, &tree, &agent, &tips, now)
                .expect("sign passive read proof"),
        ),
        passive(SyncRequestAuth::sign(
            &login_key,
            &route_peer,
            &tree,
            &tips,
            &[],
            now,
        )),
    ] {
        assert!(matches!(
            request(&mut reader, &mut writer, invalid).await,
            ServiceResponse::Error(_)
        ));
    }
    let response = request(
        &mut reader,
        &mut writer,
        bootstrap(SyncRequestAuth::sign(
            &unproven,
            &route_peer,
            &tree,
            &tips,
            &[],
            now,
        )),
    )
    .await;
    let ServiceResponse::Error(error) = response else {
        panic!("an unproven key must be refused, got {response:?}");
    };
    assert!(error.message.contains("session keyset"), "{error:?}");

    // A proven key whose proof names another database.
    let other_tree = eidetica::entry::ID::from_bytes("another-database");
    let response = request(
        &mut reader,
        &mut writer,
        bootstrap(SyncRequestAuth::sign(
            &login_key,
            &route_peer,
            &other_tree,
            &tips,
            &[],
            now,
        )),
    )
    .await;
    assert!(
        matches!(response, ServiceResponse::Error(_)),
        "a proof for another database must be refused, got {response:?}"
    );

    // A proof bound to a peer the daemon already knows but the route does
    // not answer as: the daemon must not attach the route's address to it.
    let (_, impostor) = generate_keypair();
    let daemon_sync = daemon.instance.sync().unwrap();
    daemon_sync.register_peer(&impostor, None).await.unwrap();
    let response = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TicketBootstrap(Box::new(TicketBootstrapRequest {
            database_id: tree.clone(),
            address: address.clone(),
            peer: impostor.clone(),
            tips: tips.clone(),
            requesting_key_name: "device".to_string(),
            requested_permission: Permission::Write(5),
            metadata: None,
            auth: SyncRequestAuth::sign(&login_key, &impostor, &tree, &tips, &[], now),
        })),
    )
    .await;
    assert!(
        matches!(response, ServiceResponse::Error(_)),
        "a route that does not answer as the named peer must be refused, got {response:?}"
    );
    assert!(
        daemon_sync
            .get_peer_addresses(&impostor, None)
            .await
            .unwrap()
            .is_empty(),
        "an unverified route must not be recorded for the claimed peer"
    );

    // A proven key that cannot read a database the daemon already holds may
    // not tie that database to a peer of its choosing.
    let mut alice = alice;
    let alice_key = alice.get_default_key().unwrap();
    let private_tree = alice
        .create_database(Doc::new(), &alice_key)
        .await
        .unwrap()
        .root_id()
        .clone();
    let (outsider, outsider_pub) = generate_keypair();
    let ServiceResponse::SessionKeyChallenge { challenge } = request(
        &mut reader,
        &mut writer,
        ServiceRequest::SessionKeyChallenge {
            pubkey: outsider_pub.clone(),
        },
    )
    .await
    else {
        panic!("expected a session key challenge");
    };
    let response = request(
        &mut reader,
        &mut writer,
        ServiceRequest::SessionKeyRegister {
            pubkey: outsider_pub.clone(),
            signature: create_challenge_response(&challenge, &outsider),
        },
    )
    .await;
    assert!(matches!(response, ServiceResponse::Ok), "{response:?}");
    // Prepare is usable by any authenticated caller, so it must disclose no
    // local tip IDs even when the ticket names somebody else's private tree.
    let private_ticket =
        DatabaseTicket::with_addresses(private_tree.clone(), vec![address.clone()]);
    let prepared = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TicketBootstrapPrepare {
            ticket: private_ticket,
        },
    )
    .await;
    let ServiceResponse::TicketBootstrapRoute {
        tips: prepared_tips,
        ..
    } = prepared
    else {
        panic!("expected route without local data");
    };
    assert!(
        prepared_tips.is_empty(),
        "Prepare disclosed private local tips"
    );

    let private_tips = daemon
        .instance
        .backend()
        .snapshot(&private_tree)
        .await
        .unwrap();
    let response = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TicketBootstrap(Box::new(TicketBootstrapRequest {
            database_id: private_tree.clone(),
            address: address.clone(),
            peer: route_peer.clone(),
            tips: private_tips.clone(),
            requesting_key_name: "outsider".to_string(),
            requested_permission: Permission::Read,
            metadata: None,
            auth: SyncRequestAuth::sign(
                &outsider,
                &route_peer,
                &private_tree,
                &private_tips,
                &[],
                now,
            ),
        })),
    )
    .await;
    let ServiceResponse::Error(error) = response else {
        panic!("a key without read access to a held database must be refused, got {response:?}");
    };
    assert!(error.message.contains("not permitted"), "{error:?}");
    assert!(
        daemon
            .instance
            .sync()
            .unwrap()
            .get_tree_peers(&private_tree)
            .await
            .unwrap()
            .is_empty(),
        "a refused join must not tie the held database to a peer"
    );

    assert!(
        peer.sync
            .pending_bootstrap_requests()
            .await
            .unwrap()
            .is_empty(),
        "refused requests must never reach the peer"
    );

    // The correctly bound proof reaches the peer and comes back pending.
    let response = request(
        &mut reader,
        &mut writer,
        bootstrap(SyncRequestAuth::sign(
            &login_key,
            &route_peer,
            &tree,
            &tips,
            &[],
            now,
        )),
    )
    .await;
    assert!(
        matches!(
            response,
            ServiceResponse::TicketBootstrapOutcome(TicketBootstrapOutcome::Pending { .. })
        ),
        "{response:?}"
    );
    let pending = peer.sync.pending_bootstrap_requests().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].1.requesting_pubkey, login_key.public_key());

    peer.sync.stop_server().await.unwrap();
}

/// Disconnect after submitting the signed request, without receiving its
/// outcome or recording a user mapping. Peer approval is not a durable join
/// job: a fresh client must retry before it can open the database.
#[tokio::test]
async fn disconnected_join_requires_explicit_retry_after_peer_approval() {
    let peer = Peer::start(false).await;
    let (tree, ticket) = (peer.tree(), peer.ticket.clone());
    let daemon = Daemon::start().await;
    let alice = daemon.instance.login_account("alice", "").await.unwrap();
    let key = alice.get_default_key().unwrap();
    let signing_key = alice.get_signing_key(&key).unwrap();
    drop(alice);

    let stream = UnixStream::connect(&daemon.socket).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    write_frame(
        &mut writer,
        &Handshake {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: eidetica::service::protocol::PROTOCOL_REVISION,
        },
    )
    .await
    .unwrap();
    let _: HandshakeAck = read_frame(&mut reader).await.unwrap().unwrap();
    let ServiceResponse::TrustedLoginChallenge { challenge, .. } = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TrustedLoginAccount {
            username: "alice".to_string(),
        },
    )
    .await
    else {
        panic!("expected a login challenge");
    };
    assert!(matches!(
        request(
            &mut reader,
            &mut writer,
            ServiceRequest::TrustedLoginProve {
                signature: create_challenge_response(&challenge, &signing_key),
            },
        )
        .await,
        ServiceResponse::TrustedLoginOk
    ));
    let ServiceResponse::TicketBootstrapRoute {
        address,
        peer: route_peer,
        tips,
    } = request(
        &mut reader,
        &mut writer,
        ServiceRequest::TicketBootstrapPrepare {
            ticket: ticket.clone(),
        },
    )
    .await
    else {
        panic!("expected a ticket route");
    };
    write_frame(
        &mut writer,
        &ServiceRequest::TicketBootstrap(Box::new(TicketBootstrapRequest {
            database_id: tree.clone(),
            address,
            auth: SyncRequestAuth::sign(
                &signing_key,
                &route_peer,
                &tree,
                &tips,
                &[],
                eidetica::Clock::now_millis(&eidetica::SystemClock),
            ),
            peer: route_peer,
            tips,
            requesting_key_name: "disconnected".to_string(),
            requested_permission: Permission::Write(5),
            metadata: None,
        })),
    )
    .await
    .unwrap();

    // Observe a real peer-side effect, but never read the join response.
    let pending = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let pending = peer.sync.pending_bootstrap_requests().await.unwrap();
            if !pending.is_empty() {
                break pending;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the signed request must reach the peer before disconnect");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].1.requesting_pubkey, key);
    drop(reader);
    drop(writer);
    drop(signing_key);
    peer.user
        .approve_bootstrap_request(&peer.sync, &pending[0].0, &peer.admin_key)
        .await
        .unwrap();

    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    assert!(service.sync().is_none());
    assert!(user.database(&tree).await.is_err());
    assert!(
        user.open_database(&tree).await.is_err(),
        "an approved peer request is not a completed user join"
    );
    let db = user
        .join(
            &ticket,
            &key,
            Permission::Write(5),
            SyncSettings::disabled(),
            None,
        )
        .await
        .expect("an explicit retry must finish the approved join");
    assert_eq!(db.root_id(), &tree);
    assert_eq!(user.database(&tree).await.unwrap().key_id, key);
    assert!(!user.is_sync_enabled(&tree).await.unwrap());
    assert!(user.open_database(&tree).await.is_ok());
    assert!(
        peer.sync
            .pending_bootstrap_requests()
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        peer.sync.approved_bootstrap_requests().await.unwrap().len(),
        1
    );

    peer.sync.stop_server().await.unwrap();
}

/// The same call joins through an embedded instance's own sync engine.
#[tokio::test]
async fn embedded_join_uses_local_sync() {
    let (_peer, _peer_user, _peer_key, _peer_db, peer_sync, tree) =
        setup_global_wildcard_server().await;
    let peer_addr = start_sync_server(&peer_sync).await;
    let ticket = DatabaseTicket::with_addresses(tree.clone(), vec![peer_addr]);

    let (_instance, mut user, key, sync) = setup_sync_enabled_client("client", "client_key").await;
    sync.register_transport("http", HttpTransport::builder())
        .await
        .unwrap();
    let db = user
        .join(
            &ticket,
            &key,
            Permission::Write(5),
            SyncSettings::on_commit(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(db.root_id(), &tree);
    assert!(user.is_sync_enabled(&tree).await.unwrap());

    peer_sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn embedded_join_without_sync_is_refused() {
    let (_instance, mut user) = crate::helpers::test_local_instance_with_user("client").await;
    let key = user.get_default_key().unwrap();
    let ticket = DatabaseTicket::with_addresses(
        eidetica::entry::ID::from_bytes("absent-database"),
        vec![Address::http("127.0.0.1:9")],
    );
    let error = user
        .join(
            &ticket,
            &key,
            Permission::Read,
            SyncSettings::on_commit(),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Sync(e) if matches!(**e, SyncError::SyncNotEnabled)),
        "{error:?}"
    );
}

#[tokio::test]
async fn pending_join_does_not_publish_peer_tree_relationship() {
    let peer = Peer::start(false).await;
    let daemon = Daemon::start().await;
    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    assert!(is_pending(
        &user
            .join(
                &peer.ticket,
                &key,
                Permission::Read,
                SyncSettings::disabled(),
                None
            )
            .await
            .unwrap_err()
    ));
    assert!(
        peer.sync
            .get_tree_peers(&peer.tree())
            .await
            .unwrap()
            .is_empty(),
        "Pending published a serving relationship"
    );
    assert!(
        daemon
            .instance
            .sync()
            .unwrap()
            .get_tree_peers(&peer.tree())
            .await
            .unwrap()
            .is_empty()
    );
    peer.sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn identical_completed_join_preserves_user_and_routing_history() {
    let peer = Peer::start(true).await;
    let daemon = Daemon::start().await;
    let service = daemon.connect().await;
    let mut user = service.login_account("alice", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    user.join(
        &peer.ticket,
        &key,
        Permission::Write(5),
        SyncSettings::disabled(),
        None,
    )
    .await
    .unwrap();
    let user_before = user.account().database().snapshot().await.unwrap();
    let local_routes = daemon
        .instance
        .sync()
        .unwrap()
        .sync_tree()
        .snapshot()
        .await
        .unwrap();
    let peer_routes = peer.sync.sync_tree().snapshot().await.unwrap();
    for _ in 0..3 {
        user.join(
            &peer.ticket,
            &key,
            Permission::Write(5),
            SyncSettings::disabled(),
            None,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        user_before,
        user.account().database().snapshot().await.unwrap(),
        "identical Account settings appended history"
    );
    assert_eq!(
        local_routes,
        daemon
            .instance
            .sync()
            .unwrap()
            .sync_tree()
            .snapshot()
            .await
            .unwrap(),
        "established local routing appended history"
    );
    assert_eq!(
        peer_routes,
        peer.sync.sync_tree().snapshot().await.unwrap(),
        "established peer routing appended history"
    );
    peer.sync.stop_server().await.unwrap();
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn pending_join_and_identity_tracking_survive_sqlite_daemon_restart() -> eidetica::Result<()>
{
    use eidetica::backend::database::Sqlite;
    let mut peer = Peer::start(false).await;
    let identity = peer.user.create_identity("team", &peer.admin_key).await?;
    identity.database().share().await?;
    let identity_ticket = identity.ticket().await?;
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let file = dir.path().join("daemon.sqlite");
    let socket = dir.path().join("daemon.sock");
    let (daemon, _) = Instance::create_backend(
        Box::new(Sqlite::open(&file).await?),
        NewAccount::passwordless("alice"),
    )
    .await?;
    daemon.enable_sync().await?;
    daemon
        .sync()
        .unwrap()
        .register_transport("http", HttpTransport::builder())
        .await?;
    let (shutdown, rx) = watch::channel(());
    let server = ServiceServer::bind(daemon.clone(), &socket).await?;
    let running = tokio::spawn(server.run(rx));
    let service = Instance::connect(format!("unix://{}", socket.display())).await?;
    let mut user = service.login_account("alice", "").await?;
    let key = user.get_default_key()?;
    let before = user.account().database().snapshot().await?;
    assert!(is_pending(
        &user
            .join(
                &peer.ticket,
                &key,
                Permission::Write(5),
                SyncSettings::disabled(),
                None
            )
            .await
            .unwrap_err()
    ));
    let pending = peer.sync.pending_bootstrap_requests().await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(before, user.account().database().snapshot().await?);
    let member_key = user.add_private_key(Some("new installation key")).await?;
    let membership = Permission::Write(7);
    let preferences = SyncSettings::disabled().with_interval(890);
    assert!(matches!(
        user.register_identity(
            "team",
            &identity_ticket,
            &member_key,
            membership,
            preferences.clone()
        )
        .await?,
        IdentityRegistration::Pending
    ));
    let identity_pending = user.tracked_identity("team").await?.unwrap();
    let (membership_id, _) = peer
        .user
        .pending_access_requests(identity.root_id(), &peer.admin_key)
        .await?
        .pop()
        .unwrap();
    let before_restart = user.account().database().snapshot().await?;
    drop(user);
    drop(service);
    drop(shutdown);
    tokio::time::timeout(std::time::Duration::from_secs(2), running)
        .await
        .unwrap()
        .unwrap()?;
    assert!(!socket.exists());
    drop(daemon);

    let daemon = Instance::open_backend(Box::new(Sqlite::open(&file).await?)).await?;
    daemon.enable_sync().await?;
    daemon
        .sync()
        .unwrap()
        .register_transport("http", HttpTransport::builder())
        .await?;
    let (shutdown, rx) = watch::channel(());
    let server = ServiceServer::bind(daemon.clone(), &socket).await?;
    let running = tokio::spawn(server.run(rx));
    let service = Instance::connect(format!("unix://{}", socket.display())).await?;
    let mut user = service.login_account("alice", "").await?;
    assert_eq!(before_restart, user.account().database().snapshot().await?);
    assert_eq!(user.key_mapping(&key, &peer.tree())?, None);
    assert_eq!(user.tracked_identity("team").await?, Some(identity_pending));
    assert!(user.get_identity("team").await?.is_none());
    assert!(matches!(
        user.register_identity(
            "team",
            &identity_ticket,
            &member_key,
            membership,
            preferences.clone()
        )
        .await?,
        IdentityRegistration::Pending
    ));
    assert_eq!(
        peer.user
            .pending_access_requests(identity.root_id(), &peer.admin_key)
            .await?[0]
            .0,
        membership_id
    );
    assert!(is_pending(
        &user
            .join(
                &peer.ticket,
                &key,
                Permission::Write(5),
                SyncSettings::disabled(),
                None
            )
            .await
            .unwrap_err()
    ));
    assert_eq!(
        peer.user
            .pending_access_requests(&peer.tree(), &peer.admin_key)
            .await?[0]
            .0,
        pending[0].0
    );
    peer.user
        .approve_bootstrap_request(&peer.sync, &pending[0].0, &peer.admin_key)
        .await?;
    let db = user
        .join(
            &peer.ticket,
            &key,
            Permission::Write(5),
            SyncSettings::disabled(),
            None,
        )
        .await?;
    assert_eq!(db.root_id(), &peer.tree());
    let after = user.account().database().snapshot().await?;
    user.join(
        &peer.ticket,
        &key,
        Permission::Write(5),
        SyncSettings::disabled(),
        None,
    )
    .await?;
    assert_eq!(after, user.account().database().snapshot().await?);
    identity
        .add_key(&member_key, AuthKey::active(None, membership))
        .await?;
    peer.user
        .complete_access_request(identity.root_id(), &membership_id, &peer.admin_key)
        .await?;
    let IdentityRegistration::Active(active) = user
        .register_identity(
            "team",
            &identity_ticket,
            &member_key,
            membership,
            preferences,
        )
        .await?
    else {
        panic!("explicit retry after restart did not activate")
    };
    assert_eq!(active.key_id(), &member_key);
    assert_eq!(active.database().current_permission().await?, membership);
    drop(active);
    drop(db);
    drop(user);
    drop(service);
    drop(shutdown);
    tokio::time::timeout(std::time::Duration::from_secs(2), running)
        .await
        .unwrap()
        .unwrap()?;
    peer.sync.stop_server().await?;
    Ok(())
}
