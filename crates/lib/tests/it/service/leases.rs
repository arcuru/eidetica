//! Real-socket acceptance tests for daemon-local advisory leases.

use std::pin::pin;

use super::*;
use crate::lease::granted;
use eidetica::auth::types::AuthKey;
use eidetica::service::protocol::{AuthenticatedDbRequest, DatabaseOp, Notification};
use eidetica::{
    Database, ID,
    account::AccountSigner,
    lease::{LeaseAcquire, LeaseAcquireResponse, MAX_LEASE_NAME_BYTES},
};
use tokio::time::timeout;
use uuid::Uuid;

async fn admin_db(server: &Instance) -> Database {
    let mut admin = server.login_account("admin", "").await.unwrap();
    let key = admin.get_default_key().unwrap();
    admin.create_database(Doc::new(), &key).await.unwrap()
}

struct RawClient {
    reader: ReadHalf<UnixStream>,
    writer: WriteHalf<UnixStream>,
    identity: SigKey,
}

impl RawClient {
    async fn login(path: &PathBuf, server: &Instance, name: &str) -> Self {
        let (mut reader, mut writer) = raw_handshake(path).await;
        let user = server.login_account(name, "").await.unwrap();
        let key = user.get_default_key().unwrap();
        let signing_key = user.get_signing_key(&key).unwrap();
        write_frame(
            &mut writer,
            &ServiceRequest::TrustedLoginAccount {
                username: name.into(),
            },
        )
        .await
        .unwrap();
        let ServiceResponse::TrustedLoginChallenge { challenge, .. } =
            read_response(&mut reader).await
        else {
            panic!("missing challenge");
        };
        write_frame(
            &mut writer,
            &ServiceRequest::TrustedLoginProve {
                signature: create_challenge_response(&challenge, &signing_key),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_response(&mut reader).await,
            ServiceResponse::TrustedLoginOk
        ));
        Self {
            reader,
            writer,
            identity: SigKey::from_pubkey(&key),
        }
    }

    async fn send(&mut self, root: &ID, identity: SigKey, op: DatabaseOp) {
        write_frame(
            &mut self.writer,
            &ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
                root_id: root.clone(),
                identity,
                op,
            })),
        )
        .await
        .unwrap();
    }

    async fn op(&mut self, root: &ID, op: DatabaseOp) -> ServiceResponse {
        self.send(root, self.identity.clone(), op).await;
        timeout(Duration::from_secs(3), read_response(&mut self.reader))
            .await
            .unwrap()
    }

    async fn watch_runtime(&mut self, root: &ID, id: Uuid) -> eidetica::lease::LeaseStatus {
        self.send(
            root,
            self.identity.clone(),
            DatabaseOp::WatchLease {
                name: "runtime".into(),
                watch_id: id,
            },
        )
        .await;
        // The response and notification lanes are independently scheduled.
        let (first, second) = timeout(Duration::from_secs(3), async {
            let first = read_frame(&mut self.reader).await.unwrap().unwrap();
            let second = read_frame(&mut self.reader).await.unwrap().unwrap();
            (first, second)
        })
        .await
        .unwrap();
        match (first, second) {
            (ServerFrame::Notification(notice), ServerFrame::Response(response))
            | (ServerFrame::Response(response), ServerFrame::Notification(notice)) => {
                match (notice, *response) {
                    (
                        Notification::LeaseChanged {
                            root_id,
                            name,
                            watch_id,
                            status,
                        },
                        ServiceResponse::LeaseStatus(initial),
                    ) if &root_id == root
                        && name == "runtime"
                        && watch_id == id
                        && status == initial =>
                    {
                        status
                    }
                    frames => panic!("initial lease watch frames do not match: {frames:?}"),
                }
            }
            frames => panic!("expected initial notification and response, got {frames:?}"),
        }
    }

    async fn acquire(&mut self, root: &ID) -> Uuid {
        match self
            .op(
                root,
                DatabaseOp::TryAcquireLease {
                    name: "runtime".into(),
                },
            )
            .await
        {
            ServiceResponse::LeaseAcquired(LeaseAcquireResponse::Granted { grant_id }) => grant_id,
            other => panic!("expected raw grant, got {other:?}"),
        }
    }
}

fn denied(response: ServiceResponse) -> (String, String) {
    match response {
        ServiceResponse::Error(error) => (error.module, error.kind),
        other => panic!("expected error, got {other:?}"),
    }
}

#[tokio::test]
async fn test_lease_connected_race_and_independent_keys() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local_db = admin_db(&server).await;
    let mut clients = Vec::new();
    let mut databases = Vec::new();
    for _ in 0..12 {
        let client = login_client(&path, "admin").await;
        databases.push(Database::open(&client, local_db.root_id()).await.unwrap());
        clients.push(client);
    }
    let leases: Vec<_> = databases
        .iter()
        .map(|db| db.local_lease("runtime"))
        .collect();
    let results =
        futures_util::future::join_all(leases.iter().map(|lease| lease.try_acquire())).await;
    let mut winner = None;
    for (i, result) in results.into_iter().enumerate() {
        match result.unwrap() {
            LeaseAcquire::Granted(guard) => {
                assert!(winner.is_none());
                winner = Some((i, guard));
            }
            LeaseAcquire::Held(status) => assert!(status.holder.is_some()),
            LeaseAcquire::AlreadyHeld(_) => {
                panic!("different connections are different owners even for the same user")
            }
        }
    }
    let (index, guard) = winner.expect("one winner");
    assert!(matches!(
        leases[index].try_acquire().await.unwrap(),
        LeaseAcquire::AlreadyHeld(_)
    ));
    let loser = (index + 1) % leases.len();
    let _other_name = granted(
        databases[loser]
            .local_lease("other")
            .try_acquire()
            .await
            .unwrap(),
    );
    let other_local = admin_db(&server).await;
    let other_db = Database::open(&clients[loser], other_local.root_id())
        .await
        .unwrap();
    let _other_db = granted(other_db.local_lease("runtime").try_acquire().await.unwrap());
    let before = local_db.snapshot().await.unwrap();
    // Holding a lease does not gate normal writes from another connection.
    let user = clients[loser].login_account("admin", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let db = databases[loser]
        .clone()
        .with_key(user.get_signing_key(&key).unwrap());
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("ordinary")
        .await
        .unwrap()
        .set("value", "still writable")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_ne!(before, local_db.snapshot().await.unwrap());
    guard.release().await.unwrap();
    let _next = timeout(Duration::from_secs(3), leases[loser].wait_acquire())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_lease_stale_and_foreign_grant_cannot_release_successor() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let db = admin_db(&server).await;
    let mut owner = RawClient::login(&path, &server, "admin").await;
    let mut foreign = RawClient::login(&path, &server, "admin").await;
    let old = owner.acquire(db.root_id()).await;
    denied(
        foreign
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id: old,
                },
            )
            .await,
    );
    assert!(matches!(
        owner
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id: old
                }
            )
            .await,
        ServiceResponse::Ok
    ));
    let successor = owner.acquire(db.root_id()).await;
    assert_ne!(old, successor);
    // A cancelled SDK release can retry the old ID after its first frame
    // succeeded. Even from the same socket, that retry cannot clear this grant.
    denied(
        owner
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id: old,
                },
            )
            .await,
    );
    denied(
        foreign
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id: successor,
                },
            )
            .await,
    );
    assert!(matches!(
        foreign
            .op(
                db.root_id(),
                DatabaseOp::TryAcquireLease {
                    name: "runtime".into()
                }
            )
            .await,
        ServiceResponse::LeaseAcquired(LeaseAcquireResponse::Held(_))
    ));
    assert!(matches!(
        owner
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id: successor
                }
            )
            .await,
        ServiceResponse::Ok
    ));
    foreign.acquire(db.root_id()).await;
    denied(
        owner
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id: successor,
                },
            )
            .await,
    );
}

#[tokio::test]
async fn test_lease_watch_initial_status_and_unwatch() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let db = admin_db(&server).await;
    let mut watcher = RawClient::login(&path, &server, "admin").await;
    let mut owner = RawClient::login(&path, &server, "admin").await;
    let id = Uuid::new_v4();
    let initial = watcher.watch_runtime(db.root_id(), id).await;
    assert_eq!(initial.holder, None);
    assert_eq!(initial.generation, 0);
    let grant_id = owner.acquire(db.root_id()).await;
    let frame: ServerFrame = timeout(Duration::from_secs(3), read_frame(&mut watcher.reader))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(frame, ServerFrame::Notification(Notification::LeaseChanged { watch_id, status, .. }) if watch_id == id && status.generation == 1 && status.holder.is_some())
    );
    assert!(matches!(
        watcher
            .op(
                db.root_id(),
                DatabaseOp::UnwatchLease {
                    name: "runtime".into(),
                    watch_id: id
                }
            )
            .await,
        ServiceResponse::Ok
    ));
    assert!(matches!(
        owner
            .op(
                db.root_id(),
                DatabaseOp::ReleaseLease {
                    name: "runtime".into(),
                    grant_id,
                }
            )
            .await,
        ServiceResponse::Ok
    ));
    let released = db.local_lease("runtime").status().await.unwrap();
    assert_eq!(released.holder, None);
    timeout(
        Duration::from_millis(250),
        read_frame::<_, ServerFrame>(&mut watcher.reader),
    )
    .await
    .expect_err("expected the unwatched socket to stay open and silent after release");
    // A leaked watch keeps the idle key alive even if its notification is delayed.
    assert_eq!(released.generation, 0, "unwatch did not remove the watch");
}

#[tokio::test]
async fn test_lease_disconnect_and_guard_drop_release() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local = admin_db(&server).await;
    let first = login_client(&path, "admin").await;
    let second = login_client(&path, "admin").await;
    let first_db = Database::open(&first, local.root_id()).await.unwrap();
    let second_db = Database::open(&second, local.root_id()).await.unwrap();
    let guard = granted(first_db.local_lease("runtime").try_acquire().await.unwrap());
    let lease = second_db.local_lease("runtime");
    let mut observer = lease.watch().await.unwrap();
    let initial = observer.status();
    assert!(initial.holder.is_some());
    // Leave the holder socket genuinely idle. Only the standby sends probes.
    timeout(Duration::from_secs(3), async {
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(125)).await;
            match lease.try_acquire().await.unwrap() {
                LeaseAcquire::Held(status) => assert_eq!(status, initial),
                other => panic!("idle connected holder lost its lease: {other:?}"),
            }
        }
    })
    .await
    .expect("standby could not check the idle holder");
    // SDK guards/watches do not keep the connection alive by themselves.
    drop(first_db);
    drop(first);
    let released = timeout(Duration::from_secs(3), observer.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(released.holder, None);
    assert!(guard.is_lost());
    let next = timeout(Duration::from_secs(3), lease.wait_acquire())
        .await
        .unwrap()
        .unwrap();
    drop(next); // best-effort SDK drop release, witnessed by the next client
    let mut raw = RawClient::login(&path, &server, "admin").await;
    let client = login_client(&path, "admin").await;
    let db = Database::open(&client, local.root_id()).await.unwrap();
    let next = timeout(
        Duration::from_secs(3),
        db.local_lease("runtime").wait_acquire(),
    )
    .await
    .unwrap()
    .unwrap();
    next.release().await.unwrap();
    raw.acquire(local.root_id()).await;
    // Abrupt raw socket disappearance releases through ConnectionGuard too.
    drop(raw);
    let _after_abrupt = timeout(Duration::from_secs(3), lease.wait_acquire())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_lease_instance_teardown_wakes_waiters_with_database_retained() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local = admin_db(&server).await;
    let client = login_client(&path, "admin").await;
    let db = Database::open(&client, local.root_id()).await.unwrap();
    let lease = db.local_lease("runtime");
    let mut guard = granted(lease.try_acquire().await.unwrap());
    let mut watch = lease.watch().await.unwrap();

    timeout(Duration::from_secs(3), async {
        // Poll both waiters before dropping the Instance. The retained Database
        // still owns the remote backend, so teardown cannot rely on socket EOF.
        let mut lost = pin!(guard.lost());
        let mut changed = pin!(watch.changed());
        tokio::select! {
            biased;
            () = &mut lost => panic!("guard lost before teardown"),
            result = &mut changed => panic!("unexpected change: {result:?}"),
            () = std::future::ready(()) => drop(client),
        }
        let ((), result) = tokio::join!(lost, changed);
        assert!(matches!(result, Err(eidetica::Error::Io(error))
            if error.kind() == std::io::ErrorKind::ConnectionAborted));
    })
    .await
    .expect("instance teardown must wake both lease waiters");
    assert!(guard.is_lost());
    assert!(db.instance().is_err());
    assert!(
        local
            .local_lease("runtime")
            .status()
            .await
            .unwrap()
            .holder
            .is_some()
    );
}

#[tokio::test]
async fn test_lease_client_reader_runtime_shutdown_with_retained_handles() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    use std::{future::Future, time::Instant};

    use tokio::sync::oneshot;

    async fn owner_stage<T>(stage: &str, future: impl Future<Output = eidetica::Result<T>>) -> T {
        let start = Instant::now();
        let value = timeout(Duration::from_secs(3), future)
            .await
            .unwrap_or_else(|_| panic!("owner {stage} timed out"))
            .unwrap_or_else(|error| panic!("owner {stage} failed: {error}"));
        eprintln!("owner {stage}: {:?}", start.elapsed());
        value
    }

    // Use the same authorized key without password unlock on the owner runtime.
    let mut admin = server.login_account("admin", "").await.unwrap();
    let key = admin.get_default_key().unwrap();
    let signer = AccountSigner::new(
        admin.account().id().clone(),
        admin.get_signing_key(&key).unwrap(),
    );
    let local = admin.create_database(Doc::new(), &key).await.unwrap();
    let peer = login_client(&path, "admin").await;
    let peer_db = Database::open(&peer, local.root_id()).await.unwrap();
    let peer_lease = peer_db.local_lease("runtime");

    let (setup, ready) = oneshot::channel();
    let (shutdown, stop) = oneshot::channel();
    let root = local.root_id().clone();
    // Own the runtime on a blocking thread so it can also be dropped on setup failure.
    let runtime = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let owner = owner_stage(
                "connect and prove signer",
                signer.connect(format!("unix://{}", path.display())),
            )
            .await;
            let db = owner_stage("open database", signer.open_database(&owner, &root)).await;
            let lease = db.local_lease("runtime");
            // These replies prove the owner reader has already run.
            let guard = granted(owner_stage("acquire", lease.try_acquire()).await);
            let watch = owner_stage("watch", lease.watch()).await;
            if setup.send((owner, db, guard, watch)).is_ok() {
                let _ = stop.await;
            }
        });
    });
    let (_owner, owner_db, mut guard, mut watch) = ready.await.expect("owner setup failed");
    assert!(peer_lease.status().await.unwrap().holder.is_some());

    timeout(Duration::from_secs(3), async {
        let mut lost = pin!(guard.lost());
        let mut changed = pin!(watch.changed());
        tokio::select! {
            biased;
            () = &mut lost => panic!("guard lost before reader shutdown"),
            result = &mut changed => panic!("unexpected change: {result:?}"),
            () = std::future::ready(()) => {}
        }
        // Shut down only the client runtime; keep the owner handles and daemon alive.
        let start = Instant::now();
        shutdown.send(()).unwrap();
        runtime.await.unwrap();
        let ((), changed, next) = tokio::join!(lost, changed, peer_lease.wait_acquire());
        assert!(matches!(changed, Err(eidetica::Error::Io(error))
            if error.kind() == std::io::ErrorKind::ConnectionAborted));
        let _successor = next.unwrap();
        assert!(matches!(owner_db.local_lease("runtime").status().await,
            Err(eidetica::Error::Io(error)) if error.kind() == std::io::ErrorKind::ConnectionAborted));
        eprintln!("owner runtime shutdown and peer acquisition: {:?}", start.elapsed());
    })
    .await
    .expect("client runtime shutdown did not retire the connection and release its lease");
    assert!(guard.is_lost());
}

#[tokio::test]
async fn test_lease_observed_contention_does_not_block_dispatch() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local = admin_db(&server).await;
    let first = login_client(&path, "admin").await;
    let second = login_client(&path, "admin").await;
    let db1 = Database::open(&first, local.root_id()).await.unwrap();
    let db2 = Database::open(&second, local.root_id()).await.unwrap();
    use tracing_subscriber::prelude::*;

    struct Contention(std::sync::Arc<tokio::sync::Notify>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Contention {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().name() == "lease_contended" {
                self.0.notify_one();
            }
        }
    }

    for _ in 0..16 {
        let holder = granted(db1.local_lease("runtime").try_acquire().await.unwrap());
        let lease = db2.local_lease("runtime");
        let winner = timeout(Duration::from_secs(3), async {
            // Only observe this wait future, not other calls on the runtime.
            use tracing::instrument::WithSubscriber;
            let held = std::sync::Arc::new(tokio::sync::Notify::new());
            let subscriber = tracing_subscriber::registry().with(Contention(held.clone()));
            let (winner, ()) =
                tokio::join!(lease.wait_acquire().with_subscriber(subscriber), async {
                    held.notified().await;
                    db2.snapshot().await.unwrap();
                    holder.release().await.unwrap();
                });
            winner.unwrap()
        })
        .await
        .expect("lease contention blocked dispatch or release notification");
        winner.release().await.unwrap();
    }
}

#[tokio::test]
async fn test_lease_permissions_unknown_roots_and_name_limit() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let db = admin_db(&server).await;
    create_user_via_admin(&server, "reader").await;
    create_user_via_admin(&server, "outsider").await;
    let reader = server.login_account("reader", "").await.unwrap();
    let reader_key = reader.get_default_key().unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&reader_key, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    let child = tx.commit().await.unwrap();
    assert!(!db.get_entry(&child).await.unwrap().is_root());
    let client = login_client(&path, "reader").await;
    let reader_db = Database::open(&client, db.root_id()).await.unwrap();
    reader_db.local_lease("runtime").status().await.unwrap();
    let _watch = reader_db.local_lease("runtime").watch().await.unwrap();
    assert!(
        reader_db
            .local_lease("runtime")
            .try_acquire()
            .await
            .is_err()
    );
    let (r, w) = raw_handshake(&path).await;
    let mut unauth = RawClient {
        reader: r,
        writer: w,
        identity: SigKey::default(),
    };
    denied(
        unauth
            .op(
                db.root_id(),
                DatabaseOp::TryAcquireLease {
                    name: "runtime".into(),
                },
            )
            .await,
    );
    let mut outsider = RawClient::login(&path, &server, "outsider").await;
    let missing = ID::from_bytes("missing-root");
    for root in [db.root_id(), &missing] {
        for op in [
            DatabaseOp::LeaseStatus {
                name: "runtime".into(),
            },
            DatabaseOp::WatchLease {
                name: "runtime".into(),
                watch_id: Uuid::new_v4(),
            },
            DatabaseOp::TryAcquireLease {
                name: "runtime".into(),
            },
        ] {
            assert_eq!(
                denied(outsider.op(root, op).await),
                ("auth".into(), "PermissionDenied".into())
            );
        }
    }
    let mut admin = RawClient::login(&path, &server, "admin").await;
    for root in [&missing, &child] {
        for op in [
            DatabaseOp::LeaseStatus {
                name: "runtime".into(),
            },
            DatabaseOp::WatchLease {
                name: "runtime".into(),
                watch_id: Uuid::new_v4(),
            },
            DatabaseOp::TryAcquireLease {
                name: "runtime".into(),
            },
        ] {
            assert_eq!(
                denied(admin.op(root, op).await),
                ("auth".into(), "PermissionDenied".into())
            );
        }
    }
    // A database-authorized identity not proven on this connection is refused.
    admin
        .send(
            db.root_id(),
            SigKey::from_pubkey(&reader_key),
            DatabaseOp::LeaseStatus {
                name: "runtime".into(),
            },
        )
        .await;
    denied(read_response(&mut admin.reader).await);
    denied(
        admin
            .op(
                db.root_id(),
                DatabaseOp::TryAcquireLease {
                    name: "x".repeat(MAX_LEASE_NAME_BYTES + 1),
                },
            )
            .await,
    );
    assert!(matches!(
        admin
            .op(
                db.root_id(),
                DatabaseOp::TryAcquireLease {
                    name: "x".repeat(MAX_LEASE_NAME_BYTES)
                }
            )
            .await,
        ServiceResponse::LeaseAcquired(LeaseAcquireResponse::Granted { .. })
    ));
}

#[tokio::test]
async fn test_lease_release_and_unwatch_after_permission_revocation() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let db = admin_db(&server).await;
    create_user_via_admin(&server, "writer").await;
    let writer = server.login_account("writer", "").await.unwrap();
    let key = writer.get_default_key().unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&key, AuthKey::active(None, Permission::Write(10)))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let client = login_client(&path, "writer").await;
    let writer_db = Database::open(&client, db.root_id()).await.unwrap();
    let guard = granted(
        writer_db
            .local_lease("runtime")
            .try_acquire()
            .await
            .unwrap(),
    );
    let mut watcher = RawClient::login(&path, &server, "writer").await;
    let watch_id = Uuid::new_v4();
    let initial = watcher.watch_runtime(db.root_id(), watch_id).await;
    assert!(initial.holder.is_some());
    assert!(initial.generation > 0);
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&key)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(writer_db.local_lease("runtime").status().await.is_err());
    assert!(!guard.is_lost()); // permission changes do not revoke advisory work
    assert!(matches!(
        watcher
            .op(
                db.root_id(),
                DatabaseOp::UnwatchLease {
                    name: "runtime".into(),
                    watch_id,
                },
            )
            .await,
        ServiceResponse::Ok
    ));
    guard.release().await.unwrap();
    let status = db.local_lease("runtime").status().await.unwrap();
    assert_eq!(status.holder, None);
    // The watching socket is still connected. Only removal of its watch
    // allows the now-idle key to be pruned and its generation to reset.
    assert_eq!(status.generation, 0);
}

#[tokio::test]
async fn test_lease_owner_can_release_after_connection_relogin() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local = admin_db(&server).await;
    create_user_via_admin(&server, "other").await;
    let client = login_client(&path, "admin").await;
    let db = Database::open(&client, local.root_id()).await.unwrap();
    let guard = granted(db.local_lease("runtime").try_acquire().await.unwrap());
    client.login_account("other", "").await.unwrap();
    assert!(!guard.is_lost()); // ownership belongs to the connection, not the login
    guard.release().await.unwrap();
    assert_eq!(
        local.local_lease("runtime").status().await.unwrap().holder,
        None
    );
}

#[tokio::test]
async fn test_lease_keyed_handle_reregisters_after_relogin() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "other").await;
    let client = login_client(&path, "admin").await;
    let (key, pubkey) = generate_keypair();
    let db = Database::create(&client, key, Doc::new()).await.unwrap();
    let keyless = Database::open_remote(
        &client,
        remote_conn(&client),
        db.root_id(),
        SigKey::from_pubkey(&pubkey),
    )
    .await
    .unwrap()
    .local_lease("runtime");
    let lease = db.local_lease("runtime");
    drop(db);

    // Each re-login clears the registered database key. Exercise each lease
    // RPC before another operation can prove possession for it.
    client.login_account("other", "").await.unwrap();
    assert!(keyless.status().await.is_err());
    assert_eq!(lease.status().await.unwrap().holder, None);
    assert_eq!(keyless.status().await.unwrap().holder, None);

    client.login_account("admin", "").await.unwrap();
    let mut watcher = lease.watch().await.unwrap();
    assert_eq!(watcher.status().holder, None);

    client.login_account("other", "").await.unwrap();
    let guard = granted(lease.try_acquire().await.unwrap());
    assert!(
        timeout(Duration::from_secs(3), watcher.changed())
            .await
            .unwrap()
            .unwrap()
            .holder
            .is_some()
    );

    client.login_account("admin", "").await.unwrap();
    assert!(!guard.is_lost());
    guard.release().await.unwrap();
    // Release should not need to register the key again.
    assert!(keyless.status().await.is_err());
    drop(watcher);
    let mut guard = timeout(Duration::from_secs(3), lease.wait_acquire())
        .await
        .unwrap()
        .unwrap();
    drop(client);
    timeout(Duration::from_secs(3), guard.lost()).await.unwrap();
    assert!(guard.is_lost());
    assert!(lease.status().await.is_err());
}

#[tokio::test]
async fn test_lease_cleanup_after_failed_relogin() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local = admin_db(&server).await;
    let client = login_client(&path, "admin").await;
    let db = Database::open(&client, local.root_id()).await.unwrap();
    let lease = db.local_lease("runtime");
    let guard = granted(lease.try_acquire().await.unwrap());
    // Observe a separate lease so a different connection can change it while
    // this socket still holds its own grant and has no authenticated session.
    let other = login_client(&path, "admin").await;
    let other_db = Database::open(&other, local.root_id()).await.unwrap();
    let other_guard = granted(other_db.local_lease("other").try_acquire().await.unwrap());
    let observed = db.local_lease("other");
    let mut watch = observed.watch().await.unwrap();
    let initial = watch.status();
    assert!(initial.holder.is_some());

    assert!(client.login_account("missing", "").await.is_err());
    assert!(guard.release().await.is_err());
    timeout(Duration::from_secs(3), async {
        assert!(observed.status().await.is_err());
        assert!(observed.watch().await.is_err());
        other_guard.release().await.unwrap();
        let changed = watch.changed().await.unwrap();
        assert_eq!(changed.holder, None);
        assert!(changed.generation > initial.generation);
    })
    .await
    .expect("existing watch did not receive the other owner's release after failed login");
    assert!(
        local
            .local_lease("runtime")
            .status()
            .await
            .unwrap()
            .holder
            .is_some()
    );
    client.login_account("admin", "").await.unwrap();
    let next = timeout(
        Duration::from_secs(3),
        local.local_lease("runtime").wait_acquire(),
    )
    .await
    .expect("failed login stranded the consumed guard")
    .unwrap();
    assert!(lease.status().await.unwrap().holder.is_some());
    next.release().await.unwrap();
}

#[tokio::test]
async fn test_lease_unbound_handle_follows_current_login() {
    let (path, _shutdown, server, _dir) = start_test_server().await;
    let local = admin_db(&server).await;
    create_user_via_admin(&server, "reader").await;
    create_user_via_admin(&server, "outsider").await;
    let reader = server.login_account("reader", "").await.unwrap();
    let key = reader.get_default_key().unwrap();
    let tx = local.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&key, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let client = login_client(&path, "admin").await;
    let db = Database::open(&client, local.root_id()).await.unwrap();
    let lease = db.local_lease("runtime");
    client.login_account("reader", "").await.unwrap();
    assert_eq!(lease.status().await.unwrap().holder, None);
    assert_eq!(lease.watch().await.unwrap().status().holder, None);
    assert!(lease.try_acquire().await.is_err());

    client.login_account("outsider", "").await.unwrap();
    assert!(lease.status().await.is_err());
    assert!(lease.watch().await.is_err());
    assert!(lease.try_acquire().await.is_err());
}

#[tokio::test]
async fn test_lease_per_database_identity_and_shutdown_loss() {
    let (path, shutdown, _server, _dir) = start_test_server().await;
    let client = login_client(&path, "admin").await;
    let (key, _) = generate_keypair();
    let pubkey = key.public_key();
    let db = Database::create(&client, key, Doc::new()).await.unwrap();
    // Login identity is not a member of this database. The bound backend's
    // registered per-database identity must drive all lease operations.
    let keyless = Database::open_remote(
        &client,
        remote_conn(&client),
        db.root_id(),
        SigKey::from_pubkey(&pubkey),
    )
    .await
    .unwrap();
    assert!(keyless.auth_identity().is_none());
    let mut guard = granted(keyless.local_lease("runtime").try_acquire().await.unwrap());
    let mut watch = keyless.local_lease("runtime").watch().await.unwrap();
    assert_eq!(
        keyless.local_lease("runtime").status().await.unwrap(),
        watch.status()
    );
    assert!(!guard.is_lost());
    drop(shutdown);
    timeout(Duration::from_secs(3), guard.lost()).await.unwrap();
    assert!(guard.is_lost());
    assert!(
        timeout(Duration::from_secs(3), watch.changed())
            .await
            .unwrap()
            .is_err()
    );
    assert!(keyless.local_lease("runtime").try_acquire().await.is_err());
    // Reconnect is explicit and cannot silently revive this guard.
}

#[tokio::test]
async fn test_lease_shutdown_reconnect_does_not_revive_old_guard() {
    let (path, shutdown, server, dir) = start_test_server().await;
    let local = admin_db(&server).await;
    let client = login_client(&path, "admin").await;
    let db = Database::open(&client, local.root_id()).await.unwrap();
    let lease = db.local_lease("runtime");
    let mut guard = granted(lease.try_acquire().await.unwrap());
    drop(shutdown);
    timeout(Duration::from_secs(3), guard.lost()).await.unwrap();
    assert!(guard.is_lost());
    assert_eq!(
        local.local_lease("runtime").status().await.unwrap().holder,
        None
    );
    let new_path = dir.path().join("reconnected.sock");
    let (stop, rx) = watch::channel(());
    let restarted = ServiceServer::bind(server, &new_path).await.unwrap();
    let running = tokio::spawn(restarted.run(rx));
    let reconnected = login_client(&new_path, "admin").await;
    let new_db = Database::open(&reconnected, local.root_id()).await.unwrap();
    let _new_guard = granted(new_db.local_lease("runtime").try_acquire().await.unwrap());
    assert!(guard.is_lost());
    assert!(lease.try_acquire().await.is_err());
    drop(stop);
    running.await.unwrap().unwrap();
}
