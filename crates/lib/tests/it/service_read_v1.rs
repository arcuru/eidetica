//! Read v1 uses real Tonic/UDS even when the other integration tests are local.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};

use eidetica::{
    Database, DatabaseKey, ID, Instance, NewAccount, Snapshot, WriteSource,
    auth::{AuthKey, Permission, PrivateKey},
    backend::VerificationStatus,
    crdt::Doc,
    service::{
        ServiceServer,
        read_v1::{ReadClient, ReadError, ReadServer, StateStream},
    },
    state::{ReadScope, StateOperation, StateReader},
    store::DocStore,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn socket_dir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

async fn instance() -> eidetica::Result<(Instance, DatabaseKey)> {
    let (instance, session) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let key = session.get_signing_key(&session.get_default_key()?)?;
    Ok((instance, DatabaseKey::new(key)))
}

fn run(
    server: ReadServer,
) -> (
    watch::Sender<()>,
    JoinHandle<Result<(), tonic::transport::Error>>,
) {
    let (stop, rx) = watch::channel(());
    (stop, tokio::spawn(server.run(rx)))
}

#[tokio::test]
async fn test_v1_watch_current_read_selected_view_and_checkpoint() -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("watch.sock");
    let (instance, owner) = instance().await?;
    let source = crate::helpers::test_local_instance().await;
    let origin = Database::create(&source, owner.clone(), Doc::new()).await?;
    let root = origin.root_id();
    let reader = DatabaseKey::new(PrivateKey::generate());
    let key = reader.public_key();
    let grant = origin.new_transaction().await?;
    grant
        .get_settings()?
        .set_auth_key(&key, AuthKey::active(None, Permission::Read))
        .await?;
    let grant = grant.commit().await?;
    let added = crate::helpers::commit_data_value(&origin, "held for promotion").await;
    for id in [root, &grant] {
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                source.backend().get(id).await?,
                WriteSource::Remote,
            )
            .await?;
    }
    let db = Database::open(&instance, root)
        .await?
        .with_key(owner.clone());
    let other = Database::create(&instance, owner, Doc::new()).await?;
    let (stop, server) = run(ReadServer::bind(instance.clone(), &path).await?);
    let client = ReadClient::connect(&path).await?;
    let initial = client.capture(&reader, root).await?;
    let checkpoint = initial.at.snapshot();
    let mut verified = client
        .watch_snapshot(&reader, root, ReadScope::Verified)
        .await?;
    assert_eq!(verified.initial(), &initial);
    assert!(matches!(
        client
            .watch_snapshot(&reader, other.root_id(), ReadScope::Verified)
            .await,
        Err(ReadError::Denied)
    ));

    let mut diagnostic = client
        .watch_snapshot(&reader, root, ReadScope::AllowUnverified)
        .await?;
    assert_eq!(diagnostic.initial().at.snapshot(), checkpoint);
    assert_eq!(diagnostic.initial().at.scope(), ReadScope::AllowUnverified);
    assert_eq!(instance.write_callback_count(root), 2);

    // Real signed history enters the raw frontier, but cannot reach the
    // Verified subscriber before promotion. The caller owns the bracket.
    instance
        .put_entry(
            root,
            VerificationStatus::Unverified,
            source.backend().get(&added).await?,
            WriteSource::Remote,
        )
        .await?;
    let selected = timeout(Duration::from_secs(5), diagnostic.next_snapshot()).await??;
    assert_eq!(selected.at.scope(), ReadScope::AllowUnverified);
    assert_eq!(selected.at.snapshot(), &Snapshot::from([added.clone()]));
    assert_eq!(selected.database(), root);
    assert_eq!(selected.producer, initial.producer);
    assert!(
        timeout(Duration::from_millis(100), verified.next_snapshot())
            .await
            .is_err()
    );
    assert_eq!(db.verify().await?.verified, 1);
    let latest = timeout(Duration::from_secs(5), verified.next_snapshot()).await??;
    assert_eq!(
        db.ids_added(checkpoint, latest.at.snapshot()).await?,
        vec![added]
    );
    assert_eq!(latest, client.capture(&reader, root).await?);
    assert!(
        timeout(Duration::from_millis(100), diagnostic.next_snapshot())
            .await
            .is_err()
    );
    assert_eq!(verified.initial().at.snapshot(), checkpoint);

    let (registered, id) = tokio::join!(
        client.watch_snapshot(&reader, root, ReadScope::Verified),
        crate::helpers::commit_data_value(&db, "racing registration"),
    );
    let mut raced = registered?;
    let after = Snapshot::from([id]);
    if raced.initial() == &latest {
        assert_eq!(
            timeout(Duration::from_secs(5), raced.next_snapshot())
                .await??
                .at
                .snapshot(),
            &after
        );
    } else {
        assert_eq!(raced.initial().at.snapshot(), &after);
    }

    drop((diagnostic, verified, raced, client, stop));
    timeout(Duration::from_secs(5), server).await???;
    assert_eq!(instance.write_callback_count(root), 0);
    Ok(())
}

// A one-accept proxy makes a new transport an impossible explanation for
// same-channel progress. Blackholing stops forwarding without closing either
// socket (unlike killing the server or returning an artificial gRPC status).
async fn single_connection_proxy(
    listener: UnixListener,
    destination: &Path,
    pause: oneshot::Receiver<oneshot::Sender<()>>,
) -> std::io::Result<()> {
    let (mut downstream, _) = listener.accept().await?;
    drop(listener);
    let mut upstream = UnixStream::connect(destination).await?;
    tokio::select! {
        result = tokio::io::copy_bidirectional(&mut downstream, &mut upstream) => { result?; }
        Ok(ack) = pause => {
            let _ = ack.send(());
            std::future::pending::<()>().await;
        }
    }
    drop((downstream, upstream));
    Ok(())
}

struct WatchTransport {
    instance: Instance,
    db: Database,
    owner: DatabaseKey,
    client: ReadClient,
    read: StateStream,
    blackhole: oneshot::Sender<oneshot::Sender<()>>,
    endpoint: PathBuf,
}

async fn exercise_watch_transport(
    check: impl AsyncFnOnce(WatchTransport) -> TestResult,
) -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("watch.sock");
    let socket = dir.path().join("proxy.sock");
    let (instance, owner) = instance().await?;
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("data")
            .await?
            .set("key", "x".repeat(1024 * 1024))
            .await
    })
    .await?;
    let (stop, server) = run(ReadServer::bind(instance.clone(), &path).await?);
    let listener = UnixListener::bind(&socket)?;
    let (blackhole, pause) = oneshot::channel();
    let destination = path.clone();
    let proxy =
        tokio::spawn(async move { single_connection_proxy(listener, &destination, pause).await });
    let client = ReadClient::connect(&socket).await?;
    let initial = client.capture(&owner, db.root_id()).await?;
    let read = client
        .read_state(&owner, db.root_id(), initial.at.snapshot(), "data")
        .await?;
    // A real Start proves admission. Do not drain the read: its body is
    // larger than the stream window, so it cannot finish on the server yet.
    check(WatchTransport {
        instance,
        db,
        owner,
        client,
        read,
        blackhole,
        endpoint: path,
    })
    .await?;
    proxy.abort();
    match proxy.await {
        Ok(result) => result?,
        Err(error) if error.is_cancelled() => {}
        Err(error) => return Err(error.into()),
    }
    drop(stop);
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn test_v1_drop_watch_releases_slot_without_interrupting_slow_read() -> TestResult {
    exercise_watch_transport(
        async |WatchTransport {
                   instance,
                   db,
                   owner,
                   client,
                   read,
                   ..
               }| {
            let root = db.root_id();
            let mut watches = Vec::new();
            for _ in 0..4 {
                watches.push(
                    timeout(
                        Duration::from_secs(5),
                        client.watch_snapshot(&owner, root, ReadScope::Verified),
                    )
                    .await??,
                );
            }
            assert_eq!(instance.write_callback_count(root), 4);
            assert!(matches!(
                timeout(
                    Duration::from_secs(5),
                    client.watch_snapshot(&owner, root, ReadScope::Verified)
                )
                .await?,
                Err(ReadError::Limit)
            ));
            drop(watches.pop());
            timeout(Duration::from_secs(5), async {
                while instance.write_callback_count(root) != 3 {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            let at = timeout(Duration::from_secs(5), client.capture(&owner, root)).await??;
            assert_eq!(&at, watches[0].initial());
            let replacement = timeout(
                Duration::from_secs(5),
                client.watch_snapshot(&owner, root, ReadScope::Verified),
            )
            .await??;
            assert_eq!(replacement.initial(), &at);
            let next =
                crate::helpers::commit_data_value(&db, "while the read is still pinned").await;
            assert_eq!(
                timeout(Duration::from_secs(5), watches[0].next_snapshot())
                    .await??
                    .at
                    .snapshot(),
                &Snapshot::from([next])
            );
            let result = timeout(Duration::from_secs(5), read.collect_complete()).await??;
            assert_eq!(result.context.source, at);
            assert_eq!(
                result.value.get("key").unwrap().as_text().unwrap().len(),
                1024 * 1024
            );
            Ok(())
        },
    )
    .await
}

#[tokio::test]
async fn test_v1_silent_connection_fails_watch_and_incomplete_read() -> TestResult {
    exercise_watch_transport(
        async |WatchTransport {
                   db,
                   owner,
                   client,
                   read,
                   blackhole,
                   endpoint,
                   ..
               }| {
            let mut stream = client
                .watch_snapshot(&owner, db.root_id(), ReadScope::Verified)
                .await?;
            // The connection and watch are live, but proof of liveness does not
            // require an application event on a quiet database.
            assert!(
                timeout(Duration::from_millis(150), stream.next_snapshot())
                    .await
                    .is_err()
            );
            let (ack, paused) = oneshot::channel();
            blackhole.send(ack).unwrap();
            timeout(Duration::from_secs(5), paused).await??;
            let missing =
                crate::helpers::commit_data_value(&db, "committed during transport loss").await;
            let (update, state) = timeout(Duration::from_secs(25), async {
                tokio::join!(stream.next_snapshot(), read.collect_complete())
            })
            .await
            .expect("a live-but-silent connection outlasted the HTTP/2 keepalive budget");
            assert!(matches!(update, Err(ReadError::Incomplete)));
            assert!(matches!(state, Err(ReadError::Incomplete)));
            let checkpoint = stream.initial().at.snapshot();
            let fresh = ReadClient::connect(endpoint).await?;
            let restarted = fresh
                .watch_snapshot(&owner, db.root_id(), ReadScope::Verified)
                .await?;
            assert_eq!(
                db.ids_added(checkpoint, restarted.initial().at.snapshot())
                    .await?,
                vec![missing]
            );
            Ok(())
        },
    )
    .await
}

#[tokio::test]
async fn test_v1_state_pins_context_and_isolates_signers_and_native_logins() -> TestResult {
    let dir = socket_dir()?;
    let v1 = dir.path().join("read.sock");
    let legacy = dir.path().join("legacy.sock");
    let (instance, native_admin) = instance().await?;
    let (legacy_stop, legacy_rx) = watch::channel(());
    let legacy_server = tokio::spawn(
        ServiceServer::bind(instance.clone(), &legacy)
            .await?
            .run(legacy_rx),
    );
    let (stop, server) = run(ReadServer::bind(instance.clone(), &v1).await?);
    let owner = DatabaseKey::new(PrivateKey::generate());
    let member = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let other = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = member.public_key();
    let client = ReadClient::connect(&v1).await?;
    let root = db.root_id();
    let old = client.capture(&owner, root).await?;
    let empty = client
        .read_state(&owner, root, old.at.snapshot(), "_index")
        .await?
        .collect_complete()
        .await?;
    assert!(empty.value.is_empty());
    assert_eq!(empty.context.source, old);
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&key, AuthKey::active(None, Permission::Read))
            .await?;
        tx.get_store::<DocStore>("notes")
            .await?
            .set("key", "old")
            .await
    })
    .await?;
    let before = client.capture(&member, root).await?;
    // Read at latest grants access to an older cut with no recorded membership.
    assert!(
        client
            .read_state(&member, root, old.at.snapshot(), "_index")
            .await?
            .collect_complete()
            .await?
            .value
            .is_empty()
    );
    let earlier_history = client
        .history(&member, root, old.at.snapshot())
        .await?
        .collect_complete()
        .await?;
    assert_eq!(earlier_history.context, old);
    assert_eq!(earlier_history.value.len(), 1);
    assert_eq!(earlier_history.value[0].id_ref(), root);

    let writer = db.clone();
    let key = member.public_key();
    tokio::spawn(async move {
        writer
            .with_transaction(|tx| async move {
                tx.get_settings()?.revoke_auth_key(&key).await?;
                tx.get_store::<DocStore>("notes")
                    .await?
                    .set("key", "new")
                    .await
            })
            .await
    })
    .await??;
    let latest = client.capture(&owner, root).await?;
    assert_ne!(latest.at, before.at);
    let result = client
        .read_state(&member, root, before.at.snapshot(), "notes")
        .await?
        .collect_complete()
        .await?;
    assert_eq!(result.context.source, before);
    assert_eq!(result.context.store, "notes");
    assert_eq!(result.context.format, "eidetica/doc:v0");
    assert_eq!(
        result.value.get("key").and_then(|v| v.as_text()),
        Some("old")
    );
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .watch_snapshot(&member, root, ReadScope::Verified)
            .await,
        Err(ReadError::Denied)
    ));
    let history = client
        .history(&member, root, before.at.snapshot())
        .await?
        .collect_complete()
        .await?;
    assert_eq!(history.context, before);
    assert_eq!(history.value.len(), 2);
    assert_eq!(history.value[0].id_ref(), &before.at.snapshot().tips()[0]);
    assert_eq!(history.value[1].id_ref(), root);
    for cut in [old.at.snapshot(), latest.at.snapshot()] {
        assert!(matches!(
            client.read_state(&member, root, cut, "_index").await,
            Err(ReadError::Denied)
        ));
        assert!(matches!(
            client.history(&member, root, cut).await,
            Err(ReadError::Denied)
        ));
    }
    assert!(matches!(
        client
            .read_state(&owner, root, &other.snapshot().await?, "notes")
            .await,
        Err(ReadError::InvalidBoundary)
    ));
    let unavailable = Snapshot::from([ID::from_dagcbor_bytes(b"missing")]);
    assert!(matches!(
        client.read_state(&owner, root, &unavailable, "notes").await,
        Err(ReadError::UnavailableHistory)
    ));

    // Actually log in through the native service; no login or privileged
    // signer state from either socket attaches to a v1 operation.
    let remote = Instance::connect(format!("unix://{}", legacy.display())).await?;
    let session = remote.login_account("admin", "").await?;
    assert_eq!(session.get_default_key()?, native_admin.public_key());
    let users = instance
        .backend()
        .get_instance_metadata()
        .await?
        .unwrap()
        .users_db;
    let users_cut = StateReader::new(&instance, &native_admin)
        .capture(&users, ReadScope::Verified)
        .await?;
    assert!(matches!(
        client
            .history(&native_admin, &users, users_cut.snapshot())
            .await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .watch_snapshot(&native_admin, &users, ReadScope::Verified)
            .await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .read_state(&native_admin, &users, users_cut.snapshot(), "_index")
            .await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .read_state(&native_admin, root, before.at.snapshot(), "notes")
            .await,
        Err(ReadError::Denied)
    ));
    let spoof = DatabaseKey::with_identity(PrivateKey::generate(), owner.identity().clone());
    assert!(matches!(
        client.capture(&spoof, root).await,
        Err(ReadError::Denied)
    ));

    drop(client);
    drop((remote, session));
    drop((stop, legacy_stop));
    timeout(Duration::from_secs(5), server).await???;
    timeout(Duration::from_secs(5), legacy_server).await???;
    assert!(!v1.exists());
    Ok(())
}

#[tokio::test]
async fn test_v1_state_refuses_before_and_after_provisional_data() -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let (instance, owner) = instance().await?;
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("notes")
            .await?
            .set("large", "x".repeat(200_000))
            .await
    })
    .await?;
    let grants = Arc::new(AtomicUsize::new(0));
    let policy = grants.clone();
    let (stop, server) = run(ReadServer::bind(instance, &path)
        .await?
        .with_state_admission(Arc::new(move |_, op| {
            !matches!(op, StateOperation::ReadDoc { .. })
                || policy
                    .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
                    .is_ok()
        })));
    let client = ReadClient::connect(&path).await?;
    let root = db.root_id();
    let at = client.capture(&owner, root).await?;
    let read = || client.read_state(&owner, root, at.at.snapshot(), "notes");
    assert!(matches!(read().await, Err(ReadError::Refused)));
    grants.store(2, Relaxed);
    let mut stream = read().await?;
    assert!(!stream.next_chunk().await?.unwrap().is_empty());
    assert!(matches!(stream.next_chunk().await, Err(ReadError::Refused)));
    assert!(matches!(stream.finish(), Err(ReadError::Incomplete)));
    grants.store(2, Relaxed);
    assert!(matches!(
        read().await?.collect_complete().await,
        Err(ReadError::Refused)
    ));
    grants.store(10, Relaxed);
    let result = read().await?.collect_complete().await?;
    assert_eq!(
        result.value.get("large").unwrap().as_text().unwrap().len(),
        200_000
    );
    drop(client);
    drop(stop);
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn test_v1_car_covers_all_branches_at_one_cut() -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let (instance, owner) = instance().await?;
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let trunk = db.new_transaction().await?;
    trunk
        .get_store::<DocStore>("notes")
        .await?
        .set("trunk", "common parent")
        .await?;
    let trunk = trunk.commit().await?;
    let base = Snapshot::from([trunk.clone()]);
    let a = db.new_transaction_at(&base).await?;
    let b = db.new_transaction_at(&base).await?;
    a.get_store::<DocStore>("notes")
        .await?
        .set("a", "x".repeat(300_000))
        .await?;
    b.get_store::<DocStore>("notes")
        .await?
        .set("b", "independent")
        .await?;
    let a = a.commit().await?;
    let b = b.commit().await?;
    let root = db.root_id();
    let (stop, server) = run(ReadServer::bind(instance, &path).await?);
    let client = ReadClient::connect(&path).await?;
    let cut = client.capture(&owner, root).await?;
    assert_eq!(cut.at.snapshot(), &Snapshot::from([a.clone(), b.clone()]));
    let state = || client.read_state(&owner, root, cut.at.snapshot(), "notes");
    let current = state().await?.collect_complete().await?;
    assert_eq!(current.value.get_as::<&str>("trunk"), Some("common parent"));
    assert_eq!(current.value.get_as::<&str>("b"), Some("independent"));
    assert_eq!(current.value.get_as::<&str>("a").unwrap().len(), 300_000);
    let mut stream = client.history(&owner, root, cut.at.snapshot()).await?;
    let first = stream.next_entry().await?.unwrap();
    assert!(first.id() == a || first.id() == b);
    db.with_transaction(|tx| async move {
        tx.get_settings()?.set_name("advanced").await?;
        tx.get_store::<DocStore>("notes")
            .await?
            .set("later", "not in the requested cut")
            .await
    })
    .await?;
    let historical = state().await?.collect_complete().await?;
    assert_eq!(historical.context, current.context);
    assert_eq!(historical.value, current.value);
    let mut blocks = vec![first];
    while let Some(entry) = stream.next_entry().await? {
        blocks.push(entry);
    }
    assert_eq!(stream.finish()?, cut);
    for id in [root, &trunk, &a, &b] {
        let streamed = blocks.iter().find(|entry| entry.id_ref() == id).unwrap();
        let local = db.get_entry(id).await?;
        assert_eq!(streamed.canonical_bytes()?, local.canonical_bytes()?);
        assert!(db.verify_entry_signature(id).await?);
    }
    assert_eq!(blocks.len(), 4);
    let delivered = client
        .history(&owner, root, cut.at.snapshot())
        .await?
        .collect_complete()
        .await?;
    assert_eq!(delivered.value, blocks);
    assert_eq!(delivered.context, cut);
    assert!(matches!(
        client
            .history(&owner, root, cut.at.snapshot())
            .await?
            .finish(),
        Err(ReadError::Incomplete)
    ));
    drop(client);
    drop(stop);
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

/// Heavier evidence run: keep the signed fixture local and measure the actual
/// point reads/bytes under production work caps and h2 flow control.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "explicit v1 large-history and buffer profiling gate"]
async fn test_v1_cold_work_budgets() -> TestResult {
    use eidetica::{
        Entry, Registered,
        auth::{AuthInfo, verify_entry_signature},
        backend::{VerificationStatus, database::InMemory},
        crdt::Codec,
    };

    fn hwm_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .unwrap()
            .split_ascii_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let instance = crate::helpers::test_local_instance().await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let engine = instance.backend().local_engine().unwrap();
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    let mut parent = root.clone();
    // InMemory recomputes raw tips on every insert. A few hundred larger
    // entries put the cold producer over its byte budget without making
    // fixture construction the expensive part of the probe.
    const LONG: usize = 480;
    const MIB: usize = 1024 * 1024;
    let mut registry = Doc::new();
    for i in 0..4096 {
        let mut metadata = Doc::new();
        metadata.set("type", DocStore::type_id());
        metadata.set("marker", "r".repeat(256));
        registry.set(format!("store-{i}"), metadata);
    }
    let registry = registry.encode()?;
    let mut corpus_bytes = 0;
    for height in 1..=LONG {
        let mut delta = Doc::new();
        delta.set("payload", "x".repeat(144 * 1024));
        let mut builder = Entry::builder(root.clone())
            .add_parent(parent.clone())
            .set_height(height as u64)
            .set_subtree_data("store-0", delta.encode()?)
            .set_auth(AuthInfo::from_pubkey(&owner.public_key()));
        if height > 1 {
            builder = builder.add_subtree_parent("store-0", parent.clone());
        }
        if height <= 2 {
            let mut delta = Doc::new();
            delta.set(format!("small-{height}"), height as i64);
            builder = builder.set_subtree_data("store-1", delta.encode()?);
            if height == 2 {
                builder = builder.add_subtree_parent("store-1", parent);
            }
        }
        if height == LONG {
            builder = builder.set_subtree_data("_index", registry.clone());
        }
        // The budget fixture supplies a trusted retained prefix directly to
        // avoid O(n²) history checks during setup. Domain admission is tested
        // by the smaller integration round-trips with real commits.
        let entry = builder.build()?.sign(owner.signing_key())?;
        verify_entry_signature(&entry, &owner.public_key())?;
        parent = entry.id();
        corpus_bytes += entry.canonical_bytes()?.len();
        engine.put(entry).await?;
        engine
            .update_verification_status(&parent, VerificationStatus::Verified)
            .await?;
    }
    assert!(corpus_bytes > 64 * MIB);
    engine.clear_derived_store_state().await?;
    let policy = Arc::new(AtomicUsize::new(0));
    let enabled = policy.clone();
    let (stop, server) = run(ReadServer::bind(instance.clone(), &path)
        .await?
        .with_state_admission(Arc::new(move |_, op| {
            !matches!(op, StateOperation::ReadDoc { .. }) || enabled.load(Relaxed) > 0
        })));
    let client = ReadClient::connect(&path).await?;
    let baseline = memory.bounded_entry_read_counts();
    let baseline_hwm = hwm_kib();
    let cut = client.capture(&owner, root).await?;
    assert_eq!(cut.at.snapshot(), &Snapshot::from([parent]));
    let after_capture = memory.bounded_entry_read_counts();
    assert_eq!(after_capture.0 - baseline.0, 2); // the root and indexed Settings
    let old_bulk = memory.store_history_read_count();
    let state = || client.read_state(&owner, root, cut.at.snapshot(), "store-0");
    assert!(matches!(state().await, Err(ReadError::Refused)));
    assert_eq!(memory.bounded_entry_read_counts(), after_capture);
    policy.store(1, Relaxed);

    // The same large unrelated history that limits store-0 must not be read
    // for a small current projection, including its Store parents.
    let small = client
        .read_state(&owner, root, cut.at.snapshot(), "store-1")
        .await?
        .collect_complete()
        .await?;
    assert_eq!(small.context.source, cut);
    assert_eq!(small.value.get_as::<i64>("small-1"), Some(1));
    assert_eq!(small.value.get_as::<i64>("small-2"), Some(2));
    let after_small = memory.bounded_entry_read_counts();
    assert_eq!(after_small.0 - after_capture.0, 5);
    eprintln!(
        "read-v1 current small Store: {} point reads/{} bytes",
        after_small.0 - after_capture.0,
        after_small.1 - after_capture.1
    );

    // Cancel after positive backend progress, before the large Store fold can finish.
    let pending = {
        let client = client.clone();
        let at = cut.at.snapshot().clone();
        let root = root.clone();
        let owner = owner.clone();
        tokio::spawn(async move { client.read_state(&owner, &root, &at, "store-0").await })
    };
    timeout(Duration::from_secs(3), async {
        while memory.bounded_entry_read_counts().0 - after_small.0 < 20 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    pending.abort();
    assert!(pending.await.err().unwrap().is_cancelled());
    // A successful query proves the connection remains usable; further bulk
    // probes below verify permits are not leaked by the canceled request.
    client.capture(&owner, root).await?;
    let after_cancel = memory.bounded_entry_read_counts();
    assert!(after_cancel.0 - after_small.0 < 256);
    assert!(after_cancel.1 - after_small.1 < 12 * MIB);

    let before_limited = memory.bounded_entry_read_counts();
    assert!(matches!(state().await, Err(ReadError::Limit)));
    let after_limited = memory.bounded_entry_read_counts();
    assert!(after_limited.0 - before_limited.0 < LONG);
    assert!((30 * MIB..=32 * MIB).contains(&(after_limited.1 - before_limited.1)));
    assert_eq!(memory.store_history_read_count(), old_bulk);
    eprintln!(
        "read-v1 cold: registry={} bytes, history={} entries/{} bytes, early refusal=0 point reads/0 bytes, cancelled prefix={} reads/{} bytes (includes capture probe), limited={} reads/{} bytes, HWM {} -> {} KiB (fixture included)",
        registry.len(),
        LONG + 1,
        corpus_bytes,
        after_cancel.0 - after_small.0,
        after_cancel.1 - after_small.1,
        after_limited.0 - before_limited.0,
        after_limited.1 - before_limited.1,
        baseline_hwm,
        hwm_kib()
    );

    // A stalled reader must not pull the whole history into a queue. Occupy
    // all producer slots and prove independent control RPCs still get through.
    let before_stall = memory.bounded_entry_read_counts();
    let mut stalled = Vec::new();
    for _ in 0..4 {
        let mut stream = client.history(&owner, root, cut.at.snapshot()).await?;
        assert!(stream.next_entry().await?.is_some());
        stalled.push(stream);
    }
    let saturated = timeout(Duration::from_secs(5), client.capture(&owner, root))
        .await
        .expect("same-channel admission response stalled behind bulk streams");
    assert!(matches!(saturated, Err(ReadError::Limit)), "{saturated:?}");
    let control = timeout(Duration::from_secs(2), ReadClient::connect(&path)).await??;
    let after_stall = memory.bounded_entry_read_counts();
    assert!(after_stall.0 - before_stall.0 < 128);
    assert!(after_stall.1 - before_stall.1 < 16 * MIB);
    drop(stalled);
    timeout(Duration::from_secs(2), async {
        loop {
            match control.capture(&owner, root).await {
                Ok(_) => break Ok(()),
                Err(ReadError::Limit) => tokio::task::yield_now().await,
                Err(error) => break Err(error),
            }
        }
    })
    .await??;

    // Same >64 MiB source, but read to completion one Entry at a time.
    let mut complete = client.history(&owner, root, cut.at.snapshot()).await?;
    let mut seen = 0;
    let mut bytes = 0;
    let mut largest = 0;
    while let Some(entry) = complete.next_entry().await? {
        seen += 1;
        let length = entry.canonical_bytes()?.len();
        bytes += length;
        largest = largest.max(length);
    }
    assert_eq!(complete.finish()?, cut);
    assert_eq!(seen, LONG + 1);
    assert!(bytes > 64 * MIB);
    eprintln!(
        "read-v1 history: stalled={} reads/{} bytes before cancellation, delivered={} entries/{} bytes, largest Entry={} bytes, HWM={} KiB",
        after_stall.0 - before_stall.0,
        after_stall.1 - before_stall.1,
        seen,
        bytes,
        largest,
        hwm_kib()
    );
    drop((client, control, stop));
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn test_v1_state_delegation_uses_current_or_committed_authority() -> TestResult {
    use eidetica::auth::{
        DelegatedTreeRef, DelegationStep, KeyHint, PermissionBounds, SigKey, TreeReference,
    };

    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let (instance, admin) = instance().await?;
    let member = PrivateKey::generate();
    let public = member.public_key();
    let db = Database::create(&instance, admin.clone(), Doc::new()).await?;
    let identity = Database::create(&instance, admin.clone(), Doc::new()).await?;
    let pin = |at: Snapshot| {
        let root = identity.root_id().clone();
        db.with_transaction(move |tx| async move {
            tx.get_settings()?
                .add_delegated_tree(DelegatedTreeRef {
                    tree: TreeReference {
                        root,
                        tips: at.into_tips(),
                    },
                    permission_bounds: PermissionBounds {
                        min: None,
                        max: Permission::Read,
                    },
                })
                .await
        })
    };
    pin(identity.snapshot().await?).await?;
    let (stop, server) = run(ReadServer::bind(instance, &path).await?);
    let client = ReadClient::connect(&path).await?;
    let before = client.capture(&admin, db.root_id()).await?;
    let grant = public.clone();
    identity
        .with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&grant, AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
    let grant_at = identity.snapshot().await?;
    pin(grant_at.clone()).await?;
    let member = DatabaseKey::with_identity(
        member,
        SigKey::Delegation {
            path: vec![DelegationStep {
                tree: identity.root_id().clone(),
                tips: grant_at.into_tips(),
            }],
            hint: KeyHint::from_pubkey(&public),
        },
    );
    let granted = client.capture(&member, db.root_id()).await?;
    assert!(
        client
            .read_state(&member, db.root_id(), before.at.snapshot(), "_index")
            .await?
            .collect_complete()
            .await?
            .value
            .is_empty()
    );
    identity
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&public).await })
        .await?;
    assert!(matches!(
        client.capture(&member, db.root_id()).await,
        Err(ReadError::Denied)
    ));
    let still_readable = client
        .read_state(&member, db.root_id(), granted.at.snapshot(), "_index")
        .await?
        .collect_complete()
        .await?;
    assert_eq!(still_readable.context.source, granted);
    let history = client
        .history(&member, db.root_id(), granted.at.snapshot())
        .await?
        .collect_complete()
        .await?;
    assert_eq!(history.context, granted);
    assert!(
        history
            .value
            .iter()
            .any(|entry| entry.id_ref() == db.root_id())
    );
    assert!(matches!(
        client
            .read_state(&member, db.root_id(), before.at.snapshot(), "_index")
            .await,
        Err(ReadError::Denied)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}
