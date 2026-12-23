//! Exercise the opt-in socket even when the integration backend is local.

use std::{
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};

use eidetica::{
    Database, DatabaseKey, Entry, Error, ID, Instance, NewAccount, Snapshot,
    auth::{AuthInfo, AuthKey, KeyHint, Permission, PrivateKey, SigKey, verify_entry_signature},
    backend::{BackendImpl, VerificationStatus, database::InMemory},
    constants::INDEX,
    crdt::{Codec, Doc, doc::List},
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadContext, ReadScope, StateError, StateOperation, StateReader},
    store::{DocStore, PasswordStore, Registered, StructuredStore, Table, schema::StructuredType},
};
use tokio::{sync::watch, task::JoinHandle, time::timeout};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const MIB: usize = 1024 * 1024;

fn socket_dir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

async fn read_instance() -> eidetica::Result<(Instance, DatabaseKey)> {
    let (instance, session) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let admin = DatabaseKey::new(session.get_signing_key(&session.get_default_key()?)?);
    Ok((instance, admin))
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
async fn capture_pins_one_verified_cut_without_granting_a_session() -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let (instance, admin) = read_instance().await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let member = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let blocked = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let blocked_root = blocked.root_id().clone();
    let server = ReadServer::bind(instance.clone(), &path)
        .await?
        .with_state_admission(Arc::new(move |tree, _| tree != &blocked_root));
    let (stop, task) = run(server);
    let client = ReadClient::connect(&path).await?;
    assert!(matches!(
        client.capture(&owner, blocked.root_id()).await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    let users = instance
        .backend()
        .get_instance_metadata()
        .await?
        .unwrap()
        .users_db;
    StateReader::new(&instance, &admin)
        .capture(&users, ReadScope::Verified)
        .await?;
    assert!(matches!(
        client.capture(&admin, &users).await,
        Err(ReadError::Denied)
    ));

    let key = member.public_key();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&key, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;
    let native = StateReader::new(&instance, &member)
        .capture(root, ReadScope::Verified)
        .await?;
    let granted = client.capture(&member, root).await?;
    assert_eq!(granted.at, native);

    // The name matches no grant: both clients must prefer the matching key.
    let with_hint = |pubkey| {
        DatabaseKey::with_identity(
            member.signing_key().clone(),
            SigKey::Direct {
                hint: KeyHint {
                    name: Some("unregistered-name".into()),
                    ..KeyHint::from_pubkey(&pubkey)
                },
            },
        )
    };
    let combined = with_hint(member.public_key());
    let native = StateReader::new(&instance, &combined)
        .capture(root, ReadScope::Verified)
        .await?;
    assert_eq!(client.capture(&combined, root).await?.at, native);
    let mismatch = with_hint(owner.public_key());
    assert!(matches!(
        StateReader::new(&instance, &mismatch)
            .capture(root, ReadScope::Verified)
            .await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        client.capture(&mismatch, root).await,
        Err(ReadError::Denied)
    ));

    let key = member.public_key();
    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&key).await })
        .await?;
    let latest = client.capture(&owner, root).await?;
    assert_eq!(latest.producer, granted.producer);
    assert_ne!(latest.at.snapshot(), granted.at.snapshot());
    assert_eq!(latest.at.snapshot(), &db.snapshot().await?);
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
struct Turn {
    seq: u64,
    text: String,
}

#[tokio::test]
async fn read_state_classifies_dotted_stores_at_the_requested_cut()
-> Result<(), Box<dyn std::error::Error>> {
    struct Notes;
    impl StructuredType for Notes {
        const TYPE_ID: &'static str = "test:notes";
        type Data = Doc;

        fn grammar(_: &[Doc]) -> eidetica::Result<Doc> {
            Ok(Doc::new())
        }
    }

    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("read.sock");
    let instance = crate::helpers::test_local_instance().await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &owner);
    db.with_transaction(|tx| async move {
        let mut config = Doc::new();
        config.set("type", DocStore::type_id());
        config.set("notes.type", DocStore::type_id());
        let index = tx.get_index().await?;
        index.set_entry("a", DocStore::type_id(), config).await?;
        index
            .set_entry("a.0", DocStore::type_id(), Doc::new())
            .await?;
        let mut row = Doc::new();
        row.set("type", DocStore::type_id());
        let mut list = List::new();
        list.push(row);
        tx.get_store::<DocStore>(INDEX)
            .await?
            .set("list", list)
            .await
    })
    .await?;
    let absent = reader.capture(db.root_id(), ReadScope::Verified).await?;
    db.with_transaction(|tx| async move {
        StructuredStore::<Notes>::declare(&tx, "team.notes", Doc::new()).await?;
        Ok(())
    })
    .await?;
    let literal = reader.capture(db.root_id(), ReadScope::Verified).await?;

    let server = ReadServer::bind(instance.clone(), &path).await?;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    const MAX_BYTES: usize = 64 * 1024;
    let outsider = DatabaseKey::new(PrivateKey::generate());
    for cut in [&literal, &absent] {
        for name in ["a.", ".a", "a..0", "a.config", "a.config.notes", "list.0"] {
            let result = client.read_state(&owner, cut, name, MAX_BYTES).await;
            assert!(
                matches!(result, Err(ReadError::Unsupported)),
                "{name}: {result:?}"
            );
            assert!(matches!(
                client.read_state(&outsider, cut, name, MAX_BYTES).await,
                Err(ReadError::Denied)
            ));
        }
        assert!(
            client
                .read_state(&owner, cut, "a.0", MAX_BYTES)
                .await?
                .value
                .is_empty()
        );
    }
    assert!(matches!(
        client
            .read_state(&owner, &literal, "team.notes", MAX_BYTES)
            .await,
        Err(ReadError::Unsupported)
    ));

    db.with_transaction(|tx| async move {
        tx.get_index()
            .await?
            .set_entry("team.notes", DocStore::type_id(), Doc::new())
            .await
    })
    .await?;
    let ambiguous = reader.capture(db.root_id(), ReadScope::Verified).await?;
    for cut in [&ambiguous, &literal] {
        assert!(matches!(
            client
                .read_state(&owner, cut, "team.notes", MAX_BYTES)
                .await,
            Err(ReadError::Unsupported)
        ));
    }
    assert!(matches!(
        client
            .read_state(&owner, &absent, "team.notes", MAX_BYTES)
            .await,
        Err(ReadError::StoreNotFound)
    ));

    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn read_state_classifies_unreached_cut_tips() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("read.sock");
    let instance = crate::helpers::test_local_instance().await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let outsider = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let foreign = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let server = ReadServer::bind(instance, &path).await?;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    let root = db.root_id();
    let context =
        |tips: Vec<ID>| ReadContext::at(root.clone(), Snapshot::new(tips), ReadScope::Verified);
    let missing = ID::from_dagcbor_bytes(b"absent State tip");
    const MAX_BYTES: usize = 64 * 1024;
    for cut in [
        context(vec![missing.clone()]),
        context(vec![root.clone(), missing]),
    ] {
        let result = client
            .read_state(&owner, &cut, "_settings", MAX_BYTES)
            .await;
        assert!(
            matches!(result, Err(ReadError::UnavailableHistory)),
            "{result:?}"
        );
        assert!(matches!(
            client
                .read_state(&outsider, &cut, "_settings", MAX_BYTES)
                .await,
            Err(ReadError::Denied)
        ));
    }
    let cut = context(vec![foreign.root_id().clone()]);
    assert!(matches!(
        client
            .read_state(&owner, &cut, "_settings", MAX_BYTES)
            .await,
        Err(ReadError::InvalidBoundary)
    ));
    let current = context(vec![root.clone()]);
    assert_eq!(
        client
            .read_state(&owner, &current, "_settings", MAX_BYTES)
            .await?
            .source
            .at,
        current
    );
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn read_state_delivers_pinned_table_rows() -> TestResult {
    const NOISE: usize = 64;
    const CHUNK_BYTES: usize = 64 * 1024;
    const MAX_BYTES: usize = 8 * CHUNK_BYTES;

    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let engine = instance.backend().local_engine().expect("local engine");
    let memory = engine.as_any().downcast_ref::<InMemory>();
    let reader = StateReader::new(&instance, &owner);

    // This prefix dwarfs the Settings, Index and transcript histories.
    let mut tips = Vec::new();
    for counter in 0..NOISE {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("noise")
                .await?
                .set("counter", counter.to_string())
                .await
        })
        .await?;
        tips.extend(db.snapshot().await?.iter().cloned());
    }
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("catalog")
            .await?
            .set_literal("room.one", "first")
            .await?;
        tx.get_store::<Table<Turn>>("empty").await?;
        tx.get_store::<PasswordStore<DocStore>>("private").await?;
        Ok(())
    })
    .await?;
    // Reverse key order on write and exceed even the 128 KiB message ceiling.
    for (seq, key, text) in [
        (1, "z", "x".repeat(3 * CHUNK_BYTES)),
        (2, "a-long", "last".into()),
    ] {
        db.with_transaction(|tx| async move {
            tx.get_store::<Table<Turn>>("transcript")
                .await?
                .set(key, Turn { seq, text })
                .await
        })
        .await?;
    }
    let a = reader.capture(db.root_id(), ReadScope::Verified).await?;
    let server = ReadServer::bind(instance.clone(), &path)
        .await?
        .with_state_admission(Arc::new(|_, op| {
            !matches!(op, StateOperation::ReadDoc { store: "noise" })
        }));
    let (stop, task) = run(server);
    let client = ReadClient::connect(&path).await?;
    let first = client.read_state(&owner, &a, "catalog", MAX_BYTES).await?;
    assert_eq!(
        first.value.get_literal("room.one").unwrap().as_text(),
        Some("first")
    );
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("noise")
            .await?
            .set("counter", "advanced")
            .await
    })
    .await?;
    let captured = client.capture(&owner, db.root_id()).await?;
    assert_eq!(captured.producer, first.source.producer);
    // 64 tips fit the wire but exhaust the cumulative engine allowance once
    // the current frontier has been charged. This is not a client limit.
    let wide = ReadContext::at(
        db.root_id().clone(),
        eidetica::Snapshot::new(tips),
        ReadScope::Verified,
    );
    assert_eq!(wide.snapshot().len(), 64);
    assert!(matches!(
        client.read_state(&owner, &wide, "catalog", MAX_BYTES).await,
        Err(ReadError::Limit)
    ));
    let b = &captured.at;
    assert_ne!(&a, b);
    assert_eq!(b.snapshot(), &db.snapshot().await?);

    // A client-side budget failure must not strand another RPC on this channel.
    let (limited, empty) = timeout(Duration::from_secs(15), async {
        tokio::join!(
            client.read_state(&owner, &a, "transcript", CHUNK_BYTES),
            client.read_state(&owner, b, "empty", MAX_BYTES),
        )
    })
    .await?;
    assert!(matches!(limited, Err(ReadError::LocalLimit)));
    let empty = empty?;
    assert_eq!(empty.source, captured);
    assert!(empty.value.is_empty());
    assert!(empty.table_rows::<Turn>()?.is_empty());

    assert!(matches!(
        client.read_state(&owner, b, "missing", MAX_BYTES).await,
        Err(ReadError::StoreNotFound)
    ));
    let outsider = DatabaseKey::new(PrivateKey::generate());
    for store in ["empty", "missing"] {
        assert!(matches!(
            client.read_state(&outsider, b, store, MAX_BYTES).await,
            Err(ReadError::Denied)
        ));
    }
    assert!(matches!(
        client.read_state(&owner, b, "noise", MAX_BYTES).await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        client.read_state(&owner, b, "private", MAX_BYTES).await,
        Err(ReadError::Unsupported)
    ));

    for at in [&a, b, &a] {
        engine.clear_derived_store_state().await?;
        let before = memory.map(InMemory::main_history_read_counts);
        let delivered = client
            .read_state(&owner, at, "transcript", MAX_BYTES)
            .await?;
        if let (Some(memory), Some((loads, walks))) = (memory, before) {
            let (after_loads, after_walks) = memory.main_history_read_counts();
            assert_eq!(after_walks - walks, 0, "full main ancestry walk");
            assert!(
                (1..NOISE / 2).contains(&(after_loads - loads)),
                "loaded {} entries for a small indexed history",
                after_loads - loads
            );
        }
        assert_eq!(&delivered.source.at, at);
        assert_eq!(delivered.source.producer, captured.producer);
        assert!(delivered.value.encode()?.len() > 2 * CHUNK_BYTES);

        // Compare against a fresh native Table scan, not another Doc decoder.
        engine.clear_derived_store_state().await?;
        let tx = db.new_transaction_at(at.snapshot()).await?;
        let native = tx
            .get_store::<Table<Turn>>("transcript")
            .await?
            .search(|_| true)
            .await?;
        let rows = delivered.table_rows::<Turn>()?;
        assert_eq!(rows, native);
        assert_eq!(
            rows.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
            ["a-long", "z"]
        );
    }

    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn test_v1_history_keeps_exact_fork_cut_after_advance() -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let (instance, admin) = read_instance().await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let historical = DatabaseKey::new(PrivateKey::generate());
    let current = DatabaseKey::new(PrivateKey::generate());
    let outsider = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let trunk = db.new_transaction().await?;
    trunk
        .get_settings()?
        .set_auth_key(
            &historical.public_key(),
            AuthKey::active(None, Permission::Read),
        )
        .await?;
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

    let (stop, server) = run(ReadServer::bind(instance.clone(), &path).await?);
    let client = ReadClient::connect(&path).await?;
    let cut = client.capture(&owner, root).await?;
    assert_eq!(cut.at.snapshot(), &Snapshot::from([a.clone(), b.clone()]));
    assert!(matches!(
        client.history(&current, &cut.at).await,
        Err(ReadError::Denied)
    ));
    let mut history = client.history(&owner, &cut.at).await?;
    let first = history.next_entry().await?.unwrap();
    assert!(first.id_ref() == &a || first.id_ref() == &b);

    let historical_key = historical.public_key();
    let current_key = current.public_key();
    db.with_transaction(|tx| async move {
        let settings = tx.get_settings()?;
        settings.revoke_auth_key(&historical_key).await?;
        settings
            .set_auth_key(&current_key, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;
    let latest = client.capture(&current, root).await?;
    assert_ne!(latest.at.snapshot(), cut.at.snapshot());
    assert!(matches!(
        client.history(&historical, &latest.at).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client.history(&outsider, &cut.at).await,
        Err(ReadError::Denied)
    ));

    let mut entries = vec![first];
    while let Some(entry) = history.next_entry().await? {
        entries.push(entry);
    }
    assert_eq!(history.finish()?, cut);
    assert_eq!(entries.len(), 4);
    for id in [root, &trunk, &a, &b] {
        let streamed = entries.iter().find(|entry| entry.id_ref() == id).unwrap();
        let local = db.get_entry(id).await?;
        assert_eq!(streamed.canonical_bytes()?, local.canonical_bytes()?);
        verify_entry_signature(streamed, &owner.public_key())?;
    }
    // Both current-only and historical-only Read must open the same old cut
    // after the authority change, never substitute the new frontier.
    for key in [&historical, &current] {
        let delivered = client
            .history(key, &cut.at)
            .await?
            .collect_complete()
            .await?;
        assert_eq!(delivered.context, cut);
        assert_eq!(delivered.value.len(), entries.len());
        assert!(entries.iter().all(|entry| delivered.value.contains(entry)));
    }

    let users = instance
        .backend()
        .get_instance_metadata()
        .await?
        .unwrap()
        .users_db;
    let users = StateReader::new(&instance, &admin)
        .capture(&users, ReadScope::Verified)
        .await?;
    assert!(matches!(
        client.history(&admin, &users).await,
        Err(ReadError::Denied)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn test_v1_history_refusal_and_cancellation_leave_client_reusable() -> TestResult {
    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let instance = crate::helpers::test_local_instance().await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("notes")
            .await?
            .set("payload", "x".repeat(4 * MIB))
            .await
    })
    .await?;
    let tip = db.new_transaction().await?;
    tip.get_store::<DocStore>("notes")
        .await?
        .set("tip", "small")
        .await?;
    let tip = tip.commit().await?;
    let cut = StateReader::new(&instance, &owner)
        .capture(db.root_id(), ReadScope::Verified)
        .await?;

    let enabled = Arc::new(AtomicBool::new(false));
    let policy = enabled.clone();
    let (stop, server) = run(ReadServer::bind(instance, &path)
        .await?
        .with_state_admission(Arc::new(move |_, op| {
            !matches!(op, StateOperation::History) || policy.load(Relaxed)
        })));
    let client = ReadClient::connect(&path).await?;
    let history = || client.history(&owner, &cut);
    assert!(matches!(history().await, Err(ReadError::Refused)));

    enabled.store(true, Relaxed);
    let mut stream = history().await?;
    assert_eq!(stream.next_entry().await?.unwrap().id(), tip);
    // The small tip arrives while the large parent is still subject to h2 flow
    // control, so the server cannot complete before it sees the policy change.
    enabled.store(false, Relaxed);
    let terminal = loop {
        match stream.next_entry().await {
            Ok(Some(_)) => continue,
            terminal => break terminal,
        }
    };
    assert!(matches!(terminal, Err(ReadError::Refused)));
    assert!(matches!(stream.finish(), Err(ReadError::Incomplete)));

    enabled.store(true, Relaxed);
    // Occupy every producer slot so a successful retry proves that dropping
    // a live body actually freed a slot, not just that a spare slot existed.
    let mut stalled = Vec::new();
    for _ in 0..4 {
        let mut stream = history().await?;
        assert_eq!(stream.next_entry().await?.unwrap().id(), tip);
        stalled.push(stream);
    }
    assert!(matches!(
        timeout(Duration::from_secs(5), history()).await?,
        Err(ReadError::Limit)
    ));
    drop(stalled);
    // A cancelled body must release its producer slot on this same connection.
    let resumed = timeout(Duration::from_secs(5), async {
        loop {
            match history().await {
                Err(ReadError::Limit) => tokio::task::yield_now().await,
                result => break result,
            }
        }
    })
    .await??;
    let delivered = resumed.collect_complete().await?;
    assert_eq!(delivered.context.at, cut);
    assert_eq!(delivered.value.len(), 3);
    assert_eq!(delivered.value[0].id(), tip);
    drop((client, stop));
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}

#[tokio::test]
async fn test_v1_history_limits_each_entry_not_the_aggregate_at_64_mib() -> TestResult {
    async fn append(
        engine: &dyn BackendImpl,
        owner: &DatabaseKey,
        root: &ID,
        parent: ID,
        height: u64,
        size: usize,
    ) -> eidetica::Result<ID> {
        let mut delta = Doc::new();
        delta.set("payload", "x".repeat(size));
        let mut builder = Entry::builder(root.clone())
            .add_parent(parent.clone())
            .set_height(height)
            .set_subtree_data("notes", delta.encode()?)
            .set_auth(AuthInfo::from_pubkey(&owner.public_key()));
        if height > 1 {
            builder = builder.add_subtree_parent("notes", parent);
        }
        let entry = builder.build()?.sign(owner.signing_key())?;
        let id = entry.id();
        engine.put(entry).await?;
        engine
            .update_verification_status(&id, VerificationStatus::Verified)
            .await?;
        Ok(id)
    }

    let dir = socket_dir()?;
    let path = dir.path().join("read.sock");
    let instance = crate::helpers::test_local_instance().await;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let engine = instance.backend().local_engine().unwrap();
    // Seed a signed, retained prefix directly so this exercises History's
    // byte boundaries without repeatedly validating the large fixture on commit.
    const SMALL_ENTRIES: u64 = 33;
    let mut tip = root.clone();
    for height in 1..=SMALL_ENTRIES {
        tip = append(&*engine, &owner, root, tip, height, 2 * MIB).await?;
    }
    let cut = ReadContext::at(root.clone(), db.snapshot().await?, ReadScope::Verified);
    assert_eq!(cut.snapshot(), &Snapshot::from([tip.clone()]));
    let (stop, server) = run(ReadServer::bind(instance.clone(), &path).await?);
    let client = ReadClient::connect(&path).await?;
    let mut stream = client.history(&owner, &cut).await?;
    let mut count = 0;
    let mut bytes = 0;
    while let Some(entry) = stream.next_entry().await? {
        let size = entry.canonical_bytes()?.len();
        assert!(size < 3 * MIB);
        bytes += size;
        count += 1;
    }
    assert_eq!(stream.finish()?.at, cut);
    assert_eq!(count, SMALL_ENTRIES + 1);
    assert!(bytes > 64 * MIB);

    let oversized = append(&*engine, &owner, root, tip, SMALL_ENTRIES + 1, 32 * MIB + 1).await?;
    let latest = ReadContext::at(root.clone(), db.snapshot().await?, ReadScope::Verified);
    assert_eq!(latest.snapshot(), &Snapshot::from([oversized]));
    let result = match client.history(&owner, &latest).await {
        Ok(mut stream) => {
            let result = stream.next_entry().await;
            assert!(matches!(stream.finish(), Err(ReadError::Incomplete)));
            result
        }
        Err(error) => Err(error),
    };
    assert!(matches!(result, Err(ReadError::Limit)));
    drop((client, stop));
    timeout(Duration::from_secs(5), server).await???;
    Ok(())
}
