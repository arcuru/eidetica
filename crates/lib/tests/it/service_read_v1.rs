//! Exercise the opt-in socket even when the integration backend is local.

mod table_reference;

use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use eidetica::{
    Database, DatabaseKey, Error, ID, Instance, NewAccount, Snapshot,
    auth::{AuthKey, KeyHint, Permission, PrivateKey, SigKey},
    backend::database::InMemory,
    constants::INDEX,
    crdt::{Codec, Doc, doc::List},
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadContext, ReadScope, StateError, StateOperation, StateReader},
    store::{DocStore, PasswordStore, Registered, StructuredStore, Table, schema::StructuredType},
};
use tokio::{sync::watch, time::timeout};

#[tokio::test]
async fn capture_pins_one_verified_cut_without_granting_a_session()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("read.sock");
    let (instance, session) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let member = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let blocked = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let blocked_root = blocked.root_id().clone();
    let server = ReadServer::bind(instance.clone(), &path)
        .await?
        .with_state_admission(Arc::new(move |tree, _| tree != &blocked_root));
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    assert!(matches!(
        client.capture(&owner, blocked.root_id()).await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    let admin = DatabaseKey::new(session.get_signing_key(&session.get_default_key()?)?);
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

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn table_delivery_is_an_explicit_socket_opt_in() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    use eidetica::{
        backend::database::Sqlite,
        service::read_v1::{TableBudget, TableDisposition},
    };
    use table_reference::fixture::{STORE, TableFixture, changes};

    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let (instance, _) = Instance::create_backend(
        Box::new(Sqlite::open(dir.path().join("table.db")).await?),
        NewAccount::passwordless("admin"),
    )
    .await?;
    let key = DatabaseKey::new(PrivateKey::generate());
    let outsider = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let reader = StateReader::new(&instance, &key);
    let fixture = TableFixture::seed(&db, &reader, true, true).await?;
    let a = &fixture.before;
    let b = fixture.add_late_sibling(&db, &reader).await?;
    let cold_a = table_reference::cold_table::<String>(&instance, &db, a, STORE)
        .await?
        .search(|_| true)
        .await?;
    let cold_b = table_reference::cold_table::<String>(&instance, &db, &b, STORE)
        .await?
        .search(|_| true)
        .await?;
    let expected_page: Vec<_> = cold_b
        .iter()
        .map(|(key, value)| (key.as_str(), None, Some(value.as_str())))
        .collect();
    let expected_delta = changes(&cold_a, &cold_b);
    let budget = TableBudget {
        rows: 2,
        bytes: 128,
    };

    for enabled in [false, true] {
        let socket = dir.path().join(if enabled {
            "table.sock"
        } else {
            "default.sock"
        });
        let admitted = Arc::new(AtomicBool::new(true));
        let admission = admitted.clone();
        let server = ReadServer::bind(instance.clone(), &socket)
            .await?
            .with_state_admission(Arc::new(move |_, _| admission.load(Relaxed)));
        let server = if enabled {
            server.with_table_delivery()
        } else {
            server
        };
        let (stop, rx) = watch::channel(());
        let task = tokio::spawn(server.run(rx));
        let sdk = ReadClient::connect(&socket).await?;
        let captured = sdk.capture(&key, db.root_id()).await?;
        assert_eq!(captured.at, b);
        let state = sdk.read_state(&key, a, STORE, 4096).await?;
        assert_eq!(&state.source.at, a);
        assert_eq!(state.source.producer, captured.producer);
        assert_eq!(state.table_rows::<String>()?, cold_a);

        for (base, expected) in [(None, &expected_page), (Some(a), &expected_delta)] {
            if !enabled {
                assert!(matches!(
                    sdk.read_table(&key, &b, STORE, base, budget, None).await,
                    Err(ReadError::Unsupported)
                ));
                continue;
            }
            assert!(matches!(
                sdk.read_table(&outsider, &b, STORE, base, budget, None)
                    .await,
                Err(ReadError::Denied)
            ));
            let mut position = None;
            for (i, chunk) in expected.chunks(budget.rows).enumerate() {
                instance
                    .backend()
                    .local_engine()
                    .unwrap()
                    .clear_derived_store_state()
                    .await?;
                let page = sdk
                    .read_table(&key, &b, STORE, base, budget, position.as_ref())
                    .await?;
                assert_eq!(page.source, captured);
                assert_eq!(page.base.as_ref(), base);
                assert_eq!(page.store, STORE);
                assert!(page.body_bytes <= budget.bytes);
                assert_eq!(page.rows.len(), chunk.len());
                for (row, &(key, old, new)) in page.rows.iter().zip(chunk) {
                    assert_eq!(row.key, key);
                    assert_eq!(row.old_json, old.map(|v| serde_json::to_vec(v).unwrap()));
                    assert_eq!(row.new_json, new.map(|v| serde_json::to_vec(v).unwrap()));
                }
                position = match page.disposition {
                    TableDisposition::More(next) => Some(next),
                    TableDisposition::Exhausted => None,
                };
                assert_eq!(position.is_some(), (i + 1) * budget.rows < expected.len());
            }
        }

        admitted.store(false, Relaxed);
        assert!(matches!(
            sdk.capture(&key, db.root_id()).await,
            Err(ReadError::Refused)
        ));
        assert!(matches!(
            sdk.read_state(&key, a, STORE, 4096).await,
            Err(ReadError::Refused)
        ));
        if enabled {
            for base in [None, Some(a)] {
                assert!(matches!(
                    sdk.read_table(&key, &b, STORE, base, budget, None).await,
                    Err(ReadError::Refused)
                ));
            }
        }
        drop((sdk, stop));
        timeout(Duration::from_secs(5), task).await???;
    }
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
async fn read_state_delivers_pinned_table_rows() -> Result<(), Box<dyn std::error::Error>> {
    const NOISE: usize = 64;
    const CHUNK_BYTES: usize = 64 * 1024;
    const MAX_BYTES: usize = 8 * CHUNK_BYTES;

    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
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
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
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
        let native = table_reference::cold_table::<Turn>(&instance, &db, at, "transcript")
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
