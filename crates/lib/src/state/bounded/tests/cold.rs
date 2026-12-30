//! Compare independent cold opens of the same SQLite file. The large cases
//! characterize today's stop, but exact native parity is always a valid result.

use std::{cell::Cell, os::unix::fs::PermissionsExt, path::Path};

use tokio::sync::watch;

use super::*;
use crate::{
    backend::database::{CaptureFrontiers, Sqlite, sql::test_loads},
    service::read_v1::{ReadClient, ReadError, ReadServer},
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

thread_local! {
    pub(in crate::state::bounded) static ENTRY_LIMIT: Cell<bool> = const { Cell::new(false) };
}

#[derive(Debug)]
enum Stop {
    Entries,
    Bytes,
}

async fn reopen(file: &Path) -> Result<Instance> {
    Instance::open_backend(Box::new(Sqlite::open(file).await?)).await
}

async fn compare_cold(
    file: &Path,
    root: &ID,
    key: &DatabaseKey,
    expected: Option<Snapshot>,
    possible_stop: Option<Stop>,
) -> TestResult {
    let native = {
        let instance = reopen(file).await?;
        test_loads::take();
        let result = StateReader::new(&instance, key)
            .capture(root, ReadScope::Verified)
            .await;
        eprintln!("native: {:?} {result:?}", test_loads::take());
        match expected {
            Some(snapshot) => {
                let at = result?;
                assert_eq!(at.snapshot(), &snapshot);
                Some(at)
            }
            None => {
                assert!(
                    matches!(result, Err(Error::State(StateError::Denied))),
                    "{result:?}"
                );
                None
            }
        }
    };

    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(reopen(file).await?, &path).await?;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    test_loads::take();
    ENTRY_LIMIT.set(false);
    let result = client.capture(key, root).await;
    let loads = test_loads::take();
    let entries = ENTRY_LIMIT.take();
    eprintln!("socket: {loads:?} entry_limit={entries} {result:?}");
    drop((client, stop));
    tokio::time::timeout(Duration::from_secs(5), task).await???;
    // Pass None for possible_stop to require parity once bounded Capture
    // no longer walks unrelated history. Never accept a generic timeout.
    match (native, result, possible_stop) {
        (Some(at), Ok(source), _) => assert_eq!(source.at, at),
        (None, Err(ReadError::Denied), _) => (),
        (Some(_), Err(ReadError::Limit), Some(Stop::Entries)) => {
            assert!(entries);
            assert_eq!(loads.bodies, 2048);
            assert!(loads.bytes < 32 << 20 && loads.rejected_at.is_none());
        }
        (Some(_), Err(ReadError::Limit), Some(Stop::Bytes)) => {
            assert!(!entries && loads.bodies < 2048);
            assert_eq!(loads.bytes + loads.rejected_at.unwrap(), 32 << 20);
        }
        other => panic!("unexpected native/socket Capture: {other:?}"),
    }
    Ok(())
}

async fn direct(count: usize, size: usize, possible_stop: Option<Stop>) -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("history.db");
    let key = DatabaseKey::new(generate_keypair().0);
    let (root, snapshot) = {
        let (instance, _) = Instance::create_backend(
            Box::new(Sqlite::open(&file).await?),
            NewAccount::passwordless("admin"),
        )
        .await?;
        let db = Database::create(&instance, key.clone(), Doc::new()).await?;
        let mut tip = db.root_id().clone();
        let padding = "x".repeat(size);
        for i in 0..count {
            let tx = db.new_transaction().await?;
            tx.get_store::<DocStore>("noise")
                .await?
                .set("value", format!("{i}{padding}"))
                .await?;
            tip = tx.commit().await?;
        }
        let snapshot = Snapshot::new(vec![tip]);
        let settings = instance
            .require_local_engine()?
            .store_snapshot(db.root_id(), SETTINGS)
            .await?;
        assert_eq!(settings.tips(), std::slice::from_ref(db.root_id()));
        (db.root_id().clone(), snapshot)
    };
    {
        let sql = Sqlite::open(&file).await?;
        let expected = Some((snapshot.clone(), Snapshot::from([root.clone()])));
        test_loads::take();
        assert_eq!(sql.capture_frontiers(&root, 64).await?, expected);
        let loads = test_loads::take();
        eprintln!("cold frontiers: {loads:?}");
        assert_eq!(loads.bodies, 0);

        // Rebuild from the same fully Verified fixture outside the measured
        // read. Per-entry InMemory puts repeatedly recompute all raw tips.
        let memory = InMemory::new();
        let entries = sql.get_tree(&root).await?;
        {
            let mut inner = memory.inner.write().unwrap();
            for entry in entries {
                inner
                    .verification_status
                    .insert(entry.id(), VerificationStatus::Verified);
                inner.entries.insert(entry.id(), entry);
            }
        }
        assert_eq!(memory.repair_verification(&root).await?.demoted, 0);
        memory.start_read_trace();
        assert_eq!(memory.capture_frontiers(&root, 64).await?, expected);
        assert!(memory.take_read_trace().is_empty());
        #[cfg(feature = "testing")]
        assert_eq!(memory.main_history_read_counts(), (0, 0));
    }
    compare_cold(&file, &root, &key, Some(snapshot), possible_stop).await
}

#[tokio::test]
async fn cold_capture_small_history() -> TestResult {
    direct(1, 4, None).await
}

#[tokio::test]
#[ignore = "builds 2048 SQLite transactions; run with --ignored --nocapture"]
async fn cold_capture_many_entries() -> TestResult {
    direct(2048, 4, Some(Stop::Entries)).await
}

#[tokio::test]
#[ignore = "writes over 32 MiB to SQLite; run with --ignored --nocapture"]
async fn cold_capture_large_payloads() -> TestResult {
    direct(33, 1 << 20, Some(Stop::Bytes)).await
}

#[tokio::test]
async fn cold_capture_adopted_identity() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("delegation.db");
    let owner = DatabaseKey::new(generate_keypair().0);
    let (member, pubkey) = generate_keypair();
    let (root, identity, grant) = {
        let (instance, _) = Instance::create_backend(
            Box::new(Sqlite::open(&file).await?),
            NewAccount::passwordless("admin"),
        )
        .await?;
        let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
        let child = Database::create(&instance, owner.clone(), Doc::new()).await?;
        point_at(&db, child.root_id(), child.snapshot().await?).await?;
        let tx = child.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&pubkey, AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        (
            db.root_id().clone(),
            child.root_id().clone(),
            child.snapshot().await?,
        )
    };
    let key = DatabaseKey::with_identity(
        member,
        delegated_identity(&identity, grant.clone(), &pubkey),
    );
    // Neither a live grant nor the caller's hint changes the adopted cut.
    compare_cold(&file, &root, &key, None, None).await?;
    let granted = {
        let instance = reopen(&file).await?;
        let db = Database::open(&instance, &root)
            .await?
            .with_key(owner.clone());
        point_at(&db, &identity, grant).await?;
        db.snapshot().await?
    };
    compare_cold(&file, &root, &key, Some(granted.clone()), None).await?;
    let revoked = {
        let instance = reopen(&file).await?;
        let child = Database::open(&instance, &identity)
            .await?
            .with_key(owner.clone());
        let tx = child.new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&pubkey).await?;
        tx.commit().await?;
        child.snapshot().await?
    };
    compare_cold(&file, &root, &key, Some(granted), None).await?;
    {
        let instance = reopen(&file).await?;
        let db = Database::open(&instance, &root).await?.with_key(owner);
        point_at(&db, &identity, revoked).await?;
    }
    compare_cold(&file, &root, &key, None, None).await
}
