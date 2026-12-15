//! Run with only loopback available: the daemon starts Iroh even for HTTP pulls.
//! Build first, then run in a fresh Linux network namespace:
//! ```sh
//! cargo test -p eidetica-bin --test passive_read_restart --no-run
//! unshare --user --map-root-user --net sh -ec '
//!   ip link set lo up
//!   cargo test --offline -p eidetica-bin --test passive_read_restart -- --ignored
//! '
//! ```

#![cfg(target_os = "linux")]

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use eidetica::{
    Database, Instance, NewAccount, Snapshot, WriteSource,
    account::SyncSettings,
    auth::{
        AuthKey, DelegatedTreeRef, Permission, PermissionBounds, TreeReference, crypto::PrivateKey,
    },
    backend::{
        BackendImpl, DerivedCachePolicy, VerificationStatus,
        database::{InMemory, Sqlite},
    },
    crdt::Doc,
    store::DocStore,
    sync::{Address, DatabaseTicket, transports::http::HttpTransport},
};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};

async fn start_daemon(dir: &Path) -> (Child, Instance) {
    let socket = dir.join("service.sock");
    let binary = std::env::var_os("NEXTEST_BIN_EXE_eidetica")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_eidetica").into());
    let mut child = Command::new(binary)
        .env_clear()
        .args(["daemon", "--backend", "sqlite", "--data-dir"])
        .arg(dir)
        .arg("--cache-dir")
        .arg(dir.join("cache"))
        .arg("--socket")
        .arg(&socket)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn built eidetica daemon");
    loop {
        assert_eq!(
            child.try_wait().unwrap(),
            None,
            "daemon exited before readiness"
        );
        if let Ok(client) = Instance::connect(format!("unix://{}", socket.display())).await {
            return (child, client);
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn stop_daemon(mut child: Child) {
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().unwrap().to_string()])
            .status()
            .await
            .unwrap()
            .success()
    );
    assert!(
        child.wait().await.unwrap().success(),
        "daemon failed to shut down"
    );
}

async fn write_marker(db: &Database, name: &str) -> eidetica::Result<()> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("messages")
        .await?
        .set_string(name, name)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn read_marker(db: &Database, cut: &Snapshot, name: &str) -> eidetica::Result<String> {
    db.new_transaction_at(cut)
        .await?
        .get_store::<DocStore>("messages")
        .await?
        .get_string(name)
        .await
}

async fn smoke(dir: &Path) -> eidetica::Result<()> {
    let (peer, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    peer.enable_sync().await?;
    let owner_key = owner.get_default_key()?;
    let target = owner.create_database(Doc::new(), &owner_key).await?;
    let tree = target.root_id();

    // Provision the Agent in the daemon's SQLite file while no daemon is running.
    let sqlite = dir.join("eidetica.db");
    let (agent, agent_cut, caller_key) = {
        let backend =
            Sqlite::open_with_memory_cache(&sqlite, DerivedCachePolicy::default()).await?;
        let (local, mut caller) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("caller")).await?;
        let key = caller.add_private_key(Some("Agent signer")).await?;
        let agent = Database::create(&local, PrivateKey::generate(), Doc::new()).await?;
        let tx = agent.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&key, AuthKey::active(None, Permission::Write(10)))
            .await?;
        tx.commit().await?;
        let root = agent.root_id().clone();
        let cut = agent.snapshot().await?;
        let engine = local.backend().local_engine().unwrap();
        assert_eq!(engine.verified_snapshot(&root).await?, cut);
        for entry in agent.get_all_entries().await? {
            peer.put_entry(
                &root,
                VerificationStatus::Unverified,
                entry,
                WriteSource::Remote,
            )
            .await?;
        }
        assert!(
            !local.has_entry(tree).await,
            "target must be absent before the cold pull"
        );
        (root, cut, key)
    };
    let peer_agent = Database::open(&peer, &agent).await?;
    assert_eq!(peer_agent.verify().await?.still_unverified, 0);
    assert_eq!(peer_agent.snapshot().await?, agent_cut);

    let tx = target.new_transaction().await?;
    let auth = tx.get_settings()?;
    auth.set_auth_key(&peer.id(), AuthKey::active(None, Permission::Admin(0)))
        .await?;
    auth.add_delegated_tree(DelegatedTreeRef {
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
    owner
        .track_database(tree.clone(), &owner_key, SyncSettings::enabled())
        .await?;
    write_marker(&target, "cold").await?;

    let sync = peer.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await?;
    sync.accept_connections_on("http").await?;
    let ticket = DatabaseTicket::with_addresses(
        tree.clone(),
        vec![Address::http(sync.get_server_address_for("http").await?)],
    );

    let (daemon, client) = start_daemon(dir).await;
    let caller = client.login_account("caller", "").await?;
    let (db, cold) = caller
        .passive_read(&ticket, &peer.id(), &agent, &caller_key)
        .await?;
    assert_eq!(db.root_id(), tree);
    assert_eq!(cold, target.snapshot().await?);
    assert_eq!(read_marker(&db, &cold, "cold").await?, "cold");
    drop((db, caller, client));
    stop_daemon(daemon).await;

    // Check the retained frontier before a second pull could refill it.
    {
        let stored = Sqlite::open_with_memory_cache(&sqlite, DerivedCachePolicy::default()).await?;
        assert_eq!(stored.verified_snapshot(tree).await?, cold);
    }

    let (daemon, client) = start_daemon(dir).await;
    let caller = client.login_account("caller", "").await?;
    assert!(caller.tracked_database(tree).await?.is_none());
    write_marker(&target, "warm").await?;
    let (db, warm) = caller
        .passive_read(&ticket, &peer.id(), &agent, &caller_key)
        .await?;
    assert_eq!(db.root_id(), tree);
    assert_ne!(warm, cold);
    assert_eq!(warm, target.snapshot().await?);
    assert_eq!(read_marker(&db, &warm, "cold").await?, "cold");
    assert_eq!(read_marker(&db, &warm, "warm").await?, "warm");
    drop((db, caller, client));
    stop_daemon(daemon).await;
    sync.stop_server().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated Linux network namespace with only loopback"]
async fn passive_read_cold_then_warm_after_daemon_restart() {
    let devices = std::fs::read_to_string("/proc/self/net/dev").unwrap();
    let interfaces: Vec<_> = devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    assert_eq!(
        interfaces,
        ["lo"],
        "run in a loopback-only network namespace"
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    timeout(Duration::from_secs(30), Box::pin(smoke(dir.path())))
        .await
        .expect("daemon restart smoke test timed out")
        .unwrap();
}
