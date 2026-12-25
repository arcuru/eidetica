//! The mock stalls without a transport timeout, so only the command/engine
//! lifecycle can release its future. Paused time keeps the real budgets in use.

use std::{future::pending, ops::Range};

use async_trait::async_trait;
use tokio::time::{Instant, sleep, timeout};

use super::*;
use crate::{
    NewAccount,
    backend::database::InMemory,
    sync::{PeerId, Sync, handler::SyncHandler, peer_manager::BlobProvider},
};

const COMMAND_BUDGET: Duration = Duration::from_secs(60);
const ROUND_BUDGET: Duration = Duration::from_secs(120);
const SLOP: Duration = Duration::from_secs(1);
const SHORT: Duration = Duration::from_secs(5);

type Started = (String, oneshot::Receiver<()>);

struct Transport(mpsc::UnboundedSender<Started>);

impl Transport {
    async fn stall<T>(&self, address: &Address) -> T {
        let (guard, dropped) = oneshot::channel();
        self.0.send((address.address.clone(), dropped)).unwrap();
        let result = pending().await;
        drop(guard);
        result
    }
}

#[async_trait]
impl SyncTransport for Transport {
    fn transport_type(&self) -> &'static str {
        "fixture"
    }

    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == self.transport_type()
    }

    async fn send_request(&self, _: &Address, _: &SyncRequest) -> Result<SyncResponse> {
        Ok(SyncResponse::Ack)
    }

    async fn fetch_blob_range(
        &self,
        address: &Address,
        _: &ID,
        _: Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        match address.address.as_str() {
            "held" => Ok(Some(b"held".to_vec())),
            "absent" => {
                sleep(SHORT).await;
                Ok(None)
            }
            _ => self.stall(address).await,
        }
    }

    async fn query_blobs(&self, address: &Address, _: &[ID]) -> Result<Vec<bool>> {
        self.stall(address).await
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
        unreachable!()
    }
}

fn address(name: &str) -> Address {
    Address::new("fixture", name)
}

async fn local_sync() -> (Instance, Sync) {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let sync = Sync::new(instance.clone()).await.unwrap();
    (instance, sync)
}

async fn start_engine(
    instance: &Instance,
    sync: &Sync,
) -> (mpsc::Sender<SyncCommand>, mpsc::UnboundedReceiver<Started>) {
    let commands = BackgroundSync::start(
        instance.clone(),
        sync.sync_tree_root_id().clone(),
        Arc::clone(&sync.queue),
        Arc::clone(&sync.peer_state),
    );
    let (started, starts) = mpsc::unbounded_channel();
    let (response, result) = oneshot::channel();
    commands
        .send(SyncCommand::AddTransport {
            name: "fixture".into(),
            transport: Box::new(Transport(started)),
            response,
        })
        .await
        .unwrap();
    result.await.unwrap().unwrap();
    (commands, starts)
}

async fn assert_engine_stops_blob_work(explicit: bool) {
    let (instance, sync) = local_sync().await;
    let (commands, mut starts) = start_engine(&instance, &sync).await;
    let (response, fetch) = oneshot::channel();
    commands
        .send(SyncCommand::FetchBlobRange {
            address: address("fetch"),
            cid: ID::from_bytes(b"held"),
            range: 0..4,
            response,
        })
        .await
        .unwrap();
    let (response, query) = oneshot::channel();
    commands
        .send(SyncCommand::QueryBlobs {
            address: address("query"),
            cids: vec![],
            response,
        })
        .await
        .unwrap();
    let first = timeout(SHORT, starts.recv()).await.unwrap().unwrap();
    let second = timeout(SHORT, starts.recv()).await.unwrap().unwrap();
    assert_ne!(first.0, second.0);
    if explicit {
        let (response, stopped) = oneshot::channel();
        commands
            .send(SyncCommand::Shutdown { response })
            .await
            .unwrap();
        timeout(SHORT, stopped).await.unwrap().unwrap().unwrap();
    } else {
        // Last sender gone, but both callers still own their reply receivers.
        drop(commands);
    }
    timeout(SHORT, async {
        assert!(first.1.await.is_err());
        assert!(second.1.await.is_err());
        assert!(fetch.await.is_err());
        assert!(query.await.is_err());
    })
    .await
    .expect("engine exit must cancel both active transport futures and replies");
}

#[tokio::test(start_paused = true)]
async fn blob_shutdown_joins_automatic_publication_before_snapshot() -> Result<()> {
    let (instance, mut account) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let db = account
        .create_database(crate::crdt::Doc::new(), &account.get_default_key()?)
        .await?;
    db.share().await?;
    instance.enable_sync().await?;
    let sync = instance.sync().unwrap();
    let (started, _starts) = mpsc::unbounded_channel();
    sync.add_transport("fixture", Box::new(Transport(started)))
        .await?;
    let peer = crate::auth::crypto::generate_keypair().1;
    sync.register_peer(&peer, None).await?;
    sync.add_peer_address(&peer, address("held")).await?;
    sync.add_tree_sync(&peer, db.root_id()).await?;
    let cid = ID::from_bytes(b"held");
    let gate = instance.gate_next_wanted_write();
    db.set_wanted_blobs([cid.clone()]).await?;
    let publication = timeout(SHORT, gate).await.unwrap().unwrap();
    timeout(SHORT, sync.stop_server_for_shutdown())
        .await
        .unwrap()?;
    timeout(SHORT, sync.drain_peer_work_for_shutdown())
        .await
        .unwrap();
    assert!(
        publication.is_closed(),
        "publication outlived terminal drain"
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("snapshot");
    instance.snapshot_to_path(&path)?;
    let reopened = Instance::open_backend(Box::new(InMemory::load_from_file(path).await?)).await?;
    let owner = reopened.login_account("owner", "").await?;
    assert_eq!(owner.wanted_blobs(db.root_id()).await?, vec![cid.clone()]);
    assert!(reopened.get_blob_local(&cid).await?.is_none());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn blob_shutdown_cancels_both_commands() {
    assert_engine_stops_blob_work(true).await;
}

#[tokio::test(start_paused = true)]
async fn blob_command_channel_eof_cancels_both_commands() {
    assert_engine_stops_blob_work(false).await;
}

fn assert_timeout(error: Error) {
    let Error::Sync(error) = error else {
        panic!("expected a typed command timeout, got {error:?}");
    };
    assert!(error.is_timeout(), "{error:?}");
}

#[tokio::test(start_paused = true)]
async fn blob_deadline_includes_queue_and_reply() {
    let (_instance, sync) = local_sync().await;
    let (commands, mut queue) = mpsc::channel(1);
    let (response, _stopped) = oneshot::channel();
    commands
        .send(SyncCommand::Shutdown { response })
        .await
        .unwrap();
    sync.background_tx.set(commands).unwrap();
    let started = Instant::now();
    let work = tokio::spawn(async move {
        sync.fetch_blob_range_from_peer(&address("fetch"), &ID::from_bytes(b"held"), 0..4)
            .await
    });
    sleep(COMMAND_BUDGET - SHORT).await;
    assert!(matches!(
        queue.recv().await,
        Some(SyncCommand::Shutdown { .. })
    ));
    let Some(SyncCommand::FetchBlobRange { response, .. }) =
        timeout(SHORT, queue.recv()).await.unwrap()
    else {
        panic!("expected the deferred fetch after freeing a queue slot");
    };
    assert!(!response.is_closed());
    assert_timeout(
        timeout(SHORT + SLOP, work)
            .await
            .expect("reply must use the remaining original budget")
            .unwrap()
            .unwrap_err(),
    );
    assert!(
        response.is_closed(),
        "expiry must abandon the pending reply"
    );
    assert!((COMMAND_BUDGET..COMMAND_BUDGET + SLOP).contains(&started.elapsed()));
}

#[tokio::test(start_paused = true)]
async fn blob_outbound_slots_are_shared_by_same_instance_engines() {
    let (instance, original) = local_sync().await;
    let loaded = Sync::load(instance.clone(), original.sync_tree_root_id())
        .await
        .unwrap();
    let independent = Sync::new(instance.clone()).await.unwrap();
    let early_clone = original.clone();
    let mut starts = Vec::new();
    for sync in [&original, &loaded, &independent, &early_clone] {
        let (started, rx) = mpsc::unbounded_channel();
        sync.add_transport("fixture", Box::new(Transport(started)))
            .await
            .unwrap();
        starts.push(rx);
    }

    let cid = ID::from_bytes(b"held");
    let mut tasks = Vec::new();
    let mut dropped = Vec::new();
    for i in 0..4 {
        let (sync, cid) = (
            if i % 2 == 0 { &original } else { &loaded }.clone(),
            cid.clone(),
        );
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                sync.fetch_blob_range_from_peer(&address("fetch"), &cid, 0..4)
                    .await
                    .map(|_| ())
            } else {
                sync.query_blob_availability(&address("query"), &[cid])
                    .await
                    .map(|_| ())
            }
        }));
        dropped.push(
            timeout(SHORT, starts[i % 2].recv())
                .await
                .unwrap()
                .unwrap()
                .1,
        );
    }

    for (sync, rx) in [&independent, &early_clone]
        .into_iter()
        .zip(&mut starts[2..])
    {
        let result = timeout(
            SHORT,
            sync.query_blob_availability(&address("extra"), std::slice::from_ref(&cid)),
        )
        .await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "a refused exchange must not poll the transport"
        );
        let error = result.unwrap().unwrap_err();
        assert!(error.to_string().contains("capacity reached"), "{error}");
    }

    tasks.remove(0).abort();
    assert!(timeout(SHORT, dropped.remove(0)).await.unwrap().is_err());
    // Only one slot is free. A completed exchange must release it for the
    // next engine without waiting for the other three callers.
    for sync in [&early_clone, &independent] {
        assert_eq!(
            sync.fetch_blob_range_from_peer(&address("held"), &cid, 0..4)
                .await
                .unwrap(),
            Some(b"held".to_vec()),
        );
    }
    for task in tasks {
        task.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn blob_deadline_releases_slots_for_both_commands() {
    let (instance, sync) = local_sync().await;
    let (commands, mut starts) = start_engine(&instance, &sync).await;
    sync.background_tx.set(commands).unwrap();
    let sync = Arc::new(sync);
    let cid = ID::from_bytes(b"held");
    let mut tasks = Vec::new();
    for i in 0..MAX_CONCURRENT_BLOB_COMMANDS {
        let (sync, cid) = (sync.clone(), cid.clone());
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                sync.fetch_blob_range_from_peer(&address("fetch"), &cid, 0..4)
                    .await
                    .map(|_| ())
            } else {
                sync.query_blob_availability(&address("query"), &[cid])
                    .await
                    .map(|_| ())
            }
        }));
    }
    let mut pending = Vec::new();
    for _ in &tasks {
        pending.push(timeout(SHORT, starts.recv()).await.unwrap().unwrap().1);
    }
    let error = sync
        .fetch_blob_range_from_peer(&address("held"), &cid, 0..4)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("capacity reached"), "{error}");
    timeout(COMMAND_BUDGET + SLOP, async {
        for task in tasks {
            assert_timeout(task.await.unwrap().unwrap_err());
        }
        for dropped in pending {
            assert!(dropped.await.is_err());
        }
    })
    .await
    .expect("expiry must cancel transport futures even if the transport never replies");
    assert_eq!(
        sync.fetch_blob_range_from_peer(&address("held"), &cid, 0..4)
            .await
            .unwrap(),
        Some(b"held".to_vec()),
    );
}

fn provider(instance: &Instance, addresses: &[&str]) -> BlobProvider {
    BlobProvider {
        id: PeerId::new(instance.id()),
        addresses: addresses.iter().map(|name| address(name)).collect(),
    }
}

#[tokio::test(start_paused = true)]
async fn blob_provider_address_timeout_allows_fallback() {
    let (instance, sync) = local_sync().await;
    let (commands, mut starts) = start_engine(&instance, &sync).await;
    sync.background_tx.set(commands).unwrap();
    let cid = ID::from_bytes(b"held");
    let providers = [provider(&instance, &["slow", "held"])];
    let (bytes, _) = timeout(
        COMMAND_BUDGET + SLOP,
        sync.fetch_blob_from_providers(&providers, &cid, 0..4),
    )
    .await
    .expect("one stalled address must leave time for fallback");
    assert_eq!(bytes, Some(b"held".to_vec()));
    let (name, dropped) = starts.try_recv().unwrap();
    assert_eq!(name, "slow");
    assert!(timeout(SHORT, dropped).await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn blob_provider_round_expires_without_losing_counts_or_reporting_absence() {
    let (instance, sync) = local_sync().await;
    let (commands, mut starts) = start_engine(&instance, &sync).await;
    sync.background_tx.set(commands).unwrap();
    let cid = ID::from_bytes(b"held");
    let providers = [
        provider(&instance, &["absent"]),
        provider(
            &instance,
            &["first stall", "second stall", "would be tried after expiry"],
        ),
        provider(&instance, &["next provider would be tried after expiry"]),
    ];
    let started = Instant::now();
    let (bytes, attempt) = timeout(
        ROUND_BUDGET + SLOP,
        sync.fetch_blob_from_providers(&providers, &cid, 0..4),
    )
    .await
    .expect("the round must truncate the second stalled address rather than restarting the budget");
    assert!((ROUND_BUDGET..ROUND_BUDGET + SLOP).contains(&started.elapsed()));
    assert!(bytes.is_none());
    assert_eq!(
        attempt,
        crate::blob::BlobFetchAttempt {
            providers: 2,
            absent: 1,
            stalled: 1,
            ..Default::default()
        },
    );
    assert!(!attempt.absent_from_all_queried());
    for expected in ["first stall", "second stall"] {
        let (name, dropped) = starts.try_recv().unwrap();
        assert_eq!(name, expected);
        assert!(timeout(SHORT, dropped).await.unwrap().is_err());
    }
    assert!(
        starts.try_recv().is_err(),
        "no work beyond the absolute deadline"
    );
}
