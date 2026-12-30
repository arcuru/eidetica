//! Drive the real Flush command with seeded retries, without polling timers.

use super::*;
use crate::{
    NewAccount,
    backend::database::{InMemory, Sqlite},
    sync::{
        Sync,
        route_preference_tests::{Fixture, RouteLog},
    },
};

struct FlushFixture {
    sync: Sync,
    engine: BackgroundSync,
    peer: PeerId,
    entry: Entry,
    log: RouteLog,
    instance: Instance,
    _remote: Instance,
}

impl FlushFixture {
    async fn new() -> Result<Self> {
        let (instance, _) = Instance::create_backend(
            Box::new(Sqlite::in_memory().await?),
            NewAccount::passwordless("local"),
        )
        .await?;
        let (remote, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("remote"),
        )
        .await?;
        let remote_sync = Sync::new(remote.clone()).await?;
        let peer = PeerId::from(remote.id());
        let sync = Sync::new(instance.clone()).await?;
        sync.register_peer(peer.public_key(), None).await?;
        sync.add_peer_address(peer.public_key(), Address::new("test", "push-refused"))
            .await?;
        let entry = instance.backend().get(sync.sync_tree_root_id()).await?;
        let (tx, command_rx) = mpsc::channel(1);
        sync.background_tx.set(tx).unwrap();
        let log = RouteLog::default();
        let mut transport_manager = TransportManager::new();
        transport_manager.add(
            "test",
            Arc::new(Fixture {
                kind: "test",
                log: log.clone(),
                source: Arc::new(SyncHandlerImpl::new(
                    remote.clone(),
                    remote_sync.sync_tree_root_id().clone(),
                )),
                down: Arc::default(),
            }),
        );
        let engine = BackgroundSync {
            transport_manager,
            instance: instance.downgrade(),
            sync_tree_id: sync.sync_tree_root_id().clone(),
            queue: Arc::clone(&sync.queue),
            peer_state: Arc::clone(&sync.peer_state),
            retry_queue: Vec::new(),
            command_rx,
        };
        Ok(Self {
            sync,
            engine,
            peer,
            entry,
            log,
            instance,
            _remote: remote,
        })
    }

    fn seed_retry(&mut self, attempts: u32) {
        self.engine.retry_queue.push(RetryEntry {
            peer: self.peer.clone(),
            entries: vec![self.entry.clone()],
            attempts,
            last_attempt_ms: self.instance.clock().now_millis(),
        });
    }

    async fn flush(&mut self, expected_sends: usize) -> Result<()> {
        let (result, ()) = tokio::join!(self.sync.flush(), async {
            let command = self.engine.command_rx.recv().await.unwrap();
            self.engine.handle_command(command).await.unwrap();
        });
        assert_eq!(
            self.log.take(),
            [("test", "handshake"), ("test", "push")].repeat(expected_sends),
        );
        result
    }
}

fn assert_flush_failures(result: Result<()>, retry: usize, new: usize) {
    let error = result.expect_err("flush must report a failed send");
    let expected = format!("Flush had failures: {retry} from retry queue, {new} from new entries");
    assert!(
        matches!(&error, Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(message) if message == &expected)),
        "{error:?}",
    );
}

#[tokio::test]
async fn flush_reports_a_sole_exhausted_retry() -> Result<()> {
    let mut fixture = FlushFixture::new().await?;
    fixture.seed_retry(9);

    assert_flush_failures(fixture.flush(1).await, 1, 0);
    assert!(fixture.engine.retry_queue.is_empty());
    fixture.flush(0).await?;
    Ok(())
}

#[tokio::test]
async fn flush_counts_retained_exhausted_and_new_failures_once() -> Result<()> {
    let mut fixture = FlushFixture::new().await?;
    fixture.seed_retry(4);
    fixture.seed_retry(9);
    fixture.engine.queue.enqueue(
        &fixture.peer,
        fixture.entry.id(),
        fixture.sync.sync_tree_root_id().clone(),
    );

    assert_flush_failures(fixture.flush(3).await, 2, 1);
    let attempts: Vec<_> = fixture
        .engine
        .retry_queue
        .iter()
        .map(|r| r.attempts)
        .collect();
    assert_eq!(attempts, [5, 1]);

    assert_flush_failures(fixture.flush(2).await, 2, 0);

    let peer = fixture.peer.public_key();
    assert!(
        fixture
            .sync
            .remove_peer_address(peer, &Address::new("test", "push-refused"))
            .await?
    );
    fixture
        .sync
        .add_peer_address(peer, Address::new("test", "ack"))
        .await?;
    fixture.flush(2).await?;
    assert!(fixture.engine.retry_queue.is_empty());
    Ok(())
}
