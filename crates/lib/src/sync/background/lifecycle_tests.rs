//! Exercise the command loop while the runtime and instance are still alive.

use std::{future, sync::Weak};

use async_trait::async_trait;
use tokio::{
    sync::Semaphore,
    task::JoinHandle,
    time::{advance, timeout},
};

use super::*;
use crate::{
    NewAccount,
    backend::database::InMemory,
    sync::{Sync, handler::SyncHandler},
};

const TIMER_ROUTE: &str = "timer";
const WAIT: Duration = Duration::from_secs(1);

struct RequestGuard<'a> {
    dropped: &'a mpsc::UnboundedSender<String>,
    address: String,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        let _ = self.dropped.send(self.address.clone());
    }
}

struct HeldTransport {
    entered: mpsc::UnboundedSender<String>,
    dropped: mpsc::UnboundedSender<String>,
    release_tick: Arc<Semaphore>,
}

#[async_trait]
impl SyncTransport for HeldTransport {
    fn transport_type(&self) -> &'static str {
        "held"
    }

    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == self.transport_type()
    }

    async fn start_server(&self, _: Arc<dyn SyncHandler>) -> Result<()> {
        panic!("unexpected listener start")
    }

    async fn stop_server(&self) -> Result<()> {
        panic!("unexpected listener stop")
    }

    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse> {
        let _guard = RequestGuard {
            dropped: &self.dropped,
            address: address.address.clone(),
        };
        self.entered.send(address.address.clone()).unwrap();
        if address.address == TIMER_ROUTE {
            assert!(matches!(request, SyncRequest::Handshake(_)));
            self.release_tick.acquire().await.unwrap().forget();
            Ok(SyncResponse::Error("synthetic handshake failure".into()))
        } else {
            future::pending().await
        }
    }

    fn is_server_running(&self) -> bool {
        false
    }

    fn get_server_address(&self) -> Result<String> {
        panic!("no running listener")
    }
}

struct Fixture {
    _instance: Instance,
    sync: Sync,
    peer: PeerId,
    engine: BackgroundSync,
    tx: mpsc::Sender<SyncCommand>,
    probe: Probe,
}

struct Probe {
    transport: Weak<HeldTransport>,
    entered: mpsc::UnboundedReceiver<String>,
    dropped: mpsc::UnboundedReceiver<String>,
    release_tick: Arc<Semaphore>,
    queue: Arc<SyncQueue>,
    peer: PeerId,
    tree: ID,
}

impl Fixture {
    async fn new() -> Result<Self> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let peer = PeerId::new(PublicKey::random());
        let tree = sync.sync_tree_root_id().clone();
        let queue = Arc::clone(&sync.queue);
        let (tx, command_rx) = mpsc::channel(100);
        let (entered_tx, entered) = mpsc::unbounded_channel();
        let (dropped_tx, dropped) = mpsc::unbounded_channel();
        let release_tick = Arc::new(Semaphore::new(0));
        let transport = Arc::new(HeldTransport {
            entered: entered_tx,
            dropped: dropped_tx,
            release_tick: Arc::clone(&release_tick),
        });
        let probe = Probe {
            transport: Arc::downgrade(&transport),
            entered,
            dropped,
            release_tick,
            queue: Arc::clone(&queue),
            peer: peer.clone(),
            tree: tree.clone(),
        };
        let mut transport_manager = TransportManager::new();
        transport_manager.add("held", transport);
        let engine = BackgroundSync {
            transport_manager,
            instance: instance.downgrade(),
            sync_tree_id: tree,
            queue,
            peer_state: Arc::clone(&sync.peer_state),
            retry_queue: Vec::new(),
            command_rx,
        };
        Ok(Self {
            _instance: instance,
            sync,
            peer,
            engine,
            tx,
            probe,
        })
    }
}

impl Probe {
    fn enqueue(&self) {
        self.queue
            .enqueue(&self.peer, self.tree.clone(), self.tree.clone());
    }

    async fn assert_exited(&self, run: JoinHandle<()>) {
        timeout(WAIT, run)
            .await
            .expect("engine did not exit")
            .unwrap();
        assert!(
            self.transport.upgrade().is_none(),
            "transport retained after run returned"
        );
        assert_eq!(self.queue.len(), 1, "exit implicitly drained the sentinel");
        advance(Duration::from_secs(600)).await;
        assert_eq!(self.queue.len(), 1, "a later tick drained the sentinel");
    }
}

fn request(
    tx: &mpsc::Sender<SyncCommand>,
    address: &str,
) -> oneshot::Receiver<Result<SyncResponse>> {
    let (response, rx) = oneshot::channel();
    tx.try_send(SyncCommand::SendRequest {
        span: tracing::Span::none(),
        address: Address::new("held", address),
        request: Box::new(SyncRequest::SendEntries(Vec::new())),
        response,
    })
    .unwrap();
    rx
}

fn addresses(tx: &mpsc::Sender<SyncCommand>) -> oneshot::Receiver<Result<Vec<(String, String)>>> {
    let (response, rx) = oneshot::channel();
    tx.try_send(SyncCommand::GetAllServerAddresses { response })
        .unwrap();
    rx
}

async fn event(rx: &mut mpsc::UnboundedReceiver<String>) -> String {
    timeout(WAIT, rx.recv())
        .await
        .expect("transport event timed out")
        .expect("transport event stream closed")
}

#[tokio::test(start_paused = true)]
async fn lifecycle_bounds_requests_and_reuses_canceled_capacity() -> Result<()> {
    let Fixture {
        _instance,
        engine,
        tx,
        mut probe,
        ..
    } = Fixture::new().await?;
    // The reply is gone before the loop even starts to dispatch this command.
    drop(request(&tx, "abandoned"));
    let run = tokio::spawn(engine.run());
    let mut held = Vec::new();
    for i in 0..100 {
        let address = i.to_string();
        held.push(request(&tx, &address));
        assert_eq!(event(&mut probe.entered).await, address);
    }
    let rejected = request(&tx, "overflow");
    assert!(
        timeout(WAIT, addresses(&tx))
            .await
            .unwrap()
            .unwrap()?
            .is_empty()
    );
    let error = timeout(WAIT, rejected).await.unwrap().unwrap().unwrap_err();
    assert!(
        matches!(error, Error::Sync(err) if matches!(*err, SyncError::CommandSendError(ref message) if message.contains("capacity exhausted")))
    );

    drop(held.pop().unwrap());
    assert_eq!(event(&mut probe.dropped).await, "99");
    let replacement = request(&tx, "replacement");
    assert_eq!(event(&mut probe.entered).await, "replacement");

    probe.enqueue();
    tx.try_send(SyncCommand::Shutdown).unwrap();
    probe.assert_exited(run).await;
    assert!(replacement.await.is_err());
    for reply in held {
        assert!(reply.await.is_err());
    }
    assert_eq!(probe.dropped.len(), 100);
    assert!(probe.entered.is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lifecycle_final_sender_closure_drains_mailbox_then_cancels_work() -> Result<()> {
    let Fixture {
        _instance,
        engine,
        tx,
        mut probe,
        ..
    } = Fixture::new().await?;
    let run = tokio::spawn(engine.run());
    let held = request(&tx, "held");
    assert_eq!(event(&mut probe.entered).await, "held");
    let last = tx.clone();
    drop(tx);
    assert!(
        timeout(WAIT, addresses(&last))
            .await
            .unwrap()
            .unwrap()?
            .is_empty()
    );

    probe.enqueue();
    let buffered = addresses(&last);
    drop(last);
    probe.assert_exited(run).await;
    assert!(buffered.await.unwrap()?.is_empty());
    assert!(held.await.is_err());
    assert_eq!(probe.dropped.try_recv().unwrap(), "held");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn lifecycle_shutdown_waits_for_inline_tick_and_discards_later_commands() -> Result<()> {
    let Fixture {
        _instance,
        sync,
        peer,
        engine,
        tx,
        mut probe,
    } = Fixture::new().await?;
    sync.register_peer(peer.public_key(), None).await?;
    sync.add_peer_address(peer.public_key(), Address::new("held", TIMER_ROUTE))
        .await?;
    probe.enqueue();
    let run = tokio::spawn(engine.run());
    let held = request(&tx, "held");
    assert_eq!(event(&mut probe.entered).await, "held");
    let canceled = request(&tx, "cancel during tick");
    assert_eq!(event(&mut probe.entered).await, "cancel during tick");
    advance(Duration::from_secs(5)).await;
    assert_eq!(event(&mut probe.entered).await, TIMER_ROUTE);
    assert!(probe.queue.is_empty());

    tx.try_send(SyncCommand::Shutdown).unwrap();
    let mut later = addresses(&tx);
    drop(canceled);
    assert_eq!(event(&mut probe.dropped).await, "cancel during tick");
    assert!(!run.is_finished());
    assert!(matches!(
        later.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    probe.enqueue();
    probe.release_tick.add_permits(1);
    probe.assert_exited(run).await;
    assert!(tx.is_closed());
    assert!(later.await.is_err());
    assert!(held.await.is_err());
    assert_eq!(probe.dropped.try_recv().unwrap(), TIMER_ROUTE);
    assert_eq!(probe.dropped.try_recv().unwrap(), "held");
    Ok(())
}
