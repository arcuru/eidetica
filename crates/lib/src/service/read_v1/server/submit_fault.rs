//! Test-only wrappers around the real v1 Writes RPC.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

use futures_util::StreamExt;
#[cfg(test)]
use tokio::sync::Notify;
use tonic::{Request, Response, Status, Streaming};

use crate::ID;

use super::super::{
    submit::{Frames, SubmitService},
    wire::{self, SubmitInput, SubmitOutcome, submit_frame, writes_server::Writes},
};

pub(in crate::service::read_v1) struct CountedWrites<W> {
    pub service: W,
    pub attempts: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl<W: Writes> Writes for CountedWrites<W> {
    type SubmitStream = W::SubmitStream;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Self::SubmitStream>, Status> {
        self.attempts.fetch_add(1, Relaxed);
        self.service.submit(req).await
    }
}

#[derive(Clone)]
pub(in crate::service::read_v1) enum Completion {
    #[cfg(feature = "testing")]
    Normal,
    Lost(Option<Arc<Mutex<Vec<ID>>>>),
    #[cfg(test)]
    Delayed(Arc<(Notify, Notify)>),
}

pub(in crate::service::read_v1) struct Fault {
    pub service: SubmitService,
    pub completion: Completion,
}

#[cfg(test)]
impl Fault {
    pub fn lost_ack(service: SubmitService) -> Self {
        Self {
            service,
            completion: Completion::Lost(None),
        }
    }
}

#[tonic::async_trait]
impl Writes for Fault {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        req: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        let response = self.service.submit(req).await?;
        #[cfg(feature = "testing")]
        if matches!(self.completion, Completion::Normal) {
            return Ok(response);
        }
        let mut body = response.into_inner();
        let completion = self.completion.clone();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            while let Some(frame) = body.next().await {
                let frame = frame?;
                if let Some(submit_frame::Frame::End(end)) = &frame.frame
                    && end.outcome == i32::from(SubmitOutcome::SubmitVerified)
                {
                    match &completion {
                        Completion::Lost(admitted) => {
                            // Only the underlying service can produce a Verified receipt.
                            if let Some(admitted) = admitted {
                                let receipt = end.receipt.as_ref().expect("Verified receipt");
                                let id = wire::id(&receipt.entry).expect("admitted Entry ID");
                                admitted.lock().unwrap().push(id);
                            }
                            // The SDK cannot acknowledge this receipt without OK trailers.
                            yield frame;
                            tokio::task::yield_now().await;
                            Err(Status::unavailable("test: verified reply lost its OK trailers"))?;
                            return;
                        }
                        #[cfg(test)]
                        Completion::Delayed(delay) => {
                            delay.0.notify_one();
                            delay.1.notified().await;
                        }
                        #[cfg(feature = "testing")]
                        Completion::Normal => unreachable!(),
                    }
                }
                yield frame;
            }
        })))
    }
}

#[cfg(feature = "testing")]
mod fixture {
    use std::{io, path::PathBuf, time::Duration};

    use tokio::{
        sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch},
        task::JoinHandle,
        time::timeout,
    };

    use crate::Instance;

    use super::{super::ReadServer, *};
    use crate::service::read_v1::submit::{ACTIVE_SUBMITS, writes_rpc};
    use wire::writes_server::WritesServer;

    struct DispatchGuard {
        _held: Option<OwnedSemaphorePermit>,
        _live: oneshot::Sender<()>,
    }

    struct FixtureWrites {
        inner: CountedWrites<Fault>,
        guard: Arc<DispatchGuard>,
    }

    #[tonic::async_trait]
    impl Writes for FixtureWrites {
        type SubmitStream = Frames;

        async fn submit(
            &self,
            req: Request<Streaming<SubmitInput>>,
        ) -> Result<Response<Frames>, Status> {
            let response = self.inner.submit(req).await?;
            // A response can still record an admitted ID after dispatch returns.
            let guard = self.guard.clone();
            Ok(response.map(|body| -> Frames {
                Box::pin(body.map(move |frame| {
                    let _guard = &guard;
                    frame
                }))
            }))
        }
    }

    /// Fault to apply to every Submit on a test listener. Signed Capture is unaffected.
    #[derive(Clone, Copy, Debug)]
    pub enum SubmitFault {
        /// Hold all real Submit slots, causing pre-proof refusal without admission.
        Refuse,
        /// Run real admission but lose the reply for each Verified Entry.
        LoseAcknowledgement,
    }

    /// Final observations after the fixture stops serving.
    #[derive(Debug)]
    pub struct SubmitFaultReport {
        /// Every Submit RPC dispatched, including repeats and refused requests.
        pub attempts: usize,
        /// Exact Verified Entry IDs whose successful replies were lost, in observation order.
        pub admitted: Vec<ID>,
    }

    /// Test-only v1 socket on a caller-owned Instance. The caller can keep its
    /// own legacy service running against the same Instance and backend.
    pub struct SubmitFaultServer {
        stop: watch::Sender<()>,
        task: JoinHandle<Result<(), tonic::transport::Error>>,
        quiesced: oneshot::Receiver<()>,
        slots: Arc<Semaphore>,
        attempts: Arc<AtomicUsize>,
        admitted: Arc<Mutex<Vec<ID>>>,
    }

    impl SubmitFaultServer {
        /// Bind and start the v1 socket; the caller owns the socket directory.
        pub async fn start(
            instance: Instance,
            path: impl Into<PathBuf>,
            fault: SubmitFault,
        ) -> crate::Result<Self> {
            let server = ReadServer::bind(instance, path).await?;
            Ok(Self::start_bound(server, fault).0)
        }

        fn start_bound(
            server: ReadServer,
            fault: SubmitFault,
        ) -> (Self, WritesServer<FixtureWrites>) {
            let service =
                SubmitService::new(server.service.instance.clone(), server.service.producer);
            let slots = service.slots();
            let attempts = Arc::new(AtomicUsize::new(0));
            let admitted = Arc::new(Mutex::new(Vec::new()));
            let (held, completion) = match fault {
                SubmitFault::Refuse => (
                    Some(
                        slots
                            .clone()
                            .try_acquire_many_owned(ACTIVE_SUBMITS as u32)
                            .expect("fresh submission slots"),
                    ),
                    Completion::Normal,
                ),
                SubmitFault::LoseAcknowledgement => {
                    (None, Completion::Lost(Some(admitted.clone())))
                }
            };
            let (live, quiesced) = oneshot::channel();
            let writes = writes_rpc(FixtureWrites {
                inner: CountedWrites {
                    service: Fault {
                        service,
                        completion,
                    },
                    attempts: attempts.clone(),
                },
                // A transport dispatch can outlive the listener task. In Refuse
                // mode all such dispatches must still see exhausted capacity.
                guard: Arc::new(DispatchGuard {
                    _held: held,
                    _live: live,
                }),
            });
            let (stop, shutdown) = watch::channel(());
            let routed = writes.clone();
            let task = tokio::spawn(async move {
                ReadServer::serve(&server.socket, server.service, Some(routed), shutdown).await
            });
            (
                Self {
                    stop,
                    task,
                    quiesced,
                    slots,
                    attempts,
                    admitted,
                },
                writes,
            )
        }

        /// Stop the listener and return terminal observations. A shutdown taking
        /// over five seconds returns an error, not a partial report.
        pub async fn shutdown(mut self) -> io::Result<SubmitFaultReport> {
            let _ = self.stop.send(());
            timeout(Duration::from_secs(5), async {
                (&mut self.task)
                    .await
                    .map_err(io::Error::other)?
                    .map_err(io::Error::other)?;
                // Only the last dispatch/response owner drops the sender. Wait
                // before draining, since that owner also holds the Refuse slots.
                let _ = (&mut self.quiesced).await;
                SubmitService::drain(self.slots.clone()).await;
                Ok::<_, io::Error>(())
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "stopping Submit fault server")
            })??;
            Ok(SubmitFaultReport {
                attempts: self.attempts.load(Relaxed),
                admitted: std::mem::take(&mut *self.admitted.lock().unwrap()),
            })
        }
    }

    impl Drop for SubmitFaultServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[cfg(test)]
    mod tests {
        use futures_util::{poll, stream};
        use tokio::task::{AbortHandle, yield_now};

        use crate::{NewAccount, backend::database::InMemory};
        use wire::writes_client::WritesClient;

        use super::*;

        async fn fixture(
            dir: &tempfile::TempDir,
            fault: SubmitFault,
        ) -> (SubmitFaultServer, WritesServer<FixtureWrites>) {
            let (instance, _) = Instance::create_backend(
                Box::new(InMemory::new()),
                NewAccount::passwordless("test-admin"),
            )
            .await
            .unwrap();
            let server = ReadServer::bind(instance, dir.path().join("v1.sock"))
                .await
                .unwrap();
            SubmitFaultServer::start_bound(server, fault)
        }

        async fn wait_for_transport(task: AbortHandle) {
            timeout(Duration::from_secs(5), async {
                while !task.is_finished() {
                    yield_now().await;
                }
            })
            .await
            .expect("fixture transport task to stop");
        }

        async fn dispatch_empty_submit(writes: WritesServer<FixtureWrites>) -> SubmitOutcome {
            // Invoke the actual generated gRPC route, as a retained stream task
            // would after the transport no longer owns this Writes clone.
            let mut client = WritesClient::new(writes);
            let mut body = timeout(
                Duration::from_secs(5),
                client.submit(stream::empty::<SubmitInput>()),
            )
            .await
            .unwrap()
            .unwrap()
            .into_inner();
            let Some(submit_frame::Frame::End(end)) = body.message().await.unwrap().unwrap().frame
            else {
                panic!("expected a terminal Submit response");
            };
            assert!(body.message().await.unwrap().is_none());
            SubmitOutcome::try_from(end.outcome).unwrap()
        }

        #[tokio::test]
        async fn test_v1_submit_fault_shutdown_waits_for_late_dispatch() {
            let dir = tempfile::tempdir().unwrap();
            let (fixture, retained) = fixture(&dir, SubmitFault::LoseAcknowledgement).await;
            let task = fixture.task.abort_handle();
            let mut shutdown = Box::pin(fixture.shutdown());
            assert!(poll!(&mut shutdown).is_pending());
            wait_for_transport(task).await;
            assert!(
                poll!(&mut shutdown).is_pending(),
                "report preceded late dispatch"
            );
            assert_eq!(
                dispatch_empty_submit(retained).await,
                SubmitOutcome::InvalidEntry
            );
            let report = shutdown.await.unwrap();
            assert_eq!(report.attempts, 1);
            assert!(report.admitted.is_empty());
        }

        #[tokio::test]
        async fn test_v1_submit_fault_cancelled_shutdown_keeps_refusal() {
            let dir = tempfile::tempdir().unwrap();
            let (fixture, retained) = fixture(&dir, SubmitFault::Refuse).await;
            let task = fixture.task.abort_handle();
            let mut shutdown = Box::pin(fixture.shutdown());
            assert!(poll!(&mut shutdown).is_pending());
            drop(shutdown);
            wait_for_transport(task).await;
            assert_eq!(
                dispatch_empty_submit(retained).await,
                SubmitOutcome::SubmitRefused
            );
        }
    }
}

#[cfg(feature = "testing")]
pub use fixture::{SubmitFault, SubmitFaultReport, SubmitFaultServer};
