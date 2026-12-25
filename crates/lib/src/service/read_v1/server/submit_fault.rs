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

    use tokio::{sync::watch, task::JoinHandle, time::timeout};

    use crate::Instance;

    use super::{super::ReadServer, *};
    use crate::service::read_v1::submit::{ACTIVE_SUBMITS, writes_rpc};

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
            let writes = writes_rpc(CountedWrites {
                service: Fault {
                    service,
                    completion,
                },
                attempts: attempts.clone(),
            });
            let (stop, shutdown) = watch::channel(());
            let task = tokio::spawn(async move {
                let result =
                    ReadServer::serve(&server.socket, server.service, Some(writes), shutdown).await;
                // Keep slots occupied until the listener has no more RPCs to count.
                drop(held);
                result?;
                SubmitService::drain(slots).await;
                Ok(())
            });
            Ok(Self {
                stop,
                task,
                attempts,
                admitted,
            })
        }

        /// Stop the listener and return terminal observations. A shutdown taking
        /// over five seconds returns an error, not a partial report.
        pub async fn shutdown(mut self) -> io::Result<SubmitFaultReport> {
            let _ = self.stop.send(());
            timeout(Duration::from_secs(5), &mut self.task)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "stopping Submit fault server")
                })?
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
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
}

#[cfg(feature = "testing")]
pub use fixture::{SubmitFault, SubmitFaultReport, SubmitFaultServer};
