use std::{io, path::Path, sync::Arc, time::Duration};

use hyper_util::rt::TokioIo;
use tokio::{
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Streaming, transport::Endpoint};

use crate::{
    ID,
    database::DatabaseKey,
    state::{ReadContext, ReadScope},
};

use super::{
    ReadError, Source,
    wire::{
        self, Challenge, Context, End, Outcome, Plan, ReadFrame, ReadInput, read_frame, read_input,
        reads_client::ReadsClient,
    },
};

pub(super) mod framing;

const CALL_TIMEOUT: Duration = Duration::from_secs(35);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_WINDOW: u32 = wire::MESSAGE_BYTES as u32;

/// Client of a read-only v1 Unix endpoint. No login, credential bundle or
/// signer is stored in the connection. Each RPC proves its supplied key.
#[derive(Clone)]
pub struct ReadClient {
    rpc: ReadsClient<framing::CheckedChannel>,
    producer: [u8; 16],
    snapshot_watches: bool,
    watch_bodies: Arc<Semaphore>,
}

impl ReadClient {
    /// Connect and pin the capability reply to this connection and producer.
    /// If the connection closes, a new `ReadClient` is required.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, ReadError> {
        let mut path = Some(path.as_ref().to_owned());
        let endpoint = Endpoint::from_static("http://[::]")
            .connect_timeout(Duration::from_secs(3))
            // Detect transport silence without timing out a quiet database.
            .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
            .keep_alive_timeout(KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true)
            .initial_stream_window_size(Some(STREAM_WINDOW))
            // Leave room for control even with all read and watch slots occupied.
            .initial_connection_window_size(Some(
                ((wire::ACTIVE_READS + wire::ACTIVE_WATCHES + 1) as u32) * STREAM_WINDOW,
            ));
        let channel = endpoint
            .connect_with_connector(tower::service_fn(move |_| {
                // Tonic normally reconnects a Channel. Never send proof on a
                // replacement socket using the old capability reply.
                let path = path.take();
                async move {
                    let path = path.ok_or_else(|| io::Error::other("read connection closed"))?;
                    UnixStream::connect(path).await.map(TokioIo::new)
                }
            }))
            .await?;
        let channel = framing::CheckedChannel::new(channel, framing::checked);
        let mut rpc = ReadsClient::new(channel)
            .max_decoding_message_size(wire::MESSAGE_BYTES)
            .max_encoding_message_size(wire::MESSAGE_BYTES);
        let capabilities = timeout_at(
            Instant::now() + CALL_TIMEOUT,
            rpc.get_capabilities(wire::CapabilityRequest {}),
        )
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?
        .into_inner();
        if capabilities.revision != wire::REVISION {
            return Err(ReadError::Unsupported);
        }
        let producer = capabilities
            .producer
            .try_into()
            .map_err(|_| ReadError::InvalidData("bad producer identity"))?;
        Ok(Self {
            rpc,
            producer,
            snapshot_watches: capabilities.snapshot_watches,
            watch_bodies: Arc::new(Semaphore::new(wire::ACTIVE_WATCHES)),
        })
    }

    /// Acquire one Verified database-root cut. Current Read is required.
    pub async fn capture(&self, key: &DatabaseKey, database: &ID) -> Result<Source, ReadError> {
        let (mut body, start, deadline) = self
            .start(
                key,
                database,
                wire::query::Operation::Capture(wire::Capture {}),
            )
            .await?;
        let end = match receive(&mut body, deadline).await? {
            Some(read_frame::Frame::End(end)) => end,
            None => return Err(ReadError::Incomplete),
            _ => return Err(ReadError::InvalidData("unexpected Capture frame")),
        };
        clean_end(&mut body, deadline).await?;
        if end.outcome != i32::from(Outcome::Complete) {
            return Err(failure(end));
        }
        if end.context.as_ref() != Some(&start) {
            return Err(ReadError::InvalidData("terminal context mismatch"));
        }
        source(&start, ReadScope::Verified)
    }

    /// Prove current Verified Read and open a live watch of the selected view.
    /// The initial cut is pinned separately from any coalesced updates.
    /// Returns [`ReadError::LocalLimit`] if this connection and its clones
    /// already have four watch calls opening or still holding their response bodies.
    /// Retry after dropping a watch or consuming its terminal error. Server
    /// eviction alone does not release an unread body.
    pub async fn watch_snapshot(
        &self,
        key: &DatabaseKey,
        database: &ID,
        scope: ReadScope,
    ) -> Result<WatchStream, ReadError> {
        if !self.snapshot_watches {
            return Err(ReadError::Unsupported);
        }
        // The server can evict a watch before the client drains its body. Keep
        // the SDK's bodies within the watch share of the connection window.
        let permit = self
            .watch_bodies
            .clone()
            .try_acquire_owned()
            .map_err(|_| ReadError::LocalLimit)?;
        let (body, start, _) = self
            .start(
                key,
                database,
                wire::query::Operation::Watch(wire::Watch {
                    scope: wire::watch_scope(scope).into(),
                }),
            )
            .await?;
        let initial = source(&start, scope)?;
        Ok(WatchStream {
            body: Some(WatchBody {
                stream: body,
                _permit: permit,
            }),
            start,
            initial,
            end: None,
        })
    }

    async fn start(
        &self,
        key: &DatabaseKey,
        database: &ID,
        operation: wire::query::Operation,
    ) -> Result<(Streaming<ReadFrame>, Context, Instant), ReadError> {
        let public = key.public_key();
        let query = wire::Query {
            revision: wire::REVISION,
            database: database.to_string(),
            public_key: public.to_prefixed_string(),
            identity: Some(wire::identity(key.identity(), &public)?),
            require: Vec::new(),
            operation: Some(operation),
        };
        let plan = Plan::parse(query.clone()).map_err(|err| match err {
            ReadError::Limit => ReadError::LocalLimit,
            err => err,
        })?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (send, recv) = mpsc::channel(1);
        send.try_send(ReadInput {
            frame: Some(read_input::Frame::Query(query)),
        })
        .map_err(|_| ReadError::Incomplete)?;
        let mut rpc = self.rpc.clone();
        let mut request = tonic::Request::new(ReceiverStream::new(recv));
        let response = timeout_at(deadline, async {
            if plan.watch.is_some() {
                rpc.watch_snapshot(request).await
            } else {
                request.set_timeout(CALL_TIMEOUT);
                rpc.read(request).await
            }
        })
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?;
        // Tonic treats an initial status as trailers-only and then does not
        // validate final status. A streaming response cannot declare status here.
        if response.metadata().contains_key("grpc-status") {
            return Err(ReadError::Incomplete);
        }
        let mut body = response.into_inner();
        let challenge = match receive(&mut body, deadline).await? {
            Some(read_frame::Frame::Challenge(challenge)) => challenge,
            Some(read_frame::Frame::End(end)) => {
                // An early outcome asks for no proof. Close the request half
                // before waiting for the response's final status.
                drop(send);
                return Err(early_end(&mut body, deadline, end).await);
            }
            _ => return Err(ReadError::Incomplete),
        };
        let Challenge { producer, nonce } = &challenge;
        if producer.as_slice() != self.producer || nonce.len() != 32 {
            return Err(ReadError::InvalidData("unrecognized producer or challenge"));
        }
        let proof = key.signing_key().sign(&plan.transcript(&challenge));
        timeout_at(
            deadline,
            send.send(ReadInput {
                frame: Some(read_input::Frame::Signature(proof)),
            }),
        )
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?;
        drop(send);
        let start = match receive(&mut body, deadline).await? {
            Some(read_frame::Frame::Start(start)) => start,
            Some(read_frame::Frame::End(end)) => {
                return Err(early_end(&mut body, deadline, end).await);
            }
            _ => return Err(ReadError::Incomplete),
        };
        let at = wire::cut(start.at.as_ref())
            .map_err(|_| ReadError::InvalidData("invalid Start cut"))?;
        if start != plan.wire_context(self.producer, &at) {
            return Err(ReadError::InvalidData("result does not match request"));
        }
        Ok((body, start, deadline))
    }
}

async fn receive(
    body: &mut Streaming<ReadFrame>,
    deadline: Instant,
) -> Result<Option<read_frame::Frame>, ReadError> {
    timeout_at(deadline, receive_frame(body))
        .await
        .map_err(|_| ReadError::Incomplete)?
}

async fn receive_frame(
    body: &mut Streaming<ReadFrame>,
) -> Result<Option<read_frame::Frame>, ReadError> {
    body.message()
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map(|m| m.frame.ok_or(ReadError::InvalidData("unknown frame")))
        .transpose()
}

fn source(context: &Context, scope: ReadScope) -> Result<Source, ReadError> {
    let at = wire::cut(context.at.as_ref())
        .map_err(|_| ReadError::InvalidData("invalid Snapshot cut"))?;
    if context.at.as_ref() != Some(&wire::snapshot(&at)) {
        return Err(ReadError::InvalidData("non-canonical Snapshot"));
    }
    Ok(Source {
        producer: context
            .producer
            .as_slice()
            .try_into()
            .map_err(|_| ReadError::InvalidData("bad producer identity"))?,
        at: ReadContext::at(wire::id(&context.database)?, at, scope),
    })
}

/// A live Snapshot subscription, not a replay cursor. Drop cancels just this call.
pub struct WatchStream {
    body: Option<WatchBody>,
    start: Context,
    initial: Source,
    end: Option<(Instant, End)>,
}

struct WatchBody {
    stream: Streaming<ReadFrame>,
    _permit: OwnedSemaphorePermit,
}

impl WatchStream {
    /// Ordered initial boundary, even if later updates have already arrived.
    pub fn initial(&self) -> &Source {
        &self.initial
    }

    #[cfg(test)]
    pub(super) fn has_received_end(&self) -> bool {
        self.end.is_some()
    }

    /// Await the next selected boundary; transport loss is never clean EOF.
    /// After an error, reconnect or resubscribe explicitly, and reconcile
    /// from the caller's last successfully processed checkpoint.
    pub async fn next_snapshot(&mut self) -> Result<Source, ReadError> {
        let result = self.next_update().await;
        if result.is_err() {
            self.body = None;
        }
        result
    }

    async fn next_update(&mut self) -> Result<Source, ReadError> {
        let body = &mut self.body.as_mut().ok_or(ReadError::Incomplete)?.stream;
        if self.end.is_none() {
            match receive_frame(body).await? {
                Some(read_frame::Frame::Update(mut update)) => {
                    let at = std::mem::replace(&mut update.at, self.start.at.clone());
                    if update != self.start {
                        return Err(ReadError::InvalidData("watch context changed"));
                    }
                    update.at = at;
                    return source(&update, self.initial.at.scope());
                }
                Some(read_frame::Frame::End(end)) => {
                    // Retain across cancellation of an individual next call.
                    self.end = Some((Instant::now() + CALL_TIMEOUT, end));
                }
                None => return Err(ReadError::Incomplete),
                _ => return Err(ReadError::InvalidData("unexpected watch frame")),
            }
        }
        let (deadline, end) = self.end.as_ref().expect("End received or retained");
        clean_end(body, *deadline).await?;
        Err(failure(end.clone()))
    }
}

async fn clean_end(body: &mut Streaming<ReadFrame>, deadline: Instant) -> Result<(), ReadError> {
    match receive(body, deadline).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(ReadError::InvalidData("frame after terminal")),
        Err(_) => Err(ReadError::Incomplete),
    }
}

fn failure(end: End) -> ReadError {
    if end.context.is_some() {
        return ReadError::InvalidData("failure with success context");
    }
    match Outcome::try_from(end.outcome) {
        Ok(Outcome::Refused) => ReadError::Refused,
        Ok(Outcome::Denied) => ReadError::Denied,
        Ok(Outcome::InvalidBoundary) => ReadError::InvalidBoundary,
        Ok(Outcome::UnavailableHistory) => ReadError::UnavailableHistory,
        Ok(Outcome::Unsupported) => ReadError::Unsupported,
        Ok(Outcome::Limit) => ReadError::Limit,
        _ => ReadError::InvalidData("missing Start or unknown terminal outcome"),
    }
}

async fn early_end(body: &mut Streaming<ReadFrame>, deadline: Instant, end: End) -> ReadError {
    clean_end(body, deadline)
        .await
        .err()
        .unwrap_or_else(|| failure(end))
}
