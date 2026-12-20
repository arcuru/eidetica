use std::{collections::HashSet, io, path::Path, time::Duration};

use hyper_util::rt::TokioIo;
use prost::bytes::{Buf, Bytes};
use tokio::{
    net::UnixStream,
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Streaming, transport::Endpoint};

use crate::{
    Entry, ID,
    crdt::{Codec, Doc},
    database::DatabaseKey,
    state::{ComputedDoc, ReadContext, ReadScope},
};

use super::{
    Delivered, DeliveredDoc, ReadError, Source, car,
    wire::{
        self, Challenge, Context, End, Outcome, Plan, ReadFrame, ReadInput, read_frame, read_input,
        reads_client::ReadsClient,
    },
};

pub(super) mod framing;

const CALL_TIMEOUT: Duration = Duration::from_secs(35);
const STREAM_WINDOW: u32 = wire::MESSAGE_BYTES as u32;

/// Client of a read-only v1 Unix endpoint. No login, credential bundle or
/// signer is stored in the connection. Each RPC proves its supplied key.
#[derive(Clone)]
pub struct ReadClient {
    rpc: ReadsClient<framing::CheckedChannel>,
    producer: [u8; 16],
    state: Option<FrameLimits>,
    history_limits: Option<HistoryLimits>,
}

#[derive(Clone, Copy)]
struct FrameLimits {
    chunk: usize,
    object: usize,
}

#[derive(Clone, Copy)]
struct HistoryLimits {
    frames: FrameLimits,
    entries: usize,
    bytes: usize,
}

impl ReadClient {
    /// Connect and pin the capability reply to this connection and producer.
    /// If the connection closes, a new `ReadClient` is required.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, ReadError> {
        let mut path = Some(path.as_ref().to_owned());
        let endpoint = Endpoint::from_static("http://[::]")
            .connect_timeout(Duration::from_secs(3))
            .initial_stream_window_size(Some(STREAM_WINDOW))
            // Leave room for early terminal frames even with all read slots occupied.
            .initial_connection_window_size(Some((wire::ACTIVE_READS as u32 + 1) * STREAM_WINDOW));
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
        let frames = FrameLimits {
            chunk: capabilities.chunk_bytes as usize,
            object: capabilities.object_bytes as usize,
        };
        let state = capabilities
            .state_v1
            .then_some(frames)
            .filter(|l| (1..=wire::CHUNK_BYTES).contains(&l.chunk) && l.object > 0);
        let history_limits = capabilities.history_v1.then(|| HistoryLimits {
            frames: FrameLimits {
                chunk: frames.chunk.min(wire::CHUNK_BYTES),
                object: frames.object.min(wire::OBJECT_BYTES),
            },
            entries: (capabilities.history_entries as usize).min(wire::HISTORY_ENTRIES),
            bytes: usize::try_from(capabilities.history_bytes)
                .unwrap_or(usize::MAX)
                .min(wire::HISTORY_BYTES),
        });
        Ok(Self {
            rpc,
            producer,
            state,
            history_limits,
        })
    }

    /// Acquire one Verified database-root cut. Current Read is required.
    pub async fn capture(&self, key: &DatabaseKey, database: &ID) -> Result<Source, ReadError> {
        let (source, _) = self
            .read(
                key,
                database,
                wire::query::Operation::Capture(wire::Capture {}),
                None,
            )
            .await?;
        Ok(source)
    }

    /// Collect a plaintext Doc at one explicit Verified cut. `max_bytes` caps
    /// the encoded Doc locally, independently of the server work and output
    /// limits. No bytes are published before Complete and clean trailers.
    ///
    /// State v1 accepts `store` selectors of 1–256 UTF-8 bytes, not characters.
    /// An otherwise valid, in-frame request outside this range returns
    /// [`ReadError::Unsupported`] locally, even if the Store is registered.
    pub async fn read_state(
        &self,
        key: &DatabaseKey,
        at: &ReadContext,
        store: &str,
        max_bytes: usize,
    ) -> Result<DeliveredDoc, ReadError> {
        if at.scope() != ReadScope::Verified {
            return Err(ReadError::Unsupported);
        }
        let limits = self.state.ok_or(ReadError::Unsupported)?;
        let max_bytes = max_bytes.min(wire::OBJECT_BYTES);
        if max_bytes == 0 || at.snapshot().len() > wire::MAX_TIPS {
            return Err(ReadError::LocalLimit);
        }
        let operation = wire::query::Operation::State(wire::State {
            at: Some(wire::snapshot(at.snapshot())),
            store: store.to_owned(),
            projection: ComputedDoc::PROJECTION.to_owned(),
        });
        let (source, data) = self
            .read(key, at.database(), operation, Some((limits, max_bytes)))
            .await?;
        let value = Doc::decode(&data).map_err(|_| ReadError::InvalidData("invalid Doc body"))?;
        Ok(DeliveredDoc {
            source,
            store: store.to_owned(),
            value,
        })
    }

    /// Stream the database's main history at an explicit Verified root cut.
    /// Requires Read at the cut or at the server's latest Verified frontier.
    /// Entries are provisional candidates for local signature and authority
    /// checks, even after complete delivery.
    pub async fn history(
        &self,
        key: &DatabaseKey,
        at: &ReadContext,
    ) -> Result<HistoryStream, ReadError> {
        let limits = self.history_limits.ok_or(ReadError::Unsupported)?;
        if at.scope() != ReadScope::Verified {
            return Err(ReadError::Unsupported);
        }
        if limits.entries == 0
            || limits.bytes == 0
            || limits.frames.chunk == 0
            || limits.frames.object == 0
        {
            return Err(ReadError::InvalidData("invalid History capability limits"));
        }
        if at.snapshot().len() > limits.entries {
            return Err(ReadError::LocalLimit);
        }
        let (flow, context) = self
            .open(
                key,
                at.database(),
                wire::query::Operation::History(wire::History {
                    at: Some(wire::snapshot(at.snapshot())),
                }),
            )
            .await?;
        let mut needed = HashSet::new();
        needed
            .try_reserve(context.at.snapshot().len())
            .map_err(|_| ReadError::LocalLimit)?;
        needed.extend(context.at.snapshot().iter().cloned());
        Ok(HistoryStream {
            flow: Some(flow),
            needed,
            context,
            seen: HashSet::new(),
            chunk: Bytes::new(),
            header_read: false,
            frames: limits.frames,
            max_entries: limits.entries,
            remaining: limits.bytes,
        })
    }

    async fn open(
        &self,
        key: &DatabaseKey,
        database: &ID,
        operation: wire::query::Operation,
    ) -> Result<(Flow, Source), ReadError> {
        let state = matches!(&operation, wire::query::Operation::State(_));
        let public = key.public_key();
        let query = wire::Query {
            revision: wire::REVISION,
            database: database.to_string(),
            public_key: public.to_prefixed_string(),
            identity: Some(wire::identity(key.identity(), &public)?),
            require: if state {
                vec![wire::STATE.to_owned()]
            } else {
                Vec::new()
            },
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
        request.set_timeout(CALL_TIMEOUT);
        let response = timeout_at(deadline, rpc.read(request))
            .await
            .map_err(|_| ReadError::Incomplete)?
            .map_err(|_| ReadError::Incomplete)?;
        // Tonic treats an initial status as trailers-only and then does not
        // validate the final status. Read requires frames and OK trailers.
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
                clean_end(&mut body, deadline).await?;
                return Err(failure(end, false));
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
                clean_end(&mut body, deadline).await?;
                return Err(failure(end, state));
            }
            _ => return Err(ReadError::Incomplete),
        };
        let at = wire::cut(start.at.as_ref())
            .map_err(|_| ReadError::InvalidData("invalid Start cut"))?;
        if start != plan.wire_context(self.producer, &at) {
            return Err(ReadError::InvalidData("result does not match request"));
        }
        Ok((
            Flow {
                body,
                start,
                deadline,
                delivered: false,
            },
            Source {
                producer: self.producer,
                at: plan.context(&at),
            },
        ))
    }

    async fn read(
        &self,
        key: &DatabaseKey,
        database: &ID,
        operation: wire::query::Operation,
        limits: Option<(FrameLimits, usize)>,
    ) -> Result<(Source, Vec<u8>), ReadError> {
        let (mut flow, source) = self.open(key, database, operation).await?;
        let mut data = Vec::new();
        while let Some(chunk) = flow.next().await? {
            let (limits, max_bytes) =
                limits.ok_or(ReadError::InvalidData("unexpected Capture data"))?;
            if chunk.is_empty() || chunk.len() > limits.chunk {
                return Err(ReadError::InvalidData("invalid State chunk"));
            }
            if chunk.len() > limits.object - data.len() {
                return Err(ReadError::InvalidData(
                    "State exceeds advertised object cap",
                ));
            }
            if chunk.len() > max_bytes - data.len() {
                return Err(ReadError::LocalLimit);
            }
            data.extend_from_slice(&chunk);
        }
        Ok((source, data))
    }
}

async fn receive(
    body: &mut Streaming<ReadFrame>,
    deadline: Instant,
) -> Result<Option<read_frame::Frame>, ReadError> {
    timeout_at(deadline, body.message())
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?
        .map(|m| m.frame.ok_or(ReadError::InvalidData("unknown frame")))
        .transpose()
}

async fn clean_end(body: &mut Streaming<ReadFrame>, deadline: Instant) -> Result<(), ReadError> {
    match receive(body, deadline).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(ReadError::InvalidData("frame after terminal")),
        Err(_) => Err(ReadError::Incomplete),
    }
}

fn failure(end: End, proven_state: bool) -> ReadError {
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
        Ok(Outcome::StoreNotFound) if proven_state => ReadError::StoreNotFound,
        _ => ReadError::InvalidData("missing Start or unknown terminal outcome"),
    }
}

struct Flow {
    body: Streaming<ReadFrame>,
    start: Context,
    deadline: Instant,
    delivered: bool,
}

impl Flow {
    async fn next(&mut self) -> Result<Option<Bytes>, ReadError> {
        if self.delivered {
            return Ok(None);
        }
        match receive(&mut self.body, self.deadline).await? {
            Some(read_frame::Frame::Data(data)) => Ok(Some(data)),
            Some(read_frame::Frame::End(end)) => {
                clean_end(&mut self.body, self.deadline).await?;
                if end.outcome != i32::from(Outcome::Complete) {
                    return Err(failure(end, false));
                }
                if end.context.as_ref() != Some(&self.start) {
                    return Err(ReadError::InvalidData("terminal context mismatch"));
                }
                self.delivered = true;
                Ok(None)
            }
            None => Err(ReadError::Incomplete),
            _ => Err(ReadError::InvalidData("unexpected read frame")),
        }
    }
}

/// A bounded stream of canonical owned Entries. Drop to cancel; nothing drains
/// the stream in the background. Delivery does not establish independent trust.
pub struct HistoryStream {
    flow: Option<Flow>,
    context: Source,
    chunk: Bytes,
    header_read: bool,
    frames: FrameLimits,
    max_entries: usize,
    remaining: usize,
    needed: HashSet<ID>,
    seen: HashSet<ID>,
}

impl HistoryStream {
    pub fn context(&self) -> &Source {
        &self.context
    }

    /// Return a provisional Entry or report clean exhaustion. Cancelling this
    /// operation after it starts, or receiving an error, poisons the stream.
    pub async fn next_entry(&mut self) -> Result<Option<Entry>, ReadError> {
        // Take ownership across awaits: on cancellation, a partially consumed
        // section cannot be retried and the response body must be dropped.
        let mut flow = self.flow.take().ok_or(ReadError::Incomplete)?;
        let entry = self.decode_next(&mut flow).await?;
        self.flow = Some(flow);
        Ok(entry)
    }

    async fn decode_next(&mut self, flow: &mut Flow) -> Result<Option<Entry>, ReadError> {
        if !self.header_read {
            let header = self
                .section(flow, car::MAX_HEADER_BYTES)
                .await?
                .ok_or(ReadError::Incomplete)?;
            car::check_header(&header, self.context.at.snapshot())?;
            self.header_read = true;
        }
        let max = car::max_section(self.frames.object).min(self.remaining);
        let Some(bytes) = self.section(flow, max).await? else {
            if self.needed.is_empty() && self.seen.contains(self.context.database()) {
                return Ok(None);
            }
            return Err(ReadError::Incomplete);
        };
        self.remaining -= bytes.len();
        let entry = car::decode_entry(bytes, self.frames.object)?;
        let id = entry.id();
        if !entry.in_tree(self.context.database())
            || entry.is_root() != (&id == self.context.database())
            || !self.needed.remove(&id)
            || self.seen.contains(&id)
        {
            return Err(ReadError::InvalidData(
                "foreign, duplicate or unreferenced Entry",
            ));
        }
        self.seen
            .try_reserve(1)
            .map_err(|_| ReadError::LocalLimit)?;
        self.seen.insert(id);
        // Bound the entire discovered closure, not just pending or seen IDs.
        // Entry validation requires every non-root to have main-tree parents.
        for parent in entry
            .parents()
            .map_err(|_| ReadError::InvalidData("invalid Entry parents"))?
        {
            if self.seen.contains(&parent) || self.needed.contains(&parent) {
                continue;
            }
            if self.seen.len() + self.needed.len() >= self.max_entries {
                return Err(ReadError::InvalidData(
                    "History exceeds advertised entry count",
                ));
            }
            self.needed
                .try_reserve(1)
                .map_err(|_| ReadError::LocalLimit)?;
            self.needed.insert(parent);
        }
        Ok(Some(entry))
    }

    async fn next_chunk(&mut self, flow: &mut Flow) -> Result<Option<Bytes>, ReadError> {
        let chunk = flow.next().await?;
        if chunk
            .as_ref()
            .is_some_and(|data| data.is_empty() || data.len() > self.frames.chunk)
        {
            return Err(ReadError::InvalidData("invalid History chunk size"));
        }
        Ok(chunk)
    }

    /// Apply the cap before allocation, even when the varint or payload is
    /// split across gRPC data frames.
    async fn section(&mut self, flow: &mut Flow, max: usize) -> Result<Option<Vec<u8>>, ReadError> {
        let mut prefix = unsigned_varint::encode::usize_buffer();
        let mut length = None;
        for (i, slot) in prefix.iter_mut().enumerate() {
            if self.chunk.is_empty() {
                self.chunk = match self.next_chunk(flow).await? {
                    Some(chunk) => chunk,
                    None if i == 0 => return Ok(None),
                    None => return Err(ReadError::Incomplete),
                };
            }
            let byte = self.chunk.get_u8();
            *slot = byte;
            if byte < 0x80 {
                length = Some(car::section_length(&prefix[..=i], max)?);
                break;
            }
        }
        let length = length.ok_or(ReadError::InvalidData("unterminated CAR length"))?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(length)
            .map_err(|_| ReadError::LocalLimit)?;
        while result.len() < length {
            if self.chunk.is_empty() {
                self.chunk = self.next_chunk(flow).await?.ok_or(ReadError::Incomplete)?;
            }
            let n = self.chunk.len().min(length - result.len());
            result.extend_from_slice(&self.chunk.split_to(n));
        }
        Ok(Some(result))
    }

    /// Report complete delivery only after `next_entry` has returned `Ok(None)`.
    pub fn finish(self) -> Result<Source, ReadError> {
        if !self.flow.is_some_and(|flow| flow.delivered) {
            return Err(ReadError::Incomplete);
        }
        Ok(self.context)
    }

    /// Collect a fresh stream in memory. No partial result escapes on failure.
    pub async fn collect_complete(mut self) -> Result<Delivered<Source, Vec<Entry>>, ReadError> {
        if self.header_read {
            return Err(ReadError::Incomplete);
        }
        let mut value = Vec::new();
        while let Some(entry) = self.next_entry().await? {
            value.try_reserve(1).map_err(|_| ReadError::LocalLimit)?;
            value.push(entry);
        }
        let context = self.finish()?;
        Ok(Delivered { context, value })
    }
}
