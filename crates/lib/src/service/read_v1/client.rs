use std::{io, path::Path, time::Duration};

use hyper_util::rt::TokioIo;
use tokio::{
    net::UnixStream,
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Streaming, transport::Endpoint};

use crate::{
    ID, Snapshot,
    crdt::{Codec, Doc},
    database::DatabaseKey,
    state::{ComputedDoc, ReadContext, ReadScope},
};

use super::{
    DeliveredDoc, DeliveredParents, ReadError, Source,
    wire::{
        self, Challenge, End, Outcome, Plan, ReadFrame, ReadInput, StoreKind, read_frame,
        read_input, reads_client::ReadsClient,
    },
};

pub(super) mod framing;

const CALL_TIMEOUT: Duration = Duration::from_secs(35);
const STREAM_WINDOW: u32 = wire::MESSAGE_BYTES as u32;

mod table;
pub use table::{TableDisposition, TablePage, TablePosition, TableRow};

/// Client of a read-only v1 Unix endpoint. No login, credential bundle or
/// signer is stored in the connection. Each RPC proves its supplied key.
#[derive(Clone)]
pub struct ReadClient {
    rpc: ReadsClient<framing::CheckedChannel>,
    producer: [u8; 16],
    state: Option<BodyLimits>,
    table: Option<BodyLimits>,
    store_parents: Option<BodyLimits>,
    store_doc: Option<BodyLimits>,
}

#[derive(Clone, Copy)]
struct BodyLimits {
    chunk: usize,
    object: usize,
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
        let limits = BodyLimits {
            chunk: capabilities.chunk_bytes as usize,
            object: capabilities.object_bytes as usize,
        };
        let limits =
            Some(limits).filter(|l| (1..=wire::CHUNK_BYTES).contains(&l.chunk) && l.object > 0);
        Ok(Self {
            rpc,
            producer,
            state: limits.filter(|_| capabilities.state_v1),
            table: limits.filter(|_| capabilities.table_v1),
            store_parents: limits.filter(|_| capabilities.store_parents_v1),
            store_doc: limits.filter(|_| capabilities.store_doc_v1),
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

    /// Read the Store parent set for a transaction at this exact Verified main cut.
    /// An unwritten Store has no parents. `max_bytes` caps the encoded result locally.
    /// Current Read is required; no result is returned before clean completion.
    pub async fn read_store_parents(
        &self,
        key: &DatabaseKey,
        at: &ReadContext,
        store: &str,
        max_bytes: usize,
    ) -> Result<DeliveredParents, ReadError> {
        // The canonical JSON for at most MAX_TIPS CIDs fits within one chunk.
        // Bound allocation for a malformed array before decoding it.
        let (source, data) = self
            .read_store(
                key,
                at,
                store,
                max_bytes.min(wire::CHUNK_BYTES),
                StoreKind::Parents,
            )
            .await?;
        let tips: Vec<String> = serde_json::from_slice(&data)
            .map_err(|_| ReadError::InvalidData("invalid Store parents body"))?;
        if tips.len() > wire::MAX_TIPS {
            return Err(ReadError::InvalidData("too many Store parents"));
        }
        let tips = tips
            .iter()
            .map(|tip| wire::id(tip))
            .collect::<Result<Vec<_>, _>>()?;
        if tips.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ReadError::InvalidData(
                "Store parents are not sorted and unique",
            ));
        }
        Ok(DeliveredParents {
            source,
            store: store.to_owned(),
            parents: Snapshot::new(tips),
        })
    }

    /// Read ordinary plaintext Doc history at this exact Verified main cut.
    /// Unlike State, this needs no registered Store and returns an empty Doc
    /// for absent history. `max_bytes` caps the encoded Doc locally.
    /// Current Read is required; no result is returned before clean completion.
    pub async fn read_store_doc(
        &self,
        key: &DatabaseKey,
        at: &ReadContext,
        store: &str,
        max_bytes: usize,
    ) -> Result<DeliveredDoc, ReadError> {
        let (source, data) = self
            .read_store(key, at, store, max_bytes, StoreKind::Doc)
            .await?;
        let value = Doc::decode(&data).map_err(|_| ReadError::InvalidData("invalid Doc body"))?;
        Ok(DeliveredDoc {
            source,
            store: store.to_owned(),
            value,
        })
    }

    async fn read_store(
        &self,
        key: &DatabaseKey,
        at: &ReadContext,
        store: &str,
        max_bytes: usize,
        kind: StoreKind,
    ) -> Result<(Source, Vec<u8>), ReadError> {
        if at.scope() != ReadScope::Verified {
            return Err(ReadError::Unsupported);
        }
        let limits = match kind {
            StoreKind::Parents => self.store_parents,
            StoreKind::Doc => self.store_doc,
        }
        .ok_or(ReadError::Unsupported)?;
        let max_bytes = max_bytes.min(wire::OBJECT_BYTES);
        if max_bytes == 0 || at.snapshot().len() > wire::MAX_TIPS {
            return Err(ReadError::LocalLimit);
        }
        let select = wire::StoreAt {
            at: Some(wire::snapshot(at.snapshot())),
            store: store.to_owned(),
        };
        let operation = match kind {
            StoreKind::Parents => wire::query::Operation::StoreParents(select),
            StoreKind::Doc => wire::query::Operation::StoreDoc(select),
        };
        self.read(key, at.database(), operation, Some((limits, max_bytes)))
            .await
    }

    async fn read(
        &self,
        key: &DatabaseKey,
        database: &ID,
        operation: wire::query::Operation,
        limits: Option<(BodyLimits, usize)>,
    ) -> Result<(Source, Vec<u8>), ReadError> {
        let query = Self::query(key, database, operation)?;
        let plan = Plan::parse(query.clone()).map_err(local_limit)?;
        let mut started = self.start(key, query, &plan).await?;
        let mut data = Vec::new();
        let end = started
            .collect(|chunk| {
                let (limits, max_bytes) =
                    limits.ok_or(ReadError::InvalidData("unexpected Capture data"))?;
                if chunk.is_empty() || chunk.len() > limits.chunk {
                    return Err(ReadError::InvalidData("invalid read chunk"));
                }
                if chunk.len() > limits.object - data.len() {
                    return Err(ReadError::InvalidData("read exceeds advertised object cap"));
                }
                if chunk.len() > max_bytes - data.len() {
                    return Err(ReadError::LocalLimit);
                }
                data.extend_from_slice(&chunk);
                Ok(())
            })
            .await?;
        if end.table.is_some() {
            return Err(ReadError::InvalidData("unexpected Table completion"));
        }
        Ok((started.source, data))
    }

    fn query(
        key: &DatabaseKey,
        database: &ID,
        operation: wire::query::Operation,
    ) -> Result<wire::Query, ReadError> {
        let public = key.public_key();
        let require = match &operation {
            wire::query::Operation::Capture(_) => Vec::new(),
            wire::query::Operation::State(_) => vec![wire::STATE.to_owned()],
            wire::query::Operation::Table(_) => vec![wire::TABLE.to_owned()],
            wire::query::Operation::StoreParents(_) => {
                vec![StoreKind::Parents.extension().to_owned()]
            }
            wire::query::Operation::StoreDoc(_) => vec![StoreKind::Doc.extension().to_owned()],
        };
        Ok(wire::Query {
            revision: wire::REVISION,
            database: database.to_string(),
            public_key: public.to_prefixed_string(),
            identity: Some(wire::identity(key.identity(), &public)?),
            require,
            operation: Some(operation),
        })
    }

    async fn start(
        &self,
        key: &DatabaseKey,
        query: wire::Query,
        plan: &Plan,
    ) -> Result<Started, ReadError> {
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
        // validate the final status. Capture requires frames and OK trailers.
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
                return Err(failure(
                    end,
                    matches!(plan.operation, wire::Operation::State { .. }),
                ));
            }
            _ => return Err(ReadError::Incomplete),
        };
        let at = match &plan.operation {
            wire::Operation::Table(table) => table.selection.target.clone(),
            wire::Operation::Store { at, .. } => at.clone(),
            _ => wire::cut(start.at.as_ref())
                .map_err(|_| ReadError::InvalidData("invalid Start cut"))?,
        };
        if start != plan.wire_context(self.producer, &at) {
            return Err(ReadError::InvalidData("result does not match request"));
        }
        Ok(Started {
            source: Source {
                producer: self.producer,
                at: plan.context(&at),
            },
            start,
            body,
            deadline,
        })
    }
}

struct Started {
    source: Source,
    start: wire::Context,
    body: Streaming<ReadFrame>,
    deadline: Instant,
}

impl Started {
    async fn collect(
        &mut self,
        mut push: impl FnMut(Vec<u8>) -> Result<(), ReadError>,
    ) -> Result<End, ReadError> {
        let end = loop {
            match receive(&mut self.body, self.deadline).await? {
                Some(read_frame::Frame::Data(chunk)) => push(chunk)?,
                Some(read_frame::Frame::End(end)) => break end,
                None => return Err(ReadError::Incomplete),
                _ => return Err(ReadError::InvalidData("unexpected read frame")),
            }
        };
        clean_end(&mut self.body, self.deadline).await?;
        if end.outcome != i32::from(Outcome::Complete) {
            return Err(failure(end, false));
        }
        if end.context.as_ref() != Some(&self.start) {
            return Err(ReadError::InvalidData("terminal context mismatch"));
        }
        Ok(end)
    }
}

fn local_limit(err: ReadError) -> ReadError {
    match err {
        ReadError::Limit => ReadError::LocalLimit,
        err => err,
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
        Err(err) => Err(err),
    }
}

fn failure(end: End, proven_state: bool) -> ReadError {
    if end.context.is_some() || end.table.is_some() {
        return ReadError::InvalidData("failure with success metadata");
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
