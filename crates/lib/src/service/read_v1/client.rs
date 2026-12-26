use std::{io, path::Path, time::Duration};

use hyper_util::rt::TokioIo;
use tokio::{
    net::UnixStream,
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Streaming, transport::Endpoint};

use crate::{
    Entry, ID,
    auth::{
        AuthError, SigKey,
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    database::DatabaseKey,
    state::{ReadContext, ReadScope},
};

use super::{
    ReadError, Source,
    wire::{
        self, Challenge, End, EntryFrame, EntryInput, EntryOp, EntryQuery, Outcome, Plan,
        ReadFrame, ReadInput, entry_frame, entry_input, entry_result, read_frame, read_input,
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
    get_entry: bool,
    verify_entry_signature: bool,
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
        Ok(Self {
            rpc,
            producer,
            get_entry: capabilities.get_entry,
            verify_entry_signature: capabilities.verify_entry_signature,
        })
    }

    /// Look up a stored Entry under current Read. `None` means the ID was
    /// absent, not that access was denied. A hit is not evidence of Verified
    /// status or signature validity. No history or legacy fallback is used.
    pub async fn get_entry(
        &self,
        key: &DatabaseKey,
        database: &ID,
        id: &ID,
    ) -> Result<Option<Entry>, ReadError> {
        let outcome = self.point(EntryOp::GetEntry, key, database, id).await?;
        decode_entry(outcome, database, id)
    }

    /// Re-evaluate one stored Entry's historical signature under current Read
    /// on its owning database and any required proof dependencies. `false`
    /// is a completed negative verdict, not missing or unavailable history.
    /// Neither verdict is a claim about the Entry's stored Verified status.
    pub async fn verify_entry_signature(
        &self,
        key: &DatabaseKey,
        database: &ID,
        id: &ID,
    ) -> Result<bool, ReadError> {
        match self
            .point(EntryOp::VerifyEntrySignature, key, database, id)
            .await?
        {
            entry_result::Outcome::SignatureValid(valid) => Ok(valid),
            entry_result::Outcome::Miss(_) => Err(ReadError::EntryNotFound),
            _ => Err(ReadError::InvalidData("invalid signature result")),
        }
    }

    async fn point(
        &self,
        op: EntryOp,
        key: &DatabaseKey,
        database: &ID,
        id: &ID,
    ) -> Result<entry_result::Outcome, ReadError> {
        self.point_with_signer(op, key, database, id, |transcript| {
            key.signing_key().try_sign(transcript)
        })
        .await
    }

    pub(super) async fn point_with_signer(
        &self,
        op: EntryOp,
        key: &DatabaseKey,
        database: &ID,
        id: &ID,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, AuthError>,
    ) -> Result<entry_result::Outcome, ReadError> {
        use entry_frame::Frame;
        let supported = match op {
            EntryOp::GetEntry => self.get_entry,
            EntryOp::VerifyEntrySignature => self.verify_entry_signature,
        };
        if !supported {
            return Err(ReadError::Unsupported);
        }
        let identity = key.identity();
        // The wire identity keeps only delegation roots, so check the native tips first.
        if let SigKey::Delegation { path, .. } = identity
            && (path.len() > MAX_DELEGATION_STEPS
                || path
                    .iter()
                    .any(|step| step.tips.len() > MAX_DELEGATION_TIPS))
        {
            return Err(ReadError::LocalLimit);
        }
        let public = key.public_key();
        let query = EntryQuery {
            revision: wire::REVISION,
            database: database.to_string(),
            public_key: public.to_prefixed_string(),
            identity: Some(wire::identity(identity, &public)?),
            id: id.to_string(),
        };
        let (plan, id) = Plan::entry(query.clone()).map_err(local_error)?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (send, recv) = mpsc::channel(1);
        send.try_send(EntryInput {
            frame: Some(entry_input::Frame::Query(query)),
        })
        .map_err(|_| ReadError::Incomplete)?;
        let mut request = tonic::Request::new(ReceiverStream::new(recv));
        request.set_timeout(CALL_TIMEOUT);
        let mut rpc = self.rpc.clone();
        let response = timeout_at(deadline, async {
            match op {
                EntryOp::GetEntry => rpc.get_entry(request).await,
                EntryOp::VerifyEntrySignature => rpc.verify_entry_signature(request).await,
            }
        })
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?;
        let mut body = stream_body(response)?;
        let challenge = match entry_frame(&mut body, deadline).await? {
            Frame::Challenge(challenge) => challenge,
            Frame::Result(result) => {
                drop(send);
                clean_end(&mut body, deadline).await?;
                return Err(match result.outcome {
                    Some(entry_result::Outcome::Failure(code)) => failure_code(code),
                    _ => ReadError::InvalidData("Entry result before proof"),
                });
            }
        };
        self.check_challenge(&challenge)?;
        let proof =
            sign(&plan.entry_transcript(&challenge, op, &id)).map_err(|_| ReadError::Incomplete)?;
        timeout_at(
            deadline,
            send.send(EntryInput {
                frame: Some(entry_input::Frame::Signature(proof)),
            }),
        )
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?;
        drop(send);
        let Frame::Result(result) = entry_frame(&mut body, deadline).await? else {
            return Err(ReadError::InvalidData("duplicate challenge"));
        };
        clean_end(&mut body, deadline).await?;
        match result.outcome {
            Some(entry_result::Outcome::Failure(code)) => Err(failure_code(code)),
            Some(outcome) => Ok(outcome),
            None => Err(ReadError::InvalidData("missing Entry outcome")),
        }
    }

    fn check_challenge(&self, challenge: &Challenge) -> Result<(), ReadError> {
        if challenge.producer.as_slice() != self.producer || challenge.nonce.len() != 32 {
            return Err(ReadError::InvalidData("unrecognized producer or challenge"));
        }
        Ok(())
    }

    /// Acquire one Verified database-root cut. Current Read is required.
    pub async fn capture(&self, key: &DatabaseKey, database: &ID) -> Result<Source, ReadError> {
        let public = key.public_key();
        let query = wire::Query {
            revision: wire::REVISION,
            database: database.to_string(),
            public_key: public.to_prefixed_string(),
            identity: Some(wire::identity(key.identity(), &public)?),
            require: Vec::new(),
            operation: Some(wire::query::Operation::Capture(wire::Capture {})),
        };
        let plan = Plan::parse(query.clone()).map_err(local_error)?;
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
        let mut body = stream_body(response)?;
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
        self.check_challenge(&challenge)?;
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
        Ok(Source {
            producer: self.producer,
            at: ReadContext::at(plan.database, at, ReadScope::Verified),
        })
    }
}

fn local_error(error: ReadError) -> ReadError {
    match error {
        ReadError::Limit => ReadError::LocalLimit,
        other => other,
    }
}

fn decode_entry(
    outcome: entry_result::Outcome,
    database: &ID,
    id: &ID,
) -> Result<Option<Entry>, ReadError> {
    use entry_result::Outcome::*;
    let bytes = match outcome {
        Miss(_) => return Ok(None),
        Data(bytes) if bytes.len() <= wire::ENTRY_BYTES => bytes,
        _ => return Err(ReadError::InvalidData("invalid Entry result")),
    };
    let entry: Entry = serde_ipld_dagcbor::from_slice(&bytes)
        .map_err(|_| ReadError::InvalidData("invalid Entry"))?;
    if entry
        .canonical_bytes()
        .map_err(|_| ReadError::InvalidData("invalid Entry"))?
        != bytes
        || entry.id_ref() != id
        || entry.root().as_ref().unwrap_or(id) != database
    {
        return Err(ReadError::InvalidData("Entry does not match request"));
    }
    Ok(Some(entry))
}

async fn entry_frame(
    body: &mut Streaming<EntryFrame>,
    deadline: Instant,
) -> Result<entry_frame::Frame, ReadError> {
    message(body, deadline)
        .await?
        .ok_or(ReadError::Incomplete)?
        .frame
        .ok_or(ReadError::InvalidData("unknown Entry frame"))
}

fn stream_body<T>(response: Response<Streaming<T>>) -> Result<Streaming<T>, ReadError> {
    // Tonic treats an initial status as trailers-only and does not validate
    // the final status in that case. These RPCs require frames and OK trailers.
    if response.metadata().contains_key("grpc-status") {
        return Err(ReadError::Incomplete);
    }
    Ok(response.into_inner())
}

async fn message<T>(body: &mut Streaming<T>, deadline: Instant) -> Result<Option<T>, ReadError> {
    timeout_at(deadline, body.message())
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)
}

async fn receive(
    body: &mut Streaming<ReadFrame>,
    deadline: Instant,
) -> Result<Option<read_frame::Frame>, ReadError> {
    message(body, deadline)
        .await?
        .map(|m| m.frame.ok_or(ReadError::InvalidData("unknown frame")))
        .transpose()
}

async fn clean_end<T>(body: &mut Streaming<T>, deadline: Instant) -> Result<(), ReadError> {
    match message(body, deadline).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(ReadError::InvalidData("frame after terminal")),
        Err(_) => Err(ReadError::Incomplete),
    }
}

fn failure(end: End) -> ReadError {
    if end.context.is_some() {
        return ReadError::InvalidData("failure with success context");
    }
    failure_code(end.outcome)
}

fn failure_code(code: i32) -> ReadError {
    match Outcome::try_from(code) {
        Ok(Outcome::Refused) => ReadError::Refused,
        Ok(Outcome::Denied) => ReadError::Denied,
        Ok(Outcome::InvalidBoundary) => ReadError::InvalidBoundary,
        Ok(Outcome::UnavailableHistory) => ReadError::UnavailableHistory,
        Ok(Outcome::Unsupported) => ReadError::Unsupported,
        Ok(Outcome::Limit) => ReadError::Limit,
        _ => ReadError::InvalidData("invalid failure outcome"),
    }
}

async fn early_end(body: &mut Streaming<ReadFrame>, deadline: Instant, end: End) -> ReadError {
    clean_end(body, deadline)
        .await
        .err()
        .unwrap_or_else(|| failure(end))
}
