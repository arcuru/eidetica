//! One signed Entry per RPC. Only clean, complete input crosses into admission.

use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::Stream;
use prost::bytes::Bytes;
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming, body::Body, codegen::http};
use tower::ServiceExt;

use crate::{
    Entry, Error, ID, Instance,
    auth::{PrivateKey, PublicKey, generate_challenge},
    backend::{BackendError, VerificationStatus},
    service::admit_signed_entry,
};

use super::{
    CALL_SLACK, PROOF_TIMEOUT,
    server::InputLease,
    wire::{self, *},
};
use submit_frame::Frame as Output;
use submit_input::Frame as Input;

pub(super) const ACTIVE_SUBMITS: usize = 4;
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const CALL_TIMEOUT: Duration = Duration::from_secs(
    PROOF_TIMEOUT.as_secs()
        + UPLOAD_TIMEOUT.as_secs()
        + LOOKUP_TIMEOUT.as_secs()
        + ADMISSION_TIMEOUT.as_secs()
        + CALL_SLACK.as_secs(),
);

pub(super) type Frames = Pin<Box<dyn Stream<Item = Result<SubmitFrame, Status>> + Send>>;

/// Signed submission failures. Only a completed upload and a matching Verified
/// receipt followed by clean transport completion acknowledge a commit.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CommitError {
    #[error("signed submission is not supported by this service revision")]
    Unsupported,
    /// The daemon did not attempt storage (submission slots busy or root lookup unavailable).
    #[error("daemon refused signed submission before admission")]
    Refused,
    #[error("signed submission is not allowed or sender proof failed")]
    Denied,
    #[error("invalid signed Entry, database, or upload framing")]
    InvalidEntry,
    #[error("signed submission size limit exceeded")]
    Limit,
    #[error("signed submission was interrupted before upload")]
    Incomplete,
    #[error(
        "submitted Entry {entry} was not Verified at the admission check; it may have been stored"
    )]
    NotVerified { entry: ID },
    #[error("admission of submitted Entry {entry} is uncertain; resolve it before retrying")]
    Uncertain { entry: ID },
}

pub(super) struct SubmitService {
    instance: Instance,
    producer: [u8; 16],
    active: Arc<Semaphore>,
    lookup_timeout: Duration,
    admission_timeout: Duration,
    #[cfg(test)]
    progress: Option<mpsc::UnboundedSender<tests::Progress>>,
}

impl SubmitService {
    pub(super) fn new(instance: Instance, producer: [u8; 16]) -> Self {
        Self {
            instance,
            producer,
            active: Arc::new(Semaphore::new(ACTIVE_SUBMITS)),
            lookup_timeout: LOOKUP_TIMEOUT,
            admission_timeout: ADMISSION_TIMEOUT,
            #[cfg(test)]
            progress: None,
        }
    }

    pub(super) fn slots(&self) -> Arc<Semaphore> {
        self.active.clone()
    }

    pub(super) async fn drain(slots: Arc<Semaphore>) {
        // Only called after the transport stops serving RPCs. Detached admission
        // still owns its permit; do not close the pool until all permits return.
        let _all = slots
            .acquire_many(ACTIVE_SUBMITS as u32)
            .await
            .expect("only the shutdown drain closes submission slots");
        slots.close();
    }

    pub(super) fn rpc(self) -> writes_server::WritesServer<Self> {
        writes_rpc(self)
    }
}

pub(super) fn writes_rpc<W: writes_server::Writes>(service: W) -> writes_server::WritesServer<W> {
    writes_server::WritesServer::new(service)
        .max_decoding_message_size(MESSAGE_BYTES)
        .max_encoding_message_size(MESSAGE_BYTES)
}

#[tonic::async_trait]
impl writes_server::Writes for SubmitService {
    type SubmitStream = Frames;

    async fn submit(
        &self,
        request: Request<Streaming<SubmitInput>>,
    ) -> Result<Response<Frames>, Status> {
        let proof_lease = self
            .active
            .clone()
            .try_acquire_owned()
            .ok()
            .map(InputLease::new);
        let instance = self.instance.clone();
        let producer = self.producer;
        let lookup_timeout = self.lookup_timeout;
        let admission_timeout = self.admission_timeout;
        #[cfg(test)]
        let progress = self.progress.clone();
        let mut input = request.into_inner();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            let Some(proof_lease) = proof_lease else {
                yield rejected(SubmitOutcome::SubmitRefused);
                return;
            };
            let header = match proof_lease.next_message(&mut input).await.and_then(input_frame) {
                Ok(Some(Input::Header(header))) => header,
                Ok(_) => {
                    drop(proof_lease);
                    yield rejected(SubmitOutcome::InvalidEntry);
                    return;
                }
                Err(error) => { drop(proof_lease); Err(error)?; return; }
            };
            let (database, id, key) = match parse(&header) {
                Ok(parsed) => parsed,
                Err(outcome) => { drop(proof_lease); yield rejected(outcome); return; }
            };
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield frame(Output::Challenge(challenge.clone()));
            let proof = match proof_lease.next_message(&mut input).await.and_then(input_frame) {
                Ok(proof) => proof,
                Err(error) => { drop(proof_lease); Err(error)?; return; }
            };
            if !matches!(proof, Some(Input::Signature(sig)) if key.verify(&transcript(&header, &challenge), &sig).is_ok())
                || &database == instance.users_db_id()
            {
                drop(proof_lease);
                yield rejected(SubmitOutcome::SubmitDenied);
                return;
            }
            // Taking the permit checks the same deadline again after signature
            // verification. From here through admission it cannot expire.
            let permit = proof_lease.take()?;
            let entry = match receive_entry(
                &mut input, header.entry_bytes as usize, &database, &id,
                #[cfg(test)] progress,
            ).await {
                Ok(Ok(entry)) => entry,
                Ok(Err(outcome)) => { drop(permit); yield rejected(outcome); return; }
                Err(error) => { drop(permit); Err(error)?; return; }
            };
            drop(input);

            // The shared admission path stores before opening the database.
            // This endpoint is not a creation or bootstrap path.
            let rejection = if entry.root().is_none() {
                Some(SubmitOutcome::SubmitDenied)
            } else {
                match timeout(lookup_timeout, existing_database(&instance, &database)).await {
                    Ok(Ok(true)) => None,
                    Ok(Ok(false)) => Some(SubmitOutcome::SubmitDenied),
                    Ok(Err(_)) | Err(_) => Some(SubmitOutcome::SubmitLookupUnavailable),
                }
            };
            if let Some(outcome) = rejection {
                drop(entry);
                drop(permit);
                yield rejected(outcome);
                return;
            }

            // Before this point a reset drops staging. After a complete upload,
            // dropping the join handle (on reset or timeout) leaves admission
            // running with its slot through verification and write hooks.
            let admission = tokio::spawn(async move {
                let _permit = permit;
                admit_signed_entry(&instance, &database, entry).await
            });
            let verified = timeout(admission_timeout, admission)
                .await
                .map_err(|_| Status::deadline_exceeded("Timed out waiting for Entry admission"))?
                .map_err(|_| Status::internal("Entry admission task failed"))?
                .map_err(|err| {
                    tracing::debug!(error = %err.module(), "v1 Entry admission failed");
                    Status::internal("Entry admission did not complete")
                })?;
            if verified {
                yield frame(Output::End(SubmitEnd {
                    outcome: SubmitOutcome::SubmitVerified.into(),
                    receipt: Some(receipt(producer, header)),
                }));
            } else {
                yield rejected(SubmitOutcome::NotVerified);
            }
        })))
    }
}

async fn existing_database(instance: &Instance, database: &ID) -> crate::Result<bool> {
    let engine = instance.require_local_engine()?;
    match engine.get_verification_status(database).await {
        Ok(VerificationStatus::Verified) => Ok(engine.get(database).await?.is_root()),
        Ok(_) => Ok(false),
        Err(Error::Backend(err))
            if matches!(*err, BackendError::VerificationStatusNotFound { .. }) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

fn parse(header: &SubmitHeader) -> Result<(ID, ID, PublicKey), SubmitOutcome> {
    if header.revision != REVISION || !header.require.is_empty() {
        return Err(SubmitOutcome::SubmitUnsupported);
    }
    match header.entry_bytes as usize {
        0 => return Err(SubmitOutcome::InvalidEntry),
        n if n > SUBMIT_ENTRY_BYTES => return Err(SubmitOutcome::SubmitLimit),
        _ => {}
    }
    let database = wire::id(&header.database).map_err(|_| SubmitOutcome::InvalidEntry)?;
    let id = wire::id(&header.entry).map_err(|_| SubmitOutcome::InvalidEntry)?;
    let key = PublicKey::from_prefixed_string(&header.public_key)
        .map_err(|_| SubmitOutcome::SubmitDenied)?;
    if key.to_prefixed_string() != header.public_key {
        return Err(SubmitOutcome::SubmitDenied);
    }
    Ok((database, id, key))
}

fn transcript(header: &SubmitHeader, challenge: &Challenge) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/Writes/Submit\0".to_vec();
    bytes.extend_from_slice(&header.revision.to_be_bytes());
    bytes.extend_from_slice(&header.entry_bytes.to_be_bytes());
    for field in [
        challenge.producer.as_slice(),
        challenge.nonce.as_slice(),
        header.database.as_bytes(),
        header.entry.as_bytes(),
        header.public_key.as_bytes(),
    ] {
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

async fn next_input(
    input: &mut Streaming<SubmitInput>,
    deadline: Instant,
) -> Result<Option<Input>, Status> {
    let expired = || Status::deadline_exceeded("signed upload timed out");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let message = timeout_at(deadline, input.message()).await;
    // Tokio can return a ready message or EOF before checking its timer.
    if Instant::now() >= deadline {
        return Err(expired());
    }
    input_frame(message.map_err(|_| expired())??)
}

fn input_frame(message: Option<SubmitInput>) -> Result<Option<Input>, Status> {
    message
        .map(|m| {
            m.frame
                .ok_or_else(|| Status::invalid_argument("unknown submit frame"))
        })
        .transpose()
}

async fn receive_entry(
    input: &mut Streaming<SubmitInput>,
    length: usize,
    database: &ID,
    id: &ID,
    #[cfg(test)] progress: Option<mpsc::UnboundedSender<tests::Progress>>,
) -> Result<Result<Entry, SubmitOutcome>, Status> {
    let deadline = Instant::now() + UPLOAD_TIMEOUT;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(length).is_err() {
        return Ok(Err(SubmitOutcome::SubmitLimit));
    }
    loop {
        let chunk = match next_input(input, deadline).await? {
            Some(Input::Data(chunk)) => chunk,
            Some(Input::Finish(_)) => break,
            _ => return Ok(Err(SubmitOutcome::InvalidEntry)),
        };
        if chunk.len() > SUBMIT_CHUNK_BYTES || chunk.len() > length - bytes.len() {
            return Ok(Err(SubmitOutcome::SubmitLimit));
        }
        if chunk.is_empty() {
            return Ok(Err(SubmitOutcome::InvalidEntry));
        }
        bytes.extend_from_slice(&chunk);
    }
    #[cfg(test)]
    if let Some(tx) = &progress {
        tx.send(tests::Progress::Finish).unwrap();
    }
    if bytes.len() != length
        || next_input(input, deadline).await?.is_some()
        || &ID::from_dagcbor_bytes(&bytes) != id
    {
        return Ok(Err(SubmitOutcome::InvalidEntry));
    }
    #[cfg(test)]
    if let Some(tx) = &progress {
        tx.send(tests::Progress::CleanEnd).unwrap();
    }
    let decoded = serde_ipld_dagcbor::from_slice::<Entry>(&bytes);
    drop(bytes);
    let Ok(entry) = decoded else {
        return Ok(Err(SubmitOutcome::InvalidEntry));
    };
    if entry.validate().is_err()
        || entry.auth().signature.is_none()
        || entry.id_ref() != id
        || entry.root().as_ref().unwrap_or(id) != database
    {
        return Ok(Err(SubmitOutcome::InvalidEntry));
    }
    Ok(Ok(entry))
}

fn frame(frame: Output) -> SubmitFrame {
    SubmitFrame { frame: Some(frame) }
}

fn rejected(outcome: SubmitOutcome) -> SubmitFrame {
    frame(Output::End(SubmitEnd {
        outcome: outcome.into(),
        receipt: None,
    }))
}

fn receipt(producer: [u8; 16], header: SubmitHeader) -> SubmitReceipt {
    SubmitReceipt {
        producer: producer.to_vec(),
        database: header.database,
        entry: header.entry,
    }
}

// Tonic can buffer encoded messages past the input stream's EOF. Only the
// transport polling the encoded body to completion counts as local end of
// upload. This does not establish that the peer received it.
struct UploadBody {
    inner: Body,
    complete: Option<oneshot::Sender<()>>,
}

impl http_body::Body for UploadBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Status>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        match &frame {
            Poll::Ready(None) => {
                if let Some(complete) = self.complete.take() {
                    let _ = complete.send(());
                }
            }
            Poll::Ready(Some(Err(_))) => self.complete = None,
            _ => {}
        }
        frame
    }
}

pub(super) async fn send(
    channel: super::client::framing::CheckedChannel,
    producer: [u8; 16],
    chunk: usize,
    max: usize,
    key: &PrivateKey,
    database: &ID,
    entry: &Entry,
) -> Result<ID, CommitError> {
    if max == 0 || chunk == 0 {
        return Err(CommitError::Unsupported);
    }
    let bytes = entry
        .canonical_bytes()
        .map_err(|_| CommitError::InvalidEntry)?;
    if bytes.len() > max {
        return Err(CommitError::Limit);
    }
    let id = ID::from_dagcbor_bytes(&bytes);
    if entry.auth().signature.is_none() || entry.root().as_ref().unwrap_or(&id) != database {
        return Err(CommitError::InvalidEntry);
    }
    let header = SubmitHeader {
        revision: REVISION,
        database: database.to_string(),
        entry: id.to_string(),
        entry_bytes: bytes.len() as u32,
        public_key: key.public_key().to_prefixed_string(),
        require: Vec::new(),
    };
    let (send, recv) = mpsc::channel(1);
    send.try_send(input(Input::Header(header.clone())))
        .map_err(|_| CommitError::Incomplete)?;
    let stream = ReceiverStream::new(recv);
    #[cfg(test)]
    let stream = tests::gate_finish(stream);
    let (complete, mut outbound_end) = oneshot::channel();
    let mut complete = Some(complete);
    let channel = channel.map_request(move |request: http::Request<Body>| {
        request.map(|inner| {
            Body::new(UploadBody {
                inner,
                complete: complete.take(),
            })
        })
    });
    let mut rpc = writes_client::WritesClient::new(channel)
        .max_decoding_message_size(wire::MESSAGE_BYTES)
        .max_encoding_message_size(wire::MESSAGE_BYTES);
    let mut request = Request::new(stream);
    request.set_timeout(CALL_TIMEOUT);
    let deadline = Instant::now() + CALL_TIMEOUT;
    let response = timeout_at(deadline, rpc.submit(request))
        .await
        .map_err(|_| CommitError::Incomplete)?
        .map_err(|_| CommitError::Incomplete)?;
    // Tonic treats initial status as trailers-only. Submit requires a
    // challenge and a final status, so reject it before releasing proof.
    if response.metadata().contains_key("grpc-status") {
        return Err(CommitError::Incomplete);
    }
    let mut body = response.into_inner();
    let uncertain = || CommitError::Uncertain { entry: id.clone() };
    let (end, proof_released, uploaded) = match receive(&mut body, deadline)
        .await
        .map_err(|_| CommitError::Incomplete)?
    {
        Some(Output::Challenge(challenge))
            if challenge.producer.as_slice() == producer && challenge.nonce.len() == 32 =>
        {
            let proof = key.sign(&transcript(&header, &challenge));
            // The SDK future owns upload production, not the HTTP/2 driver.
            // Dropping it closes input without emitting any unsent Finish.
            let (reply, uploaded) = tokio::select! {
                biased;
                result = upload(send, proof, bytes, chunk) => {
                    result.map_err(|_| uncertain())?;
                    let reply = receive(&mut body, deadline).await;
                    // Never let progress during trailer validation rescue an early End.
                    (reply, outbound_end.try_recv().is_ok())
                }
                reply = receive(&mut body, deadline) => (reply, false),
            };
            match reply {
                Ok(Some(Output::End(end))) => (end, true, uploaded),
                _ => return Err(uncertain()),
            }
        }
        Some(Output::End(end)) => {
            // End the request even when the peer refuses before the proof.
            drop(send);
            (end, false, false)
        }
        _ => return Err(CommitError::Incomplete),
    };
    let incomplete = || {
        if proof_released {
            uncertain()
        } else {
            CommitError::Incomplete
        }
    };
    // A terminal followed by reset or extra frames is not an acknowledgment.
    if !matches!(receive(&mut body, deadline).await, Ok(None)) {
        return Err(incomplete());
    }
    if let Some(ack) = end.receipt {
        if uploaded
            && end.outcome == i32::from(SubmitOutcome::SubmitVerified)
            && ack == receipt(producer, header)
        {
            return Ok(id);
        }
        return Err(incomplete());
    }
    Err(match SubmitOutcome::try_from(end.outcome) {
        Ok(SubmitOutcome::SubmitUnsupported) if !proof_released => CommitError::Unsupported,
        Ok(SubmitOutcome::SubmitRefused) if !proof_released => CommitError::Refused,
        Ok(SubmitOutcome::SubmitLookupUnavailable) if uploaded => CommitError::Refused,
        Ok(SubmitOutcome::SubmitDenied) => CommitError::Denied,
        Ok(SubmitOutcome::InvalidEntry) => CommitError::InvalidEntry,
        Ok(SubmitOutcome::SubmitLimit) => CommitError::Limit,
        Ok(SubmitOutcome::NotVerified) if uploaded => CommitError::NotVerified { entry: id },
        _ => incomplete(),
    })
}

fn input(frame: Input) -> SubmitInput {
    SubmitInput { frame: Some(frame) }
}

async fn upload(
    send: mpsc::Sender<SubmitInput>,
    proof: Vec<u8>,
    bytes: Vec<u8>,
    chunk: usize,
) -> Result<(), mpsc::error::SendError<SubmitInput>> {
    send.send(input(Input::Signature(proof))).await?;
    for piece in bytes.chunks(chunk) {
        // An in-flight chunk must not retain the whole encoding.
        send.send(input(Input::Data(Bytes::copy_from_slice(piece))))
            .await?;
    }
    send.send(input(Input::Finish(SubmitFinish {}))).await?;
    drop(send);
    Ok(())
}

async fn receive(
    body: &mut Streaming<SubmitFrame>,
    deadline: Instant,
) -> Result<Option<Output>, Status> {
    timeout_at(deadline, body.message())
        .await
        .map_err(|_| Status::deadline_exceeded("signed submission timed out"))??
        .map(|m| {
            m.frame
                .ok_or_else(|| Status::invalid_argument("unknown submit reply frame"))
        })
        .transpose()
}

#[cfg(test)]
mod tests;
