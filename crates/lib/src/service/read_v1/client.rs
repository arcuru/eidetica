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
    AccountSession, ID, PrivateKey,
    blob::{MAX_WANTED_BLOBS, WantedBlobStatus},
    database::DatabaseKey,
    instance::wanted_blobs::validate_status_cids,
    state::{ReadContext, ReadScope},
};

use super::{
    ReadError, Source,
    wanted::Method,
    wire::{
        self, Challenge, End, Outcome, Plan, ReadFrame, ReadInput, read_frame, read_input,
        reads_client::ReadsClient,
    },
};

pub(super) mod framing;

const CALL_TIMEOUT: Duration = Duration::from_secs(35);
const STREAM_WINDOW: u32 = wire::MESSAGE_BYTES as u32;

/// Client of a v1 Unix endpoint. No login, credential bundle or
/// signer is stored in the connection. Each RPC proves its supplied key.
#[derive(Clone)]
pub struct ReadClient {
    rpc: ReadsClient<framing::CheckedChannel>,
    producer: [u8; 16],
    blob_status: bool,
    wanted_blobs: bool,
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
            blob_status: capabilities.blob_status,
            wanted_blobs: capabilities.wanted_blobs,
        })
    }

    /// Replace this login's entire durable wanted set. An empty set releases
    /// its pins. Success does not mean bytes are present. If the result is
    /// missing or invalid, read back before deciding whether to retry. A
    /// nonempty set requires the recorded login root to also be the live
    /// tracked signer with current Read. The request must fit one 128 KiB
    /// message; replacement cannot be chunked.
    pub async fn set_wanted_blobs(
        &self,
        login: &AccountSession,
        database: &ID,
        cids: &[ID],
    ) -> Result<(), ReadError> {
        self.wanted_call(Method::Replace, login, database, cids)
            .await?;
        Ok(())
    }

    /// Read this login's durable wanted set, empty if untracked. Requires a
    /// fresh proof from an unlocked registered session, even for empty sets.
    pub async fn wanted_blobs(
        &self,
        login: &AccountSession,
        database: &ID,
    ) -> Result<Vec<ID>, ReadError> {
        self.wanted_call(Method::Read, login, database, &[]).await
    }

    async fn wanted_call(
        &self,
        method: Method,
        login: &AccountSession,
        database: &ID,
        cids: &[ID],
    ) -> Result<Vec<ID>, ReadError> {
        use prost::Message;
        use wire::{
            WantedFailure as Failure, WantedInput, WantedQuery, wanted_frame::Frame,
            wanted_input::Frame as Input,
        };

        if !self.wanted_blobs {
            return Err(ReadError::Unsupported);
        }
        let info = login.account_info().ok_or(ReadError::Denied)?;
        let root = &info.credentials.root_key_id;
        let key = login.get_signing_key(root).map_err(|_| ReadError::Denied)?;
        if cids.len() > MAX_WANTED_BLOBS {
            return Err(ReadError::LocalLimit);
        }
        validate_status_cids(cids).map_err(|_| ReadError::InvalidData("invalid blob CID"))?;
        let query = WantedQuery {
            revision: wire::REVISION,
            username: login.username().to_owned(),
            login_id: login.login_id().to_owned(),
            database: database.to_string(),
            cids: cids.iter().map(ToString::to_string).collect(),
        };
        wire::id(&query.database)?;
        let first = WantedInput {
            frame: Some(Input::Query(query.clone())),
        };
        if first.encoded_len() > wire::MESSAGE_BYTES {
            return Err(ReadError::LocalLimit);
        }
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (send, recv) = mpsc::channel(1);
        send.try_send(first).map_err(|_| ReadError::Incomplete)?;
        let mut request = tonic::Request::new(ReceiverStream::new(recv));
        request.set_timeout(CALL_TIMEOUT);
        let mut rpc = self.rpc.clone();
        let mut body = timeout_at(deadline, async {
            match method {
                Method::Read => rpc.wanted_blobs(request).await,
                Method::Replace => rpc.set_wanted_blobs(request).await,
            }
        })
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?
        .into_inner();
        let terminal = match receive_frame(&mut body, deadline, |m| m.frame).await? {
            Some(Frame::Challenge(challenge)) => {
                self.check_challenge(&challenge)?;
                let signature =
                    key.sign(&query.transcript(method, &challenge, login.account().id(), root));
                timeout_at(
                    deadline,
                    send.send(WantedInput {
                        frame: Some(Input::Signature(signature)),
                    }),
                )
                .await
                .map_err(|_| ReadError::Incomplete)?
                .map_err(|_| ReadError::Incomplete)?;
                drop(send);
                receive_frame(&mut body, deadline, |m| m.frame).await?
            }
            Some(Frame::Failure(code)) => {
                drop(send);
                Some(Frame::Failure(code))
            }
            _ => return Err(ReadError::Incomplete),
        };
        if receive_frame(&mut body, deadline, |m| m.frame)
            .await?
            .is_some()
        {
            return Err(ReadError::InvalidData("frame after wanted terminal"));
        }
        match terminal {
            Some(Frame::Complete(set)) => {
                let ids = wire::blob_ids(&set.cids)?;
                if (method == Method::Replace && !ids.is_empty())
                    || ids.windows(2).any(|w| w[0] >= w[1])
                {
                    return Err(ReadError::InvalidData("invalid wanted result"));
                }
                Ok(ids)
            }
            Some(Frame::Failure(code)) => Err(match Failure::try_from(code) {
                Ok(Failure::WantedUnsupported) => ReadError::Unsupported,
                Ok(Failure::WantedLimit) => ReadError::Limit,
                Ok(Failure::WantedDenied) => ReadError::Denied,
                Ok(Failure::WantedNotTracked) => ReadError::NotTracked,
                _ => ReadError::InvalidData("invalid wanted operation"),
            }),
            _ => Err(ReadError::Incomplete),
        }
    }

    /// Observe the local status of explicitly named blobs, in request order
    /// (including duplicates). A whole blob is available only after verified
    /// publication. Pending fetch outcomes are not proof of global absence.
    ///
    /// Requires the negotiated capability and proves possession of `key` for
    /// each bounded batch, even for an empty list. The key need not belong to
    /// a login or database. Larger lists use sequential batches, not an atomic
    /// snapshot. This never fetches, retains, or reports database readiness.
    pub async fn blob_status(
        &self,
        key: &PrivateKey,
        cids: &[ID],
    ) -> Result<Vec<WantedBlobStatus>, ReadError> {
        if !self.blob_status {
            return Err(ReadError::Unsupported);
        }
        if cids.len() > MAX_WANTED_BLOBS {
            return Err(ReadError::LocalLimit);
        }
        validate_status_cids(cids).map_err(|_| ReadError::InvalidData("invalid blob CID"))?;
        let mut statuses = Vec::with_capacity(cids.len());
        if cids.is_empty() {
            return self.blob_status_batch(key, cids).await;
        }
        for batch in cids.chunks(wire::BLOB_STATUS_BATCH) {
            statuses.extend(self.blob_status_batch(key, batch).await?);
        }
        Ok(statuses)
    }

    /// Poll until every member of this fixed list is reported available as a
    /// whole blob. Start at 200ms between polls, backing off to at most 5s.
    /// This does not follow a registration's changing wanted set and does not
    /// run fetches. Cancelling this wait releases no durable wants. The wait
    /// has no overall deadline; use a timeout if needed. A status query error
    /// ends the wait without retrying. If the connection is lost, reconnect
    /// and call again with the same key and list to resume observing it.
    pub async fn wait_for_blobs(&self, key: &PrivateKey, cids: &[ID]) -> Result<(), ReadError> {
        let mut delay = Duration::from_millis(200);
        loop {
            if self
                .blob_status(key, cids)
                .await?
                .iter()
                .all(WantedBlobStatus::is_available)
            {
                return Ok(());
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(5));
        }
    }

    async fn blob_status_batch(
        &self,
        key: &PrivateKey,
        cids: &[ID],
    ) -> Result<Vec<WantedBlobStatus>, ReadError> {
        use wire::{BlobStatusInput, blob_status_end::Result as Terminal};
        use wire::{blob_status_frame::Frame, blob_status_input::Frame as Input};
        let query = wire::BlobStatusQuery {
            revision: wire::REVISION,
            public_key: key.public_key().to_prefixed_string(),
            cids: cids.iter().map(ToString::to_string).collect(),
        };
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (send, recv) = mpsc::channel(1);
        send.try_send(BlobStatusInput {
            frame: Some(Input::Query(query.clone())),
        })
        .map_err(|_| ReadError::Incomplete)?;
        let mut request = tonic::Request::new(ReceiverStream::new(recv));
        request.set_timeout(CALL_TIMEOUT);
        let mut body = timeout_at(deadline, self.rpc.clone().blob_status(request))
            .await
            .map_err(|_| ReadError::Incomplete)?
            .map_err(|_| ReadError::Incomplete)?
            .into_inner();
        let (end, challenged) = match receive_frame(&mut body, deadline, |m| m.frame).await? {
            Some(Frame::Challenge(challenge)) => {
                self.check_challenge(&challenge)?;
                let signature = key.sign(&query.transcript(&challenge));
                timeout_at(
                    deadline,
                    send.send(BlobStatusInput {
                        frame: Some(Input::Signature(signature)),
                    }),
                )
                .await
                .map_err(|_| ReadError::Incomplete)?
                .map_err(|_| ReadError::Incomplete)?;
                drop(send);
                match receive_frame(&mut body, deadline, |m| m.frame).await? {
                    Some(Frame::End(end)) => (end, true),
                    _ => return Err(ReadError::Incomplete),
                }
            }
            Some(Frame::End(end)) => {
                drop(send);
                (end, false)
            }
            None => return Err(ReadError::Incomplete),
        };
        if receive_frame(&mut body, deadline, |m| m.frame)
            .await?
            .is_some()
        {
            return Err(ReadError::InvalidData("frame after blob status terminal"));
        }
        match end.result {
            Some(Terminal::Complete(rows)) if challenged => rows.into_statuses(cids),
            Some(Terminal::Failure(failure)) => {
                use wire::BlobStatusFailure as Failure;
                Err(match Failure::try_from(failure) {
                    Ok(Failure::BlobStatusUnsupported) => ReadError::Unsupported,
                    Ok(Failure::BlobStatusDenied) => ReadError::Denied,
                    Ok(Failure::BlobStatusLimit) => ReadError::Limit,
                    _ => ReadError::InvalidData("unknown blob status failure"),
                })
            }
            _ => Err(ReadError::InvalidData("invalid blob status terminal")),
        }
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

    fn check_challenge(&self, challenge: &Challenge) -> Result<(), ReadError> {
        if challenge.producer.as_slice() != self.producer || challenge.nonce.len() != 32 {
            return Err(ReadError::InvalidData("unrecognized producer or challenge"));
        }
        Ok(())
    }
}

async fn receive(
    body: &mut Streaming<ReadFrame>,
    deadline: Instant,
) -> Result<Option<read_frame::Frame>, ReadError> {
    receive_frame(body, deadline, |m| m.frame).await
}

async fn receive_frame<T: Send + 'static, F>(
    body: &mut Streaming<T>,
    deadline: Instant,
    frame: impl FnOnce(T) -> Option<F>,
) -> Result<Option<F>, ReadError> {
    timeout_at(deadline, body.message())
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|_| ReadError::Incomplete)?
        .map(|m| frame(m).ok_or(ReadError::InvalidData("unknown frame")))
        .transpose()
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
