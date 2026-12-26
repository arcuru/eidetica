use std::pin::Pin;

use futures_util::Stream;
use prost::Message;
use tokio::time::{Instant, timeout_at};
use tonic::{Response, Status, Streaming};

use crate::{
    Error, Instance,
    account::AccountError,
    auth::generate_challenge,
    instance::wanted_blobs::{BlobAccess, normalize_wanted},
    service::server::WantedLogin,
};

use super::super::wire::*;
use super::{InputLease, Method, ReadService, WORK_TIMEOUT, proof_timed_out};
use WantedFailure as Failure;
use wanted_frame::Frame;
use wanted_input::Frame as Input;

pub(super) type WantedFrames = Pin<Box<dyn Stream<Item = Result<WantedFrame, Status>> + Send>>;

// CIDv1/DAG-CBOR use one byte each, a multihash code uses at most ten,
// and Cid<64> permits at most one length byte plus 64 digest bytes.
// The 77 bytes need at most 124 base32 characters plus the prefix.
const MAX_DATABASE_CID_BYTES: usize = 125;

fn frame(frame: Frame) -> WantedFrame {
    WantedFrame { frame: Some(frame) }
}

fn refused(failure: Failure) -> Response<WantedFrames> {
    Response::new(Box::pin(futures_util::stream::once(async move {
        Ok(frame(Frame::Failure(failure.into())))
    })))
}

impl ReadService {
    pub(super) fn wanted_call(
        &self,
        method: Method,
        mut input: Streaming<WantedInput>,
    ) -> Response<WantedFrames> {
        if !self.wanted_blobs {
            return refused(Failure::WantedUnsupported);
        }
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            return refused(Failure::WantedLimit);
        };
        let instance = self.instance.clone();
        let producer = self.producer;
        let query_lease = InputLease::new(permit);
        Response::new(Box::pin(async_stream::try_stream! {
            let query = match query_lease.next_input(&mut input, |m| m.frame).await? {
                Some(Input::Query(query)) => query,
                _ => Err(Status::invalid_argument("expected wanted query"))?,
            };
            if query.revision != REVISION {
                yield frame(Frame::Failure(Failure::WantedUnsupported.into()));
                return;
            }
            let lookup = timeout_at(query_lease.deadline, WantedLogin::lookup(&instance, &query.username)).await;
            query_lease.check_deadline()?;
            let login = match lookup.map_err(|_| proof_timed_out())? {
                Ok(login) => login,
                Err(error) if login_denied(&error) => {
                    yield frame(Frame::Failure(Failure::WantedDenied.into()));
                    return;
                }
                Err(error) => Err(wanted_internal(error))?,
            };
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            let transcript = query.transcript(method, &challenge, &login.account, &login.root);
            let proof_lease = InputLease::new(query_lease.take()?);
            yield frame(Frame::Challenge(challenge));
            let signature = match proof_lease.next_input(&mut input, |m| m.frame).await? {
                Some(Input::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected wanted proof"))?,
            };
            if proof_lease.next_input(&mut input, |m| m.frame).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            let _permit = proof_lease.take()?;
            let work = apply(&instance, method, query, login, transcript, signature);
            // A timeout after dispatch is ambiguous, never a refusal or an invitation to retry.
            let result = timeout_at(Instant::now() + WORK_TIMEOUT, work).await
                .map_err(|_| Status::deadline_exceeded("wanted operation incomplete"))??;
            yield result;
        }))
    }
}

async fn apply(
    instance: &Instance,
    method: Method,
    query: WantedQuery,
    login: WantedLogin,
    transcript: Vec<u8>,
    signature: Vec<u8>,
) -> Result<WantedFrame, Status> {
    let invalid = || frame(Frame::Failure(Failure::WantedInvalid.into()));
    if query.database.len() > MAX_DATABASE_CID_BYTES {
        return Ok(invalid());
    }
    let Ok(database) = id(&query.database) else {
        return Ok(invalid());
    };
    let wanted = match method {
        Method::Read if !query.cids.is_empty() => return Ok(invalid()),
        Method::Read => None,
        Method::Replace => {
            let Ok(cids) = blob_ids(&query.cids) else {
                return Ok(invalid());
            };
            let Ok(set) = normalize_wanted(cids) else {
                return Ok(invalid());
            };
            Some(set)
        }
    };
    let (owner, proven) = match login.prove(&query.login_id, transcript, &signature) {
        Ok(principal) => principal,
        Err(error) if login_denied(&error) => {
            return Ok(frame(Frame::Failure(Failure::WantedDenied.into())));
        }
        Err(error) => return Err(wanted_internal(error)),
    };
    let validate = login.revalidate(instance);
    let result = match wanted {
        Some(set) => instance
            .set_wanted_blobs_local_checked(
                &owner,
                &database,
                set,
                BlobAccess::Session {
                    proven: &proven,
                    expected: None,
                },
                validate,
            )
            .await
            .map(|()| Vec::new()),
        None => {
            instance
                .wanted_blobs_local_checked(&owner, &database, validate)
                .await
        }
    };
    let cids = match result {
        Ok(cids) => cids,
        Err(Error::Account(e)) if matches!(e.as_ref(), AccountError::DatabaseNotTracked { .. }) => {
            return Ok(frame(Frame::Failure(Failure::WantedNotTracked.into())));
        }
        Err(error) if login_denied(&error) => {
            return Ok(frame(Frame::Failure(Failure::WantedDenied.into())));
        }
        Err(error) => return Err(wanted_internal(error)),
    };
    let reply = frame(Frame::Complete(WantedSet {
        cids: cids.iter().map(ToString::to_string).collect(),
    }));
    if reply.encoded_len() > MESSAGE_BYTES {
        return Ok(frame(Frame::Failure(Failure::WantedLimit.into())));
    }
    Ok(reply)
}

fn login_denied(error: &Error) -> bool {
    match error {
        Error::Auth(_) => true,
        Error::Account(e) => matches!(
            e.as_ref(),
            AccountError::AccountNotFound { .. }
                | AccountError::AccountDisabled { .. }
                | AccountError::InsufficientPermissions
        ),
        _ => false,
    }
}

fn wanted_internal(error: Error) -> Status {
    tracing::debug!(error = %error.module(), "v1 wanted operation failed");
    Status::internal("wanted operation failed")
}
