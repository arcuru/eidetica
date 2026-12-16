use std::{io, path::Path, time::Duration};

use hyper_util::rt::TokioIo;
use tokio::{
    net::UnixStream,
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Streaming,
    transport::{Channel, Endpoint},
};

use crate::{
    ID, PrivateKey,
    backend::InstanceMetadata,
    database::DatabaseKey,
    state::{ReadContext, ReadScope},
    sync::{BootstrapRequest, DatabaseTicket},
};

use super::{
    AccessDecisionError, JoinTicketError, JoinTicketOptions, ReadError, Source,
    wire::{
        self, Challenge, End, Outcome, Plan, ReadFrame, ReadInput, read_frame, read_input,
        reads_client::ReadsClient,
    },
};

const CALL_TIMEOUT: Duration = Duration::from_secs(35);
const STREAM_WINDOW: u32 = wire::MESSAGE_BYTES as u32;

/// Client of the opt-in v1 Unix endpoint. No login, credential bundle or
/// signer is stored in the connection. Protected calls prove their supplied key.
#[derive(Clone)]
pub struct ReadClient {
    rpc: ReadsClient<Channel>,
    admin: wire::local_admin_client::LocalAdminClient<Channel>,
    enrollment: Option<wire::enrollment_client::EnrollmentClient<Channel>>,
    access: wire::access_requests_client::AccessRequestsClient<Channel>,
    locators: wire::ticket_locators_client::TicketLocatorsClient<Channel>,
    joins: wire::ticket_joins_client::TicketJoinsClient<Channel>,
    producer: [u8; 16],
    instance_metadata: bool,
    list_local_accounts: bool,
    list_pending_access_requests: bool,
    decide_access_requests: bool,
    create_ticket: bool,
    join_ticket: bool,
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
        let admin = super::local_admin::client(channel.clone());
        let enrollment = wire::enrollment_client::EnrollmentClient::new(channel.clone())
            .max_encoding_message_size(super::enrollment::INPUT_BYTES)
            .max_decoding_message_size(super::enrollment::OUTPUT_BYTES);
        let access = super::access_requests::client(channel.clone());
        let locators = super::ticket_locator::client(channel.clone());
        let joins = super::ticket_join::client(channel.clone());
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
            admin,
            access,
            locators,
            joins,
            producer,
            instance_metadata: capabilities.instance_metadata,
            list_local_accounts: capabilities.list_local_accounts,
            enrollment: capabilities.register_local_account.then_some(enrollment),
            list_pending_access_requests: capabilities.list_pending_access_requests,
            decide_access_requests: capabilities.decide_access_requests,
            create_ticket: capabilities.create_ticket,
            join_ticket: capabilities.join_ticket,
        })
    }

    /// Join through the opted-in local daemon. The requesting key stays here.
    /// Preparation can register peers before the final exchange; a lost result
    /// after final proof submission is uncertain, not a reason to retry.
    pub async fn join_ticket(
        &self,
        ticket: &DatabaseTicket,
        key: &PrivateKey,
        options: JoinTicketOptions<'_>,
    ) -> Result<(), JoinTicketError> {
        if !self.join_ticket {
            return Err(JoinTicketError::Unsupported);
        }
        super::ticket_join::join(self.joins.clone(), self.producer, ticket, key, options).await
    }

    /// Get a point-in-time locator for a known database root with a caller-held
    /// key that currently has Read. Requires daemon-side Sync. No login, grant,
    /// sharing change, peer enrollment, or legacy fallback.
    /// Unlike [`crate::Database::ticket`], this is not an owner-sharing check.
    pub async fn create_ticket(
        &self,
        target: &ID,
        key: &PrivateKey,
    ) -> Result<DatabaseTicket, ReadError> {
        if !self.create_ticket {
            return Err(ReadError::Unsupported);
        }
        super::ticket_locator::create(self.locators.clone(), self.producer, target, key).await
    }

    /// Seal one active direct Account key locally and register a new login name.
    /// Returns only the daemon-issued login UUID. An incomplete result may mean
    /// the insert committed; do not retry automatically. No session is created.
    pub async fn register_local_account(
        &self,
        admin: &PrivateKey,
        account: &ID,
        installation: &PrivateKey,
        login: crate::NewAccount,
    ) -> Result<String, ReadError> {
        let rpc = self.enrollment.clone().ok_or(ReadError::Unsupported)?;
        super::enrollment::register(rpc, self.producer, admin, account, installation, login).await
    }

    /// List installation-local login names using a caller-held `_users` Admin key.
    /// Returns names only after explicit completion and clean trailers. Does not
    /// log in, grant database access, or fall back to the legacy service.
    pub async fn list_local_accounts(&self, key: &PrivateKey) -> Result<Vec<String>, ReadError> {
        if !self.list_local_accounts {
            return Err(ReadError::Unsupported);
        }
        super::local_admin::list(self.admin.clone(), self.producer, key).await
    }

    /// List one target's pending access requests with a caller-held current Admin key.
    /// Requires daemon-side Sync. No login, grant, decision or legacy fallback.
    /// Returns the full native result only after clean completion.
    pub async fn list_pending_access_requests(
        &self,
        target: &ID,
        key: &PrivateKey,
    ) -> Result<Vec<(String, BootstrapRequest)>, ReadError> {
        if !self.list_pending_access_requests {
            return Err(ReadError::Unsupported);
        }
        super::access_requests::list(self.access.clone(), self.producer, target, key).await
    }

    /// Record approval with a caller-held current target Admin key. Requires
    /// sufficient existing access (a direct grant for direct membership).
    /// Does not grant access. A repeat acknowledges history, not live membership.
    /// On uncertain completion inspect request status before taking further action.
    pub async fn complete_access_request(
        &self,
        target: &ID,
        request_id: &str,
        key: &PrivateKey,
    ) -> Result<(), AccessDecisionError> {
        self.decide_access_request(target, request_id, key, wire::AccessDecision::Complete)
            .await
    }

    /// Record a terminal rejection with a caller-held current target Admin key.
    /// Does not alter target Auth. No login, retries or legacy fallback.
    /// On uncertain completion inspect request status before taking further action.
    pub async fn reject_access_request(
        &self,
        target: &ID,
        request_id: &str,
        key: &PrivateKey,
    ) -> Result<(), AccessDecisionError> {
        self.decide_access_request(target, request_id, key, wire::AccessDecision::Reject)
            .await
    }

    async fn decide_access_request(
        &self,
        target: &ID,
        request_id: &str,
        key: &PrivateKey,
        decision: wire::AccessDecision,
    ) -> Result<(), AccessDecisionError> {
        if !self.decide_access_requests {
            return Err(AccessDecisionError::Unsupported);
        }
        super::access_requests::decisions::decide(
            self.access.clone(),
            self.producer,
            target,
            request_id,
            key,
            decision,
        )
        .await
    }

    /// Read public metadata from the pinned serving incarnation without login.
    /// `None` means the native getter reported absence; disabled or failed calls
    /// return an error and do not retry or fall back to the legacy service.
    pub async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>, ReadError> {
        use wire::instance_metadata_reply::Result as MetadataResult;

        if !self.instance_metadata {
            return Err(ReadError::Unsupported);
        }
        let mut request = tonic::Request::new(wire::InstanceMetadataRequest {
            revision: wire::REVISION,
            producer: self.producer.to_vec(),
        });
        request.set_timeout(wire::METADATA_TIMEOUT);
        let mut rpc = self.rpc.clone();
        let reply = timeout_at(
            Instant::now() + wire::METADATA_TIMEOUT,
            rpc.get_instance_metadata(request),
        )
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(|status| match status.code() {
            tonic::Code::Unimplemented => ReadError::Unsupported,
            tonic::Code::FailedPrecondition => {
                ReadError::InvalidData("unrecognized metadata producer")
            }
            tonic::Code::ResourceExhausted => ReadError::Limit,
            _ => ReadError::Incomplete,
        })?
        .into_inner();
        if reply.revision != wire::REVISION || reply.producer.as_slice() != self.producer {
            return Err(ReadError::InvalidData(
                "metadata reply does not match request",
            ));
        }
        match reply.result {
            Some(MetadataResult::Metadata(value)) => Ok(Some(value.try_into()?)),
            Some(MetadataResult::Absent(_)) => Ok(None),
            None => Err(ReadError::InvalidData("missing metadata result")),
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
        let plan = Plan::parse(query.clone())?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (send, recv) = mpsc::channel(1);
        send.try_send(ReadInput {
            frame: Some(read_input::Frame::Query(query)),
        })
        .map_err(|_| ReadError::Incomplete)?;
        let mut rpc = self.rpc.clone();
        let mut request = tonic::Request::new(ReceiverStream::new(recv));
        request.set_timeout(CALL_TIMEOUT);
        let mut body = timeout_at(deadline, rpc.read(request))
            .await
            .map_err(|_| ReadError::Incomplete)?
            .map_err(|_| ReadError::Incomplete)?
            .into_inner();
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
        let at = wire::cut(start.at.as_ref())?;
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
