use std::{path::Path, time::Duration};

use futures_util::{Stream, TryStreamExt};
use prost::Message;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Status, Streaming,
    transport::{Channel, Endpoint},
};
use zeroize::Zeroizing;

use crate::service::read_v1::wire::{self, local_command::Operation, local_result::Value, *};
use crate::{
    ID, account::AccountInfo, auth::crypto::PrivateKey, backend::InstanceMetadata,
    database::DatabaseKey, sync::BootstrapRequest,
};

use super::{LocalCapabilities, transcript};

const CALL_TIMEOUT: Duration = Duration::from_secs(45);

/// Explicit SDK for the optional v1 local commands. Does not fall back to the
/// legacy listener or retain a password or connection-wide authenticated state.
#[derive(Clone)]
pub struct LocalClient {
    rpc: local_client::LocalClient<Channel>,
    producer: [u8; 16],
    capabilities: LocalCapabilities,
}

/// A specific registered login, authenticated by both password and root-key
/// proof. This is not a bearer token, an Account-wide grant or an AccountSession.
pub struct LocalLogin {
    selector: LoginSelector,
    account_id: ID,
    signer: PrivateKey,
}

impl LocalLogin {
    /// Installation-local record identity, not the Account locator.
    pub fn login_id(&self) -> &str {
        &self.selector.login_id
    }

    /// Account locator authenticated by the encrypted anchor.
    pub fn account_id(&self) -> &ID {
        &self.account_id
    }

    /// The caller-unlocked login key. Ordinary database Auth still applies.
    pub fn signing_key(&self) -> &PrivateKey {
        &self.signer
    }
}

impl LocalClient {
    /// Connect to the same Unix endpoint as `ReadClient` and pin its incarnation.
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, Status> {
        let path = path
            .as_ref()
            .to_str()
            .ok_or_else(|| Status::invalid_argument("non-UTF-8 socket path"))?;
        let channel = Endpoint::from_shared(format!("unix:{path}"))
            .map_err(|_| Status::invalid_argument("invalid Unix socket path"))?
            .connect_timeout(Duration::from_secs(3))
            .connect()
            .await
            .map_err(|_| Status::unavailable("cannot connect to local service"))?;
        let mut rpc = local_client::LocalClient::new(channel)
            .max_decoding_message_size(MESSAGE_BYTES)
            .max_encoding_message_size(MESSAGE_BYTES);
        let advertised = timeout_at(
            Instant::now() + CALL_TIMEOUT,
            rpc.get_local_capabilities(LocalCapabilityRequest {}),
        )
        .await
        .map_err(|_| deadline_error())??
        .into_inner();
        if advertised.revision != REVISION {
            return Err(Status::unimplemented("unsupported local service revision"));
        }
        let producer = advertised
            .producer
            .try_into()
            .map_err(|_| invalid_reply())?;
        Ok(Self {
            rpc,
            producer,
            capabilities: LocalCapabilities {
                password_gated_credentials: advertised.password_gated_credentials,
                administration: advertised.administration,
            },
        })
    }

    /// Advertised commands, not a grant to use them.
    pub fn capabilities(&self) -> LocalCapabilities {
        self.capabilities
    }

    /// Ask the local daemon to check the password before releasing the
    /// encrypted root anchor. Unlock and prove the root key on this call.
    pub async fn login(&self, username: &str, password: &str) -> Result<LocalLogin, Status> {
        let mut call = self
            .start(
                Operation::OpenLogin(OpenLogin {
                    username: username.to_owned(),
                }),
                String::new(),
            )
            .await?;
        let challenge = call.challenge(self.producer).await?;
        call.send(local_input::Frame::LoginPassword(LoginPassword {
            value: password.as_bytes().to_vec(),
        }))
        .await?;
        let Some(local_output::Frame::Login(anchor)) = call.next().await? else {
            return Err(invalid_reply());
        };
        let info: AccountInfo =
            serde_json::from_slice(&anchor.account_info).map_err(|_| invalid_reply())?;
        if info.username != username || uuid::Uuid::parse_str(&anchor.login_id).is_err() {
            return Err(invalid_reply());
        }
        let password = Zeroizing::new(password.to_owned());
        let (signer, account_id) = timeout_at(
            call.deadline,
            tokio::task::spawn_blocking(move || {
                let signer = info
                    .credentials
                    .unlock(&info.account_id, &password)
                    .and_then(|owner| owner.signer(&info.credentials.root_key_id))
                    .map_err(|_| Status::permission_denied("could not unlock local login"))?;
                Ok::<_, Status>((signer, info.account_id))
            }),
        )
        .await
        .map_err(|_| deadline_error())?
        .map_err(|_| Status::internal("local login unlock failed"))??;
        call.prove(&signer, &challenge, None).await?;
        done(call.result().await?)?;
        Ok(LocalLogin {
            selector: LoginSelector {
                username: username.to_owned(),
                login_id: anchor.login_id,
            },
            account_id,
            signer,
        })
    }

    /// Read precisely this login's native serialized record, if present.
    /// The daemon checks the password again before returning any credential copy.
    pub async fn read_login_state(
        &self,
        login: &LocalLogin,
        password: &str,
    ) -> Result<Option<Vec<u8>>, Status> {
        match self
            .proven(
                Operation::ReadLoginState(login.selector.clone()),
                &login.signer,
                Some(password),
            )
            .await?
        {
            Value::LoginState(state) => Ok(state.record),
            _ => Err(invalid_reply()),
        }
    }

    /// Compare/exchange the exact observed native record (including absence).
    /// Does not retry, perform password rotation, or write to any other login.
    /// An interrupted call can have committed; reconcile by reading the record.
    pub async fn exchange_login_state(
        &self,
        login: &LocalLogin,
        password: &str,
        expected: Option<&[u8]>,
        value: &[u8],
    ) -> Result<bool, Status> {
        let op = Operation::ExchangeLoginState(ExchangeLoginState {
            login: Some(login.selector.clone()),
            expected: expected.map(<[u8]>::to_vec),
            value: value.to_vec(),
        });
        match self.proven(op, &login.signer, Some(password)).await? {
            Value::Exchanged(exchanged) => Ok(exchanged),
            _ => Err(invalid_reply()),
        }
    }

    /// Register an already prepared encrypted login record as `_users` Admin.
    /// This does not create an Account, grant Auth, or accept private signing keys.
    pub async fn register_login(
        &self,
        admin: &PrivateKey,
        info: &AccountInfo,
    ) -> Result<String, Status> {
        let account_info = serde_json::to_vec(info)
            .map_err(|_| Status::invalid_argument("invalid login record"))?;
        match self
            .proven(
                Operation::RegisterLogin(RegisterLogin { account_info }),
                admin,
                None,
            )
            .await?
        {
            Value::RegisteredLoginId(id) if uuid::Uuid::parse_str(&id).is_ok() => Ok(id),
            _ => Err(invalid_reply()),
        }
    }

    /// Collect the stream of local login names to its successful terminal.
    pub async fn list_logins(&self, admin: &PrivateKey) -> Result<Vec<String>, Status> {
        self.stream_logins(admin).await?.try_collect().await
    }

    /// Stream only login names as `_users` Admin. Exhaust the stream to
    /// distinguish a complete listing from a partial or refused one.
    pub async fn stream_logins(
        &self,
        admin: &PrivateKey,
    ) -> Result<impl Stream<Item = Result<String, Status>> + use<>, Status> {
        let call = self
            .start_proven(Operation::ListLogins(ListLogins {}), admin, None)
            .await?;
        Ok(call.listing(|item| match item {
            Value::LoginName(name) => Ok(name),
            _ => Err(invalid_reply()),
        }))
    }

    /// Read the daemon's public instance metadata. Requires the capability,
    /// not a login or database grant.
    pub async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>, Status> {
        match self
            .start(Operation::GetMetadata(GetMetadata {}), String::new())
            .await?
            .result()
            .await?
        {
            Value::Metadata(result) => result.metadata.map(InstanceMetadata::try_from).transpose(),
            _ => Err(invalid_reply()),
        }
    }

    /// Set instance metadata as Admin on the daemon's own registry database.
    pub async fn set_instance_metadata(
        &self,
        admin: &PrivateKey,
        metadata: &InstanceMetadata,
    ) -> Result<(), Status> {
        done(
            self.proven(
                Operation::SetMetadata(LocalMetadata::from(metadata)),
                admin,
                None,
            )
            .await?,
        )
    }

    /// List pending access requests as a current Admin of the target.
    pub async fn pending_access_requests(
        &self,
        admin: &DatabaseKey,
        root: &ID,
    ) -> Result<Vec<(String, BootstrapRequest)>, Status> {
        self.stream_access_requests(admin, root)
            .await?
            .try_collect()
            .await
    }

    /// Stream the target's pending access requests as a current Admin.
    /// Exhaust the stream to establish a complete listing.
    pub async fn stream_access_requests(
        &self,
        admin: &DatabaseKey,
        root: &ID,
    ) -> Result<impl Stream<Item = Result<(String, BootstrapRequest), Status>> + use<>, Status>
    {
        let op = Operation::ListAccessRequests(ListAccessRequests {
            target: Some(target(admin, root)?),
        });
        let call = self.start_proven(op, admin.signing_key(), None).await?;
        let root = root.clone();
        Ok(call.listing(move |value| {
            let Value::AccessRequest(item) = value else {
                return Err(invalid_reply());
            };
            let request: BootstrapRequest =
                serde_json::from_slice(&item.request).map_err(|_| invalid_reply())?;
            if request.tree_id != root {
                return Err(invalid_reply());
            }
            Ok((item.request_id, request))
        }))
    }

    /// Finalize a decision as the target's current Admin. Approval does not
    /// grant the requested authority: it must have been explicitly granted first.
    pub async fn finish_access_request(
        &self,
        admin: &DatabaseKey,
        root: &ID,
        request_id: &str,
        reject: bool,
    ) -> Result<(), Status> {
        use finish_access_request::Decision;
        let decision = if reject {
            Decision::Reject
        } else {
            Decision::Approve
        };
        let op = Operation::FinishAccessRequest(FinishAccessRequest {
            target: Some(target(admin, root)?),
            request_id: request_id.to_owned(),
            decision: decision.into(),
        });
        done(self.proven(op, admin.signing_key(), None).await?)
    }

    async fn proven(
        &self,
        operation: Operation,
        signer: &PrivateKey,
        password: Option<&str>,
    ) -> Result<Value, Status> {
        self.start_proven(operation, signer, password)
            .await?
            .result()
            .await
    }

    async fn start_proven(
        &self,
        operation: Operation,
        signer: &PrivateKey,
        password: Option<&str>,
    ) -> Result<Call, Status> {
        let mut call = self
            .start(operation, signer.public_key().to_prefixed_string())
            .await?;
        let challenge = call.challenge(self.producer).await?;
        call.prove(signer, &challenge, password).await?;
        Ok(call)
    }

    async fn start(&self, operation: Operation, public_key: String) -> Result<Call, Status> {
        let (needs_credentials, needs_admin) = super::required_capabilities(&operation);
        if (needs_credentials && !self.capabilities.password_gated_credentials)
            || (needs_admin && !self.capabilities.administration)
        {
            return Err(Status::unimplemented("local command disabled"));
        }
        let proof = !matches!(operation, Operation::GetMetadata(_));
        let command = LocalCommand {
            revision: REVISION,
            producer: self.producer.to_vec(),
            public_key,
            operation: Some(operation),
        }
        .encode_to_vec();
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (tx, rx) = mpsc::channel(1);
        let start = input(local_input::Frame::Command(command.clone()))?;
        tx.try_send(start).map_err(|_| incomplete())?;
        let tx = if proof {
            Some(tx)
        } else {
            drop(tx);
            None
        };
        let output = timeout_at(deadline, self.rpc.clone().execute(ReceiverStream::new(rx)))
            .await
            .map_err(|_| deadline_error())??
            .into_inner();
        Ok(Call {
            tx,
            output,
            command,
            deadline,
        })
    }
}

struct Call {
    tx: Option<mpsc::Sender<LocalInput>>,
    output: Streaming<LocalOutput>,
    command: Vec<u8>,
    deadline: Instant,
}

impl Call {
    async fn next(&mut self) -> Result<Option<local_output::Frame>, Status> {
        timeout_at(self.deadline, self.output.message())
            .await
            .map_err(|_| deadline_error())??
            .map(|item| item.frame.ok_or_else(invalid_reply))
            .transpose()
    }

    async fn challenge(&mut self, producer: [u8; 16]) -> Result<Challenge, Status> {
        let Some(local_output::Frame::Challenge(challenge)) = self.next().await? else {
            return Err(invalid_reply());
        };
        if challenge.producer != producer || challenge.nonce.len() != 32 {
            return Err(invalid_reply());
        }
        Ok(challenge)
    }

    async fn send(&mut self, frame: local_input::Frame) -> Result<(), Status> {
        let tx = self.tx.as_ref().ok_or_else(invalid_reply)?;
        timeout_at(self.deadline, tx.send(input(frame)?))
            .await
            .map_err(|_| deadline_error())?
            .map_err(|_| incomplete())
    }

    async fn prove(
        &mut self,
        signer: &PrivateKey,
        challenge: &Challenge,
        password: Option<&str>,
    ) -> Result<(), Status> {
        self.send(local_input::Frame::Proof(LocalProof {
            signature: signer.sign(&transcript(challenge, &self.command)),
            password: password.map(|password| password.as_bytes().to_vec()),
        }))
        .await?;
        drop(self.tx.take());
        Ok(())
    }

    async fn result(mut self) -> Result<Value, Status> {
        let value = self.next_result().await?;
        self.finish().await?;
        Ok(value)
    }

    async fn next_result(&mut self) -> Result<Value, Status> {
        match self.next().await? {
            Some(local_output::Frame::Result(result)) => result.value.ok_or_else(invalid_reply),
            Some(_) => Err(invalid_reply()),
            None => Err(incomplete()),
        }
    }

    async fn finish(&mut self) -> Result<(), Status> {
        if self.next().await?.is_some() {
            return Err(invalid_reply());
        }
        Ok(())
    }

    fn listing<T>(
        mut self,
        decode: impl Fn(Value) -> Result<T, Status>,
    ) -> impl Stream<Item = Result<T, Status>> {
        async_stream::try_stream! {
            loop {
                match self.next_result().await? {
                    Value::Done(_) => {
                        self.finish().await?;
                        break;
                    }
                    item => yield decode(item)?,
                }
            }
        }
    }
}

fn input(frame: local_input::Frame) -> Result<LocalInput, Status> {
    let input = LocalInput { frame: Some(frame) };
    if input.encoded_len() > MESSAGE_BYTES {
        return Err(Status::resource_exhausted(
            "local input exceeds the message limit",
        ));
    }
    Ok(input)
}

fn target(key: &DatabaseKey, root: &ID) -> Result<LocalTarget, Status> {
    Ok(LocalTarget {
        database: root.to_string(),
        identity: Some(
            wire::identity(key.identity(), &key.public_key())
                .map_err(|_| Status::invalid_argument("invalid target identity"))?,
        ),
    })
}

fn done(value: Value) -> Result<(), Status> {
    match value {
        Value::Done(_) => Ok(()),
        _ => Err(invalid_reply()),
    }
}

fn invalid_reply() -> Status {
    Status::data_loss("invalid local command response")
}

fn incomplete() -> Status {
    Status::unavailable("local command did not reach completion")
}

fn deadline_error() -> Status {
    Status::deadline_exceeded("local command did not reach completion")
}
