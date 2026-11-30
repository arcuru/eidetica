use std::{pin::Pin, sync::Arc, time::Duration};

use futures_util::Stream;
use prost::Message;
use tokio::{sync::Semaphore, time::timeout};
use tonic::{Request, Response, Status, Streaming};
use zeroize::Zeroizing;

use crate::{
    ID, Instance,
    account::{AccountError, AccountInfo, local_logins, local_state},
    auth::{PublicKey, SigKey, generate_challenge},
    backend::InstanceMetadata,
    service::server::{exchange_login_state, gate_instance_admin, gate_local_login_admin},
    sync::{BootstrapRequest, SyncError},
};

use super::{LocalCapabilities, required_capabilities, transcript};
use crate::service::read_v1::wire::{self, local_command::Operation, local_result::Value, *};

const PROOF_TIMEOUT: Duration = Duration::from_secs(10);
const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const ACTIVE_CALLS: usize = 8;
const ACTIVE_KDFS: usize = 2;

#[derive(Clone)]
pub(in crate::service::read_v1) struct LocalService {
    instance: Instance,
    producer: [u8; 16],
    policy: LocalCapabilities,
    calls: Arc<Semaphore>,
    kdfs: Arc<Semaphore>,
    _credential_guard: Option<Arc<tokio::sync::OwnedRwLockWriteGuard<()>>>,
}

impl LocalService {
    pub fn new(
        instance: Instance,
        producer: [u8; 16],
        policy: LocalCapabilities,
        credential_guard: Option<Arc<tokio::sync::OwnedRwLockWriteGuard<()>>>,
    ) -> Self {
        Self {
            instance,
            producer,
            policy,
            calls: Arc::new(Semaphore::new(ACTIVE_CALLS)),
            kdfs: Arc::new(Semaphore::new(ACTIVE_KDFS)),
            _credential_guard: credential_guard,
        }
    }
}

type Outputs = Pin<Box<dyn Stream<Item = Result<LocalOutput, Status>> + Send>>;

enum Replies {
    Single(Value),
    Logins(Vec<String>),
    Requests(Vec<(String, BootstrapRequest)>),
}

#[tonic::async_trait]
impl local_server::Local for LocalService {
    type ExecuteStream = Outputs;

    async fn get_local_capabilities(
        &self,
        _: Request<LocalCapabilityRequest>,
    ) -> Result<Response<wire::LocalCapabilities>, Status> {
        Ok(Response::new(wire::LocalCapabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            password_gated_credentials: self.policy.password_gated_credentials,
            administration: self.policy.administration,
        }))
    }

    async fn execute(
        &self,
        request: Request<Streaming<LocalInput>>,
    ) -> Result<Response<Outputs>, Status> {
        let permit = self
            .calls
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("active local command limit"))?;
        let mut input = request.into_inner();
        let service = self.clone();
        let output = async_stream::try_stream! {
            let _permit = permit;
            let bytes = match next_input(&mut input).await? {
                Some(local_input::Frame::Command(bytes)) => bytes,
                _ => Err(Status::invalid_argument("expected local command"))?,
            };
            let (op, mut key) = service.prepare(&bytes)?;
            let mut password = None;
            if !matches!(op, Operation::GetMetadata(_)) {
                let challenge = Challenge {
                    producer: service.producer.to_vec(),
                    nonce: generate_challenge(),
                };
                yield output(local_output::Frame::Challenge(challenge.clone()))?;
                if let Operation::OpenLogin(open) = &op {
                    let mut input_password = match next_input(&mut input).await? {
                        Some(local_input::Frame::LoginPassword(password)) => password,
                        _ => Err(Status::invalid_argument("expected local login password"))?,
                    };
                    let input_password = Zeroizing::new(std::mem::take(&mut input_password.value));
                    let login = timeout(WORK_TIMEOUT, service.checked_login(&open.username, None, input_password, None))
                        .await.map_err(|_| Status::deadline_exceeded("local login did not complete"))??;
                    let anchor = LoginAnchor { login_id: login.id, account_info: json(&login.info)? };
                    key = Some(login.info.credentials.root_key_id);
                    yield output(local_output::Frame::Login(anchor))?;
                }
                let mut proof = match next_input(&mut input).await? {
                    Some(local_input::Frame::Proof(proof)) => proof,
                    _ => Err(Status::invalid_argument("expected local signer proof"))?,
                };
                let needs_password = matches!(op, Operation::ReadLoginState(_) | Operation::ExchangeLoginState(_));
                if needs_password != proof.password.is_some() {
                    Err(Status::invalid_argument("invalid local proof password field"))?;
                }
                key.as_ref().ok_or_else(denied)?.verify(&transcript(&challenge, &bytes), &proof.signature)
                    .map_err(|_| denied())?;
                password = proof.password.take().map(Zeroizing::new);
            }
            // Only this one operation may run, and only after EOF.
            if next_input(&mut input).await?.is_some() {
                Err(Status::invalid_argument("unexpected local command frame"))?;
            }
            drop(input);
            let replies = timeout(WORK_TIMEOUT, service.run(op, key, password)).await
                .map_err(|_| Status::deadline_exceeded("local command did not complete"))??;
            match replies {
                Replies::Single(value) => yield result(value)?,
                Replies::Logins(names) => {
                    for name in names {
                        yield result(Value::LoginName(name))?;
                    }
                    yield result(Value::Done(LocalDone {}))?;
                }
                Replies::Requests(requests) => {
                    for (request_id, request) in requests {
                        yield result(Value::AccessRequest(PendingAccessRequest { request_id, request: json(&request)? }))?;
                    }
                    yield result(Value::Done(LocalDone {}))?;
                }
            }
        };
        Ok(Response::new(Box::pin(output)))
    }
}

impl LocalService {
    fn prepare(&self, bytes: &[u8]) -> Result<(Operation, Option<PublicKey>), Status> {
        let command = LocalCommand::decode(bytes)
            .map_err(|_| Status::invalid_argument("invalid local command"))?;
        if command.revision != REVISION {
            return Err(Status::unimplemented("unsupported local command revision"));
        }
        if command.producer != self.producer {
            return Err(Status::failed_precondition(
                "local service incarnation changed",
            ));
        }
        let op = command
            .operation
            .ok_or_else(|| Status::unimplemented("unknown local command"))?;
        let (needs_credentials, needs_admin) = required_capabilities(&op);
        if (needs_credentials && !self.policy.password_gated_credentials)
            || (needs_admin && !self.policy.administration)
        {
            return Err(Status::unimplemented("local command disabled"));
        }
        let key = match op {
            Operation::OpenLogin(_) | Operation::GetMetadata(_)
                if command.public_key.is_empty() =>
            {
                None
            }
            Operation::OpenLogin(_) | Operation::GetMetadata(_) => {
                return Err(Status::invalid_argument("unexpected local signer selector"));
            }
            _ => Some(wire::public_key(&command.public_key).map_err(|_| denied())?),
        };
        Ok((op, key))
    }

    async fn run(
        &self,
        op: Operation,
        key: Option<PublicKey>,
        password: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Replies, Status> {
        let instance = &self.instance;
        let value = match op {
            Operation::OpenLogin(_) => Value::Done(LocalDone {}),
            Operation::GetMetadata(_) => Value::Metadata(MetadataResult {
                metadata: instance
                    .backend()
                    .get_instance_metadata()
                    .await
                    .map_err(engine_status)?
                    .as_ref()
                    .map(LocalMetadata::from),
            }),
            op => return self.run_proven(op, key.ok_or_else(denied)?, password).await,
        };
        Ok(Replies::Single(value))
    }

    async fn run_proven(
        &self,
        op: Operation,
        key: PublicKey,
        password: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Replies, Status> {
        let instance = &self.instance;
        Ok(Replies::Single(match op {
            Operation::ReadLoginState(login) => {
                let login = self
                    .checked_login(
                        &login.username,
                        Some((&login.login_id, &key)),
                        password.ok_or_else(denied)?,
                        None,
                    )
                    .await?;
                Value::LoginState(LoginState {
                    record: login.state,
                })
            }
            Operation::ExchangeLoginState(exchange) => {
                let login = exchange
                    .login
                    .ok_or_else(|| Status::invalid_argument("missing local login"))?;
                let observed = self
                    .checked_login(
                        &login.username,
                        Some((&login.login_id, &key)),
                        password.ok_or_else(denied)?,
                        Some(exchange.value),
                    )
                    .await?;
                let changed = if observed.state != exchange.expected {
                    false
                } else {
                    exchange_login_state(
                        instance,
                        &login.username,
                        &observed.id,
                        exchange.expected.as_deref(),
                        &observed.replacement.expect("checked replacement"),
                    )
                    .await
                    .map_err(engine_status)?
                };
                Value::Exchanged(changed)
            }
            Operation::RegisterLogin(request) => {
                gate_local_login_admin(instance, &key)
                    .await
                    .map_err(engine_status)?;
                let info: AccountInfo = serde_json::from_slice(&request.account_info)
                    .map_err(|_| Status::invalid_argument("invalid login record"))?;
                let login_id = uuid::Uuid::new_v4().to_string();
                local_logins::register(instance, &login_id, &info)
                    .await
                    .map_err(engine_status)?;
                Value::RegisteredLoginId(login_id)
            }
            Operation::ListLogins(_) => {
                gate_local_login_admin(instance, &key)
                    .await
                    .map_err(engine_status)?;
                let db = instance.users_db().await.map_err(engine_status)?;
                return Ok(Replies::Logins(
                    local_logins::list(&db).await.map_err(engine_status)?,
                ));
            }
            Operation::SetMetadata(metadata) => {
                gate_instance_admin(instance, &key, &SigKey::from_pubkey(&key))
                    .await
                    .map_err(engine_status)?;
                instance
                    .backend()
                    .set_instance_metadata(&InstanceMetadata::try_from(metadata)?)
                    .await
                    .map_err(engine_status)?;
                Value::Done(LocalDone {})
            }
            Operation::ListAccessRequests(list) => {
                let (root, identity) = target(list.target, &key)?;
                let sync = instance.sync().ok_or_else(sync_disabled)?;
                let requests = sync
                    .pending_access_requests_for(&root, &key, &identity)
                    .await
                    .map_err(engine_status)?;
                return Ok(Replies::Requests(requests));
            }
            Operation::FinishAccessRequest(finish) => {
                use finish_access_request::Decision;
                let (root, identity) = target(finish.target, &key)?;
                let reject = match Decision::try_from(finish.decision) {
                    Ok(Decision::Approve) => false,
                    Ok(Decision::Reject) => true,
                    _ => return Err(Status::invalid_argument("missing access request decision")),
                };
                instance
                    .sync()
                    .ok_or_else(sync_disabled)?
                    .finish_access_request(&root, &finish.request_id, &key, &identity, reject)
                    .await
                    .map_err(engine_status)?;
                Value::Done(LocalDone {})
            }
            Operation::OpenLogin(_) | Operation::GetMetadata(_) => {
                unreachable!("handled at dispatch")
            }
        }))
    }
}

struct CheckedLogin {
    id: String,
    info: AccountInfo,
    state: Option<Vec<u8>>,
    replacement: Option<Vec<u8>>,
}

impl LocalService {
    async fn checked_login(
        &self,
        username: &str,
        exact: Option<(&str, &PublicKey)>,
        password: Zeroizing<Vec<u8>>,
        replacement: Option<Vec<u8>>,
    ) -> Result<CheckedLogin, Status> {
        // No queue of expensive KDF work or retained passwords. A disconnected
        // caller cannot release the permit while its blocking work still runs.
        let permit = self
            .kdfs
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("active credential check limit"))?;
        let (id, info) = local_logins::lookup(&self.instance, username)
            .await
            .map_err(|_| denied())?;
        if uuid::Uuid::parse_str(&id).is_err()
            || exact.is_some_and(|(login_id, key)| {
                id != login_id || &info.credentials.root_key_id != key
            })
        {
            return Err(denied());
        }
        let state = local_state::read_raw(&self.instance, &id)
            .await
            .map_err(|_| denied())?;
        let record = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let password = std::str::from_utf8(&password).map_err(|_| denied())?;
            let root = info
                .credentials
                .unlock(&info.account_id, password)
                .map_err(|_| denied())?;
            if state
                .as_ref()
                .is_some_and(|state| state.len() > MESSAGE_BYTES)
            {
                return Err(Status::resource_exhausted(
                    "local state exceeds the message limit",
                ));
            }
            // Reuse the existing wrapping key and check the current complete
            // bundle too, even before releasing the root anchor. A stale
            // anchor must not be a release path around a changed bundle.
            for bytes in [state.as_deref(), replacement.as_deref()]
                .into_iter()
                .flatten()
            {
                let decoded: local_state::LocalAccountState =
                    serde_json::from_slice(bytes).map_err(|_| denied())?;
                if let Some(storage) = &decoded.credentials {
                    root.unlock_storage(storage)
                        .and_then(|bundle| bundle.signer(&info.credentials.root_key_id))
                        .map_err(|_| denied())?;
                }
            }
            Ok::<_, Status>(CheckedLogin {
                id,
                info,
                state,
                replacement,
            })
        })
        .await
        .map_err(|_| Status::internal("credential check did not complete"))??;
        // No current-state substitution after checking the password. This
        // re-observation supplies the release point for an immutable reply;
        // a subsequent mutation still requires the exact expected-byte CAS.
        if local_state::read_raw(&self.instance, &record.id)
            .await
            .map_err(engine_status)?
            != record.state
        {
            return Err(Status::aborted(
                "login state changed during credential check",
            ));
        }
        Ok(record)
    }
}

async fn next_input(
    input: &mut Streaming<LocalInput>,
) -> Result<Option<local_input::Frame>, Status> {
    timeout(PROOF_TIMEOUT, input.message())
        .await
        .map_err(|_| Status::deadline_exceeded("local command input did not complete"))??
        .map(|input| {
            input
                .frame
                .ok_or_else(|| Status::invalid_argument("empty local command frame"))
        })
        .transpose()
}

fn output(frame: local_output::Frame) -> Result<LocalOutput, Status> {
    let result = LocalOutput { frame: Some(frame) };
    if result.encoded_len() > MESSAGE_BYTES {
        return Err(Status::resource_exhausted(
            "local command result exceeds the message limit",
        ));
    }
    Ok(result)
}

fn result(value: Value) -> Result<LocalOutput, Status> {
    output(local_output::Frame::Result(LocalResult {
        value: Some(value),
    }))
}

fn target(target: Option<LocalTarget>, key: &PublicKey) -> Result<(ID, SigKey), Status> {
    let target = target.ok_or_else(|| Status::invalid_argument("missing access request target"))?;
    let root =
        wire::id(&target.database).map_err(|_| Status::invalid_argument("invalid database"))?;
    let identity =
        wire::parse_identity(target.identity.ok_or_else(denied)?, key).map_err(|_| denied())?;
    Ok((root, identity))
}

fn json(value: &impl serde::Serialize) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(value).map_err(|_| Status::internal("could not encode local record"))
}

fn denied() -> Status {
    Status::permission_denied("local operation not authorized")
}

fn sync_disabled() -> Status {
    Status::failed_precondition("daemon Sync is not enabled")
}

fn engine_status(error: crate::Error) -> Status {
    match error {
        crate::Error::Auth(_) => denied(),
        crate::Error::Account(error) => match *error {
            AccountError::LoginNameAlreadyExists { .. } => {
                Status::already_exists("login already exists")
            }
            AccountError::InsufficientPermissions => denied(),
            AccountError::InvalidLocalState => Status::invalid_argument("invalid local state"),
            _ => Status::internal("local account operation failed"),
        },
        crate::Error::Sync(error) => match *error {
            SyncError::RequestNotFound(_) => Status::not_found("access request not found"),
            SyncError::InvalidRequestState { .. } | SyncError::PermissionDenied(_) => {
                Status::failed_precondition("access request decision precondition not met")
            }
            _ => Status::internal("local Sync operation failed"),
        },
        _ => Status::internal("local operation failed"),
    }
}
