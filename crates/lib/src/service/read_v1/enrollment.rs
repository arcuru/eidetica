use std::{pin::Pin, sync::Arc, time::Duration};

use futures_util::Stream;
use prost::Message;
use tokio::{
    sync::{Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming, transport::Channel};
use uuid::Uuid;

use super::{
    ReadError,
    server::PROOF_TIMEOUT,
    wire::{self, *},
};
use crate::{
    Database, ID, Instance, NewAccount, PrivateKey,
    account::{
        AccountCredentials, AccountError, AccountInfo, AccountStatus, CredentialBundle, KeyStorage,
        local_logins,
    },
    auth::{Permission, PublicKey, generate_challenge},
};
use enrollment_frame::Frame;
use enrollment_input::Frame as Input;

pub(super) const INPUT_BYTES: usize = 8192;
pub(super) const OUTPUT_BYTES: usize = 256;
const WORK_TIMEOUT: Duration = Duration::from_secs(3);
const CALL_TIMEOUT: Duration = Duration::from_secs(7);
type Frames = Pin<Box<dyn Stream<Item = Result<EnrollmentFrame, Status>> + Send>>;

pub(super) struct Enrollment {
    instance: Instance,
    producer: [u8; 16],
    calls: Option<Arc<Semaphore>>,
}

impl Enrollment {
    pub(super) fn new(instance: Instance, producer: [u8; 16], enabled: bool) -> Self {
        Self {
            instance,
            producer,
            calls: enabled.then(|| Arc::new(Semaphore::new(4))),
        }
    }
}

fn invalid() -> Status {
    Status::invalid_argument("invalid enrollment request")
}
fn denied() -> Status {
    Status::permission_denied("enrollment proof or permission denied")
}
fn expired() -> Status {
    Status::deadline_exceeded("enrollment timed out")
}

fn public(text: &str) -> Result<PublicKey, Status> {
    PublicKey::from_prefixed_string(text)
        .ok()
        .filter(|key| key.to_prefixed_string() == text)
        .ok_or_else(invalid)
}

pub(super) fn transcript(challenge: &Challenge, claim: &EnrollmentClaim, role: u8) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/Enrollment/RegisterLocalAccount\0".to_vec();
    bytes.push(role);
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    claim.encode_raw(&mut bytes);
    bytes
}

async fn next(
    input: &mut Streaming<EnrollmentInput>,
    deadline: Instant,
) -> Result<Option<Input>, Status> {
    if Instant::now() >= deadline {
        return Err(expired());
    }
    timeout_at(deadline, input.message())
        .await
        .map_err(|_| expired())??
        .map(|msg| msg.frame.ok_or_else(invalid))
        .transpose()
}

#[tonic::async_trait]
impl enrollment_server::Enrollment for Enrollment {
    type RegisterLocalAccountStream = Frames;
    async fn register_local_account(
        &self,
        request: Request<Streaming<EnrollmentInput>>,
    ) -> Result<Response<Frames>, Status> {
        let permit = self
            .calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("enrollment disabled"))?
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("enrollment busy"))?;
        let mut input = request.into_inner();
        let producer = self.producer;
        let instance = self.instance.clone();
        let deadline = Instant::now() + PROOF_TIMEOUT;
        let frames = async_stream::try_stream! {
            let _permit = permit;
            let Some(Input::Claim(claim)) = next(&mut input, deadline).await? else {
                Err(invalid())?; return;
            };
            if claim.revision != REVISION || claim.producer.as_slice() != producer
                || claim.username.is_empty() || claim.username.len() > 255 || claim.username.contains('\0') {
                Err(invalid())?;
            }
            let admin = public(&claim.admin)?;
            let installation = public(&claim.installation)?;
            let account_id = wire::id(&claim.account).map_err(|_| invalid())?;
            let bundle: CredentialBundle = serde_json::from_slice(&claim.bundle).map_err(|_| invalid())?;
            if !bundle.valid_enrollment_envelope() || serde_json::to_vec(&bundle).map_err(|_| invalid())? != claim.bundle {
                Err(invalid())?;
            }
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield EnrollmentFrame { frame: Some(Frame::Challenge(challenge.clone())) };
            let Some(Input::Proof(proof)) = next(&mut input, deadline).await? else {
                Err(denied())?; return;
            };
            admin.verify(&transcript(&challenge, &claim, 0), &proof.admin).map_err(|_| denied())?;
            installation.verify(&transcript(&challenge, &claim, 1), &proof.installation).map_err(|_| denied())?;
            if next(&mut input, deadline).await?.is_some() { Err(invalid())?; }
            drop(input);
            let info = AccountInfo {
                username: claim.username, account_id,
                credentials: AccountCredentials { root_key_id: installation, bundle: KeyStorage::Encrypted { bundle } },
                created_at: instance.clock().now_secs(), status: AccountStatus::Active,
            };
            let id = timeout(WORK_TIMEOUT, insert(&instance, &admin, &info)).await.map_err(|_| expired())??;
            yield EnrollmentFrame { frame: Some(Frame::LoginId(id)) };
        };
        Ok(Response::new(Box::pin(frames)))
    }
}

async fn insert(
    instance: &Instance,
    admin: &PublicKey,
    info: &AccountInfo,
) -> Result<String, Status> {
    // The general Admin gate accepts any priority. Enrollment needs exactly
    // Admin(0) for the proven caller, not a delegated or public fallback.
    let users = instance.users_db().await.map_err(|_| denied())?;
    let auth = users.live_auth_settings().await.map_err(|_| denied())?;
    if !auth
        .get_key_by_pubkey(admin)
        .is_ok_and(|k| k.is_active() && k.permissions() == &Permission::Admin(0))
    {
        return Err(denied());
    }
    let account = Database::open(instance, &info.account_id)
        .await
        .map_err(|_| denied())?;
    let direct = account.live_auth_settings().await.map_err(|_| denied())?;
    if !direct
        .get_key_by_pubkey(&info.credentials.root_key_id)
        .is_ok_and(|k| k.is_active())
    {
        return Err(denied());
    }
    let id = Uuid::new_v4().to_string();
    local_logins::register(instance, &id, info)
        .await
        .map_err(|error| match error {
            crate::Error::Account(e)
                if matches!(*e, AccountError::LoginNameAlreadyExists { .. }) =>
            {
                Status::already_exists("login name unavailable")
            }
            _ => Status::internal("enrollment failed"),
        })?;
    Ok(id)
}

fn status(error: Status) -> ReadError {
    match error.code() {
        tonic::Code::AlreadyExists => ReadError::LoginNameAlreadyExists,
        tonic::Code::Unimplemented => ReadError::Unsupported,
        tonic::Code::PermissionDenied => ReadError::Denied,
        tonic::Code::ResourceExhausted => ReadError::Limit,
        _ => ReadError::Incomplete,
    }
}

pub(super) async fn register(
    mut rpc: enrollment_client::EnrollmentClient<Channel>,
    producer: [u8; 16],
    admin: &PrivateKey,
    account: &ID,
    installation: &PrivateKey,
    login: NewAccount,
) -> Result<String, ReadError> {
    let invalid = || ReadError::InvalidData("invalid enrollment input");
    if login.username.is_empty() || login.username.len() > 255 || login.username.contains('\0') {
        return Err(invalid());
    }
    let account_text = account.to_string();
    wire::id(&account_text)?;
    let bundle =
        CredentialBundle::seal(account, std::slice::from_ref(installation), &login.password)
            .map_err(|_| invalid())?;
    let claim = EnrollmentClaim {
        revision: REVISION,
        producer: producer.to_vec(),
        admin: admin.public_key().to_prefixed_string(),
        account: account_text,
        installation: installation.public_key().to_prefixed_string(),
        username: login.username,
        bundle: serde_json::to_vec(&bundle).map_err(|_| invalid())?,
    };
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(EnrollmentInput {
        frame: Some(Input::Claim(claim.clone())),
    })
    .map_err(|_| ReadError::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(rx));
    request.set_timeout(CALL_TIMEOUT);
    timeout(CALL_TIMEOUT, async {
        let mut body = rpc
            .register_local_account(request)
            .await
            .map_err(status)?
            .into_inner();
        let Some(Frame::Challenge(challenge)) = body
            .message()
            .await
            .map_err(status)?
            .and_then(|msg| msg.frame)
        else {
            return Err(ReadError::Incomplete);
        };
        if challenge.producer.as_slice() != producer || challenge.nonce.len() != 32 {
            return Err(invalid());
        }
        let proof = EnrollmentProof {
            admin: admin
                .try_sign(&transcript(&challenge, &claim, 0))
                .map_err(|_| ReadError::Denied)?,
            installation: installation
                .try_sign(&transcript(&challenge, &claim, 1))
                .map_err(|_| ReadError::Denied)?,
        };
        tx.send(EnrollmentInput {
            frame: Some(Input::Proof(proof)),
        })
        .await
        .map_err(|_| ReadError::Incomplete)?;
        drop(tx);
        let Some(Frame::LoginId(id)) = body
            .message()
            .await
            .map_err(status)?
            .and_then(|msg| msg.frame)
        else {
            return Err(ReadError::Incomplete);
        };
        if !Uuid::parse_str(&id)
            .is_ok_and(|uuid| uuid.get_version_num() == 4 && uuid.to_string() == id)
            || !matches!(body.message().await, Ok(None))
        {
            return Err(ReadError::Incomplete);
        }
        Ok(id)
    })
    .await
    .map_err(|_| ReadError::Incomplete)?
}
