//! Unix 0.2 installation. The session proves the admin; this separate proof
//! endorses the sealed record with the direct login key (not the app creator).
#[cfg(test)]
mod tests;
use super::*;
use crate::service::{
    client::RemoteConnection,
    protocol::{
        AccountProvision, InstallFailure, LoginInstallation, ServiceRequest, ServiceResponse,
        fits_frame,
    },
};

fn transcript(intent: &ProvisionIntent, admin: &PublicKey, info: &AccountInfo) -> Result<Vec<u8>> {
    // Fixed-order, map-free typed JSON fields. Lengths count encoded bytes,
    // not characters. Existing is a distinct operation and never carries genesis.
    fn field(out: &mut Vec<u8>, value: &impl serde::Serialize) -> Result<()> {
        let start = out.len();
        out.extend_from_slice(&[0; 8]);
        serde_json::to_writer(&mut *out, value)?;
        let len = (out.len() - start - 8) as u64;
        out[start..start + 8].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
    let mut out = b"eidetica/unix/0.2/install-login\0".to_vec();
    field(&mut out, &intent.kind)?;
    field(&mut out, &intent.instance)?;
    field(&mut out, admin)?;
    field(&mut out, &info.account_id)?;
    field(&mut out, &info.credentials.root_key_id)?;
    field(&mut out, &intent.login_id)?;
    field(&mut out, &info.username)?;
    field(&mut out, &info.status)?;
    field(&mut out, &info.created_at)?;
    field(&mut out, &info.credentials.bundle)?;
    Ok(out)
}

pub(super) fn endorse(
    key: &PrivateKey,
    intent: &ProvisionIntent,
    admin: &PublicKey,
    info: &AccountInfo,
) -> Result<Vec<u8>> {
    Ok(key.try_sign(&transcript(intent, admin, info)?)?)
}

impl PreparedLogin {
    pub(super) async fn submit(
        self,
        connection: RemoteConnection,
    ) -> Result<(ProvisionIntent, AccountInfo)> {
        let login = LoginInstallation {
            login_id: self.intent.login_id.clone(),
            account_info: self.info.clone(),
            admin: self.admin.clone(),
            installation_proof: self.installation_proof,
        };
        if !login.challenge_fits() {
            return Err(AccountError::InvalidLocalState.into());
        }
        let request = match self.genesis {
            Some(entry) => ServiceRequest::ProvisionLocalAccount(Box::new(AccountProvision {
                kind: self.intent.kind.clone(),
                signed_genesis: entry,
                login,
            })),
            None => ServiceRequest::RegisterLocalAccount(Box::new(login)),
        };
        if !fits_frame(&request) {
            return Err(AccountError::InvalidLocalState.into());
        }
        connection
            .install_login(request, &self.admin, &self.intent)
            .await?;
        Ok((self.intent, self.info))
    }

    fn receive(
        instance: &Instance,
        actor: &PublicKey,
        kind: ProvisionKind,
        genesis: Option<Entry>,
        login: LoginInstallation,
    ) -> Result<Self> {
        let LoginInstallation {
            admin,
            login_id,
            account_info: info,
            installation_proof,
        } = login;
        let id = uuid::Uuid::parse_str(&login_id).map_err(|_| AccountError::InvalidLocalState)?;
        let crate::account::KeyStorage::Encrypted { bundle } = &info.credentials.bundle;
        if &admin != actor
            || info.status != AccountStatus::Active
            || !bundle.has_valid_shape()
            || id.get_variant() != uuid::Variant::RFC4122
            || id.get_version_num() != 4
            || id.to_string() != login_id
            || genesis.is_none() != (kind == ProvisionKind::Existing)
            || genesis
                .as_ref()
                .is_some_and(|entry| entry.id_ref() != &info.account_id)
        {
            return Err(AccountError::InvalidLocalState.into());
        }
        let intent = ProvisionIntent {
            instance: instance.id(),
            root: info.account_id.clone(),
            key: info.credentials.root_key_id.clone(),
            username: info.username.clone(),
            login_id,
            kind,
        };
        intent
            .key
            .verify(&transcript(&intent, &admin, &info)?, &installation_proof)?;
        Ok(Self {
            intent,
            admin,
            info,
            genesis,
            installation_proof,
        })
    }

    pub(crate) async fn install_received(
        instance: &Instance,
        actor: &PublicKey,
        kind: ProvisionKind,
        genesis: Option<Entry>,
        login: LoginInstallation,
    ) -> ServiceResponse {
        use ServiceResponse::InstallationFailed;
        if !login.challenge_fits() {
            return InstallationFailed(InstallFailure::InvalidState);
        }
        let Ok(candidate) = Self::receive(instance, actor, kind, genesis, login) else {
            return InstallationFailed(InstallFailure::Refused);
        };
        let intent = candidate.intent.clone();
        let publication_failed = match candidate.install(instance, actor).await {
            Ok(_) => false,
            Err(error) if error.created_database_id() == Some(&intent.root) => true,
            Err(crate::Error::Account(error)) => {
                return InstallationFailed(match *error {
                    AccountError::LoginNameAlreadyExists { .. } => InstallFailure::NameTaken,
                    AccountError::InvalidLocalState => InstallFailure::InvalidState,
                    AccountError::ProvisionOutcomeUnknown { .. } => InstallFailure::Unknown,
                    _ => InstallFailure::Refused,
                });
            }
            Err(crate::Error::Backend(_)) => return InstallationFailed(InstallFailure::Storage),
            Err(_) => return InstallationFailed(InstallFailure::Refused),
        };
        ServiceResponse::Installed {
            root: intent.root,
            login_id: intent.login_id,
            key: intent.key,
            publication_failed,
        }
    }
}
