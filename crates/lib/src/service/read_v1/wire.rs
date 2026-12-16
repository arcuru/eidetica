use std::time::Duration;

use crate::{
    ID, Snapshot as Cut,
    auth::{
        DelegationStep, KeyHint, PublicKey, SigKey,
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    backend::InstanceMetadata,
};

use super::ReadError;

#[cfg(test)]
mod tests;

// Keep the generated transport DTOs out of the Rust SDK surface.
pub(super) mod pb {
    tonic::include_proto!("eidetica.service.v1");
}
pub(super) use pb::*;

pub(super) const REVISION: u32 = 1;
pub(super) const MESSAGE_BYTES: usize = 128 * 1024;
pub(super) const MAX_TIPS: usize = 64;
pub(super) const ACTIVE_READS: usize = 4;
pub(super) const METADATA_TIMEOUT: Duration = Duration::from_secs(3);

impl TryFrom<PublicInstanceMetadata> for InstanceMetadata {
    type Error = ReadError;

    fn try_from(value: PublicInstanceMetadata) -> Result<Self, Self::Error> {
        let key = PublicKey::from_prefixed_string(&value.public_key)
            .map_err(|_| ReadError::InvalidData("invalid instance public key"))?;
        if key.to_prefixed_string() != value.public_key {
            return Err(ReadError::InvalidData("noncanonical instance public key"));
        }
        Ok(Self {
            id: key,
            users_db: id(&value.users_db)?,
            databases_db: id(&value.databases_db)?,
            sync_db: value.sync_db.as_deref().map(id).transpose()?,
        })
    }
}

impl TryFrom<InstanceMetadata> for PublicInstanceMetadata {
    type Error = ReadError;

    fn try_from(value: InstanceMetadata) -> Result<Self, Self::Error> {
        fn encode_id(value: ID) -> Result<String, ReadError> {
            let text = value.to_string();
            id(&text)?;
            Ok(text)
        }
        Ok(Self {
            public_key: value.id.to_prefixed_string(),
            users_db: encode_id(value.users_db)?,
            databases_db: encode_id(value.databases_db)?,
            sync_db: value.sync_db.map(encode_id).transpose()?,
        })
    }
}

pub(super) fn id(s: &str) -> Result<ID, ReadError> {
    let id = ID::parse(s).map_err(|_| ReadError::InvalidData("invalid CID"))?;
    if !id
        .as_cid()
        .is_some_and(|cid| cid.codec() == 0x71 && cid.version() == cid::Version::V1)
        || id.to_string() != s
    {
        return Err(ReadError::InvalidData("expected canonical DAG-CBOR CID"));
    }
    Ok(id)
}

pub(super) fn cut(value: Option<&Snapshot>) -> Result<Cut, ReadError> {
    let tips = &value.ok_or(ReadError::InvalidBoundary)?.tips;
    if tips.is_empty() {
        return Err(ReadError::InvalidBoundary);
    }
    if tips.len() > MAX_TIPS {
        return Err(ReadError::Limit);
    }
    Ok(Cut::new(
        tips.iter().map(|tip| id(tip)).collect::<Result<_, _>>()?,
    ))
}

pub(super) fn snapshot(at: &Cut) -> Snapshot {
    Snapshot {
        tips: at.iter().map(ToString::to_string).collect(),
    }
}

pub(super) fn identity(value: &SigKey, pubkey: &PublicKey) -> Result<SignerIdentity, ReadError> {
    use signer_identity::Hint;
    let path = match value {
        SigKey::Direct { .. } => &[][..],
        SigKey::Delegation { path, .. } if path.is_empty() => {
            return Err(ReadError::InvalidData("empty delegation path"));
        }
        SigKey::Delegation { path, .. } => path.as_slice(),
    };
    if path.len() > MAX_DELEGATION_STEPS {
        return Err(ReadError::LocalLimit);
    }
    // Native resolution bounds claimed tips even when only committed pointers
    // supply authority. Validate the original counts before dropping the tips.
    if path
        .iter()
        .any(|step| step.tips.len() > MAX_DELEGATION_TIPS)
    {
        return Err(ReadError::Denied);
    }
    let hint = value.hint();
    if hint.pubkey.as_ref().is_some_and(|k| k != pubkey) {
        return Err(ReadError::Denied);
    }
    let hint = match (&hint.pubkey, &hint.name, hint.is_global) {
        (_, _, true) => Hint::Global(true),
        // Native lookup prefers a public key over a name when both are set.
        (Some(key), _, false) => Hint::Key(key.to_prefixed_string()),
        (None, Some(name), false) if name.len() >= MESSAGE_BYTES => {
            return Err(ReadError::LocalLimit);
        }
        (None, Some(name), false) => Hint::Name(name.clone()),
        _ => return Err(ReadError::InvalidData("invalid signer hint")),
    };
    Ok(SignerIdentity {
        hint: Some(hint),
        delegation: path.iter().map(|step| step.tree.to_string()).collect(),
    })
}

pub(super) struct Plan {
    pub database: ID,
    pub key: PublicKey,
    pub identity: SigKey,
}

impl Plan {
    pub fn parse(request: Query) -> Result<Self, ReadError> {
        // Tonic's message limit applies to the ReadInput payload, including
        // the Query field tag and length, not just the inner Query.
        let frame = read_input::Frame::Query(request);
        if frame.encoded_len() > MESSAGE_BYTES {
            return Err(ReadError::Limit);
        }
        let read_input::Frame::Query(request) = frame else {
            unreachable!();
        };

        // Unshipped and unknown operation tags decode to an absent operation.
        if request.revision != REVISION
            || !request.require.is_empty()
            || !matches!(request.operation, Some(query::Operation::Capture(_)))
        {
            return Err(ReadError::Unsupported);
        }
        let database = id(&request.database)?;
        let key =
            PublicKey::from_prefixed_string(&request.public_key).map_err(|_| ReadError::Denied)?;
        if key.to_prefixed_string() != request.public_key {
            return Err(ReadError::Denied);
        }
        let identity = request.identity.ok_or(ReadError::Denied)?;
        if identity.delegation.len() > MAX_DELEGATION_STEPS {
            return Err(ReadError::Limit);
        }
        use signer_identity::Hint;
        let hint = match identity.hint {
            Some(Hint::Key(k)) if k == request.public_key => KeyHint::from_pubkey(&key),
            Some(Hint::Name(name)) => KeyHint::from_name(name),
            Some(Hint::Global(true)) if identity.delegation.is_empty() => KeyHint::global(&key),
            _ => return Err(ReadError::Denied),
        };
        let path = identity
            .delegation
            .iter()
            .map(|tree| {
                Ok(DelegationStep {
                    tree: id(tree)?,
                    tips: Vec::new(),
                })
            })
            .collect::<Result<Vec<_>, ReadError>>()?;
        let identity = if path.is_empty() {
            SigKey::Direct { hint }
        } else {
            SigKey::Delegation { path, hint }
        };
        Ok(Self {
            database,
            key,
            identity,
        })
    }

    // A canonical, length-delimited semantic transcript; not Protobuf bytes.
    pub fn transcript(&self, challenge: &Challenge) -> Vec<u8> {
        fn field(dst: &mut Vec<u8>, data: &[u8]) {
            dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
            dst.extend_from_slice(data);
        }
        let mut dst = b"eidetica.service.v1/Reads/Read\0".to_vec();
        dst.extend_from_slice(&REVISION.to_be_bytes());
        field(&mut dst, &challenge.producer);
        field(&mut dst, &challenge.nonce);
        field(&mut dst, self.database.to_string().as_bytes());
        field(&mut dst, self.key.to_prefixed_string().as_bytes());
        let hint = self.identity.hint();
        if hint.is_global {
            dst.push(3);
        } else if let Some(name) = &hint.name {
            dst.push(2);
            field(&mut dst, name.as_bytes());
        } else {
            dst.push(1); // The only possible key hint is the key above.
        }
        let path = match &self.identity {
            SigKey::Direct { .. } => &[][..],
            SigKey::Delegation { path, .. } => &path[..],
        };
        dst.extend_from_slice(&(path.len() as u32).to_be_bytes());
        for step in path {
            field(&mut dst, step.tree.to_string().as_bytes());
        }
        dst.push(1); // Capture has no caller-supplied fields.
        dst
    }

    pub fn wire_context(&self, producer: [u8; 16], at: &Cut) -> Context {
        Context {
            producer: producer.to_vec(),
            database: self.database.to_string(),
            at: Some(snapshot(at)),
            format: Format::Snapshot.into(),
        }
    }
}
