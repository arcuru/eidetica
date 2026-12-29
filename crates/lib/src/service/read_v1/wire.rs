use crate::{
    ID, Snapshot as Cut,
    auth::{
        DelegationStep, KeyHint, PublicKey, SigKey,
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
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
// Leave room for the nested frame/result/bytes tags and lengths.
pub(super) const ENTRY_BYTES: usize = MESSAGE_BYTES - 12;
pub(super) const MAX_TIPS: usize = 64;
pub(super) const ACTIVE_READS: usize = 4;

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

#[derive(Clone, Copy)]
pub(super) enum EntryOp {
    GetEntry,
    VerifyEntrySignature,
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
        Self::signer(&request.database, &request.public_key, request.identity)
    }

    pub fn entry(request: EntryQuery) -> Result<(Self, ID), ReadError> {
        let frame = entry_input::Frame::Query(request);
        if frame.encoded_len() > MESSAGE_BYTES {
            return Err(ReadError::Limit);
        }
        let entry_input::Frame::Query(request) = frame else {
            unreachable!();
        };
        if request.revision != REVISION {
            return Err(ReadError::Unsupported);
        }
        Ok((
            Self::signer(&request.database, &request.public_key, request.identity)?,
            id(&request.id)?,
        ))
    }

    fn signer(
        database: &str,
        public_key: &str,
        identity: Option<SignerIdentity>,
    ) -> Result<Self, ReadError> {
        let database = id(database)?;
        let key = PublicKey::from_prefixed_string(public_key).map_err(|_| ReadError::Denied)?;
        if key.to_prefixed_string() != public_key {
            return Err(ReadError::Denied);
        }
        let identity = identity.ok_or(ReadError::Denied)?;
        if identity.delegation.len() > MAX_DELEGATION_STEPS {
            return Err(ReadError::Limit);
        }
        use signer_identity::Hint;
        let hint = match identity.hint {
            Some(Hint::Key(k)) if k == public_key => KeyHint::from_pubkey(&key),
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
        self.proof(challenge, None)
    }

    pub fn entry_transcript(&self, challenge: &Challenge, op: EntryOp, id: &ID) -> Vec<u8> {
        self.proof(challenge, Some((op, id)))
    }

    fn proof(&self, challenge: &Challenge, entry: Option<(EntryOp, &ID)>) -> Vec<u8> {
        fn field(dst: &mut Vec<u8>, data: &[u8]) {
            dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
            dst.extend_from_slice(data);
        }
        let domain: &[u8] = match entry {
            None => b"eidetica.service.v1/Reads/Read\0",
            Some((EntryOp::GetEntry, _)) => b"eidetica.service.v1/Reads/GetEntry\0",
            Some((EntryOp::VerifyEntrySignature, _)) => {
                b"eidetica.service.v1/Reads/VerifyEntrySignature\0"
            }
        };
        let mut dst = domain.to_vec();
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
        if let Some((_, id)) = entry {
            field(&mut dst, id.to_string().as_bytes());
        } else {
            dst.push(1); // Capture has no caller-supplied fields.
        }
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
