use crate::{
    ID, Snapshot as Cut,
    auth::{
        DelegationStep, KeyHint, PublicKey, SigKey,
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    blob::{BlobFetchAttempt, MAX_BLOB_AVAILABILITY_BATCH, WantedBlobState, WantedBlobStatus},
    instance::wanted_blobs::validate_status_cids,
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
// A short metadata-only batch; the SDK chunks larger fixed lists sequentially.
pub(super) const BLOB_STATUS_BATCH: usize = MAX_BLOB_AVAILABILITY_BATCH;
// Base32lower multibase prefix plus 58 unpadded characters for the four
// single-byte CIDv1/raw/BLAKE3-256/length fields and the 32-byte digest.
const BLOB_CID_TEXT_BYTES: usize = 59;

pub(super) fn field(dst: &mut Vec<u8>, data: &[u8]) {
    dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
    dst.extend_from_slice(data);
}

fn public_key(text: &str) -> Result<PublicKey, ReadError> {
    let key = PublicKey::from_prefixed_string(text).map_err(|_| ReadError::Denied)?;
    if key.to_prefixed_string() != text {
        return Err(ReadError::Denied);
    }
    Ok(key)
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
        let key = public_key(&request.public_key)?;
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

impl BlobStatusQuery {
    pub(super) fn parse(&self) -> Result<(PublicKey, Vec<ID>), ReadError> {
        if self.revision != REVISION {
            return Err(ReadError::Unsupported);
        }
        if self.cids.len() > BLOB_STATUS_BATCH {
            return Err(ReadError::Limit);
        }
        let key = public_key(&self.public_key)?;
        Ok((key, blob_ids(&self.cids)?))
    }

    // Bind proof to this operation, the serving incarnation, and the ordered
    // list (including duplicates). The server validates all strings first.
    pub(super) fn transcript(&self, challenge: &Challenge) -> Vec<u8> {
        let mut dst = b"eidetica.service.v1/Reads/BlobStatus\0".to_vec();
        dst.extend_from_slice(&self.revision.to_be_bytes());
        field(&mut dst, &challenge.producer);
        field(&mut dst, &challenge.nonce);
        field(&mut dst, self.public_key.as_bytes());
        dst.extend_from_slice(&(self.cids.len() as u32).to_be_bytes());
        for cid in &self.cids {
            field(&mut dst, cid.as_bytes());
        }
        dst
    }
}

pub(super) fn blob_ids(names: &[String]) -> Result<Vec<ID>, ReadError> {
    let cids = names
        .iter()
        .map(|text| {
            // Bound generic multibase decoding before handing it untrusted text.
            if text.len() != BLOB_CID_TEXT_BYTES
                || !text.strip_prefix('b').is_some_and(|body| {
                    body.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
                })
            {
                return Err(ReadError::InvalidData("expected canonical raw blob CID"));
            }
            let cid = ID::parse(text).map_err(|_| ReadError::InvalidData("invalid blob CID"))?;
            if cid.to_string() != *text {
                return Err(ReadError::InvalidData("noncanonical blob CID"));
            }
            Ok(cid)
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_status_cids(&cids).map_err(|_| ReadError::InvalidData("invalid blob CID"))?;
    Ok(cids)
}

impl From<WantedBlobStatus> for BlobStatusRow {
    fn from(status: WantedBlobStatus) -> Self {
        use blob_status_row::State;
        let state = match status.state {
            WantedBlobState::Available => State::Available(WholeBlob {}),
            WantedBlobState::Pending { last_fetch } => State::Pending(PendingBlob {
                last_fetch: last_fetch.map(|a| BlobFetchOutcome {
                    providers: a.providers,
                    absent: a.absent,
                    unreachable: a.unreachable,
                    stalled: a.stalled,
                    invalid: a.invalid,
                    unsupported: a.unsupported,
                    failed: a.failed,
                }),
            }),
        };
        Self {
            cid: status.cid.to_string(),
            state: Some(state),
        }
    }
}

impl BlobStatusRows {
    pub(super) fn into_statuses(self, cids: &[ID]) -> Result<Vec<WantedBlobStatus>, ReadError> {
        use blob_status_row::State;
        if self.rows.len() != cids.len() {
            return Err(ReadError::InvalidData("blob status cardinality mismatch"));
        }
        self.rows
            .into_iter()
            .zip(cids)
            .map(|(row, cid)| {
                if row.cid != cid.to_string() {
                    return Err(ReadError::InvalidData("blob status CID mismatch"));
                }
                let state = match row.state {
                    Some(State::Available(_)) => WantedBlobState::Available,
                    Some(State::Pending(pending)) => WantedBlobState::Pending {
                        last_fetch: pending.last_fetch.map(decode_fetch_outcome).transpose()?,
                    },
                    None => return Err(ReadError::InvalidData("missing blob status state")),
                };
                Ok(WantedBlobStatus {
                    cid: cid.clone(),
                    state,
                })
            })
            .collect()
    }
}

fn decode_fetch_outcome(a: BlobFetchOutcome) -> Result<BlobFetchAttempt, ReadError> {
    let outcomes = [
        a.absent,
        a.unreachable,
        a.stalled,
        a.invalid,
        a.unsupported,
        a.failed,
    ];
    if outcomes.into_iter().map(u64::from).sum::<u64>() != u64::from(a.providers) {
        return Err(ReadError::InvalidData("inconsistent blob fetch outcomes"));
    }
    Ok(BlobFetchAttempt {
        providers: a.providers,
        absent: a.absent,
        unreachable: a.unreachable,
        stalled: a.stalled,
        invalid: a.invalid,
        unsupported: a.unsupported,
        failed: a.failed,
    })
}
