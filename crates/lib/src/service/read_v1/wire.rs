use crate::{
    ID, Snapshot as Cut,
    auth::{
        DelegationStep, KeyHint, PublicKey, SigKey,
        validation::delegation::{MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
    },
    state::{ComputedDoc, ReadContext, ReadScope},
};

use super::{
    ReadError,
    table_body::{Budget, check_key},
};

#[cfg(test)]
mod tests;

// Keep the generated transport DTOs out of the Rust SDK surface.
pub(super) mod pb {
    tonic::include_proto!("eidetica.service.v1");
}
pub(super) use pb::*;

pub(super) const REVISION: u32 = 1;
pub(super) const STATE: &str = "state-v1";
pub(super) const TABLE: &str = "table-v1";
const TABLE_OP: u8 = 22;
const TABLE_PROJECTION: &str = "eidetica/table/rows";
const TABLE_PROJECTION_VERSION: u32 = 0;
const TABLE_POSITION_VERSION: u32 = 1;
pub(super) const CHUNK_BYTES: usize = 64 * 1024;
pub(super) const MESSAGE_BYTES: usize = 2 * CHUNK_BYTES;
pub(super) const OBJECT_BYTES: usize = 32 * 1024 * 1024;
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
    pub operation: Operation,
}

pub(super) enum Operation {
    Capture,
    State {
        at: Cut,
        store: String,
    },
    Table(TablePlan),
    Store {
        kind: StoreKind,
        at: Cut,
        store: String,
    },
}

#[derive(Clone, Copy)]
pub(super) enum StoreKind {
    Parents = 38,
    Doc = 39,
}

impl StoreKind {
    pub(super) fn extension(self) -> &'static str {
        match self {
            Self::Parents => "store-parents-v1",
            Self::Doc => "store-doc-v1",
        }
    }

    fn format(self) -> Format {
        match self {
            Self::Parents => Format::StoreParents,
            Self::Doc => Format::StoreDoc,
        }
    }

    fn parse(self, require: &[String], request: StoreAt) -> Result<Operation, ReadError> {
        if require != [self.extension()] || request.store.is_empty() || request.store.len() > 256 {
            return Err(ReadError::Unsupported);
        }
        Ok(Operation::Store {
            kind: self,
            at: cut(request.at.as_ref())?,
            store: request.store,
        })
    }
}

pub(super) struct TablePlan {
    pub(super) selection: TableCut,
    pub(super) budget: Budget,
    pub(super) after: Option<Vec<u8>>,
}

#[derive(PartialEq, Eq)]
pub(super) struct TableCut {
    pub(super) store: String,
    pub(super) target: Cut,
    pub(super) base: Option<Cut>, // Present exactly for Delta.
}

impl TableCut {
    pub(super) fn wire_selection(&self) -> TableSelection {
        TableSelection {
            mode: self.mode().into(),
            projection: TABLE_PROJECTION.to_owned(),
            projection_version: TABLE_PROJECTION_VERSION,
            format: Format::Table.into(),
            store: self.store.clone(),
            target: Some(snapshot(&self.target)),
            base: self.base.as_ref().map(snapshot),
        }
    }

    fn mode(&self) -> TableMode {
        if self.base.is_some() {
            TableMode::Delta
        } else {
            TableMode::Page
        }
    }

    fn parse(selection: Option<TableSelection>) -> Result<Self, ReadError> {
        let selection = selection.ok_or(ReadError::Unsupported)?;
        if selection.format != Format::Table as i32
            || selection.projection != TABLE_PROJECTION
            || selection.projection_version != TABLE_PROJECTION_VERSION
            || selection.store.len() > 256
            || selection.store.starts_with('_')
            || selection.store.split('.').any(str::is_empty)
        {
            return Err(ReadError::Unsupported);
        }
        let base = match TableMode::try_from(selection.mode) {
            Ok(TableMode::Page) if selection.base.is_none() => None,
            Ok(TableMode::Delta) => Some(cut(selection.base.as_ref())?),
            _ => return Err(ReadError::Unsupported),
        };
        Ok(Self {
            store: selection.store,
            target: cut(selection.target.as_ref())?,
            base,
        })
    }
}

impl TablePlan {
    fn parse(
        table: TableQuery,
        database: &str,
        public_key: &str,
        identity: Option<&SignerIdentity>,
        object_cap: usize,
    ) -> Result<Self, ReadError> {
        let selection = TableCut::parse(table.selection)?;
        let budget = Budget {
            rows: table.max_rows as usize,
            bytes: table.max_body_bytes as usize,
        };
        budget.check(object_cap)?;
        let after = if let Some(resume) = table.resume {
            // The signer fields must equal the request's canonical fields;
            // the enclosing plan still has to prove that signer on this RPC.
            if resume.version != TABLE_POSITION_VERSION
                || resume.database != database
                || resume.public_key != public_key
                || resume.identity.as_ref() != identity
                || TableCut::parse(resume.selection)? != selection
            {
                return Err(ReadError::InvalidData("Table position scope mismatch"));
            }
            let key = resume
                .after_key
                .ok_or(ReadError::InvalidData("missing Table position key"))?;
            check_key(&key)?;
            Some(key)
        } else {
            None
        };
        Ok(Self {
            selection,
            budget,
            after,
        })
    }

    fn append_transcript(&self, dst: &mut Vec<u8>) {
        let TableCut {
            store,
            target,
            base,
        } = &self.selection;
        dst.extend_from_slice(&[TABLE_OP, self.selection.mode() as u8]);
        field(dst, TABLE_PROJECTION.as_bytes());
        dst.extend_from_slice(&TABLE_PROJECTION_VERSION.to_be_bytes());
        dst.push(Format::Table as u8);
        field(dst, store.as_bytes());
        append_cut(dst, target);
        dst.push(u8::from(base.is_some()));
        if let Some(base) = base {
            append_cut(dst, base);
        }
        dst.extend_from_slice(&(self.budget.rows as u32).to_be_bytes());
        dst.extend_from_slice(&(self.budget.bytes as u32).to_be_bytes());
        dst.push(u8::from(self.after.is_some()));
        if let Some(after) = &self.after {
            field(dst, after);
        }
    }
}

fn field(dst: &mut Vec<u8>, data: &[u8]) {
    dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
    dst.extend_from_slice(data);
}

fn append_cut(dst: &mut Vec<u8>, at: &Cut) {
    dst.extend_from_slice(&(at.len() as u32).to_be_bytes());
    for tip in at {
        field(dst, tip.to_string().as_bytes());
    }
}

impl Plan {
    pub(super) fn table_position(
        &self,
        selection: &TableCut,
        key: Vec<u8>,
    ) -> Result<TablePosition, ReadError> {
        Ok(TablePosition {
            version: TABLE_POSITION_VERSION,
            database: self.database.to_string(),
            public_key: self.key.to_prefixed_string(),
            identity: Some(identity(&self.identity, &self.key)?),
            selection: Some(selection.wire_selection()),
            after_key: Some(key),
        })
    }

    pub fn parse(request: Query) -> Result<Self, ReadError> {
        Self::parse_with_object_cap(request, OBJECT_BYTES)
    }

    pub(super) fn parse_with_object_cap(
        request: Query,
        object_cap: usize,
    ) -> Result<Self, ReadError> {
        // Tonic's message limit applies to the ReadInput payload, including
        // the Query field tag and length, not just the inner Query.
        if prost::encoding::message::encoded_len(1, &request) > MESSAGE_BYTES {
            return Err(ReadError::Limit);
        }
        if request.revision != REVISION {
            return Err(ReadError::Unsupported);
        }
        // Unshipped and unknown operation tags decode to an absent operation.
        let operation = match request.operation {
            Some(query::Operation::Capture(_)) if request.require.is_empty() => Operation::Capture,
            Some(query::Operation::State(state))
                if request.require == [STATE]
                    && state.projection == ComputedDoc::PROJECTION
                    && !state.store.is_empty()
                    && state.store.len() <= 256 =>
            {
                Operation::State {
                    at: cut(state.at.as_ref())?,
                    store: state.store,
                }
            }
            Some(query::Operation::Table(table)) if request.require == [TABLE] => {
                Operation::Table(TablePlan::parse(
                    *table,
                    &request.database,
                    &request.public_key,
                    request.identity.as_ref(),
                    object_cap,
                )?)
            }
            Some(query::Operation::StoreParents(requested)) => {
                StoreKind::Parents.parse(&request.require, requested)?
            }
            Some(query::Operation::StoreDoc(requested)) => {
                StoreKind::Doc.parse(&request.require, requested)?
            }
            _ => return Err(ReadError::Unsupported),
        };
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
            operation,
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
        match &self.operation {
            Operation::Capture => dst.push(1),
            Operation::State { at, store } => {
                dst.push(2);
                field(&mut dst, store.as_bytes());
                field(&mut dst, ComputedDoc::PROJECTION.as_bytes());
                append_cut(&mut dst, at);
            }
            Operation::Table(table) => table.append_transcript(&mut dst),
            Operation::Store { kind, at, store } => {
                dst.push(*kind as u8);
                field(&mut dst, store.as_bytes());
                append_cut(&mut dst, at);
            }
        }
        dst
    }

    pub fn context(&self, at: &Cut) -> ReadContext {
        ReadContext::at(self.database.clone(), at.clone(), ReadScope::Verified)
    }

    pub fn wire_context(&self, producer: [u8; 16], captured: &Cut) -> Context {
        let (at, format, store, projection, table) = match &self.operation {
            Operation::Capture => (captured, Format::Snapshot, "", "", None),
            Operation::State { at, store } => (
                at,
                Format::Doc,
                store.as_str(),
                ComputedDoc::PROJECTION,
                None,
            ),
            Operation::Table(table) => (
                &table.selection.target,
                Format::Table,
                table.selection.store.as_str(),
                TABLE_PROJECTION,
                Some(TableContext {
                    mode: table.selection.mode().into(),
                    base: table.selection.base.as_ref().map(snapshot),
                    projection_version: TABLE_PROJECTION_VERSION,
                    max_rows: table.budget.rows as u32,
                    max_body_bytes: table.budget.bytes as u32,
                    after_key: table.after.clone(),
                }),
            ),
            Operation::Store { kind, at, store } => (at, kind.format(), store.as_str(), "", None),
        };
        Context {
            producer: producer.to_vec(),
            database: self.database.to_string(),
            at: Some(snapshot(at)),
            format: format.into(),
            store: store.to_owned(),
            projection: projection.to_owned(),
            table,
        }
    }
}
