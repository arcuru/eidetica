//! One proof, one pinned cut, one response. No detached producer or prefetch.
//! Control frames are JSON; each Block is followed by exactly `len` bytes in
//! maximal raw frames (except the last). All frames have a big-endian u16 size.

use std::collections::HashSet;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::HISTORY_LIMITS;
use crate::{
    Entry, ID, Result, Snapshot,
    sync::{
        SyncError,
        handler::{HistorySink, SyncHandler},
        protocol::HistoryRequest,
    },
};

const FRAME: usize = 32 * 1024;
const PROOF: usize = 16 * 1024; // Includes a JSON-encoded ML-DSA-44 proof.

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Context {
    tree: ID,
    nonce: Vec<u8>,
    cut: Snapshot,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Control {
    Start(Context),
    Block { id: ID, len: u32 },
    End(Context),
    Denied,
}

fn invalid() -> SyncError {
    SyncError::SyncProtocolError("invalid or incomplete History stream".into())
}

async fn write_frame(out: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > FRAME {
        return Err(invalid().into());
    }
    out.write_u16(bytes.len() as u16).await?;
    out.write_all(bytes).await?;
    Ok(())
}

async fn control(out: &mut (impl AsyncWrite + Unpin), value: &impl Serialize) -> Result<()> {
    write_frame(out, &serde_json::to_vec(value).map_err(|_| invalid())?).await
}

async fn read<T: DeserializeOwned>(input: &mut (impl AsyncRead + Unpin), max: usize) -> Result<T> {
    let len = input.read_u16().await? as usize;
    if len == 0 || len > max {
        return Err(invalid().into());
    }
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes).map_err(|_| invalid())?)
}

async fn eof(input: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    if input.read(&mut [0]).await? != 0 {
        return Err(invalid().into());
    }
    Ok(())
}

struct Sender<'a, W> {
    out: &'a mut W,
    request: &'a HistoryRequest,
    started: bool,
}

impl HistoryRequest {
    fn context(&self, cut: &Snapshot) -> Context {
        Context {
            tree: self.tree_id.clone(),
            nonce: self.auth.nonce.clone(),
            cut: cut.clone(),
        }
    }
}

impl<W: AsyncWrite + Unpin> Sender<'_, W> {
    async fn block(&mut self, cut: &Snapshot, id: &ID, bytes: Vec<u8>) -> Result<()> {
        if !self.started {
            self.started = true;
            control(self.out, &Control::Start(self.request.context(cut))).await?;
        }
        if bytes.is_empty() || bytes.len() > HISTORY_LIMITS.block_bytes {
            return Err(invalid().into());
        }
        control(
            self.out,
            &Control::Block {
                id: id.clone(),
                len: bytes.len() as u32,
            },
        )
        .await?;
        for chunk in bytes.chunks(FRAME) {
            write_frame(self.out, chunk).await?;
        }
        Ok(())
    }
}

pub(in crate::sync) async fn serve(
    input: &mut (impl AsyncRead + Unpin),
    out: &mut (impl AsyncWrite + Unpin + Send),
    handler: &dyn SyncHandler,
) -> Result<()> {
    let request = read(input, PROOF).await?;
    eof(input).await?;
    let mut sender = Sender {
        out,
        request: &request,
        started: false,
    };
    // Acknowledge only after the write. Dropping this future cancels both halves,
    // including a producer still proving policy or discovering ancestry.
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let produce = handler.handle_history(&request, HistorySink(tx));
    tokio::pin!(produce);
    let completed = loop {
        tokio::select! {
            result = &mut produce => break result,
            Some(block) = rx.recv() => {
                sender.block(&block.cut, &block.id, block.bytes).await?;
                block.written.send(()).map_err(|_| invalid())?;
            }
        }
    };
    let terminal = match completed {
        Ok(cut) if sender.started => Control::End(request.context(&cut)),
        Err(_) if !sender.started => Control::Denied,
        _ => return Err(invalid().into()),
    };
    control(out, &terminal).await?;
    out.shutdown().await?;
    Ok(())
}

pub(in crate::sync) async fn send_request(
    out: &mut (impl AsyncWrite + Unpin),
    request: &HistoryRequest,
) -> Result<()> {
    control(out, request).await?;
    out.shutdown().await?;
    Ok(())
}

pub(in crate::sync) async fn receive(
    input: &mut (impl AsyncRead + Unpin),
    request: &HistoryRequest,
    mut sink: impl AsyncFnMut(&Snapshot, &ID, Vec<u8>) -> Result<()>,
) -> Result<Snapshot> {
    let start = match read(input, FRAME).await? {
        Control::Start(c)
            if !c.cut.is_empty() && c.tree == request.tree_id && c.nonce == request.auth.nonce =>
        {
            c
        }
        Control::Denied => {
            return Err(SyncError::PermissionDenied("history unavailable".into()).into());
        }
        _ => return Err(invalid().into()),
    };
    let mut remaining = HISTORY_LIMITS;
    let mut seen = HashSet::new();
    let mut tips = HashSet::new();
    loop {
        let (id, len) = match read(input, FRAME).await? {
            Control::Block { id, len } => (id, len as usize),
            Control::End(end)
                if end == start
                    && end.cut.len() == tips.len()
                    && end.cut.iter().all(|id| tips.contains(id)) =>
            {
                eof(input).await?;
                return Ok(end.cut);
            }
            _ => return Err(invalid().into()),
        };
        if len == 0
            || len > remaining.block_bytes
            || seen.len() >= remaining.index_ids
            || seen.contains(&id)
        {
            return Err(invalid().into());
        }
        remaining.bytes = remaining.bytes.checked_sub(len).ok_or_else(invalid)?;
        let mut bytes = vec![0; len];
        for chunk in bytes.chunks_mut(FRAME) {
            if input.read_u16().await? as usize != chunk.len() {
                return Err(invalid().into());
            }
            input.read_exact(chunk).await?;
        }
        if ID::from_dagcbor_bytes(&bytes) != id {
            return Err(invalid().into());
        }
        let entry: Entry = serde_ipld_dagcbor::from_slice(&bytes).map_err(|_| invalid())?;
        entry.validate()?;
        if entry.canonical_bytes()? != bytes
            || !entry.in_tree(&start.tree)
            || entry.is_root() != seen.is_empty()
        {
            return Err(invalid().into());
        }
        let parents = entry.parents()?;
        drop(entry);
        remaining.edges = remaining
            .edges
            .checked_sub(parents.len())
            .ok_or_else(invalid)?;
        if parents.is_empty() != seen.is_empty() || !parents.iter().all(|id| seen.contains(id)) {
            return Err(invalid().into());
        }
        for parent in parents {
            tips.remove(&parent);
        }
        seen.insert(id.clone());
        tips.insert(id.clone());
        sink(&start.cut, &id, bytes).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::crypto::PrivateKey;

    #[tokio::test]
    async fn peer_history_requires_canonical_block_exact_cut_and_fin() -> Result<()> {
        let root = Entry::root_builder().build()?;
        let id = root.id();
        let cut = Snapshot::from([id.clone()]);
        let key = PrivateKey::generate();
        let request = HistoryRequest::sign(&key, &key.public_key(), &id, 1)?;
        let other = Snapshot::from([ID::from_bytes(b"other")]);
        let decode =
            async |mut bytes: &[u8]| receive(&mut bytes, &request, async |_, _, _| Ok(())).await;
        let mut prefix = Vec::new();
        let mut sender = Sender {
            out: &mut prefix,
            request: &request,
            started: false,
        };
        sender.block(&cut, &id, root.canonical_bytes()?).await?;
        let mut complete = prefix.clone();
        control(&mut complete, &Control::End(request.context(&cut))).await?;
        assert_eq!(decode(&complete).await?, cut);
        for len in [0, 1, prefix.len() - 1, prefix.len(), complete.len() - 1] {
            assert!(decode(&complete[..len]).await.is_err());
        }
        let mut trailing = complete.clone();
        trailing.push(0);
        assert!(decode(&trailing).await.is_err());
        let mut corrupt = complete;
        corrupt[prefix.len() - 1] ^= 1;
        assert!(decode(&corrupt).await.is_err());
        control(&mut prefix, &Control::End(request.context(&other))).await?;
        assert!(decode(&prefix).await.is_err());

        // Consistent envelopes still cannot substitute a different frontier.
        let mut wrong = Vec::new();
        let mut sender = Sender {
            out: &mut wrong,
            request: &request,
            started: false,
        };
        sender.block(&other, &id, root.canonical_bytes()?).await?;
        control(&mut wrong, &Control::End(request.context(&other))).await?;
        assert!(decode(&wrong).await.is_err());

        let mut oversized = Vec::new();
        control(&mut oversized, &Control::Start(request.context(&cut))).await?;
        control(&mut oversized, &Control::Block { id, len: u32::MAX }).await?;
        assert!(matches!(
            decode(&oversized).await,
            Err(crate::Error::Sync(_))
        ));
        let proof = ((PROOF + 1) as u16).to_be_bytes();
        assert!(matches!(
            read::<HistoryRequest>(&mut proof.as_slice(), PROOF).await,
            Err(crate::Error::Sync(_))
        ));
        Ok(())
    }
}
