//! Registration and raw login CAS share this predicate under the storage writer fence.
use std::collections::BTreeMap;

pub(crate) use super::PREFIX;
use super::{AccountError, KeyStorage, LoginRecord};
use crate::{
    Result,
    account::local_state::{LocalAccountState, record_name},
};

fn checked(bytes: &[u8], matches: impl FnOnce(&str) -> bool) -> Result<LoginRecord> {
    let row: LoginRecord =
        serde_json::from_slice(bytes).map_err(|_| AccountError::InvalidLocalState)?;
    let KeyStorage::Encrypted { bundle } = &row.info.credentials.bundle;
    if row.login_id.is_empty()
        || row.info.account_id.is_empty()
        || !matches(&row.info.username)
        || !bundle.has_valid_shape()
    {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(row)
}

pub(crate) fn decode(bytes: &[u8], matches: impl FnOnce(&str) -> bool) -> Result<String> {
    Ok(checked(bytes, matches)?.login_id)
}

pub(crate) fn occupied_name(name: &str) -> AccountError {
    AccountError::LoginNameAlreadyExists {
        username: name.strip_prefix(PREFIX).unwrap_or(name).to_owned(),
    }
}

pub(crate) struct Reservation {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) bytes: Vec<u8>,
}

/// Call only after comparing the observed bytes. A replacement doesn't own a
/// new slot, even for historical logins whose state hasn't been initialized.
pub(crate) fn prepare(
    name: &str,
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> Result<Option<Reservation>> {
    let matches = |username: &str| name.strip_prefix(PREFIX) == Some(username);
    let new = checked(replacement, matches)?;
    if let Some(old) = expected {
        let old = checked(old, matches)?;
        if old.login_id != new.login_id
            || old.info.account_id != new.info.account_id
            || old.info.credentials.root_key_id != new.info.credentials.root_key_id
        {
            return Err(AccountError::InvalidLocalState.into());
        }
        return Ok(None);
    }
    if new
        .login_id
        .starts_with(crate::backend::private_cache::SIGNER_SCOPE_PREFIX)
    {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(Some(Reservation {
        name: record_name(&new.login_id),
        id: new.login_id,
        bytes: serde_json::to_vec(&LocalAccountState::default())
            .map_err(|_| AccountError::InvalidLocalState)?,
    }))
}

/// Positions are stable only until the enclosing write guard is released.
/// `open(Some(p))` visits all positions greater than p, not necessarily in order.
pub(crate) trait Directory {
    type Position: Copy + Send;
    type Cursor: Send;
    async fn open(&mut self, after: Option<Self::Position>) -> Result<Self::Cursor>;
    async fn next(&mut self, cursor: &mut Self::Cursor)
    -> Result<Option<(Self::Position, String)>>;
    async fn close(&mut self, cursor: Self::Cursor) -> Result<()>;
    async fn replay(&mut self, at: Self::Position) -> Result<String>;
}

type Tag = [u8; 32];
struct Slot<P> {
    first: P,
    collision: bool,
}

pub(crate) async fn scan(rows: &mut impl Directory, new_id: Option<&str>) -> Result<()> {
    scan_windows(rows, new_id, 32_768, |id| {
        *blake3::hash(id.as_bytes()).as_bytes()
    })
    .await
}

/// Keep the smallest K tags above the watermark. The maximum only decreases
/// once full, so no evicted tag can re-enter this window. Advance only after
/// a complete pass, including exact replay. Never retain historical IDs in
/// the window: their decoded lengths need not be bounded.
async fn scan_windows<D: Directory>(
    rows: &mut D,
    new_id: Option<&str>,
    capacity: usize,
    tag: fn(&str) -> Tag,
) -> Result<()> {
    let mut watermark = None;
    loop {
        let mut window = BTreeMap::<Tag, Slot<D::Position>>::new();
        let mut overflow = false;
        let mut cursor = rows.open(None).await?;
        while let Some((position, id)) = rows.next(&mut cursor).await? {
            if new_id == Some(id.as_str()) {
                return Err(AccountError::InvalidLocalState.into());
            }
            let hash = tag(&id);
            if watermark.is_some_and(|lo| hash <= lo) {
                continue;
            }
            if let Some(slot) = window.get_mut(&hash) {
                if rows.replay(slot.first).await? == id {
                    return Err(AccountError::InvalidLocalState.into());
                }
                slot.collision = true;
                continue;
            }
            if window.len() == capacity {
                overflow = true;
                if hash > *window.last_key_value().unwrap().0 {
                    continue;
                }
                window.pop_last();
            }
            window.insert(
                hash,
                Slot {
                    first: position,
                    collision: false,
                },
            );
        }
        rows.close(cursor).await?;
        // Two later rows in a colliding group can be equal to one another
        // but not to the representative. Compare every pair exactly.
        for (wanted, slot) in window {
            watermark = Some(wanted);
            if !slot.collision {
                continue;
            }
            let mut outer = rows.open(None).await?;
            while let Some((at, id)) = rows.next(&mut outer).await? {
                if tag(&id) != wanted {
                    continue;
                }
                let mut inner = rows.open(Some(at)).await?;
                while let Some((_, other)) = rows.next(&mut inner).await? {
                    if other == id {
                        return Err(AccountError::InvalidLocalState.into());
                    }
                }
                rows.close(inner).await?;
            }
            rows.close(outer).await?;
        }
        if !overflow {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rows(&'static [&'static str]);
    impl Directory for Rows {
        type Position = usize;
        type Cursor = std::ops::Range<usize>;
        async fn open(&mut self, after: Option<usize>) -> Result<Self::Cursor> {
            Ok(after.map_or(0, |n| n + 1)..self.0.len())
        }
        async fn next(&mut self, cursor: &mut Self::Cursor) -> Result<Option<(usize, String)>> {
            Ok(cursor.next().map(|n| (n, self.0[n].to_owned())))
        }
        async fn close(&mut self, _: Self::Cursor) -> Result<()> {
            Ok(())
        }
        async fn replay(&mut self, n: usize) -> Result<String> {
            Ok(self.0[n].to_owned())
        }
    }

    #[tokio::test]
    async fn provision_exact_replay_after_eviction() {
        let tag = |id: &str| [id.as_bytes()[0]; 32];
        let mut unique = Rows(&["z1", "z2", "b", "a", "z3", "c"]);
        scan_windows(&mut unique, None, 2, tag).await.unwrap();
        let mut duplicate = Rows(&["z1", "z2", "b", "a", "z2", "c"]);
        assert!(scan_windows(&mut duplicate, None, 2, tag).await.is_err());
    }
}
