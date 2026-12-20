//! Login-directory checks and atomic publication under the InMemory lock.

use std::{
    collections::{BTreeMap, btree_map},
    ops::Bound::{Excluded, Included, Unbounded},
    sync::Arc,
};

use tokio::{runtime::Handle, sync::OwnedSemaphorePermit};

use super::{InMemory, storage};
use crate::{
    Result,
    account::{
        AccountError,
        local_logins::directory::{Directory, PREFIX, Reservation, decode, prepare, scan},
    },
    backend::{ValidatedInstall, errors::BackendError},
    snapshot::Snapshot,
};

impl InMemory {
    async fn acquire_login_permit(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.login_write_permit)
            .acquire_owned()
            .await
            .expect("the login writer semaphore is never closed")
    }

    pub(super) async fn compare_exchange_login(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        let permit = self.acquire_login_permit().await;
        let inner = Arc::clone(&self.inner);
        let name = name.to_owned();
        let expected = expected.map(<[u8]>::to_vec);
        let replacement = replacement.to_vec();

        // Once handed off, the writer owns admission and runs even if the caller drops.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut inner = inner.write().unwrap();
            let records = &mut inner.local_accounts;
            if records.get(&name).map(Vec::as_slice) != expected.as_deref() {
                return Ok(false);
            }

            let reservation = prepare_login(records, &name, expected.as_deref(), &replacement)?;
            if let Some(state) = reservation {
                records.insert(state.name, state.bytes);
            }
            records.insert(name, replacement);
            Ok(true)
        })
        .await
        .map_err(|_| BackendError::LocalLoginOutcomeUnknown)?
    }

    pub(super) async fn install_login(&self, install: &ValidatedInstall) -> Result<()> {
        let permit = self.acquire_login_permit().await;
        let inner = Arc::clone(&self.inner);
        let ValidatedInstall {
            name,
            bytes,
            genesis,
            cuts,
            pins,
        } = install.clone();

        // As with CAS, cancellation after handoff does not cancel the writer.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut inner = inner.write().unwrap();
            let state = prepare_new_login(&inner.local_accounts, &name, &bytes)?;
            for (tree, tips) in &cuts {
                if storage::verified_snapshot(&inner, tree) != Snapshot::from(tips.as_slice())
                    || tips
                        .iter()
                        .any(|id| storage::verified_entry_in_tree(&inner, tree, id).is_none())
                {
                    return Err(AccountError::InvalidLocalState.into());
                }
            }
            for (tree, members) in &pins {
                if members
                    .iter()
                    .any(|id| storage::verified_entry_in_tree(&inner, tree, id).is_none())
                {
                    return Err(AccountError::InvalidLocalState.into());
                }
            }
            if let Some(genesis) = genesis {
                storage::install_genesis(&mut inner, genesis)?;
            }
            // BTreeMap has no reserve API; these inserts have no recoverable
            // failure path. Readers cannot observe either half of the install.
            inner.local_accounts.insert(state.name, state.bytes);
            inner.local_accounts.insert(name, bytes);
            Ok(())
        })
        .await
        .map_err(|_| BackendError::LocalLoginOutcomeUnknown)?
    }

    pub(super) async fn check_login(&self, name: &str, bytes: &[u8]) -> Result<()> {
        // The bootstrap check uses the same bounded admission as the writer,
        // but takes only a read lock and does not reserve or publish a slot.
        let permit = self.acquire_login_permit().await;
        let inner = Arc::clone(&self.inner);
        let name = name.to_owned();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let inner = inner.read().unwrap();
            prepare_new_login(&inner.local_accounts, &name, &bytes).map(|_| ())
        })
        .await
        .map_err(|_| AccountError::InvalidLocalState)?
    }
}

fn prepare_new_login(
    records: &BTreeMap<String, Vec<u8>>,
    name: &str,
    bytes: &[u8],
) -> Result<Reservation> {
    if records.contains_key(name) {
        return Err(crate::account::local_logins::directory::occupied_name(name).into());
    }
    prepare_login(records, name, None, bytes)?.ok_or(AccountError::InvalidLocalState.into())
}

// The caller has checked the expected value and holds a read or write guard
// for the complete directory check. The in-memory cursor never suspends.
fn prepare_login(
    records: &BTreeMap<String, Vec<u8>>,
    name: &str,
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> Result<Option<Reservation>> {
    let reservation = prepare(name, expected, replacement)?;
    if let Some(state) = &reservation
        && records.contains_key(&state.name)
    {
        return Err(AccountError::InvalidLocalState.into());
    }
    Handle::current().block_on(scan(
        &mut MemoryDirectory { records },
        reservation.as_ref().map(|state| state.id.as_str()),
    ))?;
    Ok(reservation)
}

struct MemoryDirectory<'a> {
    records: &'a BTreeMap<String, Vec<u8>>,
}

impl<'a> Directory for MemoryDirectory<'a> {
    type Position = &'a str;
    type Cursor = btree_map::Range<'a, String, Vec<u8>>;

    async fn open(&mut self, after: Option<Self::Position>) -> Result<Self::Cursor> {
        let start = after.map_or(Included(PREFIX), Excluded);
        Ok(self.records.range::<str, _>((start, Unbounded)))
    }

    async fn next(
        &mut self,
        cursor: &mut Self::Cursor,
    ) -> Result<Option<(Self::Position, String)>> {
        let Some((name, bytes)) = cursor.next() else {
            return Ok(None);
        };
        // The prefix occupies a contiguous slice of the ordered map.
        let Some(username) = name.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        Ok(Some((
            name.as_str(),
            decode(bytes, |decoded| decoded == username)?,
        )))
    }

    async fn close(&mut self, _cursor: Self::Cursor) -> Result<()> {
        Ok(())
    }

    async fn replay(&mut self, at: Self::Position) -> Result<String> {
        let username = at
            .strip_prefix(PREFIX)
            .ok_or(AccountError::InvalidLocalState)?;
        let bytes = self
            .records
            .get(at)
            .ok_or(AccountError::InvalidLocalState)?;
        decode(bytes, |decoded| decoded == username)
    }
}
