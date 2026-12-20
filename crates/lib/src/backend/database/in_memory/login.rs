//! Login-directory CAS under the InMemory writer lock.

use std::{
    collections::{BTreeMap, btree_map},
    ops::Bound::{Excluded, Included, Unbounded},
    sync::Arc,
};

use tokio::runtime::Handle;

use super::InMemory;
use crate::{
    Result,
    account::{
        AccountError,
        local_logins::directory::{Directory, PREFIX, decode, prepare, scan},
    },
    backend::errors::BackendError,
};

impl InMemory {
    pub(super) async fn compare_exchange_login(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        let permit = Arc::clone(&self.login_write_permit)
            .acquire_owned()
            .await
            .expect("the login writer semaphore is never closed");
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

            let reservation = prepare(&name, expected.as_deref(), &replacement)?;
            if let Some(state) = &reservation
                && records.contains_key(&state.name)
            {
                return Err(AccountError::InvalidLocalState.into());
            }

            // The in-memory cursor never suspends or releases the writer lock.
            Handle::current().block_on(scan(
                &mut MemoryDirectory { records },
                reservation.as_ref().map(|state| state.id.as_str()),
            ))?;

            if let Some(state) = reservation {
                records.insert(state.name, state.bytes);
            }
            records.insert(name, replacement);
            Ok(true)
        })
        .await
        .map_err(|_| BackendError::LocalLoginOutcomeUnknown)?
    }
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
