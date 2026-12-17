//! Cold Table projection. No cursor carries authorization or a scan checkpoint.

use super::*;
use crate::{
    Registered,
    store::{Table, table::TableWindow},
};

const WINDOW: usize = 128;

#[derive(Debug)]
pub(super) struct Cursor {
    context: ReadContext,
    store: String,
    after: Vec<u8>,
}

pub(super) struct PageRequest<'a> {
    pub rows: usize,
    pub bytes: usize,
    pub cursor: Option<&'a Cursor>,
}

#[derive(Debug)]
pub(super) struct Page {
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
    pub next: Option<Cursor>,
    #[cfg(test)]
    remaining_input: ReadLimits,
}

impl StateReader<'_> {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "private source pending service integration")
    )]
    async fn read_table_page(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
        request: PageRequest<'_>,
    ) -> Result<Page> {
        match self
            .read_bounded(context, store, limits, Some(request))
            .await?
        {
            Projection::Table(page) => Ok(page),
            Projection::Doc(_) => unreachable!(),
        }
    }
}

impl Read<'_> {
    pub(super) async fn fold_metadata(&mut self, cut: &Snapshot, store: &str) -> Result<Doc> {
        debug_assert!(matches!(store, SETTINGS | INDEX));
        let mut doc = Doc::new();
        for id in self.ordered_ids(cut, store).await? {
            let entry = self.load(&id).await?;
            self.budget.checkpoint()?;
            if let Ok(data) = entry.data(store) {
                doc = doc.merge(&Doc::decode(data)?)?;
            }
        }
        Ok(doc)
    }

    pub(super) async fn page(
        &mut self,
        context: &ReadContext,
        store: &str,
        request: PageRequest<'_>,
    ) -> Result<Page> {
        if store.starts_with('_') || store.split('.').any(str::is_empty) {
            return Err(StateError::UnsupportedProjection.into());
        }
        if request
            .cursor
            .is_some_and(|c| &c.context != context || c.store != store)
        {
            return Err(StateError::InvalidBoundary.into());
        }
        if request.rows == 0 || request.bytes == 0 {
            return Err(StateError::Limit.into());
        }
        let cut = context.snapshot();
        let index = self.fold_metadata(cut, INDEX).await?;
        let metadata = index.get(store).ok_or(StateError::StoreNotFound)?;
        let declared = metadata
            .as_doc()
            .and_then(|d| d.get("type"))
            .and_then(Value::as_text);
        if !matches!(declared, Some(t) if t == Table::<()>::type_id()) {
            return Err(StateError::UnsupportedProjection.into());
        }
        let ids = self.ordered_ids(cut, store).await?;
        let mut after = request.cursor.map(|c| c.after.clone());
        let mut page = Page {
            rows: Vec::new(),
            next: None,
            #[cfg(test)]
            remaining_input: self.budget.0,
        };
        let mut remaining = request.bytes;
        // Bound path expansion separately from bytes actually loaded. Never reset
        // either allowance on a second pass over suppressed candidates.
        let mut expanded = self.budget.0.max_bytes;
        loop {
            let mut window = TableWindow::new(after.as_deref(), WINDOW);
            for id in &ids {
                let entry = self.load(id).await?;
                self.budget.checkpoint()?;
                if let Ok(data) = entry.data(store) {
                    window.apply_delta(&Doc::decode(data)?, |bytes| {
                        self.budget.checkpoint()?;
                        charge(&mut expanded, bytes)
                    })?;
                }
            }
            #[cfg(test)]
            {
                page.remaining_input = self.budget.0;
            }
            let (candidates, overflow) = window.finish();
            if overflow {
                after = Some(
                    candidates
                        .last_key_value()
                        .ok_or(StateError::Limit)?
                        .0
                        .clone(),
                );
            }
            for (key, value) in candidates {
                self.budget.checkpoint()?;
                let Some(value) = value else { continue };
                serde_json::from_slice::<serde::de::IgnoredAny>(&value)
                    .map_err(|_| StateError::UnsupportedProjection)?;
                let size = key
                    .len()
                    .checked_add(value.len())
                    .ok_or(StateError::Limit)?;
                if page.rows.len() == request.rows || size > remaining {
                    // This live row proves more data exists. Resume only after
                    // the last emitted row, not the internal window boundary.
                    let (last, _) = page.rows.last().ok_or(StateError::Limit)?;
                    page.next = Some(Cursor {
                        context: context.clone(),
                        store: store.to_owned(),
                        after: last.clone(),
                    });
                    return Ok(page);
                }
                remaining -= size;
                page.rows.push((key, value));
            }
            if !overflow {
                return Ok(page);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Database,
        auth::crypto::generate_keypair,
        database::DatabaseKey,
        state::bounded::tests::{instance, limits},
        store::DocStore,
    };

    fn request(cursor: Option<&Cursor>) -> PageRequest<'_> {
        PageRequest {
            rows: 1,
            bytes: 1024,
            cursor,
        }
    }

    #[tokio::test]
    async fn authorized_pages_match_native_fork_after_advance() -> Result<()> {
        let instance = instance().await?;
        let owner = generate_keypair().0;
        let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
        let owner = DatabaseKey::new(owner);
        let reader = StateReader::new(&instance, &owner);
        let tx = db.new_transaction().await?;
        tx.get_store::<DocStore>("other").await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        table.set("a", "v".into()).await?;
        table.set("p", "old".into()).await?;
        let base = Snapshot::from([tx.commit().await?]);
        for key in ["p.child", "z"] {
            let tx = db.new_transaction_at(&base).await?;
            tx.get_store::<Table<String>>("rows")
                .await?
                .set(key, "v".into())
                .await?;
            tx.commit().await?;
        }
        let fork = reader.capture(db.root_id(), ReadScope::Verified).await?;
        assert_eq!(fork.snapshot().len(), 2);
        let tx = db.new_transaction_at(fork.snapshot()).await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        let expected = table.scan_page(None, 16).await?.rows;
        assert_eq!(expected.len(), 3);
        let first = reader
            .read_table_page(
                &fork,
                "rows",
                limits(),
                PageRequest {
                    rows: usize::MAX,
                    bytes: 4,
                    cursor: None,
                },
            )
            .await?;
        assert_eq!(first.rows, [(b"a".to_vec(), b"\"v\"".to_vec())]);
        let cursor = first.next.as_ref().expect("live successor");
        table.set("b", "later".into()).await?;
        tx.commit().await?;
        let latest = reader.capture(db.root_id(), ReadScope::Verified).await?;
        for (context, store) in [(&latest, "rows"), (&fork, "other")] {
            assert!(matches!(
                reader
                    .read_table_page(context, store, limits(), request(Some(cursor)))
                    .await,
                Err(Error::State(StateError::InvalidBoundary))
            ));
        }
        let mut rows = first.rows;
        let mut next = first.next;
        while let Some(cursor) = next {
            let page = reader
                .read_table_page(&fork, "rows", limits(), request(Some(&cursor)))
                .await?;
            assert_eq!(page.rows.len(), 1);
            rows.extend(page.rows);
            assert!(rows.len() <= expected.len());
            next = page.next;
        }
        for ((key, value), (native_key, native_value)) in rows.iter().zip(&expected) {
            assert_eq!(key.as_slice(), native_key.as_bytes());
            assert_eq!(*value, serde_json::to_vec(native_value).unwrap());
        }
        assert_eq!(rows.len(), expected.len());
        for store in ["other", INDEX, SETTINGS] {
            assert!(matches!(
                reader
                    .read_table_page(&fork, store, limits(), request(None))
                    .await,
                Err(Error::State(StateError::UnsupportedProjection))
            ));
        }
        for (limit, bytes) in [
            (limits(), 3),
            (
                ReadLimits {
                    max_entries: 1,
                    ..limits()
                },
                1024,
            ),
        ] {
            assert!(matches!(
                reader
                    .read_table_page(
                        &fork,
                        "rows",
                        limit,
                        PageRequest {
                            bytes,
                            ..request(None)
                        }
                    )
                    .await,
                Err(Error::State(StateError::Limit))
            ));
        }
        let stranger = DatabaseKey::new(generate_keypair().0);
        let outsider = StateReader::new(&instance, &stranger);
        for store in ["rows", "missing", INDEX] {
            assert!(matches!(
                outsider
                    .read_table_page(&fork, store, limits(), request(None))
                    .await,
                Err(Error::State(StateError::Denied))
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn suppressed_overflow_is_not_a_continuation() -> Result<()> {
        let instance = instance().await?;
        let owner = generate_keypair().0;
        let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
        let owner = DatabaseKey::new(owner);
        let reader = StateReader::new(&instance, &owner);
        let tx = db.new_transaction().await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        table.set("a", "v".into()).await?;
        for i in 0..WINDOW {
            table.set(format!("z.{i}"), "old".into()).await?;
        }
        tx.commit().await?;
        let tx = db.new_transaction().await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        for i in 0..WINDOW {
            assert!(table.delete(format!("z.{i}")).await?);
        }
        tx.commit().await?;
        let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
        let page = reader
            .read_table_page(&cut, "rows", limits(), request(None))
            .await?;
        assert_eq!(page.rows, [(b"a".to_vec(), b"\"v\"".to_vec())]);
        assert!(page.next.is_none());
        // The first pass already found the requested row. Losing the final
        // reload of the second pass must not yield either a page or EOF.
        let loads = limits().max_entries - page.remaining_input.max_entries;
        let bytes = limits().max_bytes - page.remaining_input.max_bytes;
        eprintln!("cold Table suppressed tail: {loads} daemon loads, {bytes} input bytes");
        for tight in [
            ReadLimits {
                max_entries: loads - 1,
                ..limits()
            },
            ReadLimits {
                max_bytes: bytes - 1,
                ..limits()
            },
        ] {
            assert!(matches!(
                reader
                    .read_table_page(&cut, "rows", tight, request(None))
                    .await,
                Err(Error::State(StateError::Limit))
            ));
        }
        Ok(())
    }
}
