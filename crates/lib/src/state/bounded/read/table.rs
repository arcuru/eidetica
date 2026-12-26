//! Cold Table projections. No cursor carries authorization or a scan checkpoint.

use super::*;
use crate::{
    Registered,
    backend::RecordMutations,
    store::{Registry, Table, table::TableWindow},
};
use std::cmp::Ordering;

const WINDOW: usize = 128;

#[derive(Debug)]
pub(crate) struct Cursor {
    context: ReadContext,
    store: String,
    after: Vec<u8>,
}

impl Cursor {
    pub(crate) fn at(context: ReadContext, store: &str, after: &[u8]) -> Self {
        Self {
            context,
            store: store.to_owned(),
            after: after.to_vec(),
        }
    }
}

pub(crate) struct PageRequest<'a> {
    pub rows: usize,
    pub bytes: usize,
    pub cursor: Option<&'a Cursor>,
}

#[derive(Debug)]
pub(crate) struct Page {
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
    pub next: Option<Cursor>,
    #[cfg(test)]
    remaining_input: ReadLimits,
}

#[derive(Debug)]
pub(crate) struct DeltaCursor {
    before: ReadContext,
    after: ReadContext,
    store: String,
    key: Vec<u8>,
}

impl DeltaCursor {
    pub(crate) fn at(before: ReadContext, after: ReadContext, store: &str, key: &[u8]) -> Self {
        Self {
            before,
            after,
            store: store.to_owned(),
            key: key.to_vec(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DeltaRequest<'a> {
    pub rows: usize,
    pub bytes: usize,
    pub cursor: Option<&'a DeltaCursor>,
}

type Change = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

#[derive(Debug)]
pub(crate) struct DeltaPage {
    pub rows: Vec<Change>,
    pub next: Option<DeltaCursor>,
    #[cfg(test)]
    remaining_input: ReadLimits,
}

impl StateReader<'_> {
    #[cfg(test)]
    pub(crate) async fn read_table_page(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
        request: PageRequest<'_>,
    ) -> Result<Page> {
        self.read_table_page_with_cut_mask(context, store, limits, request, |_| {})
            .await
    }

    pub(crate) async fn read_table_page_with_cut_mask(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
        request: PageRequest<'_>,
        on_cut_mask: impl FnMut(bool),
    ) -> Result<Page> {
        match self
            .read_bounded_inner(
                context,
                store,
                limits,
                ProjectionRequest::Table(request),
                on_cut_mask,
            )
            .await?
        {
            Projection::Table(page) => Ok(page),
            _ => unreachable!(),
        }
    }

    #[cfg(test)]
    pub(crate) async fn read_table_delta(
        &self,
        before: &ReadContext,
        after: &ReadContext,
        store: &str,
        limits: ReadLimits,
        request: DeltaRequest<'_>,
    ) -> Result<DeltaPage> {
        self.read_table_delta_with_cut_mask(before, after, store, limits, request, |_| {})
            .await
    }

    pub(crate) async fn read_table_delta_with_cut_mask(
        &self,
        before: &ReadContext,
        after: &ReadContext,
        store: &str,
        limits: ReadLimits,
        request: DeltaRequest<'_>,
        on_cut_mask: impl FnMut(bool),
    ) -> Result<DeltaPage> {
        match self
            .read_bounded_inner(
                before,
                store,
                limits,
                ProjectionRequest::Delta(after, request),
                on_cut_mask,
            )
            .await?
        {
            Projection::Delta(page) => Ok(page),
            _ => unreachable!(),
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
        check_store_name(store)?;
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
        let ids = self.table_ids(cut, store).await?;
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
            let (candidates, overflow) = self
                .table_window(store, &ids, after.as_deref(), &mut expanded)
                .await?;
            #[cfg(test)]
            {
                page.remaining_input = self.budget.0;
            }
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
                let size = row_size(&key, [value.as_slice()])?;
                if page.rows.len() == request.rows || size > remaining {
                    // This live row proves more data exists. Resume only after
                    // the last emitted row, not the internal window boundary.
                    let (last, _) = page.rows.last().ok_or(StateError::Limit)?;
                    page.next = Some(Cursor::at(context.clone(), store, last));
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

    /// Projection only. The caller must authorize and prove both cuts against
    /// this Read's anchor under its shared budget and deadline before calling.
    pub(super) async fn table_delta(
        &mut self,
        before: &ReadContext,
        after: &ReadContext,
        store: &str,
        request: DeltaRequest<'_>,
    ) -> Result<DeltaPage> {
        check_store_name(store)?;
        if request
            .cursor
            .is_some_and(|c| &c.before != before || &c.after != after || c.store != store)
        {
            return Err(StateError::InvalidBoundary.into());
        }
        if request.rows == 0 || request.bytes == 0 {
            return Err(StateError::Limit.into());
        }
        let old_ids = self.table_ids(before.snapshot(), store).await?;
        let new_ids = self.table_ids(after.snapshot(), store).await?;
        let mut key = request.cursor.map(|c| c.key.clone());
        let mut expanded = self.budget.0.max_bytes;
        let mut remaining = request.bytes;
        let mut rows: Vec<Change> = Vec::new();
        loop {
            let (old, old_overflow) = self
                .table_window(store, &old_ids, key.as_deref(), &mut expanded)
                .await?;
            let (new, new_overflow) = self
                .table_window(store, &new_ids, key.as_deref(), &mut expanded)
                .await?;

            // An omitted key might still be live. Absence is only proven
            // through the smaller overflowing boundary, even if that last
            // candidate is suppressed. An exhausted side imposes no bound.
            let end = [(old_overflow, &old), (new_overflow, &new)]
                .into_iter()
                .filter(|(overflow, _)| *overflow)
                .map(|(_, rows)| &rows.last_key_value().expect("positive window capacity").0[..])
                .min()
                .map(<[u8]>::to_vec);
            let in_prefix =
                |(key, _): &(Vec<u8>, Option<Vec<u8>>)| end.as_ref().is_none_or(|end| key <= end);
            let mut old = old.into_iter().take_while(in_prefix).peekable();
            let mut new = new.into_iter().take_while(in_prefix).peekable();
            while let Some(order) = match (old.peek(), new.peek()) {
                (Some((a, _)), Some((b, _))) => Some(a.cmp(b)),
                (Some(_), None) => Some(Ordering::Less),
                (None, Some(_)) => Some(Ordering::Greater),
                (None, None) => None,
            } {
                self.budget.checkpoint()?;
                let (key, old_value, new_value) = match order {
                    Ordering::Less => {
                        let (key, value) = old.next().unwrap();
                        (key, value, None)
                    }
                    Ordering::Equal => {
                        let (key, old_value) = old.next().unwrap();
                        let (_, new_value) = new.next().unwrap();
                        (key, old_value, new_value)
                    }
                    Ordering::Greater => {
                        let (key, value) = new.next().unwrap();
                        (key, None, value)
                    }
                };
                let size = row_size(
                    &key,
                    [old_value.as_deref(), new_value.as_deref()]
                        .into_iter()
                        .flatten(),
                )?;
                if old_value == new_value {
                    continue;
                }
                if rows.len() == request.rows || size > remaining {
                    let (last, _, _) = rows.last().ok_or(StateError::Limit)?;
                    let next = DeltaCursor::at(before.clone(), after.clone(), store, last);
                    return Ok(DeltaPage {
                        rows,
                        next: Some(next),
                        #[cfg(test)]
                        remaining_input: self.budget.0,
                    });
                }
                remaining -= size;
                rows.push((key, old_value, new_value));
            }
            self.budget.checkpoint()?;
            if end.is_none() {
                return Ok(DeltaPage {
                    rows,
                    next: None,
                    #[cfg(test)]
                    remaining_input: self.budget.0,
                });
            }
            key = end;
        }
    }

    async fn table_ids(&mut self, cut: &Snapshot, store: &str) -> Result<Vec<ID>> {
        let index = self.fold_metadata(cut, INDEX).await?;
        let metadata = index.get(store).ok_or(StateError::StoreNotFound)?;
        let entry = Registry::decode_entry(INDEX, store, metadata)
            .map_err(|_| StateError::UnsupportedProjection)?;
        if !Table::<()>::supports_type_id(&entry.type_id) {
            return Err(StateError::UnsupportedProjection.into());
        }
        self.ordered_ids(cut, store).await
    }

    async fn table_window(
        &mut self,
        store: &str,
        ids: &[ID],
        after: Option<&[u8]>,
        expanded: &mut usize,
    ) -> Result<(RecordMutations, bool)> {
        let mut window = TableWindow::new(after, WINDOW);
        for id in ids {
            let entry = self.load(id).await?;
            self.budget.checkpoint()?;
            if let Ok(data) = entry.data(store) {
                window.apply_delta(&Doc::decode(data)?, |bytes| {
                    self.budget.checkpoint()?;
                    charge(expanded, bytes)
                })?;
            }
        }
        Ok(window.finish())
    }
}

fn check_store_name(store: &str) -> Result<()> {
    if store.starts_with('_') || store.split('.').any(str::is_empty) {
        return Err(StateError::UnsupportedProjection.into());
    }
    Ok(())
}

fn row_size<'a>(key: &[u8], values: impl IntoIterator<Item = &'a [u8]>) -> Result<usize> {
    let mut size = key.len();
    for value in values {
        serde_json::from_slice::<serde::de::IgnoredAny>(value)
            .map_err(|_| StateError::UnsupportedProjection)?;
        size = size.checked_add(value.len()).ok_or(StateError::Limit)?;
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering::Relaxed},
        },
    };

    use super::*;
    use crate::{
        Database, Instance,
        auth::{AuthKey, Permission, crypto::generate_keypair},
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

    fn delta_request(cursor: Option<&DeltaCursor>) -> DeltaRequest<'_> {
        DeltaRequest {
            rows: 1,
            bytes: 1024,
            cursor,
        }
    }

    fn delta_limits() -> ReadLimits {
        // Create per request: limits() starts the absolute deadline here.
        // Two cuts, their authority proofs, and repeats for ordered windows.
        ReadLimits {
            max_entries: 128,
            max_bytes: 256 * 1024,
            max_discovered: 128,
            max_edges: 256,
            ..limits()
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

    async fn cold_rows(
        instance: &Instance,
        db: &Database,
        context: &ReadContext,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        instance
            .require_local_engine()?
            .clear_derived_store_state()
            .await?;
        let tx = db.new_transaction_at(context.snapshot()).await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        let page = table.scan_page(None, WINDOW + 3).await?;
        assert!(page.next.is_none(), "tiny cold oracle must be complete");
        Ok(page
            .rows
            .into_iter()
            .map(|(key, value)| (key.into_bytes(), serde_json::to_vec(&value).unwrap()))
            .collect())
    }

    fn cold_delta(
        old: &BTreeMap<Vec<u8>, Vec<u8>>,
        new: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Vec<Change> {
        let keys: BTreeSet<_> = old.keys().chain(new.keys()).collect();
        keys.into_iter()
            .filter_map(|key| {
                let (old, new) = (old.get(key), new.get(key));
                (old != new).then(|| (key.clone(), old.cloned(), new.cloned()))
            })
            .collect()
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sqlite_reopen_resumes_pinned_table_page_and_delta() -> Result<()> {
        use crate::{NewAccount, backend::database::Sqlite};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("table.db");
        let owner = generate_keypair().0;
        let key = DatabaseKey::new(owner.clone());
        // Carry only cuts and page results across the reopen, not a reader,
        // database handle, or server-side session.
        let (before, after, mut page, mut delta) = {
            let (instance, _) = Instance::create_backend(
                Box::new(Sqlite::open(&path).await?),
                NewAccount::passwordless("admin"),
            )
            .await?;
            let db = Database::create(&instance, owner, Doc::new()).await?;
            let reader = StateReader::new(&instance, &key);
            let tx = db.new_transaction().await?;
            let table = tx.get_store::<Table<String>>("rows").await?;
            for (k, v) in [("b", "old"), ("c", "remove"), ("d", "stable")] {
                table.set(k, v.into()).await?;
            }
            tx.commit().await?;
            let before = reader.capture(db.root_id(), ReadScope::Verified).await?;
            let tx = db.new_transaction().await?;
            let table = tx.get_store::<Table<String>>("rows").await?;
            table.set("a", "add".into()).await?;
            table.set("b", "update".into()).await?;
            assert!(table.delete("c").await?);
            tx.commit().await?;
            let after = reader.capture(db.root_id(), ReadScope::Verified).await?;
            let page = reader
                .read_table_page(&after, "rows", limits(), request(None))
                .await?;
            let delta = reader
                .read_table_delta(&before, &after, "rows", delta_limits(), delta_request(None))
                .await?;
            (before, after, page, delta)
        };

        let instance = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
        let root = after.database();
        let db = Database::open(&instance, root).await?.with_key(key.clone());
        let tx = db.new_transaction().await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        table.set("b", "new live value".into()).await?;
        table.set("e", "only live".into()).await?;
        let live = tx.commit().await?;
        let reader = StateReader::new(&instance, &key);
        let current = reader.capture(root, ReadScope::Verified).await?;
        assert_eq!(current.snapshot(), &Snapshot::from([live]));
        assert_ne!(after, current);

        let expected_root = root.clone();
        let refuse = move |tree: &ID, op: StateOperation<'_>| {
            assert_eq!(tree, &expected_root);
            assert!(matches!(op, StateOperation::ReadDoc { store: "rows" }));
            false
        };
        let refused = StateReader::new(&instance, &key).with_admission(Some(&refuse));
        assert!(matches!(
            refused
                .read_table_page(
                    &after,
                    "rows",
                    limits(),
                    request(Some(page.next.as_ref().expect("saved page continuation"))),
                )
                .await,
            Err(Error::State(StateError::Refused))
        ));
        assert!(matches!(
            refused
                .read_table_delta(
                    &before,
                    &after,
                    "rows",
                    delta_limits(),
                    delta_request(Some(delta.next.as_ref().expect("saved delta continuation"))),
                )
                .await,
            Err(Error::State(StateError::Refused))
        ));

        let mut rows = Vec::new();
        loop {
            assert_eq!(page.rows.len(), 1);
            rows.extend(page.rows);
            let Some(cursor) = page.next else { break };
            assert!(rows.len() < 3, "unexpected continuation after three rows");
            page = reader
                .read_table_page(&after, "rows", limits(), request(Some(&cursor)))
                .await?;
        }
        let mut changes = Vec::new();
        loop {
            assert_eq!(delta.rows.len(), 1);
            changes.extend(delta.rows);
            let Some(cursor) = delta.next else { break };
            assert!(
                changes.len() < 3,
                "unexpected continuation after three changes"
            );
            delta = reader
                .read_table_delta(
                    &before,
                    &after,
                    "rows",
                    delta_limits(),
                    delta_request(Some(&cursor)),
                )
                .await?;
        }
        let old = cold_rows(&instance, &db, &before).await?;
        let new = cold_rows(&instance, &db, &after).await?;
        assert_eq!((rows.len(), changes.len()), (3, 3));
        assert_eq!(changes, cold_delta(&old, &new));
        assert_eq!(rows, new.into_iter().collect::<Vec<_>>());
        Ok(())
    }

    #[tokio::test]
    async fn delta_proves_and_authorizes_both_cuts_on_every_page() -> Result<()> {
        let instance = instance().await?;
        let owner = generate_keypair().0;
        let (member, pubkey) = generate_keypair();
        let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
        let owner = DatabaseKey::new(owner);
        let owner = StateReader::new(&instance, &owner);
        let member = DatabaseKey::new(member);
        let admissions = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&admissions);
        let admit = move |_: &ID, op: StateOperation<'_>| {
            count.fetch_add(1, Relaxed);
            matches!(op, StateOperation::ReadDoc { store: "rows" })
        };
        let reader = StateReader::new(&instance, &member).with_admission(Some(&admit));

        let tx = db.new_transaction().await?;
        tx.get_store::<Table<String>>("rows").await?;
        tx.commit().await?;
        let denied = owner.capture(db.root_id(), ReadScope::Verified).await?;
        let tx = db.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&pubkey, AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        let before = owner.capture(db.root_id(), ReadScope::Verified).await?;
        let tx = db.new_transaction().await?;
        let table = tx.get_store::<Table<String>>("rows").await?;
        table.set("a", "one".into()).await?;
        table.set("b", "two".into()).await?;
        tx.commit().await?;
        let after = owner.capture(db.root_id(), ReadScope::Verified).await?;

        // Current Read permits a comparison including a pre-grant cut.
        let first = reader
            .read_table_delta(&denied, &after, "rows", delta_limits(), delta_request(None))
            .await?;
        assert_eq!(admissions.load(Relaxed), 1);
        let cursor = first.next.as_ref().expect("second change");
        let tx = db.new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&pubkey).await?;
        tx.commit().await?;
        let current = owner.capture(db.root_id(), ReadScope::Verified).await?;
        let result = reader
            .read_table_delta(
                &denied,
                &after,
                "rows",
                delta_limits(),
                delta_request(Some(cursor)),
            )
            .await;
        assert!(matches!(result, Err(Error::State(StateError::Denied))));

        // Both pinned Settings grant Read independently after revocation.
        let request = DeltaRequest {
            rows: 2,
            ..delta_request(None)
        };
        let historical = reader
            .read_table_delta(&before, &after, "rows", delta_limits(), request)
            .await?;
        assert_eq!(
            historical.rows,
            [
                (b"a".to_vec(), None, Some(b"\"one\"".to_vec())),
                (b"b".to_vec(), None, Some(b"\"two\"".to_vec())),
            ]
        );
        assert!(historical.next.is_none());

        let ghost = ID::from_dagcbor_bytes(b"unreachable cut");
        let missing = ReadContext::at(
            db.root_id().clone(),
            Snapshot::from([ghost.clone()]),
            ReadScope::Verified,
        );
        let partially_reached = ReadContext::at(
            db.root_id().clone(),
            Snapshot::new(
                before
                    .snapshot()
                    .iter()
                    .cloned()
                    .chain([ghost.clone()])
                    .collect(),
            ),
            ReadScope::Verified,
        );
        let foreign = ReadContext::at(ghost, after.snapshot().clone(), ReadScope::Verified);
        let raw = ReadContext::at(
            db.root_id().clone(),
            after.snapshot().clone(),
            ReadScope::AllowUnverified,
        );
        for (other, error) in [
            (&missing, StateError::UnavailableHistory),
            (&partially_reached, StateError::UnavailableHistory),
            (&raw, StateError::UnsupportedProjection),
            (&denied, StateError::Denied),
            (&current, StateError::Denied),
        ] {
            for (a, b) in [(&before, other), (other, &before)] {
                let result = reader
                    .read_table_delta(a, b, "rows", delta_limits(), request)
                    .await;
                assert!(
                    matches!(result, Err(Error::State(StateError::Denied))),
                    "{result:?}"
                );
                if error != StateError::Denied {
                    let result = owner
                        .read_table_delta(a, b, "rows", delta_limits(), request)
                        .await;
                    assert!(
                        matches!(result, Err(Error::State(actual)) if actual == error),
                        "{result:?}"
                    );
                }
            }
        }
        for (caller, expected) in [
            (&owner, StateError::InvalidBoundary),
            (&reader, StateError::Denied),
        ] {
            let result = caller
                .read_table_delta(&before, &foreign, "rows", delta_limits(), request)
                .await;
            assert!(
                matches!(result, Err(Error::State(actual)) if actual == expected),
                "{result:?}"
            );
        }

        // The frontier budget fits the anchor and first grant, but not the
        // second proof. A projection failure after both grants is visible.
        let tight = ReadLimits {
            max_tips: current.snapshot().len() + before.snapshot().len(),
            ..delta_limits()
        };
        let result = reader
            .read_table_delta(&before, &after, "rows", tight, request)
            .await;
        assert!(
            matches!(result, Err(Error::State(StateError::Denied))),
            "{result:?}"
        );
        let result = reader
            .read_table_delta(
                &before,
                &after,
                "rows",
                delta_limits(),
                DeltaRequest {
                    bytes: 1,
                    ..request
                },
            )
            .await;
        assert!(
            matches!(result, Err(Error::State(StateError::Limit))),
            "{result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn delta_matches_cold_forks_with_asymmetric_overflow() -> Result<()> {
        let instance = instance().await?;
        for (duplicate, receipt) in [(false, false), (false, true), (true, false), (true, true)] {
            let owner = generate_keypair().0;
            let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
            let owner = DatabaseKey::new(owner);
            let reader = StateReader::new(&instance, &owner);
            let tx = db.new_transaction().await?;
            let table = tx.get_store::<Table<String>>("rows").await?;
            for (key, value) in [
                ("z-receipt", if receipt { "recorded" } else { "other" }),
                ("l-final", if duplicate { "match" } else { "other" }),
                ("m-update", "old"),
                ("n-delete", "remove me"),
            ] {
                table.set(key, value.into()).await?;
            }
            // Usually only the target overflows; in the last variant both
            // overflow at different keys.
            let base_count = WINDOW + usize::from(duplicate && receipt);
            for i in 0..(base_count - 5) {
                table.set(format!("c{i:03}"), "stable".into()).await?;
            }
            let fork = Snapshot::from([tx.commit().await?]);
            let tx = db.new_transaction_at(&fork).await?;
            tx.get_store::<Table<String>>("rows")
                .await?
                .set("y-stable", "stable".into())
                .await?;
            tx.commit().await?;
            let before = reader.capture(db.root_id(), ReadScope::Verified).await?;

            let tx = db.new_transaction_at(&fork).await?;
            let table = tx.get_store::<Table<String>>("rows").await?;
            for (key, value) in [
                ("a-input", "input"),
                ("b-final", "match"),
                ("m-update", "new"),
            ] {
                table.set(key, value.into()).await?;
            }
            assert!(table.delete("n-delete").await?);
            tx.commit().await?;
            let after = reader.capture(db.root_id(), ReadScope::Verified).await?;
            assert_eq!(after.snapshot().len(), 2);
            let old = cold_rows(&instance, &db, &before).await?;
            let new = cold_rows(&instance, &db, &after).await?;
            assert_eq!((old.len(), new.len()), (base_count, base_count + 1));
            let expected = cold_delta(&old, &new);
            assert_eq!(
                expected.iter().map(|r| &r.0[..]).collect::<Vec<_>>(),
                [b"a-input".as_slice(), b"b-final", b"m-update", b"n-delete"]
            );

            let first = reader
                .read_table_delta(&before, &after, "rows", delta_limits(), delta_request(None))
                .await?;
            assert_eq!(first.rows, expected[..1]);
            let first_cursor = first.next.expect("further differences");
            // Resume after both cuts become historical. The new anchor
            // must not contribute rows to the pinned comparison.
            let tx = db.new_transaction().await?;
            tx.get_store::<Table<String>>("rows")
                .await?
                .set("zz-later", "not in the delta".into())
                .await?;
            tx.commit().await?;
            let anchor = reader.capture(db.root_id(), ReadScope::Verified).await?;
            let request = DeltaRequest {
                rows: expected.len(),
                bytes: 1024,
                cursor: None,
            };
            let resumed = reader
                .read_table_delta(
                    &before,
                    &after,
                    "rows",
                    delta_limits(),
                    DeltaRequest {
                        cursor: Some(&first_cursor),
                        ..request
                    },
                )
                .await?;
            assert_eq!(resumed.rows, expected[1..]);
            assert!(resumed.next.is_none());
            // With asymmetric overflow the first window ends at suppressed
            // n-delete. Both sides agree on the omitted y/z tail in all cases.
            let limit = delta_limits();
            let page = reader
                .read_table_delta(&before, &after, "rows", limit, request)
                .await?;
            assert_eq!(page.rows, expected);
            assert!(page.next.is_none());
            let loads = limit.max_entries - page.remaining_input.max_entries;
            let bytes = limit.max_bytes - page.remaining_input.max_bytes;
            eprintln!("Table delta with unchanged tail: {loads} daemon loads, {bytes} input bytes");
            let tips = anchor.snapshot().len() + before.snapshot().len() + after.snapshot().len();
            for (max_entries, max_bytes, max_tips) in [
                (loads - 1, limit.max_bytes, limit.max_tips),
                (limit.max_entries, bytes - 1, limit.max_tips),
                (limit.max_entries, limit.max_bytes, tips - 1),
            ] {
                let tight = ReadLimits {
                    max_entries,
                    max_bytes,
                    max_tips,
                    ..delta_limits()
                };
                assert!(matches!(
                    reader
                        .read_table_delta(&before, &after, "rows", tight, request)
                        .await,
                    Err(Error::State(StateError::Limit))
                ));
            }
            let expired = ReadLimits {
                deadline: Instant::now(),
                ..delta_limits()
            };
            assert!(matches!(
                reader
                    .read_table_delta(&before, &after, "rows", expired, request)
                    .await,
                Err(Error::State(StateError::Limit))
            ));
            let reverse = reader
                .read_table_delta(&after, &before, "rows", delta_limits(), request)
                .await?;
            assert_eq!(
                reverse.rows,
                expected
                    .iter()
                    .map(|(k, a, b)| (k.clone(), b.clone(), a.clone()))
                    .collect::<Vec<_>>()
            );
            assert!(reverse.next.is_none());

            let later = reader
                .read_table_delta(&before, &anchor, "rows", delta_limits(), request)
                .await?;
            assert_eq!(later.rows, expected);
            let cursor = later.next.expect("difference past shared prefix");
            assert_eq!(cursor.key, b"n-delete");
            let last = reader
                .read_table_delta(
                    &before,
                    &anchor,
                    "rows",
                    delta_limits(),
                    DeltaRequest {
                        cursor: Some(&cursor),
                        ..request
                    },
                )
                .await?;
            assert_eq!(
                last.rows,
                [(
                    b"zz-later".to_vec(),
                    None,
                    Some(b"\"not in the delta\"".to_vec())
                )]
            );
            assert!(last.next.is_none());

            // Page by rows, then prove a byte-exact update accounts for
            // both values (not just the target) and resumes at the last row.
            let mut next = None;
            for (i, row) in expected.iter().enumerate() {
                let size = row.0.len()
                    + row.1.as_ref().map_or(0, Vec::len)
                    + row.2.as_ref().map_or(0, Vec::len);
                if i == 2 {
                    assert!(matches!(
                        reader
                            .read_table_delta(
                                &before,
                                &after,
                                "rows",
                                delta_limits(),
                                DeltaRequest {
                                    cursor: next.as_ref(),
                                    bytes: size - 1,
                                    ..request
                                }
                            )
                            .await,
                        Err(Error::State(StateError::Limit))
                    ));
                }
                let page = reader
                    .read_table_delta(
                        &before,
                        &after,
                        "rows",
                        delta_limits(),
                        DeltaRequest {
                            cursor: next.as_ref(),
                            rows: if i == 2 { usize::MAX } else { 1 },
                            bytes: if i == 2 { size } else { request.bytes },
                        },
                    )
                    .await?;
                assert_eq!(page.rows, std::slice::from_ref(row));
                next = page.next;
                assert_eq!(next.is_some(), i + 1 < expected.len());
                if let Some(cursor) = &next {
                    assert_eq!(cursor.key, row.0);
                    for (a, b, store) in [
                        (&anchor, &after, "rows"),
                        (&before, &anchor, "rows"),
                        (&before, &after, "other"),
                    ] {
                        assert!(matches!(
                            reader
                                .read_table_delta(
                                    a,
                                    b,
                                    store,
                                    delta_limits(),
                                    DeltaRequest {
                                        cursor: Some(cursor),
                                        ..request
                                    }
                                )
                                .await,
                            Err(Error::State(StateError::InvalidBoundary))
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
