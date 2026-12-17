use std::{marker::PhantomData, sync::Arc};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    Result, Store, Transaction,
    backend::RecordMutations,
    crdt::{
        Doc,
        doc::{Value, path::normalize_path},
    },
    store::{
        ProjectionDescriptor, RecordProjection, Registered, StoreStateModel, errors::StoreError,
    },
};

const DEFAULT_SCAN_PAGE_SIZE: usize = 128;

struct TableProjection;

fn visit_doc_delta(
    delta: &Doc,
    prefix: &str,
    visit: &mut impl FnMut(String, Option<&str>) -> Result<()>,
) -> Result<()> {
    for (key, value) in delta.iter_all() {
        let key = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            Value::Doc(doc) => visit_doc_delta(doc, &key, visit)?,
            Value::Text(value) => visit(key, Some(value))?,
            Value::Deleted => visit(key, None)?,
            _ => {}
        }
    }
    Ok(())
}

fn project_doc_delta(delta: &Doc, out: &mut RecordMutations) -> Result<()> {
    visit_doc_delta(delta, "", &mut |key, value| {
        insert_projected_record(out, key.into_bytes(), value.map(|v| v.as_bytes().to_vec()));
        Ok(())
    })
}

fn insert_projected_record(out: &mut RecordMutations, key: Vec<u8>, value: Option<Vec<u8>>) {
    out.retain(|existing_key, _| !TableProjection.staged_keys_conflict(existing_key, &key));
    out.insert(key, value);
}

pub(crate) fn encode_entry_delta(mutations: &RecordMutations) -> Result<Doc> {
    TableProjection.encode_entry_delta(mutations)
}

impl RecordProjection<Doc> for TableProjection {
    fn descriptor(&self) -> ProjectionDescriptor {
        ProjectionDescriptor {
            name: "eidetica/table/rows".to_string(),
            version: 0,
        }
    }

    fn project_delta(&self, delta: &Doc, out: &mut RecordMutations) -> Result<()> {
        project_doc_delta(delta, out)
    }

    fn encode_entry_delta(&self, mutations: &RecordMutations) -> Result<Doc> {
        let mut delta = Doc::new();
        for (key, value) in mutations {
            let key =
                std::str::from_utf8(key).map_err(|error| StoreError::SerializationFailed {
                    store: "Table".to_string(),
                    reason: error.to_string(),
                })?;
            let _ = match value {
                Some(value) => delta.set(
                    key,
                    std::str::from_utf8(value).map_err(|error| {
                        StoreError::SerializationFailed {
                            store: "Table".to_string(),
                            reason: error.to_string(),
                        }
                    })?,
                ),
                None => delta.remove(key),
            };
        }
        Ok(delta)
    }

    fn normalize_record_key(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let key = std::str::from_utf8(key).map_err(|error| StoreError::SerializationFailed {
            store: "Table".to_string(),
            reason: error.to_string(),
        })?;
        let normalized = normalize_path(key);
        Ok((key.is_empty() || !normalized.is_empty()).then_some(normalized.into_bytes()))
    }

    fn staged_keys_conflict(&self, left: &[u8], right: &[u8]) -> bool {
        left == right
            || left
                .strip_prefix(right)
                .is_some_and(|suffix| suffix.starts_with(b"."))
            || right
                .strip_prefix(left)
                .is_some_and(|suffix| suffix.starts_with(b"."))
    }

    fn staged_key_descends_from(&self, staged_key: &[u8], key: &[u8]) -> bool {
        staged_key
            .strip_prefix(key)
            .is_some_and(|suffix| suffix.starts_with(b"."))
    }
}

#[cfg(all(unix, feature = "service-read-v1"))]
use crate::state::StateError;

/// One pass over Store-ordered Table deltas, keeping the smallest distinct text
/// mutation keys after an exclusive cursor, including keys no longer live.
/// The caller's cumulative State input budget bounds the decoded values.
#[cfg(all(unix, feature = "service-read-v1"))]
pub(crate) struct TableWindow<'a> {
    after: Option<&'a [u8]>,
    capacity: usize,
    candidates: RecordMutations,
    overflow: bool,
}

#[cfg(all(unix, feature = "service-read-v1"))]
impl<'a> TableWindow<'a> {
    pub(crate) fn new(after: Option<&'a [u8]>, capacity: usize) -> Self {
        Self {
            after,
            capacity,
            candidates: RecordMutations::new(),
            overflow: false,
        }
    }

    /// Charge each expanded path to the caller's shared budget. On error the
    /// caller must discard the window; earlier mutations may have been applied.
    pub(crate) fn apply_delta(
        &mut self,
        delta: &Doc,
        mut charge: impl FnMut(usize) -> Result<()>,
    ) -> Result<()> {
        self.apply_doc_delta(delta, &[], &mut charge)
    }

    fn apply_doc_delta(
        &mut self,
        delta: &Doc,
        prefix: &[u8],
        charge: &mut impl FnMut(usize) -> Result<()>,
    ) -> Result<()> {
        // A tombstone-only Doc still has mutations, so don't use Doc::is_empty.
        let mut entries = delta.iter_all().peekable();
        if delta.is_atomic() || (!prefix.is_empty() && entries.peek().is_none()) {
            return Err(StateError::UnsupportedProjection.into());
        }
        for (component, value) in entries {
            // Table normalizes the empty primary key to itself, but never
            // emits an empty path segment inside a compound key.
            if component.contains('.')
                || (component.is_empty() && (!prefix.is_empty() || matches!(value, Value::Doc(_))))
            {
                return Err(StateError::UnsupportedProjection.into());
            }
            let len = prefix
                .len()
                .checked_add(usize::from(!prefix.is_empty()))
                .and_then(|len| len.checked_add(component.len()))
                .ok_or(StateError::Limit)?;
            // Leave room for the descendant lookup's temporary separator.
            let capacity = len.checked_add(1).ok_or(StateError::Limit)?;
            charge(len)?;
            let mut key = Vec::new();
            key.try_reserve_exact(capacity)
                .map_err(|_| StateError::Limit)?;
            if !prefix.is_empty() {
                key.extend_from_slice(prefix);
                key.push(b'.');
            }
            key.extend_from_slice(component.as_bytes());
            match value {
                Value::Doc(doc) => self.apply_doc_delta(doc, &key, charge)?,
                Value::Text(text) => self.apply_mutation(key, Some(text.as_bytes()), charge)?,
                Value::Deleted => self.apply_mutation(key, None, charge)?,
                _ => return Err(StateError::UnsupportedProjection.into()),
            }
        }
        Ok(())
    }

    fn apply_mutation(
        &mut self,
        mut key: Vec<u8>,
        value: Option<&[u8]>,
        charge: &mut impl FnMut(usize) -> Result<()>,
    ) -> Result<()> {
        use std::ops::Bound::{Included, Unbounded};
        // Even mutations outside the window can suppress retained relatives.
        for (i, &byte) in key.iter().enumerate() {
            if byte != b'.' {
                continue;
            }
            charge(0)?;
            if let Some(ancestor) = self.candidates.get_mut(&key[..i]) {
                *ancestor = None;
            }
        }
        key.push(b'.');
        for (descendant, retained) in self
            .candidates
            .range_mut::<[u8], _>((Included(key.as_slice()), Unbounded))
        {
            charge(0)?;
            if !descendant.starts_with(&key) {
                break;
            }
            *retained = None;
        }
        key.pop();

        if let Some(retained) = self.candidates.get_mut(key.as_slice()) {
            *retained = value.map(<[u8]>::to_vec);
            return Ok(());
        }
        let Some(value) = value else { return Ok(()) };
        if self.after.is_some_and(|after| key.as_slice() <= after) {
            return Ok(());
        }
        if self.candidates.len() == self.capacity {
            self.overflow = true;
            // The cutoff only moves lower: a rejected or evicted key can never reenter.
            if !self
                .candidates
                .last_key_value()
                .is_some_and(|(last, _)| key < *last)
            {
                return Ok(());
            }
            self.candidates.pop_last();
        }
        self.candidates.insert(key, Some(value.to_vec()));
        Ok(())
    }

    /// Returns byte-ordered candidates and whether any eligible text key was
    /// omitted. On overflow, a positive-capacity caller can rescan after the
    /// largest candidate key, even if that candidate has no live value.
    pub(crate) fn finish(self) -> (RecordMutations, bool) {
        (self.candidates, self.overflow)
    }
}

/// Exclusive continuation for ordered Table scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCursor(Vec<u8>);

/// One bounded page of rows in the Store's persisted record-key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePage<T> {
    pub rows: Vec<(String, T)>,
    pub next: Option<TableCursor>,
}

/// A row-based Store
///
/// `Table` provides a record-oriented storage abstraction for entries in a subtree,
/// similar to a database table with automatic primary key generation.
///
/// # Features
/// - Automatically generates UUIDv4 primary keys for new records
/// - Provides CRUD operations (Create, Read, Update, Delete) for record-based data
/// - Supports searching across all records with a predicate function
///
/// # Type Parameters
/// - `T`: The row type. Table operations require `Serialize + DeserializeOwned + Clone + Send + Sync`.
///
/// This abstraction simplifies working with collections of similarly structured data
/// by handling the details of:
/// - Primary key generation and management
/// - Serialization/deserialization of records
/// - Storage within the underlying CRDT (Doc)
pub struct Table<T>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone,
{
    name: String,
    txn: Transaction,
    phantom: PhantomData<T>,
}

impl<T> Registered for Table<T>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone,
{
    fn type_id() -> &'static str {
        "table:v0"
    }
}

#[async_trait]
impl<T> Store for Table<T>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone + Send + Sync,
{
    type Data = Doc;

    fn state_model() -> StoreStateModel<Self::Data> {
        StoreStateModel::Records(Arc::new(TableProjection))
    }

    async fn load(txn: &Transaction, subtree_name: String) -> Result<Self> {
        Ok(Self {
            name: subtree_name,
            txn: txn.clone(),
            phantom: PhantomData,
        })
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn transaction(&self) -> &Transaction {
        &self.txn
    }
}

impl<T> Table<T>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone + Send + Sync,
{
    /// Retrieves a row from the Table by its primary key.
    ///
    /// This method first checks for the record in the current transaction's
    /// local changes, and if not found, retrieves it from the persistent state.
    ///
    /// # Arguments
    /// * `key` - The primary key (UUID string) of the record to retrieve
    ///
    /// # Returns
    /// * `Ok(T)` - The retrieved record if found
    /// * `Err` wrapping [`StoreError::KeyNotFound`] - If the row is absent or deleted
    ///
    /// # Errors
    /// Returns an error if:
    /// * The record is absent or deleted
    /// * Reading the Store state or decoding the row fails
    pub async fn get(&self, key: impl AsRef<str>) -> Result<T> {
        let key = key.as_ref();

        let projection = TableProjection;
        match self
            .txn
            .record_get(&self.name, &projection, key.as_bytes())
            .await?
        {
            Some(value) => serde_json::from_slice(&value).map_err(|e| {
                StoreError::DeserializationFailed {
                    store: self.name.clone(),
                    reason: format!("Failed to deserialize record for key '{key}': {e}"),
                }
                .into()
            }),
            None => Err(StoreError::KeyNotFound {
                store: self.name.clone(),
                key: key.to_string(),
            }
            .into()),
        }
    }

    /// Inserts a new row into the Table and returns its generated primary key.
    ///
    /// This method:
    /// 1. Generates a new UUIDv4 as the primary key
    /// 2. Serializes the record
    /// 3. Stores it in the local transaction
    ///
    /// # Arguments
    /// * `row` - The record to insert
    ///
    /// # Returns
    /// * `Ok(String)` - The generated UUID primary key as a string
    ///
    /// # Errors
    /// Returns an error if there's a serialization error or the operation fails
    pub async fn insert(&self, row: T) -> Result<String> {
        // Generate a UUIDv4 for the primary key
        let primary_key = Uuid::new_v4().to_string();

        let serialized_row =
            serde_json::to_vec(&row).map_err(|e| StoreError::SerializationFailed {
                store: self.name.clone(),
                reason: format!("Failed to serialize record: {e}"),
            })?;
        self.stage_row(&primary_key, Some(serialized_row))?;

        // Return the primary key
        Ok(primary_key)
    }

    /// Stages a replacement row at the given key.
    ///
    /// This method completely replaces the existing record with the provided one.
    /// If the record doesn't exist yet, it will be created with the given key.
    ///
    /// # Arguments
    /// * `key` - The primary key of the record to update
    /// * `row` - The new record value
    ///
    /// # Returns
    /// * `Ok(())` - If the update was successful
    ///
    /// # Errors
    /// Returns an error if there's a serialization error or the operation fails
    pub async fn set(&self, key: impl AsRef<str>, row: T) -> Result<()> {
        let key_str = key.as_ref();
        let serialized_row =
            serde_json::to_vec(&row).map_err(|e| StoreError::SerializationFailed {
                store: self.name.clone(),
                reason: format!("Failed to serialize record for key '{key_str}': {e}"),
            })?;
        self.stage_row(key_str, Some(serialized_row))
    }

    fn stage_row(&self, key: &str, value: Option<Vec<u8>>) -> Result<()> {
        self.txn.stage_record(
            &self.name,
            |id| id == Self::type_id(),
            &TableProjection,
            key.as_bytes().to_vec(),
            value,
        )
    }

    /// Deletes a row from the Table by its primary key.
    ///
    /// This stages a CRDT tombstone. Commit the transaction to persist the
    /// deletion; earlier Entry payloads are not erased.
    ///
    /// # Arguments
    /// * `key` - The primary key of the record to delete
    ///
    /// # Returns
    /// * `Ok(true)` - A tombstone was staged.
    /// * `Ok(false)` - No tombstone was staged. The existence check treats
    ///   a read error as no readable row, so this is not proof of absence.
    ///
    /// # Errors
    /// Returns an error if checking staged descendants or staging the tombstone fails.
    pub async fn delete(&self, key: impl AsRef<str>) -> Result<bool> {
        let key_str = key.as_ref();

        // Check if the record exists (checks both local and full state)
        let exists = self.get(key_str).await.is_ok()
            || self.txn.record_has_staged_descendant(
                &self.name,
                &TableProjection,
                key_str.as_bytes(),
            )?;

        // If the record doesn't exist, return false early
        if !exists {
            return Ok(false);
        }

        self.stage_delete(key_str)?;
        Ok(true)
    }

    /// The caller already established existence, possibly from a raw Doc
    /// because a malformed row is invisible to the typed projection.
    pub(crate) fn stage_delete(&self, key: &str) -> Result<()> {
        self.stage_row(key, None)
    }

    /// Searches for rows matching a predicate function.
    ///
    /// # Arguments
    /// * `query` - A function that takes a reference to a record and returns a boolean
    ///
    /// # Returns
    /// * `Ok(Vec<(String, T)>)` - A vector of (primary_key, record) pairs that match the predicate
    ///
    /// # Errors
    /// Returns an error if there's a serialization error or the operation fails
    pub async fn search(&self, query: impl Fn(&T) -> bool) -> Result<Vec<(String, T)>> {
        let mut result = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .scan_page(cursor.as_ref(), DEFAULT_SCAN_PAGE_SIZE)
                .await?;
            for (key, row) in page.rows {
                if query(&row) {
                    result.push((key, row));
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(result)
    }

    /// Reads at most `limit` rows in deterministic persisted record-key order.
    ///
    /// Plain `Table` records use primary-key byte order. Wrappers such as
    /// `PasswordStore<Table<T>>` may transform keys, so their order is not
    /// logical primary-key order.
    pub async fn scan_page(
        &self,
        cursor: Option<&TableCursor>,
        limit: usize,
    ) -> Result<TablePage<T>> {
        let projection = TableProjection;
        let page = self
            .txn
            .record_scan(
                &self.name,
                &projection,
                cursor.map(|cursor| cursor.0.as_slice()),
                limit,
            )
            .await?;
        let mut rows = Vec::with_capacity(page.records.len());
        for (key, value) in page.records {
            let key =
                String::from_utf8(key).map_err(|error| StoreError::DeserializationFailed {
                    store: self.name.clone(),
                    reason: error.to_string(),
                })?;
            let row = serde_json::from_slice(&value).map_err(|error| {
                StoreError::DeserializationFailed {
                    store: self.name.clone(),
                    reason: format!("Failed to deserialize record for key '{key}': {error}"),
                }
            })?;
            rows.push((key, row));
        }
        Ok(TablePage {
            rows,
            next: page.next.map(TableCursor),
        })
    }
}

#[cfg(all(test, unix, feature = "service-read-v1"))]
mod tests {
    use super::*;

    fn apply(window: &mut TableWindow<'_>, key: &str, value: Option<&str>) {
        let mut delta = Doc::new();
        match value {
            Some(value) => delta.set(key, value),
            None => delta.remove(key),
        };
        window.apply_delta(&delta, |_| Ok(())).unwrap();
    }

    #[test]
    fn window_keeps_tombstoned_candidates_and_allows_resurrection() {
        let mut window = TableWindow::new(None, 2);
        apply(&mut window, "a", Some("old a"));
        apply(&mut window, "b", Some("old b"));
        apply(&mut window, "a", None);
        apply(&mut window, "b", None);
        apply(&mut window, "a", Some("new a"));
        apply(&mut window, "c", None); // Never a text mutation, so not a candidate.

        assert_eq!(
            window.finish(),
            (
                RecordMutations::from([
                    (b"a".to_vec(), Some(b"new a".to_vec())),
                    (b"b".to_vec(), None),
                ]),
                false,
            ),
        );
    }

    #[test]
    fn window_checks_prefix_conflicts_even_outside_the_cursor_and_capacity() {
        let mut window = TableWindow::new(Some(b"p-"), 3);
        apply(&mut window, "p-keep", Some("sibling"));
        apply(&mut window, "p.child", Some("descendant"));
        apply(&mut window, "q", Some("ancestor"));
        apply(&mut window, "p-", Some("at cursor"));
        apply(&mut window, "p", None); // Ancestor before the cursor.
        apply(&mut window, "q.child", Some("too large"));

        assert_eq!(
            window.finish(),
            (
                RecordMutations::from([
                    (b"p-keep".to_vec(), Some(b"sibling".to_vec())),
                    (b"p.child".to_vec(), None),
                    (b"q".to_vec(), None),
                ]),
                true,
            ),
        );
    }

    #[test]
    fn window_evicts_the_largest_candidate_even_if_suppressed() {
        let mut window = TableWindow::new(None, 2);
        apply(&mut window, "z", Some("first"));
        apply(&mut window, "b", Some("second"));
        apply(&mut window, "z", None);
        apply(&mut window, "a", Some("third"));
        assert!(window.overflow);
        apply(&mut window, "z", Some("cannot reenter"));
        apply(&mut window, "b", None);

        assert_eq!(
            window.finish(),
            (
                RecordMutations::from([
                    (b"a".to_vec(), Some(b"third".to_vec())),
                    (b"b".to_vec(), None),
                ]),
                true,
            ),
        );
    }

    #[test]
    fn window_keeps_an_empty_primary_key() {
        let mut window = TableWindow::new(None, 1);
        apply(&mut window, "", Some("v"));
        assert_eq!(
            window.finish().0,
            RecordMutations::from([(vec![], Some(vec![b'v']))])
        );
    }

    #[test]
    fn window_rejects_deltas_outside_the_cold_projection() {
        let mut atomic = Doc::atomic();
        atomic.set("child", "text");
        let mut invalid = vec![atomic.clone()];
        for (key, value) in [
            ("branch", Value::Doc(atomic)),
            ("branch", Value::Doc(Doc::new())),
            ("literal.dot", Value::from("text")),
            ("", Value::Doc(Doc::new())),
            ("row", Value::Null),
            ("row", Value::Bool(false)),
            ("row", Value::Int(1)),
            ("row", Value::List(crate::crdt::doc::List::new())),
        ] {
            let mut delta = Doc::new();
            delta.set_literal(key, value);
            invalid.push(delta);
        }
        for delta in invalid {
            // Validation must not depend on a key qualifying for the window.
            let mut window = TableWindow::new(Some(b"z"), 0);
            assert!(matches!(
                window.apply_delta(&delta, |_| Ok(())),
                Err(crate::Error::State(StateError::UnsupportedProjection))
            ));
        }
    }

    #[test]
    fn native_projection_still_accepts_atomic_and_literal_keys() {
        let mut delta = Doc::atomic();
        delta.set_literal("literal.dot", "text");
        delta.set_literal("", "empty key");
        delta.set_literal("unsupported leaf", false);
        let mut projected = RecordMutations::new();
        TableProjection
            .project_delta(&delta, &mut projected)
            .unwrap();
        assert_eq!(
            projected,
            RecordMutations::from([
                (b"literal.dot".to_vec(), Some(b"text".to_vec())),
                (vec![], Some(b"empty key".to_vec())),
            ])
        );
    }

    #[test]
    fn window_charges_full_paths_across_deltas_before_applying_mutations() {
        let mut window = TableWindow::new(None, 2);
        let mut delta = Doc::new();
        delta.set("é.x", "live");
        let mut tombstone = Doc::new();
        tombstone.remove("é.x");
        window.apply_delta(&Doc::new(), |_| Ok(())).unwrap();

        // First delta costs 2 + 4 bytes. There's only enough left for the
        // tombstone's branch, not its expanded path.
        let mut remaining = 8usize;
        let mut amounts = Vec::new();
        let mut charge = |amount| {
            if amount != 0 {
                amounts.push(amount);
            }
            remaining = remaining.checked_sub(amount).ok_or(StateError::Limit)?;
            Ok(())
        };
        window.apply_delta(&delta, &mut charge).unwrap();
        assert!(matches!(
            window.apply_delta(&tombstone, &mut charge),
            Err(crate::Error::State(StateError::Limit))
        ));
        assert_eq!(amounts, [2, 4, 2, 4]);
        assert_eq!(
            window.candidates.get("é.x".as_bytes()).unwrap().as_deref(),
            Some(&b"live"[..])
        );

        let mut window = TableWindow::new(None, 2);
        window.apply_delta(&delta, |_| Ok(())).unwrap();
        window.apply_delta(&tombstone, |_| Ok(())).unwrap();
        assert_eq!(window.finish().0.get("é.x".as_bytes()), Some(&None));
    }

    #[test]
    fn window_checkpoints_before_suppressing_ancestors_and_each_descendant() {
        let mut window = TableWindow::new(None, 3);
        apply(&mut window, "p", Some("parent"));
        let mut delta = Doc::new();
        delta.set("p.a", "child");
        assert!(matches!(
            window.apply_delta(&delta, |amount| if amount == 0 {
                Err(StateError::Limit.into())
            } else {
                Ok(())
            }),
            Err(crate::Error::State(StateError::Limit))
        ));
        assert_eq!(
            window.candidates.get(&b"p"[..]).unwrap().as_deref(),
            Some(&b"parent"[..])
        );

        let mut window = TableWindow::new(None, 3);
        apply(&mut window, "p.a", Some("first"));
        apply(&mut window, "p.b", Some("second"));
        let mut delta = Doc::new();
        delta.remove("p");
        let mut checkpoints = 0;
        assert!(matches!(
            window.apply_delta(&delta, |amount| {
                if amount == 0 {
                    checkpoints += 1;
                    if checkpoints == 2 {
                        return Err(StateError::Limit.into());
                    }
                }
                Ok(())
            }),
            Err(crate::Error::State(StateError::Limit))
        ));
        assert_eq!(window.candidates.get(&b"p.a"[..]), Some(&None));
        assert_eq!(
            window.candidates.get(&b"p.b"[..]).unwrap().as_deref(),
            Some(&b"second"[..])
        );
    }
}
