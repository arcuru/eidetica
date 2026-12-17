//! Tiny native oracle for comparing exact-cut Table reads, not a service implementation.

use std::collections::{BTreeMap, BTreeSet};

use eidetica::{
    Database, DatabaseKey, Instance, NewAccount, Result, Snapshot,
    auth::PrivateKey,
    crdt::Doc,
    state::{ReadContext, ReadScope, StateReader},
    store::Table,
};
use serde::{Serialize, de::DeserializeOwned};

pub(super) async fn cold_table<T: Serialize + DeserializeOwned + Clone + Send + Sync + 'static>(
    instance: &Instance,
    db: &Database,
    at: &ReadContext,
    store: &str,
) -> Result<Table<T>> {
    instance
        .backend()
        .local_engine()
        .expect("local engine")
        .clear_derived_store_state()
        .await?;
    db.new_transaction_at(at.snapshot())
        .await?
        .get_store(store)
        .await
}

pub(super) const STORE: &str = "rows";

pub(super) struct TableFixture {
    pub before: ReadContext,
    fork: Snapshot,
}

impl TableFixture {
    pub async fn seed(
        db: &Database,
        reader: &StateReader<'_>,
        duplicate: bool,
        receipt: bool,
    ) -> Result<Self> {
        let tx = db.new_transaction().await?;
        let table = tx.get_store::<Table<String>>(STORE).await?;
        for (key, value) in [
            ("z-receipt", if receipt { "recorded" } else { "other" }),
            ("q-final", if duplicate { "match" } else { "other" }),
            ("n-delete", "remove me"),
            ("m-update", "old"),
        ] {
            table.set(key, value.into()).await?;
        }
        let fork = Snapshot::from([tx.commit().await?]);
        let tx = db.new_transaction_at(&fork).await?;
        tx.get_store::<Table<String>>(STORE)
            .await?
            .set("y-stable", "stable".into())
            .await?;
        let first = tx.commit().await?;
        let before = reader.capture(db.root_id(), ReadScope::Verified).await?;
        assert_eq!(before.snapshot(), &Snapshot::from([first]));
        Ok(Self { before, fork })
    }

    pub async fn add_late_sibling(
        &self,
        db: &Database,
        reader: &StateReader<'_>,
    ) -> Result<ReadContext> {
        let tx = db.new_transaction_at(&self.fork).await?;
        let table = tx.get_store::<Table<String>>(STORE).await?;
        table.set("b-final", "match".into()).await?;
        table.set("a-input", "input".into()).await?;
        table.set("m-update", "new".into()).await?;
        assert!(table.delete("n-delete").await?);
        let late = tx.commit().await?;
        let after = reader.capture(db.root_id(), ReadScope::Verified).await?;
        assert_eq!(
            after.snapshot(),
            &Snapshot::from([self.before.snapshot().tips()[0].clone(), late])
        );
        Ok(after)
    }
}

fn pairs(rows: &[(String, String)]) -> Vec<(&str, &str)> {
    rows.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

// Compare complete tiny snapshots, including keys absent from the target.
fn changes<'a>(
    before: &'a [(String, String)],
    after: &'a [(String, String)],
) -> Vec<(&'a str, Option<&'a str>, Option<&'a str>)> {
    let before: BTreeMap<_, _> = pairs(before).into_iter().collect();
    let after: BTreeMap<_, _> = pairs(after).into_iter().collect();
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    keys.into_iter()
        .filter_map(|key| {
            let old = before.get(key).copied();
            let new = after.get(key).copied();
            (old != new).then_some((key, old, new))
        })
        .collect()
}

#[tokio::test]
async fn native_table_reference_pins_pages_and_distinguishes_delta_from_target() -> Result<()> {
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;

    for (duplicate, receipt) in [(false, false), (false, true), (true, false), (true, true)] {
        let owner = DatabaseKey::new(PrivateKey::generate());
        let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
        let reader = StateReader::new(&instance, &owner);
        let fixture = TableFixture::seed(&db, &reader, duplicate, receipt).await?;
        let before = &fixture.before;
        let first = cold_table::<String>(&instance, &db, before, STORE)
            .await?
            .scan_page(None, 2)
            .await?;
        assert_eq!(
            pairs(&first.rows),
            [("m-update", "old"), ("n-delete", "remove me")]
        );
        let cursor = first.next.expect("old cut has more rows");

        let after = fixture.add_late_sibling(&db, &reader).await?;
        let final_value = if duplicate { "match" } else { "other" };
        let receipt_value = if receipt { "recorded" } else { "other" };
        let historical = cold_table::<String>(&instance, &db, before, STORE).await?;
        let page = historical.scan_page(Some(&cursor), 2).await?;
        assert_eq!(
            pairs(&page.rows),
            [("q-final", final_value), ("y-stable", "stable")]
        );
        let cursor = page.next.expect("old cut has a last row");
        let last = historical.scan_page(Some(&cursor), 2).await?;
        assert_eq!(pairs(&last.rows), [("z-receipt", receipt_value)]);
        assert!(last.next.is_none());
        let old_rows = historical.search(|_| true).await?;
        assert_eq!(old_rows, [first.rows, page.rows, last.rows].concat());
        drop(historical);

        let target = cold_table::<String>(&instance, &db, &after, STORE).await?;
        let expected = [
            ("a-input", "input"),
            ("b-final", "match"),
            ("m-update", "new"),
            ("q-final", final_value),
            ("y-stable", "stable"),
            ("z-receipt", receipt_value),
        ];
        let mut cursor = None;
        for (i, rows) in expected.chunks(2).enumerate() {
            let page = target.scan_page(cursor.as_ref(), 2).await?;
            assert_eq!(pairs(&page.rows), rows);
            cursor = page.next;
            assert_eq!(cursor.is_some(), (i + 1) * 2 < expected.len());
        }
        let new_rows = target.search(|_| true).await?;
        assert_eq!(pairs(&new_rows), expected);
        // Identical changes across all four cases tell us neither matching-row
        // cardinality nor receipt presence; the complete target distinguishes both.
        assert_eq!(
            changes(&old_rows, &new_rows),
            [
                ("a-input", None, Some("input")),
                ("b-final", None, Some("match")),
                ("m-update", Some("old"), Some("new")),
                ("n-delete", Some("remove me"), None),
            ]
        );
        assert_eq!(
            new_rows.iter().filter(|(_, v)| v == "match").count(),
            1 + usize::from(duplicate)
        );
        assert_eq!(
            new_rows
                .iter()
                .any(|(k, v)| k == "z-receipt" && v == "recorded"),
            receipt
        );
    }
    Ok(())
}
