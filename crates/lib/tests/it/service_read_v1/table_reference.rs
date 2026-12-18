//! Tiny native oracle for comparing exact-cut Table reads, not a service implementation.

pub(super) mod fixture;

use ::eidetica;
use eidetica::{
    Database, DatabaseKey, Instance, NewAccount, Result, auth::PrivateKey, crdt::Doc,
    state::StateReader,
};
pub(super) use fixture::cold_table;
use fixture::{STORE, TableFixture, changes, pairs};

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
