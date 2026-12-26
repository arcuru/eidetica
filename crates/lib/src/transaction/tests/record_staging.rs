use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

use super::test_database;
use crate::{
    Error, ID, Result, backend::BackendError, crdt::Doc, store::Table, transaction::Encryptor,
};

const INJECTED_FAILURE: &[u8] = b"injected record envelope failure";

#[derive(Default)]
struct Probe {
    fail_on_twelve: bool,
    transforms: Arc<AtomicUsize>,
    envelopes: Arc<AtomicUsize>,
}

// Reversible synthetic key ordering; values are passed through unchanged.
fn flip(key: &[u8]) -> Vec<u8> {
    key.iter().map(|byte| !byte).collect()
}

impl Encryptor for Probe {
    fn encrypt(&self, value: &[u8]) -> Result<Vec<u8>> {
        Ok(value.to_vec())
    }

    fn decrypt(&self, value: &[u8]) -> Result<Vec<u8>> {
        Ok(value.to_vec())
    }

    fn inner_registration(&self, outer_type: &str, outer_config: &Doc) -> Result<(String, Doc)> {
        Ok((outer_type.to_owned(), outer_config.clone()))
    }

    fn physical_record_key(&self, key: &[u8]) -> Result<Vec<u8>> {
        self.transforms.fetch_add(1, Relaxed);
        Ok(flip(key))
    }

    fn encrypt_record(&self, _key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        self.envelopes.fetch_add(1, Relaxed);
        if self.fail_on_twelve && value == b"12" {
            return Err(BackendError::EntryNotFound {
                id: ID::from_bytes(INJECTED_FAILURE),
            }
            .into());
        }
        Ok(value.to_vec())
    }

    fn decrypt_record(&self, key: &[u8], value: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((flip(key), value.to_vec()))
    }
}

fn assert_injected_failure(error: Error) {
    assert!(
        matches!(
            &error,
            Error::Backend(source)
                if matches!(source.as_ref(), BackendError::EntryNotFound { id }
                    if *id == ID::from_bytes(INJECTED_FAILURE))
        ),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn failed_replacement_preserves_staged_record_through_commit() -> Result<()> {
    let (_instance, db) = test_database().await;
    let tx = db.new_transaction().await?;
    let table = tx.get_store::<Table<u32>>("price").await?;
    tx.register_encryptor(
        "price",
        Box::new(Probe {
            fail_on_twelve: true,
            ..Probe::default()
        }),
    )?;

    table.set("tea.hot", 10).await?;
    let expected = [("tea.hot".to_owned(), 10)];
    assert_eq!(table.scan_page(None, 1).await?.rows, expected);
    assert!(tx.record_views.lock().unwrap().contains_key("price"));

    // Cover both an exact overwrite and an ancestor that would remove the staged child.
    for key in ["tea.hot", "tea"] {
        assert_injected_failure(table.set(key, 12).await.unwrap_err());
        assert_eq!(table.get("tea.hot").await?, 10);
        assert_eq!(table.scan_page(None, 2).await?.rows, expected);
        assert!(tx.record_bypass.lock().unwrap().insert("price".into()));
        assert_eq!(table.scan_page(None, 2).await?.rows, expected);
        tx.record_bypass.lock().unwrap().remove("price");
    }

    table.set("coffee", 4).await?;
    tx.commit().await?;
    assert!(
        matches!(table.set("tea.hot", 11).await, Err(Error::Transaction(e)) if e.is_already_committed())
    );

    let fresh = db.new_transaction().await?;
    let table = fresh.get_store::<Table<u32>>("price").await?;
    assert_eq!(table.get("tea.hot").await?, 10);
    assert_eq!(
        table.scan_page(None, 3).await?.rows,
        [("coffee".to_owned(), 4), ("tea.hot".to_owned(), 10)]
    );
    Ok(())
}

#[tokio::test]
async fn failed_first_record_does_not_register_native_writer() -> Result<()> {
    let (_instance, db) = test_database().await;
    let tx = db.new_transaction().await?;
    let table = tx.get_store::<Table<u32>>("price").await?;
    tx.register_encryptor(
        "price",
        Box::new(Probe {
            fail_on_twelve: true,
            ..Probe::default()
        }),
    )?;

    assert_injected_failure(table.set("tea", 12).await.unwrap_err());
    assert!(!tx.native_writers.lock().unwrap().contains_key("price"));
    tx.commit().await?;

    let fresh = db.new_transaction().await?;
    let table = fresh.get_store::<Table<u32>>("price").await?;
    assert!(table.scan_page(None, 1).await?.rows.is_empty());
    Ok(())
}

#[tokio::test]
async fn staged_pages_reuse_physical_keys_and_envelopes() -> Result<()> {
    let (_instance, db) = test_database().await;
    let tx = db.new_transaction().await?;
    let table = tx.get_store::<Table<u32>>("price").await?;
    let probe = Probe::default();
    let transforms = probe.transforms.clone();
    let envelopes = probe.envelopes.clone();
    tx.register_encryptor("price", Box::new(probe))?;

    for n in 0..64 {
        table.set(format!("k{n:02}"), n).await?;
    }
    let counts = || (transforms.load(Relaxed), envelopes.load(Relaxed));
    assert_eq!(counts(), (64, 64));

    let mut cursor = None;
    for n in (0..64).rev() {
        let page = table.scan_page(cursor.as_ref(), 1).await?;
        assert_eq!(page.rows, [(format!("k{n:02}"), n)]);
        assert_eq!(page.next.is_some(), n != 0);
        cursor = page.next;
    }
    assert!(tx.record_views.lock().unwrap().contains_key("price"));
    assert!(!tx.record_bypass.lock().unwrap().contains("price"));
    assert_eq!(counts(), (64, 64));
    Ok(())
}
