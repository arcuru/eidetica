//! Tiny native oracle for comparing exact-cut Table reads, not a service implementation.

use std::collections::{BTreeMap, BTreeSet};

use super::eidetica::{
    Database, Instance, Result, Snapshot,
    state::{ReadContext, ReadScope, StateReader},
    store::Table,
};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) async fn cold_table<T: Serialize + DeserializeOwned + Clone + Send + Sync + 'static>(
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

pub(super) fn pairs(rows: &[(String, String)]) -> Vec<(&str, &str)> {
    rows.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

// Compare complete tiny snapshots, including keys absent from the target.
pub(super) fn changes<'a>(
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
