//! Demonstrate concurrent offline writes and manual signed-entry exchange, not transport sync.
//!
//! Run with `cargo run -p eidetica --all-features --example mergelab`.

use eidetica::{
    Database, Entry, ID, Instance, NewAccount, Result, WriteSource,
    auth::crypto::generate_keypair,
    backend::{VerificationStatus, database::InMemory},
    crdt::{Doc, doc::Value},
    store::DocStore,
};

const STORE: &str = "notes";
const KEY: &str = "color";
const LEFT: &str = "blue";
const RIGHT: &str = "green";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let (left_instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("left"))
            .await?;
    let (right_instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("right"))
            .await?;

    // Share one disposable signer for this simulation only.
    let (owner, _) = generate_keypair();
    let left = Database::create(&left_instance, owner.clone(), Doc::new()).await?;
    right_instance
        .put_entry(
            left.root_id(),
            VerificationStatus::Unverified,
            left.get_root().await?,
            WriteSource::Remote,
        )
        .await?;
    let right = Database::open(&right_instance, left.root_id())
        .await?
        .with_key(owner);
    verify_received(&right).await?;

    // Both writes build on the shared root without seeing each other.
    let left_commit = write_color(&left, LEFT).await?;
    let right_commit = write_color(&right, RIGHT).await?;
    let left_entries = left.get_tip_entries().await?;
    let right_entries = right.get_tip_entries().await?;
    let left_before = observe("before left", &left, &left_entries).await?;
    let right_before = observe("before right", &right, &right_entries).await?;
    assert_ne!(left_commit, right_commit);
    assert_eq!(left_before, (vec![left_commit.clone()], Value::from(LEFT)));
    assert_eq!(
        right_before,
        (vec![right_commit.clone()], Value::from(RIGHT))
    );
    assert_ne!(left_before, right_before, "offline mismatch control");

    for entry in left_entries {
        right.insert_raw(entry).await?;
    }
    for entry in right_entries {
        left.insert_raw(entry).await?;
    }
    verify_received(&left).await?;
    verify_received(&right).await?;

    let left_after = observe("after left", &left, &left.get_tip_entries().await?).await?;
    let right_after = observe("after right", &right, &right.get_tip_entries().await?).await?;
    assert_eq!(left_after, right_after, "replicas must converge");
    let mut original_tips = vec![left_commit, right_commit];
    original_tips.sort_unstable();
    assert_eq!(left_after.0, original_tips);
    assert!([Value::from(LEFT), Value::from(RIGHT)].contains(&left_after.1));
    println!(
        "PASS: offline mismatch detected; both original tips and one common value after exchange"
    );
    Ok(())
}

async fn write_color(db: &Database, color: &str) -> Result<ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>(STORE)
        .await?
        .set(KEY, color)
        .await?;
    tx.commit().await
}

async fn verify_received(db: &Database) -> Result<()> {
    let report = db.verify().await?;
    assert_eq!(report.verified, 1, "verification report: {report:?}");
    assert_eq!(report.failed, 0, "verification report: {report:?}");
    assert_eq!(
        report.still_unverified, 0,
        "verification report: {report:?}"
    );
    Ok(())
}

async fn observe(label: &str, db: &Database, entries: &[Entry]) -> Result<(Vec<ID>, Value)> {
    let mut tips: Vec<_> = entries.iter().map(Entry::id).collect();
    tips.sort_unstable();
    let value = db
        .get_store_viewer::<DocStore>(STORE)
        .await?
        .get(KEY)
        .await?;
    let tip_ids = tips
        .iter()
        .map(ID::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    println!("{label}: tips=[{tip_ids}] {KEY}={value:?}");
    Ok((tips, value))
}
