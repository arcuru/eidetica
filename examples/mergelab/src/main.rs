//! Demonstrate concurrent offline writes and manual signed-entry exchange, not transport sync.

use std::collections::HashSet;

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
const CLAIMS: &str = "claims";
const RESOURCE: &str = "projector";
const LEFT_CLAIM: &str = "claim-02";
const RIGHT_CLAIM: &str = "claim-01";

type Claim = (String, String); // (command key, resource)

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Accepted,
    Taken,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    run_merge_lab().await
}

async fn run_merge_lab() -> Result<()> {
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
    let left_commit = write_offline(&left, LEFT, LEFT_CLAIM).await?;
    let right_commit = write_offline(&right, RIGHT, RIGHT_CLAIM).await?;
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

    let left_claims = read_claims(&left).await?;
    let right_claims = read_claims(&right).await?;
    assert_eq!(left_claims, [(LEFT_CLAIM.to_owned(), RESOURCE.to_owned())]);
    assert_eq!(
        right_claims,
        [(RIGHT_CLAIM.to_owned(), RESOURCE.to_owned())]
    );
    let left_receipts = replay_claims(&left_claims);
    let right_receipts = replay_claims(&right_claims);
    assert_eq!(left_receipts, [(LEFT_CLAIM, Outcome::Accepted)]);
    assert_eq!(right_receipts, [(RIGHT_CLAIM, Outcome::Accepted)]);
    assert_ne!(left_receipts, right_receipts, "different local winners");
    println!("Claim replay for {RESOURCE} (ascending command key):");
    println!("before left, provisional claims: {left_receipts:?}");
    println!("before right, provisional claims: {right_receipts:?}");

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

    // The explicit keys in this fixture make claim-01 the expected winner,
    // independently of the replay implementation and the color winner.
    let expected = [
        (RIGHT_CLAIM, Outcome::Accepted),
        (LEFT_CLAIM, Outcome::Taken),
    ];
    for (label, db) in [("left", &left), ("right", &right)] {
        let mut claims = read_claims(db).await?;
        assert_eq!(claims.len(), 2);
        assert!(claims.contains(&left_claims[0]));
        assert!(claims.contains(&right_claims[0]));

        let receipts = replay_claims(&claims);
        assert_eq!(receipts, expected);
        println!("after {label}, provisional claims: {receipts:?}");

        claims.reverse();
        assert_eq!(replay_claims(&claims), expected, "reversed input");
        claims.retain(|(key, _)| key != RIGHT_CLAIM);
        assert_eq!(
            replay_claims(&claims),
            [(LEFT_CLAIM, Outcome::Accepted)],
            "withholding claim-01 changes the winner"
        );
    }
    println!(
        "PASS: both claims retained; receipts agree in either input order and change without the winner"
    );
    Ok(())
}

async fn write_offline(db: &Database, color: &str, claim_key: &str) -> Result<ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>(STORE)
        .await?
        .set(KEY, color)
        .await?;
    tx.get_store::<DocStore>(CLAIMS)
        .await?
        .set_literal(claim_key, RESOURCE)
        .await?;
    tx.commit().await
}

async fn read_claims(db: &Database) -> Result<Vec<Claim>> {
    let doc = db
        .get_store_viewer::<DocStore>(CLAIMS)
        .await?
        .get_all()
        .await?;
    Ok(doc
        .iter()
        .map(|(key, value)| {
            let resource = value.as_text().expect("fixture claim must name a resource");
            (key.clone(), resource.to_owned())
        })
        .collect())
}

fn replay_claims(claims: &[Claim]) -> Vec<(&str, Outcome)> {
    let mut ordered: Vec<_> = claims.iter().collect();
    ordered.sort_unstable_by_key(|(key, _)| key.as_str());
    let mut claimed = HashSet::new();
    ordered
        .into_iter()
        .map(|(key, resource)| {
            let outcome = if claimed.insert(resource) {
                Outcome::Accepted
            } else {
                Outcome::Taken
            };
            (key.as_str(), outcome)
        })
        .collect()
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

#[tokio::test]
async fn offline_claims_keep_both_intents() -> Result<()> {
    run_merge_lab().await
}
