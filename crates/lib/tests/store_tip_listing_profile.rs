//! Compare warm, sequential native-account list requests over the same SQLite engine.
//! Run with `cargo test -p eidetica --release --no-default-features --features sqlite,service --test store_tip_listing_profile -- --ignored --nocapture`.

#![cfg(all(unix, feature = "sqlite", feature = "service"))]

use std::{
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};

use eidetica::{
    AccountSession, Error, ID, Instance, NewAccount, Result, account::AccountError,
    backend::database::Sqlite, crdt::Doc, database::VerifiedStoreTip, service::ServiceServer,
    store::DocStore,
};
use tokio::sync::{Mutex, watch};

const USER: &str = "listing-profile";
const STORE: &str = "content";
const SAMPLES: usize = 7;

// Add one timestamped tip, one untimestamped tip, and one absent Store per trio.
async fn add_database(
    session: &mut AccountSession,
    i: usize,
) -> Result<(ID, Vec<VerifiedStoreTip>)> {
    let mut settings = Doc::new();
    settings.set("name", format!("listing-{i}"));
    let db = session
        .create_database(settings, &session.get_default_key()?)
        .await?;
    let mut expected = Vec::new();
    if i % 3 != 2 {
        let tx = db.new_transaction().await?;
        let timestamped = i.is_multiple_of(3);
        tx.get_settings()?.set_entry_timestamps(timestamped).await?;
        tx.get_store::<DocStore>(STORE)
            .await?
            .set("value", 1)
            .await?;
        let id = tx.commit().await?;
        let committed_at_ms = db.get_entry(id.clone()).await?.committed_at_ms();
        assert_eq!(committed_at_ms.is_some(), timestamped);
        expected.push(VerifiedStoreTip {
            id,
            committed_at_ms,
            has_delta: true,
        });
    }
    Ok((db.root_id().clone(), expected))
}

async fn compare(
    label: &str,
    session: &Mutex<AccountSession>,
    fixture: &[(ID, Vec<VerifiedStoreTip>)],
) -> Result<()> {
    let mut samples = [[Duration::ZERO; SAMPLES]; 2];
    // First pair warms both paths. Alternate order for all subsequent pairs.
    for round in 0..=SAMPLES {
        for path in [round % 2, 1 - round % 2] {
            let start = Instant::now();
            let listing = if path == 1 {
                Some(session.lock().await.store_tip_listing().await?)
            } else {
                None
            };
            let mut actual = Vec::with_capacity(fixture.len());
            for (id, _) in fixture {
                let session = session.lock().await;
                let tips = match &listing {
                    Some(listing) => listing.try_verified_store_tips(&session, id, STORE).await?,
                    None => session.try_verified_store_tips(id, STORE).await?,
                };
                actual.push(tips);
            }
            drop(listing);
            let elapsed = start.elapsed();
            for (tips, (id, expected)) in actual.iter().zip(fixture) {
                // A never-written Store reports no observation, not an empty frontier.
                assert_eq!(
                    tips.as_ref(),
                    (!expected.is_empty()).then_some(expected),
                    "{label}, path={path}, database={id}"
                );
            }
            if round > 0 {
                samples[path][round - 1] = elapsed;
            }
        }
    }
    let [baseline, listing] = samples.map(|mut durations| {
        durations.sort_unstable();
        durations[SAMPLES / 2]
    });
    println!(
        "{label}, n={}, {SAMPLES} samples: median whole request: individual probes={baseline:?}, listing={listing:?}",
        fixture.len()
    );
    Ok(())
}

async fn check_stale(
    session: &Mutex<AccountSession>,
    instance: &Instance,
    (id, expected): &(ID, Vec<VerifiedStoreTip>),
    removed: &ID,
) -> Result<()> {
    let listing = session.lock().await.store_tip_listing().await?;
    {
        let guard = session.lock().await;
        assert_eq!(
            listing
                .try_verified_store_tips(&guard, id, STORE)
                .await?
                .as_ref(),
            Some(expected)
        );
    }
    let mut writer = instance.login_account(USER, "").await?;
    writer.untrack_database(removed).await?;
    let session = session.lock().await;
    // A different row changed: this target is still tracked and readable, but
    // the listing request must abort rather than return another row from it.
    assert!(matches!(
        listing.try_verified_store_tips(&session, id, STORE).await,
        Err(Error::Account(e)) if matches!(*e, AccountError::StaleInventory)
    ));
    assert_eq!(
        session.try_verified_store_tips(id, STORE).await?.as_ref(),
        Some(expected)
    );
    Ok(())
}

#[tokio::test]
#[ignore = "manual list-request timing profile; no latency gate"]
async fn store_tip_listing_profile() -> Result<()> {
    let (embedded, session) = Instance::create_backend(
        Box::new(Sqlite::in_memory().await?),
        NewAccount::passwordless(USER),
    )
    .await?;
    let mut session = Mutex::new(session);
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let socket = dir.path().join("listing.sock");
    let server = ServiceServer::bind(embedded.clone(), &socket).await?;
    let (shutdown, wait) = watch::channel(());
    let task = tokio::spawn(server.run(wait));
    let result = async {
        let service = Instance::connect(format!("unix://{}", socket.display())).await?;
        let mut fixture = Vec::new();
        for n in [3, 16, 64, 256] {
            for i in fixture.len()..n {
                fixture.push(add_database(session.get_mut(), i).await?);
            }
            let remote = Mutex::new(service.login_account(USER, "").await?);
            compare("SQLite embedded", &session, &fixture).await?;
            compare("SQLite Unix service", &remote, &fixture).await?;
        }
        let remote = Mutex::new(service.login_account(USER, "").await?);
        check_stale(&session, &embedded, &fixture[0], &fixture[1].0).await?;
        check_stale(&remote, &service, &fixture[0], &fixture[2].0).await?;
        Ok(())
    }
    .await;
    drop(shutdown);
    task.await.expect("join listing service")?;
    result
}
