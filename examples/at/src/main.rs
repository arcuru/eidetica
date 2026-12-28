//! Save and reopen a database snapshot across two independent SQLite sessions.

use std::{env, fs, io, path::Path, process::Command};

use eidetica::{
    Database, Error, ID, Instance, NewAccount, Result, Snapshot, Transaction,
    backend::{BackendError, database::Sqlite},
    crdt::{Doc, doc::Value},
    store::{DocStore, StoreError},
};
use serde::{Deserialize, Serialize};

const LOGIN: &str = "bookmark-demo";
const SQLITE_FILE: &str = "notes.sqlite";
const BOOKMARK_FILE: &str = "bookmark.json";

#[derive(Clone, Serialize, Deserialize)]
struct Bookmark {
    root: ID,
    snapshot: Snapshot,
}

#[derive(Clone, Serialize, Deserialize)]
struct Proposal {
    bookmark: Bookmark,
    status: String,
    delivery: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Request {
    // Scoped to this database's demo note and its receipts Store.
    id: String,
    proposal: Proposal,
}

#[derive(Debug, PartialEq, Eq)]
enum Review {
    Ready,
    Recorded,
    Mismatch,
    Stale,
    WrongDatabase,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => run_demo(),
        [phase, dir] if phase == "save" => save(Path::new(dir)).await,
        [phase, dir] if phase == "reopen" => reopen(Path::new(dir)).await,
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "run example-at without arguments",
        )
        .into()),
    }
}

fn run_demo() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let exe = env::current_exe()?;
    // Wait for the writer to exit before opening the same file in the reader.
    for phase in ["save", "reopen"] {
        let status = Command::new(&exe).arg(phase).arg(dir.path()).status()?;
        if !status.success() {
            return Err(io::Error::other(format!("{phase} process exited with {status}")).into());
        }
    }
    Ok(())
}

async fn save(dir: &Path) -> Result<()> {
    let path = dir.join(SQLITE_FILE);
    fs::File::create_new(&path)?;
    let (_instance, mut session) = Instance::create_backend(
        Box::new(Sqlite::open(&path).await?),
        NewAccount::passwordless(LOGIN),
    )
    .await?;
    let key = session.get_default_key()?;
    let db = session.create_database(Doc::new(), &key).await?;

    let draft = db.new_transaction().await?;
    draft
        .get_store::<DocStore>("notes")
        .await?
        .set("status", "draft")
        .await?;
    draft
        .get_store::<DocStore>("receipts")
        .await?
        .set("note", "demo")
        .await?;
    draft.commit().await?;

    let request = Request {
        id: "send-demo-1".into(),
        proposal: Proposal {
            bookmark: Bookmark {
                root: db.root_id().clone(),
                // Capture the complete frontier on the default Verified handle.
                snapshot: db.snapshot().await?,
            },
            status: "sent".into(),
            delivery: "delivered".into(),
        },
    };
    let base = &request.proposal.bookmark.snapshot;
    {
        let preview = db.new_transaction_at(base).await?;
        stage_edit(&preview, &request).await?;
        assert_eq!(read_note(&preview).await?, sent_note());
        assert_eq!(
            read_marker(&preview, &request.id).await?,
            Some(marker(&request)?)
        );
        // Drop every staged handle without committing.
    }
    assert_eq!(&db.snapshot().await?, base);
    let current = db.new_transaction().await?;
    assert_eq!(read_note(&current).await?, (Value::from("draft"), None));
    assert_eq!(read_marker(&current, &request.id).await?, None);
    drop(current);
    println!("preview=sent receipt=present | discarded: current=draft receipt=absent");

    // This sidecar stands in for the caller retaining the reviewed request.
    fs::write(dir.join(BOOKMARK_FILE), serde_json::to_vec(&request)?)?;

    // Only this process can write. The review check and commit are not atomic:
    // another writer could advance the head between them.
    assert_eq!(check_review(&db, &request).await?, Review::Ready);
    let reviewed = db.new_transaction_at(base).await?;
    stage_edit(&reviewed, &request).await?;
    // Discard only the successful return value, not errors.
    reviewed.commit().await?;
    println!("reviewed edit committed; returned Entry ID discarded");
    Ok(())
}

async fn stage_edit(tx: &Transaction, request: &Request) -> Result<()> {
    tx.get_store::<DocStore>("notes")
        .await?
        .set("status", request.proposal.status.clone())
        .await?;
    let receipts = tx.get_store::<DocStore>("receipts").await?;
    receipts
        .set("delivery", request.proposal.delivery.clone())
        .await?;
    receipts.set(&request.id, marker(request)?).await
}

fn marker(request: &Request) -> Result<Value> {
    // A direct comparison suffices for this fixed, synthetic proposal.
    Ok(serde_json::to_string(&request.proposal)?.into())
}

async fn read_marker(tx: &Transaction, id: &str) -> Result<Option<Value>> {
    tx.get_store::<DocStore>("receipts")
        .await?
        .try_get(id)
        .await
}

async fn check_review(db: &Database, request: &Request) -> Result<Review> {
    let bookmark = &request.proposal.bookmark;
    if db.root_id() != &bookmark.root {
        return Ok(Review::WrongDatabase);
    }
    let current = db.snapshot().await?;
    let tx = db.new_transaction_at(&current).await?;
    // Look for this request before judging staleness: its own commit moves the tip.
    if let Some(recorded) = read_marker(&tx, &request.id).await? {
        return Ok(if recorded == marker(request)? {
            Review::Recorded
        } else {
            Review::Mismatch
        });
    }
    if current != bookmark.snapshot {
        return Ok(Review::Stale);
    }
    Ok(Review::Ready)
}

async fn reopen(dir: &Path) -> Result<()> {
    let request: Request = serde_json::from_slice(&fs::read(dir.join(BOOKMARK_FILE))?)?;
    let bookmark = &request.proposal.bookmark;
    let path = dir.join(SQLITE_FILE);
    // Sqlite::open can create a file; this phase requires an existing one.
    fs::metadata(&path)?;
    let instance = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
    let session = instance.login_account(LOGIN, "").await?;
    let db = session.open_database(&bookmark.root).await?;

    // Each pair of reads uses one transaction boundary. Neither read commits.
    let saved = db.new_transaction_at(&bookmark.snapshot).await?;
    assert_eq!(read_note(&saved).await?, (Value::from("draft"), None));
    assert_eq!(read_marker(&saved, &request.id).await?, None);
    let current = db.snapshot().await?;
    assert_ne!(current, bookmark.snapshot);
    assert_eq!(read_note(&db.new_transaction().await?).await?, sent_note());
    println!("saved=draft receipt=absent | now=sent receipt=present");

    let mut mismatch = request.clone();
    mismatch.proposal.delivery = "different delivery".into();
    let mut stale = request.clone();
    stale.id = "send-demo-2".into();
    let recorded = marker(&request)?;
    for (input, expected, message) in [
        (
            &request,
            Review::Recorded,
            "matching request: recorded; no second commit",
        ),
        (
            &mismatch,
            Review::Mismatch,
            "same request ID, changed payload: refused",
        ),
        (
            &stale,
            Review::Stale,
            "unrecorded request at old base: stale; refused",
        ),
    ] {
        // Recovery only observes. Even Ready would not authorize a retry here.
        assert_eq!(check_review(&db, input).await?, expected);
        assert_eq!(db.snapshot().await?, current);
        let tx = db.new_transaction().await?;
        assert_eq!(read_note(&tx).await?, sent_note());
        assert_eq!(
            read_marker(&tx, &request.id).await?.as_ref(),
            Some(&recorded)
        );
        assert_eq!(read_marker(&tx, &stale.id).await?, None);
        println!("{message}");
    }

    // This is a well-formed content ID but no Entry with that ID was stored.
    let missing = ID::from_bytes(b"unstored synthetic tip");
    match db
        .new_transaction_at(&Snapshot::from([missing.clone()]))
        .await
    {
        Err(Error::Backend(error)) if matches!(error.as_ref(), BackendError::EntryNotFound { id } if id == &missing) =>
        {
            println!("history unavailable (EntryNotFound), not a missing key (KeyNotFound)");
        }
        Err(error) => return Err(error),
        Ok(_) => return Err(io::Error::other("unstored tip unexpectedly opened").into()),
    }
    Ok(())
}

fn sent_note() -> (Value, Option<Value>) {
    (Value::from("sent"), Some(Value::from("delivered")))
}

async fn read_note(tx: &Transaction) -> Result<(Value, Option<Value>)> {
    let status = tx
        .get_store::<DocStore>("notes")
        .await?
        .get("status")
        .await?;
    let receipts = tx.get_store::<DocStore>("receipts").await?;
    let receipt = match receipts.get("delivery").await {
        Ok(value) => Some(value),
        Err(Error::Store(error)) if matches!(error.as_ref(), StoreError::KeyNotFound { .. }) => {
            None
        }
        Err(error) => return Err(error),
    };
    Ok((status, receipt))
}
