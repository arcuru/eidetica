//! Save and reopen a database snapshot across two independent SQLite sessions.

use std::{env, fs, io, path::Path, process::Command};

use eidetica::{
    Error, ID, Instance, NewAccount, Result, Snapshot, Transaction,
    backend::{BackendError, database::Sqlite},
    crdt::{Doc, doc::Value},
    store::{DocStore, StoreError},
};
use serde::{Deserialize, Serialize};

const LOGIN: &str = "bookmark-demo";
const SQLITE_FILE: &str = "notes.sqlite";
const BOOKMARK_FILE: &str = "bookmark.json";

#[derive(Serialize, Deserialize)]
struct Bookmark {
    root: ID,
    snapshot: Snapshot,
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

    let bookmark = Bookmark {
        root: db.root_id().clone(),
        // On a default handle this captures the complete Verified database frontier.
        snapshot: db.snapshot().await?,
    };
    fs::write(dir.join(BOOKMARK_FILE), serde_json::to_vec(&bookmark)?)?;

    let sent = db.new_transaction().await?;
    sent.get_store::<DocStore>("notes")
        .await?
        .set("status", "sent")
        .await?;
    sent.get_store::<DocStore>("receipts")
        .await?
        .set("delivery", "delivered")
        .await?;
    sent.commit().await?;
    Ok(())
}

async fn reopen(dir: &Path) -> Result<()> {
    let bookmark: Bookmark = serde_json::from_slice(&fs::read(dir.join(BOOKMARK_FILE))?)?;
    let path = dir.join(SQLITE_FILE);
    // Sqlite::open can create a file; this phase requires an existing one.
    fs::metadata(&path)?;
    let instance = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
    let session = instance.login_account(LOGIN, "").await?;
    let db = session.open_database(&bookmark.root).await?;

    // Each pair of reads uses one transaction boundary. Neither read commits.
    let (saved, saved_receipt) =
        read_note(db.new_transaction_at(&bookmark.snapshot).await?).await?;
    let (now, now_receipt) = read_note(db.new_transaction().await?).await?;
    assert_eq!((saved, saved_receipt), (Value::from("draft"), None));
    assert_eq!(
        (now, now_receipt),
        (Value::from("sent"), Some(Value::from("delivered")))
    );
    println!("saved=draft receipt=absent | now=sent receipt=present");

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

async fn read_note(tx: Transaction) -> Result<(Value, Option<Value>)> {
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
