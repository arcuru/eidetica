//! Rebuild an inbox at a delivered snapshot, and checkpoint only after rendering.

use std::{io, sync::Arc, time::Duration};

use eidetica::{
    Database, Instance, NewAccount, Result, Snapshot, WriteCallback, backend::database::Sqlite,
    crdt::Doc, store::DocStore,
};
use tokio::{
    sync::{Barrier, mpsc},
    time::timeout,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct View {
    inbox: Vec<String>,
    checkpoint: Snapshot,
}

async fn read_at(reader: &Database, checkpoint: Snapshot) -> Result<View> {
    let tx = reader.new_transaction_at(&checkpoint).await?;
    let doc = tx.get_store::<DocStore>("inbox").await?.get_all().await?;
    let mut inbox: Vec<_> = doc.keys().cloned().collect();
    inbox.sort_unstable();
    Ok(View { inbox, checkpoint })
}

fn publish(
    published: &mut View,
    candidate: View,
    render: impl FnOnce(&[String]) -> io::Result<()>,
) -> io::Result<()> {
    render(&candidate.inbox)?;
    // Neither field changes until the read and render have both succeeded.
    *published = candidate;
    Ok(())
}

async fn subscribe(
    reader: &Database,
    pause_at: Option<(Snapshot, Arc<Barrier>)>,
) -> Result<(WriteCallback, mpsc::Receiver<Snapshot>)> {
    let (send, deliveries) = mpsc::channel(1);
    let registration = reader
        .on_write(move |cut, _| {
            let cut = cut.clone();
            let send = send.clone();
            let pause = pause_at
                .as_ref()
                .filter(|(s0, _)| *s0 == cut)
                .map(|(_, barrier)| barrier.clone());
            async move {
                if send.send(cut).await.is_ok()
                    && let Some(barrier) = pause
                {
                    barrier.wait().await; // Initial delivery reached the reader.
                    barrier.wait().await; // Writer finished all three commits.
                }
                Ok(())
            }
        })
        .await?;
    Ok((registration, deliveries))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    timeout(Duration::from_secs(30), run())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "inbox recovery timed out"))?
}

async fn run() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let backend = Sqlite::open(dir.path().join("inbox.sqlite")).await?;
    let (instance, mut session) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("inbox-demo")).await?;
    let key = session.get_default_key()?;
    let writer = session.create_database(Doc::new(), &key).await?;
    let reader = Database::open(&instance, writer.root_id()).await?;
    let s0 = reader.snapshot().await?;

    let barrier = Arc::new(Barrier::new(2));
    let (registration, mut deliveries) =
        subscribe(&reader, Some((s0.clone(), barrier.clone()))).await?;
    let initial = deliveries.recv().await.expect("initial watch delivery");
    assert_eq!(initial, s0);
    barrier.wait().await;
    let before = read_at(&reader, initial).await?;
    assert!(before.inbox.is_empty());
    let mut published = before.clone();
    println!("initial=[]");

    for id in ["A", "B"] {
        let tx = writer.new_transaction().await?;
        tx.get_store::<DocStore>("inbox")
            .await?
            .set(id, "unread")
            .await?;
        tx.commit().await?;
    }
    let tx = writer.new_transaction().await?;
    assert!(tx.get_store::<DocStore>("inbox").await?.delete("A").await?);
    tx.commit().await?;
    let latest = writer.snapshot().await?;
    assert_ne!(latest, s0);
    barrier.wait().await;

    // Watch deliveries can coalesce: wait for the final cut, not three events.
    let delivered = loop {
        let cut = deliveries.recv().await.expect("watch delivery after S0");
        if cut == latest {
            break cut;
        }
    };
    let candidate = read_at(&reader, delivered).await?;
    let failure = publish(&mut published, candidate, |messages| {
        assert_eq!(messages, ["B"]);
        Err(io::Error::other("injected render failure"))
    });
    assert!(failure.is_err());
    assert_eq!(published, before);
    println!("render failed; published=[] checkpoint=S0");
    drop(registration);

    // No writes follow. The new registration supplies a fresh initial Snapshot.
    let (_registration, mut deliveries) = subscribe(&reader, None).await?;
    let delivered = deliveries
        .recv()
        .await
        .expect("quiet resubscription delivery");
    let candidate = read_at(&reader, delivered).await?;
    publish(&mut published, candidate, |messages| {
        print!("recovered=[{}]", messages.join(", "));
        Ok(())
    })?;
    let fresh = read_at(&reader, reader.snapshot().await?).await?;
    assert_eq!(published.inbox, ["B"]);
    assert_eq!(published, fresh);
    assert_eq!(published.checkpoint, latest);
    println!(" checkpoint matches fresh read");
    Ok(())
}
