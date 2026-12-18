//! Idle-watch and lease cleanup must distinguish local queueing from a silent peer.

use super::tests::connect_peer;
use super::*;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const TIMEOUT: Duration = Duration::from_secs(2);
/// Stands in for `UNSUBSCRIBE_RTT_TIMEOUT` so tests need not wait five seconds.
const BUDGET: Duration = Duration::from_millis(50);

fn insert_expired(conn: &RemoteConnection, id: CallbackId) {
    let idle_since = std::time::Instant::now()
        .checked_sub(idle_grace_window() + Duration::from_secs(1))
        .expect("monotonic clock predates the grace window");
    conn.inner.subscriptions.lock().unwrap().insert(
        id,
        RemoteSubscription {
            tree: ID::default(),
            identity: SigKey::default(),
            idle_since: Some(idle_since),
        },
    );
}

fn read(conn: &RemoteConnection) -> impl Future<Output = crate::Result<Vec<Entry>>> + '_ {
    conn.get_store_entries(
        ID::default(),
        SigKey::default(),
        "data".into(),
        vec![],
        ReadScope::Verified,
    )
}

async fn next_request(peer: &mut UnixStream) -> ServiceRequest {
    tokio::time::timeout(TIMEOUT, read_frame(peer))
        .await
        .expect("peer received no request")
        .unwrap()
        .expect("client closed the connection")
}

async fn next_op(peer: &mut UnixStream) -> DatabaseOp {
    match next_request(peer).await {
        ServiceRequest::AuthenticatedDb(request) => request.op,
        other => panic!("expected an authenticated request, got {other:?}"),
    }
}

async fn respond(peer: &mut UnixStream, response: ServiceResponse) {
    write_frame(peer, &ServerFrame::Response(Box::new(response)))
        .await
        .unwrap();
}

#[tokio::test]
async fn expired_watch_waits_for_in_flight_read_without_retiring_connection() {
    let (conn, mut peer) = connect_peer().await;
    let id = CallbackId(7);
    insert_expired(&conn, id);
    let mut held = Box::pin(read(&conn));
    tokio::select! {
        biased;
        result = &mut held => panic!("read completed without a reply: {result:?}"),
        op = next_op(&mut peer) => assert!(matches!(op, DatabaseOp::GetStoreEntries { .. })),
    }
    let mut sweep = tokio::spawn(sweep_expired(conn.inner.clone(), BUDGET));

    // Hold the authenticated read well past the cleanup budget.
    tokio::select! {
        result = &mut held => panic!("held read settled before its reply: {result:?}"),
        _ = tokio::time::sleep(BUDGET * 4) => {}
    }
    assert!(
        !conn.inner.closed.load(Ordering::Acquire),
        "local admission delay retired a healthy connection"
    );
    assert!(!sweep.is_finished(), "sweep abandoned the pending cleanup");

    respond(&mut peer, ServiceResponse::Entries(vec![])).await;
    tokio::time::timeout(TIMEOUT, held)
        .await
        .expect("released read did not complete")
        .expect("released read failed");

    assert!(matches!(
        next_op(&mut peer).await,
        DatabaseOp::UnsubscribeWrites { subscription_id: 7 }
    ));
    respond(&mut peer, ServiceResponse::Ok).await;
    assert!(
        tokio::time::timeout(TIMEOUT, &mut sweep)
            .await
            .expect("sweep did not finish")
            .unwrap(),
        "acknowledged cleanup reported a dead connection"
    );
    assert!(!conn.inner.subscriptions.lock().unwrap().contains_key(&id));

    let (next, op) = tokio::join!(read(&conn), async {
        let op = next_op(&mut peer).await;
        respond(&mut peer, ServiceResponse::Entries(vec![])).await;
        op
    });
    assert!(matches!(op, DatabaseOp::GetStoreEntries { .. }));
    next.expect("same connection could not serve another operation");
}

#[tokio::test]
async fn lease_cleanup_times_only_the_admitted_request() {
    let (conn, mut peer) = connect_peer().await;
    let key = LeaseKey {
        root: ID::default(),
        name: "runtime".into(),
    };
    let mut held = Box::pin(read(&conn));
    tokio::select! {
        biased;
        result = &mut held => panic!("read completed without a reply: {result:?}"),
        op = next_op(&mut peer) => assert!(matches!(op, DatabaseOp::GetStoreEntries { .. })),
    }
    let grant = Uuid::new_v4();
    conn.spawn_lease_cleanup(
        key.root.clone(),
        DatabaseOp::ReleaseLease {
            name: key.name.clone(),
            grant_id: grant,
        },
        BUDGET,
    );
    tokio::select! {
        result = &mut held => panic!("cleanup retired an in-flight read: {result:?}"),
        _ = tokio::time::sleep(BUDGET * 4) => {}
    }
    respond(&mut peer, ServiceResponse::Entries(vec![])).await;
    tokio::time::timeout(TIMEOUT, held).await.unwrap().unwrap();
    assert!(
        matches!(next_op(&mut peer).await, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == grant)
    );
    respond(&mut peer, ServiceResponse::Ok).await;

    // A second cleanup gets admission, but this time the daemon stalls.
    let mut loss = conn.inner.lease_loss.subscribe();
    conn.spawn_lease_cleanup(
        key.root,
        DatabaseOp::UnwatchLease {
            name: key.name,
            watch_id: Uuid::new_v4(),
        },
        BUDGET,
    );
    assert!(matches!(
        next_op(&mut peer).await,
        DatabaseOp::UnwatchLease { .. }
    ));
    tokio::time::timeout(TIMEOUT, loss.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(*loss.borrow());
}

async fn assert_lease_cleanup_waits_for_fifo(
    conn: &RemoteConnection,
    peer: &mut UnixStream,
    head_response: ServiceResponse,
) {
    let grant = Uuid::new_v4();
    conn.spawn_lease_cleanup(
        ID::default(),
        DatabaseOp::ReleaseLease {
            name: "runtime".into(),
            grant_id: grant,
        },
        BUDGET,
    );

    // Start observing only once cleanup has taken the auth lock. Neither FIFO
    // head owns it, so the lock is a start barrier, not what delays cleanup.
    tokio::time::timeout(TIMEOUT, async {
        while conn.inner.authentication.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lease cleanup did not acquire the auth lock");
    // Read only one byte: either data or EOF is a failure while the head is held.
    assert!(
        tokio::time::timeout(BUDGET * 4, peer.read(&mut [0]))
            .await
            .is_err(),
        "cleanup sent data or closed the socket before the FIFO drained"
    );

    respond(peer, head_response).await;
    assert!(matches!(
        next_op(peer).await,
        DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == grant
    ));
    respond(peer, ServiceResponse::Ok).await;

    // This authenticated read can proceed only after cleanup handles its reply.
    let (result, ()) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(read(conn), async {
            assert!(matches!(
                next_op(peer).await,
                DatabaseOp::GetStoreEntries { .. }
            ));
            respond(peer, ServiceResponse::Entries(vec![])).await;
        })
    })
    .await
    .expect("lease cleanup stranded the next read");
    result.expect("acknowledged cleanup retired the connection");
}

#[tokio::test]
async fn lease_cleanup_waits_for_live_metadata_response() {
    let (conn, mut peer) = connect_peer().await;
    let mut held = Box::pin(conn.request(ServiceRequest::GetInstanceMetadata));
    tokio::select! {
        biased;
        result = &mut held => panic!("metadata request completed without a reply: {result:?}"),
        request = next_request(&mut peer) => assert!(matches!(request, ServiceRequest::GetInstanceMetadata)),
    }
    assert_lease_cleanup_waits_for_fifo(&conn, &mut peer, ServiceResponse::InstanceMetadata(None))
        .await;
    assert!(matches!(
        tokio::time::timeout(TIMEOUT, held).await.unwrap().unwrap(),
        ServiceResponse::InstanceMetadata(None)
    ));
}

#[tokio::test]
async fn lease_cleanup_waits_for_abandoned_authenticated_response() {
    let (conn, mut peer) = connect_peer().await;
    let mut held = Box::pin(read(&conn));
    tokio::select! {
        biased;
        result = &mut held => panic!("read completed without a reply: {result:?}"),
        op = next_op(&mut peer) => assert!(matches!(op, DatabaseOp::GetStoreEntries { .. })),
    }
    // The frame is on the wire, so dropping the future leaves its FIFO slot.
    drop(held);
    assert_lease_cleanup_waits_for_fifo(&conn, &mut peer, ServiceResponse::Entries(vec![])).await;
}

#[tokio::test]
async fn submitted_unsubscribe_without_reply_retires_connection() {
    let (conn, mut peer) = connect_peer().await;
    insert_expired(&conn, CallbackId(8));
    let sweep = tokio::spawn(sweep_expired(conn.inner.clone(), BUDGET));
    assert!(matches!(
        next_op(&mut peer).await,
        DatabaseOp::UnsubscribeWrites { subscription_id: 8 }
    ));
    // The peer withholds the reply: a genuinely unresponsive daemon.
    let alive = tokio::time::timeout(TIMEOUT, sweep)
        .await
        .expect("silent peer stranded the sweep")
        .unwrap();
    assert!(!alive);
    assert!(conn.inner.closed.load(Ordering::Acquire));
    assert!(read(&conn).await.is_err());
    assert!(
        tokio::time::timeout(TIMEOUT, read_frame::<_, ServiceRequest>(&mut peer))
            .await
            .expect("peer did not see EOF")
            .unwrap()
            .is_none(),
        "unsubscribe was replayed or the socket stayed open"
    );
}

#[tokio::test]
async fn retirement_releases_sweep_awaiting_admission() {
    let (conn, mut peer) = connect_peer().await;
    insert_expired(&conn, CallbackId(9));
    let mut held = Box::pin(read(&conn));
    tokio::select! {
        biased;
        result = &mut held => panic!("read completed without a reply: {result:?}"),
        op = next_op(&mut peer) => assert!(matches!(op, DatabaseOp::GetStoreEntries { .. })),
    }
    let sweep = tokio::spawn(sweep_expired(conn.inner.clone(), BUDGET));
    // The read has released admission. Wait until the sweep owns it and
    // is draining the read's FIFO slot, then retire without polling the read.
    tokio::time::timeout(TIMEOUT, async {
        while conn.inner.authentication.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sweep did not acquire admission");
    conn.retire();
    let alive = tokio::time::timeout(TIMEOUT, sweep)
        .await
        .expect("retirement stranded the sweep");
    assert!(!alive.unwrap(), "sweep did not observe retirement");
    assert!(tokio::time::timeout(TIMEOUT, held).await.unwrap().is_err());
    assert!(
        tokio::time::timeout(TIMEOUT, read_frame::<_, ServiceRequest>(&mut peer))
            .await
            .expect("peer did not see EOF")
            .unwrap()
            .is_none(),
        "sweep submitted cleanup on a retired connection"
    );
}
