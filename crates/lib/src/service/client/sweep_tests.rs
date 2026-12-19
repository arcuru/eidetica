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

async fn assert_cleanup_progress(conn: &RemoteConnection, peer: &mut UnixStream, key: &LeaseKey) {
    let grant = Uuid::new_v4();
    let (result, ()) = tokio::join!(conn.lease_release(key, grant), async {
        assert!(
            matches!(next_request(peer).await, ServiceRequest::AuthenticatedDb(req) if req.identity == SigKey::default() && matches!(req.op, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == grant))
        );
        respond(peer, ServiceResponse::Ok).await;
    });
    result.unwrap();
    let dropped = Uuid::new_v4();
    conn.lease_cleanup(key.clone(), None, Some(dropped));
    assert!(
        matches!(next_op(peer).await, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == dropped)
    );
    respond(peer, ServiceResponse::Ok).await;
    let id = Uuid::new_v4();
    conn.inner.lease_watches.lock().unwrap().insert(
        id,
        RemoteLeaseWatch {
            registered: true,
            key: key.clone(),
            tx: watch::channel(None).0,
        },
    );
    conn.lease_cleanup(key.clone(), Some(id), None);
    assert!(
        matches!(next_request(peer).await, ServiceRequest::AuthenticatedDb(req) if req.identity == SigKey::default() && matches!(req.op, DatabaseOp::UnwatchLease { watch_id, .. } if watch_id == id))
    );
    respond(peer, ServiceResponse::Ok).await;
}

#[tokio::test]
async fn lease_cleanup_during_suspended_key_registration() {
    let (conn, mut peer) = connect_peer().await;
    let (signer, pubkey) = crate::auth::crypto::generate_keypair();
    let keyed = conn.clone().with_signer(signer);
    conn.inner
        .registered_keys
        .lock()
        .await
        .insert(pubkey.clone());
    let (other, _) = crate::auth::crypto::generate_keypair();
    let before_login = conn.inner.deferred.lock().unwrap().proofs;
    let (result, ()) = tokio::join!(conn.authenticate_signer(&other), async {
        assert!(matches!(
            next_request(&mut peer).await,
            ServiceRequest::SignerChallenge { .. }
        ));
        respond(
            &mut peer,
            ServiceResponse::SignerChallenge { challenge: vec![1] },
        )
        .await;
        assert!(matches!(
            next_request(&mut peer).await,
            ServiceRequest::TrustedLoginProve { .. }
        ));
        respond(&mut peer, ServiceResponse::TrustedLoginOk).await;
    });
    result.unwrap();
    let key = LeaseKey {
        root: ID::default(),
        name: "runtime".into(),
    };
    // A rejected cleanup task resumes only after the reader drained retries.
    let late = Uuid::new_v4();
    conn.defer_cleanup(
        before_login,
        key.root.clone(),
        DatabaseOp::ReleaseLease {
            name: key.name.clone(),
            grant_id: late,
        },
    );
    assert!(
        matches!(next_op(&mut peer).await, DatabaseOp::ReleaseLease { grant_id, .. } if grant_id == late)
    );
    respond(&mut peer, ServiceResponse::Ok).await;
    let mut status = Box::pin(keyed.lease_status(&key, Some(SigKey::from_pubkey(&pubkey))));
    for registering in [false, true] {
        let request = tokio::select! {
            result = &mut status => panic!("premature status: {result:?}"),
            request = next_request(&mut peer) => request,
        };
        let response = if registering {
            assert!(matches!(request, ServiceRequest::SessionKeyRegister { .. }));
            ServiceResponse::Ok
        } else {
            assert!(matches!(
                request,
                ServiceRequest::SessionKeyChallenge { .. }
            ));
            ServiceResponse::SessionKeyChallenge { challenge: vec![2] }
        };
        respond(&mut peer, response).await;
        // On the current-thread runtime the reader delivers the reply in the
        // poll that removes the slot. Keep the keyed caller suspended.
        tokio::time::timeout(TIMEOUT, async {
            while !conn.inner.pending_lock().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_cleanup_progress(&conn, &mut peer, &key).await;
    }
    let (result, ()) = tokio::join!(status, async {
        assert!(
            matches!(next_request(&mut peer).await, ServiceRequest::AuthenticatedDb(req) if req.identity == SigKey::from_pubkey(&pubkey))
        );
        respond(
            &mut peer,
            ServiceResponse::LeaseStatus(LeaseStatus {
                holder: None,
                generation: 0,
            }),
        )
        .await;
    });
    result.unwrap();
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

    // The earlier frame has been written. Cleanup now reserves the writer
    // while draining that outstanding reply.
    tokio::time::timeout(TIMEOUT, async {
        while conn.inner.writer.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("lease cleanup did not reserve the writer");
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

    // The next authenticated read must still succeed.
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
    // Wait until the sweep reserves the writer to drain the read's FIFO
    // slot, then retire without polling the read.
    tokio::time::timeout(TIMEOUT, async {
        while conn.inner.writer.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sweep did not reserve the writer");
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
