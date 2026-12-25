use std::{
    path::Path,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use futures_util::Stream;
use http_body::{Body as HttpBody, Frame};
use prost::Message;
use tokio::{
    net::UnixListener,
    sync::{mpsc, oneshot, watch},
    time::timeout,
};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{
    Request, Response, Status, Streaming,
    body::Body,
    codegen::{Bytes, http},
    transport::{Endpoint, Server},
};
use tower::util::MapResponseLayer;

use crate::{
    Database, DatabaseKey, ID, Instance, NewAccount, PrivateKey, Snapshot as Cut,
    auth::{DelegationStep, KeyHint, SigKey, validation::delegation::MAX_DELEGATION_STEPS},
    backend::database::InMemory,
    crdt::Doc,
    state::{ComputedDoc, ReadScope, StateReader},
    store::DocStore,
};

use super::{ReadClient, ReadError, ReadServer, wire::*};

mod store_reads;

#[cfg(feature = "sqlite")]
use crate as eidetica;
#[cfg(feature = "sqlite")]
#[path = "../../../tests/it/service_read_v1/table_reference/fixture.rs"]
mod table_fixture;

const FIXTURE_DB: &str = "bafyr4iac6a3ogzhcoaxeyretr36jxbzuulsmniwbgqh34livdmfphskawq";
const FIXTURE_TIP: &str = "bafyr4ibjn2smxkt2elzmt77eyz7ghe2xularxakepduwve3rml5kgjc4nu";
const PRODUCER: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
// OpenSSL signature over the canonical Capture transcript, not protobuf encoding.
const CAPTURE_PROOF: &str = concat!(
    "5c8d4aaf883ee67b327b40e16364fc3af8e5374b636ac564fb1f7a32f6b2f04d34",
    "5563bef807de2cd5e78c85a9390ff5254dccaa6cc88518765bde143c164e01",
);

pub(super) fn key() -> DatabaseKey {
    DatabaseKey::new(PrivateKey::from_bytes("ed25519", &[0x53; 32]).unwrap())
}

fn verified(db: ID, cut: Cut) -> crate::state::ReadContext {
    crate::state::ReadContext::at(db, cut, crate::state::ReadScope::Verified)
}

pub(super) fn query(key: &DatabaseKey, database: &ID) -> Query {
    let public = key.public_key();
    Query {
        revision: REVISION,
        database: database.to_string(),
        public_key: public.to_prefixed_string(),
        identity: Some(identity(key.identity(), &public).unwrap()),
        require: Vec::new(),
        operation: Some(query::Operation::Capture(Capture {})),
    }
}

// Do not allow the raw Channel to silently reconnect after a failed RPC.
async fn connect_raw_once(path: &Path) -> reads_client::ReadsClient<tonic::transport::Channel> {
    let mut socket = Some(tokio::net::UnixStream::connect(path).await.unwrap());
    let channel = Endpoint::from_static("http://[::]")
        .connect_with_connector(tower::service_fn(move |_| {
            std::future::ready(
                socket
                    .take()
                    .map(hyper_util::rt::TokioIo::new)
                    .ok_or_else(|| std::io::Error::other("test connection closed")),
            )
        }))
        .await
        .unwrap();
    reads_client::ReadsClient::new(channel)
}

async fn prove(
    client: &mut reads_client::ReadsClient<tonic::transport::Channel>,
    key: &DatabaseKey,
    query: Query,
) -> Streaming<ReadFrame> {
    let plan = Plan::parse(query.clone()).unwrap();
    let (send, recv) = mpsc::channel(1);
    send.try_send(ReadInput {
        frame: Some(read_input::Frame::Query(query)),
    })
    .unwrap();
    let mut response = client
        .read(ReceiverStream::new(recv))
        .await
        .unwrap()
        .into_inner();
    let Some(read_frame::Frame::Challenge(challenge)) =
        response.message().await.unwrap().unwrap().frame
    else {
        panic!("expected proof challenge");
    };
    send.send(ReadInput {
        frame: Some(read_input::Frame::Signature(
            key.signing_key().sign(&plan.transcript(&challenge)),
        )),
    })
    .await
    .unwrap();
    drop(send);
    assert!(matches!(
        response.message().await.unwrap().unwrap().frame,
        Some(read_frame::Frame::Start(_))
    ));
    response
}

#[tokio::test]
async fn capture_only_rejects_raw_non_capture_reads_and_drains_capture() {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("fixture")
            .await?
            .set("value", "not available over Capture")
            .await
    })
    .await
    .unwrap();
    let cut = db.snapshot().await.unwrap();
    let at = snapshot(&cut);
    let capture = query(&key, db.root_id());
    let mut state = capture.clone();
    state.require.push(STATE.into());
    state.operation = Some(query::Operation::State(State {
        at: Some(at.clone()),
        store: "fixture".into(),
        projection: ComputedDoc::PROJECTION.into(),
    }));
    let mut page = table_query(capture.clone(), TableMode::Page);
    table(&mut page).selection.as_mut().unwrap().target = Some(at.clone());
    let mut delta = table_query(capture.clone(), TableMode::Delta);
    let selection = table(&mut delta).selection.as_mut().unwrap();
    selection.target = Some(at.clone());
    selection.base = Some(at.clone());
    let parents = store_query(capture.clone(), StoreKind::Parents, &cut, "fixture");
    let doc = store_query(capture.clone(), StoreKind::Doc, &cut, "fixture");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind_capture_only(instance, &path)
        .await
        .unwrap()
        .with_table_delivery()
        .with_store_parents_delivery()
        .with_store_doc_delivery();
    let (stop, shutdown) = watch::channel(());
    let mut task = tokio::spawn(server.run(shutdown));
    timeout(Duration::from_secs(5), async {
        // Keep the probe on the original connection: after GOAWAY a new
        // channel must not silently reconnect and admit another stream.
        let mut rpc = connect_raw_once(&path).await;
        let caps = rpc
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(caps.revision, REVISION);
        assert!(!caps.state_v1);
        assert!(!caps.table_v1);
        assert!(!caps.store_parents_v1);
        assert!(!caps.store_doc_v1);
        assert_eq!((caps.chunk_bytes, caps.object_bytes), (0, 0));

        // Bypass capability negotiation. Valid queries must be refused before proof.
        for query in [state, page, delta, parents, doc] {
            assert!(Plan::parse(query.clone()).is_ok());
            let (send, recv) = mpsc::channel(1);
            send.try_send(ReadInput {
                frame: Some(read_input::Frame::Query(query)),
            })
            .unwrap();
            let mut denied = rpc
                .read(ReceiverStream::new(recv))
                .await
                .unwrap()
                .into_inner();
            assert!(matches!(
                denied.message().await.unwrap().unwrap().frame,
                Some(read_frame::Frame::End(end))
                    if end.outcome == i32::from(Outcome::Unsupported) && end.context.is_none()
            ));
            assert!(denied.message().await.unwrap().is_none());
            drop(send);
        }
        let plan = Plan::parse(capture.clone()).unwrap();
        let (send, recv) = mpsc::channel(1);
        send.try_send(ReadInput {
            frame: Some(read_input::Frame::Query(capture)),
        })
        .unwrap();
        let mut response = rpc
            .read(ReceiverStream::new(recv))
            .await
            .unwrap()
            .into_inner();
        let Some(read_frame::Frame::Challenge(challenge)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("Capture was not admitted to proof");
        };
        drop(stop);
        // Do not release the proof until shutdown has actually stopped new
        // streams. Withholding proof holds this admitted Capture across it.
        timeout(Duration::from_secs(2), async {
            while rpc.get_capabilities(CapabilityRequest {}).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("shutdown still admitted new RPCs");
        assert!(
            !task.is_finished(),
            "shutdown did not drain admitted Capture"
        );
        send.send(ReadInput {
            frame: Some(read_input::Frame::Signature(
                key.signing_key().sign(&plan.transcript(&challenge)),
            )),
        })
        .await
        .unwrap();
        drop(send);
        let Some(read_frame::Frame::Start(start)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("missing Capture Start during drain");
        };
        assert_eq!(start.at, Some(at));
        assert_eq!(start.producer, caps.producer);
        assert!(matches!(
            response.message().await.unwrap().unwrap().frame,
            Some(read_frame::Frame::End(end))
                if end.outcome == i32::from(Outcome::Complete) && end.context == Some(start)
        ));
        assert!(response.message().await.unwrap().is_none());
        (&mut task).await.unwrap().unwrap();
    })
    .await
    .expect("Capture-only protocol or shutdown stalled");
    assert!(!path.exists());
}

#[tokio::test]
async fn state_selector_utf8_byte_boundary() {
    use prost::Message;

    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let boundary = "é".repeat(128);
    let overlong = "é".repeat(129);
    for (name, value) in [(&boundary, "boundary"), (&overlong, "overlong")] {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>(name)
                .await?
                .set("value", value)
                .await
        })
        .await
        .unwrap();
    }
    let reader = StateReader::new(&instance, &key);
    let at = reader
        .capture(db.root_id(), ReadScope::Verified)
        .await
        .unwrap();
    let native = reader.read_doc(&at, &overlong).await.unwrap();
    assert_eq!(native.value.get_as::<&str>("value"), Some("overlong"));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    timeout(Duration::from_secs(10), async {
        let mut rpc = connect_raw_once(&path).await;
        let sdk = ReadClient::connect(&path).await.unwrap();
        let capture = query(&key, db.root_id());
        let cut = snapshot(at.snapshot());
        for name in ["", overlong.as_str()] {
            let mut state = capture.clone();
            state.require.push(STATE.into());
            state.operation = Some(query::Operation::State(State {
                at: Some(cut.clone()),
                store: name.into(),
                projection: ComputedDoc::PROJECTION.into(),
            }));
            let input = ReadInput {
                frame: Some(read_input::Frame::Query(state)),
            };
            assert!(input.encoded_len() <= MESSAGE_BYTES);
            let result = sdk.read_state(&key, &at, name, 1024).await;
            let mut denied = rpc
                .read(tokio_stream::iter([input]))
                .await
                .unwrap()
                .into_inner();
            let first = denied.message().await.unwrap().unwrap().frame;
            assert!(
                matches!(&first, Some(read_frame::Frame::End(end))
                    if end.outcome == i32::from(Outcome::Unsupported) && end.context.is_none())
                    && matches!(result, Err(ReadError::Unsupported)),
                "{}-byte selector: expected Unsupported, got raw {first:?}, SDK {result:?}",
                name.len()
            );
            assert!(denied.message().await.unwrap().is_none());
        }

        let mut response = prove(&mut rpc, &key, capture).await;
        assert!(matches!(
            response.message().await.unwrap().unwrap().frame,
            Some(read_frame::Frame::End(end))
                if end.outcome == i32::from(Outcome::Complete)
                    && end.context.as_ref().and_then(|ctx| ctx.at.as_ref()) == Some(&cut)
        ));
        assert!(response.message().await.unwrap().is_none());

        let delivered = sdk.read_state(&key, &at, &boundary, 1024).await.unwrap();
        assert_eq!(delivered.source.at, at);
        assert_eq!(delivered.store, boundary);
        assert_eq!(delivered.value.get_as::<&str>("value"), Some("boundary"));
    })
    .await
    .expect("State selector boundary or channel progress stalled");
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn same_channel_progress_during_state_fold() {
    use crate::state::bounded::BULK_MERGES;

    const COUNT: usize = 128;
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    for i in 0..COUNT {
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("bulk")
                .await?
                .set(&i.to_string(), "value")
                .await
        })
        .await
        .unwrap();
    }
    let mut state = query(&key, db.root_id());
    state.require.push(STATE.into());
    state.operation = Some(query::Operation::State(State {
        at: Some(snapshot(&db.snapshot().await.unwrap())),
        store: "bulk".into(),
        projection: ComputedDoc::PROJECTION.into(),
    }));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = reads_client::ReadsClient::new(channel);
    let mut probe = client.clone();
    BULK_MERGES.set(0);
    timeout(Duration::from_secs(10), async {
        let (_, mut response) = tokio::join!(
            async {
                while BULK_MERGES.get() == 0 {
                    tokio::task::yield_now().await;
                }
                probe.get_capabilities(CapabilityRequest {}).await.unwrap();
                assert!(
                    BULK_MERGES.get() < COUNT,
                    "probe starved until fold finished"
                );
            },
            prove(&mut client, &key, state)
        );
        assert_eq!(BULK_MERGES.get(), COUNT);
        while let Some(frame) = response.message().await.unwrap() {
            if let Some(read_frame::Frame::End(end)) = frame.frame {
                assert_eq!(end.outcome, i32::from(Outcome::Complete));
                return;
            }
        }
        panic!("missing Complete");
    })
    .await
    .unwrap();
    drop(stop);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn stalled_state_releases_read_budget_and_does_not_block_shutdown() {
    const WORK: Duration = Duration::from_secs(3);
    const TEST_WAIT: Duration = Duration::from_secs(10);

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("large")
            .await?
            .set("value", "x".repeat(16 * CHUNK_BYTES))
            .await
    })
    .await
    .unwrap();
    let mut state = query(&key, db.root_id());
    state.require.push(STATE.into());
    state.operation = Some(query::Operation::State(State {
        at: Some(snapshot(&db.snapshot().await.unwrap())),
        store: "large".into(),
        projection: ComputedDoc::PROJECTION.into(),
    }));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let mut server = ReadServer::bind(instance, &path).await.unwrap();
    let reads = server.test_read_budget(WORK);
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .initial_stream_window_size(Some(MESSAGE_BYTES as u32))
        .initial_connection_window_size(Some(4 * MESSAGE_BYTES as u32))
        .connect()
        .await
        .unwrap();
    let mut client = reads_client::ReadsClient::new(channel);

    let mut stalled = timeout(TEST_WAIT, prove(&mut client, &key, state.clone()))
        .await
        .unwrap();
    assert!(matches!(
        timeout(TEST_WAIT, stalled.message()).await.unwrap().unwrap().unwrap().frame,
        Some(read_frame::Frame::Data(data)) if data.len() == CHUNK_BYTES
    ));
    // Leave a second read awaiting proof. Both phases must return their
    // permits without the client closing either side of the pending proof.
    let (unsigned, pending) = mpsc::channel(1);
    unsigned
        .try_send(ReadInput {
            frame: Some(read_input::Frame::Query(query(&key, db.root_id()))),
        })
        .unwrap();
    let mut proof = timeout(TEST_WAIT, client.read(ReceiverStream::new(pending)))
        .await
        .unwrap()
        .unwrap()
        .into_inner();
    assert!(matches!(
        timeout(TEST_WAIT, proof.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .frame,
        Some(read_frame::Frame::Challenge(_))
    ));
    assert_eq!(reads.available_permits(), ACTIVE_READS - 2);
    let all_slots = timeout(
        WORK + Duration::from_secs(1),
        reads.acquire_many(ACTIVE_READS as u32),
    )
    .await
    .expect("stalled response retained the read permit past its deadline")
    .unwrap();
    drop(all_slots);
    assert_eq!(
        timeout(TEST_WAIT, proof.message())
            .await
            .unwrap()
            .unwrap_err()
            .code(),
        tonic::Code::DeadlineExceeded
    );
    drop(unsigned);

    // The original HTTP/2 stream stays open, but the same channel can now
    // complete another signed read without draining or resetting that stream.
    let mut capture = timeout(
        TEST_WAIT,
        prove(&mut client, &key, query(&key, db.root_id())),
    )
    .await
    .unwrap();
    timeout(TEST_WAIT, async {
        assert!(matches!(
            capture.message().await.unwrap().unwrap().frame,
            Some(read_frame::Frame::End(end)) if end.outcome == i32::from(Outcome::Complete)
        ));
        assert!(capture.message().await.unwrap().is_none());
    })
    .await
    .unwrap();

    timeout(TEST_WAIT, async {
        loop {
            match stalled.message().await.unwrap().unwrap().frame.unwrap() {
                read_frame::Frame::Data(_) => continue,
                read_frame::Frame::End(end) => {
                    assert_eq!(end.outcome, i32::from(Outcome::Limit));
                    assert!(end.context.is_none());
                    break;
                }
                frame => panic!("unexpected frame after Start: {frame:?}"),
            }
        }
        assert!(stalled.message().await.unwrap().is_none());
    })
    .await
    .unwrap();

    let dropped = timeout(TEST_WAIT, prove(&mut client, &key, state.clone()))
        .await
        .unwrap();
    assert_eq!(reads.available_permits(), ACTIVE_READS - 1);
    drop(dropped);
    drop(
        timeout(
            Duration::from_secs(1),
            reads.acquire_many(ACTIVE_READS as u32),
        )
        .await
        .expect("peer reset did not promptly release the read permit")
        .unwrap(),
    );

    let mut stalled = timeout(TEST_WAIT, prove(&mut client, &key, state))
        .await
        .unwrap();
    assert_eq!(reads.available_permits(), ACTIVE_READS - 1);
    drop(stop);
    timeout(Duration::from_secs(1), task)
        .await
        .expect("shutdown waited on a backpressured connection")
        .unwrap()
        .unwrap();
    assert!(!path.exists());
    timeout(Duration::from_secs(1), async {
        let _all = reads.acquire_many(ACTIVE_READS as u32).await.unwrap();
        loop {
            match stalled.message().await {
                Err(_) => break,
                Ok(Some(ReadFrame {
                    frame: Some(read_frame::Frame::Data(_)),
                })) => continue,
                other => panic!("expected connection termination, got {other:?}"),
            }
        }
    })
    .await
    .expect("shutdown left connection or read permit live");
}

fn table_query(mut query: Query, mode: TableMode) -> Query {
    query.require = vec!["table-v1".into()];
    query.operation = Some(query::Operation::Table(Box::new(TableQuery {
        selection: Some(TableSelection {
            mode: mode.into(),
            projection: "eidetica/table/rows".into(),
            projection_version: 0,
            format: 22,
            store: "rows".into(),
            target: Some(Snapshot {
                tips: vec![FIXTURE_TIP.into()],
            }),
            base: (mode == TableMode::Delta).then(|| Snapshot {
                tips: vec![FIXTURE_DB.into()],
            }),
        }),
        max_rows: 2,
        max_body_bytes: 18,
        resume: None,
    })));
    query
}

pub(super) fn store_query(mut query: Query, kind: StoreKind, at: &Cut, store: &str) -> Query {
    let selection = StoreAt {
        at: Some(snapshot(at)),
        store: store.into(),
    };
    let (extension, operation) = match kind {
        StoreKind::Parents => (
            "store-parents-v1",
            query::Operation::StoreParents(selection),
        ),
        StoreKind::Doc => ("store-doc-v1", query::Operation::StoreDoc(selection)),
    };
    query.require = vec![extension.into()];
    query.operation = Some(operation);
    query
}

#[test]
fn store_reads_wire_tags_and_required_extensions() {
    let tree = id(FIXTURE_DB).unwrap();
    let tip = id(FIXTURE_TIP).unwrap();
    let cut = Cut::from([tip]);
    let capture = query(&key(), &tree);
    let old_caps = [0x70, 1, 0xb0, 1, 1]; // State 14, Table 22, no Store extensions.
    let caps = Capabilities::decode(old_caps.as_slice()).unwrap();
    assert!(caps.state_v1 && caps.table_v1);
    assert!(!caps.store_parents_v1 && !caps.store_doc_v1);

    for (kind, other, cap_tag, op_tag, format) in [
        (
            StoreKind::Parents,
            StoreKind::Doc,
            [0xb0, 2, 1],
            [0xb2, 2],
            38,
        ),
        (
            StoreKind::Doc,
            StoreKind::Parents,
            [0xb8, 2, 1],
            [0xba, 2],
            39,
        ),
    ] {
        let cap_bytes = [old_caps.as_slice(), &cap_tag].concat();
        let caps = Capabilities::decode(cap_bytes.as_slice()).unwrap();
        assert!(caps.state_v1 && caps.table_v1);
        assert_eq!(caps.store_parents_v1, format == 38);
        assert_eq!(caps.store_doc_v1, format == 39);
        assert_eq!(caps.encode_to_vec(), cap_bytes);

        let request = store_query(capture.clone(), kind, &cut, "_settings");
        let mut envelope = Query {
            operation: None,
            ..request.clone()
        }
        .encode_to_vec();
        let nested = StoreAt {
            at: Some(snapshot(&cut)),
            store: "_settings".into(),
        };
        envelope.extend(op_tag);
        nested.encode_length_delimited(&mut envelope).unwrap();
        let decoded = Query::decode(envelope.as_slice()).unwrap();
        assert_eq!(request, decoded);
        assert_eq!(request.encode_to_vec(), envelope);
        let plan = Plan::parse(decoded).unwrap();
        let context = plan.wire_context(PRODUCER, &Cut::from([tree.clone()]));
        assert_eq!(context.format, format);
        assert_eq!(context.at, Some(snapshot(&cut)));
        assert_eq!(context.store, "_settings");
        assert!(context.projection.is_empty() && context.table.is_none());

        let wrong = store_query(capture.clone(), other, &cut, "_settings");
        for require in [
            vec![],
            vec![STATE.into()],
            wrong.require.clone(),
            [request.require.clone(), request.require.clone()].concat(),
            [request.require.clone(), wrong.require].concat(),
        ] {
            assert!(matches!(
                Plan::parse(Query {
                    require,
                    ..request.clone()
                }),
                Err(ReadError::Unsupported)
            ));
        }
        assert!(matches!(
            Plan::parse(Query {
                revision: REVISION + 1,
                ..request.clone()
            }),
            Err(ReadError::Unsupported)
        ));
        // An old peer drops the new operation; the exact required extension
        // is still present. No absent-operation or Capture fallback is valid.
        for operation in [None, capture.operation.clone()] {
            assert!(matches!(
                Plan::parse(Query {
                    operation,
                    ..request.clone()
                }),
                Err(ReadError::Unsupported)
            ));
        }

        let oversized = Snapshot {
            tips: vec![FIXTURE_TIP.into(); MAX_TIPS + 1],
        };
        for at in [None, Some(Snapshot { tips: Vec::new() }), Some(oversized)] {
            let limited = at.as_ref().is_some_and(|cut| cut.tips.len() > MAX_TIPS);
            let mut invalid = request.clone();
            match invalid.operation.as_mut().unwrap() {
                query::Operation::StoreParents(selection)
                | query::Operation::StoreDoc(selection) => selection.at = at,
                _ => unreachable!(),
            }
            let result = Plan::parse(invalid);
            assert!(if limited {
                matches!(result, Err(ReadError::Limit))
            } else {
                matches!(result, Err(ReadError::InvalidBoundary))
            });
        }
    }
}

fn table(query: &mut Query) -> &mut TableQuery {
    match query.operation.as_mut().unwrap() {
        query::Operation::Table(table) => table,
        _ => panic!("expected Table query"),
    }
}

fn resume(query: &mut Query, after_key: Option<Vec<u8>>) {
    let position = TablePosition {
        version: 1,
        database: query.database.clone(),
        public_key: query.public_key.clone(),
        identity: query.identity.clone(),
        selection: table(query).selection.clone(),
        after_key,
    };
    table(query).resume = Some(position);
}

#[test]
fn table_capability_keeps_its_tag_alongside_state() {
    // Generated bindings must continue to interpret the shared registry's
    // independent State (14) and Table (22) bool fields.
    for (bytes, enabled) in [(&[0x70, 1][..], false), (&[0x70, 1, 0xb0, 1, 1], true)] {
        let caps = Capabilities::decode(bytes).unwrap();
        assert!(caps.state_v1);
        assert_eq!(caps.table_v1, enabled);
        assert_eq!(caps.encode_to_vec(), bytes);
    }
}

#[test]
fn table_query_generated_oneof_and_exact_requirement() {
    let capture = query(&key(), &id(FIXTURE_DB).unwrap());
    let request = table_query(capture.clone(), TableMode::Page);
    let bytes = request.encode_to_vec();
    assert_eq!(Query::decode(&*bytes).unwrap(), request);
    assert!(matches!(
        Plan::parse(Query::decode(&*bytes).unwrap())
            .unwrap()
            .operation,
        Operation::Table(_)
    ));

    // Prost keeps the last distinct oneof arm. Validate that arm, not an
    // assumption that the incoming message contained only one raw tag.
    let capture_arm = [0x32, 0x00];
    for (parts, valid) in [
        ([&bytes[..], &capture_arm[..]], false),
        ([&capture_arm[..], &bytes[..]], true),
    ] {
        let decoded = Query::decode(parts.concat().as_slice()).unwrap();
        assert_eq!(Plan::parse(decoded).is_ok(), valid);
    }
    for required in [vec![], vec![STATE.into()], vec![TABLE.into(), TABLE.into()]] {
        assert!(matches!(
            Plan::parse(Query {
                require: required,
                ..request.clone()
            }),
            Err(ReadError::Unsupported)
        ));
    }
}

#[test]
fn table_query_transcript_binds_modes_cuts_position_budgets_and_challenge() {
    let capture = query(&key(), &id(FIXTURE_DB).unwrap());
    let challenge = Challenge {
        producer: PRODUCER.to_vec(),
        nonce: (16..48).collect(),
    };
    let transcript =
        |request, challenge: &Challenge| Plan::parse(request).unwrap().transcript(challenge);
    let prefix = transcript(capture.clone(), &challenge);
    let page = table_query(capture.clone(), TableMode::Page);
    let mut delta = table_query(capture, TableMode::Delta);
    let mut positioned = page.clone();
    resume(&mut positioned, Some(vec![]));

    for (request, mode, base, key) in [
        (page.clone(), 1, &b"\x00"[..], &b"\x00"[..]),
        (positioned.clone(), 1, &b"\x00"[..], &b"\x01\0\0\0\0"[..]),
        (
            delta.clone(),
            2,
            &[&b"\x01\0\0\0\x01\0\0\0\x3b"[..], FIXTURE_DB.as_bytes()].concat(),
            &b"\x00"[..],
        ),
    ] {
        let expected = [
            &prefix[..prefix.len() - 1],
            &[22, mode],
            b"\0\0\0\x13eidetica/table/rows\0\0\0\0\x16\0\0\0\x04rows",
            b"\0\0\0\x01\0\0\0\x3b",
            FIXTURE_TIP.as_bytes(),
            base,
            b"\0\0\0\x02\0\0\0\x12",
            key,
        ]
        .concat();
        assert_eq!(transcript(request, &challenge), expected);
    }

    let selection = table(&mut delta).selection.as_mut().unwrap();
    selection.target.as_mut().unwrap().tips =
        vec![FIXTURE_TIP.into(), FIXTURE_DB.into(), FIXTURE_TIP.into()];
    resume(&mut delta, Some(vec![]));
    let mut canonical = delta.clone();
    table(&mut canonical)
        .selection
        .as_mut()
        .unwrap()
        .target
        .as_mut()
        .unwrap()
        .tips = vec![FIXTURE_DB.into(), FIXTURE_TIP.into()];
    let plan = Plan::parse(delta.clone()).unwrap();
    let proof = key().signing_key().sign(&plan.transcript(&challenge));
    let verify =
        |query, challenge: &Challenge| plan.key.verify(&transcript(query, challenge), &proof);
    verify(canonical, &challenge).unwrap();
    for mutate in [
        (|q| table(q).max_rows += 1) as fn(&mut Query),
        |q| table(q).max_body_bytes += 1,
        |q| table(q).resume.as_mut().unwrap().after_key = Some(b"a".to_vec()),
        |q| table(q).resume = None,
    ] {
        let mut changed = delta.clone();
        mutate(&mut changed);
        assert!(verify(changed, &challenge).is_err());
    }
    for fresh in [
        Challenge {
            nonce: vec![0; 32],
            ..challenge.clone()
        },
        Challenge {
            producer: vec![0; 16],
            ..challenge.clone()
        },
    ] {
        assert!(verify(delta.clone(), &fresh).is_err());
        let mut changed_limits = delta.clone();
        table(&mut changed_limits).max_rows += 1;
        table(&mut changed_limits).max_body_bytes += 1;
        let plan = Plan::parse(changed_limits).unwrap();
        let bytes = plan.transcript(&fresh);
        plan.key
            .verify(&bytes, &key().signing_key().sign(&bytes))
            .unwrap();
    }

    let mut reversed = delta.clone();
    let selection = table(&mut reversed).selection.as_mut().unwrap();
    std::mem::swap(&mut selection.target, &mut selection.base);
    resume(&mut reversed, Some(vec![]));
    assert!(verify(reversed, &challenge).is_err());
    let mut other_store = delta.clone();
    table(&mut other_store).selection.as_mut().unwrap().store = "other".into();
    resume(&mut other_store, Some(vec![]));
    assert!(verify(other_store, &challenge).is_err());
    assert!(verify(positioned, &challenge).is_err());
}

#[test]
fn table_query_position_rejects_scope_changes_and_invalid_key() {
    let mut request = table_query(query(&key(), &id(FIXTURE_DB).unwrap()), TableMode::Delta);
    request.identity.as_mut().unwrap().delegation = vec![FIXTURE_DB.into(), FIXTURE_TIP.into()];
    resume(&mut request, Some(vec![]));
    assert!(Plan::parse(request.clone()).is_ok());
    let mutate_scope: &[fn(&mut TablePosition)] = &[
        |p| p.version += 1,
        |p| p.database = FIXTURE_TIP.into(),
        |p| {
            p.public_key = DatabaseKey::new(PrivateKey::from_bytes("ed25519", &[0x54; 32]).unwrap())
                .public_key()
                .to_prefixed_string()
        },
        |p| p.identity.as_mut().unwrap().hint = Some(signer_identity::Hint::Name("alice".into())),
        |p| p.identity.as_mut().unwrap().delegation.reverse(),
        |p| p.identity = None,
        |p| p.selection.as_mut().unwrap().store = "other".into(),
        |p| p.selection.as_mut().unwrap().projection = "eidetica/doc".into(),
        |p| p.selection.as_mut().unwrap().projection_version = 1,
        |p| p.selection.as_mut().unwrap().format = Format::Doc.into(),
        |p| p.selection.as_mut().unwrap().target.as_mut().unwrap().tips[0] = FIXTURE_DB.into(),
        |p| p.selection.as_mut().unwrap().base.as_mut().unwrap().tips[0] = FIXTURE_TIP.into(),
        |p| {
            let s = p.selection.as_mut().unwrap();
            s.mode = TableMode::Page.into();
            s.base = None;
        },
    ];
    for mutate in mutate_scope {
        let mut changed = request.clone();
        mutate(table(&mut changed).resume.as_mut().unwrap());
        assert!(Plan::parse(changed).is_err());
    }
    for key in [
        None,
        Some(vec![0xff]),
        Some(b"a..b".to_vec()),
        Some(vec![b'a'; 16 * 1024 + 1]),
    ] {
        let mut changed = request.clone();
        resume(&mut changed, key);
        assert!(Plan::parse(changed).is_err());
    }
}

#[test]
fn table_query_bounds_generated_controls_raw_tips_and_effective_budget() {
    let mut request = table_query(query(&key(), &id(FIXTURE_DB).unwrap()), TableMode::Delta);
    // Exercise the actual nested ReadInput with both cuts echoed in the
    // position, using large canonical CIDs and maximum other control fields.
    let tips = (0..MAX_TIPS as u8)
        .map(|i| {
            let hash = cid::multihash::Multihash::wrap(u64::MAX, &[i; 64]).unwrap();
            cid::Cid::new_v1(0x71, hash).to_string()
        })
        .collect::<Vec<_>>();
    let signer = request.identity.as_mut().unwrap();
    signer.hint = Some(signer_identity::Hint::Name("n".repeat(256)));
    signer.delegation = tips[..MAX_DELEGATION_STEPS].to_vec();
    let op = table(&mut request);
    op.max_rows = 4096;
    op.max_body_bytes = OBJECT_BYTES as u32;
    let selection = op.selection.as_mut().unwrap();
    selection.store = "s".repeat(256);
    selection.target = Some(Snapshot { tips: tips.clone() });
    selection.base = Some(Snapshot { tips });
    resume(&mut request, Some(vec![b'k'; 16 * 1024]));
    let envelope = ReadInput {
        frame: Some(read_input::Frame::Query(request.clone())),
    };
    assert!(envelope.encoded_len() <= MESSAGE_BYTES);
    eprintln!(
        "Table control ReadInput: {} / {MESSAGE_BYTES} protobuf bytes",
        envelope.encoded_len()
    );
    let Some(read_input::Frame::Query(decoded)) =
        ReadInput::decode(envelope.encode_to_vec().as_slice())
            .unwrap()
            .frame
    else {
        panic!("expected query");
    };
    assert!(Plan::parse(decoded).is_ok());
    assert!(matches!(
        Plan::parse_with_object_cap(request.clone(), OBJECT_BYTES - 1),
        Err(ReadError::Limit)
    ));

    for mutate in [
        (|q| table(q).max_rows = 0) as fn(&mut Query),
        |q| table(q).max_rows = 4097,
        |q| table(q).max_body_bytes = 0,
        |q| table(q).max_body_bytes += 1,
        |q| {
            table(q)
                .selection
                .as_mut()
                .unwrap()
                .target
                .as_mut()
                .unwrap()
                .tips = vec![FIXTURE_DB.into(); MAX_TIPS + 1]
        },
        |q| {
            table(q)
                .resume
                .as_mut()
                .unwrap()
                .selection
                .as_mut()
                .unwrap()
                .base
                .as_mut()
                .unwrap()
                .tips
                .push(FIXTURE_DB.into())
        },
        |q| table(q).resume.as_mut().unwrap().after_key = Some(vec![b'k'; MESSAGE_BYTES]),
    ] {
        let mut changed = request.clone();
        mutate(&mut changed);
        assert!(matches!(Plan::parse(changed), Err(ReadError::Limit)));
    }
    for mutate in [
        (|s| s.mode = 127) as fn(&mut TableSelection),
        |s| s.mode = TableMode::Page.into(), // Base still present.
        |s| s.base = None,
        |s| s.target.as_mut().unwrap().tips.clear(),
        |s| s.store = "_system".into(),
        |s| s.store = "rows.".into(),
        |s| s.store.push('s'),
    ] {
        let mut changed = request.clone();
        mutate(table(&mut changed).selection.as_mut().unwrap());
        assert!(Plan::parse(changed).is_err());
    }
}

#[test]
fn state_proof_binds_store_and_normalized_cut() {
    let challenge = Challenge {
        producer: PRODUCER.to_vec(),
        nonce: (16..48).collect(),
    };
    let proof = hex::decode(concat!(
        "53323e0f09428c84f06767d1b825837f8a1928a85a834c80aefccac4ccf79bec0f",
        "d475deb5867ddf5722431bb780b84edb26dea9224ef9b2fa28a39194193006",
    ))
    .unwrap();
    let tip = "bafyr4ibjn2smxkt2elzmt77eyz7ghe2xularxakepduwve3rml5kgjc4nu";
    let verify = |store: &str, tip: &str| {
        let mut q = query(&key(), &ID::parse(FIXTURE_DB).unwrap());
        q.require.push(STATE.into());
        q.operation = Some(query::Operation::State(State {
            at: Some(Snapshot {
                tips: vec![tip.into(), tip.into()],
            }),
            store: store.into(),
            projection: "eidetica/doc:v0".into(),
        }));
        let plan = Plan::parse(q).unwrap();
        plan.key.verify(&plan.transcript(&challenge), &proof)
    };
    verify("data", tip).unwrap();
    assert!(verify("other", tip).is_err());
    assert!(verify("data", FIXTURE_DB).is_err());
}

#[derive(Clone, Copy, Debug)]
enum Script {
    Complete,
    ChangedProducer,
    OversizedStart,
    EmptyStart,
    MissingStartCut,
    EarlyLimit,
    EarlyLimitLostTrailers,
    DeniedAfterProof,
    LimitAfterStart,
    MissingTerminal,
    LostTrailers,
    CaptureOnly,
    WrongStore,
    OversizedObject,
    LateLimit,
    LateRefusal,
    LateAbsence,
    StrayTableStart,
    StrayTableComplete,
    StrayTableFailure,
    Table(TableScript),
    Store(StoreScript),
}

#[derive(Clone, Copy, Debug)]
enum StoreScript {
    Complete,
    WrongStart(fn(&mut Context)),
    WrongEnd,
    MissingTerminal,
    LostTrailers,
    BadData(&'static [u8]),
}

#[derive(Clone, Copy, Debug)]
enum TableScript {
    Complete,
    InvalidCaps,
    ChangedProducer,
    WrongStart(fn(&mut Context)),
    WrongEnd(fn(&mut End)),
    BadData(&'static [u8]),
    MissingTerminal,
    ExtraFrame,
    DuplicateTerminal,
    LostTrailers,
    Failure(Outcome),
}

#[derive(Clone, Copy)]
struct ScriptedRead;

#[derive(Clone, Copy, Debug)]
enum ResponseFraming {
    Original,
    Chunked,
    PartialHeader,
    PartialPayload,
}

#[derive(Clone, Copy, Debug)]
enum ResponseStatus {
    Original,
    HttpError,
    MissingTrailers,
    MissingCode,
    SingleOk,
    DuplicateOk,
    Conflicting,
    NonOk,
    MalformedCode,
    Details,
    MalformedDetails,
    DuplicateDetails,
}

impl ResponseStatus {
    fn apply(self, headers: &mut http::HeaderMap) {
        let value = http::HeaderValue::from_static;
        match self {
            Self::Original | Self::HttpError | Self::MissingTrailers => {}
            Self::MissingCode => {
                headers.remove(Status::GRPC_STATUS);
                headers.insert("x-fixture", value("done"));
            }
            Self::SingleOk => {
                headers.insert(Status::GRPC_STATUS, value("0"));
            }
            Self::DuplicateOk => {
                headers.insert(Status::GRPC_STATUS, value("0"));
                headers.append(Status::GRPC_STATUS, value("0"));
            }
            Self::Conflicting => {
                headers.insert(Status::GRPC_STATUS, value("0"));
                headers.append(Status::GRPC_STATUS, value("13"));
            }
            Self::NonOk => {
                headers.insert(Status::GRPC_STATUS, value("13"));
            }
            Self::MalformedCode => {
                headers.insert(Status::GRPC_STATUS, value("invalid"));
            }
            Self::Details | Self::DuplicateDetails => {
                // Base64-encoded gRPC Status { code: 13, message: "test" }.
                let details = value("CA0SBHRlc3Q");
                headers.insert(Status::GRPC_STATUS_DETAILS, details.clone());
                if matches!(self, Self::DuplicateDetails) {
                    headers.append(Status::GRPC_STATUS_DETAILS, details);
                }
            }
            Self::MalformedDetails => {
                headers.insert(Status::GRPC_STATUS_DETAILS, value("!"));
            }
        }
    }
}

struct FramedBody {
    inner: Body,
    queued: Option<Frame<Bytes>>,
    framing: ResponseFraming,
    completion: ResponseStatus,
}

impl HttpBody for FramedBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        if let Some(frame) = self.queued.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        let mut frame = match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => frame,
            other => return other,
        };
        if let Some(data) = frame
            .data_mut()
            .filter(|data| data.len() > 2 && !matches!(self.framing, ResponseFraming::Original))
        {
            // Split within the gRPC header to exercise reassembly across DATA frames.
            let head = Frame::data(data.split_to(2));
            self.queued = Some(frame);
            frame = head;
        } else if let Some(trailers) = frame.trailers_mut() {
            if matches!(self.completion, ResponseStatus::MissingTrailers) {
                return Poll::Ready(None);
            }
            self.completion.apply(trailers);
            let suffix: &'static [u8] = match self.framing {
                ResponseFraming::Original | ResponseFraming::Chunked => &[],
                ResponseFraming::PartialHeader => &[0, 0],
                ResponseFraming::PartialPayload => &[0, 0, 0, 0, 2, 0x0a],
            };
            if !suffix.is_empty() {
                self.queued = Some(frame);
                frame = Frame::data(Bytes::from_static(suffix));
            }
        }
        Poll::Ready(Some(Ok(frame)))
    }
}

#[tonic::async_trait]
impl reads_server::Reads for Script {
    type ReadStream = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            state_v1: !matches!(
                self,
                Script::CaptureOnly | Script::Table(_) | Script::Store(_)
            ),
            table_v1: matches!(self, Script::Table(_)),
            store_parents_v1: matches!(self, Script::Store(_)),
            store_doc_v1: matches!(self, Script::Store(_)),
            chunk_bytes: match self {
                Script::Table(TableScript::InvalidCaps) => 0,
                Script::Table(_) => 16,
                _ => CHUNK_BYTES as u32,
            },
            object_bytes: if matches!(self, Script::OversizedObject) {
                1
            } else {
                OBJECT_BYTES as u32
            },
        }))
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        use read_frame::Frame;
        let script = *self;
        let mut input = request.into_inner();
        let stream: Self::ReadStream = Box::pin(async_stream::try_stream! {
            let Some(read_input::Frame::Query(query)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected query"))?;
                return;
            };
            let plan = Plan::parse(query).unwrap();
            let frame = |frame| ReadFrame { frame: Some(frame) };
            if matches!(script, Script::EarlyLimit | Script::EarlyLimitLostTrailers | Script::StrayTableFailure) {
                yield frame(Frame::End(End {
                    outcome: Outcome::Limit.into(),
                    context: None,
                    table: matches!(script, Script::StrayTableFailure).then(TableCompletion::default),
                }));
                let tail = input.message().await?;
                assert!(tail.is_none());
                if matches!(script, Script::EarlyLimitLostTrailers) {
                    Err(Status::unavailable("injected loss after Limit"))?;
                }
                return;
            }
            let mut challenge = Challenge { producer: PRODUCER.to_vec(), nonce: (16..48).collect() };
            if matches!(script, Script::ChangedProducer | Script::Table(TableScript::ChangedProducer)) {
                challenge.producer[0] ^= 1;
            }
            yield frame(Frame::Challenge(challenge.clone()));
            let Some(read_input::Frame::Signature(proof)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected proof"))?;
                return;
            };
            if matches!(plan.operation, Operation::Capture) {
                assert_eq!(hex::encode(proof), CAPTURE_PROOF);
            } else {
                plan.key.verify(&plan.transcript(&challenge), &proof).unwrap();
            }
            let tail = input.message().await?;
            assert!(tail.is_none());
            if matches!(script, Script::DeniedAfterProof) {
                yield frame(Frame::End(End { outcome: Outcome::Denied.into(), context: None, table: None }));
                return;
            }
            let mut context = plan.wire_context(PRODUCER, &Cut::from([plan.database.clone()]));
            if let Script::Table(script) = script {
                let Operation::Table(table) = plan.operation else { panic!("expected Table query") };
                if let TableScript::WrongStart(mutate) = script {
                    mutate(&mut context);
                }
                yield frame(Frame::Start(context.clone()));
                let empty = table.selection.base.as_ref() == Some(&table.selection.target);
                let first = table.after.is_none();
                let bytes: &[u8] = if empty { b"" } else if first {
                    b"\x08\x0a\x00\x1a\x04null" // insert empty key
                } else {
                    b"\x09\x0a\x01z\x12\x04null" // delete z
                };
                if let TableScript::BadData(bytes) = script {
                    yield frame(Frame::Data(bytes.to_vec()));
                } else {
                    for chunk in bytes.chunks(1) {
                        yield frame(Frame::Data(chunk.to_vec()));
                    }
                }
                if matches!(script, TableScript::MissingTerminal) { return; }
                let mut end = if let TableScript::Failure(outcome) = script {
                    End { outcome: outcome.into(), context: None, table: None }
                } else {
                    use table_completion::Disposition;
                    End {
                        outcome: Outcome::Complete.into(),
                        context: Some(context),
                        table: Some(TableCompletion {
                            row_count: u32::from(!empty),
                            body_bytes: match script {
                                TableScript::BadData(bytes) => bytes.len(),
                                _ => bytes.len(),
                            } as u32,
                            disposition: Some(if first && !empty {
                                Disposition::More(vec![])
                            } else {
                                Disposition::Exhausted(true)
                            }),
                        }),
                    }
                };
                if let TableScript::WrongEnd(mutate) = script { mutate(&mut end); }
                if matches!(script, TableScript::DuplicateTerminal) {
                    yield frame(Frame::End(end.clone()));
                }
                yield frame(Frame::End(end));
                if matches!(script, TableScript::ExtraFrame) {
                    yield frame(Frame::Data(vec![0]));
                }
                if matches!(script, TableScript::LostTrailers) {
                    tokio::task::yield_now().await;
                    Err(Status::unavailable("injected loss after Table Complete"))?;
                }
                return;
            }
            match script {
                Script::OversizedStart => {
                    context.at.as_mut().unwrap().tips = vec![plan.database.to_string(); MAX_TIPS + 1];
                }
                Script::EmptyStart => context.at.as_mut().unwrap().tips.clear(),
                Script::MissingStartCut => context.at = None,
                Script::WrongStore => context.store.push('x'),
                _ => {}
            }
            if matches!(script, Script::StrayTableStart) {
                context.table = Some(TableContext::default());
            }
            if let Script::Store(StoreScript::WrongStart(mutate)) = script {
                mutate(&mut context);
            }
            yield frame(Frame::Start(context.clone()));
            if let Script::Store(script) = script {
                let data = match (&plan.operation, script) {
                    (Operation::Store { .. }, StoreScript::BadData(bytes)) => bytes.to_vec(),
                    (Operation::Store { kind: StoreKind::Parents, .. }, _) => b"[]".to_vec(),
                    (Operation::Store { kind: StoreKind::Doc, .. }, _) => serde_json::to_vec(&Doc::new()).unwrap(),
                    _ => panic!("expected Store query"),
                };
                yield frame(Frame::Data(data));
                if matches!(script, StoreScript::MissingTerminal) {
                    return;
                }
                if matches!(script, StoreScript::WrongEnd) {
                    context.store.push('x');
                }
            }
            if matches!(plan.operation, Operation::State { .. }) {
                // Even a complete, decodable body must remain provisional.
                yield frame(Frame::Data(serde_json::to_vec(&Doc::new()).unwrap()));
                let failure = match script {
                    Script::LateLimit => Some(Outcome::Limit),
                    Script::LateRefusal => Some(Outcome::Refused),
                    Script::LateAbsence => Some(Outcome::StoreNotFound),
                    _ => None,
                };
                if let Some(outcome) = failure {
                    yield frame(Frame::End(End { outcome: outcome.into(), context: None, table: None }));
                    return;
                }
            }
            if matches!(script, Script::MissingTerminal) {
                return;
            }
            if matches!(script, Script::LimitAfterStart) {
                yield frame(Frame::End(End { outcome: Outcome::Limit.into(), context: None, table: None }));
                return;
            }
            yield frame(Frame::End(End {
                outcome: Outcome::Complete.into(),
                context: Some(context),
                table: matches!(script, Script::StrayTableComplete).then(TableCompletion::default),
            }));
            if matches!(script, Script::LostTrailers | Script::Store(StoreScript::LostTrailers)) {
                // Make the terminal available before injecting non-OK trailers.
                tokio::task::yield_now().await;
                Err(Status::unavailable("injected loss after Complete"))?;
            }
        });
        let mut response = Response::new(stream);
        response.extensions_mut().insert(ScriptedRead);
        Ok(response)
    }
}

async fn scripted_capture(script: Script) -> Result<super::Source, ReadError> {
    scripted_capture_with(script, key()).await
}

async fn scripted_capture_with(
    script: Script,
    key: DatabaseKey,
) -> Result<super::Source, ReadError> {
    scripted_read_with(
        script,
        key,
        None,
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await
}

async fn scripted_read(script: Script, state: bool) -> Result<super::Source, ReadError> {
    scripted_read_with(
        script,
        key(),
        state.then_some(1024),
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await
}

async fn scripted_read_with(
    script: Script,
    key: DatabaseKey,
    state_max_bytes: Option<usize>,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
) -> Result<super::Source, ReadError> {
    with_script_with_status(
        script,
        initial,
        completion,
        framing,
        |client: ReadClient| async move {
            let db = ID::parse(FIXTURE_DB).unwrap();
            if let Some(max_bytes) = state_max_bytes {
                let at = crate::state::ReadContext::at(
                    db.clone(),
                    Cut::from([db]),
                    crate::state::ReadScope::Verified,
                );
                client
                    .read_state(&key, &at, "table", max_bytes)
                    .await
                    .map(|doc| doc.source)
            } else {
                client.capture(&key, &db).await
            }
        },
    )
    .await
}

async fn with_script<T>(script: Script, run: impl AsyncFnOnce(ReadClient) -> T) -> T {
    with_script_with_status(
        script,
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
        run,
    )
    .await
}

async fn with_script_with_status<T>(
    script: Script,
    initial: ResponseStatus,
    completion: ResponseStatus,
    framing: ResponseFraming,
    run: impl AsyncFnOnce(ReadClient) -> T,
) -> T {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let incoming = UnixListenerStream::new(UnixListener::bind(&path).unwrap());
    let (stop, shutdown) = oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            // Inject at the HTTP layer: Tonic strips reserved status metadata
            // from the service's gRPC response before encoding it.
            .layer(MapResponseLayer::new(
                move |mut response: http::Response<Body>| {
                    if response.extensions().get::<ScriptedRead>().is_some() {
                        if matches!(initial, ResponseStatus::HttpError) {
                            *response.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        initial.apply(response.headers_mut());
                        if !matches!(framing, ResponseFraming::Original)
                            || !matches!(completion, ResponseStatus::Original)
                        {
                            response = response.map(|inner| {
                                Body::new(FramedBody {
                                    inner,
                                    queued: None,
                                    framing,
                                    completion,
                                })
                            });
                        }
                    }
                    response
                },
            ))
            .add_service(reads_server::ReadsServer::new(script))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown.await;
            }),
    );
    let client = ReadClient::connect(path).await.unwrap();
    let result = timeout(Duration::from_secs(5), run(client)).await.unwrap();
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result
}

const TABLE_BUDGET: super::TableBudget = super::TableBudget {
    rows: 1,
    bytes: 128,
};

fn table_cuts() -> (crate::state::ReadContext, crate::state::ReadContext) {
    let db = ID::parse(FIXTURE_DB).unwrap();
    (
        verified(db.clone(), Cut::from([db.clone()])),
        verified(db, Cut::from([ID::parse(FIXTURE_TIP).unwrap()])),
    )
}

async fn scripted_table(script: Script) -> Result<super::TablePage, ReadError> {
    with_script(script, |client: ReadClient| async move {
        let (base, target) = table_cuts();
        client
            .read_table(&key(), &target, "rows", Some(&base), TABLE_BUDGET, None)
            .await
    })
    .await
}

#[tokio::test]
async fn table_sdk_requires_complete_framing_and_one_ok_status() {
    use ResponseFraming::*;
    use ResponseStatus::{Conflicting, DuplicateOk, MissingTrailers, Original as Clean};

    for (initial, completion, framing, valid) in [
        (Clean, Clean, Chunked, true),
        (Clean, Clean, PartialHeader, false),
        (Clean, Clean, PartialPayload, false),
        (Clean, MissingTrailers, Original, false),
        (Clean, DuplicateOk, Original, false),
        (Clean, Conflicting, Original, false),
        (DuplicateOk, Clean, Original, false),
    ] {
        let result = with_script_with_status(
            Script::Table(TableScript::Complete),
            initial,
            completion,
            framing,
            |client: ReadClient| async move {
                let (base, target) = table_cuts();
                client
                    .read_table(&key(), &target, "rows", Some(&base), TABLE_BUDGET, None)
                    .await
            },
        )
        .await;
        if valid {
            let page = result.unwrap();
            assert_eq!(page.rows.len(), 1);
            assert!(matches!(page.disposition, super::TableDisposition::More(_)));
        } else {
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{initial:?}, {completion:?}, {framing:?}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn table_sdk_resumes_exact_delta_with_changed_budget() {
    use super::TableDisposition::{Exhausted, More};
    let (base, target) = table_cuts();
    let first = scripted_table(Script::Table(TableScript::Complete))
        .await
        .unwrap();
    assert_eq!(first.source.at, target);
    assert_eq!(first.source.producer, PRODUCER);
    assert_eq!(first.base.as_ref(), Some(&base));
    assert_eq!(first.body_bytes, 9);
    let [row] = first.rows.as_slice() else {
        panic!("expected one insertion")
    };
    assert_eq!(row.key, "");
    assert_eq!(row.old_json, None);
    assert_eq!(row.new_json.as_deref(), Some(b"null".as_slice()));
    let More(position) = first.disposition else {
        panic!("expected More at empty key")
    };
    with_script(
        Script::Table(TableScript::Complete),
        |client: ReadClient| async move {
            let signer = key();
            let other = DatabaseKey::new(PrivateKey::from_bytes("ed25519", &[0x54; 32]).unwrap());
            for (signer, target, store, base) in [
                (&signer, &target, "other", Some(&base)),
                (&signer, &target, "rows", None),
                (&signer, &base, "rows", Some(&base)),
                (&signer, &target, "rows", Some(&target)),
                (&other, &target, "rows", Some(&base)),
            ] {
                assert!(matches!(
                    client
                        .read_table(signer, target, store, base, TABLE_BUDGET, Some(&position))
                        .await,
                    Err(ReadError::InvalidData("Table position scope mismatch"))
                ));
            }
            let budget = super::TableBudget { rows: 2, bytes: 10 };
            let page = client
                .read_table(
                    &signer,
                    &target,
                    "rows",
                    Some(&base),
                    budget,
                    Some(&position),
                )
                .await
                .unwrap();
            assert!(matches!(page.disposition, Exhausted));
            let [row] = page.rows.as_slice() else {
                panic!("expected one deletion")
            };
            assert_eq!(row.key, "z");
            assert_eq!(row.old_json.as_deref(), Some(b"null".as_slice()));
            assert_eq!(row.new_json, None);
            let empty = client
                .read_table(&signer, &target, "rows", Some(&target), budget, None)
                .await
                .unwrap();
            assert!(matches!(empty.disposition, Exhausted));
            assert!(empty.rows.is_empty());
        },
    )
    .await;
}

#[tokio::test]
async fn table_sdk_rejects_mismatched_context_and_completion() {
    use TableScript::*;
    use table_completion::Disposition;
    for script in [
        ChangedProducer,
        WrongStart(|s| s.producer[0] ^= 1),
        WrongStart(|s| s.store.push('x')),
        WrongStart(|s| s.format = Format::Doc.into()),
        WrongStart(|s| s.projection.push('x')),
        WrongStart(|s| s.at = s.table.as_ref().unwrap().base.clone()),
        WrongStart(|s| s.table.as_mut().unwrap().base = None),
        WrongStart(|s| s.table.as_mut().unwrap().mode = TableMode::Page.into()),
        WrongStart(|s| s.table.as_mut().unwrap().max_body_bytes -= 1),
        WrongStart(|s| s.table.as_mut().unwrap().after_key = Some(vec![])),
        WrongEnd(|e| e.context.as_mut().unwrap().store.push('x')),
        WrongEnd(|e| e.table = None),
        WrongEnd(|e| e.table.as_mut().unwrap().disposition = None),
        WrongEnd(|e| e.table.as_mut().unwrap().disposition = Some(Disposition::Exhausted(false))),
        WrongEnd(|e| {
            e.table.as_mut().unwrap().disposition = Some(Disposition::More(b"z".to_vec()))
        }),
        WrongEnd(|e| e.table.as_mut().unwrap().body_bytes -= 1),
        WrongEnd(|e| e.table.as_mut().unwrap().row_count = 0),
        WrongEnd(|e| e.outcome = Outcome::Refused.into()),
        BadData(b""),
        BadData(b"\x80"),
        BadData(b"\x88\x00\x0a\x00\x1a\x04null"),
        BadData(b"\x09\x0a\x01\xff\x1a\x04null"),
        BadData(b"\x08\x0a\x00\x1a\x04NULL"),
        ExtraFrame,
        DuplicateTerminal,
        Failure(Outcome::StoreNotFound),
    ] {
        let result = scripted_table(Script::Table(script)).await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{result:?}"
        );
    }
    for script in [MissingTerminal, LostTrailers] {
        assert!(matches!(
            scripted_table(Script::Table(script)).await,
            Err(ReadError::Incomplete)
        ));
    }
    assert!(matches!(
        scripted_table(Script::Table(BadData(&[1; 17]))).await,
        Err(ReadError::LocalLimit)
    ));
    assert!(matches!(
        scripted_table(Script::Table(Failure(Outcome::Refused))).await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        scripted_table(Script::Table(Failure(Outcome::Limit))).await,
        Err(ReadError::Limit)
    ));
    for script in [Script::Complete, Script::Table(InvalidCaps)] {
        assert!(matches!(
            scripted_table(script).await,
            Err(ReadError::Unsupported)
        ));
    }
}

#[tokio::test]
async fn local_query_limit_is_not_a_server_limit() {
    let signing_key = key().signing_key().clone();
    let identity = SigKey::Delegation {
        hint: KeyHint::from_pubkey(&key().public_key()),
        path: vec![
            DelegationStep {
                tree: ID::parse(FIXTURE_DB).unwrap(),
                tips: Vec::new(),
            };
            MAX_DELEGATION_STEPS + 1
        ],
    };
    let key = DatabaseKey::with_identity(signing_key, identity);
    let result = scripted_capture_with(Script::Complete, key).await;
    assert!(matches!(result, Err(ReadError::LocalLimit)), "{result:?}");
}

#[tokio::test]
async fn oversized_start_is_not_a_server_limit() {
    let result = scripted_capture(Script::OversizedStart).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn empty_start_cut_is_invalid_data() {
    let result = scripted_capture(Script::EmptyStart).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn missing_start_cut_is_invalid_data() {
    let result = scripted_capture(Script::MissingStartCut).await;
    assert!(
        matches!(result, Err(ReadError::InvalidData(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn advertised_object_cap_is_distinct_from_local_byte_cap() {
    let result = scripted_read_with(
        Script::Complete,
        key(),
        Some(1),
        ResponseStatus::Original,
        ResponseStatus::Original,
        ResponseFraming::Original,
    )
    .await;
    assert!(matches!(result, Err(ReadError::LocalLimit)), "{result:?}");
    for max_bytes in [1, 1024] {
        let result = scripted_read_with(
            Script::OversizedObject,
            key(),
            Some(max_bytes),
            ResponseStatus::Original,
            ResponseStatus::Original,
            ResponseFraming::Original,
        )
        .await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn capture_requires_terminal_and_clean_trailers() {
    let source = scripted_capture(Script::Complete).await.unwrap();
    assert_eq!(source.database().to_string(), FIXTURE_DB);
    assert_eq!(source.producer, PRODUCER);
    assert!(matches!(
        scripted_capture(Script::ChangedProducer).await,
        Err(ReadError::InvalidData(_))
    ));
    assert!(matches!(
        scripted_capture(Script::EarlyLimit).await,
        Err(ReadError::Limit)
    ));
    for script in [
        Script::EarlyLimitLostTrailers,
        Script::MissingTerminal,
        Script::LostTrailers,
    ] {
        let result = scripted_capture(script).await;
        assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}");
    }
}

// (script, State rather than Capture). Late failures follow a decodable Data frame.
const TERMINAL_SCRIPTS: [(Script, bool); 9] = [
    (Script::Complete, false),
    (Script::EarlyLimit, false),
    (Script::DeniedAfterProof, false),
    (Script::LimitAfterStart, false),
    (Script::Complete, true),
    (Script::EarlyLimit, true),
    (Script::DeniedAfterProof, true),
    (Script::LateLimit, true),
    (Script::LateRefusal, true),
];

async fn read_framing_mismatches(framing: ResponseFraming) -> Vec<String> {
    use crate::state::{ReadContext, ReadScope};

    let database = ID::parse(FIXTURE_DB).unwrap();
    let at = ReadContext::at(database.clone(), Cut::from([database]), ReadScope::Verified);
    let mut mismatches = Vec::new();
    for (script, state) in TERMINAL_SCRIPTS {
        let result = scripted_read_with(
            script,
            key(),
            state.then_some(1024),
            ResponseStatus::Original,
            ResponseStatus::Original,
            framing,
        )
        .await;
        let (expected, matches) = if matches!(framing, ResponseFraming::Chunked) {
            match script {
                Script::Complete => (
                    "the exact source",
                    matches!(&result, Ok(source) if source.at == at && source.producer == PRODUCER),
                ),
                Script::EarlyLimit | Script::LimitAfterStart | Script::LateLimit => {
                    ("Limit", matches!(result, Err(ReadError::Limit)))
                }
                Script::DeniedAfterProof => ("Denied", matches!(result, Err(ReadError::Denied))),
                Script::LateRefusal => ("Refused", matches!(result, Err(ReadError::Refused))),
                _ => unreachable!(),
            }
        } else {
            ("Incomplete", matches!(result, Err(ReadError::Incomplete)))
        };
        if !matches {
            mismatches.push(format!(
                "{framing:?}, {script:?}, state={state}: expected {expected}, got {result:?}"
            ));
        }
    }
    mismatches
}

#[tokio::test]
async fn read_accepts_complete_chunked_responses() {
    let mismatches = read_framing_mismatches(ResponseFraming::Chunked).await;
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn read_rejects_incomplete_framing_with_ok_trailers() {
    let mut mismatches = read_framing_mismatches(ResponseFraming::PartialHeader).await;
    mismatches.extend(read_framing_mismatches(ResponseFraming::PartialPayload).await);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn read_rejects_status_before_messages() {
    use ResponseStatus::*;

    for (script, initial, completion) in [
        (Script::Complete, HttpError, Original),
        (Script::EarlyLimit, HttpError, Original),
        (Script::DeniedAfterProof, HttpError, Original),
        (Script::EarlyLimit, SingleOk, MissingTrailers),
        (Script::LostTrailers, SingleOk, Original),
        (Script::EarlyLimit, DuplicateOk, Original),
        (Script::Complete, Conflicting, Original),
        (Script::DeniedAfterProof, NonOk, Original),
        (Script::LimitAfterStart, Details, Original),
        (Script::Complete, MalformedCode, Original),
        (Script::Complete, MalformedDetails, Original),
        (Script::Complete, DuplicateDetails, Original),
    ] {
        for state in [false, true] {
            let result = scripted_read_with(
                script,
                key(),
                state.then_some(1024),
                initial,
                completion,
                ResponseFraming::Original,
            )
            .await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{script:?}, {initial:?}, {completion:?}, state={state}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn read_requires_one_clean_ok_trailer_for_terminal_outcomes() {
    use ResponseStatus::*;

    for (script, state) in TERMINAL_SCRIPTS {
        for completion in [
            MissingTrailers,
            MissingCode,
            DuplicateOk,
            Conflicting,
            NonOk,
            MalformedCode,
            Details,
            MalformedDetails,
            DuplicateDetails,
        ] {
            let result = scripted_read_with(
                script,
                key(),
                state.then_some(1024),
                Original,
                completion,
                ResponseFraming::Original,
            )
            .await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{script:?}, {completion:?}, state={state}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn state_requires_negotiation_matching_context_and_clean_completion() {
    use Script::*;
    scripted_capture(CaptureOnly).await.unwrap();
    scripted_read(Complete, true).await.unwrap();
    assert!(matches!(
        scripted_read(CaptureOnly, true).await,
        Err(ReadError::Unsupported)
    ));
    assert!(matches!(
        scripted_read(LateLimit, true).await,
        Err(ReadError::Limit)
    ));
    assert!(matches!(
        scripted_read(LateRefusal, true).await,
        Err(ReadError::Refused)
    ));
    for script in [LateAbsence, WrongStore] {
        assert!(matches!(
            scripted_read(script, true).await,
            Err(ReadError::InvalidData(_))
        ));
    }
    for script in [MissingTerminal, LostTrailers] {
        assert!(matches!(
            scripted_read(script, true).await,
            Err(ReadError::Incomplete)
        ));
    }
}

#[tokio::test]
async fn capture_and_state_reject_table_metadata() {
    for state in [false, true] {
        for script in [
            Script::StrayTableStart,
            Script::StrayTableComplete,
            Script::StrayTableFailure,
        ] {
            assert!(matches!(
                scripted_read(script, state).await,
                Err(ReadError::InvalidData(_))
            ));
        }
    }
}

#[tokio::test]
async fn capture_denies_replayed_proof_before_admission() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await
    .unwrap();
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let query = query(&key, db.root_id());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let admitted = Arc::new(AtomicUsize::new(0));
    let count = admitted.clone();
    let server = ReadServer::bind(instance, &path)
        .await
        .unwrap()
        .with_state_admission(Arc::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            true
        }));
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    // Send State without negotiation, and actual unshipped operation tags.
    #[derive(Clone, prost::Message)]
    struct RawInput {
        #[prost(bytes, tag = "1")]
        query: Vec<u8>,
    }
    for tag in [7, 8, 9] {
        let mut unsupported = query.clone();
        unsupported.operation = None;
        let mut bytes = prost::Message::encode_to_vec(&unsupported);
        bytes.extend([(tag << 3) | 2, 0]);
        let mut rpc = tonic::client::Grpc::new(channel.clone());
        rpc.ready().await.unwrap();
        let mut request = Request::new(tokio_stream::iter([RawInput { query: bytes }]));
        request.set_timeout(Duration::from_secs(5));
        let mut response: Streaming<ReadFrame> = rpc
            .streaming(
                request,
                tonic::codegen::http::uri::PathAndQuery::from_static(
                    "/eidetica.service.v1.Reads/Read",
                ),
                tonic_prost::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        let Some(read_frame::Frame::End(end)) = response.message().await.unwrap().unwrap().frame
        else {
            panic!("unsupported operation made progress");
        };
        assert_eq!(end.outcome, i32::from(Outcome::Unsupported));
        assert!(end.context.is_none());
        assert!(response.message().await.unwrap().is_none());
    }
    let mut client = reads_client::ReadsClient::new(channel);
    let caps = client
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(caps.state_v1);
    assert!(!caps.table_v1);
    let mut proof = None;
    for (query, expected) in [
        (query.clone(), Outcome::Complete),
        (query.clone(), Outcome::Denied),
        (
            table_query(query.clone(), TableMode::Page),
            Outcome::Unsupported,
        ),
        (table_query(query, TableMode::Delta), Outcome::Unsupported),
    ] {
        let plan = Plan::parse(query.clone()).unwrap();
        let (send, recv) = mpsc::channel(1);
        send.try_send(ReadInput {
            frame: Some(read_input::Frame::Query(query.clone())),
        })
        .unwrap();
        let mut request = Request::new(ReceiverStream::new(recv));
        request.set_timeout(Duration::from_secs(5));
        let mut response = client.read(request).await.unwrap().into_inner();
        let Some(read_frame::Frame::Challenge(challenge)) =
            response.message().await.unwrap().unwrap().frame
        else {
            panic!("expected proof challenge");
        };
        let signature = if expected == Outcome::Denied {
            proof.clone().unwrap()
        } else {
            let signature = key.signing_key().sign(&plan.transcript(&challenge));
            if expected == Outcome::Complete {
                proof = Some(signature.clone());
            }
            signature
        };
        send.send(ReadInput {
            frame: Some(read_input::Frame::Signature(signature)),
        })
        .await
        .unwrap();
        drop(send);
        let reply = response.message().await.unwrap().unwrap().frame.unwrap();
        let terminal = if expected == Outcome::Complete {
            assert!(matches!(reply, read_frame::Frame::Start(_)));
            response.message().await.unwrap().unwrap().frame.unwrap()
        } else {
            reply
        };
        let read_frame::Frame::End(end) = terminal else {
            panic!("expected {expected:?} terminal");
        };
        assert_eq!(end.outcome, i32::from(expected));
        assert_eq!(end.context.is_some(), expected == Outcome::Complete);
        assert!(end.table.is_none());
        assert!(response.message().await.unwrap().is_none());
    }
    assert_eq!(admitted.load(Ordering::Relaxed), 1);
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn signed_frames(
    client: &mut reads_client::ReadsClient<tonic::transport::Channel>,
    key: &DatabaseKey,
    query: Query,
    producer: &[u8],
) -> Vec<read_frame::Frame> {
    let plan = Plan::parse(query.clone()).unwrap();
    let (send, recv) = mpsc::channel(1);
    send.try_send(ReadInput {
        frame: Some(read_input::Frame::Query(query)),
    })
    .unwrap();
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(Duration::from_secs(5));
    let mut body = client.read(request).await.unwrap().into_inner();
    let Some(read_frame::Frame::Challenge(challenge)) =
        body.message().await.unwrap().unwrap().frame
    else {
        panic!("expected proof challenge");
    };
    assert_eq!(challenge.producer, producer);
    send.send(ReadInput {
        frame: Some(read_input::Frame::Signature(
            key.signing_key().sign(&plan.transcript(&challenge)),
        )),
    })
    .await
    .unwrap();
    drop(send);
    let mut frames = Vec::new();
    while let Some(frame) = body.message().await.unwrap() {
        assert!(frame.encoded_len() <= MESSAGE_BYTES);
        frames.push(frame.frame.unwrap());
    }
    frames
}

#[tokio::test]
async fn table_delivery_completes_signed_bounded_suffixes() -> crate::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };

    use crate::store::Table;

    use super::table_body::{Budget, Completion, Decoder, Disposition, Mode};
    use read_frame::Frame;
    use table_completion::Disposition as WireDisposition;

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("v1-admin"),
    )
    .await?;
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tx = db.new_transaction().await?;
    let rows = tx.get_store::<Table<String>>("rows").await?;
    for name in ["", "a"] {
        rows.set(name, "x".into()).await?;
    }
    let before = Cut::from([tx.commit().await?]);
    let tx = db.new_transaction().await?;
    let rows = tx.get_store::<Table<String>>("rows").await?;
    for name in ["", "a"] {
        rows.set(name, "y".into()).await?;
    }
    let after = Cut::from([tx.commit().await?]);

    let admissions_left = Arc::new(AtomicUsize::new(usize::MAX));
    let remaining = admissions_left.clone();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path)
        .await?
        .with_table_delivery()
        .with_state_admission(Arc::new(move |_, _| remaining.fetch_sub(1, Relaxed) != 0));
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let sdk = ReadClient::connect(&path).await.unwrap();
    let at = verified(db.root_id().clone(), before.clone());
    let budget = super::TableBudget { rows: 2, bytes: 9 };
    let first = sdk
        .read_table(&key, &at, "rows", None, budget, None)
        .await
        .unwrap();
    assert_eq!(first.source.at, at);
    assert_eq!(first.rows.len(), 1);
    let super::TableDisposition::More(position) = first.disposition else {
        panic!("expected continuation at empty key");
    };
    let last = sdk
        .read_table(&key, &at, "rows", None, budget, Some(&position))
        .await
        .unwrap();
    assert_eq!(last.source.at, at);
    assert_eq!(last.rows.len(), 1);
    assert!(matches!(
        last.disposition,
        super::TableDisposition::Exhausted
    ));
    let cold_before = first.rows.into_iter().chain(last.rows);

    let target = verified(db.root_id().clone(), after.clone());
    let cold_after = sdk
        .read_table(
            &key,
            &target,
            "rows",
            None,
            super::TableBudget { rows: 2, bytes: 32 },
            None,
        )
        .await
        .unwrap();
    assert_eq!(cold_after.source.at, target);
    assert!(matches!(
        cold_after.disposition,
        super::TableDisposition::Exhausted
    ));

    let first = sdk
        .read_table(
            &key,
            &target,
            "rows",
            Some(&at),
            super::TableBudget { rows: 2, bytes: 14 },
            None,
        )
        .await
        .unwrap();
    assert_eq!(first.source.at, target);
    assert_eq!(first.base.as_ref(), Some(&at));
    assert_eq!(first.rows.len(), 1);
    let super::TableDisposition::More(position) = first.disposition else {
        panic!("expected Delta continuation at empty key");
    };
    drop(sdk);
    let sdk = ReadClient::connect(&path).await.unwrap();
    let last = sdk
        .read_table(
            &key,
            &target,
            "rows",
            Some(&at),
            super::TableBudget { rows: 1, bytes: 32 },
            Some(&position),
        )
        .await
        .unwrap();
    assert_eq!(last.source.at, target);
    assert_eq!(last.base.as_ref(), Some(&at));
    assert_eq!(last.rows.len(), 1);
    assert!(matches!(
        last.disposition,
        super::TableDisposition::Exhausted
    ));
    let delta = first.rows.into_iter().chain(last.rows);
    assert_eq!(cold_after.rows.len(), 2);
    for (((change, old), new), name) in delta.zip(cold_before).zip(cold_after.rows).zip(["", "a"]) {
        assert_eq!(change.key, name);
        assert_eq!(old.key, name);
        assert_eq!(new.key, name);
        assert_eq!(change.old_json, old.new_json);
        assert_eq!(change.new_json, new.new_json);
        assert_eq!(change.old_json.as_deref(), Some(b"\"x\"".as_slice()));
        assert_eq!(change.new_json.as_deref(), Some(b"\"y\"".as_slice()));
    }
    drop(sdk);
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = reads_client::ReadsClient::new(channel);
    let caps = client
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(caps.state_v1);
    assert!(caps.table_v1);
    let producer: [u8; 16] = caps.producer.try_into().unwrap();

    for (base, mode, bytes) in [(None, Mode::Page, 9), (Some(&before), Mode::Delta, 14)] {
        let mut request = table_query(
            query(&key, db.root_id()),
            if base.is_some() {
                TableMode::Delta
            } else {
                TableMode::Page
            },
        );
        let selection = table(&mut request).selection.as_mut().unwrap();
        selection.target = Some(snapshot(if base.is_some() { &after } else { &before }));
        selection.base = base.map(snapshot);
        table(&mut request).max_body_bytes = bytes;

        for (position, expected) in [
            (None, Some(b"".as_slice())),
            (Some(b"".as_slice()), Some(b"a".as_slice())),
            (Some(b"a".as_slice()), None),
        ] {
            let mut request = request.clone();
            if let Some(position) = position {
                resume(&mut request, Some(position.to_vec()));
            }
            let plan = Plan::parse(request.clone()).unwrap();
            let replies = signed_frames(&mut client, &key, request, &producer).await;
            let [Frame::Start(start), data @ .., Frame::End(end)] = replies.as_slice() else {
                panic!("expected Start and Complete, got {replies:?}");
            };
            assert_eq!(*start, plan.wire_context(producer, &after));
            assert_eq!(
                start.at,
                Some(snapshot(if base.is_some() { &after } else { &before }))
            );
            assert_eq!(start.format, i32::from(Format::Table));
            let table = start.table.as_ref().unwrap();
            assert_eq!(
                table.mode,
                i32::from(if base.is_some() {
                    TableMode::Delta
                } else {
                    TableMode::Page
                })
            );
            assert_eq!(table.base, base.map(snapshot));
            assert_eq!(table.max_rows, 2);
            assert_eq!(table.max_body_bytes, bytes);
            assert_eq!(table.after_key.as_deref(), position);
            assert_eq!(end.outcome, i32::from(Outcome::Complete));
            assert_eq!(end.context.as_ref(), Some(start));
            let meta = end.table.as_ref().unwrap();
            let disposition = if position.is_none() {
                assert_eq!(meta.disposition, Some(WireDisposition::More(Vec::new())));
                Disposition::More(Vec::new())
            } else {
                assert_eq!(meta.disposition, Some(WireDisposition::Exhausted(true)));
                Disposition::Exhausted
            };
            let mut decoder = Decoder::new(
                mode,
                Budget {
                    rows: 2,
                    bytes: bytes as usize,
                },
                position,
                OBJECT_BYTES,
                CHUNK_BYTES,
            )
            .unwrap();
            for frame in data {
                let Frame::Data(chunk) = frame else {
                    panic!("expected Data")
                };
                decoder.push(chunk).unwrap();
            }
            let rows = decoder
                .finish(&Completion {
                    rows: meta.row_count as usize,
                    bytes: meta.body_bytes as usize,
                    disposition,
                })
                .unwrap();
            assert_eq!(rows.len(), usize::from(expected.is_some()));
            if let Some(key) = expected {
                assert_eq!(rows[0].key.as_deref(), Some(key));
                assert_eq!(
                    rows[0].old_json.as_deref(),
                    base.map(|_| b"\"x\"".as_slice())
                );
                assert_eq!(
                    rows[0].new_json.as_deref(),
                    Some(if base.is_some() { b"\"y\"" } else { b"\"x\"" }.as_slice())
                );
            }
        }

        let mut too_small = request.clone();
        table(&mut too_small).max_body_bytes = 7;
        let replies = signed_frames(&mut client, &key, too_small, &producer).await;
        let [Frame::End(end)] = replies.as_slice() else {
            panic!("Limit must precede Start")
        };
        assert_eq!(end.outcome, i32::from(Outcome::Limit));
        assert!(end.context.is_none() && end.table.is_none());

        // Accept the native admission, adapter result, Start and single Data;
        // withdraw permission at the check immediately before Complete.
        admissions_left.store(4, Relaxed);
        let replies = signed_frames(&mut client, &key, request, &producer).await;
        let [Frame::Start(_), Frame::Data(_), Frame::End(end)] = replies.as_slice() else {
            panic!("expected refusal after Data, got {replies:?}")
        };
        assert_eq!(end.outcome, i32::from(Outcome::Refused));
        assert!(end.context.is_none() && end.table.is_none());
    }
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn table_rejects_malformed_registry_at_either_cut_without_progress() -> crate::Result<()> {
    use crate::{
        Error,
        backend::database::Sqlite,
        constants::INDEX,
        store::{StoreError, Table},
    };

    const STORE: &str = "team.rows";
    let (instance, _) = Instance::create_backend(
        Box::new(Sqlite::in_memory().await?),
        NewAccount::passwordless("v1-admin"),
    )
    .await?;
    let key = key();
    let db = Database::create(&instance, key.clone(), Doc::new()).await?;
    let tx = db.new_transaction().await?;
    let rows = tx.get_store::<Table<String>>(STORE).await?;
    rows.set("a", "old".into()).await?;
    rows.set("b", "old".into()).await?;
    let valid = Cut::from([tx.commit().await?]);

    let mut malformed = Vec::new();
    // Each fork keeps a valid type and payload but varies one metadata field.
    for (path, value, reason) in [
        ("config", "bad", "config is a non-empty Text"),
        ("settings", "bad", "settings is not a Doc"),
        (
            "settings.height_strategy",
            "bad",
            "Failed to parse height_strategy",
        ),
    ] {
        let tx = db.new_transaction_at(&valid).await?;
        tx.get_store::<DocStore>(INDEX)
            .await?
            .set(format!("{STORE}.{path}"), value)
            .await?;
        let cut = Cut::from([tx.commit().await?]);
        let native = table_fixture::cold_table::<String>(
            &instance,
            &db,
            &verified(db.root_id().clone(), cut.clone()),
            STORE,
        )
        .await;
        assert!(
            matches!(native, Err(Error::Store(e)) if matches!(e.as_ref(),
                StoreError::DeserializationFailed { reason: actual, .. } if actual.contains(reason))),
            "native Table should reject {path}"
        );
        malformed.push((path, cut));
    }
    let tx = db.new_transaction_at(&valid).await?;
    tx.get_store::<DocStore>(INDEX)
        .await?
        .set(format!("{STORE}.config"), "{}")
        .await?;
    let legacy = Cut::from([tx.commit().await?]);
    let native = table_fixture::cold_table::<String>(
        &instance,
        &db,
        &verified(db.root_id().clone(), legacy.clone()),
        STORE,
    )
    .await?;
    assert_eq!(native.scan_page(None, 3).await?.rows.len(), 2);

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance, &path)
        .await?
        .with_table_delivery();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = reads_client::ReadsClient::new(channel);
    let caps = client
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    let request = |target: &Cut, base: Option<&Cut>| {
        let mode = if base.is_some() {
            TableMode::Delta
        } else {
            TableMode::Page
        };
        let mut request = table_query(query(&key, db.root_id()), mode);
        table(&mut request).max_rows = 1;
        let selection = table(&mut request).selection.as_mut().unwrap();
        selection.store = STORE.into();
        selection.target = Some(snapshot(target));
        selection.base = base.map(snapshot);
        request
    };
    for (target, base) in [(&valid, None), (&legacy, None), (&legacy, Some(&valid))] {
        let frames = signed_frames(&mut client, &key, request(target, base), &caps.producer).await;
        assert!(
            matches!(frames.as_slice(), [read_frame::Frame::Start(_), .., read_frame::Frame::End(end)]
            if end.outcome == i32::from(Outcome::Complete) && end.table.is_some()),
            "{frames:?}"
        );
    }
    for (field, bad) in &malformed {
        for (case, target, base) in [
            ("Page", bad, None),
            ("Delta target", bad, Some(&valid)),
            ("Delta base", &valid, Some(bad)),
        ] {
            let frames =
                signed_frames(&mut client, &key, request(target, base), &caps.producer).await;
            assert!(
                matches!(frames.as_slice(), [read_frame::Frame::End(end)]
                if end.outcome == i32::from(Outcome::Unsupported)
                    && end.context.is_none() && end.table.is_none()),
                "{field} {case}: {frames:?}"
            );
        }
    }
    drop((client, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn table_sdk_resumes_pinned_page_and_delta_after_sqlite_restart() -> crate::Result<()> {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::{backend::database::Sqlite, state::ReadContext, store::Table};

    use super::{TableBudget, TableDisposition, TableRow};

    async fn cold_rows(
        instance: &Instance,
        db: &Database,
        cut: &ReadContext,
    ) -> crate::Result<BTreeMap<String, Vec<u8>>> {
        instance
            .require_local_engine()?
            .clear_derived_store_state()
            .await?;
        let tx = db.new_transaction_at(cut.snapshot()).await?;
        let rows = tx.get_store::<Table<String>>("rows").await?;
        let scan = rows.scan_page(None, 4).await?;
        assert!(scan.next.is_none(), "cold reference must be complete");
        Ok(scan
            .rows
            .into_iter()
            .map(|(key, value)| (key, serde_json::to_vec(&value).unwrap()))
            .collect())
    }

    let dir = tempfile::tempdir()?;
    let storage = dir.path().join("table.db");
    let socket = dir.path().join("read.sock");
    let key = key();
    let (before, target, live, producer, prefixes) = {
        let (instance, _) = Instance::create_backend(
            Box::new(Sqlite::open(&storage).await?),
            NewAccount::passwordless("v1-admin"),
        )
        .await?;
        let db = Database::create(&instance, key.clone(), Doc::new()).await?;
        let tx = db.new_transaction().await?;
        let rows = tx.get_store::<Table<String>>("rows").await?;
        for (name, value) in [("b", "old"), ("c", "remove"), ("d", "stable")] {
            rows.set(name, value.into()).await?;
        }
        let before = verified(db.root_id().clone(), Cut::from([tx.commit().await?]));
        let tx = db.new_transaction().await?;
        let rows = tx.get_store::<Table<String>>("rows").await?;
        rows.set("", "add".into()).await?;
        rows.set("b", "pinned".into()).await?;
        assert!(rows.delete("c").await?);
        let target = verified(db.root_id().clone(), Cut::from([tx.commit().await?]));

        let server = ReadServer::bind(instance.clone(), &socket)
            .await?
            .with_table_delivery();
        let (stop, shutdown) = watch::channel(());
        let task = tokio::spawn(server.run(shutdown));
        let sdk = ReadClient::connect(&socket).await.unwrap();
        let head = sdk.capture(&key, db.root_id()).await.unwrap();
        assert_eq!(head.at, target);
        let mut prefixes = Vec::new();
        for base in [None, Some(&before)] {
            let first = sdk
                .read_table(
                    &key,
                    &target,
                    "rows",
                    base,
                    TableBudget { rows: 1, bytes: 32 },
                    None,
                )
                .await
                .unwrap();
            assert_eq!(first.source, head);
            assert_eq!(first.base.as_ref(), base);
            assert_eq!(first.rows.len(), 1);
            assert_eq!(first.rows[0].key, "");
            let TableDisposition::More(position) = first.disposition else {
                panic!("expected a saved continuation for base {base:?}");
            };
            prefixes.push((first.rows, position));
        }

        let tx = db.new_transaction().await?;
        let rows = tx.get_store::<Table<String>>("rows").await?;
        rows.set("b", "new live value".into()).await?;
        rows.set("e", "only live".into()).await?;
        let live = verified(db.root_id().clone(), Cut::from([tx.commit().await?]));

        drop((sdk, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // Keep only value data across the reopen, never a reader or storage handle.
        (before, target, live, head.producer, prefixes)
    };

    let instance = Instance::open_backend(Box::new(Sqlite::open(&storage).await?)).await?;
    // Resume against persisted history, with no derived Store state to reuse.
    instance
        .require_local_engine()?
        .clear_derived_store_state()
        .await?;
    let server = ReadServer::bind(instance.clone(), &socket)
        .await?
        .with_table_delivery();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let sdk = ReadClient::connect(&socket).await.unwrap();
    let head = sdk.capture(&key, target.database()).await.unwrap();
    assert_eq!(head.at, live);
    assert_ne!(head.at, target);
    assert_ne!(head.producer, producer);

    let mut completed = Vec::new();
    for (base, (mut rows, position)) in [None, Some(&before)].into_iter().zip(prefixes) {
        let suffix = sdk
            .read_table(
                &key,
                &target,
                "rows",
                base,
                TableBudget {
                    rows: 2,
                    bytes: 128,
                },
                Some(&position),
            )
            .await
            .unwrap();
        assert_eq!(suffix.source.producer, head.producer);
        assert_eq!(suffix.source.at, target);
        assert_eq!(suffix.base.as_ref(), base);
        assert!(matches!(suffix.disposition, TableDisposition::Exhausted));
        assert_eq!(suffix.rows.len(), 2);
        rows.extend(suffix.rows);
        completed.push(rows);
    }
    drop((sdk, stop));
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let db = Database::open(&instance, target.database())
        .await?
        .with_key(key);
    let old = cold_rows(&instance, &db, &before).await?;
    let new = cold_rows(&instance, &db, &target).await?;
    let page = new
        .iter()
        .map(|(key, value)| TableRow {
            key: key.clone(),
            old_json: None,
            new_json: Some(value.clone()),
        })
        .collect::<Vec<_>>();
    let keys: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let delta = keys
        .into_iter()
        .filter(|key| old.get(*key) != new.get(*key))
        .map(|key| TableRow {
            key: key.clone(),
            old_json: old.get(key).cloned(),
            new_json: new.get(key).cloned(),
        })
        .collect::<Vec<_>>();
    assert_eq!(completed, [page, delta]);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn table_sdk_late_sibling_requires_complete_base_predicate()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    };

    use crate::{backend::database::Sqlite, state::StateReader};

    use super::{TableBudget, TableDisposition, TableRow};
    use table_fixture::{STORE, TableFixture, changes, cold_table, pairs};

    fn predicate(rows: &[(String, String)]) -> (usize, bool) {
        (
            rows.iter()
                .filter(|(key, value)| key.ends_with("-final") && value == "match")
                .count(),
            rows.iter()
                .any(|(key, value)| key == "z-receipt" && value == "recorded"),
        )
    }

    // Test-only consumer evidence. A Page builds it from no position; a
    // Delta may update a private copy only from the exact complete base.
    fn apply(evidence: &mut (usize, bool), rows: &[TableRow]) {
        for row in rows {
            if row.key.ends_with("-final") {
                evidence.0 -= usize::from(row.old_json.as_deref() == Some(b"\"match\""));
                evidence.0 += usize::from(row.new_json.as_deref() == Some(b"\"match\""));
            }
            if row.key == "z-receipt" {
                evidence.1 = row.new_json.as_deref() == Some(b"\"recorded\"");
            }
        }
    }

    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("read.sock");
    let (instance, _) = Instance::create_backend(
        Box::new(Sqlite::open(dir.path().join("table.db")).await?),
        NewAccount::passwordless("v1-admin"),
    )
    .await?;
    let remaining = Arc::new(AtomicUsize::new(usize::MAX));
    let admissions = remaining.clone();
    let server = ReadServer::bind(instance.clone(), &socket)
        .await?
        .with_table_delivery()
        .with_state_admission(Arc::new(move |_, _| admissions.fetch_sub(1, Relaxed) != 0));
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let key = key();
    let reader = StateReader::new(&instance, &key);
    let engine = instance.require_local_engine()?;
    let budget = TableBudget {
        rows: 2,
        bytes: 128,
    };

    for (duplicate, receipt) in [(false, false), (false, true), (true, false), (true, true)] {
        let db = Database::create(&instance, key.clone(), Doc::new()).await?;
        let fixture = TableFixture::seed(&db, &reader, duplicate, receipt).await?;
        let a = &fixture.before;
        let sdk = ReadClient::connect(&socket).await?;
        let head_a = sdk.capture(&key, db.root_id()).await?;
        assert_eq!(&head_a.at, a);
        engine.clear_derived_store_state().await?;
        let first = sdk.read_table(&key, a, STORE, None, budget, None).await?;
        assert_eq!(first.source, head_a);
        let mut first = Some(first);
        let b = fixture.add_late_sibling(&db, &reader).await?;
        let cold_a = cold_table::<String>(&instance, &db, a, STORE)
            .await?
            .search(|_| true)
            .await?;
        let cold_b = cold_table::<String>(&instance, &db, &b, STORE)
            .await?
            .search(|_| true)
            .await?;
        let head_b = sdk.capture(&key, db.root_id()).await?;
        assert_eq!(head_b.at, b);
        drop(sdk);
        let sdk = ReadClient::connect(&socket).await?;

        let mut base_evidence = (0, false);
        for (at, expected) in [(a, &cold_a), (&b, &cold_b)] {
            let mut cursor = None;
            let mut evidence = (0, false);
            for (i, expected_rows) in expected.chunks(2).enumerate() {
                engine.clear_derived_store_state().await?;
                let page = if at == a && i == 0 {
                    // Compare the saved A prefix before resuming it on B's live history.
                    first.take().unwrap()
                } else {
                    sdk.read_table(&key, at, STORE, None, budget, cursor.as_ref())
                        .await?
                };
                assert_eq!(&page.source.at, at);
                assert_eq!(page.source.producer, head_b.producer);
                assert!(page.base.is_none());
                assert_eq!(
                    page.rows,
                    expected_rows
                        .iter()
                        .map(|(key, value)| TableRow {
                            key: key.clone(),
                            old_json: None,
                            new_json: Some(serde_json::to_vec(value).unwrap()),
                        })
                        .collect::<Vec<_>>()
                );
                apply(&mut evidence, &page.rows);
                cursor = match page.disposition {
                    TableDisposition::More(next) => Some(next),
                    TableDisposition::Exhausted => None,
                };
                assert_eq!(cursor.is_some(), (i + 1) * 2 < expected.len());
            }
            assert_eq!(evidence, predicate(expected));
            if at == a {
                base_evidence = evidence;
            }
        }

        let mut checkpoint = (a, base_evidence);
        let mut staged = checkpoint.1;
        assert_eq!(staged, (usize::from(duplicate), receipt));
        assert_eq!(
            pairs(&cold_a)[..2],
            [("m-update", "old"), ("n-delete", "remove me")]
        );
        let net = changes(&cold_a, &cold_b);
        assert_eq!(
            net,
            [
                ("a-input", None, Some("input")),
                ("b-final", None, Some("match")),
                ("m-update", Some("old"), Some("new")),
                ("n-delete", Some("remove me"), None),
            ]
        );
        let expected_delta = net
            .iter()
            .map(|(key, old, new)| TableRow {
                key: (*key).into(),
                old_json: old.map(|value| serde_json::to_vec(value).unwrap()),
                new_json: new.map(|value| serde_json::to_vec(value).unwrap()),
            })
            .collect::<Vec<_>>();
        engine.clear_derived_store_state().await?;
        let prefix = sdk
            .read_table(&key, &b, STORE, Some(a), budget, None)
            .await?;
        assert_eq!(prefix.source, head_b);
        assert_eq!(prefix.base.as_ref(), Some(checkpoint.0));
        assert_eq!(prefix.rows, expected_delta[..2]);
        let TableDisposition::More(delta_position) = prefix.disposition else {
            panic!("expected Delta continuation");
        };
        apply(&mut staged, &prefix.rows);
        assert_ne!(staged, checkpoint.1);
        drop(sdk);
        let sdk = ReadClient::connect(&socket).await?;

        // Refuse just before Complete, after the suffix's provisional Data.
        engine.clear_derived_store_state().await?;
        remaining.store(4, Relaxed);
        assert!(matches!(
            sdk.read_table(&key, &b, STORE, Some(a), budget, Some(&delta_position))
                .await,
            Err(ReadError::Refused)
        ));
        assert_eq!(checkpoint, (a, predicate(&cold_a)));

        engine.clear_derived_store_state().await?;
        let suffix = sdk
            .read_table(&key, &b, STORE, Some(a), budget, Some(&delta_position))
            .await?;
        assert_eq!(suffix.source, head_b);
        assert_eq!(suffix.base.as_ref(), Some(checkpoint.0));
        assert_eq!(suffix.rows, expected_delta[2..]);
        assert!(matches!(suffix.disposition, TableDisposition::Exhausted));
        apply(&mut staged, &suffix.rows);
        checkpoint = (&b, staged);
        assert_eq!(checkpoint, (&b, predicate(&cold_b)));
        assert_eq!(checkpoint.1, (1 + usize::from(duplicate), receipt));
    }
    drop(stop);
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}
