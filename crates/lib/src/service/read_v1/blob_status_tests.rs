use std::{pin::Pin, time::Duration};

use futures_util::Stream;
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
    codegen::http,
    transport::{Endpoint, Server},
};
use tower::util::MapResponseLayer;

use crate::{ID, Instance, NewAccount, PrivateKey, backend::database::InMemory};

use super::{
    ReadClient, ReadError, ReadServer,
    tests::{ResponseFraming, ResponseStatus, framed_body},
    wire::*,
};
use blob_status_end::Result as Terminal;
use blob_status_frame::Frame;
use blob_status_input::Frame as Input;

const WAIT: Duration = Duration::from_secs(5);
const PRODUCER: [u8; 16] = [42; 16];

#[allow(dead_code)] // Only Capabilities is used from the frozen generated schema.
mod capture_only {
    include!(concat!(
        env!("OUT_DIR"),
        "/read_v1_capture/eidetica.service.v1.rs"
    ));
}

#[test]
fn blob_status_capability_cross_decodes_with_capture() {
    let old = capture_only::Capabilities {
        revision: REVISION,
        producer: PRODUCER.to_vec(),
    };
    let old_bytes = old.encode_to_vec();
    let mut new = Capabilities::decode(old_bytes.as_slice()).unwrap();
    assert_eq!(new.revision, old.revision);
    assert_eq!(new.producer, old.producer);
    assert!(!new.blob_status);
    assert_eq!(new.encode_to_vec(), old_bytes);
    let explicit_false = [old_bytes.as_slice(), &[0xe0, 0x01, 0x00]].concat();
    assert_eq!(
        Capabilities::decode(explicit_false.as_slice()).unwrap(),
        new
    );
    new.blob_status = true;
    let encoded = new.encode_to_vec();
    assert_eq!(
        encoded,
        [old_bytes.as_slice(), &[0xe0, 0x01, 0x01]].concat()
    );
    assert_eq!(
        capture_only::Capabilities::decode(encoded.as_slice()).unwrap(),
        old
    );
}

fn query(key: &PrivateKey, cids: &[ID]) -> BlobStatusQuery {
    BlobStatusQuery {
        revision: REVISION,
        public_key: key.public_key().to_prefixed_string(),
        cids: cids.iter().map(ToString::to_string).collect(),
    }
}

#[test]
fn blob_status_rejects_bad_spelling_before_cid_decoding() {
    let key = PrivateKey::generate();
    let cid = ID::from_bytes(b"named");
    let mut request = query(&key, std::slice::from_ref(&cid));
    let canonical = request.cids[0].clone();
    assert_eq!(request.parse().unwrap(), (key.public_key(), vec![cid]));

    for malformed in [
        format!("{canonical}a"),
        String::new(),
        canonical[..canonical.len() - 1].to_owned(),
        canonical.to_ascii_uppercase(),
        format!("b0{}", &canonical[2..]),
    ] {
        request.cids[0] = malformed;
        let result = request.parse();
        assert!(
            matches!(
                result,
                Err(ReadError::InvalidData("expected canonical raw blob CID"))
            ),
            "unexpected result for {:?}: {result:?}",
            request.cids[0]
        );
    }
}

fn frame(frame: Frame) -> BlobStatusFrame {
    BlobStatusFrame { frame: Some(frame) }
}

fn end(result: Terminal) -> Frame {
    Frame::End(BlobStatusEnd {
        result: Some(result),
    })
}

async fn raw_stream(
    client: &mut reads_client::ReadsClient<tonic::transport::Channel>,
    query: BlobStatusQuery,
) -> (mpsc::Sender<BlobStatusInput>, Streaming<BlobStatusFrame>) {
    let (send, recv) = mpsc::channel(1);
    send.try_send(BlobStatusInput {
        frame: Some(Input::Query(query)),
    })
    .unwrap();
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(WAIT);
    let body = client.blob_status(request).await.unwrap().into_inner();
    (send, body)
}

async fn raw_end(mut body: Streaming<BlobStatusFrame>, outcome: BlobStatusFailure) {
    assert_eq!(
        body.message().await.unwrap().unwrap().frame,
        Some(end(Terminal::Failure(outcome.into())))
    );
    assert!(body.message().await.unwrap().is_none());
}

#[tokio::test]
async fn blob_status_server_requires_capability_valid_names_and_proof() {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    for enabled in [false, true] {
        let path = dir
            .path()
            .join(if enabled { "on.sock" } else { "off.sock" });
        let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
        let server = if enabled {
            server.with_blob_status()
        } else {
            server
        };
        let (stop, rx) = watch::channel(());
        let task = tokio::spawn(server.run(rx));
        let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut rpc = reads_client::ReadsClient::new(channel);
        assert_eq!(
            rpc.get_capabilities(CapabilityRequest {})
                .await
                .unwrap()
                .into_inner()
                .blob_status,
            enabled
        );
        let key = PrivateKey::generate();
        let cid = ID::from_bytes(b"named");
        let request = query(&key, std::slice::from_ref(&cid));
        if !enabled {
            let (send, body) = raw_stream(&mut rpc, request).await;
            drop(send);
            raw_end(body, BlobStatusFailure::BlobStatusUnsupported).await;
        } else {
            let mut unsupported = request.clone();
            unsupported.revision += 1;
            let (send, body) = raw_stream(&mut rpc, unsupported).await;
            drop(send);
            raw_end(body, BlobStatusFailure::BlobStatusUnsupported).await;

            let too_many = query(&key, &vec![cid; BLOB_STATUS_BATCH + 1]);
            let (send, body) = raw_stream(&mut rpc, too_many).await;
            drop(send);
            raw_end(body, BlobStatusFailure::BlobStatusLimit).await;

            let mut overlong = request.clone();
            overlong.cids[0].push('a');
            for invalid in [
                overlong,
                query(&key, &[ID::from_dagcbor_bytes(b"not a blob")]),
            ] {
                let (send, mut body) = raw_stream(&mut rpc, invalid).await;
                drop(send);
                assert_eq!(
                    body.message().await.unwrap_err().code(),
                    tonic::Code::InvalidArgument
                );
            }

            for has_proof in [false, true] {
                let (send, mut body) = raw_stream(&mut rpc, request.clone()).await;
                let Some(Frame::Challenge(challenge)) =
                    body.message().await.unwrap().unwrap().frame
                else {
                    panic!("expected a challenge before any read result");
                };
                if has_proof {
                    // Sign with the claimed key, but bind the proof to a different CID list.
                    let wrong_query = query(&key, &[ID::from_bytes(b"not what was requested")]);
                    let signature = key.sign(&wrong_query.transcript(&challenge));
                    send.send(BlobStatusInput {
                        frame: Some(Input::Signature(signature)),
                    })
                    .await
                    .unwrap();
                    drop(send);
                    raw_end(body, BlobStatusFailure::BlobStatusDenied).await;
                } else {
                    drop(send);
                    assert_eq!(
                        body.message().await.unwrap_err().code(),
                        tonic::Code::InvalidArgument
                    );
                }
            }

            // A decoded message without a known frame is not a half-close.
            let (send, mut body) = raw_stream(&mut rpc, request.clone()).await;
            let Some(Frame::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame
            else {
                panic!("expected challenge");
            };
            let proof = key.sign(&request.transcript(&challenge));
            send.send(BlobStatusInput {
                frame: Some(Input::Signature(proof)),
            })
            .await
            .unwrap();
            send.send(BlobStatusInput { frame: None }).await.unwrap();
            drop(send);
            assert_eq!(
                body.message().await.unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
        drop((rpc, stop));
        timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
enum Reply {
    Valid,
    Swapped,
    Truncated,
    MissingState,
    ContradictoryOutcome,
    EarlySuccess,
    LostTrailers,
    EmptyAfterComplete,
    MissingTrailers,
    TruncatedAfterComplete,
}

#[derive(Clone)]
struct StatusReply;

#[tonic::async_trait]
impl reads_server::Reads for Reply {
    type SetWantedBlobsStream = futures_util::stream::Empty<Result<WantedFrame, Status>>;
    type WantedBlobsStream = Self::SetWantedBlobsStream;

    async fn set_wanted_blobs(
        &self,
        _: Request<Streaming<WantedInput>>,
    ) -> Result<Response<Self::SetWantedBlobsStream>, Status> {
        panic!("unadvertised wanted replacement")
    }

    async fn wanted_blobs(
        &self,
        _: Request<Streaming<WantedInput>>,
    ) -> Result<Response<Self::WantedBlobsStream>, Status> {
        panic!("unadvertised wanted read")
    }
    type ReadStream = futures_util::stream::Empty<Result<ReadFrame, Status>>;
    type BlobStatusStream = Pin<Box<dyn Stream<Item = Result<BlobStatusFrame, Status>> + Send>>;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: PRODUCER.to_vec(),
            blob_status: true,
            wanted_blobs: false,
        }))
    }

    async fn read(
        &self,
        _: Request<Streaming<ReadInput>>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn blob_status(
        &self,
        request: Request<Streaming<BlobStatusInput>>,
    ) -> Result<Response<Self::BlobStatusStream>, Status> {
        let reply = *self;
        let mut input = request.into_inner();
        let mut response = Response::new(Box::pin(async_stream::try_stream! {
            let Some(Input::Query(query)) = input.message().await?.and_then(|m| m.frame) else {
                Err(Status::invalid_argument("expected query"))?;
                return;
            };
            let (key, _) = query.parse().unwrap();
            if !matches!(reply, Reply::EarlySuccess) {
                let challenge = Challenge { producer: PRODUCER.to_vec(), nonce: vec![3; 32] };
                yield frame(Frame::Challenge(challenge.clone()));
                let Some(Input::Signature(proof)) = input.message().await?.and_then(|m| m.frame) else {
                    Err(Status::invalid_argument("expected proof"))?;
                    return;
                };
                key.verify(&query.transcript(&challenge), &proof).unwrap();
                let tail = input.message().await?;
                assert!(tail.is_none());
            }
            let mut rows: Vec<_> = query.cids.into_iter().map(|cid| BlobStatusRow {
                cid, state: Some(blob_status_row::State::Available(WholeBlob {})),
            }).collect();
            match reply {
                Reply::Swapped => rows.swap(0, 1),
                Reply::Truncated => { rows.pop(); }
                Reply::MissingState => rows[0].state = None,
                Reply::ContradictoryOutcome => {
                    rows[0].state = Some(blob_status_row::State::Pending(PendingBlob {
                        last_fetch: Some(BlobFetchOutcome { providers: 1, absent: 1, invalid: 1, ..Default::default() }),
                    }));
                }
                _ => {}
            }
            yield frame(end(Terminal::Complete(BlobStatusRows { rows })));
            if matches!(reply, Reply::LostTrailers) {
                tokio::task::yield_now().await;
                Err(Status::unavailable("injected loss after Complete"))?;
            }
            if matches!(reply, Reply::EmptyAfterComplete) {
                yield BlobStatusFrame { frame: None };
            }
        }) as Self::BlobStatusStream);
        response.extensions_mut().insert(StatusReply);
        Ok(response)
    }
}

#[tokio::test]
async fn blob_status_sdk_requires_exact_authenticated_rows_and_clean_trailers() {
    for reply in [
        Reply::Valid,
        Reply::Swapped,
        Reply::Truncated,
        Reply::MissingState,
        Reply::ContradictoryOutcome,
        Reply::EarlySuccess,
        Reply::LostTrailers,
        Reply::EmptyAfterComplete,
        Reply::MissingTrailers,
        Reply::TruncatedAfterComplete,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("read.sock");
        let incoming = UnixListenerStream::new(UnixListener::bind(&path).unwrap());
        let (stop, shutdown) = oneshot::channel::<()>();
        let task = tokio::spawn(
            Server::builder()
                .layer(MapResponseLayer::new(
                    move |response: http::Response<Body>| {
                        if response.extensions().get::<StatusReply>().is_none() {
                            return response;
                        }
                        match reply {
                            Reply::MissingTrailers => response.map(|body| {
                                framed_body(
                                    body,
                                    ResponseFraming::Original,
                                    ResponseStatus::MissingTrailers,
                                )
                            }),
                            Reply::TruncatedAfterComplete => response.map(|body| {
                                framed_body(
                                    body,
                                    ResponseFraming::PartialPayload,
                                    ResponseStatus::SingleOk,
                                )
                            }),
                            _ => response,
                        }
                    },
                ))
                .add_service(reads_server::ReadsServer::new(reply))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = shutdown.await;
                }),
        );
        let client = ReadClient::connect(path).await.unwrap();
        let key = PrivateKey::generate();
        let cids = [ID::from_bytes(b"first"), ID::from_bytes(b"second")];
        let result = timeout(WAIT, client.blob_status(&key, &cids))
            .await
            .unwrap();
        match reply {
            Reply::Valid => assert_eq!(
                result
                    .unwrap()
                    .into_iter()
                    .map(|row| row.cid)
                    .collect::<Vec<_>>(),
                cids
            ),
            Reply::LostTrailers | Reply::MissingTrailers | Reply::TruncatedAfterComplete => {
                assert!(matches!(result, Err(ReadError::Incomplete)), "{result:?}")
            }
            _ => assert!(
                matches!(result, Err(ReadError::InvalidData(_))),
                "{reply:?}: {result:?}"
            ),
        }
        drop((client, stop));
        timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    }
}
