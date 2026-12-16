use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use http_body::{Body as HttpBody, Frame};
use tonic::{
    Status,
    body::Body,
    codegen::{
        Bytes,
        http::{HeaderMap, Response, StatusCode},
    },
    transport::Channel,
};
use tower::util::MapResponse;

pub(in crate::service::read_v1) type CheckedChannel =
    MapResponse<Channel, fn(Response<Body>) -> Response<CheckedBody>>;

pub(super) fn checked(response: Response<Body>) -> Response<CheckedBody> {
    checked_response(response, Cardinality::Streaming, false)
}

pub(super) fn checked_unary(response: Response<Body>) -> Response<CheckedBody> {
    checked_response(response, Cardinality::Unary { seen: false }, false)
}

pub(in crate::service::read_v1) fn checked_local_admin(
    response: Response<Body>,
) -> Response<CheckedBody> {
    checked_response(response, Cardinality::Streaming, true)
}

fn checked_response(
    response: Response<Body>,
    cardinality: Cardinality,
    allow_admin_errors: bool,
) -> Response<CheckedBody> {
    // Tonic accepts OK trailers even on HTTP errors. All RPCs require a
    // successful HTTP response. An initial status makes Tonic skip trailer
    // validation, and 0.14.9 can panic decoding status details before polling
    // the body. Deliver a local error instead of forwarding those headers.
    let response = if response.status() != StatusCode::OK
        || response.headers().contains_key(Status::GRPC_STATUS)
        || response.headers().contains_key(Status::GRPC_STATUS_DETAILS)
    {
        let error = if allow_admin_errors && response.status() == StatusCode::OK {
            local_admin_error(response.headers())
        } else {
            None
        };
        error
            .unwrap_or_else(|| Status::internal("invalid initial gRPC response"))
            .into_http()
    } else {
        response
    };
    response.map(|inner| {
        let mut body = CheckedBody::new(inner, Direction::Response, cardinality);
        body.allow_admin_errors = allow_admin_errors;
        body
    })
}

// Preserve the listing API's typed failures without parsing peer status details
// or treating an initial status as evidence of successful completion.
fn local_admin_error(headers: &HeaderMap) -> Option<Status> {
    if headers.contains_key(Status::GRPC_STATUS_DETAILS) {
        return None;
    }
    let mut statuses = headers.get_all(Status::GRPC_STATUS).iter();
    let code = match (statuses.next()?.as_bytes(), statuses.next()) {
        (b"3", None) => tonic::Code::InvalidArgument,
        (b"7", None) => tonic::Code::PermissionDenied,
        (b"8", None) => tonic::Code::ResourceExhausted,
        (b"9", None) => tonic::Code::FailedPrecondition,
        (b"12", None) => tonic::Code::Unimplemented,
        _ => return None,
    };
    Some(Status::new(code, "local admin listing failed"))
}

#[derive(Clone, Copy)]
enum Direction {
    Request,
    Response,
}

enum Cardinality {
    Streaming,
    Unary { seen: bool },
}

// Check gRPC message boundaries in both directions and status in response
// trailers only. Tonic still checks compression, limits and missing trailers.
pub(in crate::service::read_v1) struct CheckedBody {
    inner: Body,
    direction: Direction,
    cardinality: Cardinality,
    allow_admin_errors: bool,
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

impl CheckedBody {
    pub(in crate::service::read_v1) fn request(inner: Body) -> Self {
        Self::new(inner, Direction::Request, Cardinality::Streaming)
    }

    pub(in crate::service::read_v1) fn unary_request(inner: Body) -> Self {
        Self::new(
            inner,
            Direction::Request,
            Cardinality::Unary { seen: false },
        )
    }

    fn new(inner: Body, direction: Direction, cardinality: Cardinality) -> Self {
        Self {
            inner,
            direction,
            cardinality,
            allow_admin_errors: false,
            header: [0; 5],
            filled: 0,
            remaining: 0,
        }
    }

    fn observe(&mut self, mut data: &[u8]) -> Result<(), Status> {
        while !data.is_empty() {
            if self.remaining != 0 {
                let n = self.remaining.min(data.len());
                self.remaining -= n;
                data = &data[n..];
                continue;
            }
            if matches!(self.cardinality, Cardinality::Unary { seen: true }) {
                return Err(Status::invalid_argument("extra unary gRPC message"));
            }
            let n = (self.header.len() - self.filled).min(data.len());
            self.header[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled == self.header.len() {
                let [_, a, b, c, d] = self.header;
                self.remaining = u32::from_be_bytes([a, b, c, d]) as usize;
                self.filled = 0;
                if let Cardinality::Unary { seen } = &mut self.cardinality {
                    *seen = true;
                }
            }
        }
        Ok(())
    }
}

impl HttpBody for CheckedBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let frame = match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
            // Tonic's request decoder treats Cancelled as clean EOF. Capture
            // needs a real half-close after proof before it can admit work.
            Some(Err(status))
                if matches!(self.direction, Direction::Request)
                    && status.code() == tonic::Code::Cancelled =>
            {
                return Poll::Ready(Some(Err(Status::internal("interrupted gRPC request"))));
            }
            frame => frame.transpose()?,
        };
        if let Some(data) = frame.as_ref().and_then(Frame::data_ref) {
            self.observe(data)?;
        } else if self.filled != 0 || self.remaining != 0 {
            return Poll::Ready(Some(Err(Status::internal("truncated gRPC message"))));
        } else if matches!(self.cardinality, Cardinality::Unary { seen: false }) {
            return Poll::Ready(Some(Err(Status::invalid_argument(
                "missing unary gRPC message",
            ))));
        } else if matches!(self.direction, Direction::Response)
            && let Some(trailers) = frame.as_ref().and_then(Frame::trailers_ref)
        {
            // Tonic reads only the first status. Details are only valid for
            // non-OK status; never let Tonic decode them on this path either.
            if !trailers.get_all(Status::GRPC_STATUS).iter().eq(["0"])
                || trailers.contains_key(Status::GRPC_STATUS_DETAILS)
            {
                let error = if self.allow_admin_errors {
                    local_admin_error(trailers)
                } else {
                    None
                };
                return Poll::Ready(Some(Err(
                    error.unwrap_or_else(|| Status::internal("invalid gRPC completion"))
                )));
            }
        }
        Poll::Ready(frame.map(Ok))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use http_body::{Body as HttpBody, Frame};
    use tokio::time::Instant;
    use tonic::{
        Status, Streaming,
        codec::Codec,
        codegen::{Bytes, http},
    };
    use tonic_prost::ProstCodec;

    use super::super::{CALL_TIMEOUT, ReadError, ReadFrame, clean_end, read_frame};
    use super::{Body, CheckedBody, Response, checked, checked_local_admin};

    const START: &[u8] = &[0, 0, 0, 0, 2, 0x12, 0]; // Start with empty Context
    const END: &[u8] = &[0, 0, 0, 0, 4, 0x22, 2, 8, 2]; // End with REFUSED

    struct Frames(std::vec::IntoIter<Frame<Bytes>>);

    impl HttpBody for Frames {
        type Data = Bytes;
        type Error = Status;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
            Poll::Ready(self.0.next().map(Ok))
        }
    }

    fn stream(chunks: &[&[u8]], status: Option<&'static str>) -> Streaming<ReadFrame> {
        let mut frames: Vec<_> = chunks
            .iter()
            .map(|chunk| Frame::data(Bytes::copy_from_slice(chunk)))
            .collect();
        if let Some(status) = status {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static(status));
            frames.push(Frame::trailers(trailers));
        }
        let response = http::Response::new(Body::new(Frames(frames.into_iter())));
        let (parts, body) = checked(response).into_parts();
        let decoder = ProstCodec::<ReadFrame, ReadFrame>::default().decoder();
        Streaming::new_response(decoder, body, parts.status, None, None)
    }

    async fn finish(mut body: Streaming<ReadFrame>) -> Result<(), ReadError> {
        let end = body.message().await.unwrap().unwrap();
        assert!(matches!(end.frame, Some(read_frame::Frame::End(_))));
        clean_end(&mut body, Instant::now() + CALL_TIMEOUT).await
    }

    // Exercise Tonic's initial header parser as well as its streaming decoder.
    async fn completion(
        initial: bool,
        statuses: &[&'static str],
        details: bool,
    ) -> Result<(), ReadError> {
        completion_with(checked, initial, statuses, details).await
    }

    async fn completion_with(
        check: fn(Response<Body>) -> Response<CheckedBody>,
        initial: bool,
        statuses: &[&'static str],
        details: bool,
    ) -> Result<(), ReadError> {
        use super::super::ReadsClient;

        let mut metadata = http::HeaderMap::new();
        for status in statuses {
            metadata.append("grpc-status", http::HeaderValue::from_static(status));
        }
        if details {
            metadata.insert(
                "grpc-status-details-bin",
                http::HeaderValue::from_static("!"),
            );
        }
        let service = tower::service_fn(move |_| {
            let mut frames = vec![Frame::data(Bytes::from_static(END))];
            if !initial {
                frames.push(Frame::trailers(metadata.clone()));
            }
            let mut response = http::Response::new(Body::new(Frames(frames.into_iter())));
            if initial {
                *response.headers_mut() = metadata.clone();
            }
            std::future::ready(Ok::<_, Status>(check(response)))
        });
        let response = ReadsClient::new(service)
            .read(tokio_stream::empty())
            .await
            .map_err(|_| ReadError::Incomplete)?;
        finish(response.into_inner()).await
    }

    #[tokio::test]
    async fn local_admin_status_policy_does_not_accept_ambiguous_completion() {
        completion_with(checked_local_admin, false, &["0"], false)
            .await
            .unwrap();
        for (initial, statuses, details) in [
            (true, &["0"][..], false),
            (true, &["7"][..], true),
            (false, &["0", "7"][..], false),
        ] {
            assert!(matches!(
                completion_with(checked_local_admin, initial, statuses, details).await,
                Err(ReadError::Incomplete)
            ));
        }
    }

    #[tokio::test]
    async fn duplicate_ok_is_incomplete() {
        assert!(matches!(
            completion(false, &["0", "0"], false).await,
            Err(ReadError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn conflicting_status_is_incomplete() {
        assert!(matches!(
            completion(false, &["0", "13"], false).await,
            Err(ReadError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn malformed_initial_details_are_incomplete() {
        assert!(matches!(
            completion(true, &["0"], true).await,
            Err(ReadError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn malformed_trailer_details_are_incomplete() {
        assert!(matches!(
            completion(false, &["0"], true).await,
            Err(ReadError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn only_a_single_ok_trailer_completes() {
        completion(false, &["0"], false).await.unwrap();
        for statuses in [&[][..], &["00"], &["0,13"], &["13", "0"]] {
            assert!(matches!(
                completion(false, statuses, false).await,
                Err(ReadError::Incomplete)
            ));
        }
        assert!(matches!(
            completion(true, &["0"], false).await,
            Err(ReadError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn complete_split_and_coalesced_messages() {
        let joined = [START, END].concat();
        for split in 0..=joined.len() {
            let mut body = stream(&[&joined[..split], &joined[split..]], Some("0"));
            let start = body.message().await.unwrap().unwrap();
            assert!(matches!(start.frame, Some(read_frame::Frame::Start(_))));
            finish(body).await.unwrap();
        }
    }

    #[tokio::test]
    async fn ok_trailers_do_not_hide_truncation() {
        for n in 1..END.len() {
            let result = finish(stream(&[END, &END[..n]], Some("0"))).await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "suffix length {n}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn missing_and_error_trailers_are_incomplete() {
        for status in [None, Some("13")] {
            let result = finish(stream(&[END], status)).await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "status {status:?}: {result:?}"
            );
        }
    }
}
