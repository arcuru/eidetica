//! Keep the shared read slot with the final blob frame while HTTP/2 owns it.

use std::{
    io,
    net::Shutdown,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use http_body::{Body as HttpBody, Frame};
use socket2::{SockRef, Socket};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UnixStream,
    sync::{OwnedSemaphorePermit, oneshot},
    time::{Instant, sleep_until},
};
use tonic::{
    Status,
    body::Body,
    codegen::{Bytes, http},
    transport::server::Connected,
};

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct ReadSocket(pub UnixStream);

#[derive(Clone)]
pub(super) struct BlobWriter(pub Option<Arc<Socket>>);

impl Connected for ReadSocket {
    type ConnectInfo = BlobWriter;

    fn connect_info(&self) -> BlobWriter {
        // Keep a handle to this exact connection, even after Hyper takes the frame.
        BlobWriter(
            SockRef::from(&self.0)
                .try_clone()
                .inspect_err(|error| tracing::warn!(%error, "Cannot arm v1 blob delivery deadline"))
                .ok()
                .map(Arc::new),
        )
    }
}

impl AsyncRead for ReadSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for ReadSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The RPC arms the handoff immediately before yielding its only result. The
/// outer body takes the slot after Tonic encodes that result, not on challenge.
#[derive(Clone)]
pub(super) struct Delivery {
    socket: Arc<Socket>,
    slot: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}

impl Delivery {
    pub(super) fn new(socket: Arc<Socket>) -> Self {
        Self {
            socket,
            slot: Arc::default(),
        }
    }

    pub(super) fn arm(&self, slot: OwnedSemaphorePermit) {
        *self.slot.lock().unwrap() = Some(slot);
    }

    pub(super) fn wrap(mut response: http::Response<Body>) -> http::Response<Body> {
        if let Some(delivery) = response.extensions_mut().remove::<Self>() {
            response.map(|inner| Body::new(DeliveryBody { inner, delivery }))
        } else {
            response
        }
    }

    fn track(&self, payload: Bytes) -> Bytes {
        let Some(slot) = self.slot.lock().unwrap().take() else {
            return payload;
        };
        let (pending, mut finished) = oneshot::channel::<()>();
        let deadline = Instant::now() + DELIVERY_TIMEOUT;
        let socket = self.socket.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = &mut finished => {},
                () = sleep_until(deadline) => {
                    // The body may not be polled again. Interrupt the actual write;
                    // only dropping the backing bytes releases the slot.
                    if let Err(error) = socket.shutdown(Shutdown::Both) {
                        tracing::warn!(%error, "Failed to interrupt v1 blob delivery");
                    }
                }
            }
        });
        Bytes::from_owner(DeliveryBytes {
            payload,
            _slot: slot,
            _pending: pending,
        })
    }
}

struct DeliveryBody {
    inner: Body,
    delivery: Delivery,
}

impl HttpBody for DeliveryBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Status>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        let Some(Ok(frame)) = frame else {
            return Poll::Ready(frame);
        };
        Poll::Ready(Some(Ok(frame.map_data(|data| self.delivery.track(data)))))
    }
}

struct DeliveryBytes {
    payload: Bytes,
    _slot: OwnedSemaphorePermit,
    _pending: oneshot::Sender<()>,
}

impl AsRef<[u8]> for DeliveryBytes {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}
