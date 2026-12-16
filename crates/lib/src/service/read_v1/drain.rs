//! Hard transport cleanup for join-enabled Unix connections. Tonic sends
//! GOAWAY; the watchdog closes the socket even when no RPC body is being polled.

use std::{
    io,
    net::Shutdown,
    os::{fd::AsFd, unix::net::UnixStream as StdUnixStream},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UnixStream,
    sync::watch,
    task::JoinHandle,
    time::{Instant, sleep, sleep_until},
};
use tonic::{Status, transport::server::Connected};

pub(super) struct DrainIo {
    socket: UnixStream,
    drain: Drain,
    watchdog: JoinHandle<()>,
}

impl DrainIo {
    pub(super) fn new(
        socket: UnixStream,
        age: Duration,
        grace: Duration,
        mut shutdown: watch::Receiver<()>,
    ) -> io::Result<Self> {
        // Only the watchdog holds the duplicate; no RPC or detached work owns
        // an FD. Shutdown interrupts both directions of Tonic's original FD.
        let close = StdUnixStream::from(socket.as_fd().try_clone_to_owned()?);
        let (state, updates) = watch::channel(State {
            deadline: Instant::now() + age + grace,
            work: Vec::new(),
            next_id: 0,
            closed: false,
        });
        let drain = Drain { state, grace };
        let watch_drain = drain.clone();
        let watchdog = tokio::spawn(async move {
            tokio::select! {
                _ = age_cutoff(&watch_drain, updates) => {},
                _ = shutdown.changed() => {
                    // Shutdown has a fixed grace regardless of native work.
                    // Dispatched work stays detached and keeps its call slot.
                    sleep(grace).await;
                    watch_drain.state.send_modify(|state| state.closed = true);
                }
            }
            let _ = close.shutdown(Shutdown::Both);
        });
        Ok(Self {
            socket,
            drain,
            watchdog,
        })
    }
}

impl Drop for DrainIo {
    fn drop(&mut self) {
        self.watchdog.abort();
    }
}

impl Connected for DrainIo {
    type ConnectInfo = Drain;

    fn connect_info(&self) -> Drain {
        self.drain.clone()
    }
}

impl AsyncRead for DrainIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for DrainIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub(super) struct Drain {
    state: watch::Sender<State>,
    grace: Duration,
}

struct State {
    deadline: Instant,
    // Some(limit) is bounded preparation/admission; None is dispatched native work.
    work: Vec<(u64, Option<Instant>)>,
    next_id: u64,
    closed: bool,
}

impl State {
    fn cutoff(&self, grace: Duration) -> Option<Instant> {
        self.work
            .iter()
            .try_fold(self.deadline, |latest, (_, limit)| {
                Some(latest.max((*limit)? + grace))
            })
    }
}

impl Drain {
    pub(super) fn begin(&self, limit: Option<Instant>) -> Result<JoinWork, Status> {
        let mut id = None;
        self.state.send_if_modified(|state| {
            if state.closed
                || state
                    .cutoff(self.grace)
                    .is_some_and(|at| Instant::now() >= at)
            {
                return false;
            }
            id = Some(state.next_id);
            state.work.push((state.next_id, limit));
            state.next_id += 1;
            true
        });
        Ok(JoinWork {
            drain: self.clone(),
            id: id.ok_or_else(|| Status::unavailable("connection drain expired"))?,
        })
    }
}

// Dropping either copy removes the hold: native completion starts delivery
// grace without body polling, and a reset stream cannot exempt other streams.
#[derive(Clone)]
pub(super) struct JoinWork {
    drain: Drain,
    id: u64,
}

impl Drop for JoinWork {
    fn drop(&mut self) {
        self.drain.state.send_if_modified(|state| {
            let Some(index) = state.work.iter().position(|(id, _)| *id == self.id) else {
                return false;
            };
            let (_, limit) = state.work.swap_remove(index);
            let now = Instant::now();
            state.deadline = state
                .deadline
                .max(now.min(limit.unwrap_or(now)) + self.drain.grace);
            true
        });
    }
}

async fn age_cutoff(drain: &Drain, mut updates: watch::Receiver<State>) {
    loop {
        let cutoff = updates.borrow_and_update().cutoff(drain.grace);
        if let Some(at) = cutoff {
            tokio::select! {
                _ = updates.changed() => {},
                _ = sleep_until(at) => {
                    if drain.state.send_if_modified(|state| {
                        state.closed = state.cutoff(drain.grace).is_some_and(|at| Instant::now() >= at);
                        state.closed
                    }) {
                        return;
                    }
                }
            }
        } else {
            let _ = updates.changed().await;
        }
    }
}
