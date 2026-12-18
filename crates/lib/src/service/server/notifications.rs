//! Connection-local notification lane. The single socket writer takes one
//! frame at a time; producers never wait for socket capacity.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use crate::service::protocol::Notification;

#[derive(Default)]
pub(super) struct NotificationLane {
    state: Mutex<State>,
    wake: Notify,
}

#[derive(Default)]
struct State {
    // Internal keys are never reused, even if a wire ID is reused. An old
    // callback's synchronous prefix may finish after cancellation.
    next_ticket: u64,
    slots: BTreeMap<u64, Pending>,
    // FIFO by readiness ticket, with O(log n) removal on cancellation.
    ready: BTreeMap<u64, u64>,
}

#[derive(Default)]
struct Pending {
    offered_initial: bool,
    initial: Option<Notification>,
    latest: Option<Notification>,
    ready_at: Option<u64>,
}

impl State {
    fn ticket(&mut self) -> u64 {
        let ticket = self.next_ticket;
        self.next_ticket = ticket
            .checked_add(1)
            .expect("exhausted notification tickets");
        ticket
    }

    fn enqueue(&mut self, key: u64) {
        let ticket = self.ticket();
        self.slots
            .get_mut(&key)
            .expect("live registration")
            .ready_at = Some(ticket);
        self.ready.insert(ticket, key);
    }
}

impl NotificationLane {
    pub(super) fn register(self: &Arc<Self>) -> Registration {
        let mut state = self.state.lock().unwrap();
        let key = state.ticket();
        state.slots.insert(key, Pending::default());
        Registration {
            lane: self.clone(),
            key,
        }
    }

    pub(super) fn offer(&self, key: u64, notification: Notification) {
        let mut state = self.state.lock().unwrap();
        if let Some(slot) = state.slots.get_mut(&key) {
            if slot.offered_initial {
                slot.latest = Some(notification);
            } else {
                slot.offered_initial = true;
                slot.initial = Some(notification);
            }
            if slot.ready_at.is_none() {
                state.enqueue(key);
                drop(state);
                self.wake.notify_one();
            }
        }
    }

    pub(super) fn pop(&self) -> Option<Notification> {
        let mut state = self.state.lock().unwrap();
        let (_, key) = state.ready.pop_first()?;
        let slot = state.slots.get_mut(&key).expect("ready registration");
        slot.ready_at = None;
        let next = slot
            .initial
            .take()
            .or_else(|| slot.latest.take())
            .expect("ready registration has a frame");
        if slot.latest.is_some() {
            // The pinned initial was taken; its update goes behind already
            // waiting watches but ahead of future arrivals.
            state.enqueue(key);
        }
        Some(next)
    }

    pub(super) async fn recv(&self) -> Notification {
        // Notify retains a permit if publication races this single consumer
        // between its empty check and the wait.
        loop {
            if let Some(notification) = self.pop() {
                return notification;
            }
            self.wake.notified().await;
        }
    }
}

/// Owned by the subscription, not the callback closure. Dropping it removes
/// both pending frames and the ready key before a late offer can be accepted.
pub(super) struct Registration {
    lane: Arc<NotificationLane>,
    pub(super) key: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut state = self.lane.state.lock().unwrap();
        if let Some(ticket) = state.slots.remove(&self.key).and_then(|slot| slot.ready_at) {
            state.ready.remove(&ticket);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{future::poll_fn, io::ErrorKind, task::Poll, time::Duration};

    use serde_json::json;
    use tokio::{io::AsyncReadExt, net::UnixStream, sync::mpsc, time::timeout};

    use super::*;
    use crate::{
        ID, Snapshot,
        service::{
            protocol::{ServiceResponse, read_frame},
            server::{RESPONSE_QUEUE_CAPACITY, write_connection},
        },
    };

    #[test]
    fn snapshot_watch_ready_registration_is_not_overtaken_by_new_watches() {
        let lane = Arc::new(NotificationLane::default());
        let first = lane.register();
        let offer = |registration: &Registration, subscription_id| {
            lane.offer(
                registration.key,
                Notification::DatabaseWrite {
                    root_id: ID::from_bytes("tree"),
                    subscription_id,
                    snapshot: Snapshot::EMPTY,
                    unavailable: false,
                },
            );
        };
        let pop = || match lane.pop().unwrap() {
            Notification::DatabaseWrite {
                subscription_id, ..
            } => subscription_id,
        };
        offer(&first, 1);
        assert_eq!(pop(), 1);
        let second = lane.register();
        offer(&second, 2);
        offer(&first, 1);
        assert_eq!(pop(), 2);
        let newcomer = lane.register();
        offer(&newcomer, 3);
        assert_eq!(pop(), 1, "waiting watch must precede a new arrival");
        assert_eq!(pop(), 3);
        assert!(lane.pop().is_none());
    }

    #[tokio::test]
    async fn snapshot_watch_stalled_socket_pins_initial_coalesces_and_keeps_responses() {
        timeout(Duration::from_secs(5), async {
            let (mut socket, mut peer) = UnixStream::pair().unwrap();
            // Fill the real socket send buffer before the writer starts, so
            // it cannot drain even one notification until we resume reading.
            let padding = [0; 4096];
            let mut filled = 0;
            socket.writable().await.unwrap();
            loop {
                assert!(filled < 4 * 1024 * 1024, "socket did not stall");
                match socket.try_write(&padding) {
                    Ok(n) if n > 0 => filled += n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    result => panic!("cannot fill socket: {result:?}"),
                }
            }
            assert!(filled > 0);

            let lane = Arc::new(NotificationLane::default());
            let (tx, rx) = mpsc::channel(RESPONSE_QUEUE_CAPACITY);
            tx.try_send(Box::new(ServiceResponse::Ok)).unwrap();
            let write_lane = &lane;
            let mut writing =
                std::pin::pin!(async move { write_connection(&mut socket, rx, write_lane).await });
            assert!(
                poll_fn(|cx| Poll::Ready(writing.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            // One response in flight, one queued, a third waiting for space.
            tx.try_send(Box::new(ServiceResponse::Unsupported)).unwrap();
            let mut third = std::pin::pin!(async move {
                tx.send(Box::new(ServiceResponse::TrustedLoginOk))
                    .await
                    .unwrap();
                tx
            });
            assert!(
                poll_fn(|cx| Poll::Ready(third.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );

            let verified = lane.register();
            let cancelled = lane.register();
            let opt_in = lane.register();
            let other_db = lane.register();
            let root = ID::from_bytes("tree A");
            let other = ID::from_bytes("tree B");
            let offer = |reg: &Registration, root: &ID, id, tip: &str| {
                lane.offer(
                    reg.key,
                    Notification::DatabaseWrite {
                        root_id: root.clone(),
                        subscription_id: id,
                        snapshot: Snapshot::new(vec![ID::from_bytes(tip)]),
                        unavailable: false,
                    },
                );
            };
            offer(&verified, &root, 1, "initial A");
            offer(&opt_in, &root, 2, "initial A");
            offer(&other_db, &other, 3, "initial B");
            offer(&cancelled, &other, 4, "cancelled initial");
            let cancelled_key = cancelled.key;
            for i in 0..4096 {
                offer(&verified, &root, 1, &format!("verified {i}"));
                offer(&opt_in, &root, 2, &format!("opted in {i}"));
                offer(&other_db, &other, 3, &format!("other tree {i}"));
                offer(&cancelled, &other, 4, &format!("cancelled {i}"));
            }
            drop(cancelled);
            let replacement = lane.register();
            offer(&replacement, &root, 4, "replacement initial");
            // Simulate the tail of a callback that was already running when
            // its ID was cancelled, after that wire ID has been reused.
            lane.offer(
                cancelled_key,
                Notification::DatabaseWrite {
                    root_id: other.clone(),
                    subscription_id: 4,
                    snapshot: Snapshot::EMPTY,
                    unavailable: false,
                },
            );
            {
                let state = lane.state.lock().unwrap();
                assert_eq!(state.slots.len(), 4);
                assert_eq!(state.ready.len(), 4);
                assert!(state.slots.values().all(|slot| slot.initial.is_some()));
                assert!(state.slots[&replacement.key].latest.is_none());
                for active in [&verified, &opt_in, &other_db] {
                    assert!(state.slots[&active.key].latest.is_some());
                }
            }

            let notice = |root: &ID, id, tip| {
                json!({
                    "Notification": {"DatabaseWrite": {
                        "root_id": root, "subscription_id": id, "snapshot": [ID::from_bytes(tip)]
                    }}
                })
            };
            let read = async move {
                peer.read_exact(&mut vec![0; filled]).await.unwrap();
                let mut frames = Vec::new();
                for _ in 0..10 {
                    frames.push(
                        read_frame::<_, serde_json::Value>(&mut peer)
                            .await
                            .unwrap()
                            .unwrap(),
                    );
                }
                assert_eq!(
                    &frames[..4],
                    &[
                        json!({"Response": "Ok"}),
                        notice(&root, 1, "initial A"),
                        json!({"Response": "Unsupported"}),
                        notice(&root, 2, "initial A"),
                    ]
                );
                // The third response arrives in FIFO order, but its exact
                // position among remaining notices depends on poll timing.
                let (responses, notices): (Vec<_>, Vec<_>) = frames
                    .into_iter()
                    .skip(4)
                    .partition(|frame| frame.get("Response").is_some());
                assert_eq!(responses, [json!({"Response": "TrustedLoginOk"})]);
                assert_eq!(
                    notices,
                    [
                        notice(&other, 3, "initial B"),
                        notice(&root, 4, "replacement initial"),
                        notice(&root, 1, "verified 4095"),
                        notice(&root, 2, "opted in 4095"),
                        notice(&other, 3, "other tree 4095"),
                    ]
                );
                peer
            };
            let read_and_close = async {
                let (tx, mut peer) = tokio::join!(&mut third, read);
                drop(replacement);
                drop(other_db);
                drop(opt_in);
                drop(verified);
                {
                    let state = lane.state.lock().unwrap();
                    assert!(state.slots.is_empty() && state.ready.is_empty());
                }
                drop(tx);
                assert!(
                    read_frame::<_, serde_json::Value>(&mut peer)
                        .await
                        .unwrap()
                        .is_none()
                );
            };
            let (written, ()) = tokio::join!(&mut writing, read_and_close);
            written.unwrap();
        })
        .await
        .expect("stalled socket did not drain");
    }
}
