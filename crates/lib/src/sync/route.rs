//! Outbound route policy shared by foreground and background sync.

use std::{future::Future, time::Duration};

use futures_util::stream::{FuturesUnordered, StreamExt};
use tracing::{debug, warn};

use super::{Address, SyncError, TimeoutPhase, operation::SyncOperation};
use crate::{Error, Result, auth::crypto::PublicKey};

const ADDRESS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
// Iroh bounds connect and request separately at 30s each. Leave room for
// both and local registration so our outer deadline does not hide the phase.
const IROH_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(65);
const ROUTE_WINDOW: usize = 8;

pub(super) fn is_http(address: &Address) -> bool {
    address.transport_type == super::transports::http::HttpTransport::TRANSPORT_TYPE
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tier {
    Iroh,
    Custom,
    Http,
}

impl Tier {
    fn of(address: &Address) -> Self {
        if address.transport_type == super::transports::iroh::IrohTransport::TRANSPORT_TYPE {
            Self::Iroh
        } else if is_http(address) {
            Self::Http
        } else {
            Self::Custom
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum FailureKind {
    Unsupported,
    Connect,
    AttemptDeadline,
    Other,
    Overloaded,
}

impl FailureKind {
    fn of(error: &Error) -> Self {
        match error {
            Error::Sync(error) => match error.as_ref() {
                SyncError::UnsupportedTransport { .. }
                | SyncError::RecipientProofUnsupported { .. }
                | SyncError::NoTransportForAddress { .. } => Self::Unsupported,
                SyncError::ConnectionFailed { .. }
                | SyncError::Timeout {
                    phase: TimeoutPhase::Connect,
                    ..
                } => Self::Connect,
                SyncError::RequestOverloaded => Self::Overloaded,
                _ => Self::Other,
            },
            _ => Self::Other,
        }
    }
}

/// Refill a bounded handshake window within each tier. Do not begin HTTP unless
/// every non-HTTP failure was about route establishment. HTTP addresses supplied here
/// must already be explicit (caller-supplied or filtered by the peer store).
/// Dropping the race cancels its remaining attempts. The exchange runs later,
/// once, with no retry on another route after a handshake has won.
pub(super) async fn race_routes<T, F, Fut>(
    addresses: &[Address],
    expected: Option<&PublicKey>,
    operation: &mut SyncOperation,
    mut dial: F,
    no_route: SyncError,
) -> Result<(T, Address, PublicKey)>
where
    F: FnMut(Address) -> Option<Fut>,
    Fut: Future<Output = Result<(T, PublicKey)>>,
{
    let mut failure = None;
    for tier in [Tier::Iroh, Tier::Custom, Tier::Http] {
        if tier == Tier::Http
            && matches!(
                failure,
                Some((
                    FailureKind::AttemptDeadline | FailureKind::Other | FailureKind::Overloaded,
                    _
                ))
            )
        {
            break;
        }

        let deadline = if tier == Tier::Iroh {
            IROH_ATTEMPT_TIMEOUT
        } else {
            ADDRESS_ATTEMPT_TIMEOUT
        };
        let mut candidates = addresses.iter().filter(|address| Tier::of(address) == tier);
        operation.routes(candidates.clone().count(), 0);
        let mut attempts = FuturesUnordered::new();
        loop {
            while attempts.len() < ROUTE_WINDOW {
                let Some(address) = candidates.next() else {
                    break;
                };
                if let Some(attempt) = dial(address.clone()) {
                    operation.routes(0, 1);
                    attempts.push(async move {
                        (address, tokio::time::timeout(deadline, attempt).await)
                    });
                }
            }
            let Some((address, attempt)) = attempts.next().await else {
                break;
            };
            let attempt_timed_out = attempt.is_err();
            // The outer deadline also covers queuing, the request and storage.
            // Without phase evidence it cannot permit fallback.
            let result = attempt.unwrap_or_else(|_| {
                warn!(?address, ?deadline, "Address attempt timed out");
                Err(
                    SyncError::Network(format!("Address attempt timed out after {deadline:?}"))
                        .into(),
                )
            });
            let error = match result {
                Ok((route, answered)) => {
                    if let Some(expected) = expected.filter(|expected| **expected != answered) {
                        operation.wrong_peer();
                        warn!(?address, %expected, %answered, "Address answered as a different peer; not selecting it as the route");
                        SyncError::HandshakeFailed(format!(
                            "{address:?} answered as {answered}, not {expected}"
                        ))
                        .into()
                    } else {
                        operation.selected(address);
                        debug!(?address, "Selected sync route");
                        return Ok((route, address.clone(), answered));
                    }
                }
                Err(error) => {
                    operation.failed_route(&error, attempt_timed_out);
                    debug!(?address, %error, "Address attempt failed");
                    error
                }
            };
            let kind = if attempt_timed_out {
                FailureKind::AttemptDeadline
            } else {
                FailureKind::of(&error)
            };
            if failure
                .as_ref()
                .is_none_or(|(previous, _)| kind >= *previous)
            {
                failure = Some((kind, error));
            }
        }
    }
    Err(failure.map_or_else(|| no_route.into(), |(_, error)| error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, future::pending};
    use tokio::{sync::Notify, time::timeout};

    #[tokio::test]
    async fn route_window_refills_to_find_a_later_winner() -> Result<()> {
        let addresses: Vec<_> = (0..9)
            .map(|index| Address::new("window-test", index.to_string()))
            .collect();
        let peer = crate::auth::crypto::PrivateKey::generate().public_key();
        let launched = Cell::new(0);
        let release = Notify::new();
        let mut operation = SyncOperation::new("window-test");
        let race = race_routes(
            &addresses,
            Some(&peer),
            &mut operation,
            |address| {
                let index = launched.get();
                launched.set(index + 1);
                let (release, peer) = (&release, &peer);
                Some(async move {
                    match index {
                        0 => {
                            release.notified().await;
                            Err(SyncError::NoTransportForAddress { address }.into())
                        }
                        8 => Ok(((), peer.clone())),
                        _ => pending().await,
                    }
                })
            },
            SyncError::InvalidAddress("no test addresses".into()),
        );
        tokio::pin!(race);
        assert!(
            futures_util::poll!(&mut race).is_pending(),
            "later address started before the first slot opened"
        );
        assert_eq!(launched.get(), 8);
        release.notify_one();
        let ((), address, answered) = timeout(Duration::from_secs(5), race)
            .await
            .expect("later address was not tried")?;
        assert_eq!(address, addresses[8]);
        assert_eq!(answered, peer);
        Ok(())
    }
}
