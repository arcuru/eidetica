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
                _ => Self::Other,
            },
            _ => Self::Other,
        }
    }
}

/// Race handshakes within each tier, but do not begin HTTP unless every
/// non-HTTP failure was about route establishment. HTTP addresses supplied here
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
                Some((FailureKind::AttemptDeadline | FailureKind::Other, _))
            )
        {
            break;
        }

        let deadline = if tier == Tier::Iroh {
            IROH_ATTEMPT_TIMEOUT
        } else {
            ADDRESS_ATTEMPT_TIMEOUT
        };
        let mut available = 0;
        let mut attempts = FuturesUnordered::new();
        for address in addresses.iter().filter(|address| Tier::of(address) == tier) {
            available += 1;
            if let Some(attempt) = dial(address.clone()) {
                attempts
                    .push(async move { (address, tokio::time::timeout(deadline, attempt).await) });
            }
        }
        operation.routes(available, attempts.len());

        while let Some((address, attempt)) = attempts.next().await {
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
