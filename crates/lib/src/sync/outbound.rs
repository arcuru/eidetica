//! Authorization for unsolicited entries. Pull responses use `history` directly.

use std::collections::HashSet;

use tokio::sync::OwnedSemaphorePermit;

use crate::{Entry, Instance, Result, auth::crypto::PublicKey};

use super::{
    Address, SyncError, handshake,
    history::{self, ReadAccess},
    protocol::{SyncRequest, SyncResponse},
    transports::{AuthenticatedSyncConnection, SyncTransport},
    utils::require_verified_entries,
};

/// Check the whole-batch receipt. This does not certify entry verification.
pub(super) fn validate_send_entries_receipt(response: SyncResponse, count: usize) -> Result<()> {
    let actual = match response {
        SyncResponse::Ack if count <= 1 => return Ok(()),
        SyncResponse::Count(n) if count > 1 && n == count => return Ok(()),
        SyncResponse::Error(message) => return Err(SyncError::SyncProtocolError(message).into()),
        SyncResponse::Ack => "Ack".into(),
        SyncResponse::Count(n) => format!("Count({n}) for {count} sent entries"),
        _ => "non-receipt response".into(),
    };
    Err(SyncError::UnexpectedResponse {
        expected: if count <= 1 { "Ack" } else { "exact Count" },
        actual,
    }
    .into())
}

/// Check every represented database at its own locally adopted Verified cut.
/// Returns whether a recipient proof is required before transmitting the batch.
pub(super) async fn requires_recipient_proof(
    instance: &Instance,
    cache: &history::SettingsCache,
    entries: &[Entry],
    recipient: Option<&PublicKey>,
) -> Result<bool> {
    let engine = instance.require_local_engine()?;
    require_verified_entries(engine.as_ref(), entries).await?;
    let trees: HashSet<_> = entries
        .iter()
        .map(|entry| entry.root().unwrap_or_else(|| entry.id()))
        .collect();
    let mut protected = false;
    for tree in trees {
        let cut = engine.verified_snapshot(&tree).await?;
        match history::cached_read_access(instance, &tree, &cut, recipient, cache).await? {
            ReadAccess::Public => {}
            ReadAccess::Recipient => protected = true,
            ReadAccess::Denied => {
                return Err(SyncError::PermissionDenied(
                    "recipient is not authorized to read an outgoing database".into(),
                )
                .into());
            }
        }
    }
    Ok(protected)
}

pub(super) struct RecipientConnection {
    key: PublicKey,
    channel: Box<dyn AuthenticatedSyncConnection>,
}

pub(super) async fn connect_recipient(
    transport: &dyn SyncTransport,
    address: &Address,
    sender: PublicKey,
    recipient: &PublicKey,
) -> Result<RecipientConnection> {
    let channel = transport
        .connect_authenticated(address, recipient)
        .await?
        .ok_or_else(|| SyncError::RecipientProofUnsupported {
            transport_type: transport.transport_type().to_string(),
        })?;
    // Transport proof binds the recipient key, not the application version.
    // Check the version on this exact channel without registering a local peer.
    let handshake_request = handshake::request(sender, Vec::new());
    let challenge = handshake_request.challenge.clone();
    let response = channel
        .send_request(&SyncRequest::Handshake(handshake_request))
        .await?;
    handshake::verify_response(&challenge, response, Some(recipient))?;
    Ok(RecipientConnection {
        key: recipient.clone(),
        channel,
    })
}

pub(super) async fn send_to_address(
    instance: &Instance,
    cache: &history::SettingsCache,
    transport: &dyn SyncTransport,
    address: &Address,
    entries: Vec<Entry>,
    recipient: Option<&PublicKey>,
    admit_dial: impl FnOnce() -> Result<OwnedSemaphorePermit>,
) -> Result<SyncResponse> {
    let proof = requires_recipient_proof(instance, cache, &entries, recipient).await?;
    let permit = admit_dial()?;
    let channel = if proof {
        let key = recipient.ok_or_else(|| {
            SyncError::PermissionDenied("protected entries require a named recipient".into())
        })?;
        Some(connect_recipient(transport, address, instance.id(), key).await?)
    } else {
        // Unlike a selected route, a direct address has not negotiated the
        // application version. Check it without registering a local peer.
        let request = handshake::request(instance.id(), Vec::new());
        let challenge = request.challenge.clone();
        let response = transport
            .send_request(address, &SyncRequest::Handshake(request))
            .await?;
        handshake::verify_response(&challenge, response, recipient)?;
        None
    };
    // The dial slot covers negotiation, not the batch exchange on this route.
    drop(permit);
    send_entries(
        instance,
        cache,
        transport,
        address,
        entries,
        channel.as_ref(),
    )
    .await
}

/// Recheck at transport submission, after any route race or recipient proof.
/// An unbound address can carry only public data, even if its earlier
/// registration handshake answered as the expected device.
pub(super) async fn send_entries(
    instance: &Instance,
    cache: &history::SettingsCache,
    transport: &dyn SyncTransport,
    address: &Address,
    entries: Vec<Entry>,
    authenticated: Option<&RecipientConnection>,
) -> Result<SyncResponse> {
    requires_recipient_proof(
        instance,
        cache,
        &entries,
        authenticated.map(|conn| &conn.key),
    )
    .await?;
    let request = SyncRequest::SendEntries(entries);
    match authenticated {
        Some(conn) => conn.channel.send_request(&request).await,
        None => transport.send_request(address, &request).await,
    }
}
