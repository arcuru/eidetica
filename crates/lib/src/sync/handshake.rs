//! Application handshake shared by peer discovery and protected sends.

use crate::{
    Result,
    auth::crypto::{PublicKey, generate_challenge, verify_challenge_response},
};

use super::{
    Address, SyncError,
    protocol::{HandshakeRequest, HandshakeResponse, PROTOCOL_VERSION, SyncResponse},
};

pub(super) fn request(public_key: PublicKey, listen_addresses: Vec<Address>) -> HandshakeRequest {
    HandshakeRequest {
        device_id: public_key.clone(),
        public_key,
        display_name: Some("BackgroundSync".to_string()),
        protocol_version: PROTOCOL_VERSION,
        challenge: generate_challenge(),
        listen_addresses,
    }
}

pub(super) fn verify_response(
    challenge: &[u8],
    response: SyncResponse,
    expected: Option<&PublicKey>,
) -> Result<HandshakeResponse> {
    let response = match response {
        SyncResponse::Handshake(response) => response,
        SyncResponse::Error(message) => return Err(SyncError::HandshakeFailed(message).into()),
        _ => return Err(SyncError::HandshakeFailed("Unexpected response type".into()).into()),
    };
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(SyncError::ProtocolMismatch {
            expected: PROTOCOL_VERSION,
            received: response.protocol_version,
        }
        .into());
    }
    if let Some(expected) = expected.filter(|key| **key != response.public_key) {
        return Err(SyncError::HandshakeFailed(format!(
            "Handshake answered as {}, not {expected}",
            response.public_key
        ))
        .into());
    }
    verify_challenge_response(
        challenge,
        &response.challenge_response,
        &response.public_key,
    )
    .map_err(|e| SyncError::HandshakeFailed(format!("Signature verification failed: {e}")))?;
    Ok(response)
}
