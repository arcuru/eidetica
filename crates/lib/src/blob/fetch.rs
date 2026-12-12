//! Outcomes of one bounded Database-peer blob read.

use serde::{Deserialize, Serialize};

/// Per-provider outcomes of an unsuccessful bounded read for one blob.
///
/// Each queried candidate provider contributes exactly one outcome. The counts
/// describe queried providers only, not candidates hidden by a preparation limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobFetchAttempt {
    /// Candidate providers queried in the round.
    pub providers: u32,
    /// Providers that answered that they do not hold the blob.
    pub absent: u32,
    /// Providers whose transport could not establish a connection.
    pub unreachable: u32,
    /// Providers whose exchange or outbound command deadline expired.
    pub stalled: u32,
    /// Providers that returned bytes or a stream that failed verification.
    pub invalid: u32,
    /// Providers with no tried address this Instance has a transport for.
    pub unsupported: u32,
    /// Attempts that failed for another reason, including local publication
    /// failure when reconciling wanted blobs.
    pub failed: u32,
}

impl BlobFetchAttempt {
    /// Whether the round had no candidate provider to ask.
    pub fn had_no_providers(&self) -> bool {
        self.providers == 0
    }

    /// Whether every provider queried answered that it lacks the blob.
    /// This can be true for an incomplete round that returned an error.
    pub fn absent_from_all_queried(&self) -> bool {
        self.providers > 0 && self.absent == self.providers
    }
}
