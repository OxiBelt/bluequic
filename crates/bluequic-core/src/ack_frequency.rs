//! The ACK Frequency extension (draft-ietf-quic-ack-frequency-14).

use core::time::Duration;

/// What to ask of the acknowledgments of a peer that supports the ACK
/// Frequency extension, see
/// [`TransportConfig::ack_frequency`](crate::TransportConfig::ack_frequency).
///
/// Both values are limits. The connection asks for more acknowledgments while
/// the congestion window or the round-trip time needs them (§8.1 of the draft),
/// and asks again when that changes. How much reordering the peer should put
/// up with is not configured: it is what loss detection puts up with (§9).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AckFrequencyConfig {
    /// How many packets the peer may receive at most without acknowledging
    /// them at once. With 0 it acknowledges each packet; without the extension
    /// it would be 1. The default is 10.
    ///
    /// The connection asks for no more than half a congestion window.
    pub ack_eliciting_threshold: u32,
    /// How long the peer may delay an acknowledgment at most. `None`, the
    /// default, leaves it at what the peer declared in the handshake, usually
    /// 25 ms.
    ///
    /// The connection asks for no more than the smoothed round-trip time, and
    /// for no less than the peer's `min_ack_delay`.
    pub max_ack_delay: Option<Duration>,
}

impl Default for AckFrequencyConfig {
    fn default() -> Self {
        Self {
            ack_eliciting_threshold: 10,
            max_ack_delay: None,
        }
    }
}
