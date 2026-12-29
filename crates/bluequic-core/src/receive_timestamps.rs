//! The Receive Timestamps extension (draft-ietf-quic-receive-ts-04).

use core::time::Duration;

use crate::time::Instant;

/// What to ask of a peer that can tell when it received packets, see
/// [`TransportConfig::receive_timestamps`](crate::TransportConfig::receive_timestamps).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveTimestampsConfig {
    /// How many timestamps an acknowledgment may have at most. Zero turns the
    /// extension off. The default is 64.
    pub max_per_ack: u32,
    /// The precision of the timestamps: two to the power of this, in
    /// microseconds. A lower precision makes acknowledgments shorter. The
    /// default is 0, and values above 20 count as 20.
    pub exponent: u8,
}

impl Default for ReceiveTimestampsConfig {
    fn default() -> Self {
        Self {
            max_per_ack: 64,
            exponent: 0,
        }
    }
}

/// When a packet of this endpoint left, and when it arrived according to the
/// peer.
///
/// The peer can claim anything, but the connection leaves out what cannot be
/// true given when packets were sent and acknowledged (§7.3 of the draft).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveTimestamp {
    /// The number of the 1-RTT packet.
    pub packet_number: u64,
    /// The size of the packet in bytes.
    pub size: u16,
    /// When this endpoint sent it.
    pub sent: Instant,
    /// When the peer received it, as the time since a moment that the peer
    /// chose and does not tell. Only the differences between the timestamps
    /// of a connection mean something.
    pub received: Duration,
}
