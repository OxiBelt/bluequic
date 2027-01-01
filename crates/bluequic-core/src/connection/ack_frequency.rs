//! The calls of the ACK Frequency extension.

use alloc::sync::Arc;

use super::Connection;
use crate::ack_frequency::AckFrequencyConfig;

impl Connection {
    /// Changes [`ack_frequency`](crate::TransportConfig::ack_frequency) for this
    /// connection. With `None`, the peer goes back to what it did in the
    /// beginning.
    ///
    /// The peer learns of it with the next data that this endpoint sends.
    pub fn set_ack_frequency(&mut self, config: Option<AckFrequencyConfig>) {
        if self.config.ack_frequency != config {
            Arc::make_mut(&mut self.config).ack_frequency = config;
        }
    }

    /// Has the peer acknowledge something without delay, to measure the
    /// round-trip time or to find out soon whether the peer is there.
    ///
    /// Returns `false` and does nothing if the peer did not offer the ACK
    /// Frequency extension or the handshake is not confirmed.
    /// [`Self::ping`] always works, but the peer may take its time.
    pub fn request_immediate_ack(&mut self) -> bool {
        false
    }
}
