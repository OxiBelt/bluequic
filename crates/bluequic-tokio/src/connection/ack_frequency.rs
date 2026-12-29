//! The calls of the ACK Frequency extension.

use bluequic_core::AckFrequencyConfig;

use super::Connection;

impl Connection {
    /// Changes what this side asks of the peer's acknowledgments, in place of
    /// [`TransportConfig::ack_frequency`]. With `None`, the peer goes back to
    /// what it did in the beginning.
    ///
    /// The peer learns of it with the next data that this side sends. Without
    /// the extension it never does.
    ///
    /// [`TransportConfig::ack_frequency`]: bluequic_core::TransportConfig::ack_frequency
    pub fn set_ack_frequency(&self, config: Option<AckFrequencyConfig>) {
        let state = &mut *self.0.0.lock();
        state.transport.set_ack_frequency(config);
        state.wake_driver();
    }

    /// Has the peer acknowledge something without delay, for a new measurement
    /// of the [round-trip time](Self::rtt) or to find out soon whether the
    /// peer is there.
    ///
    /// Returns `false` and does nothing if the peer does not support the ACK
    /// Frequency extension or the handshake is not complete.
    pub fn request_immediate_ack(&self) -> bool {
        let state = &mut *self.0.0.lock();
        let requested = state.transport.request_immediate_ack();
        state.wake_driver();
        requested
    }
}
