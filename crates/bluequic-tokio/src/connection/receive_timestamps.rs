//! The calls of the Receive Timestamps extension.

use bluequic_core::ReceiveTimestamp;

use super::Connection;
use crate::error::ConnectionError;

impl Connection {
    /// Waits until the peer tells when it received packets, and returns all
    /// that it told since the last call, at least one.
    ///
    /// The peer does so only if [`TransportConfig::receive_timestamps`] asks
    /// for it and the peer supports the extension; otherwise this waits until
    /// the connection ends. The last 1024 timestamps are kept, so an
    /// application that wants all of them calls this again soon. If several
    /// tasks wait, each timestamp goes to one of them. Cancel safe.
    ///
    /// The time of sending counts from a moment that all connections of the
    /// endpoint share, the time of receipt from one that the peer chose.
    ///
    /// [`TransportConfig::receive_timestamps`]: bluequic_core::TransportConfig::receive_timestamps
    pub async fn receive_timestamps(&self) -> Result<Vec<ReceiveTimestamp>, ConnectionError> {
        self.0
            .0
            .wait(&self.0.0.timestamps, |state| {
                let next = || state.transport.poll_receive_timestamp();
                let timestamps: Vec<_> = std::iter::from_fn(next).collect();
                (!timestamps.is_empty()).then_some(timestamps)
            })
            .await
    }
}
