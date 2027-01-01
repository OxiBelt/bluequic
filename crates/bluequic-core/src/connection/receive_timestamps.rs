//! The calls of the Receive Timestamps extension.

use super::{Connection, ConnectionEvent, ToConnection};
use crate::receive_timestamps::ReceiveTimestamp;
use crate::time::Instant;

impl ConnectionEvent {
    /// Tells when a datagram arrived, if the I/O layer knows it better than by
    /// the `now` of [`Endpoint::handle_datagram`](crate::Endpoint::handle_datagram),
    /// for example from the kernel.
    ///
    /// This only goes into the receive timestamps for the peer. Timers and
    /// the delay that acknowledgments report count from `now` as before (RFC
    /// 9000 §13.2.5). The times of datagrams may be in any order. A time after
    /// `now` counts as `now`. An event without a datagram ignores it.
    pub fn set_received_at(&mut self, at: Instant) {
        if let ToConnection::Datagram(datagram) = &mut self.0 {
            datagram.received_at = Some(at);
        }
    }
}

impl Connection {
    /// The next packet of which the peer told when it arrived, see
    /// [`TransportConfig::receive_timestamps`](crate::TransportConfig::receive_timestamps).
    ///
    /// The last 1024 wait to be asked for; older ones are dropped.
    pub fn poll_receive_timestamp(&mut self) -> Option<ReceiveTimestamp> {
        self.receive_timestamps.pop_front()
    }
}
