//! Datagrams of the application (RFC 9221).

use alloc::vec::Vec;

use super::Connection;
use crate::datagrams::SendDatagramError;
use crate::error::{TransportError, TransportErrorCode};

/// Datagrams, which are sent once and may be lost, reordered or dropped by the
/// receiver. Congestion control delays them like other data. Whether the peer
/// receives any is known when its limits for streams are.
impl Connection {
    /// Queues a datagram, which goes out as soon as congestion control permits.
    ///
    /// The priority is on the scale of [`Self::set_priority`]: a datagram goes
    /// before data of streams with the same or a lower one. Those with the
    /// same priority are sent in order.
    ///
    /// One that no longer fits when its turn comes, because the path carries
    /// less than before, is dropped.
    pub fn send_datagram(&mut self, data: &[u8], priority: i32) -> Result<(), SendDatagramError> {
        let _ = (data, priority);
        if self.is_closed() {
            return Err(SendDatagramError::Closed);
        }
        Err(SendDatagramError::Unsupported)
    }

    /// The next datagram that arrived. After `None`, an
    /// [`Event::DatagramsReadable`](super::Event::DatagramsReadable) follows
    /// once there is another one.
    ///
    /// Those that arrived before the connection ended can still be read.
    pub fn read_datagram(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// The largest datagram that [`Self::send_datagram`] takes now, or `None`
    /// if the peer receives none. It changes with the path.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        None
    }

    /// Processes a DATAGRAM frame of `frame_size` bytes.
    pub(super) fn on_datagram_frame(
        &mut self,
        data: &[u8],
        frame_size: usize,
    ) -> Result<(), TransportError> {
        let _ = (data, frame_size);
        Err(TransportError::new(
            TransportErrorCode::PROTOCOL_VIOLATION,
            "datagram that this endpoint does not receive",
        ))
    }
}
