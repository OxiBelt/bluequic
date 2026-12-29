//! The calls of the Receive Timestamps extension.

use super::{Connection, ConnectionEvent, ToConnection};
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::{Ack, ty};
use crate::receive_timestamps::ReceiveTimestamp;
use crate::recovery::Outcome;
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
            datagram.received_at = at;
        }
    }
}

impl Connection {
    /// The next packet of which the peer told when it arrived, see
    /// [`TransportConfig::receive_timestamps`](crate::TransportConfig::receive_timestamps).
    ///
    /// The last 1024 wait to be asked for; older ones are dropped.
    pub fn poll_receive_timestamp(&mut self) -> Option<ReceiveTimestamp> {
        self.receive_timestamps.poll()
    }

    /// Processes the timestamps that came with an ACK frame.
    pub(super) fn on_receive_timestamps(
        &mut self,
        now: Instant,
        ack: &Ack<'_>,
        outcome: &Outcome,
    ) -> Result<(), TransportError> {
        let config = self.config.receive_timestamps.as_ref();
        let Some(config) = config.filter(|config| config.max_per_ack > 0) else {
            return match &ack.timestamps {
                Some(_) => Err(TransportError::new(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    "receive timestamps without being asked",
                )
                .with_frame_type(ty::ACK_RECEIVE_TIMESTAMPS)),
                None => Ok(()),
            };
        };
        let reader = &mut self.receive_timestamps;
        reader.on_delivered(now, &outcome.delivered);
        let Some(timestamps) = &ack.timestamps else {
            return Ok(());
        };
        let result = reader.on_frame(timestamps, config);
        result.map_err(|error| error.with_frame_type(ty::ACK_RECEIVE_TIMESTAMPS))
    }
}
