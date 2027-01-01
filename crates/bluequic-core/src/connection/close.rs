//! The end of a connection (RFC 9000 §10).

use alloc::vec::Vec;

use super::{Connection, ConnectionError, Event, ToEndpoint};
use crate::codec::VarInt;
use crate::crypto::EncryptionLevel;
use crate::error::{TransportError, TransportErrorCode};
use crate::frame::Frame;
use crate::recovery::Space;
use crate::time::Instant;

/// Longer reasons are cut.
const MAX_REASON: usize = 256;

/// What a CONNECTION_CLOSE frame says.
#[derive(Clone, Debug)]
pub(super) enum Reason {
    Transport(TransportError),
    Application { code: VarInt, reason: Vec<u8> },
}

impl Reason {
    /// The frame for a packet of this level.
    pub(super) fn frame(&self, level: EncryptionLevel) -> Frame<'_> {
        match self {
            Self::Transport(error) => Frame::ConnectionClose {
                code: error.code,
                frame_type: error.frame_type.unwrap_or(0),
                reason: cut(error.reason.as_bytes()),
            },
            Self::Application { code, reason } if level == EncryptionLevel::OneRtt => {
                Frame::ApplicationClose {
                    code: *code,
                    reason: cut(reason),
                }
            }
            // The state of the application is not for everyone to see (RFC
            // 9000 §10.2.3).
            Self::Application { .. } => Frame::ConnectionClose {
                code: TransportErrorCode::APPLICATION_ERROR,
                frame_type: 0,
                reason: &[],
            },
        }
    }
}

fn cut(reason: &[u8]) -> &[u8] {
    &reason[..reason.len().min(MAX_REASON)]
}

#[derive(Debug)]
pub(super) enum State {
    Active,
    /// This endpoint closed the connection and says so to the peer (§10.2.1).
    Closing {
        reason: Reason,
        /// Whether to send the frame, first or again.
        is_pending: bool,
        /// How many datagrams arrived since.
        received: u32,
        until: Instant,
    },
    /// The peer closed the connection: nothing more is sent (§10.2.2).
    Draining {
        until: Instant,
    },
    /// The endpoint knows that the connection is gone.
    Drained,
}

impl Connection {
    pub(super) fn close_locally(&mut self, now: Instant, code: VarInt, reason: &[u8]) {
        if self.is_closed() {
            return;
        }
        let reason = cut(reason).to_vec();
        self.log_closed_locally(code, &reason);
        self.start_closing(now, Reason::Application { code, reason });
    }

    /// Closes the connection because of an error.
    pub(super) fn fail(&mut self, now: Instant, error: TransportError) {
        if self.is_closed() {
            return;
        }
        let lost = ConnectionError::Transport(error.clone());
        self.log_closed(&lost);
        self.events.push_back(Event::Lost(lost));
        self.start_closing(now, Reason::Transport(error));
    }

    fn start_closing(&mut self, now: Instant, reason: Reason) {
        let is_first = self.control.id == 0;
        if self.side.is_client() && is_first && self.recovery.next_number(Space::Initial) == 0 {
            // The server does not know of the connection.
            self.drain();
            return;
        }
        self.stop_waiting();
        self.state = State::Closing {
            reason,
            is_pending: true,
            received: 0,
            until: now + self.largest_pto().saturating_mul(3),
        };
    }

    /// Notes that a datagram arrived while closing. The answers become rarer
    /// (RFC 9000 §10.2.1).
    pub(super) fn on_datagram_while_closing(&mut self) {
        if let State::Closing {
            is_pending,
            received,
            ..
        } = &mut self.state
        {
            *received = received.saturating_add(1);
            *is_pending |= received.is_power_of_two();
        }
    }

    /// The peer closed the connection.
    pub(super) fn on_close(&mut self, now: Instant, error: ConnectionError) {
        let until = match self.state {
            State::Active => {
                self.log_closed(&error);
                self.events.push_back(Event::Lost(error));
                now + self.largest_pto().saturating_mul(3)
            }
            State::Closing { until, .. } => until,
            State::Draining { .. } | State::Drained => return,
        };
        self.stop_waiting();
        self.state = State::Draining { until };
    }

    /// A stateless reset arrived (RFC 9000 §10.3.1).
    pub(super) fn on_reset(&mut self, now: Instant) {
        self.on_close(now, ConnectionError::Reset);
    }

    /// Ends the connection without telling the peer.
    pub(super) fn abandon(&mut self, error: ConnectionError) {
        if !self.is_closed() {
            self.log_closed(&error);
            self.events.push_back(Event::Lost(error));
        }
        self.drain();
    }

    /// Forgets the connection.
    pub(super) fn drain(&mut self) {
        if !matches!(self.state, State::Drained) {
            self.state = State::Drained;
            self.endpoint_events.push_back(ToEndpoint::Drained);
        }
    }
}
