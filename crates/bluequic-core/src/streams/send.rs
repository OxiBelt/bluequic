//! The sending part of a stream (RFC 9000 §3.1).

use core::fmt;
use core::ops::Range;

use super::send_buffer::SendBuffer;
use crate::codec::VarInt;

/// Why a stream did not take data or its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Flow control or the buffer limit permits nothing now. A
    /// [`StreamEvent::Writable`] follows once something can be written.
    ///
    /// [`StreamEvent::Writable`]: super::StreamEvent::Writable
    Blocked,
    /// The peer asked to stop sending, with this application error code.
    Stopped(VarInt),
    /// There is no such stream to write to: it was finished or reset, or
    /// never existed.
    Closed,
}

/// Why a stream was not reset with a part to deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResetAtError {
    /// The peer does not know such resets, or its transport parameters are not
    /// known yet.
    Unsupported,
    /// The part is larger than what was written, or than an earlier reset
    /// said.
    InvalidSize,
    /// An earlier reset had another error code.
    CodeChanged,
    /// There is no such stream to reset: it was delivered, reset without a
    /// part to deliver, or never existed.
    Closed,
}

impl fmt::Display for ResetAtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "the peer does not support resets with partial delivery",
            Self::InvalidSize => "the part to deliver is larger than it can be",
            Self::CodeChanged => "the error code of a reset cannot change",
            Self::Closed => "the stream is closed",
        })
    }
}

impl core::error::Error for ResetAtError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The application may write ("Ready" and "Send").
    Open,
    /// The end is known. `pending` if it must be sent, first or again.
    Finished { pending: bool, acked: bool },
    /// Reset, by the application or because the peer asked for it.
    Reset { error_code: VarInt, pending: bool },
}

#[derive(Debug)]
pub(super) struct Send {
    pub(super) data: SendBuffer,
    state: State,
    /// The limit from the peer.
    max_data: u64,
    /// The limit that the last STREAM_DATA_BLOCKED reported.
    blocked_at: Option<u64>,
    pub(super) blocked_pending: bool,
    stopped: Option<VarInt>,
    /// Whether the application waits for the peer to raise the limit.
    pub(super) waiting: bool,
    pub(super) priority: i32,
    /// The place in the schedule, if the stream is in it.
    pub(super) turn: Option<u64>,
}

impl Send {
    pub(super) fn new(max_data: u64) -> Self {
        Self {
            data: SendBuffer::default(),
            state: State::Open,
            max_data,
            blocked_at: None,
            blocked_pending: false,
            stopped: None,
            waiting: false,
            priority: 0,
            turn: None,
        }
    }

    /// Whether the application may write or finish.
    pub(super) fn check_open(&self) -> Result<(), WriteError> {
        match (self.stopped, self.state) {
            (Some(error_code), _) => Err(WriteError::Stopped(error_code)),
            (None, State::Open) => Ok(()),
            (None, _) => Err(WriteError::Closed),
        }
    }

    /// How many bytes the peer's limit leaves.
    pub(super) fn credit(&self) -> u64 {
        self.max_data.saturating_sub(self.data.end())
    }

    /// Notes that the limit stops the application, and returns whether to
    /// tell the peer.
    pub(super) fn block(&mut self) -> bool {
        self.waiting = true;
        let new = self.blocked_at != Some(self.max_data);
        self.blocked_at = Some(self.max_data);
        self.blocked_pending |= new;
        new
    }

    /// The limit to report in a STREAM_DATA_BLOCKED frame, if the stream is
    /// still blocked.
    pub(super) fn blocked_limit(&self) -> Option<u64> {
        (self.state == State::Open && self.waiting && self.credit() == 0).then_some(self.max_data)
    }

    /// Processes MAX_STREAM_DATA. Returns whether the application can go on.
    pub(super) fn on_max_data(&mut self, max: u64) -> bool {
        self.max_data = self.max_data.max(max);
        self.credit() > 0 && self.check_open().is_ok() && core::mem::take(&mut self.waiting)
    }

    pub(super) fn finish(&mut self) {
        self.state = State::Finished {
            pending: true,
            acked: false,
        };
    }

    /// Drops all data and prepares a RESET_STREAM frame. Returns how many
    /// buffered bytes this frees, or `None` if the stream was reset before.
    pub(super) fn reset(&mut self, error_code: VarInt) -> Option<usize> {
        if self.is_reset() {
            return None;
        }
        self.state = State::Reset {
            error_code,
            pending: true,
        };
        Some(self.data.clear())
    }

    /// Processes STOP_SENDING. Returns whether it is the first one.
    pub(super) fn on_stop(&mut self, error_code: VarInt) -> bool {
        let first = self.stopped.is_none() && !self.is_reset();
        if first {
            self.stopped = Some(error_code);
        }
        first
    }

    /// The error code and final size of the RESET_STREAM frame to send.
    pub(super) fn pending_reset(&self) -> Option<(VarInt, u64)> {
        match self.state {
            State::Reset {
                error_code,
                pending: true,
            } => Some((error_code, self.data.end())),
            _ => None,
        }
    }

    pub(super) const fn is_reset(&self) -> bool {
        matches!(self.state, State::Reset { .. })
    }

    pub(super) fn set_reset_pending(&mut self, value: bool) {
        if let State::Reset { pending, .. } = &mut self.state {
            *pending = value;
        }
    }

    /// Whether a STREAM frame should be sent.
    pub(super) fn has_pending_data(&self) -> bool {
        match self.state {
            State::Open => self.data.has_pending(),
            State::Finished { pending, .. } => pending || self.data.has_pending(),
            State::Reset { .. } => false,
        }
    }

    /// Takes at most `max` bytes for a STREAM frame, and whether it has the
    /// FIN bit.
    pub(super) fn take_pending(&mut self, max: usize) -> (Range<u64>, bool) {
        let range = self.data.take_pending(max);
        let mut fin = false;
        if let State::Finished { pending, .. } = &mut self.state
            && range.end == self.data.end()
        {
            *pending = false;
            fin = true;
        }
        (range, fin)
    }

    /// Processes the acknowledgment of a STREAM frame. Returns the number of
    /// bytes freed.
    pub(super) fn on_ack(&mut self, range: Range<u64>, fin: bool) -> usize {
        if let State::Finished { acked, pending } = &mut self.state
            && fin
        {
            *acked = true;
            *pending = false;
        }
        match self.state {
            State::Reset { .. } => 0,
            _ => self.data.on_ack(range),
        }
    }

    /// Prepares what a lost STREAM frame carried for sending again.
    pub(super) fn on_loss(&mut self, range: Range<u64>, fin: bool) {
        if let State::Finished {
            acked: false,
            pending,
        } = &mut self.state
        {
            *pending |= fin;
        }
        self.data.on_loss(range);
    }

    /// Whether the peer acknowledged all data and the end.
    pub(super) fn is_delivered(&self) -> bool {
        matches!(self.state, State::Finished { acked: true, .. }) && self.data.is_empty()
    }
}
