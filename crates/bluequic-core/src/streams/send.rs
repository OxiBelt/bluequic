//! The sending part of a stream (RFC 9000 §3.1).

use core::fmt;
use core::ops::Range;

use super::send_buffer::SendBuffer;
use crate::codec::VarInt;
use crate::frame::Frame;
use crate::types::StreamId;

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
    /// Reset, by the application or because the peer asked for it. The bytes
    /// below `reliable_size` are still delivered. `pending` if the frame must be
    /// sent, first or again.
    Reset {
        error_code: VarInt,
        final_size: u64,
        reliable_size: u64,
        pending: bool,
        acked: bool,
    },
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
    /// Whether the stream takes turns with others of its priority.
    pub(super) incremental: bool,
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
            incremental: true,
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

    pub(super) const fn is_reset(&self) -> bool {
        matches!(self.state, State::Reset { .. })
    }

    /// Drops all data and prepares a RESET_STREAM frame. The error code of an
    /// earlier reset stays. Returns how many buffered bytes this frees, or
    /// `None` if that reset left nothing to deliver.
    pub(super) fn reset(&mut self, error_code: VarInt) -> Option<usize> {
        let first = match self.state {
            State::Reset {
                reliable_size: 0, ..
            } => return None,
            State::Reset { error_code, .. } => error_code,
            _ => error_code,
        };
        Some(self.set_reset(first, 0))
    }

    /// Drops the data from `reliable_size` on and prepares a RESET_STREAM_AT
    /// frame. Returns how many buffered bytes this frees.
    pub(super) fn reset_at(
        &mut self,
        error_code: VarInt,
        reliable_size: u64,
    ) -> Result<usize, ResetAtError> {
        let max = match self.state {
            State::Reset {
                reliable_size: 0, ..
            } => return Err(ResetAtError::Closed),
            State::Reset {
                error_code: first, ..
            } if first != error_code => return Err(ResetAtError::CodeChanged),
            State::Reset {
                reliable_size: earlier,
                ..
            } if earlier == reliable_size => return Ok(0),
            State::Reset { reliable_size, .. } => reliable_size,
            _ => self.data.end(),
        };
        if reliable_size > max {
            return Err(ResetAtError::InvalidSize);
        }
        Ok(self.set_reset(error_code, reliable_size))
    }

    fn set_reset(&mut self, error_code: VarInt, reliable_size: u64) -> usize {
        self.state = State::Reset {
            error_code,
            final_size: self.bytes_written(),
            reliable_size,
            pending: true,
            acked: false,
        };
        self.data.truncate(reliable_size)
    }

    /// How much was written, whatever became of it.
    pub(super) fn bytes_written(&self) -> u64 {
        match self.state {
            State::Reset { final_size, .. } => final_size,
            _ => self.data.end(),
        }
    }

    /// Processes STOP_SENDING. Returns whether it changes anything.
    pub(super) fn on_stop(&mut self, error_code: VarInt) -> bool {
        let is_gone = matches!(
            self.state,
            State::Reset {
                reliable_size: 0,
                ..
            }
        );
        let first = self.stopped.is_none() && !is_gone;
        if first {
            self.stopped = Some(error_code);
        }
        first
    }

    /// The frame that tells of the reset, if it should be sent, and its
    /// reliable size.
    pub(super) fn pending_reset(&self, id: StreamId) -> Option<(Frame<'static>, u64)> {
        let State::Reset {
            error_code,
            final_size,
            reliable_size,
            pending: true,
            ..
        } = self.state
        else {
            return None;
        };
        let frame = if reliable_size == 0 {
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            }
        } else {
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            }
        };
        Some((frame, reliable_size))
    }

    pub(super) fn on_reset_sent(&mut self) {
        if let State::Reset { pending, .. } = &mut self.state {
            *pending = false;
        }
    }

    /// Processes the acknowledgment of a frame with this reliable size. One
    /// that has a larger size than the last frame does not count
    /// (draft-ietf-quic-reliable-stream-reset §5.2).
    pub(super) fn on_reset_acked(&mut self, size: u64) {
        if let State::Reset {
            reliable_size,
            pending,
            acked,
            ..
        } = &mut self.state
            && *reliable_size == size
        {
            *pending = false;
            *acked = true;
        }
    }

    /// Has the frame sent again if the lost one with this reliable size was
    /// the last. Returns whether it was.
    pub(super) fn on_reset_lost(&mut self, size: u64) -> bool {
        if let State::Reset {
            reliable_size,
            pending,
            acked: false,
            ..
        } = &mut self.state
            && *reliable_size == size
        {
            *pending = true;
            return true;
        }
        false
    }

    /// Whether a STREAM frame should be sent.
    pub(super) fn has_pending_data(&self) -> bool {
        match self.state {
            State::Open | State::Reset { .. } => self.data.has_pending(),
            State::Finished { pending, .. } => pending || self.data.has_pending(),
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
        self.data.on_ack(range)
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

    /// Whether the peer acknowledged the end or the last reset, and all data
    /// before it.
    pub(super) fn is_delivered(&self) -> bool {
        let is_end_known = matches!(
            self.state,
            State::Finished { acked: true, .. } | State::Reset { acked: true, .. }
        );
        is_end_known && self.data.is_empty()
    }
}
