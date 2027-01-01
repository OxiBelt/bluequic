//! The receiving part of a stream (RFC 9000 §3.2).

use super::assembler::Assembler;
use crate::codec::VarInt;
use crate::error::{TransportError, TransportErrorCode};

/// Why a read from a stream returned no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Nothing can be read now. A [`StreamEvent::Readable`] follows once
    /// something can.
    ///
    /// [`StreamEvent::Readable`]: super::StreamEvent::Readable
    Blocked,
    /// The peer reset the stream with this application error code. The stream
    /// is gone after this error.
    Reset(VarInt),
    /// There is no such stream to read from: the end was read, reading was
    /// stopped, or the stream never existed.
    Closed,
}

/// What a frame changed for the flow control of the connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Received {
    /// Bytes that count toward the limit from now on.
    pub(super) consumed: u64,
    /// Bytes that no longer take up the window.
    pub(super) released: u64,
}

#[derive(Debug)]
pub(super) struct Recv {
    data: Assembler,
    /// The highest offset received.
    highest: u64,
    final_size: Option<u64>,
    /// The limit the peer has.
    max_data: u64,
    window: u64,
    reset: Option<VarInt>,
    /// Where the reset takes effect: the bytes below are delivered. The largest
    /// value without a reset.
    reliable_size: u64,
    /// Set by the application; what arrives is discarded.
    stopped: Option<VarInt>,
    pub(super) stop_pending: bool,
    pub(super) max_data_pending: bool,
    /// Whether the application waits for an event.
    waiting: bool,
    /// Whether it wants to know of a reset although it does not read.
    waiting_for_reset: bool,
}

impl Recv {
    pub(super) fn new(window: u64) -> Self {
        Self {
            data: Assembler::default(),
            highest: 0,
            final_size: None,
            max_data: window,
            window,
            reset: None,
            reliable_size: u64::MAX,
            stopped: None,
            stop_pending: false,
            max_data_pending: false,
            waiting: true,
            waiting_for_reset: false,
        }
    }

    /// Checks a STREAM or RESET_STREAM frame that ends at `end` against the
    /// final size and the limits, and accounts for it. `credit` is what the
    /// connection has left.
    fn advance(&mut self, end: u64, is_final: bool, credit: u64) -> Result<u64, TransportError> {
        let violates = match self.final_size {
            Some(size) => end > size || (is_final && end != size),
            None => is_final && end < self.highest,
        };
        if violates {
            return Err(TransportError::new(
                TransportErrorCode::FINAL_SIZE_ERROR,
                "stream data contradicts the final size",
            ));
        }
        let consumed = end.saturating_sub(self.highest);
        if end > self.max_data || consumed > credit {
            return Err(TransportError::new(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "stream data above the flow control limit",
            ));
        }
        if is_final {
            self.final_size = Some(end);
        }
        self.highest = self.highest.max(end);
        Ok(consumed)
    }

    /// The end of the bytes that were read or can still be read, as far as the
    /// peer said: these take up the window until they are read.
    fn held_end(&self) -> u64 {
        self.highest.min(self.reliable_size).max(self.data.offset())
    }

    /// Processes a STREAM frame.
    pub(super) fn on_data(
        &mut self,
        offset: u64,
        data: &[u8],
        fin: bool,
        credit: u64,
    ) -> Result<Received, TransportError> {
        // The parser checked the sum.
        let end = offset + data.len() as u64;
        let consumed = self.advance(end, fin, credit)?;
        if self.stopped.is_some() {
            let released = consumed;
            return Ok(Received { consumed, released });
        }
        // What a reset does not promise was released with it.
        let len = self.reliable_size.saturating_sub(offset);
        let len = usize::try_from(len).map_or(data.len(), |len| len.min(data.len()));
        self.data.insert(offset, &data[..len]).map_err(|_| {
            TransportError::new(
                TransportErrorCode::INTERNAL_ERROR,
                "too many gaps in stream data",
            )
        })?;
        Ok(Received {
            consumed,
            released: 0,
        })
    }

    /// Processes a RESET_STREAM frame, whose reliable size is zero, or a
    /// RESET_STREAM_AT frame.
    pub(super) fn on_reset(
        &mut self,
        error_code: VarInt,
        final_size: u64,
        reliable_size: u64,
        credit: u64,
    ) -> Result<Received, TransportError> {
        // "Data Recvd": the application gets the data, which it has in full.
        // A complete prefix is not enough, because the FIN bit was missing.
        let has_all = self.reset.is_none() && self.is_received();
        let consumed = self.advance(final_size, true, credit)?;
        if self.reset.is_some_and(|first| first != error_code) {
            return Err(TransportError::new(
                TransportErrorCode::STREAM_STATE_ERROR,
                "the error code of a reset changed",
            ));
        }
        if self.stopped.is_some() {
            let released = consumed;
            return Ok(Received { consumed, released });
        }
        if has_all {
            return Ok(Received::default());
        }
        let held = self.held_end();
        self.reset = Some(error_code);
        // Frames may arrive out of order; the smallest size counts.
        self.reliable_size = self.reliable_size.min(reliable_size);
        self.data.truncate(self.reliable_size);
        let released = held - self.held_end();
        Ok(Received { consumed, released })
    }

    /// The error code of a reset, once everything before it was read.
    fn effective_reset(&self) -> Option<VarInt> {
        self.reset
            .filter(|_| self.data.offset() >= self.reliable_size)
    }

    /// Reads data in order. `Ok(0)` for a buffer with room is the end of the
    /// stream. Without room, it asks for an event if a reset takes effect.
    pub(super) fn read(&mut self, out: &mut [u8]) -> Result<usize, ReadError> {
        if let Some(error_code) = self.effective_reset() {
            return Err(ReadError::Reset(error_code));
        }
        self.waiting_for_reset = out.is_empty();
        let len = self.data.read(out);
        if len > 0 {
            // A quarter of the window at a time, to keep the frames few.
            let max_data = self.data.offset().saturating_add(self.window);
            if self.final_size.is_none() && max_data - self.max_data >= self.window.div_ceil(4) {
                self.max_data = max_data.min(VarInt::MAX.into_u64());
                self.max_data_pending = true;
            }
        } else if !out.is_empty() && self.final_size != Some(self.data.offset()) {
            self.waiting = true;
            return Err(ReadError::Blocked);
        }
        Ok(len)
    }

    /// Discards what the stream holds and what will arrive. Returns how many
    /// bytes this releases, or `None` if reading was stopped before.
    pub(super) fn stop(&mut self, error_code: VarInt) -> Option<u64> {
        if self.stopped.is_some() {
            return None;
        }
        self.stopped = Some(error_code);
        self.max_data_pending = false;
        self.stop_pending = !self.is_received();
        let released = self.held_end() - self.data.offset();
        self.data = Assembler::default();
        Some(released)
    }

    pub(super) fn stopped(&self) -> Option<VarInt> {
        self.stopped
    }

    pub(super) fn max_data(&self) -> u64 {
        self.max_data
    }

    /// How far the application has read.
    pub(super) fn offset(&self) -> u64 {
        self.data.offset()
    }

    /// Whether the peer may still need a higher limit.
    pub(super) fn needs_limit(&self) -> bool {
        self.final_size.is_none() && self.stopped.is_none()
    }

    /// Whether the peer has nothing more to send that matters: all data up to
    /// the end or the reset arrived.
    fn is_received(&self) -> bool {
        self.final_size
            .is_some_and(|size| self.data.is_complete_to(size.min(self.reliable_size)))
    }

    /// Whether a stopped stream has no use any more: with the final size, all
    /// flow control is accounted for.
    pub(super) fn is_discarded(&self) -> bool {
        self.stopped.is_some() && self.final_size.is_some()
    }

    /// Whether the waiting application can now go on. It stops waiting then.
    pub(super) fn wake(&mut self) -> bool {
        let ready = self.stopped.is_none()
            && (self.effective_reset().is_some()
                || self.data.readable() > 0
                || self.final_size == Some(self.data.offset()));
        let is_reset = self.effective_reset().is_some();
        let is_awaited = self.waiting || (is_reset && self.waiting_for_reset);
        if ready && is_awaited {
            self.waiting = false;
            // Data does not answer a wait for a reset.
            self.waiting_for_reset &= !is_reset;
            return true;
        }
        false
    }
}
