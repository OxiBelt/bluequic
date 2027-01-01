//! Sending a message on a stream (RFC 9114 §4.1).

use alloc::vec::Vec;

use bluequic_core::{StreamId, WriteError};

use super::outbox::Outbox;
use crate::error::SendError;
use crate::frame::{put_frame, put_header, ty};
use crate::message::{Request, Response};
use crate::qlog;
use crate::transport::Transport;

/// What was sent of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No final header section.
    Start,
    /// The header section, and maybe content.
    Content,
    Trailers,
    /// The end, which may still wait in this state machine.
    Finished,
}

#[derive(Debug)]
pub(super) struct Send {
    phase: Phase,
    outbox: Outbox,
    /// The application waits for [`Event::Writable`](crate::Event::Writable).
    is_blocked: bool,
    /// The message has no content whatever the application says: it answers
    /// HEAD, or its status forbids it.
    no_content: bool,
    /// The stream is or becomes a tunnel, which has no trailers (RFC 9114
    /// §4.4).
    is_connect: bool,
    /// The transport knows the end, or takes nothing more.
    is_done: bool,
}

/// How much content to keep if the transport takes too little for a frame.
const MIN_FRAME: usize = 1024;

/// The most bytes that the header of a DATA frame takes: one for the type and
/// up to eight for the length.
const MAX_HEADER: u64 = 9;

impl Send {
    const fn new(phase: Phase) -> Self {
        Self {
            phase,
            outbox: Outbox::new(),
            is_blocked: false,
            no_content: false,
            is_connect: false,
            is_done: false,
        }
    }

    /// A request whose header section goes out at once.
    pub(super) fn request(request: &Request) -> Self {
        Self {
            is_connect: request.is_connect(),
            ..Self::new(Phase::Content)
        }
    }

    /// The response to a request that has not been received yet.
    pub(super) const fn response() -> Self {
        Self::new(Phase::Start)
    }

    /// A response on a push stream, which starts with a header.
    pub(super) fn push(header: Vec<u8>, is_head: bool) -> Self {
        let mut this = Self::new(Phase::Start);
        *this.outbox.bytes() = header;
        this.no_content = is_head;
        this
    }

    /// Whether a push can be promised now.
    pub(super) fn check_promise(&self) -> Result<(), SendError> {
        self.expect(self.phase != Phase::Finished && !self.is_connect)
    }

    /// Notes the request that this response answers.
    pub(super) fn on_request(&mut self, request: &Request) {
        self.is_connect = request.is_connect();
        self.no_content = request.method == "HEAD";
    }

    /// Notes an error of the transport.
    fn fail(&mut self, error: WriteError) -> SendError {
        match error {
            WriteError::Blocked => SendError::Blocked,
            WriteError::Stopped(code) => {
                self.is_done = true;
                SendError::Stopped(code.into())
            }
            WriteError::Closed => {
                self.is_done = true;
                SendError::Closed
            }
        }
    }

    pub(super) const fn is_connect(&self) -> bool {
        self.is_connect
    }

    pub(super) const fn is_done(&self) -> bool {
        self.is_done
    }

    /// Whether a response can be sent now.
    pub(super) fn check_response(&self) -> Result<(), SendError> {
        self.expect(self.phase == Phase::Start)
    }

    pub(super) fn on_response(&mut self, response: &Response) {
        if !response.is_interim() {
            self.phase = Phase::Content;
            self.no_content |= matches!(response.status, 204 | 304);
            self.is_connect &= (200..300).contains(&response.status);
        }
    }

    /// Whether trailers can be sent now.
    pub(super) fn check_trailers(&self) -> Result<(), SendError> {
        self.expect(self.phase == Phase::Content && !self.is_connect)
    }

    pub(super) const fn on_trailers(&mut self) {
        self.phase = Phase::Trailers;
    }

    fn expect(&self, condition: bool) -> Result<(), SendError> {
        match (condition, self.phase) {
            (true, _) => Ok(()),
            (false, Phase::Finished) => Err(SendError::Closed),
            (false, _) => Err(SendError::OutOfOrder),
        }
    }

    /// Sends a frame. What the transport does not take waits here.
    pub(super) fn send_frame(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        ty: u64,
        payload: &[u8],
    ) -> Result<(), SendError> {
        put_frame(self.outbox.bytes(), ty, payload);
        self.outbox
            .flush(quic, id)
            .map_err(|error| self.fail(error))
    }

    pub(super) fn send_data(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        data: &[u8],
    ) -> Result<usize, SendError> {
        self.expect(self.phase == Phase::Content && (!self.no_content || data.is_empty()))?;
        self.outbox
            .flush(quic, id)
            .map_err(|error| self.fail(error))?;
        if data.is_empty() {
            return Ok(0);
        }
        if !self.outbox.is_empty() {
            self.is_blocked = true;
            return Err(SendError::Blocked);
        }
        // The length of a frame is fixed before its content goes out, so it
        // is what the transport takes now. If that is next to nothing, a small
        // frame waits here, and the transport reports when it can go on.
        let writable = quic.writable(id).map_err(|error| self.fail(error))?;
        let room = usize::try_from(writable.saturating_sub(MAX_HEADER)).unwrap_or(usize::MAX);
        let len = data.len().min(room.max(MIN_FRAME));
        let mut header = Vec::new();
        put_header(&mut header, ty::DATA, len);
        qlog::data_created(quic, id, header.len(), len);
        let mut unsent = [header.as_slice(), &data[..len]];
        for part in &mut unsent {
            while !part.is_empty() {
                match quic.write(id, part) {
                    Ok(written) => *part = &part[written..],
                    Err(WriteError::Blocked) => break,
                    Err(error) => return Err(self.fail(error)),
                }
            }
            if !part.is_empty() {
                break;
            }
        }
        for part in unsent {
            self.outbox.bytes().extend_from_slice(part);
        }
        Ok(len)
    }

    /// Ends the message.
    pub(super) fn finish(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
    ) -> Result<(), SendError> {
        self.expect(matches!(self.phase, Phase::Content | Phase::Trailers))?;
        self.phase = Phase::Finished;
        self.go_on(quic, id)
    }

    /// Sends what waits, and the end after it.
    fn go_on(&mut self, quic: &mut dyn Transport, id: StreamId) -> Result<(), SendError> {
        self.outbox
            .flush(quic, id)
            .map_err(|error| self.fail(error))?;
        if self.outbox.is_empty() && self.phase == Phase::Finished && !self.is_done {
            quic.finish(id).map_err(|error| self.fail(error))?;
            self.is_done = true;
        }
        Ok(())
    }

    /// Goes on after the transport was blocked. Returns whether the
    /// application should do so too.
    pub(super) fn on_writable(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
    ) -> Result<bool, SendError> {
        self.go_on(quic, id)?;
        let is_open = self.outbox.is_empty() && self.phase != Phase::Finished;
        Ok(is_open && core::mem::take(&mut self.is_blocked))
    }
}
