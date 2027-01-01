//! The state machine of an HTTP/3 connection.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use bluequic_core::{Dir, Side, StreamEvent, StreamId, VarInt};

use crate::config::Config;
use crate::error::{Error, ErrorCode, ReceiveError, SendError};
use crate::event::{Event, PushId, Received};
use crate::fields::{Field, Fields, LINE_OVERHEAD};
use crate::frame::{put_frame, put_integer_frame, ty};
use crate::message::{Request, Response, check_trailers};
use crate::priority::Priority;
use crate::qlog::{self, Cause, Element};
use crate::qpack::{Decoder, Encoder};
use crate::settings::Settings;
use crate::transport::Transport;

mod incoming;
mod outbox;
mod priorities;
mod push;
mod recv;
mod send;
mod shutdown;

use incoming::Incoming;
use outbox::Critical;
use push::Pushes;
use recv::{Failure, Part, Recv, Role};
use send::Send;

/// One side of an HTTP/3 connection.
///
/// It works on the streams of a QUIC connection, which the caller passes to
/// each call as a [`Transport`]. Always pass the same one.
///
/// # Order of use
///
/// 1. [`start`](Self::start) once, as soon as the QUIC connection exists. A
///    client need not wait for the handshake.
/// 2. [`handle_event`](Self::handle_event) for every
///    [`StreamEvent`] of the QUIC connection.
/// 3. After every call, [`poll`](Self::poll) until it returns `None`. After
///    [`Event::Failed`] close the QUIC connection.
///
/// If the server refuses 0-RTT, the QUIC connection forgets all streams. Start
/// again with a new `Connection` then.
///
/// # Messages
///
/// A client sends a request with [`send_request`](Self::send_request), then
/// its content and trailers if it has any, and always
/// [`finish`](Self::finish). A server learns of the stream by
/// [`Event::Incoming`], receives the request and sends a response in the same
/// way. Both use [`receive`](Self::receive) until it returns
/// [`Received::End`] or an error, or [`stop`](Self::stop) receiving.
#[derive(Debug)]
pub struct Connection {
    side: Side,
    config: Config,
    peer_settings: Option<Settings>,
    encoder: Encoder,
    decoder: Decoder,
    /// The streams this side opens: control, and those of the QPACK encoder
    /// and decoder.
    control: Critical,
    encoder_stream: Critical,
    decoder_stream: Critical,
    /// The unidirectional streams of the peer.
    incoming: BTreeMap<StreamId, Incoming>,
    has_control: bool,
    has_encoder_stream: bool,
    has_decoder_stream: bool,
    /// The streams that carry messages.
    streams: BTreeMap<StreamId, Stream>,
    /// The lowest ID that the last GOAWAY of each side excludes.
    sent_goaway: Option<VarInt>,
    received_goaway: Option<VarInt>,
    /// Priorities of request streams that the client has not opened yet.
    early_priorities: BTreeMap<StreamId, Priority>,
    /// The next request stream that this server has not seen.
    next_request: u64,
    pushes: Pushes,
    events: VecDeque<Event>,
    has_failed: bool,
}

/// A stream that carries messages.
#[derive(Debug, Default)]
struct Stream {
    /// `None` when nothing more is received.
    recv: Option<Recv>,
    /// `None` when nothing more is sent.
    send: Option<Send>,
    /// The priority of the response.
    priority: Priority,
    /// The client sent a PRIORITY_UPDATE frame, or the application chose the
    /// priority, which overrides the header field of the request.
    has_update: bool,
    /// The push whose response the stream carries.
    push_id: Option<PushId>,
    /// A GOAWAY of the server excluded the request, and the application does
    /// not know yet.
    is_rejected: bool,
}

/// Streams that the connection depends on go before all messages, whose
/// priorities are at most 7.
const CRITICAL_PRIORITY: i32 = 8;

impl Connection {
    /// The state of a new connection. Nothing is sent until
    /// [`start`](Self::start).
    pub fn new(side: Side, config: Config) -> Self {
        let mut control = Critical::new(crate::frame::stream_ty::CONTROL);
        let settings = config.settings().encode();
        put_frame(control.pending(), ty::SETTINGS, &settings);
        if let Some(n) = config.grease {
            let ty = crate::config::reserved(n).into_u64();
            put_frame(control.pending(), ty, &n.to_be_bytes()[..n as usize % 4]);
        }
        let mut this = Self {
            side,
            peer_settings: None,
            encoder: Encoder::new(config.qpack_encoder_capacity),
            decoder: Decoder::new(
                config.qpack_max_table_capacity,
                config.qpack_blocked_streams,
            ),
            control,
            encoder_stream: Critical::new(crate::frame::stream_ty::QPACK_ENCODER),
            decoder_stream: Critical::new(crate::frame::stream_ty::QPACK_DECODER),
            incoming: BTreeMap::new(),
            has_control: false,
            has_encoder_stream: false,
            has_decoder_stream: false,
            streams: BTreeMap::new(),
            sent_goaway: None,
            received_goaway: None,
            early_priorities: BTreeMap::new(),
            next_request: 0,
            pushes: Pushes::default(),
            events: VecDeque::new(),
            has_failed: false,
            config,
        };
        if side.is_client()
            && let Some(max) = this.config.max_push_id
        {
            this.pushes.permit(max);
            put_integer_frame(this.control.pending(), ty::MAX_PUSH_ID, max.0);
        }
        if let Some(settings) = &this.config.remembered_settings {
            this.encoder.set_peer_limits(
                settings.qpack_max_table_capacity.into(),
                settings.qpack_blocked_streams.into(),
            );
            let instructions = this.encoder.take_output();
            this.encoder_stream.pending().extend(instructions);
        }
        this
    }

    /// Opens the streams that every connection has and sends the settings.
    /// Also takes the streams that the peer opened before.
    pub fn start(&mut self, quic: &mut dyn Transport) {
        qlog::parameters_set(quic, true, &self.config.settings());
        if let Some(settings) = &self.config.remembered_settings {
            qlog::parameters_restored(quic, settings);
        }
        self.open_critical(quic);
        self.accept_unidirectional(quic);
        self.accept_requests(quic);
    }

    /// Processes what happened to a stream of the QUIC connection.
    pub fn handle_event(&mut self, quic: &mut dyn Transport, event: StreamEvent) {
        if self.has_failed {
            return;
        }
        match event {
            StreamEvent::Opened { dir: Dir::Uni } => self.accept_unidirectional(quic),
            StreamEvent::Opened { dir: Dir::Bidi } => self.accept_requests(quic),
            StreamEvent::Readable { id } => {
                if self.incoming.contains_key(&id) {
                    self.read_incoming(quic, id);
                } else if self.streams.contains_key(&id) {
                    self.events.push_back(Event::Readable { id });
                }
            }
            StreamEvent::Writable { id } => self.on_writable(quic, id),
            StreamEvent::Finished { id } => self.events.push_back(Event::Finished { id }),
            StreamEvent::Stopped { id, error_code } => {
                if self.is_critical(id) {
                    self.fail(Error::new(
                        ErrorCode::CLOSED_CRITICAL_STREAM,
                        "the peer stopped a stream that the connection needs",
                    ));
                } else if let Some(stream) = self.streams.get_mut(&id) {
                    stream.send = None;
                    self.forget_if_done(id);
                    let code = error_code.into();
                    self.events.push_back(Event::Stopped { id, code });
                }
            }
            StreamEvent::Available { dir: Dir::Uni } => {
                self.open_critical(quic);
                self.on_available();
            }
            StreamEvent::Available { dir: Dir::Bidi } => self.events.push_back(Event::Available),
            _ => {}
        }
    }

    /// The next event.
    pub fn poll(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The settings of the peer, once they have arrived.
    ///
    /// A client that wants to resume with 0-RTT keeps them with the session
    /// ticket.
    pub fn peer_settings(&self) -> Option<&Settings> {
        self.peer_settings.as_ref()
    }

    /// Whether no message is on its way: every request that was opened was
    /// answered or given up, and the application received all of it. A push
    /// counts from when its stream opens.
    pub fn is_idle(&self) -> bool {
        self.streams.is_empty()
    }

    /// Notes an error that ends the connection.
    fn fail(&mut self, error: Error) {
        if !self.has_failed {
            self.has_failed = true;
            self.streams.clear();
            self.incoming.clear();
            self.events.push_back(Event::Failed(error));
        }
    }

    fn is_critical(&self, id: StreamId) -> bool {
        [&self.control, &self.encoder_stream, &self.decoder_stream]
            .iter()
            .any(|stream| stream.id() == Some(id))
    }

    fn forget_if_done(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get(&id)
            && stream.recv.is_none()
            && stream.send.is_none()
            && !stream.is_rejected
        {
            let push_id = stream.push_id;
            self.streams.remove(&id);
            if let Some(push_id) = push_id {
                self.on_push_over(push_id);
            }
        }
    }

    /// Opens the streams that are missing, as far as the peer permits, and
    /// sends what waits for them.
    fn open_critical(&mut self, quic: &mut dyn Transport) {
        for stream in [
            &mut self.control,
            &mut self.encoder_stream,
            &mut self.decoder_stream,
        ] {
            if !stream.open(quic, CRITICAL_PRIORITY) {
                break;
            }
            stream.flush(quic);
        }
    }

    fn on_writable(&mut self, quic: &mut dyn Transport, id: StreamId) {
        for critical in [
            &mut self.control,
            &mut self.encoder_stream,
            &mut self.decoder_stream,
        ] {
            if critical.id() == Some(id) {
                critical.flush(quic);
                return;
            }
        }
        if let Some(stream) = self.streams.get_mut(&id)
            && let Some(send) = &mut stream.send
        {
            match send.on_writable(quic, id) {
                Ok(true) => self.events.push_back(Event::Writable { id }),
                Ok(false) => {}
                // The peer stopped it. The event for that is on its way, and
                // needs the stream.
                Err(_) => return,
            }
            self.forget_if_sent(id);
        }
    }

    /// Sends what the QPACK decoder tells the encoder of the peer.
    fn flush_decoder(&mut self, quic: &mut dyn Transport) {
        /// A peer that gives no flow control for the decoder stream and makes
        /// it grow is up to no good (RFC 9204 §7.3).
        const LIMIT: usize = 64 << 10;
        let output = self.decoder.take_output();
        if output.is_empty() {
            return;
        }
        self.decoder_stream.pending().extend(output);
        self.decoder_stream.flush(quic);
        if self.decoder_stream.pending().len() > LIMIT {
            self.fail(Error::new(
                ErrorCode::EXCESSIVE_LOAD,
                "the QPACK decoder stream is blocked",
            ));
        }
    }

    /// Takes the request streams that the client opened.
    fn accept_requests(&mut self, quic: &mut dyn Transport) {
        while let Some(id) = quic.accept(Dir::Bidi) {
            if self.has_failed {
                return;
            }
            if self.side.is_client() {
                self.fail(Error::new(
                    ErrorCode::STREAM_CREATION_ERROR,
                    "the server opened a bidirectional stream",
                ));
                return;
            }
            let limit = self.sent_goaway.map(u64::from);
            if limit.is_some_and(|limit| id.into_u64() >= limit) {
                // RFC 9114 §5.2.
                self.decoder.cancel(id);
                let code = ErrorCode::REQUEST_REJECTED.into();
                let _ = (quic.stop(id, code), quic.reset(id, code));
                self.flush_decoder(quic);
                continue;
            }
            self.next_request = id.into_u64() + 4;
            let update = self.early_priorities.remove(&id);
            let stream = Stream {
                recv: Some(Recv::new(Role::Request)),
                send: Some(Send::response()),
                priority: update.unwrap_or_default(),
                has_update: update.is_some(),
                ..Stream::default()
            };
            qlog::request_stream(quic, id, false);
            if let Some(priority) = update {
                qlog::priority_updated(quic, Element::Stream(id), None, priority, Cause::Client);
            }
            stream.schedule(quic, id);
            self.streams.insert(id, stream);
            self.events.push_back(Event::Incoming { id });
        }
    }

    /// Receives the next part of the message on a stream. Content goes to
    /// `out`.
    ///
    /// Each part comes once: the header section, content in pieces of any
    /// size, the trailer section if there is one, and [`Received::End`].
    /// After the end or an error other than [`ReceiveError::Blocked`] there is
    /// nothing more to receive.
    pub fn receive(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        out: &mut [u8],
    ) -> Result<Received, ReceiveError> {
        let result = match self.receive_part(quic, id, out)? {
            Ok(received) => {
                self.on_received(quic, id, &received);
                Ok(received)
            }
            Err(Failure::Blocked) => Err(ReceiveError::Blocked),
            Err(Failure::Connection(error)) => {
                self.fail(error);
                Err(ReceiveError::Closed)
            }
            Err(failure) => Err(self.give_up(quic, id, failure)),
        };
        self.flush_decoder(quic);
        result
    }

    fn receive_part(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        out: &mut [u8],
    ) -> Result<Result<Received, Failure>, ReceiveError> {
        let max_size = self.config.max_field_section_size as usize;
        loop {
            let stream = self.streams.get_mut(&id).ok_or(ReceiveError::Closed)?;
            if stream.is_rejected {
                self.streams.remove(&id);
                return Err(ReceiveError::Rejected);
            }
            let recv = stream.recv.as_mut().ok_or(ReceiveError::Closed)?;
            let part = recv.receive(quic, id, &mut self.decoder, max_size, out);
            let (push_id, request) = match part {
                Ok(Part::Message(received)) => return Ok(Ok(received)),
                Ok(Part::Promise(push_id, request)) => (push_id, request),
                Err(failure) => return Ok(Err(failure)),
            };
            match self.on_promise(quic, push_id, request) {
                Ok(Some(promise)) => return Ok(Ok(promise)),
                // The push is of no interest any more.
                Ok(None) => {}
                Err(error) => return Ok(Err(Failure::Connection(error))),
            }
        }
    }

    fn on_received(&mut self, quic: &mut dyn Transport, id: StreamId, received: &Received) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        match received {
            Received::Request(request) => {
                if let Some(send) = &mut stream.send {
                    send.on_request(request);
                }
                if !stream.has_update {
                    stream.priority = Priority::from_fields(&request.fields);
                    let element = Element::Stream(id);
                    let cause = Cause::of_request(&request.fields, Cause::Client);
                    qlog::priority_updated(quic, element, None, stream.priority, cause);
                }
                stream.schedule(quic, id);
            }
            Received::End => {
                stream.recv = None;
                if let Some(push_id) = stream.push_id {
                    qlog::push_resolved(quic, push_id, true);
                }
                self.forget_if_done(id);
            }
            _ => {}
        }
    }

    /// Ends a stream whose message cannot be received.
    fn give_up(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        failure: Failure,
    ) -> ReceiveError {
        // Whether to stop receiving, and to end the other direction too.
        let (stop, reset, error) = match failure {
            Failure::Reset(code)
                if self.side.is_client()
                    && id.dir() == Dir::Bidi
                    && ErrorCode::REQUEST_REJECTED == code.into() =>
            {
                let code = ErrorCode::REQUEST_CANCELLED;
                (None, Some(code), ReceiveError::Rejected)
            }
            Failure::Reset(code) => (None, None, ReceiveError::Reset(code.into())),
            Failure::Malformed(reason, code) => {
                (Some(code), Some(code), ReceiveError::Malformed(reason))
            }
            Failure::TooLarge if self.side.is_client() => {
                let code = ErrorCode::REQUEST_CANCELLED;
                (Some(code), Some(code), ReceiveError::TooLarge)
            }
            // The server can still answer (RFC 9114 §4.1, §4.2.2).
            Failure::TooLarge => (Some(ErrorCode::NO_ERROR), None, ReceiveError::TooLarge),
            Failure::Closed | Failure::Blocked | Failure::Connection(_) => {
                (None, None, ReceiveError::Closed)
            }
        };
        self.decoder.cancel(id);
        if let Some(code) = stop {
            // It may have ended already.
            let _ = quic.stop(id, code.into());
        }
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.recv = None;
            if let Some(code) = reset
                && stream.send.take().is_some()
            {
                let _ = quic.reset(id, code.into());
            }
        }
        self.forget_if_done(id);
        error
    }

    /// Stops receiving on a stream. What the peer sent is discarded, and it is
    /// asked to send no more.
    ///
    /// A client that no longer wants a response uses
    /// [`ErrorCode::REQUEST_CANCELLED`], and [`reset`](Self::reset) too if it
    /// has not finished the request. A server that can answer without the rest
    /// of the request uses [`ErrorCode::NO_ERROR`] (RFC 9114 §4.1).
    pub fn stop(&mut self, quic: &mut dyn Transport, id: StreamId, code: ErrorCode) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        stream.is_rejected = false;
        if stream.recv.take().is_some() {
            self.decoder.cancel(id);
            // Everything may have arrived already.
            let _ = quic.stop(id, code.into());
            if let Some(push_id) = stream.push_id {
                qlog::push_resolved(quic, push_id, false);
            }
        }
        self.forget_if_done(id);
        self.flush_decoder(quic);
    }

    /// Ends what this side sends on a stream at once. The peer may not get
    /// what was sent before.
    ///
    /// A server uses [`ErrorCode::REQUEST_REJECTED`] only if it did not
    /// process the request at all, because the client may send it again then
    /// (RFC 9114 §4.1.1).
    pub fn reset(&mut self, quic: &mut dyn Transport, id: StreamId, code: ErrorCode) {
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.send.take().is_some()
        {
            let _ = quic.reset(id, code.into());
            self.forget_if_done(id);
        }
    }

    /// Opens a stream and sends the header section of a request. Then send the
    /// content, if there is any, and [`finish`](Self::finish).
    ///
    /// Only a client can send requests. After [`SendError::Blocked`] an
    /// [`Event::Available`] tells when to try again.
    pub fn send_request(
        &mut self,
        quic: &mut dyn Transport,
        request: &Request,
    ) -> Result<StreamId, SendError> {
        if self.has_failed {
            return Err(SendError::Closed);
        }
        if self.side.is_server() {
            return Err(SendError::OutOfOrder);
        }
        if self.received_goaway.is_some() {
            return Err(SendError::GoingAway);
        }
        request.check()?;
        self.check_size(request.pseudo(), &request.fields)?;
        let id = quic.open(Dir::Bidi).ok_or(SendError::Blocked)?;
        let stream = Stream {
            recv: Some(Recv::new(Role::response_to(request))),
            send: Some(Send::request(request)),
            priority: Priority::from_fields(&request.fields),
            ..Stream::default()
        };
        qlog::request_stream(quic, id, true);
        let element = Element::Stream(id);
        let cause = Cause::of_request(&request.fields, Cause::Application);
        qlog::priority_updated(quic, element, None, stream.priority, cause);
        self.streams.insert(id, stream);
        let sent = self.send_section(quic, id, request.pseudo(), &request.fields);
        if let Err(error) = sent {
            self.streams.remove(&id);
            return Err(error);
        }
        Ok(id)
    }

    /// Sends the header section of a response: any number of interim ones,
    /// then the final one. Then send the content, if there is any, and
    /// [`finish`](Self::finish).
    ///
    /// The `priority` field of the final one changes the priority of the
    /// stream in the parameters that it has (RFC 9218 §8).
    pub fn send_response(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        response: &Response,
    ) -> Result<(), SendError> {
        self.sender(id)?.check_response()?;
        self.check_response(response)?;
        let mut digits = [0; 3];
        let status = status_digits(response.status, &mut digits);
        let pseudo = [(":status", status)].into_iter();
        self.sender(id)?.on_response(response);
        if !response.is_interim() {
            self.merge_priority(quic, id, &response.fields);
        }
        self.send_section(quic, id, pseudo, &response.fields)
    }

    fn check_response(&self, response: &Response) -> Result<(), SendError> {
        response.check()?;
        self.check_size([(":status", "200")].into_iter(), &response.fields)
    }

    /// Sends content, as much as can be sent now. Returns how many bytes were
    /// taken, at least one unless `data` is empty.
    ///
    /// After [`SendError::Blocked`] an [`Event::Writable`] tells when to try
    /// again.
    pub fn send_data(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        data: &[u8],
    ) -> Result<usize, SendError> {
        let result = self.sender(id)?.send_data(quic, id, data);
        self.forget_if_sent(id);
        result
    }

    /// Sends the trailer section, after all content. Then
    /// [`finish`](Self::finish).
    pub fn send_trailers(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        trailers: &Fields,
    ) -> Result<(), SendError> {
        self.sender(id)?.check_trailers()?;
        check_trailers(trailers)?;
        let no_pseudo = core::iter::empty::<(&'static str, &str)>;
        self.check_size(no_pseudo(), trailers)?;
        self.sender(id)?.on_trailers();
        self.send_section(quic, id, no_pseudo(), trailers)
    }

    /// Ends the message after what was sent. The end needs no further call,
    /// even if flow control holds it up now.
    pub fn finish(&mut self, quic: &mut dyn Transport, id: StreamId) -> Result<(), SendError> {
        let result = self.sender(id)?.finish(quic, id);
        self.forget_if_sent(id);
        result
    }

    /// The sending part of a stream.
    fn sender(&mut self, id: StreamId) -> Result<&mut Send, SendError> {
        let stream = self.streams.get_mut(&id).ok_or(SendError::Closed)?;
        if stream.is_rejected {
            return Err(SendError::GoingAway);
        }
        stream.send.as_mut().ok_or(SendError::Closed)
    }

    /// Forgets the sending part of a stream if the transport takes nothing more
    /// for it.
    fn forget_if_sent(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id)
            && stream.send.as_ref().is_some_and(Send::is_done)
        {
            stream.send = None;
            self.forget_if_done(id);
        }
    }

    /// Whether the peer accepts a section of this size.
    fn check_size<'a>(
        &self,
        pseudo: impl Iterator<Item = (&'static str, &'a str)>,
        fields: &Fields,
    ) -> Result<(), SendError> {
        let settings = self.peer_settings.as_ref();
        let settings = settings.or(self.config.remembered_settings.as_ref());
        let max = settings.and_then(|settings| settings.max_field_section_size);
        let pseudo = pseudo.map(|(name, value)| name.len() + value.len() + LINE_OVERHEAD);
        let size = pseudo.sum::<usize>() + fields.size();
        if max.is_some_and(|max| size as u64 > max.into_u64()) {
            return Err(SendError::TooLarge);
        }
        Ok(())
    }

    /// Encodes a section and sends it in a HEADERS frame.
    fn send_section<'a>(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        pseudo: impl Iterator<Item = (&'static str, &'a str)>,
        fields: &'a Fields,
    ) -> Result<(), SendError> {
        let mut lines = qlog::Lines::new(quic);
        let section = self.encode_section(quic, id, pseudo, fields, &mut lines);
        qlog::section_created(quic, id, None, &lines, section.len());
        let result = self.sender(id)?.send_frame(quic, id, ty::HEADERS, &section);
        self.forget_if_sent(id);
        result
    }

    fn encode_section<'a>(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        pseudo: impl Iterator<Item = (&'static str, &'a str)>,
        fields: &'a Fields,
        log: &mut qlog::Lines,
    ) -> Vec<u8> {
        let pseudo = pseudo.map(|(name, value)| Field {
            name,
            value: value.as_bytes(),
            sensitive: false,
        });
        let mut section = Vec::new();
        let budget = self.encoder_stream.writable(quic);
        let lines = pseudo.chain(fields.iter()).inspect(|line| {
            log.push(line.name.as_bytes(), line.value, line.sensitive);
        });
        self.encoder.encode(id, lines, budget, &mut section);
        self.flush_encoder(quic);
        section
    }

    fn flush_encoder(&mut self, quic: &mut dyn Transport) {
        let instructions = self.encoder.take_output();
        self.encoder_stream.pending().extend(instructions);
        self.encoder_stream.flush(quic);
    }
}

/// The three digits of a status code, which was checked to have three.
fn status_digits(status: u16, digits: &mut [u8; 3]) -> &str {
    for (digit, divisor) in digits.iter_mut().zip([100, 10, 1]) {
        *digit = b'0' + (status / divisor % 10) as u8;
    }
    str::from_utf8(digits).unwrap_or_default()
}

#[cfg(test)]
mod tests;
