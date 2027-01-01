//! Server push (RFC 9114 §4.6).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use bluequic_core::{Dir, StreamId, VarInt};

use super::recv::{Recv, Role};
use super::send::Send;
use super::{Connection, Stream};
use crate::codec::put_varint;
use crate::error::{Error, ErrorCode, SendError};
use crate::event::{Event, PushId, Received};
use crate::frame::{stream_ty, ty};
use crate::message::{InvalidMessage, Request, Response, content_length};
use crate::priority::Priority;
use crate::qlog::{self, Cause, Element};
use crate::transport::Transport;

/// How many cancelled pushes to remember whose stream may still come. Only
/// one that opened before the server learned of the cancellation does.
const MAX_CANCELLED: usize = 1024;

/// The pushes of a connection.
#[derive(Debug, Default)]
pub(super) struct Pushes {
    /// The highest push ID that the client permits.
    max: Option<VarInt>,
    /// The first push ID that no frame or stream has mentioned.
    pub(super) next: u64,
    /// On a server, those that were promised and are not over.
    promised: BTreeMap<u64, Promised>,
    /// On a client, those from `over` on that something is known about.
    known: BTreeMap<u64, Known>,
    /// On a client, all pushes below this ID are over, or are in `cancelled`.
    over: u64,
    /// On a client, those below `over` that were cancelled without a stream.
    cancelled: BTreeSet<u64>,
    /// The server could not open a stream for a push.
    is_blocked: bool,
}

/// What a server keeps about a push.
#[derive(Debug)]
struct Promised {
    is_head: bool,
    priority: Priority,
    stream: Option<StreamId>,
}

/// What a client keeps about a push.
#[derive(Debug, Default)]
struct Known {
    /// The promised request, as long as another promise can be compared with
    /// it.
    request: Option<Box<Request>>,
    /// The stream while it is received.
    stream: Option<StreamId>,
    /// Whether a stream had this push ID.
    had_stream: bool,
    /// The promise arrived, and the stream ended.
    is_over: bool,
    /// One of the sides cancelled it before the stream came.
    is_cancelled: bool,
}

const fn id_error(reason: &'static str) -> Error {
    Error::new(ErrorCode::ID_ERROR, reason)
}

/// Checks whether a server may push the response to a request (RFC 9114
/// §4.6).
fn check_promise(request: &Request) -> Result<(), InvalidMessage> {
    // The only methods that are safe and cacheable.
    let is_safe = matches!(request.method.as_str(), "GET" | "HEAD");
    if !is_safe || content_length(&request.fields)?.unwrap_or(0) > 0 {
        return Err(InvalidMessage::new("request that cannot be pushed"));
    }
    Ok(())
}

impl Pushes {
    /// Raises the highest push ID. Returns whether it was lower.
    pub(super) fn permit(&mut self, max: PushId) -> bool {
        let is_higher = self.max.is_none_or(|last| max.0 > last);
        if is_higher {
            self.max = Some(max.0);
        }
        is_higher
    }

    /// Refuses a push ID above the limit.
    fn check(&self, push_id: VarInt) -> Result<(), Error> {
        if self.max.is_none_or(|max| push_id > max) {
            return Err(id_error("push ID above the limit"));
        }
        Ok(())
    }

    /// The state of a push that the server mentioned, or `None` if it is over.
    fn mention(&mut self, push_id: VarInt) -> Option<&mut Known> {
        let id = push_id.into_u64();
        self.next = self.next.max(id + 1);
        if id < self.over {
            return None;
        }
        let known = self.known.entry(id).or_default();
        (!known.is_over).then_some(known)
    }

    /// Forgets what is over at the front, and what was cancelled there
    /// without a stream.
    fn compact(&mut self) {
        while let Some(first) = self.known.first_entry()
            && *first.key() == self.over
            && (first.get().is_over || first.get().is_cancelled && !first.get().had_stream)
        {
            if !first.remove().is_over {
                self.cancelled.insert(self.over);
            }
            self.over += 1;
        }
        while self.cancelled.len() > MAX_CANCELLED {
            self.cancelled.pop_first();
        }
    }
}

impl Known {
    /// Notes that nothing more is expected if so.
    fn update(&mut self) {
        let has_promise = self.request.is_some() || self.is_cancelled;
        if self.had_stream && self.stream.is_none() && has_promise {
            *self = Self {
                had_stream: true,
                is_over: true,
                ..Self::default()
            };
        }
    }
}

impl Connection {
    /// Permits the server to push up to this push ID, which counts from zero.
    /// Only a client can do so. The limit does not go down.
    ///
    /// The server must be authoritative for the authority of a pushed request.
    /// The application has to check that before it uses the response (RFC 9114
    /// §4.6).
    pub fn allow_pushes(&mut self, quic: &mut dyn Transport, max: PushId) {
        if self.side.is_client() && !self.has_failed && self.pushes.permit(max) {
            self.control.send_integer(quic, ty::MAX_PUSH_ID, max.0);
        }
    }

    pub(super) fn on_max_push_id(&mut self, max: VarInt) -> Result<(), Error> {
        if self.pushes.max.is_some_and(|last| max < last) {
            return Err(id_error("the highest push ID went down"));
        }
        let max = PushId(max);
        if self.pushes.permit(max) {
            self.events.push_back(Event::PushAvailable { max });
        }
        Ok(())
    }

    /// Promises the client the response to a request that it did not make, in
    /// connection with the one on stream `id`. Then fulfil the promise with
    /// [`send_push`](Self::send_push) or [`cancel_push`](Self::cancel_push).
    ///
    /// Only a server can do so, and only GET and HEAD requests without content
    /// can be pushed. Promise it before the part of the response that refers
    /// to it, so that the client does not make the request itself. After
    /// [`SendError::Blocked`] an [`Event::PushAvailable`] tells when to try
    /// again.
    pub fn promise_push(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        request: &Request,
    ) -> Result<PushId, SendError> {
        if self.side.is_client() || id.dir() == Dir::Uni {
            return Err(SendError::OutOfOrder);
        }
        self.sender(id)?.check_promise()?;
        request.check()?;
        check_promise(request)?;
        if request.authority.is_none() {
            return Err(InvalidMessage::new("request without authority").into());
        }
        self.check_size(request.pseudo(), &request.fields)?;
        let next = VarInt::from_u64(self.pushes.next).unwrap_or(VarInt::MAX);
        // Whatever ID the frame has (RFC 9114 §5.2).
        if self.received_goaway.is_some() {
            return Err(SendError::GoingAway);
        }
        if self.pushes.check(next).is_err() {
            return Err(SendError::Blocked);
        }
        let mut lines = qlog::Lines::new(quic);
        let section = self.encode_section(quic, id, request.pseudo(), &request.fields, &mut lines);
        let mut payload = Vec::new();
        put_varint(&mut payload, next);
        payload.extend_from_slice(&section);
        qlog::section_created(quic, id, Some(next), &lines, payload.len());
        let send = self.sender(id)?;
        let result = send.send_frame(quic, id, ty::PUSH_PROMISE, &payload);
        self.forget_if_sent(id);
        result?;
        let promised = Promised {
            is_head: request.method == "HEAD",
            priority: Priority::from_fields(&request.fields),
            stream: None,
        };
        let element = Element::Push(PushId(next));
        qlog::priority_updated(quic, element, None, promised.priority, Cause::Application);
        self.pushes.promised.insert(self.pushes.next, promised);
        self.pushes.next += 1;
        Ok(PushId(next))
    }

    /// Opens a stream for a promised response and sends its header section.
    /// Then go on as with other responses on the stream.
    ///
    /// After [`SendError::Blocked`] an [`Event::Available`] tells when to try
    /// again. [`SendError::Closed`] means that there is no such promise, or
    /// that it was cancelled.
    pub fn send_push(
        &mut self,
        quic: &mut dyn Transport,
        push_id: PushId,
        response: &Response,
    ) -> Result<StreamId, SendError> {
        let promised = self.pushes.promised.get_mut(&push_id.0.into_u64());
        let promised = promised.ok_or(SendError::Closed)?;
        if promised.stream.is_some() {
            return Err(SendError::OutOfOrder);
        }
        let (is_head, priority) = (promised.is_head, promised.priority);
        self.check_response(response)?;
        let Some(id) = quic.open(Dir::Uni) else {
            self.pushes.is_blocked = true;
            return Err(SendError::Blocked);
        };
        if let Some(promised) = self.pushes.promised.get_mut(&push_id.0.into_u64()) {
            promised.stream = Some(id);
        }
        qlog::push_stream(quic, id, push_id, true);
        let mut header = Vec::new();
        put_varint(&mut header, VarInt::from_u32(stream_ty::PUSH));
        put_varint(&mut header, push_id.0);
        let stream = Stream {
            send: Some(Send::push(header, is_head)),
            priority,
            push_id: Some(push_id),
            ..Stream::default()
        };
        stream.schedule(quic, id);
        self.streams.insert(id, stream);
        self.send_response(quic, id, response)?;
        Ok(id)
    }

    /// Notes that the peer permits more unidirectional streams.
    pub(super) fn on_available(&mut self) {
        if core::mem::take(&mut self.pushes.is_blocked) {
            self.events.push_back(Event::Available);
        }
    }

    /// Cancels a push. A server does not send the response, or not the rest of
    /// it. A client does not want it, or not the rest of it.
    pub fn cancel_push(&mut self, quic: &mut dyn Transport, push_id: PushId) {
        let id = push_id.0.into_u64();
        let mut stream = None;
        let mut is_told = false;
        if let Some(promised) = self.pushes.promised.remove(&id) {
            is_told = true;
            stream = promised.stream;
        } else if let Some(known) = self.pushes.known.get_mut(&id)
            && !known.is_cancelled
            && !known.is_over
        {
            // If the stream is there, stopping it is enough.
            is_told = !known.had_stream;
            if is_told {
                qlog::push_resolved(quic, push_id, false);
            }
            stream = known.stream;
            known.is_cancelled = true;
            known.request = None;
            known.update();
            self.pushes.compact();
        }
        if is_told {
            self.control.send_integer(quic, ty::CANCEL_PUSH, push_id.0);
        }
        if let Some(id) = stream {
            self.reset(quic, id, ErrorCode::REQUEST_CANCELLED);
            self.stop(quic, id, ErrorCode::REQUEST_CANCELLED);
        }
    }

    pub(super) fn on_cancel_push(
        &mut self,
        quic: &mut dyn Transport,
        push_id: VarInt,
    ) -> Result<(), Error> {
        self.pushes.check(push_id)?;
        if self.side.is_server() {
            if push_id.into_u64() >= self.pushes.next {
                return Err(id_error("cancelled a push that was not promised"));
            }
            self.drop_push(quic, push_id.into_u64());
        } else if let Some(known) = self.pushes.mention(push_id)
            && !known.had_stream
            && !known.is_cancelled
        {
            // A stream may still come if it was open already.
            known.is_cancelled = true;
            known.request = None;
            self.pushes.compact();
            let push_id = PushId(push_id);
            self.events.push_back(Event::PushCancelled { push_id });
        }
        Ok(())
    }

    /// Ends a push that the client does not want.
    fn drop_push(&mut self, quic: &mut dyn Transport, id: u64) {
        let Some(promised) = self.pushes.promised.remove(&id) else {
            return;
        };
        if let Some(stream) = promised.stream {
            self.reset(quic, stream, ErrorCode::REQUEST_CANCELLED);
        }
        let push_id = PushId(VarInt::from_u64(id).unwrap_or(VarInt::MAX));
        self.events.push_back(Event::PushCancelled { push_id });
    }

    /// Ends the pushes that the client excluded with GOAWAY.
    pub(super) fn drop_pushes_from(&mut self, quic: &mut dyn Transport, first: VarInt) {
        while let Some((id, _)) = self.pushes.promised.range(first.into_u64()..).next() {
            self.drop_push(quic, *id);
        }
    }

    /// Whether the GOAWAY of this client excludes a push.
    fn is_refused(&self, push_id: VarInt) -> bool {
        self.sent_goaway.is_some_and(|first| push_id >= first)
    }

    /// Processes a promise that arrived on a request stream. Returns what the
    /// application learns, if anything.
    pub(super) fn on_promise(
        &mut self,
        quic: &mut dyn Transport,
        push_id: VarInt,
        request: Result<Request, InvalidMessage>,
    ) -> Result<Option<Received>, Error> {
        self.pushes.check(push_id)?;
        let is_refused = self.is_refused(push_id);
        let Some(known) = self.pushes.mention(push_id) else {
            return Ok(None);
        };
        if known.is_cancelled || is_refused {
            return Ok(None);
        }
        let request = request.and_then(|request| check_promise(&request).map(|()| request));
        let Ok(request) = request else {
            // RFC 9114 §4.6 has the client cancel it.
            let stream = known.stream;
            let push_id = PushId(push_id);
            self.cancel_push(quic, push_id);
            if let Some(id) = stream {
                // The application knows of the stream, and may wait for it.
                self.events.push_back(Event::PushCancelled { push_id });
                self.events.push_back(Event::Readable { id });
            }
            return Ok(None);
        };
        if known.request.as_ref().is_some_and(|last| **last != request) {
            let reason = "two different promises of one push";
            return Err(Error::new(ErrorCode::GENERAL_PROTOCOL_ERROR, reason));
        }
        if let Some(id) = known.stream
            && let Some(stream) = self.streams.get_mut(&id)
        {
            if !stream.has_update {
                stream.priority = Priority::from_fields(&request.fields);
                let element = Element::Push(PushId(push_id));
                // A promise can come more than once.
                if known.request.is_none() {
                    qlog::priority_updated(quic, element, None, stream.priority, Cause::Other);
                }
            }
            if let Some(recv) = &mut stream.recv {
                recv.on_promise(&request);
            }
        }
        known.request = Some(Box::new(request.clone()));
        known.update();
        self.pushes.compact();
        let push_id = PushId(push_id);
        Ok(Some(Received::PushPromise { push_id, request }))
    }

    /// Accepts a push stream whose header arrived.
    pub(super) fn on_push_stream(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        push_id: VarInt,
    ) -> Result<(), Error> {
        qlog::push_stream(quic, id, PushId(push_id), false);
        self.pushes.check(push_id)?;
        if self.pushes.cancelled.remove(&push_id.into_u64()) {
            let _ = quic.stop(id, ErrorCode::REQUEST_CANCELLED.into());
            return Ok(());
        }
        let is_refused = self.is_refused(push_id);
        let known = self.pushes.mention(push_id);
        let Some(known) = known.filter(|known| !known.had_stream) else {
            return Err(id_error("second stream for a push"));
        };
        known.had_stream = true;
        if known.is_cancelled || is_refused {
            known.is_cancelled = true;
            known.update();
            self.pushes.compact();
            let _ = quic.stop(id, ErrorCode::REQUEST_CANCELLED.into());
            return Ok(());
        }
        known.stream = Some(id);
        let request = known.request.as_ref();
        let priority = request.map(|request| Priority::from_fields(&request.fields));
        let is_head = request.map(|request| request.method == "HEAD");
        let push_id = PushId(push_id);
        if let Some(priority) = priority {
            let element = Element::Push(push_id);
            qlog::priority_updated(quic, element, None, priority, Cause::Other);
        }
        let stream = Stream {
            recv: Some(Recv::new(Role::Push { is_head })),
            priority: priority.unwrap_or_default(),
            push_id: Some(push_id),
            ..Stream::default()
        };
        self.streams.insert(id, stream);
        self.events.push_back(Event::Pushed { push_id, id });
        Ok(())
    }

    /// Notes that the stream of a push is gone.
    pub(super) fn on_push_over(&mut self, push_id: PushId) {
        let id = push_id.0.into_u64();
        self.pushes.promised.remove(&id);
        if let Some(known) = self.pushes.known.get_mut(&id) {
            known.stream = None;
            known.update();
            self.pushes.compact();
        }
    }

    /// Whether the server knows that this client has the promise of a push.
    pub(super) fn has_promise(&self, push_id: PushId) -> bool {
        let known = self.pushes.known.get(&push_id.0.into_u64());
        known.is_some_and(|known| known.request.is_some())
    }

    /// Changes the priority of a push at the request of the client. Returns
    /// its stream, if it has one.
    pub(super) fn on_push_priority(
        &mut self,
        quic: &mut dyn Transport,
        push_id: VarInt,
        priority: Option<Priority>,
    ) -> Result<Option<StreamId>, Error> {
        self.pushes.check(push_id)?;
        if push_id.into_u64() >= self.pushes.next {
            return Err(id_error("priority of a push that was not promised"));
        }
        let promised = self.pushes.promised.get_mut(&push_id.into_u64());
        Ok(promised.and_then(|promised| {
            let old = promised.priority;
            promised.priority = priority.unwrap_or(old);
            if promised.stream.is_none() && promised.priority != old {
                let element = Element::Push(PushId(push_id));
                let new = promised.priority;
                qlog::priority_updated(quic, element, Some(old), new, Cause::Client);
            }
            promised.stream
        }))
    }
}
