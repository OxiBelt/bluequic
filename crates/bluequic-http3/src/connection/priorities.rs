//! Priorities of responses (RFC 9218).

use alloc::string::ToString;
use alloc::vec::Vec;

use bluequic_core::{Dir, Side, StreamId, VarInt};

use super::{Connection, Stream};
use crate::codec::{put_varint, read_varint};
use crate::error::{Error, ErrorCode, SendError};
use crate::event::Event;
use crate::fields::Fields;
use crate::frame::ty;
use crate::priority::{Parameters, Priority};
use crate::qlog::{self, Cause, Element};
use crate::transport::Transport;

/// How many priorities of streams that do not exist yet to keep. A client has
/// little reason to send any (RFC 9218 §7).
const MAX_EARLY_PRIORITIES: usize = 256;

/// If more than this waits on the control stream, further priorities are left
/// out.
const MAX_PENDING: usize = 16 << 10;

impl Stream {
    /// Changes the priority, for the log too.
    pub(super) fn set_priority(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        priority: Priority,
        cause: Cause,
    ) {
        let old = core::mem::replace(&mut self.priority, priority);
        if old != priority {
            let element = Element::of(id, self.push_id);
            qlog::priority_updated(quic, element, Some(old), priority, cause);
        }
    }

    /// Tells the transport how to schedule the response.
    pub(super) fn schedule(&self, quic: &mut dyn Transport, id: StreamId) {
        if let Some(send) = &self.send {
            // A tunnel may stay open for long. Behind another one it could
            // wait forever (RFC 9218 §10.1, §11).
            let incremental = self.priority.is_incremental() || send.is_connect();
            // They fail only if the stream ended.
            let _ = quic.set_priority(id, 7 - i32::from(self.priority.urgency()));
            let _ = quic.set_incremental(id, incremental);
        }
    }
}

impl Connection {
    /// Changes the priority of a response.
    ///
    /// A client asks the server to do so, until it received the end of the
    /// response. It is only a hint: the server may ignore it, and it is not
    /// even sent if the server leaves too many of them unread. A server
    /// decides for itself how to send the response.
    ///
    /// Of a push, a client can change the priority once the promise and the
    /// stream arrived.
    pub fn set_priority(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        priority: Priority,
    ) -> Result<(), SendError> {
        let stream = self.streams.get_mut(&id).ok_or(SendError::Closed)?;
        let is_over = match self.side {
            Side::Client => stream.recv.is_none(),
            Side::Server => stream.send.is_none(),
        };
        if is_over {
            return Err(SendError::Closed);
        }
        stream.set_priority(quic, id, priority, Cause::Application);
        stream.has_update = true;
        match (self.side, stream.push_id) {
            (Side::Server, _) => stream.schedule(quic, id),
            (Side::Client, None) => {
                let element = id.into_u64();
                self.send_priority_update(quic, ty::PRIORITY_UPDATE, element, priority);
            }
            // A server that is not known to have made the promise would call
            // it an error.
            (Side::Client, Some(push_id)) if self.has_promise(push_id) => {
                let element = push_id.0.into_u64();
                self.send_priority_update(quic, ty::PRIORITY_UPDATE_PUSH, element, priority);
            }
            (Side::Client, Some(_)) => {}
        }
        Ok(())
    }

    /// The priority of the response on a stream: what the client asked for,
    /// and on a server what [`set_priority`](Self::set_priority) and the
    /// response itself changed. Before a server received the request, it is a
    /// guess.
    pub fn priority(&self, id: StreamId) -> Option<Priority> {
        self.streams.get(&id).map(|stream| stream.priority)
    }

    fn send_priority_update(
        &mut self,
        quic: &mut dyn Transport,
        ty: u64,
        element: u64,
        priority: Priority,
    ) {
        if self.control.pending().len() < MAX_PENDING {
            let mut payload = Vec::new();
            put_varint(
                &mut payload,
                VarInt::from_u64(element).unwrap_or(VarInt::MAX),
            );
            payload.extend_from_slice(priority.to_string().as_bytes());
            self.control.send_frame(quic, ty, &payload);
        }
    }

    /// Applies what the server says about the priority of its response. It
    /// overrides the client only where it says something (RFC 9218 §8).
    pub(super) fn merge_priority(
        &mut self,
        quic: &mut dyn Transport,
        id: StreamId,
        fields: &Fields,
    ) {
        if let Some(stream) = self.streams.get_mut(&id) {
            let priority = Parameters::from_fields(fields).over(stream.priority);
            stream.set_priority(quic, id, priority, Cause::Response);
            stream.schedule(quic, id);
        }
    }

    /// Processes a PRIORITY_UPDATE frame of the client (RFC 9218 §7.2).
    pub(super) fn on_priority_update(
        &mut self,
        quic: &mut dyn Transport,
        ty: u64,
        payload: &[u8],
    ) -> Result<(), Error> {
        let error = |reason| Err(Error::new(ErrorCode::ID_ERROR, reason));
        let Some((element, len)) = read_varint(payload) else {
            let reason = "PRIORITY_UPDATE frame without an ID";
            return Err(Error::new(ErrorCode::FRAME_ERROR, reason));
        };
        // RFC 9218 permits to close the connection if the value is invalid.
        // As a hint it can be ignored just as well.
        let parameters = Parameters::read(&payload[len..]).ok();
        let priority = parameters.map(|parameters| parameters.over(Priority::default()));
        if ty == ty::PRIORITY_UPDATE_PUSH {
            let stream = self.on_push_priority(quic, element, priority)?;
            if let (Some(id), Some(priority)) = (stream, priority) {
                self.reprioritize(quic, id, priority);
            }
            return Ok(());
        }
        let is_request = |id: &StreamId| id.dir() == Dir::Bidi && id.initiator() == Side::Client;
        let Some(id) = StreamId::from_u64(element.into_u64()).filter(is_request) else {
            return error("priority of a stream that is no request stream");
        };
        if id.index() >= quic.remote_stream_limit(Dir::Bidi) {
            return error("priority of a stream above the limit");
        }
        let Some(priority) = priority else {
            return Ok(());
        };
        if self.streams.contains_key(&id) {
            self.reprioritize(quic, id, priority);
        } else if self.will_accept(id)
            && (self.early_priorities.len() < MAX_EARLY_PRIORITIES
                || self.early_priorities.contains_key(&id))
        {
            self.early_priorities.insert(id, priority);
        }
        Ok(())
    }

    /// Applies a PRIORITY_UPDATE frame to a stream.
    fn reprioritize(&mut self, quic: &mut dyn Transport, id: StreamId, priority: Priority) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.has_update = true;
            if stream.send.is_some() && stream.priority != priority {
                stream.set_priority(quic, id, priority, Cause::Client);
                stream.schedule(quic, id);
                self.events.push_back(Event::Reprioritized { id, priority });
            }
        }
    }

    /// Whether a request stream may still open.
    fn will_accept(&self, id: StreamId) -> bool {
        let limit = self.sent_goaway.unwrap_or(VarInt::MAX);
        id.into_u64() >= self.next_request && id.into_u64() < limit.into_u64()
    }
}
