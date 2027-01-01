//! Shutting a connection down without losing requests (RFC 9114 §5.2).

use alloc::vec::Vec;

use bluequic_core::{Dir, StreamId, VarInt};

use super::Connection;
use crate::error::{Error, ErrorCode};
use crate::event::Event;
use crate::frame::{put_integer_frame, ty};
use crate::transport::Transport;

impl Connection {
    /// Announces that this side will shut the connection down, without
    /// refusing anything yet.
    ///
    /// A server calls this, waits for at least one round trip, and calls
    /// [`shutdown`](Self::shutdown). The requests that the client sent in the
    /// meantime are then not refused.
    pub fn announce_shutdown(&mut self, quic: &mut dyn Transport) {
        let highest = if self.side.is_server() {
            // The highest ID of a request stream.
            VarInt::from_u64(VarInt::MAX.into_u64() - 3).unwrap_or_default()
        } else {
            VarInt::MAX
        };
        self.send_goaway(quic, highest);
    }

    /// Takes no more requests, or no more pushes if this is a client.
    ///
    /// The server refuses requests that arrive from now on, so that the client
    /// can send them on another connection. Once
    /// [`is_idle`](Self::is_idle) returns true and the last responses were
    /// received ([`Event::Finished`]), close the QUIC connection with
    /// [`ErrorCode::NO_ERROR`].
    pub fn shutdown(&mut self, quic: &mut dyn Transport) {
        let next = if self.side.is_server() {
            VarInt::from_u64(self.next_request).unwrap_or_default()
        } else {
            VarInt::from_u64(self.pushes.next).unwrap_or(VarInt::MAX)
        };
        self.send_goaway(quic, next);
    }

    fn send_goaway(&mut self, quic: &mut dyn Transport, id: VarInt) {
        if self.has_failed || self.sent_goaway.is_some_and(|sent| sent <= id) {
            return;
        }
        self.sent_goaway = Some(id);
        put_integer_frame(self.control.pending(), ty::GOAWAY, id);
        self.control.flush(quic);
    }

    pub(super) fn on_goaway(&mut self, quic: &mut dyn Transport, id: VarInt) -> Result<(), Error> {
        let error = |reason| Err(Error::new(ErrorCode::ID_ERROR, reason));
        if self.side.is_client() && !id.into_u64().is_multiple_of(4) {
            return error("GOAWAY without the ID of a request stream");
        }
        if self.received_goaway.is_some_and(|last| id > last) {
            return error("GOAWAY with a higher ID than before");
        }
        if self.received_goaway == Some(id) {
            return Ok(());
        }
        self.received_goaway = Some(id);
        self.events.push_back(Event::GoAway { id });
        if self.side.is_client() {
            self.reject_from(quic, id.into_u64());
        } else {
            self.drop_pushes_from(quic, id);
        }
        Ok(())
    }

    /// Gives up the requests that the server will not process.
    fn reject_from(&mut self, quic: &mut dyn Transport, first: u64) {
        let streams = self.streams.iter_mut();
        let rejected: Vec<StreamId> = streams
            .filter(|(id, _)| id.dir() == Dir::Bidi && id.into_u64() >= first)
            .map(|(id, stream)| {
                let code = ErrorCode::REQUEST_CANCELLED.into();
                if stream.send.take().is_some() {
                    let _ = quic.reset(*id, code);
                    let (id, code) = (*id, ErrorCode::REQUEST_REJECTED);
                    self.events.push_back(Event::Stopped { id, code });
                }
                if stream.recv.take().is_some() {
                    self.decoder.cancel(*id);
                    let _ = quic.stop(*id, code);
                    stream.is_rejected = true;
                }
                *id
            })
            .collect();
        for id in rejected {
            self.forget_if_done(id);
            if self.streams.contains_key(&id) {
                self.events.push_back(Event::Readable { id });
            }
        }
        self.flush_decoder(quic);
    }
}
