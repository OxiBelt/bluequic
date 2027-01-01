//! What the application learns.

use core::fmt;

use bluequic_core::{StreamId, VarInt};

use crate::error::{Error, ErrorCode};
use crate::fields::Fields;
use crate::message::{Request, Response};
use crate::priority::Priority;

/// The number of a server push (RFC 9114 §4.6).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PushId(pub VarInt);

impl fmt::Debug for PushId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PushId({})", self.0)
    }
}

impl fmt::Display for PushId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Something the application should know.
///
/// Streams are request streams, or push streams on which a pushed response
/// travels. HTTP/3 handles its other streams itself.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The peer's settings arrived.
    Settings,
    /// A client opened a request stream; receive the request from it.
    Incoming {
        /// The stream.
        id: StreamId,
    },
    /// A stream whose last receive was
    /// [`ReceiveError::Blocked`](crate::ReceiveError::Blocked), or from which
    /// nothing was received yet, has something. It may still turn out to be
    /// too little for a header section.
    Readable {
        /// The stream.
        id: StreamId,
    },
    /// A stream whose last send was
    /// [`SendError::Blocked`](crate::SendError::Blocked) may take content.
    Writable {
        /// The stream.
        id: StreamId,
    },
    /// The peer asked to stop sending on a stream, or a GOAWAY frame excluded
    /// the request, which has the code
    /// [`ErrorCode::REQUEST_REJECTED`]. The stream takes nothing more.
    Stopped {
        /// The stream.
        id: StreamId,
        /// The peer's reason.
        code: ErrorCode,
    },
    /// The peer received everything of a finished stream.
    Finished {
        /// The stream.
        id: StreamId,
    },
    /// The server permits more requests, after
    /// [`SendError::Blocked`](crate::SendError::Blocked) for one.
    Available,
    /// The peer shuts the connection down (RFC 9114 §5.2). It takes no new
    /// requests, or no new pushes if this is a server. Comes again only with a
    /// lower ID.
    GoAway {
        /// The lowest stream ID, or push ID from a client, that the peer does
        /// not process. Requests from it on fail with
        /// [`ReceiveError::Rejected`](crate::ReceiveError::Rejected).
        id: VarInt,
    },
    /// A client changed the priority of a response (RFC 9218 §7). The stream
    /// has it already.
    Reprioritized {
        /// The stream of the response.
        id: StreamId,
        /// The new priority.
        priority: Priority,
    },
    /// The client permits pushes up to this push ID.
    PushAvailable {
        /// The highest push ID to use.
        max: PushId,
    },
    /// The server started to send a pushed response; receive it from the
    /// stream. The promise may arrive later on its request stream.
    Pushed {
        /// The push.
        push_id: PushId,
        /// The stream of the response.
        id: StreamId,
    },
    /// The peer cancelled a push: a server will not send it, a client does
    /// not want it. Or the server promised something that must not be pushed,
    /// after its stream had opened; the stream is gone then.
    PushCancelled {
        /// The push.
        push_id: PushId,
    },
    /// The connection failed. This is the last event. The QUIC connection must
    /// be closed with the code of the error.
    Failed(Error),
}

/// A part of what a stream carries, in the order of arrival.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// The header section of a request.
    Request(Request),
    /// The header section of a response. Any number of interim responses
    /// ([`Response::is_interim`]) precede the final one.
    Response(Response),
    /// The server promises a push in connection with this request.
    PushPromise {
        /// The push.
        push_id: PushId,
        /// The request that the push answers.
        request: Request,
    },
    /// This many bytes of content, in the caller's buffer. Zero only if that
    /// has no room.
    Data(usize),
    /// The trailer section, after all content.
    Trailers(Fields),
    /// The message is complete.
    End,
}
