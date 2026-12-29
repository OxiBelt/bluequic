//! Error codes (RFC 9114 §8.1, RFC 9204 §6) and the errors of this crate.

use core::fmt;

use bluequic_core::VarInt;

use crate::message::InvalidMessage;

/// An HTTP/3 error code: the application error code of a QUIC connection or
/// stream.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(VarInt);

macro_rules! codes {
    ($($(#[$doc:meta])* $name:ident = $value:literal, $rfc_name:literal;)*) => {
        impl ErrorCode {
            $($(#[$doc])* pub const $name: Self = Self(VarInt::from_u32($value));)*

            /// The name the RFCs give the code.
            const fn name(self) -> Option<&'static str> {
                match self.0.into_u64() {
                    $($value => Some($rfc_name),)*
                    _ => None,
                }
            }
        }
    };
}

codes! {
    /// The connection or stream closes without an error.
    NO_ERROR = 0x0100, "H3_NO_ERROR";
    /// The peer broke a rule that has no more specific code.
    GENERAL_PROTOCOL_ERROR = 0x0101, "H3_GENERAL_PROTOCOL_ERROR";
    /// Something went wrong inside this endpoint.
    INTERNAL_ERROR = 0x0102, "H3_INTERNAL_ERROR";
    /// The peer created a stream that is not accepted.
    STREAM_CREATION_ERROR = 0x0103, "H3_STREAM_CREATION_ERROR";
    /// A stream that the connection needs was closed.
    CLOSED_CRITICAL_STREAM = 0x0104, "H3_CLOSED_CRITICAL_STREAM";
    /// A frame arrived where it is not permitted.
    FRAME_UNEXPECTED = 0x0105, "H3_FRAME_UNEXPECTED";
    /// A frame was badly formatted.
    FRAME_ERROR = 0x0106, "H3_FRAME_ERROR";
    /// The peer causes too much load.
    EXCESSIVE_LOAD = 0x0107, "H3_EXCESSIVE_LOAD";
    /// A stream ID or push ID was used incorrectly.
    ID_ERROR = 0x0108, "H3_ID_ERROR";
    /// A SETTINGS frame has an error in its payload.
    SETTINGS_ERROR = 0x0109, "H3_SETTINGS_ERROR";
    /// The control stream did not start with a SETTINGS frame.
    MISSING_SETTINGS = 0x010a, "H3_MISSING_SETTINGS";
    /// The server did not process the request at all, so it can be sent
    /// again.
    REQUEST_REJECTED = 0x010b, "H3_REQUEST_REJECTED";
    /// The request or its response is no longer wanted.
    REQUEST_CANCELLED = 0x010c, "H3_REQUEST_CANCELLED";
    /// The request ended before it was complete.
    REQUEST_INCOMPLETE = 0x010d, "H3_REQUEST_INCOMPLETE";
    /// A message was malformed.
    MESSAGE_ERROR = 0x010e, "H3_MESSAGE_ERROR";
    /// The TCP connection of a CONNECT request failed.
    CONNECT_ERROR = 0x010f, "H3_CONNECT_ERROR";
    /// The request cannot be served over HTTP/3; HTTP/1.1 may work.
    VERSION_FALLBACK = 0x0110, "H3_VERSION_FALLBACK";
    /// A field section could not be decoded.
    QPACK_DECOMPRESSION_FAILED = 0x0200, "QPACK_DECOMPRESSION_FAILED";
    /// The QPACK encoder stream had an error.
    QPACK_ENCODER_STREAM_ERROR = 0x0201, "QPACK_ENCODER_STREAM_ERROR";
    /// The QPACK decoder stream had an error.
    QPACK_DECODER_STREAM_ERROR = 0x0202, "QPACK_DECODER_STREAM_ERROR";
}

impl From<VarInt> for ErrorCode {
    fn from(code: VarInt) -> Self {
        Self(code)
    }
}

impl From<ErrorCode> for VarInt {
    fn from(code: ErrorCode) -> Self {
        code.0
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "HTTP/3 error {:#x}", self.0.into_u64()),
        }
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An error that ends the whole connection ("connection error", RFC 9114 §8).
///
/// The QUIC connection must be closed with [`code`](Self::code). The peer may
/// see the reason too: it has no secrets or local details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Error {
    /// The application error code for the QUIC connection.
    pub code: ErrorCode,
    /// A diagnostic for people.
    pub reason: &'static str,
}

impl Error {
    pub(crate) const fn new(code: ErrorCode, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl core::error::Error for Error {}

/// Why something was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendError {
    /// Flow control, or the peer's limit of streams, permits nothing now. An
    /// [`Event::Writable`](crate::Event::Writable) or
    /// [`Event::Available`](crate::Event::Available) follows.
    Blocked,
    /// The peer asked to stop sending on the stream, with this code.
    Stopped(ErrorCode),
    /// The peer sent GOAWAY: it takes no new requests or pushes on this
    /// connection. A request can go to another one.
    GoingAway,
    /// The header section is larger than the peer accepts
    /// ([`Settings::max_field_section_size`](crate::Settings::max_field_section_size)).
    TooLarge,
    /// The message breaks the rules of HTTP, so the peer would refuse it.
    Invalid(InvalidMessage),
    /// This cannot be sent at this point of the exchange, such as content
    /// before the header section.
    OutOfOrder,
    /// There is no such stream to send on, or the connection failed.
    Closed,
}

impl From<InvalidMessage> for SendError {
    fn from(error: InvalidMessage) -> Self {
        Self::Invalid(error)
    }
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("nothing can be sent now"),
            Self::Stopped(code) => write!(f, "the peer stopped the stream: {code}"),
            Self::GoingAway => f.write_str("the peer takes no new requests or pushes"),
            Self::TooLarge => f.write_str("the header section is larger than the peer accepts"),
            Self::Invalid(error) => fmt::Display::fmt(error, f),
            Self::OutOfOrder => f.write_str("the exchange does not permit this now"),
            Self::Closed => f.write_str("the stream is closed"),
        }
    }
}

impl core::error::Error for SendError {}

/// Why nothing was received from a stream.
///
/// The receiving side of the stream is gone after every error but
/// [`Blocked`](Self::Blocked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiveError {
    /// Nothing can be received now. An
    /// [`Event::Readable`](crate::Event::Readable) follows once something
    /// can.
    Blocked,
    /// The peer reset the stream with this code.
    Reset(ErrorCode),
    /// The server did not process the request, so it can be sent again on
    /// another connection, whatever its method (RFC 9114 §4.1.1).
    Rejected,
    /// The message was malformed (RFC 9114 §4.1.2). The stream is closed
    /// with [`ErrorCode::MESSAGE_ERROR`].
    Malformed(InvalidMessage),
    /// A header or trailer section was larger than
    /// [`Config::max_field_section_size`](crate::Config::max_field_section_size).
    /// A server can still answer, with status 431 for example.
    TooLarge,
    /// There is no such stream to receive from: its end was received, or
    /// receiving was stopped, or the connection failed.
    Closed,
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("nothing can be received now"),
            Self::Reset(code) => write!(f, "the peer reset the stream: {code}"),
            Self::Rejected => f.write_str("the server did not process the request"),
            Self::Malformed(error) => write!(f, "malformed message: {error}"),
            Self::TooLarge => f.write_str("the field section is too large"),
            Self::Closed => f.write_str("the stream is closed"),
        }
    }
}

impl core::error::Error for ReceiveError {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn codes_have_the_names_of_the_rfcs() {
        assert_eq!(ErrorCode::ID_ERROR.to_string(), "H3_ID_ERROR");
        let code = ErrorCode::from(VarInt::from_u32(0x0202));
        assert_eq!(code, ErrorCode::QPACK_DECODER_STREAM_ERROR);
        let unknown = ErrorCode::from(VarInt::from_u32(0x21));
        assert_eq!(unknown.to_string(), "HTTP/3 error 0x21");
    }
}
