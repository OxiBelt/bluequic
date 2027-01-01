//! Why HTTP/3 connections and messages fail.

use std::fmt;
use std::io;

use bluequic_core::ConnectionError as Lost;
use bluequic_http3::{Error, ErrorCode, InvalidMessage};

/// Why HTTP/3 cannot start on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartError {
    /// The QUIC connection is that of a server for
    /// [`Client`](super::Client), or that of a client for
    /// [`Server`](super::Server).
    WrongSide,
    /// HTTP/3 runs on the connection already.
    AlreadyStarted,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongSide => "the connection is of the other side",
            Self::AlreadyStarted => "HTTP/3 runs on the connection already",
        })
    }
}

impl std::error::Error for StartError {}

/// Why an HTTP/3 connection ended.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ConnectionError {
    /// The peer broke the rules of HTTP/3, or something failed here. The QUIC
    /// connection was closed with the code of the error.
    Http3(Error),
    /// The QUIC connection ended. If the peer closed it, [`Self::code`] has the
    /// reason.
    Quic(crate::ConnectionError),
    /// The server refused 0-RTT, and with it everything sent so far. The QUIC
    /// connection goes on: start a new [`Client`](super::Client) on it.
    ZeroRttRejected,
}

impl ConnectionError {
    /// The code that this side or the peer closed the connection with.
    /// [`ErrorCode::NO_ERROR`] from the peer is an orderly end.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Http3(error) => Some(error.code),
            Self::Quic(crate::ConnectionError::Lost(Lost::ClosedByApplication {
                code, ..
            })) => Some((*code).into()),
            Self::Quic(_) | Self::ZeroRttRejected => None,
        }
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http3(error) => error.fmt(f),
            Self::Quic(error) => error.fmt(f),
            Self::ZeroRttRejected => f.write_str("the server rejected 0-RTT"),
        }
    }
}

impl std::error::Error for ConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http3(error) => Some(error),
            Self::Quic(error) => Some(error),
            Self::ZeroRttRejected => None,
        }
    }
}

/// Why a message, or a part of it, was not sent.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum SendError {
    /// The peer does not want the rest of the message.
    ///
    /// A server that needs no more of a request stops it with
    /// [`ErrorCode::NO_ERROR`]; the response is still valid then.
    Stopped(ErrorCode),
    /// The connection is being shut down, by the peer or by this side, and
    /// takes no new requests or pushes. A request can go to another
    /// connection.
    GoingAway,
    /// The field section is larger than the peer accepts.
    TooLarge,
    /// The message breaks the rules of HTTP, so the peer would refuse it.
    Invalid(InvalidMessage),
    /// This cannot be sent at this point of the exchange, such as content
    /// before the header section, or by this side.
    OutOfOrder,
    /// The message was finished or reset before.
    Closed,
    /// The connection ended.
    ConnectionLost(ConnectionError),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped(code) => write!(f, "the peer stopped the message: {code}"),
            Self::GoingAway => f.write_str("the connection takes no new requests or pushes"),
            Self::TooLarge => f.write_str("the field section is larger than the peer accepts"),
            Self::Invalid(error) => error.fmt(f),
            Self::OutOfOrder => f.write_str("the exchange does not permit this now"),
            Self::Closed => f.write_str("the message is closed"),
            Self::ConnectionLost(error) => write!(f, "connection lost: {error}"),
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::ConnectionLost(error) => Some(error),
            _ => None,
        }
    }
}

/// Why a message, or a part of it, was not received. Nothing more of the
/// message can be received then.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ReceiveError {
    /// The peer abandoned the message with this code.
    Reset(ErrorCode),
    /// The server did not process the request, so it can be sent again on
    /// another connection, whatever its method (RFC 9114 §4.1.1).
    Rejected,
    /// The message broke the rules of HTTP (RFC 9114 §4.1.2).
    Malformed(InvalidMessage),
    /// A field section was larger than
    /// [`Config::max_field_section_size`](bluequic_http3::Config::max_field_section_size).
    TooLarge,
    /// There is nothing of this kind to receive any more.
    Closed,
    /// The connection ended.
    ConnectionLost(ConnectionError),
}

impl fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reset(code) => write!(f, "the peer reset the message: {code}"),
            Self::Rejected => f.write_str("the server did not process the request"),
            Self::Malformed(error) => write!(f, "malformed message: {error}"),
            Self::TooLarge => f.write_str("the field section is too large"),
            Self::Closed => f.write_str("the message is closed"),
            Self::ConnectionLost(error) => write!(f, "connection lost: {error}"),
        }
    }
}

impl std::error::Error for ReceiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Malformed(error) => Some(error),
            Self::ConnectionLost(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SendError> for io::Error {
    fn from(error: SendError) -> Self {
        let kind = match &error {
            SendError::Stopped(_) => io::ErrorKind::ConnectionReset,
            SendError::ConnectionLost(_) | SendError::Closed | SendError::GoingAway => {
                io::ErrorKind::NotConnected
            }
            SendError::TooLarge | SendError::Invalid(_) | SendError::OutOfOrder => {
                io::ErrorKind::InvalidInput
            }
        };
        Self::new(kind, error)
    }
}

impl From<ReceiveError> for io::Error {
    fn from(error: ReceiveError) -> Self {
        let kind = match &error {
            ReceiveError::Reset(_) | ReceiveError::Rejected => io::ErrorKind::ConnectionReset,
            ReceiveError::ConnectionLost(_) | ReceiveError::Closed => io::ErrorKind::NotConnected,
            ReceiveError::Malformed(_) | ReceiveError::TooLarge => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}
