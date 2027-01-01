//! Datagrams of the application (RFC 9221).
//!
//! The UDP datagrams that carry the packets are in [`datagram`](crate::datagram).

use core::fmt;

/// Why a datagram was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendDatagramError {
    /// The peer receives no datagrams, or its transport parameters are not
    /// known yet.
    Unsupported,
    /// The datagram is above
    /// [`Connection::max_datagram_payload`](crate::Connection::max_datagram_payload).
    TooLarge,
    /// Too many datagrams wait to be sent. An
    /// [`Event::DatagramsWritable`](crate::Event::DatagramsWritable) follows
    /// once there is room.
    Blocked,
    /// The connection is closed.
    Closed,
}

impl fmt::Display for SendDatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "the peer receives no datagrams",
            Self::TooLarge => "the datagram does not fit into a packet",
            Self::Blocked => "too many datagrams wait to be sent",
            Self::Closed => "the connection is closed",
        })
    }
}

impl core::error::Error for SendDatagramError {}
