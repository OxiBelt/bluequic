//! Small types every part of the transport shares.

use core::fmt;
use core::ops::Not;

/// Which end of the connection this endpoint is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    /// The endpoint that sent the first Initial packet.
    Client,
    /// The endpoint that accepted the connection.
    Server,
}

impl Side {
    /// Whether this is the client.
    pub const fn is_client(self) -> bool {
        matches!(self, Self::Client)
    }

    /// Whether this is the server.
    pub const fn is_server(self) -> bool {
        matches!(self, Self::Server)
    }
}

impl Not for Side {
    type Output = Self;

    fn not(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// A QUIC version number as the wire carries it (RFC 8999 §5.1).
///
/// Any 32-bit value can appear in a packet, so this is not an enum. The
/// transport implements [`Version::V1`] and [`Version::V2`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Version(pub u32);

impl Version {
    /// The value that marks a Version Negotiation packet (RFC 8999 §6).
    pub const NEGOTIATION: Self = Self(0);
    /// QUIC version 1 (RFC 9000 §15).
    pub const V1: Self = Self(1);
    /// QUIC version 2 (RFC 9369 §3.1). It differs from version 1 only in what
    /// packets of the handshake look like and in how keys derive.
    pub const V2: Self = Self(0x6b33_43cf);

    /// Whether the transport implements this version.
    pub const fn is_supported(self) -> bool {
        self.0 == Self::V1.0 || self.0 == Self::V2.0
    }

    /// Whether a server can go on in version `other` with a client that
    /// started in this one (RFC 9368 §2.2). Versions 1 and 2 are compatible
    /// with each other (RFC 9369 §4), and each version is with itself.
    pub const fn is_compatible_with(self, other: Self) -> bool {
        self.0 == other.0 || (self.is_supported() && other.is_supported())
    }

    /// Whether the version is reserved to exercise version negotiation: the
    /// pattern `0x?a?a?a?a` (RFC 9000 §15).
    pub const fn is_reserved(self) -> bool {
        self.0 & 0x0f0f_0f0f == 0x0a0a_0a0a
    }
}

impl fmt::Debug for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Version({:#010x})", self.0)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}", self.0)
    }
}

/// Whether data flows on a stream in one or both directions (RFC 9000 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dir {
    /// Both endpoints send.
    Bidi,
    /// Only the endpoint that opened the stream sends.
    Uni,
}

/// A stream ID (RFC 9000 §2.1): who opened the stream, its direction, and its
/// index among the streams of that kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(u64);

impl StreamId {
    /// The lowest stream ID.
    pub(crate) const FIRST: Self = Self(0);
    /// How many streams of one kind can exist (RFC 9000 §4.6).
    pub(crate) const MAX_STREAMS: u64 = 1 << 60;

    /// The stream with this index among those `initiator` opens in this
    /// direction, or `None` if the index is 2^60 or more.
    pub const fn new(initiator: Side, dir: Dir, index: u64) -> Option<Self> {
        if index >= Self::MAX_STREAMS {
            return None;
        }
        let initiator = matches!(initiator, Side::Server) as u64;
        let dir = matches!(dir, Dir::Uni) as u64;
        Some(Self(index << 2 | dir << 1 | initiator))
    }

    /// The stream ID with this value, or `None` if it is 2^62 or more.
    pub const fn from_u64(value: u64) -> Option<Self> {
        if value < 1 << 62 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The numeric value.
    pub const fn into_u64(self) -> u64 {
        self.0
    }

    /// Who opened the stream.
    pub const fn initiator(self) -> Side {
        if self.0 & 0x1 == 0 {
            Side::Client
        } else {
            Side::Server
        }
    }

    /// The direction of the stream.
    pub const fn dir(self) -> Dir {
        if self.0 & 0x2 == 0 {
            Dir::Bidi
        } else {
            Dir::Uni
        }
    }

    /// The index among the streams with the same initiator and direction.
    pub const fn index(self) -> u64 {
        self.0 >> 2
    }
}

impl fmt::Debug for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamId({})", self.0)
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_versions_match_the_pattern() {
        assert!(Version(0x0a0a_0a0a).is_reserved());
        assert!(Version(0x1a2a_3afa).is_reserved());
        assert!(!Version::V1.is_reserved());
        assert!(!Version::NEGOTIATION.is_reserved());
        assert!(!Version(0x0a0a_0a0b).is_reserved());
    }

    #[test]
    fn versions_1_and_2_are_compatible() {
        let unknown = Version(0x709a_50c4);
        assert!(Version::V1.is_compatible_with(Version::V2));
        assert!(Version::V2.is_compatible_with(Version::V1));
        assert!(unknown.is_compatible_with(unknown));
        assert!(!unknown.is_compatible_with(Version::V2));
        assert!(!Version::V1.is_compatible_with(unknown));
        assert!(!unknown.is_supported() && !Version::V2.is_reserved());
    }

    /// RFC 9000 §2.1, Table 1.
    #[test]
    fn stream_ids_encode_initiator_and_direction() {
        let id = |side, dir| StreamId::new(side, dir, 3).map(StreamId::into_u64);
        assert_eq!(id(Side::Client, Dir::Bidi), Some(12));
        assert_eq!(id(Side::Server, Dir::Bidi), Some(13));
        assert_eq!(id(Side::Client, Dir::Uni), Some(14));
        assert_eq!(id(Side::Server, Dir::Uni), Some(15));
        assert_eq!(StreamId::new(Side::Client, Dir::Bidi, 1 << 60), None);
        assert_eq!(StreamId::from_u64(1 << 62), None);
        let stream = StreamId(15);
        assert_eq!(stream.initiator(), Side::Server);
        assert_eq!(stream.dir(), Dir::Uni);
        assert_eq!(stream.index(), 3);
    }
}
