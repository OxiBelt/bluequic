//! What accompanies a UDP datagram between the transport and the I/O layer.

use core::net::{IpAddr, SocketAddr};

/// An ECN codepoint other than Not-ECT (RFC 3168 §5, RFC 9000 §13.4).
///
/// The discriminants are the two ECN bits of the IP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EcnCodepoint {
    /// ECT(1).
    Ect1 = 0b01,
    /// ECT(0), which the transport sends.
    Ect0 = 0b10,
    /// Congestion experienced.
    Ce = 0b11,
}

impl EcnCodepoint {
    /// The codepoint in the two low bits of the IPv4 TOS byte or IPv6 traffic
    /// class; `None` for Not-ECT. The other bits are ignored.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0b11 {
            0b01 => Some(Self::Ect1),
            0b10 => Some(Self::Ect0),
            0b11 => Some(Self::Ce),
            _ => None,
        }
    }

    /// The two ECN bits.
    pub const fn bits(self) -> u8 {
        self as u8
    }
}

/// Tells the sockets of an endpoint apart.
///
/// The I/O layer chooses the numbers and must not use one again for another
/// socket. With a single socket the default will do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketId(pub u64);

/// Where a datagram arrived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalAddress {
    /// The socket that received it.
    pub socket: SocketId,
    /// The address it was sent to, if known. A socket can have several.
    pub ip: Option<IpAddr>,
}

impl LocalAddress {
    /// Whether both are the same address, as far as is known.
    pub(crate) fn matches(&self, other: &Self) -> bool {
        let same_ip = match (self.ip, other.ip) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        self.socket == other.socket && same_ip
    }
}

/// One or more datagrams to send, whose bytes are in the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Transmit {
    /// Where to send.
    pub destination: SocketAddr,
    /// The socket to send from. The peer knows the path by its address.
    pub socket: SocketId,
    /// The local address to send from, if it matters: the address the
    /// connection's packets arrive at on this path.
    pub source_ip: Option<IpAddr>,
    /// The ECN codepoint to set, if any.
    pub ecn: Option<EcnCodepoint>,
    /// How many bytes of the buffer to send.
    pub size: usize,
    /// If set, `size` bytes hold several datagrams of this size, the last of
    /// which may be shorter. If `None`, they are one datagram.
    pub segment_size: Option<usize>,
}

impl Transmit {
    /// One datagram of `size` bytes to `destination`, from the default socket.
    pub const fn new(destination: SocketAddr, size: usize) -> Self {
        Self {
            destination,
            socket: SocketId(0),
            source_ip: None,
            ecn: None,
            size,
            segment_size: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecn_bits_round_trip() {
        assert_eq!(EcnCodepoint::from_bits(0b1111_1100), None);
        for bits in 1..4 {
            assert_eq!(
                EcnCodepoint::from_bits(bits).map(EcnCodepoint::bits),
                Some(bits)
            );
        }
    }
}
