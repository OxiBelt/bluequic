//! Connection IDs and stateless reset tokens.

use core::fmt;
use core::hash::{Hash, Hasher};

/// The longest connection ID of QUIC version 1 (RFC 9000 §17.2).
///
/// RFC 8999 allows up to 255 bytes in other versions; the packet parser keeps
/// those as slices.
pub const MAX_CID_LEN: usize = 20;

/// A connection ID of at most [`MAX_CID_LEN`] bytes, possibly empty.
#[derive(Clone, Copy, Default)]
pub struct ConnectionId {
    len: u8,
    // Bytes past `len` are zero.
    bytes: [u8; MAX_CID_LEN],
}

impl ConnectionId {
    /// The zero-length connection ID.
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; MAX_CID_LEN],
    };

    /// Copies a connection ID, refusing one longer than [`MAX_CID_LEN`].
    pub fn new(id: &[u8]) -> Result<Self, ConnectionIdTooLong> {
        let mut out = Self::EMPTY;
        out.bytes
            .get_mut(..id.len())
            .ok_or(ConnectionIdTooLong)?
            .copy_from_slice(id);
        // At most MAX_CID_LEN here.
        out.len = id.len() as u8;
        Ok(out)
    }

    /// The bytes of the connection ID.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The length in bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether this is the zero-length connection ID.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl TryFrom<&[u8]> for ConnectionId {
    type Error = ConnectionIdTooLong;

    fn try_from(id: &[u8]) -> Result<Self, Self::Error> {
        Self::new(id)
    }
}

impl AsRef<[u8]> for ConnectionId {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for ConnectionId {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for ConnectionId {}

impl Hash for ConnectionId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl PartialOrd for ConnectionId {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ConnectionId {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConnectionId({self})")
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_slice() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// A connection ID longer than QUIC version 1 allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionIdTooLong;

impl fmt::Display for ConnectionIdTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "connection ID longer than {MAX_CID_LEN} bytes")
    }
}

impl core::error::Error for ConnectionIdTooLong {}

/// A stateless reset token (RFC 9000 §10.3).
///
/// Whoever knows the token can end the connection, so `Debug` hides it and
/// comparison does not stop at the first difference (RFC 9000 §10.3.1).
#[derive(Clone, Copy)]
pub struct ResetToken([u8; Self::LEN]);

impl ResetToken {
    /// The length of a token.
    pub const LEN: usize = 16;

    /// Wraps the bytes of a token.
    pub const fn new(token: [u8; Self::LEN]) -> Self {
        Self(token)
    }

    /// The bytes of the token.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl PartialEq for ResetToken {
    fn eq(&self, other: &Self) -> bool {
        let difference = self
            .0
            .iter()
            .zip(&other.0)
            .fold(0, |acc, (a, b)| acc | (a ^ b));
        core::hint::black_box(difference) == 0
    }
}

impl Eq for ResetToken {}

impl fmt::Debug for ResetToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResetToken(..)")
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn connection_id_length_is_bounded() {
        assert_eq!(ConnectionId::new(&[7; 21]), Err(ConnectionIdTooLong));
        let longest = ConnectionId::new(&[7; 20]);
        assert_eq!(longest.map(|id| id.len()), Ok(20));
        assert_eq!(ConnectionId::new(&[]), Ok(ConnectionId::EMPTY));
    }

    #[test]
    fn connection_ids_of_different_lengths_differ() {
        assert_ne!(ConnectionId::new(&[0]), ConnectionId::new(&[0, 0]));
        let id = ConnectionId::new(&[0xab, 1]).map(|id| format!("{id}"));
        assert_eq!(id.as_deref(), Ok("ab01"));
    }

    #[test]
    fn reset_tokens_compare_and_stay_hidden() {
        let token = ResetToken::new([0x5a; 16]);
        let mut other = [0x5a; 16];
        assert_eq!(token, ResetToken::new(other));
        other[15] ^= 1;
        assert_ne!(token, ResetToken::new(other));
        assert_eq!(format!("{token:?}"), "ResetToken(..)");
    }
}
