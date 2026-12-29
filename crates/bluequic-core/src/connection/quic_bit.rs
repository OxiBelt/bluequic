//! The QUIC bit of the packets that a connection sends (RFC 9287).

use crate::crypto::RandomSource;

/// Decides on the QUIC bit of each packet. By default it is always 1.
#[derive(Debug, Default)]
pub(super) struct QuicBit {
    /// Whether the peer takes packets with either value.
    is_greased: bool,
    /// Random bits that no packet has used yet, below a 1.
    unused: u64,
}

impl QuicBit {
    /// Gives the bit an unpredictable value from now on. Only the peer's
    /// transport parameters of this very connection permit it (§3.1).
    pub(super) fn grease(&mut self) {
        self.is_greased = true;
    }

    /// Whether the bit of the next packet is 0.
    pub(super) fn is_cleared(&mut self, random: &dyn RandomSource) -> bool {
        if !self.is_greased {
            return false;
        }
        if self.unused <= 1 {
            let mut bits = [0; 8];
            // Without randomness, 1 is always right.
            if random.fill(&mut bits).is_err() {
                return false;
            }
            self.unused = u64::from_le_bytes(bits) | 1 << 63;
        }
        let bit = self.unused & 1;
        self.unused >>= 1;
        bit == 0
    }
}
