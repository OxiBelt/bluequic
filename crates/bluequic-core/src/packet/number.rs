//! Packet number truncation and recovery (RFC 9000 §17.1, Appendix A).

use alloc::vec::Vec;

/// The number of packets a space can hold: numbers go up to 2^62 - 1.
const LIMIT: u64 = 1 << 62;

/// A packet number as a header carries it: its low one to four bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacketNumber {
    truncated: u32,
    len: u8,
}

impl PacketNumber {
    /// Truncates `full` so that the peer can recover it, given the largest
    /// packet number it acknowledged.
    ///
    /// `n` bits suffice if 2^n is more than twice the distance to
    /// `largest_acked` (RFC 9000 §17.1, Appendix A.2 with erratum 9281).
    pub(crate) fn truncate(full: u64, largest_acked: Option<u64>) -> Self {
        let distance = match largest_acked {
            Some(acked) => full.saturating_sub(acked),
            None => full.saturating_add(1),
        };
        let len = match distance.saturating_mul(2) {
            0..0x100 => 1,
            0x100..0x1_0000 => 2,
            0x1_0000..0x100_0000 => 3,
            _ => 4,
        };
        Self {
            truncated: full as u32,
            len,
        }
    }

    /// The packet number that a header carries as its `len` low bytes, one to
    /// four.
    pub(crate) const fn from_truncated(truncated: u32, len: usize) -> Self {
        debug_assert!(len >= 1 && len <= 4);
        Self {
            truncated,
            len: len as u8,
        }
    }

    /// The length of the field in bytes, 1 to 4.
    pub(crate) const fn len(self) -> usize {
        self.len as usize
    }

    /// The length as the first byte of a header encodes it.
    pub(super) const fn length_bits(self) -> u8 {
        self.len - 1
    }

    pub(super) fn write(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.truncated.to_be_bytes()[4 - self.len()..]);
    }

    /// The full packet number: the one closest to what follows the largest
    /// number received so far (RFC 9000 Appendix A.3). Always below 2^62.
    pub(crate) fn expand(self, largest_received: Option<u64>) -> u64 {
        let expected = largest_received.map_or(0, |largest| largest.saturating_add(1));
        let window = 1u64 << (8 * u32::from(self.len));
        let half = window / 2;
        let candidate = (expected & !(window - 1)) | (u64::from(self.truncated) & (window - 1));
        if candidate.saturating_add(half) <= expected && candidate < LIMIT - window {
            candidate + window
        } else if (candidate > expected.saturating_add(half) && candidate >= window)
            // After the last packet number, what comes next does not exist.
            || candidate >= LIMIT
        {
            candidate - window
        } else {
            candidate
        }
    }
}
