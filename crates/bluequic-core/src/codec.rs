//! Reading and writing the fields of packets, frames and transport
//! parameters.

use alloc::vec::Vec;
use core::fmt;

/// The largest value of a variable-length integer (RFC 9000 §16).
const MAX: u64 = (1 << 62) - 1;

/// An integer below 2^62, which fits QUIC's variable-length encoding (RFC 9000
/// §16).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarInt(u64);

impl VarInt {
    /// The largest value, 2^62 - 1.
    pub const MAX: Self = Self(MAX);

    /// A small value.
    pub const fn from_u32(value: u32) -> Self {
        // `u64::from` is not `const`.
        Self(value as u64)
    }

    /// The value, or `None` if it is 2^62 or more.
    pub const fn from_u64(value: u64) -> Option<Self> {
        if value <= MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The value as an integer.
    pub const fn into_u64(self) -> u64 {
        self.0
    }
}

impl From<u32> for VarInt {
    fn from(value: u32) -> Self {
        Self::from_u32(value)
    }
}

impl From<VarInt> for u64 {
    fn from(value: VarInt) -> Self {
        value.0
    }
}

impl fmt::Debug for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The input ended inside a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnexpectedEnd;

/// Reads fields from the front of a byte slice.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.rest.len()
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], UnexpectedEnd> {
        let (array, rest) = self.rest.split_first_chunk().ok_or(UnexpectedEnd)?;
        self.rest = rest;
        Ok(*array)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], UnexpectedEnd> {
        let (bytes, rest) = self.rest.split_at_checked(len).ok_or(UnexpectedEnd)?;
        self.rest = rest;
        Ok(bytes)
    }

    /// Everything left.
    pub(crate) fn take_rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.rest)
    }

    /// The bytes read between this state of the reader and a `later` one.
    pub(crate) fn until(&self, later: &Self) -> &'a [u8] {
        &self.rest[..self.rest.len() - later.rest.len()]
    }

    /// Skips the zero bytes at the front.
    pub(crate) fn skip_zeros(&mut self) {
        let zeros = self.rest.iter().take_while(|byte| **byte == 0).count();
        self.rest = &self.rest[zeros..];
    }

    pub(crate) fn u8(&mut self) -> Result<u8, UnexpectedEnd> {
        self.array().map(|[byte]| byte)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, UnexpectedEnd> {
        self.array().map(u32::from_be_bytes)
    }

    /// A variable-length integer, in any of its encodings.
    pub(crate) fn varint(&mut self) -> Result<u64, UnexpectedEnd> {
        let first = *self.rest.first().ok_or(UnexpectedEnd)?;
        Ok(match first >> 6 {
            0 => u64::from(self.u8()? & 0x3f),
            1 => u64::from(u16::from_be_bytes(self.array()?) & 0x3fff),
            2 => u64::from(self.u32()? & 0x3fff_ffff),
            _ => u64::from_be_bytes(self.array()?) & MAX,
        })
    }

    /// A variable-length integer and that many bytes.
    pub(crate) fn varint_bytes(&mut self) -> Result<&'a [u8], UnexpectedEnd> {
        // A length that does not fit in memory is past the end too.
        let len = usize::try_from(self.varint()?).map_err(|_| UnexpectedEnd)?;
        self.bytes(len)
    }

    /// One byte of length and that many bytes.
    pub(crate) fn u8_bytes(&mut self) -> Result<&'a [u8], UnexpectedEnd> {
        let len = self.u8()?;
        self.bytes(usize::from(len))
    }
}

/// How many bytes the shortest encoding of `value` takes.
pub(crate) const fn varint_len(value: u64) -> usize {
    match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    }
}

/// Appends the shortest encoding of `value`.
///
/// The transport keeps every value it sends below 2^62; a larger one, which
/// would be a bug, is sent as the largest value rather than as another one.
pub(crate) fn put_varint(out: &mut Vec<u8>, value: u64) {
    debug_assert!(value <= MAX, "{value} is not a variable-length integer");
    let value = value.min(MAX);
    match varint_len(value) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Appends `bytes` after their length as a variable-length integer.
pub(crate) fn put_varint_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Calls `check` with many corrupted copies of `valid`: bytes replaced and the
/// end cut off, reproducibly.
#[cfg(test)]
pub(crate) fn for_each_corruption(valid: &[u8], mut check: impl FnMut(&[u8])) {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as usize % below
    };
    for _ in 0..20_000 {
        let mut bytes = valid.to_vec();
        for _ in 0..=random(3) {
            let index = random(bytes.len());
            bytes[index] = random(256) as u8;
        }
        bytes.truncate(1 + random(2 * bytes.len()));
        check(&bytes);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// RFC 9000 Appendix A.1.
    #[test]
    fn decodes_the_rfc_9000_examples() {
        let cases: [(&[u8], u64); 5] = [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            (&[0x40, 0x25], 37),
        ];
        for (bytes, value) in cases {
            let mut reader = Reader::new(bytes);
            assert_eq!(reader.varint(), Ok(value));
            assert!(reader.is_empty());
        }
    }

    #[test]
    fn varints_round_trip_at_the_size_boundaries() {
        let sizes = [(0x3f, 1), (0x3fff, 2), (0x3fff_ffff, 4), (MAX, 8)];
        for (largest, size) in sizes {
            for value in [largest, largest - 1, (largest + 1) & MAX] {
                let mut out = Vec::new();
                put_varint(&mut out, value);
                assert_eq!(out.len(), varint_len(value));
                assert_eq!(Reader::new(&out).varint(), Ok(value));
            }
            assert_eq!(varint_len(largest), size);
        }
    }

    #[test]
    fn truncated_fields_are_refused() {
        for bytes in [&[][..], &[0x40], &[0x80, 0, 0], &[0xc0, 0, 0, 0, 0, 0, 0]] {
            assert_eq!(Reader::new(bytes).varint(), Err(UnexpectedEnd));
        }
        // A length of 2^62 - 1 with nothing behind it.
        assert_eq!(Reader::new(&[0xff; 8]).varint_bytes(), Err(UnexpectedEnd));
        assert_eq!(Reader::new(&[2, 0]).u8_bytes(), Err(UnexpectedEnd));
    }

    #[test]
    fn varint_values_are_bounded() {
        assert_eq!(VarInt::from_u64(MAX), Some(VarInt::MAX));
        assert_eq!(VarInt::from_u64(MAX + 1), None);
    }
}
