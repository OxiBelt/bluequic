//! Integers and strings that start inside a byte (RFC 9204 §4.1).

use alloc::vec::Vec;

use bluequic_core::VarInt;

use super::huffman::{self, HuffmanError};

/// Why something could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadError {
    /// The input ends before it does.
    Incomplete,
    /// It is a string that is longer than permitted.
    TooLong,
    /// It is an integer of more than 62 bits, or one with too much padding.
    TooLarge,
    /// No encoder makes such input.
    Invalid,
}

/// How many bytes an integer may take after the first one. 62 bits need 9; a
/// few more allow for padding with zeros.
const MAX_CONTINUATION: usize = 10;

/// Reads from the front of a byte slice.
#[derive(Clone, Copy, Debug)]
pub(super) struct Reader<'a> {
    pub(super) rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    /// The byte that says what follows. It stays, because an integer starts
    /// in it.
    pub(super) fn peek(&self) -> Result<u8, ReadError> {
        self.rest.first().copied().ok_or(ReadError::Incomplete)
    }

    /// An integer that starts in the lowest `bits` bits of the next byte.
    pub(super) fn integer(&mut self, bits: u32) -> Result<u64, ReadError> {
        let mask = 0xff >> (8 - bits);
        let first = self.peek()? & mask;
        self.rest = &self.rest[1..];
        let mut value = u64::from(first);
        if first < mask {
            return Ok(value);
        }
        for index in 0..MAX_CONTINUATION {
            let byte = self.peek()?;
            self.rest = &self.rest[1..];
            let part = u64::from(byte & 0x7f);
            // Zeros can be shifted by any amount.
            if part > 0 {
                let part = part
                    .checked_shl(7 * index as u32)
                    .filter(|shifted| shifted >> (7 * index) == part);
                value = part
                    .and_then(|part| value.checked_add(part))
                    .filter(|value| *value <= VarInt::MAX.into_u64())
                    .ok_or(ReadError::TooLarge)?;
            }
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(ReadError::TooLarge)
    }

    /// A string whose Huffman flag is the highest of the lowest `bits` bits
    /// of the next byte. Appends its content to `out`, at most `max` bytes.
    ///
    /// A string that is too long is reported before all of it is there.
    pub(super) fn string(
        &mut self,
        bits: u32,
        max: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ReadError> {
        let is_huffman = self.peek()? & (1 << (bits - 1)) != 0;
        let len = self.integer(bits - 1)?;
        // The longest code has 30 bits.
        let max_len = if is_huffman {
            max.saturating_mul(4)
        } else {
            max
        };
        let len = usize::try_from(len).map_err(|_| ReadError::TooLong)?;
        if len > max_len {
            return Err(ReadError::TooLong);
        }
        let (string, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(ReadError::Incomplete)?;
        self.rest = rest;
        if is_huffman {
            huffman::decode(string, max, out).map_err(|error| match error {
                HuffmanError::Invalid => ReadError::Invalid,
                HuffmanError::TooLong => ReadError::TooLong,
            })
        } else {
            out.extend_from_slice(string);
            Ok(())
        }
    }
}

/// Appends an integer that starts in the lowest `bits` bits of a byte whose
/// other bits are `flags`.
pub(super) fn put_integer(out: &mut Vec<u8>, flags: u8, bits: u32, value: u64) {
    let mask = 0xff >> (8 - bits);
    if value < u64::from(mask) {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask);
    let mut value = value - u64::from(mask);
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Appends a string whose Huffman flag is the highest of the lowest `bits`
/// bits of a byte whose bits above are `flags`.
pub(super) fn put_string(out: &mut Vec<u8>, flags: u8, bits: u32, value: &[u8]) {
    let len = huffman::encoded_len(value);
    if len < value.len() {
        put_integer(out, flags | 1 << (bits - 1), bits - 1, len as u64);
        huffman::encode(value, out);
    } else {
        put_integer(out, flags, bits - 1, value.len() as u64);
        out.extend_from_slice(value);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::vec;

    use super::*;

    /// RFC 7541 Appendix C.1.
    #[test]
    fn integers_match_the_rfc_7541_examples() {
        for (bits, value, bytes) in [
            (5, 10, &[0b01010][..]),
            (5, 1337, &[0b11111, 0b1001_1010, 0b0000_1010]),
            (8, 42, &[42]),
        ] {
            let mut out = Vec::new();
            put_integer(&mut out, 0, bits, value);
            assert_eq!(out, bytes);
            assert_eq!(Reader::new(bytes).integer(bits), Ok(value));
        }
    }

    #[test]
    fn integers_round_trip_with_every_prefix() {
        let max = VarInt::MAX.into_u64();
        for bits in 3..=8 {
            let edge = (1 << bits) - 1;
            for value in [0, edge - 1, edge, edge + 127, edge + 128, max - 1, max] {
                let flags = ((0xff00u32 >> (8 - bits)) & 0xff) as u8 & !(edge as u8);
                let mut out = Vec::new();
                put_integer(&mut out, flags, bits, value);
                let mut reader = Reader::new(&out);
                assert_eq!(reader.integer(bits), Ok(value));
                assert!(reader.rest.is_empty());
                for end in 0..out.len() {
                    let result = Reader::new(&out[..end]).integer(bits);
                    assert_eq!(result, Err(ReadError::Incomplete));
                }
            }
        }
    }

    #[test]
    fn integers_are_bounded() {
        let mut out = Vec::new();
        put_integer(&mut out, 0, 8, VarInt::MAX.into_u64() + 1);
        assert_eq!(Reader::new(&out).integer(8), Err(ReadError::TooLarge));
        assert_eq!(
            Reader::new(&[0xff; 20]).integer(8),
            Err(ReadError::TooLarge)
        );
        // Padding with zeros is permitted, but not without end.
        assert_eq!(Reader::new(&[0xff, 0x80, 0x80, 0]).integer(8), Ok(255));
        let mut padded = vec![0x80; 30];
        padded[0] = 0xff;
        assert_eq!(Reader::new(&padded).integer(8), Err(ReadError::TooLarge));
    }

    #[test]
    fn strings_round_trip_and_are_bounded() {
        for value in [&b""[..], b"a", b"www.example.com", b"\0\x01\x02\xff"] {
            let mut bytes = Vec::new();
            put_string(&mut bytes, 0, 8, value);
            let mut out = Vec::new();
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.string(8, value.len(), &mut out), Ok(()));
            assert_eq!((out.as_slice(), reader.rest), (value, &[][..]));
            if let Some(max) = value.len().checked_sub(1) {
                let result = Reader::new(&bytes).string(8, max, &mut Vec::new());
                assert_eq!(result, Err(ReadError::TooLong));
                let result = Reader::new(&bytes[..bytes.len() - 1]).string(8, 99, &mut Vec::new());
                assert_eq!(result, Err(ReadError::Incomplete));
            }
        }
        // Reported by the length alone.
        let result = Reader::new(&[0x7f, 0x80, 0x10]).string(8, 1000, &mut Vec::new());
        assert_eq!(result, Err(ReadError::TooLong));
    }
}
