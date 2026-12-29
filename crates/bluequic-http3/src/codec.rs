//! Variable-length integers (RFC 9000 §16) in data that arrives in pieces.

use alloc::vec::Vec;

use bluequic_core::VarInt;

/// Reads an integer from the front of `input`. Returns it with its length, or
/// `None` if `input` ends before it does.
pub(crate) fn read_varint(input: &[u8]) -> Option<(VarInt, usize)> {
    let len = 1 << (input.first()? >> 6);
    let bytes = input.get(..len)?;
    let value = bytes
        .iter()
        .fold(0, |value, byte| value << 8 | u64::from(*byte));
    let value = value & (u64::MAX >> (64 - 8 * len + 2));
    Some((VarInt::from_u64(value)?, len))
}

/// Appends the shortest encoding of `value`.
pub(crate) fn put_varint(out: &mut Vec<u8>, value: VarInt) {
    let value = value.into_u64();
    match value {
        0..0x40 => out.push(value as u8),
        0x40..0x4000 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

#[cfg(test)]
mod tests {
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
            let expected = VarInt::from_u64(value).map(|value| (value, bytes.len()));
            assert_eq!(read_varint(bytes), expected);
            for end in 0..bytes.len() {
                assert_eq!(read_varint(&bytes[..end]), None);
            }
        }
    }

    #[test]
    fn integers_round_trip_at_the_size_boundaries() {
        let sizes = [(0x3f, 1), (0x3fff, 2), (0x3fff_ffff, 4), ((1 << 62) - 1, 8)];
        for (largest, size) in sizes {
            for value in [largest - 1, largest, (largest + 1) % (1 << 62)] {
                let Some(value) = VarInt::from_u64(value) else {
                    unreachable!("{value}");
                };
                let mut out = Vec::new();
                put_varint(&mut out, value);
                assert_eq!(read_varint(&out), Some((value, out.len())));
                if value.into_u64() == largest {
                    assert_eq!(out.len(), size);
                }
            }
        }
    }
}
