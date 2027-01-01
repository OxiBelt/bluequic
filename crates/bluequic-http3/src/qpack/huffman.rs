//! The Huffman code for strings (RFC 7541 §5.2 and Appendix B).
//!
//! The code is canonical: codes of one length are consecutive, in the order of
//! the symbols, and follow those of the length before. The lengths are
//! therefore all the data needed.

use alloc::vec::Vec;

/// The symbol that ends a string. It never occurs inside one.
const EOS: usize = 256;
const SYMBOLS: usize = EOS + 1;
const MIN_LEN: usize = 5;
const MAX_LEN: usize = 30;

/// How many bits the code of each symbol has.
#[rustfmt::skip]
const LENGTHS: [u8; SYMBOLS] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28,
    28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12,
    13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6,
    7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5,
    6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11,
    14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24,
    23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22,
    21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22,
    23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27,
    24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27,
    27, 27, 27, 27, 26, 30,
];

struct Code {
    /// The code of each symbol, in the lowest bits.
    codes: [u32; SYMBOLS],
    /// The symbols in the order of their codes.
    symbols: [u16; SYMBOLS],
    /// For each length, the first code, the number of codes, and the index of
    /// the first in `symbols`.
    first: [u32; MAX_LEN + 1],
    count: [u32; MAX_LEN + 1],
    index: [usize; MAX_LEN + 1],
    /// The symbol and length for a byte that starts with a code of at most 8
    /// bits, or a length of zero.
    short: [(u8, u8); 256],
}

static CODE: Code = build();

const fn build() -> Code {
    let mut code = Code {
        codes: [0; SYMBOLS],
        symbols: [0; SYMBOLS],
        first: [0; MAX_LEN + 1],
        count: [0; MAX_LEN + 1],
        index: [0; MAX_LEN + 1],
        short: [(0, 0); 256],
    };
    let (mut next, mut index) = (0, 0);
    let mut len = 1;
    while len <= MAX_LEN {
        next <<= 1;
        code.first[len] = next;
        code.index[len] = index;
        let mut symbol = 0;
        while symbol < SYMBOLS {
            if LENGTHS[symbol] as usize == len {
                code.codes[symbol] = next;
                code.symbols[index] = symbol as u16;
                if len <= 8 {
                    let mut byte = (next as usize) << (8 - len);
                    let end = (next as usize + 1) << (8 - len);
                    while byte < end {
                        code.short[byte] = (symbol as u8, len as u8);
                        byte += 1;
                    }
                }
                next += 1;
                index += 1;
            }
            symbol += 1;
        }
        code.count[len] = next - code.first[len];
        len += 1;
    }
    code
}

/// How many bytes `value` takes when encoded.
pub(super) fn encoded_len(value: &[u8]) -> usize {
    let bits = value
        .iter()
        .map(|byte| usize::from(LENGTHS[usize::from(*byte)]));
    bits.sum::<usize>().div_ceil(8)
}

pub(super) fn encode(value: &[u8], out: &mut Vec<u8>) {
    // The lowest `bits` bits of `buffer` wait for more.
    let (mut buffer, mut bits) = (0u64, 0);
    for byte in value {
        let symbol = usize::from(*byte);
        buffer = buffer << LENGTHS[symbol] | u64::from(CODE.codes[symbol]);
        bits += u32::from(LENGTHS[symbol]);
        while bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if bits > 0 {
        // The rest is filled with ones, the start of the end symbol.
        out.push((buffer << (8 - bits)) as u8 | (0xff >> bits));
    }
}

/// Why a string was not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HuffmanError {
    /// No encoder makes such a string.
    Invalid,
    /// It has more than the permitted number of bytes.
    TooLong,
}

/// Appends what `input` stands for, up to `max` bytes.
pub(super) fn decode(input: &[u8], max: usize, out: &mut Vec<u8>) -> Result<(), HuffmanError> {
    let end = out.len().saturating_add(max);
    let mut input = input.iter();
    // The highest `bits` bits of `window` are input; ones follow.
    let (mut window, mut bits) = (u64::MAX, 0u32);
    loop {
        while bits <= 56
            && let Some(byte) = input.next()
        {
            let shift = 56 - bits;
            window = window & !(0xff << shift) | u64::from(*byte) << shift;
            bits += 8;
        }
        if bits == 0 {
            return Ok(());
        }
        let (symbol, len) = next_symbol(window);
        if len > bits {
            // Only the padding can be shorter than a code: less than a byte
            // of ones.
            return if bits < 8 && window == u64::MAX {
                Ok(())
            } else {
                Err(HuffmanError::Invalid)
            };
        }
        let Ok(symbol) = u8::try_from(symbol) else {
            return Err(HuffmanError::Invalid);
        };
        if out.len() == end {
            return Err(HuffmanError::TooLong);
        }
        out.push(symbol);
        window = window << len | ((1 << len) - 1);
        bits -= len;
    }
}

/// The symbol at the front of `window`, and the length of its code.
fn next_symbol(window: u64) -> (u16, u32) {
    let (symbol, len) = CODE.short[(window >> 56) as usize];
    if len > 0 {
        return (symbol.into(), len.into());
    }
    for len in MIN_LEN..MAX_LEN {
        let code = (window >> (64 - len)) as u32;
        if let Some(offset) = code.checked_sub(CODE.first[len])
            && offset < CODE.count[len]
        {
            return (CODE.symbols[CODE.index[len] + offset as usize], len as u32);
        }
    }
    // The code is complete, so what is left has the largest length.
    let offset = (window >> (64 - MAX_LEN)) as u32 - CODE.first[MAX_LEN];
    let index = CODE.index[MAX_LEN] + offset as usize;
    (CODE.symbols[index], MAX_LEN as u32)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn encoded(value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(value, &mut out);
        assert_eq!(out.len(), encoded_len(value));
        out
    }

    fn decoded(input: &[u8]) -> Result<Vec<u8>, HuffmanError> {
        let mut out = Vec::new();
        decode(input, 10_000, &mut out).map(|()| out)
    }

    /// RFC 7541 Appendix C.4 and C.6.
    #[test]
    fn strings_match_the_rfc_7541_examples() {
        let cases: [(&[u8], &[u8]); 4] = [
            (
                b"www.example.com",
                b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
            ),
            (b"no-cache", b"\xa8\xeb\x10\x64\x9c\xbf"),
            (b"302", b"\x64\x02"),
            (
                b"Mon, 21 Oct 2013 20:13:21 GMT",
                b"\xd0\x7a\xbe\x94\x10\x54\xd4\x44\xa8\x20\x05\x95\x04\x0b\x81\x66\
                  \xe0\x82\xa6\x2d\x1b\xff",
            ),
        ];
        for (value, bytes) in cases {
            assert_eq!(encoded(value), bytes);
            assert_eq!(decoded(bytes).unwrap(), value);
        }
    }

    /// The last codes of RFC 7541 Appendix B, which depend on all before.
    #[test]
    fn the_code_is_the_published_one() {
        for (symbol, code, len) in [
            (usize::from(b'0'), 0x0, 5),
            (usize::from(b'z'), 0x7b, 7),
            (usize::from(b'\\'), 0x7fff0, 19),
            (249, 0xffffffe, 28),
            (22, 0x3ffffffe, 30),
            (EOS, 0x3fffffff, 30),
        ] {
            assert_eq!((CODE.codes[symbol], LENGTHS[symbol]), (code, len));
        }
    }

    #[test]
    fn all_bytes_round_trip() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decoded(&encoded(&all)).unwrap(), all);
        for byte in 0..=255 {
            for len in 1..10 {
                let value = &[byte; 10][..len];
                assert_eq!(decoded(&encoded(value)).unwrap(), value);
            }
        }
        assert_eq!(decoded(&[]).unwrap(), b"");
    }

    #[test]
    fn invalid_strings_are_refused() {
        for input in [
            // Padding of a whole byte, and one that is not all ones.
            &b"\xff"[..],
            b"\x64\x02\xff",
            b"\x64\x00\x00",
            // '0' and zeros.
            b"\x00",
            // The end symbol.
            b"\xff\xff\xff\xff",
            b"\xff\xff\xff\xfc",
        ] {
            assert_eq!(decoded(input), Err(HuffmanError::Invalid), "{input:x?}");
        }
        let mut out = Vec::new();
        let input = encoded(b"12345");
        assert_eq!(decode(&input, 4, &mut out), Err(HuffmanError::TooLong));
        out.clear();
        assert_eq!(decode(&input, 5, &mut out), Ok(()));
    }
}
