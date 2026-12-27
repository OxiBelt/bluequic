//! Puts received data back in order.

use alloc::collections::VecDeque;

use crate::range_set::RangeSet;

/// More gaps than this in one stream are not the result of packet loss, but an
/// attempt to use memory: each gap costs more than the byte that makes it.
const MAX_RANGES: usize = 8192;

/// Too many gaps; see [`MAX_RANGES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TooManyGaps;

/// Incoming bytes of a stream or of CRYPTO data at one level.
///
/// The buffer extends from the first unread byte to the last received one, so
/// the flow control limit bounds it.
#[derive(Debug, Default)]
pub(crate) struct Assembler {
    /// The bytes from `offset` on; those not received yet are zero.
    data: VecDeque<u8>,
    /// How much was read.
    offset: u64,
    /// What was received from `offset` on.
    received: RangeSet,
}

impl Assembler {
    /// How many bytes were read.
    pub(crate) const fn offset(&self) -> u64 {
        self.offset
    }

    /// How many bytes can be read now.
    pub(crate) fn readable(&self) -> usize {
        match self.received.first() {
            Some(range) if range.start == self.offset => (range.end - range.start) as usize,
            _ => 0,
        }
    }

    /// Whether every byte below `end` was received.
    pub(crate) fn is_complete_to(&self, end: u64) -> bool {
        self.offset + self.readable() as u64 >= end
    }

    /// Stores data at a stream offset. What was read or received before is
    /// ignored.
    pub(crate) fn insert(&mut self, offset: u64, data: &[u8]) -> Result<(), TooManyGaps> {
        let skip = self.offset.saturating_sub(offset);
        let Some(data) = usize::try_from(skip).ok().and_then(|skip| data.get(skip..)) else {
            return Ok(());
        };
        if data.is_empty() {
            return Ok(());
        }
        let start = offset.max(self.offset);
        let index = (start - self.offset) as usize;
        let end = index + data.len();
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        // Rewriting bytes received before is harmless: whichever copy wins,
        // the peer sent it.
        let (front, back) = self.data.as_mut_slices();
        let split = front.len();
        if index < split {
            let in_front = data.len().min(split - index);
            front[index..index + in_front].copy_from_slice(&data[..in_front]);
            back[..data.len() - in_front].copy_from_slice(&data[in_front..]);
        } else {
            back[index - split..end - split].copy_from_slice(data);
        }
        self.received.insert(start..start + data.len() as u64);
        if self.received.range_count() > MAX_RANGES {
            return Err(TooManyGaps);
        }
        Ok(())
    }

    /// Copies the next bytes in order to `out`, and returns how many.
    pub(crate) fn read(&mut self, out: &mut [u8]) -> usize {
        let len = self.readable().min(out.len());
        let out = &mut out[..len];
        let (front, back) = self.data.as_slices();
        let in_front = len.min(front.len());
        out[..in_front].copy_from_slice(&front[..in_front]);
        out[in_front..].copy_from_slice(&back[..len - in_front]);
        self.data.drain(..len);
        self.received.remove(self.offset..self.offset + len as u64);
        self.offset += len as u64;
        len
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use alloc::vec::Vec;

    use super::*;

    fn read(assembler: &mut Assembler, max: usize) -> Vec<u8> {
        let mut out = alloc::vec![0; max];
        let len = assembler.read(&mut out);
        out.truncate(len);
        out
    }

    #[test]
    fn data_is_read_in_order() {
        let mut assembler = Assembler::default();
        assembler.insert(3, b"def").unwrap();
        assert_eq!(assembler.readable(), 0);
        assert!(assembler.is_complete_to(0) && !assembler.is_complete_to(1));
        assembler.insert(0, b"abcd").unwrap();
        assert_eq!(read(&mut assembler, 4), b"abcd");
        assembler.insert(1, b"bcdefg").unwrap();
        assert_eq!(read(&mut assembler, 100), b"efg");
        assembler.insert(0, b"abc").unwrap();
        assert_eq!(assembler.readable(), 0);
        assert_eq!(assembler.offset(), 7);
        assert!(assembler.is_complete_to(7));
    }

    #[test]
    fn any_order_gives_the_same_bytes() {
        let expected: Vec<u8> = (0..2000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut state = 7usize;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 12) % below
        };
        for _ in 0..20 {
            let mut assembler = Assembler::default();
            let mut actual = Vec::new();
            while actual.len() < expected.len() {
                // Within 300 bytes of the reader, as flow control would have it.
                let start = (actual.len() + random(300)).saturating_sub(50);
                let end = (start + random(80)).min(expected.len());
                if start < end {
                    assembler
                        .insert(start as u64, &expected[start..end])
                        .unwrap();
                }
                actual.extend(read(&mut assembler, random(60)));
            }
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn gaps_are_limited() {
        let mut assembler = Assembler::default();
        let mut inserts = (0..).map(|i| assembler.insert(1 + 2 * i, b"x"));
        assert!(
            inserts
                .by_ref()
                .take(MAX_RANGES)
                .all(|result| result.is_ok())
        );
        assert_eq!(inserts.next(), Some(Err(TooManyGaps)));
    }
}
