//! Puts received data back in order.

use alloc::collections::{BTreeMap, VecDeque};

/// How many pieces may wait for the data between them, besides one for every
/// [`BYTES_PER_PIECE`] of the buffer's extent.
const MIN_PIECES: usize = 256;
/// A piece takes about this many bytes more than its data.
const BYTES_PER_PIECE: u64 = 64;

/// The data came in so many pieces that keeping them would take much more
/// memory than flow control accounts for. Packet loss does not do that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TooManyGaps;

/// Incoming bytes of a stream or of CRYPTO data at one level.
#[derive(Debug, Default)]
pub(crate) struct Assembler {
    /// Pieces of data that do not touch, by their offset. Memory follows the
    /// bytes received, not the offsets a peer claims.
    pieces: BTreeMap<u64, VecDeque<u8>>,
    /// How much was read. No piece starts below.
    offset: u64,
}

impl Assembler {
    /// How many bytes were read.
    pub(crate) const fn offset(&self) -> u64 {
        self.offset
    }

    /// How many bytes can be read now.
    pub(crate) fn readable(&self) -> usize {
        self.pieces.get(&self.offset).map_or(0, VecDeque::len)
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
        let end = start + data.len() as u64;

        let before = self.pieces.range(..=start).next_back();
        let key = before
            .filter(|(at, piece)| *at + piece.len() as u64 >= start)
            .map_or(start, |(at, _)| *at);
        let mut piece = self.pieces.remove(&key).unwrap_or_default();
        loop {
            let piece_end = key + piece.len() as u64;
            let next = self.pieces.range(key..).next().map(|(at, _)| *at);
            let fill_end = next.map_or(end, |next| next.min(end));
            if piece_end < fill_end {
                let range = (piece_end - start) as usize..(fill_end - start) as usize;
                piece.extend(&data[range]);
            }
            let piece_end = key + piece.len() as u64;
            match next.filter(|next| *next == piece_end) {
                Some(next) => piece = join(piece, self.pieces.remove(&next).unwrap_or_default()),
                None => break,
            }
        }
        self.pieces.insert(key, piece);

        let last = self.pieces.last_key_value();
        let extent = last.map_or(0, |(at, piece)| at + piece.len() as u64 - self.offset);
        if self.pieces.len() as u64 > MIN_PIECES as u64 + extent / BYTES_PER_PIECE {
            return Err(TooManyGaps);
        }
        Ok(())
    }

    /// Drops what was received from the offset `end` on.
    pub(crate) fn truncate(&mut self, end: u64) {
        self.pieces.split_off(&end);
        if let Some(mut last) = self.pieces.last_entry() {
            let len = usize::try_from(end - last.key()).unwrap_or(usize::MAX);
            last.get_mut().truncate(len);
        }
    }

    /// Copies the next bytes in order to `out`, and returns how many.
    pub(crate) fn read(&mut self, out: &mut [u8]) -> usize {
        let Some(mut piece) = self.pieces.remove(&self.offset) else {
            return 0;
        };
        let len = piece.len().min(out.len());
        let out = &mut out[..len];
        let (front, back) = piece.as_slices();
        let in_front = len.min(front.len());
        out[..in_front].copy_from_slice(&front[..in_front]);
        out[in_front..].copy_from_slice(&back[..len - in_front]);
        piece.drain(..len);
        self.offset += len as u64;
        if !piece.is_empty() {
            self.pieces.insert(self.offset, piece);
        }
        len
    }
}

/// Appends `second` to `first` by moving the shorter one, so that a byte moves
/// only a few times however the data arrives.
fn join(mut first: VecDeque<u8>, mut second: VecDeque<u8>) -> VecDeque<u8> {
    if first.len() >= second.len() {
        first.append(&mut second);
        return first;
    }
    second.reserve(first.len());
    for byte in first.into_iter().rev() {
        second.push_front(byte);
    }
    second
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
    fn a_shorter_end_drops_the_rest() {
        let mut assembler = Assembler::default();
        assembler.insert(0, b"abcd").unwrap();
        assembler.insert(6, b"ghij").unwrap();
        assembler.insert(12, b"mn").unwrap();
        assembler.truncate(8);
        assembler.insert(4, b"ef").unwrap();
        assert_eq!(read(&mut assembler, 100), b"abcdefgh");
        assembler.insert(8, b"ij").unwrap();
        assembler.truncate(3);
        assert_eq!((assembler.readable(), assembler.offset()), (0, 8));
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
    fn gaps_are_limited_by_the_extent() {
        let count = |distance: u64| {
            let mut assembler = Assembler::default();
            (0..)
                .take_while(|i| assembler.insert(1 + distance * i, b"x").is_ok())
                .count()
        };
        // Two bytes for each piece give credit for a 32nd of another one.
        assert_eq!(count(2), 264);
        // Losses at the size of packets are never too many.
        let mut assembler = Assembler::default();
        for i in 0..10_000 {
            assert_eq!(assembler.insert(1200 * i + 1, &[0; 1000]), Ok(()));
        }
    }

    #[test]
    fn memory_follows_the_data_and_not_its_offset() {
        let mut assembler = Assembler::default();
        assembler.insert(1 << 40, b"x").unwrap();
        assert_eq!(assembler.readable(), 0);
        assert!(assembler.pieces.values().all(|piece| piece.capacity() < 64));
    }

    #[test]
    fn touching_pieces_become_one() {
        let mut assembler = Assembler::default();
        for i in (0..100u8).rev() {
            assembler.insert(i.into(), &[i]).unwrap();
            assert_eq!(assembler.pieces.len(), 1);
        }
        assert_eq!(read(&mut assembler, 200), (0..100).collect::<Vec<u8>>());
        assert!(assembler.pieces.is_empty());
    }
}
