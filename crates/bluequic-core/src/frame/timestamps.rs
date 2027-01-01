//! The timestamps in ACK_RECEIVE_TIMESTAMPS and PATH_ACK_RECEIVE_TIMESTAMPS
//! frames (draft-ietf-quic-receive-ts-04 §4.1).

use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;

use super::ack::write_ack_as;
use super::{EcnCounts, ty};
use crate::codec::{Reader, put_varint, varint_len};

/// The largest valid timestamp or difference of two, in microseconds (§6.1).
pub(crate) const MAX_TIMESTAMP: u64 = (1 << 62) - 1;

/// The Receive Timestamps fields of a frame, whose structure and packet
/// numbers were checked when it was parsed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Timestamps<'a> {
    /// The Largest Acknowledged field of the frame.
    largest: u64,
    count: u64,
    /// The Timestamp Range fields.
    ranges: &'a [u8],
}

impl<'a> Timestamps<'a> {
    pub(super) const fn new(largest: u64, count: u64, ranges: &'a [u8]) -> Self {
        Self {
            largest,
            count,
            ranges,
        }
    }

    /// How many timestamps there are.
    pub(crate) const fn count(&self) -> u64 {
        self.count
    }

    /// The packet numbers with their Timestamp Delta fields, in the order of
    /// the frame. The exponent is not applied.
    pub(crate) fn deltas(&self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let largest = self.largest;
        let mut reader = Reader::new(self.ranges);
        // The next number of the current range, and how many it still has.
        let mut range = (0, 0);
        core::iter::from_fn(move || {
            if range.1 == 0 {
                let first = largest - reader.varint().ok()?;
                range = (first, reader.varint().ok()? + 1);
            }
            let number = range.0;
            range = (number.saturating_sub(1), range.1 - 1);
            Some((number, reader.varint().ok()?))
        })
    }
}

impl fmt::Debug for Timestamps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.deltas()).finish()
    }
}

/// Appends an ACK_RECEIVE_TIMESTAMPS frame, or a PATH_ACK_RECEIVE_TIMESTAMPS
/// frame of a `path` (§5), with all of `ranges`, which are as for
/// [`write_ack`](super::write_ack), and with as many timestamps as fit into
/// `limit`.
///
/// `timestamps` are the packet numbers with the time of each since the basis,
/// in the unit of the peer. They come in the order of the frame: the time
/// never increases, and no packet number is above that of the first range.
/// Returns how many of them the frame has. If there is room for none, nothing
/// is appended.
pub(crate) fn write_ack_with_timestamps(
    out: &mut Vec<u8>,
    path: Option<u32>,
    limit: usize,
    ranges: impl ExactSizeIterator<Item = RangeInclusive<u64>> + Clone,
    delay: u64,
    ecn: Option<EcnCounts>,
    timestamps: impl Iterator<Item = (u64, u64)>,
) -> usize {
    let Some(largest) = ranges.clone().next().map(|range| *range.end()) else {
        return 0;
    };
    let start = out.len();
    let ty = match (path, ecn) {
        (None, None) => ty::ACK_RECEIVE_TIMESTAMPS,
        (None, Some(_)) => ty::ACK_RECEIVE_TIMESTAMPS_ECN,
        (Some(_), None) => ty::PATH_ACK_RECEIVE_TIMESTAMPS,
        (Some(_), Some(_)) => ty::PATH_ACK_RECEIVE_TIMESTAMPS_ECN,
    };
    write_ack_as(out, ty, path, ranges, delay, ecn);

    let mut size = Size::default();
    // The deltas of each range.
    let mut chosen: Vec<(u64, Vec<u64>)> = Vec::new();
    let mut previous: Option<(u64, u64)> = None;
    let mut written = 0;
    for (number, time) in timestamps {
        let delta = previous.map_or(time, |(_, previous)| previous - time);
        let is_next = previous.is_some_and(|(previous, _)| previous == number + 1);
        let next = size.with(largest - number, delta, is_next);
        if out.len() + next.len() > limit {
            break;
        }
        size = next;
        match chosen.last_mut().filter(|_| is_next) {
            Some((_, deltas)) => deltas.push(delta),
            None => chosen.push((largest - number, alloc::vec![delta])),
        }
        previous = Some((number, time));
        written += 1;
    }
    if written == 0 {
        out.truncate(start);
        return 0;
    }
    let end = out.len() + size.len();
    put_varint(out, chosen.len() as u64);
    for (first, deltas) in chosen {
        put_varint(out, first);
        put_varint(out, deltas.len() as u64 - 1);
        for delta in deltas {
            put_varint(out, delta);
        }
    }
    debug_assert_eq!(out.len(), end);
    written
}

/// The encoded length of the Receive Timestamps fields.
#[derive(Clone, Copy, Default)]
struct Size {
    ranges: u64,
    /// The length of all ranges but the last one.
    before: usize,
    /// The first field of the last range, how many deltas it has and their
    /// length.
    first: u64,
    count: u64,
    deltas: usize,
}

impl Size {
    /// With one more delta, in the last range or in a new one, which starts
    /// with `first`.
    const fn with(self, first: u64, delta: u64, is_next: bool) -> Self {
        let len = varint_len(delta);
        if is_next {
            return Self {
                count: self.count + 1,
                deltas: self.deltas + len,
                ..self
            };
        }
        Self {
            ranges: self.ranges + 1,
            before: self.before + self.last(),
            first,
            count: 1,
            deltas: len,
        }
    }

    const fn last(self) -> usize {
        if self.count == 0 {
            return 0;
        }
        varint_len(self.first) + varint_len(self.count - 1) + self.deltas
    }

    const fn len(self) -> usize {
        varint_len(self.ranges) + self.before + self.last()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::single_range_in_vec_init)]

    use alloc::vec;

    use super::*;
    use crate::crypto::EncryptionLevel;
    use crate::error::{TransportError, TransportErrorCode};
    use crate::frame::{Ack, Frame, Frames};

    /// The timestamps of the example in §8 of the draft, newest first.
    const FIRST: [(u64, u64); 10] = [
        (100, 380),
        (99, 370),
        (98, 360),
        (97, 355),
        (96, 350),
        (91, 330),
        (90, 320),
        (89, 310),
        (88, 305),
        (87, 300),
    ];
    const SECOND: [(u64, u64); 4] = [(95, 395), (94, 394), (93, 392), (92, 390)];

    fn write(limit: usize, ranges: &[RangeInclusive<u64>], times: &[(u64, u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        let (ranges, times) = (ranges.iter().cloned(), times.iter().copied());
        write_ack_with_timestamps(&mut out, None, limit, ranges, 0, None, times);
        out
    }

    fn parse(bytes: &[u8]) -> Result<Ack<'_>, TransportError> {
        let mut frames = Frames::new(bytes, EncryptionLevel::OneRtt)?;
        let Some(Frame::Ack(ack)) = frames.next().transpose()? else {
            panic!("{bytes:?}");
        };
        assert!(frames.next().is_none());
        Ok(ack)
    }

    /// The timestamps in a frame, with the deltas added up.
    fn times(bytes: &[u8]) -> Vec<(u64, u64)> {
        let ack = parse(bytes).unwrap();
        let mut time = None;
        let timestamps = ack.timestamps.unwrap();
        let times = timestamps.deltas().map(|(number, delta)| {
            let next = time.map_or(delta, |time| time - delta);
            time = Some(next);
            (number, next)
        });
        let times: Vec<_> = times.collect();
        assert_eq!(times.len() as u64, timestamps.count());
        times
    }

    #[test]
    fn frames_look_as_in_the_draft() {
        let bytes = write(1000, &[96..=100, 87..=91], &FIRST);
        let expected = [
            // Type, Largest Acknowledged, delay, one more range: 5 packets, a
            // gap of 4, 5 packets.
            &[0x83, 0x17, 0x83, 0x07, 0x40, 100, 0, 1, 4, 3, 4][..],
            &[2],
            &[0, 4, 0x41, 0x7c, 10, 10, 5, 5],
            &[9, 4, 20, 10, 10, 5, 5],
        ];
        assert_eq!(bytes, expected.concat());
        assert_eq!(times(&bytes), FIRST);

        // Packets that came out of order come first, whatever their numbers.
        let all = [&SECOND[..], &FIRST].concat();
        let bytes = write(1000, &[87..=100], &all);
        let expected = [
            &[0x83, 0x17, 0x83, 0x07, 0x40, 100, 0, 0, 13][..],
            &[3],
            &[5, 3, 0x41, 0x8b, 1, 2, 2],
            &[0, 4, 10, 10, 10, 5, 5],
            &[9, 4, 20, 10, 10, 5, 5],
        ];
        assert_eq!(bytes, expected.concat());
        assert_eq!(times(&bytes), all);
    }

    #[test]
    fn the_newest_timestamps_fill_the_room() {
        let ranges = [96..=100, 87..=91];
        let full = write(1000, &ranges, &FIRST).len();
        let mut last = 0;
        for limit in 0..=full {
            let bytes = write(limit, &ranges, &FIRST);
            assert!(bytes.len() <= limit);
            if bytes.is_empty() {
                assert_eq!(last, 0);
                continue;
            }
            let times = times(&bytes);
            assert_eq!(times, FIRST[..times.len()]);
            assert!(times.len() >= last);
            last = times.len();
        }
        assert_eq!(last, FIRST.len());

        // Enough of them that the counts need two bytes.
        let many: Vec<_> = (0..500).rev().map(|n| (n, n + 1)).collect();
        for limit in 60..500 {
            let bytes = write(limit, &[0..=499], &many);
            assert!(bytes.len() <= limit && bytes.len() + 2 >= limit);
            assert_eq!(times(&bytes), many[..times(&bytes).len()]);
        }
        // Each in a range of its own.
        let apart: Vec<_> = (0..200).rev().map(|n| (2 * n, n + 1)).collect();
        for limit in 60..500 {
            let bytes = write(limit, &[0..=399], &apart);
            assert!(bytes.len() <= limit && bytes.len() + 6 >= limit);
            assert_eq!(times(&bytes), apart[..times(&bytes).len()]);
        }
    }

    #[test]
    fn ecn_counts_come_before_the_timestamps() {
        let ecn = EcnCounts {
            ect0: 1,
            ect1: 2,
            ce: 3,
        };
        let mut out = vec![];
        let ranges = [7..=7].into_iter();
        let count = write_ack_with_timestamps(
            &mut out,
            None,
            100,
            ranges,
            9,
            Some(ecn),
            [(7, 5)].into_iter(),
        );
        assert_eq!(count, 1);
        let expected = [
            &[0x83, 0x17, 0x83, 0x08, 7, 9, 0, 0][..],
            &[1, 2, 3],
            &[1, 0, 0, 5],
        ];
        assert_eq!(out, expected.concat());
        let ack = parse(&out).unwrap();
        assert_eq!((ack.ecn, ack.delay), (Some(ecn), 9));
        assert!(!Frame::Ack(ack).is_ack_eliciting());
    }

    #[test]
    fn invalid_timestamps_are_refused() {
        let error = |fields: &[u8]| {
            // Packets 3 to 10.
            let header = [0x83, 0x17, 0x83, 0x07, 10, 0, 0, 7];
            let bytes = [&header, fields].concat();
            let count = parse(&bytes).map(|ack| ack.timestamps.unwrap().count());
            count.map_err(|error| error.code)
        };
        let invalid = Err(TransportErrorCode::FRAME_ENCODING_ERROR);
        assert_eq!(error(&[0]), Ok(0));
        // Down to packet number zero, and below.
        assert_eq!(error(&[1, 10, 0, 5]), Ok(1));
        assert_eq!(error(&[1, 9, 1, 5, 5]), Ok(2));
        assert_eq!(error(&[1, 11, 0, 5]), invalid);
        assert_eq!(error(&[1, 9, 2, 5, 5, 5]), invalid);
        // Counts beyond the end.
        assert_eq!(error(&[]), invalid);
        assert_eq!(error(&[2, 0, 0, 5]), invalid);
        assert_eq!(error(&[1, 0, 1, 5]), invalid);
        let huge = [0xff; 8];
        assert_eq!(error(&huge), invalid);
        assert_eq!(error(&[&[1, 0][..], &huge].concat()), invalid);
    }

    #[test]
    fn corrupted_frames_parse_or_fail_cleanly() {
        let bytes = write(1000, &[96..=100, 87..=91], &FIRST);
        crate::codec::for_each_corruption(&bytes, |bytes| {
            for frame in Frames::new(bytes, EncryptionLevel::OneRtt).unwrap() {
                if let Ok(Frame::Ack(ack)) = frame
                    && let Some(timestamps) = &ack.timestamps
                {
                    let count = timestamps.deltas().count() as u64;
                    assert_eq!(count, timestamps.count());
                    let is_valid = |(number, _)| number <= ack.largest;
                    assert!(timestamps.deltas().all(is_valid));
                }
            }
        });
    }
}
