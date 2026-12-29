//! ACK frames (RFC 9000 §19.3).

use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;

use super::ty;
use crate::codec::{Reader, put_varint};

/// The ECN counts of an ACK frame (RFC 9000 §19.3.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EcnCounts {
    pub(crate) ect0: u64,
    pub(crate) ect1: u64,
    pub(crate) ce: u64,
}

/// A received ACK frame, whose ranges were checked when it was parsed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Ack<'a> {
    pub(crate) largest: u64,
    /// The ACK Delay field, before the exponent applies (§13.2.5).
    pub(crate) delay: u64,
    first_range: u64,
    /// The Gap and ACK Range Length pairs.
    ranges: &'a [u8],
    pub(crate) ecn: Option<EcnCounts>,
    /// Those of an ACK_RECEIVE_TIMESTAMPS frame.
    #[cfg(feature = "receive-timestamps")]
    pub(crate) timestamps: Option<super::Timestamps<'a>>,
}

/// A packet number would be negative.
#[derive(Debug)]
pub(super) struct NegativePacketNumber;

impl<'a> Ack<'a> {
    /// Checks that no range goes below packet number zero.
    pub(super) fn new(
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: &'a [u8],
        ecn: Option<EcnCounts>,
    ) -> Result<Self, NegativePacketNumber> {
        let ack = Self {
            largest,
            delay,
            first_range,
            ranges,
            ecn,
            #[cfg(feature = "receive-timestamps")]
            timestamps: None,
        };
        let mut smallest = largest
            .checked_sub(first_range)
            .ok_or(NegativePacketNumber)?;
        let mut reader = Reader::new(ranges);
        while let (Ok(gap), Ok(len)) = (reader.varint(), reader.varint()) {
            // No overflow: both are below 2^62.
            smallest = smallest
                .checked_sub(gap + 2 + len)
                .ok_or(NegativePacketNumber)?;
        }
        Ok(ack)
    }

    /// The acknowledged packet numbers, from the largest down.
    pub(crate) fn ranges(&self) -> impl Iterator<Item = RangeInclusive<u64>> + '_ {
        let first = self.largest - self.first_range;
        let mut smallest = first;
        let mut reader = Reader::new(self.ranges);
        core::iter::once(first..=self.largest).chain(core::iter::from_fn(move || {
            let (gap, len) = (reader.varint().ok()?, reader.varint().ok()?);
            // `new` checked these subtractions.
            let largest = smallest - gap - 2;
            smallest = largest - len;
            Some(smallest..=largest)
        }))
    }
}

impl fmt::Debug for Ack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ack")
            .field("ranges", &self.ranges().collect::<Vec<_>>())
            .field("delay", &self.delay)
            .field("ecn", &self.ecn)
            .finish()
    }
}

/// Appends an ACK frame for `ranges`, which are disjoint, not adjacent, and
/// ordered from the largest down. Nothing is appended if there is none.
///
/// `delay` is the encoded ACK Delay. With a `path`, it is the PATH_ACK frame of
/// that path (RFC 10069 §4.1).
pub(crate) fn write_ack(
    out: &mut Vec<u8>,
    path: Option<u32>,
    ranges: impl ExactSizeIterator<Item = RangeInclusive<u64>>,
    delay: u64,
    ecn: Option<EcnCounts>,
) {
    let ty = match (path, ecn) {
        (None, None) => ty::ACK,
        (None, Some(_)) => ty::ACK_ECN,
        (Some(_), None) => ty::PATH_ACK,
        (Some(_), Some(_)) => ty::PATH_ACK_ECN,
    };
    write_ack_as(out, ty, path, ranges, delay, ecn);
}

/// Appends an ACK frame whose type is `ty`, with the ID of a `path` if the type
/// has one.
pub(super) fn write_ack_as(
    out: &mut Vec<u8>,
    ty: u64,
    path: Option<u32>,
    mut ranges: impl ExactSizeIterator<Item = RangeInclusive<u64>>,
    delay: u64,
    ecn: Option<EcnCounts>,
) {
    let Some(first) = ranges.next() else {
        return;
    };
    put_varint(out, ty);
    if let Some(path) = path {
        put_varint(out, path.into());
    }
    let more = ranges.len() as u64;
    let first_len = first.end() - first.start();
    for field in [*first.end(), delay, more, first_len] {
        put_varint(out, field);
    }
    let mut smallest = *first.start();
    for range in ranges {
        put_varint(out, smallest - range.end() - 2);
        put_varint(out, range.end() - range.start());
        smallest = *range.start();
    }
    if let Some(ecn) = ecn {
        for count in [ecn.ect0, ecn.ect1, ecn.ce] {
            put_varint(out, count);
        }
    }
}
