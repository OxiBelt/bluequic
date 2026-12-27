//! Received packets and when to acknowledge them (RFC 9000 §13.2).

use alloc::vec::Vec;
use core::time::Duration;

use super::Space;
use crate::datagram::EcnCodepoint;
use crate::frame::{EcnCounts, SentFrame, write_ack};
use crate::range_set::RangeSet;
use crate::time::Instant;

/// How many ranges are remembered. More of them make long ACK frames, and
/// packets that old will be sent again anyway.
const MAX_RANGES: usize = 64;
/// How many ack-eliciting packets are acknowledged at once.
const ACK_THRESHOLD: u32 = 2;

/// The packets received in one packet number space.
#[derive(Debug, Default)]
pub(crate) struct ReceivedPackets {
    /// What to acknowledge.
    numbers: RangeSet,
    /// Packets below this number are not accepted any more, because their
    /// ranges are forgotten.
    floor: u64,
    /// The largest number and when it arrived.
    largest: Option<(u64, Instant)>,
    largest_ack_eliciting: Option<u64>,
    counts: EcnCounts,
    /// How many ack-eliciting packets arrived since the last ACK frame.
    unacknowledged: u32,
    /// When to send an ACK frame at the latest.
    deadline: Option<Instant>,
}

impl ReceivedPackets {
    /// The largest packet number received.
    pub(crate) fn largest(&self) -> Option<u64> {
        self.largest.map(|(number, _)| number)
    }

    /// Whether a packet was received before, or may have been.
    pub(crate) fn is_duplicate(&self, number: u64) -> bool {
        number < self.floor || self.numbers.contains(number)
    }

    /// Notes a packet that was processed. `received` is when it arrived.
    pub(crate) fn on_received(
        &mut self,
        space: Space,
        number: u64,
        received: Instant,
        ack_eliciting: bool,
        ecn: Option<EcnCodepoint>,
        max_ack_delay: Duration,
    ) {
        self.numbers.insert(number..number + 1);
        if self.numbers.range_count() > MAX_RANGES
            && let Some(range) = self.numbers.pop_first()
        {
            self.floor = self.floor.max(range.end);
        }
        if self.largest.is_none_or(|(largest, _)| largest < number) {
            self.largest = Some((number, received));
        }
        match ecn {
            Some(EcnCodepoint::Ect0) => self.counts.ect0 += 1,
            Some(EcnCodepoint::Ect1) => self.counts.ect1 += 1,
            Some(EcnCodepoint::Ce) => self.counts.ce += 1,
            None => {}
        }
        if !ack_eliciting {
            return;
        }

        self.unacknowledged += 1;
        let is_out_of_order = self
            .largest_ack_eliciting
            .is_some_and(|largest| number < largest || self.is_missing_between(largest, number));
        self.largest_ack_eliciting = self.largest_ack_eliciting.max(Some(number));
        let is_urgent = space != Space::Data
            || self.unacknowledged >= ACK_THRESHOLD
            || is_out_of_order
            || ecn == Some(EcnCodepoint::Ce);
        let deadline = if is_urgent {
            received
        } else {
            received + max_ack_delay
        };
        self.deadline = Some(self.deadline.map_or(deadline, |old| old.min(deadline)));
    }

    fn is_missing_between(&self, low: u64, high: u64) -> bool {
        let range = self.numbers.overlapping(high..high + 1).next();
        let start = range.map_or(high, |range| range.start);
        start > self.floor.max(low + 1)
    }

    /// When an ACK frame is due.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Whether an ack-eliciting packet waits for its acknowledgment, so that
    /// an ACK frame should go along with other frames.
    pub(crate) fn has_unacknowledged(&self) -> bool {
        self.unacknowledged > 0
    }

    /// Writes an ACK frame if `out` does not become longer than `limit`,
    /// leaving out the oldest ranges if necessary.
    pub(crate) fn write_ack(
        &mut self,
        out: &mut Vec<u8>,
        limit: usize,
        now: Instant,
        delay_exponent: u8,
        sent: &mut Vec<SentFrame>,
    ) {
        let Some((largest, received)) = self.largest.filter(|_| !self.numbers.is_empty()) else {
            // The peer knows of all that arrived.
            self.unacknowledged = 0;
            self.deadline = None;
            return;
        };
        let delay = now.saturating_duration_since(received).as_micros() >> delay_exponent;
        let delay = u64::try_from(delay).unwrap_or(u64::MAX).min((1 << 62) - 1);
        let ecn = Some(self.counts).filter(|counts| *counts != EcnCounts::default());
        let start = out.len();
        let mut count = self.numbers.range_count();
        while count > 0 {
            write_ack(out, self.numbers.descending().take(count), delay, ecn);
            if out.len() <= limit {
                self.unacknowledged = 0;
                self.deadline = None;
                sent.push(SentFrame::Ack { largest });
                return;
            }
            out.truncate(start);
            count /= 2;
        }
    }

    /// Stops acknowledging what an acknowledged ACK frame covered (RFC 9000
    /// §13.2.4).
    pub(crate) fn on_ack_acked(&mut self, largest: u64) {
        self.numbers.remove(0..largest + 1);
        self.floor = self.floor.max(largest + 1);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::crypto::EncryptionLevel;
    use crate::frame::{Frame, Frames};

    const DELAY: Duration = Duration::from_millis(25);

    fn at(ms: u64) -> Instant {
        Instant::from_origin(Duration::from_millis(ms))
    }

    fn receive(received: &mut ReceivedPackets, number: u64, ms: u64) {
        assert!(!received.is_duplicate(number));
        received.on_received(Space::Data, number, at(ms), true, None, DELAY);
    }

    /// The ranges and the delay of the next ACK frame.
    fn ack(received: &mut ReceivedPackets, ms: u64, limit: usize) -> (Vec<(u64, u64)>, u64) {
        let mut out = Vec::new();
        received.write_ack(&mut out, limit, at(ms), 3, &mut Vec::new());
        assert!(!received.has_unacknowledged());
        let mut frames = Frames::new(&out, EncryptionLevel::OneRtt).unwrap();
        let Some(Ok(Frame::Ack(ack))) = frames.next() else {
            panic!("{out:?}");
        };
        let ranges = ack.ranges().map(|range| (*range.start(), *range.end()));
        (ranges.collect(), ack.delay)
    }

    #[test]
    fn every_second_packet_is_acknowledged_at_once() {
        let mut received = ReceivedPackets::default();
        receive(&mut received, 0, 10);
        assert_eq!(received.deadline(), Some(at(35)));
        receive(&mut received, 1, 12);
        assert_eq!(received.deadline(), Some(at(12)));
        // 8 ms in units of 8 microseconds.
        assert_eq!(ack(&mut received, 20, 100), (alloc::vec![(0, 1)], 1000));
        assert_eq!(received.deadline(), None);
        received.on_received(Space::Data, 2, at(21), false, None, DELAY);
        assert_eq!(received.deadline(), None);
        received.on_received(Space::Handshake, 3, at(21), true, None, DELAY);
        assert_eq!(received.deadline(), Some(at(21)));
    }

    #[test]
    fn reordering_and_congestion_marks_are_reported_at_once() {
        let mut received = ReceivedPackets::default();
        receive(&mut received, 0, 0);
        ack(&mut received, 0, 100);
        receive(&mut received, 1, 1);
        assert_eq!(received.deadline(), Some(at(26)));
        ack(&mut received, 1, 100);
        // A gap, then the packet that fills it.
        receive(&mut received, 3, 2);
        assert_eq!(received.deadline(), Some(at(2)));
        assert_eq!(ack(&mut received, 2, 100).0, [(3, 3), (0, 1)]);
        receive(&mut received, 2, 3);
        assert_eq!(received.deadline(), Some(at(3)));
        ack(&mut received, 3, 100);
        let ce = Some(EcnCodepoint::Ce);
        received.on_received(Space::Data, 4, at(4), true, ce, DELAY);
        assert_eq!(received.deadline(), Some(at(4)));
    }

    #[test]
    fn old_ranges_are_forgotten_but_never_accepted_again() {
        let mut received = ReceivedPackets::default();
        for i in 0..100 {
            receive(&mut received, 2 * i, 0);
        }
        assert_eq!(received.numbers.range_count(), MAX_RANGES);
        assert!(received.is_duplicate(1) && received.is_duplicate(70));
        assert!(!received.is_duplicate(71));
        // The newest ranges are what a short packet has room for.
        let (ranges, _) = ack(&mut received, 0, 50);
        assert_eq!((ranges[0], ranges.len()), ((198, 198), 16));

        received.on_ack_acked(190);
        assert!(received.is_duplicate(189));
        assert_eq!(ack(&mut received, 0, 100).0.len(), 4);
        assert_eq!(received.largest(), Some(198));

        receive(&mut received, 200, 0);
        received.on_ack_acked(200);
        let mut out = Vec::new();
        received.write_ack(&mut out, 100, at(0), 3, &mut Vec::new());
        assert!(out.is_empty());
        assert_eq!(received.deadline(), None);
    }
}
