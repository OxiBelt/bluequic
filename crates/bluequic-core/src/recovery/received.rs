//! Received packets and when to acknowledge them (RFC 9000 §13.2).

use alloc::vec::Vec;
use core::ops::Range;
use core::time::Duration;

use super::Space;
use crate::datagram::EcnCodepoint;
#[cfg(feature = "receive-timestamps")]
use crate::frame::write_ack_with_timestamps;
use crate::frame::{EcnCounts, SentFrame, write_ack};
use crate::range_set::RangeSet;
use crate::time::Instant;

/// How many ranges are remembered. More of them make long ACK frames, and
/// packets that old will be sent again anyway.
const MAX_RANGES: usize = 64;
/// With this many new ranges, an ACK frame is due at once, so that hardly any
/// is forgotten before it was reported.
const MAX_NEW_RANGES: usize = MAX_RANGES / 2;

/// When to acknowledge 1-RTT packets. The default is that of RFC 9000 §13.2;
/// with the ACK Frequency extension, the peer can ask for something else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AckPolicy {
    /// How many ack-eliciting packets may arrive without an ACK frame being
    /// due at once.
    pub(crate) threshold: u64,
    /// How long an ACK frame may wait.
    pub(crate) max_delay: Duration,
    /// How much later than a missing packet one must arrive for an ACK frame to
    /// be due at once; zero for never.
    pub(crate) reordering: u64,
    /// After how much time without an ACK frame the next packet is
    /// acknowledged at once.
    pub(crate) quiet: Option<Duration>,
}

impl Default for AckPolicy {
    fn default() -> Self {
        Self {
            threshold: 1,
            max_delay: Duration::from_millis(25),
            reordering: 1,
            quiet: None,
        }
    }
}

/// A packet that was processed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrival {
    pub(crate) number: u64,
    pub(crate) received: Instant,
    pub(crate) ack_eliciting: bool,
    pub(crate) ecn: Option<EcnCodepoint>,
    /// Whether the peer asked to acknowledge it at once.
    pub(crate) immediate: bool,
    /// What to tell a peer that asks when it arrived.
    #[cfg(feature = "receive-timestamps")]
    pub(crate) timestamp: Instant,
}

/// The packets received in one packet number space.
#[derive(Debug, Default)]
pub(crate) struct ReceivedPackets {
    /// What to acknowledge.
    numbers: RangeSet,
    /// Those that no ACK frame had yet.
    unreported: RangeSet,
    /// Packets below this number are not accepted any more, because their
    /// ranges are forgotten.
    floor: u64,
    /// The largest number and when it arrived.
    largest: Option<(u64, Instant)>,
    largest_ack_eliciting: Option<u64>,
    counts: EcnCounts,
    /// Whether the last packet was marked for congestion.
    is_marked: bool,
    /// How many ack-eliciting packets arrived since the last ACK frame.
    unacknowledged: u64,
    /// How many ranges started since then.
    new_ranges: usize,
    /// The largest number in an ACK frame, and when the last one was sent.
    reported: Option<(u64, Instant)>,
    /// When to send an ACK frame at the latest.
    deadline: Option<Instant>,
    /// What the peer should know of the times when packets arrived.
    #[cfg(feature = "receive-timestamps")]
    pub(crate) reporter: Option<crate::receive_timestamps::Reporter>,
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

    /// Notes a packet that was processed. The policy matters in the space of
    /// 1-RTT packets only.
    pub(crate) fn on_received(&mut self, space: Space, arrival: Arrival, policy: &AckPolicy) {
        let Arrival {
            number,
            received,
            ecn,
            ..
        } = arrival;
        let ranges = self.numbers.range_count();
        self.numbers.insert(number..number + 1);
        self.unreported.insert(number..number + 1);
        self.new_ranges += usize::from(self.numbers.range_count() > ranges);
        self.forget_old_ranges();
        // Late packets that fill many gaps between two ACK frames.
        if self.unreported.range_count() > MAX_RANGES
            && let Some(range) = self.unreported.pop_first()
        {
            self.forget_unreported(range);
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
        let (is_marked, was_marked) = (ecn == Some(EcnCodepoint::Ce), self.is_marked);
        if !arrival.ack_eliciting {
            // A mark here must not hide the next one, which can be reported.
            self.is_marked &= is_marked;
            return;
        }
        self.is_marked = is_marked;
        // The peer may not remember other packets.
        #[cfg(feature = "receive-timestamps")]
        if self.numbers.contains(number)
            && let Some(reporter) = &mut self.reporter
        {
            reporter.on_received(number, arrival.timestamp);
        }

        let is_first = self.unacknowledged == 0;
        self.unacknowledged += 1;
        let was_quiet = is_first
            && (policy.quiet.zip(self.reported))
                .is_some_and(|(quiet, (_, at))| received > at + quiet);
        let is_urgent = space != Space::Data
            || arrival.immediate
            || self.unacknowledged > policy.threshold
            || self.is_reordered(number, policy.reordering)
            // Who asks for few ACK frames gets one when the marks start (§6.3
            // of the draft).
            || (is_marked && (policy.threshold <= 1 || !was_marked))
            || self.new_ranges >= MAX_NEW_RANGES
            || was_quiet;
        self.largest_ack_eliciting = self.largest_ack_eliciting.max(Some(number));
        let deadline = if is_urgent {
            received
        } else {
            received + policy.max_delay
        };
        self.deadline = Some(self.deadline.map_or(deadline, |old| old.min(deadline)));
    }

    /// Whether the peer should learn at once in which order an ack-eliciting
    /// packet arrived.
    fn is_reordered(&self, number: u64, threshold: u64) -> bool {
        let is_reordered = |largest| number < largest || self.is_missing_between(largest, number);
        if threshold <= 1 {
            // RFC 9000 §13.2.1.
            return threshold == 1 && self.largest_ack_eliciting.is_some_and(is_reordered);
        }
        // draft-ietf-quic-ack-frequency-14 §6.2: the peer counts packets up to
        // `known` as lost already if they are missing.
        let known = self
            .reported
            .and_then(|(largest, _)| largest.checked_sub(threshold));
        if known.is_some_and(|known| number <= known) {
            return true;
        }
        let start = known.map_or(0, |known| known + 1).max(self.floor);
        let range = self.numbers.overlapping(start..start + 1).next();
        let missing = range.map_or(start, |range| range.end);
        let largest = self.largest_ack_eliciting.unwrap_or(0).max(number);
        largest.saturating_sub(missing) >= threshold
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

    /// Writes an ACK frame if `out` stays shorter than `limit`, leaving out the
    /// oldest ranges if necessary. The byte that stays is for a PING frame.
    /// With a `path`, it is a PATH_ACK frame.
    pub(crate) fn write_ack(
        &mut self,
        out: &mut Vec<u8>,
        path: Option<u32>,
        limit: usize,
        now: Instant,
        delay_exponent: u8,
        sent: &mut Vec<SentFrame>,
    ) {
        let Some((largest, received)) = self.largest.filter(|_| !self.numbers.is_empty()) else {
            // The peer knows of all that arrived.
            self.on_reported();
            return;
        };
        let limit = limit.saturating_sub(1);
        let delay = now.saturating_duration_since(received).as_micros() >> delay_exponent;
        let delay = u64::try_from(delay).unwrap_or(u64::MAX).min((1 << 62) - 1);
        let ecn = Some(self.counts).filter(|counts| *counts != EcnCounts::default());
        let start = out.len();
        let all = self.numbers.range_count();
        let mut count = all;
        while count > 0 {
            if count < all || !self.write_timestamps(out, path, limit, delay, ecn) {
                write_ack(out, path, self.numbers.descending().take(count), delay, ecn);
            }
            if out.len() <= limit {
                self.on_reported();
                self.reported = Some((largest, now));
                // The peer does not know of ranges that were left out, so they
                // go into later ACK frames whatever becomes of this one.
                if count == all {
                    let path = path.unwrap_or(0);
                    sent.push(SentFrame::Ack { path, largest });
                    self.unreported = RangeSet::new();
                } else {
                    for range in self.numbers.descending().take(count) {
                        self.unreported.remove(*range.start()..range.end() + 1);
                    }
                }
                return;
            }
            out.truncate(start);
            count /= 2;
        }
    }

    /// Writes an ACK frame with timestamps instead of a usual one, if there are
    /// any and it has room for at least one. The peer gets all ranges, so each
    /// packet with a timestamp was acknowledged now or before.
    #[cfg(feature = "receive-timestamps")]
    fn write_timestamps(
        &mut self,
        out: &mut Vec<u8>,
        path: Option<u32>,
        limit: usize,
        delay: u64,
        ecn: Option<EcnCounts>,
    ) -> bool {
        let Some(reporter) = &mut self.reporter else {
            return false;
        };
        let (ranges, times) = (self.numbers.descending(), reporter.pending());
        let count = write_ack_with_timestamps(out, path, limit, ranges, delay, ecn, times);
        reporter.on_written(count);
        count > 0
    }

    #[cfg(not(feature = "receive-timestamps"))]
    #[allow(clippy::unused_self, reason = "without the extension there are none")]
    fn write_timestamps(
        &self,
        _: &[u8],
        _: Option<u32>,
        _: usize,
        _: u64,
        _: Option<EcnCounts>,
    ) -> bool {
        false
    }

    fn on_reported(&mut self) {
        self.unacknowledged = 0;
        self.new_ranges = 0;
        self.deadline = None;
    }

    fn forget_old_ranges(&mut self) {
        while self.numbers.range_count() > MAX_RANGES
            && let Some(range) = self.numbers.pop_first()
        {
            self.floor = self.floor.max(range.end);
            self.forget_unreported(range);
        }
    }

    /// Gives up on reporting packets, for which there are too many ranges.
    fn forget_unreported(&mut self, range: Range<u64>) {
        #[cfg(feature = "receive-timestamps")]
        if let Some(reporter) = &mut self.reporter {
            reporter.forget(&range);
        }
        self.unreported.remove(range);
    }

    /// Stops acknowledging what an acknowledged ACK frame covered (RFC 9000
    /// §13.2.4). Its largest number was this one.
    pub(crate) fn on_ack_acked(&mut self, largest: u64) {
        self.numbers.remove(0..largest + 1);
        self.floor = self.floor.max(largest + 1);
        // Packets that arrived after the frame was sent were not in it.
        let late = self.unreported.overlapping(0..largest + 1);
        for range in late {
            self.numbers.insert(range);
        }
        // The ACK Delay belongs to the largest number that arrived, so this one
        // must stay the largest in the next frame. The peer takes no sample
        // of the round-trip time from it again.
        if !self.numbers.is_empty()
            && let Some((largest, _)) = self.largest
        {
            self.numbers.insert(largest..largest + 1);
        }
        self.forget_old_ranges();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::crypto::EncryptionLevel;
    use crate::frame::{Frame, Frames};

    fn at(ms: u64) -> Instant {
        Instant::from_origin(Duration::from_millis(ms))
    }

    fn receive(received: &mut ReceivedPackets, number: u64, ms: u64) {
        assert!(!received.is_duplicate(number));
        received.on_received(Space::Data, packet(number, ms), &AckPolicy::default());
    }

    /// An ack-eliciting packet.
    fn packet(number: u64, ms: u64) -> Arrival {
        Arrival {
            number,
            received: at(ms),
            ack_eliciting: true,
            ecn: None,
            immediate: false,
            #[cfg(feature = "receive-timestamps")]
            timestamp: at(ms),
        }
    }

    /// The ranges and the delay of the next ACK frame.
    fn ack(received: &mut ReceivedPackets, ms: u64, limit: usize) -> (Vec<(u64, u64)>, u64) {
        let mut out = Vec::new();
        received.write_ack(&mut out, None, limit, at(ms), 3, &mut Vec::new());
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
        let quiet = Arrival {
            ack_eliciting: false,
            ..packet(2, 21)
        };
        received.on_received(Space::Data, quiet, &AckPolicy::default());
        assert_eq!(received.deadline(), None);
        received.on_received(Space::Handshake, packet(3, 21), &AckPolicy::default());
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
        let marked = Arrival {
            ecn: Some(EcnCodepoint::Ce),
            ..packet(4, 4)
        };
        received.on_received(Space::Data, marked, &AckPolicy::default());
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

        ack(&mut received, 0, 1000);
        received.on_ack_acked(190);
        assert!(received.is_duplicate(189));
        assert_eq!(ack(&mut received, 0, 100).0.len(), 4);
        assert_eq!(received.largest(), Some(198));

        receive(&mut received, 200, 0);
        ack(&mut received, 0, 100);
        received.on_ack_acked(200);
        let mut out = Vec::new();
        received.write_ack(&mut out, None, 100, at(0), 3, &mut Vec::new());
        assert!(out.is_empty());
        assert_eq!(received.deadline(), None);
    }

    /// A policy under which only reordering makes an ACK frame urgent.
    fn only_reordering(reordering: u64) -> AckPolicy {
        AckPolicy {
            threshold: 1000,
            max_delay: Duration::from_secs(10),
            reordering,
            quiet: None,
        }
    }

    /// Receives packets at 1 ms and says which of them are acknowledged at
    /// once.
    fn acknowledged_at_once(policy: &AckPolicy, numbers: &[u64]) -> Vec<u64> {
        let mut received = ReceivedPackets::default();
        let mut urgent = Vec::new();
        for number in numbers {
            received.on_received(Space::Data, packet(*number, 1), policy);
            if received.deadline() == Some(at(1)) {
                urgent.push(*number);
                ack(&mut received, 1, 1000);
            }
        }
        urgent
    }

    /// Tables 1 and 2 of draft-ietf-quic-ack-frequency-14 §6.2.1.
    #[test]
    fn the_reordering_threshold_works_as_in_the_draft() {
        let table_1 = [0, 1, 3, 4, 5, 8, 9, 10];
        assert_eq!(
            acknowledged_at_once(&only_reordering(3), &table_1),
            [5, 9, 10]
        );
        let table_2 = [0, 1, 3, 5, 6, 7, 8, 9];
        assert_eq!(acknowledged_at_once(&only_reordering(5), &table_2), [7, 9]);
        assert_eq!(acknowledged_at_once(&only_reordering(0), &table_1), []);
        // One is what RFC 9000 wants.
        assert_eq!(acknowledged_at_once(&only_reordering(1), &table_1), [3, 8]);
    }

    #[test]
    fn a_packet_that_the_peer_counts_as_lost_is_reported_at_once() {
        // 2 is missing once 5 is there, and is lost to the peer then.
        let late = [0, 1, 3, 4, 5, 6, 2];
        assert_eq!(acknowledged_at_once(&only_reordering(3), &late), [5, 2]);
        // Here it comes before that.
        let in_time = [0, 1, 3, 4, 2, 5, 6];
        assert_eq!(acknowledged_at_once(&only_reordering(3), &in_time), []);
        assert_eq!(acknowledged_at_once(&only_reordering(0), &late), []);
    }

    #[test]
    fn the_peer_can_ask_for_fewer_acknowledgments() {
        let policy = AckPolicy {
            threshold: 4,
            max_delay: Duration::from_millis(100),
            ..AckPolicy::default()
        };
        let mut received = ReceivedPackets::default();
        for number in 0..4 {
            received.on_received(Space::Data, packet(number, number), &policy);
            assert_eq!(received.deadline(), Some(at(100)));
        }
        received.on_received(Space::Data, packet(4, 4), &policy);
        assert_eq!(received.deadline(), Some(at(4)));
        ack(&mut received, 4, 100);

        let immediate = Arrival {
            immediate: true,
            ..packet(5, 5)
        };
        received.on_received(Space::Data, immediate, &policy);
        assert_eq!(received.deadline(), Some(at(5)));
        ack(&mut received, 5, 100);

        // Zero is for every packet.
        let every = AckPolicy {
            threshold: 0,
            ..policy
        };
        received.on_received(Space::Data, packet(6, 6), &every);
        assert_eq!(received.deadline(), Some(at(6)));
    }

    #[test]
    fn the_first_packet_after_a_quiet_time_is_acknowledged_at_once() {
        let policy = AckPolicy {
            quiet: Some(Duration::from_millis(20)),
            ..only_reordering(3)
        };
        let mut received = ReceivedPackets::default();
        received.on_received(Space::Data, packet(0, 0), &policy);
        ack(&mut received, 10, 100);
        received.on_received(Space::Data, packet(1, 30), &policy);
        assert_eq!(received.deadline(), Some(at(10_030)));
        // The second one is not the first after the quiet time.
        received.on_received(Space::Data, packet(2, 31), &policy);
        assert_eq!(received.deadline(), Some(at(10_030)));
        ack(&mut received, 40, 100);
        received.on_received(Space::Data, packet(3, 61), &policy);
        assert_eq!(received.deadline(), Some(at(61)));
    }

    /// draft-ietf-quic-ack-frequency-14 §6.3.
    #[test]
    fn only_the_start_of_congestion_marks_is_reported_at_once() {
        let mut received = ReceivedPackets::default();
        let mut number = 0;
        let mut receive = |ce: bool, ack_eliciting, policy| {
            let arrival = Arrival {
                ecn: Some(if ce {
                    EcnCodepoint::Ce
                } else {
                    EcnCodepoint::Ect0
                }),
                ack_eliciting,
                ..packet(number, 1)
            };
            number += 1;
            received.on_received(Space::Data, arrival, &policy);
            let is_urgent = received.deadline() == Some(at(1));
            received.on_reported();
            is_urgent
        };
        let few = only_reordering(3);
        assert!(!receive(false, true, few));
        assert!(receive(true, true, few));
        assert!(!receive(true, true, few));
        assert!(!receive(false, true, few));
        assert!(receive(true, true, few));
        // Marks on packets that are not acknowledged hide nothing.
        assert!(!receive(false, false, few));
        assert!(!receive(true, false, few));
        assert!(receive(true, true, few));
        // With the default threshold every mark is.
        let default = AckPolicy {
            threshold: 1,
            ..few
        };
        assert!(receive(true, true, default));
    }

    /// RFC 9000 §13.2.1: every packet is acknowledged at least once.
    #[test]
    fn new_ranges_are_reported_before_they_are_forgotten() {
        let policy = only_reordering(0);
        let mut received = ReceivedPackets::default();
        let mut reported = RangeSet::new();
        for number in (0..1000).step_by(2) {
            received.on_received(Space::Data, packet(number, 1), &policy);
            if received.deadline() == Some(at(1)) {
                for (start, end) in ack(&mut received, 1, 1200).0 {
                    reported.insert(start..end + 1);
                }
            }
        }
        assert!(reported.range_count() >= 500 - MAX_NEW_RANGES);
    }

    /// Also if they belong below the numbers of an ACK frame that the peer has.
    #[test]
    fn late_packets_are_reported() {
        let mut received = ReceivedPackets::default();
        #[cfg(feature = "receive-timestamps")]
        {
            let peer = crate::TransportParameters {
                max_receive_timestamps_per_ack: 9,
                ..crate::TransportParameters::default()
            };
            received.reporter = crate::receive_timestamps::Reporter::new(&peer, at(0));
        }
        for number in 1..=5 {
            receive(&mut received, number, 1);
        }
        assert_eq!(ack(&mut received, 1, 100).0, [(1, 5)]);
        receive(&mut received, 0, 2);
        received.on_ack_acked(5);
        assert_eq!(received.deadline(), Some(at(2)));
        // The delay is that of packet 5.
        assert_eq!(
            ack(&mut received, 9, 100),
            (alloc::vec![(5, 5), (0, 0)], 1000)
        );
        received.on_ack_acked(5);
        assert!(received.numbers.is_empty() && received.is_duplicate(3));
        receive(&mut received, 6, 10);
        assert_eq!(ack(&mut received, 10, 100).0, [(6, 6)]);
    }

    /// Whatever the order of events, a packet is acknowledged before it is
    /// forgotten and before the peer learns when it arrived.
    #[test]
    fn nothing_is_forgotten_before_it_was_acknowledged() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) % below
        };
        for _ in 0..200 {
            let mut received = ReceivedPackets::default();
            #[cfg(feature = "receive-timestamps")]
            {
                let peer = crate::TransportParameters {
                    max_receive_timestamps_per_ack: 1 + random(20),
                    ..crate::TransportParameters::default()
                };
                received.reporter = crate::receive_timestamps::Reporter::new(&peer, at(0));
            }
            let mut acknowledged = RangeSet::new();
            let mut arrived = Vec::new();
            let mut sent = Vec::new();
            let mut acked = Vec::new();
            for ms in 0..300 {
                let number = (ms / 2 + random(20)).saturating_sub(10);
                if !received.is_duplicate(number) {
                    receive(&mut received, number, ms);
                    arrived.push(number);
                }
                if random(3) == 0 {
                    let mut out = Vec::new();
                    let limit = 20 + random(60) as usize;
                    received.write_ack(&mut out, None, limit, at(ms), 3, &mut sent);
                    assert!(out.len() < limit);
                    for frame in Frames::new(&out, EncryptionLevel::OneRtt)
                        .into_iter()
                        .flatten()
                    {
                        let Ok(Frame::Ack(ack)) = frame else {
                            panic!("{frame:?}");
                        };
                        for range in ack.ranges() {
                            acknowledged.insert(*range.start()..range.end() + 1);
                        }
                        #[cfg(feature = "receive-timestamps")]
                        for (number, _) in ack.timestamps.iter().flat_map(|t| t.deltas()) {
                            assert!(acknowledged.contains(number), "{number}");
                        }
                    }
                }
                if random(4) == 0 && !sent.is_empty() {
                    let index = random(sent.len() as u64) as usize;
                    acked.push(sent.swap_remove(index));
                }
                if let Some(SentFrame::Ack { largest, .. }) = acked.pop() {
                    received.on_ack_acked(largest);
                }
            }
            received.write_ack(&mut Vec::new(), None, 1200, at(300), 3, &mut sent);
            for range in received.numbers.descending() {
                acknowledged.insert(*range.start()..range.end() + 1);
            }
            for number in arrived {
                assert!(acknowledged.contains(number), "{number}");
            }
        }
    }

    #[test]
    fn ranges_that_did_not_fit_are_reported_later() {
        let mut received = ReceivedPackets::default();
        for i in 0..40 {
            receive(&mut received, 2 * i, 0);
        }
        let mut sent = Vec::new();
        received.write_ack(&mut Vec::new(), None, 50, at(0), 3, &mut sent);
        assert_eq!(sent, []);
        received.write_ack(&mut Vec::new(), None, 500, at(0), 3, &mut sent);
        assert_eq!(
            sent,
            [SentFrame::Ack {
                path: 0,
                largest: 78
            }]
        );
    }
}
