#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(clippy::single_range_in_vec_init, reason = "ranges of an ACK frame")]

use alloc::vec;
use core::ops::RangeInclusive;

use super::*;
use crate::config::CongestionControl;
use crate::frame::{Frame, Frames, write_ack};

const CONFIRMED: TimerContext = TimerContext {
    handshake_confirmed: true,
    is_blocked: false,
    unblock: None,
    stalled: [false; 3],
    max_ack_delay: Duration::from_millis(25),
    reordering_delay: Duration::ZERO,
    max_packet_threshold: 32,
};

fn at(ms: u64) -> Instant {
    Instant::from_origin(Duration::from_millis(ms))
}

struct Fixture {
    recovery: Recovery,
    path: PathState,
    context: TimerContext,
}

impl Fixture {
    fn new(context: TimerContext) -> Self {
        let config = TransportConfig {
            congestion_control: CongestionControl::NewReno,
            ..TransportConfig::default()
        };
        let mut path = PathState::new(0, &config, 1200);
        path.congestion.set_app_limited(at(0), false);
        Self {
            recovery: Recovery::default(),
            path,
            context,
        }
    }

    /// Sends an ack-eliciting packet, which a frame with its number stands
    /// for.
    fn send(&mut self, space: Space, ms: u64) -> u64 {
        self.send_packet(space, ms, false)
    }

    fn send_packet(&mut self, space: Space, ms: u64, mtu_probe: bool) -> u64 {
        let number = self.recovery.next_number(space);
        let packet = SentPacket {
            time: at(ms),
            size: 1000,
            ack_eliciting: true,
            marked: false,
            mtu_probe,
            zero_rtt: false,
            path: self.path.generation,
            fingerprint: number.to_be_bytes(),
            snapshot: Snapshot::default(),
            frames: vec![SentFrame::Crypto(number..number + 1)],
        };
        self.recovery
            .on_sent(space, Some(packet), false, &mut self.path);
        number
    }

    fn ack(
        &mut self,
        space: Space,
        ranges: &[RangeInclusive<u64>],
        ms: u64,
    ) -> Result<Outcome, TransportError> {
        let mut out = Vec::new();
        write_ack(&mut out, None, ranges.iter().cloned(), 0, None);
        let mut frames = Frames::new(&out, EncryptionLevel::OneRtt).unwrap();
        let Some(Ok(Frame::Ack(ack))) = frames.next() else {
            panic!("{out:?}");
        };
        let (path, context) = (&mut self.path, &self.context);
        self.recovery
            .on_ack(space, &ack, Duration::ZERO, at(ms), path, context)
    }

    fn timeout(&self) -> Option<Instant> {
        self.recovery.poll_timeout(&self.path, &self.context)
    }

    /// Lets the timer fire. Returns the outcome of the space that has one.
    fn fire(&mut self, ms: u64) -> Outcome {
        let outcomes = self
            .recovery
            .on_timeout(at(ms), &mut self.path, &self.context);
        let mut outcomes = outcomes.into_iter().map(|(_, outcome)| outcome);
        let outcome = outcomes.find(|outcome| !outcome.lost.is_empty());
        outcome.unwrap_or_default()
    }
}

fn numbers(frames: &[SentFrame]) -> Vec<u64> {
    let number = |frame: &SentFrame| match frame {
        SentFrame::Crypto(range) => range.start,
        frame => panic!("{frame:?}"),
    };
    frames.iter().map(number).collect()
}

#[test]
fn three_later_packets_make_one_lost() {
    let mut f = Fixture::new(CONFIRMED);
    for ms in 0..5 {
        f.send(Space::Data, ms);
    }
    let outcome = f.ack(Space::Data, &[2..=2], 100).unwrap();
    assert_eq!(numbers(&outcome.acked), [2]);
    assert!(outcome.lost.is_empty());
    let outcome = f.ack(Space::Data, &[2..=3], 101).unwrap();
    assert_eq!(numbers(&outcome.lost), [0]);
    assert_eq!(f.path.congestion.in_flight(), 2000);
    // Packet 1 follows by time: 9/8 of the RTT after it was sent.
    let due = at(1) + Duration::from_millis(98) * 9 / 8;
    assert!(f.timeout().unwrap() <= due);
    let outcome = f.fire(150);
    assert_eq!(numbers(&outcome.lost), [1]);
    // The rest waits for the probe timeout.
    assert!(f.timeout().unwrap() > at(150));
}

#[test]
fn a_late_acknowledgment_still_counts_for_the_frames() {
    let mut f = Fixture::new(CONFIRMED);
    for _ in 0..4 {
        f.send(Space::Data, 0);
    }
    let outcome = f.ack(Space::Data, &[3..=3], 50).unwrap();
    assert_eq!(numbers(&outcome.lost), [0]);
    let outcome = f.ack(Space::Data, &[0..=3], 51).unwrap();
    assert_eq!(numbers(&outcome.acked), [1, 2, 0]);
    assert_eq!(f.path.congestion.in_flight(), 0);
    let outcome = f.ack(Space::Data, &[0..=3], 52).unwrap();
    assert!(outcome.acked.is_empty() && !outcome.is_new);
}

/// The reordering of an earlier path says nothing about this one.
#[cfg(feature = "ack-frequency")]
#[test]
fn late_packets_count_for_their_path_only() {
    for (moves, max, threshold) in [(false, 32, 5), (true, 32, 3), (false, 4, 4), (false, 3, 3)] {
        let mut f = Fixture::new(TimerContext {
            max_packet_threshold: max,
            ..CONFIRMED
        });
        for _ in 0..5 {
            f.send(Space::Data, 0);
        }
        let outcome = f.ack(Space::Data, &[4..=4], 50).unwrap();
        assert_eq!(numbers(&outcome.lost), [0, 1]);
        assert_eq!(f.path.packet_threshold, 3);
        f.path.generation += u64::from(moves);
        let outcome = f.ack(Space::Data, &[4..=4, 0..=1], 51).unwrap();
        assert_eq!(numbers(&outcome.acked), [0, 1]);
        assert_eq!(f.path.packet_threshold, threshold);
    }
}

/// The acknowledgment that shows how much a path reorders does not itself go by
/// the old threshold, and a number that was left out does not count.
#[test]
fn a_late_packet_raises_the_threshold_at_once() {
    let mut f = Fixture::new(CONFIRMED);
    for _ in 0..4 {
        f.send(Space::Data, 0);
    }
    f.recovery.skip_number(Space::Data);
    for _ in 0..2 {
        f.send(Space::Data, 0);
    }
    let outcome = f.ack(Space::Data, &[5..=5], 50).unwrap();
    assert_eq!(numbers(&outcome.lost), [0, 1]);
    // By the old threshold, packet 2 would be lost now.
    let outcome = f.ack(Space::Data, &[5..=6, 0..=0], 51).unwrap();
    assert!(outcome.lost.is_empty(), "{:?}", outcome.lost);
    assert_eq!(f.path.packet_threshold, 6);
}

/// A peer that keeps reordering to itself reports late packets later, but only
/// 1-RTT packets.
#[test]
fn the_time_threshold_waits_for_a_delayed_report() {
    for (space, time) in [(Space::Data, 112 + 25), (Space::Handshake, 112)] {
        let mut f = Fixture::new(TimerContext {
            reordering_delay: Duration::from_millis(25),
            ..CONFIRMED
        });
        f.send(space, 0);
        f.send(space, 0);
        assert!(f.ack(space, &[1..=1], 100).unwrap().lost.is_empty());
        let due = f.timeout().unwrap();
        assert!(at(time) <= due && due < at(time + 1), "{due:?}");
        assert_eq!(numbers(&f.fire(time + 1).lost), [0]);
    }
}

#[test]
fn acknowledging_what_was_not_sent_is_a_violation() {
    let mut f = Fixture::new(CONFIRMED);
    f.send(Space::Data, 0);
    f.recovery.skip_number(Space::Data);
    f.send(Space::Data, 0);
    let code = |result: Result<Outcome, TransportError>| result.unwrap_err().code;
    let expected = TransportErrorCode::PROTOCOL_VIOLATION;
    assert_eq!(code(f.ack(Space::Data, &[3..=3], 1)), expected);
    assert_eq!(code(f.ack(Space::Data, &[0..=2], 1)), expected);
    assert!(f.ack(Space::Data, &[2..=2, 0..=0], 1).is_ok());
}

#[test]
fn a_skipped_number_is_no_reordering() {
    let mut f = Fixture::new(CONFIRMED);
    let rtt = Duration::from_millis(100);
    f.path.rtt.update(at(0), rtt, Duration::ZERO);
    f.send(Space::Data, 0);
    f.recovery.skip_number(Space::Data);
    f.send(Space::Data, 0);
    f.send(Space::Data, 0);
    assert!(f.ack(Space::Data, &[3..=3], 1).unwrap().lost.is_empty());
    f.send(Space::Data, 1);
    let outcome = f.ack(Space::Data, &[4..=4], 2).unwrap();
    assert_eq!(numbers(&outcome.lost), [0]);
}

#[test]
fn probe_timeouts_double_and_repeat_the_oldest_data() {
    let mut f = Fixture::new(CONFIRMED);
    f.send(Space::Data, 0);
    f.send(Space::Data, 1);
    f.send(Space::Data, 2);
    // 333 + 4 * 166.5 + 25 after the last packet.
    assert_eq!(f.timeout(), Some(at(1026)));
    assert!(f.fire(1025).lost.is_empty());
    assert_eq!(f.recovery.probes(Space::Data), 0);
    let outcome = f.fire(1026);
    assert_eq!(numbers(&outcome.lost), [0, 1]);
    assert_eq!(f.path.congestion.in_flight(), 3000, "nothing is lost");
    assert_eq!(f.recovery.probes(Space::Data), 2);
    f.send(Space::Data, 1026);
    f.send(Space::Data, 1026);
    assert_eq!(f.recovery.probes(Space::Data), 0);
    assert_eq!(f.timeout(), Some(at(1026 + 2 * 1024)));
    f.ack(Space::Data, &[4..=4], 1100).unwrap();
    assert!(f.timeout().unwrap() < at(1500));
}

#[test]
fn application_data_waits_for_the_confirmation_of_the_handshake() {
    let mut f = Fixture::new(TimerContext {
        handshake_confirmed: false,
        ..CONFIRMED
    });
    f.send(Space::Data, 0);
    assert_eq!(f.timeout(), None);
    f.send(Space::Handshake, 5);
    f.send(Space::Initial, 7);
    // Without max_ack_delay.
    assert_eq!(f.timeout(), Some(at(5 + 999)));
    f.fire(5 + 999);
    assert_eq!(f.recovery.probes(Space::Handshake), 2);
    assert_eq!(f.recovery.probes(Space::Initial), 1);
    f.context.is_blocked = true;
    assert_eq!(f.timeout(), None);
}

#[test]
fn a_client_unblocks_a_server_that_cannot_send() {
    let mut f = Fixture::new(TimerContext {
        handshake_confirmed: false,
        unblock: Some(Space::Initial),
        ..CONFIRMED
    });
    f.send(Space::Initial, 0);
    f.ack(Space::Initial, &[0..=0], 100).unwrap();
    assert_eq!(f.timeout(), Some(at(400)));
    let outcome = f.fire(400);
    assert!(outcome.lost.is_empty());
    assert_eq!(f.recovery.probes(Space::Initial), 2);
    // An acknowledgment does not reset the backoff of such a client.
    f.send(Space::Initial, 400);
    f.ack(Space::Initial, &[1..=1], 500).unwrap();
    assert_eq!(f.recovery.pto_count, 1);
    f.recovery.discard(Space::Initial, at(500), &mut f.path);
    assert_eq!(f.recovery.pto_count, 0);
}

/// The example of RFC 9002 §7.6.3, with a scale of 100 ms.
#[test]
fn losses_over_a_long_time_are_persistent_congestion() {
    let times = [0, 100, 200, 300, 400, 500, 600, 800, 1200];
    // Without an acknowledgment, and with one in the middle of the losses.
    for (acked, expected) in [(None, true), (Some(4), false)] {
        let mut f = Fixture::new(CONFIRMED);
        let mut lost = Vec::new();
        for (number, ms) in (0..).zip(times) {
            f.send(Space::Data, ms);
            if number == 1 {
                let outcome = f.ack(Space::Data, &[0..=0], 120);
                assert_eq!(numbers(&outcome.unwrap().acked), [0]);
            }
            if Some(number) == acked {
                lost.push(f.ack(Space::Data, &[number..=number], ms + 1).unwrap());
            }
        }
        // 3 * (120 + 4 * 60 + 25) = 1155 would be too long, so the estimate
        // must be better first.
        for _ in 0..40 {
            let ms = Duration::from_millis(120);
            f.path.rtt.update(at(0), ms, Duration::ZERO);
        }
        let outcome = f.ack(Space::Data, &[8..=8, 0..=0], 1320).unwrap();
        assert_eq!(outcome.persistent_congestion, expected);
        let window = f.path.congestion.window();
        // The minimum, and slow start for the packet that arrived.
        assert_eq!(window == 2400 + 1000, expected, "{window}");
    }
}

/// Neither alone nor as the start of a longer time (RFC 9000 §14.4).
#[test]
fn a_lost_mtu_probe_is_no_congestion() {
    for (acked, lost) in [(4, vec![1]), (5, vec![1, 2])] {
        let mut f = Fixture::new(CONFIRMED);
        f.send(Space::Data, 0);
        f.ack(Space::Data, &[0..=0], 100).unwrap();
        // Persistent congestion takes 3 * (100 + 200 + 25) = 975 ms or less.
        f.send_packet(Space::Data, 1000, true);
        for ms in [2000, 2001, 2002, 2003] {
            f.send(Space::Data, ms);
        }
        let outcome = f.ack(Space::Data, &[acked..=acked], 2101).unwrap();
        assert_eq!(numbers(&outcome.lost), lost);
        assert_eq!(outcome.lost_probe, Some(1000));
        assert!(!outcome.persistent_congestion);
        // Only the other packet counts.
        let others = lost.len() as u64 - 1;
        assert_eq!(outcome.largest_lost.is_some(), others == 1);
        assert_eq!(f.path.lost_packets, others);
        assert_eq!(f.path.congestion.events(), others);
    }
}

/// What an ACK frame acknowledges does not hide the loss it shows.
#[test]
fn a_loss_reduces_the_window_before_acknowledgments_count() {
    let mut f = Fixture::new(CONFIRMED);
    for _ in 0..12 {
        f.send(Space::Data, 0);
    }
    let outcome = f.ack(Space::Data, &[1..=11], 100).unwrap();
    assert_eq!(numbers(&outcome.lost), [0]);
    assert_eq!(f.path.congestion.window(), 6000);
    assert_eq!(f.path.congestion.in_flight(), 0);
}

#[test]
fn repeated_acknowledgments_take_no_memory() {
    let mut f = Fixture::new(CONFIRMED);
    for _ in 0..100 {
        f.send(Space::Data, 0);
    }
    f.ack(Space::Data, &[0..=98], 100).unwrap();
    let old: Vec<_> = (0..40).rev().map(|i| 2 * i..=2 * i).collect();
    f.ack(Space::Data, &old, 101).unwrap();
    let sent = &f.recovery.spaces[Space::Data as usize];
    assert_eq!(sent.acked.range_count(), 0);
}

#[test]
fn the_timer_moves_on_even_without_probes() {
    let mut f = Fixture::new(CONFIRMED);
    f.send(Space::Data, 0);
    for _ in 0..40 {
        let due = f.timeout().unwrap();
        f.fire(due.since_origin().as_millis() as u64 + 1);
        assert!(f.timeout().unwrap() > due);
    }
}

#[test]
fn packets_of_an_earlier_path_do_not_count_for_the_new_one() {
    let mut f = Fixture::new(CONFIRMED);
    for _ in 0..4 {
        f.send(Space::Data, 0);
    }
    f.path = PathState {
        generation: 1,
        ..Fixture::new(CONFIRMED).path
    };
    f.send(Space::Data, 10);
    let outcome = f.ack(Space::Data, &[3..=3], 500).unwrap();
    assert_eq!(numbers(&outcome.lost), [0, 1, 2]);
    assert!(f.path.rtt.first_sample().is_none());
    assert_eq!(f.path.congestion.window(), 12_000);
    assert_eq!(f.path.congestion.in_flight(), 1000);
}

#[test]
fn discarding_keys_forgets_packets_but_not_numbers() {
    let mut f = Fixture::new(CONFIRMED);
    f.send(Space::Initial, 0);
    f.recovery.discard(Space::Initial, at(1), &mut f.path);
    assert_eq!(f.path.congestion.in_flight(), 0);
    assert_eq!(f.recovery.next_number(Space::Initial), 1);
    assert_eq!(f.timeout(), None);
}

/// RFC 9438 §4.9.2: only once all packets arrived that counted as lost.
#[test]
fn late_packets_undo_the_reduction() {
    let mut f = Fixture::new(CONFIRMED);
    f.path.congestion = Congestion::new(CongestionControl::Cubic, 1200);
    f.path.congestion.set_app_limited(at(0), false);
    for _ in 0..12 {
        f.send(Space::Data, 0);
    }
    let outcome = f.ack(Space::Data, &[4..=11], 100).unwrap();
    assert_eq!(numbers(&outcome.lost), [0, 1, 2, 3]);
    assert_eq!(f.path.congestion.window(), 8400);
    f.ack(Space::Data, &[1..=11], 101).unwrap();
    assert_eq!(f.path.congestion.window(), 8400);
    f.ack(Space::Data, &[0..=11], 102).unwrap();
    assert_eq!(f.path.congestion.window(), 12_000);
    assert_eq!(f.path.congestion.slow_start_threshold(), None);
}

/// A mark shows congestion even if no packet got lost in the end.
#[test]
fn late_packets_do_not_undo_a_mark() {
    let mut f = Fixture::new(CONFIRMED);
    f.path.congestion = Congestion::new(CongestionControl::Cubic, 1200);
    f.path.congestion.set_app_limited(at(0), false);
    for _ in 0..12 {
        f.send(Space::Data, 0);
    }
    f.ack(Space::Data, &[4..=11], 100).unwrap();
    f.path.congestion.on_marks(at(101), at(0), 1, &f.path.rtt);
    f.ack(Space::Data, &[0..=11], 102).unwrap();
    assert_eq!(f.path.congestion.window(), 8400);
}

/// Packets from before the last reduction, or from another path, say nothing
/// about it.
#[test]
fn late_packets_of_another_time_or_path_undo_nothing() {
    for new_path in [false, true] {
        let mut f = Fixture::new(CONFIRMED);
        f.path.congestion = Congestion::new(CongestionControl::Cubic, 1200);
        f.path.congestion.set_app_limited(at(0), false);
        for _ in 0..4 {
            f.send(Space::Data, 0);
        }
        f.ack(Space::Data, &[1..=3], 100).unwrap();
        if new_path {
            f.path.generation = 1;
            f.path.congestion = Congestion::new(CongestionControl::Cubic, 1200);
        }
        for _ in 0..4 {
            f.send(Space::Data, 200);
        }
        f.ack(Space::Data, &[7..=7, 1..=3], 300).unwrap();
        let window = f.path.congestion.window();
        assert!(window < 12_000, "{window}");
        f.ack(Space::Data, &[7..=7, 0..=3], 301).unwrap();
        assert_eq!(f.path.congestion.window(), window);
    }
}
