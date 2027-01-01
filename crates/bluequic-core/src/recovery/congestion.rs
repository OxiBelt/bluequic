//! Congestion control and pacing (RFC 9002 §7).
//!
//! [`Congestion`] keeps what every algorithm needs: the bytes in flight and
//! the pacer. The algorithm itself is a [`Controller`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::rtt::Rtt;
use crate::config::CongestionControl;
use crate::time::Instant;

#[cfg(feature = "bbr")]
mod bbr;
mod cubic;
mod hystart;
mod new_reno;
mod pacer;

#[cfg(feature = "bbr")]
use bbr::Bbr;
#[cfg(feature = "bbr")]
pub(crate) use bbr::Snapshot;
use cubic::Cubic;
use new_reno::NewReno;
use pacer::Pacer;

/// The limit of the initial window in bytes, unless two datagrams are more.
const INITIAL_WINDOW: u64 = 14_720;
/// Windows above this are of no use, and it keeps the arithmetic far from
/// overflow.
const MAX_WINDOW: u64 = 1 << 40;

/// What the algorithm needs to know of a packet later on. Only BBR uses it.
#[cfg(not(feature = "bbr"))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Snapshot {}

/// A packet whose fate is known.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "bbr"), expect(dead_code, reason = "for BBR"))]
pub(super) struct Packet {
    pub(super) sent: Instant,
    pub(super) size: u64,
    /// What [`Congestion::on_sent`] returned.
    pub(super) snapshot: Snapshot,
}

/// The packets that an ACK frame acknowledged for the first time.
#[derive(Debug)]
#[cfg_attr(not(feature = "bbr"), expect(dead_code, reason = "for BBR"))]
struct Acked<'a> {
    now: Instant,
    packets: &'a [Packet],
    /// Whether the sender did not have enough data to use the window.
    app_limited: bool,
    smoothed_rtt: Duration,
    /// The round-trip time that the frame showed, if it did.
    rtt: Option<Duration>,
    /// The shortest one so far.
    min_rtt: Option<Duration>,
    /// The bytes still in flight.
    in_flight: u64,
}

/// What a sign of congestion is.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "bbr"), expect(dead_code, reason = "for BBR"))]
enum Cause<'a> {
    /// These packets got lost.
    Loss(&'a [Packet]),
    /// A router marked this many packets instead of dropping them (RFC 3168).
    Ecn(u64),
}

/// A sign of congestion: lost packets, or an ECN-CE mark.
#[derive(Debug)]
struct Signal<'a> {
    now: Instant,
    /// When the packet that shows it was sent.
    sent: Instant,
    cause: Cause<'a>,
    /// The probe timeout without backoff.
    pto: Duration,
}

/// A congestion control algorithm. It decides how much may be in flight, and
/// how fast.
trait Controller: fmt::Debug {
    /// The congestion window in bytes.
    fn window(&self) -> u64;

    /// The slow start threshold, if the algorithm has one and it is set.
    fn slow_start_threshold(&self) -> Option<u64>;

    /// How many bytes per second may leave.
    fn pacing_rate(&self, smoothed_rtt: Duration) -> u64;

    /// Until when nothing may leave, whatever the window says.
    fn held_until(&self) -> Option<Instant> {
        None
    }

    fn set_max_datagram_size(&mut self, size: u64);

    /// Takes a random number.
    fn set_seed(&mut self, _seed: u64) {}

    /// Learns whether there is not enough data to use the window, with this
    /// much in flight.
    fn set_app_limited(&mut self, _now: Instant, _app_limited: bool, _in_flight: u64) {}

    /// Learns that the path is in use again, after another one was.
    fn restart(&mut self) {}

    /// Notes a packet that leaves. `in_flight` includes it.
    fn on_sent(&mut self, _now: Instant, _size: u64, _in_flight: u64) -> Snapshot {
        Snapshot::default()
    }

    /// Notes a packet of an ACK frame, before the signs of congestion in it.
    fn on_acked(&mut self, _now: Instant, _packet: &Packet) {}

    /// Notes that a packet arrived that counted as lost.
    fn on_late(&mut self, _now: Instant, _size: u64) {}

    /// Processes an ACK frame, after the signs of congestion in it.
    fn on_ack(&mut self, ack: &Acked<'_>);

    /// Reacts to a sign of congestion. Returns whether it is a new one, not
    /// one more of a round trip whose congestion is known.
    fn on_congestion(&mut self, signal: &Signal<'_>) -> bool;

    /// Learns that all packets were only late whose loss was the last sign of
    /// congestion.
    fn on_spurious_loss(&mut self) {}

    fn on_persistent_congestion(&mut self, now: Instant, in_flight: u64);

    /// What of the algorithm never changes, for the log.
    #[cfg(feature = "qlog")]
    fn traits(&self) -> Traits;

    /// The name of the state, for the log. `newest_acked` is when the last one
    /// of the acknowledged packets was sent.
    #[cfg(feature = "qlog")]
    fn state_name(&self, newest_acked: Option<Instant>) -> &'static str;
}

/// What tells a congestion control algorithm from others.
#[cfg(feature = "qlog")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Traits {
    pub(crate) name: &'static str,
    /// The smallest window after a loss.
    pub(crate) min_window: u64,
    /// What a loss multiplies the window with.
    pub(crate) loss_reduction: f64,
}

/// The state of an algorithm that has those of RFC 9002 §7.3. A recovery period
/// ends with a packet that was sent in it.
#[cfg(feature = "qlog")]
fn classic_state(
    recovery_start: Option<Instant>,
    newest_acked: Option<Instant>,
    is_slow_start: bool,
) -> &'static str {
    if recovery_start.is_some() && newest_acked <= recovery_start {
        "recovery"
    } else if is_slow_start {
        "slow_start"
    } else {
        "congestion_avoidance"
    }
}

#[derive(Clone, Debug)]
enum Algorithm {
    NewReno(NewReno),
    Cubic(Box<Cubic>),
    #[cfg(feature = "bbr")]
    Bbr(Box<Bbr>),
}

impl Algorithm {
    fn new(choice: CongestionControl, max_datagram_size: u64) -> Self {
        match choice {
            CongestionControl::NewReno => Self::NewReno(NewReno::new(max_datagram_size)),
            CongestionControl::Cubic => Self::Cubic(Box::new(Cubic::new(max_datagram_size))),
            #[cfg(feature = "bbr")]
            CongestionControl::Bbr => Self::Bbr(Box::new(Bbr::new(max_datagram_size))),
        }
    }

    fn get(&self) -> &dyn Controller {
        match self {
            Self::NewReno(new_reno) => new_reno,
            Self::Cubic(cubic) => cubic.as_ref(),
            #[cfg(feature = "bbr")]
            Self::Bbr(bbr) => bbr.as_ref(),
        }
    }

    fn get_mut(&mut self) -> &mut dyn Controller {
        match self {
            Self::NewReno(new_reno) => new_reno,
            Self::Cubic(cubic) => cubic.as_mut(),
            #[cfg(feature = "bbr")]
            Self::Bbr(bbr) => bbr.as_mut(),
        }
    }
}

/// The congestion controller of a path.
#[derive(Clone, Debug)]
pub(crate) struct Congestion {
    algorithm: Algorithm,
    /// Bytes sent and neither acknowledged nor lost.
    in_flight: u64,
    max_datagram_size: u64,
    /// Whether the sender did not have enough data to use the window.
    app_limited: bool,
    pacer: Pacer,
    /// The packets that the ACK frame in process acknowledges.
    acked: Vec<Packet>,
    /// How often the network was congested.
    events: u64,
    /// How many packets were lost since the last of these events, if nothing
    /// but their loss showed the congestion.
    lost: Option<u64>,
}

impl Congestion {
    pub(crate) fn new(choice: CongestionControl, max_datagram_size: u16) -> Self {
        let max_datagram_size = u64::from(max_datagram_size);
        Self {
            algorithm: Algorithm::new(choice, max_datagram_size),
            in_flight: 0,
            max_datagram_size,
            app_limited: true,
            pacer: Pacer::default(),
            acked: Vec::new(),
            events: 0,
            lost: None,
        }
    }

    pub(crate) fn window(&self) -> u64 {
        self.algorithm.get().window()
    }

    pub(crate) fn slow_start_threshold(&self) -> Option<u64> {
        self.algorithm.get().slow_start_threshold()
    }

    /// The pacing rate in bytes per second.
    pub(crate) fn pacing_rate(&self, rtt: &Rtt) -> u64 {
        self.algorithm.get().pacing_rate(rtt.smoothed())
    }

    pub(crate) const fn in_flight(&self) -> u64 {
        self.in_flight
    }

    #[cfg(feature = "qlog")]
    pub(crate) fn traits(&self) -> Traits {
        self.algorithm.get().traits()
    }

    #[cfg(feature = "qlog")]
    pub(crate) fn state_name(&self, newest_acked: Option<Instant>) -> &'static str {
        self.algorithm.get().state_name(newest_acked)
    }

    /// How often the network was congested, at most once for a round trip.
    pub(crate) const fn events(&self) -> u64 {
        self.events
    }

    /// Whether a packet of `size` bytes fits into the window.
    pub(crate) fn permits(&self, size: u64) -> bool {
        self.in_flight + size <= self.window()
    }

    /// Applies a new maximum datagram size.
    pub(crate) fn set_max_datagram_size(&mut self, size: u16) {
        self.max_datagram_size = size.into();
        let algorithm = self.algorithm.get_mut();
        algorithm.set_max_datagram_size(size.into());
    }

    #[cfg(all(test, feature = "testing"))]
    pub(crate) const fn is_app_limited(&self) -> bool {
        self.app_limited
    }

    /// Notes whether the sender has not enough data to use the window.
    pub(crate) fn set_app_limited(&mut self, now: Instant, app_limited: bool) {
        self.app_limited = app_limited;
        let algorithm = self.algorithm.get_mut();
        algorithm.set_app_limited(now, app_limited, self.in_flight);
    }

    /// Takes a random number, so that connections do not act in step.
    pub(crate) fn set_seed(&mut self, seed: u64) {
        self.algorithm.get_mut().set_seed(seed);
    }

    /// When a datagram may leave: `None` for now (RFC 9002 §7.7).
    pub(crate) fn pacing_delay(&mut self, now: Instant, rtt: &Rtt) -> Option<Instant> {
        let held_until = self.algorithm.get().held_until();
        if let Some(until) = held_until.filter(|until| *until > now) {
            return Some(until);
        }
        let rate = self.pacing_rate(rtt);
        let size = self.max_datagram_size;
        self.pacer.delay(now, rate, initial_window(size), size)
    }

    /// Notes a packet that leaves. Its [`Packet`] needs what this returns.
    pub(super) fn on_sent(&mut self, now: Instant, size: u64) -> Snapshot {
        self.in_flight += size;
        self.pacer.on_sent(size);
        let algorithm = self.algorithm.get_mut();
        algorithm.on_sent(now, size, self.in_flight)
    }

    /// Takes a packet out of flight.
    pub(super) fn remove(&mut self, size: u64) {
        self.in_flight = self.in_flight.saturating_sub(size);
    }

    /// Notes a packet that an ACK frame acknowledges, and takes it out of
    /// flight. [`Self::finish_ack`] follows.
    pub(super) fn on_acked(&mut self, now: Instant, packet: Packet) {
        self.remove(packet.size);
        self.algorithm.get_mut().on_acked(now, &packet);
        self.acked.push(packet);
    }

    /// Lets the window follow from an ACK frame, once the signs of congestion
    /// in it are known. `has_sample` tells whether it changed `rtt`.
    pub(super) fn finish_ack(&mut self, now: Instant, rtt: &Rtt, has_sample: bool) {
        self.algorithm.get_mut().on_ack(&Acked {
            now,
            packets: &self.acked,
            app_limited: self.app_limited,
            smoothed_rtt: rtt.smoothed(),
            rtt: has_sample.then(|| rtt.latest()),
            min_rtt: rtt.first_sample().map(|_| rtt.min()),
            in_flight: self.in_flight,
        });
        self.acked.clear();
    }

    /// Reacts to `count` ECN-CE marks. The newest packet that may have one was
    /// sent at `sent`.
    pub(super) fn on_marks(&mut self, now: Instant, sent: Instant, count: u64, rtt: &Rtt) {
        self.on_congestion(now, sent, Cause::Ecn(count), rtt);
        // The network was congested, whatever became of lost packets.
        self.lost = None;
    }

    /// Reacts to lost packets, in the order in which they left. Returns what
    /// to call [`Self::on_late`] with if they arrive.
    pub(super) fn on_lost(&mut self, now: Instant, packets: &[Packet], rtt: &Rtt) -> u64 {
        if let Some(last) = packets.last()
            && self.on_congestion(now, last.sent, Cause::Loss(packets), rtt)
        {
            self.lost = Some(0);
        }
        self.lost = self.lost.map(|lost| lost + packets.len() as u64);
        self.events
    }

    fn on_congestion(&mut self, now: Instant, sent: Instant, cause: Cause<'_>, rtt: &Rtt) -> bool {
        let is_new = self.algorithm.get_mut().on_congestion(&Signal {
            now,
            sent,
            cause,
            pto: rtt.pto_base(),
        });
        self.events += u64::from(is_new);
        is_new
    }

    /// Notes that a packet arrived that counted as lost since `event`.
    pub(super) fn on_late(&mut self, now: Instant, size: u64, event: u64) {
        self.algorithm.get_mut().on_late(now, size);
        if let Some(lost) = &mut self.lost
            && event == self.events
        {
            *lost = lost.saturating_sub(1);
            if *lost == 0 {
                self.lost = None;
                self.algorithm.get_mut().on_spurious_loss();
            }
        }
    }

    /// Forgets the packets in flight, which do not count on return to a path.
    pub(super) fn restart(&mut self) {
        self.in_flight = 0;
        self.app_limited = true;
        self.algorithm.get_mut().restart();
    }

    pub(super) fn on_persistent_congestion(&mut self, now: Instant) {
        self.lost = None;
        let algorithm = self.algorithm.get_mut();
        algorithm.on_persistent_congestion(now, self.in_flight);
    }
}

fn initial_window(max_datagram_size: u64) -> u64 {
    (10 * max_datagram_size).min(INITIAL_WINDOW.max(2 * max_datagram_size))
}

const fn min_window(max_datagram_size: u64) -> u64 {
    2 * max_datagram_size
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64) -> Instant {
        Instant::from_origin(Duration::from_millis(ms))
    }

    fn new(max_datagram_size: u16) -> Congestion {
        Congestion::new(CongestionControl::NewReno, max_datagram_size)
    }

    /// A controller with data to send and `size` bytes in flight.
    fn sending(size: u64) -> Congestion {
        let mut congestion = new(1200);
        congestion.set_app_limited(at(0), false);
        congestion.on_sent(at(0), size);
        congestion
    }

    #[test]
    fn the_initial_window_is_ten_datagrams_within_limits() {
        assert_eq!(new(1200).window(), 12_000);
        assert_eq!(new(1500).window(), 14_720);
        assert_eq!(new(9000).window(), 18_000);
        let mut congestion = new(1200);
        congestion.set_max_datagram_size(1400);
        assert_eq!(congestion.window(), 14_000);
    }

    fn ack(congestion: &mut Congestion, sent: Instant, size: u64) {
        let packet = Packet {
            sent,
            size,
            snapshot: Snapshot::default(),
        };
        congestion.on_acked(sent, packet);
        congestion.finish_ack(sent, &Rtt::new(None), false);
    }

    #[test]
    fn slow_start_doubles_and_loss_halves_once_per_round_trip() {
        let mut congestion = sending(12_000);
        assert!(!congestion.permits(1));
        ack(&mut congestion, at(0), 12_000);
        assert_eq!(congestion.window(), 24_000);
        congestion.on_sent(at(0), 24_000);

        congestion.on_marks(at(20), at(10), 1, &Rtt::new(None));
        congestion.on_marks(at(21), at(15), 1, &Rtt::new(None));
        assert_eq!(congestion.window(), 12_000);
        // Acknowledgments of packets from before the recovery do not count.
        ack(&mut congestion, at(20), 1200);
        assert_eq!(congestion.window(), 12_000);
        for _ in 0..9 {
            ack(&mut congestion, at(21), 1200);
        }
        assert_eq!(congestion.window(), 12_000);
        ack(&mut congestion, at(21), 1200);
        assert_eq!(congestion.window(), 13_200);
        congestion.on_marks(at(40), at(30), 1, &Rtt::new(None));
        assert_eq!(congestion.window(), 6_600);
    }

    #[test]
    fn an_unused_window_does_not_grow() {
        let mut congestion = sending(1200);
        congestion.set_app_limited(at(0), true);
        ack(&mut congestion, at(0), 1200);
        assert_eq!(congestion.window(), 12_000);
        assert_eq!(congestion.in_flight(), 0);
    }

    /// A minute without use does not count for CUBIC, whose window grows with
    /// time.
    #[test]
    fn the_algorithm_learns_when_the_window_is_not_used() {
        let growth = |pause: fn(&mut Congestion)| {
            let mut congestion = Congestion::new(CongestionControl::Cubic, 1200);
            congestion.set_app_limited(at(0), false);
            congestion.on_marks(at(20), at(10), 1, &Rtt::new(None));
            ack(&mut congestion, at(21), 1200);
            let before = congestion.window();
            pause(&mut congestion);
            congestion.set_app_limited(at(60_000), false);
            ack(&mut congestion, at(60_100), before);
            congestion.window() - before
        };
        assert!(growth(|_| {}) > 4000);
        assert!(growth(|c| c.set_app_limited(at(50), true)) < 1200);
        assert!(growth(Congestion::restart) < 1200);
    }

    #[test]
    fn persistent_congestion_leaves_two_datagrams_and_slow_start() {
        let mut congestion = sending(12_000);
        congestion.on_marks(at(20), at(10), 1, &Rtt::new(None));
        congestion.on_persistent_congestion(at(1000));
        assert_eq!(congestion.window(), 2_400);
        ack(&mut congestion, at(5), 1200);
        assert_eq!(congestion.window(), 3_600);
    }

    #[test]
    fn pacing_follows_the_window_and_the_round_trip() {
        let rtt = Rtt::new(Some(Duration::from_millis(100)));
        let mut congestion = sending(0);
        for _ in 0..10 {
            assert_eq!(congestion.pacing_delay(at(0), &rtt), None);
            congestion.on_sent(at(0), 1200);
        }
        // 1200 bytes at 5/4 * 12000 bytes per 100 ms.
        assert_eq!(congestion.pacing_delay(at(0), &rtt), Some(at(8)));
    }
}
