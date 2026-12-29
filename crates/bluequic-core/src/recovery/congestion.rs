//! Congestion control and pacing (RFC 9002 §7).
//!
//! [`Congestion`] keeps what every algorithm needs: the bytes in flight and
//! the pacer. The algorithm itself is a [`Controller`].

use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::rtt::Rtt;
use crate::config::CongestionControl;
use crate::time::Instant;

mod new_reno;
mod pacer;

use new_reno::NewReno;
use pacer::Pacer;

/// The limit of the initial window in bytes, unless two datagrams are more.
const INITIAL_WINDOW: u64 = 14_720;
/// Windows above this are of no use, and it keeps the arithmetic far from
/// overflow.
const MAX_WINDOW: u64 = 1 << 40;

/// The packets that an ACK frame acknowledged for the first time.
#[derive(Debug)]
struct Acked<'a> {
    /// When each was sent, and its size.
    packets: &'a [(Instant, u64)],
    /// Whether the sender did not have enough data to use the window.
    app_limited: bool,
}

/// A sign of congestion: lost packets, or an ECN-CE mark.
#[derive(Debug)]
struct Signal {
    now: Instant,
    /// When the packet that shows it was sent.
    sent: Instant,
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

    fn set_max_datagram_size(&mut self, size: u64);

    /// Processes an ACK frame, after the signs of congestion in it.
    fn on_ack(&mut self, ack: &Acked<'_>);

    /// Reacts to a sign of congestion. Returns whether it is a new one, not
    /// one more of a round trip whose congestion is known.
    fn on_congestion(&mut self, signal: &Signal) -> bool;

    fn on_persistent_congestion(&mut self);
}

#[derive(Clone, Debug)]
enum Algorithm {
    NewReno(NewReno),
}

impl Algorithm {
    fn new(choice: CongestionControl, max_datagram_size: u64) -> Self {
        match choice {
            CongestionControl::NewReno => Self::NewReno(NewReno::new(max_datagram_size)),
        }
    }

    fn get(&self) -> &dyn Controller {
        match self {
            Self::NewReno(new_reno) => new_reno,
        }
    }

    fn get_mut(&mut self) -> &mut dyn Controller {
        match self {
            Self::NewReno(new_reno) => new_reno,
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
    acked: Vec<(Instant, u64)>,
    /// How often the network was congested.
    events: u64,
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

    /// Notes whether the sender has not enough data to use the window.
    pub(crate) fn set_app_limited(&mut self, app_limited: bool) {
        self.app_limited = app_limited;
    }

    /// When a datagram may leave: `None` for now (RFC 9002 §7.7).
    pub(crate) fn pacing_delay(&mut self, now: Instant, rtt: &Rtt) -> Option<Instant> {
        let rate = self.pacing_rate(rtt);
        let size = self.max_datagram_size;
        self.pacer.delay(now, rate, initial_window(size), size)
    }

    pub(super) fn on_sent(&mut self, size: u64) {
        self.in_flight += size;
        self.pacer.on_sent(size);
    }

    /// Takes a packet out of flight.
    pub(super) fn remove(&mut self, size: u64) {
        self.in_flight = self.in_flight.saturating_sub(size);
    }

    /// Notes a packet that an ACK frame acknowledges, and takes it out of
    /// flight. [`Self::finish_ack`] follows.
    pub(super) fn on_acked(&mut self, sent: Instant, size: u64) {
        self.remove(size);
        self.acked.push((sent, size));
    }

    /// Lets the window follow from an ACK frame, once the signs of congestion
    /// in it are known.
    pub(super) fn finish_ack(&mut self) {
        self.algorithm.get_mut().on_ack(&Acked {
            packets: &self.acked,
            app_limited: self.app_limited,
        });
        self.acked.clear();
    }

    /// Reacts to a loss or an ECN-CE mark of a packet sent at `sent`.
    pub(super) fn on_congestion(&mut self, now: Instant, sent: Instant) {
        let is_new = self
            .algorithm
            .get_mut()
            .on_congestion(&Signal { now, sent });
        self.events += u64::from(is_new);
    }

    /// Forgets the packets in flight, which do not count on return to a path.
    pub(super) fn restart(&mut self) {
        self.in_flight = 0;
        self.app_limited = true;
    }

    pub(super) fn on_persistent_congestion(&mut self) {
        self.algorithm.get_mut().on_persistent_congestion();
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
        congestion.set_app_limited(false);
        congestion.on_sent(size);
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
        congestion.on_acked(sent, size);
        congestion.finish_ack();
    }

    #[test]
    fn slow_start_doubles_and_loss_halves_once_per_round_trip() {
        let mut congestion = sending(12_000);
        assert!(!congestion.permits(1));
        ack(&mut congestion, at(0), 12_000);
        assert_eq!(congestion.window(), 24_000);
        congestion.on_sent(24_000);

        congestion.on_congestion(at(20), at(10));
        congestion.on_congestion(at(21), at(15));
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
        congestion.on_congestion(at(40), at(30));
        assert_eq!(congestion.window(), 6_600);
    }

    #[test]
    fn an_unused_window_does_not_grow() {
        let mut congestion = sending(1200);
        congestion.set_app_limited(true);
        ack(&mut congestion, at(0), 1200);
        assert_eq!(congestion.window(), 12_000);
        assert_eq!(congestion.in_flight(), 0);
    }

    #[test]
    fn persistent_congestion_leaves_two_datagrams_and_slow_start() {
        let mut congestion = sending(12_000);
        congestion.on_congestion(at(20), at(10));
        congestion.on_persistent_congestion();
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
            congestion.on_sent(1200);
        }
        // 1200 bytes at 5/4 * 12000 bytes per 100 ms.
        assert_eq!(congestion.pacing_delay(at(0), &rtt), Some(at(8)));
    }
}
