//! NewReno congestion control and pacing (RFC 9002 §7).

use core::time::Duration;

use super::rtt::Rtt;
use crate::time::Instant;

/// The limit of the initial window in bytes, unless two datagrams are more.
const INITIAL_WINDOW: u64 = 14_720;
/// Windows above this are of no use, and it keeps the arithmetic far from
/// overflow.
const MAX_WINDOW: u64 = 1 << 40;

/// How much sending time the pacer saves up. It is more than the granularity
/// of timers, or they would limit the rate.
const BURST: Duration = Duration::from_millis(2);

/// The congestion controller of a path.
#[derive(Clone, Debug)]
pub(crate) struct Congestion {
    window: u64,
    /// The slow start threshold.
    threshold: u64,
    /// Bytes sent and neither acknowledged nor lost.
    in_flight: u64,
    /// When the current or last recovery period started.
    recovery_start: Option<Instant>,
    /// Bytes acknowledged toward the next increase in congestion avoidance.
    acked: u64,
    max_datagram_size: u64,
    /// Whether the sender did not have enough data to use the window.
    pub(crate) app_limited: bool,
    pacer: Pacer,
}

impl Congestion {
    pub(crate) fn new(max_datagram_size: u16) -> Self {
        let max_datagram_size = u64::from(max_datagram_size);
        Self {
            window: initial_window(max_datagram_size),
            threshold: u64::MAX,
            in_flight: 0,
            recovery_start: None,
            acked: 0,
            max_datagram_size,
            app_limited: true,
            pacer: Pacer::default(),
        }
    }

    const fn min_window(&self) -> u64 {
        2 * self.max_datagram_size
    }

    #[cfg(test)]
    pub(crate) const fn window(&self) -> u64 {
        self.window
    }

    #[cfg(test)]
    pub(crate) const fn in_flight(&self) -> u64 {
        self.in_flight
    }

    /// Whether a packet of `size` bytes fits into the window.
    pub(crate) const fn permits(&self, size: u64) -> bool {
        self.in_flight + size <= self.window
    }

    /// Applies a new maximum datagram size.
    pub(crate) fn set_max_datagram_size(&mut self, size: u16) {
        let had_initial = self.window == initial_window(self.max_datagram_size);
        self.max_datagram_size = size.into();
        if had_initial && self.threshold == u64::MAX {
            self.window = initial_window(self.max_datagram_size);
        }
        self.window = self.window.max(self.min_window());
    }

    /// When a datagram may leave: `None` for now (RFC 9002 §7.7).
    pub(crate) fn pacing_delay(&mut self, now: Instant, rtt: &Rtt) -> Option<Instant> {
        // A fast path needs more than an initial window between two timers.
        let rtt_nanos = rtt.smoothed().as_nanos().max(1);
        let between_timers = u128::from(self.window) * BURST.as_nanos() / rtt_nanos;
        let between_timers = u64::try_from(between_timers).unwrap_or(u64::MAX);
        let burst = initial_window(self.max_datagram_size).max(between_timers.min(self.window));
        self.pacer.refill(now, self.window, rtt.smoothed(), burst);
        self.pacer
            .wait(now, self.max_datagram_size, self.window, rtt.smoothed())
    }

    pub(super) fn on_sent(&mut self, size: u64) {
        self.in_flight += size;
        self.pacer.credit = self.pacer.credit.saturating_sub(size);
    }

    /// Takes a packet out of flight.
    pub(super) fn remove(&mut self, size: u64) {
        self.in_flight = self.in_flight.saturating_sub(size);
    }

    fn in_recovery(&self, sent: Instant) -> bool {
        self.recovery_start.is_some_and(|start| sent <= start)
    }

    /// Grows the window for an acknowledged packet, which [`Self::remove`] took
    /// out of flight. If the same ACK frame shows congestion,
    /// [`Self::on_congestion`] comes first.
    pub(super) fn on_ack(&mut self, sent: Instant, size: u64) {
        if self.app_limited || self.in_recovery(sent) {
            return;
        }
        if self.window < self.threshold {
            self.window += size;
        } else {
            // One datagram for each window acknowledged (RFC 3465 §2.1).
            self.acked += size;
            if self.acked >= self.window {
                self.acked -= self.window;
                self.window += self.max_datagram_size;
            }
        }
        self.window = self.window.min(MAX_WINDOW);
    }

    /// Reacts to a loss or an ECN-CE mark of a packet sent at `sent`.
    pub(super) fn on_congestion(&mut self, now: Instant, sent: Instant) {
        if self.in_recovery(sent) {
            return;
        }
        self.recovery_start = Some(now);
        self.threshold = self.window / 2;
        self.window = self.threshold.max(self.min_window());
        self.acked = 0;
    }

    /// Forgets the packets in flight, which do not count on return to a path.
    pub(super) fn restart(&mut self) {
        self.in_flight = 0;
        self.app_limited = true;
    }

    pub(super) fn on_persistent_congestion(&mut self) {
        self.window = self.min_window();
        self.recovery_start = None;
        self.acked = 0;
    }
}

fn initial_window(max_datagram_size: u64) -> u64 {
    (10 * max_datagram_size).min(INITIAL_WINDOW.max(2 * max_datagram_size))
}

/// Spreads packets over the round trip: a bucket of credit that sending
/// empties and time fills.
#[derive(Clone, Debug, Default)]
struct Pacer {
    credit: u64,
    /// `None` before the first packet, which finds the bucket full.
    refilled: Option<Instant>,
}

impl Pacer {
    fn refill(&mut self, now: Instant, window: u64, rtt: Duration, burst: u64) {
        let Some(last) = self.refilled else {
            self.credit = burst;
            self.refilled = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(last).as_nanos();
        // 5/4 of the window for each round trip.
        let rtt = rtt.as_nanos().max(1);
        let new = u128::from(window) * 5 * elapsed.min(rtt) / (4 * rtt);
        if new > 0 {
            // Below 2^43, since the window is limited.
            self.credit = self.credit.saturating_add(new as u64).min(burst);
            self.refilled = Some(now);
        }
    }

    fn wait(&self, now: Instant, size: u64, window: u64, rtt: Duration) -> Option<Instant> {
        let missing = size
            .checked_sub(self.credit)
            .filter(|missing| *missing > 0)?;
        let nanos = rtt.as_nanos() * 4 * u128::from(missing);
        let nanos = nanos.div_ceil(5 * u128::from(window.max(1)));
        let wait = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        // A timer cannot do better than its granularity.
        Some(now + wait.max(super::rtt::GRANULARITY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64) -> Instant {
        Instant::from_origin(Duration::from_millis(ms))
    }

    /// A controller with data to send and `size` bytes in flight.
    fn sending(size: u64) -> Congestion {
        let mut congestion = Congestion::new(1200);
        congestion.app_limited = false;
        congestion.on_sent(size);
        congestion
    }

    #[test]
    fn the_initial_window_is_ten_datagrams_within_limits() {
        assert_eq!(Congestion::new(1200).window(), 12_000);
        assert_eq!(Congestion::new(1500).window(), 14_720);
        assert_eq!(Congestion::new(9000).window(), 18_000);
        let mut congestion = Congestion::new(1200);
        congestion.set_max_datagram_size(1400);
        assert_eq!(congestion.window(), 14_000);
    }

    fn ack(congestion: &mut Congestion, sent: Instant, size: u64) {
        congestion.remove(size);
        congestion.on_ack(sent, size);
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
        congestion.app_limited = true;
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
    fn pacing_permits_a_burst_and_then_spreads_packets() {
        let rtt = Rtt::new(Some(Duration::from_millis(100)));
        let mut congestion = sending(0);
        for _ in 0..10 {
            assert_eq!(congestion.pacing_delay(at(0), &rtt), None);
            congestion.on_sent(1200);
        }
        // 1200 bytes at 5/4 * 12000 bytes per 100 ms.
        assert_eq!(congestion.pacing_delay(at(0), &rtt), Some(at(8)));
        assert_eq!(congestion.pacing_delay(at(7), &rtt), Some(at(8)));
        assert_eq!(congestion.pacing_delay(at(8), &rtt), None);
        // Idle time gives no more than a burst.
        assert_eq!(congestion.pacing_delay(at(10_000), &rtt), None);
        assert_eq!(congestion.pacer.credit, 12_000);
    }

    #[test]
    fn timers_do_not_limit_the_rate() {
        let rtt = Rtt::new(Some(Duration::from_millis(10)));
        let mut congestion = sending(0);
        congestion.window = 12_000_000;
        let mut now = at(0);
        let mut sent = 0;
        while now < at(100) {
            match congestion.pacing_delay(now, &rtt) {
                None => {
                    congestion.on_sent(1200);
                    sent += 1200;
                }
                Some(next) => now = next,
            }
        }
        // 5/4 of ten windows, less what the first full bucket holds back.
        assert!(sent > 130_000_000, "{sent}");
    }
}
