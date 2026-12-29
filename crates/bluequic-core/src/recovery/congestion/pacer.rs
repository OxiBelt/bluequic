//! Spreading packets over the round trip (RFC 9002 §7.7).

use core::time::Duration;

use crate::recovery::rtt::GRANULARITY;
use crate::time::Instant;

/// How much sending time the pacer saves up. It is more than the granularity
/// of timers, or they would limit the rate.
const BURST: Duration = Duration::from_millis(2);
const NANOS: u128 = 1_000_000_000;

/// How many bytes a rate in bytes per second gives in `time`.
pub(super) fn bytes_in(rate: u64, time: Duration) -> u64 {
    let bytes = u128::from(rate).saturating_mul(time.as_nanos()) / NANOS;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// The rate in bytes per second that sends `bytes` in `time`, at least one.
pub(super) fn rate_of(bytes: u64, time: Duration) -> u64 {
    let rate = u128::from(bytes) * NANOS / time.as_nanos().max(1);
    u64::try_from(rate).unwrap_or(u64::MAX).max(1)
}

/// How long it takes to send `bytes` at a rate in bytes per second.
fn time_for(bytes: u64, rate: u64) -> Duration {
    let nanos = (u128::from(bytes) * NANOS).div_ceil(u128::from(rate.max(1)));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// A bucket of credit that sending empties and time fills.
#[derive(Clone, Debug, Default)]
pub(super) struct Pacer {
    pub(super) credit: u64,
    /// `None` before the first packet, which finds the bucket full.
    refilled: Option<Instant>,
}

impl Pacer {
    pub(super) fn on_sent(&mut self, size: u64) {
        self.credit = self.credit.saturating_sub(size);
    }

    /// When a datagram of `size` bytes may leave at a rate in bytes per
    /// second: `None` for now. At least `min_burst` bytes may leave at once.
    pub(super) fn delay(
        &mut self,
        now: Instant,
        rate: u64,
        min_burst: u64,
        size: u64,
    ) -> Option<Instant> {
        let burst = bytes_in(rate, BURST).max(min_burst).max(size);
        self.refill(now, rate, burst);
        let missing = size.saturating_sub(self.credit);
        if missing == 0 {
            return None;
        }
        // A timer cannot do better than its granularity.
        Some(now + time_for(missing, rate).max(GRANULARITY))
    }

    fn refill(&mut self, now: Instant, rate: u64, burst: u64) {
        let Some(last) = self.refilled else {
            self.credit = burst;
            self.refilled = Some(now);
            return;
        };
        let new = bytes_in(rate, now.saturating_duration_since(last));
        self.credit = self.credit.saturating_add(new);
        self.refilled = Some(if self.credit >= burst {
            self.credit = burst;
            now
        } else {
            // The time that gave a part of a byte must not get lost.
            last + time_for(new, rate)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: u64) -> Instant {
        Instant::from_origin(Duration::from_millis(ms))
    }

    #[test]
    fn a_burst_may_leave_and_then_packets_spread() {
        let mut pacer = Pacer::default();
        for _ in 0..10 {
            assert_eq!(pacer.delay(at(0), 150_000, 12_000, 1200), None);
            pacer.on_sent(1200);
        }
        // 1200 bytes at 150 bytes per millisecond.
        for ms in [0, 7] {
            assert_eq!(pacer.delay(at(ms), 150_000, 12_000, 1200), Some(at(8)));
        }
        assert_eq!(pacer.delay(at(8), 150_000, 12_000, 1200), None);
        // Idle time gives no more than a burst.
        assert_eq!(pacer.delay(at(10_000), 150_000, 12_000, 1200), None);
        assert_eq!(pacer.credit, 12_000);
        for _ in 0..10 {
            assert_eq!(pacer.delay(at(10_000), 150_000, 12_000, 1200), None);
            pacer.on_sent(1200);
        }
        assert!(pacer.delay(at(10_000), 150_000, 12_000, 1200).is_some());
    }

    #[test]
    fn timers_do_not_limit_the_rate() {
        let mut pacer = Pacer::default();
        let mut now = at(0);
        let mut sent = 0;
        while now < at(100) {
            match pacer.delay(now, 1_500_000_000, 12_000, 1200) {
                None => {
                    pacer.on_sent(1200);
                    sent += 1200;
                }
                Some(next) => now = next,
            }
        }
        assert!(sent > 145_000_000, "{sent}");
    }

    /// 150,000 bytes per second are a byte and a half each 10 microseconds.
    #[test]
    fn frequent_calls_do_not_slow_the_sender() {
        let mut pacer = Pacer::default();
        let mut sent = 0;
        for step in 0..100_000 {
            let now = Instant::from_origin(Duration::from_micros(10 * step));
            if pacer.delay(now, 150_000, 12_000, 1200).is_none() {
                pacer.on_sent(1200);
                sent += 1200;
            }
        }
        assert!((160_800..=162_000).contains(&sent), "{sent}");
    }

    #[test]
    fn extreme_rates_do_not_overflow() {
        let mut pacer = Pacer::default();
        assert_eq!(rate_of(1 << 40, Duration::ZERO), u64::MAX);
        assert_eq!(rate_of(1, Duration::MAX), 1);
        assert_eq!(pacer.delay(at(0), u64::MAX, 0, 1200), None);
        assert_eq!(pacer.delay(at(u64::MAX), u64::MAX, 0, 1200), None);
        let mut pacer = Pacer::default();
        assert_eq!(pacer.delay(at(0), 0, 0, 1200), None);
        pacer.on_sent(1200);
        assert!(pacer.delay(at(0), 0, 0, 1200) > Some(at(1000)));
    }
}
