//! The round-trip time estimate of a path (RFC 9002 §5).

use core::time::Duration;

use crate::time::Instant;

/// The estimate before the first sample (RFC 9002 §6.2.2).
const INITIAL_RTT: Duration = Duration::from_millis(333);
/// The timer granularity (RFC 9002 §6.1.2).
pub(super) const GRANULARITY: Duration = Duration::from_millis(1);

#[derive(Clone, Copy, Debug)]
pub(crate) struct Rtt {
    latest: Duration,
    min: Duration,
    smoothed: Duration,
    variation: Duration,
    /// When the first sample was taken.
    first_sample: Option<Instant>,
}

impl Rtt {
    /// Starts without a sample, from `initial` if a guess exists.
    pub(crate) fn new(initial: Option<Duration>) -> Self {
        let initial = initial.unwrap_or(INITIAL_RTT);
        Self {
            latest: initial,
            min: initial,
            smoothed: initial,
            variation: initial / 2,
            first_sample: None,
        }
    }

    pub(crate) const fn smoothed(&self) -> Duration {
        self.smoothed
    }

    /// The smallest, smoothed and last round trip and the variation, once there
    /// is a sample.
    #[cfg(feature = "qlog")]
    pub(crate) fn for_log(&self) -> Option<[Duration; 4]> {
        let values = [self.min, self.smoothed, self.latest, self.variation];
        self.first_sample.map(|_| values)
    }

    /// How much the samples vary.
    pub(crate) const fn variation(&self) -> Duration {
        self.variation
    }

    /// The last sample, as it was measured.
    pub(crate) const fn latest(&self) -> Duration {
        self.latest
    }

    pub(crate) const fn min(&self) -> Duration {
        self.min
    }

    pub(crate) const fn first_sample(&self) -> Option<Instant> {
        self.first_sample
    }

    /// Adds a sample. The caller limits `ack_delay` to `max_ack_delay` once
    /// the handshake is confirmed.
    pub(super) fn update(&mut self, now: Instant, latest: Duration, ack_delay: Duration) {
        self.latest = latest;
        if self.first_sample.is_none() {
            self.first_sample = Some(now);
            self.min = latest;
            self.smoothed = latest;
            self.variation = latest / 2;
            return;
        }
        self.min = self.min.min(latest);
        let adjusted = if latest >= self.min.saturating_add(ack_delay) {
            latest.saturating_sub(ack_delay)
        } else {
            latest
        };
        // The variation comes first (erratum 7539).
        let deviation = self.smoothed.abs_diff(adjusted);
        self.variation = weighted(self.variation, 3, deviation);
        self.smoothed = weighted(self.smoothed, 7, adjusted);
    }

    /// Forgets the minimum after persistent congestion (RFC 9002 §5.2).
    pub(super) fn reset_min(&mut self) {
        self.min = self.latest;
    }

    /// The probe timeout without backoff and `max_ack_delay` (RFC 9002
    /// §6.2.1).
    pub(crate) fn pto_base(&self) -> Duration {
        let variation = self.variation.saturating_mul(4).max(GRANULARITY);
        self.smoothed.saturating_add(variation)
    }

    /// How much later than its successors a packet may arrive before it counts
    /// as lost (RFC 9002 §6.1.2).
    pub(super) fn loss_delay(&self) -> Duration {
        let rtt = self.smoothed.max(self.latest);
        rtt.saturating_add(rtt / 8).max(GRANULARITY)
    }
}

/// The mean of `old`, which counts `weight` times, and `new`.
fn weighted(old: Duration, weight: u32, new: Duration) -> Duration {
    old.saturating_mul(weight).saturating_add(new) / (weight + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn the_first_sample_replaces_the_guess() {
        let mut rtt = Rtt::new(None);
        // One second, as for the RTO of TCP.
        assert_eq!(rtt.pto_base(), ms(999));
        rtt.update(Instant::default(), ms(100), ms(50));
        assert_eq!((rtt.smoothed, rtt.variation), (ms(100), ms(50)));
        assert_eq!(rtt.pto_base(), ms(300));
    }

    #[test]
    fn the_variation_uses_the_estimate_before_the_sample() {
        let mut rtt = Rtt::new(None);
        rtt.update(Instant::default(), ms(100), ms(0));
        rtt.update(Instant::default(), ms(200), ms(20));
        // 3/4 * 50 + 1/4 * |100 - 180|, and 7/8 * 100 + 1/8 * 180.
        assert_eq!(rtt.variation, Duration::from_micros(57_500));
        assert_eq!(rtt.smoothed, ms(110));
        assert_eq!(rtt.loss_delay(), ms(225));
    }

    #[test]
    fn an_implausible_delay_is_ignored() {
        let mut rtt = Rtt::new(None);
        rtt.update(Instant::default(), ms(100), ms(0));
        rtt.update(Instant::default(), ms(110), ms(20));
        assert_eq!(rtt.smoothed, Duration::from_micros(101_250));
        rtt.update(Instant::default(), Duration::MAX, Duration::MAX);
        assert!(rtt.pto_base() > ms(110));
    }
}
