//! HyStart++: leaving slow start before packets get lost (RFC 9406).

use core::time::Duration;

use crate::time::Instant;

const MIN_RTT_THRESHOLD: Duration = Duration::from_millis(4);
const MAX_RTT_THRESHOLD: Duration = Duration::from_millis(16);
const MIN_RTT_DIVISOR: u32 = 8;
/// How many samples a round needs before they say anything.
const MIN_SAMPLES: u32 = 8;
/// How much slower the window grows in conservative slow start.
pub(super) const CSS_GROWTH_DIVISOR: u64 = 4;
const CSS_ROUNDS: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    SlowStart,
    /// Finds out whether the round-trip time went up by chance.
    Conservative {
        baseline: Duration,
        rounds: u32,
    },
}

/// How the window follows from an ACK frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Growth {
    Full,
    /// Divided by [`CSS_GROWTH_DIVISOR`].
    Conservative,
    /// Slow start is over.
    Done,
}

/// The state of the first slow start of a connection. `L` is infinite, as is
/// right for a sender that paces (RFC 9406 §4.3).
#[derive(Clone, Debug)]
pub(super) struct HyStart {
    phase: Phase,
    /// The round ends when a packet sent from here on is acknowledged.
    round_start: Instant,
    last_min: Option<Duration>,
    current_min: Option<Duration>,
    samples: u32,
}

impl HyStart {
    pub(super) const fn new() -> Self {
        Self {
            phase: Phase::SlowStart,
            round_start: Instant::from_origin(Duration::ZERO),
            last_min: None,
            current_min: None,
            samples: 0,
        }
    }

    /// Whether the round-trip time went up, which may end slow start.
    #[cfg(feature = "qlog")]
    pub(super) fn is_conservative(&self) -> bool {
        matches!(self.phase, Phase::Conservative { .. })
    }

    /// Processes an ACK frame whose newest packet left at `sent`. `rtt` is the
    /// sample that it gave.
    pub(super) fn on_ack(&mut self, now: Instant, sent: Instant, rtt: Option<Duration>) -> Growth {
        if sent >= self.round_start {
            self.round_start = now;
            self.last_min = self.current_min.take();
            self.samples = 0;
            if let Phase::Conservative { rounds, .. } = &mut self.phase {
                *rounds += 1;
                if *rounds >= CSS_ROUNDS {
                    return Growth::Done;
                }
            }
        }
        if let Some(rtt) = rtt {
            self.current_min = Some(self.current_min.map_or(rtt, |min| min.min(rtt)));
            self.samples += 1;
        }
        if self.samples >= MIN_SAMPLES
            && let Some(current) = self.current_min
        {
            self.judge(current);
        }
        match self.phase {
            Phase::SlowStart => Growth::Full,
            Phase::Conservative { .. } => Growth::Conservative,
        }
    }

    /// Changes the phase if the lowest sample of the round says so.
    fn judge(&mut self, current: Duration) {
        match self.phase {
            Phase::SlowStart => {
                let Some(last) = self.last_min else {
                    return;
                };
                let threshold = (last / MIN_RTT_DIVISOR).min(MAX_RTT_THRESHOLD);
                if current >= last.saturating_add(threshold.max(MIN_RTT_THRESHOLD)) {
                    self.phase = Phase::Conservative {
                        baseline: current,
                        rounds: 0,
                    };
                }
            }
            Phase::Conservative { baseline, .. } => {
                if current < baseline {
                    self.phase = Phase::SlowStart;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// A round of `count` ACK frames, whose samples are `rtt`.
    fn round(hystart: &mut HyStart, number: u64, count: u32, rtt: u64) -> Growth {
        let start = Instant::from_origin(ms(1000 * number));
        // The first one is for a packet from after the start of the last round.
        let mut growth = hystart.on_ack(start, start - ms(1), Some(ms(rtt)));
        for _ in 1..count {
            growth = hystart.on_ack(start, start - ms(1000), Some(ms(rtt)));
        }
        growth
    }

    #[test]
    fn a_longer_round_trip_ends_slow_start_after_five_rounds() {
        let mut hystart = HyStart::new();
        assert_eq!(round(&mut hystart, 1, 8, 80), Growth::Full);
        // Less than an eighth more, and too few samples.
        assert_eq!(round(&mut hystart, 2, 8, 89), Growth::Full);
        assert_eq!(round(&mut hystart, 3, 7, 120), Growth::Full);
        assert_eq!(round(&mut hystart, 4, 8, 136), Growth::Conservative);
        for number in 5..9 {
            assert_eq!(round(&mut hystart, number, 8, 140), Growth::Conservative);
        }
        assert_eq!(round(&mut hystart, 9, 1, 140), Growth::Done);
    }

    #[test]
    fn no_more_than_16_ms_are_necessary() {
        let mut hystart = HyStart::new();
        round(&mut hystart, 1, 8, 400);
        assert_eq!(round(&mut hystart, 2, 8, 415), Growth::Full);
        assert_eq!(round(&mut hystart, 3, 8, 431), Growth::Conservative);
    }

    #[test]
    fn slow_start_goes_on_if_the_round_trip_recovers() {
        let mut hystart = HyStart::new();
        round(&mut hystart, 1, 8, 20);
        // At least 4 ms more are necessary.
        assert_eq!(round(&mut hystart, 2, 8, 23), Growth::Full);
        assert_eq!(round(&mut hystart, 3, 8, 27), Growth::Conservative);
        assert_eq!(round(&mut hystart, 4, 8, 26), Growth::Full);
    }
}
