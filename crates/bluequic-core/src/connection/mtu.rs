//! Finding the largest datagram that a path carries (RFC 9000 §14.3, RFC
//! 8899).
//!
//! The names of RFC 8899 for what is here: `BASE_PLPMTU` and `MIN_PLPMTU` are
//! [`MIN_MTU`], `MAX_PLPMTU` is [`Mtu::max`] and `PLPMTU` is [`Mtu::current`].
//! Loss detection takes the place of the `PROBE_TIMER`. The handshake shows
//! that the path works, and only then do probes start.

use core::time::Duration;

use crate::recovery::Outcome;
use crate::time::Instant;

/// What every path of QUIC must carry (RFC 9000 §14).
pub(crate) const MIN_MTU: u16 = 1200;
/// How often a size is tried before it counts as too large (RFC 8899 §5.1.2).
const MAX_PROBES: u8 = 3;
/// Differences below this are not worth a probe.
const MIN_STEP: u16 = 20;
/// When to look for a larger size again (RFC 8899 §5.1.1).
const RAISE_INTERVAL: Duration = Duration::from_secs(600);
/// How long to wait if not even the minimum seems to arrive.
const ERROR_INTERVAL: Duration = Duration::from_secs(15);
/// How many losses of only large packets in a row show that the path does not
/// carry them any more.
const BLACK_HOLE_THRESHOLD: u8 = 3;
/// After how many reductions, none long after the one before, the path counts
/// as inconsistent and keeps the minimum for a while (RFC 8899 §5.3.3).
const MAX_REDUCTIONS: u8 = 3;

/// The states of RFC 8899 §5.2 with a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Finds out whether the minimum gets through, after a larger size did
    /// not any more: the state BASE, or ERROR while there is a time to wait
    /// for.
    Base {
        retry_at: Option<Instant>,
    },
    Searching,
    /// `until` is when to look for a larger size; never at the maximum.
    Complete {
        until: Option<Instant>,
    },
}

/// The datagram size of a path.
#[derive(Clone, Debug)]
pub(super) struct Mtu {
    phase: Phase,
    /// What the path is known to carry.
    current: u16,
    /// What this endpoint and the peer permit; the minimum if discovery is
    /// off.
    max: u16,
    /// The largest size that may still get through, at least `current`.
    upper: u16,
    /// Whether to try `upper` itself next, and not a size in the middle.
    tries_upper: bool,
    /// The size of the probe in flight.
    in_flight: Option<u16>,
    /// How many probes of the size to try next were lost.
    lost: u8,
    suspicious_losses: u8,
    /// How many times the size went down, and when it last did.
    reductions: u8,
    reduced_at: Option<Instant>,
}

impl Mtu {
    /// Starts with the minimum. `max` is `None` without discovery.
    pub(super) fn new(max: Option<u16>) -> Self {
        let max = max.unwrap_or(MIN_MTU).max(MIN_MTU);
        Self {
            phase: Phase::Searching,
            current: MIN_MTU,
            max,
            upper: max,
            // Most paths carry what the configuration names.
            tries_upper: true,
            in_flight: None,
            lost: 0,
            suspicious_losses: 0,
            reductions: 0,
            reduced_at: None,
        }
    }

    pub(super) const fn current(&self) -> u16 {
        self.current
    }

    /// Whether there is no larger size to try for now.
    #[cfg(feature = "qlog")]
    pub(super) const fn is_done(&self) -> bool {
        match self.phase {
            Phase::Base { .. } => false,
            Phase::Searching => self.upper - self.current < MIN_STEP,
            Phase::Complete { .. } => true,
        }
    }

    /// Applies the `max_udp_payload_size` of the peer.
    pub(super) fn set_peer_max(&mut self, max: u64) {
        let max = u16::try_from(max).unwrap_or(u16::MAX).max(MIN_MTU);
        self.max = self.max.min(max);
        self.upper = self.upper.min(max);
        self.current = self.current.min(max);
    }

    /// The size of the next probe, if one should be sent.
    pub(super) fn next_probe(&mut self, now: Instant) -> Option<u16> {
        if self.in_flight.is_some() {
            return None;
        }
        match self.phase {
            Phase::Base { retry_at } => {
                return retry_at.is_none_or(|at| at <= now).then_some(MIN_MTU);
            }
            Phase::Complete { until } => {
                until.filter(|until| *until <= now)?;
                self.phase = Phase::Searching;
                self.upper = self.max;
                self.tries_upper = true;
                self.lost = 0;
            }
            Phase::Searching => {}
        }
        if self.upper - self.current < MIN_STEP {
            // At the maximum there is nothing to search for again.
            let until = (self.current < self.max).then(|| now + RAISE_INTERVAL);
            self.phase = Phase::Complete { until };
            return None;
        }
        Some(if self.tries_upper {
            self.upper
        } else {
            self.current + (self.upper - self.current).div_ceil(2)
        })
    }

    /// Forgets a probe whose fate nobody will tell.
    pub(super) fn abandon_probe(&mut self) {
        self.in_flight = None;
    }

    pub(super) fn on_probe_sent(&mut self, size: u16) {
        self.in_flight = Some(size);
    }

    /// Learns that datagrams of `size` bytes cannot leave this host. Returns
    /// whether the size changed.
    pub(super) fn on_too_large(&mut self, size: u16) -> bool {
        // Nothing helps a path that is too small for QUIC.
        if size <= MIN_MTU || size > self.upper {
            return false;
        }
        self.set_upper(size - 1, false);
        if self.current < size {
            return false;
        }
        // The interface got smaller, or the route has another one. The minimum
        // did not stop to work.
        self.current = MIN_MTU;
        self.suspicious_losses = 0;
        self.phase = Phase::Searching;
        true
    }

    /// Learns from a router that the path carries `limit` bytes, but not the
    /// `size` bytes of a datagram that this endpoint sent (RFC 8899 §4.6.2).
    /// Returns whether the size changed.
    pub(super) fn on_packet_too_big(&mut self, size: u16, limit: u16, now: Instant) -> bool {
        if limit < MIN_MTU || limit >= size || limit >= self.upper {
            return false;
        }
        if limit >= self.current {
            self.set_upper(limit, true);
            return false;
        }
        self.reduce(now);
        self.set_upper(limit, true);
        true
    }

    /// Bounds the search.
    fn set_upper(&mut self, upper: u16, tries_upper: bool) {
        self.upper = upper;
        self.tries_upper = tries_upper;
        self.lost = 0;
        // It does not arrive either.
        self.in_flight = self.in_flight.filter(|size| *size <= upper);
    }

    /// Goes back to the minimum, because the current size does not get
    /// through any more.
    fn reduce(&mut self, now: Instant) {
        self.upper = self.current - 1;
        self.tries_upper = false;
        self.lost = 0;
        self.current = MIN_MTU;
        self.suspicious_losses = 0;
        let last = self.reduced_at.replace(now);
        if last.is_none_or(|last| last + RAISE_INTERVAL <= now) {
            self.reductions = 0;
        }
        self.reductions = self.reductions.saturating_add(1);
        self.phase = if self.reductions < MAX_REDUCTIONS {
            Phase::Base { retry_at: None }
        } else {
            let until = Some(now + RAISE_INTERVAL);
            Phase::Complete { until }
        };
    }

    /// Learns from acknowledged and lost packets. Returns whether the size
    /// changed.
    pub(super) fn on_outcome(&mut self, outcome: &Outcome, now: Instant) -> bool {
        let before = self.current;
        if let Some(size) = outcome.acked_probe {
            self.current = self.current.max(size).min(self.max);
            self.upper = self.upper.max(self.current);
            self.lost = 0;
        }
        if let Some(size) = outcome.lost_probe
            && self.in_flight == Some(size)
        {
            self.lost += 1;
            if self.lost == MAX_PROBES {
                self.on_probes_lost(size, now);
            }
        }
        let settled = [outcome.acked_probe, outcome.lost_probe];
        self.in_flight = self
            .in_flight
            .filter(|size| !settled.contains(&Some(*size)));

        let largest_acked = outcome.largest_acked.max(outcome.acked_probe).unwrap_or(0);
        if largest_acked >= MIN_MTU && matches!(self.phase, Phase::Base { .. }) {
            self.phase = Phase::Searching;
        }
        if largest_acked > MIN_MTU {
            self.suspicious_losses = 0;
        } else if outcome.largest_lost.is_some_and(|size| size > MIN_MTU) {
            self.suspicious_losses = self.suspicious_losses.saturating_add(1);
        }
        let is_black_hole =
            self.suspicious_losses >= BLACK_HOLE_THRESHOLD || outcome.persistent_congestion;
        if is_black_hole && self.current > MIN_MTU {
            self.reduce(now);
        }
        self.current != before
    }

    /// Gives up a size after its last probe.
    fn on_probes_lost(&mut self, size: u16, now: Instant) {
        self.lost = 0;
        if let Phase::Base { retry_at } = &mut self.phase {
            // Loss alone does not prove that the path is too small for QUIC.
            // If it is, the connection ends by its idle timeout.
            *retry_at = Some(now + ERROR_INTERVAL);
        } else {
            // The peer may have lowered the limit since the probe left.
            self.upper = (size - 1).clamp(self.current, self.max);
            self.tries_upper = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Instant {
        Instant::default()
    }

    /// Searches on a path that carries `limit` bytes; returns the number of
    /// probes.
    fn search(mtu: &mut Mtu, limit: u16, now: Instant) -> usize {
        let mut probes = 0;
        while let Some(size) = mtu.next_probe(now) {
            mtu.on_probe_sent(size);
            assert_eq!(mtu.next_probe(now), None);
            let mut outcome = Outcome::default();
            if size <= limit {
                outcome.acked_probe = Some(size);
            } else {
                outcome.lost_probe = Some(size);
            }
            mtu.on_outcome(&outcome, now);
            probes += 1;
        }
        probes
    }

    #[test]
    fn finds_the_size_of_the_path() {
        let mut mtu = Mtu::new(Some(1452));
        assert_eq!(search(&mut mtu, 1452, now()), 1);
        assert_eq!(mtu.current(), 1452);

        for limit in [1200, 1210, 1300, 1380, 1451] {
            let mut mtu = Mtu::new(Some(1452));
            assert!(search(&mut mtu, limit, now()) < 20);
            assert!(mtu.current() <= limit && limit - mtu.current() < MIN_STEP);
            // The path may get better.
            assert_eq!(mtu.next_probe(now() + RAISE_INTERVAL / 2), None);
            search(&mut mtu, 1452, now() + RAISE_INTERVAL);
            assert!(1452 - mtu.current() < MIN_STEP);
        }
    }

    #[test]
    fn respects_the_limits() {
        let mut mtu = Mtu::new(None);
        assert_eq!(mtu.next_probe(now()), None);
        mtu = Mtu::new(Some(9000));
        mtu.set_peer_max(1350);
        search(&mut mtu, 9000, now());
        assert_eq!(mtu.current(), 1350);
        mtu = Mtu::new(Some(100));
        mtu.set_peer_max(1 << 40);
        assert_eq!((mtu.next_probe(now()), mtu.current()), (None, 1200));
        // The limit comes while a probe is in flight.
        mtu = Mtu::new(Some(9000));
        for _ in 0..MAX_PROBES {
            mtu.on_probe_sent(9000);
            mtu.set_peer_max(1350);
            let outcome = Outcome {
                lost_probe: Some(9000),
                ..Outcome::default()
            };
            mtu.on_outcome(&outcome, now());
        }
        assert!(mtu.next_probe(now()).is_some_and(|size| size <= 1350));
    }

    #[test]
    fn a_refused_size_is_not_tried_again_soon() {
        let mut mtu = Mtu::new(Some(9000));
        assert_eq!(mtu.next_probe(now()), Some(9000));
        mtu.on_probe_sent(9000);
        assert!(!mtu.on_too_large(9000));
        // The loss of the packet, which never left, says nothing new.
        mtu.on_probe_sent(mtu.clone().next_probe(now()).unwrap_or_default());
        let lost = Outcome {
            lost_probe: Some(9000),
            ..Outcome::default()
        };
        assert!(!mtu.on_outcome(&lost, now()));
        assert_eq!((mtu.upper, mtu.lost, mtu.in_flight), (8999, 0, Some(5100)));

        let mut mtu = Mtu::new(Some(1452));
        search(&mut mtu, 1452, now());
        assert!(mtu.on_too_large(1452), "the interface got smaller");
        assert_eq!(mtu.current(), 1200);
        search(&mut mtu, 1400, now());
        assert!((1381..=1400).contains(&mtu.current()));
        assert!(!mtu.on_too_large(1200) && !mtu.on_too_large(1500));
    }

    #[test]
    fn a_black_hole_brings_the_minimum_back() {
        let found = || {
            let mut mtu = Mtu::new(Some(1452));
            search(&mut mtu, 1452, now());
            mtu
        };
        let lost = Outcome {
            largest_lost: Some(1452),
            ..Outcome::default()
        };
        let both = Outcome {
            largest_acked: Some(1452),
            ..lost.clone()
        };
        let mut mtu = found();
        assert!(!mtu.on_outcome(&lost, now()) && !mtu.on_outcome(&lost, now()));
        assert!(!mtu.on_outcome(&both, now()));
        assert!(!mtu.on_outcome(&lost, now()) && !mtu.on_outcome(&lost, now()));
        assert!(mtu.on_outcome(&lost, now()));
        assert_eq!((mtu.current(), mtu.next_probe(now())), (1200, Some(1200)));

        let mut mtu = found();
        let congested = Outcome {
            persistent_congestion: true,
            ..Outcome::default()
        };
        assert!(mtu.on_outcome(&congested, now()));
    }

    /// RFC 8899 §5.2: the states BASE and ERROR.
    #[test]
    fn the_search_goes_on_once_the_minimum_gets_through() {
        let mut mtu = Mtu::new(Some(1452));
        search(&mut mtu, 1452, now());
        mtu.reduce(now());
        for _ in 0..MAX_PROBES {
            assert_eq!(mtu.next_probe(now()), Some(1200));
            mtu.on_probe_sent(1200);
            let lost = Outcome {
                lost_probe: Some(1200),
                ..Outcome::default()
            };
            assert!(!mtu.on_outcome(&lost, now()));
        }
        assert_eq!(mtu.next_probe(now()), None);
        let later = now() + ERROR_INTERVAL;
        assert_eq!(mtu.next_probe(later), Some(1200));
        search(&mut mtu, 1300, later);
        assert!((1281..=1300).contains(&mtu.current()));
    }

    #[test]
    fn an_inconsistent_path_keeps_the_minimum_for_a_while() {
        let mut mtu = Mtu::new(Some(1452));
        for _ in 0..MAX_REDUCTIONS {
            search(&mut mtu, 1452, now());
            assert!(mtu.current() > 1400);
            mtu.reduce(now());
        }
        assert_eq!(mtu.next_probe(now()), None);
        let later = now() + RAISE_INTERVAL;
        search(&mut mtu, 1452, later);
        assert_eq!(mtu.current(), 1452);
        mtu.reduce(later);
        assert_eq!(mtu.next_probe(later), Some(1200));
    }

    /// RFC 8899 §4.6.2.
    #[test]
    fn routers_can_only_shorten_the_search() {
        let start = || {
            let mut mtu = Mtu::new(Some(9000));
            mtu.on_probe_sent(9000);
            mtu
        };
        // Too small for QUIC, not smaller than the packet, and nothing new.
        for (size, limit) in [(9000, 1199), (9000, 9000), (1300, 1400)] {
            let mut mtu = start();
            assert!(!mtu.on_packet_too_big(size, limit, now()));
            if size == 9000 {
                assert_eq!((mtu.upper, mtu.in_flight), (9000, Some(9000)));
            }
        }
        // The next probe has the size from the message.
        let mut mtu = start();
        assert!(!mtu.on_packet_too_big(9000, 1472, now()));
        assert_eq!(mtu.next_probe(now()), Some(1472));
        assert_eq!(search(&mut mtu, 1472, now()), 1);
        assert_eq!(mtu.current(), 1472);

        // Below the current size, the minimum comes first.
        assert!(mtu.on_packet_too_big(1472, 1400, now()));
        assert_eq!((mtu.current(), mtu.next_probe(now())), (1200, Some(1200)));
        assert_eq!(search(&mut mtu, 1400, now()), 2);
        assert_eq!(mtu.current(), 1400);
        // A lie is found out.
        let mut mtu = start();
        assert!(!mtu.on_packet_too_big(9000, 8000, now()));
        search(&mut mtu, 1500, now());
        assert!((1481..=1500).contains(&mtu.current()));
    }

    #[test]
    fn a_late_answer_counts_against_what_a_router_said() {
        let mut mtu = Mtu::new(Some(9000));
        mtu.on_probe_sent(9000);
        assert!(!mtu.on_packet_too_big(9000, 1472, now()));
        let acked = Outcome {
            acked_probe: Some(9000),
            largest_acked: Some(9000),
            ..Outcome::default()
        };
        assert!(mtu.on_outcome(&acked, now()));
        assert_eq!((mtu.current(), mtu.next_probe(now())), (9000, None));
    }
}
