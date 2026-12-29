//! Finding the largest datagram that a path carries (RFC 9000 §14.3, RFC
//! 8899).

use core::time::Duration;

use crate::recovery::Outcome;
use crate::time::Instant;

/// What every path of QUIC must carry (RFC 9000 §14).
pub(super) const MIN_MTU: u16 = 1200;
/// How often a size is tried before it counts as too large (RFC 8899 §5.1.2).
const MAX_PROBES: u8 = 3;
/// Differences below this are not worth a probe.
const MIN_STEP: u16 = 20;
/// When to look for a larger size again (RFC 8899 §5.1.1).
const RAISE_INTERVAL: Duration = Duration::from_secs(600);
/// How many losses of only large packets in a row show that the path does not
/// carry them any more.
const BLACK_HOLE_THRESHOLD: u8 = 3;

/// The datagram size of a path.
#[derive(Clone, Debug)]
pub(super) struct Mtu {
    /// What the path is known to carry.
    current: u16,
    /// What this endpoint and the peer permit; `current` if discovery is off.
    max: u16,
    /// The largest size that may still get through.
    upper: u16,
    /// The size of the probe in flight.
    in_flight: Option<u16>,
    /// How many probes of the size to try next were lost.
    lost: u8,
    suspicious_losses: u8,
    /// When the search starts again.
    search_at: Option<Instant>,
}

impl Mtu {
    /// Starts with the minimum. `max` is `None` without discovery.
    pub(super) fn new(max: Option<u16>) -> Self {
        let max = max.unwrap_or(MIN_MTU).max(MIN_MTU);
        Self {
            current: MIN_MTU,
            max,
            upper: max,
            in_flight: None,
            lost: 0,
            suspicious_losses: 0,
            search_at: None,
        }
    }

    pub(super) const fn current(&self) -> u16 {
        self.current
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
        if self.search_at.is_some_and(|at| at <= now) {
            self.search_at = None;
            self.upper = self.max;
            self.lost = 0;
        }
        if self.in_flight.is_some() || self.search_at.is_some() {
            return None;
        }
        if self.upper - self.current < MIN_STEP {
            // At the maximum there is nothing to search for again.
            if self.current < self.max {
                self.search_at = Some(now + RAISE_INTERVAL);
            }
            return None;
        }
        // Most paths carry what the configuration names, so that comes first.
        Some(if self.upper == self.max {
            self.max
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
        self.upper = size - 1;
        self.lost = 0;
        if self.in_flight == Some(size) {
            self.in_flight = None;
        }
        if self.current < size {
            return false;
        }
        // The interface got smaller, or the route has another one.
        self.current = MIN_MTU;
        self.suspicious_losses = 0;
        self.search_at = None;
        true
    }

    /// Learns from acknowledged and lost packets. Returns whether the size
    /// changed.
    pub(super) fn on_outcome(&mut self, outcome: &Outcome, now: Instant) -> bool {
        let before = self.current;
        if let Some(size) = outcome.acked_probe {
            self.current = self.current.max(size).min(self.max);
            self.in_flight = None;
            self.lost = 0;
        } else if let Some(size) = outcome.lost_probe
            && self.in_flight == Some(size)
        {
            self.in_flight = None;
            self.lost += 1;
            if self.lost == MAX_PROBES {
                self.upper = size - 1;
                self.lost = 0;
            }
        }

        if outcome.largest_acked.is_some_and(|size| size > MIN_MTU) {
            self.suspicious_losses = 0;
        } else if outcome.largest_lost.is_some_and(|size| size > MIN_MTU) {
            self.suspicious_losses = self.suspicious_losses.saturating_add(1);
        }
        let is_black_hole =
            self.suspicious_losses >= BLACK_HOLE_THRESHOLD || outcome.persistent_congestion;
        if is_black_hole && self.current > MIN_MTU {
            self.current = MIN_MTU;
            self.suspicious_losses = 0;
            self.search_at = Some(now + RAISE_INTERVAL);
        }
        self.current != before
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
        assert_eq!((mtu.current(), mtu.next_probe(now())), (1200, None));

        let mut mtu = found();
        let congested = Outcome {
            persistent_congestion: true,
            ..Outcome::default()
        };
        assert!(mtu.on_outcome(&congested, now()));
    }
}
