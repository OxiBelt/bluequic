//! Network paths and their validation (RFC 9000 §8, §9).

use core::net::SocketAddr;
use core::time::Duration;

use super::mtu::{MIN_MTU, Mtu};
use crate::config::TransportConfig;
use crate::datagram::LocalAddress;
use crate::recovery::{PathState, Rtt};
use crate::time::Instant;
use crate::types::Side;

/// How much larger than what arrived the answer to an address that is not
/// validated may be (RFC 9000 §8.1).
const AMPLIFICATION_FACTOR: u64 = 3;
/// Less than this may be too small for a 1-RTT packet, with its longest header
/// and room for any frame.
const MIN_DATAGRAM: u64 = 100;

/// The two addresses of a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Addresses {
    pub(super) remote: SocketAddr,
    pub(super) local: LocalAddress,
}

impl Addresses {
    /// Whether both are the same path, as far as is known.
    pub(super) fn matches(&self, other: &Self) -> bool {
        self.remote == other.remote && self.local.matches(&other.local)
    }
}

/// A PATH_CHALLENGE that waits for its answer.
#[derive(Clone, Copy, Debug)]
pub(super) struct Challenge {
    /// The data of the last frame. An answer to an earlier one comes so late
    /// that waiting for another one does no harm.
    pub(super) data: [u8; 8],
    /// Whether a frame should be sent now.
    pub(super) is_pending: bool,
    /// Whether the last frame was in a datagram of at least 1200 bytes.
    pub(super) is_expanded: bool,
    /// When to send another one, and how long to wait after that.
    resend_at: Option<Instant>,
    interval: Duration,
    /// When the path counts as unusable.
    pub(super) expires: Instant,
}

/// The spin bit of the packets to send on a path (RFC 9000 §17.4).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Spin {
    pub(super) value: bool,
    /// Whether it follows that of the peer.
    is_used: bool,
}

impl Spin {
    /// Starts with a connection ID that is new on the path.
    pub(super) const fn new(config: &TransportConfig, random: u64) -> Self {
        // So connections without a spin bit are common, and none stands out
        // for having no use for it. RFC 9000 wants one in 16, RFC 9312 §3.8.2
        // one in eight.
        let is_used = config.spin_bit && random >> 1 & 7 != 0;
        Self {
            value: !is_used && random & 1 == 1,
            is_used,
        }
    }

    /// Learns from the newest packet of the peer: a server reflects the bit
    /// and a client inverts it.
    pub(super) const fn on_received(&mut self, value: bool, side: Side) {
        if self.is_used {
            self.value = value != side.is_client();
        }
    }
}

/// A network path.
#[derive(Debug)]
pub(super) struct Path {
    pub(super) addresses: Addresses,
    /// The sequence number of the peer's connection ID that packets carry.
    pub(super) remote_id: u64,
    pub(super) spin: Spin,
    pub(super) state: PathState,
    pub(super) mtu: Mtu,
    /// Whether the peer is known to receive at the address.
    pub(super) is_validated: bool,
    /// The bytes that count for the anti-amplification limit.
    received: u64,
    sent: u64,
    pub(super) challenge: Option<Challenge>,
    /// When a client that wanted to leave the path last tested it.
    pub(super) tested_at: Option<Instant>,
}

impl Path {
    pub(super) fn new(
        config: &TransportConfig,
        addresses: Addresses,
        remote_id: u64,
        generation: u64,
        is_validated: bool,
    ) -> Self {
        Self {
            addresses,
            remote_id,
            spin: Spin::default(),
            state: PathState::new(generation, config, MIN_MTU),
            mtu: Mtu::new(config.mtu_discovery),
            is_validated,
            received: 0,
            sent: 0,
            challenge: None,
            tested_at: None,
        }
    }

    /// Counts a datagram from the address.
    pub(super) fn on_received(&mut self, size: usize) {
        self.received = self.received.saturating_add(size as u64);
    }

    /// Counts a datagram to the address.
    pub(super) fn on_sent(&mut self, size: usize) {
        self.sent = self.sent.saturating_add(size as u64);
    }

    /// Notes that datagrams of `size` bytes cannot leave this host.
    pub(super) fn on_too_large(&mut self, size: u16) {
        if self.mtu.on_too_large(size) {
            let current = self.mtu.current();
            self.state.congestion.set_max_datagram_size(current);
        }
    }

    /// Learns from a router that a datagram of `size` bytes was larger than
    /// the `limit` of the path.
    pub(super) fn on_packet_too_big(&mut self, now: Instant, size: u16, limit: u16) {
        if self.mtu.on_packet_too_big(size, limit, now) {
            let current = self.mtu.current();
            self.state.congestion.set_max_datagram_size(current);
        }
    }

    /// The size a datagram may have now, or `None` if the anti-amplification
    /// limit permits none.
    pub(super) fn datagram_limit(&self) -> Option<usize> {
        let mtu = u64::from(self.mtu.current());
        if self.is_validated {
            return Some(mtu as usize);
        }
        let permitted = self.received.saturating_mul(AMPLIFICATION_FACTOR);
        let left = permitted.saturating_sub(self.sent);
        (left >= MIN_DATAGRAM).then_some(left.min(mtu) as usize)
    }

    /// Sets what may still be sent to an address that is not validated.
    #[cfg(all(test, feature = "testing"))]
    pub(super) fn set_budget(&mut self, budget: u64) {
        self.received = 10_000;
        self.sent = self.received * AMPLIFICATION_FACTOR - budget;
    }

    /// Starts to validate the path. `pto` is the probe timeout of the path in
    /// use.
    pub(super) fn start_validation(&mut self, now: Instant, data: [u8; 8], pto: Duration) {
        // The new path may be slower than the old one (RFC 9000 §8.2.4).
        let pto = pto.max(Rtt::new(None).pto_base());
        self.challenge = Some(Challenge {
            data,
            is_pending: true,
            is_expanded: false,
            resend_at: None,
            interval: pto,
            expires: now + pto * 3,
        });
    }

    /// When [`Self::needs_challenge`] or [`Self::is_validation_over`] turns
    /// true.
    pub(super) fn deadline(&self) -> Option<Instant> {
        let challenge = self.challenge.as_ref()?;
        let resend_at = challenge.resend_at.filter(|_| !challenge.is_pending);
        Some(resend_at.map_or(challenge.expires, |at| at.min(challenge.expires)))
    }

    /// Whether a PATH_CHALLENGE was sent that waits for its answer.
    #[cfg(feature = "qlog")]
    pub(super) fn is_challenged(&self) -> bool {
        self.challenge.is_some_and(|c| c.resend_at.is_some())
    }

    /// Whether it is time to send another PATH_CHALLENGE.
    pub(super) fn needs_challenge(&self, now: Instant) -> bool {
        self.challenge
            .is_some_and(|c| !c.is_pending && c.resend_at.is_some_and(|at| at <= now))
    }

    /// Has another PATH_CHALLENGE sent, with new data.
    pub(super) fn renew_challenge(&mut self, data: [u8; 8]) {
        if let Some(challenge) = &mut self.challenge {
            challenge.data = data;
            challenge.is_pending = true;
        }
    }

    pub(super) fn is_validation_over(&self, now: Instant) -> bool {
        self.challenge.is_some_and(|c| c.expires <= now)
    }

    /// Notes that the PATH_CHALLENGE left in a datagram of `size` bytes.
    pub(super) fn on_challenge_sent(&mut self, now: Instant, size: usize) {
        if let Some(challenge) = &mut self.challenge {
            challenge.is_pending = false;
            challenge.is_expanded = size >= usize::from(MIN_MTU);
            challenge.resend_at = Some(now + challenge.interval);
            challenge.interval = challenge.interval.saturating_mul(2);
        }
    }

    /// Goes back to the smallest datagrams and stays there.
    pub(super) fn disable_mtu_discovery(&mut self) {
        self.mtu = Mtu::new(None);
        self.state.congestion.set_max_datagram_size(MIN_MTU);
    }

    /// Prepares the path for being used, after another one was.
    pub(super) fn restart(&mut self, generation: u64) {
        self.state.restart(generation);
        self.mtu.abandon_probe();
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::datagram::SocketId;

    fn addresses(last: u8, local: Option<u8>) -> Addresses {
        let ip = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
        Addresses {
            remote: SocketAddr::new(ip(last), 443),
            local: LocalAddress {
                ip: local.map(ip),
                ..LocalAddress::default()
            },
        }
    }

    fn path(is_validated: bool) -> Path {
        let config = TransportConfig::default();
        Path::new(&config, addresses(1, None), 0, 0, is_validated)
    }

    #[test]
    fn an_unknown_local_address_matches_any() {
        assert!(addresses(1, None).matches(&addresses(1, Some(9))));
        assert!(!addresses(1, Some(8)).matches(&addresses(1, Some(9))));
        assert!(!addresses(1, None).matches(&addresses(2, None)));
        let mut elsewhere = addresses(1, None);
        elsewhere.local.socket = SocketId(1);
        assert!(!addresses(1, None).matches(&elsewhere));
    }

    #[test]
    fn an_address_gets_three_times_what_it_sent() {
        let mut path = path(false);
        assert_eq!(path.datagram_limit(), None);
        path.on_received(1200);
        for _ in 0..3 {
            assert_eq!(path.datagram_limit(), Some(1200));
            path.on_sent(1200);
        }
        assert_eq!(path.datagram_limit(), None);
        path.on_received(100);
        assert_eq!(path.datagram_limit(), Some(300));
        path.is_validated = true;
        assert_eq!(path.datagram_limit(), Some(1200));
    }

    #[test]
    fn without_mtu_discovery_everything_counts_in_small_datagrams() {
        let mut path = path(true);
        path.state.congestion.set_max_datagram_size(1452);
        assert_eq!(path.state.congestion.window(), 14_520);
        path.disable_mtu_discovery();
        assert_eq!(path.mtu.current(), 1200);
        assert_eq!(path.state.congestion.window(), 12_000);
    }

    #[test]
    fn challenges_repeat_until_the_validation_ends() {
        let at = |ms| Instant::from_origin(Duration::from_millis(ms));
        let mut path = path(false);
        assert_eq!(path.deadline(), None);
        path.start_validation(at(0), [1; 8], Duration::from_millis(100));
        assert_eq!(path.deadline(), Some(at(3 * 999)));
        path.on_challenge_sent(at(0), 1200);
        assert_eq!(path.deadline(), Some(at(999)));
        assert!(!path.needs_challenge(at(998)) && path.needs_challenge(at(999)));
        path.renew_challenge([2; 8]);
        path.on_challenge_sent(at(999), 300);
        assert!(
            path.challenge
                .is_some_and(|c| !c.is_expanded && c.data == [2; 8])
        );
        assert_eq!(path.deadline(), Some(at(3 * 999)));
        assert!(!path.is_validation_over(at(2996)) && path.is_validation_over(at(2997)));
    }
}
