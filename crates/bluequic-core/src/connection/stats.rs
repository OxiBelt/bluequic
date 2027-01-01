//! What a connection knows of its network path.

use core::time::Duration;

use super::Connection;

/// The state of the path that a connection uses, from
/// [`Connection::path_stats`].
///
/// All of it starts anew when the connection moves to a path that it did not
/// use before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathStats {
    /// The smoothed round-trip time, or the assumed one before the first
    /// measurement.
    pub smoothed_rtt: Duration,
    /// How much the round-trip time varies (RFC 9002 §5.3).
    pub rtt_variation: Duration,
    /// The last measured round-trip time.
    pub latest_rtt: Option<Duration>,
    /// The lowest round-trip time since the start or since the network lost
    /// everything for long.
    pub min_rtt: Option<Duration>,
    /// How many bytes the congestion controller permits in flight.
    pub congestion_window: u64,
    /// The window at which the congestion controller stops to grow it
    /// quickly, once it has one.
    pub slow_start_threshold: Option<u64>,
    /// The bytes sent and neither acknowledged nor lost.
    pub bytes_in_flight: u64,
    /// How many bytes per second may leave.
    pub pacing_rate: u64,
    /// How often the congestion controller found the network congested. It
    /// counts once for a round trip.
    pub congestion_events: u64,
    /// How many packets the network lost, without those that only find out
    /// how large a datagram may be. Some of them may have been late only.
    pub lost_packets: u64,
    /// The size of these packets.
    pub lost_bytes: u64,
    /// The largest datagram that the connection sends.
    pub max_datagram_size: u16,
    /// Whether the peer confirmed that ECN markings arrive.
    pub ecn_capable: bool,
}

impl Connection {
    /// The state of the path in use. If there are several, this is the open one
    /// with the lowest ID.
    pub fn path_stats(&self) -> PathStats {
        let state = &self.path.state;
        let (rtt, congestion) = (&state.rtt, &state.congestion);
        let is_measured = rtt.first_sample().is_some();
        PathStats {
            smoothed_rtt: rtt.smoothed(),
            rtt_variation: rtt.variation(),
            latest_rtt: is_measured.then(|| rtt.latest()),
            min_rtt: is_measured.then(|| rtt.min()),
            congestion_window: congestion.window(),
            slow_start_threshold: congestion.slow_start_threshold(),
            bytes_in_flight: congestion.in_flight(),
            pacing_rate: congestion.pacing_rate(rtt),
            congestion_events: congestion.events(),
            lost_packets: state.lost_packets,
            lost_bytes: state.lost_bytes,
            max_datagram_size: self.path.mtu.current(),
            ecn_capable: state.ecn.is_capable(),
        }
    }
}
