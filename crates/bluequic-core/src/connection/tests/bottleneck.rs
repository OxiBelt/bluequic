//! Congestion control on a link that queues, drops and marks datagrams.

use super::*;
use crate::config::CongestionControl;

/// The slowest link of the way from the client to the server.
pub(super) struct Link {
    /// Bytes per second.
    rate: u64,
    /// How many bytes may wait.
    queue: u64,
    /// From how many waiting bytes on it marks datagrams (RFC 3168).
    mark: u64,
    /// One of this many datagrams gets lost by chance; zero for none.
    loss: usize,
    free_at: Instant,
    dropped: usize,
    marked: usize,
    passed: usize,
    longest: u64,
}

impl Link {
    pub(super) fn new(rate: u64, queue: u64) -> Self {
        Self {
            rate,
            queue,
            mark: u64::MAX,
            loss: 0,
            free_at: Instant::from_origin(Duration::ZERO),
            dropped: 0,
            marked: 0,
            passed: 0,
            longest: 0,
        }
    }

    fn time(&self, bytes: u64) -> Duration {
        Duration::from_nanos(bytes * 1_000_000_000 / self.rate)
    }

    pub(super) fn pass(&mut self, packet: &mut network::Packet, latency: Duration) -> bool {
        if packet.to != address(SERVER) {
            return true;
        }
        let sent = packet.arrives - latency;
        let start = self.free_at.max(sent);
        let waiting = (start - sent).as_nanos() as u64 * self.rate / 1_000_000_000;
        let size = packet.data.len() as u64;
        let is_unlucky =
            self.loss != 0 && (self.passed + self.dropped + 1).is_multiple_of(self.loss);
        if waiting + size > self.queue || is_unlucky {
            self.dropped += 1;
            return false;
        }
        if waiting > self.mark && packet.ecn == Some(EcnCodepoint::Ect0) {
            packet.ecn = Some(EcnCodepoint::Ce);
            self.marked += 1;
        }
        self.longest = self.longest.max(waiting + size);
        self.passed += 1;
        self.free_at = start + self.time(size);
        packet.arrives = self.free_at + latency;
        true
    }
}

struct Transfer {
    /// The part of the link's rate that arrived as data.
    utilization: f64,
    stats: PathStats,
    link: Link,
}

/// Sends `len` bytes over a new connection. `latency` is half the round-trip
/// time without a queue.
fn transfer(algorithm: CongestionControl, latency: u64, mut link: Link, len: usize) -> Transfer {
    let config = transport(|config| {
        config.congestion_control = algorithm;
        config.stream_receive_window = VarInt::from_u32(16 << 20);
        config.receive_window = VarInt::from_u32(16 << 20);
        config.send_window = 16 << 20;
    });
    let mut server = server_config();
    server.transport = Arc::clone(&config);
    let mut client = client_config();
    client.transport = config;
    let mut network = Network::new(server);
    network.latency = ms(latency);
    network.max_datagrams = 10;
    network.connect(client);
    network.run(ms(latency * 10));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(len));
    let start = network.now;
    let latency = network.latency;
    let is_done = network.run_until(
        start + Duration::from_secs(600),
        &mut |packet| link.pass(packet, latency),
        &mut |network| {
            network
                .server
                .received
                .get(&id)
                .is_some_and(|(_, done)| *done)
        },
    );
    assert!(is_done);
    assert!(network.server.received[&id].0 == pattern(len));
    let time = (network.now - start).as_secs_f64();
    Transfer {
        utilization: len as f64 / link.rate as f64 / time,
        stats: network.client.conn().path_stats(),
        link,
    }
}

#[test]
fn loss_based_algorithms_fill_a_link_with_a_queue() {
    for algorithm in [CongestionControl::NewReno, CongestionControl::Cubic] {
        // 20 Mbit/s and 40 ms: 100 kB on the way, and as much in the queue.
        let done = transfer(algorithm, 20, Link::new(2_500_000, 100_000), 20_000_000);
        let link = &done.link;
        assert!(
            done.utilization > 0.9,
            "{algorithm:?}: {}",
            done.utilization
        );
        assert!(
            link.dropped * 50 < link.passed,
            "{algorithm:?}: {}",
            link.dropped
        );
    }
}

/// RFC 9438 §1: this is what CUBIC is for.
#[test]
fn cubic_uses_a_long_fast_path_better() {
    // 20 Mbit/s and 200 ms: 500 kB on the way, and a small queue.
    let run = |algorithm| transfer(algorithm, 100, Link::new(2_500_000, 50_000), 25_000_000);
    let new_reno = run(CongestionControl::NewReno);
    let cubic = run(CongestionControl::Cubic);
    assert!(
        cubic.utilization > 1.2 * new_reno.utilization,
        "{} {}",
        cubic.utilization,
        new_reno.utilization
    );
}

/// RFC 3168: a router that marks datagrams need not drop any.
#[test]
fn marks_keep_the_queue_short_without_losses() {
    for algorithm in [CongestionControl::NewReno, CongestionControl::Cubic] {
        let mut link = Link::new(2_500_000, 1_000_000);
        link.mark = 50_000;
        let done = transfer(algorithm, 20, link, 20_000_000);
        let link = &done.link;
        assert!(done.stats.ecn_capable && link.marked > 0);
        assert_eq!((link.dropped, done.stats.lost_packets), (0, 0));
        assert!(
            done.utilization > 0.85,
            "{algorithm:?}: {}",
            done.utilization
        );
        assert!(link.longest < 300_000, "{algorithm:?}: {}", link.longest);
    }
}

#[cfg(feature = "bbr")]
mod bbr {
    use super::*;

    #[test]
    fn it_fills_a_link_without_filling_the_queue() {
        // The queue could hold ten round trips.
        let link = Link::new(2_500_000, 1_000_000);
        let done = transfer(CongestionControl::Bbr, 20, link, 20_000_000);
        assert!(done.utilization > 0.93, "{}", done.utilization);
        assert_eq!(done.link.dropped, 0);
        assert!(done.link.longest < 200_000, "{}", done.link.longest);
        assert!(done.stats.smoothed_rtt < ms(80), "{:?}", done.stats);
    }

    #[test]
    fn it_fills_a_link_with_a_short_queue() {
        let link = Link::new(2_500_000, 50_000);
        let done = transfer(CongestionControl::Bbr, 20, link, 20_000_000);
        let link = &done.link;
        assert!(done.utilization > 0.9, "{}", done.utilization);
        assert!(link.dropped * 50 < link.passed, "{}", link.dropped);
    }

    #[test]
    fn marks_keep_it_from_losses() {
        let mut link = Link::new(2_500_000, 1_000_000);
        link.mark = 20_000;
        let done = transfer(CongestionControl::Bbr, 20, link, 20_000_000);
        assert!(done.utilization > 0.9, "{}", done.utilization);
        assert!(done.link.marked > 0 && done.stats.congestion_events > 0);
        assert_eq!(done.link.dropped, 0);
        assert!(done.link.longest < 150_000, "{}", done.link.longest);
    }

    /// The loss rate of 1 % says nothing about how full the network is.
    #[test]
    fn random_losses_slow_it_down_less_than_cubic() {
        let run = |algorithm| {
            let mut link = Link::new(1_250_000, 500_000);
            link.loss = 100;
            transfer(algorithm, 40, link, 10_000_000).utilization
        };
        let (cubic, bbr) = (run(CongestionControl::Cubic), run(CongestionControl::Bbr));
        assert!(bbr > 2.0 * cubic, "{bbr} {cubic}");
    }
}
