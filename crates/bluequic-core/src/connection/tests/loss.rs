//! Networks that lose, reorder and change datagrams.

use super::*;
use crate::config::CongestionControl;

/// A generator of numbers that look random.
pub(super) struct Rng(u64);

impl Rng {
    pub(super) const fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub(super) fn below(&mut self, end: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) % end
    }
}

/// Connects and moves data both ways over a bad network.
pub(super) fn survive(seed: u64, server: ServerConfig, client: ClientConfig, retry: bool) {
    let mut rng = Rng::new(seed);
    let mut network = Network::new(server);
    network.max_datagrams = 1 + rng.below(8) as usize;
    network.mtu = 1200 + rng.below(300) as usize;
    if retry {
        network.server.decision = Decision::Retry;
    }
    let loss = rng.below(25);
    network.connect(client);
    let mut fate = |packet: &mut network::Packet| {
        packet.arrives += Duration::from_micros(rng.below(8000));
        if rng.below(50) == 0 {
            packet.ecn = Some(EcnCodepoint::Ce);
        }
        if rng.below(100) == 0 {
            let index = rng.below(packet.data.len() as u64) as usize;
            packet.data[index] ^= 1 << rng.below(8);
        }
        rng.below(100) >= loss
    };
    let end = network.now + Duration::from_secs(300);
    let is_connected = |network: &mut Network| {
        network.client.events.contains(&Event::HandshakeConfirmed)
            && network.server.events.contains(&Event::Connected)
    };
    let is_ready = network.run_until(end, &mut fate, &mut |n| is_connected(n));
    assert!(is_ready, "seed {seed}: {:?}", network.client.events);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(60_000));
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(90_000));

    let end = network.now + Duration::from_secs(300);
    let finished = |host: &network::Host, id| {
        let event = Event::Stream(StreamEvent::Finished { id });
        host.events.contains(&event)
    };
    let is_done = network.run_until(end, &mut fate, &mut |network| {
        finished(&network.client, bidi(0)) && finished(&network.server, uni(0))
    });
    assert!(
        is_done,
        "seed {seed}: {:?} {:?}",
        network.client.events, network.server.events
    );
    assert_eq!(network.server.received[&bidi(0)], (pattern(60_000), true));
    assert_eq!(network.client.received[&uni(0)], (pattern(90_000), true));
    for host in [&mut network.client, &mut network.server] {
        let connection = host.connections.values().next_back().unwrap();
        assert!(connection.max_datagram_size() as usize <= network.mtu);
    }
}

#[test]
fn data_arrives_over_a_bad_network() {
    for seed in 0..60 {
        survive(seed, server_config(), client_config(), seed % 3 == 0);
    }
}

#[test]
fn small_windows_do_not_stop_the_data() {
    let small = transport(|config| {
        config.stream_receive_window = VarInt::from_u32(3000);
        config.receive_window = VarInt::from_u32(4000);
        config.send_window = 5000;
        config.mtu_discovery = None;
    });
    for seed in 100..120 {
        let (mut server, mut client) = (server_config(), client_config());
        server.transport = small.clone();
        client.transport = small.clone();
        survive(seed, server, client, false);
    }
}

#[test]
fn data_arrives_with_every_congestion_controller() {
    let algorithms = [
        CongestionControl::NewReno,
        #[cfg(feature = "bbr")]
        CongestionControl::Bbr,
    ];
    for algorithm in algorithms {
        let config = transport(|config| config.congestion_control = algorithm);
        for seed in 200..220 {
            let (mut server, mut client) = (server_config(), client_config());
            server.transport = config.clone();
            client.transport = config.clone();
            survive(seed, server, client, false);
        }
    }
}

/// RFC 9002 §6.2.2.1: the server may not send any more, so the client must.
#[test]
fn lost_flights_do_not_block_the_handshake() {
    for lost in 0..8 {
        for count in 1..4 {
            let mut network = Network::new(server_config());
            network.connect(client_config());
            let mut index = 0;
            network.run_with(Duration::from_secs(15), &mut |_| {
                index += 1;
                !(lost..lost + count).contains(&(index - 1))
            });
            for host in [&network.client, &network.server] {
                let is_confirmed = host.events.contains(&Event::HandshakeConfirmed);
                assert!(is_confirmed, "{lost} {count}: {:?}", host.events);
            }
        }
    }
}

/// Data of the application may fill the congestion window before the peer can
/// acknowledge it, but not stop the end of the handshake.
#[test]
fn early_data_does_not_stop_the_handshake() {
    for (seed, from_client) in (0..120).flat_map(|seed| [(seed, true), (seed, false)]) {
        let mut rng = Rng::new(seed);
        let loss = [10, 20][seed as usize % 2];
        let mut network = Network::new(server_config());
        network.connect(client_config());
        let mut fate = |_: &mut network::Packet| rng.below(100) >= loss;
        let mut id = None;
        let end = network.now + Duration::from_secs(120);
        network.run_until(end, &mut fate, &mut |network| {
            let host = if from_client {
                &mut network.client
            } else {
                &mut network.server
            };
            if id.is_none() && !host.connections.is_empty() {
                id = host.conn().open(Dir::Uni);
                if let Some(id) = id {
                    host.send(id, pattern(50_000));
                }
            }
            id.is_some_and(|id| {
                let finished = Event::Stream(StreamEvent::Finished { id });
                host.events.contains(&finished)
            })
        });
        let receiver = if from_client {
            &network.server
        } else {
            &network.client
        };
        let is_complete = receiver.received.values().next() == Some(&(pattern(50_000), true));
        assert!(
            is_complete,
            "{seed} {from_client}: {:?}",
            (&network.client.events, &network.server.events)
        );
    }
}

#[test]
fn a_path_that_drops_marked_packets_still_works() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run_with(Duration::from_secs(10), &mut |packet| packet.ecn.is_none());
    assert!(network.client.events.contains(&Event::HandshakeConfirmed));
}

/// RFC 9000 §14.3: large datagrams stop to arrive in the middle.
#[test]
fn a_shrinking_path_does_not_stop_the_data() {
    let mut network = Network::connected(server_config(), client_config());
    assert_eq!(network.server.conn().max_datagram_size(), 1452);
    network.mtu = 1250;
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(300_000));
    network.run(Duration::from_secs(20));
    assert_eq!(network.client.received[&id], (pattern(300_000), true));
    let size = network.server.conn().max_datagram_size();
    assert!((1231..=1250).contains(&size), "{size}");
}

/// RFC 8899 §4.6: with the help of routers, it takes one probe.
#[test]
fn routers_tell_what_the_path_carries() {
    // The server has no connection ID of the client in the second run.
    for client_id_len in [8, 0] {
        let mut client = endpoint_config(1);
        client.connection_id_len = client_id_len;
        let mut network = Network::with(client, endpoint_config(2), Some(server_config()));
        network.quoted = Some(520);
        network.mtu = 1400;
        network.connect(client_config());
        network.run(ms(200));
        for host in [&mut network.client, &mut network.server] {
            assert_eq!(host.conn().max_datagram_size(), 1400);
        }
        network.mtu = 1300;
        let id = network.server.conn().open(Dir::Uni).unwrap();
        network.server.send(id, pattern(100_000));
        network.run(ms(400));
        assert_eq!(network.client.received[&id], (pattern(100_000), true));
        assert_eq!(network.server.conn().max_datagram_size(), 1300);
    }
}

/// RFC 8899 §4.6.1: only who saw a packet can say anything about it.
#[test]
fn forged_messages_about_the_size_change_nothing() {
    let mut network = Network::connected(server_config(), client_config());
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(30_000));
    let mut large = Vec::new();
    network.run_with(ms(1), &mut |packet| {
        if packet.data.len() == 1452 {
            large = packet.data.clone();
        }
        true
    });
    let client = address(CLIENT);
    let mut tell = |remote, mtu, data: &[u8]| network.tell_too_big(false, remote, mtu, data);
    // Another address, too little of the packet, a size below what QUIC needs.
    assert!(!tell(address("192.0.2.1:50001"), 1300, &large));
    assert!(!tell(client, 1300, &large[..16]));
    assert!(!tell(client, 1227, &large));
    assert!(!tell(client, 20, &large) && !tell(client, 1300, &[]));
    // Another connection ID, and a long header.
    for (index, bit) in [(1, 1), (0, 0x80)] {
        let mut data = large.clone();
        data[index] ^= bit;
        assert!(!tell(client, 1300, &data));
    }
    // These reach the connection: other packet bytes, and no smaller size.
    let mut data = large.clone();
    data[10] ^= 1;
    assert!(tell(client, 1300, &data));
    assert!(tell(client, 1480, &large));
    assert_eq!(network.server.conn().max_datagram_size(), 1452);

    // The same with the right packet, but not after it was acknowledged.
    network.run(ms(500));
    assert!(network.tell_too_big(false, client, 1300, &large));
    assert_eq!(network.server.conn().max_datagram_size(), 1452);
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(3000));
    network.run_with(ms(1), &mut |packet| {
        if packet.data.len() == 1452 {
            large = packet.data.clone();
        }
        true
    });
    assert!(network.tell_too_big(false, client, 1300, &large[..17]));
    assert_eq!(network.server.conn().max_datagram_size(), 1200);
}

/// The system refuses datagrams that the network interface does not carry.
#[test]
fn a_smaller_interface_limits_the_datagrams() {
    let mut network = Network::new(server_config());
    network.interface_mtu = 1300;
    network.connect(client_config());
    network.run(ms(1000));
    for shrunk in [1300, 1280] {
        network.interface_mtu = shrunk;
        let id = network.server.conn().open(Dir::Uni).unwrap();
        network.server.send(id, pattern(300_000));
        network.run(ms(2000));
        assert_eq!(network.client.received[&id], (pattern(300_000), true));
        let stats = network.server.conn().path_stats();
        let size = usize::from(stats.max_datagram_size);
        assert!((shrunk - 20..=shrunk).contains(&size), "{size}");
    }
}

#[test]
fn the_statistics_describe_the_path() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let stats = network.client.conn().path_stats();
    assert_eq!((stats.latest_rtt, stats.min_rtt), (None, None));
    assert!(!stats.ecn_capable && stats.congestion_window == 12_000);

    network.run(ms(200));
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(400_000));
    network.run(ms(5));
    let stats = network.client.conn().path_stats();
    assert_eq!(stats.min_rtt, Some(ms(20)));
    assert!(stats.latest_rtt >= stats.min_rtt && stats.smoothed_rtt >= ms(20));
    assert!((1..=stats.congestion_window).contains(&stats.bytes_in_flight));
    assert!(stats.pacing_rate > stats.congestion_window * 20);
    assert!(stats.ecn_capable && stats.max_datagram_size == 1452);
    assert_eq!((stats.congestion_events, stats.lost_packets), (0, 0));
    assert_eq!(stats.slow_start_threshold, None);

    let mut count = 0;
    network.run_with(ms(1000), &mut |_| {
        count += 1;
        count != 3
    });
    let stats = network.client.conn().path_stats();
    assert_eq!((stats.congestion_events, stats.lost_packets), (1, 1));
    assert_eq!((stats.lost_bytes, stats.bytes_in_flight), (1452, 0));
    let threshold = stats.slow_start_threshold;
    assert!(threshold.is_some_and(|threshold| threshold <= stats.congestion_window));
}

#[test]
fn duplicates_and_garbage_change_nothing() {
    let mut network = Network::connected(server_config(), client_config());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(50_000));
    let mut copies = Vec::new();
    network.run_with(ms(300), &mut |packet| {
        copies.push((packet.from, packet.to, packet.data.clone()));
        true
    });
    let events = (network.client.events.clone(), network.server.events.clone());
    let received = network.server.received.clone();
    for (from, to, mut data) in copies {
        for change in [false, true] {
            if change {
                let middle = data.len() / 2;
                data[middle] ^= 0x10;
            }
            let packet = network::Packet {
                arrives: network.now,
                from,
                to,
                ecn: None,
                data: data.clone(),
            };
            network.deliver_packet(packet);
        }
    }
    network.run(ms(300));
    assert_eq!(network.client.events, events.0);
    assert_eq!(network.server.events, events.1);
    assert_eq!(network.server.received, received);
}
