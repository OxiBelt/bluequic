//! What applications and networks may rely on (RFC 9308, RFC 9312).

use super::multipath::{SECOND, configs, open};
use super::*;
use crate::frame::NewConnectionId;

fn with_idle_timeouts(client: Option<u64>, server: Option<u64>) -> (ClientConfig, ServerConfig) {
    let idle = |timeout: Option<u64>| transport(|config| config.max_idle_timeout = timeout.map(ms));
    let (mut client_config, mut server_config) = (client_config(), server_config());
    client_config.transport = idle(client);
    server_config.transport = idle(server);
    (client_config, server_config)
}

/// RFC 9308 §10: an application can tell the timeout that applies.
#[test]
fn the_lower_idle_timeout_applies() {
    for (own, peer, expected) in [
        (Some(5000), Some(3000), Some(3000)),
        (Some(3000), Some(5000), Some(3000)),
        (None, Some(5000), Some(5000)),
        (Some(0), Some(5000), Some(5000)),
        (Some(5000), None, Some(5000)),
        (None, None, None),
    ] {
        let (client, server) = with_idle_timeouts(own, peer);
        let mut network = Network::new(server);
        network.connect(client);
        let own = own.filter(|own| *own > 0).map(ms);
        assert_eq!(network.client.conn().idle_timeout(), own);
        network.run(ms(200));
        for host in [&mut network.client, &mut network.server] {
            assert_eq!(host.conn().idle_timeout(), expected.map(ms));
        }
    }
}

/// RFC 9308 §3.2: only a connection that is worth it is kept alive.
#[test]
fn keep_alive_can_change() {
    let (client, server) = with_idle_timeouts(Some(5000), Some(30_000));
    let mut network = Network::connected(server, client);
    let interval = Some(ms(2000));
    network.client.conn().set_keep_alive_interval(interval);
    network.run(ms(20_000));
    assert_eq!(network.client.is_lost(), None);
    network.client.conn().set_keep_alive_interval(None);
    network.run(ms(2900));
    assert_eq!(network.client.is_lost(), None);
    network.run(ms(2200));
    assert_eq!(network.client.is_lost(), Some(&ConnectionError::TimedOut));
}

/// The times at which the spin bit of the client's packets changed while data
/// flowed.
fn spin_edges(seed: u64, client_spins: bool, server_spins: bool) -> Vec<u64> {
    let (mut client, mut server) = (client_config(), server_config());
    client.transport = transport(|config| config.spin_bit = client_spins);
    server.transport = transport(|config| config.spin_bit = server_spins);
    let ends = (endpoint_config(seed), endpoint_config(seed + 1000));
    let mut network = Network::with(ends.0, ends.1, Some(server));
    network.connect(client);
    network.run(ms(200));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(400_000));
    let (mut last, mut edges) = (None, Vec::new());
    let start = network.now;
    network.run_with(ms(400), &mut |packet| {
        if packet.from == address(CLIENT) && packet.data[0] & 0x80 == 0 {
            let spin = packet.data[0] & 0x20;
            if last.replace(spin).is_some_and(|last| last != spin) {
                let time = packet.arrives.saturating_duration_since(start);
                edges.push(u64::try_from(time.as_millis()).unwrap());
            }
        }
        true
    });
    assert!(last.is_some());
    edges
}

/// RFC 9000 §17.4, RFC 9312 §3.8.2.
#[test]
fn the_spin_bit_shows_the_round_trip_time_if_both_want_it() {
    const RUNS: u64 = 80;
    let mut spinning = 0;
    for seed in 0..RUNS {
        let edges = spin_edges(seed, true, true);
        if edges.len() < 2 {
            continue;
        }
        spinning += 1;
        let gaps = edges.windows(2).map(|pair| pair[1] - pair[0]);
        let gaps: Vec<_> = gaps.collect();
        // The path takes 20 ms, and acknowledgments may wait.
        assert!(gaps.iter().all(|gap| (20..=50).contains(gap)), "{gaps:?}");
    }
    // Each side leaves it out on one path in eight.
    assert!((RUNS / 2..RUNS * 9 / 10).contains(&spinning), "{spinning}");

    for (client, server) in [(false, false), (true, false), (false, true)] {
        for seed in 0..10 {
            assert!(spin_edges(seed, client, server).len() < 2);
        }
    }
}

/// Each path of a connection (RFC 10069) has a spin bit of its own.
#[test]
fn a_further_path_spins_too() {
    let mut spinning = 0;
    for seed in 0..16 {
        let (mut server, mut client) = configs(2, 2);
        Arc::make_mut(&mut client.transport).spin_bit = true;
        Arc::make_mut(&mut server.transport).spin_bit = true;
        let ends = (endpoint_config(seed), endpoint_config(seed + 1000));
        let mut network = Network::with(ends.0, ends.1, Some(server));
        network.client_sockets = vec![address(SECOND)];
        network.connect(client);
        network.run(ms(200));
        open(&mut network, 1).unwrap();
        network.run(ms(100));
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(400_000));
        let mut spins = BTreeMap::new();
        network.run_with(ms(300), &mut |packet| {
            if packet.data[0] & 0x80 == 0 {
                let from: &mut Vec<_> = spins.entry(packet.from).or_default();
                from.push(packet.data[0] & 0x20 != 0);
            }
            true
        });
        let second = &spins[&address(SECOND)];
        let edges = second.windows(2).filter(|pair| pair[0] != pair[1]);
        spinning += usize::from(edges.count() >= 2);
    }
    // Each side leaves it out on one path in eight.
    assert!((8..16).contains(&spinning), "{spinning}");
}

/// A new connection ID starts from zero, so it does not carry the bit over to
/// another path.
#[test]
fn the_spin_bit_starts_again_with_a_connection_id() {
    let config = TransportConfig {
        spin_bit: true,
        ..TransportConfig::default()
    };
    let random = 0b1111;
    let mut spin = Spin::new(&config, random);
    assert!(!spin.value);
    spin.on_received(false, Side::Client);
    assert!(spin.value);
    spin.on_received(true, Side::Client);
    assert!(!spin.value);
    spin.on_received(true, Side::Server);
    assert!(spin.value);
    assert!(!Spin::new(&config, random).value);

    // Without a use, it is random and stays as it is.
    for value in [false, true] {
        let mut spin = Spin::new(&config, value.into());
        assert_eq!(spin.value, value);
        spin.on_received(value, Side::Client);
        assert_eq!(spin.value, value);
    }
}

/// A connection whose endpoints both use the spin bit.
fn spinning_network(seed: u64) -> Network {
    let (mut client, mut server) = (client_config(), server_config());
    client.transport = transport(|config| config.spin_bit = true);
    server.transport = client.transport.clone();
    let ends = (endpoint_config(seed), endpoint_config(seed + 1000));
    let mut network = Network::with(ends.0, ends.1, Some(server));
    network.connect(client);
    network.run(ms(200));
    for host in [&mut network.client, &mut network.server] {
        let connection = host.conn();
        connection.path.spin = Spin::new(&connection.config, 0b1110);
    }
    network
}

fn deliver(network: &mut Network, from: SocketAddr, data: Vec<u8>) {
    network.deliver_packet(network::Packet {
        arrives: network.now,
        from,
        to: address(SERVER),
        ecn: None,
        data,
    });
}

/// RFC 9000 §17.4: the bit of a packet that comes late does not count, and
/// that of a packet from elsewhere says nothing about this path.
#[test]
fn the_spin_bit_follows_the_newest_packet_of_its_path() {
    let mut network = spinning_network(1);
    let (now, level) = (network.now, EncryptionLevel::OneRtt);
    let packet = |network: &mut Network, spin, payload: &[u8]| {
        let client = network.client.conn();
        client.path.spin.value = spin;
        client.write_any(now, level, payload)
    };
    let ping = [1, 0, 0, 0];
    let late = packet(&mut network, false, &ping);
    let newest = packet(&mut network, true, &ping);
    // A PATH_CHALLENGE frame alone is a probe.
    let probe = packet(&mut network, false, &[0x1a, 1, 2, 3, 4, 5, 6, 7, 8]);
    deliver(&mut network, address(CLIENT), newest);
    assert!(network.server.conn().path.spin.value);
    deliver(&mut network, address(CLIENT), late);
    assert!(network.server.conn().path.spin.value);
    deliver(&mut network, address("192.0.2.1:50001"), probe);
    let server = network.server.conn();
    assert!(server.other.is_some());
    assert!(server.path.spin.value);
}

/// RFC 9000 §17.4: the bit starts from zero with each connection ID, and each
/// may be one that does not use it.
#[test]
fn a_new_connection_id_starts_the_spin_bit_again() {
    let moved = |network: &mut Network| {
        let now = network.now;
        let client = network.client.conn();
        assert!(client.change_local_address(now, SocketId(1)));
        client.path.spin
    };
    let followed = |network: &mut Network| {
        let now = network.now;
        let server = network.server.conn();
        let mut addresses = server.path.addresses;
        addresses.remote = address("192.0.2.1:50001");
        let id = ConnectionId::new(&[9; 8]).unwrap();
        server.on_peer_moved(now, addresses, id, 1200).unwrap();
        server.path.spin
    };
    let withdraw = |connection: &mut Connection| {
        for sequence in [9, 10] {
            let frame = NewConnectionId {
                sequence,
                retire_prior_to: 9,
                id: ConnectionId::new(&[sequence as u8; 8]).unwrap(),
                reset_token: ResetToken::new([sequence as u8; 16]),
            };
            connection.remote_ids.on_new(&frame).unwrap();
        }
        connection.replace_ids().unwrap();
    };
    let retired = |network: &mut Network| {
        let client = network.client.conn();
        withdraw(client);
        assert_eq!(client.path.remote_id, 9);
        client.path.spin
    };
    let other_retired = |network: &mut Network| {
        followed(network);
        let server = network.server.conn();
        assert!(server.other.as_ref().unwrap().spin.value);
        withdraw(server);
        let other = server.other.as_ref().unwrap();
        // The path in use gets the later one, so that the client sees it.
        assert_eq!((server.path.remote_id, other.remote_id), (10, 9));
        other.spin
    };
    let changes: [&dyn Fn(&mut Network) -> Spin; 4] = [&moved, &followed, &retired, &other_retired];
    for change in changes {
        let mut unused = Vec::new();
        for seed in 0..80 {
            let mut network = spinning_network(seed);
            for host in [&mut network.client, &mut network.server] {
                host.conn().path.spin.value = true;
            }
            let spin = change(&mut network);
            let mut later = spin;
            later.on_received(!spin.value, Side::Server);
            if later.value == spin.value {
                unused.push(spin.value);
            } else {
                assert!(!spin.value);
            }
        }
        // One in eight, whose value is random.
        assert!((3..=25).contains(&unused.len()), "{unused:?}");
        assert!(unused.contains(&true) && unused.contains(&false));
    }
}
