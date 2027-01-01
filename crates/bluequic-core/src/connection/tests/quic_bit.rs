//! The QUIC bit (RFC 9287).

use super::*;
use crate::packet::{FIXED_BIT, Packet, PacketKind};

fn configs(client: bool, server: bool) -> (ClientConfig, ServerConfig) {
    let (mut of_client, mut of_server) = (client_config(), server_config());
    of_client.transport = transport(|config| config.grease_quic_bit = client);
    of_server.transport = transport(|config| config.grease_quic_bit = server);
    (of_client, of_server)
}

/// How many packets have the bit, and how many do not.
#[derive(Clone, Copy, Debug, Default)]
struct Count {
    set: usize,
    clear: usize,
}

fn count(mut datagram: &[u8], counts: &mut Count) {
    while let Ok(packet) = Packet::parse(datagram, 8, true) {
        match datagram[0] & FIXED_BIT {
            0 => counts.clear += 1,
            _ => counts.set += 1,
        }
        datagram = &datagram[packet.len..];
    }
}

/// Transfers data both ways and counts the packets of the client and the
/// server.
fn exchange(client: bool, server: bool, decision: Decision) -> [Count; 2] {
    let (client, server) = configs(client, server);
    let mut network = Network::new(server);
    network.server.decision = decision;
    network.connect(client);
    let mut counts = [Count::default(); 2];
    let mut count_all = |packet: &mut network::Packet| {
        let from_server = packet.from == address(SERVER);
        let kind = Packet::parse(&packet.data, 8, true).map(|packet| packet.kind);
        if matches!(kind, Ok(PacketKind::Retry { .. })) {
            assert_eq!(packet.data[0] & FIXED_BIT, FIXED_BIT);
        }
        count(&packet.data, &mut counts[usize::from(from_server)]);
        true
    };
    network.run_with(ms(200), &mut count_all);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100_000));
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(100_000));
    network.run_with(ms(500), &mut count_all);
    assert_eq!(network.server.received[&bidi(0)], (pattern(100_000), true));
    assert_eq!(network.client.received[&uni(0)], (pattern(100_000), true));
    counts
}

#[test]
fn the_bit_varies_if_both_sides_take_it() {
    for decision in [Decision::Accept, Decision::Retry] {
        for Count { set, clear } in exchange(true, true, decision) {
            assert!(set > 20 && clear > 20, "{set} {clear}");
        }
        for (client, server) in [(false, true), (true, false), (false, false)] {
            for Count { set, clear } in exchange(client, server, decision) {
                assert!(set > 40 && clear == 0, "{set} {clear}");
            }
        }
    }
}

/// §3.1: a peer may not take it before its parameters say so.
#[test]
fn the_first_packets_have_the_bit() {
    for seed in 0..20 {
        let (mut client, server) = configs(true, true);
        client.crypto = crypto(seed);
        let mut network = Network::with(endpoint_config(seed), endpoint_config(2), Some(server));
        network.connect(client);
        let mut counts = Count::default();
        // Without an answer, the client repeats itself.
        network.run_with(ms(5000), &mut |packet| {
            count(&packet.data, &mut counts);
            false
        });
        assert!(counts.set > 3 && counts.clear == 0, "{counts:?}");
    }
}

/// §3.1: a client may know from an earlier connection that a server takes any
/// value, even in its very first packet.
#[test]
fn a_server_takes_any_value_from_the_start() {
    for is_taken in [true, false] {
        let (client, server) = configs(true, is_taken);
        let mut network = Network::new(server);
        network.connect(client);
        let mut out = Vec::new();
        let connection = network.client.conn();
        // One of them has a 0 sooner or later.
        connection.quic_bit.grease();
        connection.poll_transmit(network.now, &mut out, 1).unwrap();
        while out[0] & FIXED_BIT != 0 {
            let at = connection.poll_timeout().unwrap();
            network.now = at;
            connection.handle_timeout(at);
            connection.poll_transmit(at, &mut out, 1).unwrap();
        }
        network.deliver_packet(network::Packet {
            arrives: network.now,
            from: address(CLIENT),
            to: address(SERVER),
            ecn: None,
            data: out,
        });
        assert_eq!(network.server.connections.len(), usize::from(is_taken));
    }
}

/// What this endpoint sends without a connection never has other values.
#[test]
fn refusals_have_the_bit() {
    let (client, server) = configs(true, true);
    let mut network = Network::new(server);
    network.server.decision = Decision::Refuse;
    network.connect(client);
    let mut datagram = Vec::new();
    let now = network.now;
    let connection = network.client.conn();
    connection.poll_transmit(now, &mut datagram, 1).unwrap();
    let endpoint = &mut network.server.endpoint;
    let mut out = Vec::new();
    let from = address(CLIENT);
    let local = LocalAddress::default();
    let event = endpoint.handle_datagram(now, from, local, None, &datagram, &mut out);
    let Some(DatagramEvent::Incoming(incoming)) = event else {
        panic!("{event:?}");
    };
    endpoint.refuse(incoming, &mut out).unwrap();
    assert_eq!(out[0] & FIXED_BIT, FIXED_BIT);
}

/// §3.1: a server that has only a part of the client's first message does not
/// know its parameters.
#[test]
fn a_server_waits_for_the_parameters() {
    let names: Vec<_> = (0..60)
        .map(|i| alloc::format!("protocol-{i:030}"))
        .collect();
    let mut client = client_config();
    client.crypto = Arc::new(TestCrypto::new(30).with_alpn_protocols(&names));
    let mut network = Network::new(server_config());
    network.connect(client);
    let (mut counts, mut number) = (Count::default(), 0);
    // Only the first datagram arrives.
    network.run_with(Duration::from_secs(4), &mut |packet| {
        if packet.from == address(SERVER) {
            count(&packet.data, &mut counts);
            return false;
        }
        number += 1;
        number == 1
    });
    assert_eq!(
        network.server.conn().session().peer_transport_parameters(),
        None
    );
    assert!(counts.set > 0 && counts.clear == 0, "{counts:?}");
}
