//! Versions of QUIC (RFC 9368, RFC 9369).

use super::super::versions::choose;
use super::*;
use crate::config::ServerVersions;
use crate::crypto::CryptoError;
use crate::packet::{LongType, Packet, PacketKind};
use crate::testing::TestSession;
use crate::transport_parameters::VersionInformation;

const V1: Version = Version::V1;
const V2: Version = Version::V2;

fn server(versions: &[Version]) -> ServerConfig {
    let mut config = server_config();
    config.versions = ServerVersions::new(versions);
    config
}

/// A client that starts in the first version.
fn client(versions: &[Version]) -> ClientConfig {
    let mut config = client_config();
    config.versions = versions.to_vec();
    config.first_version = versions[0];
    config
}

/// The types and versions of the packets with long headers in a datagram.
fn packets_in(mut datagram: &[u8]) -> Vec<(Option<LongType>, Version)> {
    let mut packets = Vec::new();
    while let Ok(packet) = Packet::parse(datagram, 8, true) {
        match packet.kind {
            PacketKind::Long { ty, version, .. } => packets.push((Some(ty), version)),
            PacketKind::Retry { version, .. } => packets.push((None, version)),
            PacketKind::Short { .. } => {}
        }
        datagram = &datagram[packet.len..];
    }
    packets
}

fn versions_in(datagram: &[u8]) -> Vec<Version> {
    let packets = packets_in(datagram).into_iter();
    packets.map(|(_, version)| version).collect()
}

/// A Version Negotiation packet for the only connection of the client.
fn negotiation(network: &mut Network, versions: &[Version]) -> network::Packet {
    let connection = network.client.conn();
    let mut data = vec![0x80, 0, 0, 0, 0];
    for id in [&connection.handshake_id, &connection.original_dst_id] {
        data.push(id.len() as u8);
        data.extend_from_slice(id.as_slice());
    }
    for version in versions {
        data.extend_from_slice(&version.0.to_be_bytes());
    }
    network::Packet {
        arrives: network.now,
        from: address(SERVER),
        to: address(CLIENT),
        ecn: None,
        data,
    }
}

fn count(host: &network::Host, event: &Event) -> usize {
    host.events.iter().filter(|seen| *seen == event).count()
}

fn lost_code(host: &network::Host) -> TransportErrorCode {
    match host.is_lost() {
        Some(ConnectionError::Transport(error) | ConnectionError::ClosedByPeer(error)) => {
            error.code
        }
        other => panic!("{other:?}"),
    }
}

fn exchange(network: &mut Network) {
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(30_000));
    network.run(ms(500));
    assert_eq!(network.server.received[&id], (pattern(30_000), true));
}

#[test]
fn a_connection_runs_in_version_2() {
    for decision in [Decision::Accept, Decision::Retry] {
        let mut network = Network::new(server(&[V1, V2]));
        network.server.decision = decision;
        network.connect(client(&[V2]));
        network.run_with(ms(200), &mut |packet| {
            assert!(versions_in(&packet.data).iter().all(|seen| *seen == V2));
            true
        });
        assert_eq!(network.client.conn().version(), V2);
        assert_eq!(network.server.conn().version(), V2);
        exchange(&mut network);
    }
}

#[test]
fn a_refusal_has_the_version_of_the_client() {
    let mut network = Network::new(server(&[V2]));
    network.server.decision = Decision::Refuse;
    network.connect(client(&[V2]));
    network.run(ms(50));
    assert!(matches!(
        network.client.is_lost(),
        Some(ConnectionError::ClosedByPeer(error))
            if error.code == TransportErrorCode::CONNECTION_REFUSED
    ));
}

#[test]
fn a_server_offers_what_it_is_configured_with() {
    let unknown = Version(0x709a_50c4);
    let mut config = server(&[V2]);
    config.versions.offered = vec![V2, unknown];
    let mut network = Network::new(config);
    network.connect(client(&[V1]));
    network.run(ms(50));
    let Some(ConnectionError::VersionMismatch { supported }) = network.client.is_lost() else {
        panic!("{:?}", network.client.events);
    };
    // What nobody implements is not offered.
    assert!(supported[0].is_reserved());
    assert_eq!(supported[1..], [V2]);
    assert!(network.server.validated.is_empty());
}

/// A client compares both lists, so what a server cannot use is in neither.
#[test]
fn a_server_names_only_versions_that_it_accepts() {
    let unknown = Version(0x709a_50c4);
    let mut config = server(&[V1]);
    config.versions.offered = vec![V2, unknown, V1];
    config.versions.deployed = vec![Version::NEGOTIATION, V2, unknown, V1];
    let mut network = Network::new(config.clone());
    network.connect(client(&[V1]));
    network.run(ms(200));
    let params = network.client.conn().session().peer_transport_parameters();
    let params = TransportParameters::decode(Side::Server, params.unwrap()).unwrap();
    assert_eq!(params.version_information.unwrap().available, [V1]);

    let mut network = Network::new(config);
    network.connect(client(&[V2]));
    network.run(ms(50));
    let Some(ConnectionError::VersionMismatch { supported }) = network.client.is_lost() else {
        panic!("{:?}", network.client.events);
    };
    assert_eq!(supported[1..], [V1]);
}

#[test]
fn a_client_needs_versions_that_it_implements() {
    let mut network = Network::new(server_config());
    let unknown = Version(0x709a_50c4);
    let reserved = Version(0x1a2a_3a4a);
    let mut connect = |versions: &[Version], first_version| {
        let mut config = client(versions);
        config.first_version = first_version;
        let (socket, remote) = (SocketId::default(), address(SERVER));
        let endpoint = &mut network.client.endpoint;
        let result = endpoint.connect(network.now, config, socket, remote, "server.test");
        result.err()
    };
    let refused = |version| {
        Some(ConnectError::Crypto(CryptoError::UnsupportedVersion(
            version,
        )))
    };
    assert_eq!(connect(&[V1, unknown], V1), refused(unknown));
    assert_eq!(connect(&[V1], V2), refused(V2));
    assert_eq!(connect(&[V1, reserved], reserved), refused(reserved));
    assert_eq!(connect(&[V1, reserved], V1), None);
}

/// RFC 9369 §5.
#[test]
fn a_token_is_only_used_in_its_version() {
    let mut network = Network::new(server(&[V1, V2]));
    network.connect(client(&[V2]));
    network.run(ms(200));
    let events = network.client.events.iter();
    let mut tokens = events.filter_map(|event| match event {
        Event::NewToken(token) => Some(token.clone()),
        _ => None,
    });
    let token = tokens.next().unwrap();
    for version in [V1, V2] {
        let mut config = client(&[version]);
        config.token.clone_from(&token);
        network.connect(config);
        network.run(ms(200));
    }
    assert_eq!(network.server.validated, [false, false, true]);
}

/// RFC 9368 §2.3, RFC 9369 §4.1.
#[test]
fn a_server_changes_to_the_version_that_it_prefers() {
    for (from, to) in [(V1, V2), (V2, V1)] {
        for decision in [Decision::Accept, Decision::Retry] {
            let mut network = Network::new(server(&[to, from]));
            network.server.decision = decision;
            network.connect(client(&[from, to]));
            assert_eq!(network.client.conn().version(), from);
            let mut seen = [Vec::new(), Vec::new()];
            network.run_with(ms(200), &mut |packet| {
                let packets = packets_in(&packet.data);
                seen[usize::from(packet.from == address(SERVER))].extend(packets);
                true
            });
            assert_eq!(network.client.conn().version(), to);
            assert_eq!(network.server.conn().version(), to);
            let [client, server] = seen;
            assert_eq!(client[0], (Some(LongType::Initial), from));
            // A Retry packet comes before the decision.
            for (ty, version) in &server {
                assert_eq!(*version, if ty.is_none() { from } else { to });
            }
            for (ty, version) in &client {
                assert!(*ty != Some(LongType::Handshake) || *version == to);
            }
            assert!(client.contains(&(Some(LongType::Initial), to)));
            exchange(&mut network);
        }
    }
}

#[test]
fn a_server_keeps_the_version_that_it_prefers() {
    let cases: [(&[Version], &[Version]); 4] = [
        (&[V1, V2], &[V1, V2]),
        (&[V1], &[V1, V2]),
        (&[V2, V1], &[V1]),
        (&[V1, Version(0x709a_50c4)], &[V1, V2]),
    ];
    for (of_server, of_client) in cases {
        let mut network = Network::new(server(of_server));
        network.connect(client(of_client));
        network.run(ms(200));
        assert_eq!(network.client.conn().version(), V1);
        assert_eq!(network.server.conn().version(), V1);
        exchange(&mut network);
    }
}

/// The server acknowledges a part of the first message before it can decide, so
/// it does that in the version of the client.
#[test]
fn a_long_first_message_does_not_hide_the_version() {
    let names: Vec<_> = (0..120)
        .map(|i| alloc::format!("protocol-{i:030}"))
        .collect();
    let mut names: Vec<_> = names.iter().map(|name| name.as_str()).collect();
    names.push("last");
    let mut config = client(&[V1, V2]);
    config.crypto = Arc::new(TestCrypto::new(30).with_alpn_protocols(&names));
    let mut server = server(&[V2, V1]);
    server.crypto = Arc::new(TestCrypto::new(20).with_alpn_protocols(&["last"]));
    for lost in 0..12 {
        let mut network = Network::new(server.clone());
        network.connect(config.clone());
        let mut number = 0;
        let mut from_server = Vec::new();
        network.run_with(Duration::from_secs(5), &mut |packet| {
            if packet.from == address(SERVER) {
                from_server.extend(versions_in(&packet.data));
            }
            number += 1;
            if number == 2 {
                packet.arrives += ms(5);
            }
            number != lost
        });
        assert_eq!(network.client.conn().version(), V2, "{lost}");
        assert_eq!(network.server.conn().version(), V2, "{lost}");
        // It never goes back.
        let first = from_server.iter().position(|version| *version == V2);
        assert!(from_server[first.unwrap()..].iter().all(|seen| *seen == V2));
        if lost == 0 {
            assert_eq!(from_server[0], V1);
        }
        exchange(&mut network);
    }
}

/// The session reads the client's message only after an answer from outside.
#[test]
fn a_waiting_session_does_not_hide_the_version() {
    let names: Vec<_> = (0..60)
        .map(|i| alloc::format!("protocol-{i:030}"))
        .collect();
    let names: Vec<_> = names.iter().map(|name| name.as_str()).collect();
    let mut config = client(&[V1, V2]);
    config.crypto = Arc::new(TestCrypto::new(30).with_alpn_protocols(&names));
    let mut server = server(&[V2, V1]);
    server.crypto = Arc::new(TestCrypto::new(20).with_alpn_protocols(&names[..1]));
    let mut network = Network::new(server);
    network.connect(config);
    let mut number = 0;
    let mut delay_the_rest = |packet: &mut network::Packet| {
        number += 1;
        if number == 2 {
            packet.arrives += ms(5);
        }
        true
    };
    let end = network.now + ms(100);
    let has_server = &mut |network: &mut Network| !network.server.connections.is_empty();
    assert!(network.run_until(end, &mut delay_the_rest, has_server));
    let session = |network: &mut Network, act: fn(&mut TestSession)| {
        let session: &mut dyn core::any::Any = network.server.conn().session_mut();
        act(session.downcast_mut().unwrap());
    };
    session(&mut network, TestSession::hold);
    network.run(ms(100));
    assert!(network.server.events.is_empty());
    session(&mut network, TestSession::release);
    let now = network.now;
    network.server.conn().resume_handshake(now);
    network.run(ms(200));
    assert_eq!(network.client.conn().version(), V2);
    assert_eq!(network.server.conn().version(), V2);
    exchange(&mut network);
}

#[test]
fn losses_do_not_disturb_a_change_of_version() {
    for lost in 1_u32..256 {
        let mut network = Network::new(server(&[V2, V1]));
        network.connect(client(&[V1, V2]));
        let mut number = 0;
        network.run_with(Duration::from_secs(20), &mut |_| {
            number += 1;
            number > 8 || lost & (1 << (number - 1)) == 0
        });
        assert_eq!(network.client.is_lost(), None, "{lost:b}");
        assert_eq!(network.client.conn().version(), V2, "{lost:b}");
        assert!(network.client.events.contains(&Event::HandshakeConfirmed));
        assert!(network.server.events.contains(&Event::HandshakeConfirmed));
    }
}

/// RFC 9369 §4.1: once the client has CRYPTO data, the version stays.
#[test]
fn the_version_of_long_headers_is_settled() {
    for (preferred, expected) in [([V2, V1], V2), ([V1, V2], V1)] {
        let mut network = Network::new(server(&preferred));
        network.connect(client(&[V1, V2]));
        let end = network.now + ms(200);
        assert!(network.run_until(end, &mut |_| true, &mut |network| {
            network.client.conn().peer_src_id.is_some()
        }));
        let connection = network.client.conn();
        assert_eq!(connection.version(), expected);
        assert!(connection.versions.is_settled);
        for ty in [LongType::Initial, LongType::Handshake] {
            for version in [V1, V2] {
                assert_eq!(
                    connection.versions.accepts(Side::Client, ty, version),
                    version == expected
                );
            }
        }
        // The server decided at once. Until the client knows, its Initial
        // packets have the first version, and 0-RTT packets always do.
        let versions = &network.server.conn().versions;
        for version in [V1, V2] {
            let accepts = |ty| versions.accepts(Side::Server, ty, version);
            let is_known = version == V1 || version == expected;
            assert_eq!(accepts(LongType::Initial), is_known);
            assert_eq!(accepts(LongType::Handshake), version == expected);
            assert_eq!(accepts(LongType::ZeroRtt), version == V1);
        }
    }
}

fn session_ticket(network: &mut Network) -> Vec<u8> {
    let session: &dyn core::any::Any = network.client.conn().session();
    let session = session.downcast_ref::<TestSession>().unwrap();
    session.ticket().unwrap().to_vec()
}

/// RFC 9369 §4.1, §5: 0-RTT data has the version of the first packet, and what
/// a server hands out for later belongs to the negotiated version.
#[test]
fn early_data_keeps_the_first_version() {
    let zero_rtt = |versions: &[Version]| {
        let mut config = server(versions);
        config.crypto = Arc::new(TestCrypto::new(20).with_zero_rtt());
        config
    };
    let mut network = Network::new(zero_rtt(&[V1]));
    network.connect(client(&[V1]));
    network.run(ms(200));
    let mut config = client(&[V1, V2]);
    let ticket = session_ticket(&mut network);
    config.crypto = Arc::new(TestCrypto::new(30).with_ticket(&ticket));

    let mut network = Network::new(zero_rtt(&[V2, V1]));
    network.connect(config);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(5000));
    let mut early = Vec::new();
    network.run_with(ms(200), &mut |packet| {
        let packets = packets_in(&packet.data).into_iter();
        early.extend(packets.filter(|(ty, _)| *ty == Some(LongType::ZeroRtt)));
        true
    });
    assert!(!early.is_empty());
    assert!(early.iter().all(|(_, version)| *version == V1));
    assert_eq!(network.server.received[&id], (pattern(5000), true));
    assert!(!network.client.events.contains(&Event::ZeroRttRejected));
    assert_eq!(network.client.conn().version(), V2);

    // The ticket and the token of this connection work in version 2 only.
    let ticket = session_ticket(&mut network);
    let token = network.client.events.iter().find_map(|event| match event {
        Event::NewToken(token) => Some(token.clone()),
        _ => None,
    });
    for version in [V1, V2] {
        let mut network = Network::new(zero_rtt(&[V1, V2]));
        let mut config = client(&[version]);
        config.crypto = Arc::new(TestCrypto::new(30).with_ticket(&ticket));
        config.token = token.clone().unwrap();
        network.connect(config);
        let is_open = network.client.conn().open(Dir::Bidi).is_some();
        assert_eq!(is_open, version == V2);
        network.run(ms(200));
        assert!(network.client.events.contains(&Event::HandshakeConfirmed));
        assert_eq!(network.server.validated, [version == V2]);
    }
}

/// RFC 9368 §2.1.
#[test]
fn a_client_starts_again_in_a_version_that_the_server_has() {
    for (first, second) in [(V2, V1), (V1, V2)] {
        let mut network = Network::new(server(&[second]));
        let handle = network.connect(client(&[first, second]));
        network.run(ms(200));
        assert_eq!(
            network.client.events[..2],
            [Event::Connected, Event::HandshakeConfirmed]
        );
        assert!(network.client.connections.contains_key(&handle));
        assert_eq!(network.client.conn().version(), second);
        assert_eq!(network.server.conn().version(), second);
        exchange(&mut network);
        assert_eq!(network.client.endpoint.connection_count(), 1);
    }
}

/// What the first attempt offered is gone, and the application hears so once.
#[test]
fn starting_again_drops_early_data() {
    let mut first = server(&[V2]);
    first.crypto = Arc::new(TestCrypto::new(20).with_zero_rtt());
    let mut network = Network::new(first);
    network.connect(client(&[V2]));
    network.run(ms(200));
    let mut config = client(&[V2, V1]);
    let ticket = session_ticket(&mut network);
    config.crypto = Arc::new(TestCrypto::new(30).with_ticket(&ticket));

    let mut network = Network::new(server(&[V1]));
    network.connect(config);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(500));
    network.run(ms(200));
    assert_eq!(count(&network.client, &Event::ZeroRttRejected), 1);
    assert_eq!(network.client.events[0], Event::ZeroRttRejected);
    assert!(network.server.received.is_empty());
    exchange(&mut network);
}

/// Whoever waits for a stream does not notice that the client started again.
#[test]
fn starting_again_keeps_the_promise_of_a_stream() {
    let mut network = Network::new(server(&[V2]));
    network.connect(client(&[V1, V2]));
    assert_eq!(network.client.conn().open(Dir::Bidi), None);
    network.run(ms(200));
    assert_eq!(network.client.conn().version(), V2);
    let available = |dir| Event::Stream(StreamEvent::Available { dir });
    assert_eq!(count(&network.client, &available(Dir::Bidi)), 1);
    assert_eq!(count(&network.client, &available(Dir::Uni)), 0);
    exchange(&mut network);
}

/// Datagrams of the first attempt are gone like its streams. Whoever waits for
/// room hears of it once the new server says what it receives.
#[test]
fn starting_again_keeps_the_promise_of_room_for_datagrams() {
    let transport = || {
        Arc::new(TransportConfig {
            datagram_send_buffer: 20_000,
            datagram_receive_buffer: 1 << 20,
            ..TransportConfig::default()
        })
    };
    let mut first = server(&[V2]);
    first.crypto = Arc::new(TestCrypto::new(20).with_zero_rtt());
    first.transport = transport();
    let mut network = Network::new(first);
    network.connect(client(&[V2]));
    network.run(ms(200));
    let ticket = session_ticket(&mut network);

    let mut config = client(&[V2, V1]);
    config.crypto = Arc::new(TestCrypto::new(30).with_ticket(&ticket));
    config.transport = transport();
    let mut second = server(&[V1]);
    second.transport = transport();
    let mut network = Network::new(second);
    network.connect(config);
    // The first ones fill the congestion window, and the others stay.
    for _ in 0..2 {
        while network.client.conn().send_datagram(&[1; 100], 0).is_ok() {}
        network.client.events.clear();
        network.run(ms(1));
    }
    assert_eq!(network.client.events, []);
    network.run(ms(200));
    assert_eq!(network.client.conn().version(), V1);
    let position = |event| network.client.events.iter().position(|seen| *seen == event);
    assert!(position(Event::ZeroRttRejected) < position(Event::DatagramsWritable));
    assert_eq!(count(&network.client, &Event::DatagramsWritable), 1);
    assert_eq!(network.server.conn().read_datagram(), None);
    network.client.conn().send_datagram(b"again", 0).unwrap();
    network.run(ms(200));
    let received = network.server.conn().read_datagram();
    assert_eq!(received.as_deref(), Some(&b"again"[..]));
}

/// RFC 9368 §2.1, §4: these packets change nothing.
#[test]
fn some_version_negotiation_packets_are_ignored() {
    // It lists the version in use.
    let mut network = Network::new(server(&[V1, V2]));
    network.connect(client(&[V1, V2]));
    let packet = negotiation(&mut network, &[V2, V1]);
    network.deliver_packet(packet);
    assert_eq!(network.client.conn().version(), V1);
    assert!(!network.client.conn().versions.is_second_attempt);

    // It answers a second attempt.
    let mut network = Network::new(server(&[V1, V2]));
    network.connect(client(&[V2, V1]));
    let packet = negotiation(&mut network, &[V1]);
    network.deliver_packet(packet);
    assert_eq!(network.client.conn().version(), V1);
    assert!(network.client.conn().versions.is_second_attempt);
    for versions in [&[V2][..], &[Version(0x709a_50c4)]] {
        let packet = negotiation(&mut network, versions);
        network.deliver_packet(packet);
        assert_eq!(network.client.conn().version(), V1);
        assert!(!network.client.conn().is_closed());
    }

    // The server sent something genuine already.
    let mut network = Network::new(server(&[V2, V1]));
    network.connect(client(&[V2, V1]));
    let end = network.now + ms(200);
    network.run_until(end, &mut |_| true, &mut |network| {
        network.client.conn().peer_src_id.is_some()
    });
    let packet = negotiation(&mut network, &[V1]);
    network.deliver_packet(packet);
    assert_eq!(network.client.conn().version(), V2);
    network.run(ms(200));
    exchange(&mut network);
}

/// RFC 9368 §4: a forged packet does not lead to a worse version unnoticed.
#[test]
fn a_downgrade_is_noticed() {
    for preferred in [[V1, V2], [V2, V1]] {
        let mut network = Network::new(server(&preferred));
        network.connect(client(&[V2, V1]));
        let packet = negotiation(&mut network, &[V1]);
        network.deliver_packet(packet);
        network.run(ms(200));
        let expected = TransportErrorCode::VERSION_NEGOTIATION_ERROR;
        assert_eq!(lost_code(&network.client), expected);
        assert_eq!(lost_code(&network.server), expected);
        assert!(!network.client.events.contains(&Event::Connected));
    }
}

/// RFC 9368 §5: servers may differ in what they have while an operator deploys
/// a version, so they do not claim to have it.
#[test]
fn a_version_in_deployment_is_no_downgrade() {
    let mut config = server(&[V1, V2]);
    config.versions.deployed = vec![V1];
    let mut network = Network::new(config);
    network.connect(client(&[V2, V1]));
    let packet = negotiation(&mut network, &[V1]);
    network.deliver_packet(packet);
    network.run(ms(200));
    assert_eq!(network.client.conn().version(), V1);
    assert!(network.client.events.contains(&Event::HandshakeConfirmed));

    let mut config = server(&[V1, V2]);
    config.versions.deployed = Vec::new();
    let mut network = Network::new(config);
    network.connect(client(&[V2, V1]));
    let packet = negotiation(&mut network, &[V1]);
    network.deliver_packet(packet);
    network.run(ms(200));
    let expected = TransportErrorCode::VERSION_NEGOTIATION_ERROR;
    assert_eq!(lost_code(&network.client), expected);
}

/// RFC 9368 §4.
#[test]
fn both_sides_check_the_version_information() {
    let info = |chosen, available: &[Version]| {
        Some(VersionInformation {
            chosen,
            available: available.to_vec(),
        })
    };
    // The version of the first packet, the one in use, whether it is a second
    // attempt, and what the server says.
    let cases = [
        (V1, V1, false, None, true),
        // A server that knows nothing but version 1 need not say so (§8).
        (V1, V1, true, None, true),
        (V2, V2, true, None, false),
        (V1, V2, false, None, false),
        (V1, V1, false, info(V1, &[]), true),
        (V1, V1, false, info(V2, &[V1, V2]), false),
        (V1, V2, false, info(V1, &[V1, V2]), false),
        (V1, V2, false, info(V2, &[V1]), true),
        (V1, V1, true, info(V1, &[]), false),
        (V1, V1, true, info(V1, &[V1]), true),
        (V1, V1, true, info(V1, &[V1, V2]), false),
        (V2, V2, true, info(V2, &[V1]), true),
    ];
    let check = |connection: &Connection, info: Option<VersionInformation>| {
        let peer = TransportParameters {
            version_information: info,
            ..TransportParameters::default()
        };
        let result = connection.check_versions(&peer);
        if let Err(error) = &result {
            assert_eq!(error.code, TransportErrorCode::VERSION_NEGOTIATION_ERROR);
        }
        result.is_ok()
    };
    let mut network = Network::connected(server(&[V1, V2]), client(&[V2, V1]));
    for (original, current, is_second_attempt, info, expected) in cases {
        let connection = network.client.conn();
        connection.versions.original = original;
        connection.versions.current = current;
        connection.versions.is_second_attempt = is_second_attempt;
        assert_eq!(check(connection, info.clone()), expected, "{info:?}");
    }

    let cases = [
        (V1, None, true),
        (V2, None, false),
        (V1, info(V1, &[V1]), true),
        (V1, info(V2, &[V2, V1]), false),
        (V2, info(V1, &[V1, V2]), true),
        (V2, info(V1, &[V1]), false),
    ];
    for (current, info, expected) in cases {
        let connection = network.server.conn();
        connection.versions.original = V1;
        connection.versions.current = current;
        assert_eq!(check(connection, info.clone()), expected, "{info:?}");
    }
}

/// A server that does not get a version from its TLS does not change to it.
#[test]
fn a_change_needs_a_version_that_tls_has() {
    let mut config = server(&[V2, V1]);
    config.crypto = Arc::new(TestCrypto::new(20).with_versions(&[V1]));
    let mut network = Network::new(config);
    network.connect(client(&[V1, V2]));
    network.run(ms(200));
    assert_eq!(network.client.conn().version(), V1);
    exchange(&mut network);
}

/// The first look at the client's parameters only decides on the version. What
/// is wrong with them is for the check of the real ones to find.
#[test]
fn doubtful_parameters_do_not_change_the_version() {
    let mut params = TransportParameters {
        version_information: Some(VersionInformation {
            chosen: V1,
            available: vec![V1, V2],
        }),
        ..TransportParameters::default()
    };
    let config = server(&[V2, V1]);
    let encoded = params.encode(Side::Client).unwrap();
    assert_eq!(choose(&config, V1, &encoded), V2);
    assert_eq!(choose(&config, V2, &encoded), V2);
    assert_eq!(choose(&config, V1, &encoded[1..]), V1);
    assert_eq!(choose(&server(&[V1, V2]), V1, &encoded), V1);
    params.version_information = None;
    let encoded = params.encode(Side::Client).unwrap();
    assert_eq!(choose(&config, V1, &encoded), V1);
}

/// TLS may offer 0-RTT with a ticket of the second version, but none comes.
#[test]
fn a_second_attempt_sends_no_early_data() {
    let mut config = server(&[V1]);
    config.crypto = Arc::new(TestCrypto::new(20).with_zero_rtt());
    let mut network = Network::new(config.clone());
    network.connect(client(&[V1]));
    network.run(ms(200));
    let ticket = session_ticket(&mut network);
    for decision in [Decision::Accept, Decision::Retry] {
        let mut of_client = client(&[V2, V1]);
        of_client.crypto = Arc::new(TestCrypto::new(30).with_ticket(&ticket));
        let mut network = Network::new(config.clone());
        network.server.decision = decision;
        network.connect(of_client);
        network.run_with(ms(200), &mut |packet| {
            let mut packets = packets_in(&packet.data).into_iter();
            assert!(packets.all(|(ty, _)| ty != Some(LongType::ZeroRtt)));
            true
        });
        assert!(!network.client.events.contains(&Event::ZeroRttRejected));
        exchange(&mut network);
    }
}
