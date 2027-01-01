//! Establishing connections.

use super::*;
use crate::testing::TestSession;

fn exchange(network: &mut Network) {
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    assert_eq!(id, bidi(0));
    network.client.send(id, pattern(3000));
    let id = network.server.conn().open(Dir::Uni).unwrap();
    assert_eq!(id, uni(0));
    network.server.send(id, pattern(100_000));
    network.run(ms(500));
    assert_eq!(network.server.received[&bidi(0)], (pattern(3000), true));
    assert_eq!(network.client.received[&uni(0)], (pattern(100_000), true));
}

#[test]
fn a_connection_carries_data_both_ways() {
    let mut network = Network::connected(server_config(), client_config());
    assert_eq!(network.server.validated, [false]);
    exchange(&mut network);
    let (client, server) = (&mut network.client, &mut network.server);
    assert_eq!(client.conn().rtt(), ms(20));
    assert_eq!(client.conn().max_datagram_size(), 1452);
    assert_eq!(server.conn().max_datagram_size(), 1452);
    assert_eq!(server.conn().remote_address(), address(CLIENT));
    assert!(
        !client
            .conn()
            .protection
            .can_seal(EncryptionLevel::Handshake)
    );
    assert!(!server.conn().protection.can_seal(EncryptionLevel::Initial));
    // Nothing is left to do.
    assert_eq!(client.conn().recovery.probes(Space::Data), 0);
    let idle = client.conn().poll_timeout().unwrap() - network.now;
    assert!(idle > Duration::from_secs(29), "{idle:?}");
}

#[test]
fn datagrams_come_in_batches() {
    let mut network = Network::connected(server_config(), client_config());
    network.max_datagrams = 10;
    exchange(&mut network);
    assert!(network.segments > 5, "{}", network.segments);
}

#[test]
fn endpoints_without_connection_ids_connect() {
    let mut client = endpoint_config(1);
    client.connection_id_len = 0;
    let mut network = Network::with(client, endpoint_config(2), Some(server_config()));
    network.connect(client_config());
    let again = network.client.endpoint.connect(
        network.now,
        client_config(),
        SocketId::default(),
        address(SERVER),
        "server.test",
    );
    assert_eq!(again.err(), Some(ConnectError::AddressInUse));
    network.run(ms(100));
    exchange(&mut network);
}

#[test]
fn invalid_connections_do_not_start() {
    let mut network = Network::new(server_config());
    let mut connect = |remote: &str, name| {
        let endpoint = &mut network.client.endpoint;
        let result = endpoint.connect(
            network.now,
            client_config(),
            SocketId::default(),
            address(remote),
            name,
        );
        result.err()
    };
    let invalid = Some(ConnectError::InvalidAddress);
    assert_eq!(connect("192.0.2.1:0", "a"), invalid);
    assert_eq!(connect("0.0.0.0:443", "a"), invalid);
    assert_eq!(connect("[ff02::1]:443", "a"), invalid);
    let error = crate::crypto::CryptoError::InvalidServerName;
    assert_eq!(connect(SERVER, ""), Some(ConnectError::Crypto(error)));
    assert_eq!(network.client.endpoint.connection_count(), 0);
}

#[test]
fn a_retry_validates_the_address() {
    let mut network = Network::new(server_config());
    network.server.decision = Decision::Retry;
    network.connect(client_config());
    network.run(ms(200));
    assert_eq!(network.server.validated, [false, true]);
    assert!(network.client.events.contains(&Event::HandshakeConfirmed));
    exchange(&mut network);
}

/// RFC 9000 §7.3: what an attacker changes shows in the transport parameters.
#[test]
fn a_forged_retry_ends_the_handshake() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let connection = network.client.conn();
    let mut packet = Vec::new();
    let forged = ConnectionId::new(&[9; 8]).unwrap();
    crate::packet::write_retry(
        &mut packet,
        Version::V1,
        &connection.handshake_id,
        &forged,
        b"token",
    );
    let crypto = TestCrypto::new(0);
    let original = &connection.original_dst_id;
    let tag =
        crate::crypto::InitialCrypto::retry_integrity_tag(&crypto, Version::V1, original, &packet);
    packet.extend_from_slice(&tag.unwrap());
    let packet = network::Packet {
        arrives: network.now,
        from: address(SERVER),
        to: address(CLIENT),
        ecn: None,
        data: packet,
    };
    network.deliver_packet(packet);
    assert_eq!(network.client.conn().retry_src_id, Some(forged));
    network.run(ms(200));
    let Some(ConnectionError::Transport(error)) = network.client.is_lost() else {
        panic!("{:?}", network.client.events);
    };
    assert_eq!(error.code, TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    assert!(matches!(
        network.server.is_lost(),
        Some(ConnectionError::ClosedByPeer(peer)) if peer.code == error.code
    ));
}

#[test]
fn a_token_from_an_earlier_connection_validates_once() {
    let mut network = Network::connected(server_config(), client_config());
    let tokens = network
        .client
        .events
        .iter()
        .filter_map(|event| match event {
            Event::NewToken(token) => Some(token.clone()),
            _ => None,
        });
    let tokens: Vec<_> = tokens.collect();
    assert_eq!(tokens.len(), 2);
    assert_ne!(tokens[0], tokens[1]);
    for _ in 0..2 {
        let mut config = client_config();
        config.token = tokens[0].clone();
        network.connect(config);
        network.run(ms(200));
    }
    assert_eq!(network.server.validated, [false, true, false]);
    assert_eq!(network.server.connections.len(), 3);
}

#[test]
fn a_server_can_refuse_or_ignore_a_client() {
    let mut network = Network::new(server_config());
    network.server.decision = Decision::Refuse;
    network.connect(client_config());
    network.run(ms(50));
    let Some(ConnectionError::ClosedByPeer(error)) = network.client.is_lost() else {
        panic!("{:?}", network.client.events);
    };
    assert_eq!(error.code, TransportErrorCode::CONNECTION_REFUSED);
    assert_eq!(network.server.endpoint.connection_count(), 0);

    let mut network = Network::new(server_config());
    network.server.decision = Decision::Ignore;
    network.connect(client_config());
    network.run(Duration::from_secs(40));
    assert_eq!(network.client.is_lost(), Some(&ConnectionError::TimedOut));
    assert_eq!(network.client.endpoint.connection_count(), 0);
    // It tried again and again, but not too often.
    assert!((8..20).contains(&network.sent[0].0), "{:?}", network.sent);
}

#[test]
fn too_many_clients_are_refused() {
    let mut config = server_config();
    config.max_incoming = 0;
    let mut network = Network::new(config);
    network.connect(client_config());
    network.run(ms(50));
    assert!(matches!(
        network.client.is_lost(),
        Some(ConnectionError::ClosedByPeer(_))
    ));
}

#[test]
fn no_common_protocol_is_a_tls_alert_for_both() {
    let mut server = server_config();
    server.crypto = Arc::new(TestCrypto::new(20).with_alpn_protocols(&["a"]));
    let mut client = client_config();
    client.crypto = Arc::new(TestCrypto::new(30).with_alpn_protocols(&["b"]));
    let mut network = Network::new(server);
    network.connect(client);
    network.run(ms(100));
    let expected = TransportErrorCode::crypto(120);
    assert!(matches!(
        network.server.is_lost(),
        Some(ConnectionError::Transport(error)) if error.code == expected
    ));
    assert!(matches!(
        network.client.is_lost(),
        Some(ConnectionError::ClosedByPeer(error)) if error.code == expected
    ));
}

#[test]
fn an_unknown_version_is_negotiated_down_to_nothing() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let mut out = Vec::new();
    let connection = network.client.conn();
    let transmit = connection.poll_transmit(network.now, &mut out, 1);
    assert_eq!(transmit.map(|t| t.size), Some(1200));
    out[1..5].copy_from_slice(&[0xba, 0xba, 0xba, 0xba]);
    let server = &mut network.server.endpoint;
    let mut answer = Vec::new();
    let from = address(CLIENT);
    let event = server.handle_datagram(
        network.now,
        from,
        LocalAddress::default(),
        None,
        &out,
        &mut answer,
    );
    assert!(matches!(event, Some(DatagramEvent::Response(_))));

    // It offers version 1, so this client goes on.
    let mut deliver = |answer: &[u8]| {
        let packet = network::Packet {
            arrives: network.now,
            from: address(SERVER),
            to: address(CLIENT),
            ecn: None,
            data: answer.to_vec(),
        };
        network.deliver_packet(packet);
        network.client.conn().is_closed()
    };
    assert!(!deliver(&answer));
    let len = answer.len();
    answer[len - 1] = 2;
    assert!(deliver(&answer));
    network.run(ms(1));
    assert!(matches!(
        network.client.is_lost(),
        Some(ConnectionError::VersionMismatch { supported }) if supported.len() == 2
    ));
}

pub(super) fn zero_rtt_configs() -> (ServerConfig, ClientConfig, Vec<u8>) {
    let mut server = server_config();
    server.crypto = Arc::new(TestCrypto::new(20).with_zero_rtt());
    let mut network = Network::connected(server.clone(), client_config());
    let session: &dyn core::any::Any = network.client.conn().session();
    let session = session.downcast_ref::<TestSession>().unwrap();
    let ticket = session.ticket().unwrap().to_vec();
    let mut client = client_config();
    client.crypto = Arc::new(TestCrypto::new(30).with_ticket(&ticket));
    (server, client, ticket)
}

#[test]
fn early_data_arrives_with_the_first_packet() {
    let (server, client, _) = zero_rtt_configs();
    for decision in [Decision::Accept, Decision::Retry] {
        let mut network = Network::new(server.clone());
        network.server.decision = decision;
        network.connect(client.clone());
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(5000));
        network.run(if decision == Decision::Accept {
            ms(10)
        } else {
            ms(30)
        });
        assert_eq!(network.server.received[&id], (pattern(5000), true));
        assert!(network.server.conn().is_handshaking());
        network.run(ms(200));
        assert!(!network.client.events.contains(&Event::ZeroRttRejected));
        let finished = Event::Stream(StreamEvent::Finished { id });
        assert!(network.client.events.contains(&finished));
        assert_eq!(network.client.is_lost(), None);
    }
}

#[test]
fn refused_early_data_is_gone_and_streams_start_again() {
    let (mut server, client, _) = zero_rtt_configs();
    server.transport = transport(|config| config.receive_window = VarInt::from_u32(5000));
    let mut network = Network::new(server);
    network.connect(client);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(4000));
    while network.client.conn().open(Dir::Uni).is_some() {}
    network.run(ms(100));
    assert_eq!(
        network.client.events[..2],
        [Event::ZeroRttRejected, Event::Connected]
    );
    // Whoever waited for a stream before still hears of it.
    let available = Event::Stream(StreamEvent::Available { dir: Dir::Uni });
    assert!(network.client.events.contains(&available));
    assert!(network.server.received.is_empty());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    assert_eq!(id, bidi(0));
    network.client.send(id, pattern(20_000));
    network.run(ms(500));
    assert_eq!(network.server.received[&id], (pattern(20_000), true));
}

/// A session may wait for something outside; the connection stays alive.
#[test]
fn a_held_session_continues_later() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let session = |network: &mut Network, change: fn(&mut TestSession)| {
        let session: &mut dyn core::any::Any = network.client.conn().session_mut();
        change(session.downcast_mut::<TestSession>().unwrap());
    };
    session(&mut network, TestSession::hold);
    network.run(ms(3000));
    assert!(network.client.events.is_empty());
    assert_eq!(network.server.is_lost(), None);
    session(&mut network, TestSession::release);
    let now = network.now;
    network.client.conn().resume_handshake(now);
    network.run(ms(100));
    assert!(network.server.events.contains(&Event::Connected));
    exchange(&mut network);
}

/// RFC 9000 §8.1: a server sends no more than three times what it got.
#[test]
fn a_server_does_not_amplify() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run_with(Duration::from_secs(20), &mut |packet| {
        // The client never hears of the server.
        packet.from == address(CLIENT) && packet.data.len() >= 1200
    });
    let [(_, client), (server_datagrams, server)] = network.sent;
    assert!(server_datagrams > 0 && server <= 3 * client);

    // The first datagram alone gives credit for three.
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let mut count = 0;
    network.run_with(Duration::from_secs(20), &mut |_| {
        count += 1;
        count == 1
    });
    assert!(network.sent[1].1 <= 3600, "{:?}", network.sent);
}

#[test]
fn small_or_broken_first_packets_get_no_connection() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run_with(ms(20), &mut |packet| {
        packet.data.truncate(1199);
        true
    });
    assert!(network.server.validated.is_empty());
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run_with(ms(20), &mut |packet| {
        *packet.data.last_mut().unwrap() ^= 1;
        true
    });
    assert_eq!(network.server.errors.len(), 1);
    assert_eq!(network.server.endpoint.connection_count(), 0);
}
