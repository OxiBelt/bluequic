//! Peers that break the rules, and tests that need more than the network.

use super::*;
use crate::TransportErrorCode as Code;
use crate::frame::{Frame, NewConnectionId};

/// Delivers a packet with any payload to the server or the client.
pub(super) fn inject(
    network: &mut Network,
    to_server: bool,
    level: EncryptionLevel,
    payload: &[u8],
) {
    let now = network.now;
    let (from, to, host) = if to_server {
        (network.client_address, address(SERVER), &mut network.client)
    } else {
        (address(SERVER), network.client_address, &mut network.server)
    };
    let data = host.conn().write_any(now, level, payload);
    let packet = network::Packet {
        arrives: now,
        from,
        to,
        ecn: None,
        data,
    };
    network.deliver_packet(packet);
}

/// The error with which the receiver of some frames closes a confirmed
/// connection.
fn error_for(to_server: bool, payload: &[u8]) -> Option<TransportError> {
    let mut network = Network::connected(server_config(), client_config());
    inject(&mut network, to_server, EncryptionLevel::OneRtt, payload);
    network.run(ms(30));
    let (receiver, sender) = if to_server {
        (&network.server, &network.client)
    } else {
        (&network.client, &network.server)
    };
    let Some(ConnectionError::Transport(error)) = receiver.is_lost() else {
        assert_eq!(receiver.is_lost(), None);
        return None;
    };
    let Some(ConnectionError::ClosedByPeer(told)) = sender.is_lost() else {
        panic!("{:?}", sender.is_lost());
    };
    assert_eq!(told.code, error.code);
    Some(error.clone())
}

pub(super) fn frame(frame: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    frame.write(&mut out);
    out
}

/// RFC 9221 §3: the limit counts the whole frame.
#[test]
fn datagrams_above_the_limit_close_the_connection() {
    let mut config = server_config();
    config.transport = transport(|config| config.datagram_receive_buffer = 10);
    for (size, is_refused) in [(10, false), (11, true)] {
        for ty in [0x30, 0x31] {
            let mut payload = vec![ty];
            if ty == 0x31 {
                payload.push(size as u8 - 2);
            }
            payload.resize(size, 0);
            let mut network = Network::connected(config.clone(), client_config());
            inject(&mut network, true, EncryptionLevel::OneRtt, &payload);
            let code = match network.server.conn().poll() {
                Some(Event::Lost(ConnectionError::Transport(error))) => Some(error.code),
                event => {
                    assert_eq!(event, Some(Event::DatagramsReadable));
                    None
                }
            };
            assert_eq!(code, is_refused.then_some(Code::PROTOCOL_VIOLATION));
        }
    }
}

#[test]
fn invalid_frames_close_the_connection() {
    let id = ConnectionId::new(&[5; 8]).unwrap();
    let new_id = |sequence, retire_prior_to| {
        frame(&Frame::NewConnectionId(NewConnectionId {
            sequence,
            retire_prior_to,
            id,
            reset_token: ResetToken::new([1; 16]),
        }))
    };
    let violation = Some(Code::PROTOCOL_VIOLATION);
    let cases = [
        (true, frame(&Frame::Ping), None),
        (true, frame(&Frame::HandshakeDone), violation),
        (true, frame(&Frame::NewToken { token: b"t" }), violation),
        (false, frame(&Frame::NewToken { token: b"t" }), None),
        (false, frame(&Frame::HandshakeDone), None),
        // An unknown type, and one with a type that is longer than necessary.
        (true, vec![0x21], Some(Code::FRAME_ENCODING_ERROR)),
        (true, vec![0x40, 0x01], violation),
        // A packet that was never sent.
        (true, vec![0x02, 0x7f, 0xff, 0, 0, 0], violation),
        (
            true,
            frame(&Frame::RetireConnectionId { sequence: 50 }),
            violation,
        ),
        // One connection ID too many, and another one for a sequence number.
        (true, new_id(5, 0), Some(Code::CONNECTION_ID_LIMIT_ERROR)),
        (true, new_id(1, 0), violation),
        // A stream of the server that it did not open, data without credit,
        // and a stream beyond the limit.
        (true, vec![0x08, 0x01, 0], Some(Code::STREAM_STATE_ERROR)),
        (
            true,
            vec![0x0c, 0x00, 0x80, 0x10, 0x00, 0x00, 0],
            Some(Code::FLOW_CONTROL_ERROR),
        ),
        (
            true,
            vec![0x08, 0x41, 0x90, 0],
            Some(Code::STREAM_LIMIT_ERROR),
        ),
        (
            true,
            vec![0x06, 0x80, 0x01, 0x00, 0x00, 0x01, 0],
            Some(Code::CRYPTO_BUFFER_EXCEEDED),
        ),
        // Datagrams, which the server did not announce (RFC 9221 §3), and a
        // reset that promises more than the stream has.
        (true, vec![0x30], violation),
        (true, vec![0x31, 1, 0], violation),
        (
            true,
            vec![0x24, 0, 0, 0, 1],
            Some(Code::FRAME_ENCODING_ERROR),
        ),
        // An answer to a challenge that nobody sent.
        (true, frame(&Frame::PathResponse([3; 8])), None),
    ];
    for (to_server, payload, code) in cases {
        let error = error_for(to_server, &payload);
        assert_eq!(error.map(|e| e.code), code, "{payload:x?}");
    }
}

/// RFC 9000 §12.4: Initial packets may not carry streams.
#[test]
fn frames_at_the_wrong_level_close_the_connection() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run(ms(15));
    let payload = [0x08, 0x00, 0];
    inject(&mut network, true, EncryptionLevel::Initial, &payload);
    let Some(ConnectionError::Transport(error)) =
        network.server.conn().poll().map(|event| match event {
            Event::Lost(error) => error,
            event => panic!("{event:?}"),
        })
    else {
        panic!("still open");
    };
    assert_eq!(error.code, Code::PROTOCOL_VIOLATION);
}

/// Whatever an authenticated peer sends, nothing panics and time goes on.
#[test]
fn any_frames_are_survived() {
    let mut rng = loss::Rng::new(77);
    let extended = transport(|config| config.datagram_receive_buffer = 5000);
    let (mut server, mut client) = (server_config(), client_config());
    server.transport = extended.clone();
    client.transport = extended;
    let types: Vec<u8> = (0..0x1f).chain([0x24, 0x30, 0x31]).collect();
    for round in 0..400 {
        let mut network = Network::connected(server.clone(), client.clone());
        let id = network.client.conn().open(Dir::Bidi).unwrap();
        network.client.send(id, pattern(3000));
        let to_server = rng.below(2) == 0;
        for _ in 0..1 + rng.below(20) {
            let mut payload = Vec::new();
            for _ in 0..1 + rng.below(6) {
                payload.push(types[rng.below(types.len() as u64) as usize]);
                for _ in 0..rng.below(12) {
                    let small = rng.below(3) > 0;
                    payload.push(rng.below(if small { 12 } else { 256 }) as u8);
                }
            }
            let host = if to_server {
                &network.client
            } else {
                &network.server
            };
            if host.connections.is_empty() {
                break;
            }
            inject(&mut network, to_server, EncryptionLevel::OneRtt, &payload);
            network.run(ms(rng.below(30)));
        }
        network.run(Duration::from_secs(100));
        assert_eq!(network.client.endpoint.connection_count(), 0, "{round}");
        assert_eq!(network.server.endpoint.connection_count(), 0, "{round}");
    }
}

/// Whether a timer of the server stays due although it was handled and there
/// is nothing to send.
fn is_timer_stuck(network: &mut Network) -> bool {
    let now = network.now;
    let server = network.server.conn();
    server.handle_timeout(now);
    while server.poll_transmit(now, &mut Vec::new(), 1).is_some() {}
    server.poll_timeout().is_some_and(|at| at <= now)
}

/// RFC 9000 §5.1.2: a peer may withdraw what the path in use needs.
#[test]
fn a_path_waits_for_a_connection_id() {
    let new_id = |sequence, retire_prior_to| {
        frame(&Frame::NewConnectionId(NewConnectionId {
            sequence,
            retire_prior_to,
            id: ConnectionId::new(&[sequence as u8; 8]).unwrap(),
            reset_token: ResetToken::new([sequence as u8; 16]),
        }))
    };
    let mut network = Network::connected(server_config(), client_config());
    let client = network.client_address;
    let level = EncryptionLevel::OneRtt;
    inject(&mut network, true, level, &new_id(5, 5));
    inject(&mut network, true, level, &new_id(6, 5));
    assert_eq!(network.server.conn().path.remote_id, 5);
    // The other path takes the last one.
    network.client_address = address("192.0.2.1:50009");
    let challenge = frame(&Frame::PathChallenge([7; 8]));
    inject(&mut network, true, level, &challenge);
    network.client_address = client;
    let other = network.server.conn().other.as_ref();
    assert_eq!(other.map(|path| path.remote_id), Some(6));
    inject(&mut network, true, level, &new_id(6, 6));
    let server = network.server.conn();
    assert!(server.remote_ids.get(server.path.remote_id).is_none());
    inject(&mut network, true, level, &frame(&Frame::Ping));
    inject(&mut network, true, level, &frame(&Frame::Ping));
    assert!(!is_timer_stuck(&mut network));
    inject(&mut network, true, level, &new_id(7, 6));
    assert_eq!(network.server.conn().path.remote_id, 7);
    let now = network.now;
    let server = network.server.conn();
    assert!(server.poll_transmit(now, &mut Vec::new(), 1).is_some());
}

#[test]
fn a_small_budget_leaves_no_timer_due() {
    let mut network = Network::connected(server_config(), client_config());
    let elsewhere = address("192.0.2.1:50009");
    for budget in 0..300 {
        let now = network.now;
        let ping = [0x01];
        let client = network.client.conn();
        let data = [0; 2].map(|_| client.write_any(now, EncryptionLevel::OneRtt, &ping));
        let server = network.server.conn();
        server.path.is_validated = false;
        server.path.addresses.remote = elsewhere;
        for data in data {
            let datagram = Datagram {
                remote: elsewhere,
                local: LocalAddress::default(),
                ecn: None,
                #[cfg(feature = "receive-timestamps")]
                received_at: now,
                data,
            };
            server.on_datagram(now, datagram);
        }
        server.path.set_budget(budget);
        assert!(!is_timer_stuck(&mut network), "{budget}");
    }
}

#[test]
fn waiting_datagrams_are_bounded() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let mut out = Vec::new();
    let now = network.now;
    let connection = network.client.conn();
    connection.poll_transmit(now, &mut out, 1).unwrap();
    let mut clients = Vec::new();
    let server = &mut network.server.endpoint;
    let mut deliver = |port, data: &[u8]| {
        let from = SocketAddr::new(address(CLIENT).ip(), port);
        server.handle_datagram(
            now,
            from,
            LocalAddress::default(),
            None,
            data,
            &mut Vec::new(),
        )
    };
    let mut large = out.clone();
    large.resize(1473, 0);
    assert!(deliver(1, &large).is_none());
    large.truncate(1472);
    for port in 1..=2000 {
        let event = deliver(port, &out);
        let Some(DatagramEvent::Incoming(incoming)) = event else {
            panic!("{event:?}");
        };
        clients.push(incoming);
        for _ in 0..20 {
            assert!(deliver(port, &large).is_none());
        }
    }
    let waiting = server.waiting_bytes();
    assert!((16 << 20..20 << 20).contains(&waiting), "{waiting}");
    for incoming in clients {
        server.ignore(incoming);
    }
    assert_eq!(server.waiting_bytes(), 0);
}

/// RFC 9002 §5.3: waiting for a slow session is no part of the round trip.
#[test]
fn waiting_for_keys_does_not_change_the_rtt() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run(ms(15));
    let session: &mut dyn core::any::Any = network.client.conn().session_mut();
    let session = session.downcast_mut::<crate::testing::TestSession>();
    session.unwrap().hold();
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(2000));
    network.run(ms(2000));
    let session: &mut dyn core::any::Any = network.client.conn().session_mut();
    let session = session.downcast_mut::<crate::testing::TestSession>();
    session.unwrap().release();
    let now = network.now;
    network.client.conn().resume_handshake(now);
    network.run(ms(100));
    assert_eq!(network.client.received[&id], (pattern(2000), true));
    let rtt = network.client.conn().rtt();
    assert!(rtt < ms(30), "{rtt:?}");
}

/// RFC 9001 §5.7: a packet that overtakes the handshake is not lost.
#[test]
fn early_packets_wait_for_their_keys() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run_with(ms(10), &mut |packet| {
        if packet.from == address(SERVER) {
            packet.arrives += ms(20);
        }
        true
    });
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(2000));
    network.run(ms(15));
    assert_eq!(network.client.conn().undecryptable.len(), 2);
    assert!(network.client.received.is_empty());
    network.run(ms(15));
    assert!(network.client.conn().undecryptable.is_empty());
    assert_eq!(network.client.received[&id], (pattern(2000), true));
    assert_eq!(network.client.events[0], Event::Connected);
}

#[test]
fn keys_change_while_data_flows() {
    let mut network = Network::connected(server_config(), client_config());
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(500_000));
    let mut updates = 0;
    for _ in 0..40 {
        network.run(ms(50));
        let now = network.now;
        updates += usize::from(network.client.conn().update_keys(now));
        updates += usize::from(network.server.conn().update_keys(now));
        let id = network.server.conn().open(Dir::Uni).unwrap();
        network.server.send(id, pattern(10));
    }
    assert!(updates > 10, "{updates}");
    assert_eq!(network.server.received[&id], (pattern(500_000), true));
    assert_eq!(network.client.is_lost(), None);
}

/// Without loss, the window grows until the receiver's credit limits it.
#[test]
fn throughput_is_not_held_back() {
    let mut network = Network::connected(server_config(), client_config());
    network.max_datagrams = 10;
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    let data = pattern(20_000_000);
    network.client.send(id, data.clone());
    let start = network.now;
    let end = start + Duration::from_secs(20);
    let finished = Event::Stream(StreamEvent::Finished { id });
    let is_done = network.run_until(end, &mut |_| true, &mut |network| {
        network.client.events.last() == Some(&finished)
    });
    assert!(is_done);
    // 1 MiB per round trip of 20 ms at best.
    let time = network.now - start;
    assert!(time < ms(1200), "{time:?}");
    assert!(network.server.received[&id] == (data, true));
    let (datagrams, bytes) = network.sent[0];
    assert!(bytes < 20_000_000 * 105 / 100, "{datagrams} {bytes}");
    assert!(network.sent[1].0 < datagrams, "{:?}", network.sent);
}
