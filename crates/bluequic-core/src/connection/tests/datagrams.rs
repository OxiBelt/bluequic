//! Datagrams of the application (RFC 9221).

use super::*;
use crate::SendDatagramError;
use crate::connection::mtu::Mtu;
use crate::testing::TestSession;

fn receiving(buffer: usize) -> Arc<TransportConfig> {
    transport(|config| config.datagram_receive_buffer = buffer)
}

fn server(transport: Arc<TransportConfig>) -> ServerConfig {
    ServerConfig {
        transport,
        ..server_config()
    }
}

fn client(transport: Arc<TransportConfig>) -> ClientConfig {
    ClientConfig {
        transport,
        ..client_config()
    }
}

/// Both sides receive datagrams.
fn connected() -> Network {
    let config = receiving(1 << 20);
    Network::connected(server(config.clone()), client(config))
}

fn read_all(host: &mut network::Host) -> Vec<Vec<u8>> {
    let connection = host.conn();
    core::iter::from_fn(|| connection.read_datagram()).collect()
}

fn count(host: &network::Host, event: &Event) -> usize {
    host.events.iter().filter(|e| *e == event).count()
}

#[test]
fn datagrams_go_both_ways() {
    let mut network = connected();
    assert_eq!(network.client.conn().read_datagram(), None);
    for data in [&b"one"[..], b"", b"three"] {
        network.client.conn().send_datagram(data, 0).unwrap();
        network.server.conn().send_datagram(data, 0).unwrap();
    }
    network.run(ms(100));
    for host in [&mut network.client, &mut network.server] {
        // One event for all that the application did not read yet.
        assert_eq!(count(host, &Event::DatagramsReadable), 1);
        assert_eq!(read_all(host), [&b"one"[..], b"", b"three"]);
    }
    network.client.conn().send_datagram(b"four", 0).unwrap();
    network.run(ms(100));
    assert_eq!(count(&network.server, &Event::DatagramsReadable), 2);
    // What arrived outlives the connection.
    let now = network.now;
    network.server.conn().close(now, VarInt::from_u32(0), b"");
    assert_eq!(read_all(&mut network.server), [b"four"]);
    let closed = network.server.conn().send_datagram(b"", 0);
    assert_eq!(closed, Err(SendDatagramError::Closed));
}

/// Sends one packet of the client and delivers it. Returns its size.
fn send_one(network: &mut Network) -> usize {
    send_one_from(network, true)
}

fn send_one_from(network: &mut Network, is_client: bool) -> usize {
    let (now, mut data) = (network.now, Vec::new());
    let (host, from, to) = if is_client {
        (&mut network.client, CLIENT, SERVER)
    } else {
        (&mut network.server, SERVER, CLIENT)
    };
    if host.conn().poll_transmit(now, &mut data, 1).is_none() {
        return 0;
    }
    let size = data.len();
    network.deliver_packet(network::Packet {
        arrives: now,
        from: address(from),
        to: address(to),
        ecn: None,
        data,
    });
    size
}

/// An acknowledgment leaves no room for the largest datagram. Data of streams
/// must not take the place, or it could do so every time.
#[test]
fn an_acknowledgment_does_not_hold_up_the_largest_datagram() {
    for (pings, sizes) in [(1, 1448..1453), (2, 20..60)] {
        let mut network = connected();
        for _ in 0..pings {
            hostile::inject(&mut network, false, EncryptionLevel::OneRtt, &[1]);
        }
        let connection = network.client.conn();
        let id = connection.open(Dir::Uni).unwrap();
        connection.write(id, &[0; 5000]).unwrap();
        let max = connection.max_datagram_payload().unwrap();
        connection.send_datagram(&vec![1; max], 0).unwrap();
        // One ping can wait for its acknowledgment, two cannot.
        let size = send_one(&mut network);
        assert!(sizes.contains(&size), "{size}");
        if pings == 2 {
            send_one(&mut network);
        }
        let server = network.server.conn();
        assert_eq!(server.read_datagram().map(|data| data.len()), Some(max));
        assert_eq!(server.read(id, &mut [0; 10]), Err(ReadError::Closed));
    }
}

/// With gaps in what arrived, an ACK frame is large, and it may be due in every
/// packet. A datagram that fits only without it still leaves, and so do the
/// streams behind it.
#[test]
fn large_acknowledgments_do_not_starve_a_datagram() {
    for (pings, less) in [(1, 70), (1, 0), (2, 70), (2, 0)] {
        let mut network = connected();
        network.run(ms(500));
        for _ in 0..40 {
            let now = network.now;
            // It is lost.
            let server = network.server.conn();
            let _ = server.write_any(now, EncryptionLevel::OneRtt, &[1]);
            hostile::inject(&mut network, false, EncryptionLevel::OneRtt, &[1]);
        }
        let connection = network.client.conn();
        let id = connection.open(Dir::Uni).unwrap();
        connection.write(id, &[0; 3000]).unwrap();
        let max = connection.max_datagram_payload().unwrap();
        for _ in 0..3 {
            let data = vec![1; max - less];
            connection.send_datagram(&data, 0).unwrap();
        }
        for round in 0..10 {
            for _ in 0..pings {
                hostile::inject(&mut network, false, EncryptionLevel::OneRtt, &[1]);
            }
            let size = send_one(&mut network);
            if pings == 2 && round < 6 {
                // An acknowledgment that is due and a datagram take turns.
                assert_eq!(size > max - less, round % 2 == 1, "{round}: {size}");
            }
        }
        assert_eq!(read_all(&mut network.server).len(), 3);
        assert!(!network.client.conn().streams.has_pending());
    }
}

/// Timestamps (draft-ietf-quic-receive-ts-04) use the rest of a packet with an
/// acknowledgment, but datagrams still get their turn. An acknowledgment that
/// waits for one loses none of its timestamps.
#[cfg(feature = "receive-timestamps")]
#[test]
fn datagrams_and_timestamps_take_turns() {
    for len in [None, Some(1000)] {
        let server = server(transport(|config| {
            config.datagram_receive_buffer = 1 << 20;
            config.receive_timestamps = Some(crate::ReceiveTimestampsConfig {
                max_per_ack: 1000,
                exponent: 0,
            });
        }));
        let mut network = Network::connected(server, client_config());
        network.run(ms(500));
        let server = network.server.conn();
        while server.poll_receive_timestamp().is_some() {}
        let connection = network.client.conn();
        let len = len.unwrap_or(connection.max_datagram_payload().unwrap());
        let id = connection.open(Dir::Uni).unwrap();
        connection.write(id, &[0; 5000]).unwrap();
        for _ in 0..4 {
            connection.send_datagram(&vec![1; len], 0).unwrap();
        }
        let mut arrived = Vec::new();
        for _ in 0..8 {
            for _ in 0..120 {
                network.server.conn().ping();
                assert!(send_one_from(&mut network, false) > 0);
                network.now += Duration::from_micros(700);
            }
            send_one(&mut network);
            arrived.push(read_all(&mut network.server).len());
        }
        assert_eq!(arrived.iter().sum::<usize>(), 4, "{arrived:?}");
        let last = arrived.iter().rposition(|count| *count > 0).unwrap();
        let waited_twice = arrived[..last].windows(2).any(|two| two == [0, 0]);
        assert!(!waited_twice, "{arrived:?}");
        network.run(ms(100));
        let server = network.server.conn();
        let times = core::iter::from_fn(|| server.poll_receive_timestamp()).count();
        assert_eq!(times, 8 * 120);
        assert_eq!(network.client.is_lost(), None);
        assert_eq!(network.server.is_lost(), None);
    }
}

#[test]
fn a_peer_without_support_gets_none() {
    // The client receives datagrams, the server does not.
    let mut network = Network::connected(server_config(), client(receiving(1000)));
    let client = network.client.conn();
    assert_eq!(client.max_datagram_payload(), None);
    let unsupported = Err(SendDatagramError::Unsupported);
    assert_eq!(client.send_datagram(b"", 0), unsupported);
    let server = network.server.conn();
    // The frame has a byte for its type and two for its length.
    assert_eq!(server.max_datagram_payload(), Some(997));
    assert_eq!(server.send_datagram(&[1; 997], 0), Ok(()));
    let too_large = Err(SendDatagramError::TooLarge);
    assert_eq!(server.send_datagram(&[1; 998], 0), too_large);
    network.run(ms(100));
    assert_eq!(read_all(&mut network.client), [[1; 997]]);
    assert_eq!(network.client.is_lost(), None);
}

/// The largest datagram fits into a packet of the path, and it does so even
/// with streams that always have data and acknowledgments in both directions.
#[test]
fn the_largest_datagrams_are_not_starved() {
    let config = receiving(1 << 20);
    let mut network = Network::connected(server(config.clone()), client(config));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(3_000_000));
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(3_000_000));
    // Losses keep the congestion window small, so that the streams wait for it.
    let mut number = 0;
    network.run_with(ms(100), &mut |_| {
        number += 1;
        number % 20 != 0
    });
    let mut sent = 0;
    for round in 0..50u8 {
        for host in [&mut network.client, &mut network.server] {
            let connection = host.conn();
            let max = connection.max_datagram_payload().unwrap();
            assert_eq!(max, 1452 - 16 - 1 - 8 - 4 - 3);
            connection.send_datagram(&vec![round; max], 0).unwrap();
        }
        sent += 1;
        network.run(ms(5));
    }
    for host in [&mut network.client, &mut network.server] {
        let connection = host.conn();
        assert!(!connection.datagrams.has_pending());
        assert!(connection.streams.has_pending(), "the streams are done");
    }
    network.run(ms(20));
    for host in [&mut network.client, &mut network.server] {
        let received = read_all(host);
        assert_eq!(received.len(), sent);
        assert!(received.iter().zip(0..).all(|(data, i)| data[0] == i));
    }
}

/// The datagrams of a batch have one size, which must not hold up a larger one.
#[test]
fn a_batch_ends_before_a_larger_datagram() {
    let mut network = connected();
    let connection = network.client.conn();
    connection.send_datagram(&[1; 700], 1).unwrap();
    connection.send_datagram(&[2; 1000], 1).unwrap();
    let (now, mut out) = (network.now, Vec::new());
    let first = connection.poll_transmit(now, &mut out, 10).unwrap();
    assert_eq!(first.segment_size, None);
    connection.poll_transmit(now, &mut out, 10).unwrap();
    assert!(!connection.datagrams.has_pending());
}

/// A sender that stops a batch because the next datagram is larger has data
/// (RFC 9002 §7.8).
#[test]
fn the_end_of_a_batch_is_no_lack_of_data() {
    let mut network = connected();
    network.run(ms(500));
    let (now, mut out) = (network.now, Vec::new());
    let connection = network.client.conn();
    connection.send_datagram(&[1; 700], 0).unwrap();
    connection.send_datagram(&[2; 1000], 0).unwrap();
    for is_last in [false, false, true] {
        let transmit = connection.poll_transmit(now, &mut out, 10);
        assert_eq!(transmit.is_none(), is_last);
        let congestion = &connection.path.state.congestion;
        assert_eq!(congestion.is_app_limited(), is_last);
    }
}

#[test]
fn priorities_order_datagrams_and_streams() {
    let mut network = connected();
    let connection = network.client.conn();
    let [low, high] = [0; 2].map(|_| connection.open(Dir::Uni).unwrap());
    connection.write(low, &[0; 900]).unwrap();
    connection.write(high, &[0; 900]).unwrap();
    connection.set_priority(high, 2).unwrap();
    connection.send_datagram(&[0; 900], 0).unwrap();
    connection.send_datagram(&[0; 900], 1).unwrap();
    connection.send_datagram(&[0; 900], 3).unwrap();
    let mut order = Vec::new();
    for _ in 0..4 {
        send_one(&mut network);
        let server = network.server.conn();
        let datagrams = core::iter::from_fn(|| server.read_datagram()).count();
        let has_data = [high, low].map(|id| server.read(id, &mut [0; 1000]).is_ok());
        order.push((datagrams, has_data));
    }
    // The rest of a packet goes to what comes next, whatever its priority.
    let expected = [
        (1, [true, false]),
        (1, [true, true]),
        (1, [false, true]),
        (0, [false, true]),
    ];
    assert_eq!(order, expected);
}

#[test]
fn lost_datagrams_are_not_sent_again() {
    let mut network = connected();
    network.client.conn().send_datagram(b"lost", 0).unwrap();
    let mut is_first = true;
    network.run_with(ms(5), &mut |_| !core::mem::take(&mut is_first));
    network.client.conn().send_datagram(b"next", 0).unwrap();
    network.run(ms(2000));
    assert_eq!(read_all(&mut network.server), [b"next"]);
    assert_eq!(network.client.conn().recovery.probes(Space::Data), 0);
}

#[test]
fn a_full_buffer_blocks_until_datagrams_leave() {
    let config = transport(|config| {
        config.datagram_receive_buffer = 1 << 20;
        config.datagram_send_buffer = 5000;
    });
    let mut network = Network::connected(server(config.clone()), client(config));
    let connection = network.client.conn();
    let mut taken = 0;
    while connection.send_datagram(&[0; 1000], 0).is_ok() {
        taken += 1;
    }
    assert_eq!(taken, 4);
    let blocked = Err(SendDatagramError::Blocked);
    assert_eq!(connection.send_datagram(&[0; 1000], 0), blocked);
    network.run(ms(100));
    assert_eq!(count(&network.client, &Event::DatagramsWritable), 1);
    assert_eq!(read_all(&mut network.server).len(), 4);
}

#[test]
fn a_slow_reader_loses_the_oldest() {
    let mut network = Network::connected(server(receiving(4000)), client_config());
    for byte in 0..10 {
        network
            .client
            .conn()
            .send_datagram(&[byte; 900], 0)
            .unwrap();
    }
    network.run(ms(200));
    let received = read_all(&mut network.server);
    let first: Vec<_> = received.iter().map(|data| data[0]).collect();
    assert_eq!(first, [6, 7, 8, 9]);
}

/// A datagram that the path stopped carrying does not hold up anything.
#[test]
fn a_smaller_path_drops_what_does_not_fit() {
    let mut network = connected();
    let connection = network.client.conn();
    let max = connection.max_datagram_payload().unwrap();
    connection.send_datagram(&vec![1; max], 0).unwrap();
    connection.send_datagram(b"small", 0).unwrap();
    connection.path.mtu = Mtu::new(None);
    assert!(connection.max_datagram_payload().unwrap() < max);
    network.run(ms(100));
    assert_eq!(read_all(&mut network.server), [b"small"]);
}

/// The ticket of a connection to a server.
fn ticket(server: ServerConfig) -> Vec<u8> {
    let mut network = Network::connected(server, client_config());
    let session: &dyn core::any::Any = network.client.conn().session();
    let session = session.downcast_ref::<TestSession>().unwrap();
    session.ticket().unwrap().to_vec()
}

fn zero_rtt_server(buffer: usize, accepts: bool) -> ServerConfig {
    let crypto = TestCrypto::new(20);
    let crypto = if accepts {
        crypto.with_zero_rtt()
    } else {
        crypto
    };
    let mut config = ServerConfig::new(Arc::new(crypto), super::crypto(21));
    config.transport = receiving(buffer);
    config
}

fn resume(server: ServerConfig, ticket: &[u8]) -> Network {
    let mut network = Network::new(server);
    network.connect(ClientConfig::new(Arc::new(
        TestCrypto::new(30).with_ticket(ticket),
    )));
    network
}

#[test]
fn zero_rtt_carries_datagrams() {
    let ticket = ticket(zero_rtt_server(1 << 20, true));
    let mut network = resume(zero_rtt_server(1 << 20, true), &ticket);
    let connection = network.client.conn();
    let max = connection.max_datagram_payload().unwrap();
    // A long header, but the server's connection ID has the same length.
    assert_eq!(max, 1200 - 16 - (1 + 4 + 1 + 8 + 1 + 8 + 2 + 4) - 3);
    connection.send_datagram(&vec![7; max], 0).unwrap();
    connection.send_datagram(b"early", 0).unwrap();
    let is_done = &mut |network: &mut Network| !network.server.connections.is_empty();
    let end = network.now + ms(100);
    assert!(network.run_until(end, &mut |_| true, is_done));
    network.run(ms(5));
    // Before the server can have heard more than the first flight.
    let received = read_all(&mut network.server);
    assert_eq!(received, [vec![7; max], b"early".to_vec()]);
    network.run(ms(200));
    assert!(!network.client.events.contains(&Event::ZeroRttRejected));
    assert_eq!(network.client.is_lost(), None);
}

#[test]
fn refused_zero_rtt_takes_the_datagrams_along() {
    let ticket = ticket(zero_rtt_server(1 << 20, true));
    let mut network = Network::new(zero_rtt_server(500, false));
    let crypto = TestCrypto::new(30).with_ticket(&ticket);
    network.connect(ClientConfig {
        transport: transport(|config| config.datagram_send_buffer = 1000),
        ..ClientConfig::new(Arc::new(crypto))
    });
    let connection = network.client.conn();
    let mut taken = 0;
    while connection.send_datagram(&[1; 100], 0).is_ok() {
        taken += 1;
    }
    assert_eq!(taken, 1000 / 132);
    network.run(ms(200));
    assert!(network.client.events.contains(&Event::ZeroRttRejected));
    assert_eq!(count(&network.client, &Event::DatagramsWritable), 1);
    assert_eq!(read_all(&mut network.server), Vec::<Vec<u8>>::new());
    // The limit is the new one, although it is lower.
    let connection = network.client.conn();
    assert_eq!(connection.max_datagram_payload(), Some(497));
    connection.send_datagram(b"again", 0).unwrap();
    network.run(ms(200));
    assert_eq!(read_all(&mut network.server), [b"again"]);
}

/// RFC 9221 §3: a server with a lower limit must refuse 0-RTT.
#[test]
fn a_lower_limit_refuses_zero_rtt() {
    let ticket = ticket(zero_rtt_server(1000, true));
    for (buffer, is_refused) in [(999, true), (1000, false), (2000, false)] {
        let mut network = resume(zero_rtt_server(buffer, true), &ticket);
        network.run(ms(200));
        let events = &network.client.events;
        assert_eq!(events.contains(&Event::ZeroRttRejected), is_refused);
        assert_eq!(network.client.is_lost(), None);
    }
}

/// RFC 9221 §3 and draft-ietf-quic-reliable-stream-reset-11 §3: a client does
/// not go on with a server that accepts 0-RTT but takes an extension back.
#[test]
fn accepted_zero_rtt_must_keep_the_extensions() {
    let raise: [fn(&mut TransportParameters); 3] = [
        |_| {},
        |remembered| remembered.max_datagram_frame_size += 1,
        |remembered| remembered.reset_stream_at = true,
    ];
    for (i, raise) in raise.into_iter().enumerate() {
        let server = || {
            let mut config = zero_rtt_server(1000, true);
            config.transport = transport(|config| {
                config.datagram_receive_buffer = 1000;
                config.reset_stream_at = false;
            });
            config
        };
        let mut network = resume(server(), &ticket(server()));
        let ZeroRtt::Offered(remembered) = &mut network.client.conn().zero_rtt else {
            panic!("no 0-RTT");
        };
        raise(remembered);
        network.run(ms(300));
        let code = network.client.is_lost().map(|lost| match lost {
            ConnectionError::Transport(e) => e.code,
            e => panic!("{e:?}"),
        });
        let expected = (i > 0).then_some(TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(code, expected);
    }
}
