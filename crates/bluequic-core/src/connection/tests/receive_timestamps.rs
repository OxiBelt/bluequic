//! The Receive Timestamps extension (draft-ietf-quic-receive-ts-04).

use super::hostile::inject;
use super::loss::{Rng, survive};
use super::*;
use crate::TransportErrorCode as Code;
use crate::frame::write_ack_with_timestamps;
use crate::receive_timestamps::{MAX_STORED, ReceiveTimestamp, ReceiveTimestampsConfig};

fn asking(max_per_ack: u32, exponent: u8) -> ClientConfig {
    let mut client = client_config();
    client.transport = transport(|config| {
        config.receive_timestamps = Some(ReceiveTimestampsConfig {
            max_per_ack,
            exponent,
        });
    });
    client
}

/// Sends a stream to the server and returns the timestamps that this gives.
fn upload(network: &mut Network, len: usize) -> Vec<ReceiveTimestamp> {
    let mut reports = Vec::new();
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(len));
    let end = network.now + Duration::from_secs(5);
    network.run_until(end, &mut |_| true, &mut |network| {
        let client = network.client.conn();
        reports.extend(core::iter::from_fn(|| client.poll_receive_timestamp()));
        false
    });
    assert!(network.server.received[&id] == (pattern(len), true));
    assert_eq!(network.client.is_lost(), None);
    assert_eq!(network.server.is_lost(), None);
    reports
}

#[test]
fn a_peer_tells_when_packets_arrived() {
    for exponent in [0, 5, 14] {
        let mut network = Network::connected(server_config(), asking(64, exponent));
        let reports = upload(&mut network, 300_000);
        // Each datagram takes 10 ms on the way, so the difference between the
        // clocks is the same for all packets, but for the precision.
        let offset = |report: &ReceiveTimestamp| {
            let received = Instant::from_origin(Duration::from_secs(1000)) + report.received;
            received - report.sent
        };
        let smallest = reports.iter().map(offset).min().unwrap();
        let largest = reports.iter().map(offset).max().unwrap();
        let precision = Duration::from_micros(1 << exponent);
        assert!(largest - smallest < precision, "{smallest:?} {largest:?}");
        assert!(reports.is_sorted_by_key(|report| report.received));

        let bytes: usize = reports.iter().map(|r| usize::from(r.size)).sum();
        assert!(bytes > 300_000 && bytes < 340_000, "{bytes}");
        let mut numbers: Vec<_> = reports.iter().map(|r| r.packet_number).collect();
        numbers.sort_unstable();
        assert!(numbers.is_sorted_by(|a, b| a < b));
    }
}

#[test]
fn few_timestamps_are_the_newest_ones() {
    let mut network = Network::connected(server_config(), asking(1, 0));
    let some = upload(&mut network, 300_000).len();
    let mut network = Network::connected(server_config(), asking(64, 0));
    let all = upload(&mut network, 300_000).len();
    assert!(some > 20 && some * 3 < all * 2, "{some} {all}");
}

/// The extension is for one direction, and both sides must want it.
#[test]
fn timestamps_come_only_from_peers_that_offer_them() {
    let mut server = server_config();
    server.transport = transport(|config| config.report_receive_timestamps = false);
    let mut network = Network::connected(server, asking(64, 0));
    assert_eq!(upload(&mut network, 100_000), []);

    for client in [client_config(), asking(0, 3)] {
        let mut network = Network::connected(server_config(), client);
        assert_eq!(upload(&mut network, 100_000), []);
    }
}

#[test]
fn timestamps_do_not_cost_more_packets() {
    let sent = |client| {
        let mut network = Network::connected(server_config(), client);
        upload(&mut network, 1_000_000);
        network.sent.map(|(datagrams, _)| datagrams)
    };
    assert_eq!(sent(client_config()), sent(asking(64, 0)));
}

#[test]
fn the_io_layer_can_know_better_when_a_datagram_arrived() {
    let mut network = Network::connected(server_config(), asking(64, 0));
    // Two packets: the time of the first one is known, that of the second one
    // cannot be right.
    let start = network.now;
    for at in [start - ms(3), start + ms(50)] {
        let client = network.client.conn();
        let id = client.open(Dir::Uni).unwrap();
        client.write(id, b"data").unwrap();
        let mut data = Vec::new();
        client.poll_transmit(start, &mut data, 1).unwrap();
        let (from, now) = (network.client_address, network.now);
        let endpoint = &mut network.server.endpoint;
        let local = LocalAddress::default();
        let mut out = Vec::new();
        let event = endpoint.handle_datagram(now, from, local, None, &data, &mut out);
        let Some(DatagramEvent::Connection(_, mut event)) = event else {
            panic!("{event:?}");
        };
        event.set_received_at(at);
        network.server.conn().handle_event(now, event);
    }
    network.run(ms(100));
    let client = network.client.conn();
    let mut reports = core::iter::from_fn(|| client.poll_receive_timestamp());
    let reports: Vec<_> = reports.by_ref().collect();
    let [.., first, second] = &reports[..] else {
        panic!("{reports:?}");
    };
    assert_eq!((first.sent, second.sent), (start, start));
    assert_eq!(second.received - first.received, ms(3));
}

/// The error with which a client closes the connection when an ACK frame has
/// timestamps for the packets with these numbers.
fn error_for(client: ClientConfig, times: &[(u64, u64)]) -> Option<Code> {
    let mut network = Network::connected(server_config(), client);
    let mut payload = Vec::new();
    let ranges = core::iter::once(0..=0);
    write_ack_with_timestamps(
        &mut payload,
        None,
        1000,
        ranges,
        0,
        None,
        times.iter().copied(),
    );
    if times.is_empty() {
        payload = vec![0x83, 0x17, 0x83, 0x07, 0, 0, 0, 0, 0];
    }
    inject(&mut network, false, EncryptionLevel::OneRtt, &payload);
    if matches!(network.client.conn().state, State::Active) {
        return None;
    }
    network.run(ms(1));
    let Some(ConnectionError::Transport(error)) = network.client.is_lost() else {
        panic!("{:?}", network.client.events);
    };
    assert_eq!(error.frame_type, Some(0x0317_8307));
    Some(error.code)
}

#[test]
fn unwanted_timestamps_close_the_connection() {
    assert_eq!(error_for(asking(1, 0), &[(0, 5)]), None);
    assert_eq!(error_for(asking(1, 0), &[]), None);
    // Who asks for none gets no such frame, not even an empty one.
    for client in [client_config(), asking(0, 0)] {
        let error = error_for(client.clone(), &[]);
        assert_eq!(error, Some(Code::PROTOCOL_VIOLATION));
        let error = error_for(client, &[(0, 5)]);
        assert_eq!(error, Some(Code::PROTOCOL_VIOLATION));
    }
    let error = error_for(asking(64, 1), &[(0, 1 << 61)]);
    assert_eq!(error, Some(Code::FRAME_ENCODING_ERROR));
}

/// An application that does not ask for them does not make them pile up.
#[test]
fn timestamps_that_nobody_reads_are_bounded() {
    let mut network = Network::connected(server_config(), asking(64, 0));
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(3_000_000));
    network.run(Duration::from_secs(10));
    let client = network.client.conn();
    let reports = core::iter::from_fn(|| client.poll_receive_timestamp());
    assert_eq!(reports.count(), MAX_STORED);
}

/// Out of order, the timestamps still fit to the packets.
#[test]
fn timestamps_show_the_delay_of_each_packet() {
    let mut network = Network::connected(server_config(), asking(64, 0));
    let mut rng = Rng::new(7);
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(300_000));
    // What the network did, by the time a packet was sent.
    let mut delays = Vec::new();
    let mut reports = Vec::new();
    let start = network.now;
    let end = start + Duration::from_secs(5);
    let mut fate = |packet: &mut network::Packet| {
        if packet.to == address(SERVER) {
            let sent = packet.arrives - ms(10);
            packet.arrives += Duration::from_micros(rng.below(6000));
            delays.push((sent, packet.arrives));
        }
        true
    };
    network.run_until(end, &mut fate, &mut |network| {
        let client = network.client.conn();
        reports.extend(core::iter::from_fn(|| client.poll_receive_timestamp()));
        false
    });
    // Those from the handshake went without `fate`.
    reports.retain(|report| report.sent >= start);
    assert!(reports.len() > 200);
    // Timestamps are one unit later, so that they are after the basis, and
    // without nanoseconds.
    let unit = Duration::from_micros(1);
    let basis = network.server.conn().timestamp_basis - unit;
    for report in reports {
        let mut sent = delays.iter().filter(|(sent, _)| *sent == report.sent);
        let time = basis + report.received;
        assert!(sent.any(|(_, arrives)| (time..time + unit).contains(arrives)));
    }
}

#[test]
fn data_arrives_over_a_bad_network_with_timestamps() {
    for seed in 300..340 {
        let mut server = server_config();
        let client = {
            let mut client = client_config();
            client.transport = transport(|config| {
                config.receive_timestamps = Some(ReceiveTimestampsConfig {
                    max_per_ack: 1 << (seed % 12),
                    exponent: seed as u8 % 21,
                });
                #[cfg(feature = "ack-frequency")]
                {
                    config.ack_frequency = Some(crate::AckFrequencyConfig::default());
                }
            });
            client
        };
        server.transport = client.transport.clone();
        survive(seed, server, client, false);
    }
}
