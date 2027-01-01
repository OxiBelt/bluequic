//! The ACK Frequency extension (draft-ietf-quic-ack-frequency-14).

use super::hostile::inject;
use super::loss::{Rng, survive};
use super::*;
use crate::TransportErrorCode as Code;
use crate::ack_frequency::AckFrequencyConfig;
use crate::frame::{AckFrequency, Frame};
use crate::recovery::PACKET_THRESHOLD;

fn asking(threshold: u32, max_ack_delay: Option<Duration>) -> ClientConfig {
    let mut client = client_config();
    client.transport = transport(|config| {
        config.ack_frequency = Some(AckFrequencyConfig {
            ack_eliciting_threshold: threshold,
            max_ack_delay,
        });
    });
    client
}

fn without_offer() -> ServerConfig {
    let mut server = server_config();
    server.transport = transport(|config| config.min_ack_delay = None);
    server
}

/// Sends a stream to the server and returns how many datagrams that sent.
fn upload(network: &mut Network, len: usize) -> usize {
    let before = network.sent[1].0;
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(len));
    network.run(Duration::from_secs(5));
    assert!(network.server.received[&id] == (pattern(len), true));
    network.sent[1].0 - before
}

#[test]
fn a_peer_acknowledges_as_often_as_asked() {
    let mut network = Network::connected(server_config(), client_config());
    let usual = upload(&mut network, 1_000_000);
    let usual_again = upload(&mut network, 1_000_000);
    let mut network = Network::connected(server_config(), asking(20, None));
    let asked = upload(&mut network, 1_000_000);
    assert!(asked * 2 < usual, "{asked} {usual}");
    // The delay is limited by the round-trip time of 20 ms, not by the 25 ms
    // that the server declared.
    let delay = network.client.conn().peer_max_ack_delay();
    assert!(delay >= ms(19) && delay < ms(25), "{delay:?}");

    // Back to the beginning.
    network.client.conn().path.state.packet_threshold = 9;
    network.client.conn().set_ack_frequency(None);
    let threshold = network.client.conn().path.state.packet_threshold;
    assert_eq!(threshold, PACKET_THRESHOLD);
    let again = upload(&mut network, 1_000_000);
    let differs = again.abs_diff(usual_again) * 5 > usual_again;
    assert!(!differs, "{again} {usual_again}");
    let policy = network.server.conn().ack_frequency.policy.unwrap();
    assert_eq!((policy.threshold, policy.reordering), (1, 1));
    assert_eq!(network.client.conn().peer_max_ack_delay(), ms(25));
    assert_eq!(network.client.is_lost(), None);
}

#[test]
fn a_peer_that_did_not_offer_it_is_not_asked() {
    let mut network = Network::connected(without_offer(), asking(20, None));
    let usual = upload(&mut network, 300_000);
    assert!(usual > 30, "{usual}");
    let client = network.client.conn();
    assert!(!client.request_immediate_ack());
    assert!(!client.ack_frequency.has_asked());
    // The offer is for one direction only.
    assert!(network.server.conn().request_immediate_ack());
}

#[test]
fn an_immediate_acknowledgment_does_not_wait() {
    for (immediate, expected) in [(false, ms(45)), (true, ms(20))] {
        let mut network = Network::connected(server_config(), client_config());
        network.run(Duration::from_secs(1));
        let client = network.client.conn();
        if immediate {
            assert!(client.request_immediate_ack());
        } else {
            client.ping();
        }
        let start = network.now;
        let is_acknowledged = network.run_until(start + ms(100), &mut |_| true, &mut |network| {
            let client = network.client.conn();
            let is_sent = client.sent_since_active || network.now > start;
            is_sent && network.client.conn().path.state.congestion.in_flight() == 0
        });
        assert!(is_acknowledged);
        assert_eq!(network.now - start, expected, "{immediate}");
    }
}

/// §7: the client waits for longer than usual before it sends probes, and
/// these do not have to wait again.
#[test]
fn probes_are_acknowledged_at_once() {
    let mut network = Network::new(server_config());
    network.latency = ms(100);
    network.connect(asking(100, Some(Duration::from_secs(1))));
    network.run(Duration::from_secs(2));
    // Two transfers, because the first request leaves before the round-trip time
    // is known well.
    upload(&mut network, 100_000);
    let delay = network.client.conn().peer_max_ack_delay();
    assert!(delay >= ms(190) && delay <= ms(260), "{delay:?}");
    let pto = network.client.conn().pto();
    assert!(pto > delay + ms(190), "{pto:?}");

    // The only packet is lost, so a probe repeats it.
    let id = network.client.conn().open(Dir::Uni).unwrap();
    network.client.send(id, pattern(100));
    let start = network.now;
    let mut index = 0;
    let end = start + Duration::from_secs(5);
    let is_done = network.run_until(
        end,
        &mut |_| {
            index += 1;
            index > 1
        },
        &mut |network| {
            let finished = Event::Stream(StreamEvent::Finished { id });
            network.client.events.contains(&finished)
        },
    );
    assert!(is_done);
    // Without the frame, it would be longer by the delay.
    assert!(network.now - start <= pto + ms(201), "{:?}", network.now);
}

/// The error with which a server closes a connection that brings a frame.
fn error_for(server: ServerConfig, frame: &Frame<'_>) -> Option<Code> {
    let mut network = Network::connected(server, client_config());
    let mut payload = Vec::new();
    frame.write(&mut payload);
    inject(&mut network, true, EncryptionLevel::OneRtt, &payload);
    match network.server.conn().state {
        State::Active => None,
        _ => {
            network.run(ms(1));
            let Some(ConnectionError::Transport(error)) = network.server.is_lost() else {
                panic!("{:?}", network.server.events);
            };
            Some(error.code)
        }
    }
}

#[test]
fn invalid_requests_close_the_connection() {
    let request = |max_ack_delay| {
        Frame::AckFrequency(AckFrequency {
            sequence: 0,
            threshold: 5,
            max_ack_delay,
            reordering: 3,
        })
    };
    assert_eq!(error_for(server_config(), &request(1000)), None);
    assert_eq!(error_for(server_config(), &Frame::ImmediateAck), None);
    // Below what the server declared, and 2^14 ms.
    for delay in [0, 999, 16_384_000] {
        let error = error_for(server_config(), &request(delay));
        assert_eq!(error, Some(Code::PROTOCOL_VIOLATION), "{delay}");
    }
    for frame in [request(1000), Frame::ImmediateAck] {
        let error = error_for(without_offer(), &frame);
        assert_eq!(error, Some(Code::FRAME_ENCODING_ERROR));
    }
}

/// §8.4: the client wants to know soon whether it works, and asks again.
#[test]
fn a_client_that_moves_asks_again() {
    let mut network = Network::connected(server_config(), asking(20, None));
    upload(&mut network, 100_000);
    let policy = |network: &mut Network| network.server.conn().ack_frequency.policy;
    network.server.conn().ack_frequency.policy = None;
    // Nothing changed, so there is no reason to ask.
    upload(&mut network, 10_000);
    assert_eq!(policy(&mut network), None);
    network.client_address = address("192.0.2.1:50001");
    let now = network.now;
    assert!(network.client.conn().change_local_address(now, SocketId(0)));
    network.run(ms(100));
    assert!(policy(&mut network).is_some());
    assert!(!network.client.conn().ack_frequency.wants_immediate);
}

/// §9: once it is known that a path reorders, that is no sign of congestion.
#[test]
fn loss_detection_gets_used_to_reordering() {
    let mut results = Vec::new();
    for client in [client_config(), asking(10, None)] {
        let mut network = Network::connected(server_config(), client);
        let mut rng = Rng::new(3);
        let id = network.client.conn().open(Dir::Uni).unwrap();
        network.client.send(id, pattern(1_000_000));
        let mut fate = |packet: &mut network::Packet| {
            if packet.to == address(SERVER) {
                // Up to a fifth of the round trip.
                packet.arrives += Duration::from_micros(rng.below(4000));
            }
            true
        };
        let start = network.now;
        network.run_until(start + Duration::from_secs(60), &mut fate, &mut |network| {
            let finished = Event::Stream(StreamEvent::Finished { id });
            network.client.events.contains(&finished)
        });
        assert!(network.server.received[&id] == (pattern(1_000_000), true));
        let threshold = network.client.conn().path.state.packet_threshold;
        results.push((threshold, network.now - start));
    }
    let [(usual, slow), (adapted, fast)] = results[..] else {
        panic!("{results:?}");
    };
    assert_eq!(usual, PACKET_THRESHOLD);
    assert!(adapted > PACKET_THRESHOLD, "{results:?}");
    assert!(fast * 2 < slow, "{results:?}");
}

/// A peer that was asked to put up with reordering reports a late packet only
/// with its next delayed acknowledgment, also before it is known that the path
/// reorders.
#[test]
fn a_late_report_is_no_loss() {
    for client in [client_config(), asking(10, None)] {
        let mut network = Network::connected(server_config(), client);
        let mut rng = Rng::new(5);
        for _ in 0..200 {
            // Two packets, which often change places.
            let now = network.now;
            let id = network.client.conn().open(Dir::Uni).unwrap();
            network.client.send(id, pattern(2500));
            let mut fate = |packet: &mut network::Packet| {
                if packet.to == address(SERVER) {
                    packet.arrives += Duration::from_micros(rng.below(3000));
                }
                true
            };
            network.run_until(now + ms(60), &mut fate, &mut |_| false);
        }
        let client = network.client.conn();
        assert_eq!(client.path_stats().lost_packets, 0);
    }
}

#[test]
fn data_arrives_over_a_bad_network_with_rare_acknowledgments() {
    for seed in 200..240 {
        let mut server = server_config();
        let client = asking(1 + seed as u32 % 50, Some(ms(5 * (seed % 40))));
        server.transport = client.transport.clone();
        survive(seed, server, client, false);
    }
}
