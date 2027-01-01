//! The extensions together, and with each way to the version of QUIC.

use core::num::NonZeroU32;

use super::loss::Rng;
use super::*;
use crate::ack_frequency::AckFrequencyConfig;
use crate::config::ServerVersions;
use crate::receive_timestamps::ReceiveTimestampsConfig;

/// The address of the client's second socket.
const SECOND: &str = "203.0.113.7:40000";

const V1: Version = Version::V1;
const V2: Version = Version::V2;

fn everything(config: &mut TransportConfig) {
    config.datagram_receive_buffer = 1 << 20;
    config.max_paths = NonZeroU32::new(4);
    config.extended_key_update_spacing = Duration::ZERO;
    config.receive_timestamps = Some(ReceiveTimestampsConfig {
        max_per_ack: 64,
        exponent: 3,
    });
}

/// A client that starts in version 1 and prefers version 2 if the server has
/// no version 1.
fn connect(of_server: &[Version], decision: Decision) -> Network {
    let crypto = |seed| Arc::new(TestCrypto::new(seed).with_extended_key_update());
    let mut server = ServerConfig::new(crypto(20), super::crypto(21));
    server.versions = ServerVersions::new(of_server);
    server.transport = transport(everything);
    let mut network = Network::new(server);
    network.server.decision = decision;
    let mut client = ClientConfig::new(crypto(30));
    client.versions = vec![V1, V2];
    client.transport = transport(everything);
    network.connect(client);
    network.client_sockets = vec![address(SECOND)];
    // Before the client hears from the server, and maybe starts again.
    let config = AckFrequencyConfig {
        ack_eliciting_threshold: 20,
        max_ack_delay: None,
    };
    network.client.conn().set_ack_frequency(Some(config));
    network
}

/// Uses each extension once in both directions, and then a second path.
fn exchange(network: &mut Network, version: Version) {
    let (now, remote) = (network.now, address(SERVER));
    let socket = LocalAddress {
        socket: SocketId(1),
        ip: None,
    };
    let path = network.client.conn().open_path(now, socket, remote);
    let path = path.unwrap();
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(300_000));
    for host in [&mut network.client, &mut network.server] {
        host.conn().send_datagram(b"datagram", 0).unwrap();
    }
    let reset = network.client.conn().open(Dir::Uni).unwrap();
    let client = network.client.conn();
    assert_eq!(client.write(reset, &pattern(100)), Ok(100));
    client.reset_at(reset, VarInt::from_u32(1), 50).unwrap();
    let now = network.now;
    assert!(network.server.conn().update_keys(now));
    network.run(Duration::from_secs(20));

    assert_eq!(network.server.received[&id], (pattern(300_000), true));
    let (start, _) = &network.server.received[&reset];
    assert!(start.len() >= 50 && *start == pattern(start.len()));
    for host in [&mut network.client, &mut network.server] {
        assert_eq!(host.is_lost(), None);
        let connection = host.conn();
        assert_eq!(connection.version(), version);
        assert_eq!(connection.key_generation(), 1);
        let mut paths = connection.paths();
        assert!(paths.any(|info| info.id == path && info.is_validated));
        drop(paths);
        assert!(connection.poll_receive_timestamp().is_some());
    }
    assert!(network.client.conn().ack_frequency.has_asked());
    assert!(network.server.conn().ack_frequency.policy.is_some());
}

#[test]
fn every_extension_works_in_the_version_agreed_on() {
    let ways = [(&[V1][..], V1), (&[V2, V1], V2), (&[V2], V2)];
    for (of_server, version) in ways {
        for decision in [Decision::Accept, Decision::Retry] {
            let mut network = connect(of_server, decision);
            network.run(ms(200));
            exchange(&mut network, version);
            for host in [&mut network.client, &mut network.server] {
                let received = host.conn().read_datagram();
                assert_eq!(received.as_deref(), Some(&b"datagram"[..]));
            }
        }
    }
}

#[test]
fn every_extension_survives_losses_in_the_version_agreed_on() {
    let ways = [(&[V2, V1][..], V2), (&[V2], V2)];
    for (of_server, version) in ways {
        for seed in 0..40 {
            let mut network = connect(of_server, Decision::Accept);
            let mut rng = Rng::new(seed);
            let mut fate = |packet: &mut network::Packet| {
                packet.arrives += Duration::from_micros(rng.below(8000));
                rng.below(100) >= 20
            };
            network.run_with(Duration::from_secs(5), &mut fate);
            exchange(&mut network, version);
        }
    }
}
