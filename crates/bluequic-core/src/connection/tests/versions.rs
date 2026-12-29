//! Versions of QUIC (RFC 9368, RFC 9369).

use super::*;
use crate::config::ServerVersions;
use crate::crypto::CryptoError;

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

/// The versions in the long headers of a datagram.
fn versions_in(mut datagram: &[u8]) -> Vec<Version> {
    use crate::packet::{Packet, PacketKind};
    let mut versions = Vec::new();
    while let Ok(packet) = Packet::parse(datagram, 8) {
        if let PacketKind::Long { version, .. } | PacketKind::Retry { version, .. } = packet.kind {
            versions.push(version);
        }
        datagram = &datagram[packet.len..];
    }
    versions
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
