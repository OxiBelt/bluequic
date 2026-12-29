//! Connection IDs from a generator, and replacing them.

use alloc::boxed::Box;

use super::*;
use crate::cid_generator::ConnectionIdGenerator;
use crate::crypto::{CryptoError, RandomSource};
use crate::endpoint::WrongConnectionIdLength;

/// Connection IDs of 8 bytes that start with `tag`.
struct Tagged {
    tag: u8,
    len: usize,
    count: u8,
    has_spares: bool,
}

impl Tagged {
    fn new(tag: u8) -> Self {
        Self {
            tag,
            len: 8,
            count: 0,
            has_spares: true,
        }
    }
}

impl ConnectionIdGenerator for Tagged {
    fn connection_id_len(&self) -> usize {
        self.len
    }

    fn generate(&mut self, _: &dyn RandomSource) -> Result<ConnectionId, CryptoError> {
        self.count += 1;
        let mut id = [self.tag; 8];
        // Every one comes twice.
        id[1] = self.count / 2;
        ConnectionId::new(&id).map_err(|_| CryptoError::NotReady)
    }

    fn has_spares(&self) -> bool {
        self.has_spares
    }

    fn remaining(&self) -> Option<u64> {
        Some(200 - u64::from(self.count))
    }
}

/// The first bytes of the connection IDs that the client has.
fn client_tags(network: &mut Network) -> Vec<u8> {
    let ids = &network.client.conn().remote_ids;
    let mut tags: Vec<_> = ids.known().map(|(_, id, _)| id.as_slice()[0]).collect();
    tags.sort_unstable();
    tags
}

fn tagged_network(generator: Tagged) -> Network {
    let mut network = Network::new(server_config());
    let endpoint = &mut network.server.endpoint;
    endpoint
        .set_connection_ids(Some(Box::new(generator)))
        .unwrap();
    network.connect(client_config());
    network.run(ms(200));
    network
}

fn renew(network: &mut Network, generator: Tagged) {
    let endpoint = &mut network.server.endpoint;
    endpoint
        .set_connection_ids(Some(Box::new(generator)))
        .unwrap();
    let handle = *network.server.connections.keys().next().unwrap();
    let event = endpoint.renew_ids(handle).unwrap();
    let now = network.now;
    network.server.conn().handle_event(now, event);
}

#[test]
fn a_generator_chooses_all_ids() {
    let mut network = tagged_network(Tagged::new(0xa1));
    assert_eq!(client_tags(&mut network), [0xa1; ACTIVE_ID_LIMIT]);
    let endpoint = &network.server.endpoint;
    assert_eq!(endpoint.remaining_connection_ids(), Some(200 - 8));
    assert_eq!(network.client.endpoint.remaining_connection_ids(), None);
}

#[test]
fn a_generator_must_keep_the_length() {
    let mut network = tagged_network(Tagged::new(0xa1));
    let longer = Tagged {
        len: 9,
        ..Tagged::new(0)
    };
    let error = WrongConnectionIdLength {
        expected: 8,
        actual: 9,
    };
    let endpoint = &mut network.server.endpoint;
    assert_eq!(
        endpoint.set_connection_ids(Some(Box::new(longer))),
        Err(error)
    );
}

#[test]
fn renewed_ids_replace_all_others_on_every_path() {
    let mut network = tagged_network(Tagged::new(0xa1));
    let (_, old, _) = network.client.conn().remote_ids.known().next().unwrap();
    renew(&mut network, Tagged::new(0xb2));
    // The first frames come last, and some twice.
    let mut held = 0;
    network.run_with(ms(500), &mut |packet| {
        held += 1;
        if held % 2 == 1 {
            packet.arrives += ms(15);
        }
        true
    });
    assert_eq!(client_tags(&mut network), [0xb2; ACTIVE_ID_LIMIT]);
    let server = network.server.conn();
    assert_eq!(server.local_ids.wanted(), 0);

    // Old ones lead nowhere, and the connection works as before.
    let mut packet = alloc::vec![0x40; 100];
    packet[1..9].copy_from_slice(old.as_slice());
    let (now, client) = (network.now, address(CLIENT));
    let endpoint = &mut network.server.endpoint;
    let local = LocalAddress::default();
    let event = endpoint.handle_datagram(now, client, local, None, &packet, &mut Vec::new());
    assert!(!matches!(event, Some(DatagramEvent::Connection(..))));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(20_000));
    network.run(ms(300));
    assert_eq!(network.server.received[&id], (pattern(20_000), true));
    let now = network.now;
    network.client_address = address("192.0.2.1:50001");
    assert!(network.client.conn().change_local_address(now, SocketId(0)));
    network.run(ms(300));
    assert!(network.server.conn().path.is_validated);
    assert_eq!(client_tags(&mut network), [0xb2; ACTIVE_ID_LIMIT]);
}

#[test]
fn a_renewal_waits_for_the_one_before() {
    let mut network = tagged_network(Tagged::new(0xa1));
    for tag in [0xb2, 0xc3, 0xd4] {
        renew(&mut network, Tagged::new(tag));
    }
    let server = network.server.conn();
    assert_eq!(server.local_ids.wanted(), ACTIVE_ID_LIMIT);
    network.run(ms(500));
    assert_eq!(client_tags(&mut network), [0xd4; ACTIVE_ID_LIMIT]);
    assert_eq!(network.client.is_lost(), None);
}

#[test]
fn without_spares_a_client_has_one_id_at_a_time() {
    let single = |tag| Tagged {
        has_spares: false,
        ..Tagged::new(tag)
    };
    let mut network = tagged_network(single(0xa1));
    assert_eq!(client_tags(&mut network), [0xa1]);
    let client = network.client.conn();
    assert!(client.peer.disable_active_migration);
    let now = network.now;
    assert!(!network.client.conn().change_local_address(now, SocketId(0)));
    for tag in [0xb2, 0xc3] {
        renew(&mut network, single(tag));
        network.run(ms(200));
        assert_eq!(client_tags(&mut network), [tag]);
    }
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(3000));
    network.run(ms(200));
    assert_eq!(network.server.received[&id], (pattern(3000), true));
}

#[test]
fn an_endpoint_without_ids_has_none_to_renew() {
    let mut client = endpoint_config(1);
    client.connection_id_len = 0;
    let mut network = Network::with(client, endpoint_config(2), Some(server_config()));
    let handle = network.connect(client_config());
    network.run(ms(200));
    assert!(network.client.endpoint.renew_ids(handle).is_none());
    let empty = Tagged {
        len: 0,
        ..Tagged::new(0)
    };
    let endpoint = &mut network.client.endpoint;
    assert!(endpoint.set_connection_ids(Some(Box::new(empty))).is_err());
}

#[test]
fn a_busy_socket_sends_nothing() {
    let mut network = Network::connected(server_config(), client_config());
    let now = network.now;
    let client = network.client.conn();
    let id = client.open(Dir::Uni).unwrap();
    client.write(id, b"data").unwrap();
    let mut out = Vec::new();
    assert_eq!(client.poll_transmit_with(now, &mut out, |_| 0), None);
    let transmit = client.poll_transmit_with(now, &mut out, |socket| {
        assert_eq!(socket, SocketId(0));
        1
    });
    assert!(transmit.is_some());
}

#[test]
fn a_connection_with_one_path_shows_it() {
    let mut network = Network::connected(server_config(), client_config());
    let now = network.now;
    let client = network.client.conn();
    let paths: Vec<_> = client.paths().collect();
    assert_eq!(paths.len(), 1);
    assert_eq!(
        (paths[0].id, paths[0].remote),
        (PathId::INITIAL, address(SERVER))
    );
    let result = client.open_path(now, LocalAddress::default(), address(SERVER));
    assert_eq!(result, Err(OpenPathError::NotNegotiated));
    let code = TransportErrorCode::NO_ERROR;
    assert_eq!(
        client.abandon_path(now, PathId::INITIAL, code),
        Err(PathError::NotNegotiated)
    );
}

/// Servers get their first configuration while connections exist.
#[cfg(feature = "quic-lb")]
#[test]
fn a_load_balancer_finds_the_server_of_every_packet() {
    use crate::quic_lb::tests::Toy;

    check_load_balancing(None);
    check_load_balancing(Some(Arc::new(Toy)));
}

#[cfg(feature = "quic-lb")]
fn check_load_balancing(key: Option<Arc<dyn crate::quic_lb::BlockCipher>>) {
    use crate::quic_lb::{Config, ConfigId, Decoder, Generator, ServerId};

    let server_id = ServerId::new(b"srv").unwrap();
    let config = Config::new(ConfigId::new(2).unwrap(), 3, 4, key).unwrap();
    let mut decoder = Decoder::new();
    decoder.insert(config.clone());
    let mut network = Network::new(server_config());
    let endpoint = &mut network.server.endpoint;
    let generator = Generator::unroutable(8).unwrap();
    endpoint
        .set_connection_ids(Some(Box::new(generator)))
        .unwrap();
    network.connect(client_config());
    network.run(ms(200));

    let endpoint = &mut network.server.endpoint;
    let generator = Generator::new(config, server_id, 8, &*crypto(9)).unwrap();
    endpoint
        .set_connection_ids(Some(Box::new(generator)))
        .unwrap();
    let handle = *network.server.connections.keys().next().unwrap();
    let event = endpoint.renew_ids(handle).unwrap();
    let now = network.now;
    network.server.conn().handle_event(now, event);
    network.run(ms(200));
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(20_000));
    let mut count = 0;
    network.run_with(ms(300), &mut |packet| {
        if packet.to == address(SERVER) {
            assert_eq!(decoder.server_id(&packet.data[1..]), Ok(server_id));
            count += 1;
        }
        true
    });
    assert!(count > 10);
    assert_eq!(network.server.received[&id], (pattern(20_000), true));
}
