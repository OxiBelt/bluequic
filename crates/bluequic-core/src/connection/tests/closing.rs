//! Ending connections.

use super::*;

fn is_gone(network: &Network) -> bool {
    network.client.endpoint.connection_count() == 0
        && network.server.endpoint.connection_count() == 0
}

#[test]
fn the_application_code_reaches_the_peer() {
    let mut network = Network::connected(server_config(), client_config());
    let now = network.now;
    network
        .client
        .conn()
        .close(now, VarInt::from_u32(7), b"bye");
    network
        .client
        .conn()
        .close(now, VarInt::from_u32(8), b"again");
    assert!(network.client.conn().open(Dir::Bidi).is_none());
    let before = network.sent;
    network.run(ms(50));
    let expected = ConnectionError::ClosedByApplication {
        code: VarInt::from_u32(7),
        reason: b"bye".to_vec(),
    };
    assert_eq!(network.server.is_lost(), Some(&expected));
    assert_eq!(network.client.is_lost(), None);
    assert_eq!(network.sent[0].0, before[0].0 + 1);
    assert_eq!(network.sent[1].0, before[1].0, "a draining side is silent");
    assert_eq!(network.client.connections.len(), 1);
    network.run(ms(500));
    assert!(is_gone(&network));
}

/// RFC 9000 §10.2.3: before the handshake is confirmed the state of the
/// application stays hidden.
#[test]
fn closing_early_hides_the_application() {
    let mut network = Network::new(server_config());
    network.connect(client_config());
    network.run(ms(5));
    let now = network.now;
    network
        .client
        .conn()
        .close(now, VarInt::from_u32(7), b"secret");
    network.run(ms(20));
    let Some(ConnectionError::ClosedByPeer(error)) = network.server.is_lost() else {
        panic!("{:?}", network.server.events);
    };
    assert_eq!(error.code, TransportErrorCode::APPLICATION_ERROR);
    assert_eq!(error.reason, "");

    // A connection that nobody knows of ends at once.
    let mut network = Network::new(server_config());
    network.connect(client_config());
    let now = network.now;
    network.client.conn().close(now, VarInt::from_u32(7), b"");
    network.run(ms(0));
    assert_eq!(network.sent[0].0, 0);
    assert!(is_gone(&network));
}

#[test]
fn a_lost_close_is_repeated_when_the_peer_goes_on() {
    let mut network = Network::connected(server_config(), client_config());
    let id = network.server.conn().open(Dir::Uni).unwrap();
    network.server.send(id, pattern(200_000));
    let now = network.now;
    network.client.conn().close(now, VarInt::from_u32(7), b"");
    let mut lost = 0;
    network.run_with(ms(2000), &mut |packet| {
        let is_first = packet.from == address(CLIENT) && lost == 0;
        lost += usize::from(is_first);
        !is_first
    });
    assert!(matches!(
        network.server.is_lost(),
        Some(ConnectionError::ClosedByApplication { .. })
    ));
    assert!(is_gone(&network));
}

#[test]
fn silence_ends_a_connection() {
    let mut client = client_config();
    client.transport = transport(|config| config.max_idle_timeout = Some(ms(5000)));
    let mut network = Network::connected(server_config(), client.clone());
    network.run(ms(4000));
    assert!(!is_gone(&network));
    network.run(ms(1500));
    assert_eq!(network.client.is_lost(), Some(&ConnectionError::TimedOut));
    assert_eq!(network.server.is_lost(), Some(&ConnectionError::TimedOut));
    assert!(is_gone(&network));

    client.transport = transport(|config| {
        config.max_idle_timeout = Some(ms(5000));
        config.keep_alive_interval = Some(ms(2000));
    });
    let mut network = Network::connected(server_config(), client);
    network.run(ms(60_000));
    assert_eq!(network.client.is_lost(), None);
    assert!(!is_gone(&network));
}

/// RFC 9000 §10.3.
#[test]
fn a_server_that_lost_its_state_resets() {
    let mut network = Network::connected(server_config(), client_config());
    network.server.connections.clear();
    network.server.endpoint = Endpoint::new(
        Arc::new(endpoint_config(2)),
        Some(Arc::new(server_config())),
    );
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100));
    network.run(ms(25));
    assert_eq!(network.client.is_lost(), Some(&ConnectionError::Reset));
    network.run(ms(1000));
    assert_eq!(network.client.endpoint.connection_count(), 0);
}

#[test]
fn a_client_without_connection_ids_recognises_a_reset() {
    let mut client = endpoint_config(1);
    client.connection_id_len = 0;
    let mut network = Network::with(client, endpoint_config(2), Some(server_config()));
    network.connect(client_config());
    network.run(ms(200));
    network.server.connections.clear();
    network.server.endpoint = Endpoint::new(Arc::new(endpoint_config(2)), None);
    let id = network.client.conn().open(Dir::Bidi).unwrap();
    network.client.send(id, pattern(100));
    network.run(ms(25));
    assert_eq!(network.client.is_lost(), Some(&ConnectionError::Reset));
}

#[test]
fn resets_get_shorter_and_end() {
    let mut endpoint = Endpoint::new(Arc::new(endpoint_config(2)), None);
    let mut datagram = vec![0x41; 100];
    let mut out = Vec::new();
    let mut count = 0;
    let (now, from) = (Instant::default(), address(CLIENT));
    let local = LocalAddress::default();
    while let Some(event) = endpoint.handle_datagram(now, from, local, None, &datagram, &mut out) {
        assert!(matches!(event, DatagramEvent::Response(_)));
        assert!(out.len() < datagram.len() && out[0] & 0xc0 == 0x40);
        core::mem::swap(&mut datagram, &mut out);
        count += 1;
    }
    assert!(count < 30);
}
