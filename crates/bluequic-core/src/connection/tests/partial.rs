//! Stream resets with partial delivery
//! (draft-ietf-quic-reliable-stream-reset).

use super::handshake::zero_rtt_configs;
use super::*;
use crate::ResetAtError;

const CODE: VarInt = VarInt::from_u32(9);

fn refusing() -> Arc<TransportConfig> {
    transport(|config| config.reset_stream_at = false)
}

/// What the server reads from a stream, and how that ends.
fn read(network: &mut Network, id: StreamId) -> (usize, ReadError) {
    let received = network.server.received[&id].0.clone();
    assert_eq!(received, pattern(received.len()));
    let end = network.server.conn().read(id, &mut [0; 10]).unwrap_err();
    (received.len(), end)
}

#[test]
fn a_part_of_a_stream_survives_its_reset() {
    let mut network = Network::connected(server_config(), client_config());
    let connection = network.client.conn();
    assert!(connection.supports_reset_at());
    let id = connection.open(Dir::Bidi).unwrap();
    assert_eq!(connection.write(id, &pattern(100_000)), Ok(100_000));
    connection.reset_at(id, CODE, 50_000).unwrap();
    let mut number = 0;
    network.run_with(ms(3000), &mut |_| {
        number += 1;
        number % 5 != 0
    });
    // The host of the test read up to the reset, which ended the stream.
    assert_eq!(read(&mut network, id), (50_000, ReadError::Closed));
    let finished = Event::Stream(StreamEvent::Finished { id });
    assert!(network.client.events.contains(&finished));
}

#[test]
fn a_peer_without_support_gets_no_partial_reset() {
    let mut server = server_config();
    server.transport = refusing();
    let mut network = Network::connected(server, client_config());
    // Each direction is for itself.
    assert!(network.server.conn().supports_reset_at());
    let connection = network.client.conn();
    assert!(!connection.supports_reset_at());
    let id = connection.open(Dir::Bidi).unwrap();
    let result = connection.reset_at(id, CODE, 0);
    assert_eq!(result, Err(ResetAtError::Unsupported));
}

/// §3: both sides remember the support for 0-RTT.
#[test]
fn zero_rtt_uses_what_the_ticket_says() {
    let (server, client, _) = zero_rtt_configs();
    for supports in [true, false] {
        let mut server = server.clone();
        if !supports {
            server.transport = refusing();
        }
        let mut network = Network::new(server);
        network.connect(client.clone());
        let connection = network.client.conn();
        let id = connection.open(Dir::Bidi).unwrap();
        connection.write(id, &pattern(500)).unwrap();
        connection.reset_at(id, CODE, 200).unwrap();
        network.run(ms(10));
        if supports {
            assert_eq!(read(&mut network, id), (200, ReadError::Closed));
        }
        network.run(ms(200));
        let is_rejected = network.client.events.contains(&Event::ZeroRttRejected);
        assert_eq!(is_rejected, !supports);
        assert_eq!(network.client.conn().supports_reset_at(), supports);
        assert_eq!(network.client.is_lost(), None);
    }
}
