//! Extended Key Update between connections.

use super::*;

fn connected(client_asks: bool) -> Pair {
    let provider = native::default_provider();
    let (client, server) = extended_configs(&provider, client_asks, true);
    let mut pair = Pair::new(server);
    pair.connect(&client, "localhost");
    pair.run(Duration::from_millis(200));
    pair
}

/// The generations that a side told the application of.
fn generations(host: &Host) -> Vec<u64> {
    let generation = |event: &Event| match event {
        Event::KeysUpdated { generation } => Some(*generation),
        _ => None,
    };
    host.events.iter().filter_map(generation).collect()
}

fn export(host: &mut Host, generation: u64) -> Result<[u8; 32], CryptoError> {
    let mut out = [0; 32];
    let session = host.conn().session();
    session.export_generation_keying_material(generation, &mut out, b"label", None)?;
    Ok(out)
}

#[test]
fn keys_change_while_data_flows() {
    let mut pair = connected(true);
    assert!(pair.client().uses_extended_key_update());
    assert!(pair.server.conn().uses_extended_key_update());
    let data: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
    for generation in 1..=6 {
        // Both ask in every third round.
        let now = pair.now;
        if generation % 3 != 1 {
            assert!(pair.client().update_keys(now));
        }
        if generation % 3 != 2 {
            assert!(pair.server.conn().update_keys(now));
        }
        pair.server.received.clear();
        write(pair.client(), &data);
        pair.run(Duration::from_secs(2));
        assert!(pair.server.received == data);
        let all: Vec<u64> = (1..=generation).collect();
        for host in [&mut pair.client, &mut pair.server] {
            assert_eq!(generations(host), all);
            assert_eq!(host.conn().key_generation(), generation);
        }
        for generation in [generation - 1, generation] {
            let exported = export(&mut pair.client, generation).unwrap();
            assert_eq!(export(&mut pair.server, generation), Ok(exported));
        }
        pair.client().discard_exporter(generation - 1);
        let discarded = export(&mut pair.client, generation - 1);
        assert_eq!(discarded, Err(CryptoError::NotReady));
    }
}

/// The peer may ask again in the first packet under the new keys, which also
/// completes the exchange that brought them.
#[test]
fn a_request_may_come_with_the_first_use_of_the_new_keys() {
    let mut pair = connected(true);
    let now = pair.now;
    assert!(pair.server.conn().update_keys(now));
    // The request, the response, and the first packet under the new keys.
    pair.run(Duration::from_millis(29));
    assert_eq!(pair.client().key_generation(), 0);
    pair.now += Duration::from_millis(1);
    for packet in core::mem::take(&mut pair.in_flight) {
        assert!(packet.arrives == pair.now && !packet.from_client);
        pair.deliver(packet);
    }
    let now = pair.now;
    let client = pair.client();
    assert_eq!(client.key_generation(), 1);
    client.session_mut().start_extended_key_update().unwrap();
    client.resume_handshake(now);
    // The client's transport does not know of its request. So it holds the
    // response back for a second, as if that were another request.
    pair.run(Duration::from_secs(2));
    for host in [&mut pair.client, &mut pair.server] {
        assert_eq!(generations(host), [1, 2]);
        assert_eq!(host.conn().key_generation(), 2);
    }
}

/// All paths change their keys together (RFC 10069 §2.4).
#[test]
fn keys_change_on_several_paths() {
    let provider = native::default_provider();
    let (client, server) = extended_configs(&provider, true, true);
    let mut pair = Pair::with_transport(server, with_paths(2));
    pair.connect(&client, "localhost");
    pair.run(Duration::from_millis(200));
    assert!(pair.client().uses_extended_key_update());
    use_second_path(&mut pair);
    for host in [&mut pair.client, &mut pair.server] {
        assert_eq!(generations(host), [1]);
        assert_eq!(host.conn().key_generation(), 1);
    }
}

#[test]
fn a_client_without_it_changes_keys_as_before() {
    let mut pair = connected(false);
    assert!(!pair.client().uses_extended_key_update());
    assert!(!pair.server.conn().uses_extended_key_update());
    let now = pair.now;
    assert!(pair.client().update_keys(now));
    write(pair.client(), b"data");
    pair.run(Duration::from_millis(100));
    assert_eq!(pair.server.received, b"data");
    assert_eq!(pair.server.conn().key_generation(), 1);
    assert_eq!(generations(&pair.server), []);
}
