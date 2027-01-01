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
