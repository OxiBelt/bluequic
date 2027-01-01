//! Extended Key Update between sessions.

use bluequic_core::crypto::PacketKeys;
use browntls::crypto::CryptoProvider;

use super::*;

const UNEXPECTED_MESSAGE: AlertDescription = AlertDescription::UnexpectedMessage;

fn negotiated_with(provider: &CryptoProvider) -> (Peer, Peer) {
    let (client_config, server_config) = extended_configs(provider, true, true);
    completed(&client_config, &server_config)
}

fn negotiated() -> (Peer, Peer) {
    negotiated_with(&native::default_provider())
}

/// The keys of an exchange, and whether this side asked for them.
fn new_keys(changes: Vec<KeyChange>) -> Option<(PacketKeys, bool)> {
    let mut changes = changes.into_iter();
    let keys = match changes.next()? {
        KeyChange::Extended { keys, initiated } => (keys, initiated),
        other => panic!("{other:?}"),
    };
    assert!(changes.next().is_none());
    Some(keys)
}

/// Lets `from` ask for new keys, and returns those of both.
fn exchange(from: &mut Peer, to: &mut Peer) -> [PacketKeys; 2] {
    from.session.start_extended_key_update().unwrap();
    let (request, changes) = from.take_output();
    assert!(new_keys(changes).is_none());
    to.read(&request).unwrap();
    let (response, changes) = to.take_output();
    let (answerer, false) = new_keys(changes).unwrap() else {
        panic!("the other side asked");
    };
    from.read(&response).unwrap();
    let (nothing, changes) = from.take_output();
    assert!(nothing.is_empty());
    let (initiator, true) = new_keys(changes).unwrap() else {
        panic!("this side asked");
    };
    [initiator, answerer]
}

fn confirm<const N: usize>(peers: [&mut Peer; N], generation: u64) {
    for peer in peers {
        let result = peer.session.confirm_extended_key_update(generation);
        result.unwrap();
    }
}

fn assert_match(keys: &[PacketKeys; 2]) {
    for (from, to) in [(0, 1), (1, 0)] {
        let mut packet = b"payload".to_vec();
        let tag = keys[from].local.seal_in_place(7, b"header", &mut packet);
        packet.extend_from_slice(&tag.unwrap());
        let len = keys[to].remote.open_in_place(7, b"header", &mut packet);
        assert_eq!(len, Ok(7));
        assert_eq!(packet[..7], *b"payload");
    }
}

fn export(peer: &Peer, generation: u64) -> Result<[u8; 32], CryptoError> {
    let mut out = [0; 32];
    let session = &peer.session;
    session.export_generation_keying_material(generation, &mut out, b"label", Some(b"context"))?;
    Ok(out)
}

#[test]
fn every_suite_and_group_agrees_on_new_keys() {
    let default = native::default_provider();
    let mut providers = Vec::new();
    for suite in &default.cipher_suites {
        // AES-128-GCM stays, for the Initial packets.
        let mut provider = default.clone();
        let name = suite.suite();
        provider
            .cipher_suites
            .sort_by_key(|other| other.suite() != name);
        if suite.tls13().is_some() {
            providers.push((name, provider));
        }
    }
    assert!(providers.len() >= 3);
    for group in [
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
        kx_group::MLKEM768,
        kx_group::X25519MLKEM768,
    ] {
        let mut provider = default.clone();
        provider.kx_groups = vec![group];
        providers.push((provider.cipher_suites[0].suite(), provider));
    }
    for (suite, provider) in providers {
        let (mut c, mut s) = negotiated_with(&provider);
        let negotiated = c.session.tls().unwrap().negotiated_cipher_suite();
        assert_eq!(negotiated.unwrap().suite(), suite);
        assert_match(&exchange(&mut c, &mut s));
        confirm([&mut c, &mut s], 1);
        assert_match(&exchange(&mut s, &mut c));
    }
}

#[test]
fn both_sides_have_to_ask_for_it() {
    for (client_asks, server_asks) in [(false, false), (true, false), (false, true), (true, true)] {
        let provider = native::default_provider();
        let (client_config, server_config) = extended_configs(&provider, client_asks, server_asks);
        let (mut c, mut s) = (client(&client_config), server(&server_config));
        let mut extended = Vec::new();
        for _ in 0..3 {
            for from_client in [true, false] {
                let (from, to) = match from_client {
                    true => (&mut c, &mut s),
                    false => (&mut s, &mut c),
                };
                let (flights, changes) = from.take_output();
                to.read(&flights).unwrap();
                for change in changes {
                    match change {
                        KeyChange::OneRtt { .. } => extended.push(false),
                        KeyChange::ExtendedOneRtt(_) => extended.push(true),
                        _ => {}
                    }
                }
            }
        }
        let both = client_asks && server_asks;
        assert_eq!(extended, [both; 2]);
        for peer in [&mut c, &mut s] {
            assert!(!peer.session.is_handshaking());
            let result = peer.session.start_extended_key_update();
            assert_eq!(result.is_ok(), both);
            assert_eq!(export(peer, 0).is_ok(), both);
        }
    }
}

/// draft-ietf-tls-extended-key-update-14 §8.
#[test]
fn a_side_that_asks_for_it_does_not_resume() {
    for (client_asks, server_asks) in [(true, true), (true, false), (false, true), (false, false)] {
        let provider = native::default_provider();
        let (client_config, server_config) = extended_configs(&provider, client_asks, server_asks);
        completed(&client_config, &server_config);
        let (mut c, _) = completed(&client_config, &server_config);
        let resumes = !client_asks && !server_asks;
        assert_eq!(c.session.zero_rtt_accepted(), Some(resumes));
        assert_eq!(c.session.zero_rtt_keys().is_some(), resumes);
    }
}

#[test]
fn no_exchange_starts_out_of_turn() {
    let (client_config, server_config) = extended_configs(&native::default_provider(), true, true);
    let mut early = client(&client_config);
    let not_ready = Err(CryptoError::NotReady);
    assert_eq!(early.session.start_extended_key_update(), not_ready);

    let (mut c, mut s) = completed(&client_config, &server_config);
    c.session.start_extended_key_update().unwrap();
    assert_eq!(c.session.start_extended_key_update(), not_ready);
    s.read(&c.take_output().0).unwrap();
    c.read(&s.take_output().0).unwrap();
    for peer in [&mut c, &mut s] {
        assert_eq!(peer.session.start_extended_key_update(), not_ready);
        peer.session.confirm_extended_key_update(1).unwrap();
        peer.session.start_extended_key_update().unwrap();
    }
}

#[test]
fn requests_that_cross_make_one_exchange() {
    let (mut c, mut s) = negotiated();
    for generation in 1..10 {
        c.session.start_extended_key_update().unwrap();
        s.session.start_extended_key_update().unwrap();
        let (from_client, from_server) = (c.take_output().0, s.take_output().0);
        s.read(&from_client).unwrap();
        c.read(&from_server).unwrap();
        // One of them answers, the other one waits for that.
        let (from_client, client_keys) = c.take_output();
        let (from_server, server_keys) = s.take_output();
        assert_ne!(from_client.is_empty(), from_server.is_empty());
        s.read(&from_client).unwrap();
        c.read(&from_server).unwrap();
        let client_keys = new_keys(client_keys).or_else(|| new_keys(c.take_output().1));
        let server_keys = new_keys(server_keys).or_else(|| new_keys(s.take_output().1));
        let (client_keys, client_won) = client_keys.unwrap();
        let (server_keys, server_won) = server_keys.unwrap();
        assert_ne!(client_won, server_won);
        assert_match(&[client_keys, server_keys]);
        confirm([&mut c, &mut s], generation);
    }
}

/// A peer cannot have this side compute one exchange after another.
#[test]
fn a_request_before_the_last_exchange_is_complete_is_refused() {
    let (mut c, mut s) = negotiated();
    c.session.start_extended_key_update().unwrap();
    let request = c.take_output().0;
    s.read(&request).unwrap();
    let error = s.read(&request).unwrap_err();
    assert_eq!(error.code, alert(UNEXPECTED_MESSAGE));

    // So too if both come at once.
    let (mut c, mut s) = negotiated();
    c.session.start_extended_key_update().unwrap();
    let (level, request) = c.take_output().0.pop().unwrap();
    let twice = [&request[..], &request[..]].concat();
    let error = s.read(&[(level, twice)]).unwrap_err();
    assert_eq!(error.code, alert(UNEXPECTED_MESSAGE));
    assert!(s.session.write_handshake(&mut Vec::new()).is_err());
    assert_eq!(
        s.session.start_extended_key_update(),
        Err(CryptoError::NotReady)
    );
}

#[test]
fn a_peer_cannot_break_the_rules() {
    // The message, without its length: a request with a key share of another
    // size, `new_key_update`, and a response that nobody asked for.
    let cases = [
        (&[0, 0, 29, 0, 1, 7][..], AlertDescription::IllegalParameter),
        (&[2], UNEXPECTED_MESSAGE),
        (&[1, 0, 29, 0, 1, 7], UNEXPECTED_MESSAGE),
    ];
    for (body, description) in cases {
        let (_, mut s) = negotiated();
        let mut message = vec![253, 0, 0, body.len() as u8];
        message.extend_from_slice(body);
        let error = s.read(&[(EncryptionLevel::OneRtt, message)]).unwrap_err();
        assert_eq!(error.code, alert(description), "{body:?}");
    }
}

#[test]
fn the_session_confirms_only_the_keys_it_gave() {
    let (mut c, mut s) = negotiated();
    exchange(&mut c, &mut s);
    let error = c.session.confirm_extended_key_update(2).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
    confirm([&mut s], 1);
    let error = s.session.confirm_extended_key_update(1).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
}

#[test]
fn every_generation_has_its_own_exporter() {
    let (mut c, mut s) = negotiated();
    let not_ready = Err(CryptoError::NotReady);
    let first = export(&c, 0).unwrap();
    assert_eq!(export(&s, 0), Ok(first));
    exchange(&mut c, &mut s);
    let second = export(&c, 1).unwrap();
    assert_ne!(first, second);
    // The side that answers changes with its keys.
    assert_eq!(export(&s, 1), not_ready);
    confirm([&mut c, &mut s], 1);
    assert_eq!(export(&s, 1), Ok(second));
    assert_eq!(export(&s, 0), Ok(first));

    s.session.discard_exporter(0);
    assert_eq!(export(&s, 0), not_ready);
    exchange(&mut c, &mut s);
    assert_eq!(export(&c, 0), not_ready);
    assert_eq!(export(&c, 1), Ok(second));
}
