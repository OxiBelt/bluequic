//! Extended Key Update between two test sessions.

use super::*;

const UNEXPECTED_MESSAGE: TransportErrorCode = TransportErrorCode::crypto(10);

fn complete(client: &TestCrypto, server: &TestCrypto) -> (Peer, Peer) {
    let name = "test.example";
    let client = ClientCrypto::start_session(client, Version::V1, name, vec![]);
    let server = ServerCrypto::start_session(server, Version::V1, vec![]);
    let (mut client, mut server) = (Peer::new(client.unwrap()), Peer::new(server.unwrap()));
    run(&mut client, &mut server).unwrap();
    assert!(!client.session.is_handshaking() && !server.session.is_handshaking());
    (client, server)
}

fn negotiated() -> (Peer, Peer) {
    complete(
        &TestCrypto::new(1).with_extended_key_update(),
        &TestCrypto::new(2).with_extended_key_update(),
    )
}

/// The next output: bytes, and a tag under each of the new packet keys, that
/// of the client first, with whether this side started the exchange.
type Output = (Vec<u8>, Option<([[u8; TAG_LEN]; 2], bool)>);

fn output(peer: &mut Peer, side: Side) -> Output {
    let mut bytes = Vec::new();
    let change = peer.session.write_handshake(&mut bytes).unwrap();
    let keys = change.map(|change| match change {
        KeyChange::Extended { keys, initiated } => {
            let mut tags =
                [keys.local, keys.remote].map(|key| key.seal_in_place(0, b"", &mut []).unwrap());
            if side.is_server() {
                tags.reverse();
            }
            (tags, initiated)
        }
        other => panic!("{other:?}"),
    });
    (bytes, keys)
}

fn message(subtype: u8, share: &[u8]) -> Vec<u8> {
    let mut message = vec![6, 0, share.len() as u8 + 1, subtype];
    message.extend_from_slice(share);
    message
}

fn send(peer: &mut Peer, bytes: &[u8]) -> Result<(), TransportError> {
    read(peer, EncryptionLevel::OneRtt, bytes)
}

fn refusal(peer: &mut Peer, bytes: &[u8]) -> TransportErrorCode {
    send(peer, bytes).unwrap_err().code
}

#[test]
fn it_needs_both_sides() {
    let on = || TestCrypto::new(1).with_extended_key_update();
    let off = || TestCrypto::new(1);
    for (client, server) in [(on(), off()), (off(), on()), (off(), off())] {
        let (mut client, mut server) = complete(&client, &server);
        for peer in [&mut client, &mut server] {
            assert!(!peer.is_extended && peer.one_rtt.is_some());
            assert!(peer.session.start_extended_key_update().is_err());
            assert_eq!(refusal(peer, &message(0, &[1; 16])), UNEXPECTED_MESSAGE);
        }
    }
    let (client, server) = negotiated();
    assert!(client.is_extended && server.is_extended);
    assert!(client.one_rtt.is_none() && server.one_rtt.is_none());
}

fn confirm(peer: &mut Peer, generation: u64) {
    let result = peer.session.confirm_extended_key_update(generation);
    result.unwrap();
}

#[test]
fn both_sides_get_the_same_keys() {
    let (mut client, mut server) = negotiated();
    let mut seen = Vec::new();
    for round in 0..4 {
        let ((from, asks), (to, answers)) = if round % 2 == 0 {
            ((&mut client, Side::Client), (&mut server, Side::Server))
        } else {
            ((&mut server, Side::Server), (&mut client, Side::Client))
        };
        from.session.start_extended_key_update().unwrap();
        let again = from.session.start_extended_key_update();
        assert_eq!(again, Err(CryptoError::NotReady));
        let (request, None) = output(from, asks) else {
            panic!("keys before the response");
        };
        send(to, &request).unwrap();
        let (response, answered) = output(to, answers);
        send(from, &response).unwrap();
        let (nothing, asked) = output(from, asks);
        assert!(nothing.is_empty());
        let (tags, true) = asked.unwrap() else {
            panic!("this side asked");
        };
        assert_eq!(answered, Some((tags, false)));
        assert!(!seen.contains(&tags));
        seen.push(tags);
        confirm(from, round + 1);
        confirm(to, round + 1);
    }
}

#[test]
fn only_one_of_two_crossing_requests_counts() {
    let (mut client, mut server) = negotiated();
    client.session.start_extended_key_update().unwrap();
    server.session.start_extended_key_update().unwrap();
    let (from_client, _) = output(&mut client, Side::Client);
    let (from_server, _) = output(&mut server, Side::Server);
    send(&mut server, &from_client).unwrap();
    send(&mut client, &from_server).unwrap();
    // The one with the higher share.
    let (client, server) = ((&mut client, Side::Client), (&mut server, Side::Server));
    let ((winner, wins), (loser, loses)) = if from_client > from_server {
        (client, server)
    } else {
        (server, client)
    };
    assert_eq!(output(winner, wins), (Vec::new(), None));
    let (response, answered) = output(loser, loses);
    send(winner, &response).unwrap();
    let (_, asked) = output(winner, wins);
    assert_eq!(asked.unwrap().0, answered.unwrap().0);

    // The one that was ignored does not count for the next exchange.
    confirm(loser, 1);
    confirm(winner, 1);
    loser.session.start_extended_key_update().unwrap();
    let (request, _) = output(loser, loses);
    send(winner, &request).unwrap();
    assert!(output(winner, wins).1.is_some());
}

#[test]
fn messages_out_of_turn_are_refused() {
    // A response to nothing, key_update_finish, an unknown subtype.
    for subtype in [1, 2, 3] {
        let (_, mut server) = negotiated();
        let code = refusal(&mut server, &message(subtype, &[0; 16]));
        assert_eq!(code, UNEXPECTED_MESSAGE);
    }
    // A share of another length.
    let (_, mut server) = negotiated();
    let code = refusal(&mut server, &message(0, &[0; 15]));
    assert_eq!(code, TransportErrorCode::crypto(47));

    // key_update_finish in place of the response.
    let (mut client, _) = negotiated();
    client.session.start_extended_key_update().unwrap();
    let code = refusal(&mut client, &message(2, &[]));
    assert_eq!(code, UNEXPECTED_MESSAGE);
    let (mut client, _) = negotiated();
    client.session.start_extended_key_update().unwrap();
    let code = refusal(&mut client, &message(2, &[1; 16]));
    assert_eq!(code, UNEXPECTED_MESSAGE);

    // The own share, and two requests that cross one.
    let (mut client, _) = negotiated();
    client.session.start_extended_key_update().unwrap();
    let (request, _) = output(&mut client, Side::Client);
    assert_eq!(refusal(&mut client, &request), UNEXPECTED_MESSAGE);
    let (mut client, _) = negotiated();
    client.session.start_extended_key_update().unwrap();
    send(&mut client, &message(0, &[0; 16])).unwrap();
    let code = refusal(&mut client, &message(0, &[0; 16]));
    assert_eq!(code, UNEXPECTED_MESSAGE);
}

#[test]
fn it_waits_for_the_handshake() {
    let crypto = TestCrypto::new(1).with_extended_key_update();
    let (mut client, mut server) = pair(&crypto, &crypto);
    for peer in [&mut client, &mut server] {
        let result = peer.session.start_extended_key_update();
        assert_eq!(result, Err(CryptoError::NotReady));
    }
    let request = message(0, &[1; 16]);
    let result = read(&mut server, EncryptionLevel::Initial, &request);
    assert_eq!(result.unwrap_err().code, UNEXPECTED_MESSAGE);
}

/// draft-ietf-tls-extended-key-update-14 §8.
#[test]
fn a_side_that_enables_it_does_not_resume() {
    let client = || TestCrypto::new(2);
    let server = || TestCrypto::new(1).with_zero_rtt();
    let (mut resumable, _) = complete(&client(), &server());
    let ticket = concrete(&mut resumable).ticket().unwrap().to_vec();

    let (mut peer, _) = complete(&client().with_extended_key_update(), &server());
    assert!(concrete(&mut peer).ticket().is_none());
    let (mut peer, _) = complete(&client(), &server().with_extended_key_update());
    assert!(concrete(&mut peer).ticket().is_none());

    let client = client().with_ticket(&ticket);
    let (peer, _) = complete(&client, &server());
    assert_eq!(peer.session.zero_rtt_accepted(), Some(true));
    let (peer, _) = complete(&client, &server().with_extended_key_update());
    assert_eq!(peer.session.zero_rtt_accepted(), Some(false));
    let client = client.with_extended_key_update();
    let (peer, _) = complete(&client, &server());
    assert!(peer.session.remembered_transport_parameters().is_none());
}

#[test]
fn an_exchange_waits_until_the_last_one_is_confirmed() {
    let (_, mut server) = negotiated();
    assert!(server.session.confirm_extended_key_update(0).is_err());
    send(&mut server, &message(0, &[1; 16])).unwrap();
    assert!(output(&mut server, Side::Server).1.is_some());
    let result = server.session.start_extended_key_update();
    assert_eq!(result, Err(CryptoError::NotReady));
    assert!(server.session.confirm_extended_key_update(2).is_err());
    confirm(&mut server, 1);
    send(&mut server, &message(0, &[2; 16])).unwrap();
    assert!(output(&mut server, Side::Server).1.is_some());
    let code = refusal(&mut server, &message(0, &[3; 16]));
    assert_eq!(code, UNEXPECTED_MESSAGE);
}

#[test]
fn exporters_belong_to_a_generation() {
    let (mut client, mut server) = negotiated();
    let export = |peer: &Peer, generation| {
        let mut out = [0; 40];
        let session = &peer.session;
        let result =
            session.export_generation_keying_material(generation, &mut out, b"label", None);
        result.map(|()| out)
    };
    let mut plain = [0; 40];
    let result = client
        .session
        .export_keying_material(&mut plain, b"label", None);
    result.unwrap();
    let mut last = export(&client, 0).unwrap();
    assert_ne!(last, plain);
    for generation in 1..4 {
        client.session.start_extended_key_update().unwrap();
        let (request, _) = output(&mut client, Side::Client);
        send(&mut server, &request).unwrap();
        let (response, _) = output(&mut server, Side::Server);
        send(&mut client, &response).unwrap();
        assert!(output(&mut client, Side::Client).1.is_some());
        confirm(&mut client, generation);
        confirm(&mut server, generation);
        assert_eq!(export(&client, generation - 1), Ok(last));
        let next = export(&client, generation).unwrap();
        assert_ne!(next, last);
        assert_eq!(export(&server, generation), Ok(next));
        assert!(export(&client, generation + 1).is_err());
        assert!(generation < 2 || export(&client, generation - 2).is_err());
        last = next;
    }
    for generation in [0, 1, 3, 4] {
        client.session.discard_exporter(generation);
        assert!(export(&client, 2).is_ok());
    }
    client.session.discard_exporter(2);
    assert!(export(&client, 2).is_err());
    assert_eq!(export(&client, 3), Ok(last));
}
