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
        KeyChange::Extended {
            mut next,
            initiated,
        } => {
            let keys = next.next_keys();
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
            assert!(!peer.session.uses_extended_key_update());
            assert!(peer.session.start_extended_key_update().is_err());
            assert_eq!(refusal(peer, &message(0, &[1; 16])), UNEXPECTED_MESSAGE);
        }
    }
    let (client, server) = negotiated();
    assert!(client.session.uses_extended_key_update());
    assert!(server.session.uses_extended_key_update());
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

#[test]
fn a_server_sends_no_ticket_with_it() {
    let server = TestCrypto::new(1).with_zero_rtt();
    let client = TestCrypto::new(2).with_extended_key_update();
    let (mut without, _) = complete(&client, &server);
    assert!(concrete(&mut without).ticket().is_some());
    let (mut with, _) = complete(&client, &server.with_extended_key_update());
    assert!(concrete(&mut with).ticket().is_none());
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
        assert_eq!(export(&client, generation - 1), Ok(last));
        let next = export(&client, generation).unwrap();
        assert_ne!(next, last);
        assert_eq!(export(&server, generation), Ok(next));
        assert!(export(&client, generation + 1).is_err());
        assert!(generation < 2 || export(&client, generation - 2).is_err());
        last = next;
    }
}
