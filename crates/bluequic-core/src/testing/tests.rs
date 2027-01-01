//! Runs the test handshake through the traits as the transport would.

#![allow(clippy::unwrap_used, clippy::panic)]

use alloc::vec;
use core::any::Any;

use super::*;
use crate::crypto::{EncryptionLevel, KeyChange, KeyUpdate};
use crate::error::{TransportError, TransportErrorCode};
use crate::transport_parameters::TransportParameters;

#[cfg(feature = "extended-key-update")]
mod extended;

/// One end of a handshake, with what the transport would hold.
struct Peer {
    session: Box<dyn Session>,
    level: EncryptionLevel,
    handshake: Option<Keys>,
    one_rtt: Option<(Keys, Box<dyn KeyUpdate>)>,
    /// Whether the 1-RTT keys came without later phases.
    #[cfg(feature = "extended-key-update")]
    is_extended: bool,
}

fn concrete(peer: &mut Peer) -> &mut TestSession {
    let session: &mut dyn Any = &mut *peer.session;
    session.downcast_mut().unwrap()
}

impl Peer {
    fn new(session: Box<dyn Session>) -> Self {
        Self {
            session,
            level: EncryptionLevel::Initial,
            handshake: None,
            one_rtt: None,
            #[cfg(feature = "extended-key-update")]
            is_extended: false,
        }
    }

    /// Everything to send, each piece with its level.
    fn flights(&mut self) -> Vec<(EncryptionLevel, Vec<u8>)> {
        let mut flights = Vec::new();
        loop {
            let mut bytes = Vec::new();
            let change = self.session.write_handshake(&mut bytes).unwrap();
            let done = bytes.is_empty() && change.is_none();
            if !bytes.is_empty() {
                flights.push((self.level, bytes));
            }
            match change {
                Some(KeyChange::Handshake(keys)) => {
                    self.level = EncryptionLevel::Handshake;
                    self.handshake = Some(keys);
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.level = EncryptionLevel::OneRtt;
                    self.one_rtt = Some((keys, next));
                }
                #[cfg(feature = "extended-key-update")]
                Some(KeyChange::ExtendedOneRtt(_)) => {
                    self.level = EncryptionLevel::OneRtt;
                    self.is_extended = true;
                }
                None if done => return flights,
                _ => {}
            }
        }
    }
}

fn pair(client: &TestCrypto, server: &TestCrypto) -> (Peer, Peer) {
    let name = "test.example";
    let client = ClientCrypto::start_session(client, Version::V1, name, vec![1, 2, 3]);
    let server = ServerCrypto::start_session(server, Version::V1, vec![4, 5]);
    (Peer::new(client.unwrap()), Peer::new(server.unwrap()))
}

fn read(peer: &mut Peer, level: EncryptionLevel, bytes: &[u8]) -> Result<(), TransportError> {
    let mut chunks = bytes.chunks(5);
    chunks.try_for_each(|chunk| peer.session.read_handshake(level, chunk))
}

/// Exchanges flights, a few bytes at a time, until neither side has any.
fn run(client: &mut Peer, server: &mut Peer) -> Result<(), TransportError> {
    loop {
        let mut quiet = true;
        for (level, bytes) in client.flights() {
            read(server, level, &bytes)?;
            quiet = false;
        }
        for (level, bytes) in server.flights() {
            read(client, level, &bytes)?;
            quiet = false;
        }
        if quiet {
            return Ok(());
        }
    }
}

fn assert_opens(sender: &Keys, receiver: &Keys) {
    let mut payload = b"payload".to_vec();
    let tag = sender
        .local
        .packet
        .seal_in_place(9, b"header", &mut payload);
    payload.extend_from_slice(&tag.unwrap());
    let open = |number, header: &[u8]| {
        receiver
            .remote
            .packet
            .open_in_place(number, header, &mut payload.clone())
    };
    assert_eq!(open(9, b"header"), Ok(7));
    assert_eq!(open(8, b"header"), Err(CryptoError::AuthenticationFailed));
    assert_eq!(open(9, b"other"), Err(CryptoError::AuthenticationFailed));
}

#[test]
fn a_handshake_agrees_on_keys_parameters_and_protocol() {
    let client = TestCrypto::new(1).with_alpn_protocols(&["a", "b"]);
    let server = TestCrypto::new(2).with_alpn_protocols(&["b"]);
    let (mut client, mut server) = pair(&client, &server);
    run(&mut client, &mut server).unwrap();

    for peer in [&client, &server] {
        assert!(!peer.session.is_handshaking());
        assert_eq!(peer.session.alpn_protocol(), Some(&b"b"[..]));
        assert_eq!(peer.level, EncryptionLevel::OneRtt);
    }
    assert_eq!(
        client.session.peer_transport_parameters(),
        Some(&[4, 5][..])
    );
    assert_eq!(
        server.session.peer_transport_parameters(),
        Some(&[1, 2, 3][..])
    );
    assert_eq!(server.session.server_name(), Some("test.example"));

    let (client_hs, server_hs) = (client.handshake.unwrap(), server.handshake.unwrap());
    assert_opens(&client_hs, &server_hs);
    assert_opens(&server_hs, &client_hs);
    let (client_keys, mut client_next) = client.one_rtt.unwrap();
    let (server_keys, mut server_next) = server.one_rtt.unwrap();
    assert_opens(&client_keys, &server_keys);
    assert_opens(&server_keys, &client_keys);

    let (sender, receiver) = (client_next.next_keys(), server_next.next_keys());
    let mut packet = sender.local.seal_in_place(1, b"", &mut []).unwrap();
    assert_eq!(receiver.remote.open_in_place(1, b"", &mut packet), Ok(0));
    let old = server_keys.remote.packet.open_in_place(1, b"", &mut packet);
    assert_eq!(old, Err(CryptoError::AuthenticationFailed));

    let mut exported = [[0; 20]; 2];
    for (peer, out) in [&client.session, &server.session].iter().zip(&mut exported) {
        peer.export_keying_material(out, b"label", None).unwrap();
    }
    assert_eq!(exported[0], exported[1]);
}

#[test]
fn initial_keys_depend_on_the_connection_id() {
    let crypto = TestCrypto::new(1);
    let keys = |cid: &[u8], side| {
        let cid = ConnectionId::new(cid).unwrap();
        crypto.initial_keys(Version::V1, &cid, side).unwrap()
    };
    assert_opens(&keys(&[1; 8], Side::Client), &keys(&[1; 8], Side::Server));
    let mut packet = keys(&[1; 8], Side::Client)
        .local
        .packet
        .seal_in_place(0, b"", &mut [])
        .unwrap();
    let other = keys(&[2; 8], Side::Server);
    let opened = other.remote.packet.open_in_place(0, b"", &mut packet);
    assert_eq!(opened, Err(CryptoError::AuthenticationFailed));
}

#[test]
fn disjoint_protocols_fail_with_the_tls_alert() {
    let client = TestCrypto::new(1).with_alpn_protocols(&["a"]);
    let (mut client, mut server) = pair(&client, &TestCrypto::new(2));
    let error = run(&mut client, &mut server).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::crypto(120));
}

#[test]
fn data_at_the_wrong_level_is_refused() {
    let (mut client, mut server) = pair(&TestCrypto::new(1), &TestCrypto::new(2));
    let (_, hello) = client.flights().remove(0);
    let error = server
        .session
        .read_handshake(EncryptionLevel::Handshake, &hello)
        .unwrap_err();
    assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
}

#[test]
fn data_after_a_key_change_is_refused() {
    let (mut client, mut server) = pair(&TestCrypto::new(1), &TestCrypto::new(2));
    let (level, mut hello) = client.flights().remove(0);
    let length = hello.len();
    hello.extend_from_within(..length);
    let error = server.session.read_handshake(level, &hello).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
}

#[test]
fn a_held_session_resumes_without_new_data() {
    let (mut client, mut server) = pair(&TestCrypto::new(1), &TestCrypto::new(2));
    concrete(&mut server).hold();
    run(&mut client, &mut server).unwrap();
    assert!(server.session.is_handshaking());
    assert!(server.flights().is_empty());

    concrete(&mut server).release();
    run(&mut client, &mut server).unwrap();
    assert!(!client.session.is_handshaking());
    assert!(!server.session.is_handshaking());
}

#[test]
fn an_error_after_a_wait_comes_from_write_handshake() {
    let client = TestCrypto::new(1).with_alpn_protocols(&["a"]);
    let (mut client, mut server) = pair(&client, &TestCrypto::new(2));
    concrete(&mut server).hold();
    run(&mut client, &mut server).unwrap();
    concrete(&mut server).release();
    let error = server.session.write_handshake(&mut Vec::new()).err();
    assert_eq!(error.unwrap().code, TransportErrorCode::crypto(120));
}

/// Runs a handshake between a client that resumes with `ticket` and a server
/// with this connection flow control limit.
fn resume(ticket: Option<&[u8]>, initial_max_data: u64) -> (Peer, Peer) {
    let params = TransportParameters {
        initial_max_data,
        initial_source_connection_id: Some(ConnectionId::EMPTY),
        ..Default::default()
    };
    let params = params.encode(Side::Server).unwrap();
    let mut client = TestCrypto::new(1);
    if let Some(ticket) = ticket {
        client = client.with_ticket(ticket);
    }
    let server = TestCrypto::new(2).with_zero_rtt();
    let client = ClientCrypto::start_session(&client, Version::V1, "test.example", vec![]);
    let server = ServerCrypto::start_session(&server, Version::V1, params);
    (Peer::new(client.unwrap()), Peer::new(server.unwrap()))
}

#[test]
fn a_ticket_permits_zero_rtt_under_the_remembered_parameters() {
    let (mut client, mut server) = resume(None, 100);
    assert!(client.session.zero_rtt_keys().is_none());
    assert_eq!(client.session.remembered_transport_parameters(), None);
    run(&mut client, &mut server).unwrap();
    assert_eq!(client.session.zero_rtt_accepted(), Some(false));
    let ticket = concrete(&mut client).ticket().unwrap().to_vec();

    let (mut client, mut server) = resume(Some(&ticket), 100);
    let sending = client.session.zero_rtt_keys().unwrap();
    assert!(client.session.zero_rtt_keys().is_none());
    let remembered = client.session.remembered_transport_parameters().unwrap();
    let remembered = TransportParameters::decode(Side::Server, remembered).unwrap();
    assert_eq!(remembered.initial_max_data, 100);
    assert_eq!(remembered.initial_source_connection_id, None);
    assert_eq!(client.session.peer_transport_parameters(), None);
    assert_eq!(client.session.zero_rtt_accepted(), None);

    run(&mut client, &mut server).unwrap();
    let receiving = server.session.zero_rtt_keys().unwrap();
    let mut packet = sending.packet.seal_in_place(1, b"", &mut []).unwrap();
    assert_eq!(receiving.packet.open_in_place(1, b"", &mut packet), Ok(0));
    for peer in [&client, &server] {
        assert_eq!(peer.session.zero_rtt_accepted(), Some(true));
    }

    let (mut client, mut server) = resume(Some(&ticket), 99);
    run(&mut client, &mut server).unwrap();
    assert!(server.session.zero_rtt_keys().is_none());
    for peer in [&client, &server] {
        assert_eq!(peer.session.zero_rtt_accepted(), Some(false));
        assert!(!peer.session.is_handshaking());
    }
}

#[test]
fn address_tokens_are_authenticated() {
    let crypto = TestCrypto::new(1);
    let (mut token, mut again) = (Vec::new(), Vec::new());
    crypto.seal(b"address", b"aad", &mut token).unwrap();
    crypto.seal(b"address", b"aad", &mut again).unwrap();
    assert_ne!(token, again);
    assert_eq!(crypto.open(&token, b"aad").as_deref(), Ok(&b"address"[..]));
    assert!(crypto.open(&token, b"other").is_err());
    assert!(TestCrypto::new(2).open(&token, b"aad").is_err());
    assert!(crypto.open(&token[..10], b"aad").is_err());
}
