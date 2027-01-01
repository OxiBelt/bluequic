use alloc::sync::Arc;
use alloc::vec;

use bluequic_core::crypto::ServerCrypto;
use bluequic_core::{Side, TransportParameters};
use browntls::AlertDescription;
use browntls::crypto::native::{self, kx_group};

use super::*;
use crate::testing::*;
use crate::{ClientConfig, ServerConfig};

mod choosing;
mod compression;
mod connection;
#[cfg(feature = "extended-key-update")]
mod extended;
mod protected;
mod revocation;
mod versions;

const PROTOCOL_VIOLATION: TransportErrorCode = TransportErrorCode::PROTOCOL_VIOLATION;

fn alert(alert: AlertDescription) -> TransportErrorCode {
    TransportErrorCode::crypto(alert.into())
}

/// The `initial_max_data` of the peer's parameters.
fn peer_max_data(peer: &Peer, sender: Side) -> Option<u64> {
    let params = peer.session.peer_transport_parameters()?;
    let params = TransportParameters::decode(sender, params).unwrap();
    Some(params.initial_max_data)
}

fn completed(client_config: &ClientConfig, server_config: &impl ServerCrypto) -> (Peer, Peer) {
    let (mut c, mut s) = (client(client_config), server(server_config));
    run(&mut c, &mut s).unwrap();
    assert!(!c.session.is_handshaking() && !s.session.is_handshaking());
    (c, s)
}

#[test]
fn a_handshake_provides_data_and_keys_in_order() {
    let (client_config, server_config) = configs();
    let (c, s) = completed(&client_config, &server_config);
    assert_eq!(
        c.log,
        [
            "Initial data",
            "Handshake keys",
            "Handshake data",
            "OneRtt keys"
        ]
    );
    assert_eq!(
        s.log[..4],
        [
            "Initial data",
            "Handshake keys",
            "Handshake data",
            "OneRtt keys"
        ]
    );
    // Tickets.
    assert!(s.log.len() > 4 && s.log[4..].iter().all(|entry| entry == "OneRtt data"));

    assert_eq!(peer_max_data(&c, Side::Server), Some(SERVER_MAX_DATA));
    assert_eq!(peer_max_data(&s, Side::Client), Some(CLIENT_MAX_DATA));
    for session in [&c.session, &s.session] {
        assert_eq!(session.alpn_protocol(), Some(ALPN));
        assert_eq!(session.zero_rtt_accepted(), Some(false));
        assert_eq!(session.tls_error(), None);
    }
    assert_eq!(s.session.server_name(), Some("localhost"));
    assert_eq!(c.session.server_name(), None);
}

#[test]
fn both_sides_export_the_same_keying_material_once_complete() {
    let (client_config, server_config) = configs();
    let export = |peer: &Peer, label: &[u8]| {
        let mut out = [0; 32];
        peer.session
            .export_keying_material(&mut out, label, Some(b"context"))
            .map(|()| out)
    };
    let early = client(&client_config);
    assert_eq!(export(&early, b"label"), Err(CryptoError::NotReady));
    let (c, s) = completed(&client_config, &server_config);
    assert_eq!(export(&c, b"label"), export(&s, b"label"));
    assert_ne!(export(&c, b"label"), export(&c, b"other"));
}

#[test]
fn a_server_is_not_done_before_the_client_finished() {
    let (client_config, server_config) = configs();
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    let (from_server, changes) = s.take_output();
    // It has 1-RTT keys to send with, but reads at the Handshake level.
    assert!(matches!(changes.last(), Some(KeyChange::OneRtt { .. })));
    assert!(s.session.is_handshaking());
    assert_eq!(s.session.read_level(), EncryptionLevel::Handshake);
    c.read(&from_server).unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(!s.session.is_handshaking());
}

#[test]
fn handshake_data_may_arrive_one_byte_at_a_time() {
    let (client_config, server_config) = configs();
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    let bytes = |flights: Vec<Message>| -> Vec<Message> {
        let split = |(level, data): Message| data.into_iter().map(move |byte| (level, vec![byte]));
        flights.into_iter().flat_map(split).collect()
    };
    for _ in 0..2 {
        s.read(&bytes(c.take_output().0)).unwrap();
        c.read(&bytes(s.take_output().0)).unwrap();
    }
    assert!(!c.session.is_handshaking() && !s.session.is_handshaking());
}

/// RFC 9001 §4.1.3.
#[test]
fn data_at_another_level_is_a_protocol_violation() {
    let (client_config, server_config) = configs();
    for level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
        let (_, mut s) = completed(&client_config, &server_config);
        // A retransmission has no new data, and does no harm.
        s.session.read_handshake(level, &[]).unwrap();
        let error = s.session.read_handshake(level, b"x").unwrap_err();
        assert_eq!(error.code, PROTOCOL_VIOLATION);
        // The failure lasts.
        let again = s.session.read_handshake(EncryptionLevel::OneRtt, b"x");
        assert_eq!(again, Err(error));
    }
    for level in [EncryptionLevel::Handshake, EncryptionLevel::OneRtt] {
        let mut s = server(&server_config);
        let error = s.session.read_handshake(level, b"x").unwrap_err();
        assert_eq!(error.code, PROTOCOL_VIOLATION);
    }
}

/// Anyone on the path can forge Initial packets. Nothing in them may reach
/// TLS as if it had been protected with the Handshake keys.
#[test]
fn initial_data_does_not_run_on_into_the_handshake_level() {
    let (client_config, server_config) = configs();
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    let (mut from_server, _) = s.take_output();
    let (level, extra) = from_server.remove(1);
    assert_eq!(level, EncryptionLevel::Handshake);

    // In one piece with the ServerHello.
    let mut joined = client(&client_config);
    let mut s = server(&server_config);
    s.read(&joined.take_output().0).unwrap();
    let (mut flights, _) = s.take_output();
    let handshake = flights.remove(1).1;
    flights[0].1.extend_from_slice(&handshake);
    let error = joined.read(&flights[..1]).unwrap_err();
    assert_eq!(error.code, PROTOCOL_VIOLATION);

    // On its own after it.
    c.read(&from_server[..1]).unwrap();
    let error = c.session.read_handshake(EncryptionLevel::Initial, &extra);
    assert_eq!(error.unwrap_err().code, PROTOCOL_VIOLATION);
}

/// RFC 9001 §8.3.
#[test]
fn handshake_data_in_zero_rtt_is_a_protocol_violation() {
    let (_, server_config) = configs();
    let mut s = server(&server_config);
    let result = s.session.read_handshake(EncryptionLevel::ZeroRtt, b"x");
    assert_eq!(result.unwrap_err().code, PROTOCOL_VIOLATION);
}

#[test]
fn zero_rtt_is_accepted_with_a_ticket() {
    let (client_config, server_config) = zero_rtt_configs();
    let (mut first, _) = completed(&client_config, &server_config);
    assert!(first.session.zero_rtt_keys().is_none());
    assert_eq!(first.session.remembered_transport_parameters(), None);

    let (mut c, mut s) = (client(&client_config), server(&server_config));
    assert_eq!(c.session.zero_rtt_accepted(), None);
    assert!(c.session.zero_rtt_keys().is_some());
    assert!(c.session.zero_rtt_keys().is_none(), "they are given once");
    // What 0-RTT has to keep to. The server's own parameters come later.
    let remembered = c.session.remembered_transport_parameters().unwrap();
    let remembered = TransportParameters::decode(Side::Server, remembered).unwrap();
    assert_eq!(remembered.initial_max_data, SERVER_MAX_DATA);
    assert_eq!(peer_max_data(&c, Side::Server), None);

    assert!(s.session.zero_rtt_keys().is_none());
    s.read(&c.take_output().0).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), Some(true));
    assert!(s.session.zero_rtt_keys().is_some());
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.session.zero_rtt_accepted(), Some(true));
    assert_eq!(peer_max_data(&c, Side::Server), Some(SERVER_MAX_DATA));
    assert_eq!(s.session.remembered_transport_parameters(), None);
}

#[test]
fn a_hello_retry_request_refuses_zero_rtt() {
    let id = identity();
    let provider = |groups| {
        let mut provider = native::default_provider();
        provider.kx_groups = groups;
        provider
    };
    let both = vec![kx_group::X25519, kx_group::SECP256R1];
    let mut tls = tls_client(&id, provider(both.clone()));
    tls.enable_early_data = true;
    let client_config = ClientConfig::new(Arc::new(tls)).unwrap();
    let mut tls = tls_server(&id, provider(both));
    tls.max_early_data_size = u32::MAX;
    // Takes the same tickets, but no key share of the first ClientHello.
    let mut retrying = tls_server(&id, provider(vec![kx_group::SECP256R1]));
    retrying.max_early_data_size = u32::MAX;
    retrying.session_storage = tls.session_storage.clone();
    retrying.ticketer = tls.ticketer.clone();
    completed(&client_config, &ServerConfig::new(Arc::new(tls)).unwrap());

    let server_config = ServerConfig::new(Arc::new(retrying)).unwrap();
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    assert_eq!(c.session.zero_rtt_accepted(), None);
    s.read(&c.take_output().0).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), None);
    c.read(&s.take_output().0).unwrap();
    assert_eq!(c.session.zero_rtt_accepted(), Some(false));
    assert!(c.session.zero_rtt_keys().is_none());
    assert_eq!(peer_max_data(&c, Side::Server), None);
    run(&mut c, &mut s).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), Some(false));
    assert!(s.session.zero_rtt_keys().is_none());
    assert_eq!(peer_max_data(&c, Side::Server), Some(SERVER_MAX_DATA));
}

/// What a session had to send, and its keys, are void once it failed.
#[test]
fn a_failed_session_gives_no_output_and_no_keys() {
    let (client_config, server_config) = zero_rtt_configs();
    completed(&client_config, &server_config);
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    let hello = c.take_output().0;
    let error = c.session.read_handshake(EncryptionLevel::Handshake, b"x");
    let error = error.unwrap_err();
    assert!(c.session.zero_rtt_keys().is_none());

    // The server's flight is ready, but the transport did not take it.
    s.read(&hello).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), Some(true));
    let result = s.session.read_handshake(EncryptionLevel::ZeroRtt, b"x");
    assert_eq!(result.unwrap_err().code, PROTOCOL_VIOLATION);
    assert!(s.session.zero_rtt_keys().is_none());

    for (peer, code) in [(&mut c, error.code), (&mut s, PROTOCOL_VIOLATION)] {
        let mut out = Vec::new();
        for _ in 0..2 {
            let result = peer.session.write_handshake(&mut out);
            assert_eq!(result.err().map(|error| error.code), Some(code));
        }
        assert_eq!(out, []);
    }
}

/// RFC 9001 §4.1.3: also where the handshake ends.
#[test]
fn handshake_data_does_not_run_on_into_the_one_rtt_level() {
    let (client_config, server_config) = configs();
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    let (mut flights, _) = s.take_output();
    c.read(&flights).unwrap();
    let (mut finished, _) = c.take_output();
    let ticket = [4, 0, 0, 1, 0];
    finished[0].1.extend_from_slice(&ticket);
    assert_eq!(s.read(&finished).unwrap_err().code, PROTOCOL_VIOLATION);

    let mut c = client(&client_config);
    let mut s = server(&server_config);
    s.read(&c.take_output().0).unwrap();
    flights = s.take_output().0;
    assert_eq!(flights[1].0, EncryptionLevel::Handshake);
    flights[1].1.extend_from_slice(&ticket);
    assert_eq!(c.read(&flights).unwrap_err().code, PROTOCOL_VIOLATION);
}

/// The message at the front of `data`, with its header.
fn split_message(data: &[u8]) -> (&[u8], &[u8]) {
    let len = u32::from_be_bytes([0, data[1], data[2], data[3]]);
    data.split_at(4 + len as usize)
}

#[test]
fn a_client_learns_of_zero_rtt_from_the_encrypted_extensions() {
    let (client_config, server_config) = zero_rtt_configs();
    for (max_data, accepted) in [(SERVER_MAX_DATA, true), (SERVER_MAX_DATA - 1, false)] {
        completed(&client_config, &server_config);
        let mut c = client(&client_config);
        let mut s = server_with(&server_config, params(max_data));
        s.read(&c.take_output().0).unwrap();
        let (flights, _) = s.take_output();
        c.read(&flights[..1]).unwrap();
        assert_eq!(c.session.zero_rtt_accepted(), None);
        assert_eq!(peer_max_data(&c, Side::Server), None);

        let (level, data) = &flights[1];
        let (extensions, rest) = split_message(data);
        assert_eq!(extensions[0], 8, "not EncryptedExtensions");
        c.session.read_handshake(*level, extensions).unwrap();
        assert!(c.session.is_handshaking());
        assert_eq!(c.session.zero_rtt_accepted(), Some(accepted));
        assert_eq!(peer_max_data(&c, Side::Server), Some(max_data));
        c.session.read_handshake(*level, rest).unwrap();
        assert!(!c.session.is_handshaking());
    }
}

/// A server that selects a protocol nobody offered: what the failed message
/// said, and what the client remembered, is not the server's answer.
#[test]
fn a_refused_message_leaves_no_results() {
    let (client_config, server_config) = zero_rtt_configs();
    completed(&client_config, &server_config);
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    let (flights, _) = s.take_output();
    c.read(&flights[..1]).unwrap();

    let (level, data) = &flights[1];
    let mut extensions = split_message(data).0.to_vec();
    let at = extensions
        .windows(ALPN.len())
        .position(|bytes| bytes == ALPN)
        .unwrap();
    extensions[at] ^= 1;
    let error = c.session.read_handshake(*level, &extensions).unwrap_err();
    assert_eq!(error.code, alert(AlertDescription::IllegalParameter));
    assert_eq!(c.session.alpn_protocol(), None);
    assert_eq!(c.session.peer_transport_parameters(), None);
}

/// RFC 9000 §7.4.1.
#[test]
fn zero_rtt_is_refused_if_a_limit_went_down() {
    let (client_config, server_config) = zero_rtt_configs();
    for (max_data, accepted) in [
        (SERVER_MAX_DATA, true),
        (SERVER_MAX_DATA - 1, false),
        (SERVER_MAX_DATA + 1, true),
    ] {
        // Tickets with SERVER_MAX_DATA replace those of the last round.
        for _ in 0..4 {
            completed(&client_config, &server_config);
        }
        let mut c = client(&client_config);
        let mut s = server_with(&server_config, params(max_data));
        assert!(c.session.zero_rtt_keys().is_some());
        run(&mut c, &mut s).unwrap();
        assert_eq!(c.session.zero_rtt_accepted(), Some(accepted), "{max_data}");
        assert_eq!(s.session.zero_rtt_accepted(), Some(accepted), "{max_data}");
        if !accepted {
            assert!(c.session.zero_rtt_keys().is_none());
            assert!(s.session.zero_rtt_keys().is_none());
        }
        // The handshake went on with the new limits.
        assert!(!c.session.is_handshaking());
        assert_eq!(peer_max_data(&c, Side::Server), Some(max_data));
    }
}

#[test]
fn zero_rtt_is_refused_if_the_own_parameters_are_malformed() {
    let (client_config, server_config) = zero_rtt_configs();
    completed(&client_config, &server_config);
    let mut c = client(&client_config);
    let mut s = server_with(&server_config, vec![4]);
    s.read(&c.take_output().0).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), Some(false));
}

#[test]
fn a_hello_retry_request_stays_at_the_initial_level() {
    let id = identity();
    let server_config = {
        let mut provider = native::default_provider();
        provider.kx_groups = vec![kx_group::SECP256R1];
        ServerConfig::new(Arc::new(tls_server(&id, provider))).unwrap()
    };
    let client_config = |groups| {
        let mut provider = native::default_provider();
        provider.kx_groups = groups;
        ClientConfig::new(Arc::new(tls_client(&id, provider))).unwrap()
    };

    let retried = client_config(vec![kx_group::X25519, kx_group::SECP256R1]);
    let (mut c, mut s) = (client(&retried), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    // The parameters wait for the ClientHello that TLS goes on with.
    assert_eq!(peer_max_data(&s, Side::Client), None);
    assert_eq!(s.session.zero_rtt_accepted(), None);
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.log[..2], ["Initial data", "Initial data"]);
    assert_eq!(s.log[..2], ["Initial data", "Initial data"]);
    assert_eq!(peer_max_data(&s, Side::Client), Some(CLIENT_MAX_DATA));
    assert!(!c.session.is_handshaking() && !s.session.is_handshaking());

    // Without a common group there is nothing to retry with.
    let (mut c, mut s) = (
        client(&client_config(vec![kx_group::X25519])),
        server(&server_config),
    );
    let error = run(&mut c, &mut s).unwrap_err();
    assert_eq!(error.code, alert(AlertDescription::HandshakeFailure));
    assert!(s.session.tls_error().is_some());
}

/// RFC 9001 §8.1.
#[test]
fn an_alpn_mismatch_is_no_application_protocol() {
    let id = identity();
    let mut tls = tls_client(&id, native::default_provider());
    tls.alpn_protocols = vec![b"other".to_vec()];
    let client_config = ClientConfig::new(Arc::new(tls)).unwrap();
    let tls = tls_server(&id, native::default_provider());
    let server_config = ServerConfig::new(Arc::new(tls)).unwrap();
    let error = run(&mut client(&client_config), &mut server(&server_config)).unwrap_err();
    assert_eq!(error.code, TransportErrorCode::crypto(120));
}

#[test]
fn an_untrusted_certificate_ends_the_handshake() {
    let (client_config, _) = configs();
    let id = identity_under("another CA");
    let tls = tls_server(&id, native::default_provider());
    let server_config = ServerConfig::new(Arc::new(tls)).unwrap();
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    let error = run(&mut c, &mut s).unwrap_err();
    assert_eq!(error.code, alert(AlertDescription::UnknownCA));
    assert_eq!(
        c.session.write_handshake(&mut Vec::new()).err(),
        Some(error)
    );
    assert!(matches!(
        c.session.tls_error(),
        Some(Error::InvalidCertificate(_))
    ));
}

/// RFC 9001 §6.
#[test]
fn a_tls_key_update_is_an_unexpected_message() {
    let (client_config, server_config) = configs();
    let (mut c, mut s) = completed(&client_config, &server_config);
    for peer in [&mut c, &mut s] {
        let key_update = [0x18, 0, 0, 1, 0];
        let result = peer
            .session
            .read_handshake(EncryptionLevel::OneRtt, &key_update);
        assert_eq!(result.unwrap_err().code, TransportErrorCode::crypto(10));
    }
}

/// RFC 9001 §4.4.
#[test]
fn a_post_handshake_certificate_request_is_a_protocol_violation() {
    let (client_config, server_config) = configs();
    let (mut c, _) = completed(&client_config, &server_config);
    // Context "x"; signature_algorithms with ecdsa_secp256r1_sha256.
    let request = [
        0x0d, 0, 0, 12, 1, b'x', 0, 8, 0, 0x0d, 0, 4, 0, 2, 0x04, 0x03,
    ];
    let result = c.session.read_handshake(EncryptionLevel::OneRtt, &request);
    assert_eq!(result.unwrap_err().code, PROTOCOL_VIOLATION);
}
