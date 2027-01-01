//! Servers that choose their configuration by ClientHello.

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use browntls::server::ClientHello;

use super::*;
use crate::{ConfigError, ServerConfigChooser};

type Choice = Result<ServerConfig, AlertDescription>;

fn chooser(
    choose: impl Fn(ClientHello<'_>) -> Choice + Send + Sync + 'static,
) -> ServerConfigChooser {
    ServerConfigChooser::new(&native::default_provider(), choose).unwrap()
}

/// Always chooses `config`.
fn fixed(config: ServerConfig) -> ServerConfigChooser {
    chooser(move |_| Ok(config.clone()))
}

/// A choice that waits.
#[derive(Clone, Default)]
struct Gate {
    open: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

struct OnDrop(Arc<AtomicBool>);

impl Drop for OnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Gate {
    /// Makes `choice` once the gate is open.
    fn chooser(&self, choice: Choice) -> ServerConfigChooser {
        let gate = self.clone();
        let choose = move |_: ClientHello<'_>| {
            let (open, choice) = (gate.open.clone(), choice.clone());
            let guard = OnDrop(gate.dropped.clone());
            async move {
                let _guard = guard;
                poll_fn(|_| match open.load(Ordering::Relaxed) {
                    true => Poll::Ready(()),
                    false => Poll::Pending,
                })
                .await;
                choice
            }
        };
        ServerConfigChooser::new_async(&native::default_provider(), choose).unwrap()
    }

    fn open(&self) {
        self.open.store(true, Ordering::Relaxed);
    }

    fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Relaxed)
    }
}

fn poll(peer: &mut Peer) -> Result<bool, TransportError> {
    let mut cx = Context::from_waker(Waker::noop());
    peer.session.poll_server_config(&mut cx)
}

/// Nothing says anything about the connection yet.
fn assert_undecided(peer: &mut Peer) {
    assert!(peer.session.tls().is_none());
    assert!(peer.session.is_handshaking());
    assert_eq!(peer.session.peer_transport_parameters(), None);
    assert_eq!(peer.session.zero_rtt_accepted(), None);
    assert!(peer.session.zero_rtt_keys().is_none());
    assert_eq!(peer.session.alpn_protocol(), None);
    assert_eq!(peer.session.server_name(), None);
    let exported = peer.session.export_keying_material(&mut [0; 8], b"x", None);
    assert_eq!(exported, Err(CryptoError::NotReady));
    let (flights, changes) = peer.take_output();
    assert!(flights.is_empty() && changes.is_empty());
}

#[test]
fn the_client_hello_decides_on_the_configuration() {
    // Two certificates for `localhost`, each for clients of one protocol.
    let protocols: [&[u8]; 2] = [b"one", b"two"];
    let ids = [identity_under("one"), identity_under("two")];
    let servers = [0, 1].map(|index| {
        let mut tls = tls_server(&ids[index], native::default_provider());
        tls.alpn_protocols = vec![protocols[index].to_vec()];
        ServerConfig::new(Arc::new(tls)).unwrap()
    });
    let server_config = chooser(move |hello| {
        assert_eq!(hello.server_name(), Some("localhost"));
        let offered = hello.alpn().and_then(|mut offered| offered.next());
        let index = protocols.iter().position(|name| Some(*name) == offered);
        Ok(servers[index.unwrap()].clone())
    });
    for (id, protocol) in ids.iter().zip(protocols) {
        let mut tls = tls_client(id, native::default_provider());
        tls.alpn_protocols = vec![protocol.to_vec()];
        let client_config = ClientConfig::new(Arc::new(tls)).unwrap();
        let (c, s) = completed(&client_config, &server_config);
        assert_eq!(c.session.alpn_protocol(), Some(protocol));
        assert_eq!(s.session.alpn_protocol(), Some(protocol));
        assert_eq!(s.session.server_name(), Some("localhost"));
        assert_eq!(peer_max_data(&s, Side::Client), Some(CLIENT_MAX_DATA));
        assert_eq!(peer_max_data(&c, Side::Server), Some(SERVER_MAX_DATA));
        assert_eq!(s.log[..2], ["Initial data", "Handshake keys"]);
    }
}

/// The transport parameters are fixed before the choice.
#[test]
fn a_configuration_for_one_path_contradicts_an_offer_of_several() {
    let id = identity();
    let client_config = tls_client(&id, native::default_provider());
    let client_config = ClientConfig::new(Arc::new(client_config)).unwrap();
    let server_config = ServerConfig::new(Arc::new(tls_server(&id, one_path_provider())));
    let server_config = fixed(server_config.unwrap());

    let mut params = TransportParameters::default();
    for max_path_id in [None, Some(0)] {
        params.initial_max_path_id = max_path_id;
        let mut c = client(&client_config);
        let mut s = server_with(&server_config, params.encode(Side::Server).unwrap());
        let result = run(&mut c, &mut s).map_err(|error| error.code);
        let expected = match max_path_id {
            None => Ok(()),
            Some(_) => Err(TransportErrorCode::INTERNAL_ERROR),
        };
        assert_eq!(result, expected);
        // The peer does not learn why.
        assert_eq!(s.session.tls_error().is_some(), max_path_id.is_some());
    }
}

#[test]
fn a_choice_can_wait() {
    let (client_config, server_config) = configs();
    let gate = Gate::default();
    let server_config = gate.chooser(Ok(server_config));
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    assert_eq!(poll(&mut s), Ok(false));
    assert_undecided(&mut s);

    // In pieces, and the choice starts with the last.
    let hello = c.take_output().0.remove(0).1;
    let (last, start) = hello.split_last().unwrap();
    for byte in start {
        s.read(&[(EncryptionLevel::Initial, vec![*byte])]).unwrap();
    }
    assert!(!s.session.is_choosing_config());
    assert_undecided(&mut s);
    s.read(&[(EncryptionLevel::Initial, vec![*last])]).unwrap();
    for _ in 0..2 {
        assert!(s.session.is_choosing_config());
        assert_undecided(&mut s);
        assert_eq!(poll(&mut s), Ok(false));
    }
    // A retransmission has no new data.
    s.read(&[(EncryptionLevel::Initial, Vec::new())]).unwrap();

    gate.open();
    assert_eq!(poll(&mut s), Ok(true));
    assert!(gate.is_dropped() && !s.session.is_choosing_config());
    assert_eq!(poll(&mut s), Ok(false));
    run(&mut c, &mut s).unwrap();
    assert!(!c.session.is_handshaking() && !s.session.is_handshaking());
    assert_eq!(poll(&mut c), Ok(false));
}

/// The client gets the alert, and nothing revives the session.
#[test]
fn a_server_can_refuse_a_client() {
    let (client_config, _) = configs();
    let refusal: Choice = Err(AlertDescription::UnrecognisedName);
    let gate = Gate::default();
    gate.open();
    let now = refusal.clone();
    for server_config in [chooser(move |_| now.clone()), gate.chooser(refusal)] {
        let mut s = server(&server_config);
        let read = s.read(&client(&client_config).take_output().0);
        let error = read.and_then(|()| poll(&mut s).map(|_| ())).unwrap_err();
        assert_eq!(error.code, alert(AlertDescription::UnrecognisedName));
        assert_eq!(s.session.tls_error(), None);
        assert!(s.session.is_handshaking());
        assert_eq!(poll(&mut s), Ok(false));
        let written = s.session.write_handshake(&mut Vec::new());
        assert_eq!(written.err(), Some(error));
    }
}

/// The transport must hear of it if its caller survives the panic.
#[test]
fn a_choice_that_panics_fails_the_session() {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let (client_config, _) = configs();
    let provider = native::default_provider();
    let later = ServerConfigChooser::new_async(&provider, |_| async { panic!("a bug") });
    for server_config in [chooser(|_| panic!("a bug")), later.unwrap()] {
        let mut s = server(&server_config);
        let hello = client(&client_config).take_output().0;
        let choice = AssertUnwindSafe(|| s.read(&hello).and_then(|()| poll(&mut s)));
        assert!(catch_unwind(choice).is_err());
        assert_eq!(poll(&mut s), Ok(false));
        let written = s.session.write_handshake(&mut Vec::new()).err();
        let error = written.unwrap();
        assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
        let read = s.session.read_handshake(EncryptionLevel::Initial, b"x");
        assert_eq!(read, Err(error));
    }
}

/// The client has no more to say in Initial packets, and other levels have no
/// keys. Both can be forged or a mistake, and both end the choice.
#[test]
fn data_during_the_choice_is_a_protocol_violation() {
    let (client_config, server_config) = configs();
    for level in [
        EncryptionLevel::Initial,
        EncryptionLevel::ZeroRtt,
        EncryptionLevel::Handshake,
        EncryptionLevel::OneRtt,
    ] {
        let gate = Gate::default();
        let mut s = server(&gate.chooser(Ok(server_config.clone())));
        s.read(&client(&client_config).take_output().0).unwrap();
        assert!(!gate.is_dropped());
        let error = s.session.read_handshake(level, b"x").unwrap_err();
        assert_eq!(error.code, PROTOCOL_VIOLATION);
        assert!(gate.is_dropped());
        gate.open();
        assert_eq!(poll(&mut s), Ok(false));
        assert!(s.session.tls().is_none());
        let again = s.session.read_handshake(EncryptionLevel::Initial, b"x");
        assert_eq!(again, Err(error));
    }
}

/// RFC 9001 §4.1.3: also in one piece with the ClientHello.
#[test]
fn data_behind_the_client_hello_is_a_protocol_violation() {
    let (client_config, server_config) = configs();
    let mut hello = client(&client_config).take_output().0;
    hello[0].1.push(1);
    let error = server(&fixed(server_config)).read(&hello).unwrap_err();
    assert_eq!(error.code, PROTOCOL_VIOLATION);
}

#[test]
fn nothing_is_chosen_for_a_bad_client_hello() {
    let (client_config, server_config) = configs();
    let hello = client(&client_config).take_output().0.remove(0).1;
    // Without transport parameters (RFC 9001 §8.2): their number becomes one
    // that nobody uses. They start with a two-byte length.
    let params = params(CLIENT_MAX_DATA);
    let at = hello
        .windows(params.len())
        .position(|bytes| bytes == params)
        .unwrap();
    let mut without_params = hello.clone();
    assert_eq!(without_params[at - 4..at - 2], [0, 0x39]);
    without_params[at - 4] = 0xfe;

    for (hello, expected) in [
        // EndOfEarlyData.
        (vec![5, 0, 0, 0], AlertDescription::UnexpectedMessage),
        (without_params, AlertDescription::MissingExtension),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let (counter, config) = (calls.clone(), server_config.clone());
        let choosing = chooser(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
            Ok(config.clone())
        });
        let hello = [(EncryptionLevel::Initial, hello)];
        let mut s = server(&choosing);
        let error = s.read(&hello).unwrap_err();
        assert_eq!(error.code, alert(expected));
        assert!(s.session.tls_error().is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        // As without a choice.
        let fixed = server(&server_config).read(&hello);
        assert_eq!(fixed, Err(error));
    }
}

/// RFC 9000 §7.4.1.
#[test]
fn zero_rtt_depends_on_the_limits_as_without_a_choice() {
    let (client_config, server_config) = zero_rtt_configs();
    let server_config = fixed(server_config);
    for (max_data, accepted) in [(SERVER_MAX_DATA, true), (SERVER_MAX_DATA - 1, false)] {
        for _ in 0..4 {
            completed(&client_config, &server_config);
        }
        let mut c = client(&client_config);
        let mut s = server_with(&server_config, params(max_data));
        s.read(&c.take_output().0).unwrap();
        assert_eq!(s.session.zero_rtt_accepted(), Some(accepted));
        assert_eq!(s.session.zero_rtt_keys().is_some(), accepted);
        run(&mut c, &mut s).unwrap();
        assert_eq!(c.session.zero_rtt_accepted(), Some(accepted));
        assert_eq!(peer_max_data(&c, Side::Server), Some(max_data));
    }
    // Malformed parameters cannot be compared.
    let mut c = client(&client_config);
    let mut s = server_with(&server_config, vec![4]);
    s.read(&c.take_output().0).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), Some(false));
}

/// A ticket of one configuration is of no use with another.
#[test]
fn configurations_do_not_resume_each_others_sessions() {
    let id = identity();
    let mut tls = tls_client(&id, native::default_provider());
    tls.enable_early_data = true;
    let client_config = ClientConfig::new(Arc::new(tls)).unwrap();
    let configs = [(); 2].map(|()| {
        let mut tls = tls_server(&id, native::default_provider());
        tls.max_early_data_size = u32::MAX;
        ServerConfig::new(Arc::new(tls)).unwrap()
    });
    let round = Arc::new(AtomicUsize::new(0));
    let counter = round.clone();
    let server_config = chooser(move |_| Ok(configs[counter.load(Ordering::Relaxed)].clone()));
    for (index, expected) in [(0, false), (0, true), (1, false)] {
        round.store(index, Ordering::Relaxed);
        let (c, s) = completed(&client_config, &server_config);
        for peer in [c, s] {
            assert_eq!(peer.session.zero_rtt_accepted(), Some(expected));
        }
    }
}

/// The configuration is chosen once, by the first ClientHello.
#[test]
fn a_hello_retry_request_follows_the_choice() {
    let id = identity();
    let provider = |groups| {
        let mut provider = native::default_provider();
        provider.kx_groups = groups;
        provider
    };
    let both = vec![kx_group::X25519, kx_group::SECP256R1];
    let client_config = tls_client(&id, provider(both));
    let client_config = ClientConfig::new(Arc::new(client_config)).unwrap();
    let tls = tls_server(&id, provider(vec![kx_group::SECP256R1]));
    let config = ServerConfig::new(Arc::new(tls)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let server_config = chooser(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(config.clone())
    });
    let (mut c, mut s) = (client(&client_config), server(&server_config));
    s.read(&c.take_output().0).unwrap();
    assert_eq!(peer_max_data(&s, Side::Client), None);
    assert_eq!(s.session.zero_rtt_accepted(), None);
    run(&mut c, &mut s).unwrap();
    assert_eq!(s.log[..2], ["Initial data", "Initial data"]);
    assert_eq!(peer_max_data(&s, Side::Client), Some(CLIENT_MAX_DATA));
    assert!(!c.session.is_handshaking() && !s.session.is_handshaking());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn a_chooser_needs_the_suite_of_initial_packets() {
    let mut provider = native::default_provider();
    provider.cipher_suites.clear();
    let result = ServerConfigChooser::new(&provider, |_| Err(AlertDescription::InternalError));
    assert_eq!(result.err(), Some(ConfigError::InitialSuiteRequired));
}

/// RFC 9368 §2.3: the client's parameters decide on the version, and that on
/// the server's.
#[test]
fn a_server_can_wait_for_its_parameters() {
    fn check(client_config: &ClientConfig, server_config: &impl ServerCrypto) {
        let (mut c, mut s) = (client(client_config), open_server(server_config));
        let hello = c.take_output().0.remove(0).1;
        let (last, start) = hello.split_last().unwrap();
        s.read(&[(EncryptionLevel::Initial, start.to_vec())])
            .unwrap();
        assert_eq!(s.session.undecided_client_parameters(), None);
        let too_early = s.session.set_version(Version::V2);
        assert!(matches!(too_early, Err(CryptoError::Other(_))));
        assert_undecided(&mut s);
        s.read(&[(EncryptionLevel::Initial, vec![*last])]).unwrap();
        let offered = s.session.undecided_client_parameters().unwrap();
        let offered = TransportParameters::decode(Side::Client, offered).unwrap();
        assert_eq!(offered.initial_max_data, CLIENT_MAX_DATA);
        assert_undecided(&mut s);

        let unknown = Version(0xff00_001d);
        let result = s.session.set_version(unknown);
        assert_eq!(result, Err(CryptoError::UnsupportedVersion(unknown)));
        // The last one counts.
        for version in [Version::V1, Version::V2, Version::V1] {
            assert_eq!(s.session.set_version(version), Ok(()));
        }
        s.session
            .set_transport_parameters(params(SERVER_MAX_DATA))
            .unwrap();
        assert_eq!(s.session.undecided_client_parameters(), None);
        run(&mut c, &mut s).unwrap();
        for session in [&mut c.session, &mut s.session] {
            assert_eq!(session.set_version(Version::V1), Ok(()));
            let too_late = session.set_version(Version::V2);
            assert!(matches!(too_late, Err(CryptoError::Other(_))));
        }
        assert!(!c.session.is_handshaking() && !s.session.is_handshaking());
        assert_eq!(peer_max_data(&c, Side::Server), Some(SERVER_MAX_DATA));
        let again = s.session.set_transport_parameters(params(1));
        assert_eq!(again.unwrap_err().code, TransportErrorCode::INTERNAL_ERROR);
    }
    let (client_config, server_config) = configs();
    check(&client_config, &server_config);
    check(&client_config, &fixed(server_config));
}

/// The version waits with the transport parameters for the configuration.
#[test]
fn a_late_choice_keeps_the_version() {
    let (client_config, config) = configs();
    let gate = Gate::default();
    let (mut c, mut s) = (
        client(&client_config),
        open_server(&gate.chooser(Ok(config))),
    );
    s.read(&c.take_output().0).unwrap();
    s.session.set_version(Version::V2).unwrap();
    let params = params(SERVER_MAX_DATA);
    s.session.set_transport_parameters(params).unwrap();
    assert_eq!(poll(&mut s), Ok(false));
    assert!(s.session.set_version(Version::V1).is_err());
    gate.open();
    assert_eq!(poll(&mut s), Ok(true));
    c.session.set_version(Version::V2).unwrap();
    run(&mut c, &mut s).unwrap();
    for session in [&c.session, &s.session] {
        assert!(!session.is_handshaking());
        let tls = session.tls().unwrap();
        assert_eq!(tls.original_version(), quic::Version::V1);
        assert_eq!(tls.version(), quic::Version::V2);
    }
}

/// Without a decision to make, the parameters may come first.
#[test]
fn parameters_may_come_before_the_client_hello() {
    let (client_config, server_config) = configs();
    let (mut c, mut s) = (client(&client_config), open_server(&server_config));
    s.session
        .set_transport_parameters(params(SERVER_MAX_DATA))
        .unwrap();
    run(&mut c, &mut s).unwrap();
    assert_eq!(peer_max_data(&c, Side::Server), Some(SERVER_MAX_DATA));
}

#[test]
fn a_server_that_waits_for_its_parameters_accepts_early_data() {
    let (client_config, server_config) = zero_rtt_configs();
    completed(&client_config, &server_config);
    let (mut c, mut s) = (client(&client_config), open_server(&server_config));
    let hello = c.take_output().0;
    s.read(&hello).unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), None);
    s.session
        .set_transport_parameters(params(SERVER_MAX_DATA))
        .unwrap();
    assert_eq!(s.session.zero_rtt_accepted(), Some(true));
    assert!(s.session.zero_rtt_keys().is_some());

    // Data behind the ClientHello ends it, as it does in any other server.
    let mut s = open_server(&server_config);
    s.read(&hello).unwrap();
    let error = s.session.read_handshake(EncryptionLevel::Initial, b"x");
    assert_eq!(error.unwrap_err().code, PROTOCOL_VIOLATION);
    let error = s.session.set_transport_parameters(params(SERVER_MAX_DATA));
    assert_eq!(error.unwrap_err().code, PROTOCOL_VIOLATION);
}
