//! Versions of QUIC (RFC 9368, RFC 9369) with real sessions.

use core::any::Any;
use core::time::Duration;

use bluequic_core::{self as quic, Event, ServerVersions, Version};
use browntls::ech::{EchConfig, EchMode, EchServerConfig, EchServerKey, EchStatus};
use browntls::quic::Connection;

use super::connection::{Pair, use_second_path, with_paths, write};
use super::*;

const V1: Version = Version::V1;
const V2: Version = Version::V2;

/// How a connection ended up.
struct Outcome {
    version: Version,
    is_resumed: bool,
    took_early_data: bool,
    retried_hello: bool,
}

fn pair(server: impl ServerCrypto + 'static, versions: &[Version]) -> Pair {
    Pair::with(Arc::new(server), |config| {
        config.versions = ServerVersions::new(versions);
    })
}

/// Connects a client with these versions that starts in the first one, sends
/// data under several generations of keys, and compares both sides.
fn connect(pair: &mut Pair, client: &ClientConfig, versions: &[Version]) -> Outcome {
    let mut config = quic::ClientConfig::new(Arc::new(client.clone()));
    config.versions = versions.to_vec();
    config.first_version = versions[0];
    pair.connect_with(config, "localhost");
    pair.server.received.clear();
    let mut expected = Vec::new();
    if pair.client().open(quic::Dir::Uni).is_some() {
        write(pair.client(), b"early");
        expected.extend_from_slice(b"early");
    }
    let offered = !expected.is_empty();
    pair.run(Duration::from_millis(300));
    let rejected = pair.client.events.contains(&Event::ZeroRttRejected);
    if rejected {
        expected.clear();
    }
    for _ in 0..3 {
        write(pair.client(), b"data");
        expected.extend_from_slice(b"data");
        pair.run(Duration::from_millis(300));
        let now = pair.now;
        assert!(pair.client().update_keys(now));
    }
    assert_eq!(pair.server.received, expected);
    let sides = [&mut pair.client, &mut pair.server].map(|host| {
        assert!(host.events.contains(&Event::HandshakeConfirmed));
        let connection = &mut host.connection.as_mut().unwrap().1;
        let session: &dyn Any = connection.session();
        let tls = session.downcast_ref::<TlsSession>().unwrap().tls().unwrap();
        let (is_resumed, retried_hello) = match tls.handshake_kind().unwrap() {
            browntls::HandshakeKind::Resumed => (true, false),
            browntls::HandshakeKind::FullWithHelloRetryRequest => (false, true),
            _ => (false, false),
        };
        let took_early_data = match tls {
            Connection::Client(conn) => conn.is_early_data_accepted(),
            Connection::Server(conn) => conn.is_early_data_accepted(),
        };
        assert_eq!(u32::from(tls.version()), connection.version().0);
        (
            connection.version(),
            is_resumed,
            took_early_data,
            retried_hello,
        )
    });
    assert_eq!(sides[0], sides[1]);
    let (version, is_resumed, took_early_data, retried_hello) = sides[0];
    assert_eq!(took_early_data, offered && !rejected);
    Outcome {
        version,
        is_resumed,
        took_early_data,
        retried_hello,
    }
}

/// RFC 9368 §2.3, also after a Retry packet.
#[test]
fn a_server_changes_the_version_of_a_connection() {
    let (client, server) = configs();
    let cases = [
        (&[V2][..], &[V2][..], V2),
        (&[V2, V1], &[V1, V2], V2),
        (&[V1, V2], &[V2, V1], V1),
        (&[V2, V1], &[V1], V1),
    ];
    for (of_server, of_client, expected) in cases {
        for retry in [false, true] {
            let mut pair = pair(server.clone(), of_server);
            pair.retry = retry;
            let outcome = connect(&mut pair, &client, of_client);
            assert_eq!(outcome.version, expected, "{of_server:?} {of_client:?}");
        }
    }
}

/// RFC 9368 §2.1.
#[test]
fn a_client_starts_again_in_another_version() {
    let (client, server) = configs();
    for (first, second) in [(V1, V2), (V2, V1)] {
        let mut pair = pair(server.clone(), &[second]);
        let outcome = connect(&mut pair, &client, &[first, second]);
        assert_eq!(outcome.version, second);
    }
}

/// The keys of each exchange belong to the version that the server chose.
#[cfg(feature = "extended-key-update")]
#[test]
fn a_connection_exchanges_keys_in_every_version() {
    let (client, server) = extended_configs(&native::default_provider(), true, true);
    let cases = [
        (&[V2][..], &[V2][..], V2),
        (&[V2, V1], &[V1, V2], V2),
        (&[V1, V2], &[V2, V1], V1),
        (&[V2], &[V1, V2], V2),
    ];
    for (of_server, of_client, expected) in cases {
        let mut pair = Pair::with(Arc::new(server.clone()), |config| {
            config.versions = ServerVersions::new(of_server);
            let transport = Arc::make_mut(&mut config.transport);
            transport.extended_key_update_spacing = Duration::ZERO;
        });
        let outcome = connect(&mut pair, &client, of_client);
        assert_eq!(outcome.version, expected, "{of_server:?} {of_client:?}");
        pair.run(Duration::from_millis(300));
        for host in [&mut pair.client, &mut pair.server] {
            let connection = &mut host.connection.as_mut().unwrap().1;
            assert!(connection.uses_extended_key_update());
            assert_eq!(connection.key_generation(), 3);
        }
    }
}

/// RFC 10069 §2.4: the nonce of a path, with the keys of each version. Also
/// after a start in another version, which offers paths anew.
#[test]
fn a_connection_uses_several_paths_in_every_version() {
    let (client, server) = configs();
    let cases = [
        (&[V2][..], &[V2][..], V2),
        (&[V2, V1], &[V1, V2], V2),
        (&[V2], &[V1, V2], V2),
        (&[V1], &[V2, V1], V1),
    ];
    for (of_server, of_client, expected) in cases {
        let mut pair = Pair::with(Arc::new(server.clone()), |config| {
            config.versions = ServerVersions::new(of_server);
            config.transport = with_paths(2);
        });
        let mut config = quic::ClientConfig::new(Arc::new(client.clone()));
        config.versions = of_client.to_vec();
        config.first_version = of_client[0];
        config.transport = with_paths(2);
        pair.connect_with(config, "localhost");
        pair.run(Duration::from_millis(200));
        assert_eq!(pair.client().version(), expected);
        use_second_path(&mut pair);
    }
}

/// The version changes before the HelloRetryRequest and stays.
#[test]
fn the_version_changes_with_a_hello_retry_request() {
    let id = identity();
    let provider = |groups| {
        let mut provider = native::default_provider();
        provider.kx_groups = groups;
        provider
    };
    let tls = tls_server(&id, provider(vec![kx_group::SECP256R1]));
    let server = ServerConfig::new(Arc::new(tls)).unwrap();
    for (of_server, of_client) in [([V2, V1], [V1, V2]), ([V1, V2], [V2, V1])] {
        // A client remembers the group that the server wants.
        let both = provider(vec![kx_group::X25519, kx_group::SECP256R1]);
        let client = ClientConfig::new(Arc::new(tls_client(&id, both))).unwrap();
        let outcome = connect(&mut pair(server.clone(), &of_server), &client, &of_client);
        assert_eq!(outcome.version, of_server[0]);
        assert!(outcome.retried_hello);
    }
}

/// RFC 9369 §4.1, §5: 0-RTT keeps the version that the client started in, and
/// a ticket belongs to the version that the server chose.
#[test]
fn tickets_belong_to_the_version_of_their_connection() {
    for (first, then) in [(V1, V1), (V2, V2), (V1, V2), (V2, V1)] {
        let (client, server) = zero_rtt_configs();
        let other = if then == V1 { V2 } else { V1 };
        let connect = |of_server: [Version; 2], of_client: [Version; 2]| {
            connect(&mut pair(server.clone(), &of_server), &client, &of_client)
        };
        let second = if first == V1 { V2 } else { V1 };
        let outcome = connect([then, other], [first, second]);
        assert_eq!(outcome.version, then);
        assert!(!outcome.is_resumed);

        // In the other version there is nothing to resume.
        let outcome = connect([other, then], [other, then]);
        assert!(!outcome.is_resumed && !outcome.took_early_data);

        // In its own there is, with 0-RTT, even if the version changes again.
        let outcome = connect([other, then], [then, other]);
        assert_eq!(outcome.version, other);
        assert!(outcome.is_resumed && outcome.took_early_data);
    }
}

/// With Encrypted Client Hello the server decides by the outer ClientHello, and
/// the transport then checks the parameters of the inner one.
#[test]
fn the_version_changes_under_encrypted_client_hello() {
    let id = identity();
    let suites = native::hpke::ALL_SUPPORTED_SUITES;
    let key = EchServerKey::generate(7, "localhost", 0, suites).unwrap();
    let ech = EchServerConfig::new(vec![key]).unwrap();
    let offer = EchConfig::new(ech.ech_config_list(), suites).unwrap();
    let mut client = tls_client(&id, native::default_provider());
    client.ech_mode = Some(EchMode::Enable(offer));
    let client = ClientConfig::new(Arc::new(client)).unwrap();
    let mut server = tls_server(&id, native::default_provider());
    server.ech = Some(Arc::new(ech));
    let server = ServerConfig::new(Arc::new(server)).unwrap();
    for (of_server, of_client) in [([V2, V1], [V1, V2]), ([V1, V2], [V2, V1])] {
        let mut pair = pair(server.clone(), &of_server);
        let outcome = connect(&mut pair, &client, &of_client);
        assert_eq!(outcome.version, of_server[0]);
        let session: &dyn Any = pair.client().session();
        let tls = session.downcast_ref::<TlsSession>().unwrap().tls().unwrap();
        let Connection::Client(tls) = tls else {
            panic!("a client");
        };
        assert_eq!(tls.ech_status(), EchStatus::Accepted);
    }
}
