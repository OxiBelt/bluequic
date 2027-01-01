//! Versions of QUIC (RFC 9368, RFC 9369) and the QUIC bit (RFC 9287) on a
//! simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use bluequic_core::testing::{TestCrypto, TestSession};
use bluequic_tokio::bluequic::{
    ClientConfig, ConnectionError as Lost, ServerConfig, ServerVersions, TransportConfig, Version,
};
use bluequic_tokio::{Connection, ConnectionError, Endpoint, WriteError};
use network::Conditions;
use peers::*;
use tokio::time::{Instant, sleep, timeout};

const V1: Version = Version::V1;
const V2: Version = Version::V2;

fn server(versions: &[Version]) -> ServerConfig {
    let mut config = server_config();
    config.versions = ServerVersions::new(versions);
    config
}

/// A client with these versions that starts in `first`.
fn client(versions: &[Version], first: Version) -> ClientConfig {
    let mut config = client_config();
    config.versions = versions.to_vec();
    config.first_version = first;
    config
}

fn lossy() -> Conditions {
    Conditions {
        loss: 100,
        duplicate: 50,
        jitter: Duration::from_millis(15),
        ..Conditions::default()
    }
}

/// A server that waits for a client that gave up fails the test.
async fn soon<T>(future: impl Future<Output = T>) -> T {
    let result = timeout(Duration::from_secs(60), future).await;
    result.unwrap()
}

async fn exchange(client: &Connection, server: Connection) {
    tokio::spawn(echo(server));
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(200_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}

/// Has peers with these versions connect on a bad network, a few times, and
/// returns the version in which they started and the one they ended up with.
async fn negotiate(of_server: &[Version], config: &ClientConfig) -> (Version, Version) {
    let mut outcome = None;
    for seed in 1..=10 {
        let pair = Pair::with(seed, lossy(), server(of_server));
        let accepting = async {
            let incoming = pair.server.accept().await.unwrap();
            let first = incoming.version();
            (first, incoming.accept().unwrap().await.unwrap())
        };
        let connecting = pair.client.connect(config.clone(), SERVER, "localhost");
        let (client, (first, server)) =
            soon(async { tokio::join!(connecting.unwrap(), accepting) }).await;
        let client = client.unwrap();
        assert_eq!(client.version(), server.version());
        let versions = (first, client.version());
        assert_eq!(*outcome.get_or_insert(versions), versions);
        exchange(&client, server).await;
    }
    outcome.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_connection_can_start_in_version_2() {
    assert_eq!(negotiate(&[V1, V2], &client(&[V2], V2)).await, (V2, V2));
}

/// RFC 9368 §2.3.
#[tokio::test(start_paused = true)]
async fn the_server_chooses_among_compatible_versions() {
    let both = client(&[V2, V1], V1);
    assert_eq!(negotiate(&[V2, V1], &both).await, (V1, V2));
    assert_eq!(negotiate(&[V1, V2], &both).await, (V1, V1));
    let only = client(&[V1], V1);
    assert_eq!(negotiate(&[V2, V1], &only).await, (V1, V1));
}

/// RFC 9368 §2.1.
#[tokio::test(start_paused = true)]
async fn a_client_starts_again_in_a_version_of_the_server() {
    assert_eq!(negotiate(&[V2], &client(&[V1, V2], V1)).await, (V2, V2));
    assert_eq!(negotiate(&[V1], &client(&[V2, V1], V2)).await, (V1, V1));
}

/// The I/O layer adds no delay of its own to the round trip that this costs.
#[tokio::test(start_paused = true)]
async fn starting_again_costs_one_round_trip() {
    let pair = Pair::with(1, Conditions::default(), server(&[V2]));
    let mut took = Vec::new();
    for first in [V2, V1] {
        let start = Instant::now();
        let (client, _server) = soon(pair.connect(client(&[V1, V2], first))).await;
        took.push(start.elapsed());
        assert_eq!(client.version(), V2);
    }
    let round_trip = 2 * Conditions::default().delay;
    let extra = took[1] - took[0];
    assert!(extra >= round_trip && extra < round_trip + Duration::from_millis(5));
}

#[tokio::test(start_paused = true)]
async fn without_a_common_version_the_connection_fails() {
    let pair = Pair::with(1, Conditions::default(), server(&[V2]));
    let connecting = pair.client.connect(client(&[V1], V1), SERVER, "localhost");
    let error = connecting.unwrap().await.unwrap_err();
    let ConnectionError::Lost(Lost::VersionMismatch { supported }) = error else {
        panic!("{error:?}");
    };
    assert!(supported.contains(&V2) && !supported.contains(&V1));
}

#[tokio::test(start_paused = true)]
async fn an_address_is_proven_in_every_version() {
    let mut config = client(&[V1, V2], V1);
    for versions in [&[V1][..], &[V2], &[V2, V1]] {
        let pair = Pair::with(1, Conditions::default(), server(versions));
        let accepting = async {
            pair.server.accept().await.unwrap().retry();
            let incoming = pair.server.accept().await.unwrap();
            assert!(incoming.remote_address_validated());
            incoming.accept().unwrap().await.unwrap()
        };
        let connecting = pair.client.connect(config.clone(), SERVER, "localhost");
        let (connection, server) =
            soon(async { tokio::join!(connecting.unwrap(), accepting) }).await;
        let connection = connection.unwrap();
        assert_eq!(connection.version(), versions[0]);
        exchange(&connection, server).await;
        // In the version of the connection it is from (RFC 9369 §5).
        config.token = connection.new_token().await.unwrap();
        config.first_version = connection.version();
        let connecting = pair.client.connect(config.clone(), SERVER, "localhost");
        let incoming = pair.server.accept().await.unwrap();
        assert!(incoming.remote_address_validated());
        drop((incoming, connecting));
        config = client(&[V1, V2], V1);
    }
}

/// What was sent early to a server that lacks the version is lost like early
/// data that a server refuses, and the handles go on.
#[tokio::test(start_paused = true)]
async fn early_data_does_not_survive_starting_again() {
    let mut config = server(&[V1]);
    config.crypto = Arc::new(TestCrypto::new(5).with_zero_rtt());
    let pair = Pair::with(1, Conditions::default(), config);
    let (connection, _server) = pair.connect(client(&[V1, V2], V1)).await;
    // The ticket comes after the handshake.
    sleep(Duration::from_millis(100)).await;
    let ticket = connection.with_session(|session| {
        let session: &dyn Any = session;
        let session = session.downcast_ref::<TestSession>().unwrap();
        session.ticket().unwrap().to_vec()
    });
    // The same address with a server that has version 2 only.
    let changed = Endpoint::builder(endpoint_config(6)).server(server(&[V2]));
    let changed = changed.start(pair.network.socket(SERVER)).unwrap();

    let mut config = client(&[V1, V2], V1);
    config.crypto = Arc::new(TestCrypto::new(4).with_ticket(&ticket));
    let connecting = pair.client.connect(config, SERVER, "localhost").unwrap();
    let (connection, completed) = connecting.into_early();
    let mut early = connection.open_uni().await.unwrap();
    early.write_all(b"early").await.unwrap();
    let accepting = async { changed.accept().await.unwrap().accept().unwrap().await };
    let (completed, accepted) = soon(async { tokio::join!(completed, accepting) }).await;
    completed.unwrap();
    assert_eq!(early.write(b"x").await, Err(WriteError::ZeroRttRejected));
    assert_eq!(connection.version(), V2);
    exchange(&connection, accepted.unwrap()).await;
}

/// Someone who waits to open a stream hears of the limits of the server also if
/// they come in the second attempt.
#[tokio::test(start_paused = true)]
async fn a_stream_can_wait_while_the_client_starts_again() {
    let pair = Pair::with(1, Conditions::default(), server(&[V2]));
    let connecting = pair
        .client
        .connect(client(&[V1, V2], V1), SERVER, "localhost");
    let (connection, _) = connecting.unwrap().into_early();
    let opening = async { tokio::join!(connection.open_bi(), connection.open_uni()) };
    let ((bidi, uni), _server) = soon(async { tokio::join!(opening, pair.accept()) }).await;
    assert!(bidi.is_ok() && uni.is_ok());
    assert_eq!(connection.version(), V2);
}

/// RFC 9287. Either side can turn it off for both.
#[tokio::test(start_paused = true)]
async fn the_quic_bit_varies_if_both_sides_take_it() {
    for (by_client, by_server) in [(true, true), (true, false), (false, true)] {
        let transport = |greases| {
            let mut config = TransportConfig::default();
            config.grease_quic_bit = greases;
            Arc::new(config)
        };
        let mut server = server_config();
        server.transport = transport(by_server);
        let mut client = client_config();
        client.transport = transport(by_client);
        let pair = Pair::with(1, lossy(), server);
        let (client, server) = pair.connect(client).await;
        exchange(&client, server).await;
        for sender in [CLIENT, SERVER] {
            let varies = pair.network.has_greased(sender);
            assert_eq!(varies, by_client && by_server, "{sender}");
        }
    }
}
