//! Versions of QUIC with TLS (RFC 9368, RFC 9369), on a simulated network.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;
mod network;
mod peers;

use std::sync::Arc;
use std::time::Duration;

use bluequic_tokio::bluequic::crypto::Session;
use bluequic_tokio::bluequic::{
    ClientConfig, EndpointConfig, ServerConfig, ServerVersions, Version,
};
use bluequic_tokio::tls::bluequic_tls::{self, Random, ResetKey, ServerConfigChooser, TokenKey};
use bluequic_tokio::{Connection, Endpoint, EndpointBuilder};
use browntls::HandshakeKind;
use browntls::crypto::native;
use network::{Conditions, Network};
use peers::{CLIENT, SERVER, echo, pattern, read_all, send_all};
use tokio::time::{Instant, sleep, timeout};

const V1: Version = Version::V1;
const V2: Version = Version::V2;

/// Longer than a client waits before it sends again.
const SLOW: Duration = Duration::from_secs(4);

struct Peers {
    client: Endpoint,
    server: Endpoint,
    config: ClientConfig,
    /// The server validates the client's address first.
    retry: bool,
}

fn builder(seed: u8) -> EndpointBuilder {
    let provider = native::default_provider();
    let reset_key = ResetKey::new(&provider, &[seed; 32]).unwrap();
    let random = Arc::new(Random::new(&provider));
    Endpoint::builder(EndpointConfig::new(random, Arc::new(reset_key)))
}

/// A server with these versions.
fn server_config(tls: bluequic_tls::ServerConfig, versions: &[Version]) -> ServerConfig {
    let token_key = TokenKey::new(&native::default_provider(), &[3; 32]).unwrap();
    let mut config = ServerConfig::new(Arc::new(tls), Arc::new(token_key));
    config.versions = ServerVersions::new(versions);
    config
}

impl Peers {
    /// The client has both versions and prefers the second.
    fn new(
        seed: u64,
        (client, server): (bluequic_tls::ClientConfig, ServerConfig),
        configure: impl FnOnce(EndpointBuilder) -> EndpointBuilder,
    ) -> Self {
        let conditions = Conditions {
            loss: 50,
            duplicate: 50,
            jitter: Duration::from_millis(15),
            ..Conditions::default()
        };
        let network = Network::new(seed, conditions);
        let mut config = ClientConfig::new(Arc::new(client));
        config.versions = vec![V2, V1];
        Self {
            client: configure(builder(2)).start(network.socket(CLIENT)).unwrap(),
            server: builder(1)
                .server(server)
                .start(network.socket(SERVER))
                .unwrap(),
            config,
            retry: false,
        }
    }

    fn with_versions(seed: u64, versions: &[Version]) -> Self {
        let (client, server) = common::configs(0);
        let server = server_config(server, versions);
        Self::new(seed, (client, server), |builder| builder)
    }

    /// Connects, and returns the version in which the server saw the client
    /// start too.
    async fn connect(&self, first: Version) -> (Connection, Connection, Version) {
        let mut config = self.config.clone();
        config.first_version = first;
        let connecting = self.client.connect(config, SERVER, "localhost").unwrap();
        let accepting = async {
            let mut incoming = self.server.accept().await.unwrap();
            while self.retry && incoming.may_retry() {
                incoming.retry();
                incoming = self.server.accept().await.unwrap();
            }
            let first = incoming.version();
            (incoming.accept().unwrap().await.unwrap(), first)
        };
        let both = async { tokio::join!(connecting, accepting) };
        let (client, (server, first)) = timeout(Duration::from_secs(60), both).await.unwrap();
        let client = client.unwrap();
        assert_eq!(client.version(), server.version());
        (client, server, first)
    }
}

async fn exchange(client: &Connection) {
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(100_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}

#[tokio::test(start_paused = true)]
async fn the_version_is_negotiated() {
    // The versions of the server, the one the client starts in first, the one
    // it starts in where the server accepts it, and the one of the connection.
    let cases = [
        (&[V1][..], V1, V1, V1),
        (&[V2], V2, V2, V2),
        // Compatible negotiation.
        (&[V2, V1], V1, V1, V2),
        (&[V1, V2], V2, V2, V1),
        // After a Version Negotiation packet.
        (&[V2], V1, V2, V2),
        (&[V1], V2, V1, V1),
    ];
    for (versions, first, seen, used) in cases {
        for seed in 1..=4 {
            let mut peers = Peers::with_versions(seed, versions);
            peers.retry = seed % 2 == 0;
            let (client, server, started) = peers.connect(first).await;
            assert_eq!((started, client.version()), (seen, used));
            tokio::spawn(echo(server));
            exchange(&client).await;
            // Both keep their version when they change keys.
            let updated = async {
                while !client.update_keys() {
                    sleep(Duration::from_millis(50)).await;
                }
            };
            timeout(Duration::from_secs(60), updated).await.unwrap();
            exchange(&client).await;
            assert_eq!(client.version(), used);
        }
    }
}

/// The server decides on the version before it has its configuration, and the
/// session goes on in that version once the configuration is there.
#[tokio::test(start_paused = true)]
async fn the_version_changes_after_a_slow_choice_of_the_configuration() {
    let (client, tls) = common::configs(0);
    let mut server = server_config(tls.clone(), &[V2, V1]);
    let chooser = ServerConfigChooser::new_async(&native::default_provider(), move |_| {
        let tls = tls.clone();
        async {
            sleep(SLOW).await;
            Ok(tls)
        }
    });
    server.crypto = Arc::new(chooser.unwrap());
    let peers = Peers::new(1, (client, server), |builder| builder);
    let start = Instant::now();
    let (client, server, started) = peers.connect(V1).await;
    assert!(start.elapsed() >= SLOW);
    assert_eq!((started, client.version()), (V1, V2));
    tokio::spawn(echo(server));
    exchange(&client).await;
}

/// RFC 9369 §5: a ticket belongs to the version that its connection had in the
/// end. The client does not offer it in another one.
#[tokio::test(start_paused = true)]
async fn only_the_version_of_a_ticket_resumes() {
    for first in [V1, V2] {
        let peers = Peers::with_versions(1, &[V2, V1]);
        let (client, server, _) = peers.connect(V1).await;
        assert_eq!(client.version(), V2);
        // The tickets arrive meanwhile.
        tokio::spawn(echo(server));
        exchange(&client).await;

        let (client, server, _) = peers.connect(first).await;
        let resumes = first == V2;
        let kind = client.with_tls(|session| session.tls()?.handshake_kind());
        assert_eq!(kind == Some(Some(HandshakeKind::Resumed)), resumes);
        for side in [&client, &server] {
            let accepted = side.with_session(Session::zero_rtt_accepted);
            assert_eq!(accepted, Some(resumes));
        }
        assert_eq!(client.version(), V2);
        tokio::spawn(echo(server));
        exchange(&client).await;
    }
}

/// The client asks twice for the status of the certificate, in its second
/// attempt.
#[cfg(feature = "ocsp")]
#[tokio::test(start_paused = true)]
async fn status_queries_are_answered_after_starting_again() {
    use bluequic_tokio::tls::revocation::{FetchLimits, RevocationAnswers, RevocationFetcher};
    use browntls::revocation::RevocationQuery;
    let fetcher = RevocationFetcher::new(|_: RevocationQuery, _: FetchLimits| async {
        sleep(SLOW).await;
        Ok(common::GOOD.to_vec())
    });
    let fetcher = Arc::new(fetcher);
    let (client, server) = common::configs(2);
    let configs = (client, server_config(server, &[V2]));
    let peers = Peers::new(1, configs, |builder| {
        builder.session_driver(move || RevocationAnswers::with_fetcher(fetcher.clone()))
    });
    let start = Instant::now();
    let (client, server, started) = peers.connect(V1).await;
    assert!(start.elapsed() >= 2 * SLOW);
    assert_eq!((started, client.version()), (V2, V2));
    tokio::spawn(echo(server));
    exchange(&client).await;
}
