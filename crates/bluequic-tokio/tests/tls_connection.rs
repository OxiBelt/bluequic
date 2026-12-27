//! Connections whose handshake is TLS, on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod common;
mod network;
mod peers;

use std::sync::Arc;

use bluequic_tokio::bluequic::crypto::Session;
use bluequic_tokio::bluequic::{
    ClientConfig, ConnectionError as Lost, EndpointConfig, ServerConfig, TransportConfig,
    TransportError, VarInt,
};
use bluequic_tokio::tls::bluequic_tls::{Random, ResetKey, TokenKey};
use bluequic_tokio::{
    Connection, ConnectionError, Endpoint, EndpointBuilder, HandshakeCompleted, ReadError,
    WriteError,
};
use browntls::crypto::native;
use browntls::{CertificateError, Error, HandshakeKind};
use network::{Conditions, Network};
use peers::*;

struct Peers {
    network: Network,
    client: Endpoint,
    server: Endpoint,
    config: ClientConfig,
    server_config: ServerConfig,
}

fn endpoint_config(seed: u8) -> EndpointConfig {
    let provider = native::default_provider();
    let reset_key = ResetKey::new(&provider, &[seed; 32]).unwrap();
    EndpointConfig::new(Arc::new(Random::new(&provider)), Arc::new(reset_key))
}

/// The client waits for `queries` certificate status responses.
fn peers(queries: u8, configure: impl FnOnce(EndpointBuilder) -> EndpointBuilder) -> Peers {
    let conditions = Conditions {
        loss: 50,
        ..Conditions::default()
    };
    let network = Network::new(5, conditions);
    let (client, server) = common::configs(queries);
    let token_key = TokenKey::new(&native::default_provider(), &[3; 32]).unwrap();
    let server = ServerConfig::new(Arc::new(server), Arc::new(token_key));
    Peers {
        server: start_server(&network, server.clone()),
        client: configure(Endpoint::builder(endpoint_config(2)))
            .start(network.socket(CLIENT))
            .unwrap(),
        config: ClientConfig::new(Arc::new(client)),
        server_config: server,
        network,
    }
}

fn start_server(network: &Network, config: ServerConfig) -> Endpoint {
    let endpoint = Endpoint::builder(endpoint_config(1)).server(config);
    endpoint.start(network.socket(SERVER)).unwrap()
}

/// How the attempt ended for the client and the server.
async fn connect(
    peers: &Peers,
) -> (
    Result<Connection, ConnectionError>,
    Result<Connection, ConnectionError>,
) {
    let config = peers.config.clone();
    let connecting = peers.client.connect(config, SERVER, "localhost");
    let accepting = async {
        let incoming = peers.server.accept().await.unwrap();
        incoming.accept().unwrap().await
    };
    tokio::join!(connecting.unwrap(), accepting)
}

async fn exchange((client, server): (Connection, Connection)) {
    let protocol = |connection: &Connection| {
        connection.with_session(|session| session.alpn_protocol().map(<[u8]>::to_vec))
    };
    assert_eq!(protocol(&client).as_deref(), Some(&b"test/1"[..]));
    assert_eq!(protocol(&server).as_deref(), Some(&b"test/1"[..]));
    tokio::spawn(echo(server));
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(300_000);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}

#[tokio::test(start_paused = true)]
async fn a_tls_connection_carries_data() {
    let (client, server) = connect(&peers(0, |builder| builder)).await;
    exchange((client.unwrap(), server.unwrap())).await;
}

/// Connects to the server as `name`, which the client refuses because of
/// `expected`.
async fn assert_refused(peers: &Peers, name: &str, expected: CertificateError) -> TransportError {
    let config = peers.config.clone();
    let connecting = peers.client.connect(config, SERVER, name).unwrap();
    let incoming = peers.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    let failure = connecting.await.unwrap_err();
    let ConnectionError::Tls { error, reason } = &failure else {
        panic!("{failure:?}");
    };
    assert_eq!(**reason, Error::InvalidCertificate(expected));
    let text = failure.to_string();
    assert!(text.ends_with(&reason.to_string()), "{text}");
    let ConnectionError::Lost(Lost::ClosedByPeer(told)) = server.closed().await else {
        panic!("the server does not learn of it");
    };
    assert_eq!(told.code, error.code);
    told
}

/// By default a query has no answer, and the verifier of the client insists
/// on one.
#[tokio::test(start_paused = true)]
async fn an_unanswered_status_query_ends_the_connection() {
    let peers = peers(1, |builder| builder);
    let expected = CertificateError::UnknownRevocationStatus;
    assert_refused(&peers, "localhost", expected).await;
}

#[tokio::test(start_paused = true)]
async fn the_reason_of_a_tls_failure_stays_on_this_side() {
    let peers = peers(0, |builder| builder);
    let told = assert_refused(&peers, "other.test", CertificateError::NotValidForName).await;
    assert!(told.code.alert().is_some());
    assert!(!told.reason.contains("name"), "{}", told.reason);
}

#[tokio::test(start_paused = true)]
async fn the_browntls_session_tells_what_was_negotiated() {
    let (client, server) = connect(&peers(0, |builder| builder)).await;
    let (client, server) = (client.unwrap(), server.unwrap());
    let certificates = |connection: &Connection| {
        connection.with_tls(|session| session.tls().peer_certificates().map(<[_]>::len))
    };
    assert_eq!(certificates(&client), Some(Some(1)));
    assert_eq!(certificates(&server), Some(None));
}

/// Connects twice: the second connection of the client resumes the first and
/// sends in 0-RTT. The server has `later` as its transport configuration by
/// then.
async fn resume(peers: &mut Peers, later: TransportConfig) -> (Connection, HandshakeCompleted) {
    // The tickets arrive during the exchange.
    let (client, server) = connect(peers).await;
    exchange((client.unwrap(), server.unwrap())).await;
    // What arrives first matters from here on.
    peers.network.set(|conditions| conditions.loss = 0);
    let mut config = peers.server_config.clone();
    config.transport = Arc::new(later);
    peers.server = start_server(&peers.network, config);
    let config = peers.config.clone();
    let connecting = peers.client.connect(config, SERVER, "localhost");
    let (client, completed) = connecting.unwrap().into_early();
    assert!(!client.is_connected());
    (client, completed)
}

fn zero_rtt_accepted(connection: &Connection) -> Option<bool> {
    connection.with_session(Session::zero_rtt_accepted)
}

#[tokio::test(start_paused = true)]
async fn a_resumed_connection_exchanges_early_data() {
    let mut peers = peers(0, |builder| builder);
    let (client, completed) = resume(&mut peers, TransportConfig::default()).await;
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(b"early").await.unwrap();
    send.finish().unwrap();
    assert!(!client.is_connected());

    let incoming = peers.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    let (mut answer, mut request) = server.accept_bi().await.unwrap();
    assert_eq!(read_all(&mut request).await, b"early");
    // The client's Finished has not arrived.
    assert!(!server.is_connected());
    answer.write_all(b"answer").await.unwrap();
    answer.finish().unwrap();
    assert_eq!(read_all(&mut recv).await, b"answer");
    completed.await.unwrap();
    assert_eq!(zero_rtt_accepted(&client), Some(true));
    assert_eq!(zero_rtt_accepted(&server), Some(true));
}

/// RFC 9000 §7.4.1: the client may have used the old limit already.
#[tokio::test(start_paused = true)]
async fn early_data_is_refused_after_a_limit_went_down() {
    let mut peers = peers(0, |builder| builder);
    let mut later = TransportConfig::default();
    later.receive_window = VarInt::from_u32(1_000);
    let (client, completed) = resume(&mut peers, later).await;
    let (mut early, mut early_recv) = client.open_bi().await.unwrap();
    early.write_all(b"early").await.unwrap();

    let accepting = async {
        let incoming = peers.server.accept().await.unwrap();
        incoming.accept().unwrap().await.unwrap()
    };
    let (completed, server) = tokio::join!(completed, accepting);
    completed.unwrap();
    assert_eq!(zero_rtt_accepted(&client), Some(false));
    assert_eq!(zero_rtt_accepted(&server), Some(false));
    let written = early.write_all(b"more").await;
    assert_eq!(written, Err(WriteError::ZeroRttRejected));
    let read = early_recv.read(&mut [0; 1]).await;
    assert_eq!(read, Err(ReadError::ZeroRttRejected));
    let kind = client.with_tls(|session| session.tls().handshake_kind());
    assert_eq!(kind, Some(Some(HandshakeKind::Resumed)));
    exchange((client, server)).await;
}

#[cfg(feature = "ocsp")]
#[tokio::test(start_paused = true)]
async fn a_handshake_goes_on_once_status_queries_are_answered() {
    use std::time::Duration;

    use bluequic_tokio::tls::revocation::{FetchLimits, RevocationAnswers, RevocationFetcher};
    use browntls::revocation::RevocationQuery;
    use tokio::time::{Instant, sleep};

    const SLOW: Duration = Duration::from_secs(4);
    let fetcher = RevocationFetcher::new(|_: RevocationQuery, _: FetchLimits| async {
        sleep(SLOW).await;
        Ok(common::GOOD.to_vec())
    });
    let fetcher = Arc::new(fetcher);
    let peers = peers(2, |builder| {
        builder.session_driver(move || RevocationAnswers::with_fetcher(fetcher.clone()))
    });
    let start = Instant::now();
    let (client, server) = connect(&peers).await;
    assert!(start.elapsed() >= SLOW);
    exchange((client.unwrap(), server.unwrap())).await;
}
