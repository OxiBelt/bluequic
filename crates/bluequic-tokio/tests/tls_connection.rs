//! Connections whose handshake is TLS, on a simulated network.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod common;
mod network;
mod peers;

use std::sync::Arc;

use bluequic_tokio::bluequic::{
    ClientConfig, ConnectionError as Lost, EndpointConfig, ServerConfig,
};
use bluequic_tokio::tls::bluequic_tls::{Random, ResetKey, TokenKey};
use bluequic_tokio::{Connection, ConnectionError, Endpoint, EndpointBuilder};
use browntls::crypto::native;
use network::{Conditions, Network};
use peers::*;

struct Peers {
    client: Endpoint,
    server: Endpoint,
    config: ClientConfig,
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
    let endpoint = Endpoint::builder(endpoint_config(1)).server(server);
    Peers {
        server: endpoint.start(network.socket(SERVER)).unwrap(),
        client: configure(Endpoint::builder(endpoint_config(2)))
            .start(network.socket(CLIENT))
            .unwrap(),
        config: ClientConfig::new(Arc::new(client)),
    }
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

/// By default a query has no answer, and the verifier of the client insists
/// on one.
#[tokio::test(start_paused = true)]
async fn an_unanswered_status_query_ends_the_connection() {
    let peers = peers(1, |builder| builder);
    let connecting = peers
        .client
        .connect(peers.config.clone(), SERVER, "localhost")
        .unwrap();
    let incoming = peers.server.accept().await.unwrap();
    let (server, _) = incoming.accept().unwrap().into_early();
    let Err(ConnectionError::Lost(Lost::Transport(error))) = connecting.await else {
        panic!("no error of TLS");
    };
    assert!(error.code.alert().is_some());
    let ConnectionError::Lost(Lost::ClosedByPeer(told)) = server.closed().await else {
        panic!("the server does not learn of it");
    };
    assert_eq!(told.code, error.code);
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
