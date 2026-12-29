//! Endpoints with the cleartext handshake of `bluequic_core::testing`.

#![allow(dead_code, reason = "each test uses a part")]

use std::any::Any;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bluequic_core::testing::{TestCrypto, TestSession};
use bluequic_tokio::bluequic::{ClientConfig, EndpointConfig, ServerConfig};
use bluequic_tokio::{Connection, Endpoint, RecvStream, SendStream};
use tokio::time::sleep;

use crate::network::{Conditions, Network};

pub(crate) const SERVER: SocketAddr = addr(1, 443);
pub(crate) const CLIENT: SocketAddr = addr(2, 50_000);

const fn addr(host: u8, port: u16) -> SocketAddr {
    use std::net::{IpAddr, Ipv4Addr};
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
}

pub(crate) fn endpoint_config(seed: u64) -> EndpointConfig {
    let crypto = Arc::new(TestCrypto::new(seed));
    EndpointConfig::new(crypto.clone(), crypto)
}

pub(crate) fn server_config() -> ServerConfig {
    let crypto = Arc::new(TestCrypto::new(3));
    ServerConfig::new(crypto.clone(), crypto)
}

pub(crate) fn client_config() -> ClientConfig {
    ClientConfig::new(Arc::new(TestCrypto::new(4)))
}

/// Two endpoints on a simulated network.
pub(crate) struct Pair {
    pub(crate) network: Network,
    pub(crate) client: Endpoint,
    pub(crate) server: Endpoint,
}

impl Pair {
    pub(crate) fn new() -> Self {
        Self::with(1, Conditions::default(), server_config())
    }

    pub(crate) fn with(seed: u64, conditions: Conditions, server: ServerConfig) -> Self {
        let network = Network::new(seed, conditions);
        let client = Endpoint::builder(endpoint_config(1));
        let server = Endpoint::builder(endpoint_config(2)).server(server);
        Self {
            client: client.start(network.socket(CLIENT)).unwrap(),
            server: server.start(network.socket(SERVER)).unwrap(),
            network,
        }
    }

    /// The same address with a server that does not know the tickets of the
    /// other.
    pub(crate) fn with_other_server(self) -> Self {
        drop(self.server);
        let builder = Endpoint::builder(endpoint_config(8)).server(server_config());
        Self {
            server: builder.start(self.network.socket(SERVER)).unwrap(),
            ..self
        }
    }

    /// Connects, and returns the client's and the server's connection.
    pub(crate) async fn connect(&self, config: ClientConfig) -> (Connection, Connection) {
        let client = async {
            let connecting = self.client.connect(config, SERVER, "localhost");
            connecting.unwrap().await.unwrap()
        };
        let server = async { self.accept().await };
        tokio::join!(client, server)
    }

    pub(crate) async fn accept(&self) -> Connection {
        let incoming = self.server.accept().await.unwrap();
        incoming.accept().unwrap().await.unwrap()
    }
}

/// A server that hands out tickets and a client that has one from it.
pub(crate) async fn resumable(server: ServerConfig) -> (Pair, ClientConfig) {
    let pair = Pair::with(1, Conditions::default(), server);
    let (client, _server) = pair.connect(client_config()).await;
    sleep(Duration::from_secs(1)).await;
    let ticket = client.with_session(|session| {
        let session: &dyn Any = session;
        let session = session.downcast_ref::<TestSession>().unwrap();
        session.ticket().unwrap().to_vec()
    });
    let crypto = TestCrypto::new(6).with_ticket(&ticket);
    (pair, ClientConfig::new(Arc::new(crypto)))
}

pub(crate) fn zero_rtt_server() -> ServerConfig {
    let mut config = server_config();
    config.crypto = Arc::new(TestCrypto::new(5).with_zero_rtt());
    config
}

/// Bytes whose order shows.
pub(crate) fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Reads until the end of the stream.
pub(crate) async fn read_all(stream: &mut RecvStream) -> Vec<u8> {
    let (mut all, mut buf) = (Vec::new(), vec![0; 10_000]);
    while let Some(len) = stream.read(&mut buf).await.unwrap() {
        all.extend_from_slice(&buf[..len]);
    }
    all
}

/// Writes all of `data` and the end of the stream, and waits until the peer
/// has both.
pub(crate) async fn send_all(stream: &mut SendStream, data: &[u8]) {
    stream.write_all(data).await.unwrap();
    stream.finish().unwrap();
    stream.delivered().await.unwrap();
}

/// Sends back what arrives on every stream of the peer until the connection
/// ends.
pub(crate) async fn echo(connection: Connection) {
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        tokio::spawn(async move {
            let data = read_all(&mut recv).await;
            send_all(&mut send, &data).await;
        });
    }
}

/// Has `len` bytes echoed on a new stream.
pub(crate) async fn exchange(client: &Connection, len: usize) {
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(len);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}
