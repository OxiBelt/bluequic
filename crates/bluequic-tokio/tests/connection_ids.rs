//! Endpoints whose connection IDs the application chooses.

#![allow(clippy::unwrap_used, reason = "tests")]

mod network;
mod peers;

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bluequic_core::quic_lb::{BlockCipher, Config, ConfigId, Decoder, Generator, ServerId};
use bluequic_core::testing::TestCrypto;
use bluequic_tokio::Endpoint;
use bluequic_tokio::bluequic::crypto::{CryptoError, RandomSource};
use bluequic_tokio::bluequic::{ConnectionId, ConnectionIdGenerator, WrongConnectionIdLength};
use network::{Conditions, Network};
use peers::*;
use tokio::time::sleep;

/// Random connection IDs whose first byte is `tag`.
struct Tagged {
    tag: u8,
    len: usize,
    count: Arc<AtomicU64>,
}

impl Tagged {
    fn new(tag: u8, len: usize) -> Self {
        let count = Arc::default();
        Self { tag, len, count }
    }
}

impl ConnectionIdGenerator for Tagged {
    fn connection_id_len(&self) -> usize {
        self.len
    }

    fn generate(&mut self, random: &dyn RandomSource) -> Result<ConnectionId, CryptoError> {
        self.count.fetch_add(1, Ordering::Relaxed);
        let mut id = [self.tag; 20];
        random.fill(&mut id[1..self.len])?;
        Ok(ConnectionId::new(&id[..self.len]).unwrap())
    }

    fn remaining(&self) -> Option<u64> {
        Some(1_000 - self.count.load(Ordering::Relaxed))
    }
}

/// A server with 10 byte connection IDs that start with 0xa1.
fn tagged_pair() -> Pair {
    let network = Network::new(1, Conditions::default());
    let server = Endpoint::builder(endpoint_config(2))
        .server(server_config())
        .connection_ids(Box::new(Tagged::new(0xa1, 10)));
    let client = Endpoint::builder(endpoint_config(1));
    Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    }
}

/// The first bytes of the connection IDs of what arrives at the server.
fn tags(network: &Network) -> Vec<u8> {
    let mut tags: Vec<_> = network.take_short_headers(SERVER);
    tags.sort_unstable();
    tags.dedup();
    tags
}

#[tokio::test(start_paused = true)]
async fn all_connections_get_new_ids_when_the_generator_changes() {
    let pair = tagged_pair();
    let mut clients = Vec::new();
    // More than the endpoint handles at once.
    for _ in 0..100 {
        let (client, server) = pair.connect(client_config()).await;
        tokio::spawn(echo(server.clone()));
        exchange(&client, 100).await;
        clients.push((client, server));
    }
    assert_eq!(tags(&pair.network), [0xa1]);

    let next = Tagged::new(0xb2, 10);
    let count = next.count.clone();
    pair.server
        .set_connection_ids(Some(Box::new(next)))
        .unwrap();
    // Not all at once.
    sleep(Duration::from_millis(5)).await;
    let first = count.load(Ordering::Relaxed);
    sleep(Duration::from_secs(1)).await;
    let issued = count.load(Ordering::Relaxed);
    assert!(first >= 32 && issued >= 100, "{first}, {issued}");
    assert!(first * 2 < issued, "{first}, {issued}");
    assert_eq!(pair.server.remaining_connection_ids(), Some(1_000 - issued));
    tags(&pair.network);
    for (client, _) in &clients {
        exchange(client, 10_000).await;
    }
    assert_eq!(tags(&pair.network), [0xb2]);

    // Random ones again.
    pair.server.set_connection_ids(None).unwrap();
    assert_eq!(pair.server.remaining_connection_ids(), None);
    sleep(Duration::from_secs(1)).await;
    tags(&pair.network);
    for (client, _) in &clients {
        exchange(client, 100).await;
    }
    let tags = tags(&pair.network);
    assert!(!tags.contains(&0xb2), "{tags:?}");
}

/// Each change comes before all connections had their turn.
#[tokio::test(start_paused = true)]
async fn frequent_changes_of_the_generator_reach_all_connections() {
    let pair = tagged_pair();
    let mut clients = Vec::new();
    for _ in 0..100 {
        let (client, server) = pair.connect(client_config()).await;
        tokio::spawn(echo(server));
        exchange(&client, 100).await;
        clients.push(client);
    }
    for _ in 0..30 {
        let next = Tagged::new(0xb2, 10);
        pair.server
            .set_connection_ids(Some(Box::new(next)))
            .unwrap();
        sleep(Duration::from_millis(5)).await;
    }
    tags(&pair.network);
    // All at once, so that a renewal comes too late for this.
    let exchanges = clients.into_iter().map(|client| {
        tokio::spawn(async move {
            exchange(&client, 100).await;
        })
    });
    for exchange in exchanges.collect::<Vec<_>>() {
        exchange.await.unwrap();
    }
    let tags = tags(&pair.network);
    assert!(!tags.contains(&0xa1), "{tags:?}");
}

#[tokio::test(start_paused = true)]
async fn all_ids_of_an_endpoint_have_the_same_length() {
    let pair = tagged_pair();
    let other = Box::new(Tagged::new(0xb2, 11));
    let error = pair.server.set_connection_ids(Some(other)).unwrap_err();
    let expected = WrongConnectionIdLength {
        expected: 10,
        actual: 11,
    };
    assert_eq!(error, expected);
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server));
    exchange(&client, 1_000).await;
    assert_eq!(tags(&pair.network), [0xa1]);
}

#[tokio::test(start_paused = true)]
async fn a_server_needs_ids_that_nobody_guesses() {
    let network = Network::new(1, Conditions::default());
    let addr: SocketAddr = SERVER;
    let server = Endpoint::builder(endpoint_config(2))
        .server(server_config())
        .connection_ids(Box::new(Tagged::new(0xa1, 7)));
    let error = server.start(network.socket(addr)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

/// Permutes the bytes and hides none, which is enough to see who reads what.
struct Rotation(u8);

impl BlockCipher for Rotation {
    fn encrypt(&self, block: &mut [u8; 16]) {
        block.rotate_left(5);
        block.iter_mut().for_each(|byte| *byte ^= self.0);
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        block.iter_mut().for_each(|byte| *byte ^= self.0);
        block.rotate_right(5);
    }
}

/// A server ID of 2 bytes and a nonce of 14 take one block.
fn balanced(id: u8) -> Config {
    let key = Arc::new(Rotation(0x5a ^ id));
    Config::new(ConfigId::new(id).unwrap(), 2, 14, Some(key)).unwrap()
}

fn generator(config: Config, server: u8) -> Box<Generator> {
    let server = ServerId::new(&[0, server]).unwrap();
    let random = TestCrypto::new(u64::from(server.as_slice()[1]));
    Box::new(Generator::new(config, server, 17, &random).unwrap())
}

/// Two servers behind a load balancer that keeps no state. It routes by the
/// connection ID, or by the client's port if that tells no server.
#[tokio::test(start_paused = true)]
async fn a_load_balancer_finds_the_server_of_clients_that_move() {
    const fn addr(host: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
    }
    const BACKENDS: [SocketAddr; 2] = [addr(101, 443), addr(102, 443)];

    let network = Network::new(1, Conditions::default());
    let decoder = Arc::new(Mutex::new(Decoder::new()));
    decoder.lock().unwrap().insert(balanced(1));
    let fallbacks = Arc::new(AtomicU64::new(0));
    network.balance(SERVER, {
        let (decoder, fallbacks) = (decoder.clone(), fallbacks.clone());
        move |from, data| {
            let id = if data[0] & 0x80 == 0 {
                &data[1..]
            } else {
                &data[6..6 + usize::from(data[5])]
            };
            let server = decoder.lock().unwrap().server_id(id).ok();
            let server = server.map(|id| id.as_slice().to_vec());
            match server.as_deref() {
                Some([0, server @ 0..2]) => BACKENDS[usize::from(*server)],
                _ => {
                    fallbacks.fetch_add(1, Ordering::Relaxed);
                    BACKENDS[usize::from(from.port() % 2)]
                }
            }
        }
    });
    let servers: Vec<_> = (0..2)
        .map(|index| {
            let server = Endpoint::builder(endpoint_config(20 + index))
                .server(server_config())
                .connection_ids(generator(balanced(1), index as u8));
            let socket = network.socket_as(BACKENDS[index as usize], SERVER);
            server.start(socket).unwrap()
        })
        .collect();

    let mut clients = Vec::new();
    for port in 0..10u16 {
        let endpoint = Endpoint::builder(endpoint_config(100 + u64::from(port)));
        let endpoint = endpoint.start(network.socket(addr(2, 1_000 + port)));
        let endpoint = endpoint.unwrap();
        let connecting = endpoint.connect(client_config(), SERVER, "localhost");
        let accepting = async {
            let incoming = servers[usize::from(port % 2)].accept().await.unwrap();
            incoming.accept().unwrap().await.unwrap()
        };
        let (client, server) = tokio::join!(connecting.unwrap(), accepting);
        tokio::spawn(echo(server));
        let client = client.unwrap();
        exchange(&client, 1_000).await;
        clients.push((endpoint, client));
    }

    // Each client gets a port that belongs to the other server.
    let move_all = async |base: u16| {
        for (port, (endpoint, client)) in clients.iter().enumerate() {
            let new = addr(3, base + port as u16 + 1);
            endpoint.rebind_to(network.socket(new)).unwrap();
            exchange(client, 10_000).await;
        }
    };
    fallbacks.store(0, Ordering::Relaxed);
    move_all(2_000).await;

    // The load balancer gets a new configuration first, then the servers. When
    // these replaced all connection IDs, the old one can go.
    decoder.lock().unwrap().insert(balanced(2));
    for (index, server) in servers.iter().enumerate() {
        let next = generator(balanced(2), index as u8);
        server.set_connection_ids(Some(next)).unwrap();
    }
    sleep(Duration::from_secs(1)).await;
    decoder.lock().unwrap().remove(ConfigId::new(1).unwrap());
    move_all(3_000).await;
    assert_eq!(fallbacks.load(Ordering::Relaxed), 0);
    for server in servers {
        assert!(server.remaining_connection_ids().is_some());
        assert_eq!(server.connections(), 5);
    }
}
