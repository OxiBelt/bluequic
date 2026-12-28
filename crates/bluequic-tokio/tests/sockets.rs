//! Endpoints that change their socket or have several.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod network;
mod peers;

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bluequic_tokio::bluequic::{ConnectionError as Lost, TransportErrorCode, VarInt};
use bluequic_tokio::socket::{DatagramSocket, UdpSocket};
use bluequic_tokio::{Connection, ConnectionError, Endpoint};
use network::{Conditions, Network};
use peers::*;
use tokio::time::{sleep, timeout};

const fn addr(host: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
}

/// Where endpoints move to.
const NEW_CLIENT: SocketAddr = addr(3, 50_001);
const NEW_SERVER: SocketAddr = addr(4, 443);
/// On the address of the first socket.
const PREFERRED: SocketAddr = addr(1, 444);

fn preferring(preferred: SocketAddr) -> bluequic_tokio::bluequic::ServerConfig {
    let SocketAddr::V4(preferred) = preferred else {
        panic!("{preferred}");
    };
    let mut config = server_config();
    config.preferred_address = (Some(preferred), None);
    config
}

/// Has `len` bytes echoed on a new stream.
async fn exchange(client: &Connection, len: usize) {
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    let data = pattern(len);
    let ((), received) = tokio::join!(send_all(&mut send, &data), read_all(&mut recv));
    assert!(received == data);
}

fn is_refusal(error: &ConnectionError) -> bool {
    matches!(error, ConnectionError::Lost(Lost::ClosedByPeer(error))
        if error.code == TransportErrorCode::CONNECTION_REFUSED)
}

#[tokio::test(start_paused = true)]
async fn a_client_moves_to_a_new_socket_while_data_flows() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    let (other, other_server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server.clone()));
    tokio::spawn(echo(other_server.clone()));
    let transfer = tokio::spawn({
        let client = client.clone();
        async move { exchange(&client, 3_000_000).await }
    });
    sleep(Duration::from_millis(100)).await;
    let (_, lost) = pair.network.counts();
    pair.client
        .rebind_to(pair.network.socket(NEW_CLIENT))
        .unwrap();
    assert_eq!(pair.client.local_addr().unwrap(), NEW_CLIENT);
    // The server still sends to the old one.
    sleep(Duration::from_millis(5)).await;
    assert!(pair.network.is_open(CLIENT));
    assert!(!transfer.is_finished());
    transfer.await.unwrap();
    assert_eq!(server.remote_address(), NEW_CLIENT);
    assert_eq!(pair.network.counts().1, lost);
    // The idle one moved too.
    assert_eq!(other_server.remote_address(), NEW_CLIENT);
    exchange(&other, 1_000).await;
    assert!(!pair.network.is_open(CLIENT));

    // And so do connections that start later.
    let (_later, later_server) = pair.connect(client_config()).await;
    assert_eq!(later_server.remote_address(), NEW_CLIENT);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_moves_early_follows_after_the_handshake() {
    let pair = Pair::new();
    let connecting = pair.client.connect(client_config(), SERVER, "localhost");
    pair.client
        .rebind_to(pair.network.socket(NEW_CLIENT))
        .unwrap();
    let (client, server) = tokio::join!(connecting.unwrap(), pair.accept());
    let client = client.unwrap();
    assert_eq!(server.remote_address(), CLIENT);
    tokio::spawn(echo(server.clone()));
    sleep(Duration::from_millis(100)).await;
    assert_eq!(server.remote_address(), NEW_CLIENT);
    exchange(&client, 10_000).await;
    assert!(!pair.network.is_open(CLIENT));
}

/// RFC 9000 §18.2.
#[tokio::test(start_paused = true)]
async fn a_client_stays_where_the_server_wants_it() {
    let mut config = server_config();
    config.migration = false;
    let pair = Pair::with(1, Conditions::default(), config);
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server.clone()));
    // The second new one takes the place of the first, which nobody needs.
    let next = addr(3, 50_002);
    for addr in [NEW_CLIENT, next] {
        pair.client.rebind_to(pair.network.socket(addr)).unwrap();
        exchange(&client, 10_000).await;
        assert_eq!(server.remote_address(), CLIENT);
    }
    assert!(pair.network.is_open(CLIENT) && !pair.network.is_open(NEW_CLIENT));
    let (_client, later) = pair.connect(client_config()).await;
    assert_eq!(later.remote_address(), next);
    client.close(VarInt::from_u32(0), b"");
    sleep(Duration::from_secs(5)).await;
    assert!(!pair.network.is_open(CLIENT));
}

#[tokio::test(start_paused = true)]
async fn connections_of_a_server_stay_when_it_moves() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server));
    pair.server
        .rebind_to(pair.network.socket(NEW_SERVER))
        .unwrap();
    exchange(&client, 100_000).await;
    assert_eq!(client.remote_address(), SERVER);

    let old = pair.client.connect(client_config(), SERVER, "localhost");
    assert!(is_refusal(&old.unwrap().await.unwrap_err()));
    let new = pair
        .client
        .connect(client_config(), NEW_SERVER, "localhost");
    let (new, accepted) = tokio::join!(new.unwrap(), pair.accept());
    tokio::spawn(echo(accepted));
    exchange(&new.unwrap(), 10_000).await;

    assert!(pair.network.is_open(SERVER));
    client.close(VarInt::from_u32(0), b"");
    sleep(Duration::from_secs(5)).await;
    assert!(!pair.network.is_open(SERVER));
}

#[tokio::test(start_paused = true)]
async fn an_undecided_attempt_keeps_its_socket() {
    enum Decision {
        Accept,
        Refuse,
        Ignore,
        Retry,
    }
    for decision in [
        Decision::Accept,
        Decision::Refuse,
        Decision::Ignore,
        Decision::Retry,
    ] {
        let pair = Pair::new();
        let connecting = pair.client.connect(client_config(), SERVER, "localhost");
        let connecting = tokio::spawn(connecting.unwrap());
        let incoming = pair.server.accept().await.unwrap();
        pair.server
            .rebind_to(pair.network.socket(NEW_SERVER))
            .unwrap();
        sleep(Duration::from_millis(100)).await;
        assert!(pair.network.is_open(SERVER));
        match decision {
            Decision::Accept => {
                let server = incoming.accept().unwrap().await.unwrap();
                assert_eq!(server.local_ip(), Some(SERVER.ip()));
                let client = connecting.await.unwrap().unwrap();
                tokio::spawn(echo(server));
                exchange(&client, 10_000).await;
                continue;
            }
            Decision::Refuse => {
                incoming.refuse();
                assert!(is_refusal(&connecting.await.unwrap().unwrap_err()));
            }
            Decision::Ignore => incoming.ignore(),
            Decision::Retry => incoming.retry(),
        }
        sleep(Duration::from_millis(1)).await;
        assert!(!pair.network.is_open(SERVER));
    }
}

/// RFC 9000 §9.6.
#[tokio::test(start_paused = true)]
async fn a_server_receives_at_its_preferred_address() {
    let network = Network::new(1, Conditions::default());
    let server = Endpoint::builder(endpoint_config(2))
        .server(preferring(PREFERRED))
        .add_socket(network.socket(PREFERRED));
    let client = Endpoint::builder(endpoint_config(1));
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    assert_eq!(pair.server.local_addr().unwrap(), SERVER);
    let (client, server) = pair.connect(client_config()).await;
    assert_eq!(client.remote_address(), SERVER);
    tokio::spawn(echo(server.clone()));
    exchange(&client, 100_000).await;
    assert_eq!(client.remote_address(), PREFERRED);

    // The connection no longer needs the first socket, and the one for the
    // preferred address stays.
    pair.server
        .rebind_to(pair.network.socket(NEW_SERVER))
        .unwrap();
    exchange(&client, 10_000).await;
    assert!(!pair.network.is_open(SERVER) && pair.network.is_open(PREFERRED));

    // The client can move there, and connect there.
    pair.client
        .rebind_to(pair.network.socket(NEW_CLIENT))
        .unwrap();
    exchange(&client, 10_000).await;
    assert_eq!(server.remote_address(), NEW_CLIENT);
    let direct = pair.client.connect(client_config(), PREFERRED, "localhost");
    let (direct, accepted) = tokio::join!(direct.unwrap(), pair.accept());
    tokio::spawn(echo(accepted));
    exchange(&direct.unwrap(), 10_000).await;
}

#[tokio::test(start_paused = true)]
async fn a_client_that_keeps_moving_loses_nothing() {
    for seed in 0..10 {
        let conditions = Conditions {
            loss: 30,
            jitter: Duration::from_millis(5),
            busy: 50,
            ..Conditions::default()
        };
        let pair = Pair::with(seed, conditions, server_config());
        let (client, server) = pair.connect(client_config()).await;
        tokio::spawn(echo(server.clone()));
        let transfer = tokio::spawn({
            let client = client.clone();
            async move { exchange(&client, 400_000).await }
        });
        let last = addr(3, 20);
        for port in 1..=last.port() {
            let socket = pair.network.socket(addr(3, port));
            pair.client.rebind_to(socket).unwrap();
            sleep(Duration::from_millis(u64::from(port) * 7 % 50)).await;
        }
        transfer.await.unwrap();
        exchange(&client, 10_000).await;
        assert_eq!(server.remote_address(), last, "seed {seed}");
        sleep(Duration::from_secs(5)).await;
        exchange(&client, 10_000).await;
        for port in 1..last.port() {
            assert!(!pair.network.is_open(addr(3, port)), "seed {seed}: {port}");
        }
        assert!(!pair.network.is_open(CLIENT));
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_leaves_a_socket_that_does_not_work() {
    let network = Network::new(1, Conditions::default());
    let old = network.socket(CLIENT);
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let client = Endpoint::builder(endpoint_config(1));
    let pair = Pair {
        client: client.start(old.clone()).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server));
    // A send waits for it when the client moves.
    old.stuck.store(true, Ordering::Relaxed);
    let transfer = tokio::spawn({
        let client = client.clone();
        async move { exchange(&client, 100_000).await }
    });
    sleep(Duration::from_millis(50)).await;
    old.broken.store(true, Ordering::Relaxed);
    pair.client
        .rebind_to(pair.network.socket(NEW_CLIENT))
        .unwrap();
    let transfer = timeout(Duration::from_secs(5), transfer);
    transfer.await.unwrap().unwrap();
}

/// The failure of an old socket concerns only those who need it.
#[tokio::test(start_paused = true)]
async fn an_endpoint_outlives_its_old_socket() {
    let network = Network::new(1, Conditions::default());
    let old = network.socket(SERVER);
    let server = Endpoint::builder(endpoint_config(2)).server(server_config());
    let client = Endpoint::builder(endpoint_config(1));
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(old.clone()).unwrap(),
        network,
    };
    let (_client, server) = pair.connect(client_config()).await;
    pair.server
        .rebind_to(pair.network.socket(NEW_SERVER))
        .unwrap();
    old.broken.store(true, Ordering::Relaxed);
    let error = server.closed().await;
    assert_eq!(error, Lost::TimedOut.into());
    let new = pair
        .client
        .connect(client_config(), NEW_SERVER, "localhost");
    let (new, accepted) = tokio::join!(new.unwrap(), pair.accept());
    tokio::spawn(echo(accepted));
    exchange(&new.unwrap(), 10_000).await;
}

#[tokio::test(start_paused = true)]
async fn a_new_socket_can_fragment() {
    let pair = Pair::new();
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server));
    exchange(&client, 100_000).await;
    assert!(client.max_datagram_size() > 1_200);
    pair.network.set(|conditions| conditions.fragments = true);
    pair.client
        .rebind_to(pair.network.socket(NEW_CLIENT))
        .unwrap();
    exchange(&client, 100_000).await;
    assert_eq!(client.max_datagram_size(), 1_200);
}

#[tokio::test(start_paused = true)]
async fn a_closed_endpoint_does_not_move() {
    let pair = Pair::new();
    pair.client.close(VarInt::from_u32(0), b"");
    let moved = pair.client.rebind_to(pair.network.socket(NEW_CLIENT));
    assert_eq!(moved.unwrap_err().kind(), ErrorKind::NotConnected);
    assert!(!pair.network.is_open(NEW_CLIENT));
}

#[tokio::test(start_paused = true)]
async fn an_endpoint_has_each_socket_once() {
    let pair = Pair::new();
    let socket = pair.network.socket(NEW_CLIENT);
    pair.client.rebind_to(socket.clone()).unwrap();
    let again = pair.client.rebind_to(socket);
    assert_eq!(again.unwrap_err().kind(), ErrorKind::InvalidInput);
    let (_client, server) = pair.connect(client_config()).await;
    assert_eq!(server.remote_address(), NEW_CLIENT);
}

/// RFC 9000 §18.2: the server forbids moving toward its first address only.
#[tokio::test(start_paused = true)]
async fn a_client_moves_once_it_uses_the_preferred_address() {
    let network = Network::new(1, Conditions::default());
    let mut config = preferring(PREFERRED);
    config.migration = false;
    let added = network.socket(PREFERRED);
    let server = Endpoint::builder(endpoint_config(2))
        .server(config)
        .add_socket(added.clone());
    let client = Endpoint::builder(endpoint_config(1));
    let pair = Pair {
        client: client.start(network.socket(CLIENT)).unwrap(),
        server: server.start(network.socket(SERVER)).unwrap(),
        network,
    };
    let (client, server) = pair.connect(client_config()).await;
    tokio::spawn(echo(server.clone()));
    pair.client
        .rebind_to(pair.network.socket(NEW_CLIENT))
        .unwrap();
    for _ in 0..5 {
        exchange(&client, 100_000).await;
    }
    assert_eq!(client.remote_address(), PREFERRED);
    assert_eq!(server.remote_address(), NEW_CLIENT);
    assert!(!pair.network.is_open(CLIENT));

    // Without the added socket, the endpoint does not go on.
    added.broken.store(true, Ordering::Relaxed);
    assert_eq!(server.closed().await, ConnectionError::EndpointStopped);
    assert!(pair.server.accept().await.is_none());
}

/// Real sockets, two of them on one address.
#[test]
fn endpoints_move_on_loopback() {
    const LOCALHOST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (endpoint, client, server, preferred) = runtime.block_on(async {
        let second = UdpSocket::bind(LOCALHOST).unwrap();
        let preferred = second.local_addr().unwrap();
        let server = Endpoint::builder(endpoint_config(2))
            .server(preferring(preferred))
            .add_socket(Arc::new(second))
            .bind(LOCALHOST)
            .unwrap();
        let endpoint = Endpoint::builder(endpoint_config(1));
        let endpoint = endpoint.bind(LOCALHOST).unwrap();
        let addr = server.local_addr().unwrap();
        let connecting = endpoint.connect(client_config(), addr, "localhost");
        let accepting = async {
            let incoming = server.accept().await.unwrap();
            incoming.accept().unwrap().await.unwrap()
        };
        let (client, server) = tokio::join!(connecting.unwrap(), accepting);
        (endpoint, client.unwrap(), server, preferred)
    });
    runtime.spawn(echo(server.clone()));
    let limit = Duration::from_secs(30);
    runtime.block_on(async {
        let used = async {
            while client.remote_address() != preferred {
                exchange(&client, 10_000).await;
            }
        };
        timeout(limit, used).await.unwrap();
    });
    // The caller need not be in the runtime.
    let old = endpoint.local_addr().unwrap();
    endpoint.rebind(LOCALHOST).unwrap();
    let new = endpoint.local_addr().unwrap();
    assert_ne!(old, new);
    runtime.block_on(async {
        timeout(limit, exchange(&client, 1_000_000)).await.unwrap();
        assert_eq!(server.remote_address(), new);
        // The port of the old one is free again.
        let free = async {
            while UdpSocket::bind(old).is_err() {
                exchange(&client, 10).await;
            }
        };
        timeout(limit, free).await.unwrap();
    });
}
